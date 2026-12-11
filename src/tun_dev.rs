//! Cross-platform virtual network adapter (TUN) wrapper:
//! - Windows: Embedded WireGuard Wintun (`assets/wintun.dll`), auto-extracted at runtime.
//! - Linux / Synology DSM: Native `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`) configured via `ip` / `ifconfig`.
//! - Android: Adopts the `tun_fd` returned by `android.net.VpnService.Builder.establish()`.

use anyhow::{anyhow, Result};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

#[cfg(windows)]
const EMBEDDED_WINTUN_DLL: &[u8] = include_bytes!("../assets/wintun.dll");

#[cfg(target_os = "android")]
static ANDROID_TUN_OPENER: std::sync::OnceLock<
    std::sync::Mutex<Option<Arc<dyn Fn(Ipv4Addr, u16) -> Result<i32> + Send + Sync>>>,
> = std::sync::OnceLock::new();

#[cfg(target_os = "android")]
pub fn set_android_tun_opener(opener: Arc<dyn Fn(Ipv4Addr, u16) -> Result<i32> + Send + Sync>) {
    let lock = ANDROID_TUN_OPENER.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(opener);
    }
}

pub struct TunDevice {
    pub adapter_name: String,
    pub virtual_ip: Ipv4Addr,
    /// Send raw IPv4 packets into the OS virtual adapter.
    pub tx_to_os: mpsc::UnboundedSender<Vec<u8>>,
    /// Receive raw IPv4 packets sent by the OS into the virtual adapter.
    rx_from_os: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    shutdown_flag: Arc<AtomicBool>,
    #[cfg(windows)]
    session: Option<Arc<wintun::Session>>,
    #[cfg(windows)]
    _adapter: Option<Arc<wintun::Adapter>>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    raw_fd: Option<i32>,
    rx_thread: Option<std::thread::JoinHandle<()>>,
    tx_thread: Option<std::thread::JoinHandle<()>>,
}

impl TunDevice {
    /// Take ownership of the OS-to-VPN packet receiver while keeping `TunDevice` alive for graceful `close()`.
    pub fn take_rx(&mut self) -> Option<mpsc::UnboundedReceiver<Vec<u8>>> {
        self.rx_from_os.take()
    }

    /// Gracefully shut down the virtual adapter and join reader/writer OS threads so
    /// restarting Mesh VPN immediately works cleanly on Windows, Linux, Synology, and Android.
    pub fn close(&mut self) {
        if self.shutdown_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        // Wake blocked writer thread with an empty sentinel packet
        let _ = self.tx_to_os.send(Vec::new());

        #[cfg(windows)]
        {
            if let Some(ref sess) = self.session {
                let _ = sess.shutdown();
            }
        }

        if let Some(h) = self.rx_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.tx_thread.take() {
            let _ = h.join();
        }

        #[cfg(windows)]
        {
            // Drop session before adapter so WintunEndSession runs cleanly
            self.session.take();
            self._adapter.take();
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if let Some(fd) = self.raw_fd.take() {
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        self.close();
    }
}

// ============================================================================
// Windows (Wintun)
// ============================================================================

#[cfg(windows)]
pub fn open_tun_device(adapter_name: &str, virtual_ip: Ipv4Addr, mtu: u16) -> Result<TunDevice> {
    use std::path::PathBuf;
    use std::process::Command;
    use tracing::{info, warn};

    let dll_path: PathBuf = match std::env::current_exe() {
        Ok(exe) => exe
            .parent()
            .map(|p| p.join("wintun.dll"))
            .unwrap_or_else(|| PathBuf::from("wintun.dll")),
        Err(_) => PathBuf::from("wintun.dll"),
    };

    if !dll_path.exists() {
        if let Err(e) = std::fs::write(&dll_path, EMBEDDED_WINTUN_DLL) {
            warn!("Failed to write wintun.dll to {:?}: {}, trying temp dir", dll_path, e);
            let tmp_dll = std::env::temp_dir().join("nat4punch_wintun.dll");
            std::fs::write(&tmp_dll, EMBEDDED_WINTUN_DLL)?;
            return open_wintun_with_dll(&tmp_dll, adapter_name, virtual_ip, mtu);
        }
        info!("Extracted embedded wintun.dll -> {:?}", dll_path);
    }

    let dev = open_wintun_with_dll(&dll_path, adapter_name, virtual_ip, mtu)?;

    let _ = Command::new("netsh")
        .args([
            "interface",
            "ipv4",
            "set",
            "subinterface",
            adapter_name,
            &format!("mtu={}", mtu),
            "store=active",
        ])
        .output();

    Ok(dev)
}

#[cfg(windows)]
fn open_wintun_with_dll(
    dll_path: &std::path::Path,
    adapter_name: &str,
    virtual_ip: Ipv4Addr,
    _mtu: u16,
) -> Result<TunDevice> {
    use std::process::Command;
    use tracing::{debug, info};

    let wintun = unsafe {
        wintun::load_from_path(dll_path)
            .map_err(|e| anyhow!("加载 wintun.dll 失败 ({:?}): {:?}", dll_path, e))?
    };

    let adapter = match wintun::Adapter::open(&wintun, adapter_name) {
        Ok(a) => a,
        Err(_) => wintun::Adapter::create(&wintun, adapter_name, "Wintun", None).map_err(|e| {
            anyhow!(
                "创建虚拟网卡 '{}' 失败: {:?}\n>>> 请右键 nat4punch.exe 选择【以管理员身份运行】！",
                adapter_name,
                e
            )
        })?,
    };

    let ip_str = virtual_ip.to_string();
    let out = Command::new("netsh")
        .args([
            "interface",
            "ip",
            "set",
            "address",
            &format!("name={}", adapter_name),
            "source=static",
            &format!("addr={}", ip_str),
            "mask=255.255.255.0",
        ])
        .output()?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(anyhow!(
            "配置虚拟网卡 IP ({}) 失败 (请确保以管理员身份运行): {} {}",
            ip_str,
            stdout.trim(),
            stderr.trim()
        ));
    }

    info!("虚拟网卡 '{}' 已就绪! 虚拟 IP = {}/24", adapter_name, virtual_ip);

    let session = Arc::new(
        adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| anyhow!("启动 Wintun 会话失败: {:?}", e))?,
    );

    let (tx_from_os, rx_from_os) = mpsc::unbounded_channel::<Vec<u8>>();
    let (tx_to_os, mut rx_to_os) = mpsc::unbounded_channel::<Vec<u8>>();
    let shutdown_flag = Arc::new(AtomicBool::new(false));

    let read_sess = session.clone();
    let rx_stop = shutdown_flag.clone();
    let rx_thread = std::thread::Builder::new()
        .name("wintun-rx".into())
        .spawn(move || {
            while !rx_stop.load(Ordering::Relaxed) {
                match read_sess.receive_blocking() {
                    Ok(packet) => {
                        if rx_stop.load(Ordering::Relaxed) {
                            break;
                        }
                        let bytes = packet.bytes();
                        if bytes.len() >= 20 && (bytes[0] >> 4) == 4 {
                            if tx_from_os.send(bytes.to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        debug!("Wintun receive loop ended: {:?}", e);
                        break;
                    }
                }
            }
        })?;

    let write_sess = session.clone();
    let tx_stop = shutdown_flag.clone();
    let tx_thread = std::thread::Builder::new()
        .name("wintun-tx".into())
        .spawn(move || {
            while let Some(raw) = rx_to_os.blocking_recv() {
                if tx_stop.load(Ordering::Relaxed) || raw.is_empty() {
                    break;
                }
                if raw.len() >= 20 && raw.len() <= 65535 {
                    if let Ok(mut pkt) = write_sess.allocate_send_packet(raw.len() as u16) {
                        pkt.bytes_mut().copy_from_slice(&raw);
                        write_sess.send_packet(pkt);
                    }
                }
            }
        })?;

    Ok(TunDevice {
        adapter_name: adapter_name.to_string(),
        virtual_ip,
        tx_to_os,
        rx_from_os: Some(rx_from_os),
        shutdown_flag,
        session: Some(session),
        _adapter: Some(adapter),
        rx_thread: Some(rx_thread),
        tx_thread: Some(tx_thread),
    })
}

// ============================================================================
// Linux & Synology DSM (/dev/net/tun)
// ============================================================================

#[cfg(target_os = "linux")]
pub fn open_tun_device(adapter_name: &str, virtual_ip: Ipv4Addr, mtu: u16) -> Result<TunDevice> {
    use std::ffi::CString;
    use std::process::Command;
    use tracing::info;

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    // Best-effort ensure kernel tun module is loaded (especially on Synology DSM)
    if !std::path::Path::new("/dev/net/tun").exists() {
        let _ = Command::new("modprobe").arg("tun").status();
        let _ = Command::new("insmod").arg("/lib/modules/tun.ko").status();
    }

    let path = CString::new("/dev/net/tun")?;
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(anyhow!(
            "打开 /dev/net/tun 失败: {} (请确保以 root/sudo 运行且内核已加载 tun 模块)",
            err
        ));
    }

    let mut ifr = IfReq {
        ifr_name: [0u8; libc::IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0u8; 22],
    };
    let name_bytes = adapter_name.as_bytes();
    let copy_len = name_bytes.len().min(libc::IFNAMSIZ - 1);
    ifr.ifr_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

    let ret = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut ifr) };
    if ret < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(anyhow!("ioctl(TUNSETIFF) 创建虚拟网卡 '{}' 失败: {}", adapter_name, err));
    }

    let actual_name_end = ifr
        .ifr_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(libc::IFNAMSIZ);
    let actual_name = String::from_utf8_lossy(&ifr.ifr_name[..actual_name_end]).to_string();

    // Configure IPv4, Netmask (/24), MTU, and UP directly in-process via Linux ioctl!
    // Crucial on Synology DSM 7 where `setcap cap_net_admin+ep` grants CAP_NET_ADMIN to this
    // process itself, but child processes (`ip`/`ifconfig`) do NOT inherit file capabilities.
    let ioctl_ok = configure_linux_tun_ioctl(&actual_name, virtual_ip, mtu).is_ok();
    if !ioctl_ok {
        let cidr = format!("{}/24", virtual_ip);
        let mtu_str = mtu.to_string();
        let ip_ok = Command::new("ip")
            .args(["addr", "replace", &cidr, "dev", &actual_name])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
            && Command::new("ip")
                .args(["link", "set", "dev", &actual_name, "mtu", &mtu_str, "up"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        if !ip_ok {
            let ifc_ok = Command::new("ifconfig")
                .args([
                    &actual_name,
                    &virtual_ip.to_string(),
                    "netmask",
                    "255.255.255.0",
                    "mtu",
                    &mtu_str,
                    "up",
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ifc_ok {
                unsafe { libc::close(fd) };
                return Err(anyhow!(
                    "配置 Linux/群晖 虚拟网卡 '{}' IP ({}/24) 失败，请确认已执行 configure-host 授予 CAP_NET_ADMIN 或以 root 运行",
                    actual_name,
                    virtual_ip
                ));
            }
        }
    }

    info!("Linux/群晖 虚拟网卡 '{}' 已就绪! 虚拟 IP = {}/24 (MTU {})", actual_name, virtual_ip, mtu);
    spawn_posix_tun_threads(fd, actual_name, virtual_ip)
}

#[cfg(target_os = "linux")]
fn configure_linux_tun_ioctl(if_name: &str, ip: Ipv4Addr, mtu: u16) -> Result<()> {
    const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
    const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
    const SIOCSIFADDR: libc::c_ulong = 0x8916;
    const SIOCSIFNETMASK: libc::c_ulong = 0x891c;
    const SIOCSIFMTU: libc::c_ulong = 0x8922;
    const IFF_UP: libc::c_short = 0x1;
    const IFF_RUNNING: libc::c_short = 0x40;

    #[repr(C)]
    struct IfReqAddr {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_addr: libc::sockaddr_in,
        _pad: [u8; 8],
    }

    #[repr(C)]
    struct IfReqMtu {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_mtu: libc::c_int,
        _pad: [u8; 20],
    }

    #[repr(C)]
    struct IfReqFlags {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    let make_name = || {
        let mut buf = [0u8; libc::IFNAMSIZ];
        let b = if_name.as_bytes();
        let n = b.len().min(libc::IFNAMSIZ - 1);
        buf[..n].copy_from_slice(&b[..n]);
        buf
    };

    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(anyhow!("ioctl control socket failed"));
    }

    let make_sin = |addr: Ipv4Addr| -> libc::sockaddr_in {
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(addr.octets()),
        };
        sin
    };

    let mut req_addr = IfReqAddr {
        ifr_name: make_name(),
        ifr_addr: make_sin(ip),
        _pad: [0u8; 8],
    };
    if unsafe { libc::ioctl(sock, SIOCSIFADDR as _, &mut req_addr) } < 0 {
        unsafe { libc::close(sock) };
        return Err(anyhow!("SIOCSIFADDR failed: {}", std::io::Error::last_os_error()));
    }

    let mut req_mask = IfReqAddr {
        ifr_name: make_name(),
        ifr_addr: make_sin(Ipv4Addr::new(255, 255, 255, 0)),
        _pad: [0u8; 8],
    };
    if unsafe { libc::ioctl(sock, SIOCSIFNETMASK as _, &mut req_mask) } < 0 {
        unsafe { libc::close(sock) };
        return Err(anyhow!("SIOCSIFNETMASK failed: {}", std::io::Error::last_os_error()));
    }

    let mut req_mtu = IfReqMtu {
        ifr_name: make_name(),
        ifr_mtu: mtu as libc::c_int,
        _pad: [0u8; 20],
    };
    let _ = unsafe { libc::ioctl(sock, SIOCSIFMTU as _, &mut req_mtu) };

    let mut req_flags = IfReqFlags {
        ifr_name: make_name(),
        ifr_flags: 0,
        _pad: [0u8; 22],
    };
    let _ = unsafe { libc::ioctl(sock, SIOCGIFFLAGS as _, &mut req_flags) };
    req_flags.ifr_flags |= IFF_UP | IFF_RUNNING;
    if unsafe { libc::ioctl(sock, SIOCSIFFLAGS as _, &mut req_flags) } < 0 {
        unsafe { libc::close(sock) };
        return Err(anyhow!("SIOCSIFFLAGS failed: {}", std::io::Error::last_os_error()));
    }

    unsafe { libc::close(sock) };
    Ok(())
}

// ============================================================================
// Android (VpnService tun_fd)
// ============================================================================

#[cfg(target_os = "android")]
pub fn open_tun_device(adapter_name: &str, virtual_ip: Ipv4Addr, mtu: u16) -> Result<TunDevice> {
    use tracing::info;

    let opener = ANDROID_TUN_OPENER
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| g.clone())
        .ok_or_else(|| anyhow!("Android VpnService 尚未授权，请先点击顶部【启动 Android VPN 服务】按钮！"))?;

    let foreign_fd = opener(virtual_ip, mtu)?;
    if foreign_fd < 0 {
        return Err(anyhow!("Android VpnService.Builder.establish() 返回无效 fd"));
    }

    // Duplicate fd so Rust owns its lifecycle cleanly independent of Java ParcelFileDescriptor
    let dup_fd = unsafe { libc::dup(foreign_fd) };
    if dup_fd < 0 {
        return Err(anyhow!("libc::dup(tun_fd) 失败: {}", std::io::Error::last_os_error()));
    }

    info!("Android VpnService TUN 已就绪! 虚拟 IP = {}/24 (fd={})", virtual_ip, dup_fd);
    spawn_posix_tun_threads(dup_fd, adapter_name.to_string(), virtual_ip)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn spawn_posix_tun_threads(fd: i32, adapter_name: String, virtual_ip: Ipv4Addr) -> Result<TunDevice> {
    let (tx_from_os, rx_from_os) = mpsc::unbounded_channel::<Vec<u8>>();
    let (tx_to_os, mut rx_to_os) = mpsc::unbounded_channel::<Vec<u8>>();
    let shutdown_flag = Arc::new(AtomicBool::new(false));

    let rx_stop = shutdown_flag.clone();
    let rx_thread = std::thread::Builder::new()
        .name("tun-rx".into())
        .spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !rx_stop.load(Ordering::Relaxed) {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let pr = unsafe { libc::poll(&mut pfd, 1, 100) };
                if pr <= 0 {
                    continue;
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    break;
                }
                if (pfd.revents & libc::POLLIN) != 0 {
                    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                    if n <= 0 {
                        if rx_stop.load(Ordering::Relaxed) {
                            break;
                        }
                        continue;
                    }
                    let n = n as usize;
                    if n >= 20 && (buf[0] >> 4) == 4 {
                        if tx_from_os.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        })?;

    let tx_stop = shutdown_flag.clone();
    let tx_thread = std::thread::Builder::new()
        .name("tun-tx".into())
        .spawn(move || {
            while let Some(raw) = rx_to_os.blocking_recv() {
                if tx_stop.load(Ordering::Relaxed) || raw.is_empty() {
                    break;
                }
                if raw.len() >= 20 && raw.len() <= 65535 {
                    unsafe {
                        libc::write(fd, raw.as_ptr() as *const libc::c_void, raw.len());
                    }
                }
            }
        })?;

    Ok(TunDevice {
        adapter_name,
        virtual_ip,
        tx_to_os,
        rx_from_os: Some(rx_from_os),
        shutdown_flag,
        raw_fd: Some(fd),
        rx_thread: Some(rx_thread),
        tx_thread: Some(tx_thread),
    })
}

#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
pub fn open_tun_device(_adapter_name: &str, _virtual_ip: Ipv4Addr, _mtu: u16) -> Result<TunDevice> {
    Err(anyhow!("Virtual TUN adapter is not yet supported on this OS"))
}
