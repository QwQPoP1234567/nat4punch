//! Unified Direct P2P Transport abstraction supporting:
//! - Standard UDP (`UdpSocket`) — all platforms
//! - Framed TCP P2P (`TcpStream` via RFC 5382 Simultaneous Open) — all platforms (bypasses UDP NAT4 & QoS throttling)
//! - Raw Fake-TCP (`SOCK_RAW + IPPROTO_TCP`) — Linux / Synology DSM with CAP_NET_RAW / root
//! - Raw IPsec ESP (`SOCK_RAW + IPPROTO_ESP (50)`) — Linux / Synology DSM with CAP_NET_RAW / root
//! - Raw GRE (`SOCK_RAW + IPPROTO_GRE (47)`) — Linux / Synology DSM with CAP_NET_RAW / root

use std::io;
#[cfg(all(target_os = "linux", not(target_os = "android")))]
use std::net::{IpAddr, Ipv4Addr};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex};

/// Identify the current runtime OS platform for signaling capability negotiation.
pub fn current_platform() -> &'static str {
    #[cfg(target_os = "android")]
    {
        "android"
    }
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        "linux"
    }
    #[cfg(target_os = "windows")]
    {
        "windows"
    }
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(not(any(
        target_os = "android",
        target_os = "linux",
        target_os = "windows",
        target_os = "macos"
    )))]
    {
        "other"
    }
}

/// Probe whether this host can open Linux Raw Sockets for Fake-TCP, ESP(50), GRE(47), ICMP(1), and UDP-Lite(136).
/// Returns `(supports_fake_tcp, supports_esp, supports_gre, supports_icmp, supports_udplite)`.
/// Always returns all `false` on Android (non-root VpnService) and Windows (kernel blocks raw sockets).
pub fn probe_raw_capabilities() -> (bool, bool, bool, bool, bool) {
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let can_open = |proto: libc::c_int| -> bool {
            unsafe {
                let fd = libc::socket(libc::AF_INET, libc::SOCK_RAW, proto);
                if fd >= 0 {
                    libc::close(fd);
                    true
                } else {
                    false
                }
            }
        };
        (
            can_open(libc::IPPROTO_TCP),
            can_open(50),  // IPPROTO_ESP
            can_open(47),  // IPPROTO_GRE
            can_open(1),   // IPPROTO_ICMP
            can_open(136), // IPPROTO_UDPLITE
        )
    }
    #[cfg(not(all(target_os = "linux", not(target_os = "android"))))]
    {
        (false, false, false, false, false)
    }
}

/// N4X Polymorphic Header Morphing wrapper over UDP to bypass ISP DPI QoS throttling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MimicMode {
    /// RFC 9000 QUIC 1-RTT Short Header (9 bytes: 0x43 + 8-byte DCID).
    QuicShort,
    /// RFC 1035 DNS Query Header (12 bytes: tx_id + standard query flags).
    DnsQuery,
}

impl MimicMode {
    pub fn wrap(&self, session_id: u64, payload: &[u8]) -> Vec<u8> {
        match self {
            MimicMode::QuicShort => {
                let mut out = Vec::with_capacity(9 + payload.len());
                out.push(0x43); // Fixed bit=1, Spin=0, KeyPhase=0, PacketNumberLen=4
                out.extend_from_slice(&session_id.to_be_bytes());
                out.extend_from_slice(payload);
                out
            }
            MimicMode::DnsQuery => {
                let tx_id = ((session_id ^ (session_id >> 16)) as u16).to_be_bytes();
                let mut out = Vec::with_capacity(12 + payload.len());
                out.extend_from_slice(&tx_id);
                // Standard DNS query header: RD=1, QDCOUNT=1
                out.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
                out.extend_from_slice(payload);
                out
            }
        }
    }

    pub fn unwrap<'a>(&self, session_id: u64, pkt: &'a [u8]) -> Option<&'a [u8]> {
        match self {
            MimicMode::QuicShort => {
                if pkt.len() > 9 && pkt[0] == 0x43 && pkt[1..9] == session_id.to_be_bytes() {
                    Some(&pkt[9..])
                } else {
                    None
                }
            }
            MimicMode::DnsQuery => {
                let tx_id = ((session_id ^ (session_id >> 16)) as u16).to_be_bytes();
                if pkt.len() > 12 && pkt[0..2] == tx_id && pkt[2] == 0x01 && pkt[5] == 0x01 {
                    Some(&pkt[12..])
                } else {
                    None
                }
            }
        }
    }
}

/// Unified cloneable P2P transport handle exposing `send_to` / `recv_from` semantics
/// compatible with `Arc<UdpSocket>` so Mesh VPN, Tunnel, SpeedTest, and NAT roaming work seamlessly.
#[derive(Clone)]
pub enum DirectTransport {
    Udp(Arc<UdpSocket>),
    MimicUdp {
        socket: Arc<UdpSocket>,
        mode: MimicMode,
        session_id: u64,
    },
    Tcp(Arc<TcpFramedLink>),
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    Raw(Arc<linux_raw::RawTunnelLink>),
}

impl DirectTransport {
    pub fn from_udp(socket: Arc<UdpSocket>) -> Self {
        Self::Udp(socket)
    }

    pub fn from_mimic_udp(socket: Arc<UdpSocket>, mode: MimicMode, session_id: u64) -> Self {
        Self::MimicUdp {
            socket,
            mode,
            session_id,
        }
    }

    pub fn from_tcp(stream: TcpStream, peer_addr: SocketAddr) -> Self {
        Self::Tcp(Arc::new(TcpFramedLink::new(stream, peer_addr)))
    }

    pub fn is_udp(&self) -> bool {
        matches!(self, Self::Udp(_) | Self::MimicUdp { .. })
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Udp(_) => "UDP",
            Self::MimicUdp {
                mode: MimicMode::QuicShort,
                ..
            } => "N4X-QUIC",
            Self::MimicUdp {
                mode: MimicMode::DnsQuery,
                ..
            } => "N4X-DNS",
            Self::Tcp(_) => "TCP",
            #[cfg(all(target_os = "linux", not(target_os = "android")))]
            Self::Raw(r) => r.kind_label(),
        }
    }

    /// Send a single datagram / framed E2EE packet to `target`.
    pub async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Udp(sock) => sock.send_to(buf, target).await,
            Self::MimicUdp {
                socket,
                mode,
                session_id,
            } => {
                let wrapped = mode.wrap(*session_id, buf);
                socket.send_to(&wrapped, target).await?;
                Ok(buf.len())
            }
            Self::Tcp(link) => link.send(buf).await,
            #[cfg(all(target_os = "linux", not(target_os = "android")))]
            Self::Raw(link) => link.send(buf).await,
        }
    }

    /// Receive a single datagram / framed E2EE packet into `buf`.
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Udp(sock) => sock.recv_from(buf).await,
            Self::MimicUdp {
                socket,
                mode,
                session_id,
            } => {
                let mut tmp = vec![0u8; buf.len() + 32];
                loop {
                    let (n, from) = socket.recv_from(&mut tmp).await?;
                    if let Some(inner) = mode.unwrap(*session_id, &tmp[..n]) {
                        let copy_n = inner.len().min(buf.len());
                        buf[..copy_n].copy_from_slice(&inner[..copy_n]);
                        return Ok((copy_n, from));
                    }
                }
            }
            Self::Tcp(link) => link.recv(buf).await,
            #[cfg(all(target_os = "linux", not(target_os = "android")))]
            Self::Raw(link) => link.recv(buf).await,
        }
    }
}

/// Length-prefixed (`[u16_be len][payload]`) asynchronous framed wrapper over a connected `TcpStream`.
pub struct TcpFramedLink {
    peer_addr: SocketAddr,
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl TcpFramedLink {
    pub fn new(stream: TcpStream, peer_addr: SocketAddr) -> Self {
        let _ = stream.set_nodelay(true);
        let (mut rd, mut wr) = stream.into_split();
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(512);
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(512);

        // Background writer task
        tokio::spawn(async move {
            while let Some(pkt) = out_rx.recv().await {
                if pkt.len() > u16::MAX as usize {
                    continue;
                }
                let len_hdr = (pkt.len() as u16).to_be_bytes();
                if wr.write_all(&len_hdr).await.is_err() || wr.write_all(&pkt).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });

        // Background reader task
        tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            loop {
                if rd.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let frame_len = u16::from_be_bytes(len_buf) as usize;
                if frame_len == 0 {
                    continue;
                }
                let mut frame = vec![0u8; frame_len];
                if rd.read_exact(&mut frame).await.is_err() {
                    break;
                }
                if in_tx.send(frame).await.is_err() {
                    break;
                }
            }
        });

        Self {
            peer_addr,
            tx: out_tx,
            rx: Mutex::new(in_rx),
        }
    }

    pub async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP frame too large",
            ));
        }
        match self.tx.try_send(buf.to_vec()) {
            Ok(()) => Ok(buf.len()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Drop-tail like UDP when congested to prevent head-of-line queue bloat
                Ok(buf.len())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TCP P2P link closed",
            )),
        }
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        match rx.recv().await {
            Some(frame) => {
                let n = frame.len().min(buf.len());
                buf[..n].copy_from_slice(&frame[..n]);
                Ok((n, self.peer_addr))
            }
            None => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "TCP P2P link closed by peer",
            )),
        }
    }
}

/// Derive a deterministic non-zero 32-bit SPI / GRE Key from `session_id`.
pub fn derive_tunnel_spi(session_id: u64) -> u32 {
    let mixed = ((session_id >> 32) as u32) ^ (session_id as u32) ^ 0x4E34_5031;
    if mixed == 0 {
        0x4E34_5031
    } else {
        mixed
    }
}

/// Derive deterministic Fake-TCP local/remote ephemeral ports from `session_id`.
pub fn derive_fake_tcp_port(session_id: u64, salt: u64) -> u16 {
    let h = session_id
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(salt);
    20000 + ((h % 35000) as u16)
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub mod linux_raw {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::io::unix::AsyncFd;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RawMode {
        FakeTcp {
            local_ip: Ipv4Addr,
            local_port: u16,
            remote_port: u16,
        },
        Esp {
            spi: u32,
        },
        Gre {
            key: u32,
        },
        IcmpEcho {
            id: u16,
        },
        UdpLite {
            local_ip: Ipv4Addr,
            local_port: u16,
            remote_port: u16,
        },
    }

    struct RawFdGuard(libc::c_int);

    impl std::os::unix::io::AsRawFd for RawFdGuard {
        fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
            self.0
        }
    }

    impl Drop for RawFdGuard {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }

    /// Optional iptables RST-drop guard for Fake-TCP so Linux kernel does not send TCP RST.
    struct IptablesRstGuard {
        local_port: u16,
        remote_ip: Ipv4Addr,
        installed: bool,
    }

    impl IptablesRstGuard {
        fn install(local_port: u16, remote_ip: Ipv4Addr) -> Self {
            let status = std::process::Command::new("iptables")
                .args([
                    "-I",
                    "OUTPUT",
                    "-p",
                    "tcp",
                    "--tcp-flags",
                    "RST",
                    "RST",
                    "--sport",
                    &local_port.to_string(),
                    "-d",
                    &remote_ip.to_string(),
                    "-j",
                    "DROP",
                ])
                .status();
            let installed = matches!(status, Ok(s) if s.success());
            Self {
                local_port,
                remote_ip,
                installed,
            }
        }
    }

    impl Drop for IptablesRstGuard {
        fn drop(&mut self) {
            if self.installed {
                let _ = std::process::Command::new("iptables")
                    .args([
                        "-D",
                        "OUTPUT",
                        "-p",
                        "tcp",
                        "--tcp-flags",
                        "RST",
                        "RST",
                        "--sport",
                        &self.local_port.to_string(),
                        "-d",
                        &self.remote_ip.to_string(),
                        "-j",
                        "DROP",
                    ])
                    .status();
            }
        }
    }

    pub struct RawTunnelLink {
        fd: AsyncFd<RawFdGuard>,
        mode: RawMode,
        remote_ip: Ipv4Addr,
        remote_addr: SocketAddr,
        seq: AtomicU32,
        ack: AtomicU32,
        _rst_guard: Option<IptablesRstGuard>,
    }

    impl RawTunnelLink {
        pub fn new(mode: RawMode, remote_ip: Ipv4Addr) -> io::Result<Self> {
            let proto = match mode {
                RawMode::FakeTcp { .. } => libc::IPPROTO_TCP,
                RawMode::Esp { .. } => 50,
                RawMode::Gre { .. } => 47,
                RawMode::IcmpEcho { .. } => 1,
                RawMode::UdpLite { .. } => 136,
            };
            let raw_fd = unsafe {
                libc::socket(
                    libc::AF_INET,
                    libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    proto,
                )
            };
            if raw_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let rst_guard = match mode {
                RawMode::FakeTcp { local_port, .. } => {
                    Some(IptablesRstGuard::install(local_port, remote_ip))
                }
                _ => None,
            };
            let remote_port = match mode {
                RawMode::FakeTcp { remote_port, .. } => remote_port,
                RawMode::Esp { .. } => 50,
                RawMode::Gre { .. } => 47,
                RawMode::IcmpEcho { id } => id,
                RawMode::UdpLite { remote_port, .. } => remote_port,
            };
            let async_fd = AsyncFd::new(RawFdGuard(raw_fd))?;
            Ok(Self {
                fd: async_fd,
                mode,
                remote_ip,
                remote_addr: SocketAddr::new(IpAddr::V4(remote_ip), remote_port),
                seq: AtomicU32::new(1000),
                ack: AtomicU32::new(1),
                _rst_guard: rst_guard,
            })
        }

        pub fn remote_addr(&self) -> SocketAddr {
            self.remote_addr
        }

        pub fn kind_label(&self) -> &'static str {
            match self.mode {
                RawMode::FakeTcp { .. } => "Fake-TCP",
                RawMode::Esp { .. } => "ESP-50",
                RawMode::Gre { .. } => "GRE-47",
                RawMode::IcmpEcho { .. } => "ICMP-1",
                RawMode::UdpLite { .. } => "UDPLite-136",
            }
        }

        /// Send Fake-TCP control packet (SYN / SYN-ACK / ACK) during pseudo-handshake.
        pub async fn send_fake_tcp_flags(&self, flags: u8, payload: &[u8]) -> io::Result<usize> {
            let RawMode::FakeTcp {
                local_ip,
                local_port,
                remote_port,
            } = self.mode
            else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "not FakeTcp"));
            };
            let seq = self.seq.fetch_add(payload.len().max(1) as u32, Ordering::Relaxed);
            let ack = self.ack.load(Ordering::Relaxed);
            let seg = build_tcp_segment(
                local_ip,
                self.remote_ip,
                local_port,
                remote_port,
                seq,
                ack,
                flags,
                payload,
            );
            self.send_raw_ip_payload(&seg).await?;
            Ok(payload.len())
        }

        pub async fn send(&self, payload: &[u8]) -> io::Result<usize> {
            match self.mode {
                RawMode::FakeTcp { .. } => {
                    // PSH | ACK (0x18) carrying encrypted N4E1 payload
                    self.send_fake_tcp_flags(0x18, payload).await
                }
                RawMode::Esp { spi } => {
                    let seq = self.seq.fetch_add(1, Ordering::Relaxed);
                    let mut pkt = Vec::with_capacity(8 + payload.len());
                    pkt.extend_from_slice(&spi.to_be_bytes());
                    pkt.extend_from_slice(&seq.to_be_bytes());
                    pkt.extend_from_slice(payload);
                    self.send_raw_ip_payload(&pkt).await?;
                    Ok(payload.len())
                }
                RawMode::Gre { key } => {
                    // RFC 2890 GRE header with Key bit (K=1 -> 0x2000) + Protocol 0x88b5
                    let mut pkt = Vec::with_capacity(8 + payload.len());
                    pkt.extend_from_slice(&[0x20, 0x00, 0x88, 0xb5]);
                    pkt.extend_from_slice(&key.to_be_bytes());
                    pkt.extend_from_slice(payload);
                    self.send_raw_ip_payload(&pkt).await?;
                    Ok(payload.len())
                }
                RawMode::IcmpEcho { id } => {
                    // RFC 792 ICMP Echo Request (Type=8, Code=0) carrying N4E1 payload
                    let seq = (self.seq.fetch_add(1, Ordering::Relaxed) & 0xffff) as u16;
                    let mut pkt = Vec::with_capacity(8 + payload.len());
                    pkt.extend_from_slice(&[8u8, 0u8, 0u8, 0u8]);
                    pkt.extend_from_slice(&id.to_be_bytes());
                    pkt.extend_from_slice(&seq.to_be_bytes());
                    pkt.extend_from_slice(payload);
                    let csum = internet_checksum(&pkt);
                    pkt[2] = (csum >> 8) as u8;
                    pkt[3] = (csum & 0xff) as u8;
                    self.send_raw_ip_payload(&pkt).await?;
                    Ok(payload.len())
                }
                RawMode::UdpLite {
                    local_ip,
                    local_port,
                    remote_port,
                } => {
                    // RFC 3828 UDP-Lite (Protocol 136): 8-byte header, coverage = 8 (header only)
                    let mut pkt = Vec::with_capacity(8 + payload.len());
                    pkt.extend_from_slice(&local_port.to_be_bytes());
                    pkt.extend_from_slice(&remote_port.to_be_bytes());
                    pkt.extend_from_slice(&8u16.to_be_bytes()); // Checksum Coverage = 8 bytes
                    pkt.extend_from_slice(&[0u8, 0u8]);
                    pkt.extend_from_slice(payload);
                    let csum = udplite_checksum(local_ip, self.remote_ip, pkt.len() as u16, &pkt[..8]);
                    pkt[6] = (csum >> 8) as u8;
                    pkt[7] = (csum & 0xff) as u8;
                    self.send_raw_ip_payload(&pkt).await?;
                    Ok(payload.len())
                }
            }
        }

        async fn send_raw_ip_payload(&self, pkt: &[u8]) -> io::Result<usize> {
            let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_port = 0;
            addr.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(self.remote_ip.octets()),
            };

            loop {
                let mut guard = self.fd.writable().await?;
                match guard.try_io(|inner| {
                    let ret = unsafe {
                        libc::sendto(
                            inner.get_ref().0,
                            pkt.as_ptr() as *const libc::c_void,
                            pkt.len(),
                            0,
                            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                        )
                    };
                    if ret < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(ret as usize)
                    }
                }) {
                    Ok(res) => return res,
                    Err(_would_block) => continue,
                }
            }
        }

        pub async fn recv(&self, out_buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let mut raw_buf = vec![0u8; 65536];
            loop {
                let n = loop {
                    let mut guard = self.fd.readable().await?;
                    match guard.try_io(|inner| {
                        let ret = unsafe {
                            libc::recv(
                                inner.get_ref().0,
                                raw_buf.as_mut_ptr() as *mut libc::c_void,
                                raw_buf.len(),
                                0,
                            )
                        };
                        if ret < 0 {
                            Err(io::Error::last_os_error())
                        } else {
                            Ok(ret as usize)
                        }
                    }) {
                        Ok(res) => break res?,
                        Err(_would_block) => continue,
                    }
                };

                // Strip IPv4 header
                if n < 20 || (raw_buf[0] >> 4) != 4 {
                    continue;
                }
                let ihl = ((raw_buf[0] & 0x0f) as usize) * 4;
                if n <= ihl {
                    continue;
                }
                let src_ip = Ipv4Addr::new(raw_buf[12], raw_buf[13], raw_buf[14], raw_buf[15]);
                if src_ip != self.remote_ip {
                    continue;
                }
                let body = &raw_buf[ihl..n];

                match self.mode {
                    RawMode::FakeTcp {
                        local_port,
                        remote_port,
                        ..
                    } => {
                        if body.len() < 20 {
                            continue;
                        }
                        let sport = u16::from_be_bytes([body[0], body[1]]);
                        let dport = u16::from_be_bytes([body[2], body[3]]);
                        if dport != local_port || sport != remote_port {
                            continue;
                        }
                        let rseq = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
                        let data_off = ((body[12] >> 4) as usize) * 4;
                        if body.len() <= data_off {
                            // Pure SYN / SYN-ACK / ACK without payload: advance ack and keep waiting
                            self.ack.store(rseq.wrapping_add(1), Ordering::Relaxed);
                            continue;
                        }
                        let payload = &body[data_off..];
                        self.ack
                            .store(rseq.wrapping_add(payload.len() as u32), Ordering::Relaxed);
                        let copy_n = payload.len().min(out_buf.len());
                        out_buf[..copy_n].copy_from_slice(&payload[..copy_n]);
                        return Ok((copy_n, self.remote_addr));
                    }
                    RawMode::Esp { spi } => {
                        if body.len() <= 8 {
                            continue;
                        }
                        let pkt_spi = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                        if pkt_spi != spi {
                            continue;
                        }
                        let payload = &body[8..];
                        let copy_n = payload.len().min(out_buf.len());
                        out_buf[..copy_n].copy_from_slice(&payload[..copy_n]);
                        return Ok((copy_n, self.remote_addr));
                    }
                    RawMode::Gre { key } => {
                        if body.len() <= 8 {
                            continue;
                        }
                        if body[0] != 0x20 || body[1] != 0x00 || body[2] != 0x88 || body[3] != 0xb5 {
                            continue;
                        }
                        let pkt_key = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
                        if pkt_key != key {
                            continue;
                        }
                        let payload = &body[8..];
                        let copy_n = payload.len().min(out_buf.len());
                        out_buf[..copy_n].copy_from_slice(&payload[..copy_n]);
                        return Ok((copy_n, self.remote_addr));
                    }
                    RawMode::IcmpEcho { id } => {
                        if body.len() <= 8 || (body[0] != 8 && body[0] != 0) {
                            continue;
                        }
                        let pkt_id = u16::from_be_bytes([body[4], body[5]]);
                        if pkt_id != id {
                            continue;
                        }
                        let payload = &body[8..];
                        let copy_n = payload.len().min(out_buf.len());
                        out_buf[..copy_n].copy_from_slice(&payload[..copy_n]);
                        return Ok((copy_n, self.remote_addr));
                    }
                    RawMode::UdpLite {
                        local_port,
                        remote_port,
                        ..
                    } => {
                        if body.len() <= 8 {
                            continue;
                        }
                        let sport = u16::from_be_bytes([body[0], body[1]]);
                        let dport = u16::from_be_bytes([body[2], body[3]]);
                        if dport != local_port || sport != remote_port {
                            continue;
                        }
                        let payload = &body[8..];
                        let copy_n = payload.len().min(out_buf.len());
                        out_buf[..copy_n].copy_from_slice(&payload[..copy_n]);
                        return Ok((copy_n, self.remote_addr));
                    }
                }
            }
        }
    }

    fn internet_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn udplite_checksum(src: Ipv4Addr, dst: Ipv4Addr, total_len: u16, covered_hdr: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let add_words = |sum: &mut u32, bytes: &[u8]| {
            let mut i = 0;
            while i + 1 < bytes.len() {
                *sum += u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u32;
                i += 2;
            }
            if i < bytes.len() {
                *sum += (bytes[i] as u32) << 8;
            }
        };
        add_words(&mut sum, &src.octets());
        add_words(&mut sum, &dst.octets());
        sum += 136u32; // IPPROTO_UDPLITE
        sum += total_len as u32;
        add_words(&mut sum, covered_hdr);
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let res = !(sum as u16);
        if res == 0 { 0xffff } else { res }
    }

    fn build_tcp_segment(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut seg = Vec::with_capacity(20 + payload.len());
        seg.extend_from_slice(&src_port.to_be_bytes());
        seg.extend_from_slice(&dst_port.to_be_bytes());
        seg.extend_from_slice(&seq.to_be_bytes());
        seg.extend_from_slice(&ack.to_be_bytes());
        seg.push(0x50); // Data offset = 5 (20 bytes)
        seg.push(flags);
        seg.extend_from_slice(&65535u16.to_be_bytes()); // Window
        seg.extend_from_slice(&[0u8, 0u8]); // Checksum placeholder
        seg.extend_from_slice(&[0u8, 0u8]); // Urgent pointer
        seg.extend_from_slice(payload);

        let csum = tcp_checksum(src_ip, dst_ip, &seg);
        seg[16] = (csum >> 8) as u8;
        seg[17] = (csum & 0xff) as u8;
        seg
    }

    fn tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp_seg: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let add_words = |sum: &mut u32, bytes: &[u8]| {
            let mut i = 0;
            while i + 1 < bytes.len() {
                *sum += u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u32;
                i += 2;
            }
            if i < bytes.len() {
                *sum += (bytes[i] as u32) << 8;
            }
        };

        add_words(&mut sum, &src.octets());
        add_words(&mut sum, &dst.octets());
        sum += libc::IPPROTO_TCP as u32;
        sum += tcp_seg.len() as u32;
        add_words(&mut sum, tcp_seg);

        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
}
