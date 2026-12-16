use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand, ValueEnum};
use nat4punch::crypto::E2eeCipher;
use nat4punch::local_server::{run_ws_signal_server, spawn_stun_responder};
use nat4punch::mesh::{run_mesh_vpn, MeshOptions};
use nat4punch::protocol::{NatProfile, NatType, SignalMsg};
use nat4punch::punch::{bind_reusable_udp, punch_hole, PunchConfig};
use nat4punch::state::AppState;
use nat4punch::stun::{build_nat_profile, stun_query, DEFAULT_STUN_SERVERS};
use nat4punch::tunnel::{connect_signal_ws, run_tunnel, TunnelMode, TunnelTransport};
use nat4punch::web_ui::spawn_web_server;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{lookup_host, UdpSocket};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tracing::{info, warn};

const DEFAULT_SIGNAL_URL: &str = "wss://p2p2-q.8615768.xyz/ws";
const DEFAULT_WEB_BIND: &str = "127.0.0.1:17080";

#[derive(Parser)]
#[command(
    name = "nat4punch",
    version,
    about = "E2EE Multi-Peer Mesh VPN & Aggressive NAT4 Hole-Punching Tool with Local Web Dashboard"
)]
struct Cli {
    /// Local Web Dashboard bind address (default: 127.0.0.1:17080).
    #[arg(long, global = true, default_value = DEFAULT_WEB_BIND)]
    web_bind: SocketAddr,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Launch only the local Web Dashboard (configure & control Mesh VPN / port forwards in browser).
    Web,

    /// Launch interactive CLI wizard menu in console.
    Menu,

    /// Probe local NAT type (Cone / SymmetricEasyInc / SymmetricEasyDec / SymmetricPortBlock / SymmetricRandom), IPv6, and UPnP.
    Probe {
        #[arg(long, value_delimiter = ',')]
        stun: Vec<String>,
        #[arg(long)]
        disable_upnp: bool,
    },

    /// Join a multi-peer E2EE Mesh VPN room with virtual adapter (alias: `up`, relay OFF by default).
    #[command(alias = "up")]
    Vpn {
        #[arg(long, default_value = DEFAULT_SIGNAL_URL)]
        signal: String,
        #[arg(long)]
        room: String,
        /// Shared room password (required to match peers & derive E2EE key).
        #[arg(long, default_value = "")]
        password: String,
        #[arg(long)]
        ip: Option<String>,
        #[arg(long, default_value = "nat4punch")]
        adapter: String,
        #[arg(long, value_delimiter = ',')]
        stun: Vec<String>,
        #[arg(long)]
        disable_ipv6: bool,
        #[arg(long)]
        disable_upnp: bool,
        #[arg(long)]
        disable_sym_punch: bool,
        /// Explicitly enable Cloudflare Worker E2EE relay fallback (default: false / disabled).
        #[arg(long, default_value_t = false)]
        enable_relay: bool,
        /// Disallow other peers from forwarding P2P multi-hop traffic through this node.
        #[arg(long, default_value_t = false)]
        no_p2p_forward: bool,
        #[arg(long, default_value_t = 512)]
        birthday_sockets: usize,
        #[arg(long, default_value_t = 3)]
        birthday_waves: usize,
        #[arg(long, default_value_t = 16)]
        fanout: usize,
        #[arg(long, default_value_t = 64)]
        predict_window: u16,
        #[arg(long, default_value_t = 12)]
        predict_sockets: usize,
        #[arg(long, default_value_t = 0)]
        low_ttl: u32,
    },

    /// Join a 2-peer E2EE room, punch NAT4 hole, and start tunnel/port-forward (relay OFF by default).
    Peer {
        #[arg(long, default_value = DEFAULT_SIGNAL_URL)]
        signal: String,
        #[arg(long)]
        room: String,
        /// Shared room password (required to match peers & derive E2EE key).
        #[arg(long, default_value = "")]
        password: String,
        #[arg(long, value_enum, default_value_t = CliMode::Bench)]
        mode: CliMode,
        #[arg(long)]
        listen: Option<SocketAddr>,
        #[arg(long)]
        target: Option<SocketAddr>,
        #[arg(long, value_delimiter = ',')]
        stun: Vec<String>,
        #[arg(long)]
        disable_ipv6: bool,
        #[arg(long)]
        disable_upnp: bool,
        #[arg(long)]
        disable_sym_punch: bool,
        /// Explicitly enable Cloudflare Worker E2EE relay fallback (default: false / disabled).
        #[arg(long, default_value_t = false)]
        enable_relay: bool,
        #[arg(long, default_value_t = 512)]
        birthday_sockets: usize,
        #[arg(long, default_value_t = 3)]
        birthday_waves: usize,
        #[arg(long, default_value_t = 16)]
        fanout: usize,
        #[arg(long, default_value_t = 64)]
        predict_window: u16,
        #[arg(long, default_value_t = 12)]
        predict_sockets: usize,
        #[arg(long, default_value_t = 0)]
        low_ttl: u32,
    },

    /// Optional local WebSocket signaling + relay server & multi-port STUN responder.
    LocalServer {
        #[arg(long, default_value = "0.0.0.0:7000")]
        bind: SocketAddr,
        #[arg(long, value_delimiter = ',', default_values_t = vec![7001, 7002, 7003, 7004])]
        stun_ports: Vec<u16>,
    },
}

#[derive(ValueEnum, Clone, Debug)]
enum CliMode {
    Bench,
    UdpForward,
    UdpExpose,
    TcpForward,
    TcpExpose,
}

struct PeerOptions {
    signal: String,
    room: String,
    password: String,
    mode: TunnelMode,
    stun: Vec<String>,
    disable_ipv6: bool,
    disable_upnp: bool,
    disable_sym_punch: bool,
    enable_relay: bool,
    birthday_sockets: usize,
    birthday_waves: usize,
    fanout: usize,
    predict_window: u16,
    predict_sockets: usize,
    low_ttl: u32,
}

const LOG_FILE_NAME: &str = "nat4punch.log";
const LOG_MAX_BYTES: u64 = 5 * 1024 * 1024; // 5 MiB cap
const LOG_KEEP_BYTES: usize = 2 * 1024 * 1024; // Keep latest 2 MiB on wrap

/// Single-file size-capped circular log writer (auto-trims oldest lines when exceeding 5 MiB).
struct RotatingLogFile {
    file: File,
    written: u64,
}

impl RotatingLogFile {
    fn open(path: &std::path::Path) -> io::Result<Self> {
        use std::io::Seek;
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(path)?;
        let len = file.seek(io::SeekFrom::End(0))?;
        let mut this = Self { file, written: len };
        if this.written >= LOG_MAX_BYTES {
            let _ = this.trim_keep_tail();
        }
        let banner = format!(
            "\n=== nat4punch started at {} ===\n",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
        );
        this.write_bytes(banner.as_bytes());
        Ok(this)
    }

    fn write_bytes(&mut self, buf: &[u8]) {
        let _ = self.file.write_all(buf);
        let _ = self.file.flush();
        self.written = self.written.saturating_add(buf.len() as u64);
        if self.written >= LOG_MAX_BYTES {
            let _ = self.trim_keep_tail();
        }
    }

    fn flush(&mut self) {
        let _ = self.file.flush();
    }

    fn trim_keep_tail(&mut self) -> io::Result<()> {
        use std::io::{Read, Seek};
        let total = self.file.seek(io::SeekFrom::End(0))?;
        let keep = (LOG_KEEP_BYTES as u64).min(total);
        let start = total.saturating_sub(keep);
        self.file.seek(io::SeekFrom::Start(start))?;
        let mut tail = Vec::with_capacity(keep as usize);
        self.file.read_to_end(&mut tail)?;
        // Align to next newline boundary so we never leave a broken half-line at the top
        let slice = match tail.iter().position(|&b| b == b'\n') {
            Some(pos) if pos + 1 < tail.len() => &tail[pos + 1..],
            _ => &tail[..],
        };
        self.file.seek(io::SeekFrom::Start(0))?;
        self.file.set_len(0)?;
        self.file.write_all(slice)?;
        self.file.flush()?;
        self.written = slice.len() as u64;
        Ok(())
    }
}

/// Tee writer: mirrors all logs simultaneously to stdout, single circular `nat4punch.log`, and Web UI buffer.
#[derive(Clone)]
struct TeeMakeWriter {
    file: Option<Arc<Mutex<RotatingLogFile>>>,
    app_state: Arc<AppState>,
}

struct TeeWriter {
    file: Option<Arc<Mutex<RotatingLogFile>>>,
    app_state: Arc<AppState>,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TeeMakeWriter {
    type Writer = TeeWriter;
    fn make_writer(&'a self) -> Self::Writer {
        TeeWriter {
            file: self.file.clone(),
            app_state: self.app_state.clone(),
        }
    }
}

impl Write for TeeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = io::stdout().write_all(buf);
        let _ = io::stdout().flush();
        if let Some(ref shared) = self.file {
            if let Ok(mut f) = shared.lock() {
                f.write_bytes(buf);
            }
        }
        let text = String::from_utf8_lossy(buf);
        for line in text.lines() {
            self.app_state.push_log_line(line);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = io::stdout().flush();
        if let Some(ref shared) = self.file {
            if let Ok(mut f) = shared.lock() {
                f.flush();
            }
        }
        Ok(())
    }
}

fn init_logging(app_state: Arc<AppState>) -> Option<String> {
    let filename = LOG_FILE_NAME.to_string();
    let log_path = if let Ok(dir) = std::env::var("NAT4PUNCH_DATA_DIR") {
        let p = std::path::PathBuf::from(dir);
        let _ = std::fs::create_dir_all(&p);
        p.join(&filename)
    } else {
        std::path::PathBuf::from(&filename)
    };
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    let file_arc = RotatingLogFile::open(&log_path)
        .ok()
        .map(|f| Arc::new(Mutex::new(f)));

    if let Some(ref shared) = file_arc {
        if let Ok(mut lf) = app_state.log_file.write() {
            *lf = Some(filename.clone());
        }
        let panic_file = shared.clone();
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Ok(mut f) = panic_file.lock() {
                let msg = format!("\n[PANIC] {}\n", info);
                f.write_bytes(msg.as_bytes());
            }
            prev_hook(info);
        }));
    }

    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_ansi(false)
        .with_writer(TeeMakeWriter {
            file: file_arc.clone(),
            app_state,
        })
        .init();

    if file_arc.is_some() {
        Some(filename)
    } else {
        None
    }
}

fn open_browser(url: &str) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // Never route P2P signaling / STUN / update / telemetry traffic through system proxies (Clash/v2rayN/etc.)
    for k in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        std::env::remove_var(k);
    }
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();
    let app_state = AppState::new(DEFAULT_SIGNAL_URL);
    let log_file = init_logging(app_state.clone());
    if let Some(ref f) = log_file {
        info!("Log file created: {}", f);
    }

    // Restore previously saved local port-forwarding rules (if any)
    app_state.restore_saved_forwards().await;

    // Start built-in local Web Dashboard in background (falls back to ephemeral port if busy)
    let web_addr = match spawn_web_server(cli.web_bind, app_state.clone()).await {
        Ok(a) => Some(a),
        Err(_) => spawn_web_server("127.0.0.1:0".parse()?, app_state.clone())
            .await
            .ok(),
    };

    match cli.command {
        None | Some(Commands::Web) => {
            if let Some(addr) = web_addr {
                let url = format!("http://{}", addr);
                println!("\n============================================================");
                println!("   nat4punch v{} — 一体化 Mesh 虚拟局域网 (ChaCha20-Poly1305 E2EE)", env!("CARGO_PKG_VERSION"));
                println!("   控制台地址: {}", url);
                println!("   官网成功率大盘: https://p2p2.8615768.xyz/");
                println!("   匿名统计提示: 默认上报匿名打洞结果(仅含NAT类型/策略/耗时/版本，不含IP与密码)，可在控制台随时关闭");
                println!("   提示: 保持本窗口运行，所有组网、5s Ping、端口转发均在网页操作");
                #[cfg(windows)]
                println!("   托盘: 点击窗口最小化将自动缩小到系统托盘，左键打开控制台，右键可显示/隐藏或退出");
                println!("   (按 Ctrl-C 或关闭窗口即可安全退出；命令行向导请运行 nat4punch menu)");
                println!("============================================================\n");
                info!("本地 Web 控制台已就绪: {}", url);
                open_browser(&url);
                #[cfg(windows)]
                {
                    let mut tray_exit_rx = nat4punch::win_tray::spawn_tray_icon(url.clone());
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = tray_exit_rx.recv() => {
                            info!("收到系统托盘退出指令，正在安全停止 Mesh VPN...");
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    tokio::signal::ctrl_c().await?;
                }
                app_state.stop_vpn().await;
                Ok(())
            } else {
                Err(anyhow!("无法启动本地 Web 控制台"))
            }
        }
        Some(Commands::Menu) => {
            run_interactive_menu(app_state, web_addr).await;
            Ok(())
        }
        Some(Commands::Probe { stun, disable_upnp }) => {
            let profile = run_probe(stun, disable_upnp).await?;
            println!("{}", serde_json::to_string_pretty(&profile)?);
            Ok(())
        }
        Some(Commands::LocalServer { bind, stun_ports }) => {
            run_local_server(bind, stun_ports).await
        }
        Some(Commands::Vpn {
            signal,
            room,
            password,
            ip,
            adapter,
            stun,
            disable_ipv6,
            disable_upnp,
            disable_sym_punch,
            enable_relay,
            no_p2p_forward,
            birthday_sockets,
            birthday_waves,
            fanout,
            predict_window,
            predict_sockets,
            low_ttl,
        }) => {
            run_mesh_vpn(MeshOptions {
                signal,
                room,
                password,
                requested_ip: ip,
                adapter_name: adapter,
                stun_servers: resolve_stun_list(stun),
                punch_cfg: PunchConfig {
                    disable_ipv6,
                    disable_upnp,
                    disable_sym_punch,
                    birthday_sockets,
                    birthday_waves,
                    fanout_per_socket: fanout,
                    predict_window,
                    predict_sockets,
                    low_ttl,
                    stage_timeout: Duration::from_secs(4),
                },
                enable_relay,
                no_p2p_forward,
                app_state,
                stop_rx: None,
            })
            .await
        }
        Some(Commands::Peer {
            signal,
            room,
            password,
            mode,
            listen,
            target,
            stun,
            disable_ipv6,
            disable_upnp,
            disable_sym_punch,
            enable_relay,
            birthday_sockets,
            birthday_waves,
            fanout,
            predict_window,
            predict_sockets,
            low_ttl,
        }) => {
            let tunnel_mode = match mode {
                CliMode::Bench => TunnelMode::Bench,
                CliMode::UdpForward => TunnelMode::UdpForward {
                    listen: listen.ok_or_else(|| anyhow!("--listen required for udp-forward"))?,
                },
                CliMode::UdpExpose => TunnelMode::UdpExpose {
                    target: target.ok_or_else(|| anyhow!("--target required for udp-expose"))?,
                },
                CliMode::TcpForward => TunnelMode::TcpForward {
                    listen: listen.ok_or_else(|| anyhow!("--listen required for tcp-forward"))?,
                },
                CliMode::TcpExpose => TunnelMode::TcpExpose {
                    target: target.ok_or_else(|| anyhow!("--target required for tcp-expose"))?,
                },
            };

            run_peer(PeerOptions {
                signal,
                room,
                password,
                mode: tunnel_mode,
                stun,
                disable_ipv6,
                disable_upnp,
                disable_sym_punch,
                enable_relay,
                birthday_sockets,
                birthday_waves,
                fanout,
                predict_window,
                predict_sockets,
                low_ttl,
            })
            .await
        }
    }
}

// ============================================================================
// Interactive Console Wizard (when double-clicking nat4punch.exe)
// ============================================================================

fn prompt_line(label: &str, default: &str) -> String {
    if default.is_empty() {
        print!("{}: ", label);
    } else {
        print!("{} [默认: {}]: ", label, default);
    }
    let _ = io::stdout().flush();
    let mut input = String::new();
    let _ = io::stdin().read_line(&mut input);
    let trimmed = input.trim();
    if trimmed.is_empty() {
        default.to_string()
    } else {
        trimmed.to_string()
    }
}

fn prompt_yes_no(label: &str, default_yes: bool) -> bool {
    let hint = if default_yes { "Y/n" } else { "y/N" };
    let ans = prompt_line(&format!("{} ({})", label, hint), "");
    if ans.is_empty() {
        return default_yes;
    }
    matches!(ans.to_lowercase().as_str(), "y" | "yes" | "1" | "是")
}

fn prompt_socket_addr(label: &str, default: &str) -> SocketAddr {
    loop {
        let raw = prompt_line(label, default);
        let normalized = if raw.chars().all(|c| c.is_ascii_digit()) {
            format!("127.0.0.1:{}", raw)
        } else {
            raw
        };
        match normalized.parse::<SocketAddr>() {
            Ok(addr) => return addr,
            Err(_) => {
                println!("  [!] 地址格式无效，请输入如 127.0.0.1:3389 或直接输入端口号如 3389");
            }
        }
    }
}

fn pause_enter(msg: &str) {
    print!("\n{}", msg);
    let _ = io::stdout().flush();
    let mut dummy = String::new();
    let _ = io::stdin().read_line(&mut dummy);
}

async fn run_interactive_menu(app_state: Arc<AppState>, web_addr: Option<SocketAddr>) {
    let web_url = web_addr
        .map(|a| format!("http://{}", a))
        .unwrap_or_else(|| "未启动".to_string());

    loop {
        println!("\n============================================================");
        println!("   nat4punch v{} — 多人 Mesh 虚拟局域网 & NAT4 激进打洞", env!("CARGO_PKG_VERSION"));
        println!("   默认中继: 关闭(纯直连) | 本地 Web 控制台: {}", web_url);
        println!("============================================================");
        println!("  [1] 打开本地 Web 控制台 (可视化配置/5s Ping/端口转发/日志, 推荐!)");
        println!("  [2] 命令行加入多人虚拟局域网 (Mesh VPN + 虚拟网卡 10.66.0.x)");
        println!("  [3] 命令行双端 P2P 打洞 / 端口转发 (无需管理员权限)");
        println!("  [4] 检测本机 NAT4 类型 / 步长 / PBA端口块 / IPv6 / UPnP");
        println!("  [5] 启动本地自建信令 + STUN 服务端");
        println!("  [0] 退出");
        println!("------------------------------------------------------------");

        let choice = prompt_line("请选择功能", "1");
        match choice.as_str() {
            "0" | "q" | "exit" => break,

            "1" => {
                if web_addr.is_some() {
                    println!("\n正在用浏览器打开 Web 控制台: {}", web_url);
                    open_browser(&web_url);
                    println!("提示: 请保持本窗口不要关闭，所有配置、5s Ping、端口转发和实时日志均可在网页中操作！");
                    pause_enter("按回车键返回主菜单 (Web 控制台会持续在后台运行)...");
                } else {
                    println!("\n[错误] 本地 Web 服务未成功启动");
                    pause_enter("按回车键返回主菜单...");
                }
            }

            "2" => {
                println!("\n--- 加入多人 E2EE Mesh 虚拟局域网 (需右键【以管理员身份运行】) ---");
                let room = prompt_line("1) 房间号 (相同房间号 + 相同密码才能匹配)", "mynet");
                let password = prompt_line("2) 房间密码 (同时用于 ChaCha20-Poly1305 端到端加密)", "");
                let req_ip = prompt_line("3) 固定虚拟 IP (如 10.66.0.10，留空自动分配)", "");
                let requested_ip = if req_ip.is_empty() { None } else { Some(req_ip) };

                println!("\n4) 请选择 NAT4 打洞激进程度:");
                println!("   [1] 激进模式 (默认: 512 Socket × 3 波 × 16 扇出, ±64 窗口)");
                println!("   [2] 极限狂暴模式 (1024 Socket × 5 波 × 24 扇出, ±128 窗口)");
                println!("   [3] 温和模式 (256 Socket × 2 波 × 8 扇出, ±32 窗口)");
                println!("   [4] 自定义高级设置");
                let preset = prompt_line("选择档位", "1");

                let mut signal = DEFAULT_SIGNAL_URL.to_string();
                let mut birthday_sockets = 512usize;
                let mut birthday_waves = 3usize;
                let mut fanout = 16usize;
                let mut predict_window = 64u16;
                let mut predict_sockets = 12usize;
                let mut disable_ipv6 = false;
                let mut disable_upnp = false;
                let mut disable_sym_punch = false;
                let mut enable_relay = false; // Default OFF
                let mut no_p2p_forward = false;
                let mut low_ttl = 0u32;

                match preset.as_str() {
                    "2" => {
                        birthday_sockets = 1024;
                        birthday_waves = 5;
                        fanout = 24;
                        predict_window = 128;
                        predict_sockets = 20;
                    }
                    "3" => {
                        birthday_sockets = 256;
                        birthday_waves = 2;
                        fanout = 8;
                        predict_window = 32;
                        predict_sockets = 6;
                    }
                    "4" => {
                        signal = prompt_line("   信令 WebSocket 地址", DEFAULT_SIGNAL_URL);
                        birthday_sockets = prompt_line("   每波生日攻击 Socket 数", "512").parse().unwrap_or(512);
                        birthday_waves = prompt_line("   生日攻击轮换波次", "3").parse().unwrap_or(3);
                        fanout = prompt_line("   每 Socket 扇出目标端口数", "16").parse().unwrap_or(16);
                        predict_window = prompt_line("   顺序 NAT4 预测窗口半径 (±N)", "64").parse().unwrap_or(64);
                        predict_sockets = prompt_line("   预测矩阵并发 Socket 数", "12").parse().unwrap_or(12);
                        low_ttl = prompt_line("   首轮开洞低 TTL (0=关闭)", "0").parse().unwrap_or(0);
                        disable_ipv6 = !prompt_yes_no("   启用 IPv6 直连?", true);
                        disable_upnp = !prompt_yes_no("   启用 UPnP / NAT-PMP 自动映射?", true);
                        disable_sym_punch = !prompt_yes_no("   启用对称 NAT4 激进打洞?", true);
                        enable_relay = prompt_yes_no("   启用 Cloudflare Worker E2EE 中继兜底?", false);
                        no_p2p_forward = prompt_yes_no("   不允许从我这里进行 P2P 转发 (不替他人接力)?", false);
                    }
                    _ => {}
                }

                println!("\n================= Mesh VPN 配置确认 =================");
                println!("  房间号    : {} | 密码: {}", room, if password.is_empty() { "<空>" } else { "***" });
                println!("  加密算法  : ChaCha20-Poly1305 (全链路端到端加密)");
                println!("  中继模式  : {}", if enable_relay { "已开启 (E2EE 中继)" } else { "已关闭 (纯直连)" });
                println!("  P2P 转发  : {}", if no_p2p_forward { "已禁止 (不替他人接力)" } else { "允许 (最多 5 跳)" });
                println!("  Web 监控  : {}", web_url);
                println!("=====================================================");
                pause_enter("按回车键启动虚拟网卡并加入局域网...");

                if let Err(e) = run_mesh_vpn(MeshOptions {
                    signal,
                    room,
                    password,
                    requested_ip,
                    adapter_name: "nat4punch".to_string(),
                    stun_servers: resolve_stun_list(vec![]),
                    punch_cfg: PunchConfig {
                        disable_ipv6,
                        disable_upnp,
                        disable_sym_punch,
                        birthday_sockets,
                        birthday_waves,
                        fanout_per_socket: fanout,
                        predict_window,
                        predict_sockets,
                        low_ttl,
                        stage_timeout: Duration::from_secs(4),
                    },
                    enable_relay,
                    no_p2p_forward,
                    app_state: app_state.clone(),
                    stop_rx: None,
                })
                .await
                {
                    println!("\n[Mesh VPN 已停止 / 错误] {}", e);
                }
                pause_enter("按回车键返回主菜单...");
            }

            "3" => {
                println!("\n--- 配置双端 E2EE P2P 打洞客户端 ---");
                let room = prompt_line("1) 房间号", "room1");
                let password = prompt_line("2) 房间密码 (相同房间号 + 密码才能匹配并解密)", "");

                println!("\n3) 请选择运行模式:");
                println!("   [1] 延迟测试 + 双向聊天 (默认)");
                println!("   [2] TCP 端口转发 — 访问端");
                println!("   [3] TCP 端口暴露 — 被访问端");
                println!("   [4] UDP 端口转发 — 访问端");
                println!("   [5] UDP 端口暴露 — 被访问端");
                let mode_choice = prompt_line("选择模式", "1");

                let mode = match mode_choice.as_str() {
                    "2" => TunnelMode::TcpForward {
                        listen: prompt_socket_addr("   本地监听地址或端口", "127.0.0.1:13389"),
                    },
                    "3" => TunnelMode::TcpExpose {
                        target: prompt_socket_addr("   本机待暴露的服务地址或端口", "127.0.0.1:3389"),
                    },
                    "4" => TunnelMode::UdpForward {
                        listen: prompt_socket_addr("   本地 UDP 监听地址或端口", "127.0.0.1:25565"),
                    },
                    "5" => TunnelMode::UdpExpose {
                        target: prompt_socket_addr("   本机待暴露的 UDP 服务地址或端口", "127.0.0.1:25565"),
                    },
                    _ => TunnelMode::Bench,
                };

                let enable_relay = prompt_yes_no("4) 直连失败时是否启用中继兜底? (默认关闭)", false);

                if let Err(e) = run_peer(PeerOptions {
                    signal: DEFAULT_SIGNAL_URL.to_string(),
                    room,
                    password,
                    mode,
                    stun: vec![],
                    disable_ipv6: false,
                    disable_upnp: false,
                    disable_sym_punch: false,
                    enable_relay,
                    birthday_sockets: 512,
                    birthday_waves: 3,
                    fanout: 16,
                    predict_window: 64,
                    predict_sockets: 12,
                    low_ttl: 0,
                })
                .await
                {
                    println!("\n[连接结束 / 错误] {}", e);
                }
                pause_enter("按回车键返回主菜单...");
            }

            "4" => {
                println!("\n正在并发探测 10 组公共 STUN、IPv6 与 UPnP/NAT-PMP，请稍候...");
                match run_probe(vec![], false).await {
                    Ok(p) => {
                        app_state.status.write().await.local_nat_type = format!("{:?}", p.nat_type);
                        println!("\n================ 本机网络诊断结果 ================");
                        let nat_desc = match &p.nat_type {
                            NatType::Cone => "Cone (NAT1~3，易穿透)".to_string(),
                            NatType::SymmetricEasyInc { step } => {
                                format!("NAT4 顺序递增型 (步长 +{}，端口预测高成功率)", step)
                            }
                            NatType::SymmetricEasyDec { step } => {
                                format!("NAT4 顺序递减型 (步长 -{}，端口预测高成功率)", step)
                            }
                            NatType::SymmetricPortBlock { min_port, max_port } => format!(
                                "NAT4 运营商 CGNAT 端口块 PBA [{}..{}] (渐进扩圈高成功率)",
                                min_port, max_port
                            ),
                            NatType::SymmetricRandom => {
                                "NAT4 全范围纯随机型 (多波次超级生日攻击)".to_string()
                            }
                            NatType::Unknown => "未知 (无法连接公共 STUN 服务器)".to_string(),
                        };
                        println!("  NAT 类型  : {}", nat_desc);
                        println!("  公网 IPv4 : {:?}:{:?}", p.public_ipv4, p.last_public_port);
                        println!(
                            "  公网 IPv6 : {}",
                            p.public_ipv6
                                .map(|a| format!("{} (可用!)", a))
                                .unwrap_or_else(|| "未检测到".to_string())
                        );
                        println!(
                            "  UPnP/PMP  : {}",
                            p.upnp_addr
                                .map(|a| format!("{} (映射成功!)", a))
                                .unwrap_or_else(|| "不可用".to_string())
                        );
                        println!("  STUN 样本 : {:?}", p.samples);
                        println!("==================================================");
                    }
                    Err(e) => println!("\n[错误] 探测失败: {}", e),
                }
                pause_enter("按回车键返回主菜单...");
            }

            "5" => {
                let bind = prompt_socket_addr("本地信令监听地址", "0.0.0.0:7000");
                if let Err(e) = run_local_server(bind, vec![7001, 7002, 7003, 7004]).await {
                    println!("\n[错误] 服务端退出: {}", e);
                    pause_enter("按回车键返回主菜单...");
                }
            }

            _ => println!("  [!] 无效选项，请重新输入。"),
        }
    }
}

// ============================================================================
// Core Subcommand Runners
// ============================================================================

async fn run_probe(stun: Vec<String>, disable_upnp: bool) -> Result<NatProfile> {
    let stun_list = resolve_stun_list(stun);
    let sock_v4 = bind_reusable_udp("0.0.0.0:0".parse()?)?;
    let sock_v6 = bind_reusable_udp("[::]:0".parse()?).ok();
    info!("Probing NAT using {} STUN servers...", stun_list.len());
    Ok(build_nat_profile(&sock_v4, sock_v6.as_ref(), &stun_list, !disable_upnp).await)
}

async fn run_local_server(bind: SocketAddr, stun_ports: Vec<u16>) -> Result<()> {
    for port in stun_ports {
        let addr = SocketAddr::new(bind.ip(), port);
        let sock = UdpSocket::bind(addr).await?;
        info!("Built-in STUN responder listening on udp://{}", addr);
        spawn_stun_responder(sock);
    }
    run_ws_signal_server(bind).await
}

async fn run_peer(opts: PeerOptions) -> Result<()> {
    let stun_list = resolve_stun_list(opts.stun);
    let peer_id = format!("{:08x}", rand::random::<u32>());

    let sock_v4 = Arc::new(bind_reusable_udp("0.0.0.0:0".parse()?)?);
    let sock_v6 = if !opts.disable_ipv6 {
        bind_reusable_udp("[::]:0".parse()?).ok().map(Arc::new)
    } else {
        None
    };

    info!("Step 1/4: Probing local NAT type & endpoints...");
    let mut local_profile =
        build_nat_profile(&sock_v4, sock_v6.as_deref(), &stun_list, !opts.disable_upnp).await;
    info!(
        "Local NAT profile: type={:?}, ipv4={:?}:{:?}, ipv6={:?}, upnp={:?}",
        local_profile.nat_type,
        local_profile.public_ipv4,
        local_profile.last_public_port,
        local_profile.public_ipv6,
        local_profile.upnp_addr
    );

    info!("Step 2/4: Joining signaling room '{}'...", opts.room);
    let (ws_tx, mut text_rx, bin_rx) =
        connect_signal_ws(&opts.signal, &opts.room, &opts.password, &peer_id).await?;

    let mut is_initiator = true;
    let mut peer_present = false;

    while !peer_present {
        let raw = text_rx
            .recv()
            .await
            .ok_or_else(|| anyhow!("Signaling WebSocket closed before peer joined"))?;
        if let Ok(msg) = serde_json::from_str::<SignalMsg>(&raw) {
            match msg {
                SignalMsg::Welcome {
                    role,
                    peers_in_room,
                    ..
                } => {
                    is_initiator = role == "initiator";
                    info!(
                        "Joined room '{}' as {} (peers in room: {}). Waiting for peer...",
                        opts.room, role, peers_in_room
                    );
                }
                SignalMsg::PeerJoined { peer_id, role, .. } => {
                    info!("Peer '{}' ({}) is in the room!", peer_id, role);
                    peer_present = true;
                }
                _ => {}
            }
        }
    }

    let my_session_seed: u64 = rand::random();
    let profile_msg = SignalMsg::Profile {
        session_id: my_session_seed,
        profile: local_profile.clone(),
        to: None,
        from: None,
    };
    ws_tx.send(Message::Text(serde_json::to_string(&profile_msg)?))?;

    let (remote_seed, mut remote_profile): (u64, NatProfile) = loop {
        let raw = text_rx
            .recv()
            .await
            .ok_or_else(|| anyhow!("Signaling closed while exchanging profiles"))?;
        if let Ok(SignalMsg::Profile {
            session_id,
            profile,
            ..
        }) = serde_json::from_str::<SignalMsg>(&raw)
        {
            break (session_id, profile);
        }
    };

    let session_id = my_session_seed ^ remote_seed;
    info!(
        "Step 3/4: Remote NAT profile: type={:?}, ipv4={:?}:{:?}, ipv6={:?}, upnp={:?} (session={:#x})",
        remote_profile.nat_type,
        remote_profile.public_ipv4,
        remote_profile.last_public_port,
        remote_profile.public_ipv6,
        remote_profile.upnp_addr,
        session_id
    );

    let fresh_port = if local_profile.nat_type.is_symmetric() {
        refresh_base_port(&sock_v4, &stun_list).await
    } else {
        local_profile.last_public_port
    };
    if let Some(p) = fresh_port {
        local_profile.last_public_port = Some(p);
    }

    let ready_msg = SignalMsg::PunchReady {
        session_id,
        fresh_port,
        rtt_ms: None,
        to: None,
        from: None,
    };
    ws_tx.send(Message::Text(serde_json::to_string(&ready_msg)?))?;

    if let Ok(Some(raw)) = timeout(Duration::from_secs(10), text_rx.recv()).await {
        if let Ok(SignalMsg::PunchReady {
            fresh_port: Some(rp),
            ..
        }) = serde_json::from_str::<SignalMsg>(&raw)
        {
            remote_profile.last_public_port = Some(rp);
        }
    }

    info!("Step 4/4: Starting synchronized NAT4 E2EE hole punch...");
    let punch_cfg = PunchConfig {
        disable_ipv6: opts.disable_ipv6,
        disable_upnp: opts.disable_upnp,
        disable_sym_punch: opts.disable_sym_punch,
        birthday_sockets: opts.birthday_sockets,
        birthday_waves: opts.birthday_waves,
        fanout_per_socket: opts.fanout,
        predict_window: opts.predict_window,
        predict_sockets: opts.predict_sockets,
        low_ttl: opts.low_ttl,
        stage_timeout: Duration::from_secs(4),
    };

    let transport = match punch_hole(
        session_id,
        is_initiator,
        sock_v4,
        sock_v6,
        &local_profile,
        &remote_profile,
        &punch_cfg,
    )
    .await
    {
        Ok(success) => {
            let _ = ws_tx.send(Message::Text(serde_json::to_string(
                &SignalMsg::PunchResult {
                    direct: true,
                    strategy: success.strategy.clone(),
                    to: None,
                    from: None,
                },
            )?));
            TunnelTransport::DirectUdp {
                socket: success.socket,
                peer_addr: success.peer_addr,
                strategy: success.strategy,
            }
        }
        Err(e) => {
            if !opts.enable_relay {
                return Err(anyhow!(
                    "P2P 直连打洞失败 ({})，且当前默认已关闭中继（如需开启请勾选或传 --enable-relay）",
                    e
                ));
            }
            warn!(
                "Direct P2P hole punch failed ({}). Falling back to E2EE Cloudflare Worker WSS Relay!",
                e
            );
            let _ = ws_tx.send(Message::Text(serde_json::to_string(
                &SignalMsg::PunchResult {
                    direct: false,
                    strategy: "WSS-Relay".to_string(),
                    to: None,
                    from: None,
                },
            )?));
            TunnelTransport::WssRelay {
                ws_tx,
                ws_rx: bin_rx,
            }
        }
    };

    let cipher = E2eeCipher::from_room_secret(&opts.room, &opts.password);
    run_tunnel(transport, session_id, cipher, opts.mode).await
}

fn resolve_stun_list(custom: Vec<String>) -> Vec<String> {
    if custom.is_empty() {
        DEFAULT_STUN_SERVERS.iter().map(|s| s.to_string()).collect()
    } else {
        custom
    }
}

async fn refresh_base_port(sock: &UdpSocket, stun_servers: &[String]) -> Option<u16> {
    for server in stun_servers {
        if let Ok(Ok(mut addrs)) = timeout(Duration::from_secs(1), lookup_host(server)).await {
            if let Some(addr) = addrs.find(|a| a.is_ipv4()) {
                if let Ok(mapped) = stun_query(sock, addr, Duration::from_millis(800)).await {
                    return Some(mapped.port());
                }
            }
        }
    }
    None
}
