//! Shared observable application state for the Local Web Dashboard, live logs,
//! 5-second Ping peer metrics, and dynamic TCP/UDP port forwarding rules.

use crate::protocol::SharedForwardInfo;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;
use tokio::io;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tracing::{info, warn};

const MAX_LOG_LINES: usize = 600;
const CONFIG_FILE_NAME: &str = "nat4punch_config.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedForward {
    pub proto: String,
    pub listen: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedConfig {
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub device_name: String,
    pub room: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub ip: String,
    pub signal: String,
    #[serde(default = "default_preset_str")]
    pub preset: String,
    #[serde(default)]
    pub disable_ipv6: bool,
    #[serde(default)]
    pub disable_upnp: bool,
    #[serde(default)]
    pub enable_relay: bool,
    #[serde(default)]
    pub no_p2p_forward: bool,
    #[serde(default = "default_true_bool")]
    pub telemetry_enabled: bool,
    #[serde(default)]
    pub telemetry_notice_ack: bool,
    #[serde(default)]
    pub forwards: Vec<SavedForward>,
}

fn default_true_bool() -> bool {
    true
}

fn default_preset_str() -> String {
    "aggressive".to_string()
}

fn generate_device_id() -> String {
    format!("{:08x}", rand::random::<u32>())
}

impl SavedConfig {
    pub fn default_with_signal(default_signal: &str) -> Self {
        Self {
            device_id: generate_device_id(),
            device_name: String::new(),
            room: "mynet".to_string(),
            password: String::new(),
            ip: String::new(),
            signal: default_signal.to_string(),
            preset: "aggressive".to_string(),
            disable_ipv6: false,
            disable_upnp: false,
            enable_relay: false,
            no_p2p_forward: false,
            telemetry_enabled: true,
            telemetry_notice_ack: false,
            forwards: vec![],
        }
    }
}

fn config_file_path() -> PathBuf {
    if let Ok(dir) = std::env::var("NAT4PUNCH_DATA_DIR") {
        let p = PathBuf::from(dir);
        let _ = std::fs::create_dir_all(&p);
        return p.join(CONFIG_FILE_NAME);
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(CONFIG_FILE_NAME)))
        .unwrap_or_else(|| PathBuf::from(CONFIG_FILE_NAME))
}

fn load_saved_config(default_signal: &str) -> SavedConfig {
    let path = config_file_path();
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(mut cfg) = serde_json::from_str::<SavedConfig>(&raw) {
            if cfg.device_id.trim().is_empty() {
                cfg.device_id = generate_device_id();
                persist_saved_config(&cfg);
            }
            return cfg;
        }
    }
    let cfg = SavedConfig::default_with_signal(default_signal);
    persist_saved_config(&cfg);
    cfg
}

fn persist_saved_config(cfg: &SavedConfig) {
    let path = config_file_path();
    if let Ok(json) = serde_json::to_string_pretty(cfg) {
        let _ = std::fs::write(&path, json);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSnapshot {
    pub peer_id: String,
    #[serde(default)]
    pub device_name: String,
    pub virtual_ip: String,
    pub link_mode: String, // "DIRECT" | "HOP" | "RELAY" | "QUEUED" | "PUNCHING" | "FAILED" | "OFFLINE"
    pub strategy: String,
    pub endpoint: String,
    pub rtt_ms: Option<f64>,
    pub ping_sent: u64,
    pub ping_recv: u64,
    pub loss_pct: f64,
    #[serde(default)]
    pub no_p2p_forward: bool,
    #[serde(default)]
    pub speed_testing: bool,
    #[serde(default)]
    pub speed_up_mbps: Option<f64>,
    #[serde(default)]
    pub speed_down_mbps: Option<f64>,
    #[serde(default)]
    pub speed_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomConfigSnapshot {
    pub no_p2p_forward_all: bool,
    pub max_mesh_hops: u8,
    pub preset: String,
    pub updated_by: String,
}

#[derive(Debug, Clone)]
pub enum ControlCmd {
    SetLocalNoForward(bool),
    SetLiveConfig {
        preset: String,
        disable_ipv6: bool,
        disable_upnp: bool,
        no_p2p_forward: bool,
    },
    PushRoomConfig {
        no_p2p_forward_all: bool,
        max_mesh_hops: u8,
        preset: String,
    },
    RunSpeedTest {
        target_ip: String,
    },
    ManualPunch {
        target_ip: String,
    },
    RenamePeer {
        target_peer_id: String,
        name: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyEdge {
    pub from_ip: String,
    pub to_ip: String,
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    #[serde(default)]
    pub is_lan: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyHopPath {
    pub target_ip: String,
    /// Full ordered hop path from local node through relay node(s) to target, e.g. ["10.66.0.1","10.66.0.2","10.66.0.3"].
    pub hops: Vec<String>,
    #[serde(default)]
    pub is_lan_hop: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardRuleInfo {
    pub id: u32,
    pub proto: String, // "tcp" | "udp"
    pub listen: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomForwardEntry {
    pub owner_peer_id: String,
    pub owner_virtual_ip: String,
    pub is_self: bool,
    pub proto: String,
    pub port: u16,
    pub access_addr: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshStatusSnapshot {
    pub running: bool,
    pub room: String,
    pub signal_url: String,
    pub my_peer_id: String,
    #[serde(default)]
    pub my_device_name: String,
    pub my_virtual_ip: String,
    pub local_nat_type: String,
    pub e2ee: String,
    pub relay_enabled: bool,
    pub no_p2p_forward: bool,
    pub room_config: Option<RoomConfigSnapshot>,
    #[serde(default)]
    pub active_punch_pairs: Vec<String>,
    #[serde(default)]
    pub waiting_punch_count: usize,
    pub log_file: Option<String>,
    pub peers: Vec<PeerSnapshot>,
    #[serde(default)]
    pub topology_edges: Vec<TopologyEdge>,
    #[serde(default)]
    pub topology_hop_paths: Vec<TopologyHopPath>,
    pub forwards: Vec<ForwardRuleInfo>,
    pub room_forwards: Vec<RoomForwardEntry>,
}

struct RunningForward {
    info: ForwardRuleInfo,
    handle: JoinHandle<()>,
}

pub struct AppState {
    /// Ring buffer of recent log lines (std RwLock so synchronous TeeWriter can push without async).
    pub logs: StdRwLock<VecDeque<String>>,
    pub log_file: StdRwLock<Option<String>>,

    /// Live Mesh VPN status updated by `mesh::run_mesh_vpn`.
    pub status: RwLock<MeshStatusSnapshot>,

    /// Handle to currently running Mesh VPN task + graceful stop channel (for Web UI Start/Stop).
    pub vpn_task: Mutex<Option<(watch::Sender<bool>, JoinHandle<()>)>>,

    /// Persisted user configuration (room, password, signal, flags, port forwards).
    pub saved_config: RwLock<SavedConfig>,

    /// Dynamic local TCP/UDP port forwarders (e.g. 0.0.0.0:13389 -> 10.66.0.2:3389).
    forwards: Mutex<HashMap<u32, RunningForward>>,
    next_fwd_id: AtomicU32,

    /// Broadcast trigger whenever local port-forwarding rules change (so Mesh syncs to room).
    pub forwards_notify: broadcast::Sender<()>,

    /// Live control channel from Web UI -> running Mesh loop (hot-toggle no_p2p_forward / push room config).
    pub control_tx: broadcast::Sender<ControlCmd>,

    /// Port-forwarding rules announced by other peers in the room (keyed by remote peer_id).
    remote_forwards: RwLock<HashMap<String, Vec<RoomForwardEntry>>>,
}

impl AppState {
    pub fn new(default_signal: &str) -> Arc<Self> {
        let saved = load_saved_config(default_signal);
        let (forwards_notify, _) = broadcast::channel(32);
        let (control_tx, _) = broadcast::channel(32);
        Arc::new(Self {
            logs: StdRwLock::new(VecDeque::with_capacity(MAX_LOG_LINES)),
            log_file: StdRwLock::new(None),
            status: RwLock::new(MeshStatusSnapshot {
                running: false,
                room: String::new(),
                signal_url: saved.signal.clone(),
                my_peer_id: String::new(),
                my_device_name: saved.device_name.clone(),
                my_virtual_ip: String::new(),
                local_nat_type: "未检测".to_string(),
                e2ee: "ChaCha20-Poly1305 (E2EE)".to_string(),
                relay_enabled: saved.enable_relay,
                no_p2p_forward: saved.no_p2p_forward,
                room_config: None,
                active_punch_pairs: vec![],
                waiting_punch_count: 0,
                log_file: None,
                peers: vec![],
                topology_edges: vec![],
                topology_hop_paths: vec![],
                forwards: vec![],
                room_forwards: vec![],
            }),
            vpn_task: Mutex::new(None),
            saved_config: RwLock::new(saved),
            forwards: Mutex::new(HashMap::new()),
            next_fwd_id: AtomicU32::new(1),
            forwards_notify,
            control_tx,
            remote_forwards: RwLock::new(HashMap::new()),
        })
    }

    /// Update and persist this machine's custom display name.
    pub async fn set_local_device_name(&self, name: &str) {
        let clean: String = name.trim().chars().take(32).collect();
        {
            let mut cfg = self.saved_config.write().await;
            cfg.device_name = clean.clone();
            persist_saved_config(&cfg);
        }
        self.status.write().await.my_device_name = clean;
    }

    /// Gracefully stop the active Mesh VPN task and wait for Wintun/TUN + WebSocket cleanup.
    /// Forces `abort()` if graceful shutdown exceeds 3s so no ghost task can ever overwrite status.
    pub async fn stop_vpn(&self) {
        let prev = self.vpn_task.lock().await.take();
        if let Some((stop_tx, mut handle)) = prev {
            let _ = stop_tx.send(true);
            tokio::select! {
                _ = &mut handle => {}
                _ = tokio::time::sleep(Duration::from_secs(3)) => {
                    warn!("Mesh VPN graceful shutdown timed out after 3s -> aborting task");
                    handle.abort();
                    let _ = handle.await;
                }
            }
        }
        let mut st = self.status.write().await;
        st.running = false;
        st.my_virtual_ip.clear();
        st.my_peer_id.clear();
        st.peers.clear();
        st.topology_edges.clear();
        st.topology_hop_paths.clear();
        st.active_punch_pairs.clear();
        st.waiting_punch_count = 0;
        st.room_config = None;
        drop(st);
        self.remote_forwards.write().await.clear();
    }

    pub async fn local_shared_forwards(&self) -> Vec<SharedForwardInfo> {
        let fwds = self.forwards.lock().await;
        let mut list: Vec<ForwardRuleInfo> = fwds.values().map(|f| f.info.clone()).collect();
        list.sort_by_key(|f| f.id);
        list.into_iter()
            .filter_map(|f| {
                let port = f.listen.parse::<SocketAddr>().ok()?.port();
                Some(SharedForwardInfo {
                    proto: f.proto,
                    port,
                    listen: f.listen,
                    target: f.target,
                })
            })
            .collect()
    }

    pub async fn set_remote_forwards(
        &self,
        peer_id: &str,
        virtual_ip: &str,
        items: Vec<SharedForwardInfo>,
    ) {
        let entries: Vec<RoomForwardEntry> = items
            .into_iter()
            .map(|f| RoomForwardEntry {
                owner_peer_id: peer_id.to_string(),
                owner_virtual_ip: virtual_ip.to_string(),
                is_self: false,
                proto: f.proto,
                port: f.port,
                access_addr: format!("{}:{}", virtual_ip, f.port),
                target: f.target,
            })
            .collect();
        let mut map = self.remote_forwards.write().await;
        if entries.is_empty() {
            map.remove(peer_id);
        } else {
            map.insert(peer_id.to_string(), entries);
        }
    }

    pub async fn remove_remote_forwards(&self, peer_id: &str) {
        self.remote_forwards.write().await.remove(peer_id);
    }

    pub async fn clear_remote_forwards(&self) {
        self.remote_forwards.write().await.clear();
    }

    pub async fn get_saved_config(&self) -> SavedConfig {
        self.saved_config.read().await.clone()
    }

    /// Return this device's persistent fixed peer ID (generating & saving once on first run).
    pub async fn get_or_init_device_id(&self) -> String {
        let mut cfg = self.saved_config.write().await;
        if cfg.device_id.trim().is_empty() {
            cfg.device_id = generate_device_id();
            persist_saved_config(&cfg);
        }
        cfg.device_id.clone()
    }

    /// Persist the virtual IP assigned by the server so this device keeps the exact same IP across restarts.
    pub async fn remember_assigned_ip(&self, assigned_ip: &str) {
        let mut cfg = self.saved_config.write().await;
        if cfg.ip.trim().is_empty() || cfg.ip.trim() != assigned_ip {
            cfg.ip = assigned_ip.to_string();
            persist_saved_config(&cfg);
        }
    }

    pub async fn save_vpn_config(
        &self,
        room: String,
        password: String,
        ip: String,
        signal: String,
        preset: String,
        disable_ipv6: bool,
        disable_upnp: bool,
        enable_relay: bool,
        no_p2p_forward: bool,
    ) {
        let mut cfg = self.saved_config.write().await;
        cfg.room = room;
        cfg.password = password;
        cfg.ip = ip;
        cfg.signal = signal;
        cfg.preset = preset;
        cfg.disable_ipv6 = disable_ipv6;
        cfg.disable_upnp = disable_upnp;
        cfg.enable_relay = enable_relay;
        cfg.no_p2p_forward = no_p2p_forward;
        persist_saved_config(&cfg);
    }

    pub async fn set_local_no_p2p_forward(&self, val: bool) {
        {
            let mut cfg = self.saved_config.write().await;
            cfg.no_p2p_forward = val;
            persist_saved_config(&cfg);
        }
        self.status.write().await.no_p2p_forward = val;
        let _ = self.control_tx.send(ControlCmd::SetLocalNoForward(val));
    }

    pub async fn apply_live_config(
        &self,
        preset: String,
        disable_ipv6: bool,
        disable_upnp: bool,
        no_p2p_forward: bool,
    ) {
        {
            let mut cfg = self.saved_config.write().await;
            cfg.preset = preset.clone();
            cfg.disable_ipv6 = disable_ipv6;
            cfg.disable_upnp = disable_upnp;
            cfg.no_p2p_forward = no_p2p_forward;
            persist_saved_config(&cfg);
        }
        self.status.write().await.no_p2p_forward = no_p2p_forward;
        let _ = self.control_tx.send(ControlCmd::SetLiveConfig {
            preset,
            disable_ipv6,
            disable_upnp,
            no_p2p_forward,
        });
    }

    pub async fn set_telemetry_config(&self, enabled: bool, ack: bool) {
        let mut cfg = self.saved_config.write().await;
        cfg.telemetry_enabled = enabled;
        cfg.telemetry_notice_ack = ack;
        persist_saved_config(&cfg);
    }

    pub async fn telemetry_enabled(&self) -> bool {
        self.saved_config.read().await.telemetry_enabled
    }

    pub fn push_room_config(&self, no_p2p_forward_all: bool, max_mesh_hops: u8, preset: String) {
        let _ = self.control_tx.send(ControlCmd::PushRoomConfig {
            no_p2p_forward_all,
            max_mesh_hops: max_mesh_hops.clamp(1, 5),
            preset,
        });
    }

    pub async fn update_saved_preset(&self, preset: &str) {
        if preset.is_empty() {
            return;
        }
        let mut cfg = self.saved_config.write().await;
        if cfg.preset != preset {
            cfg.preset = preset.to_string();
            persist_saved_config(&cfg);
        }
    }

    async fn sync_forwards_to_disk(&self) {
        let list: Vec<SavedForward> = {
            let fwds = self.forwards.lock().await;
            let mut items: Vec<ForwardRuleInfo> = fwds.values().map(|f| f.info.clone()).collect();
            items.sort_by_key(|f| f.id);
            items
                .into_iter()
                .map(|f| SavedForward {
                    proto: f.proto,
                    listen: f.listen,
                    target: f.target,
                })
                .collect()
        };
        let mut cfg = self.saved_config.write().await;
        cfg.forwards = list;
        persist_saved_config(&cfg);
    }

    /// Restore previously saved port-forwarding rules on startup.
    pub async fn restore_saved_forwards(&self) {
        let saved_fwds = self.saved_config.read().await.forwards.clone();
        for f in saved_fwds {
            if let (Ok(listen), Ok(target)) = (
                f.listen.parse::<SocketAddr>(),
                f.target.parse::<SocketAddr>(),
            ) {
                if let Err(e) = self.add_forward_inner(&f.proto, listen, target, false).await {
                    warn!(
                        "恢复上次保存的端口转发失败 ({} {} -> {}): {}",
                        f.proto, listen, target, e
                    );
                }
            }
        }
    }

    pub fn push_log_line(&self, line: &str) {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return;
        }
        if let Ok(mut q) = self.logs.write() {
            if q.len() >= MAX_LOG_LINES {
                q.pop_front();
            }
            q.push_back(trimmed.to_string());
        }
    }

    pub fn get_logs(&self) -> Vec<String> {
        self.logs
            .read()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear_logs(&self) {
        if let Ok(mut q) = self.logs.write() {
            q.clear();
        }
    }

    pub async fn snapshot(&self) -> MeshStatusSnapshot {
        let mut snap = self.status.read().await.clone();
        snap.log_file = self.log_file.read().ok().and_then(|g| g.clone());
        let fwds = self.forwards.lock().await;
        let mut list: Vec<ForwardRuleInfo> = fwds.values().map(|f| f.info.clone()).collect();
        list.sort_by_key(|f| f.id);
        drop(fwds);

        // Combine local forwards (using own virtual IP if connected) + all remote peers' forwards
        let mut room_fwds: Vec<RoomForwardEntry> = Vec::new();
        let self_ip = if !snap.my_virtual_ip.is_empty() {
            snap.my_virtual_ip.clone()
        } else {
            "127.0.0.1".to_string()
        };
        for f in &list {
            if let Ok(addr) = f.listen.parse::<SocketAddr>() {
                let port = addr.port();
                room_fwds.push(RoomForwardEntry {
                    owner_peer_id: if snap.my_peer_id.is_empty() {
                        "local".to_string()
                    } else {
                        snap.my_peer_id.clone()
                    },
                    owner_virtual_ip: self_ip.clone(),
                    is_self: true,
                    proto: f.proto.clone(),
                    port,
                    access_addr: format!("{}:{}", self_ip, port),
                    target: f.target.clone(),
                });
            }
        }
        {
            let remote = self.remote_forwards.read().await;
            for entries in remote.values() {
                room_fwds.extend(entries.iter().cloned());
            }
        }
        room_fwds.sort_by(|a, b| {
            b.is_self
                .cmp(&a.is_self)
                .then_with(|| a.owner_virtual_ip.cmp(&b.owner_virtual_ip))
                .then_with(|| a.port.cmp(&b.port))
        });

        snap.forwards = list;
        snap.room_forwards = room_fwds;
        snap
    }

    /// Spawn a live local TCP or UDP port forwarder and persist it to `nat4punch_config.json`.
    pub async fn add_forward(
        &self,
        proto: &str,
        listen: SocketAddr,
        target: SocketAddr,
    ) -> Result<ForwardRuleInfo> {
        self.add_forward_inner(proto, listen, target, true).await
    }

    async fn add_forward_inner(
        &self,
        proto: &str,
        listen: SocketAddr,
        target: SocketAddr,
        persist: bool,
    ) -> Result<ForwardRuleInfo> {
        let proto_lc = proto.to_lowercase();
        let id = self.next_fwd_id.fetch_add(1, Ordering::Relaxed);

        let handle = match proto_lc.as_str() {
            "tcp" => {
                let listener = TcpListener::bind(listen).await?;
                info!("[Forward #{}] TCP {} -> {}", id, listen, target);
                tokio::spawn(async move {
                    loop {
                        match listener.accept().await {
                            Ok((mut inbound, _)) => {
                                tokio::spawn(async move {
                                    match TcpStream::connect(target).await {
                                        Ok(mut outbound) => {
                                            let _ = io::copy_bidirectional(&mut inbound, &mut outbound).await;
                                        }
                                        Err(e) => {
                                            warn!("[Forward #{}] TCP connect {} failed: {}", id, target, e);
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("[Forward #{}] TCP accept error: {}", id, e);
                                break;
                            }
                        }
                    }
                })
            }
            "udp" => {
                let local_sock = Arc::new(UdpSocket::bind(listen).await?);
                let remote_sock = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
                remote_sock.connect(target).await?;
                info!("[Forward #{}] UDP {} -> {}", id, listen, target);

                tokio::spawn(async move {
                    let last_client: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
                    let l_rx = local_sock.clone();
                    let r_tx = remote_sock.clone();
                    let lc1 = last_client.clone();

                    let t1 = tokio::spawn(async move {
                        let mut buf = vec![0u8; 65536];
                        while let Ok((n, from)) = l_rx.recv_from(&mut buf).await {
                            *lc1.lock().await = Some(from);
                            let _ = r_tx.send(&buf[..n]).await;
                        }
                    });

                    let mut buf = vec![0u8; 65536];
                    while let Ok(n) = remote_sock.recv(&mut buf).await {
                        if let Some(client) = *last_client.lock().await {
                            let _ = local_sock.send_to(&buf[..n], client).await;
                        }
                    }
                    t1.abort();
                })
            }
            _ => anyhow::bail!("Unsupported protocol '{}' (use tcp or udp)", proto),
        };

        let info = ForwardRuleInfo {
            id,
            proto: proto_lc,
            listen: listen.to_string(),
            target: target.to_string(),
        };
        self.forwards
            .lock()
            .await
            .insert(id, RunningForward { info: info.clone(), handle });
        if persist {
            self.sync_forwards_to_disk().await;
        }
        let _ = self.forwards_notify.send(());
        Ok(info)
    }

    pub async fn remove_forward(&self, id: u32) -> bool {
        if let Some(entry) = self.forwards.lock().await.remove(&id) {
            entry.handle.abort();
            info!("[Forward #{}] Stopped {} {}", id, entry.info.proto, entry.info.listen);
            self.sync_forwards_to_disk().await;
            let _ = self.forwards_notify.send(());
            true
        } else {
            false
        }
    }
}
