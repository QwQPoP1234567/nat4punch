//! Multi-Peer P2P Mesh VPN Engine (ChaCha20-Poly1305 E2EE `N4E1` frames, room+password isolation):
//! - Default relay DISABLED (pure direct P2P unless `enable_relay = true`).
//! - Creates local Wintun virtual adapter (`nat4punch`), performs aggressive pairwise NAT4
//!   hole-punching, runs 5-second Ping RTT/loss checks per peer, and updates `AppState` for Web UI.

use crate::crypto::E2eeCipher;
use crate::protocol::{
    decode_encrypted_frame, encode_encrypted_frame, DecodeE2eeResult, FrameType, NatProfile,
    NeighborLink, PeerSummary, SignalMsg,
};
use crate::punch::{bind_reusable_udp, punch_hole, PunchConfig};
use crate::state::{
    AppState, ControlCmd, PeerSnapshot, RoomConfigSnapshot, TopologyEdge, TopologyHopPath,
};
use crate::stun::{build_nat_profile, merge_nat_samples, stun_query};
use crate::tun_dev::open_tun_device;
use crate::tunnel::connect_signal_ws;
use anyhow::{anyhow, Result};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::{lookup_host, UdpSocket};
use tokio::sync::{mpsc, watch, Mutex, Notify, RwLock, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{interval, timeout, Instant};
use tokio_tungstenite::tungstenite::Message;
use tracing::{info, warn};

/// Options for joining a multi-peer Mesh VPN room.
pub struct MeshOptions {
    pub signal: String,
    pub room: String,
    pub password: String,
    pub requested_ip: Option<String>,
    pub adapter_name: String,
    pub stun_servers: Vec<String>,
    pub punch_cfg: PunchConfig,
    /// Default false (relay disabled by default in all modes).
    pub enable_relay: bool,
    /// If true, refuse to act as a P2P transit forwarder for other peers in the room.
    pub no_p2p_forward: bool,
    pub app_state: Arc<AppState>,
    /// Optional graceful stop signal (used by Web UI Stop/Restart so Wintun & WS close cleanly).
    pub stop_rx: Option<watch::Receiver<bool>>,
}

#[derive(Clone)]
enum PeerRoute {
    Queued,
    Punching,
    LanForwardPaused,
    Relay,
    DirectUdp {
        socket: crate::transport::DirectTransport,
        peer_addr: SocketAddr,
        strategy: String,
        last_seen: Instant,
    },
    Failed(String),
}

/// Maximum allowed P2P Mesh relay hops (A -> B -> ... -> F, up to 5 hops).
const MAX_MESH_HOPS: u8 = 5;

struct PeerState {
    peer_id: String,
    device_name: String,
    virtual_ip: Ipv4Addr,
    session_id: u64,
    route: PeerRoute,
    rtt_ms: Option<f64>,
    ping_sent: u64,
    ping_recv: u64,
    /// Bytes sent+received over this direct link in the current 5s window (for bandwidth load balancing).
    bytes_window: Arc<AtomicU64>,
    /// Last 5s rolling load in KB/s.
    load_kbps: u32,
    /// Whether this peer has disallowed P2P transit forwarding through itself.
    no_p2p_forward: bool,
    /// On-demand manual speed test status & latest results (Mbps).
    speed_testing: bool,
    speed_up_mbps: Option<f64>,
    speed_down_mbps: Option<f64>,
    speed_note: String,
    /// Set true by `ControlCmd::ManualPunch` to bypass same-LAN forwarding pause for a manual punch round.
    force_punch: Arc<AtomicBool>,
    /// Immediately wakes up the peer's punch loop (cancels pause/backoff) when manual punch is clicked.
    manual_wake: Arc<Notify>,
    sig_tx: mpsc::UnboundedSender<SignalMsg>,
}

const SPEED_CMD_START_UPLOAD: u8 = 1;
const SPEED_CMD_END_UPLOAD: u8 = 2;
const SPEED_CMD_UPLOAD_REPORT: u8 = 3;
const SPEED_CMD_END_DOWNLOAD: u8 = 4;
const SPEED_PKT_DATA_LEN: usize = 1200;
const SPEED_PHASE_DURATION_MS: u64 = 2500;

struct SpeedRxCounter {
    test_id: u32,
    bytes: u64,
    first_at: Option<Instant>,
    last_at: Option<Instant>,
}

struct SpeedTestHub {
    active_initiator_test: Option<u32>,
    remote_upload_rx: HashMap<(Ipv4Addr, u32), SpeedRxCounter>,
    local_download_rx: Option<SpeedRxCounter>,
    report_tx: Option<mpsc::UnboundedSender<(u32, u8, u64, u32)>>,
    responder_busy: Arc<AtomicBool>,
}

impl SpeedTestHub {
    fn new() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            active_initiator_test: None,
            remote_upload_rx: HashMap::new(),
            local_download_rx: None,
            report_tx: None,
            responder_busy: Arc::new(AtomicBool::new(false)),
        }))
    }
}

type SharedSpeedHub = Arc<Mutex<SpeedTestHub>>;

fn apply_preset_to_punch_cfg(cfg: &mut PunchConfig, preset: &str) {
    match preset {
        "extreme" => {
            cfg.birthday_sockets = 1024;
            cfg.birthday_waves = 6;
            cfg.fanout_per_socket = 32;
            cfg.predict_window = 128;
            cfg.predict_sockets = 24;
        }
        "mild" => {
            cfg.birthday_sockets = 256;
            cfg.birthday_waves = 2;
            cfg.fanout_per_socket = 8;
            cfg.predict_window = 32;
            cfg.predict_sockets = 6;
        }
        "aggressive" => {
            cfg.birthday_sockets = 512;
            cfg.birthday_waves = 4;
            cfg.fanout_per_socket = 16;
            cfg.predict_window = 64;
            cfg.predict_sockets = 12;
        }
        _ => {}
    }
}

fn is_no_p2p_forward(local: &AtomicBool, room_all: &AtomicBool) -> bool {
    local.load(AtomicOrdering::Relaxed) || room_all.load(AtomicOrdering::Relaxed)
}

fn short_nat_label(nt: &crate::protocol::NatType) -> String {
    use crate::protocol::NatType;
    match nt {
        NatType::Cone => "Cone".to_string(),
        NatType::SymmetricEasyInc { .. } => "SymmetricInc".to_string(),
        NatType::SymmetricEasyDec { .. } => "SymmetricDec".to_string(),
        NatType::SymmetricPortBlock { .. } => "SymmetricPBA".to_string(),
        NatType::SymmetricRandom => "SymmetricRandom".to_string(),
        NatType::Unknown => "Unknown".to_string(),
    }
}

async fn report_punch_telemetry(
    signal_ws_url: &str,
    success: bool,
    local_nat: &str,
    remote_nat: &str,
    platform: &str,
    remote_platform: &str,
    strategy: &str,
    duration_ms: u64,
) {
    let base = signal_ws_url
        .trim()
        .replacen("wss://", "https://", 1)
        .replacen("ws://", "http://", 1);
    let endpoint = match base.find("/ws") {
        Some(idx) => format!("{}/api/telemetry", &base[..idx]),
        None => format!("{}/api/telemetry", base.trim_end_matches('/')),
    };
    let mut urls = vec![endpoint.clone()];
    if endpoint.contains("p2p2-q.8615768.xyz") {
        urls.push(endpoint.replace("p2p2-q.8615768.xyz", "p2p2.8615768.xyz"));
    }

    let payload = serde_json::json!({
        "success": success,
        "local_nat": local_nat,
        "remote_nat": remote_nat,
        "platform": platform,
        "remote_platform": remote_platform,
        "strategy": strategy,
        "duration_ms": duration_ms,
        "version": format!("v{}", env!("CARGO_PKG_VERSION")),
    });

    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .build()
    else {
        return;
    };

    for u in urls {
        if let Ok(resp) = client.post(&u).json(&payload).send().await {
            if resp.status().is_success() {
                return;
            }
        }
    }
}

fn nat_profile_tier(p: &NatProfile) -> (u8, bool) {
    let has_v6 = p.public_ipv6.is_some();
    let tier = match p.nat_type {
        crate::protocol::NatType::Cone => 1,
        crate::protocol::NatType::SymmetricEasyInc { .. }
        | crate::protocol::NatType::SymmetricEasyDec { .. } => 2,
        crate::protocol::NatType::SymmetricPortBlock { .. } => 3,
        crate::protocol::NatType::SymmetricRandom => 4,
        crate::protocol::NatType::Unknown => 5,
    };
    (tier, has_v6)
}

fn is_lan_socket_addr(addr: SocketAddr) -> bool {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
        }
    }
}

#[derive(Clone, Debug)]
struct EdgeMetric {
    rtt_ms: f64,
    loss_pct: f64,
    load_kbps: u32,
    is_lan: bool,
}

impl EdgeMetric {
    /// Combined latency + bandwidth + packet-loss cost function:
    /// LAN hops have much lower hop_bias (2.0 vs 15.0) so same-LAN forwarding is strongly preferred.
    fn cost(&self) -> f64 {
        let base_rtt = self.rtt_ms.clamp(1.0, 1500.0);
        let hop_bias = if self.is_lan { 2.0 } else { 15.0 };
        let loss_penalty = self.loss_pct.clamp(0.0, 100.0) * 8.0;
        let bw_penalty = (self.load_kbps as f64 / 250.0).min(80.0);
        base_rtt + hop_bias + loss_penalty + bw_penalty
    }
}

#[derive(Clone, Copy, Debug)]
struct MeshRouteInfo {
    first_hop: Ipv4Addr,
    total_hops: u8,
    wan_hops: u8,
}

type PeerTable = Arc<RwLock<HashMap<Ipv4Addr, PeerState>>>;
type PeerIdIndex = Arc<RwLock<HashMap<String, Ipv4Addr>>>;
/// Full-mesh link-state map: node_ip -> (direct_neighbor_ip -> EdgeMetric).
type NeighborMap = Arc<RwLock<HashMap<Ipv4Addr, HashMap<Ipv4Addr, EdgeMetric>>>>;

#[derive(Clone, Copy)]
struct DijkstraEntry {
    cost_x100: u64,
    node: Ipv4Addr,
    hops: u8,
    wan_hops: u8,
    first_hop: Ipv4Addr,
}

impl PartialEq for DijkstraEntry {
    fn eq(&self, other: &Self) -> bool {
        self.cost_x100 == other.cost_x100
    }
}
impl Eq for DijkstraEntry {}
impl PartialOrd for DijkstraEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for DijkstraEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap by cost_x100, tie-break by fewer hops
        other
            .cost_x100
            .cmp(&self.cost_x100)
            .then_with(|| other.hops.cmp(&self.hops))
    }
}

fn preset_cn_label(cfg: &PunchConfig) -> &'static str {
    if cfg.birthday_sockets >= 1024 {
        "极限狂暴"
    } else if cfg.birthday_sockets <= 256 {
        "温和"
    } else {
        "激进"
    }
}

fn peer_loss_pct(st: &PeerState) -> f64 {
    if st.ping_sent > 0 {
        let lost = st.ping_sent.saturating_sub(st.ping_recv);
        (lost as f64 / st.ping_sent as f64) * 100.0
    } else {
        0.0
    }
}

/// Compute optimal latency+bandwidth-balanced route AND full ordered hop list `[my_vip, hop1, ..., dst_ip]`.
fn compute_mesh_route_with_path(
    my_vip: Ipv4Addr,
    peers: &HashMap<Ipv4Addr, PeerState>,
    neighbors: &HashMap<Ipv4Addr, HashMap<Ipv4Addr, EdgeMetric>>,
    dst_ip: Ipv4Addr,
    max_hops: u8,
) -> Option<(MeshRouteInfo, Vec<Ipv4Addr>)> {
    if dst_ip == my_vip || max_hops == 0 {
        return None;
    }

    let mut heap = BinaryHeap::new();
    let mut best: HashMap<Ipv4Addr, u64> = HashMap::new();
    let mut prev: HashMap<Ipv4Addr, Ipv4Addr> = HashMap::new();
    best.insert(my_vip, 0);

    for (&cand_ip, st) in peers {
        let peer_addr = match st.route {
            PeerRoute::DirectUdp { peer_addr, .. } => peer_addr,
            _ => continue,
        };
        let is_lan = is_lan_socket_addr(peer_addr);
        let wan_hops = if is_lan { 0 } else { 1 };
        let metric = EdgeMetric {
            rtt_ms: st.rtt_ms.unwrap_or(if is_lan { 1.0 } else { 45.0 }),
            loss_pct: peer_loss_pct(st),
            load_kbps: st.load_kbps,
            is_lan,
        };
        let c = (metric.cost() * 100.0) as u64;
        if cand_ip == dst_ip {
            return Some((
                MeshRouteInfo {
                    first_hop: cand_ip,
                    total_hops: 1,
                    wan_hops,
                },
                vec![my_vip, cand_ip],
            ));
        }
        best.insert(cand_ip, c);
        prev.insert(cand_ip, my_vip);
        heap.push(DijkstraEntry {
            cost_x100: c,
            node: cand_ip,
            hops: 1,
            wan_hops,
            first_hop: cand_ip,
        });
    }

    while let Some(cur) = heap.pop() {
        if cur.node == dst_ip {
            let mut path = vec![dst_ip];
            let mut walk = dst_ip;
            while let Some(&p) = prev.get(&walk) {
                path.push(p);
                if p == my_vip || path.len() > (MAX_MESH_HOPS as usize + 2) {
                    break;
                }
                walk = p;
            }
            path.reverse();
            return Some((
                MeshRouteInfo {
                    first_hop: cur.first_hop,
                    total_hops: cur.hops,
                    wan_hops: cur.wan_hops,
                },
                path,
            ));
        }
        if cur.hops >= max_hops {
            continue;
        }
        if let Some(&b) = best.get(&cur.node) {
            if cur.cost_x100 > b {
                continue;
            }
        }
        if let Some(edges) = neighbors.get(&cur.node) {
            for (&next_node, edge) in edges {
                if next_node == my_vip {
                    continue;
                }
                let next_cost = cur.cost_x100.saturating_add((edge.cost() * 100.0) as u64);
                let next_hops = cur.hops + 1;
                let next_wan_hops = cur.wan_hops.saturating_add(if edge.is_lan { 0 } else { 1 });
                if best.get(&next_node).map(|&b| next_cost < b).unwrap_or(true) {
                    best.insert(next_node, next_cost);
                    prev.insert(next_node, cur.node);
                    heap.push(DijkstraEntry {
                        cost_x100: next_cost,
                        node: next_node,
                        hops: next_hops,
                        wan_hops: next_wan_hops,
                        first_hop: cur.first_hop,
                    });
                }
            }
        }
    }

    None
}

/// Compute optimal latency+bandwidth-balanced next-hop route (up to `MAX_MESH_HOPS` = 5 hops)
/// from `my_vip` to `dst_ip` using Dijkstra over local DIRECT links + room Link-State map.
/// Also tracks `wan_hops` so callers can detect same-LAN forwarded shortcuts (`wan_hops <= 1`).
fn compute_mesh_route(
    my_vip: Ipv4Addr,
    peers: &HashMap<Ipv4Addr, PeerState>,
    neighbors: &HashMap<Ipv4Addr, HashMap<Ipv4Addr, EdgeMetric>>,
    dst_ip: Ipv4Addr,
    max_hops: u8,
) -> Option<MeshRouteInfo> {
    compute_mesh_route_with_path(my_vip, peers, neighbors, dst_ip, max_hops).map(|(info, _)| info)
}

/// Returns `Some(route_info)` if `dst_ip` is already reachable via P2P Mesh forwarding within
/// `max_hops` (`total_hops >= 2`). When covered by P2P forwarding (either same-LAN or within hop limit),
/// we pause redundant automatic hole-punching so only uncovered peers get punched (and router NAT tables
/// stay clean). Users can still trigger a manual punch via the Web UI button anytime.
async fn mesh_covered_route(
    my_vip: Ipv4Addr,
    peers: &PeerTable,
    neighbors: &NeighborMap,
    dst_ip: Ipv4Addr,
    max_hops: u8,
) -> Option<MeshRouteInfo> {
    let guard = peers.read().await;
    if guard
        .get(&dst_ip)
        .map(|st| matches!(st.route, PeerRoute::DirectUdp { .. }))
        .unwrap_or(false)
    {
        return None;
    }
    let nb_guard = neighbors.read().await;
    compute_mesh_route(
        my_vip,
        &guard,
        &nb_guard,
        dst_ip,
        max_hops.clamp(1, MAX_MESH_HOPS),
    )
    .filter(|info| info.total_hops >= 2)
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64
}

fn pair_session_id(a: &str, b: &str) -> u64 {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in first
        .bytes()
        .chain(std::iter::once(b':'))
        .chain(second.bytes())
    {
        h ^= byte as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Run the multi-peer Mesh VPN with Wintun virtual adapter and ChaCha20-Poly1305 E2EE.
pub async fn run_mesh_vpn(opts: MeshOptions) -> Result<()> {
    let my_peer_id = opts.app_state.get_or_init_device_id().await;
    let cipher = E2eeCipher::from_room_secret(&opts.room, &opts.password);

    // Prefer explicit requested_ip; otherwise reuse persisted fixed IP from nat4punch_config.json
    let effective_req_ip = match &opts.requested_ip {
        Some(ip) if !ip.trim().is_empty() => Some(ip.trim().to_string()),
        _ => {
            let saved = opts.app_state.get_saved_config().await;
            if !saved.ip.trim().is_empty() {
                Some(saved.ip.trim().to_string())
            } else {
                None
            }
        }
    };

    let base_url = match &effective_req_ip {
        Some(ip) => {
            let sep = if opts.signal.contains('?') { '&' } else { '?' };
            format!("{}{}ip={}", opts.signal, sep, ip)
        }
        None => opts.signal.clone(),
    };

    let mut stop_rx = opts.stop_rx;
    if stop_rx.as_ref().map(|r| *r.borrow()).unwrap_or(false) {
        return Ok(());
    }

    info!(
        "Step 1/3: Connecting to Mesh room '{}' (E2EE=ChaCha20-Poly1305, relay={}, mode={}) as fixed peer {}...",
        opts.room,
        opts.enable_relay,
        preset_cn_label(&opts.punch_cfg),
        my_peer_id
    );
    let (ws_tx, mut text_rx, mut bin_rx) = if let Some(ref mut srx) = stop_rx {
        tokio::select! {
            _ = srx.changed() => {
                if *srx.borrow() {
                    info!("Mesh VPN 在连接信令期间已取消停止");
                    return Ok(());
                }
                connect_signal_ws(&base_url, &opts.room, &opts.password, &my_peer_id).await?
            }
            res = connect_signal_ws(&base_url, &opts.room, &opts.password, &my_peer_id) => res?,
        }
    } else {
        connect_signal_ws(&base_url, &opts.room, &opts.password, &my_peer_id).await?
    };

    let (my_virtual_ip, initial_peers): (Ipv4Addr, Vec<PeerSummary>) = loop {
        let raw_opt = if let Some(ref mut srx) = stop_rx {
            if *srx.borrow() {
                let _ = ws_tx.send(Message::Close(None));
                return Ok(());
            }
            tokio::select! {
                _ = srx.changed() => {
                    if *srx.borrow() {
                        let _ = ws_tx.send(Message::Close(None));
                        return Ok(());
                    }
                    continue;
                }
                m = text_rx.recv() => m,
            }
        } else {
            text_rx.recv().await
        };
        let raw = raw_opt.ok_or_else(|| anyhow!("Signaling WebSocket closed before Welcome"))?;
        if let Ok(SignalMsg::Welcome {
            virtual_ip,
            peers,
            peers_in_room,
            ..
        }) = serde_json::from_str::<SignalMsg>(&raw)
        {
            let vip_str = virtual_ip
                .ok_or_else(|| anyhow!("Server did not assign virtual_ip (is Worker upgraded?)"))?;
            let vip: Ipv4Addr = vip_str.parse()?;
            // Persist fixed virtual IP so this device keeps the exact same IP across restarts
            opts.app_state.remember_assigned_ip(&vip.to_string()).await;
            info!(
                "Joined Mesh room '{}' | Fixed Device ID: {} | Fixed Virtual IP: {}/24 | Online peers: {}",
                opts.room, my_peer_id, vip, peers_in_room
            );
            break (vip, peers);
        }
    };

    if stop_rx.as_ref().map(|r| *r.borrow()).unwrap_or(false) {
        let _ = ws_tx.send(Message::Close(None));
        return Ok(());
    }

    info!(
        "Step 2/3: Creating Wintun virtual network adapter '{}'...",
        opts.adapter_name
    );
    let mut tun = open_tun_device(&opts.adapter_name, my_virtual_ip, 1380)?;

    {
        let mut st = opts.app_state.status.write().await;
        st.running = true;
        st.room = opts.room.clone();
        st.signal_url = opts.signal.clone();
        st.my_peer_id = my_peer_id.clone();
        st.my_virtual_ip = my_virtual_ip.to_string();
        st.e2ee = "ChaCha20-Poly1305 (E2EE)".to_string();
        st.relay_enabled = opts.enable_relay;
        st.no_p2p_forward = opts.no_p2p_forward;
        st.peers.clear();
    }

    info!("========================================================");
    info!("  虚拟局域网已启动! 本机虚拟 IP: {}/24", my_virtual_ip);
    info!(
        "  房间: {} | 加密: ChaCha20-Poly1305 (E2EE) | 中继: {} | P2P转发: {}",
        opts.room,
        if opts.enable_relay { "已开启" } else { "已关闭(纯直连)" },
        if opts.no_p2p_forward { "已禁止(不替他人接力)" } else { "允许(最多5跳)" }
    );
    info!("========================================================");

    let peers: PeerTable = Arc::new(RwLock::new(HashMap::new()));
    let id_to_ip: PeerIdIndex = Arc::new(RwLock::new(HashMap::new()));
    let neighbor_map: NeighborMap = Arc::new(RwLock::new(HashMap::new()));
    let peer_tasks: Arc<Mutex<HashMap<String, JoinHandle<()>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    // Serialize heavy NAT4 punch/STUN bursts (1 peer at a time) so multi-peer rooms never exhaust CGNAT conntrack
    let punch_sem = Arc::new(Semaphore::new(1));
    // Tracks whether a heavy punch is currently active so active direct tunnels get 1.5s escort keepalive
    let active_punching = Arc::new(AtomicBool::new(false));

    // Live hot-reloadable runtime config atomics (updated immediately by Web UI or Worker room_config)
    let local_no_fwd = Arc::new(AtomicBool::new(opts.no_p2p_forward));
    let room_no_fwd_all = Arc::new(AtomicBool::new(false));
    let max_hops_atomic = Arc::new(AtomicU8::new(MAX_MESH_HOPS));
    let live_punch_cfg = Arc::new(RwLock::new(opts.punch_cfg.clone()));
    let speed_hub = SpeedTestHub::new();

    // Announce our initial per-peer no_p2p_forward state to Worker & room
    if let Ok(json) = serde_json::to_string(&SignalMsg::PeerConfig {
        virtual_ip: my_virtual_ip.to_string(),
        no_p2p_forward: opts.no_p2p_forward,
        from: Some(my_peer_id.clone()),
    }) {
        let _ = ws_tx.send(Message::Text(json));
    }
    // Sync local custom device name to Worker if configured
    let init_device_name = opts.app_state.get_saved_config().await.device_name;
    if !init_device_name.trim().is_empty() {
        opts.app_state.status.write().await.my_device_name = init_device_name.clone();
        if let Ok(json) = serde_json::to_string(&SignalMsg::RenamePeer {
            target_peer_id: my_peer_id.clone(),
            name: init_device_name,
            from: Some(my_peer_id.clone()),
        }) {
            let _ = ws_tx.send(Message::Text(json));
        }
    }

    // Perform 1 fast initial NAT probe & report our NAT tier to Worker so its priority scheduler
    // always pairs Cone/IPv6/relay-capable hubs FIRST and prevents new peers from being bombarded!
    if let Ok(init_sock_v4) = bind_reusable_udp("0.0.0.0:0".parse().unwrap()) {
        let init_sock_v6 = if !opts.punch_cfg.disable_ipv6 {
            bind_reusable_udp("[::]:0".parse().unwrap()).ok()
        } else {
            None
        };
        let init_profile = build_nat_profile(
            &init_sock_v4,
            init_sock_v6.as_ref(),
            &opts.stun_servers,
            !opts.punch_cfg.disable_upnp,
        )
        .await;
        let (nat_tier, has_ipv6) = nat_profile_tier(&init_profile);
        opts.app_state.status.write().await.local_nat_type = format!("{:?}", init_profile.nat_type);
        info!(
            "[Mesh 信令排序] 本机初始 NAT 画像已上报 Worker: type={:?}, tier={}, ipv6={}",
            init_profile.nat_type, nat_tier, has_ipv6
        );
        if let Ok(json) = serde_json::to_string(&SignalMsg::PeerNatInfo {
            nat_tier,
            has_ipv6,
            no_p2p_forward: opts.no_p2p_forward,
            from: Some(my_peer_id.clone()),
        }) {
            let _ = ws_tx.send(Message::Text(json));
        }
    }

    // Broadcast our current local port forwards to everyone in the room immediately
    broadcast_local_forwards(&opts.app_state, &ws_tx, &my_peer_id, my_virtual_ip, None).await;
    let mut fwd_rx = opts.app_state.forwards_notify.subscribe();
    let mut ctrl_rx = opts.app_state.control_tx.subscribe();

    for p in initial_peers {
        if let Ok(vip) = p.virtual_ip.parse::<Ipv4Addr>() {
            if p.peer_id != my_peer_id {
                register_and_punch_peer(
                    my_peer_id.clone(),
                    my_virtual_ip,
                    p.peer_id,
                    p.device_name,
                    vip,
                    p.no_p2p_forward,
                    peers.clone(),
                    id_to_ip.clone(),
                    neighbor_map.clone(),
                    peer_tasks.clone(),
                    ws_tx.clone(),
                    tun.tx_to_os.clone(),
                    cipher.clone(),
                    opts.stun_servers.clone(),
                    live_punch_cfg.clone(),
                    opts.enable_relay,
                    local_no_fwd.clone(),
                    room_no_fwd_all.clone(),
                    max_hops_atomic.clone(),
                    punch_sem.clone(),
                    active_punching.clone(),
                    speed_hub.clone(),
                    opts.app_state.clone(),
                )
                .await;
            }
        }
    }

    // Task A: Outbound OS TUN -> E2EE Direct UDP, or Multi-Hop P2P Mesh via neighbor B (A->B->C), or WSS Relay
    let peers_out = peers.clone();
    let neighbors_out = neighbor_map.clone();
    let ws_tx_out = ws_tx.clone();
    let cipher_out = cipher.clone();
    let enable_relay = opts.enable_relay;
    let max_hops_out = max_hops_atomic.clone();
    let mut rx_from_os = tun
        .take_rx()
        .ok_or_else(|| anyhow!("TUN receiver already taken"))?;
    let tun_out_handle = tokio::spawn(async move {
        while let Some(ip_pkt) = rx_from_os.recv().await {
            if ip_pkt.len() < 20 || (ip_pkt[0] >> 4) != 4 {
                continue;
            }
            let dst_ip = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
            if dst_ip == my_virtual_ip {
                continue;
            }
            let is_broadcast = dst_ip.octets()[3] == 255
                || (dst_ip.octets()[0] >= 224 && dst_ip.octets()[0] <= 239);

            let guard = peers_out.read().await;
            if is_broadcast {
                for state in guard.values() {
                    send_ip_packet(state, &ip_pkt, &cipher_out, &ws_tx_out, enable_relay).await;
                }
            } else if let Some(state) = guard.get(&dst_ip) {
                if matches!(state.route, PeerRoute::DirectUdp { .. }) {
                    send_ip_packet(state, &ip_pkt, &cipher_out, &ws_tx_out, enable_relay).await;
                } else {
                    // Up to max_hops latency+bandwidth balanced P2P Mesh forwarding (with 1-byte Hop-TTL)
                    let cur_max_hops = max_hops_out.load(AtomicOrdering::Relaxed).clamp(1, MAX_MESH_HOPS);
                    let nb_guard = neighbors_out.read().await;
                    if let Some(route_info) =
                        compute_mesh_route(my_virtual_ip, &guard, &nb_guard, dst_ip, cur_max_hops)
                    {
                        if let Some(via_state) = guard.get(&route_info.first_hop) {
                            send_mesh_ip_packet(via_state, cur_max_hops, &ip_pkt, &cipher_out)
                                .await;
                            continue;
                        }
                    }
                    drop(nb_guard);
                    send_ip_packet(state, &ip_pkt, &cipher_out, &ws_tx_out, enable_relay).await;
                }
            }
        }
    });

    // Task B: Inbound Cloudflare Worker WSS Binary Relay (only when enable_relay = true)
    let tx_to_os_relay = tun.tx_to_os.clone();
    let cipher_relay = cipher.clone();
    let relay_in_handle = tokio::spawn(async move {
        while let Some(raw) = bin_rx.recv().await {
            if !enable_relay {
                continue;
            }
            if let DecodeE2eeResult::Ok(FrameType::IpPacket, _sid, payload) =
                decode_encrypted_frame(&cipher_relay, &raw)
            {
                if payload.len() >= 20 && (payload[0] >> 4) == 4 {
                    let dst_ip = Ipv4Addr::new(payload[16], payload[17], payload[18], payload[19]);
                    let is_broadcast = dst_ip.octets()[3] == 255
                        || (dst_ip.octets()[0] >= 224 && dst_ip.octets()[0] <= 239);
                    if dst_ip == my_virtual_ip || is_broadcast {
                        let _ = tx_to_os_relay.send(payload);
                    }
                }
            }
        }
    });

    // Task C: Every 5s — poll server authoritative peer roster, broadcast direct neighbors,
    // send 5s Direct Ping + 2-Hop MeshPing, and sync live Web UI AppState
    let peers_status = peers.clone();
    let neighbors_status = neighbor_map.clone();
    let ws_tx_status = ws_tx.clone();
    let my_peer_id_status = my_peer_id.clone();
    let app_state_sync = opts.app_state.clone();
    let cipher_ping = cipher.clone();
    let local_no_fwd_status = local_no_fwd.clone();
    let room_no_fwd_status = room_no_fwd_all.clone();
    let max_hops_status = max_hops_atomic.clone();
    let status_handle = tokio::spawn(async move {
        let mut ping_tick = interval(Duration::from_secs(5));
        let mut tick_count = 0u64;
        loop {
            ping_tick.tick().await;
            tick_count += 1;

            // 1. Poll authoritative room peer list every 5 seconds for room-wide eviction sync
            if let Ok(json) = serde_json::to_string(&SignalMsg::SyncPeers {}) {
                let _ = ws_tx_status.send(Message::Text(json));
            }

            // 2. Broadcast our current DIRECT neighbors so other peers can route multi-hop (empty if no_p2p_forward)
            let eff_no_fwd = is_no_p2p_forward(&local_no_fwd_status, &room_no_fwd_status);
            let cur_max_hops = max_hops_status.load(AtomicOrdering::Relaxed).clamp(1, MAX_MESH_HOPS);
            broadcast_direct_neighbors(
                &peers_status,
                &ws_tx_status,
                &my_peer_id_status,
                my_virtual_ip,
                eff_no_fwd,
                None,
            )
            .await;

            let now = Instant::now();
            let ts_bytes = now_us().to_be_bytes();

            // 3. Roll 5s bandwidth load counters, send 5s Direct Ping & up to 5-hop MeshPing
            let mut hop_pings: Vec<(Ipv4Addr, Ipv4Addr)> = Vec::new();
            {
                let mut guard = peers_status.write().await;
                let nb_guard = neighbors_status.read().await;
                let peer_ips: Vec<Ipv4Addr> = guard.keys().copied().collect();
                for vip in peer_ips {
                    let mut stale = false;
                    let mut is_direct = false;
                    if let Some(state) = guard.get_mut(&vip) {
                        let bytes_5s = state.bytes_window.swap(0, AtomicOrdering::Relaxed);
                        state.load_kbps = (bytes_5s / 5 / 1024) as u32;
                        if let PeerRoute::DirectUdp {
                            socket,
                            peer_addr,
                            last_seen,
                            ..
                        } = &state.route
                        {
                            is_direct = true;
                            if now.duration_since(*last_seen) > Duration::from_secs(25) {
                                stale = true;
                            } else {
                                let pkt = encode_encrypted_frame(
                                    &cipher_ping,
                                    FrameType::Ping,
                                    state.session_id,
                                    &ts_bytes,
                                );
                                let _ = socket.send_to(&pkt, *peer_addr).await;
                                state.ping_sent += 1;
                            }
                        }
                        if stale {
                            warn!(
                                "Direct link to {} ({}) timed out!",
                                state.virtual_ip, state.peer_id
                            );
                            state.route = if enable_relay {
                                PeerRoute::Relay
                            } else {
                                PeerRoute::Failed("心跳超时".to_string())
                            };
                            state.rtt_ms = None;
                            is_direct = false;
                        }
                    }
                    if !is_direct {
                        if let Some(route_info) = compute_mesh_route(
                            my_virtual_ip,
                            &guard,
                            &nb_guard,
                            vip,
                            cur_max_hops,
                        ) {
                            hop_pings.push((vip, route_info.first_hop));
                        }
                    }
                }
                for (dst_vip, via_ip) in hop_pings {
                    if let Some(via_state) = guard.get(&via_ip) {
                        if let PeerRoute::DirectUdp {
                            socket, peer_addr, ..
                        } = &via_state.route
                        {
                            // 17-byte MeshPing: [ttl(1B), src_vip(4B), dst_vip(4B), ts_us(8B)]
                            let mut payload = [0u8; 17];
                            payload[0] = cur_max_hops;
                            payload[1..5].copy_from_slice(&my_virtual_ip.octets());
                            payload[5..9].copy_from_slice(&dst_vip.octets());
                            payload[9..17].copy_from_slice(&ts_bytes);
                            let pkt = encode_encrypted_frame(
                                &cipher_ping,
                                FrameType::MeshPing,
                                via_state.session_id,
                                &payload,
                            );
                            let _ = socket.send_to(&pkt, *peer_addr).await;
                            if let Some(dst_st) = guard.get_mut(&dst_vip) {
                                dst_st.ping_sent += 1;
                            }
                        }
                    }
                }
            }

            sync_peers_to_app_state(
                my_virtual_ip,
                &peers_status,
                &neighbors_status,
                cur_max_hops,
                &app_state_sync,
            )
            .await;

            if tick_count % 3 == 0 {
                let guard = peers_status.read().await;
                let nb_guard = neighbors_status.read().await;
                if guard.is_empty() {
                    info!("[Mesh] 本机 {} | 房间内暂无其他在线节点，等待加入...", my_virtual_ip);
                } else {
                    info!("--- [Mesh 节点状态 | 本机: {}] ---", my_virtual_ip);
                    let mut list: Vec<&PeerState> = guard.values().collect();
                    list.sort_by_key(|p| p.virtual_ip);
                    for p in list {
                        let (mode_str, detail) =
                            if !matches!(p.route, PeerRoute::DirectUdp { .. }) {
                                if let Some(info) = compute_mesh_route(
                                    my_virtual_ip,
                                    &guard,
                                    &nb_guard,
                                    p.virtual_ip,
                                    MAX_MESH_HOPS,
                                ) {
                                    if info.wan_hops <= 1 {
                                        (
                                            "HOP",
                                            format!(
                                                "同局域网转发 {}跳 (经由 {}·免打洞)",
                                                info.total_hops, info.first_hop
                                            ),
                                        )
                                    } else {
                                        (
                                            "HOP",
                                            format!(
                                                "P2P {}跳接力 (经由 {})",
                                                info.total_hops, info.first_hop
                                            ),
                                        )
                                    }
                                } else {
                                    route_display(&p.route)
                                }
                            } else {
                                route_display(&p.route)
                            };
                        let rtt = p
                            .rtt_ms
                            .map(|ms| format!("{:.1} ms", ms))
                            .unwrap_or_else(|| "-".to_string());
                        info!(
                            "  {} | peer={} | {} ({}) | 5s Ping RTT: {}",
                            p.virtual_ip, p.peer_id, mode_str, detail, rtt
                        );
                    }
                }
            }
        }
    });

    // Task D: High-frequency 1.5s Escort Keepalive for already-established Direct tunnels
    // whenever another peer is actively punching (pins active NAT mappings at the top of CGNAT/router LRU table!)
    let peers_escort = peers.clone();
    let cipher_escort = cipher.clone();
    let active_punching_escort = active_punching.clone();
    let escort_handle = tokio::spawn(async move {
        let mut tick = interval(Duration::from_millis(1500));
        loop {
            tick.tick().await;
            if !active_punching_escort.load(AtomicOrdering::Relaxed) {
                continue;
            }
            let ts_bytes = now_us().to_be_bytes();
            let targets: Vec<(crate::transport::DirectTransport, SocketAddr, u64)> = {
                let guard = peers_escort.read().await;
                guard
                    .values()
                    .filter_map(|st| {
                        if let PeerRoute::DirectUdp {
                            socket, peer_addr, ..
                        } = &st.route
                        {
                            Some((socket.clone(), *peer_addr, st.session_id))
                        } else {
                            None
                        }
                    })
                    .collect()
            };
            for (sock, addr, sid) in targets {
                // Send lightweight E2EE Pong as a zero-stat NAT LRU refresh packet
                let keep = encode_encrypted_frame(&cipher_escort, FrameType::Pong, sid, &ts_bytes);
                let _ = sock.send_to(&keep, addr).await;
            }
        }
    });

    // Main Signaling Loop (with graceful stop signal + live forwards broadcast)
    let mut stopped_by_user = false;
    loop {
        let raw_opt = if let Some(ref mut srx) = stop_rx {
            if *srx.borrow() {
                stopped_by_user = true;
                break;
            }
            tokio::select! {
                _ = srx.changed() => {
                    if *srx.borrow() {
                        stopped_by_user = true;
                        break;
                    }
                    continue;
                }
                _ = fwd_rx.recv() => {
                    broadcast_local_forwards(&opts.app_state, &ws_tx, &my_peer_id, my_virtual_ip, None).await;
                    continue;
                }
                Ok(cmd) = ctrl_rx.recv() => {
                    handle_control_cmd(
                        cmd,
                        &my_peer_id,
                        my_virtual_ip,
                        &peers,
                        &neighbor_map,
                        &ws_tx,
                        &cipher,
                        &local_no_fwd,
                        &room_no_fwd_all,
                        &max_hops_atomic,
                        &live_punch_cfg,
                        &speed_hub,
                        &opts.app_state,
                    )
                    .await;
                    continue;
                }
                msg = text_rx.recv() => msg,
            }
        } else {
            tokio::select! {
                _ = fwd_rx.recv() => {
                    broadcast_local_forwards(&opts.app_state, &ws_tx, &my_peer_id, my_virtual_ip, None).await;
                    continue;
                }
                Ok(cmd) = ctrl_rx.recv() => {
                    handle_control_cmd(
                        cmd,
                        &my_peer_id,
                        my_virtual_ip,
                        &peers,
                        &neighbor_map,
                        &ws_tx,
                        &cipher,
                        &local_no_fwd,
                        &room_no_fwd_all,
                        &max_hops_atomic,
                        &live_punch_cfg,
                        &speed_hub,
                        &opts.app_state,
                    )
                    .await;
                    continue;
                }
                msg = text_rx.recv() => msg,
            }
        };

        let Some(raw) = raw_opt else {
            break;
        };

        let msg = match serde_json::from_str::<SignalMsg>(&raw) {
            Ok(m) => m,
            Err(_) => continue,
        };

        match msg {
            SignalMsg::PeerJoined {
                peer_id,
                virtual_ip,
                ..
            } => {
                if peer_id == my_peer_id {
                    continue;
                }
                if let Some(vip_str) = virtual_ip {
                    if let Ok(vip) = vip_str.parse::<Ipv4Addr>() {
                        // Share our active port-forwarding list directly with the newly joined peer
                        broadcast_local_forwards(
                            &opts.app_state,
                            &ws_tx,
                            &my_peer_id,
                            my_virtual_ip,
                            Some(peer_id.clone()),
                        )
                        .await;
                        register_and_punch_peer(
                            my_peer_id.clone(),
                            my_virtual_ip,
                            peer_id,
                            String::new(),
                            vip,
                            false,
                            peers.clone(),
                            id_to_ip.clone(),
                            neighbor_map.clone(),
                            peer_tasks.clone(),
                            ws_tx.clone(),
                            tun.tx_to_os.clone(),
                            cipher.clone(),
                            opts.stun_servers.clone(),
                            live_punch_cfg.clone(),
                            opts.enable_relay,
                            local_no_fwd.clone(),
                            room_no_fwd_all.clone(),
                            max_hops_atomic.clone(),
                            punch_sem.clone(),
                            active_punching.clone(),
                            speed_hub.clone(),
                            opts.app_state.clone(),
                        )
                        .await;
                        broadcast_direct_neighbors(
                            &peers,
                            &ws_tx,
                            &my_peer_id,
                            my_virtual_ip,
                            is_no_p2p_forward(&local_no_fwd, &room_no_fwd_all),
                            None,
                        )
                        .await;
                        sync_peers_to_app_state(
                            my_virtual_ip,
                            &peers,
                            &neighbor_map,
                            max_hops_atomic.load(AtomicOrdering::Relaxed),
                            &opts.app_state,
                        )
                        .await;
                    }
                }
            }
            SignalMsg::PeerLeft { peer_id, .. } => {
                if let Some(h) = peer_tasks.lock().await.remove(&peer_id) {
                    h.abort();
                }
                opts.app_state.remove_remote_forwards(&peer_id).await;
                if let Some(vip) = id_to_ip.write().await.remove(&peer_id) {
                    peers.write().await.remove(&vip);
                    {
                        let mut nb = neighbor_map.write().await;
                        nb.remove(&vip);
                        for edges in nb.values_mut() {
                            edges.remove(&vip);
                        }
                    }
                    info!("Peer '{}' ({}) left the Mesh room (punch task aborted)", peer_id, vip);
                    broadcast_direct_neighbors(
                        &peers,
                        &ws_tx,
                        &my_peer_id,
                        my_virtual_ip,
                        is_no_p2p_forward(&local_no_fwd, &room_no_fwd_all),
                        None,
                    )
                    .await;
                    sync_peers_to_app_state(
                        my_virtual_ip,
                        &peers,
                        &neighbor_map,
                        max_hops_atomic.load(AtomicOrdering::Relaxed),
                        &opts.app_state,
                    )
                    .await;
                }
            }
            SignalMsg::PeersSync {
                peers: auth_peers,
            } => {
                // Full room-wide reconciliation every 5s: evict any local ghost peer not on server,
                // and spawn punch for any online peer we somehow missed!
                let auth_ids: HashSet<String> =
                    auth_peers.iter().map(|p| p.peer_id.clone()).collect();
                let stale_local: Vec<String> = {
                    let guard = id_to_ip.read().await;
                    guard
                        .keys()
                        .filter(|pid| !auth_ids.contains(*pid))
                        .cloned()
                        .collect()
                };
                let mut changed = false;
                for pid in stale_local {
                    if let Some(h) = peer_tasks.lock().await.remove(&pid) {
                        h.abort();
                    }
                    opts.app_state.remove_remote_forwards(&pid).await;
                    if let Some(vip) = id_to_ip.write().await.remove(&pid) {
                        peers.write().await.remove(&vip);
                        {
                            let mut nb = neighbor_map.write().await;
                            nb.remove(&vip);
                            for edges in nb.values_mut() {
                                edges.remove(&vip);
                            }
                        }
                        info!(
                            "[Mesh 5s全量同步] 节点 '{}' ({}) 已不在服务端在线列表，已同步踢出",
                            pid, vip
                        );
                        changed = true;
                    }
                }
                for p in auth_peers {
                    if p.peer_id == my_peer_id {
                        if !p.device_name.is_empty() {
                            let cur_name = opts.app_state.status.read().await.my_device_name.clone();
                            if cur_name != p.device_name {
                                opts.app_state.set_local_device_name(&p.device_name).await;
                            }
                        }
                        continue;
                    }
                    if let Ok(vip) = p.virtual_ip.parse::<Ipv4Addr>() {
                        let already = id_to_ip.read().await.contains_key(&p.peer_id);
                        if !already {
                            register_and_punch_peer(
                                my_peer_id.clone(),
                                my_virtual_ip,
                                p.peer_id,
                                p.device_name,
                                vip,
                                p.no_p2p_forward,
                                peers.clone(),
                                id_to_ip.clone(),
                                neighbor_map.clone(),
                                peer_tasks.clone(),
                                ws_tx.clone(),
                                tun.tx_to_os.clone(),
                                cipher.clone(),
                                opts.stun_servers.clone(),
                                live_punch_cfg.clone(),
                                opts.enable_relay,
                                local_no_fwd.clone(),
                                room_no_fwd_all.clone(),
                                max_hops_atomic.clone(),
                                punch_sem.clone(),
                                active_punching.clone(),
                                speed_hub.clone(),
                                opts.app_state.clone(),
                            )
                            .await;
                            changed = true;
                        } else if let Some(st) = peers.write().await.get_mut(&vip) {
                            if st.no_p2p_forward != p.no_p2p_forward {
                                st.no_p2p_forward = p.no_p2p_forward;
                                if p.no_p2p_forward {
                                    neighbor_map.write().await.remove(&vip);
                                }
                                changed = true;
                            }
                            if st.device_name != p.device_name {
                                st.device_name = p.device_name;
                                changed = true;
                            }
                        }
                    }
                }
                if changed {
                    sync_peers_to_app_state(
                        my_virtual_ip,
                        &peers,
                        &neighbor_map,
                        max_hops_atomic.load(AtomicOrdering::Relaxed),
                        &opts.app_state,
                    )
                    .await;
                }
            }
            SignalMsg::PeerConfig {
                virtual_ip,
                no_p2p_forward,
                from,
            } => {
                if from.as_deref() != Some(my_peer_id.as_str()) {
                    if let Ok(vip) = virtual_ip.parse::<Ipv4Addr>() {
                        if let Some(st) = peers.write().await.get_mut(&vip) {
                            st.no_p2p_forward = no_p2p_forward;
                        }
                        if no_p2p_forward {
                            neighbor_map.write().await.remove(&vip);
                        }
                        info!(
                            "[Mesh 配置同步] 成员 {} {} P2P 互助转发",
                            vip,
                            if no_p2p_forward { "已禁止从其节点进行" } else { "已允许" }
                        );
                        sync_peers_to_app_state(
                            my_virtual_ip,
                            &peers,
                            &neighbor_map,
                            max_hops_atomic.load(AtomicOrdering::Relaxed),
                            &opts.app_state,
                        )
                        .await;
                    }
                }
            }
            SignalMsg::RoomConfig {
                no_p2p_forward_all,
                max_mesh_hops,
                preset,
                updated_by,
            } => {
                let clamped_hops = max_mesh_hops.clamp(1, MAX_MESH_HOPS);
                room_no_fwd_all.store(no_p2p_forward_all, AtomicOrdering::Relaxed);
                max_hops_atomic.store(clamped_hops, AtomicOrdering::Relaxed);
                if !preset.is_empty() {
                    let mut cfg = live_punch_cfg.write().await;
                    apply_preset_to_punch_cfg(&mut cfg, &preset);
                    drop(cfg);
                    opts.app_state.update_saved_preset(&preset).await;
                }
                if no_p2p_forward_all {
                    neighbor_map.write().await.clear();
                }
                let eff_no_fwd = is_no_p2p_forward(&local_no_fwd, &room_no_fwd_all);
                {
                    let mut st = opts.app_state.status.write().await;
                    st.no_p2p_forward = eff_no_fwd;
                    st.room_config = Some(RoomConfigSnapshot {
                        no_p2p_forward_all,
                        max_mesh_hops: clamped_hops,
                        preset: preset.clone(),
                        updated_by: updated_by.clone().unwrap_or_default(),
                    });
                }
                info!(
                    "[Mesh 房间配置下发] 已立即应用 Worker 全员配置 (下发者={}): 全员禁止P2P转发={}, 最大接力跳数={}, 打洞档位={}",
                    updated_by.as_deref().unwrap_or("room"),
                    no_p2p_forward_all,
                    clamped_hops,
                    if preset.is_empty() { "保持本机" } else { preset.as_str() }
                );
                broadcast_direct_neighbors(
                    &peers,
                    &ws_tx,
                    &my_peer_id,
                    my_virtual_ip,
                    eff_no_fwd,
                    None,
                )
                .await;
                sync_peers_to_app_state(
                    my_virtual_ip,
                    &peers,
                    &neighbor_map,
                    clamped_hops,
                    &opts.app_state,
                )
                .await;
            }
            SignalMsg::DirectNeighbors {
                virtual_ip,
                direct_ips,
                links,
                from,
                ..
            } => {
                if from.as_deref() != Some(my_peer_id.as_str()) {
                    if let Ok(src_vip) = virtual_ip.parse::<Ipv4Addr>() {
                        let mut edges: HashMap<Ipv4Addr, EdgeMetric> = HashMap::new();
                        if !links.is_empty() {
                            for l in links {
                                if let Ok(nb_ip) = l.ip.parse::<Ipv4Addr>() {
                                    edges.insert(
                                        nb_ip,
                                        EdgeMetric {
                                            rtt_ms: l.rtt_ms.unwrap_or(if l.is_lan { 1.0 } else { 50.0 }),
                                            loss_pct: l.loss_pct,
                                            load_kbps: l.load_kbps,
                                            is_lan: l.is_lan,
                                        },
                                    );
                                }
                            }
                        } else {
                            for s in direct_ips {
                                if let Ok(nb_ip) = s.parse::<Ipv4Addr>() {
                                    edges.insert(
                                        nb_ip,
                                        EdgeMetric {
                                            rtt_ms: 50.0,
                                            loss_pct: 0.0,
                                            load_kbps: 0,
                                            is_lan: false,
                                        },
                                    );
                                }
                            }
                        }
                        neighbor_map.write().await.insert(src_vip, edges);
                    }
                }
            }
            SignalMsg::ForwardsSync {
                virtual_ip,
                forwards,
                from,
                ..
            } => {
                if let Some(sender_id) = from {
                    if sender_id != my_peer_id {
                        opts.app_state
                            .set_remote_forwards(&sender_id, &virtual_ip, forwards)
                            .await;
                    }
                }
            }
            SignalMsg::PunchStatus {
                active_pairs,
                waiting_count,
            } => {
                let mut st = opts.app_state.status.write().await;
                st.active_punch_pairs = active_pairs;
                st.waiting_punch_count = waiting_count;
            }
            SignalMsg::RenamePeer {
                target_peer_id,
                name,
                from,
            } => {
                let clean: String = name.trim().chars().take(32).collect();
                if target_peer_id == my_peer_id {
                    opts.app_state.set_local_device_name(&clean).await;
                    if from.as_deref() != Some(my_peer_id.as_str()) {
                        info!(
                            "[Mesh 改名] 同房间成员 {} 将本机名称修改为: '{}'",
                            from.as_deref().unwrap_or("peer"),
                            clean
                        );
                    }
                } else if let Some(&vip) = id_to_ip.read().await.get(&target_peer_id) {
                    if let Some(st) = peers.write().await.get_mut(&vip) {
                        st.device_name = clean.clone();
                    }
                    info!(
                        "[Mesh 改名] 节点 {} ({}) 名称已更新为: '{}'",
                        vip, target_peer_id, clean
                    );
                    sync_peers_to_app_state(
                        my_virtual_ip,
                        &peers,
                        &neighbor_map,
                        max_hops_atomic.load(AtomicOrdering::Relaxed),
                        &opts.app_state,
                    )
                    .await;
                }
            }
            SignalMsg::PunchGrant { ref peer_id, .. } => {
                if let Some(&vip) = id_to_ip.read().await.get(peer_id) {
                    if let Some(state) = peers.read().await.get(&vip) {
                        let _ = state.sig_tx.send(msg);
                    }
                }
            }
            SignalMsg::Profile { ref from, .. }
            | SignalMsg::PunchReady { ref from, .. }
            | SignalMsg::PunchResult { ref from, .. } => {
                if let Some(sender_id) = from {
                    if let Some(&vip) = id_to_ip.read().await.get(sender_id) {
                        if let Some(state) = peers.read().await.get(&vip) {
                            let _ = state.sig_tx.send(msg);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // Thorough cleanup:
    // 1. Close virtual TUN device FIRST so any blocking reader unblocks immediately.
    tun.close();
    // 2. Abort all child tasks (TUN outbound, relay inbound, ping/status, escort, and all peer punch/recv loops).
    tun_out_handle.abort();
    relay_in_handle.abort();
    status_handle.abort();
    escort_handle.abort();
    {
        let mut tasks = peer_tasks.lock().await;
        for (_, h) in tasks.drain() {
            h.abort();
        }
    }
    // 3. Send clean WebSocket Close frame before dropping ws_tx so Cloudflare Worker fires webSocketClose immediately.
    let _ = ws_tx.send(Message::Close(None));
    tokio::time::sleep(Duration::from_millis(80)).await;
    drop(ws_tx);
    {
        let mut st = opts.app_state.status.write().await;
        st.running = false;
        st.my_virtual_ip.clear();
        st.my_peer_id.clear();
        st.peers.clear();
        st.topology_edges.clear();
        st.topology_hop_paths.clear();
        st.active_punch_pairs.clear();
        st.waiting_punch_count = 0;
        st.room_config = None;
    }
    opts.app_state.clear_remote_forwards().await;
    if stopped_by_user {
        info!("Mesh VPN 已安全停止并释放虚拟网卡与信令连接");
        Ok(())
    } else {
        Err(anyhow!("Signaling WebSocket disconnected"))
    }
}

async fn broadcast_local_forwards(
    app_state: &Arc<AppState>,
    ws_tx: &mpsc::UnboundedSender<Message>,
    my_peer_id: &str,
    my_virtual_ip: Ipv4Addr,
    to: Option<String>,
) {
    let forwards = app_state.local_shared_forwards().await;
    let msg = SignalMsg::ForwardsSync {
        virtual_ip: my_virtual_ip.to_string(),
        forwards,
        to,
        from: Some(my_peer_id.to_string()),
    };
    if let Ok(json) = serde_json::to_string(&msg) {
        let _ = ws_tx.send(Message::Text(json));
    }
}

async fn broadcast_direct_neighbors(
    peers: &PeerTable,
    ws_tx: &mpsc::UnboundedSender<Message>,
    my_peer_id: &str,
    my_virtual_ip: Ipv4Addr,
    no_p2p_forward: bool,
    to: Option<String>,
) {
    let (direct_ips, links): (Vec<String>, Vec<NeighborLink>) = if no_p2p_forward {
        // Do not advertise any transit links so other peers never route multi-hop traffic through us
        (Vec::new(), Vec::new())
    } else {
        let guard = peers.read().await;
        let mut ips = Vec::new();
        let mut ls = Vec::new();
        for st in guard.values() {
            if let PeerRoute::DirectUdp { peer_addr, .. } = st.route {
                let ip_s = st.virtual_ip.to_string();
                ips.push(ip_s.clone());
                ls.push(NeighborLink {
                    ip: ip_s,
                    rtt_ms: st.rtt_ms,
                    loss_pct: peer_loss_pct(st),
                    load_kbps: st.load_kbps,
                    is_lan: is_lan_socket_addr(peer_addr),
                });
            }
        }
        (ips, ls)
    };
    let msg = SignalMsg::DirectNeighbors {
        virtual_ip: my_virtual_ip.to_string(),
        direct_ips,
        links,
        to,
        from: Some(my_peer_id.to_string()),
    };
    if let Ok(json) = serde_json::to_string(&msg) {
        let _ = ws_tx.send(Message::Text(json));
    }
}

fn route_display(route: &PeerRoute) -> (&'static str, String) {
    match route {
        PeerRoute::DirectUdp {
            peer_addr,
            strategy,
            ..
        } => ("DIRECT", format!("{} -> {}", strategy, peer_addr)),
        PeerRoute::Relay => ("RELAY", "Cloudflare Worker WSS".to_string()),
        PeerRoute::Queued => ("QUEUED", "等待信令优先级排队...".to_string()),
        PeerRoute::Punching => ("PUNCHING", "正在执行 NAT4 打洞...".to_string()),
        PeerRoute::LanForwardPaused => ("HOP", "同局域网转发 (免打洞·保护路由表)".to_string()),
        PeerRoute::Failed(reason) => ("FAILED", reason.clone()),
    }
}

async fn sync_peers_to_app_state(
    my_virtual_ip: Ipv4Addr,
    peers: &PeerTable,
    neighbor_map: &NeighborMap,
    max_hops: u8,
    app_state: &Arc<AppState>,
) {
    let guard = peers.read().await;
    let nb_guard = neighbor_map.read().await;
    let mut snaps: Vec<PeerSnapshot> = guard
        .values()
        .map(|p| {
            let (link_mode, strategy, endpoint) = match &p.route {
                PeerRoute::DirectUdp {
                    peer_addr,
                    strategy,
                    ..
                } => ("DIRECT".to_string(), strategy.clone(), peer_addr.to_string()),
                other => {
                    if let Some(route_info) = compute_mesh_route(
                        my_virtual_ip,
                        &guard,
                        &nb_guard,
                        p.virtual_ip,
                        max_hops.clamp(1, MAX_MESH_HOPS),
                    ) {
                        if route_info.wan_hops <= 1 {
                            (
                                "HOP".to_string(),
                                "P2P-LanHop".to_string(),
                                format!(
                                    "经由 {} ({}跳·同局域网免打洞)",
                                    route_info.first_hop, route_info.total_hops
                                ),
                            )
                        } else {
                            (
                                "HOP".to_string(),
                                "P2P-MultiHop".to_string(),
                                format!("经由 {} ({}跳)", route_info.first_hop, route_info.total_hops),
                            )
                        }
                    } else {
                        match other {
                            PeerRoute::Relay => (
                                "RELAY".to_string(),
                                "WSS-Relay".to_string(),
                                "Worker".to_string(),
                            ),
                            PeerRoute::Queued | PeerRoute::LanForwardPaused => (
                                "QUEUED".to_string(),
                                "等待信令优先级排队".to_string(),
                                "-".to_string(),
                            ),
                            PeerRoute::Punching => (
                                "PUNCHING".to_string(),
                                format!("正在打通 {} ↔ {}", my_virtual_ip, p.virtual_ip),
                                "-".to_string(),
                            ),
                            PeerRoute::Failed(reason) => {
                                ("FAILED".to_string(), reason.clone(), "-".to_string())
                            }
                            PeerRoute::DirectUdp { .. } => unreachable!(),
                        }
                    }
                }
            };
            let loss_pct = if p.ping_sent > 0 {
                let lost = p.ping_sent.saturating_sub(p.ping_recv);
                (lost as f64 / p.ping_sent as f64) * 100.0
            } else {
                0.0
            };
            PeerSnapshot {
                peer_id: p.peer_id.clone(),
                device_name: p.device_name.clone(),
                virtual_ip: p.virtual_ip.to_string(),
                link_mode,
                strategy,
                endpoint,
                rtt_ms: p.rtt_ms,
                ping_sent: p.ping_sent,
                ping_recv: p.ping_recv,
                loss_pct,
                no_p2p_forward: p.no_p2p_forward,
                speed_testing: p.speed_testing,
                speed_up_mbps: p.speed_up_mbps,
                speed_down_mbps: p.speed_down_mbps,
                speed_note: p.speed_note.clone(),
            }
        })
        .collect();
    snaps.sort_by(|a, b| a.virtual_ip.cmp(&b.virtual_ip));

    // Build deduplicated undirected topology edge list (local direct links + remote neighbor links)
    let mut edge_map: HashMap<(Ipv4Addr, Ipv4Addr), TopologyEdge> = HashMap::new();
    for (&vip, st) in guard.iter() {
        if let PeerRoute::DirectUdp { peer_addr, .. } = st.route {
            let key = if my_virtual_ip < vip {
                (my_virtual_ip, vip)
            } else {
                (vip, my_virtual_ip)
            };
            edge_map.insert(
                key,
                TopologyEdge {
                    from_ip: key.0.to_string(),
                    to_ip: key.1.to_string(),
                    rtt_ms: st.rtt_ms,
                    is_lan: is_lan_socket_addr(peer_addr),
                },
            );
        }
    }
    for (&src_vip, edges) in nb_guard.iter() {
        if src_vip != my_virtual_ip && !guard.contains_key(&src_vip) {
            continue;
        }
        for (&dst_vip, metric) in edges.iter() {
            if dst_vip != my_virtual_ip && !guard.contains_key(&dst_vip) {
                continue;
            }
            let key = if src_vip < dst_vip {
                (src_vip, dst_vip)
            } else {
                (dst_vip, src_vip)
            };
            edge_map.entry(key).or_insert(TopologyEdge {
                from_ip: key.0.to_string(),
                to_ip: key.1.to_string(),
                rtt_ms: Some(metric.rtt_ms),
                is_lan: metric.is_lan,
            });
        }
    }
    let mut topo_edges: Vec<TopologyEdge> = edge_map.into_values().collect();
    topo_edges.sort_by(|a, b| a.from_ip.cmp(&b.from_ip).then_with(|| a.to_ip.cmp(&b.to_ip)));

    // Build explicit multi-hop forwarding paths (`my_vip -> relay1 -> ... -> target_ip`) for HOP peers
    let mut hop_paths: Vec<TopologyHopPath> = Vec::new();
    for (&vip, st) in guard.iter() {
        if matches!(st.route, PeerRoute::DirectUdp { .. }) {
            continue;
        }
        if let Some((info, path)) = compute_mesh_route_with_path(
            my_virtual_ip,
            &guard,
            &nb_guard,
            vip,
            max_hops.clamp(1, MAX_MESH_HOPS),
        ) {
            if path.len() >= 3 {
                hop_paths.push(TopologyHopPath {
                    target_ip: vip.to_string(),
                    hops: path.into_iter().map(|ip| ip.to_string()).collect(),
                    is_lan_hop: info.wan_hops <= 1,
                });
            }
        }
    }
    hop_paths.sort_by(|a, b| a.target_ip.cmp(&b.target_ip));

    let mut st_w = app_state.status.write().await;
    st_w.peers = snaps;
    st_w.topology_edges = topo_edges;
    st_w.topology_hop_paths = hop_paths;
}

async fn send_ip_packet(
    state: &PeerState,
    ip_pkt: &[u8],
    cipher: &E2eeCipher,
    ws_tx: &mpsc::UnboundedSender<Message>,
    enable_relay: bool,
) {
    let frame = encode_encrypted_frame(cipher, FrameType::IpPacket, state.session_id, ip_pkt);
    match &state.route {
        PeerRoute::DirectUdp {
            socket, peer_addr, ..
        } => {
            state
                .bytes_window
                .fetch_add(ip_pkt.len() as u64, AtomicOrdering::Relaxed);
            let _ = socket.send_to(&frame, *peer_addr).await;
        }
        PeerRoute::Relay => {
            if enable_relay {
                let _ = ws_tx.send(Message::Binary(frame));
            }
        }
        PeerRoute::Queued | PeerRoute::Punching | PeerRoute::LanForwardPaused | PeerRoute::Failed(_) => {}
    }
}

async fn send_mesh_ip_packet(
    via_state: &PeerState,
    ttl: u8,
    ip_pkt: &[u8],
    cipher: &E2eeCipher,
) {
    if ttl == 0 {
        return;
    }
    if let PeerRoute::DirectUdp {
        socket, peer_addr, ..
    } = &via_state.route
    {
        let mut payload = Vec::with_capacity(1 + ip_pkt.len());
        payload.push(ttl);
        payload.extend_from_slice(ip_pkt);
        let frame = encode_encrypted_frame(cipher, FrameType::MeshIp, via_state.session_id, &payload);
        via_state
            .bytes_window
            .fetch_add(ip_pkt.len() as u64, AtomicOrdering::Relaxed);
        let _ = socket.send_to(&frame, *peer_addr).await;
    }
}

async fn resolve_next_hop_udp(
    my_vip: Ipv4Addr,
    peers: &PeerTable,
    neighbor_map: &NeighborMap,
    dst_vip: Ipv4Addr,
    max_hops: u8,
) -> Option<(crate::transport::DirectTransport, SocketAddr, u64)> {
    let guard = peers.read().await;
    if let Some(st) = guard.get(&dst_vip) {
        if let PeerRoute::DirectUdp {
            socket, peer_addr, ..
        } = &st.route
        {
            return Some((socket.clone(), *peer_addr, st.session_id));
        }
    }
    let nb_guard = neighbor_map.read().await;
    if let Some(info) = compute_mesh_route(
        my_vip,
        &guard,
        &nb_guard,
        dst_vip,
        max_hops.clamp(1, MAX_MESH_HOPS),
    ) {
        if let Some(via_st) = guard.get(&info.first_hop) {
            if let PeerRoute::DirectUdp {
                socket, peer_addr, ..
            } = &via_st.route
            {
                return Some((socket.clone(), *peer_addr, via_st.session_id));
            }
        }
    }
    None
}

fn build_speed_ctrl_payload(
    ttl: u8,
    src_vip: Ipv4Addr,
    dst_vip: Ipv4Addr,
    test_id: u32,
    cmd: u8,
    val_u64: u64,
    dur_ms: u32,
) -> [u8; 26] {
    let mut pl = [0u8; 26];
    pl[0] = ttl;
    pl[1..5].copy_from_slice(&src_vip.octets());
    pl[5..9].copy_from_slice(&dst_vip.octets());
    pl[9..13].copy_from_slice(&test_id.to_be_bytes());
    pl[13] = cmd;
    pl[14..22].copy_from_slice(&val_u64.to_be_bytes());
    pl[22..26].copy_from_slice(&dur_ms.to_be_bytes());
    pl
}

#[allow(clippy::too_many_arguments)]
fn spawn_speed_test_task(
    my_vip: Ipv4Addr,
    target_vip: Ipv4Addr,
    peers: PeerTable,
    neighbor_map: NeighborMap,
    cipher: E2eeCipher,
    max_hops_atomic: Arc<AtomicU8>,
    speed_hub: SharedSpeedHub,
    app_state: Arc<AppState>,
) {
    tokio::spawn(async move {
        let cur_max_hops = max_hops_atomic.load(AtomicOrdering::Relaxed).clamp(1, MAX_MESH_HOPS);
        if resolve_next_hop_udp(my_vip, &peers, &neighbor_map, target_vip, cur_max_hops)
            .await
            .is_none()
        {
            if let Some(st) = peers.write().await.get_mut(&target_vip) {
                st.speed_testing = false;
                st.speed_note = "节点未连通".to_string();
            }
            sync_peers_to_app_state(my_vip, &peers, &neighbor_map, cur_max_hops, &app_state).await;
            return;
        }

        let test_id: u32 = rand::random();
        let (rep_tx, mut rep_rx) = mpsc::unbounded_channel::<(u32, u8, u64, u32)>();
        {
            let mut hub = speed_hub.lock().await;
            if hub.active_initiator_test.is_some() {
                warn!("[Mesh 测速] 已有正在进行的带宽测速，请等待当前测速完成");
                return;
            }
            hub.active_initiator_test = Some(test_id);
            hub.report_tx = Some(rep_tx);
            hub.local_download_rx = Some(SpeedRxCounter {
                test_id,
                bytes: 0,
                first_at: None,
                last_at: None,
            });
        }

        if let Some(st) = peers.write().await.get_mut(&target_vip) {
            st.speed_testing = true;
            st.speed_note = "测速中 (上行)...".to_string();
        }
        sync_peers_to_app_state(my_vip, &peers, &neighbor_map, cur_max_hops, &app_state).await;
        info!(
            "[Mesh 测速] 开始测试 本机({}) ↔ {} 上下行带宽 (test_id={:08x})...",
            my_vip, target_vip, test_id
        );

        let start_pl = build_speed_ctrl_payload(
            cur_max_hops,
            my_vip,
            target_vip,
            test_id,
            SPEED_CMD_START_UPLOAD,
            SPEED_PHASE_DURATION_MS,
            0,
        );
        for _ in 0..3 {
            if let Some((sock, addr, sid)) =
                resolve_next_hop_udp(my_vip, &peers, &neighbor_map, target_vip, cur_max_hops).await
            {
                let pkt = encode_encrypted_frame(&cipher, FrameType::SpeedCtrl, sid, &start_pl);
                let _ = sock.send_to(&pkt, addr).await;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        if let Some((sock, addr, sid)) =
            resolve_next_hop_udp(my_vip, &peers, &neighbor_map, target_vip, cur_max_hops).await
        {
            let mut data_pl = vec![0x5Au8; 18 + SPEED_PKT_DATA_LEN];
            data_pl[0] = cur_max_hops;
            data_pl[1..5].copy_from_slice(&my_vip.octets());
            data_pl[5..9].copy_from_slice(&target_vip.octets());
            data_pl[9..13].copy_from_slice(&test_id.to_be_bytes());
            data_pl[13] = 1;
            let deadline = Instant::now() + Duration::from_millis(SPEED_PHASE_DURATION_MS);
            let mut seq: u32 = 0;
            while Instant::now() < deadline {
                for _ in 0..16 {
                    data_pl[14..18].copy_from_slice(&seq.to_be_bytes());
                    seq = seq.wrapping_add(1);
                    let pkt = encode_encrypted_frame(&cipher, FrameType::SpeedData, sid, &data_pl);
                    let _ = sock.send_to(&pkt, addr).await;
                }
                tokio::task::yield_now().await;
                if seq % 64 == 0 {
                    tokio::time::sleep(Duration::from_micros(200)).await;
                }
            }
        }

        let end_pl = build_speed_ctrl_payload(
            cur_max_hops,
            my_vip,
            target_vip,
            test_id,
            SPEED_CMD_END_UPLOAD,
            0,
            0,
        );
        for _ in 0..3 {
            if let Some((sock, addr, sid)) =
                resolve_next_hop_udp(my_vip, &peers, &neighbor_map, target_vip, cur_max_hops).await
            {
                let pkt = encode_encrypted_frame(&cipher, FrameType::SpeedCtrl, sid, &end_pl);
                let _ = sock.send_to(&pkt, addr).await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let mut up_mbps: Option<f64> = None;
        let up_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < up_deadline {
            let rem = up_deadline.saturating_duration_since(Instant::now());
            match timeout(rem, rep_rx.recv()).await {
                Ok(Some((tid, cmd, val, dur_ms))) if tid == test_id && cmd == SPEED_CMD_UPLOAD_REPORT => {
                    let secs = (dur_ms.max(100) as f64) / 1000.0;
                    up_mbps = Some((val as f64 * 8.0) / secs / 1_000_000.0);
                    break;
                }
                Ok(Some(_)) => continue,
                _ => break,
            }
        }

        if let Some(st) = peers.write().await.get_mut(&target_vip) {
            if up_mbps.is_some() {
                st.speed_up_mbps = up_mbps;
            }
            st.speed_note = "测速中 (下行)...".to_string();
        }
        sync_peers_to_app_state(my_vip, &peers, &neighbor_map, cur_max_hops, &app_state).await;

        let dn_deadline = Instant::now() + Duration::from_millis(3800);
        while Instant::now() < dn_deadline {
            let rem = dn_deadline.saturating_duration_since(Instant::now());
            match timeout(rem, rep_rx.recv()).await {
                Ok(Some((tid, cmd, _, _))) if tid == test_id && cmd == SPEED_CMD_END_DOWNLOAD => {
                    break;
                }
                Ok(Some(_)) => continue,
                _ => break,
            }
        }

        let down_mbps: Option<f64> = {
            let mut hub = speed_hub.lock().await;
            hub.active_initiator_test = None;
            hub.report_tx = None;
            hub.local_download_rx.take().and_then(|c| {
                if c.bytes == 0 {
                    return None;
                }
                let dur_ms = match (c.first_at, c.last_at) {
                    (Some(a), Some(b)) => b.saturating_duration_since(a).as_millis().max(100) as u64,
                    _ => SPEED_PHASE_DURATION_MS,
                };
                Some((c.bytes as f64 * 8.0) / (dur_ms as f64 / 1000.0) / 1_000_000.0)
            })
        };

        if let Some(st) = peers.write().await.get_mut(&target_vip) {
            st.speed_testing = false;
            if up_mbps.is_some() || down_mbps.is_some() {
                st.speed_up_mbps = up_mbps;
                st.speed_down_mbps = down_mbps;
                st.speed_note.clear();
            } else {
                st.speed_note = "测速超时(请确认对端已升级新版)".to_string();
            }
        }
        sync_peers_to_app_state(my_vip, &peers, &neighbor_map, cur_max_hops, &app_state).await;
        info!(
            "[Mesh 测速] 完成 本机({}) ↔ {} | 上行: {} | 下行: {}",
            my_vip,
            target_vip,
            up_mbps
                .map(|v| format!("{:.2} Mbps", v))
                .unwrap_or_else(|| "超时".to_string()),
            down_mbps
                .map(|v| format!("{:.2} Mbps", v))
                .unwrap_or_else(|| "超时".to_string()),
        );
    });
}

#[allow(clippy::too_many_arguments)]
async fn handle_control_cmd(
    cmd: ControlCmd,
    my_peer_id: &str,
    my_virtual_ip: Ipv4Addr,
    peers: &PeerTable,
    neighbor_map: &NeighborMap,
    ws_tx: &mpsc::UnboundedSender<Message>,
    cipher: &E2eeCipher,
    local_no_fwd: &Arc<AtomicBool>,
    room_no_fwd_all: &Arc<AtomicBool>,
    max_hops_atomic: &Arc<AtomicU8>,
    live_punch_cfg: &Arc<RwLock<PunchConfig>>,
    speed_hub: &SharedSpeedHub,
    app_state: &Arc<AppState>,
) {
    match cmd {
        ControlCmd::SetLocalNoForward(val) => {
            local_no_fwd.store(val, AtomicOrdering::Relaxed);
            let eff = is_no_p2p_forward(local_no_fwd, room_no_fwd_all);
            app_state.status.write().await.no_p2p_forward = eff;
            if let Ok(json) = serde_json::to_string(&SignalMsg::PeerConfig {
                virtual_ip: my_virtual_ip.to_string(),
                no_p2p_forward: val,
                from: Some(my_peer_id.to_string()),
            }) {
                let _ = ws_tx.send(Message::Text(json));
            }
            broadcast_direct_neighbors(peers, ws_tx, my_peer_id, my_virtual_ip, eff, None).await;
            info!(
                "[Mesh 热更新] 本机 P2P 转发已立即切换为: {}",
                if eff { "禁止(不替他人接力)" } else { "允许" }
            );
        }
        ControlCmd::SetLiveConfig {
            preset,
            disable_ipv6,
            disable_upnp,
            no_p2p_forward,
        } => {
            {
                let mut cfg = live_punch_cfg.write().await;
                apply_preset_to_punch_cfg(&mut cfg, &preset);
                cfg.disable_ipv6 = disable_ipv6;
                cfg.disable_upnp = disable_upnp;
            }
            let prev_local = local_no_fwd.swap(no_p2p_forward, AtomicOrdering::Relaxed);
            let eff = is_no_p2p_forward(local_no_fwd, room_no_fwd_all);
            app_state.status.write().await.no_p2p_forward = eff;
            if prev_local != no_p2p_forward {
                if let Ok(json) = serde_json::to_string(&SignalMsg::PeerConfig {
                    virtual_ip: my_virtual_ip.to_string(),
                    no_p2p_forward,
                    from: Some(my_peer_id.to_string()),
                }) {
                    let _ = ws_tx.send(Message::Text(json));
                }
                broadcast_direct_neighbors(peers, ws_tx, my_peer_id, my_virtual_ip, eff, None)
                    .await;
            }
            info!(
                "[Mesh 热更新] 已立即应用配置: 档位={}, IPv6={}, UPnP={}, 禁止P2P转发={}",
                preset, !disable_ipv6, !disable_upnp, eff
            );
        }
        ControlCmd::PushRoomConfig {
            no_p2p_forward_all,
            max_mesh_hops,
            preset,
        } => {
            if let Ok(json) = serde_json::to_string(&SignalMsg::RoomConfig {
                no_p2p_forward_all,
                max_mesh_hops: max_mesh_hops.clamp(1, MAX_MESH_HOPS),
                preset: preset.clone(),
                updated_by: Some(my_peer_id.to_string()),
            }) {
                let _ = ws_tx.send(Message::Text(json));
                info!(
                    "[Mesh 房间配置下发] 已向 Cloudflare Worker 推送全员配置: 全员禁止P2P转发={}, 最大跳数={}, 档位={}",
                    no_p2p_forward_all, max_mesh_hops, preset
                );
            }
        }
        ControlCmd::RunSpeedTest { target_ip } => {
            if let Ok(target_vip) = target_ip.parse::<Ipv4Addr>() {
                if target_vip != my_virtual_ip {
                    spawn_speed_test_task(
                        my_virtual_ip,
                        target_vip,
                        peers.clone(),
                        neighbor_map.clone(),
                        cipher.clone(),
                        max_hops_atomic.clone(),
                        speed_hub.clone(),
                        app_state.clone(),
                    );
                }
            }
        }
        ControlCmd::ManualPunch { target_ip } => {
            if let Ok(target_vip) = target_ip.parse::<Ipv4Addr>() {
                let guard = peers.read().await;
                if let Some(st) = guard.get(&target_vip) {
                    if !matches!(st.route, PeerRoute::DirectUdp { .. }) {
                        st.force_punch.store(true, AtomicOrdering::SeqCst);
                        st.manual_wake.notify_one();
                        info!(
                            "[Mesh {}] 收到手动打洞指令，立即发起直连打洞尝试...",
                            target_vip
                        );
                    }
                }
            }
        }
        ControlCmd::RenamePeer {
            target_peer_id,
            name,
        } => {
            let clean: String = name.trim().chars().take(32).collect();
            if let Ok(json) = serde_json::to_string(&SignalMsg::RenamePeer {
                target_peer_id: target_peer_id.clone(),
                name: clean.clone(),
                from: Some(my_peer_id.to_string()),
            }) {
                let _ = ws_tx.send(Message::Text(json));
                info!(
                    "[Mesh 改名] 已向房间同步设备名称: peer={} -> '{}'",
                    target_peer_id, clean
                );
            }
        }
    }
}

/// RAII guard that keeps `active_punching = true` only while a heavy punch is running.
struct ActivePunchGuard(Arc<AtomicBool>);
impl ActivePunchGuard {
    fn enter(flag: &Arc<AtomicBool>) -> Self {
        flag.store(true, AtomicOrdering::Relaxed);
        Self(flag.clone())
    }
}
impl Drop for ActivePunchGuard {
    fn drop(&mut self) {
        self.0.store(false, AtomicOrdering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
async fn register_and_punch_peer(
    my_peer_id: String,
    my_virtual_ip: Ipv4Addr,
    remote_peer_id: String,
    remote_device_name: String,
    remote_vip: Ipv4Addr,
    remote_no_p2p_forward: bool,
    peers: PeerTable,
    id_to_ip: PeerIdIndex,
    neighbor_map: NeighborMap,
    peer_tasks: Arc<Mutex<HashMap<String, JoinHandle<()>>>>,
    ws_tx: mpsc::UnboundedSender<Message>,
    tx_to_os: mpsc::UnboundedSender<Vec<u8>>,
    cipher: E2eeCipher,
    stun_servers: Vec<String>,
    live_punch_cfg: Arc<RwLock<PunchConfig>>,
    enable_relay: bool,
    local_no_fwd: Arc<AtomicBool>,
    room_no_fwd_all: Arc<AtomicBool>,
    max_hops_atomic: Arc<AtomicU8>,
    punch_sem: Arc<Semaphore>,
    active_punching: Arc<AtomicBool>,
    speed_hub: SharedSpeedHub,
    app_state: Arc<AppState>,
) {
    if id_to_ip.read().await.contains_key(&remote_peer_id) {
        return;
    }

    let session_id = pair_session_id(&my_peer_id, &remote_peer_id);
    let (sig_tx, mut sig_rx) = mpsc::unbounded_channel::<SignalMsg>();
    let force_punch = Arc::new(AtomicBool::new(false));
    let manual_wake = Arc::new(Notify::new());

    {
        id_to_ip
            .write()
            .await
            .insert(remote_peer_id.clone(), remote_vip);
        peers.write().await.insert(
            remote_vip,
            PeerState {
                peer_id: remote_peer_id.clone(),
                device_name: remote_device_name,
                virtual_ip: remote_vip,
                session_id,
                route: if enable_relay {
                    PeerRoute::Relay
                } else {
                    PeerRoute::Queued
                },
                rtt_ms: None,
                ping_sent: 0,
                ping_recv: 0,
                bytes_window: Arc::new(AtomicU64::new(0)),
                load_kbps: 0,
                no_p2p_forward: remote_no_p2p_forward,
                speed_testing: false,
                speed_up_mbps: None,
                speed_down_mbps: None,
                speed_note: String::new(),
                force_punch: force_punch.clone(),
                manual_wake: manual_wake.clone(),
                sig_tx,
            },
        );
    }

    let init_preset_label = preset_cn_label(&*live_punch_cfg.read().await);
    info!(
        "[Mesh] 新节点上线: {} (peer={}) -> 开始{}模式 NAT4 打洞...",
        remote_vip, remote_peer_id, init_preset_label
    );

    let remote_peer_id_key = remote_peer_id.clone();
    let task_handle = tokio::spawn(async move {
        let is_initiator = my_peer_id < remote_peer_id;
        let mut attempt = 0u32;
        let mut history_samples: Vec<SocketAddr> = Vec::new();
        let mut last_good_profile: Option<NatProfile> = None;
        let mut was_lan_paused = false;

        loop {
            // Exit cleanly ONLY when server (PeerLeft / 5s PeersSync) removes this peer
            if !peers.read().await.contains_key(&remote_vip) {
                return;
            }
            let cur_max_hops = max_hops_atomic.load(AtomicOrdering::Relaxed);
            let manual_forced = force_punch.swap(false, AtomicOrdering::SeqCst);
            let mut granted_during_pause = false;
            // Mesh hop-coverage protection: if ANY P2P forwarding path within `max_hops` already reaches
            // this peer, skip redundant automatic NAT4 punching (only punch uncovered peers, or when manually clicked!)
            if !manual_forced {
                if let Some(covered_route) = mesh_covered_route(
                    my_virtual_ip,
                    &peers,
                    &neighbor_map,
                    remote_vip,
                    cur_max_hops,
                )
                .await
                {
                    if !was_lan_paused {
                        was_lan_paused = true;
                        let kind = if covered_route.wan_hops <= 1 {
                            "同局域网转发"
                        } else {
                            "P2P 成员转发"
                        };
                        info!(
                            "[Mesh {}] 检测到{}链路已在 {} 跳范围内覆盖 (经由 {}，{}跳)，暂停自动打洞以保护路由器 NAT 表 (可在面板点击「手动打洞」强制直连)",
                            remote_vip, kind, cur_max_hops, covered_route.first_hop, covered_route.total_hops
                        );
                        if let Ok(json) = serde_json::to_string(&SignalMsg::PunchDone {
                            peer_id: remote_peer_id.clone(),
                            success: false,
                            from: Some(my_peer_id.clone()),
                        }) {
                            let _ = ws_tx.send(Message::Text(json));
                        }
                    }
                    if let Some(st) = peers.write().await.get_mut(&remote_vip) {
                        if !enable_relay && !matches!(st.route, PeerRoute::DirectUdp { .. }) {
                            st.route = PeerRoute::LanForwardPaused;
                        }
                    }
                    sync_peers_to_app_state(
                        my_virtual_ip,
                        &peers,
                        &neighbor_map,
                        cur_max_hops,
                        &app_state,
                    )
                    .await;
                    tokio::select! {
                        _ = manual_wake.notified() => {}
                        msg = timeout(Duration::from_secs(3), sig_rx.recv()) => {
                            if let Ok(Some(SignalMsg::PunchGrant { .. })) = msg {
                                info!(
                                    "[Mesh {}] 对端发起了手动/同步打洞请求，临时配合执行 1 轮打洞",
                                    remote_vip
                                );
                                granted_during_pause = true;
                            }
                        }
                    }
                    if !granted_during_pause {
                        continue;
                    }
                } else if was_lan_paused {
                    was_lan_paused = false;
                    attempt = 0;
                    info!(
                        "[Mesh {}] P2P 成员转发覆盖链路已失效，自动恢复 NAT4 打洞...",
                        remote_vip
                    );
                }
            } else {
                was_lan_paused = false;
            }

            attempt += 1;
            let punch_cfg = live_punch_cfg.read().await.clone();
            if attempt > 1 {
                info!(
                    "[Mesh {}] 第 {} 轮自动重新打洞启动 (当前档位: {}，等待排队列并刷新 NAT 端口)...",
                    remote_vip,
                    attempt,
                    preset_cn_label(&punch_cfg)
                );
                if let Some(st) = peers.write().await.get_mut(&remote_vip) {
                    if !enable_relay {
                        st.route = PeerRoute::Punching;
                    }
                }
                sync_peers_to_app_state(
                    my_virtual_ip,
                    &peers,
                    &neighbor_map,
                    cur_max_hops,
                    &app_state,
                )
                .await;
            }

            let mut early_remote_profile: Option<NatProfile> = None;
            if !granted_during_pause {
                if let Some(st) = peers.write().await.get_mut(&remote_vip) {
                    if !enable_relay && !matches!(st.route, PeerRoute::DirectUdp { .. }) {
                        st.route = PeerRoute::Queued;
                    }
                }
                sync_peers_to_app_state(
                    my_virtual_ip,
                    &peers,
                    &neighbor_map,
                    cur_max_hops,
                    &app_state,
                )
                .await;
                if let Ok(json) = serde_json::to_string(&SignalMsg::PunchRequest {
                    target: remote_peer_id.clone(),
                    from: Some(my_peer_id.clone()),
                }) {
                    let _ = ws_tx.send(Message::Text(json));
                }
                let mut waited_ticks = 0u32;
                let mut skipped_for_lan = false;
                loop {
                    if !peers.read().await.contains_key(&remote_vip) {
                        return;
                    }
                    if !manual_forced
                        && mesh_covered_route(
                            my_virtual_ip,
                            &peers,
                            &neighbor_map,
                            remote_vip,
                            max_hops_atomic.load(AtomicOrdering::Relaxed),
                        )
                        .await
                        .is_some()
                    {
                        skipped_for_lan = true;
                        break;
                    }
                    match timeout(Duration::from_secs(3), sig_rx.recv()).await {
                        Ok(Some(SignalMsg::PunchGrant {
                            priority,
                            queue_remaining,
                            ..
                        })) => {
                            if !manual_forced
                                && mesh_covered_route(
                                    my_virtual_ip,
                                    &peers,
                                    &neighbor_map,
                                    remote_vip,
                                    max_hops_atomic.load(AtomicOrdering::Relaxed),
                                )
                                .await
                                .is_some()
                            {
                                if let Ok(json) = serde_json::to_string(&SignalMsg::PunchDone {
                                    peer_id: remote_peer_id.clone(),
                                    success: false,
                                    from: Some(my_peer_id.clone()),
                                }) {
                                    let _ = ws_tx.send(Message::Text(json));
                                }
                                skipped_for_lan = true;
                                break;
                            }
                            info!(
                                "[Mesh {}] 收到 Worker 信令调度许可 (优先级={}, 队列剩余={})，开始同步打洞",
                                remote_vip, priority, queue_remaining
                            );
                            break;
                        }
                        Ok(Some(SignalMsg::Profile { profile, .. })) => {
                            early_remote_profile = Some(profile);
                            break;
                        }
                        Ok(Some(_)) => continue,
                        Ok(None) => return,
                        Err(_) => {
                            waited_ticks += 1;
                            if waited_ticks >= 20 {
                                break;
                            }
                            if waited_ticks % 6 == 0 {
                                if let Ok(json) = serde_json::to_string(&SignalMsg::PunchRequest {
                                    target: remote_peer_id.clone(),
                                    from: Some(my_peer_id.clone()),
                                }) {
                                    let _ = ws_tx.send(Message::Text(json));
                                }
                            }
                        }
                    }
                }
                if skipped_for_lan {
                    continue;
                }
            }

            // Acquire global punch semaphore so only 1 peer blasts NAT sockets at a time
            // (prevents CGNAT/router conntrack exhaustion, STUN Unknown failures & WS drops)
            let _punch_permit = match punch_sem.acquire().await {
                Ok(p) => p,
                Err(_) => return,
            };
            if !peers.read().await.contains_key(&remote_vip) {
                return;
            }
            if let Some(st) = peers.write().await.get_mut(&remote_vip) {
                if !enable_relay {
                    st.route = PeerRoute::Punching;
                }
            }
            sync_peers_to_app_state(
                my_virtual_ip,
                &peers,
                &neighbor_map,
                max_hops_atomic.load(AtomicOrdering::Relaxed),
                &app_state,
            )
            .await;

            // Drain any stale signaling messages from a previous attempt
            while sig_rx.try_recv().is_ok() {}

            let sock_v4 = match bind_reusable_udp("0.0.0.0:0".parse().unwrap()) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    warn!("[Mesh {}] bind v4 failed: {}", remote_vip, e);
                    drop(_punch_permit);
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    continue;
                }
            };
            let sock_v6 = if !punch_cfg.disable_ipv6 {
                bind_reusable_udp("[::]:0".parse().unwrap())
                    .ok()
                    .map(Arc::new)
            } else {
                None
            };

            let mut local_profile = build_nat_profile(
                &sock_v4,
                sock_v6.as_deref(),
                &stun_servers,
                !punch_cfg.disable_upnp,
            )
            .await;
            local_profile.punch_tier = if punch_cfg.birthday_sockets >= 1024 {
                3
            } else if punch_cfg.birthday_sockets <= 256 {
                1
            } else {
                2
            };
            merge_nat_samples(&mut local_profile, &mut history_samples, 32);
            // If STUN transiently failed due to NAT pressure, fall back to our last known good IPv4 profile
            if local_profile.public_ipv4.is_none() {
                if let Some(ref prev) = last_good_profile {
                    local_profile.public_ipv4 = prev.public_ipv4.clone();
                    local_profile.last_public_port = prev.last_public_port;
                    local_profile.nat_type = prev.nat_type.clone();
                    if local_profile.samples.is_empty() {
                        local_profile.samples = prev.samples.clone();
                    }
                }
            } else {
                last_good_profile = Some(local_profile.clone());
                let (nat_tier, has_ipv6) = nat_profile_tier(&local_profile);
                if let Ok(json) = serde_json::to_string(&SignalMsg::PeerNatInfo {
                    nat_tier,
                    has_ipv6,
                    no_p2p_forward: is_no_p2p_forward(&local_no_fwd, &room_no_fwd_all),
                    from: Some(my_peer_id.clone()),
                }) {
                    let _ = ws_tx.send(Message::Text(json));
                }
            }
            info!(
                "[Mesh {}] 本机 NAT 探测完成 (第{}轮, 累积样本={}): type={:?}, ipv4={:?}:{:?}, ipv6={:?}, lan={:?}",
                remote_vip,
                attempt,
                history_samples.len(),
                local_profile.nat_type,
                local_profile.public_ipv4,
                local_profile.last_public_port,
                local_profile.public_ipv6,
                local_profile.local_addrs
            );
            app_state.status.write().await.local_nat_type = format!("{:?}", local_profile.nat_type);

            let profile_msg = SignalMsg::Profile {
                session_id,
                profile: local_profile.clone(),
                to: Some(remote_peer_id.clone()),
                from: Some(my_peer_id.clone()),
            };
            if let Ok(json) = serde_json::to_string(&profile_msg) {
                let _ = ws_tx.send(Message::Text(json));
            }

            let mut remote_profile: NatProfile = if let Some(p) = early_remote_profile.take() {
                p
            } else {
                match timeout(Duration::from_secs(20), async {
                    while let Some(msg) = sig_rx.recv().await {
                        if let SignalMsg::Profile { profile, .. } = msg {
                            return Some(profile);
                        }
                    }
                    None
                })
                .await
                {
                    Ok(Some(p)) => p,
                    _ => {
                        // Release Worker scheduler slot immediately on timeout
                        if let Ok(json) = serde_json::to_string(&SignalMsg::PunchDone {
                            peer_id: remote_peer_id.clone(),
                            success: false,
                            from: Some(my_peer_id.clone()),
                        }) {
                            let _ = ws_tx.send(Message::Text(json));
                        }
                        // NEVER evict online peers locally — Cloudflare Worker (PeerLeft / 5s PeersSync) is the single source of truth!
                        warn!(
                            "[Mesh {}] 等待对端 {} 的 Profile 超时 (20s，对端可能正忙于打洞)，6s 后重试",
                            remote_vip, remote_peer_id
                        );
                        if let Some(st) = peers.write().await.get_mut(&remote_vip) {
                            if !enable_relay {
                                st.route = PeerRoute::Failed("等待对端同步(6s后重试)".to_string());
                            }
                        }
                        sync_peers_to_app_state(
                            my_virtual_ip,
                            &peers,
                            &neighbor_map,
                            max_hops_atomic.load(AtomicOrdering::Relaxed),
                            &app_state,
                        )
                        .await;
                        drop(_punch_permit);
                        let _ = timeout(Duration::from_secs(6), sig_rx.recv()).await;
                        continue;
                    }
                }
            };

            info!(
                "[Mesh {}] 收到对端 NAT 信息: type={:?}, ipv4={:?}:{:?}, ipv6={:?}, lan={:?}",
                remote_vip,
                remote_profile.nat_type,
                remote_profile.public_ipv4,
                remote_profile.last_public_port,
                remote_profile.public_ipv6,
                remote_profile.local_addrs
            );

            let fresh_port = if local_profile.nat_type.is_symmetric() {
                let extra = refresh_recent_ports(&sock_v4, &stun_servers, 3).await;
                if !extra.is_empty() {
                    local_profile.samples.extend_from_slice(&extra);
                    merge_nat_samples(&mut local_profile, &mut history_samples, 32);
                    extra.last().map(|s| s.port())
                } else {
                    local_profile.last_public_port
                }
            } else {
                local_profile.last_public_port
            };
            if let Some(p) = fresh_port {
                local_profile.last_public_port = Some(p);
            }

            let ready_sent_at = Instant::now();
            let ready_msg = SignalMsg::PunchReady {
                session_id,
                fresh_port,
                rtt_ms: None,
                to: Some(remote_peer_id.clone()),
                from: Some(my_peer_id.clone()),
            };
            if let Ok(json) = serde_json::to_string(&ready_msg) {
                let _ = ws_tx.send(Message::Text(json));
            }

            let peer_rtt_ms: Option<u32>;
            let local_sync_rtt_ms: u32;
            match timeout(Duration::from_secs(12), sig_rx.recv()).await {
                Ok(Some(SignalMsg::PunchReady {
                    fresh_port: rp_opt,
                    rtt_ms: prtt,
                    ..
                })) => {
                    local_sync_rtt_ms = ready_sent_at.elapsed().as_millis().min(2000) as u32;
                    if let Some(rp) = rp_opt {
                        remote_profile.last_public_port = Some(rp);
                    }
                    peer_rtt_ms = prtt;
                }
                _ => {
                    if let Ok(json) = serde_json::to_string(&SignalMsg::PunchDone {
                        peer_id: remote_peer_id.clone(),
                        success: false,
                        from: Some(my_peer_id.clone()),
                    }) {
                        let _ = ws_tx.send(Message::Text(json));
                    }
                    // NEVER evict online peers locally — Cloudflare Worker (PeerLeft / 5s PeersSync) is the single source of truth!
                    warn!(
                        "[Mesh {}] 等待对端 {} 的 PunchReady 超时 (12s)，6s 后重试",
                        remote_vip, remote_peer_id
                    );
                    if let Some(st) = peers.write().await.get_mut(&remote_vip) {
                        if !enable_relay {
                            st.route = PeerRoute::Failed("等待起跑同步(6s后重试)".to_string());
                        }
                    }
                    sync_peers_to_app_state(
                        my_virtual_ip,
                        &peers,
                        &neighbor_map,
                        max_hops_atomic.load(AtomicOrdering::Relaxed),
                        &app_state,
                    )
                    .await;
                    drop(_punch_permit);
                    let _ = timeout(Duration::from_secs(6), sig_rx.recv()).await;
                    continue;
                }
            }

            // DCUtR RTT-compensated synchronized start:
            // If initiator observed a clean signaling round-trip, delay slightly (~RTT/2) on the
            // faster side so both peers' first probe waves reach each other's NAT simultaneously!
            let sync_delay_ms = if let Some(prtt) = peer_rtt_ms {
                if prtt > local_sync_rtt_ms + 10 {
                    ((prtt - local_sync_rtt_ms) / 2).min(350)
                } else {
                    0
                }
            } else if is_initiator && local_sync_rtt_ms > 20 && local_sync_rtt_ms < 800 {
                (local_sync_rtt_ms / 2).min(250)
            } else {
                0
            };
            if sync_delay_ms > 0 {
                info!(
                    "[Mesh {}] DCUtR RTT 同步起跑补偿: 延迟 {}ms 对齐双端首波探测包",
                    remote_vip, sync_delay_ms
                );
                tokio::time::sleep(Duration::from_millis(sync_delay_ms as u64)).await;
            }

            // Active-link protection: if we already have established Direct tunnels,
            // softly cap new punch burst intensity & activate 1.5s escort keepalive so active links stay rock-solid!
            let active_direct_count = peers
                .read()
                .await
                .values()
                .filter(|st| matches!(st.route, PeerRoute::DirectUdp { .. }))
                .count();
            let mut effective_punch_cfg = punch_cfg.clone();
            if active_direct_count > 0 {
                let capped_socks = effective_punch_cfg.birthday_sockets.min(256);
                let capped_fanout = effective_punch_cfg.fanout_per_socket.min(16);
                let capped_waves = effective_punch_cfg.birthday_waves.min(4);
                if capped_socks != effective_punch_cfg.birthday_sockets
                    || capped_fanout != effective_punch_cfg.fanout_per_socket
                    || capped_waves != effective_punch_cfg.birthday_waves
                {
                    info!(
                        "[Mesh {}] 检测到本机已有 {} 条活跃直连隧道，启用活跃链路保护限流 (sockets={}, fanout={}, waves={}) 并开启 1.5s 高频护航保活",
                        remote_vip, active_direct_count, capped_socks, capped_fanout, capped_waves
                    );
                    effective_punch_cfg.birthday_sockets = capped_socks;
                    effective_punch_cfg.fanout_per_socket = capped_fanout;
                    effective_punch_cfg.birthday_waves = capped_waves;
                }
            }

            let _escort_guard = ActivePunchGuard::enter(&active_punching);
            let punch_started_at = Instant::now();
            let punch_res = punch_hole(
                session_id,
                is_initiator,
                sock_v4,
                sock_v6,
                &local_profile,
                &remote_profile,
                &effective_punch_cfg,
            )
            .await;
            let punch_duration_ms = punch_started_at.elapsed().as_millis() as u64;
            drop(_escort_guard);
            // Release global punch semaphore & notify Worker scheduler immediately so next priority pair starts!
            drop(_punch_permit);
            if let Ok(json) = serde_json::to_string(&SignalMsg::PunchDone {
                peer_id: remote_peer_id.clone(),
                success: punch_res.is_ok(),
                from: Some(my_peer_id.clone()),
            }) {
                let _ = ws_tx.send(Message::Text(json));
            }

            // Anonymous punch telemetry (initiator-side only to avoid double-counting; zero IPs/rooms/passwords)
            if is_initiator && app_state.telemetry_enabled().await {
                let signal_url = app_state.saved_config.read().await.signal.clone();
                let local_nat = short_nat_label(&local_profile.nat_type);
                let remote_nat = short_nat_label(&remote_profile.nat_type);
                let local_plat = if local_profile.platform.is_empty() {
                    crate::transport::current_platform().to_string()
                } else {
                    local_profile.platform.clone()
                };
                let remote_plat = if remote_profile.platform.is_empty() {
                    "unknown".to_string()
                } else {
                    remote_profile.platform.clone()
                };
                let (ok_flag, strat_label) = match &punch_res {
                    Ok(s) => (true, s.strategy.clone()),
                    Err(_) => (false, "Failed".to_string()),
                };
                tokio::spawn(async move {
                    report_punch_telemetry(
                        &signal_url,
                        ok_flag,
                        &local_nat,
                        &remote_nat,
                        &local_plat,
                        &remote_plat,
                        &strat_label,
                        punch_duration_ms,
                    )
                    .await;
                });
            }

            match punch_res {
                Ok(success) => {
                    info!(
                        "[Mesh {}] 打洞成功! P2P 直连已建立: {} ({})",
                        remote_vip, success.peer_addr, success.strategy
                    );
                    let direct_sock = success.socket.clone();
                    let mut direct_addr = success.peer_addr;

                    {
                        let mut guard = peers.write().await;
                        if let Some(st) = guard.get_mut(&remote_vip) {
                            st.route = PeerRoute::DirectUdp {
                                socket: direct_sock.clone(),
                                peer_addr: direct_addr,
                                strategy: success.strategy,
                                last_seen: Instant::now(),
                            };
                        } else {
                            return;
                        }
                    }
                    sync_peers_to_app_state(
                        my_virtual_ip,
                        &peers,
                        &neighbor_map,
                        max_hops_atomic.load(AtomicOrdering::Relaxed),
                        &app_state,
                    )
                    .await;
                    broadcast_direct_neighbors(
                        &peers,
                        &ws_tx,
                        &my_peer_id,
                        my_virtual_ip,
                        is_no_p2p_forward(&local_no_fwd, &room_no_fwd_all),
                        None,
                    )
                    .await;

                    // Dedicated E2EE Direct UDP reader -> OS TUN + 2-Hop P2P Mesh forwarding (A->B->C)
                    let mut buf = vec![0u8; 65536];
                    let mut last_warn_at: Option<Instant> = None;
                    loop {
                        // Also exit direct loop if Task C marked this link stale/failed
                        let still_direct = peers
                            .read()
                            .await
                            .get(&remote_vip)
                            .map(|st| matches!(st.route, PeerRoute::DirectUdp { .. }))
                            .unwrap_or(false);
                        if !still_direct {
                            warn!("[Mesh {}] 直连链路已中断，准备自动重新打洞...", remote_vip);
                            break;
                        }

                        match timeout(Duration::from_secs(5), direct_sock.recv_from(&mut buf)).await
                        {
                            Err(_) => continue,
                            Ok(Ok((n, from))) => match decode_encrypted_frame(&cipher, &buf[..n]) {
                                DecodeE2eeResult::Ok(ft, sid, payload) => {
                                    if sid != session_id {
                                        continue;
                                    }
                                    // WireGuard-style authenticated NAT Roaming:
                                    // If a valid ChaCha20-Poly1305 authenticated packet arrives from a new peer IP:Port,
                                    // seamlessly follow the drifted endpoint without dropping the tunnel!
                                    if from != direct_addr {
                                        info!(
                                            "[Mesh {}] 检测到对端 NAT 端口漂移 (已通过 ChaCha20-Poly1305 验签): {} -> {}，已自动无感跟随",
                                            remote_vip, direct_addr, from
                                        );
                                        direct_addr = from;
                                        if let Some(st) = peers.write().await.get_mut(&remote_vip) {
                                            if let PeerRoute::DirectUdp {
                                                peer_addr,
                                                last_seen,
                                                ..
                                            } = &mut st.route
                                            {
                                                *peer_addr = from;
                                                *last_seen = Instant::now();
                                            }
                                        }
                                        sync_peers_to_app_state(
                                            my_virtual_ip,
                                            &peers,
                                            &neighbor_map,
                                            max_hops_atomic.load(AtomicOrdering::Relaxed),
                                            &app_state,
                                        )
                                        .await;
                                    }
                                    match ft {
                                        FrameType::IpPacket => {
                                            if payload.len() >= 20 && (payload[0] >> 4) == 4 {
                                                let pkt_len = payload.len() as u64;
                                                let dst_ip = Ipv4Addr::new(
                                                    payload[16],
                                                    payload[17],
                                                    payload[18],
                                                    payload[19],
                                                );
                                                let is_bcast = dst_ip.octets()[3] == 255
                                                    || (dst_ip.octets()[0] >= 224
                                                        && dst_ip.octets()[0] <= 239);
                                                if dst_ip == my_virtual_ip || is_bcast {
                                                    let _ = tx_to_os.send(payload);
                                                } else if !is_no_p2p_forward(
                                                    &local_no_fwd,
                                                    &room_no_fwd_all,
                                                ) {
                                                    // Backwards-compatible 2-hop forward if old peer sent raw IpPacket
                                                    let guard = peers.read().await;
                                                    if let Some(dst_st) = guard.get(&dst_ip) {
                                                        if matches!(
                                                            dst_st.route,
                                                            PeerRoute::DirectUdp { .. }
                                                        ) {
                                                            send_ip_packet(
                                                                dst_st,
                                                                &payload,
                                                                &cipher,
                                                                &ws_tx,
                                                                false,
                                                            )
                                                            .await;
                                                        }
                                                    }
                                                }
                                                if let Some(st) =
                                                    peers.write().await.get_mut(&remote_vip)
                                                {
                                                    st.bytes_window
                                                        .fetch_add(pkt_len, AtomicOrdering::Relaxed);
                                                    if let PeerRoute::DirectUdp {
                                                        last_seen, ..
                                                    } = &mut st.route
                                                    {
                                                        *last_seen = Instant::now();
                                                    }
                                                }
                                            }
                                        }
                                        FrameType::MeshIp => {
                                            if payload.len() >= 21 && (payload[1] >> 4) == 4 {
                                                let ttl = payload[0];
                                                let ip_slice = &payload[1..];
                                                let pkt_len = ip_slice.len() as u64;
                                                let dst_ip = Ipv4Addr::new(
                                                    ip_slice[16],
                                                    ip_slice[17],
                                                    ip_slice[18],
                                                    ip_slice[19],
                                                );
                                                if dst_ip == my_virtual_ip {
                                                    let _ = tx_to_os.send(ip_slice.to_vec());
                                                } else if !is_no_p2p_forward(
                                                    &local_no_fwd,
                                                    &room_no_fwd_all,
                                                ) && ttl > 1 {
                                                    // Multi-hop forward (up to 5 hops) via Dijkstra best next hop
                                                    let guard = peers.read().await;
                                                    let nb_guard = neighbor_map.read().await;
                                                    if let Some(route_info) = compute_mesh_route(
                                                        my_virtual_ip,
                                                        &guard,
                                                        &nb_guard,
                                                        dst_ip,
                                                        ttl - 1,
                                                    ) {
                                                        if route_info.first_hop != remote_vip {
                                                            if let Some(next_st) =
                                                                guard.get(&route_info.first_hop)
                                                            {
                                                                send_mesh_ip_packet(
                                                                    next_st,
                                                                    ttl - 1,
                                                                    ip_slice,
                                                                    &cipher,
                                                                )
                                                                .await;
                                                            }
                                                        }
                                                    }
                                                }
                                                if let Some(st) =
                                                    peers.write().await.get_mut(&remote_vip)
                                                {
                                                    st.bytes_window
                                                        .fetch_add(pkt_len, AtomicOrdering::Relaxed);
                                                    if let PeerRoute::DirectUdp {
                                                        last_seen, ..
                                                    } = &mut st.route
                                                    {
                                                        *last_seen = Instant::now();
                                                    }
                                                }
                                            }
                                        }
                                        FrameType::MeshPing => {
                                            if payload.len() == 17 {
                                                let ttl = payload[0];
                                                let dst_vip = Ipv4Addr::new(
                                                    payload[5],
                                                    payload[6],
                                                    payload[7],
                                                    payload[8],
                                                );
                                                if dst_vip == my_virtual_ip {
                                                    let mut pong_pl = payload;
                                                    pong_pl[0] = MAX_MESH_HOPS;
                                                    let pong = encode_encrypted_frame(
                                                        &cipher,
                                                        FrameType::MeshPong,
                                                        session_id,
                                                        &pong_pl,
                                                    );
                                                    let _ =
                                                        direct_sock.send_to(&pong, direct_addr).await;
                                                } else if !is_no_p2p_forward(
                                                    &local_no_fwd,
                                                    &room_no_fwd_all,
                                                ) && ttl > 1 {
                                                    let mut fwd_pl = payload;
                                                    fwd_pl[0] = ttl - 1;
                                                    let guard = peers.read().await;
                                                    let nb_guard = neighbor_map.read().await;
                                                    if let Some(route_info) = compute_mesh_route(
                                                        my_virtual_ip,
                                                        &guard,
                                                        &nb_guard,
                                                        dst_vip,
                                                        ttl - 1,
                                                    ) {
                                                        if route_info.first_hop != remote_vip {
                                                            if let Some(next_st) =
                                                                guard.get(&route_info.first_hop)
                                                            {
                                                                if let PeerRoute::DirectUdp {
                                                                    socket,
                                                                    peer_addr,
                                                                    ..
                                                                } = &next_st.route
                                                                {
                                                                    let fwd_pkt =
                                                                        encode_encrypted_frame(
                                                                            &cipher,
                                                                            FrameType::MeshPing,
                                                                            next_st.session_id,
                                                                            &fwd_pl,
                                                                        );
                                                                    let _ = socket
                                                                        .send_to(
                                                                            &fwd_pkt, *peer_addr,
                                                                        )
                                                                        .await;
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        FrameType::MeshPong => {
                                            if payload.len() == 17 {
                                                let ttl = payload[0];
                                                let src_vip = Ipv4Addr::new(
                                                    payload[1],
                                                    payload[2],
                                                    payload[3],
                                                    payload[4],
                                                );
                                                let dst_vip = Ipv4Addr::new(
                                                    payload[5],
                                                    payload[6],
                                                    payload[7],
                                                    payload[8],
                                                );
                                                if src_vip == my_virtual_ip {
                                                    let sent = u64::from_be_bytes(
                                                        payload[9..17].try_into().unwrap(),
                                                    );
                                                    let rtt = now_us().saturating_sub(sent) as f64
                                                        / 1000.0;
                                                    if let Some(st) =
                                                        peers.write().await.get_mut(&dst_vip)
                                                    {
                                                        st.rtt_ms = Some(rtt);
                                                        st.ping_recv += 1;
                                                    }
                                                } else if !is_no_p2p_forward(
                                                    &local_no_fwd,
                                                    &room_no_fwd_all,
                                                ) && ttl > 1 {
                                                    let mut fwd_pl = payload;
                                                    fwd_pl[0] = ttl - 1;
                                                    let guard = peers.read().await;
                                                    let nb_guard = neighbor_map.read().await;
                                                    if let Some(route_info) = compute_mesh_route(
                                                        my_virtual_ip,
                                                        &guard,
                                                        &nb_guard,
                                                        src_vip,
                                                        ttl - 1,
                                                    ) {
                                                        if route_info.first_hop != remote_vip {
                                                            if let Some(next_st) =
                                                                guard.get(&route_info.first_hop)
                                                            {
                                                                if let PeerRoute::DirectUdp {
                                                                    socket,
                                                                    peer_addr,
                                                                    ..
                                                                } = &next_st.route
                                                                {
                                                                    let fwd_pkt =
                                                                        encode_encrypted_frame(
                                                                            &cipher,
                                                                            FrameType::MeshPong,
                                                                            next_st.session_id,
                                                                            &fwd_pl,
                                                                        );
                                                                    let _ = socket
                                                                        .send_to(
                                                                            &fwd_pkt, *peer_addr,
                                                                        )
                                                                        .await;
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        FrameType::Ping => {
                                            let pong = encode_encrypted_frame(
                                                &cipher,
                                                FrameType::Pong,
                                                session_id,
                                                &payload,
                                            );
                                            let _ = direct_sock.send_to(&pong, direct_addr).await;
                                            if let Some(st) =
                                                peers.write().await.get_mut(&remote_vip)
                                            {
                                                if let PeerRoute::DirectUdp { last_seen, .. } =
                                                    &mut st.route
                                                {
                                                    *last_seen = Instant::now();
                                                }
                                            }
                                        }
                                        FrameType::Pong => {
                                            if payload.len() == 8 {
                                                let sent =
                                                    u64::from_be_bytes(payload.try_into().unwrap());
                                                let rtt =
                                                    now_us().saturating_sub(sent) as f64 / 1000.0;
                                                if let Some(st) =
                                                    peers.write().await.get_mut(&remote_vip)
                                                {
                                                    st.rtt_ms = Some(rtt);
                                                    st.ping_recv += 1;
                                                    if let PeerRoute::DirectUdp {
                                                        last_seen,
                                                        ..
                                                    } = &mut st.route
                                                    {
                                                        *last_seen = Instant::now();
                                                    }
                                                }
                                            }
                                        }
                                        FrameType::SpeedData => {
                                            if payload.len() >= 18 {
                                                let ttl = payload[0];
                                                let src_vip = Ipv4Addr::new(
                                                    payload[1], payload[2], payload[3], payload[4],
                                                );
                                                let dst_vip = Ipv4Addr::new(
                                                    payload[5], payload[6], payload[7], payload[8],
                                                );
                                                let test_id = u32::from_be_bytes(
                                                    payload[9..13].try_into().unwrap(),
                                                );
                                                let phase = payload[13];
                                                if dst_vip == my_virtual_ip {
                                                    let now = Instant::now();
                                                    let pkt_bytes = payload.len() as u64;
                                                    let mut hub = speed_hub.lock().await;
                                                    if phase == 1 {
                                                        let entry = hub
                                                            .remote_upload_rx
                                                            .entry((src_vip, test_id))
                                                            .or_insert(SpeedRxCounter {
                                                                test_id,
                                                                bytes: 0,
                                                                first_at: None,
                                                                last_at: None,
                                                            });
                                                        entry.bytes += pkt_bytes;
                                                        if entry.first_at.is_none() {
                                                            entry.first_at = Some(now);
                                                        }
                                                        entry.last_at = Some(now);
                                                    } else if phase == 2 {
                                                        if let Some(ref mut dl) =
                                                            hub.local_download_rx
                                                        {
                                                            if dl.test_id == test_id {
                                                                dl.bytes += pkt_bytes;
                                                                if dl.first_at.is_none() {
                                                                    dl.first_at = Some(now);
                                                                }
                                                                dl.last_at = Some(now);
                                                            }
                                                        }
                                                    }
                                                } else if !is_no_p2p_forward(
                                                    &local_no_fwd,
                                                    &room_no_fwd_all,
                                                ) && ttl > 1
                                                {
                                                    let mut fwd_pl = payload;
                                                    fwd_pl[0] = ttl - 1;
                                                    let guard = peers.read().await;
                                                    let nb_guard = neighbor_map.read().await;
                                                    if let Some(route_info) = compute_mesh_route(
                                                        my_virtual_ip,
                                                        &guard,
                                                        &nb_guard,
                                                        dst_vip,
                                                        ttl - 1,
                                                    ) {
                                                        if route_info.first_hop != remote_vip {
                                                            if let Some(next_st) =
                                                                guard.get(&route_info.first_hop)
                                                            {
                                                                if let PeerRoute::DirectUdp {
                                                                    socket,
                                                                    peer_addr,
                                                                    ..
                                                                } = &next_st.route
                                                                {
                                                                    let fwd_pkt =
                                                                        encode_encrypted_frame(
                                                                            &cipher,
                                                                            FrameType::SpeedData,
                                                                            next_st.session_id,
                                                                            &fwd_pl,
                                                                        );
                                                                    let _ = socket
                                                                        .send_to(
                                                                            &fwd_pkt, *peer_addr,
                                                                        )
                                                                        .await;
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        FrameType::SpeedCtrl => {
                                            if payload.len() >= 26 {
                                                let ttl = payload[0];
                                                let src_vip = Ipv4Addr::new(
                                                    payload[1], payload[2], payload[3], payload[4],
                                                );
                                                let dst_vip = Ipv4Addr::new(
                                                    payload[5], payload[6], payload[7], payload[8],
                                                );
                                                let test_id = u32::from_be_bytes(
                                                    payload[9..13].try_into().unwrap(),
                                                );
                                                let cmd = payload[13];
                                                let val_u64 = u64::from_be_bytes(
                                                    payload[14..22].try_into().unwrap(),
                                                );
                                                let dur_ms = u32::from_be_bytes(
                                                    payload[22..26].try_into().unwrap(),
                                                );
                                                if dst_vip == my_virtual_ip {
                                                    match cmd {
                                                        SPEED_CMD_START_UPLOAD => {
                                                            let mut hub = speed_hub.lock().await;
                                                            if hub.remote_upload_rx.len() > 16 {
                                                                hub.remote_upload_rx.clear();
                                                            }
                                                            hub.remote_upload_rx.insert(
                                                                (src_vip, test_id),
                                                                SpeedRxCounter {
                                                                    test_id,
                                                                    bytes: 0,
                                                                    first_at: None,
                                                                    last_at: None,
                                                                },
                                                            );
                                                        }
                                                        SPEED_CMD_END_UPLOAD => {
                                                            let (rx_bytes, elapsed_ms, busy_flag) = {
                                                                let mut hub =
                                                                    speed_hub.lock().await;
                                                                let rec = hub
                                                                    .remote_upload_rx
                                                                    .remove(&(src_vip, test_id));
                                                                let (b, ms) = if let Some(c) = rec {
                                                                    let dur = match (
                                                                        c.first_at, c.last_at,
                                                                    ) {
                                                                        (Some(a), Some(b)) => b
                                                                            .saturating_duration_since(
                                                                                a,
                                                                            )
                                                                            .as_millis()
                                                                            .max(100)
                                                                            as u32,
                                                                        _ => SPEED_PHASE_DURATION_MS
                                                                            as u32,
                                                                    };
                                                                    (c.bytes, dur)
                                                                } else {
                                                                    (0, SPEED_PHASE_DURATION_MS as u32)
                                                                };
                                                                (b, ms, hub.responder_busy.clone())
                                                            };
                                                            let hops = max_hops_atomic
                                                                .load(AtomicOrdering::Relaxed)
                                                                .clamp(1, MAX_MESH_HOPS);
                                                            let rep_pl = build_speed_ctrl_payload(
                                                                hops,
                                                                my_virtual_ip,
                                                                src_vip,
                                                                test_id,
                                                                SPEED_CMD_UPLOAD_REPORT,
                                                                rx_bytes,
                                                                elapsed_ms,
                                                            );
                                                            if let Some((sock, addr, sid)) =
                                                                resolve_next_hop_udp(
                                                                    my_virtual_ip,
                                                                    &peers,
                                                                    &neighbor_map,
                                                                    src_vip,
                                                                    hops,
                                                                )
                                                                .await
                                                            {
                                                                let pkt = encode_encrypted_frame(
                                                                    &cipher,
                                                                    FrameType::SpeedCtrl,
                                                                    sid,
                                                                    &rep_pl,
                                                                );
                                                                let _ =
                                                                    sock.send_to(&pkt, addr).await;
                                                            }
                                                            if !busy_flag
                                                                .swap(true, AtomicOrdering::AcqRel)
                                                            {
                                                                let p_cl = peers.clone();
                                                                let nb_cl = neighbor_map.clone();
                                                                let c_cl = cipher.clone();
                                                                tokio::spawn(async move {
                                                                    if let Some((sock, addr, sid)) =
                                                                        resolve_next_hop_udp(
                                                                            my_virtual_ip,
                                                                            &p_cl,
                                                                            &nb_cl,
                                                                            src_vip,
                                                                            hops,
                                                                        )
                                                                        .await
                                                                    {
                                                                        for _ in 0..2 {
                                                                            tokio::time::sleep(
                                                                                Duration::from_millis(
                                                                                    15,
                                                                                ),
                                                                            )
                                                                            .await;
                                                                            let pkt = encode_encrypted_frame(
                                                                                &c_cl,
                                                                                FrameType::SpeedCtrl,
                                                                                sid,
                                                                                &rep_pl,
                                                                            );
                                                                            let _ = sock
                                                                                .send_to(&pkt, addr)
                                                                                .await;
                                                                        }
                                                                        let mut data_pl = vec![
                                                                            0xA5u8;
                                                                            18 + SPEED_PKT_DATA_LEN
                                                                        ];
                                                                        data_pl[0] = hops;
                                                                        data_pl[1..5]
                                                                            .copy_from_slice(
                                                                                &my_virtual_ip
                                                                                    .octets(),
                                                                            );
                                                                        data_pl[5..9]
                                                                            .copy_from_slice(
                                                                                &src_vip.octets(),
                                                                            );
                                                                        data_pl[9..13]
                                                                            .copy_from_slice(
                                                                                &test_id
                                                                                    .to_be_bytes(),
                                                                            );
                                                                        data_pl[13] = 2;
                                                                        let dl_deadline =
                                                                            Instant::now()
                                                                                + Duration::from_millis(
                                                                                    SPEED_PHASE_DURATION_MS,
                                                                                );
                                                                        let mut seq: u32 = 0;
                                                                        while Instant::now()
                                                                            < dl_deadline
                                                                        {
                                                                            for _ in 0..16 {
                                                                                data_pl[14..18].copy_from_slice(&seq.to_be_bytes());
                                                                                seq = seq
                                                                                    .wrapping_add(
                                                                                        1,
                                                                                    );
                                                                                let pkt = encode_encrypted_frame(
                                                                                    &c_cl,
                                                                                    FrameType::SpeedData,
                                                                                    sid,
                                                                                    &data_pl,
                                                                                );
                                                                                let _ = sock
                                                                                    .send_to(
                                                                                        &pkt, addr,
                                                                                    )
                                                                                    .await;
                                                                            }
                                                                            tokio::task::yield_now(
                                                                            )
                                                                            .await;
                                                                            if seq % 64 == 0 {
                                                                                tokio::time::sleep(
                                                                                    Duration::from_micros(200),
                                                                                )
                                                                                .await;
                                                                            }
                                                                        }
                                                                        let end_dl_pl = build_speed_ctrl_payload(
                                                                            hops,
                                                                            my_virtual_ip,
                                                                            src_vip,
                                                                            test_id,
                                                                            SPEED_CMD_END_DOWNLOAD,
                                                                            0,
                                                                            0,
                                                                        );
                                                                        for _ in 0..3 {
                                                                            let pkt = encode_encrypted_frame(
                                                                                &c_cl,
                                                                                FrameType::SpeedCtrl,
                                                                                sid,
                                                                                &end_dl_pl,
                                                                            );
                                                                            let _ = sock
                                                                                .send_to(&pkt, addr)
                                                                                .await;
                                                                            tokio::time::sleep(
                                                                                Duration::from_millis(
                                                                                    15,
                                                                                ),
                                                                            )
                                                                            .await;
                                                                        }
                                                                    }
                                                                    busy_flag.store(
                                                                        false,
                                                                        AtomicOrdering::Release,
                                                                    );
                                                                });
                                                            }
                                                        }
                                                        SPEED_CMD_UPLOAD_REPORT
                                                        | SPEED_CMD_END_DOWNLOAD => {
                                                            let hub = speed_hub.lock().await;
                                                            if let Some(ref tx) = hub.report_tx {
                                                                let _ = tx.send((
                                                                    test_id, cmd, val_u64, dur_ms,
                                                                ));
                                                            }
                                                        }
                                                        _ => {}
                                                    }
                                                } else if !is_no_p2p_forward(
                                                    &local_no_fwd,
                                                    &room_no_fwd_all,
                                                ) && ttl > 1
                                                {
                                                    let mut fwd_pl = payload;
                                                    fwd_pl[0] = ttl - 1;
                                                    let guard = peers.read().await;
                                                    let nb_guard = neighbor_map.read().await;
                                                    if let Some(route_info) = compute_mesh_route(
                                                        my_virtual_ip,
                                                        &guard,
                                                        &nb_guard,
                                                        dst_vip,
                                                        ttl - 1,
                                                    ) {
                                                        if route_info.first_hop != remote_vip {
                                                            if let Some(next_st) =
                                                                guard.get(&route_info.first_hop)
                                                            {
                                                                if let PeerRoute::DirectUdp {
                                                                    socket,
                                                                    peer_addr,
                                                                    ..
                                                                } = &next_st.route
                                                                {
                                                                    let fwd_pkt =
                                                                        encode_encrypted_frame(
                                                                            &cipher,
                                                                            FrameType::SpeedCtrl,
                                                                            next_st.session_id,
                                                                            &fwd_pl,
                                                                        );
                                                                    let _ = socket
                                                                        .send_to(
                                                                            &fwd_pkt, *peer_addr,
                                                                        )
                                                                        .await;
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                DecodeE2eeResult::PlaintextFrame(ft) => {
                                    if !matches!(
                                        ft,
                                        FrameType::PunchSyn
                                            | FrameType::PunchSynAck
                                            | FrameType::PunchAck
                                    ) && last_warn_at
                                        .map(|t| t.elapsed() >= Duration::from_secs(5))
                                        .unwrap_or(true)
                                    {
                                        warn!(
                                            "[Mesh {}] 收到未加密的旧版数据包 ({:?})，请确保两端都升级为新版加密程序!",
                                            remote_vip, ft
                                        );
                                        last_warn_at = Some(Instant::now());
                                    }
                                }
                                DecodeE2eeResult::AuthFailed => {
                                    if last_warn_at
                                        .map(|t| t.elapsed() >= Duration::from_secs(5))
                                        .unwrap_or(true)
                                    {
                                        warn!(
                                            "[Mesh {}] ChaCha20-Poly1305 解密认证失败，请检查两端房间号与密码是否完全一致!",
                                            remote_vip
                                        );
                                        last_warn_at = Some(Instant::now());
                                    }
                                }
                                DecodeE2eeResult::Invalid => {}
                            },
                            Ok(Err(e)) => {
                                if direct_sock.is_udp()
                                    && (e.kind() == std::io::ErrorKind::ConnectionReset
                                        || e.raw_os_error() == Some(10054))
                                {
                                    continue;
                                }
                                warn!(
                                    "[Mesh {}] Direct {} recv error: {}",
                                    remote_vip,
                                    direct_sock.kind_label(),
                                    e
                                );
                                break;
                            }
                        }
                    }
                    attempt = 0;
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                Err(e) => {
                    let backoff = match attempt {
                        1 => 8,
                        2 => 15,
                        _ => 25,
                    };
                    if enable_relay {
                        warn!(
                            "[Mesh {}] 第 {} 轮直连打洞未命中 ({})，保持 WSS 中继并在 {}s 后重试",
                            remote_vip, attempt, e, backoff
                        );
                    } else {
                        warn!(
                            "[Mesh {}] 第 {} 轮直连打洞未命中 ({})，{}s 后自动重新打洞",
                            remote_vip, attempt, e, backoff
                        );
                        if let Some(st) = peers.write().await.get_mut(&remote_vip) {
                            st.route = PeerRoute::Failed(format!(
                                "第{}轮未命中({}s后自动重试)",
                                attempt, backoff
                            ));
                        }
                        sync_peers_to_app_state(
                            my_virtual_ip,
                            &peers,
                            &neighbor_map,
                            max_hops_atomic.load(AtomicOrdering::Relaxed),
                            &app_state,
                        )
                        .await;
                    }
                    // Wait for backoff or wake immediately when peer initiates a new round or user clicks manual punch
                    tokio::select! {
                        _ = manual_wake.notified() => {}
                        _ = timeout(Duration::from_secs(backoff), sig_rx.recv()) => {}
                    }
                }
            }
        }
    });
    if let Some(old) = peer_tasks.lock().await.insert(remote_peer_id_key, task_handle) {
        old.abort();
    }
}

async fn refresh_recent_ports(
    sock: &UdpSocket,
    stun_servers: &[String],
    count: usize,
) -> Vec<SocketAddr> {
    let mut results = Vec::with_capacity(count);
    for server in stun_servers {
        if results.len() >= count {
            break;
        }
        if let Ok(Ok(mut addrs)) = timeout(Duration::from_secs(1), lookup_host(server)).await {
            if let Some(addr) = addrs.find(|a| a.is_ipv4()) {
                if let Ok(mapped) = stun_query(sock, addr, Duration::from_millis(650)).await {
                    results.push(mapped);
                }
            }
        }
    }
    results
}
