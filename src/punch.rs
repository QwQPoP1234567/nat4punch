use crate::protocol::{decode_frame, encode_frame, FrameType, NatProfile, NatType};
#[cfg(all(target_os = "linux", not(target_os = "android")))]
use crate::transport::derive_tunnel_spi;
use crate::transport::{derive_fake_tcp_port, DirectTransport, MimicMode};
use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::sync::{Mutex as StdMutex, OnceLock};

/// In-memory Smart Fast-Path strategy cache keyed by remote public IPv4.
/// Remembers which bypass transport (e.g. TCP-P2P / N4X-QUIC / Fake-TCP) succeeded previously
/// so reconnects skip doomed UDP waves and connect in ~0.5s.
static STRATEGY_MEMORY: OnceLock<StdMutex<HashMap<Ipv4Addr, String>>> = OnceLock::new();

fn remember_strategy(remote_ip: Ipv4Addr, strategy: &str) {
    let map = STRATEGY_MEMORY.get_or_init(|| StdMutex::new(HashMap::new()));
    if let Ok(mut g) = map.lock() {
        g.insert(remote_ip, strategy.to_string());
    }
}

fn recall_strategy(remote_ip: Ipv4Addr) -> Option<String> {
    let map = STRATEGY_MEMORY.get_or_init(|| StdMutex::new(HashMap::new()));
    map.lock().ok().and_then(|g| g.get(&remote_ip).cloned())
}
use rand::seq::SliceRandom;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout, Instant};
use tracing::{info, warn};

/// Aggressive configuration knobs for the NAT4 hole-punching engine.
#[derive(Debug, Clone)]
pub struct PunchConfig {
    pub disable_ipv6: bool,
    pub disable_upnp: bool,
    pub disable_sym_punch: bool,
    /// Number of UDP sockets to open per wave during Birthday Attack (aggressive default: 512).
    pub birthday_sockets: usize,
    /// Number of independent socket-rotation waves for Birthday Attack (default: 3).
    pub birthday_waves: usize,
    /// Target ports fanned out per socket in PBA / dual-random matrix attacks (default: 16).
    pub fanout_per_socket: usize,
    /// Half-width of port prediction window for sequential Symmetric NATs (default: 64 => ±64).
    pub predict_window: u16,
    /// Number of concurrent local sockets in Multi-Socket Prediction Matrix (default: 12).
    pub predict_sockets: usize,
    /// Optional low-TTL pre-punch to open local NAT mapping without hitting remote firewall (0 = disabled).
    pub low_ttl: u32,
    /// Overall timeout per punch stage/wave.
    pub stage_timeout: Duration,
}

impl Default for PunchConfig {
    fn default() -> Self {
        Self {
            disable_ipv6: false,
            disable_upnp: false,
            disable_sym_punch: false,
            birthday_sockets: 512,
            birthday_waves: 3,
            fanout_per_socket: 16,
            predict_window: 64,
            predict_sockets: 12,
            low_ttl: 0,
            stage_timeout: Duration::from_secs(4),
        }
    }
}

/// Successful P2P hole-punch result (supports UDP, TCP P2P, Fake-TCP, ESP-50, and GRE-47).
pub struct PunchSuccess {
    pub socket: DirectTransport,
    pub peer_addr: SocketAddr,
    pub strategy: String,
}

/// Bind a reusable UDP socket on the given address.
pub fn bind_reusable_udp(addr: SocketAddr) -> Result<UdpSocket> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

fn is_private_lan_addr(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xfe00) == 0xfc00
        }
    }
}

fn shares_lan_subnet(a: &[SocketAddr], b: &[SocketAddr]) -> bool {
    for sa in a {
        if let IpAddr::V4(va) = sa.ip() {
            if !va.is_private() {
                continue;
            }
            let oa = va.octets();
            for sb in b {
                if let IpAddr::V4(vb) = sb.ip() {
                    let ob = vb.octets();
                    // Same /24 (192.168.x.* or 10.x.y.*) or same 10.* / 172.16-31.* corporate intranet
                    if (oa[0] == ob[0] && oa[1] == ob[1] && oa[2] == ob[2])
                        || (oa[0] == 10 && ob[0] == 10)
                        || (oa[0] == 172 && ob[0] == 172 && oa[1] == ob[1])
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Execute the aggressive layered NAT traversal strategy between local and remote profiles.
/// `is_initiator` prevents split-brain socket selection in multi-socket punches:
/// only the initiator commits a winning pair by sending `PunchAck`, and the responder
/// locks onto the exact socket that receives `PunchAck`.
pub async fn punch_hole(
    session_id: u64,
    is_initiator: bool,
    local_v4: Arc<UdpSocket>,
    local_v6: Option<Arc<UdpSocket>>,
    local_profile: &NatProfile,
    remote_profile: &NatProfile,
    cfg: &PunchConfig,
) -> Result<PunchSuccess> {
    let mode_tag = if cfg.birthday_sockets >= 1024 {
        "EXTREME"
    } else if cfg.birthday_sockets <= 256 {
        "MILD"
    } else {
        "AGGRESSIVE"
    };
    info!(
        "Starting {} P2P punch: local={:?} ({}) vs remote={:?} ({}) (sockets={}, waves={}, fanout={}, predict=±{})",
        mode_tag,
        local_profile.nat_type,
        if local_profile.platform.is_empty() { "unknown" } else { &local_profile.platform },
        remote_profile.nat_type,
        if remote_profile.platform.is_empty() { "unknown" } else { &remote_profile.platform },
        cfg.birthday_sockets,
        cfg.birthday_waves,
        cfg.fanout_per_socket,
        cfg.predict_window
    );

    // Signaling capability negotiation: only enable transport methods supported by BOTH sides.
    let can_tcp_p2p = local_profile.supports_tcp_p2p && remote_profile.supports_tcp_p2p;
    let can_fake_tcp = local_profile.supports_fake_tcp && remote_profile.supports_fake_tcp;
    let can_esp = local_profile.supports_esp && remote_profile.supports_esp;
    let can_gre = local_profile.supports_gre && remote_profile.supports_gre;
    let can_icmp = local_profile.supports_icmp && remote_profile.supports_icmp;
    let can_udplite = local_profile.supports_udplite && remote_profile.supports_udplite;
    if !can_fake_tcp && !can_esp && !can_gre && !can_icmp && !can_udplite {
        info!(
            "能力协商: 本端={} / 对端={} -> 跳过 Raw 通道 (Fake-TCP/ESP/GRE/ICMP/UDPLite)，启用 UDP + N4X伪装 + TCP-P2P({})",
            if local_profile.platform.is_empty() { "unknown" } else { &local_profile.platform },
            if remote_profile.platform.is_empty() { "unknown" } else { &remote_profile.platform },
            if can_tcp_p2p { "开启" } else { "关闭" }
        );
    } else {
        info!(
            "能力协商: 双端均支持进阶通道 -> TCP-P2P={}, Fake-TCP={}, ESP(50)={}, GRE(47)={}, ICMP(1)={}, UDPLite(136)={}",
            can_tcp_p2p, can_fake_tcp, can_esp, can_gre, can_icmp, can_udplite
        );
    }

    // Default low-TTL pre-punch (TTL=4) opens local NAT/CGNAT mapping without reaching remote
    // firewall/IDS before peer sends back (Yuan Wei et al. / NATBLASTER literature technique).
    let pre_punch_ttl = if cfg.low_ttl > 0 { cfg.low_ttl } else { 4 };

    let remote_ip_opt: Option<Ipv4Addr> = remote_profile
        .public_ipv4
        .as_deref()
        .and_then(|s| s.parse().ok());

    let same_public_ipv4 = local_profile.public_ipv4.is_some()
        && local_profile.public_ipv4 == remote_profile.public_ipv4
        && remote_ip_opt.map(|ip| !ip.is_loopback()).unwrap_or(false);

    // Stage 0: Dedicated Same-LAN Direct Handshake (1.5s, 1 socket, ZERO WAN/NAT4 impact!).
    // Works even when both LAN peers see different public IPv4s (CGNAT/multi-WAN/proxy) or STUN failed!
    if !remote_profile.local_addrs.is_empty()
        && (same_public_ipv4
            || shares_lan_subnet(&local_profile.local_addrs, &remote_profile.local_addrs))
    {
        info!(
            "Stage 0 (LAN-Direct): attempting 1.5s zero-NAT same-LAN direct handshake -> {:?}",
            remote_profile.local_addrs
        );
        if let Ok(mut ok) = single_socket_punch(
            session_id,
            is_initiator,
            local_v4.clone(),
            &remote_profile.local_addrs,
            0,
            Duration::from_millis(1500),
            "LAN-Direct",
        )
        .await
        {
            if is_private_lan_addr(ok.peer_addr) {
                ok.strategy = "LAN-Direct".to_string();
            }
            return Ok(ok);
        }
    }

    // Anti-Hairpin-Storm Guard:
    // If both peers share the EXACT SAME public IPv4 (same router / LAN), NEVER launch Stage 4/5/6
    // multi-socket NAT4 storms against our own router's public IP (which blows up router conntrack!).
    // Only try LAN + IPv6 + 1 gentle single-socket hairpin probe.
    if same_public_ipv4 {
        let mut gentle_targets: Vec<SocketAddr> = remote_profile.local_addrs.clone();
        if let (Some(rip), Some(rport)) = (remote_ip_opt, remote_profile.last_public_port) {
            let hp = SocketAddr::new(IpAddr::V4(rip), rport);
            if !gentle_targets.contains(&hp) {
                gentle_targets.push(hp);
            }
        }
        if !cfg.disable_upnp {
            if let Some(upnp_t) = remote_profile.upnp_addr {
                if !gentle_targets.contains(&upnp_t) {
                    gentle_targets.push(upnp_t);
                }
            }
        }
        warn!(
            "Same-LAN / Same-Public-IPv4 detected ({:?}): skipping multi-socket NAT4 storm to protect router conntrack; using gentle LAN/IPv6/single-socket probe only",
            local_profile.public_ipv4
        );
        let (tx, mut rx) = mpsc::channel::<PunchSuccess>(2);
        let mut hs = Vec::new();
        if !gentle_targets.is_empty() {
            let tx1 = tx.clone();
            let s4 = local_v4.clone();
            hs.push(tokio::spawn(async move {
                if let Ok(mut ok) = single_socket_punch(
                    session_id,
                    is_initiator,
                    s4,
                    &gentle_targets,
                    0,
                    Duration::from_millis(2500),
                    "LAN-Direct",
                )
                .await
                {
                    if is_private_lan_addr(ok.peer_addr) {
                        ok.strategy = "LAN-Direct".to_string();
                    }
                    let _ = tx1.send(ok).await;
                }
            }));
        }
        if !cfg.disable_ipv6 && local_profile.public_ipv6.is_some() {
            if let (Some(s6), Some(rv6)) = (&local_v6, remote_profile.public_ipv6) {
                let tx2 = tx.clone();
                let s6c = s6.clone();
                hs.push(tokio::spawn(async move {
                    if let Ok(ok) = single_socket_punch(
                        session_id,
                        is_initiator,
                        s6c,
                        &[rv6],
                        0,
                        Duration::from_millis(2500),
                        "IPv6-Direct",
                    )
                    .await
                    {
                        let _ = tx2.send(ok).await;
                    }
                }));
            }
        }
        drop(tx);
        if let Some(winner) = rx.recv().await {
            for h in hs {
                h.abort();
            }
            return Ok(winner);
        }
        for h in hs {
            h.abort();
        }
        return Err(anyhow!(
            "[Same-LAN-Protected] 同公网IP内网直连未命中(已拦截公网多端口风暴以保护路由器，请检查两机防火墙UDP放行或AP隔离)"
        ));
    }

    // Stage 1-3.5 Parallel Fast-Path Race (saves 4-6s vs serial probing!):
    // Simultaneously race: (A) LAN + UPnP/NAT-PMP/PCP on local_v4, (B) IPv6 direct on sock_v6,
    // and (C) RFC 4787 Port Preservation + Well-Known Service Ports (443/53/123/500/3478/4500).
    {
        let (race_tx, mut race_rx) = mpsc::channel::<PunchSuccess>(4);
        let mut race_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();

        // Track A: LAN direct + UPnP/NAT-PMP/PCP direct on local_v4 (always include remote local_addrs!)
        let mut fast_v4_targets: Vec<SocketAddr> = Vec::new();
        if !remote_profile.local_addrs.is_empty() {
            fast_v4_targets.extend(remote_profile.local_addrs.iter().copied());
        }
        if !cfg.disable_upnp {
            if let Some(upnp_target) = remote_profile.upnp_addr {
                if !fast_v4_targets.contains(&upnp_target) {
                    fast_v4_targets.push(upnp_target);
                }
            }
        }
        if !fast_v4_targets.is_empty() {
            let strategy = if remote_profile.upnp_addr.is_some()
                && local_profile.public_ipv4 != remote_profile.public_ipv4
            {
                "UPnP/PCP-Direct"
            } else {
                "LAN/UPnP-Direct"
            };
            info!(
                "FastRace Track A ({}): racing {:?} on local_v4",
                strategy, fast_v4_targets
            );
            let tx = race_tx.clone();
            let sock = local_v4.clone();
            race_handles.push(tokio::spawn(async move {
                if let Ok(mut ok) = single_socket_punch(
                    session_id,
                    is_initiator,
                    sock,
                    &fast_v4_targets,
                    0,
                    Duration::from_millis(1800),
                    strategy,
                )
                .await
                {
                    if is_private_lan_addr(ok.peer_addr) {
                        ok.strategy = "LAN-Direct".to_string();
                    }
                    let _ = tx.send(ok).await;
                }
            }));
        }

        // Track B: Multi-IPv6 Privacy-Rotation direct punch on independent sock_v6
        if !cfg.disable_ipv6 && (local_profile.public_ipv6.is_some() || !local_profile.extra_ipv6_addrs.is_empty()) {
            if let Some(sock_v6) = &local_v6 {
                let mut v6_targets: Vec<SocketAddr> = Vec::new();
                if let Some(rv6) = remote_profile.public_ipv6 {
                    v6_targets.push(rv6);
                }
                for &ev6 in &remote_profile.extra_ipv6_addrs {
                    if !v6_targets.contains(&ev6) {
                        v6_targets.push(ev6);
                    }
                }
                if !v6_targets.is_empty() {
                    info!(
                        "FastRace Track B (Multi-IPv6-Direct): racing {} global IPv6 endpoint(s) -> {:?}",
                        v6_targets.len(),
                        v6_targets
                    );
                    let tx = race_tx.clone();
                    let s6 = sock_v6.clone();
                    race_handles.push(tokio::spawn(async move {
                        if let Ok(ok) = single_socket_punch(
                            session_id,
                            is_initiator,
                            s6,
                            &v6_targets,
                            0,
                            Duration::from_millis(1800),
                            "IPv6-Direct",
                        )
                        .await
                        {
                            let _ = tx.send(ok).await;
                        }
                    }));
                }
            }
        }

        // Track C: RFC 4787 Port Preservation + Well-Known Service Ports (443/53/123/500/3478/4500)
        if let Some(rip) = remote_ip_opt {
            if local_profile.nat_type.is_symmetric() || remote_profile.nat_type.is_symmetric() {
                let pp_ports = if cfg.birthday_sockets >= 1024 {
                    96
                } else if cfg.birthday_sockets <= 256 {
                    32
                } else {
                    48
                };
                let pp_timeout = if cfg.birthday_sockets >= 1024 {
                    Duration::from_millis(2400)
                } else {
                    Duration::from_millis(1800)
                };
                info!(
                    "FastRace Track C (PortPreservation-Strike): racing {} shared + well-known ports -> {}",
                    pp_ports, rip
                );
                let tx = race_tx.clone();
                race_handles.push(tokio::spawn(async move {
                    if let Ok(ok) = port_preservation_strike(
                        session_id,
                        is_initiator,
                        rip,
                        pp_ports,
                        pre_punch_ttl,
                        pp_timeout,
                    )
                    .await
                    {
                        let _ = tx.send(ok).await;
                    }
                }));
            }
        }

        // Track D: Instant Direct Cone Shortcut (when remote is Cone, hit its known public port in 1 RTT!)
        if let (Some(rip), Some(rp)) = (remote_ip_opt, remote_profile.last_public_port) {
            if remote_profile.nat_type == NatType::Cone {
                let mut cone_targets = vec![SocketAddr::new(IpAddr::V4(rip), rp)];
                for s in &remote_profile.samples {
                    if let IpAddr::V4(_) = s.ip() {
                        if !cone_targets.contains(s) && cone_targets.len() < 4 {
                            cone_targets.push(*s);
                        }
                    }
                }
                let s4 = local_v4.clone();
                let tx = race_tx.clone();
                race_handles.push(tokio::spawn(async move {
                    if let Ok(ok) = single_socket_punch(
                        session_id,
                        is_initiator,
                        s4,
                        &cone_targets,
                        0,
                        Duration::from_millis(2000),
                        "Cone/Predict-Direct",
                    )
                    .await
                    {
                        let _ = tx.send(ok).await;
                    }
                }));
            }
        }

        drop(race_tx);
        if !race_handles.is_empty() {
            let winner = race_rx.recv().await;
            for h in race_handles {
                h.abort();
            }
            if let Some(ok) = winner {
                return Ok(ok);
            }
        }
    }

    let remote_ip: Ipv4Addr =
        remote_ip_opt.ok_or_else(|| anyhow!("Remote peer has no public IPv4"))?;

    // Stage 4: Cone or Sequential Symmetric NAT (Multi-Socket Prediction Matrix)
    if remote_profile.nat_type.is_predictable() && local_profile.nat_type.is_predictable() {
        let targets = build_predicted_targets(remote_ip, remote_profile, cfg.predict_window);
        if !targets.is_empty() {
            let is_dual_sym =
                local_profile.nat_type.is_symmetric() && remote_profile.nat_type.is_symmetric();
            let strategy = if is_dual_sym {
                "Dual-NAT4-PortPrediction-Matrix"
            } else {
                "Cone/Predict-Direct"
            };
            info!(
                "Stage 4 ({}): {} local sockets x {} predicted ports around {:?}",
                strategy,
                if is_dual_sym { cfg.predict_sockets.max(1) } else { 1 },
                targets.len(),
                remote_profile.last_public_port
            );

            let res = if is_dual_sym && cfg.predict_sockets > 1 {
                multi_socket_matrix_punch(
                    session_id,
                    is_initiator,
                    Some(local_v4.clone()),
                    &targets,
                    cfg.predict_sockets,
                    targets.len(),
                    cfg.low_ttl,
                    cfg.stage_timeout,
                    strategy,
                )
                .await
            } else {
                single_socket_punch(
                    session_id,
                    is_initiator,
                    local_v4.clone(),
                    &targets,
                    cfg.low_ttl,
                    cfg.stage_timeout,
                    strategy,
                )
                .await
            };

            if let Ok(ok) = res {
                return Ok(ok);
            }
        }
    }

    if cfg.disable_sym_punch {
        return Err(anyhow!(
            "Symmetric NAT hole punching disabled (--disable-sym-punch)"
        ));
    }

    // Sweep pacing scales with preset: mild=36 (~1800/s), aggressive=52 (~2600/s), extreme=80 (~4000/s)
    let sweep_batch = if cfg.birthday_sockets >= 1024 {
        80usize
    } else if cfg.birthday_sockets <= 256 {
        36usize
    } else {
        52usize
    };

    // Stage 5: CGNAT Port Block Allocation (PBA) Progressive Expanding Sweep!
    // Because STUN samples only observe a subset of the true CGNAT block (which may be
    // 1024 / 2048 / 4096 / 8192 ports wide), progressively expand margins: ±512 -> ±2048 -> ±4096!
    if let NatType::SymmetricPortBlock { min_port, max_port } = remote_profile.nat_type {
        let margins: [u16; 3] = [512, 2048, 4096];

        if local_profile.nat_type == NatType::Cone {
            let strategy = "Cone-vs-NAT4-PBA-ExpandingSweep";
            for (idx, &margin) in margins.iter().enumerate() {
                let lo = min_port.saturating_sub(margin).max(1024);
                let hi = max_port.saturating_add(margin);
                let block_len = (hi - lo + 1) as usize;
                let block_targets = generate_range_ports(remote_ip, lo, hi, block_len);
                let ring_timeout = Duration::from_millis(2000 + (idx as u64) * 400);
                info!(
                    "Stage 5 ({} ring {}/3, ±{}): sweeping ALL {} ports in [{}..={}] from Cone socket (batch={})",
                    strategy,
                    idx + 1,
                    margin,
                    block_targets.len(),
                    lo,
                    hi,
                    sweep_batch
                );
                if let Ok(ok) = single_socket_continuous_sweep(
                    session_id,
                    is_initiator,
                    local_v4.clone(),
                    &block_targets,
                    sweep_batch,
                    ring_timeout,
                    strategy,
                )
                .await
                {
                    return Ok(ok);
                }
            }
        } else {
            let strategy = "NAT4-PBA-BlockStrike";
            for (idx, &margin) in margins.iter().enumerate() {
                let lo = min_port.saturating_sub(margin).max(1024);
                let hi = max_port.saturating_add(margin);
                let block_len = (hi - lo + 1) as usize;
                let sock_count = if local_profile.nat_type.is_predictable() {
                    cfg.predict_sockets.max(8)
                } else {
                    cfg.birthday_sockets.min(512)
                };
                let fanout = cfg.fanout_per_socket.max(24);
                let block_targets =
                    generate_range_ports(remote_ip, lo, hi, (sock_count * fanout).min(block_len));
                info!(
                    "Stage 5 ({} ring {}/3, ±{}): {} sockets x {} fanout -> {} ports in [{}..={}]",
                    strategy,
                    idx + 1,
                    margin,
                    sock_count,
                    fanout,
                    block_targets.len(),
                    lo,
                    hi
                );
                if let Ok(ok) = multi_socket_matrix_punch(
                    session_id,
                    is_initiator,
                    Some(local_v4.clone()),
                    &block_targets,
                    sock_count,
                    fanout,
                    pre_punch_ttl,
                    Duration::from_millis(2800),
                    strategy,
                )
                .await
                {
                    return Ok(ok);
                }
            }
        }
    }

    // Stage 6: Synchronized Super Birthday Attack (Full-Range 1024..=65535 + Steady Socket Pool)
    // Synchronize stage durations across BOTH peers using negotiated `synced_tier = max(local, remote)`
    // so neither side finishes UDP early and enters Stage 6D-6I out of phase!
    let local_tier: u8 = if cfg.birthday_sockets >= 1024 {
        3
    } else if cfg.birthday_sockets <= 256 {
        1
    } else {
        2
    };
    let remote_tier: u8 = if remote_profile.punch_tier == 0 {
        local_tier
    } else {
        remote_profile.punch_tier.clamp(1, 3)
    };
    let synced_tier = local_tier.max(remote_tier);
    let synced_asym_window = match synced_tier {
        3 => Duration::from_secs(24),
        1 => Duration::from_secs(16),
        _ => Duration::from_secs(20),
    };
    let synced_dual_waves: usize = match synced_tier {
        3 => 5,
        1 => 2,
        _ => 4,
    };
    if local_tier != remote_tier {
        info!(
            "时间轴对齐: 本端档位={} / 对端档位={} -> 统一对齐 Stage 6 窗口={}s ({}波)，防止双方阶段错位",
            local_tier,
            remote_tier,
            synced_asym_window.as_secs(),
            synced_dual_waves
        );
    }

    let local_is_unpredictable = !local_profile.nat_type.is_predictable();
    let remote_is_unpredictable = !remote_profile.nat_type.is_predictable();

    if local_is_unpredictable && !remote_is_unpredictable {
        // Local is PBA or Random NAT4, Remote is Cone or Sequential NAT4:
        // Anti-LRU-eviction staged ramp-up: when extreme mode requests >512 sockets (e.g. 1024),
        // run Phase 1 with 384 steady sockets for 10s first so CGNAT gateways with a 512 per-user
        // mapping cap don't LRU-evict our own early holes; if not hit, ramp up to full 1024!
        let targets = build_predicted_targets(remote_ip, remote_profile, cfg.predict_window.min(8));
        // Smart CGNAT PBA socket cap: never open more sockets than half the ISP PBA block,
        // otherwise the CGNAT drops STUN/WebSocket flows!
        let (is_local_pba, sock_count) = match local_profile.nat_type {
            NatType::SymmetricPortBlock { min_port, max_port } => {
                let pba_span = max_port.saturating_sub(min_port) as usize;
                let safe_cap = (pba_span / 2).clamp(64, 256);
                (true, (cfg.birthday_sockets / 2).clamp(64, safe_cap))
            }
            _ => (false, cfg.birthday_sockets.max(128)),
        };
        let strategy = if is_local_pba {
            "NAT4-PBA-vs-Cone-Punch"
        } else {
            "NAT4-SuperBirthday-MultiSocket"
        };
        let total_window = synced_asym_window;
        if sock_count > 512 {
            let phase1_window = Duration::from_secs(10);
            let phase2_window = total_window.saturating_sub(phase1_window);
            info!(
                "Stage 6A Phase 1/2 ({}, anti-LRU): holding 384 steady sockets for {}s (low-TTL={}) -> {} targets",
                strategy,
                phase1_window.as_secs(),
                pre_punch_ttl,
                targets.len()
            );
            if let Ok(ok) = multi_socket_matrix_punch(
                session_id,
                is_initiator,
                Some(local_v4.clone()),
                &targets,
                384,
                targets.len(),
                pre_punch_ttl,
                phase1_window,
                strategy,
            )
            .await
            {
                return Ok(ok);
            }
            info!(
                "Stage 6A Phase 2/2 ({}, full extreme): ramping up to {} steady sockets for {}s -> {} targets",
                strategy,
                sock_count,
                phase2_window.as_secs(),
                targets.len()
            );
            if let Ok(ok) = multi_socket_matrix_punch(
                session_id,
                is_initiator,
                Some(local_v4.clone()),
                &targets,
                sock_count,
                targets.len(),
                pre_punch_ttl,
                phase2_window,
                strategy,
            )
            .await
            {
                return Ok(ok);
            }
        } else {
            info!(
                "Stage 6A ({}): holding {} steady sockets for {}s (low-TTL={} pre-punch) -> {} remote predicted targets",
                strategy,
                sock_count,
                total_window.as_secs(),
                pre_punch_ttl,
                targets.len()
            );
            if let Ok(ok) = multi_socket_matrix_punch(
                session_id,
                is_initiator,
                Some(local_v4.clone()),
                &targets,
                sock_count,
                targets.len(),
                pre_punch_ttl,
                total_window,
                strategy,
            )
            .await
            {
                return Ok(ok);
            }
        }
        if let Ok(ok) = try_advanced_protocol_bypass(
            session_id,
            is_initiator,
            local_v4.clone(),
            local_profile,
            remote_profile,
            remote_ip,
        )
        .await
        {
            return Ok(ok);
        }
        return Err(anyhow!("[{}] timed out after {}s", strategy, total_window.as_secs()));
    }

    if !local_is_unpredictable && remote_is_unpredictable {
        // Local is Cone or Sequential NAT4, Remote is Random/PBA NAT4:
        // Synchronized duration with Stage 6A (`synced_asym_window`) so both peers enter Stage 6D together!
        let strategy = "NAT4-SuperBirthday-PortSpray";
        let sweep_count = if cfg.birthday_sockets >= 1024 {
            64512usize
        } else if cfg.birthday_sockets <= 256 {
            28000usize
        } else {
            52000usize
        };
        let total_window = synced_asym_window;
        let mut targets = Vec::with_capacity(sweep_count + 16);
        if let Some(p) = remote_profile.last_public_port {
            targets.push(SocketAddr::new(IpAddr::V4(remote_ip), p));
        }
        for &s in &remote_profile.samples {
            if s.is_ipv4() && !targets.contains(&s) {
                targets.push(s);
            }
        }
        targets.extend(generate_birthday_ports(remote_ip, sweep_count));
        info!(
            "Stage 6B ({}): continuous full-range sweep of {} unique ports on {} for {}s (batch={}, ~{} pkt/s)",
            strategy,
            targets.len(),
            remote_ip,
            total_window.as_secs(),
            sweep_batch,
            sweep_batch * 50
        );
        if let Ok(ok) = single_socket_continuous_sweep(
            session_id,
            is_initiator,
            local_v4.clone(),
            &targets,
            sweep_batch,
            total_window,
            strategy,
        )
        .await
        {
            return Ok(ok);
        }
        if let Ok(ok) = try_advanced_protocol_bypass(
            session_id,
            is_initiator,
            local_v4.clone(),
            local_profile,
            remote_profile,
            remote_ip,
        )
        .await
        {
            return Ok(ok);
        }
        return Err(anyhow!("[{}] timed out after {}s", strategy, total_window.as_secs()));
    }

    // Stage 6C: Dual Pure-Random NAT4 — Synchronized Multi-Wave Birthday Fanout Matrix
    // Both peers run the exact same `synced_dual_waves` so they enter Stage 6D~6I together!
    let strategy = "Dual-Random-NAT4-AggressiveMatrix";
    let waves = synced_dual_waves;
    let fanout = cfg.fanout_per_socket.max(8);
    let stage6c_sockets = match local_profile.nat_type {
        NatType::SymmetricPortBlock { min_port, max_port } => {
            let pba_span = max_port.saturating_sub(min_port) as usize;
            let safe_cap = (pba_span / 2).clamp(64, 256);
            cfg.birthday_sockets.min(safe_cap)
        }
        _ => cfg.birthday_sockets,
    };
    warn!(
        "Stage 6C ({}): both peers are full-range random NAT4; launching {} steady fanout waves ({} sockets x {} fanout/socket, low-TTL={})",
        strategy, waves, stage6c_sockets, fanout, pre_punch_ttl
    );
    for wave in 1..=waves {
        let total_targets = (stage6c_sockets * fanout).min(64512);
        let targets = generate_birthday_ports(remote_ip, total_targets);
        info!(
            "Stage 6C wave {}/{}: {} sockets fanning out across {} random ports",
            wave, waves, stage6c_sockets, targets.len()
        );
        if let Ok(ok) = multi_socket_matrix_punch(
            session_id,
            is_initiator,
            None,
            &targets,
            stage6c_sockets,
            fanout,
            pre_punch_ttl,
            Duration::from_secs(5),
            strategy,
        )
        .await
        {
            return Ok(ok);
        }
    }

    // Stage 6D~6G: Unified Advanced Protocol Bypass (QUIC Path-Challenge -> TCP-P2P -> Fake-TCP -> ESP-50 -> GRE-47)
    if let Ok(ok) = try_advanced_protocol_bypass(
        session_id,
        is_initiator,
        local_v4.clone(),
        local_profile,
        remote_profile,
        remote_ip,
    )
    .await
    {
        return Ok(ok);
    }

    Err(anyhow!(
        "[{}] no collision across {} aggressive waves (dual pure-random NAT4)",
        strategy,
        waves
    ))
}

/// Build candidate SocketAddrs for a Cone or Sequential Symmetric NAT peer,
/// ordered from highest-probability exact step multiples outward.
pub fn build_predicted_targets(
    ip: Ipv4Addr,
    profile: &NatProfile,
    window: u16,
) -> Vec<SocketAddr> {
    let base = match profile.last_public_port {
        Some(p) => p,
        None => return vec![],
    };

    match profile.nat_type {
        NatType::Cone => vec![SocketAddr::new(IpAddr::V4(ip), base)],
        NatType::SymmetricEasyInc { step } => {
            let mut ports = Vec::new();
            let vel_shift = profile
                .port_velocity_per_sec
                .map(|v| (v * 1.2).round() as i32)
                .unwrap_or(0)
                .clamp(-128, 128);
            let center = (base as i32 + step.max(1) + vel_shift).clamp(1024, 65535) as u16;
            if vel_shift != 0 {
                for dt_mul in [1i32, 2] {
                    let vp = (base as i32 + vel_shift * dt_mul).clamp(1024, 65535) as u16;
                    if !ports.contains(&vp) {
                        ports.push(vp);
                    }
                }
            }
            for k in 1..=8i32 {
                let p = (base as i32 + k * step).clamp(1024, 65535) as u16;
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
            for offset in 1..=window {
                let hi = center.saturating_add(offset);
                if hi >= 1024 && !ports.contains(&hi) {
                    ports.push(hi);
                }
                let lo = center.saturating_sub(offset);
                if lo >= 1024 && !ports.contains(&lo) {
                    ports.push(lo);
                }
            }
            ports
                .into_iter()
                .map(|p| SocketAddr::new(IpAddr::V4(ip), p))
                .collect()
        }
        NatType::SymmetricEasyDec { step } => {
            let mut ports = Vec::new();
            let vel_shift = profile
                .port_velocity_per_sec
                .map(|v| (v * 1.2).round() as i32)
                .unwrap_or(0)
                .clamp(-128, 128);
            let center = (base as i32 - step.max(1) + vel_shift).clamp(1024, 65535) as u16;
            if vel_shift != 0 {
                for dt_mul in [1i32, 2] {
                    let vp = (base as i32 + vel_shift * dt_mul).clamp(1024, 65535) as u16;
                    if !ports.contains(&vp) {
                        ports.push(vp);
                    }
                }
            }
            for k in 1..=8i32 {
                let p = (base as i32 - k * step).clamp(1024, 65535) as u16;
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
            for offset in 1..=window {
                let lo = center.saturating_sub(offset);
                if lo >= 1024 && !ports.contains(&lo) {
                    ports.push(lo);
                }
                let hi = center.saturating_add(offset);
                if hi >= 1024 && !ports.contains(&hi) {
                    ports.push(hi);
                }
            }
            ports
                .into_iter()
                .map(|p| SocketAddr::new(IpAddr::V4(ip), p))
                .collect()
        }
        _ => vec![],
    }
}

/// Generate randomized ports strictly inside `[lo..=hi]` (used for CGNAT PBA block strike).
pub fn generate_range_ports(ip: Ipv4Addr, lo: u16, hi: u16, count: usize) -> Vec<SocketAddr> {
    let mut rng = rand::thread_rng();
    let mut all: Vec<u16> = (lo..=hi).collect();
    all.shuffle(&mut rng);
    all.into_iter()
        .take(count)
        .map(|p| SocketAddr::new(IpAddr::V4(ip), p))
        .collect()
}

/// Generate uniformly shuffled unique target ports across the ENTIRE valid port range
/// (`1024..=65535`) so carrier CGNATs that allocate low ports (e.g. China Mobile 4G/5G)
/// have the exact same hit probability as high ephemeral ports.
pub fn generate_birthday_ports(ip: Ipv4Addr, count: usize) -> Vec<SocketAddr> {
    let mut rng = rand::thread_rng();
    let mut all: Vec<u16> = (1024u16..=65535).collect();
    all.shuffle(&mut rng);
    all.into_iter()
        .take(count)
        .map(|p| SocketAddr::new(IpAddr::V4(ip), p))
        .collect()
}

/// Stage 3.5: RFC 4787 Port Preservation Strike.
/// Both peers deterministically derive 48 identical high ports from `session_id`, bind local
/// UDP sockets to those exact ports, and punch the matching ports (plus ±1) on the remote IP.
async fn port_preservation_strike(
    session_id: u64,
    is_initiator: bool,
    remote_ip: Ipv4Addr,
    port_count: usize,
    low_ttl: u32,
    overall_timeout: Duration,
) -> Result<PunchSuccess> {
    let strategy = "PortPreservation-Strike";
    let mut ports = Vec::with_capacity(port_count + 6);
    // Prioritize well-known UDP service ports (QUIC 443, IPsec NAT-T 4500/500, STUN 3478, NTP 123, DNS 53)
    // which many enterprise firewalls & CGNATs treat with looser EIM / Port-Preservation rules.
    for &wk in &[443u16, 4500, 3478, 500, 123, 53] {
        ports.push(wk);
    }
    let mut state = session_id ^ 0x9e37_79b9_7f4a_7c15;
    while ports.len() < port_count + 6 {
        // SplitMix64 deterministic PRNG so both peers pick the exact same port set
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let port = 20000u16 + (z % 40000) as u16;
        if !ports.contains(&port) {
            ports.push(port);
        }
    }

    let mut bound: Vec<(Arc<UdpSocket>, u16)> = Vec::with_capacity(ports.len());
    for p in ports {
        if let Ok(s) = bind_reusable_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), p)) {
            bound.push((Arc::new(s), p));
        }
    }
    if bound.is_empty() {
        return Err(anyhow!("[{}] failed to bind shared ports", strategy));
    }

    let (win_tx, mut win_rx) = mpsc::channel::<(Arc<UdpSocket>, SocketAddr)>(4);
    let (stop_tx, stop_rx) = watch::channel(false);
    let syn_pkt = Arc::new(encode_frame(FrameType::PunchSyn, session_id, b"syn"));
    let syn_ack_pkt = Arc::new(encode_frame(FrameType::PunchSynAck, session_id, b"synack"));
    let ack_pkt = Arc::new(encode_frame(FrameType::PunchAck, session_id, b"ack"));

    let mut handles = Vec::with_capacity(bound.len());
    for (sock, port) in bound {
        let targets = [
            SocketAddr::new(IpAddr::V4(remote_ip), port),
            SocketAddr::new(IpAddr::V4(remote_ip), port.saturating_add(1)),
            SocketAddr::new(IpAddr::V4(remote_ip), port.saturating_sub(1).max(1024)),
        ];
        let win_tx = win_tx.clone();
        let mut stop_rx = stop_rx.clone();
        let syn_pkt = syn_pkt.clone();
        let syn_ack_pkt = syn_ack_pkt.clone();

        handles.push(tokio::spawn(async move {
            if low_ttl > 0 && sock.set_ttl(low_ttl).is_ok() {
                for &t in &targets {
                    let _ = sock.send_to(&syn_pkt, t).await;
                }
                let _ = sock.set_ttl(64);
                sleep(Duration::from_millis(25)).await;
            }
            let mut buf = [0u8; 256];
            let mut interval = tokio::time::interval(Duration::from_millis(200));
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = interval.tick() => {
                        for &t in &targets {
                            let _ = sock.send_to(&syn_pkt, t).await;
                        }
                    }
                    recv = sock.recv_from(&mut buf) => {
                        if let Ok((n, from)) = recv {
                            if let Some((ft, sid, _)) = decode_frame(&buf[..n]) {
                                if sid != session_id {
                                    continue;
                                }
                                match ft {
                                    FrameType::PunchSyn => {
                                        let reply = if is_initiator { &syn_pkt } else { &syn_ack_pkt };
                                        for _ in 0..3 {
                                            let _ = sock.send_to(reply, from).await;
                                        }
                                    }
                                    FrameType::PunchSynAck if is_initiator => {
                                        let _ = win_tx.try_send((sock.clone(), from));
                                        break;
                                    }
                                    FrameType::PunchAck if !is_initiator => {
                                        let _ = win_tx.try_send((sock.clone(), from));
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
        }));
    }

    let result = timeout(overall_timeout, win_rx.recv()).await;
    let _ = stop_tx.send(true);
    drop(win_rx);
    for h in handles {
        h.abort();
    }

    match result {
        Ok(Some((socket, peer_addr))) => {
            if is_initiator {
                for _ in 0..5 {
                    let _ = socket.send_to(&ack_pkt, peer_addr).await;
                }
            }
            info!("[{}] Hole punch SUCCEEDED! peer={}", strategy, peer_addr);
            Ok(PunchSuccess {
                socket: DirectTransport::from_udp(socket),
                peer_addr,
                strategy: strategy.to_string(),
            })
        }
        _ => Err(anyhow!("[{}] timed out", strategy)),
    }
}

/// Continuously sweep a large list of unique target ports from a single Cone socket at ~2600 pkt/s,
/// never wasting bandwidth re-sending to the same port until the entire list finishes.
async fn single_socket_continuous_sweep(
    session_id: u64,
    is_initiator: bool,
    socket: Arc<UdpSocket>,
    targets: &[SocketAddr],
    batch_size: usize,
    overall_timeout: Duration,
    strategy: &str,
) -> Result<PunchSuccess> {
    let syn_pkt = encode_frame(FrameType::PunchSyn, session_id, b"syn");
    let syn_ack_pkt = encode_frame(FrameType::PunchSynAck, session_id, b"synack");
    let ack_pkt = encode_frame(FrameType::PunchAck, session_id, b"ack");

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let send_sock = socket.clone();
    let targets_owned = targets.to_vec();
    let syn_clone = syn_pkt.clone();
    let batch = batch_size.max(16);

    let sender = tokio::spawn(async move {
        let mut cursor = 0usize;
        while !*stop_rx.borrow() && !targets_owned.is_empty() {
            for _ in 0..batch {
                let t = targets_owned[cursor];
                cursor += 1;
                if cursor >= targets_owned.len() {
                    cursor = 0;
                }
                let _ = send_sock.send_to(&syn_clone, t).await;
            }
            tokio::select! {
                _ = sleep(Duration::from_millis(20)) => {}
                _ = stop_rx.changed() => break,
            }
        }
    });

    let mut buf = [0u8; 512];
    let deadline = Instant::now() + overall_timeout;
    let mut confirmed_peer: Option<SocketAddr> = None;

    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match timeout(rem, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if let Some((ft, sid, _)) = decode_frame(&buf[..n]) {
                    if sid != session_id {
                        continue;
                    }
                    match ft {
                        FrameType::PunchSyn => {
                            let reply = if is_initiator { &syn_pkt } else { &syn_ack_pkt };
                            for _ in 0..3 {
                                let _ = socket.send_to(reply, from).await;
                            }
                        }
                        FrameType::PunchSynAck => {
                            if is_initiator {
                                for _ in 0..5 {
                                    let _ = socket.send_to(&ack_pkt, from).await;
                                }
                                confirmed_peer = Some(from);
                                break;
                            }
                        }
                        FrameType::PunchAck => {
                            if !is_initiator {
                                confirmed_peer = Some(from);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            Ok(Err(_)) => {}
            Err(_) => break,
        }
    }

    let _ = stop_tx.send(true);
    let _ = sender.await;

    match confirmed_peer {
        Some(peer_addr) => {
            info!("[{}] Hole punch SUCCEEDED! peer={}", strategy, peer_addr);
            Ok(PunchSuccess {
                socket: DirectTransport::from_udp(socket),
                peer_addr,
                strategy: strategy.to_string(),
            })
        }
        None => Err(anyhow!("[{}] timed out", strategy)),
    }
}

/// Punch using a single socket toward a list of target SocketAddrs, completing 3-way UDP handshake.
async fn single_socket_punch(
    session_id: u64,
    is_initiator: bool,
    socket: Arc<UdpSocket>,
    targets: &[SocketAddr],
    low_ttl: u32,
    overall_timeout: Duration,
    strategy: &str,
) -> Result<PunchSuccess> {
    let syn_pkt = encode_frame(FrameType::PunchSyn, session_id, b"syn");
    let syn_ack_pkt = encode_frame(FrameType::PunchSynAck, session_id, b"synack");
    let ack_pkt = encode_frame(FrameType::PunchAck, session_id, b"ack");

    if low_ttl > 0 && socket.local_addr().map(|a| a.is_ipv4()).unwrap_or(false) {
        if socket.set_ttl(low_ttl).is_ok() {
            for &t in targets {
                let _ = socket.send_to(&syn_pkt, t).await;
            }
            let _ = socket.set_ttl(64);
            sleep(Duration::from_millis(30)).await;
        }
    }

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let send_sock = socket.clone();
    let targets_owned = targets.to_vec();
    let syn_clone = syn_pkt.clone();

    let sender = tokio::spawn(async move {
        let mut round = 0u32;
        while !*stop_rx.borrow() {
            for (idx, &t) in targets_owned.iter().enumerate() {
                let _ = send_sock.send_to(&syn_clone, t).await;
                if targets_owned.len() > 128 && idx % 64 == 63 {
                    sleep(Duration::from_millis(2)).await;
                }
            }
            round += 1;
            let wait = if round < 6 { 80 } else { 180 };
            tokio::select! {
                _ = sleep(Duration::from_millis(wait)) => {}
                _ = stop_rx.changed() => break,
            }
        }
    });

    let mut buf = [0u8; 512];
    let deadline = Instant::now() + overall_timeout;
    let mut confirmed_peer: Option<SocketAddr> = None;

    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match timeout(rem, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if let Some((ft, sid, _)) = decode_frame(&buf[..n]) {
                    if sid != session_id {
                        continue;
                    }
                    match ft {
                        FrameType::PunchSyn => {
                            if is_initiator {
                                // Peer's packet reached us! Immediately shoot PunchSyn back to its real
                                // external `from` address so it replies PunchSynAck -> instant 1-RTT hit!
                                let _ = socket.send_to(&syn_pkt, from).await;
                            } else {
                                let _ = socket.send_to(&syn_ack_pkt, from).await;
                            }
                        }
                        FrameType::PunchSynAck => {
                            if is_initiator {
                                for _ in 0..5 {
                                    let _ = socket.send_to(&ack_pkt, from).await;
                                }
                                confirmed_peer = Some(from);
                                break;
                            }
                        }
                        FrameType::PunchAck => {
                            if !is_initiator {
                                confirmed_peer = Some(from);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            Ok(Err(_)) => {}
            Err(_) => break,
        }
    }

    let _ = stop_tx.send(true);
    let _ = sender.await;

    match confirmed_peer {
        Some(peer_addr) => {
            info!("[{}] Hole punch SUCCEEDED! peer={}", strategy, peer_addr);
            Ok(PunchSuccess {
                socket: DirectTransport::from_udp(socket),
                peer_addr,
                strategy: strategy.to_string(),
            })
        }
        None => Err(anyhow!("[{}] timed out", strategy)),
    }
}

/// Aggressive Multi-Socket Fanout Matrix Punch:
/// Opens `socket_count` UDP sockets (optionally reusing `primary_sock` as socket #0).
/// Each socket sprays `fanout_per_socket` targets sliced round-robin from `targets`,
/// and all sockets concurrently listen for 3-way handshake completion.
async fn multi_socket_matrix_punch(
    session_id: u64,
    is_initiator: bool,
    primary_sock: Option<Arc<UdpSocket>>,
    targets: &[SocketAddr],
    socket_count: usize,
    fanout_per_socket: usize,
    low_ttl: u32,
    overall_timeout: Duration,
    strategy: &str,
) -> Result<PunchSuccess> {
    if targets.is_empty() || socket_count == 0 {
        return Err(anyhow!("Empty targets/sockets for matrix punch"));
    }

    let mut sockets = Vec::with_capacity(socket_count);
    if let Some(p) = primary_sock {
        sockets.push(p);
    }
    while sockets.len() < socket_count {
        match UdpSocket::bind("0.0.0.0:0").await {
            Ok(s) => sockets.push(Arc::new(s)),
            Err(_) => break, // Respect OS FD limit gracefully
        }
    }
    if sockets.is_empty() {
        return Err(anyhow!("Failed to bind UDP sockets for matrix punch"));
    }

    let (win_tx, mut win_rx) = mpsc::channel::<(Arc<UdpSocket>, SocketAddr)>(4);
    let (stop_tx, stop_rx) = watch::channel(false);

    let syn_pkt = Arc::new(encode_frame(FrameType::PunchSyn, session_id, b"syn"));
    let syn_ack_pkt = Arc::new(encode_frame(FrameType::PunchSynAck, session_id, b"synack"));
    let ack_pkt = Arc::new(encode_frame(FrameType::PunchAck, session_id, b"ack"));

    let fanout = fanout_per_socket.clamp(1, targets.len());
    let mut handles = Vec::with_capacity(sockets.len());

    for (sock_idx, sock) in sockets.into_iter().enumerate() {
        // Assign this socket its slice of `fanout` targets (wrap-around if targets < sockets*fanout)
        let mut my_targets = Vec::with_capacity(fanout);
        let start = (sock_idx * fanout) % targets.len();
        for k in 0..fanout {
            my_targets.push(targets[(start + k) % targets.len()]);
        }

        let win_tx = win_tx.clone();
        let mut stop_rx = stop_rx.clone();
        let syn_pkt = syn_pkt.clone();
        let syn_ack_pkt = syn_ack_pkt.clone();

        handles.push(tokio::spawn(async move {
            // Optional low-TTL pre-punch
            if low_ttl > 0 && sock.set_ttl(low_ttl).is_ok() {
                for &t in &my_targets {
                    let _ = sock.send_to(&syn_pkt, t).await;
                }
                let _ = sock.set_ttl(64);
            }

            let mut buf = [0u8; 256];
            // Gentle cadence (380ms) keeps CGNAT mappings alive without triggering carrier UDP rate-limits
            let mut interval = tokio::time::interval(Duration::from_millis(380));
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = interval.tick() => {
                        for &t in &my_targets {
                            let _ = sock.send_to(&syn_pkt, t).await;
                        }
                    }
                    recv = sock.recv_from(&mut buf) => {
                        if let Ok((n, from)) = recv {
                            if let Some((ft, sid, _)) = decode_frame(&buf[..n]) {
                                if sid != session_id {
                                    continue;
                                }
                                match ft {
                                    FrameType::PunchSyn => {
                                        let reply = if is_initiator { &syn_pkt } else { &syn_ack_pkt };
                                        for _ in 0..3 {
                                            let _ = sock.send_to(reply, from).await;
                                        }
                                    }
                                    FrameType::PunchSynAck => {
                                        if is_initiator {
                                            let _ = win_tx.try_send((sock.clone(), from));
                                            break;
                                        }
                                    }
                                    FrameType::PunchAck => {
                                        if !is_initiator {
                                            let _ = win_tx.try_send((sock.clone(), from));
                                            break;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
        }));
    }

    let result = timeout(overall_timeout, win_rx.recv()).await;
    let _ = stop_tx.send(true);
    drop(win_rx);
    for h in handles {
        h.abort();
    }

    match result {
        Ok(Some((socket, peer_addr))) => {
            // Only the initiator commits the single chosen pair by sending PunchAck 5x,
            // guaranteeing the responder locks onto the exact same (socket, peer_addr) pair!
            if is_initiator {
                for _ in 0..5 {
                    let _ = socket.send_to(&ack_pkt, peer_addr).await;
                }
            }
            info!("[{}] Matrix punch SUCCEEDED! peer={}", strategy, peer_addr);
            Ok(PunchSuccess {
                socket: DirectTransport::from_udp(socket),
                peer_addr,
                strategy: strategy.to_string(),
            })
        }
        _ => Err(anyhow!("[{}] no collision within wave timeout", strategy)),
    }
}

/// Unified Stage 6D~6I Parallel Advanced Protocol Bypass Race (shared 4.5s window):
/// Fires ALL capability-negotiated bypass transports CONCURRENTLY so even 1-2s timing skew
/// between peers never causes protocol mismatch (e.g. A sending N4X-DNS while B listens on TCP)!
/// First transport to complete verified handshake wins immediately and aborts all others.
async fn try_advanced_protocol_bypass(
    session_id: u64,
    is_initiator: bool,
    local_v4: Arc<UdpSocket>,
    local_profile: &NatProfile,
    remote_profile: &NatProfile,
    remote_ip: Ipv4Addr,
) -> Result<PunchSuccess> {
    let race_window = Duration::from_millis(4500);
    let (win_tx, mut win_rx) = mpsc::channel::<PunchSuccess>(8);
    let mut handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    if let Some(prev) = recall_strategy(remote_ip) {
        info!(
            "Stage 6D~6I 并行绕道竞速 (4.5s 共享窗口, 历史最优={}): 同步并发启动所有协商通过的进阶协议 -> {}",
            prev, remote_ip
        );
    } else {
        info!(
            "Stage 6D~6I 并行绕道竞速 (4.5s 共享窗口): 同步并发启动所有协商通过的进阶协议 -> {}",
            remote_ip
        );
    }

    // Build UDP/Mimic candidate endpoints
    let mut candidates: Vec<SocketAddr> = Vec::new();
    for &s in &remote_profile.samples {
        if s.is_ipv4() && !candidates.contains(&s) {
            candidates.push(s);
        }
    }
    if let Some(base) = remote_profile.last_public_port {
        for delta in [0i32, 1, -1, 2, -2, 3, -3, 4, -4, 8, -8, 16, -16] {
            let p = (base as i32 + delta).clamp(1024, 65535) as u16;
            let a = SocketAddr::new(IpAddr::V4(remote_ip), p);
            if !candidates.contains(&a) {
                candidates.push(a);
            }
        }
    }

    // Task 1: Method 16 — QUIC Path-Challenge on `local_v4`
    if !candidates.is_empty() {
        let tx = win_tx.clone();
        let sock = local_v4.clone();
        let cands = candidates.clone();
        handles.push(tokio::spawn(async move {
            if let Ok(ok) = single_socket_punch(
                session_id,
                is_initiator,
                sock,
                &cands,
                0,
                race_window,
                "QUIC-PathChallenge-Direct",
            )
            .await
            {
                let _ = tx.send(ok).await;
            }
        }));

        // Task 2: Method 24A — N4X QUIC 1-RTT Short Header Mimic (dedicated socket to avoid recv contention)
        if let Ok(q_sock) = UdpSocket::bind("0.0.0.0:0").await {
            let tx = win_tx.clone();
            let cands = candidates.clone();
            handles.push(tokio::spawn(async move {
                if let Ok(ok) = mimic_udp_punch(
                    session_id,
                    is_initiator,
                    Arc::new(q_sock),
                    &cands,
                    MimicMode::QuicShort,
                    race_window,
                    "N4X-QUIC-Mimic-Direct",
                )
                .await
                {
                    let _ = tx.send(ok).await;
                }
            }));
        }

        // Task 3: Method 24B — N4X DNS Query Header Mimic (dedicated socket to avoid recv contention)
        if let Ok(d_sock) = UdpSocket::bind("0.0.0.0:0").await {
            let tx = win_tx.clone();
            let cands = candidates;
            handles.push(tokio::spawn(async move {
                if let Ok(ok) = mimic_udp_punch(
                    session_id,
                    is_initiator,
                    Arc::new(d_sock),
                    &cands,
                    MimicMode::DnsQuery,
                    race_window,
                    "N4X-DNS-Mimic-Direct",
                )
                .await
                {
                    let _ = tx.send(ok).await;
                }
            }));
        }
    }

    // Task 4: Method 17 + 23 — Full-Platform RFC 5382/6544 ICE-TCP 8-Port Simultaneous Open Matrix
    if local_profile.supports_tcp_p2p && remote_profile.supports_tcp_p2p {
        let tx = win_tx.clone();
        let lp = local_profile.clone();
        let rp = remote_profile.clone();
        handles.push(tokio::spawn(async move {
            if let Ok(ok) = tcp_p2p_simultaneous_open_tunnel(
                session_id,
                is_initiator,
                &lp,
                &rp,
                remote_ip,
                race_window,
            )
            .await
            {
                let _ = tx.send(ok).await;
            }
        }));
    }

    // Tasks 5~9: Linux/Synology Raw Socket Bypasses (signaling-negotiated; auto-skipped on Android/Windows)
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let local_ip = local_profile
            .local_addrs
            .iter()
            .find_map(|a| match a.ip() {
                IpAddr::V4(v4) if !v4.is_loopback() => Some(v4),
                _ => None,
            })
            .unwrap_or(Ipv4Addr::UNSPECIFIED);

        if local_profile.supports_fake_tcp
            && remote_profile.supports_fake_tcp
            && !local_ip.is_unspecified()
        {
            let (lp, rp) = if is_initiator {
                (
                    derive_fake_tcp_port(session_id, 1),
                    derive_fake_tcp_port(session_id, 2),
                )
            } else {
                (
                    derive_fake_tcp_port(session_id, 2),
                    derive_fake_tcp_port(session_id, 1),
                )
            };
            let tx = win_tx.clone();
            handles.push(tokio::spawn(async move {
                if let Ok(ok) = raw_tunnel_punch(
                    session_id,
                    is_initiator,
                    crate::transport::linux_raw::RawMode::FakeTcp {
                        local_ip,
                        local_port: lp,
                        remote_port: rp,
                    },
                    remote_ip,
                    race_window,
                    "Fake-TCP-Raw",
                )
                .await
                {
                    let _ = tx.send(ok).await;
                }
            }));
        }

        if local_profile.supports_esp && remote_profile.supports_esp {
            let spi = derive_tunnel_spi(session_id);
            let tx = win_tx.clone();
            handles.push(tokio::spawn(async move {
                if let Ok(ok) = raw_tunnel_punch(
                    session_id,
                    is_initiator,
                    crate::transport::linux_raw::RawMode::Esp { spi },
                    remote_ip,
                    race_window,
                    "ESP-Proto50-Direct",
                )
                .await
                {
                    let _ = tx.send(ok).await;
                }
            }));
        }

        if local_profile.supports_gre && remote_profile.supports_gre {
            let key = derive_tunnel_spi(session_id);
            let tx = win_tx.clone();
            handles.push(tokio::spawn(async move {
                if let Ok(ok) = raw_tunnel_punch(
                    session_id,
                    is_initiator,
                    crate::transport::linux_raw::RawMode::Gre { key },
                    remote_ip,
                    race_window,
                    "GRE-Proto47-Direct",
                )
                .await
                {
                    let _ = tx.send(ok).await;
                }
            }));
        }

        if local_profile.supports_icmp && remote_profile.supports_icmp {
            let icmp_id = (derive_tunnel_spi(session_id) & 0xffff) as u16;
            let tx = win_tx.clone();
            handles.push(tokio::spawn(async move {
                if let Ok(ok) = raw_tunnel_punch(
                    session_id,
                    is_initiator,
                    crate::transport::linux_raw::RawMode::IcmpEcho { id: icmp_id },
                    remote_ip,
                    race_window,
                    "ICMP-Echo-Tunnel",
                )
                .await
                {
                    let _ = tx.send(ok).await;
                }
            }));
        }

        if local_profile.supports_udplite
            && remote_profile.supports_udplite
            && !local_ip.is_unspecified()
        {
            let (lp, rp) = if is_initiator {
                (
                    derive_fake_tcp_port(session_id, 3),
                    derive_fake_tcp_port(session_id, 4),
                )
            } else {
                (
                    derive_fake_tcp_port(session_id, 4),
                    derive_fake_tcp_port(session_id, 3),
                )
            };
            let tx = win_tx.clone();
            handles.push(tokio::spawn(async move {
                if let Ok(ok) = raw_tunnel_punch(
                    session_id,
                    is_initiator,
                    crate::transport::linux_raw::RawMode::UdpLite {
                        local_ip,
                        local_port: lp,
                        remote_port: rp,
                    },
                    remote_ip,
                    race_window,
                    "UDPLite-Proto136-Direct",
                )
                .await
                {
                    let _ = tx.send(ok).await;
                }
            }));
        }
    }

    drop(win_tx);
    let winner = timeout(race_window + Duration::from_millis(300), win_rx.recv()).await;
    for h in handles {
        h.abort();
    }

    match winner {
        Ok(Some(ok)) => {
            remember_strategy(remote_ip, &ok.strategy);
            Ok(ok)
        }
        _ => Err(anyhow!("parallel advanced protocol bypass race timed out")),
    }
}

/// Method 24: N4X Polymorphic UDP Morphing punch (wraps handshake & data in QUIC Short or DNS Query header).
async fn mimic_udp_punch(
    session_id: u64,
    is_initiator: bool,
    socket: Arc<UdpSocket>,
    targets: &[SocketAddr],
    mode: MimicMode,
    overall_timeout: Duration,
    strategy: &str,
) -> Result<PunchSuccess> {
    if targets.is_empty() {
        return Err(anyhow!("[{}] no targets", strategy));
    }
    let syn_wrapped = mode.wrap(
        session_id,
        &encode_frame(FrameType::PunchSyn, session_id, b"n4x"),
    );
    let ack_wrapped = mode.wrap(
        session_id,
        &encode_frame(FrameType::PunchAck, session_id, b"n4x"),
    );
    let deadline = Instant::now() + overall_timeout;
    let mut buf = [0u8; 2048];
    let mut got_peer = false;

    while Instant::now() < deadline {
        let pkt = if got_peer || is_initiator {
            &ack_wrapped
        } else {
            &syn_wrapped
        };
        for &t in targets.iter().take(16) {
            let _ = socket.send_to(pkt, t).await;
        }
        match timeout(Duration::from_millis(150), socket.recv_from(&mut buf)).await {
            Ok(Ok((n, peer_addr))) => {
                if let Some(inner) = mode.unwrap(session_id, &buf[..n]) {
                    if let Some((ft, sid, _)) = decode_frame(inner) {
                        if sid == session_id
                            && matches!(ft, FrameType::PunchSyn | FrameType::PunchAck)
                        {
                            got_peer = true;
                            for _ in 0..3 {
                                let _ = socket.send_to(&ack_wrapped, peer_addr).await;
                            }
                            if is_initiator || ft == FrameType::PunchAck {
                                info!("[{}] N4X Mimic punch SUCCEEDED! peer={}", strategy, peer_addr);
                                return Ok(PunchSuccess {
                                    socket: DirectTransport::from_mimic_udp(socket, mode, session_id),
                                    peer_addr,
                                    strategy: strategy.to_string(),
                                });
                            }
                        }
                    }
                }
            }
            _ => continue,
        }
    }
    Err(anyhow!("[{}] timed out", strategy))
}

/// Method 17: Full-platform RFC 5382 TCP Simultaneous Open P2P Data Tunnel.
/// Uses `SO_REUSEADDR` (+ `SO_REUSEPORT` on Unix) to simultaneously listen and connect across
/// candidate TCP endpoints, then verifies `session_id` with framed `PunchProbe`/`PunchAck`.
async fn tcp_p2p_simultaneous_open_tunnel(
    session_id: u64,
    is_initiator: bool,
    local_profile: &NatProfile,
    remote_profile: &NatProfile,
    remote_ip: Ipv4Addr,
    total_timeout: Duration,
) -> Result<PunchSuccess> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let shared_port = derive_fake_tcp_port(session_id, 0);
    let local_port = local_profile.tcp_local_port.unwrap_or(shared_port);

    let mut remote_ports: Vec<u16> = Vec::new();
    if let Some(p) = remote_profile.tcp_public_port {
        for delta in [0i32, 1, -1, 2, -2, 3] {
            let cand = (p as i32 + delta).clamp(1024, 65535) as u16;
            if !remote_ports.contains(&cand) {
                remote_ports.push(cand);
            }
        }
    }
    if !remote_ports.contains(&shared_port) {
        remote_ports.push(shared_port);
    }
    if let Some(p) = remote_profile.last_public_port {
        if !remote_ports.contains(&p) {
            remote_ports.push(p);
        }
    }
    if remote_ports.is_empty() {
        return Err(anyhow!("no TCP candidate ports"));
    }

    info!(
        "Stage 6D (TCP-P2P-Direct): RFC 5382/6544 ICE-TCP Matrix local_port={} -> {}:{:?}",
        local_port, remote_ip, remote_ports
    );

    let (win_tx, mut win_rx) = mpsc::channel::<(tokio::net::TcpStream, SocketAddr)>(2);
    let mut handles = Vec::new();

    // Passive reusable TcpListener on `local_port` (catches peer's SYN if our NAT maps passively)
    if let Ok(lsock) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) {
        let _ = lsock.set_reuse_address(true);
        #[cfg(unix)]
        let _ = lsock.set_reuse_port(true);
        let _ = lsock.set_nonblocking(true);
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), local_port);
        if lsock.bind(&bind_addr.into()).is_ok() && lsock.listen(8).is_ok() {
            if let Ok(listener) = tokio::net::TcpListener::from_std(lsock.into()) {
                let tx = win_tx.clone();
                handles.push(tokio::spawn(async move {
                    if let Ok((stream, addr)) = listener.accept().await {
                        let _ = tx.send((stream, addr)).await;
                    }
                }));
            }
        }
    }

    // Active simultaneous outbound TCP connect matrix (up to 8 candidate ports with jittered retry)
    for (idx, rp) in remote_ports.into_iter().take(8).enumerate() {
        let target = SocketAddr::new(IpAddr::V4(remote_ip), rp);
        let tx = win_tx.clone();
        handles.push(tokio::spawn(async move {
            for attempt in 0..3u64 {
                if attempt > 0 {
                    sleep(Duration::from_millis(220 + idx as u64 * 40)).await;
                }
                let sock = match Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let _ = sock.set_reuse_address(true);
                #[cfg(unix)]
                let _ = sock.set_reuse_port(true);
                let _ = sock.set_nonblocking(true);
                let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), local_port);
                if sock.bind(&bind_addr.into()).is_err() {
                    // Fallback to ephemeral port if OS rejects reuse bind
                    let any = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                    let _ = sock.bind(&any.into());
                }
                let tcp_sock = tokio::net::TcpSocket::from_std_stream(sock.into());
                if let Ok(Ok(stream)) =
                    timeout(Duration::from_millis(750), tcp_sock.connect(target)).await
                {
                    let peer = stream.peer_addr().unwrap_or(target);
                    let _ = tx.send((stream, peer)).await;
                    return;
                }
            }
        }));
    }
    drop(win_tx);

    let connected = timeout(total_timeout, win_rx.recv()).await;
    for h in handles {
        h.abort();
    }

    let (mut stream, peer_addr) = match connected {
        Ok(Some(pair)) => pair,
        _ => return Err(anyhow!("TCP-P2P-Direct timed out")),
    };

    // Framed N4P1 session verification over the newly established TCP stream
    let _ = stream.set_nodelay(true);
    let handshake_pkt = encode_frame(
        if is_initiator {
            FrameType::PunchAck
        } else {
            FrameType::PunchSyn
        },
        session_id,
        b"tcp-p2p",
    );
    let hdr = (handshake_pkt.len() as u16).to_be_bytes();
    timeout(Duration::from_millis(600), async {
        stream.write_all(&hdr).await?;
        stream.write_all(&handshake_pkt).await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| anyhow!("TCP-P2P handshake write timeout"))??;

    let mut len_buf = [0u8; 2];
    timeout(Duration::from_millis(800), stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| anyhow!("TCP-P2P handshake read timeout"))??;
    let flen = u16::from_be_bytes(len_buf) as usize;
    if flen == 0 || flen > 4096 {
        return Err(anyhow!("TCP-P2P invalid handshake frame len"));
    }
    let mut fbuf = vec![0u8; flen];
    timeout(Duration::from_millis(800), stream.read_exact(&mut fbuf))
        .await
        .map_err(|_| anyhow!("TCP-P2P handshake body timeout"))??;

    match decode_frame(&fbuf) {
        Some((FrameType::PunchSyn | FrameType::PunchAck, sid, _)) if sid == session_id => {
            info!(
                "[TCP-P2P-Direct] RFC 5382 TCP P2P tunnel ESTABLISHED! peer={}",
                peer_addr
            );
            Ok(PunchSuccess {
                socket: DirectTransport::from_tcp(stream, peer_addr),
                peer_addr,
                strategy: "TCP-P2P-Direct".to_string(),
            })
        }
        _ => Err(anyhow!("TCP-P2P session verification failed")),
    }
}

/// Methods 18/19/20: Linux/Synology Raw Socket handshake for Fake-TCP, ESP(50), and GRE(47).
#[cfg(all(target_os = "linux", not(target_os = "android")))]
async fn raw_tunnel_punch(
    session_id: u64,
    is_initiator: bool,
    mode: crate::transport::linux_raw::RawMode,
    remote_ip: Ipv4Addr,
    total_timeout: Duration,
    strategy: &str,
) -> Result<PunchSuccess> {
    let link = Arc::new(crate::transport::linux_raw::RawTunnelLink::new(
        mode, remote_ip,
    )?);
    let probe_pkt = encode_frame(FrameType::PunchSyn, session_id, b"raw-probe");
    let ack_pkt = encode_frame(FrameType::PunchAck, session_id, b"raw-ack");

    // For Fake-TCP, prime CGNAT stateful TCP table with SYN -> SYN-ACK -> ACK before data frames
    if matches!(mode, crate::transport::linux_raw::RawMode::FakeTcp { .. }) {
        for _ in 0..2 {
            let _ = link.send_fake_tcp_flags(0x02, &[]).await; // SYN
            sleep(Duration::from_millis(80)).await;
        }
        let _ = link.send_fake_tcp_flags(0x12, &[]).await; // SYN|ACK
        sleep(Duration::from_millis(60)).await;
        let _ = link.send_fake_tcp_flags(0x10, &[]).await; // ACK
    }

    let deadline = Instant::now() + total_timeout;
    let mut recv_buf = vec![0u8; 4096];
    let mut got_peer = false;

    while Instant::now() < deadline {
        let pkt = if got_peer || is_initiator {
            &ack_pkt
        } else {
            &probe_pkt
        };
        let _ = link.send(pkt).await;

        match timeout(Duration::from_millis(160), link.recv(&mut recv_buf)).await {
            Ok(Ok((n, peer_addr))) => {
                if let Some((ft, sid, _)) = decode_frame(&recv_buf[..n]) {
                    if sid == session_id
                        && matches!(ft, FrameType::PunchSyn | FrameType::PunchAck)
                    {
                        got_peer = true;
                        for _ in 0..3 {
                            let _ = link.send(&ack_pkt).await;
                        }
                        if is_initiator || ft == FrameType::PunchAck {
                            info!("[{}] Raw tunnel SUCCEEDED! peer={}", strategy, peer_addr);
                            return Ok(PunchSuccess {
                                socket: DirectTransport::Raw(link),
                                peer_addr,
                                strategy: strategy.to_string(),
                            });
                        }
                    }
                }
            }
            _ => continue,
        }
    }

    Err(anyhow!("[{}] timed out", strategy))
}
