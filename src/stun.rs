use crate::protocol::{NatProfile, NatType};
use anyhow::{anyhow, Result};
use rand::RngCore;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::{lookup_host, UdpSocket};
use tokio::time::timeout;
use tracing::{debug, warn};

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Public RFC 5389 STUN servers (diverse CN + Global providers/IPs to accurately detect Symmetric NAT & PBA blocks).
pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.miwifi.com:3478",
    "stun.qq.com:3478",
    "stun.chat.bilibili.com:3478",
    "stun.hitv.com:3478",
    "stun.cloudflare.com:3478",
    "stun.syncthing.net:3478",
    "stun.nextcloud.com:443",
    "stun.l.google.com:19302",
    "stun1.l.google.com:19302",
    "stun2.l.google.com:19302",
    "stun3.l.google.com:19302",
    "stun4.l.google.com:19302",
    "stun.sipgate.net:3478",
    "stun.voip.blackberry.com:3478",
];

/// Build a 20-byte RFC 5389 STUN Binding Request and return (packet, tx_id).
pub fn build_binding_request() -> ([u8; 20], [u8; 12]) {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    let mut tx_id = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut tx_id);
    pkt[8..20].copy_from_slice(&tx_id);
    (pkt, tx_id)
}

/// Build a minimal RFC 5389 STUN Binding Success Response with XOR-MAPPED-ADDRESS.
/// Used by `local_server` for offline/simulated testing.
pub fn build_binding_response(tx_id: &[u8; 12], peer: SocketAddr) -> Vec<u8> {
    let mut attr = Vec::new();
    match peer {
        SocketAddr::V4(v4) => {
            attr.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            attr.extend_from_slice(&8u16.to_be_bytes());
            attr.push(0x00);
            attr.push(0x01); // IPv4
            let xport = v4.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            attr.extend_from_slice(&xport.to_be_bytes());
            let ip_u32 = u32::from(*v4.ip()) ^ STUN_MAGIC_COOKIE;
            attr.extend_from_slice(&ip_u32.to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            attr.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            attr.extend_from_slice(&20u16.to_be_bytes());
            attr.push(0x00);
            attr.push(0x02); // IPv6
            let xport = v6.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            attr.extend_from_slice(&xport.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(tx_id);
            let octets = v6.ip().octets();
            for i in 0..16 {
                attr.push(octets[i] ^ mask[i]);
            }
        }
    }

    let mut pkt = Vec::with_capacity(20 + attr.len());
    pkt.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
    pkt.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(tx_id);
    pkt.extend_from_slice(&attr);
    pkt
}

/// Parse an RFC 5389 STUN Binding Request, returning its 12-byte transaction ID.
pub fn parse_binding_request(data: &[u8]) -> Option<[u8; 12]> {
    if data.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    let cookie = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if msg_type != STUN_BINDING_REQUEST || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&data[8..20]);
    Some(tx_id)
}

/// Parse an RFC 5389 STUN Binding Response and extract the mapped SocketAddr.
pub fn parse_binding_response(data: &[u8], expected_tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if data.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let cookie = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if msg_type != STUN_BINDING_SUCCESS || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    if &data[8..20] != expected_tx_id {
        return None;
    }
    let end = (20 + msg_len).min(data.len());
    let mut pos = 20;
    let mut fallback_mapped = None;

    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let attr_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            break;
        }
        let val = &data[pos..pos + attr_len];
        if attr_type == ATTR_XOR_MAPPED_ADDRESS {
            if let Some(addr) = parse_xor_addr(val, expected_tx_id) {
                return Some(addr);
            }
        } else if attr_type == ATTR_MAPPED_ADDRESS {
            fallback_mapped = parse_mapped_addr(val);
        }
        // Pad to 4-byte boundary
        let padded = (attr_len + 3) & !3;
        pos += padded;
    }

    fallback_mapped
}

fn parse_xor_addr(val: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 8 {
        return None;
    }
    let family = val[1];
    let xport = u16::from_be_bytes([val[2], val[3]]);
    let port = xport ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match family {
        0x01 => {
            let xip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            let ip = Ipv4Addr::from(xip ^ STUN_MAGIC_COOKIE);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 if val.len() >= 20 => {
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(tx_id);
            let mut octets = [0u8; 16];
            for i in 0..16 {
                octets[i] = val[4 + i] ^ mask[i];
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

fn parse_mapped_addr(val: &[u8]) -> Option<SocketAddr> {
    if val.len() < 8 {
        return None;
    }
    let family = val[1];
    let port = u16::from_be_bytes([val[2], val[3]]);
    match family {
        0x01 => {
            let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 if val.len() >= 20 => {
            let octets: [u8; 16] = val[4..20].try_into().ok()?;
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

/// Send one STUN Binding Request over `socket` to `target` with retries.
pub async fn stun_query(
    socket: &UdpSocket,
    target: SocketAddr,
    per_try_timeout: Duration,
) -> Result<SocketAddr> {
    let (req, tx_id) = build_binding_request();
    let mut buf = [0u8; 512];

    for _ in 0..2 {
        socket.send_to(&req, target).await?;
        let deadline = tokio::time::Instant::now() + per_try_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match timeout(remaining, socket.recv_from(&mut buf)).await {
                Ok(Ok((n, _from))) => {
                    if let Some(mapped) = parse_binding_response(&buf[..n], &tx_id) {
                        return Ok(mapped);
                    }
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => break,
            }
        }
    }
    Err(anyhow!("STUN timeout to {}", target))
}

/// Classify NAT behavior from a sequence of observed public SocketAddrs from the SAME local socket.
pub fn classify_nat(samples: &[SocketAddr]) -> NatType {
    if samples.len() < 2 {
        return NatType::Unknown;
    }

    let ports: Vec<u16> = samples.iter().map(|s| s.port()).collect();
    if ports.iter().all(|&p| p == ports[0]) {
        return NatType::Cone;
    }

    // Compute consecutive port deltas (allowing small positive or negative steps)
    let mut deltas: Vec<i32> = Vec::with_capacity(ports.len() - 1);
    for w in ports.windows(2) {
        deltas.push(w[1] as i32 - w[0] as i32);
    }

    let all_pos = deltas.iter().all(|&d| (1..=64).contains(&d));
    let all_neg = deltas.iter().all(|&d| (-64..=-1).contains(&d));

    if all_pos {
        let min_d = *deltas.iter().min().unwrap();
        let max_d = *deltas.iter().max().unwrap();
        if max_d - min_d <= 16 {
            let avg = (deltas.iter().sum::<i32>() as f32 / deltas.len() as f32).round() as i32;
            return NatType::SymmetricEasyInc { step: avg.max(1) };
        }
    }

    if all_neg {
        let min_d = *deltas.iter().min().unwrap();
        let max_d = *deltas.iter().max().unwrap();
        if max_d - min_d <= 24 {
            let avg = (deltas.iter().sum::<i32>().abs() as f32 / deltas.len() as f32).round() as i32;
            return NatType::SymmetricEasyDec { step: avg.max(1) };
        }
    }

    // Detect CGNAT Port Block Allocation (PBA): ports look random, but stay within a <= 8192 port block
    let min_port = *ports.iter().min().unwrap();
    let max_port = *ports.iter().max().unwrap();
    if samples.len() >= 3 && max_port.saturating_sub(min_port) <= 8192 {
        return NatType::SymmetricPortBlock { min_port, max_port };
    }

    NatType::SymmetricRandom
}

/// Probe IPv4 NAT type using a shared UDP socket against multiple STUN servers.
pub async fn probe_ipv4_nat(
    socket: &UdpSocket,
    stun_servers: &[String],
    max_samples: usize,
) -> (NatType, Vec<SocketAddr>) {
    let mut samples = Vec::new();
    let mut used_targets = Vec::new();

    for server in stun_servers {
        if samples.len() >= max_samples {
            break;
        }
        let resolved: Vec<SocketAddr> = match timeout(Duration::from_secs(2), lookup_host(server)).await
        {
            Ok(Ok(addrs)) => addrs.filter(|a| a.is_ipv4()).collect(),
            _ => {
                debug!("Failed to resolve IPv4 STUN server {}", server);
                continue;
            }
        };

        for addr in resolved.into_iter().take(1) {
            if used_targets.contains(&addr) {
                continue;
            }
            used_targets.push(addr);
            match stun_query(socket, addr, Duration::from_millis(800)).await {
                Ok(mapped) => {
                    debug!("STUN {} -> {}", addr, mapped);
                    samples.push(mapped);
                }
                Err(e) => {
                    debug!("STUN {} failed: {}", addr, e);
                }
            }
            if samples.len() >= max_samples {
                break;
            }
        }
    }

    let nat_type = classify_nat(&samples);
    (nat_type, samples)
}

/// Probe public IPv6 endpoint via IPv6-capable STUN servers.
pub async fn probe_ipv6(socket_v6: &UdpSocket, stun_servers: &[String]) -> Option<SocketAddr> {
    for server in stun_servers {
        let resolved: Vec<SocketAddr> = match timeout(Duration::from_secs(2), lookup_host(server)).await
        {
            Ok(Ok(addrs)) => addrs.filter(|a| a.is_ipv6()).collect(),
            _ => continue,
        };
        for addr in resolved.into_iter().take(1) {
            if let Ok(mapped) = stun_query(socket_v6, addr, Duration::from_millis(1200)).await {
                return Some(mapped);
            }
        }
    }
    None
}

/// Helper to discover local non-loopback IPv4 address via routing table trick (no packets sent).
pub fn detect_local_ipv4() -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("223.5.5.5:53").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

/// Build a full NatProfile from STUN v4 + optional STUN v6 + optional UPnP.
pub async fn build_nat_profile(
    socket_v4: &UdpSocket,
    socket_v6: Option<&UdpSocket>,
    stun_servers: &[String],
    enable_upnp: bool,
) -> NatProfile {
    let (nat_type, samples) = probe_ipv4_nat(socket_v4, stun_servers, 12).await;
    let public_ipv4 = samples.last().map(|s| s.ip().to_string());
    let last_public_port = samples.last().map(|s| s.port());

    let public_ipv6 = match socket_v6 {
        Some(s6) => probe_ipv6(s6, stun_servers).await,
        None => None,
    };

    let mut local_addrs = Vec::new();
    if let (Some(local_ip), Ok(local_addr)) = (detect_local_ipv4(), socket_v4.local_addr()) {
        local_addrs.push(SocketAddr::new(IpAddr::V4(local_ip), local_addr.port()));
    }

    let upnp_addr = if enable_upnp {
        if let (Some(local_ip), Ok(local_addr)) = (detect_local_ipv4(), socket_v4.local_addr()) {
            match crate::upnp::try_map_udp_port(local_ip, local_addr.port()).await {
                Ok(ext) => Some(ext),
                Err(e) => {
                    warn!("UPnP mapping unavailable: {}", e);
                    None
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    NatProfile {
        nat_type,
        public_ipv4,
        last_public_port,
        samples,
        public_ipv6,
        upnp_addr,
        local_addrs,
    }
}

/// Merge newly probed STUN IPv4 samples into a cross-retry history (up to `max_history` samples
/// sharing the current public IPv4) to refine CGNAT PBA bounds and enrich priority target ports.
pub fn merge_nat_samples(
    profile: &mut NatProfile,
    history: &mut Vec<SocketAddr>,
    max_history: usize,
) {
    let Some(cur_ip) = profile
        .public_ipv4
        .as_deref()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
    else {
        return;
    };

    // Drop samples from a different external IPv4 (e.g. carrier IP rotation / multi-WAN switch)
    history.retain(|a| match a.ip() {
        IpAddr::V4(ip) => ip == cur_ip,
        _ => false,
    });

    for &s in &profile.samples {
        if let IpAddr::V4(ip) = s.ip() {
            if ip == cur_ip {
                history.push(s);
            }
        }
    }
    if history.len() > max_history {
        let excess = history.len() - max_history;
        history.drain(0..excess);
    }

    // Refine PBA min/max range with accumulated observations when NAT is non-Cone & non-Sequential
    if history.len() >= 3
        && matches!(
            profile.nat_type,
            NatType::SymmetricPortBlock { .. } | NatType::SymmetricRandom
        )
    {
        let min_p = history.iter().map(|s| s.port()).min().unwrap();
        let max_p = history.iter().map(|s| s.port()).max().unwrap();
        if max_p.saturating_sub(min_p) <= 8192 {
            profile.nat_type = NatType::SymmetricPortBlock {
                min_port: min_p,
                max_port: max_p,
            };
        } else {
            profile.nat_type = NatType::SymmetricRandom;
        }
    }

    // Populate up to 20 most-recent unique samples so peer sweeps prioritize active observed ports
    let mut unique_recent: Vec<SocketAddr> = Vec::with_capacity(20);
    for &s in history.iter().rev() {
        if !unique_recent.contains(&s) {
            unique_recent.push(s);
            if unique_recent.len() >= 20 {
                break;
            }
        }
    }
    unique_recent.reverse();
    if !unique_recent.is_empty() {
        profile.samples = unique_recent;
    }
}
