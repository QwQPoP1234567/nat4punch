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

/// Probe IPv4 NAT type AND measure CGNAT external port allocation velocity (ports/sec)
/// using precise timestamps for time-port joint prediction.
async fn probe_ipv4_nat_with_velocity(
    socket: &UdpSocket,
    stun_servers: &[String],
    max_samples: usize,
) -> (NatType, Vec<SocketAddr>, Option<f32>) {
    let mut samples: Vec<SocketAddr> = Vec::new();
    let mut timed: Vec<(tokio::time::Instant, u16)> = Vec::new();
    let mut used_targets = Vec::new();

    for server in stun_servers {
        if samples.len() >= max_samples {
            break;
        }
        let resolved: Vec<SocketAddr> = match timeout(Duration::from_secs(2), lookup_host(server)).await
        {
            Ok(Ok(addrs)) => addrs.filter(|a| a.is_ipv4()).collect(),
            _ => continue,
        };
        for addr in resolved.into_iter().take(1) {
            if used_targets.contains(&addr) {
                continue;
            }
            used_targets.push(addr);
            if let Ok(mapped) = stun_query(socket, addr, Duration::from_millis(800)).await {
                samples.push(mapped);
                timed.push((tokio::time::Instant::now(), mapped.port()));
            }
            if samples.len() >= max_samples {
                break;
            }
        }
    }

    let nat_type = classify_nat(&samples);
    let velocity = if timed.len() >= 2
        && matches!(
            nat_type,
            NatType::SymmetricEasyInc { .. } | NatType::SymmetricEasyDec { .. }
        ) {
        let (t0, p0) = timed[0];
        let (t1, p1) = *timed.last().unwrap();
        let dt = t1.saturating_duration_since(t0).as_secs_f32();
        if dt >= 0.05 {
            let v = (p1 as f32 - p0 as f32) / dt;
            if v.abs() <= 500.0 {
                Some(v)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    (nat_type, samples, velocity)
}

/// Discover additional global unicast IPv6 endpoints (RFC 4941 privacy + EUI-64 addresses).
fn discover_global_ipv6s(port: u16, exclude: Option<SocketAddr>) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if port == 0 {
        return out;
    }
    let mut push_v6 = |v6: Ipv6Addr| {
        let seg0 = v6.segments()[0];
        let is_global = !v6.is_loopback()
            && !v6.is_unspecified()
            && (seg0 & 0xffc0) != 0xfe80 // not link-local
            && (seg0 & 0xfe00) != 0xfc00 // not ULA
            && !v6.is_multicast();
        if is_global {
            let sa = SocketAddr::new(IpAddr::V6(v6), port);
            if exclude != Some(sa) && !out.contains(&sa) && out.len() < 4 {
                out.push(sa);
            }
        }
    };

    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 && !ifap.is_null() {
            let mut cur = ifap;
            while !cur.is_null() {
                let ifa = &*cur;
                if !ifa.ifa_addr.is_null() && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET6 {
                    let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                    push_v6(Ipv6Addr::from(sin6.sin6_addr.s6_addr));
                }
                cur = ifa.ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
    }

    for probe in ["[2400:3200::1]:53", "[2001:4860:4860::8888]:80"] {
        if let Ok(sock) = std::net::UdpSocket::bind("[::]:0") {
            if sock.connect(probe).is_ok() {
                if let Ok(SocketAddr::V6(sa)) = sock.local_addr() {
                    push_v6(*sa.ip());
                }
            }
        }
    }
    out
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

fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() || ip.is_multicast() || ip.is_broadcast() {
        return false;
    }
    // Exclude our own nat4punch virtual VPN subnet (10.66.0.0/24)
    if o[0] == 10 && o[1] == 66 && o[2] == 0 {
        return false;
    }
    // Exclude Clash / sing-box / Surge Fake-IP TUN range (198.18.0.0/15)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    true
}

/// Rank LAN IPs so real physical LAN interfaces (192.168.x.x / 10.x.x.x / 172.16-31.x.x)
/// come first and virtual bridges (Docker 172.17.0.1 / Tailscale 100.64.x.x) come last.
fn lan_ipv4_priority(ip: Ipv4Addr) -> u8 {
    let o = ip.octets();
    if o[0] == 192 && o[1] == 168 {
        return 0;
    }
    if o[0] == 10 {
        return 1;
    }
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        // Docker default bridge 172.17.0.1 is usually container-only, deprioritize it
        if o[1] == 17 && o[2] == 0 && o[3] == 1 {
            return 4;
        }
        return 2;
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return 5;
    }
    3
}

/// Discover ALL usable local IPv4 addresses across all active NICs (Wi-Fi, Ethernet, multi-NIC NAS, etc.).
/// Filters out loopback, APIPA, Fake-IP TUN (198.18/15), and nat4punch's own 10.66.0.0/24 subnet.
pub fn discover_local_ipv4s() -> Vec<Ipv4Addr> {
    let mut found: Vec<Ipv4Addr> = Vec::new();
    let mut push_ip = |ip: Ipv4Addr| {
        if is_usable_lan_ipv4(ip) && !found.contains(&ip) {
            found.push(ip);
        }
    };

    // 1. OS interface enumeration
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 && !ifap.is_null() {
            let mut cur = ifap;
            while !cur.is_null() {
                let ifa = &*cur;
                if !ifa.ifa_addr.is_null()
                    && (ifa.ifa_flags as i32 & libc::IFF_UP) != 0
                    && (ifa.ifa_flags as i32 & libc::IFF_LOOPBACK) == 0
                    && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET
                {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    push_ip(ip);
                }
                cur = ifa.ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
    }

    #[cfg(windows)]
    {
        use std::net::ToSocketAddrs;
        if let Ok(host) = std::env::var("COMPUTERNAME") {
            if let Ok(addrs) = (host.as_str(), 0u16).to_socket_addrs() {
                for sa in addrs {
                    if let IpAddr::V4(ip) = sa.ip() {
                        push_ip(ip);
                    }
                }
            }
        }
    }

    // 2. Zero-packet routing-table probes across common WAN & private LAN subnets
    for probe_target in [
        "223.5.5.5:53",
        "114.114.114.114:53",
        "192.168.1.1:53",
        "192.168.0.1:53",
        "192.168.3.1:53",
        "10.0.0.1:53",
        "172.16.0.1:53",
    ] {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(probe_target).is_ok() {
                if let Ok(sa) = sock.local_addr() {
                    if let IpAddr::V4(ip) = sa.ip() {
                        push_ip(ip);
                    }
                }
            }
        }
    }

    found.sort_by_key(|ip| lan_ipv4_priority(*ip));
    found.truncate(8);
    found
}

/// Helper to discover primary local non-loopback IPv4 address.
pub fn detect_local_ipv4() -> Option<Ipv4Addr> {
    discover_local_ipv4s().into_iter().next()
}

/// Build a full NatProfile from STUN v4 + optional STUN v6 + optional UPnP (run in parallel for speed!).
pub async fn build_nat_profile(
    socket_v4: &UdpSocket,
    socket_v6: Option<&UdpSocket>,
    stun_servers: &[String],
    enable_upnp: bool,
) -> NatProfile {
    let local_port = socket_v4.local_addr().map(|a| a.port()).unwrap_or(0);
    let local_ips = discover_local_ipv4s();
    let local_addrs: Vec<SocketAddr> = if local_port > 0 {
        local_ips
            .iter()
            .map(|&ip| SocketAddr::new(IpAddr::V4(ip), local_port))
            .collect()
    } else {
        Vec::new()
    };
    let primary_local_ip = local_ips.first().copied();

    // Run IPv4 STUN, IPv6 STUN, and UPnP/PCP/NAT-PMP concurrently (cuts probe latency from ~7s to ~2s!)
    let (v4_res, public_ipv6, upnp_addr, tcp_probe) = tokio::join!(
        probe_ipv4_nat_with_velocity(socket_v4, stun_servers, 12),
        async {
            match socket_v6 {
                Some(s6) => probe_ipv6(s6, stun_servers).await,
                None => None,
            }
        },
        async {
            if enable_upnp {
                if let Some(local_ip) = primary_local_ip {
                    if local_port > 0 {
                        match crate::upnp::try_map_udp_port(local_ip, local_port).await {
                            Ok(ext) => return Some(ext),
                            Err(e) => {
                                warn!("UPnP mapping unavailable: {}", e);
                            }
                        }
                    }
                }
            }
            None
        },
        probe_tcp_public_port(stun_servers),
    );
    let (nat_type, samples, port_velocity_per_sec) = v4_res;
    let (tcp_local_port, tcp_public_port) = tcp_probe;
    let platform = crate::transport::current_platform().to_string();
    let (supports_fake_tcp, supports_esp, supports_gre, supports_icmp, supports_udplite) =
        crate::transport::probe_raw_capabilities();
    let v6_local_port = socket_v6
        .and_then(|s| s.local_addr().ok())
        .map(|a| a.port())
        .unwrap_or(0);
    let extra_ipv6_addrs = discover_global_ipv6s(v6_local_port, public_ipv6);

    let public_ipv4 = samples.last().map(|s| s.ip().to_string());
    let last_public_port = samples.last().map(|s| s.port());

    NatProfile {
        nat_type,
        public_ipv4,
        last_public_port,
        samples,
        public_ipv6,
        upnp_addr,
        local_addrs,
        platform,
        supports_tcp_p2p: true,
        supports_fake_tcp,
        supports_esp,
        supports_gre,
        supports_icmp,
        supports_udplite,
        tcp_public_port,
        tcp_local_port,
        port_velocity_per_sec,
        extra_ipv6_addrs,
        punch_tier: 2,
    }
}

/// Fast RFC 5389 STUN-over-TCP probe to discover our public TCP mapped port
/// using a reusable local TCP port for RFC 5382 TCP Simultaneous Open.
async fn probe_tcp_public_port(stun_servers: &[String]) -> (Option<u16>, Option<u16>) {
    use socket2::{Domain, Protocol, Socket, Type};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tcp_candidates = [
        "stun.stunprotocol.org:3478",
        "stun.l.google.com:19302",
        "stun1.l.google.com:19302",
    ];

    for server in tcp_candidates
        .iter()
        .copied()
        .chain(stun_servers.iter().map(|s| s.as_str()).take(2))
    {
        let target = match timeout(Duration::from_millis(500), lookup_host(server)).await {
            Ok(Ok(mut addrs)) => match addrs.find(|a| a.is_ipv4()) {
                Some(a) => a,
                None => continue,
            },
            _ => continue,
        };

        let sock = match Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let _ = sock.set_reuse_address(true);
        #[cfg(unix)]
        let _ = sock.set_reuse_port(true);
        let _ = sock.set_nonblocking(true);
        let bind_addr: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        if sock.bind(&bind_addr.into()).is_err() {
            continue;
        }
        let local_port = sock
            .local_addr()
            .ok()
            .and_then(|a| a.as_socket())
            .map(|s| s.port());
        let tcp_sock = tokio::net::TcpSocket::from_std_stream(sock.into());
        let mut stream = match timeout(Duration::from_millis(700), tcp_sock.connect(target)).await {
            Ok(Ok(s)) => s,
            _ => continue,
        };
        let (req, tx_id) = build_binding_request();
        if timeout(Duration::from_millis(400), stream.write_all(&req))
            .await
            .is_err()
        {
            continue;
        }
        let mut buf = [0u8; 256];
        if let Ok(Ok(n)) = timeout(Duration::from_millis(600), stream.read(&mut buf)).await {
            if let Some(mapped) = parse_binding_response(&buf[..n], &tx_id) {
                return (local_port, Some(mapped.port()));
            }
        }
    }
    (None, None)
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
        let span = max_p.saturating_sub(min_p);
        if span <= 8192 {
            // Snap PBA bounds to ISP power-of-2 block alignment (256 / 512 / 1024 / 2048)
            let block_size: u16 = if span <= 256 {
                256
            } else if span <= 512 {
                512
            } else if span <= 1024 {
                1024
            } else if span <= 2048 {
                2048
            } else {
                4096
            };
            let aligned_min = (min_p / block_size) * block_size;
            let aligned_max = aligned_min.saturating_add(block_size - 1).max(max_p);
            profile.nat_type = NatType::SymmetricPortBlock {
                min_port: aligned_min.max(1024),
                max_port: aligned_max,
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
