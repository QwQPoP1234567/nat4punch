use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// Magic header for UDP hole-punching handshake frames (plaintext, zero overhead).
pub const PACKET_MAGIC: [u8; 4] = *b"N4P1";

/// Magic header for ChaCha20-Poly1305 E2EE tunnel & Mesh VPN data frames.
/// Uses distinct magic so relay/receivers never confuse ciphertext with plaintext IPv4 headers.
pub const PACKET_MAGIC_E2EE: [u8; 4] = *b"N4E1";

/// Detailed NAT classification inspired by EasyTier & RFC 5780.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NatType {
    /// Endpoint-independent mapping (NAT1 / NAT2 / NAT3).
    Cone,
    /// Symmetric NAT (NAT4) with sequentially incrementing external ports.
    SymmetricEasyInc { step: i32 },
    /// Symmetric NAT (NAT4) with sequentially decrementing external ports.
    SymmetricEasyDec { step: i32 },
    /// Carrier-Grade NAT4 using Port Block Allocation (PBA): random within a narrow port block.
    SymmetricPortBlock { min_port: u16, max_port: u16 },
    /// Symmetric NAT (NAT4) with unpredictable / full-range random external ports.
    SymmetricRandom,
    /// Could not reach STUN servers.
    Unknown,
}

impl NatType {
    pub fn is_symmetric(&self) -> bool {
        matches!(
            self,
            NatType::SymmetricEasyInc { .. }
                | NatType::SymmetricEasyDec { .. }
                | NatType::SymmetricPortBlock { .. }
                | NatType::SymmetricRandom
        )
    }

    pub fn is_predictable(&self) -> bool {
        matches!(
            self,
            NatType::Cone | NatType::SymmetricEasyInc { .. } | NatType::SymmetricEasyDec { .. }
        )
    }
}

fn default_true() -> bool {
    true
}

/// Result of probing local network / NAT behavior + platform transport capabilities.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatProfile {
    pub nat_type: NatType,
    /// Public IPv4 address observed via STUN.
    pub public_ipv4: Option<String>,
    /// Last observed public IPv4 port (base port for prediction).
    pub last_public_port: Option<u16>,
    /// All sampled public endpoints from STUN servers.
    pub samples: Vec<SocketAddr>,
    /// Public IPv6 endpoint observed via IPv6 STUN (if available).
    pub public_ipv6: Option<SocketAddr>,
    /// External IPv4 endpoint mapped via UPnP IGD / NAT-PMP / PCP (if available).
    pub upnp_addr: Option<SocketAddr>,
    /// Local LAN addresses (for same-LAN direct shortcut).
    pub local_addrs: Vec<SocketAddr>,
    /// Runtime platform tag ("android", "windows", "linux", "macos") for capability negotiation.
    #[serde(default)]
    pub platform: String,
    /// Whether this peer supports full-platform RFC 5382 TCP Simultaneous Open P2P tunnel.
    #[serde(default = "default_true")]
    pub supports_tcp_p2p: bool,
    /// Whether this peer supports Linux Raw Fake-TCP (SOCK_RAW + IPPROTO_TCP). False on Android/Windows.
    #[serde(default)]
    pub supports_fake_tcp: bool,
    /// Whether this peer supports Linux Raw IPsec ESP (Protocol 50). False on Android/Windows.
    #[serde(default)]
    pub supports_esp: bool,
    /// Whether this peer supports Linux Raw GRE (Protocol 47). False on Android/Windows.
    #[serde(default)]
    pub supports_gre: bool,
    /// Whether this peer supports Linux Raw ICMP Echo Tunnel (Protocol 1). False on Android/Windows.
    #[serde(default)]
    pub supports_icmp: bool,
    /// Whether this peer supports Linux Raw UDP-Lite (Protocol 136). False on Android/Windows.
    #[serde(default)]
    pub supports_udplite: bool,
    /// Observed public TCP mapped port (via TCP STUN, if reachable) for RFC 5382 Simultaneous Open.
    #[serde(default)]
    pub tcp_public_port: Option<u16>,
    /// Local reusable TCP port bound during TCP STUN probe.
    #[serde(default)]
    pub tcp_local_port: Option<u16>,
    /// Measured CGNAT external port allocation velocity (ports/sec) for time-port joint prediction.
    #[serde(default)]
    pub port_velocity_per_sec: Option<f32>,
    /// Additional global IPv6 endpoints (e.g. RFC 4941 privacy + EUI-64 addresses) for multi-IPv6 racing.
    #[serde(default)]
    pub extra_ipv6_addrs: Vec<SocketAddr>,
    /// Local punch intensity tier (1=mild, 2=aggressive, 3=extreme) so both peers synchronize stage durations.
    #[serde(default)]
    pub punch_tier: u8,
}

impl Default for NatProfile {
    fn default() -> Self {
        Self {
            nat_type: NatType::Unknown,
            public_ipv4: None,
            last_public_port: None,
            samples: Vec::new(),
            public_ipv6: None,
            upnp_addr: None,
            local_addrs: Vec::new(),
            platform: String::new(),
            supports_tcp_p2p: true,
            supports_fake_tcp: false,
            supports_esp: false,
            supports_gre: false,
            supports_icmp: false,
            supports_udplite: false,
            tcp_public_port: None,
            tcp_local_port: None,
            port_velocity_per_sec: None,
            extra_ipv6_addrs: Vec::new(),
            punch_tier: 2,
        }
    }
}

/// Summary of a peer in a multi-peer Mesh room.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSummary {
    pub peer_id: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub virtual_ip: String,
    #[serde(default)]
    pub no_p2p_forward: bool,
    #[serde(default)]
    pub device_name: String,
}

/// Port-forwarding rule shared across all peers in the same Mesh room.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedForwardInfo {
    pub proto: String,
    pub port: u16,
    pub listen: String,
    pub target: String,
}

/// Link quality metrics for a single DIRECT neighbor edge (used by 5-hop Dijkstra Mesh routing).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NeighborLink {
    pub ip: String,
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    #[serde(default)]
    pub loss_pct: f64,
    /// Rolling 5-second throughput load in KB/s (used to balance bandwidth across relays).
    #[serde(default)]
    pub load_kbps: u32,
    /// Whether this direct link is a same-LAN (private/link-local) connection.
    #[serde(default)]
    pub is_lan: bool,
}

/// JSON signaling messages exchanged over Cloudflare Worker WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalMsg {
    Welcome {
        peer_id: String,
        role: String,
        peers_in_room: usize,
        #[serde(default)]
        virtual_ip: Option<String>,
        #[serde(default)]
        peers: Vec<PeerSummary>,
    },
    PeerJoined {
        peer_id: String,
        role: String,
        #[serde(default)]
        virtual_ip: Option<String>,
    },
    PeerLeft {
        peer_id: String,
        #[serde(default)]
        virtual_ip: Option<String>,
    },
    /// Exchange NAT profile and session token (targeted via `to`/`from` in Mesh mode).
    Profile {
        session_id: u64,
        profile: NatProfile,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
    /// Synchronize punch start (carrying a fresh base port & measured signaling RTT for DCUtR sync).
    PunchReady {
        session_id: u64,
        fresh_port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rtt_ms: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
    /// Inform peer that direct link is established or switched.
    PunchResult {
        direct: bool,
        strategy: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
    /// Broadcast a peer's active port-forwarding rules to the Mesh room.
    ForwardsSync {
        virtual_ip: String,
        forwards: Vec<SharedForwardInfo>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
    /// Client polls authoritative online peer roster every 5 seconds.
    SyncPeers {},
    /// Server pushes authoritative full room roster for room-wide eviction sync.
    PeersSync {
        #[serde(default)]
        peers: Vec<PeerSummary>,
    },
    /// Broadcast this peer's currently DIRECT-connected virtual IPs + link metrics for up to 5-hop Mesh routing.
    DirectNeighbors {
        virtual_ip: String,
        #[serde(default)]
        direct_ips: Vec<String>,
        #[serde(default)]
        links: Vec<NeighborLink>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
    /// Per-peer config update (e.g. disallow P2P transit forwarding through this node), relayed by Worker to room.
    PeerConfig {
        #[serde(default)]
        virtual_ip: String,
        #[serde(default)]
        no_p2p_forward: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
    /// Room-wide configuration persisted in Cloudflare Worker DO and pushed to every peer in the room.
    RoomConfig {
        #[serde(default)]
        no_p2p_forward_all: bool,
        #[serde(default = "default_room_max_hops")]
        max_mesh_hops: u8,
        #[serde(default)]
        preset: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        updated_by: Option<String>,
    },
    /// Report this peer's NAT capability tier to Worker so Worker can priority-sort room punches.
    PeerNatInfo {
        #[serde(default = "default_nat_tier")]
        nat_tier: u8,
        #[serde(default)]
        has_ipv6: bool,
        #[serde(default)]
        no_p2p_forward: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
    /// Request a coordinated punch slot with `target` peer from Worker's priority scheduler.
    PunchRequest {
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
    /// Worker grants both peers an exclusive synchronized punch slot (highest-priority pairs first).
    PunchGrant {
        peer_id: String,
        #[serde(default)]
        priority: i32,
        #[serde(default)]
        queue_remaining: usize,
    },
    /// Notify Worker that a granted punch round finished so the next priority pair starts immediately.
    PunchDone {
        peer_id: String,
        #[serde(default)]
        success: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
    /// Worker broadcasts currently active punching pairs (e.g. "10.66.0.1 ↔ 10.66.0.4") and queue size.
    PunchStatus {
        #[serde(default)]
        active_pairs: Vec<String>,
        #[serde(default)]
        waiting_count: usize,
    },
    /// Rename any peer in the room (self or remote peer), persisted in Worker DO and synced to all members.
    RenamePeer {
        target_peer_id: String,
        #[serde(default)]
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
}

fn default_room_max_hops() -> u8 {
    5
}

fn default_nat_tier() -> u8 {
    5
}

/// Wire frame types carried over UDP (and over WSS binary relay).
/// Format:
/// [0..4]   PACKET_MAGIC ("N4P1")
/// [4]      FrameType (u8)
/// [5..13]  session_id (u64 BE)
/// [13..]   payload
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    /// Hole-punch SYN probe
    PunchSyn = 0x01,
    /// Hole-punch SYN-ACK reply
    PunchSynAck = 0x02,
    /// Hole-punch ACK confirmation
    PunchAck = 0x03,
    /// Keepalive / RTT ping (8-byte timestamp_us BE)
    Ping = 0x10,
    /// Keepalive / RTT pong (8-byte timestamp_us BE)
    Pong = 0x11,
    /// Multi-hop Mesh Ping (src_vip:4B + dst_vip:4B + ts_us:8B)
    MeshPing = 0x16,
    /// Multi-hop Mesh Pong (src_vip:4B + dst_vip:4B + ts_us:8B)
    MeshPong = 0x17,
    /// Chat / text message payload
    Chat = 0x20,
    /// Transparent UDP forward packet
    UdpData = 0x30,
    /// Reliable TCP-over-UDP stream frames
    TcpOpen = 0x40,
    TcpData = 0x41,
    TcpAck = 0x42,
    TcpClose = 0x43,
    /// Raw IPv4 packet for Virtual Network Adapter (Mesh VPN TUN)
    IpPacket = 0x50,
    /// Multi-hop Mesh IPv4 packet with 1-byte Hop-TTL prefix (`[ttl, ipv4_pkt...]`, max 5 hops)
    MeshIp = 0x51,
    /// Manual on-demand bandwidth speed test bulk data frame (`[ttl, src_vip(4), dst_vip(4), test_id(4), phase(1), seq(4), data...]`)
    SpeedData = 0x60,
    /// Manual on-demand bandwidth speed test control/report frame (`[ttl, src_vip(4), dst_vip(4), test_id(4), cmd(1), val_u64(8), dur_ms(4)]`)
    SpeedCtrl = 0x61,
}

impl TryFrom<u8> for FrameType {
    type Error = ();
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::PunchSyn),
            0x02 => Ok(Self::PunchSynAck),
            0x03 => Ok(Self::PunchAck),
            0x10 => Ok(Self::Ping),
            0x11 => Ok(Self::Pong),
            0x16 => Ok(Self::MeshPing),
            0x17 => Ok(Self::MeshPong),
            0x20 => Ok(Self::Chat),
            0x30 => Ok(Self::UdpData),
            0x40 => Ok(Self::TcpOpen),
            0x41 => Ok(Self::TcpData),
            0x42 => Ok(Self::TcpAck),
            0x43 => Ok(Self::TcpClose),
            0x50 => Ok(Self::IpPacket),
            0x51 => Ok(Self::MeshIp),
            0x60 => Ok(Self::SpeedData),
            0x61 => Ok(Self::SpeedCtrl),
            _ => Err(()),
        }
    }
}

pub const FRAME_HEADER_LEN: usize = 13;

pub fn encode_frame(frame_type: FrameType, session_id: u64, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    buf.extend_from_slice(&PACKET_MAGIC);
    buf.push(frame_type as u8);
    buf.extend_from_slice(&session_id.to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

pub fn decode_frame(data: &[u8]) -> Option<(FrameType, u64, &[u8])> {
    if data.len() < FRAME_HEADER_LEN || data[0..4] != PACKET_MAGIC {
        return None;
    }
    let ft = FrameType::try_from(data[4]).ok()?;
    let sid = u64::from_be_bytes(data[5..13].try_into().ok()?);
    Some((ft, sid, &data[FRAME_HEADER_LEN..]))
}

/// Encode an E2EE frame using ChaCha20-Poly1305 AEAD:
/// Header `[0..13]` (`N4E1` + FrameType + session_id) is bound as AEAD AAD.
pub fn encode_encrypted_frame(
    cipher: &crate::crypto::E2eeCipher,
    frame_type: FrameType,
    session_id: u64,
    plaintext: &[u8],
) -> Vec<u8> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(&PACKET_MAGIC_E2EE);
    header[4] = frame_type as u8;
    header[5..13].copy_from_slice(&session_id.to_be_bytes());

    let sealed = cipher.encrypt(&header, plaintext);
    let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + sealed.len());
    buf.extend_from_slice(&header);
    buf.extend_from_slice(&sealed);
    buf
}

/// Result of attempting to decode an E2EE frame.
pub enum DecodeE2eeResult {
    Ok(FrameType, u64, Vec<u8>),
    /// Packet uses old plaintext N4P1 magic (e.g. punch handshake or unupgraded peer).
    PlaintextFrame(FrameType),
    /// Packet has N4E1 magic but AEAD tag verification failed (wrong password / tampered).
    AuthFailed,
    /// Unrecognized / truncated packet.
    Invalid,
}

/// Decode and authenticate an E2EE `N4E1` frame.
pub fn decode_encrypted_frame(
    cipher: &crate::crypto::E2eeCipher,
    data: &[u8],
) -> DecodeE2eeResult {
    if data.len() < FRAME_HEADER_LEN {
        return DecodeE2eeResult::Invalid;
    }
    if data[0..4] == PACKET_MAGIC {
        return match FrameType::try_from(data[4]) {
            Ok(ft) => DecodeE2eeResult::PlaintextFrame(ft),
            Err(_) => DecodeE2eeResult::Invalid,
        };
    }
    if data[0..4] != PACKET_MAGIC_E2EE {
        return DecodeE2eeResult::Invalid;
    }
    let ft = match FrameType::try_from(data[4]) {
        Ok(ft) => ft,
        Err(_) => return DecodeE2eeResult::Invalid,
    };
    let sid = match data[5..13].try_into() {
        Ok(b) => u64::from_be_bytes(b),
        Err(_) => return DecodeE2eeResult::Invalid,
    };
    let aad = &data[0..FRAME_HEADER_LEN];
    match cipher.decrypt(aad, &data[FRAME_HEADER_LEN..]) {
        Some(plain) => DecodeE2eeResult::Ok(ft, sid, plain),
        None => DecodeE2eeResult::AuthFailed,
    }
}
