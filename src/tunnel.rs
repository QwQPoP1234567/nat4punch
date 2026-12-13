//! Unified P2P tunnel transport (Direct UDP or Cloudflare Worker WSS Relay)
//! supporting Bench/Chat, transparent UDP forwarding, and reliable TCP-over-UDP forwarding.

use crate::crypto::E2eeCipher;
use crate::protocol::{
    decode_encrypted_frame, encode_encrypted_frame, DecodeE2eeResult, FrameType,
};
use anyhow::{anyhow, Result};
use futures_util::{SinkExt, StreamExt};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex};
use tokio::time::{interval, Instant};
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};

/// Transport backend for an established tunnel.
pub enum TunnelTransport {
    DirectUdp {
        socket: crate::transport::DirectTransport,
        peer_addr: SocketAddr,
        strategy: String,
    },
    WssRelay {
        ws_tx: mpsc::UnboundedSender<Message>,
        ws_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    },
}

impl TunnelTransport {
    pub fn label(&self) -> String {
        match self {
            TunnelTransport::DirectUdp {
                peer_addr,
                strategy,
                ..
            } => format!("DIRECT ({}) -> {}", strategy, peer_addr),
            TunnelTransport::WssRelay { .. } => "RELAY (Cloudflare Worker WSS)".to_string(),
        }
    }
}

/// Operating mode once the P2P or Relay tunnel is active.
#[derive(Debug, Clone)]
pub enum TunnelMode {
    /// Interactive chat + periodic RTT / keepalive stats.
    Bench,
    /// Listen on local UDP port and forward datagrams through tunnel.
    UdpForward { listen: SocketAddr },
    /// Forward incoming tunnel UDP datagrams to a local UDP service.
    UdpExpose { target: SocketAddr },
    /// Listen on local TCP port and reliably multiplex connections through tunnel.
    TcpForward { listen: SocketAddr },
    /// Accept multiplexed TCP streams from tunnel and connect to a local TCP service.
    TcpExpose { target: SocketAddr },
}

/// Split transport into an async E2EE frame sender and receiver channel (ChaCha20-Poly1305).
fn spawn_transport_io(
    transport: TunnelTransport,
    session_id: u64,
    cipher: E2eeCipher,
) -> (
    mpsc::UnboundedSender<(FrameType, Vec<u8>)>,
    mpsc::UnboundedReceiver<(FrameType, Vec<u8>)>,
) {
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<(FrameType, Vec<u8>)>();
    let (in_tx, in_rx) = mpsc::unbounded_channel::<(FrameType, Vec<u8>)>();

    match transport {
        TunnelTransport::DirectUdp {
            socket, peer_addr, ..
        } => {
            let s_send = socket.clone();
            let c_send = cipher.clone();
            tokio::spawn(async move {
                while let Some((ft, payload)) = out_rx.recv().await {
                    let pkt = encode_encrypted_frame(&c_send, ft, session_id, &payload);
                    if let Err(e) = s_send.send_to(&pkt, peer_addr).await {
                        debug!("UDP send error: {}", e);
                    }
                }
            });

            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let mut last_warn_at: Option<Instant> = None;
                loop {
                    match socket.recv_from(&mut buf).await {
                        Ok((n, _from)) => match decode_encrypted_frame(&cipher, &buf[..n]) {
                            DecodeE2eeResult::Ok(ft, sid, payload) => {
                                if sid == session_id && in_tx.send((ft, payload)).is_err() {
                                    break;
                                }
                            }
                            DecodeE2eeResult::AuthFailed => {
                                if last_warn_at
                                    .map(|t| t.elapsed() >= Duration::from_secs(5))
                                    .unwrap_or(true)
                                {
                                    warn!("Tunnel E2EE decrypt failed: check room/password match!");
                                    last_warn_at = Some(Instant::now());
                                }
                            }
                            _ => {}
                        },
                        Err(e) => {
                            if e.kind() == std::io::ErrorKind::ConnectionReset
                                || e.raw_os_error() == Some(10054)
                            {
                                debug!("Ignoring transient UDP ConnectionReset (10054)");
                                continue;
                            }
                            warn!("UDP recv error: {}", e);
                            break;
                        }
                    }
                }
            });
        }
        TunnelTransport::WssRelay { ws_tx, mut ws_rx } => {
            let c_send = cipher.clone();
            tokio::spawn(async move {
                while let Some((ft, payload)) = out_rx.recv().await {
                    let pkt = encode_encrypted_frame(&c_send, ft, session_id, &payload);
                    if ws_tx.send(Message::Binary(pkt)).is_err() {
                        break;
                    }
                }
            });

            tokio::spawn(async move {
                while let Some(raw) = ws_rx.recv().await {
                    if let DecodeE2eeResult::Ok(ft, sid, payload) =
                        decode_encrypted_frame(&cipher, &raw)
                    {
                        if sid == session_id && in_tx.send((ft, payload)).is_err() {
                            break;
                        }
                    }
                }
            });
        }
    }

    (out_tx, in_rx)
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64
}

/// Run the selected tunnel mode with ChaCha20-Poly1305 E2EE until Ctrl-C or transport closure.
pub async fn run_tunnel(
    transport: TunnelTransport,
    session_id: u64,
    cipher: E2eeCipher,
    mode: TunnelMode,
) -> Result<()> {
    let label = transport.label();
    info!("========================================");
    info!("Tunnel ACTIVE: {}", label);
    info!("Encryption: ChaCha20-Poly1305 (E2EE)");
    info!("Mode: {:?}", mode);
    info!("========================================");

    let (out_tx, mut in_rx) = spawn_transport_io(transport, session_id, cipher);

    // Background keepalive & RTT ping loop (keeps NAT4 UDP mapping alive!)
    let ping_tx = out_tx.clone();
    tokio::spawn(async move {
        let mut tick = interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            let ts = now_us().to_be_bytes().to_vec();
            if ping_tx.send((FrameType::Ping, ts)).is_err() {
                break;
            }
        }
    });

    match mode {
        TunnelMode::Bench => run_bench_mode(out_tx, in_rx).await,
        TunnelMode::UdpForward { listen } => run_udp_forward(listen, out_tx, in_rx).await,
        TunnelMode::UdpExpose { target } => run_udp_expose(target, out_tx, in_rx).await,
        TunnelMode::TcpForward { listen } => {
            run_tcp_tunnel(Some(listen), None, out_tx, &mut in_rx).await
        }
        TunnelMode::TcpExpose { target } => {
            run_tcp_tunnel(None, Some(target), out_tx, &mut in_rx).await
        }
    }
}

async fn run_bench_mode(
    out_tx: mpsc::UnboundedSender<(FrameType, Vec<u8>)>,
    mut in_rx: mpsc::UnboundedReceiver<(FrameType, Vec<u8>)>,
) -> Result<()> {
    info!("Type any text and press Enter to send to peer (Ctrl-C to exit)...");

    let chat_tx = out_tx.clone();
    tokio::spawn(async move {
        let stdin = tokio::io::stdin();
        let mut lines = BufReader::new(stdin).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if !line.is_empty() {
                if chat_tx.send((FrameType::Chat, line.into_bytes())).is_err() {
                    break;
                }
            }
        }
    });

    while let Some((ft, payload)) = in_rx.recv().await {
        match ft {
            FrameType::Ping => {
                let _ = out_tx.send((FrameType::Pong, payload));
            }
            FrameType::Pong => {
                if payload.len() == 8 {
                    let sent = u64::from_be_bytes(payload.try_into().unwrap());
                    let rtt_ms = now_us().saturating_sub(sent) as f64 / 1000.0;
                    info!("[Keepalive] RTT = {:.2} ms", rtt_ms);
                }
            }
            FrameType::Chat => {
                let text = String::from_utf8_lossy(&payload);
                println!("[Peer] {}", text);
            }
            _ => {}
        }
    }
    Ok(())
}

async fn run_udp_forward(
    listen: SocketAddr,
    out_tx: mpsc::UnboundedSender<(FrameType, Vec<u8>)>,
    mut in_rx: mpsc::UnboundedReceiver<(FrameType, Vec<u8>)>,
) -> Result<()> {
    let sock = Arc::new(UdpSocket::bind(listen).await?);
    info!("UDP Forward listening on {}", listen);

    let last_client: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let s_recv = sock.clone();
    let lc_recv = last_client.clone();
    let tx_clone = out_tx.clone();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            match s_recv.recv_from(&mut buf).await {
                Ok((n, from)) => {
                    *lc_recv.lock().await = Some(from);
                    if tx_clone
                        .send((FrameType::UdpData, buf[..n].to_vec()))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(e) => {
                    warn!("Local UDP forward recv error: {}", e);
                    break;
                }
            }
        }
    });

    while let Some((ft, payload)) = in_rx.recv().await {
        match ft {
            FrameType::Ping => {
                let _ = out_tx.send((FrameType::Pong, payload));
            }
            FrameType::UdpData => {
                if let Some(client_addr) = *last_client.lock().await {
                    let _ = sock.send_to(&payload, client_addr).await;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

async fn run_udp_expose(
    target: SocketAddr,
    out_tx: mpsc::UnboundedSender<(FrameType, Vec<u8>)>,
    mut in_rx: mpsc::UnboundedReceiver<(FrameType, Vec<u8>)>,
) -> Result<()> {
    let sock = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    sock.connect(target).await?;
    info!("UDP Expose forwarding tunnel packets -> {}", target);

    let s_recv = sock.clone();
    let tx_clone = out_tx.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            match s_recv.recv(&mut buf).await {
                Ok(n) => {
                    if tx_clone
                        .send((FrameType::UdpData, buf[..n].to_vec()))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(e) => {
                    debug!("Local UDP target recv error: {}", e);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    });

    while let Some((ft, payload)) = in_rx.recv().await {
        match ft {
            FrameType::Ping => {
                let _ = out_tx.send((FrameType::Pong, payload));
            }
            FrameType::UdpData => {
                let _ = sock.send(&payload).await;
            }
            _ => {}
        }
    }
    Ok(())
}

// ============================================================================
// Lightweight Reliable TCP-over-UDP Stream Multiplexer (Selective ARQ)
// Frame payloads:
//   TcpOpen:  [stream_id: u32 BE]
//   TcpData:  [stream_id: u32 BE][seq: u32 BE][chunk bytes (<= 1100B)]
//   TcpAck:   [stream_id: u32 BE][seq: u32 BE]
//   TcpClose: [stream_id: u32 BE]
// ============================================================================

const TCP_CHUNK_SIZE: usize = 1100;

struct StreamHandle {
    /// Delivers ordered bytes to the local TCP writer task.
    data_tx: mpsc::UnboundedSender<(u32, Vec<u8>)>,
    /// Notifies sender task that `seq` was ACKed.
    ack_tx: mpsc::UnboundedSender<u32>,
}

async fn run_tcp_tunnel(
    listen: Option<SocketAddr>,
    expose_target: Option<SocketAddr>,
    out_tx: mpsc::UnboundedSender<(FrameType, Vec<u8>)>,
    in_rx: &mut mpsc::UnboundedReceiver<(FrameType, Vec<u8>)>,
) -> Result<()> {
    let streams: Arc<Mutex<HashMap<u32, StreamHandle>>> = Arc::new(Mutex::new(HashMap::new()));
    let next_id = Arc::new(AtomicU32::new(1));

    // If TcpForward mode: accept local TCP connections and open remote streams
    if let Some(listen_addr) = listen {
        let listener = TcpListener::bind(listen_addr).await?;
        info!("TCP Forward listening on {}", listen_addr);
        let streams_c = streams.clone();
        let out_c = out_tx.clone();
        let next_id_c = next_id.clone();

        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((tcp_stream, peer)) => {
                        let sid = next_id_c.fetch_add(1, Ordering::Relaxed);
                        info!("Accepted local TCP {} -> stream #{}", peer, sid);
                        let _ = out_c.send((FrameType::TcpOpen, sid.to_be_bytes().to_vec()));
                        spawn_tcp_bridge(sid, tcp_stream, streams_c.clone(), out_c.clone()).await;
                    }
                    Err(e) => {
                        warn!("TCP accept error: {}", e);
                        break;
                    }
                }
            }
        });
    }

    if let Some(target_addr) = expose_target {
        info!("TCP Expose ready -> local target {}", target_addr);
    }

    while let Some((ft, payload)) = in_rx.recv().await {
        match ft {
            FrameType::Ping => {
                let _ = out_tx.send((FrameType::Pong, payload));
            }
            FrameType::Pong => {
                if payload.len() == 8 {
                    let sent = u64::from_be_bytes(payload.try_into().unwrap());
                    let rtt_ms = now_us().saturating_sub(sent) as f64 / 1000.0;
                    debug!("[Keepalive] RTT = {:.2} ms", rtt_ms);
                }
            }
            FrameType::TcpOpen => {
                if payload.len() >= 4 {
                    let sid = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                    if let Some(target_addr) = expose_target {
                        let streams_c = streams.clone();
                        let out_c = out_tx.clone();
                        tokio::spawn(async move {
                            match TcpStream::connect(target_addr).await {
                                Ok(tcp_stream) => {
                                    info!("Stream #{} connected to local {}", sid, target_addr);
                                    spawn_tcp_bridge(sid, tcp_stream, streams_c, out_c).await;
                                }
                                Err(e) => {
                                    warn!("Stream #{} failed to connect {}: {}", sid, target_addr, e);
                                    let _ = out_c.send((FrameType::TcpClose, sid.to_be_bytes().to_vec()));
                                }
                            }
                        });
                    }
                }
            }
            FrameType::TcpData => {
                if payload.len() >= 8 {
                    let sid = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                    let seq = u32::from_be_bytes(payload[4..8].try_into().unwrap());
                    let chunk = payload[8..].to_vec();

                    // Only ACK if the stream is already registered and accepted the chunk;
                    // otherwise let sender's ARQ retransmit once TcpStream::connect completes.
                    let delivered = {
                        let guard = streams.lock().await;
                        if let Some(h) = guard.get(&sid) {
                            h.data_tx.send((seq, chunk)).is_ok()
                        } else {
                            false
                        }
                    };

                    if delivered {
                        let mut ack_buf = Vec::with_capacity(8);
                        ack_buf.extend_from_slice(&sid.to_be_bytes());
                        ack_buf.extend_from_slice(&seq.to_be_bytes());
                        let _ = out_tx.send((FrameType::TcpAck, ack_buf));
                    }
                }
            }
            FrameType::TcpAck => {
                if payload.len() >= 8 {
                    let sid = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                    let seq = u32::from_be_bytes(payload[4..8].try_into().unwrap());
                    let guard = streams.lock().await;
                    if let Some(h) = guard.get(&sid) {
                        let _ = h.ack_tx.send(seq);
                    }
                }
            }
            FrameType::TcpClose => {
                if payload.len() >= 4 {
                    let sid = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                    streams.lock().await.remove(&sid);
                }
            }
            _ => {}
        }
    }

    Ok(())
}

async fn spawn_tcp_bridge(
    sid: u32,
    tcp_stream: TcpStream,
    streams: Arc<Mutex<HashMap<u32, StreamHandle>>>,
    out_tx: mpsc::UnboundedSender<(FrameType, Vec<u8>)>,
) {
    let _ = tcp_stream.set_nodelay(true);
    let (mut tcp_read, mut tcp_write) = tcp_stream.into_split();
    let (data_tx, mut data_rx) = mpsc::unbounded_channel::<(u32, Vec<u8>)>();
    let (ack_tx, mut ack_rx) = mpsc::unbounded_channel::<u32>();

    streams
        .lock()
        .await
        .insert(sid, StreamHandle { data_tx, ack_tx });

    // Inbound: reorder out-of-order UDP chunks and write sequentially to TCP socket
    let streams_in = streams.clone();
    tokio::spawn(async move {
        let mut next_expected: u32 = 0;
        let mut reorder_buf: BTreeMap<u32, Vec<u8>> = BTreeMap::new();

        while let Some((seq, chunk)) = data_rx.recv().await {
            if seq < next_expected {
                continue; // Duplicate retransmit
            }
            reorder_buf.insert(seq, chunk);
            while let Some(bytes) = reorder_buf.remove(&next_expected) {
                if tcp_write.write_all(&bytes).await.is_err() {
                    streams_in.lock().await.remove(&sid);
                    return;
                }
                next_expected = next_expected.wrapping_add(1);
            }
        }
        let _ = tcp_write.shutdown().await;
    });

    // Outbound: read from local TCP socket and send with selective-repeat ARQ
    let streams_out = streams.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; TCP_CHUNK_SIZE];
        let mut next_seq: u32 = 0;
        let mut inflight: BTreeMap<u32, (Vec<u8>, Instant)> = BTreeMap::new();
        let mut retransmit_tick = interval(Duration::from_millis(80));
        let mut eof = false;

        loop {
            // Drain pending ACKs
            while let Ok(acked) = ack_rx.try_recv() {
                inflight.remove(&acked);
            }
            if eof && inflight.is_empty() {
                break;
            }

            tokio::select! {
                Some(acked) = ack_rx.recv() => {
                    inflight.remove(&acked);
                }
                _ = retransmit_tick.tick() => {
                    let now = Instant::now();
                    for (&seq, (pkt, last_sent)) in inflight.iter_mut() {
                        if now.duration_since(*last_sent) >= Duration::from_millis(200) {
                            let _ = out_tx.send((FrameType::TcpData, pkt.clone()));
                            *last_sent = now;
                            debug!("Stream #{} retransmit seq={}", sid, seq);
                        }
                    }
                }
                read_res = tcp_read.read(&mut buf), if !eof && inflight.len() < 32 => {
                    match read_res {
                        Ok(0) => {
                            eof = true;
                        }
                        Ok(n) => {
                            let seq = next_seq;
                            next_seq = next_seq.wrapping_add(1);
                            let mut pkt = Vec::with_capacity(8 + n);
                            pkt.extend_from_slice(&sid.to_be_bytes());
                            pkt.extend_from_slice(&seq.to_be_bytes());
                            pkt.extend_from_slice(&buf[..n]);
                            let _ = out_tx.send((FrameType::TcpData, pkt.clone()));
                            inflight.insert(seq, (pkt, Instant::now()));
                        }
                        Err(_) => {
                            break;
                        }
                    }
                }
            }
        }

        let _ = out_tx.send((FrameType::TcpClose, sid.to_be_bytes().to_vec()));
        streams_out.lock().await.remove(&sid);
    });
}

fn url_encode_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

/// Helper to connect to a Cloudflare Worker (or local) WebSocket signaling room with room+password isolation.
pub async fn connect_signal_ws(
    base_url: &str,
    room: &str,
    password: &str,
    peer_id: &str,
) -> Result<(
    mpsc::UnboundedSender<Message>,
    mpsc::UnboundedReceiver<String>,
    mpsc::UnboundedReceiver<Vec<u8>>,
)> {
    let sep = if base_url.contains('?') { '&' } else { '?' };
    let full_url = format!(
        "{}{}room={}&pass={}&peer={}",
        base_url,
        sep,
        url_encode_simple(room),
        url_encode_simple(password),
        url_encode_simple(peer_id)
    );
    info!(
        "Connecting to signaling WebSocket: {} (room='{}', pass={})",
        base_url,
        room,
        if password.is_empty() { "<empty>" } else { "***" }
    );

    let connect_res = tokio::time::timeout(
        Duration::from_secs(6),
        tokio_tungstenite::connect_async(&full_url),
    )
    .await;

    let (ws_stream, _resp) = match connect_res {
        Ok(Ok(pair)) => pair,
        first_err => {
            let err_desc = match first_err {
                Ok(Err(e)) => e.to_string(),
                Err(_) => "connect timeout (6s)".to_string(),
                Ok(Ok(_)) => unreachable!(),
            };
            // If accelerated `-q` domain is unreachable in this region, automatically fall back to origin domain!
            if full_url.contains("p2p2-q.8615768.xyz") {
                let fallback_url = full_url.replace("p2p2-q.8615768.xyz", "p2p2.8615768.xyz");
                warn!(
                    "加速域名 p2p2-q.8615768.xyz 连接失败 ({})，自动回退直连源域名 p2p2.8615768.xyz...",
                    err_desc
                );
                tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio_tungstenite::connect_async(&fallback_url),
                )
                .await
                .map_err(|_| anyhow!("Fallback WebSocket connect timeout ({})", fallback_url))?
                .map_err(|e| anyhow!("Fallback WebSocket connect failed ({}): {}", fallback_url, e))?
            } else {
                return Err(anyhow!("WebSocket connect failed ({}): {}", full_url, err_desc));
            }
        }
    };

    let (mut ws_write, mut ws_read) = ws_stream.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
    let (text_tx, text_rx) = mpsc::unbounded_channel::<String>();
    let (bin_tx, bin_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    tokio::spawn(async move {
        let mut ping_tick = interval(Duration::from_secs(5));
        ping_tick.tick().await; // skip immediate tick
        loop {
            tokio::select! {
                Some(msg) = out_rx.recv() => {
                    if ws_write.send(msg).await.is_err() {
                        break;
                    }
                }
                _ = ping_tick.tick() => {
                    // Send BOTH WebSocket Ping and app-level JSON keepalive so CDN/proxies
                    // never drop idle signaling connections after 60s!
                    let _ = ws_write.send(Message::Ping(vec![])).await;
                    if ws_write
                        .send(Message::Text(r#"{"type":"keepalive"}"#.to_string()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                else => break,
            }
        }
        // Gracefully send WebSocket Close frame so Cloudflare Worker immediately removes this peer
        let _ = ws_write.send(Message::Close(None)).await;
        let _ = ws_write.close().await;
    });

    tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_read.next().await {
            match msg {
                Message::Text(t) => {
                    if text_tx.send(t).is_err() {
                        break;
                    }
                }
                Message::Binary(b) => {
                    let _ = bin_tx.send(b);
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });

    Ok((out_tx, text_rx, bin_rx))
}
