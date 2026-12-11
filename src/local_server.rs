//! Optional local WebSocket signaling + relay server (exact protocol parity with Cloudflare Worker
//! multi-peer Mesh room) and multi-port RFC 5389 STUN responder for self-hosting & tests.

use crate::protocol::{FrameType, FRAME_HEADER_LEN, PACKET_MAGIC};
use crate::stun::{build_binding_response, parse_binding_request};
use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};

const MAX_PEERS: usize = 64;

type PeerTx = mpsc::UnboundedSender<Message>;

struct PeerEntry {
    peer_id: String,
    role: String,
    virtual_ip: String,
    tx: PeerTx,
}

type RoomMap = Arc<Mutex<HashMap<String, Vec<PeerEntry>>>>;

/// Start a local WebSocket signaling + binary relay server compatible with the Cloudflare Worker.
pub async fn run_ws_signal_server(bind_addr: SocketAddr) -> Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    info!(
        "Local Mesh WebSocket signaling/relay server listening on ws://{}/ws?room=<id>",
        bind_addr
    );
    serve_ws_listener(listener).await
}

pub async fn serve_ws_listener(listener: TcpListener) -> Result<()> {
    let rooms: RoomMap = Arc::new(Mutex::new(HashMap::new()));
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let rooms = rooms.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_ws_client(stream, peer_addr, rooms).await {
                debug!("WS client {} closed: {}", peer_addr, e);
            }
        });
    }
}

fn alloc_virtual_ip(list: &[PeerEntry], requested: Option<&str>) -> String {
    let used: HashSet<&str> = list.iter().map(|p| p.virtual_ip.as_str()).collect();
    if let Some(req) = requested {
        if let Some(tail) = req.strip_prefix("10.66.0.") {
            if let Ok(n) = tail.parse::<u8>() {
                if (1..=254).contains(&n) && !used.contains(req) {
                    return req.to_string();
                }
            }
        }
    }
    for host in 1..=254u8 {
        let cand = format!("10.66.0.{}", host);
        if !used.contains(cand.as_str()) {
            return cand;
        }
    }
    "10.66.0.254".to_string()
}

async fn handle_ws_client(stream: TcpStream, _addr: SocketAddr, rooms: RoomMap) -> Result<()> {
    let mut room_name = String::from("default");
    let mut room_pass = String::new();
    let mut peer_id = format!("{:08x}", rand::random::<u32>());
    let mut requested_ip: Option<String> = None;

    let ws_stream = tokio_tungstenite::accept_hdr_async(
        stream,
        |req: &Request, resp: Response| {
            if let Some(q) = req.uri().query() {
                for pair in q.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "room" && !v.is_empty() {
                            room_name = v.to_string();
                        } else if k == "pass" {
                            room_pass = v.to_string();
                        } else if k == "peer" && !v.is_empty() {
                            peer_id = v.to_string();
                        } else if k == "ip" && !v.is_empty() {
                            requested_ip = Some(v.to_string());
                        }
                    }
                }
            }
            Ok(resp)
        },
    )
    .await?;
    let room_name = format!("{}::{}", room_name, room_pass);

    let (mut ws_write, mut ws_read) = ws_stream.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();

    let role;
    let virtual_ip;
    {
        let mut guard = rooms.lock().await;
        let list = guard.entry(room_name.clone()).or_default();
        if list.len() >= MAX_PEERS {
            let _ = ws_write.close().await;
            return Ok(());
        }
        role = if list.is_empty() {
            "initiator".to_string()
        } else {
            "responder".to_string()
        };
        virtual_ip = alloc_virtual_ip(list, requested_ip.as_deref());

        let existing_peers: Vec<_> = list
            .iter()
            .map(|p| {
                serde_json::json!({
                    "peer_id": p.peer_id,
                    "role": p.role,
                    "virtual_ip": p.virtual_ip,
                })
            })
            .collect();

        let welcome = serde_json::json!({
            "type": "welcome",
            "peer_id": peer_id,
            "role": role,
            "virtual_ip": virtual_ip,
            "peers_in_room": list.len() + 1,
            "peers": existing_peers,
        })
        .to_string();
        let _ = tx.send(Message::Text(welcome));

        for other in list.iter() {
            let msg_to_other = serde_json::json!({
                "type": "peer_joined",
                "peer_id": peer_id,
                "role": role,
                "virtual_ip": virtual_ip,
            })
            .to_string();
            let _ = other.tx.send(Message::Text(msg_to_other));

            let msg_to_self = serde_json::json!({
                "type": "peer_joined",
                "peer_id": other.peer_id,
                "role": other.role,
                "virtual_ip": other.virtual_ip,
            })
            .to_string();
            let _ = tx.send(Message::Text(msg_to_self));
        }

        list.push(PeerEntry {
            peer_id: peer_id.clone(),
            role: role.clone(),
            virtual_ip: virtual_ip.clone(),
            tx: tx.clone(),
        });
    }

    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if ws_write.send(msg).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = ws_read.next().await {
        match msg {
            Message::Text(txt) => {
                let mut target_id: Option<String> = None;
                let mut out_txt = txt.clone();
                if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&txt) {
                    if let Some(obj) = val.as_object_mut() {
                        if obj.get("type").and_then(|v| v.as_str()) == Some("keepalive") {
                            let _ = tx.send(Message::Text(
                                r#"{"type":"keepalive_ack"}"#.to_string(),
                            ));
                            continue;
                        }
                        if let Some(to) = obj.get("to").and_then(|v| v.as_str()) {
                            if !to.is_empty() {
                                target_id = Some(to.to_string());
                            }
                        }
                        if !obj.contains_key("from") {
                            obj.insert("from".into(), serde_json::Value::String(peer_id.clone()));
                            out_txt = val.to_string();
                        }
                    }
                }

                let guard = rooms.lock().await;
                if let Some(list) = guard.get(&room_name) {
                    for p in list {
                        if p.peer_id == peer_id {
                            continue;
                        }
                        if let Some(ref tid) = target_id {
                            if &p.peer_id != tid {
                                continue;
                            }
                        }
                        let _ = p.tx.send(Message::Text(out_txt.clone()));
                    }
                }
            }
            Message::Binary(bytes) => {
                let guard = rooms.lock().await;
                if let Some(list) = guard.get(&room_name) {
                    // Unicast route N4P1 IpPacket by IPv4 destination header
                    if bytes.len() >= FRAME_HEADER_LEN + 20
                        && bytes[0..4] == PACKET_MAGIC
                        && bytes[4] == FrameType::IpPacket as u8
                        && (bytes[FRAME_HEADER_LEN] >> 4) == 4
                    {
                        let d0 = bytes[FRAME_HEADER_LEN + 16];
                        let d1 = bytes[FRAME_HEADER_LEN + 17];
                        let d2 = bytes[FRAME_HEADER_LEN + 18];
                        let d3 = bytes[FRAME_HEADER_LEN + 19];
                        let dst_ip = format!("{}.{}.{}.{}", d0, d1, d2, d3);
                        let is_bcast = d3 == 255 || (224..=239).contains(&d0);
                        for p in list {
                            if p.peer_id == peer_id {
                                continue;
                            }
                            if !is_bcast && p.virtual_ip != dst_ip {
                                continue;
                            }
                            let _ = p.tx.send(Message::Binary(bytes.clone()));
                        }
                    } else {
                        for p in list {
                            if p.peer_id != peer_id {
                                let _ = p.tx.send(Message::Binary(bytes.clone()));
                            }
                        }
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    {
        let mut guard = rooms.lock().await;
        if let Some(list) = guard.get_mut(&room_name) {
            list.retain(|p| p.peer_id != peer_id);
            let left = serde_json::json!({
                "type": "peer_left",
                "peer_id": peer_id,
                "virtual_ip": virtual_ip,
            })
            .to_string();
            for p in list.iter() {
                let _ = p.tx.send(Message::Text(left.clone()));
            }
            if list.is_empty() {
                guard.remove(&room_name);
            }
        }
    }

    writer.abort();
    Ok(())
}

/// Spawn a minimal RFC 5389 UDP STUN responder on the given bound UdpSocket.
pub fn spawn_stun_responder(socket: UdpSocket) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((n, from)) => {
                    if let Some(tx_id) = parse_binding_request(&buf[..n]) {
                        let resp = build_binding_response(&tx_id, from);
                        let _ = socket.send_to(&resp, from).await;
                    }
                }
                Err(e) => {
                    warn!("Local STUN recv error: {}", e);
                    break;
                }
            }
        }
    })
}
