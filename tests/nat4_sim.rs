use nat4punch::crypto::E2eeCipher;
use nat4punch::local_server::{serve_ws_listener, spawn_stun_responder};
use nat4punch::protocol::{
    decode_encrypted_frame, decode_frame, encode_encrypted_frame, encode_frame, DecodeE2eeResult,
    FrameType, NatProfile, NatType,
};
use nat4punch::punch::{punch_hole, PunchConfig};
use nat4punch::stun::{classify_nat, stun_query};
use nat4punch::tunnel::{connect_signal_ws, run_tunnel, TunnelMode, TunnelTransport};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;

#[test]
fn test_e2ee_chacha20_poly1305() {
    let c1 = E2eeCipher::from_room_secret("roomA", "s3cr3t");
    let c2 = E2eeCipher::from_room_secret("roomA", "s3cr3t");
    let wrong = E2eeCipher::from_room_secret("roomA", "wrong-pass");

    let aad = b"aad-header";
    let pt = b"top secret p2p mesh payload";
    let ct = c1.encrypt(aad, pt);
    assert_ne!(&ct[12..], pt);
    assert_eq!(c2.decrypt(aad, &ct).as_deref(), Some(pt.as_slice()));
    assert!(wrong.decrypt(aad, &ct).is_none());
    assert!(c2.decrypt(b"tampered-aad", &ct).is_none());

    // Also verify N4E1 encrypted frame round-trip, tamper rejection & plaintext detection
    let enc_frame = encode_encrypted_frame(&c1, FrameType::IpPacket, 0xABCD, pt);
    assert_eq!(&enc_frame[0..4], b"N4E1");
    match decode_encrypted_frame(&c2, &enc_frame) {
        DecodeE2eeResult::Ok(ft, sid, out) => {
            assert_eq!(ft, FrameType::IpPacket);
            assert_eq!(sid, 0xABCD);
            assert_eq!(out, pt);
        }
        _ => panic!("Expected valid E2EE frame decryption"),
    }
    assert!(matches!(
        decode_encrypted_frame(&wrong, &enc_frame),
        DecodeE2eeResult::AuthFailed
    ));
    let plain_frame = encode_frame(FrameType::PunchSyn, 0xABCD, b"");
    assert!(matches!(
        decode_encrypted_frame(&c2, &plain_frame),
        DecodeE2eeResult::PlaintextFrame(FrameType::PunchSyn)
    ));
}

#[test]
fn test_nat_classifier() {
    let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
    let cone: Vec<SocketAddr> = [40000, 40000, 40000, 40000]
        .iter()
        .map(|&p| SocketAddr::new(ip, p))
        .collect();
    assert_eq!(classify_nat(&cone), NatType::Cone);

    let inc: Vec<SocketAddr> = [40000, 40002, 40004, 40006]
        .iter()
        .map(|&p| SocketAddr::new(ip, p))
        .collect();
    assert_eq!(classify_nat(&inc), NatType::SymmetricEasyInc { step: 2 });

    let dec: Vec<SocketAddr> = [50010, 50007, 50004, 50001]
        .iter()
        .map(|&p| SocketAddr::new(ip, p))
        .collect();
    assert_eq!(classify_nat(&dec), NatType::SymmetricEasyDec { step: 3 });

    // CGNAT Port Block Allocation (PBA): random within <= 4096 block
    let pba: Vec<SocketAddr> = [42100, 41200, 43050, 41800]
        .iter()
        .map(|&p| SocketAddr::new(ip, p))
        .collect();
    assert_eq!(
        classify_nat(&pba),
        NatType::SymmetricPortBlock {
            min_port: 41200,
            max_port: 43050
        }
    );

    let rand_ports: Vec<SocketAddr> = [12000, 54321, 23456, 61000]
        .iter()
        .map(|&p| SocketAddr::new(ip, p))
        .collect();
    assert_eq!(classify_nat(&rand_ports), NatType::SymmetricRandom);
}

#[tokio::test]
async fn test_local_stun_and_ws_relay() {
    // 1. Test built-in RFC 5389 STUN responder
    let stun_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun_addr = stun_sock.local_addr().unwrap();
    let stun_handle = spawn_stun_responder(stun_sock);

    let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_sock.local_addr().unwrap();
    let mapped = stun_query(&client_sock, stun_addr, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(mapped, client_addr);
    stun_handle.abort();

    // 2. Test Cloudflare-Worker-compatible WS room pairing + binary relay
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = listener.local_addr().unwrap();
    let ws_srv = tokio::spawn(async move {
        let _ = serve_ws_listener(listener).await;
    });

    let url = format!("ws://{}/ws", ws_addr);
    let (tx1, mut txt1, mut bin1) = connect_signal_ws(&url, "room42", "secret123", "alice").await.unwrap();
    let (tx2, mut txt2, mut bin2) = connect_signal_ws(&url, "room42", "secret123", "bob").await.unwrap();

    let _w1 = timeout(Duration::from_secs(2), txt1.recv()).await.unwrap().unwrap();
    let j1 = timeout(Duration::from_secs(2), txt1.recv()).await.unwrap().unwrap();
    assert!(j1.contains("peer_joined"));

    let _w2 = timeout(Duration::from_secs(2), txt2.recv()).await.unwrap().unwrap();
    let j2 = timeout(Duration::from_secs(2), txt2.recv()).await.unwrap().unwrap();
    assert!(j2.contains("peer_joined"));

    let frame = encode_frame(FrameType::Chat, 0x1234, b"hello-via-cf-worker-relay");
    tx1.send(Message::Binary(frame.clone())).unwrap();
    let relayed = timeout(Duration::from_secs(2), bin2.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(relayed, frame);

    tx2.send(Message::Binary(b"pong".to_vec())).unwrap();
    let relayed_back = timeout(Duration::from_secs(2), bin1.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(relayed_back, b"pong");

    ws_srv.abort();
}

#[tokio::test]
async fn test_dual_sequential_nat4_port_prediction_punch() {
    let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let real_port_a = sock_a.local_addr().unwrap().port();
    let real_port_b = sock_b.local_addr().unwrap().port();

    let profile_a = NatProfile {
        nat_type: NatType::SymmetricEasyInc { step: 2 },
        public_ipv4: Some("127.0.0.1".to_string()),
        last_public_port: Some(real_port_a.saturating_sub(2)),
        samples: vec![],
        public_ipv6: None,
        upnp_addr: None,
        local_addrs: vec![],
    };
    let profile_b = NatProfile {
        nat_type: NatType::SymmetricEasyDec { step: 3 },
        public_ipv4: Some("127.0.0.1".to_string()),
        last_public_port: Some(real_port_b.saturating_add(3)),
        samples: vec![],
        public_ipv6: None,
        upnp_addr: None,
        local_addrs: vec![],
    };

    let cfg = PunchConfig {
        disable_ipv6: true,
        disable_upnp: true,
        disable_sym_punch: false,
        birthday_sockets: 64,
        birthday_waves: 2,
        fanout_per_socket: 16,
        predict_window: 32,
        predict_sockets: 8,
        low_ttl: 0,
        stage_timeout: Duration::from_secs(3),
    };

    let sid = 0xCAFE_BABE_1234_5678;
    let (res_a, res_b) = tokio::join!(
        punch_hole(sid, true, sock_a, None, &profile_a, &profile_b, &cfg),
        punch_hole(sid, false, sock_b, None, &profile_b, &profile_a, &cfg),
    );

    let ok_a = res_a.expect("Peer A dual-NAT4 matrix punch should succeed");
    let ok_b = res_b.expect("Peer B dual-NAT4 matrix punch should succeed");
    assert_eq!(ok_a.strategy, "Dual-NAT4-PortPrediction-Matrix");
    assert_eq!(ok_b.strategy, "Dual-NAT4-PortPrediction-Matrix");

    // Verify bidirectional data exchange on the winning punched socket pair
    let msg = encode_frame(FrameType::Chat, sid, b"dual-nat4-punched!");
    ok_a.socket.send_to(&msg, ok_a.peer_addr).await.unwrap();
    let mut buf = [0u8; 256];
    let got_payload = loop {
        let (n, _) = timeout(Duration::from_secs(1), ok_b.socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        if let Some((ft, got_sid, payload)) = decode_frame(&buf[..n]) {
            if got_sid == sid && ft == FrameType::Chat {
                break payload.to_vec();
            }
        }
    };
    assert_eq!(got_payload, b"dual-nat4-punched!");
}

#[tokio::test]
async fn test_dual_pba_block_strike_punch() {
    // Both peers are CGNAT Port Block Allocation (PBA) random NAT4s!
    let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let pa = sock_a.local_addr().unwrap().port();
    let pb = sock_b.local_addr().unwrap().port();

    let profile_a = NatProfile {
        nat_type: NatType::SymmetricPortBlock {
            min_port: pa.saturating_sub(200),
            max_port: pa.saturating_add(200),
        },
        public_ipv4: Some("127.0.0.1".to_string()),
        last_public_port: Some(pa),
        samples: vec![],
        public_ipv6: None,
        upnp_addr: None,
        local_addrs: vec![],
    };
    let profile_b = NatProfile {
        nat_type: NatType::SymmetricPortBlock {
            min_port: pb.saturating_sub(200),
            max_port: pb.saturating_add(200),
        },
        public_ipv4: Some("127.0.0.1".to_string()),
        last_public_port: Some(pb),
        samples: vec![],
        public_ipv6: None,
        upnp_addr: None,
        local_addrs: vec![],
    };

    let cfg = PunchConfig {
        disable_ipv6: true,
        disable_upnp: true,
        disable_sym_punch: false,
        birthday_sockets: 96,
        birthday_waves: 2,
        fanout_per_socket: 16,
        predict_window: 32,
        predict_sockets: 8,
        low_ttl: 0,
        stage_timeout: Duration::from_secs(4),
    };

    let sid = 0x1122_3344_5566_7788;
    let (res_a, res_b) = tokio::join!(
        punch_hole(sid, true, sock_a, None, &profile_a, &profile_b, &cfg),
        punch_hole(sid, false, sock_b, None, &profile_b, &profile_a, &cfg),
    );

    let ok_a = res_a.expect("Peer A dual-PBA punch should succeed");
    let ok_b = res_b.expect("Peer B dual-PBA punch should succeed");
    assert_eq!(ok_a.strategy, "NAT4-PBA-BlockStrike");
    assert_eq!(ok_b.strategy, "NAT4-PBA-BlockStrike");
}

#[tokio::test]
async fn test_tcp_over_udp_tunnel_end_to_end() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if s.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    });

    let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let tmp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let forward_listen = tmp_listener.local_addr().unwrap();
    drop(tmp_listener);

    let sid = 0x9988_7766;
    let cipher_a = E2eeCipher::from_room_secret("e2ee-test-room", "pass123");
    let cipher_b = E2eeCipher::from_room_secret("e2ee-test-room", "pass123");
    let t_a = tokio::spawn(async move {
        let _ = run_tunnel(
            TunnelTransport::DirectUdp {
                socket: sock_a,
                peer_addr: addr_b,
                strategy: "Test".into(),
            },
            sid,
            cipher_a,
            TunnelMode::TcpForward {
                listen: forward_listen,
            },
        )
        .await;
    });
    let t_b = tokio::spawn(async move {
        let _ = run_tunnel(
            TunnelTransport::DirectUdp {
                socket: sock_b,
                peer_addr: addr_a,
                strategy: "Test".into(),
            },
            sid,
            cipher_b,
            TunnelMode::TcpExpose { target: echo_addr },
        )
        .await;
    });

    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut client = TcpStream::connect(forward_listen).await.unwrap();
    let payload: Vec<u8> = (0..16384).map(|i| (i % 251) as u8).collect();
    client.write_all(&payload).await.unwrap();

    let mut received = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), client.read_exact(&mut received))
        .await
        .expect("TCP-over-UDP echo timed out")
        .unwrap();
    assert_eq!(received, payload);

    t_a.abort();
    t_b.abort();
    echo_srv.abort();
}
