//! Zero-dependency built-in Local Web Dashboard HTTP server (default http://127.0.0.1:17080).
//! Exposes a single-file SPA + JSON REST APIs for room/password Mesh VPN control,
//! 5-second Ping peer metrics, live log viewer, NAT4 probe, and dynamic TCP/UDP port forwarding.

use crate::mesh::{run_mesh_vpn, MeshOptions};
use crate::punch::{bind_reusable_udp, PunchConfig};
use crate::state::{AppState, ControlCmd};
use crate::stun::{build_nat_profile, DEFAULT_STUN_SERVERS};
use anyhow::Result;
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{info, warn};

const WEB_UI_HTML: &str = include_str!("../assets/web_ui.html");

#[derive(Deserialize)]
struct StartVpnReq {
    room: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    ip: String,
    signal: String,
    #[serde(default = "default_preset")]
    preset: String,
    #[serde(default)]
    disable_ipv6: bool,
    #[serde(default)]
    disable_upnp: bool,
    #[serde(default)]
    enable_relay: bool,
    #[serde(default)]
    no_p2p_forward: bool,
}

fn default_preset() -> String {
    "aggressive".to_string()
}

#[derive(Deserialize)]
struct AddForwardReq {
    proto: String,
    listen: String,
    target: String,
}

#[derive(Deserialize)]
struct RemoveForwardReq {
    id: u32,
}

#[derive(Deserialize)]
struct TargetPeerReq {
    target_ip: String,
}

#[derive(Deserialize)]
struct RenamePeerReq {
    #[serde(default)]
    peer_id: String,
    #[serde(default)]
    name: String,
}

/// Spawn the local Web Dashboard HTTP server on `bind_addr` (e.g. 127.0.0.1:17080).
pub async fn spawn_web_server(bind_addr: SocketAddr, state: Arc<AppState>) -> Result<SocketAddr> {
    let listener = TcpListener::bind(bind_addr).await?;
    let actual_addr = listener.local_addr()?;
    info!("Web 控制台已启动: http://{}", actual_addr);

    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let st = state.clone();
                    tokio::spawn(async move {
                        let _ = handle_http(stream, st).await;
                    });
                }
                Err(e) => {
                    warn!("Web server accept error: {}", e);
                    break;
                }
            }
        }
    });

    Ok(actual_addr)
}

async fn handle_http(mut stream: TcpStream, state: Arc<AppState>) -> Result<()> {
    let mut buf = vec![0u8; 32768];
    let mut total = 0usize;
    let header_end;

    loop {
        let n = stream.read(&mut buf[total..]).await?;
        if n == 0 {
            return Ok(());
        }
        total += n;
        if let Some(pos) = find_subslice(&buf[..total], b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if total >= buf.len() {
            return Ok(());
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }

    let mut body = buf[header_end..total].to_vec();
    while body.len() < content_len && body.len() < 1024 * 1024 {
        let mut chunk = vec![0u8; (content_len - body.len()).min(8192)];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_resp(&mut stream, 200, "text/html; charset=utf-8", WEB_UI_HTML.as_bytes()).await?;
        }
        ("GET", "/api/status") => {
            let snap = state.snapshot().await;
            let json = serde_json::to_vec(&snap)?;
            write_resp(&mut stream, 200, "application/json; charset=utf-8", &json).await?;
        }
        ("GET", "/api/config") => {
            let cfg = state.get_saved_config().await;
            let json = serde_json::to_vec(&cfg)?;
            write_resp(&mut stream, 200, "application/json; charset=utf-8", &json).await?;
        }
        ("GET", "/api/logs") => {
            let logs = state.get_logs();
            let json = serde_json::to_vec(&logs)?;
            write_resp(&mut stream, 200, "application/json; charset=utf-8", &json).await?;
        }
        ("POST", "/api/logs/clear") => {
            state.clear_logs();
            write_json_ok(&mut stream, "logs cleared").await?;
        }
        ("POST", "/api/probe") => {
            let stun_list: Vec<String> = DEFAULT_STUN_SERVERS.iter().map(|s| s.to_string()).collect();
            let sock_v4 = bind_reusable_udp("0.0.0.0:0".parse()?)?;
            let sock_v6 = bind_reusable_udp("[::]:0".parse()?).ok();
            let profile = build_nat_profile(&sock_v4, sock_v6.as_ref(), &stun_list, true).await;
            state.status.write().await.local_nat_type = format!("{:?}", profile.nat_type);
            let json = serde_json::to_vec(&profile)?;
            write_resp(&mut stream, 200, "application/json; charset=utf-8", &json).await?;
        }
        ("POST", "/api/vpn/start") => {
            let req: StartVpnReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_err(&mut stream, 400, &format!("参数解析失败: {}", e)).await?;
                    return Ok(());
                }
            };
            if req.room.trim().is_empty() {
                write_json_err(&mut stream, 400, "房间号不能为空").await?;
                return Ok(());
            }

            // Gracefully stop previous VPN task and wait for Wintun & WebSocket cleanup
            state.stop_vpn().await;

            // Persist user settings to nat4punch_config.json
            state
                .save_vpn_config(
                    req.room.trim().to_string(),
                    req.password.clone(),
                    req.ip.trim().to_string(),
                    req.signal.trim().to_string(),
                    req.preset.clone(),
                    req.disable_ipv6,
                    req.disable_upnp,
                    req.enable_relay,
                    req.no_p2p_forward,
                )
                .await;

            let (preset_label, birthday_sockets, birthday_waves, fanout, predict_window, predict_sockets) =
                match req.preset.as_str() {
                    "extreme" => ("狂暴模式 (extreme)", 1024, 6, 32, 128, 24),
                    "mild" => ("温和模式 (mild)", 256, 2, 8, 32, 6),
                    _ => ("激进模式 (aggressive)", 512, 4, 16, 64, 12),
                };
            info!(
                "已应用打洞档位: {} -> sockets={}, waves={}, fanout={}, predict=±{}",
                preset_label, birthday_sockets, birthday_waves, fanout, predict_window
            );

            let (stop_tx, stop_rx) = watch::channel(false);
            let st_clone = state.clone();
            let base_signal = req.signal.trim().to_string();
            let base_room = req.room.trim().to_string();
            let base_password = req.password;
            let base_requested_ip = if req.ip.trim().is_empty() {
                None
            } else {
                Some(req.ip.trim().to_string())
            };
            let base_stun: Vec<String> = DEFAULT_STUN_SERVERS.iter().map(|s| s.to_string()).collect();
            let base_enable_relay = req.enable_relay;

            let handle = tokio::spawn(async move {
                let mut stop_watch = stop_rx;
                loop {
                    let saved_now = st_clone.get_saved_config().await;
                    let (bs, bw, fo, pw, ps) = match saved_now.preset.as_str() {
                        "extreme" => (1024, 6, 32, 128, 24),
                        "mild" => (256, 2, 8, 32, 6),
                        _ => (512, 4, 16, 64, 12),
                    };
                    let opts = MeshOptions {
                        signal: base_signal.clone(),
                        room: base_room.clone(),
                        password: base_password.clone(),
                        requested_ip: base_requested_ip.clone(),
                        adapter_name: "nat4punch".to_string(),
                        stun_servers: base_stun.clone(),
                        punch_cfg: PunchConfig {
                            disable_ipv6: saved_now.disable_ipv6,
                            disable_upnp: saved_now.disable_upnp,
                            disable_sym_punch: false,
                            birthday_sockets: bs,
                            birthday_waves: bw,
                            fanout_per_socket: fo,
                            predict_window: pw,
                            predict_sockets: ps,
                            low_ttl: 0,
                            stage_timeout: Duration::from_secs(4),
                        },
                        enable_relay: base_enable_relay,
                        no_p2p_forward: saved_now.no_p2p_forward,
                        app_state: st_clone.clone(),
                        stop_rx: Some(stop_watch.clone()),
                    };
                    match run_mesh_vpn(opts).await {
                        Ok(()) => break,
                        Err(e) => {
                            if *stop_watch.borrow() {
                                break;
                            }
                            warn!("Mesh VPN 信令连接断开 ({})，3 秒后自动重连...", e);
                            let mut st = st_clone.status.write().await;
                            st.running = false;
                            drop(st);
                            tokio::select! {
                                _ = stop_watch.changed() => {
                                    if *stop_watch.borrow() {
                                        break;
                                    }
                                }
                                _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                            }
                        }
                    }
                }
            });
            *state.vpn_task.lock().await = Some((stop_tx, handle));
            write_json_ok(&mut stream, "Mesh VPN starting").await?;
        }
        ("POST", "/api/vpn/stop") => {
            state.stop_vpn().await;
            info!("Mesh VPN stopped via Web UI");
            write_json_ok(&mut stream, "Mesh VPN stopped").await?;
        }
        ("POST", "/api/vpn/live-config") => {
            #[derive(Deserialize)]
            struct LiveCfgReq {
                #[serde(default = "default_preset")]
                preset: String,
                #[serde(default)]
                disable_ipv6: bool,
                #[serde(default)]
                disable_upnp: bool,
                #[serde(default)]
                no_p2p_forward: bool,
            }
            let req: LiveCfgReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_err(&mut stream, 400, &format!("参数错误: {}", e)).await?;
                    return Ok(());
                }
            };
            state
                .apply_live_config(
                    req.preset.clone(),
                    req.disable_ipv6,
                    req.disable_upnp,
                    req.no_p2p_forward,
                )
                .await;
            write_json_ok(&mut stream, "配置已立即生效并保存（无需断开重连）").await?;
        }
        ("POST", "/api/telemetry-config") => {
            #[derive(Deserialize)]
            struct TelemetryCfgReq {
                telemetry_enabled: bool,
                #[serde(default = "default_true_flag")]
                telemetry_notice_ack: bool,
            }
            fn default_true_flag() -> bool {
                true
            }
            let req: TelemetryCfgReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_err(&mut stream, 400, &format!("参数错误: {}", e)).await?;
                    return Ok(());
                }
            };
            state
                .set_telemetry_config(req.telemetry_enabled, req.telemetry_notice_ack)
                .await;
            write_json_ok(
                &mut stream,
                if req.telemetry_enabled {
                    "已开启匿名打洞统计上报（仅含 NAT 类型/策略/耗时，不含 IP 与密码）"
                } else {
                    "已关闭匿名打洞统计上报"
                },
            )
            .await?;
        }
        ("POST", "/api/vpn/no-forward") => {
            #[derive(Deserialize)]
            struct NoFwdReq {
                no_p2p_forward: bool,
            }
            let req: NoFwdReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_err(&mut stream, 400, &format!("参数错误: {}", e)).await?;
                    return Ok(());
                }
            };
            state.set_local_no_p2p_forward(req.no_p2p_forward).await;
            write_json_ok(
                &mut stream,
                if req.no_p2p_forward {
                    "已禁止从本机进行 P2P 转发，并同步给房间内所有成员"
                } else {
                    "已允许本机参与 P2P 互助转发，并同步给房间内所有成员"
                },
            )
            .await?;
        }
        ("POST", "/api/room/config") => {
            #[derive(Deserialize)]
            struct PushRoomCfgReq {
                #[serde(default)]
                no_p2p_forward_all: bool,
                #[serde(default = "default_hops_req")]
                max_mesh_hops: u8,
                #[serde(default)]
                preset: String,
            }
            fn default_hops_req() -> u8 {
                5
            }
            let req: PushRoomCfgReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_err(&mut stream, 400, &format!("参数错误: {}", e)).await?;
                    return Ok(());
                }
            };
            if !state.status.read().await.running {
                write_json_err(&mut stream, 400, "请先启动并加入房间后再下发配置给所有人").await?;
                return Ok(());
            }
            state.push_room_config(req.no_p2p_forward_all, req.max_mesh_hops, req.preset);
            write_json_ok(&mut stream, "已通过 Cloudflare Worker 下发配置给房间内所有成员").await?;
        }
        ("POST", "/api/forwards/add") => {
            let req: AddForwardReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_err(&mut stream, 400, &format!("参数错误: {}", e)).await?;
                    return Ok(());
                }
            };
            let listen_str = normalize_addr(&req.listen);
            let target_str = normalize_addr(&req.target);
            let (listen, target) = match (listen_str.parse::<SocketAddr>(), target_str.parse::<SocketAddr>()) {
                (Ok(l), Ok(t)) => (l, t),
                _ => {
                    write_json_err(&mut stream, 400, "地址格式无效，请输入如 127.0.0.1:13389 或 10.66.0.2:3389").await?;
                    return Ok(());
                }
            };
            match state.add_forward(&req.proto, listen, target).await {
                Ok(info) => {
                    let json = serde_json::to_vec(&info)?;
                    write_resp(&mut stream, 200, "application/json; charset=utf-8", &json).await?;
                }
                Err(e) => {
                    warn!("添加端口转发失败 ({} {} -> {}): {}", req.proto, listen, target, e);
                    write_json_err(&mut stream, 500, &format!("创建转发失败 ({} -> {}): {}", listen, target, e)).await?;
                }
            }
        }
        ("POST", "/api/forwards/remove") => {
            let req: RemoveForwardReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_err(&mut stream, 400, &format!("参数错误: {}", e)).await?;
                    return Ok(());
                }
            };
            state.remove_forward(req.id).await;
            write_json_ok(&mut stream, "removed").await?;
        }
        ("GET", "/api/update/check") => match crate::updater::check_latest_release().await {
            Ok(info) => {
                let json = serde_json::to_vec(&info)?;
                write_resp(&mut stream, 200, "application/json; charset=utf-8", &json).await?;
            }
            Err(e) => {
                write_json_err(&mut stream, 500, &e.to_string()).await?;
            }
        },
        ("POST", "/api/update/apply") => {
            #[derive(Deserialize)]
            struct ApplyUpdateReq {
                download_url: String,
            }
            let req: ApplyUpdateReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_err(&mut stream, 400, &format!("参数错误: {}", e)).await?;
                    return Ok(());
                }
            };
            let (platform, action_mode, _) = crate::updater::detect_platform_and_suffix();
            match crate::updater::download_and_apply(&req.download_url).await {
                Ok((msg, apk_path)) => {
                    let resp = serde_json::json!({
                        "ok": true,
                        "message": msg,
                        "platform": platform,
                        "action_mode": action_mode,
                        "apk_path": apk_path,
                    })
                    .to_string();
                    write_resp(&mut stream, 200, "application/json; charset=utf-8", resp.as_bytes())
                        .await?;
                    // On Windows / Linux auto_install, gracefully stop VPN and exit so relaunched binary takes over
                    if action_mode == "auto_install" {
                        let st_exit = state.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(600)).await;
                            st_exit.stop_vpn().await;
                            std::process::exit(0);
                        });
                    }
                }
                Err(e) => {
                    warn!("自动更新失败: {}", e);
                    write_json_err(&mut stream, 500, &e.to_string()).await?;
                }
            }
        }
        ("POST", "/api/speedtest") => {
            let req: TargetPeerReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_err(&mut stream, 400, &format!("Invalid JSON: {}", e)).await?;
                    return Ok(());
                }
            };
            if !state.status.read().await.running {
                write_json_err(&mut stream, 400, "请先启动虚拟局域网后再测速").await?;
                return Ok(());
            }
            let _ = state.control_tx.send(ControlCmd::RunSpeedTest {
                target_ip: req.target_ip.trim().to_string(),
            });
            write_resp(&mut stream, 200, "application/json; charset=utf-8", br#"{"ok":true}"#).await?;
        }
        ("POST", "/api/vpn/manual-punch") => {
            let req: TargetPeerReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_err(&mut stream, 400, &format!("Invalid JSON: {}", e)).await?;
                    return Ok(());
                }
            };
            if !state.status.read().await.running {
                write_json_err(&mut stream, 400, "请先启动虚拟局域网").await?;
                return Ok(());
            }
            let _ = state.control_tx.send(ControlCmd::ManualPunch {
                target_ip: req.target_ip.trim().to_string(),
            });
            write_resp(&mut stream, 200, "application/json; charset=utf-8", br#"{"ok":true}"#).await?;
        }
        ("POST", "/api/peer/rename") => {
            let req: RenamePeerReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_err(&mut stream, 400, &format!("Invalid JSON: {}", e)).await?;
                    return Ok(());
                }
            };
            let clean_name: String = req.name.trim().chars().take(32).collect();
            let my_id = state.get_or_init_device_id().await;
            let target_id = if req.peer_id.trim().is_empty() {
                my_id.clone()
            } else {
                req.peer_id.trim().to_string()
            };
            if target_id == my_id {
                state.set_local_device_name(&clean_name).await;
            }
            if state.status.read().await.running {
                let _ = state.control_tx.send(ControlCmd::RenamePeer {
                    target_peer_id: target_id,
                    name: clean_name,
                });
            } else if target_id != my_id {
                write_json_err(&mut stream, 400, "请先启动虚拟局域网再修改远程机器名称").await?;
                return Ok(());
            }
            write_resp(&mut stream, 200, "application/json; charset=utf-8", br#"{"ok":true}"#).await?;
        }
        _ => {
            write_resp(&mut stream, 404, "text/plain; charset=utf-8", b"Not Found").await?;
        }
    }

    Ok(())
}

fn normalize_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().all(|c| c.is_ascii_digit()) && !trimmed.is_empty() {
        format!("0.0.0.0:{}", trimmed)
    } else {
        trimmed.to_string()
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn write_resp(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    Ok(())
}

async fn write_json_ok(stream: &mut TcpStream, msg: &str) -> Result<()> {
    let body = serde_json::json!({ "ok": true, "message": msg }).to_string();
    write_resp(stream, 200, "application/json; charset=utf-8", body.as_bytes()).await
}

async fn write_json_err(stream: &mut TcpStream, status: u16, msg: &str) -> Result<()> {
    let body = serde_json::json!({ "ok": false, "error": msg }).to_string();
    write_resp(stream, status, "application/json; charset=utf-8", body.as_bytes()).await
}
