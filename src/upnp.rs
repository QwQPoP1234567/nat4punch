//! Lightweight, zero-extra-dependency UPnP IGD UDP port mapper (SSDP + SOAP).
//! If a peer is behind a home router with UPnP enabled (and a public IP),
//! mapping a static UDP port downgrades that side from NAT4 to NAT1.

use anyhow::{anyhow, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tracing::debug;

const SSDP_ADDR: &str = "239.255.255.250:1900";

/// Discover local gateway via UPnP IGD, NAT-PMP (RFC 6886), and PCP (RFC 6887) in parallel,
/// request a UDP port mapping, and return external SocketAddr if WAN IP is public.
pub async fn try_map_udp_port(local_ip: Ipv4Addr, local_port: u16) -> Result<SocketAddr> {
    let upnp_fut = try_upnp_igd(local_ip, local_port);
    let pmp_fut = try_nat_pmp(local_ip, local_port);
    let pcp_fut = try_pcp_map(local_ip, local_port);
    let (upnp_res, pmp_res, pcp_res) = tokio::join!(upnp_fut, pmp_fut, pcp_fut);

    if let Ok(addr) = upnp_res {
        return Ok(addr);
    }
    if let Ok(addr) = pcp_res {
        return Ok(addr);
    }
    if let Ok(addr) = pmp_res {
        return Ok(addr);
    }
    Err(anyhow!("Neither UPnP IGD, PCP (RFC 6887), nor NAT-PMP succeeded"))
}

/// Discover system default IPv4 gateway(s) plus common upstream CPE/CGNAT PCP gateways.
fn discover_pcp_gateways(local_ip: Ipv4Addr) -> Vec<Ipv4Addr> {
    let mut gws: Vec<Ipv4Addr> = Vec::new();
    let mut push_uniq = |ip: Ipv4Addr| {
        if !ip.is_unspecified() && !ip.is_loopback() && !gws.contains(&ip) {
            gws.push(ip);
        }
    };

    // 1. OS real default gateway
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
            for line in content.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 && cols[1] == "00000000" {
                    if let Ok(gw_hex) = u32::from_str_radix(cols[2], 16) {
                        let b = gw_hex.to_le_bytes();
                        push_uniq(Ipv4Addr::new(b[0], b[1], b[2], b[3]));
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        if let Ok(out) = std::process::Command::new("route")
            .args(["PRINT", "0.0.0.0"])
            .creation_flags(0x08000000) // CREATE_NO_WINDOW
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
                    if let Ok(ip) = cols[2].parse::<Ipv4Addr>() {
                        push_uniq(ip);
                    }
                }
            }
        }
    }

    // 2. Local subnet .1 / .254 fallbacks
    let oct = local_ip.octets();
    push_uniq(Ipv4Addr::new(oct[0], oct[1], oct[2], 1));
    push_uniq(Ipv4Addr::new(oct[0], oct[1], oct[2], 254));

    // 3. Upstream ISP optical modem / RFC 6598 CGNAT edge gateways (multi-layer PCP RFC 6887)
    for upstream in [
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(192, 168, 0, 1),
        Ipv4Addr::new(10, 0, 0, 1),
    ] {
        push_uniq(upstream);
    }

    gws
}

/// RFC 6887 PCP (Port Control Protocol) MAP request on UDP port 5351 against real default gateway
/// and upstream ISP/CGNAT gateways (supports penetrating multi-layer NAT / CGNAT).
async fn try_pcp_map(local_ip: Ipv4Addr, local_port: u16) -> Result<SocketAddr> {
    use rand::RngCore;
    let oct = local_ip.octets();
    let gateways = discover_pcp_gateways(local_ip);

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);

    // 60-byte RFC 6887 PCP MAP Request
    let mut req = [0u8; 60];
    req[0] = 2; // Version = 2 (PCP)
    req[1] = 1; // R=0 (Request), Opcode=1 (MAP)
    req[4..8].copy_from_slice(&1800u32.to_be_bytes()); // Requested Lifetime = 1800s
    // Client IP as IPv4-mapped IPv6 (::ffff:a.b.c.d) at bytes 8..24
    req[18] = 0xff;
    req[19] = 0xff;
    req[20..24].copy_from_slice(&oct);
    // MAP Opcode payload (bytes 24..60):
    req[24..36].copy_from_slice(&nonce); // 96-bit Mapping Nonce
    req[36] = 17; // Protocol = UDP (17)
    req[40..42].copy_from_slice(&local_port.to_be_bytes()); // Internal Port
    req[42..44].copy_from_slice(&local_port.to_be_bytes()); // Suggested External Port
    // Suggested External IP = ::ffff:0.0.0.0 (let gateway choose public WAN IP)
    req[54] = 0xff;
    req[55] = 0xff;

    // Blast PCP v2 MAP requests to all candidate gateways concurrently
    for &gw in &gateways {
        let gw_addr = SocketAddr::new(IpAddr::V4(gw), 5351);
        let _ = sock.send_to(&req, gw_addr).await;
    }

    let mut buf = [0u8; 128];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(900);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                // Valid PCP MAP response: >= 60 bytes, version=2, opcode=0x81 (R=1|MAP), result_code=0
                if n >= 60 && buf[0] == 2 && buf[1] == 0x81 && buf[3] == 0 && buf[24..36] == nonce {
                    let assigned_port = u16::from_be_bytes([buf[42], buf[43]]);
                    let is_v4_mapped = buf[44..54].iter().all(|&b| b == 0)
                        && buf[54] == 0xff
                        && buf[55] == 0xff;
                    if assigned_port > 0 && is_v4_mapped {
                        let ext_ip = Ipv4Addr::new(buf[56], buf[57], buf[58], buf[59]);
                        if !ext_ip.is_private()
                            && !ext_ip.is_loopback()
                            && !(ext_ip.octets()[0] == 100 && (ext_ip.octets()[1] & 0xC0) == 64)
                        {
                            debug!(
                                "PCP (RFC 6887) mapped {}:{} via gateway {}",
                                ext_ip, assigned_port, from
                            );
                            return Ok(SocketAddr::new(IpAddr::V4(ext_ip), assigned_port));
                        }
                    }
                }
            }
            _ => break,
        }
    }

    Err(anyhow!("PCP unavailable"))
}

/// RFC 6886 NAT-PMP UDP port mapping against likely gateway (.1 / .254) on UDP port 5351.
async fn try_nat_pmp(local_ip: Ipv4Addr, local_port: u16) -> Result<SocketAddr> {
    let oct = local_ip.octets();
    let gateways = [
        Ipv4Addr::new(oct[0], oct[1], oct[2], 1),
        Ipv4Addr::new(oct[0], oct[1], oct[2], 254),
    ];

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let mut buf = [0u8; 32];

    for gw in gateways {
        let gw_addr = SocketAddr::new(IpAddr::V4(gw), 5351);
        // 1. Public Address Request: version=0, opcode=0
        let _ = sock.send_to(&[0u8, 0u8], gw_addr).await;
        let ext_ip = match timeout(Duration::from_millis(500), sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) if n >= 12 && buf[0] == 0 && buf[1] == 128 && buf[2] == 0 && buf[3] == 0 => {
                Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11])
            }
            _ => continue,
        };

        if ext_ip.is_private()
            || ext_ip.is_loopback()
            || (ext_ip.octets()[0] == 100 && (ext_ip.octets()[1] & 0xC0) == 64)
        {
            continue;
        }

        // 2. UDP Port Mapping Request: version=0, opcode=1 (UDP)
        let mut req = [0u8; 12];
        req[0] = 0; // version
        req[1] = 1; // opcode 1 = map UDP
        req[4..6].copy_from_slice(&local_port.to_be_bytes());
        req[6..8].copy_from_slice(&local_port.to_be_bytes());
        req[8..12].copy_from_slice(&1800u32.to_be_bytes()); // lifetime 1800s

        let _ = sock.send_to(&req, gw_addr).await;
        if let Ok(Ok((n, _))) = timeout(Duration::from_millis(500), sock.recv_from(&mut buf)).await {
            if n >= 16 && buf[0] == 0 && buf[1] == 129 && buf[2] == 0 && buf[3] == 0 {
                let mapped_port = u16::from_be_bytes([buf[10], buf[11]]);
                if mapped_port > 0 {
                    debug!("NAT-PMP mapped {}:{} via gateway {}", ext_ip, mapped_port, gw);
                    return Ok(SocketAddr::new(IpAddr::V4(ext_ip), mapped_port));
                }
            }
        }
    }

    Err(anyhow!("NAT-PMP unavailable"))
}

async fn try_upnp_igd(local_ip: Ipv4Addr, local_port: u16) -> Result<SocketAddr> {
    let location = discover_igd_location().await?;
    debug!("UPnP IGD location: {}", location);

    let (host, port, desc_path) = parse_http_url(&location)?;
    let desc_xml = http_get(&host, port, &desc_path).await?;
    let (service_type, control_url) = extract_wan_control_url(&desc_xml)?;

    let control_path = if control_url.starts_with("http://") {
        parse_http_url(&control_url)?.2
    } else if control_url.starts_with('/') {
        control_url
    } else {
        format!("/{}", control_url)
    };

    // 1. Query External IP Address
    let ext_ip_body = format!(
        r#"<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:GetExternalIPAddress xmlns:u="{service_type}"/>
  </s:Body>
</s:Envelope>"#
    );
    let ext_ip_resp = soap_post(
        &host,
        port,
        &control_path,
        &format!("{service_type}#GetExternalIPAddress"),
        &ext_ip_body,
    )
    .await?;
    let ext_ip_str = extract_xml_tag(&ext_ip_resp, "NewExternalIPAddress")
        .ok_or_else(|| anyhow!("UPnP response missing NewExternalIPAddress"))?;
    let ext_ip: Ipv4Addr = ext_ip_str.trim().parse()?;

    // Reject CGNAT / private WAN IPs (UPnP won't help if router itself is behind CGNAT)
    if ext_ip.is_private()
        || ext_ip.is_loopback()
        || (ext_ip.octets()[0] == 100 && (ext_ip.octets()[1] & 0xC0) == 64)
    {
        return Err(anyhow!(
            "Router WAN IP {} is private/CGNAT; UPnP cannot bypass carrier NAT",
            ext_ip
        ));
    }

    // 2. AddPortMapping
    let add_body = format!(
        r#"<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:AddPortMapping xmlns:u="{service_type}">
      <NewRemoteHost></NewRemoteHost>
      <NewExternalPort>{local_port}</NewExternalPort>
      <NewProtocol>UDP</NewProtocol>
      <NewInternalPort>{local_port}</NewInternalPort>
      <NewInternalClient>{local_ip}</NewInternalClient>
      <NewEnabled>1</NewEnabled>
      <NewPortMappingDescription>nat4punch</NewPortMappingDescription>
      <NewLeaseDuration>1800</NewLeaseDuration>
    </u:AddPortMapping>
  </s:Body>
</s:Envelope>"#
    );

    let add_resp = soap_post(
        &host,
        port,
        &control_path,
        &format!("{service_type}#AddPortMapping"),
        &add_body,
    )
    .await?;

    if !add_resp.contains("200 OK") && !add_resp.contains("AddPortMappingResponse") {
        return Err(anyhow!("UPnP AddPortMapping rejected by router"));
    }

    Ok(SocketAddr::new(IpAddr::V4(ext_ip), local_port))
}

async fn discover_igd_location() -> Result<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let targets = [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];

    for st in targets {
        let req = format!(
            "M-SEARCH * HTTP/1.1\r\n\
             HOST: {SSDP_ADDR}\r\n\
             MAN: \"ssdp:discover\"\r\n\
             MX: 1\r\n\
             ST: {st}\r\n\r\n"
        );
        let _ = sock.send_to(req.as_bytes(), SSDP_ADDR).await;
    }

    let mut buf = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                for line in text.lines() {
                    if let Some(rest) = line.strip_prefix("LOCATION:").or_else(|| line.strip_prefix("Location:")).or_else(|| line.strip_prefix("location:")) {
                        return Ok(rest.trim().to_string());
                    }
                }
            }
            _ => break,
        }
    }

    Err(anyhow!("No UPnP IGD router discovered"))
}

fn parse_http_url(url: &str) -> Result<(String, u16, String)> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("Unsupported UPnP URL: {}", url))?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>()?),
        None => (host_port.to_string(), 80),
    };
    Ok((host, port, path))
}

async fn http_get(host: &str, port: u16, path: &str) -> Result<String> {
    let mut stream = timeout(Duration::from_secs(2), TcpStream::connect((host, port))).await??;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut resp = Vec::new();
    let _ = timeout(Duration::from_secs(2), stream.read_to_end(&mut resp)).await;
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

async fn soap_post(
    host: &str,
    port: u16,
    path: &str,
    soap_action: &str,
    body: &str,
) -> Result<String> {
    let mut stream = timeout(Duration::from_secs(2), TcpStream::connect((host, port))).await??;
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPAction: \"{soap_action}\"\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await?;
    let mut resp = Vec::new();
    let _ = timeout(Duration::from_secs(2), stream.read_to_end(&mut resp)).await;
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

fn extract_wan_control_url(xml: &str) -> Result<(String, String)> {
    let candidates = [
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    for svc in candidates {
        if let Some(idx) = xml.find(svc) {
            let tail = &xml[idx..];
            if let Some(ctrl) = extract_xml_tag(tail, "controlURL") {
                return Ok((svc.to_string(), ctrl.trim().to_string()));
            }
        }
    }
    Err(anyhow!("WANIPConnection/WANPPPConnection service not found in IGD XML"))
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].to_string())
}
