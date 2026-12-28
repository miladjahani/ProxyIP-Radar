use crate::models::{CheckResult, ExitInfo, ScanConfig};
use crate::parser::parse_target;
use once_cell::sync::Lazy;
use reqwest::Client;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

static TLS_CONFIG: Lazy<Arc<ClientConfig>> = Lazy::new(|| {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("valid TLS protocol versions")
    .with_root_certificates(root_store)
    .with_no_client_auth();
    Arc::new(config)
});

fn parse_sock_addr(ip: &str, port: u16) -> Result<SocketAddr, String> {
    let formatted = if ip.contains(':') && !ip.starts_with('[') {
        format!("[{}]:{}", ip, port)
    } else {
        format!("{}:{}", ip, port)
    };
    formatted
        .parse::<SocketAddr>()
        .map_err(|e| format!("Invalid address: {}", e))
}

async fn connect_tls(
    sock_addr: SocketAddr,
    sni_host: &str,
    timeout_ms: u64,
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, u64), String> {
    let start = Instant::now();
    let dur = Duration::from_millis(timeout_ms);

    let tcp = timeout(dur, TcpStream::connect(sock_addr))
        .await
        .map_err(|_| "TCP timeout".to_string())?
        .map_err(|e| format!("TCP err: {}", e))?;

    let _ = tcp.set_nodelay(true);

    let server_name =
        ServerName::try_from(sni_host.to_string()).map_err(|e| format!("Bad SNI: {}", e))?;
    let connector = TlsConnector::from(TLS_CONFIG.clone());

    let tls = timeout(dur, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "TLS timeout".to_string())?
        .map_err(|e| format!("TLS err: {}", e))?;

    Ok((tls, start.elapsed().as_millis() as u64))
}

/// Iran-ready Cloudflare Edge Trace probe directly over `ip:port` using clean SNI (`speed.cloudflare.com`).
/// Returns ExitInfo (colo, country/loc, ip) and RTT in ms without needing VPN.
async fn probe_cf_trace(
    sock_addr: SocketAddr,
    sni_host: &str,
    timeout_ms: u64,
) -> Result<(ExitInfo, u64), String> {
    let start = Instant::now();
    let dur = Duration::from_millis(timeout_ms);
    let (mut tls, _) = connect_tls(sock_addr, sni_host, timeout_ms).await?;

    let req = format!(
        "GET /cdn-cgi/trace HTTP/1.1
Host: {}
User-Agent: ProxyIP-Radar/2.0
Connection: close

",
        sni_host
    );
    timeout(dur, tls.write_all(req.as_bytes()))
        .await
        .map_err(|_| "Write timeout".to_string())?
        .map_err(|e| format!("Write err: {}", e))?;

    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    let _ = timeout(dur, async {
        while buf.len() < 16384 {
            match tls.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
    })
    .await;

    let rtt = start.elapsed().as_millis() as u64;
    let text = String::from_utf8_lossy(&buf);
    let body = text.split_once("

").map(|(_, b)| b).unwrap_or("");

    if !body.contains("colo=") {
        return Err("Not a Cloudflare ProxyIP edge".to_string());
    }

    let mut ip_val = None;
    let mut colo_val = None;
    let mut loc_val = None;
    for line in body.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            ip_val = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("colo=") {
            colo_val = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("loc=") {
            loc_val = Some(v.trim().to_string());
        }
    }

    let ip_type = ip_val.as_ref().map(|i| {
        if i.contains(':') { "ipv6".to_string() } else { "ipv4".to_string() }
    });

    Ok((
        ExitInfo {
            ip: ip_val,
            ip_type,
            colo: colo_val,
            asn: None,
            as_organization: Some("Cloudflare ProxyIP".to_string()),
            country: loc_val,
            city: None,
            loc: None,
        },
        rtt,
    ))
}

/// Optional enrichment probe against `ipv4.090227.xyz` / `ipv6.090227.xyz` for ASN/City/Exit IP.
async fn probe_json_exit(
    sock_addr: SocketAddr,
    probe_host: &str,
    timeout_ms: u64,
) -> Option<(ExitInfo, u64)> {
    let start = Instant::now();
    let dur = Duration::from_millis(timeout_ms);
    let (mut tls, _) = connect_tls(sock_addr, probe_host, timeout_ms).await.ok()?;

    let req = format!(
        "GET / HTTP/1.1
Host: {}
User-Agent: ProxyIP-Radar/2.0
Accept: application/json
Connection: close

",
        probe_host
    );
    timeout(dur, tls.write_all(req.as_bytes())).await.ok()?.ok()?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let _ = timeout(dur, async {
        while buf.len() < 32768 {
            match tls.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
    })
    .await;

    let rtt = start.elapsed().as_millis() as u64;
    let raw = String::from_utf8_lossy(&buf);
    let body = raw.split_once("

").map(|(_, b)| b.trim()).unwrap_or("");
    let s = body.find('{')?;
    let e = body.rfind('}')?;
    let val: Value = serde_json::from_str(&body[s..=e]).ok()?;

    let exit_ip = val.get("ip").or_else(|| val.get("query")).and_then(|v| v.as_str()).map(String::from);
    let colo = val.get("colo").and_then(|v| v.as_str()).map(String::from);
    if exit_ip.is_none() && colo.is_none() {
        return None;
    }

    Some((
        ExitInfo {
            ip: exit_ip.clone(),
            ip_type: val
                .get("ipType")
                .and_then(|v| v.as_str())
                .map(String::from)
                .or_else(|| exit_ip.map(|i| if i.contains(':') { "ipv6".into() } else { "ipv4".into() })),
            colo,
            asn: val.get("asn").map(|v| v.as_str().map(String::from).unwrap_or_else(|| v.to_string())),
            as_organization: val
                .get("asOrganization")
                .or_else(|| val.get("org"))
                .and_then(|v| v.as_str())
                .map(String::from),
            country: val.get("country").and_then(|v| v.as_str()).map(String::from),
            city: val.get("city").and_then(|v| v.as_str()).map(String::from),
            loc: val.get("loc").and_then(|v| v.as_str()).map(String::from),
        },
        rtt,
    ))
}

/// Multi-sample real Ping, Jitter (ms), and Packet Loss (%) measurement.
async fn measure_ping_jitter_loss(
    sock_addr: SocketAddr,
    sni_host: &str,
    samples: usize,
    timeout_ms: u64,
    first_rtt: u64,
) -> (u64, u64, u64, f64, f64) {
    let total = samples.clamp(1, 10);
    let mut rtts: Vec<u64> = Vec::with_capacity(total);
    rtts.push(first_rtt);
    let mut failed = 0usize;

    for _ in 1..total {
        match connect_tls(sock_addr, sni_host, timeout_ms).await {
            Ok((_tls, rtt)) => rtts.push(rtt),
            Err(_) => failed += 1,
        }
    }

    let loss_pct = (failed as f64 / total as f64) * 100.0;
    if rtts.is_empty() {
        return (0, 0, 0, 0.0, 100.0);
    }

    let min_ms = *rtts.iter().min().unwrap_or(&0);
    let max_ms = *rtts.iter().max().unwrap_or(&0);
    let avg_ms = (rtts.iter().sum::<u64>() as f64 / rtts.len() as f64).round() as u64;

    let jitter = if rtts.len() >= 2 {
        let diffs: f64 = rtts
            .windows(2)
            .map(|w| (w[1] as f64 - w[0] as f64).abs())
            .sum();
        ((diffs / (rtts.len() - 1) as f64) * 10.0).round() / 10.0
    } else {
        0.0
    };

    (avg_ms, min_ms, max_ms, jitter, (loss_pct * 10.0).round() / 10.0)
}

/// Real Download Speed test through `candidate_ip:port` via `speed.cloudflare.com/__down`.
async fn measure_download_mbps(
    sock_addr: SocketAddr,
    sni_host: &str,
    target_bytes: usize,
    timeout_ms: u64,
) -> f64 {
    let dur = Duration::from_millis(timeout_ms.max(5000));
    let (mut tls, _) = match connect_tls(sock_addr, sni_host, timeout_ms).await {
        Ok(c) => c,
        Err(_) => return 0.0,
    };

    let req = format!(
        "GET /__down?bytes={} HTTP/1.1
Host: {}
User-Agent: ProxyIP-Radar/2.0
Connection: close

",
        target_bytes, sni_host
    );
    if timeout(dur, tls.write_all(req.as_bytes())).await.is_err() {
        return 0.0;
    }

    let start = Instant::now();
    let mut total_read: usize = 0;
    let mut buf = [0u8; 16384];
    let _ = timeout(dur, async {
        loop {
            match tls.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    total_read += n;
                    if total_read >= target_bytes + 1024 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    })
    .await;

    let secs = start.elapsed().as_secs_f64();
    if total_read < 1024 || secs <= 0.001 {
        return 0.0;
    }
    let mbps = (total_read as f64 * 8.0) / (secs * 1_000_000.0);
    (mbps * 100.0).round() / 100.0
}

/// Real Upload Speed test through `candidate_ip:port` via `speed.cloudflare.com/__up`.
async fn measure_upload_mbps(
    sock_addr: SocketAddr,
    sni_host: &str,
    upload_bytes: usize,
    timeout_ms: u64,
) -> f64 {
    let dur = Duration::from_millis(timeout_ms.max(5000));
    let (mut tls, _) = match connect_tls(sock_addr, sni_host, timeout_ms).await {
        Ok(c) => c,
        Err(_) => return 0.0,
    };

    let header = format!(
        "POST /__up HTTP/1.1
Host: {}
User-Agent: ProxyIP-Radar/2.0
Content-Type: application/octet-stream
Content-Length: {}
Connection: close

",
        sni_host, upload_bytes
    );

    let start = Instant::now();
    if timeout(dur, tls.write_all(header.as_bytes())).await.is_err() {
        return 0.0;
    }

    let payload = vec![0x41u8; 16384];
    let mut remaining = upload_bytes;
    while remaining > 0 {
        let to_send = remaining.min(payload.len());
        match timeout(dur, tls.write_all(&payload[..to_send])).await {
            Ok(Ok(())) => remaining -= to_send,
            _ => return 0.0,
        }
    }
    let _ = timeout(dur, tls.flush()).await;

    // Wait for first response bytes to confirm server received the upload
    let mut resp_buf = [0u8; 256];
    let got_resp = matches!(timeout(dur, tls.read(&mut resp_buf)).await, Ok(Ok(n)) if n > 0);
    let secs = start.elapsed().as_secs_f64();
    if !got_resp || secs <= 0.001 {
        return 0.0;
    }
    let mbps = (upload_bytes as f64 * 8.0) / (secs * 1_000_000.0);
    (mbps * 100.0).round() / 100.0
}

/// Optional Worker API check (`/check?proxyip=...`).
async fn check_via_worker_api(
    client: &Client,
    candidate: &str,
    source_domain: Option<String>,
    config: &ScanConfig,
) -> CheckResult {
    let parsed = parse_target(candidate);
    let ip = parsed.as_ref().map(|p| p.host.clone()).unwrap_or_else(|| candidate.to_string());
    let port = parsed.as_ref().map(|p| p.port).unwrap_or(443);

    let url = format!(
        "{}/check?proxyip={}&timeoutMs={}",
        config.worker_api_base.trim_end_matches('/'),
        urlencoding::encode(candidate),
        config.timeout_ms
    );

    let start = Instant::now();
    let resp = match client
        .get(&url)
        .timeout(Duration::from_millis(config.timeout_ms + 2000))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return failed_result(candidate, source_domain, ip, port, "worker_api", format!("Worker API error: {}", e)),
    };

    let val: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => return failed_result(candidate, source_domain, ip, port, "worker_api", format!("Invalid JSON: {}", e)),
    };

    let success = val.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
    let resp_ms = val.get("responseTime").and_then(|v| v.as_u64()).unwrap_or_else(|| start.elapsed().as_millis() as u64);
    let supports_ipv4 = val.get("supports_ipv4").and_then(|v| v.as_bool()).unwrap_or(false);
    let supports_ipv6 = val.get("supports_ipv6").and_then(|v| v.as_bool()).unwrap_or(false);
    let dual_stack = val.get("dual_stack").and_then(|v| v.as_bool()).unwrap_or(supports_ipv4 && supports_ipv6);
    let exit = val.pointer("/probe_results/ipv4/exit").or_else(|| val.pointer("/probe_results/ipv6/exit"));

    CheckResult {
        candidate: candidate.to_string(),
        source_domain,
        success,
        proxy_ip: ip,
        port_remote: port,
        inferred_stack: if dual_stack { "dual_stack" } else if supports_ipv4 { "ipv4_only" } else if supports_ipv6 { "ipv6_only" } else { "none" }.into(),
        supports_ipv4,
        supports_ipv6,
        dual_stack,
        response_time_ms: resp_ms,
        min_ping_ms: resp_ms,
        max_ping_ms: resp_ms,
        jitter_ms: 0.0,
        packet_loss_pct: if success { 0.0 } else { 100.0 },
        download_mbps: 0.0,
        upload_mbps: 0.0,
        colo: val.get("colo").and_then(|v| v.as_str()).map(String::from).or_else(|| exit.and_then(|e| e.get("colo")).and_then(|v| v.as_str()).map(String::from)),
        country: exit.and_then(|e| e.get("country")).and_then(|v| v.as_str()).map(String::from),
        city: exit.and_then(|e| e.get("city")).and_then(|v| v.as_str()).map(String::from),
        asn: exit.and_then(|e| e.get("asn")).map(|v| v.as_str().map(String::from).unwrap_or_else(|| v.to_string())),
        as_org: exit.and_then(|e| e.get("asOrganization")).and_then(|v| v.as_str()).map(String::from),
        exit_ip: exit.and_then(|e| e.get("ip")).and_then(|v| v.as_str()).map(String::from),
        loc: exit.and_then(|e| e.get("loc")).and_then(|v| v.as_str()).map(String::from),
        engine_mode: "worker_api".to_string(),
        message: val.get("message").and_then(|v| v.as_str()).map(String::from),
    }
}

fn failed_result(
    candidate: &str,
    source_domain: Option<String>,
    ip: String,
    port: u16,
    mode: &str,
    msg: String,
) -> CheckResult {
    CheckResult {
        candidate: candidate.to_string(),
        source_domain,
        success: false,
        proxy_ip: ip,
        port_remote: port,
        inferred_stack: "none".to_string(),
        supports_ipv4: false,
        supports_ipv6: false,
        dual_stack: false,
        response_time_ms: 0,
        min_ping_ms: 0,
        max_ping_ms: 0,
        jitter_ms: 0.0,
        packet_loss_pct: 100.0,
        download_mbps: 0.0,
        upload_mbps: 0.0,
        colo: None,
        country: None,
        city: None,
        asn: None,
        as_org: None,
        exit_ip: None,
        loc: None,
        engine_mode: mode.to_string(),
        message: Some(msg),
    }
}

/// Full candidate verification:
/// - Works directly on Iran network without VPN via `speed.cloudflare.com/cdn-cgi/trace`
/// - Measures real multi-sample Ping (avg/min/max), Jitter (ms), Packet Loss (%)
/// - Measures real Download (Mbps) and Upload (Mbps) speed through the ProxyIP
/// - Enriches with ASN/City/ExitIP from `ipv4.090227.xyz` when reachable
pub async fn check_candidate(
    client: &Client,
    candidate: &str,
    source_domain: Option<String>,
    config: &ScanConfig,
) -> CheckResult {
    if config.mode == "worker_api" {
        return check_via_worker_api(client, candidate, source_domain, config).await;
    }

    let parsed = match parse_target(candidate) {
        Some(p) => p,
        None => return failed_result(candidate, source_domain, candidate.into(), 443, &config.mode, "Invalid target".into()),
    };

    let sock_addr = match parse_sock_addr(&parsed.host, parsed.port) {
        Ok(a) => a,
        Err(e) => return failed_result(candidate, source_domain, parsed.host, parsed.port, &config.mode, e),
    };

    let sni = if config.trace_sni_host.trim().is_empty() {
        "speed.cloudflare.com"
    } else {
        config.trace_sni_host.trim()
    };

    // Step 1: Iran-ready direct Cloudflare Edge Trace probe (works without VPN!)
    let (mut exit_info, first_rtt) = match probe_cf_trace(sock_addr, sni, config.timeout_ms).await {
        Ok(res) => res,
        Err(err) => {
            // Fallback to ipv4.090227.xyz if trace SNI failed
            if let Some(alt) = probe_json_exit(sock_addr, &config.ipv4_probe_host, config.timeout_ms).await {
                alt
            } else if config.mode == "hybrid" {
                return check_via_worker_api(client, candidate, source_domain, config).await;
            } else {
                return failed_result(candidate, source_domain, parsed.host, parsed.port, &config.mode, err);
            }
        }
    };

    // Step 2: Best-effort enrichment (ASN/City/IPv6) without slowing down Iran scans
    let mut supports_v4 = !parsed.is_ipv6;
    let mut supports_v6 = parsed.is_ipv6;
    if let Some((rich, _)) = probe_json_exit(sock_addr, &config.ipv4_probe_host, 2200).await {
        supports_v4 = true;
        if rich.colo.is_some() { exit_info.colo = rich.colo; }
        if rich.country.is_some() { exit_info.country = rich.country; }
        if rich.city.is_some() { exit_info.city = rich.city; }
        if rich.asn.is_some() { exit_info.asn = rich.asn; }
        if rich.as_organization.is_some() { exit_info.as_organization = rich.as_organization; }
        if rich.ip.is_some() { exit_info.ip = rich.ip; }
        if rich.loc.is_some() { exit_info.loc = rich.loc; }
    }

    // Step 3: Multi-sample Real Ping, Jitter, Packet Loss
    let (avg_ping, min_ping, max_ping, jitter_ms, loss_pct) =
        measure_ping_jitter_loss(sock_addr, sni, config.ping_samples, config.timeout_ms, first_rtt).await;

    // Step 4: Real Download & Upload Speed through this ProxyIP
    let (dl_mbps, ul_mbps) = if config.enable_speed_test && loss_pct < 75.0 {
        let dl = measure_download_mbps(sock_addr, sni, config.download_bytes.max(65_536), config.timeout_ms).await;
        let ul = measure_upload_mbps(sock_addr, sni, config.upload_bytes.max(32_768), config.timeout_ms).await;
        (dl, ul)
    } else {
        (0.0, 0.0)
    };

    let dual_stack = supports_v4 && supports_v6;
    let inferred_stack = if dual_stack {
        "dual_stack"
    } else if supports_v4 {
        "ipv4_only"
    } else {
        "ipv6_only"
    }
    .to_string();

    CheckResult {
        candidate: candidate.to_string(),
        source_domain,
        success: true,
        proxy_ip: parsed.host,
        port_remote: parsed.port,
        inferred_stack,
        supports_ipv4: supports_v4,
        supports_ipv6: supports_v6,
        dual_stack,
        response_time_ms: avg_ping,
        min_ping_ms: min_ping,
        max_ping_ms: max_ping,
        jitter_ms,
        packet_loss_pct: loss_pct,
        download_mbps: dl_mbps,
        upload_mbps: ul_mbps,
        colo: exit_info.colo,
        country: exit_info.country,
        city: exit_info.city,
        asn: exit_info.asn,
        as_org: exit_info.as_organization,
        exit_ip: exit_info.ip,
        loc: exit_info.loc,
        engine_mode: config.mode.clone(),
        message: None,
    }
}
