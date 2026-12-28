use crate::models::{CheckResult, ExitInfo, ProbeResults, ScanConfig, SingleProbeResult};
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
    let config = ClientConfig::builder_with_provider(
        Arc::new(rustls::crypto::ring::default_provider())
    )
    .with_safe_default_protocol_versions()
    .expect("valid TLS protocol versions")
    .with_root_certificates(root_store)
    .with_no_client_auth();
    Arc::new(config)
});

/// Native Rust TCP + TLS + HTTP/1.1 probe directly against `ip:port`
/// spoofing SNI & Host to `probe_host` (e.g. `ipv4.090227.xyz` / `ipv6.090227.xyz`),
/// matching the exact Cloudflare ProxyIP validation semantics of `CF-Workers-CheckProxyIP`.
async fn native_tls_probe_single(
    ip: &str,
    port: u16,
    probe_host: &str,
    timeout_ms: u64,
) -> (SingleProbeResult, u64) {
    let start = Instant::now();
    let dur = Duration::from_millis(timeout_ms);

    let sock_addr: SocketAddr = match format!(
        "{}:{}",
        if ip.contains(':') && !ip.starts_with('[') {
            format!("[{}]", ip)
        } else {
            ip.to_string()
        },
        port
    )
    .parse()
    {
        Ok(a) => a,
        Err(e) => {
            return (
                SingleProbeResult {
                    ok: false,
                    exit: None,
                    error: Some(format!("Invalid socket address: {}", e)),
                },
                start.elapsed().as_millis() as u64,
            )
        }
    };

    let tcp = match timeout(dur, TcpStream::connect(sock_addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            return (
                SingleProbeResult {
                    ok: false,
                    exit: None,
                    error: Some(format!("TCP connect error: {}", e)),
                },
                start.elapsed().as_millis() as u64,
            )
        }
        Err(_) => {
            return (
                SingleProbeResult {
                    ok: false,
                    exit: None,
                    error: Some("TCP connect timeout".to_string()),
                },
                start.elapsed().as_millis() as u64,
            )
        }
    };

    let server_name = match ServerName::try_from(probe_host.to_string()) {
        Ok(sn) => sn,
        Err(e) => {
            return (
                SingleProbeResult {
                    ok: false,
                    exit: None,
                    error: Some(format!("Invalid SNI: {}", e)),
                },
                start.elapsed().as_millis() as u64,
            )
        }
    };

    let connector = TlsConnector::from(TLS_CONFIG.clone());
    let mut tls = match timeout(dur, connector.connect(server_name, tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return (
                SingleProbeResult {
                    ok: false,
                    exit: None,
                    error: Some(format!("TLS handshake error: {}", e)),
                },
                start.elapsed().as_millis() as u64,
            )
        }
        Err(_) => {
            return (
                SingleProbeResult {
                    ok: false,
                    exit: None,
                    error: Some("TLS handshake timeout".to_string()),
                },
                start.elapsed().as_millis() as u64,
            )
        }
    };

    let req = format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: ProxyIP-Radar-Rust/1.0\r\nAccept: application/json, text/plain, */*\r\nConnection: close\r\n\r\n",
        probe_host
    );

    if let Err(e) = timeout(dur, tls.write_all(req.as_bytes())).await {
        return (
            SingleProbeResult {
                ok: false,
                exit: None,
                error: Some(format!("HTTP write error: {}", e)),
            },
            start.elapsed().as_millis() as u64,
        );
    }

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let read_res = timeout(dur, async {
        while buf.len() < 65536 {
            match tls.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
    })
    .await;

    let elapsed = start.elapsed().as_millis() as u64;
    if read_res.is_err() && buf.is_empty() {
        return (
            SingleProbeResult {
                ok: false,
                exit: None,
                error: Some("HTTP read timeout".to_string()),
            },
            elapsed,
        );
    }

    let raw_text = String::from_utf8_lossy(&buf);
    let body = raw_text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.trim())
        .unwrap_or("");

    // Parse JSON response from ipv4.090227.xyz / ipv6.090227.xyz
    if let Some(json_start) = body.find('{') {
        if let Some(json_end) = body.rfind('}') {
            let slice = &body[json_start..=json_end];
            if let Ok(val) = serde_json::from_str::<Value>(slice) {
                let exit_ip = val
                    .get("ip")
                    .or_else(|| val.get("query"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let colo = val
                    .get("colo")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let asn = val
                    .get("asn")
                    .map(|v| {
                        v.as_str()
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| v.to_string())
                    });
                let as_org = val
                    .get("asOrganization")
                    .or_else(|| val.get("org"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let country = val
                    .get("country")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let city = val
                    .get("city")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let loc = val
                    .get("loc")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let ip_type = val
                    .get("ipType")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or_else(|| {
                        exit_ip.as_ref().map(|i| {
                            if i.contains(':') {
                                "ipv6".to_string()
                            } else {
                                "ipv4".to_string()
                            }
                        })
                    });

                if exit_ip.is_some() || colo.is_some() {
                    return (
                        SingleProbeResult {
                            ok: true,
                            exit: Some(ExitInfo {
                                ip: exit_ip,
                                ip_type,
                                colo,
                                asn,
                                as_organization: as_org,
                                country,
                                city,
                                loc,
                            }),
                            error: None,
                        },
                        elapsed,
                    );
                }
            }
        }
    }

    // Fallback: check Cloudflare trace format (`ip=...` & `colo=...`)
    if body.contains("colo=") && body.contains("ip=") {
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
        return (
            SingleProbeResult {
                ok: true,
                exit: Some(ExitInfo {
                    ip: ip_val.clone(),
                    ip_type: ip_val.map(|i| {
                        if i.contains(':') { "ipv6".into() } else { "ipv4".into() }
                    }),
                    colo: colo_val,
                    asn: None,
                    as_organization: Some("Cloudflare Edge".to_string()),
                    country: loc_val,
                    city: None,
                    loc: None,
                }),
                error: None,
            },
            elapsed,
        );
    }

    (
        SingleProbeResult {
            ok: false,
            exit: None,
            error: Some("Not a valid Cloudflare ProxyIP response".to_string()),
        },
        elapsed,
    )
}

/// Checks a candidate via CMLiu's `/check` Cloudflare Worker API endpoint
/// (e.g. `https://check.proxyip.cmliussss.net/check?proxyip=...`).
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
        .timeout(Duration::from_millis(config.timeout_ms + 2500))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return CheckResult {
                candidate: candidate.to_string(),
                source_domain,
                success: false,
                proxy_ip: ip,
                port_remote: port,
                inferred_stack: "none".to_string(),
                supports_ipv4: false,
                supports_ipv6: false,
                dual_stack: false,
                response_time_ms: start.elapsed().as_millis() as u64,
                colo: None,
                country: None,
                city: None,
                asn: None,
                as_org: None,
                exit_ip: None,
                loc: None,
                engine_mode: "worker_api".to_string(),
                message: Some(format!("Worker API request failed: {}", e)),
                probe_results: None,
            };
        }
    };

    let val: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => {
            return CheckResult {
                candidate: candidate.to_string(),
                source_domain,
                success: false,
                proxy_ip: ip,
                port_remote: port,
                inferred_stack: "none".to_string(),
                supports_ipv4: false,
                supports_ipv6: false,
                dual_stack: false,
                response_time_ms: start.elapsed().as_millis() as u64,
                colo: None,
                country: None,
                city: None,
                asn: None,
                as_org: None,
                exit_ip: None,
                loc: None,
                engine_mode: "worker_api".to_string(),
                message: Some(format!("Invalid Worker JSON: {}", e)),
                probe_results: None,
            };
        }
    };

    let success = val.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
    let resp_ms = val
        .get("responseTime")
        .and_then(|v| v.as_u64())
        .unwrap_or_else(|| start.elapsed().as_millis() as u64);
    let supports_ipv4 = val.get("supports_ipv4").and_then(|v| v.as_bool()).unwrap_or(false);
    let supports_ipv6 = val.get("supports_ipv6").and_then(|v| v.as_bool()).unwrap_or(false);
    let dual_stack = val.get("dual_stack").and_then(|v| v.as_bool()).unwrap_or(supports_ipv4 && supports_ipv6);
    let inferred_stack = val
        .get("inferred_stack")
        .and_then(|v| v.as_str())
        .unwrap_or(if dual_stack {
            "dual_stack"
        } else if supports_ipv4 {
            "ipv4_only"
        } else if supports_ipv6 {
            "ipv6_only"
        } else {
            "none"
        })
        .to_string();

    let exit_v4 = val.pointer("/probe_results/ipv4/exit");
    let exit_v6 = val.pointer("/probe_results/ipv6/exit");
    let primary_exit = exit_v4.or(exit_v6);

    let exit_ip = primary_exit.and_then(|e| e.get("ip")).and_then(|v| v.as_str()).map(String::from);
    let colo = val
        .get("colo")
        .and_then(|v| v.as_str())
        .map(String::from)
        .or_else(|| primary_exit.and_then(|e| e.get("colo")).and_then(|v| v.as_str()).map(String::from));
    let country = primary_exit.and_then(|e| e.get("country")).and_then(|v| v.as_str()).map(String::from);
    let city = primary_exit.and_then(|e| e.get("city")).and_then(|v| v.as_str()).map(String::from);
    let asn = primary_exit.and_then(|e| e.get("asn")).map(|v| v.as_str().map(String::from).unwrap_or_else(|| v.to_string()));
    let as_org = primary_exit.and_then(|e| e.get("asOrganization")).and_then(|v| v.as_str()).map(String::from);
    let loc = primary_exit.and_then(|e| e.get("loc")).and_then(|v| v.as_str()).map(String::from);
    let message = val.get("message").and_then(|v| v.as_str()).map(String::from);

    CheckResult {
        candidate: candidate.to_string(),
        source_domain,
        success,
        proxy_ip: ip,
        port_remote: port,
        inferred_stack,
        supports_ipv4,
        supports_ipv6,
        dual_stack,
        response_time_ms: resp_ms,
        colo,
        country,
        city,
        asn,
        as_org,
        exit_ip,
        loc,
        engine_mode: "worker_api".to_string(),
        message,
        probe_results: None,
    }
}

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
        None => {
            return CheckResult {
                candidate: candidate.to_string(),
                source_domain,
                success: false,
                proxy_ip: candidate.to_string(),
                port_remote: 443,
                inferred_stack: "none".to_string(),
                supports_ipv4: false,
                supports_ipv6: false,
                dual_stack: false,
                response_time_ms: 0,
                colo: None,
                country: None,
                city: None,
                asn: None,
                as_org: None,
                exit_ip: None,
                loc: None,
                engine_mode: "native_tls".to_string(),
                message: Some("Invalid target format".to_string()),
                probe_results: None,
            };
        }
    };

    let ((res_v4, ms_v4), (res_v6, ms_v6)) = futures::join!(
        native_tls_probe_single(&parsed.host, parsed.port, &config.ipv4_probe_host, config.timeout_ms),
        native_tls_probe_single(&parsed.host, parsed.port, &config.ipv6_probe_host, config.timeout_ms),
    );

    let supports_ipv4 = res_v4.ok;
    let supports_ipv6 = res_v6.ok;
    let dual_stack = supports_ipv4 && supports_ipv6;
    let success = supports_ipv4 || supports_ipv6;

    if !success && config.mode == "hybrid" {
        return check_via_worker_api(client, candidate, source_domain, config).await;
    }

    let inferred_stack = if dual_stack {
        "dual_stack"
    } else if supports_ipv4 {
        "ipv4_only"
    } else if supports_ipv6 {
        "ipv6_only"
    } else {
        "none"
    }
    .to_string();

    let primary = if supports_ipv4 {
        res_v4.exit.as_ref()
    } else {
        res_v6.exit.as_ref()
    };

    let best_ms = match (supports_ipv4, supports_ipv6) {
        (true, true) => ms_v4.min(ms_v6),
        (true, false) => ms_v4,
        (false, true) => ms_v6,
        (false, false) => ms_v4.min(ms_v6),
    };

    let message = if success {
        None
    } else {
        res_v4.error.clone().or_else(|| res_v6.error.clone())
    };

    CheckResult {
        candidate: candidate.to_string(),
        source_domain,
        success,
        proxy_ip: parsed.host,
        port_remote: parsed.port,
        inferred_stack,
        supports_ipv4,
        supports_ipv6,
        dual_stack,
        response_time_ms: best_ms,
        colo: primary.and_then(|e| e.colo.clone()),
        country: primary.and_then(|e| e.country.clone()),
        city: primary.and_then(|e| e.city.clone()),
        asn: primary.and_then(|e| e.asn.clone()),
        as_org: primary.and_then(|e| e.as_organization.clone()),
        exit_ip: primary.and_then(|e| e.ip.clone()),
        loc: primary.and_then(|e| e.loc.clone()),
        engine_mode: "native_tls".to_string(),
        message,
        probe_results: Some(ProbeResults {
            ipv4: Some(res_v4),
            ipv6: Some(res_v6),
        }),
    }
}
