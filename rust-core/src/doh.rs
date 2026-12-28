use crate::parser::{format_candidate, parse_target};
use futures::join;
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashSet;
use std::time::Duration;
use tokio::net::lookup_host;
use tokio::time::timeout;

#[derive(Debug, Deserialize)]
struct DohAnswer {
    data: String,
    #[serde(rename = "type")]
    record_type: u16,
}

#[derive(Debug, Deserialize)]
struct DohResponse {
    #[serde(rename = "Answer")]
    answer: Option<Vec<DohAnswer>>,
}

/// Iran-friendly DoH fallback chain (no VPN required):
/// 1. User configured DoH (default: Alibaba DNS JSON `https://dns.alidns.com/resolve`)
/// 2. DNSPod JSON (`https://doh.pub/dns-query`)
/// 3. Google DNS JSON (`https://dns.google/resolve`)
/// 4. Cloudflare direct IP DoH (`https://1.1.1.1/dns-query`)
/// 5. Cloudflare hostname DoH (`https://cloudflare-dns.com/dns-query`)
fn build_doh_chain(primary: &str) -> Vec<String> {
    let mut chain = Vec::new();
    let defaults = [
        primary.trim(),
        "https://dns.alidns.com/resolve",
        "https://doh.pub/dns-query",
        "https://dns.google/resolve",
        "https://1.1.1.1/dns-query",
        "https://cloudflare-dns.com/dns-query",
    ];
    for d in defaults {
        if !d.is_empty() && !chain.iter().any(|x| x == d) {
            chain.push(d.to_string());
        }
    }
    chain
}

async fn query_single_doh(client: &Client, doh_url: &str, domain: &str, rtype: &str) -> Option<Vec<String>> {
    let url = format!(
        "{}?name={}&type={}",
        doh_url.trim_end_matches('/'),
        urlencoding::encode(domain),
        rtype
    );

    let resp = client
        .get(&url)
        .timeout(Duration::from_millis(2800))
        .header("Accept", "application/dns-json")
        .send()
        .await
        .ok()?;

    if !resp.status().is_success() {
        return None;
    }

    let parsed: DohResponse = resp.json().await.ok()?;
    let items: Vec<String> = parsed
        .answer
        .unwrap_or_default()
        .into_iter()
        .filter_map(|a| {
            if matches!(a.record_type, 1 | 28 | 16) {
                Some(a.data)
            } else {
                None
            }
        })
        .collect();
    Some(items)
}

async fn query_doh_with_failover(client: &Client, chain: &[String], domain: &str, rtype: &str) -> Vec<String> {
    for endpoint in chain {
        if let Some(res) = query_single_doh(client, endpoint, domain, rtype).await {
            if !res.is_empty() {
                return res;
            }
        }
    }
    Vec::new()
}

/// Resolves target to IP:Port candidates using Iran-ready multi-DoH failover
/// (TXT + A + AAAA) plus native OS UDP/TCP DNS fallback when DoH is blocked.
pub async fn resolve_target_to_candidates(
    client: &Client,
    doh_url: &str,
    raw_input: &str,
) -> Vec<(String, Option<String>)> {
    let parsed = match parse_target(raw_input) {
        Some(p) => p,
        None => return Vec::new(),
    };

    if parsed.is_ip {
        return vec![(format_candidate(&parsed.host, parsed.port), None)];
    }

    let chain = build_doh_chain(doh_url);
    let (txt_recs, a_recs, aaaa_recs) = join!(
        query_doh_with_failover(client, &chain, &parsed.host, "TXT"),
        query_doh_with_failover(client, &chain, &parsed.host, "A"),
        query_doh_with_failover(client, &chain, &parsed.host, "AAAA"),
    );

    let mut seen = HashSet::new();
    let mut results = Vec::new();
    let source = Some(parsed.host.clone());

    // 1. TXT records
    for txt in txt_recs {
        let unquoted = txt.trim().trim_matches('"');
        for part in unquoted.split(|c| c == ',' || c == ';' || c == '\n') {
            let token = part.trim();
            if token.is_empty() {
                continue;
            }
            if let Some(sub) = parse_target(token) {
                let effective_port = if token.contains(':') || sub.tp_port_override.is_some() {
                    sub.port
                } else {
                    parsed.port
                };
                if sub.is_ip {
                    let cand = format_candidate(&sub.host, effective_port);
                    if seen.insert(cand.clone()) {
                        results.push((cand, source.clone()));
                    }
                }
            }
        }
    }

    // 2. A & AAAA records
    for ip in a_recs.into_iter().chain(aaaa_recs.into_iter()) {
        let clean_ip = ip.trim();
        if clean_ip.parse::<std::net::IpAddr>().is_ok() {
            let cand = format_candidate(clean_ip, parsed.port);
            if seen.insert(cand.clone()) {
                results.push((cand, source.clone()));
            }
        }
    }

    // 3. Fallback to Android system DNS resolver (works offline/local ISP DNS without VPN)
    if results.is_empty() {
        let lookup_str = format!("{}:{}", parsed.host, parsed.port);
        if let Ok(Ok(addrs)) = timeout(Duration::from_millis(2500), lookup_host(lookup_str)).await {
            for addr in addrs {
                let ip_str = addr.ip().to_string();
                let cand = format_candidate(&ip_str, parsed.port);
                if seen.insert(cand.clone()) {
                    results.push((cand, source.clone()));
                }
            }
        }
    }

    results
}
