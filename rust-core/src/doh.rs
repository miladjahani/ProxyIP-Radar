use crate::parser::{format_candidate, parse_target};
use futures::join;
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashSet;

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

async fn query_doh_type(client: &Client, doh_url: &str, domain: &str, rtype: &str) -> Vec<String> {
    let url = format!(
        "{}?name={}&type={}",
        doh_url.trim_end_matches('/'),
        urlencoding::encode(domain),
        rtype
    );

    let resp = match client
        .get(&url)
        .header("Accept", "application/dns-json")
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        _ => return Vec::new(),
    };

    let parsed: DohResponse = match resp.json().await {
        Ok(j) => j,
        Err(_) => return Vec::new(),
    };

    parsed
        .answer
        .unwrap_or_default()
        .into_iter()
        .filter_map(|a| {
            // 1 = A, 28 = AAAA, 16 = TXT
            if matches!(a.record_type, 1 | 28 | 16) {
                Some(a.data)
            } else {
                None
            }
        })
        .collect()
}

/// Mirrors cmliu/CF-Workers-CheckProxyIP `/resolve` logic:
/// Concurrently queries TXT, A, and AAAA records over Cloudflare DoH.
/// TXT records are split by commas; A/AAAA inherit the parsed port.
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

    let (txt_recs, a_recs, aaaa_recs) = join!(
        query_doh_type(client, doh_url, &parsed.host, "TXT"),
        query_doh_type(client, doh_url, &parsed.host, "A"),
        query_doh_type(client, doh_url, &parsed.host, "AAAA"),
    );

    let mut seen = HashSet::new();
    let mut results = Vec::new();
    let source = Some(parsed.host.clone());

    // 1. TXT records (comma-separated candidates, may include custom ports)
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

    results
}
