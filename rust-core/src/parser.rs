use crate::models::ParsedTarget;
use once_cell::sync::Lazy;
use regex::Regex;
use std::net::{IpAddr, Ipv6Addr};

static TP_PORT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\.tp(\d{1,5})\.").expect("valid tp regex"));

/// Extracts a target from either raw input (IP, IP:port, [IPv6]:port, domain:port)
/// or a full CheckProxyIP URL like:
/// https://check.proxyip.cmliussss.net/?proxyip=147.45.117.151
/// https://check.proxyip.cmliussss.net/147.45.117.151:443
pub fn normalize_raw_input(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        if let Some(idx) = trimmed.find("proxyip=") {
            let after = &trimmed[idx + 8..];
            let end = after.find('&').unwrap_or(after.len());
            let decoded = urlencoding::decode(&after[..end])
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| after[..end].to_string());
            return decoded.trim().to_string();
        }
        if let Some(scheme_end) = trimmed.find("://") {
            let rest = &trimmed[scheme_end + 3..];
            if let Some(slash) = rest.find('/') {
                let path = rest[slash + 1..].trim_matches('/');
                if !path.is_empty() && !path.starts_with('?') {
                    let clean = path.split('?').next().unwrap_or(path);
                    return clean.trim().to_string();
                }
            }
        }
    }

    trimmed.to_string()
}

/// Parses IPv4, IPv4:port, IPv6, [IPv6]:port, domain, domain:port
/// and applies cmliu's `.tp<PORT>.` port override rule.
pub fn parse_target(raw_input: &str) -> Option<ParsedTarget> {
    let cleaned = normalize_raw_input(raw_input);
    if cleaned.is_empty() {
        return None;
    }

    let mut host: String;
    let mut port: u16 = 443;

    if cleaned.starts_with('[') {
        // Bracketed IPv6: [2606:4700::1]:8443 or [2606:4700::1]
        if let Some(close_idx) = cleaned.find(']') {
            host = cleaned[1..close_idx].to_string();
            let rest = &cleaned[close_idx + 1..];
            if let Some(p_str) = rest.strip_prefix(':') {
                if let Ok(p) = p_str.parse::<u16>() {
                    port = p;
                }
            }
        } else {
            return None;
        }
    } else if cleaned.parse::<Ipv6Addr>().is_ok() {
        // Bare IPv6
        host = cleaned.clone();
    } else if let Some((h, p_str)) = cleaned.rsplit_once(':') {
        if let Ok(p) = p_str.parse::<u16>() {
            host = h.to_string();
            port = p;
        } else {
            host = cleaned.clone();
        }
    } else {
        host = cleaned.clone();
    }

    host = host.trim().trim_end_matches('.').to_string();
    if host.is_empty() {
        return None;
    }

    // Apply cmliu `.tp<PORT>.` override rule (e.g. ProxyIP.DE.tp2024.CMLiussss.net)
    let mut tp_override = None;
    if let Some(caps) = TP_PORT_RE.captures(&host) {
        if let Some(m) = caps.get(1) {
            if let Ok(tp) = m.as_str().parse::<u16>() {
                if tp > 0 {
                    port = tp;
                    tp_override = Some(tp);
                }
            }
        }
    }

    let parsed_ip = host.parse::<IpAddr>().ok();
    let is_ip = parsed_ip.is_some();
    let is_ipv6 = matches!(parsed_ip, Some(IpAddr::V6(_)));

    Some(ParsedTarget {
        raw: cleaned,
        host,
        port,
        is_ip,
        is_ipv6,
        tp_port_override: tp_override,
    })
}

pub fn format_candidate(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_url_extraction() {
        let p = parse_target("https://check.proxyip.cmliussss.net/?proxyip=147.45.117.151").unwrap();
        assert_eq!(p.host, "147.45.117.151");
        assert_eq!(p.port, 443);
        assert!(p.is_ip);
    }

    #[test]
    fn test_tp_port_override() {
        let p = parse_target("ProxyIP.DE.tp2024.CMLiussss.net").unwrap();
        assert_eq!(p.port, 2024);
        assert_eq!(p.tp_port_override, Some(2024));
    }

    #[test]
    fn test_ipv6() {
        let p = parse_target("[2606:4700::1]:8443").unwrap();
        assert_eq!(p.host, "2606:4700::1");
        assert_eq!(p.port, 8443);
        assert!(p.is_ipv6);
    }
}
