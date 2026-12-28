use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedTarget {
    pub raw: String,
    pub host: String,
    pub port: u16,
    pub is_ip: bool,
    pub is_ipv6: bool,
    pub tp_port_override: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitInfo {
    pub ip: Option<String>,
    #[serde(rename = "ipType")]
    pub ip_type: Option<String>,
    pub colo: Option<String>,
    pub asn: Option<String>,
    #[serde(rename = "asOrganization")]
    pub as_organization: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub loc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub candidate: String,
    pub source_domain: Option<String>,
    pub success: bool,
    #[serde(rename = "proxyIP")]
    pub proxy_ip: String,
    #[serde(rename = "portRemote")]
    pub port_remote: u16,
    pub inferred_stack: String,
    pub supports_ipv4: bool,
    pub supports_ipv6: bool,
    pub dual_stack: bool,
    /// Real average ping (ms)
    #[serde(rename = "responseTime")]
    pub response_time_ms: u64,
    pub min_ping_ms: u64,
    pub max_ping_ms: u64,
    pub jitter_ms: f64,
    pub packet_loss_pct: f64,
    pub download_mbps: f64,
    pub upload_mbps: f64,
    pub colo: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub asn: Option<String>,
    pub as_org: Option<String>,
    pub exit_ip: Option<String>,
    pub loc: Option<String>,
    pub engine_mode: String,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchProgress {
    pub completed: usize,
    pub total: usize,
    pub working: usize,
    pub failed: usize,
    pub phase: String,
    pub latest: Option<CheckResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub concurrency: usize,
    pub timeout_ms: u64,
    /// "iran_direct" (default, works without VPN in Iran) | "native_tls" | "worker_api" | "hybrid"
    pub mode: String,
    pub ping_samples: usize,
    pub enable_speed_test: bool,
    pub download_bytes: usize,
    pub upload_bytes: usize,
    pub doh_url: String,
    pub worker_api_base: String,
    pub trace_sni_host: String,
    pub ipv4_probe_host: String,
    pub ipv6_probe_host: String,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            concurrency: 28,
            timeout_ms: 4000,
            mode: "iran_direct".to_string(),
            ping_samples: 4,
            enable_speed_test: true,
            download_bytes: 512_000, // 500 KB fast real throughput test
            upload_bytes: 262_144,   // 256 KB upload test
            doh_url: "https://dns.alidns.com/resolve".to_string(),
            worker_api_base: "https://check.proxyip.cmliussss.net".to_string(),
            trace_sni_host: "speed.cloudflare.com".to_string(),
            ipv4_probe_host: "ipv4.090227.xyz".to_string(),
            ipv6_probe_host: "ipv6.090227.xyz".to_string(),
        }
    }
}
