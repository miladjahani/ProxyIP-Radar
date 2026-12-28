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
pub struct SingleProbeResult {
    pub ok: bool,
    pub exit: Option<ExitInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResults {
    pub ipv4: Option<SingleProbeResult>,
    pub ipv6: Option<SingleProbeResult>,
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
    #[serde(rename = "responseTime")]
    pub response_time_ms: u64,
    pub colo: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub asn: Option<String>,
    pub as_org: Option<String>,
    pub exit_ip: Option<String>,
    pub loc: Option<String>,
    pub engine_mode: String,
    pub message: Option<String>,
    pub probe_results: Option<ProbeResults>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchProgress {
    pub completed: usize,
    pub total: usize,
    pub working: usize,
    pub failed: usize,
    pub latest: Option<CheckResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub concurrency: usize,
    pub timeout_ms: u64,
    /// "native_tls" | "worker_api" | "hybrid"
    pub mode: String,
    pub doh_url: String,
    pub worker_api_base: String,
    pub ipv4_probe_host: String,
    pub ipv6_probe_host: String,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            concurrency: 32,
            timeout_ms: 4500,
            mode: "native_tls".to_string(),
            doh_url: "https://cloudflare-dns.com/dns-query".to_string(),
            worker_api_base: "https://check.proxyip.cmliussss.net".to_string(),
            ipv4_probe_host: "ipv4.090227.xyz".to_string(),
            ipv6_probe_host: "ipv6.090227.xyz".to_string(),
        }
    }
}
