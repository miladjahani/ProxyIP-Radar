package ir.mili.proxyipradar.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class ProxyDomainItem(
    val domain: String,
    val region: String,
    val category: String,
    val provider: String,
    val tier: String = "verified",
    val port: Int = 443,
)

@Serializable
data class ScanConfig(
    val concurrency: Int = 32,
    @SerialName("timeout_ms") val timeoutMs: Long = 4500,
    val mode: String = "native_tls", // native_tls | worker_api | hybrid
    @SerialName("doh_url") val dohUrl: String = "https://cloudflare-dns.com/dns-query",
    @SerialName("worker_api_base") val workerApiBase: String = "https://check.proxyip.cmliussss.net",
    @SerialName("ipv4_probe_host") val ipv4ProbeHost: String = "ipv4.090227.xyz",
    @SerialName("ipv6_probe_host") val ipv6ProbeHost: String = "ipv6.090227.xyz",
)

@Serializable
data class CheckResult(
    val candidate: String,
    @SerialName("source_domain") val sourceDomain: String? = null,
    val success: Boolean = false,
    @SerialName("proxyIP") val proxyIp: String = "",
    @SerialName("portRemote") val portRemote: Int = 443,
    @SerialName("inferred_stack") val inferredStack: String = "none",
    @SerialName("supports_ipv4") val supportsIpv4: Boolean = false,
    @SerialName("supports_ipv6") val supportsIpv6: Boolean = false,
    @SerialName("dual_stack") val dualStack: Boolean = false,
    @SerialName("responseTime") val responseTimeMs: Long = 0,
    val colo: String? = null,
    val country: String? = null,
    val city: String? = null,
    val asn: String? = null,
    @SerialName("as_org") val asOrg: String? = null,
    @SerialName("exit_ip") val exitIp: String? = null,
    val loc: String? = null,
    @SerialName("engine_mode") val engineMode: String = "native_tls",
    val message: String? = null,
)

@Serializable
data class BatchProgress(
    val completed: Int = 0,
    val total: Int = 0,
    val working: Int = 0,
    val failed: Int = 0,
    val latest: CheckResult? = null,
)
