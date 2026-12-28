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
    val concurrency: Int = 28,
    @SerialName("timeout_ms") val timeoutMs: Long = 4000,
    val mode: String = "iran_direct", // iran_direct | worker_api | hybrid
    @SerialName("ping_samples") val pingSamples: Int = 4,
    @SerialName("enable_speed_test") val enableSpeedTest: Boolean = true,
    @SerialName("download_bytes") val downloadBytes: Int = 512_000,
    @SerialName("upload_bytes") val uploadBytes: Int = 262_144,
    @SerialName("doh_url") val dohUrl: String = "https://dns.alidns.com/resolve",
    @SerialName("worker_api_base") val workerApiBase: String = "https://check.proxyip.cmliussss.net",
    @SerialName("trace_sni_host") val traceSniHost: String = "speed.cloudflare.com",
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
    @SerialName("min_ping_ms") val minPingMs: Long = 0,
    @SerialName("max_ping_ms") val maxPingMs: Long = 0,
    @SerialName("jitter_ms") val jitterMs: Double = 0.0,
    @SerialName("packet_loss_pct") val packetLossPct: Double = 100.0,
    @SerialName("download_mbps") val downloadMbps: Double = 0.0,
    @SerialName("upload_mbps") val uploadMbps: Double = 0.0,
    val colo: String? = null,
    val country: String? = null,
    val city: String? = null,
    val asn: String? = null,
    @SerialName("as_org") val asOrg: String? = null,
    @SerialName("exit_ip") val exitIp: String? = null,
    val loc: String? = null,
    @SerialName("engine_mode") val engineMode: String = "iran_direct",
    val message: String? = null,
)

@Serializable
data class BatchProgress(
    val completed: Int = 0,
    val total: Int = 0,
    val working: Int = 0,
    val failed: Int = 0,
    val phase: String = "scanning",
    val latest: CheckResult? = null,
)
