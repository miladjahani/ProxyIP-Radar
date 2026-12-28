package ir.mili.proxyipradar.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import ir.mili.proxyipradar.core.RustCoreBridge
import ir.mili.proxyipradar.core.ScanProgressCallback
import ir.mili.proxyipradar.model.BatchProgress
import ir.mili.proxyipradar.model.CheckResult
import ir.mili.proxyipradar.model.ProxyDomainItem
import ir.mili.proxyipradar.model.ScanConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

enum class ExportMode(val label: String) {
    IP_PORT_NEWLINE("با پورت — زیر هم (IP:Port)"),
    IP_ONLY_NEWLINE("بدون پورت — زیر هم (IP)"),
    IP_PORT_COMMA("با پورت — با کاما (IP:Port,)"),
    IP_ONLY_COMMA("بدون پورت — با کاما (IP,)"),
    VLESS_PROXYIP_NEWLINE("پارامتر &proxyip= زیر هم"),
    MILI_P_COMMA("پارامتر &p= با کاما"),
    CSV_FULL("جدول کامل CSV (پینگ، جیتر، سرعت، Colo)"),
    JSON_FULL("خروجی کامل JSON"),
}

data class RadarUiState(
    val domains: List<ProxyDomainItem> = emptyList(),
    val results: List<CheckResult> = emptyList(),
    val config: ScanConfig = ScanConfig(),
    val isScanning: Boolean = false,
    val completed: Int = 0,
    val total: Int = 0,
    val workingCount: Int = 0,
    val failedCount: Int = 0,
    val statusText: String = "آماده اسکن مستقیم روی شبکه ایران (بدون VPN)",
    val selectedCategory: String = "همه",
    val onlyWorkingFilter: Boolean = true,
)

class RadarViewModel(application: Application) : AndroidViewModel(application) {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; prettyPrint = true }

    private val _uiState = MutableStateFlow(RadarUiState())
    val uiState: StateFlow<RadarUiState> = _uiState.asStateFlow()

    init {
        loadDefaultDomains()
    }

    private fun loadDefaultDomains() {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                val raw = getApplication<Application>().assets
                    .open("default_proxyip_domains.json")
                    .bufferedReader()
                    .use { it.readText() }
                val list = json.decodeFromString<List<ProxyDomainItem>>(raw)
                _uiState.update {
                    it.copy(
                        domains = list,
                        statusText = "${list.size} دامنه پیشفرض آماده اسکن (حالت ایران بدون VPN)"
                    )
                }
            }
        }
    }

    fun updateConfig(transform: (ScanConfig) -> ScanConfig) {
        _uiState.update { it.copy(config = transform(it.config)) }
    }

    fun setCategoryFilter(category: String) {
        _uiState.update { it.copy(selectedCategory = category) }
    }

    fun toggleOnlyWorking(onlyWorking: Boolean) {
        _uiState.update { it.copy(onlyWorkingFilter = onlyWorking) }
    }

    fun cancelScan() {
        RustCoreBridge.nativeCancelScan()
        _uiState.update { it.copy(isScanning = false, statusText = "اسکن متوقف شد") }
    }

    fun scanSingleOrBatch(rawInput: String) {
        val lines = rawInput
            .replace("،", "\n")
            .replace(",", "\n")
            .lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() }

        if (lines.isEmpty()) return
        runBatch(lines)
    }

    fun scanDefaultPool(onlyVerified: Boolean = false) {
        val current = _uiState.value
        val filtered = current.domains.filter { item ->
            val catOk = current.selectedCategory == "همه" || item.category == current.selectedCategory
            val tierOk = !onlyVerified || item.tier == "verified"
            catOk && tierOk
        }.map { if (it.port != 443 && !it.domain.contains(".tp")) "${it.domain}:${it.port}" else it.domain }

        if (filtered.isEmpty()) return
        runBatch(filtered)
    }

    private fun runBatch(targets: List<String>) {
        if (_uiState.value.isScanning) return

        _uiState.update {
            it.copy(
                isScanning = true,
                results = emptyList(),
                completed = 0,
                total = targets.size,
                workingCount = 0,
                failedCount = 0,
                statusText = "در حال Resolve کردن ${targets.size} هدف (DoH ایران + DNS سیستم)..."
            )
        }

        viewModelScope.launch(Dispatchers.IO) {
            val targetsJson = json.encodeToString(targets)
            val configJson = json.encodeToString(_uiState.value.config)
            val liveList = mutableListOf<CheckResult>()

            val finalJson = RustCoreBridge.nativeBatchScan(
                targetsJson,
                configJson,
                object : ScanProgressCallback {
                    override fun onProgress(progressJson: String) {
                        runCatching {
                            val prog = json.decodeFromString<BatchProgress>(progressJson)
                            prog.latest?.let { liveList.add(it) }
                            val sorted = liveList.sortedWith(
                                compareByDescending<CheckResult> { it.success }
                                    .thenBy { it.packetLossPct }
                                    .thenBy { it.responseTimeMs }
                                    .thenByDescending { it.downloadMbps }
                            )
                            _uiState.update { state ->
                                state.copy(
                                    completed = prog.completed,
                                    total = prog.total,
                                    workingCount = prog.working,
                                    failedCount = prog.failed,
                                    results = sorted,
                                    statusText = "تست زنده: ${prog.completed}/${prog.total} | سالم: ${prog.working}"
                                )
                            }
                        }
                    }
                }
            )

            runCatching {
                val finalResults = json.decodeFromString<List<CheckResult>>(finalJson)
                val working = finalResults.count { it.success }
                _uiState.update {
                    it.copy(
                        isScanning = false,
                        results = finalResults,
                        workingCount = working,
                        failedCount = finalResults.size - working,
                        statusText = "اسکن کامل شد — $working پروکسی سالم از ${finalResults.size} کاندیدا"
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(isScanning = false, statusText = "خطا در هسته Rust: ${err.message}")
                }
            }
        }
    }

    fun exportWorking(mode: ExportMode, maxLossPct: Double = 100.0): String {
        val working = _uiState.value.results
            .filter { it.success && it.packetLossPct <= maxLossPct }
            .distinctBy { it.candidate }

        if (working.isEmpty()) return ""

        return when (mode) {
            ExportMode.IP_PORT_NEWLINE ->
                working.joinToString("\n") { it.candidate }
            ExportMode.IP_ONLY_NEWLINE ->
                working.map { it.proxyIp }.distinct().joinToString("\n")
            ExportMode.IP_PORT_COMMA ->
                working.joinToString(",") { it.candidate }
            ExportMode.IP_ONLY_COMMA ->
                working.map { it.proxyIp }.distinct().joinToString(",")
            ExportMode.VLESS_PROXYIP_NEWLINE ->
                working.joinToString("\n") { "&proxyip=${it.candidate}" }
            ExportMode.MILI_P_COMMA ->
                working.joinToString(",") { "&p=${it.candidate}" }
            ExportMode.CSV_FULL -> {
                val header = "IP,Port,Colo,Ping_ms,Min_ms,Max_ms,Jitter_ms,PacketLoss_%,Download_Mbps,Upload_Mbps,Country,ASN,SourceDomain"
                val rows = working.map { r ->
                    listOf(
                        r.proxyIp,
                        r.portRemote.toString(),
                        r.colo ?: "",
                        r.responseTimeMs.toString(),
                        r.minPingMs.toString(),
                        r.maxPingMs.toString(),
                        r.jitterMs.toString(),
                        r.packetLossPct.toString(),
                        r.downloadMbps.toString(),
                        r.uploadMbps.toString(),
                        r.country ?: "",
                        r.asn ?: "",
                        r.sourceDomain ?: ""
                    ).joinToString(",")
                }
                (listOf(header) + rows).joinToString("\n")
            }
            ExportMode.JSON_FULL ->
                json.encodeToString(working)
        }
    }
}
