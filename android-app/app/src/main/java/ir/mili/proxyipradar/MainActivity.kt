package ir.mili.proxyipradar

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import ir.mili.proxyipradar.model.CheckResult
import ir.mili.proxyipradar.ui.RadarViewModel

private val AmoledBg = Color(0xFF070B0A)
private val SurfaceCard = Color(0xFF101816)
private val NeonGreen = Color(0xFF00E676)
private val SoftDanger = Color(0xFFFF5252)
private val TextMuted = Color(0xFF8EA89F)

private val RadarColorScheme = darkColorScheme(
    primary = NeonGreen,
    onPrimary = Color(0xFF04140B),
    background = AmoledBg,
    surface = SurfaceCard,
    onBackground = Color(0xFFEAF7F1),
    onSurface = Color(0xFFEAF7F1),
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = RadarColorScheme) {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                    ProxyIpRadarApp()
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProxyIpRadarApp(vm: RadarViewModel = viewModel()) {
    val state by vm.uiState.collectAsState()
    val context = LocalContext.current
    var selectedTab by remember { mutableIntStateOf(0) }
    var inputText by remember { mutableStateOf("147.45.117.151") }

    Scaffold(
        containerColor = AmoledBg,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("رادار پروکسی‌آی‌پی", fontWeight = FontWeight.Bold, fontSize = 18.sp)
                        Text(
                            "هسته بومی Rust • ${state.domains.size} دامنه پیشفرض",
                            fontSize = 11.sp,
                            color = NeonGreen
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = SurfaceCard),
                actions = {
                    if (state.workingCount > 0) {
                        IconButton(onClick = {
                            copyToClipboard(context, vm.exportWorking("plain"))
                            Toast.makeText(context, "لیست IP:Port سالم کپی شد", Toast.LENGTH_SHORT).show()
                        }) {
                            Icon(Icons.Default.ContentCopy, contentDescription = "کپی سالم‌ها", tint = NeonGreen)
                        }
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar(containerColor = SurfaceCard) {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Default.Radar, null) },
                    label = { Text("اسکنر") }
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Default.Dns, null) },
                    label = { Text("بانک دامنه‌ها") }
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Default.Tune, null) },
                    label = { Text("هسته Rust") }
                )
            }
        }
    ) { padding ->
        Box(modifier = Modifier.padding(padding).fillMaxSize()) {
            when (selectedTab) {
                0 -> ScannerTab(
                    state = state,
                    inputText = inputText,
                    onInputChange = { inputText = it },
                    onScanInput = { vm.scanSingleOrBatch(inputText) },
                    onScanAllDefault = { vm.scanDefaultPool(onlyVerified = false) },
                    onScanVerifiedDefault = { vm.scanDefaultPool(onlyVerified = true) },
                    onCancel = { vm.cancelScan() },
                    onToggleWorking = { vm.toggleOnlyWorking(it) },
                    onCopyResult = { text ->
                        copyToClipboard(context, text)
                        Toast.makeText(context, "کپی شد: $text", Toast.LENGTH_SHORT).show()
                    }
                )
                1 -> DomainPoolTab(
                    domains = state.domains,
                    selectedCategory = state.selectedCategory,
                    onCategorySelect = { vm.setCategoryFilter(it) },
                    onQuickTest = { domain ->
                        inputText = domain
                        selectedTab = 0
                        vm.scanSingleOrBatch(domain)
                    }
                )
                2 -> SettingsTab(
                    config = state.config,
                    onUpdate = { vm.updateConfig(it) }
                )
            }
        }
    }
}

@Composable
private fun ScannerTab(
    state: ir.mili.proxyipradar.ui.RadarUiState,
    inputText: String,
    onInputChange: (String) -> Unit,
    onScanInput: () -> Unit,
    onScanAllDefault: () -> Unit,
    onScanVerifiedDefault: () -> Unit,
    onCancel: () -> Unit,
    onToggleWorking: (Boolean) -> Unit,
    onCopyResult: (String) -> Unit,
) {
    Column(modifier = Modifier.fillMaxSize().padding(12.dp)) {
        OutlinedTextField(
            value = inputText,
            onValueChange = onInputChange,
            label = { Text("IP، دامنه، لیست چندخطی یا لینک check.proxyip") },
            modifier = Modifier.fillMaxWidth(),
            maxLines = 4,
            shape = RoundedCornerShape(14.dp)
        )

        Spacer(Modifier.height(8.dp))

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = if (state.isScanning) onCancel else onScanInput,
                modifier = Modifier.weight(1f),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (state.isScanning) SoftDanger else NeonGreen
                )
            ) {
                Text(if (state.isScanning) "توقف اسکن" else "تست ورودی", fontWeight = FontWeight.Bold)
            }
            OutlinedButton(
                onClick = onScanVerifiedDefault,
                enabled = !state.isScanning,
                modifier = Modifier.weight(1f)
            ) {
                Text("اسکن برگزیده‌ها")
            }
        }

        Spacer(Modifier.height(6.dp))

        FilledTonalButton(
            onClick = onScanAllDefault,
            enabled = !state.isScanning,
            modifier = Modifier.fillMaxWidth()
        ) {
            Icon(Icons.Default.Bolt, null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
            Text("اسکن کامل تمام ${state.domains.size} دامنه پیشفرض با هسته Rust")
        }

        Spacer(Modifier.height(10.dp))

        // KPI Row
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            KpiChip("سالم", "${state.workingCount}", NeonGreen, Modifier.weight(1f))
            KpiChip("ناموفق", "${state.failedCount}", SoftDanger, Modifier.weight(1f))
            KpiChip("پیشرفت", "${state.completed}/${state.total}", Color(0xFF40C4FF), Modifier.weight(1f))
        }

        if (state.isScanning && state.total > 0) {
            Spacer(Modifier.height(8.dp))
            LinearProgressIndicator(
                progress = { (state.completed.toFloat() / state.total.coerceAtLeast(1)).coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth(),
                color = NeonGreen
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(state.statusText, fontSize = 12.sp, color = TextMuted)
            FilterChip(
                selected = state.onlyWorkingFilter,
                onClick = { onToggleWorking(!state.onlyWorkingFilter) },
                label = { Text("فقط سالم‌ها", fontSize = 11.sp) }
            )
        }

        val visible = if (state.onlyWorkingFilter) state.results.filter { it.success } else state.results
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(visible, key = { it.candidate }) { res ->
                ResultCard(res, onCopyResult)
            }
        }
    }
}

@Composable
private fun KpiChip(label: String, value: String, accent: Color, modifier: Modifier) {
    Surface(
        modifier = modifier,
        color = SurfaceCard,
        shape = RoundedCornerShape(12.dp)
    ) {
        Column(
            modifier = Modifier.padding(10.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(value, color = accent, fontWeight = FontWeight.Bold, fontSize = 16.sp)
            Text(label, color = TextMuted, fontSize = 11.sp)
        }
    }
}

@Composable
private fun ResultCard(res: CheckResult, onCopy: (String) -> Unit) {
    Surface(
        color = SurfaceCard,
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    res.candidate,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = if (res.success) NeonGreen else SoftDanger,
                    fontSize = 14.sp
                )
                Text(
                    "${res.responseTimeMs} ms",
                    fontFamily = FontFamily.Monospace,
                    color = if (res.success) Color(0xFF69F0AE) else TextMuted,
                    fontSize = 12.sp
                )
            }

            if (!res.sourceDomain.isNullOrBlank()) {
                Text("دامنه: ${res.sourceDomain}", fontSize = 11.sp, color = TextMuted)
            }

            if (res.success) {
                Spacer(Modifier.height(4.dp))
                Text(
                    "خروجی: ${res.exitIp ?: "-"} | Colo: ${res.colo ?: "-"} | کشور: ${res.country ?: "-"} | ${res.inferredStack}",
                    fontSize = 11.sp,
                    color = Color(0xFFCDE5DC)
                )
                if (!res.asOrg.isNullOrBlank()) {
                    Text("ASN ${res.asn ?: ""} • ${res.asOrg}", fontSize = 11.sp, color = TextMuted)
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AssistChip(onClick = { onCopy(res.candidate) }, label = { Text("کپی IP:Port", fontSize = 11.sp) })
                    AssistChip(onClick = { onCopy("&p=${res.candidate}") }, label = { Text("کپی &p=", fontSize = 11.sp) })
                }
            } else if (!res.message.isNullOrBlank()) {
                Text(res.message, fontSize = 11.sp, color = SoftDanger)
            }
        }
    }
}

@Composable
private fun DomainPoolTab(
    domains: List<ir.mili.proxyipradar.model.ProxyDomainItem>,
    selectedCategory: String,
    onCategorySelect: (String) -> Unit,
    onQuickTest: (String) -> Unit,
) {
    var search by remember { mutableStateOf("") }
    val categories = remember(domains) { listOf("همه") + domains.map { it.category }.distinct() }
    val filtered = remember(domains, selectedCategory, search) {
        domains.filter { d ->
            (selectedCategory == "همه" || d.category == selectedCategory) &&
                (search.isBlank() || d.domain.contains(search, true) || d.region.contains(search, true) || d.provider.contains(search, true))
        }
    }

    Column(modifier = Modifier.fillMaxSize().padding(12.dp)) {
        OutlinedTextField(
            value = search,
            onValueChange = { search = it },
            label = { Text("جستجو در ${domains.size} دامنه (مثلاً DE, Oracle, cmliussss)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            shape = RoundedCornerShape(14.dp)
        )
        Spacer(Modifier.height(8.dp))
        LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            items(categories) { cat ->
                FilterChip(
                    selected = cat == selectedCategory,
                    onClick = { onCategorySelect(cat) },
                    label = { Text(cat, fontSize = 11.sp) }
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(filtered, key = { it.domain }) { item ->
                Surface(
                    color = SurfaceCard,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(item.domain, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
                            Text(
                                "${item.region} • ${item.provider} • پورت ${item.port} • ${if (item.tier == "verified") "تاییدشده" else "ماتریس منطقه‌ای"}",
                                fontSize = 10.sp,
                                color = TextMuted
                            )
                        }
                        TextButton(onClick = { onQuickTest(item.domain) }) {
                            Text("تست", color = NeonGreen)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsTab(
    config: ir.mili.proxyipradar.model.ScanConfig,
    onUpdate: ((ir.mili.proxyipradar.model.ScanConfig) -> ir.mili.proxyipradar.model.ScanConfig) -> Unit,
) {
    Column(modifier = Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Text("تنظیمات موتور اسکن Rust", fontWeight = FontWeight.Bold, fontSize = 16.sp, color = NeonGreen)

        Text("حالت تست (Engine Mode):", fontSize = 13.sp)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf(
                "native_tls" to "بومی Rust TLS",
                "worker_api" to "API ورکر cmliu",
                "hybrid" to "ترکیبی (Hybrid)"
            ).forEach { (key, title) ->
                FilterChip(
                    selected = config.mode == key,
                    onClick = { onUpdate { it.copy(mode = key) } },
                    label = { Text(title, fontSize = 11.sp) }
                )
            }
        }

        Text("همزمانی (Concurrency): ${config.concurrency} نخ همزمان", fontSize = 13.sp)
        Slider(
            value = config.concurrency.toFloat(),
            onValueChange = { v -> onUpdate { it.copy(concurrency = v.toInt()) } },
            valueRange = 8f..128f
        )

        Text("تایم‌اوت هر تست: ${config.timeoutMs} میلی‌ثانیه", fontSize = 13.sp)
        Slider(
            value = config.timeoutMs.toFloat(),
            onValueChange = { v -> onUpdate { it.copy(timeoutMs = v.toLong()) } },
            valueRange = 1500f..10000f
        )

        OutlinedTextField(
            value = config.workerApiBase,
            onValueChange = { v -> onUpdate { it.copy(workerApiBase = v) } },
            label = { Text("آدرس API ورکر (اختیاری)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )

        OutlinedTextField(
            value = config.dohUrl,
            onValueChange = { v -> onUpdate { it.copy(dohUrl = v) } },
            label = { Text("آدرس Cloudflare DoH") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )
    }
}

private fun copyToClipboard(context: Context, text: String) {
    val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cb.setPrimaryClip(ClipData.newPlainText("ProxyIP", text))
}
