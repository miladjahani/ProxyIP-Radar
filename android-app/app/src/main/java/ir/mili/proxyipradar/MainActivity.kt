package ir.mili.proxyipradar

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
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
import ir.mili.proxyipradar.ui.ExportMode
import ir.mili.proxyipradar.ui.RadarViewModel

private val AmoledBg = Color(0xFF070B0A)
private val SurfaceCard = Color(0xFF101816)
private val NeonGreen = Color(0xFF00E676)
private val CyanAccent = Color(0xFF40C4FF)
private val AmberAccent = Color(0xFFFFD740)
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
    var showExportSheet by remember { mutableStateOf(false) }

    Scaffold(
        containerColor = AmoledBg,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("رادار پروکسی‌آی‌پی v2", fontWeight = FontWeight.Bold, fontSize = 18.sp)
                        Text(
                            "هسته Rust (بدون VPN در ایران) • ${state.domains.size} دامنه",
                            fontSize = 11.sp,
                            color = NeonGreen
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = SurfaceCard),
                actions = {
                    if (state.workingCount > 0) {
                        FilledTonalButton(
                            onClick = { showExportSheet = true },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                        ) {
                            Icon(Icons.Default.FileDownload, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("خروجی (${state.workingCount})", fontSize = 12.sp)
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
                    label = { Text("تنظیمات") }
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
                    onOpenExport = { showExportSheet = true },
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

    if (showExportSheet) {
        ExportModalSheet(
            vm = vm,
            onDismiss = { showExportSheet = false },
            onCopy = { text, title ->
                copyToClipboard(context, text)
                Toast.makeText(context, "کپی شد ($title)", Toast.LENGTH_SHORT).show()
            },
            onShare = { text, title ->
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, title)
                    putExtra(Intent.EXTRA_TEXT, text)
                }
                context.startActivity(Intent.createChooser(intent, "اشتراک‌گذاری خروجی پروکسی‌آی‌پی"))
            }
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ExportModalSheet(
    vm: RadarViewModel,
    onDismiss: () -> Unit,
    onCopy: (String, String) -> Unit,
    onShare: (String, String) -> Unit,
) {
    var selectedMode by remember { mutableStateOf(ExportMode.IP_PORT_NEWLINE) }
    var zeroLossOnly by remember { mutableStateOf(false) }
    val preview = remember(selectedMode, zeroLossOnly) {
        vm.exportWorking(selectedMode, maxLossPct = if (zeroLossOnly) 0.0 else 100.0)
    }

    ModalBottomSheet(onDismissRequest = onDismiss, containerColor = SurfaceCard) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text("استخراج و خروجی IPها (همه فرمت‌ها)", fontWeight = FontWeight.Bold, fontSize = 16.sp, color = NeonGreen)

            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                Text("فقط آی‌پی‌های بدون پیکت لاست (0%)", fontSize = 13.sp)
                Switch(checked = zeroLossOnly, onCheckedChange = { zeroLossOnly = it })
            }

            ExportMode.entries.chunked(2).forEach { pair ->
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    pair.forEach { mode ->
                        FilterChip(
                            selected = selectedMode == mode,
                            onClick = { selectedMode = mode },
                            label = { Text(mode.label, fontSize = 11.sp) },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }

            Surface(
                color = AmoledBg,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth().heightIn(min = 80.dp, max = 180.dp)
            ) {
                Text(
                    text = if (preview.isBlank()) "هیچ آی‌پی سالمی با این فیلتر موجود نیست." else preview.take(1500),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    color = Color(0xFFB9F6CA),
                    modifier = Modifier.padding(10.dp)
                )
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(
                    onClick = { if (preview.isNotBlank()) onCopy(preview, selectedMode.label) },
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(containerColor = NeonGreen)
                ) {
                    Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("کپی کل لیست", fontWeight = FontWeight.Bold)
                }
                OutlinedButton(
                    onClick = { if (preview.isNotBlank()) onShare(preview, selectedMode.label) },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Default.Share, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("اشتراک / ذخیره")
                }
            }
            Spacer(Modifier.height(16.dp))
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
    onOpenExport: () -> Unit,
    onCopyResult: (String) -> Unit,
) {
    Column(modifier = Modifier.fillMaxSize().padding(12.dp)) {
        OutlinedTextField(
            value = inputText,
            onValueChange = onInputChange,
            label = { Text("IP، دامنه، لیست چندخطی یا لینک check.proxyip") },
            modifier = Modifier.fillMaxWidth(),
            maxLines = 3,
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

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilledTonalButton(
                onClick = onScanAllDefault,
                enabled = !state.isScanning,
                modifier = Modifier.weight(1f)
            ) {
                Icon(Icons.Default.Bolt, null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(4.dp))
                Text("اسکن کل ${state.domains.size} دامنه پیشفرض")
            }
            if (state.workingCount > 0) {
                FilledTonalButton(onClick = onOpenExport) {
                    Icon(Icons.Default.FileDownload, null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("خروجی")
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            KpiChip("سالم", "${state.workingCount}", NeonGreen, Modifier.weight(1f))
            KpiChip("ناموفق", "${state.failedCount}", SoftDanger, Modifier.weight(1f))
            KpiChip("پیشرفت", "${state.completed}/${state.total}", CyanAccent, Modifier.weight(1f))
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
            modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(state.statusText, fontSize = 11.sp, color = TextMuted)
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
    Surface(modifier = modifier, color = SurfaceCard, shape = RoundedCornerShape(12.dp)) {
        Column(modifier = Modifier.padding(8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(value, color = accent, fontWeight = FontWeight.Bold, fontSize = 15.sp)
            Text(label, color = TextMuted, fontSize = 10.sp)
        }
    }
}

@Composable
private fun ResultCard(res: CheckResult, onCopy: (String) -> Unit) {
    Surface(color = SurfaceCard, shape = RoundedCornerShape(14.dp), modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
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
                    "Colo: ${res.colo ?: "-"} | ${res.responseTimeMs}ms",
                    fontFamily = FontFamily.Monospace,
                    color = if (res.success) CyanAccent else TextMuted,
                    fontSize = 12.sp
                )
            }

            if (!res.sourceDomain.isNullOrBlank()) {
                Text("دامنه منبع: ${res.sourceDomain}", fontSize = 11.sp, color = TextMuted)
            }

            if (res.success) {
                // Detailed Metrics Strip: Real Ping, Jitter, Packet Loss, DL, UL
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    MetricBadge("پینگ", "${res.responseTimeMs}ms (${res.minPingMs}-${res.maxPingMs})", NeonGreen)
                    MetricBadge("جیتر", "${res.jitterMs}ms", CyanAccent)
                    MetricBadge("پیکت لاست", "${res.packetLossPct}%", if (res.packetLossPct == 0.0) NeonGreen else AmberAccent)
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    MetricBadge("دانلود", "${res.downloadMbps} Mbps", NeonGreen)
                    MetricBadge("آپلود", "${res.uploadMbps} Mbps", CyanAccent)
                    MetricBadge("کشور", res.country ?: "-", Color(0xFFEAF7F1))
                }
                if (!res.asOrg.isNullOrBlank()) {
                    Text("ASN ${res.asn ?: ""} • ${res.asOrg} • خروجی: ${res.exitIp ?: "-"}", fontSize = 10.sp, color = TextMuted)
                }

                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    AssistChip(onClick = { onCopy(res.candidate) }, label = { Text("با پورت", fontSize = 10.sp) })
                    AssistChip(onClick = { onCopy(res.proxyIp) }, label = { Text("بدون پورت", fontSize = 10.sp) })
                    AssistChip(onClick = { onCopy("&p=${res.candidate}") }, label = { Text("&p=", fontSize = 10.sp) })
                }
            } else if (!res.message.isNullOrBlank()) {
                Text(res.message, fontSize = 11.sp, color = SoftDanger)
            }
        }
    }
}

@Composable
private fun MetricBadge(label: String, value: String, color: Color) {
    Column {
        Text(label, fontSize = 9.sp, color = TextMuted)
        Text(value, fontSize = 11.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, color = color)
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
                Surface(color = SurfaceCard, shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier.padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(item.domain, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
                            Text(
                                "${item.region} • ${item.provider} • پورت ${item.port}",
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
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("تنظیمات هسته Rust (بهینه برای شبکه ایران)", fontWeight = FontWeight.Bold, fontSize = 16.sp, color = NeonGreen)

        Text("حالت تست:", fontSize = 13.sp)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf(
                "iran_direct" to "مستقیم ایران (بدون VPN)",
                "worker_api" to "ورکر cmliu",
                "hybrid" to "ترکیبی"
            ).forEach { (key, title) ->
                FilterChip(
                    selected = config.mode == key,
                    onClick = { onUpdate { it.copy(mode = key) } },
                    label = { Text(title, fontSize = 11.sp) }
                )
            }
        }

        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Text("تست واقعی سرعت دانلود و آپلود (Mbps)", fontSize = 13.sp)
            Switch(
                checked = config.enableSpeedTest,
                onCheckedChange = { v -> onUpdate { it.copy(enableSpeedTest = v) } }
            )
        }

        Text("تعداد نمونه پینگ برای جیتر و پیکت لاست: ${config.pingSamples} نمونه", fontSize = 13.sp)
        Slider(
            value = config.pingSamples.toFloat(),
            onValueChange = { v -> onUpdate { it.copy(pingSamples = v.toInt()) } },
            valueRange = 2f..8f
        )

        Text("همزمانی (Concurrency): ${config.concurrency} نخ", fontSize = 13.sp)
        Slider(
            value = config.concurrency.toFloat(),
            onValueChange = { v -> onUpdate { it.copy(concurrency = v.toInt()) } },
            valueRange = 8f..128f
        )

        Text("تایم‌اوت هر تست: ${config.timeoutMs} ms", fontSize = 13.sp)
        Slider(
            value = config.timeoutMs.toFloat(),
            onValueChange = { v -> onUpdate { it.copy(timeoutMs = v.toLong()) } },
            valueRange = 1500f..10000f
        )

        OutlinedTextField(
            value = config.dohUrl,
            onValueChange = { v -> onUpdate { it.copy(dohUrl = v) } },
            label = { Text("آدرس DoH اولیه (پیشفرض AliDNS باز در ایران)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )

        OutlinedTextField(
            value = config.traceSniHost,
            onValueChange = { v -> onUpdate { it.copy(traceSniHost = v) } },
            label = { Text("دامنه SNI تست مستقیم و سرعت") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )
    }
}

private fun copyToClipboard(context: Context, text: String) {
    val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cb.setPrimaryClip(ClipData.newPlainText("ProxyIP", text))
}
