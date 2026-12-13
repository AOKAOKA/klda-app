package com.aokaoka.winroot

import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.os.Looper
import android.provider.MediaStore
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.darkColorScheme
import top.yukonga.miuix.kmp.theme.lightColorScheme
import java.io.BufferedReader
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private const val REQ_SHIZUKU = 1001
private const val PREFS_NAME = "winroot"
private const val KEY_MANAGER_PKG = "manager_pkg"
private const val KEY_DISCLAIMER_ACK = "disclaimer_ack"
private const val KEY_DARK_MODE = "dark_mode"
private const val KEY_THEME_FOLLOW_SYSTEM = "theme_follow_system"

private val MANAGER_PACKAGES = listOf(
    "me.weishu.kernelsu",
    "com.sukisu.nova",
)

private data class Repo(val name: String, val desc: String, val url: String)

private val EXPLOIT_REPOS = listOf(
    Repo(
        "CVE-2026-99491-FANXIAOCHAO",
        "99491 漏洞利用源码",
        "https://github.com/woshigenm/CVE-2026-99491-FANXIAOCHAO",
    ),
    Repo("MagicRoot", "临时 root / profile 参考", "https://github.com/Aoki-Shinshi/MagicRoot"),
    Repo("CVE-2026-53361", "AF_UNIX UAF 路线", "https://github.com/Aoki-Shinshi/CVE-2026-53361"),
    Repo("CVE-2026-99233", "tracefs fake ring-buffer 写", "https://github.com/Aoki-Shinshi/CVE-2026-99233"),
    Repo("KernelSU", "官方管理器 / ksud / 6.6 LKM", "https://github.com/tiann/KernelSU"),
    Repo("SukiSU Nova", "SukiSU Nova 分支", "https://github.com/SukiSU-Nova/SukiSU-Nova"),
)

private const val DISCLAIMER =
    "免责声明：本 App 层只提供 UI、设备检测与 Shizuku 调用参考，不包含漏洞利用引擎，" +
        "也不会执行提权或写入 boot/分区。仅供本人自有设备的学习与研究使用，" +
        "禁止用于未经授权的设备或非法用途。作者不对因使用本项目造成的任何直接或间接损失负责。" +
        "请遵守当地法律法规。"

data class ManagerIdentity(
    val pkg: String,
    val appid: Int,
    val certSize: Int,
    val certHash: String,
    val versionCode: Long,
)

data class ManagerOption(
    val pkg: String,
    val label: String,
)

data class WinRootState(
    val device: String = "",
    val kernel: String = "",
    val shortKernel: String = "",
    val route: String? = null,
    val exploitRoute: String = "未接入服务器",
    val shizuku: String = "未连接",
    val root: String = "未检查",
    val suggestReboot: Boolean = false,
    val manager: String = "未选择",
    val managerPkg: String? = null,
    val managerOptions: List<ManagerOption> = emptyList(),
    val managerHint: String = "",
    val cleaning: Boolean = false,
    val logs: List<String> = emptyList(),
)

private sealed class CleanResult {
    object Ok : CleanResult()
    data class Failed(val message: String) : CleanResult()
}

class WinRootRunner(private val context: Context) {
    var state by mutableStateOf(WinRootState())
        private set

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var pendingClean = false
    private var lastRootProbeAt = 0L

    init {
        Shizuku.addRequestPermissionResultListener { requestCode, grantResult ->
            if (requestCode != REQ_SHIZUKU) return@addRequestPermissionResultListener
            refresh()
            append("[shizuku] " + if (grantResult == PackageManager.PERMISSION_GRANTED) "权限已授予" else "权限被拒绝")
            if (grantResult == PackageManager.PERMISSION_GRANTED) {
                if (pendingClean) {
                    pendingClean = false
                    cleanTemp()
                }
            } else {
                pendingClean = false
            }
        }
        refresh()
    }

    fun close() {
        scope.cancel()
    }

    fun refresh() {
        val osv = System.getProperty("os.version") ?: ""
        // 公开 App 层只保留最早的内核短键，不连接服务器、不做内核匹配。
        val route = when {
            osv.contains("6.6.118") && osv.contains("g554929766a0d") -> "g554"
            osv.contains("6.6.118") && osv.contains("gf17133276a57") -> "gf171"
            else -> null
        }
        val shizuku = try {
            if (!Shizuku.pingBinder()) "未连接"
            else if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                "已连接 · 已授权 · uid=${Shizuku.getUid()} · ver=${Shizuku.getVersion()}"
            } else "已连接 · 未授权"
        } catch (_: Throwable) {
            "未连接"
        }
        val short = osv.substringBefore("-abogki").ifEmpty { osv }
        val options = installedManagerOptions()
        val persisted = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_MANAGER_PKG, null)
        val manualSelected = (state.managerPkg ?: persisted)
            ?.takeIf { p -> options.any { it.pkg == p } }
        val selected = manualSelected ?: options.singleOrNull()?.pkg
        state = state.copy(
            device = "${Build.MANUFACTURER} ${Build.MODEL}",
            kernel = osv,
            shortKernel = short,
            route = route,
            shizuku = shizuku,
            manager = options.firstOrNull { it.pkg == selected }?.label ?: "未选择",
            managerPkg = selected,
            managerOptions = options,
            managerHint = "",
        )
        if (shizuku.contains("已授权")) {
            // init 与 onResume 会连续触发 refresh；3 秒内只探测一次，避免日志重复。
            val now = System.currentTimeMillis()
            if (now - lastRootProbeAt > 3000L) {
                lastRootProbeAt = now
                scope.launch {
                    withContext(Dispatchers.IO) { checkRootInternal() }
                }
            }
        }
    }





    fun requestShizuku() {
        try {
            if (!Shizuku.pingBinder()) {
                append("[shizuku] 未连接，请先启动 Shizuku")
                return
            }
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                refresh()
                append("[shizuku] 已授权")
                return
            }
            append("[shizuku] 请求权限…")
            Shizuku.requestPermission(REQ_SHIZUKU)
        } catch (t: Throwable) {
            append("[shizuku] 调用失败: $t")
        }
    }







    private suspend fun checkRootInternal(managerRegistered: Boolean = false): Boolean {
        return try {
            val process = newShizukuProcess(arrayOf("sh", "-c", "su -c 'id; getenforce' 2>&1"))
            val text = process.inputStream.bufferedReader(StandardCharsets.UTF_8).readText().trim()
            process.waitFor()
            val ready = text.contains("uid=0") || text.contains("u:r:ksu:s0")
            if (!ready && managerRegistered) {
                withContext(Dispatchers.Main) {
                    state = state.copy(root = "已就绪", suggestReboot = false)
                }
                append("[root] 引擎已确认管理器加冕；shell su 不可用：" +
                    text.replace("\n", " | "))
                return true
            }
            withContext(Dispatchers.Main) {
                state = state.copy(
                    root = if (ready) "已就绪" else "未就绪",
                    suggestReboot = if (ready) false else state.suggestReboot,
                )
            }
            append("[root] ${text.replace("\n", " | ")}")
            ready
        } catch (t: Throwable) {
            if (managerRegistered) {
                withContext(Dispatchers.Main) {
                    state = state.copy(root = "已就绪", suggestReboot = false)
                }
                append("[root] Shizuku 检查异常，但引擎报告管理器已注册：$t")
                true
            } else {
                withContext(Dispatchers.Main) {
                    state = state.copy(root = "检查失败")
                }
                append("[root] 检查失败: ${t.stackTraceToString()}")
                false
            }
        }
    }

    fun clean() {
        scope.launch {
            try {
                withContext(Dispatchers.IO) { cleanInternal() }
            } catch (t: Throwable) {
                append("[clean] 失败: $t")
            }
        }
    }

    fun appVersionString(): String = try {
        val pi = context.packageManager.getPackageInfo(context.packageName, 0)
        "${pi.versionName} (${pi.longVersionCode})"
    } catch (_: Throwable) {
        "?"
    }









    private fun toast(message: String) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            Toast.makeText(context, message, Toast.LENGTH_LONG).show()
        } else {
            scope.launch(Dispatchers.Main) {
                Toast.makeText(context, message, Toast.LENGTH_LONG).show()
            }
        }
    }

    fun cleanTemp() {
        if (state.cleaning) {
            append("[clean] 正在清理，暂不重复执行")
            return
        }
        if (!state.shizuku.contains("已授权")) {
            pendingClean = true
            append("[clean] 需要 Shizuku 授权")
            requestShizuku()
            return
        }
        pendingClean = false
        state = state.copy(cleaning = true)
        scope.launch {
            val result = withContext(Dispatchers.IO) { cleanInternal() }
            state = state.copy(cleaning = false)
            when (result) {
                CleanResult.Ok -> toast("已清空 /data/local/tmp")
                is CleanResult.Failed -> toast("清理失败：${result.message}")
            }
        }
    }

    private suspend fun cleanInternal(postRun: Boolean = false): CleanResult {
        return try {
            // 跑后深度清理：tracefs 用 shell 身份清；Enforcing 和 root 属主
            // 的 tmp 文件必须真正放进 su -c 里执行（1.1.16 把它们放在 su 检查
            // 之后，实际以 shell 身份静默失败）。
            // AVC threshold 不自动写回：99233 会升到 4096、99491 会升到
            // 917509，都是为了 KSU live 期间避免 AVC reclaim 卡顿；写回
            // 512 会把卡顿带回来。它只影响缓存回收，重启即恢复默认。
            val priv = "[ \"\$(cat /sys/fs/selinux/enforce 2>/dev/null)\" = \"0\" ] && " +
                "/system/bin/setenforce 1 2>/dev/null; " +
                "/system/bin/rm -rf /data/local/tmp/* /data/local/tmp/.[!.]* " +
                "/data/local/tmp/..?* 2>/dev/null"
            val deep = if (postRun) """
                echo 0 > /sys/kernel/tracing/tracing_on 2>/dev/null
                : > /sys/kernel/tracing/events/kmem/rss_stat/trigger 2>/dev/null
                : > /sys/kernel/tracing/events/power/suspend_resume/trigger 2>/dev/null
                printf '!suspend_resume\n' >> /sys/kernel/tracing/synthetic_events 2>/dev/null
                if /system/bin/timeout 10 su -c 'id' </dev/null 2>/dev/null | grep -q 'uid=0'; then
                  /system/bin/timeout 20 su -c '$priv' </dev/null 2>/dev/null
                  AVC_NOW=${'$'}(cat /sys/fs/selinux/avc/cache_threshold 2>/dev/null)
                  ENF_NOW=${'$'}(cat /sys/fs/selinux/enforce 2>/dev/null)
                  echo "CLEAN_DEEP avc=${'$'}AVC_NOW enf=${'$'}ENF_NOW"
                fi
            """ else ""
            val script = """
                set +e
                $deep
                rm -rf /data/local/tmp/* /data/local/tmp/.[!.]* /data/local/tmp/..?* 2>/dev/null
                left=${'$'}(ls -A /data/local/tmp 2>/dev/null | wc -l)
                if [ "${'$'}left" -eq 0 ]; then
                  echo CLEAN_OK
                else
                  echo CLEAN_PARTIAL=${'$'}left
                  ls -A /data/local/tmp 2>/dev/null | head -5 | while read -r n; do
                    echo "CLEAN_LEFT=${'$'}n"
                  done
                fi
            """.trimIndent()
            val process = newShizukuProcess(arrayOf("sh", "-c", script))
            val out = process.inputStream.bufferedReader().readText()
            val code = process.waitFor()
            out.lineSequence().firstOrNull { it.startsWith("CLEAN_DEEP ") }?.let {
                append("[clean] ${it.removePrefix("CLEAN_DEEP ")}（tracefs 已清；AVC 保留到重启）")
            }
            if (code != 0) {
                append("[clean] 失败: exit=$code")
                CleanResult.Failed("exit=$code")
            } else if (out.contains("CLEAN_OK")) {
                append("[clean] 已清空 /data/local/tmp")
                CleanResult.Ok
            } else {
                val left = Regex("CLEAN_PARTIAL=(\\d+)").find(out)?.groupValues?.get(1) ?: "?"
                val names = Regex("(?m)^CLEAN_LEFT=(.+)$").findAll(out)
                    .map { it.groupValues[1] }.toList()
                val extra = if (names.isEmpty()) "" else "：${names.joinToString("、")}"
                append("[clean] 清空 /data/local/tmp 未完成，剩余 $left 项$extra（可能无权限）")
                CleanResult.Failed("剩余 $left 项未删除")
            }
        } catch (t: Throwable) {
            append("[clean] 失败: $t")
            CleanResult.Failed(t.message ?: t.toString())
        }
    }

    fun exportLogs() {
        if (state.logs.isEmpty()) {
            toast("暂无日志")
            return
        }
        val snapshot = state
        scope.launch {
            val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
            val name = "klda-$stamp.log"
            val text = buildString {
                appendLine("KLDA ${appVersionString()}")
                appendLine("exported=${SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())}")
                appendLine("device=${snapshot.device}")
                appendLine("kernel=${snapshot.kernel}")
                appendLine("route=${snapshot.route ?: "unsupported"}")
                appendLine("manager=${snapshot.manager} (${snapshot.managerPkg ?: "?"})")
                appendLine("manager_hint=${snapshot.managerHint.ifEmpty { "-" }}")
                appendLine("shizuku=${snapshot.shizuku}")
                appendLine("root=${snapshot.root}")
                appendLine("---- logs ----")
                append(snapshot.logs.joinToString("\n"))
                appendLine()
            }
            val path = withContext(Dispatchers.IO) {
                try {
                    writeLogToDownloads(name, text)
                } catch (_: Throwable) {
                    ""
                }
            }
            if (path.isBlank()) {
                append("[export] 导出失败")
                toast("导出失败")
            } else {
                append("[export] 已导出: $path")
                toast("日志已导出到 Download/KLDA/$name")
            }
        }
    }

    private fun writeLogToDownloads(name: String, text: String): String {
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, name)
            put(MediaStore.MediaColumns.MIME_TYPE, "text/plain")
            put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/KLDA")
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        val resolver = context.contentResolver
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IllegalStateException("无法创建 Download/KLDA 文件")
        resolver.openOutputStream(uri)?.use { it.write(text.toByteArray(Charsets.UTF_8)) }
            ?: throw IllegalStateException("无法写入 Download/KLDA 文件")
        val done = ContentValues().apply {
            put(MediaStore.MediaColumns.IS_PENDING, 0)
        }
        resolver.update(uri, done, null, null)
        return Environment.getExternalStorageDirectory().absolutePath +
            "/Download/KLDA/$name"
    }

    private fun resolveManagerIdentities(): List<ManagerIdentity> {
        val pm = context.packageManager
        val out = ArrayList<ManagerIdentity>()
        for (pkg in MANAGER_PACKAGES) {
            try {
                val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
                val signing = info.signingInfo ?: continue
                val signer = signing.apkContentsSigners.firstOrNull() ?: continue
                val der = signer.toByteArray()
                val hash = MessageDigest.getInstance("SHA-256").digest(der)
                    .joinToString("") { "%02x".format(it.toInt() and 0xff) }
                val appid = pm.getApplicationInfo(pkg, 0).uid % 100000
                out.add(ManagerIdentity(pkg, appid, der.size, hash, info.longVersionCode))
            } catch (_: Throwable) {
            }
        }
        return out
    }

    fun selectManager(pkg: String) {
        val opt = state.managerOptions.firstOrNull { it.pkg == pkg } ?: return
        if (!managerSupported(pkg)) {
            append("[manager] ${managerUnsupportedHint(pkg)}")
            return
        }
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putString(KEY_MANAGER_PKG, pkg).apply()
        state = state.copy(
            managerPkg = pkg,
            manager = opt.label,
            managerHint = "",
        )
        append("[manager] 手动选择 ${opt.label}（$pkg）")
    }


    fun openManager() {
        val pkg = state.managerPkg
        if (pkg == null || state.managerOptions.none { it.pkg == pkg }) {
            append("[manager] 请先手动选择管理器")
            return
        }
        openManagerPackage(pkg)
    }

    private fun openManagerPackage(pkg: String) {
        try {
            val stop = newShizukuProcess(arrayOf("sh", "-c", "am force-stop $pkg"))
            stop.waitFor()
        } catch (_: Throwable) {
        }
        val intent = context.packageManager.getLaunchIntentForPackage(pkg)
        if (intent != null) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
            context.startActivity(intent)
            append("[manager] 打开 $pkg（已强制重启）")
            return
        }
        try {
            val resolve = newShizukuProcess(arrayOf("sh", "-c",
                "cmd package resolve-activity --brief $pkg 2>/dev/null | tail -1"))
            val line = resolve.inputStream.bufferedReader(StandardCharsets.UTF_8).readText().trim()
            resolve.waitFor()
            if (line.contains("/")) {
                val start = newShizukuProcess(arrayOf("sh", "-c", "am start -n '$line'"))
                val rc = start.waitFor()
                append("[manager] 启动 $pkg（$line）rc=$rc")
                return
            }
        } catch (_: Throwable) {
        }
        try {
            val start = newShizukuProcess(arrayOf("sh", "-c", "monkey -p $pkg 1 >/dev/null 2>&1"))
            val rc = start.waitFor()
            append("[manager] monkey 启动 $pkg rc=$rc")
        } catch (t: Throwable) {
            append("[manager] 启动 $pkg 失败: $t")
        }
    }

    private fun managerLabel(pkg: String): String = when (pkg) {
        "me.weishu.kernelsu" -> "KernelSU 官方"
        "com.sukisu.nova" -> "SukiSU Nova"
        else -> pkg
    }

    /** 公开 App 层不包含服务器 manifest；本机可检测到的管理器都允许选择。 */
    private fun expectedManagerPackages(
        deviceRoute: String?,
        exploitRoute: String = state.exploitRoute,
    ): List<String> = MANAGER_PACKAGES

    fun managerSupported(pkg: String): Boolean {
        val expected = expectedManagerPackages(state.route, state.exploitRoute)
        return expected.isEmpty() || pkg in expected
    }

    fun managerUnsupportedHint(pkg: String): String = ""


    private fun installedManagerOptions(): List<ManagerOption> {
        val pm = context.packageManager
        return MANAGER_PACKAGES.mapNotNull { pkg ->
            try {
                pm.getPackageInfo(pkg, 0)
                ManagerOption(pkg, managerLabel(pkg))
            } catch (_: Throwable) {
                null
            }
        }
    }

    private fun append(line: String) {
        val update = {
            state = state.copy(logs = (state.logs + line).takeLast(2000))
        }
        if (Looper.myLooper() == Looper.getMainLooper()) update()
        else scope.launch(Dispatchers.Main) { update() }
    }



    /** 外置 98260 套件（jdy98260_ksu）：kit zip 已解到 stage/kit，运行脚本在 stage/98260。 */



    private fun newShizukuProcess(cmd: Array<String>): Process {
        val method = Shizuku::class.java.getDeclaredMethod(
            "newProcess",
            Array<String>::class.java,
            Array<String>::class.java,
            String::class.java,
        )
        method.isAccessible = true
        return method.invoke(null, cmd, null, null) as Process
    }
}

class MainActivity : ComponentActivity() {
    private lateinit var runner: WinRootRunner

    override fun onCreate(savedInstanceState: android.os.Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
        )
        runner = WinRootRunner(this)
        setContent {
            DisposableEffect(Unit) {
                onDispose { runner.close() }
            }
            WinRootApp(runner)
        }
    }

    override fun onResume() {
        super.onResume()
        if (::runner.isInitialized) runner.refresh()
    }
}

@Composable
private fun WinRootApp(runner: WinRootRunner) {
    val state = runner.state
    val context = LocalContext.current
    var showAbout by remember { mutableStateOf(false) }
    var showSettings by remember { mutableStateOf(false) }
    var showDisclaimer by remember {
        mutableStateOf(
            !context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(KEY_DISCLAIMER_ACK, false)
        )
    }
    BackHandler(enabled = showAbout || showSettings) {
        showAbout = false
        showSettings = false
    }
    val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    var manualDark by remember { mutableStateOf(prefs.getBoolean(KEY_DARK_MODE, false)) }
    var followSystem by remember {
        mutableStateOf(prefs.getBoolean(KEY_THEME_FOLLOW_SYSTEM, false))
    }
    val systemDark = isSystemInDarkTheme()
    val darkMode = if (followSystem) systemDark else manualDark
    val palette = if (darkMode) DarkKPalette else LightKPalette
    MiuixTheme(colors = if (darkMode) darkColorScheme() else lightColorScheme()) {
        CompositionLocalProvider(LocalKPalette provides palette) {
            Box(Modifier.fillMaxSize()) {
                val screen = when {
                    showAbout -> "about"
                    showSettings -> "settings"
                    else -> "main"
                }
                AnimatedContent(
                    targetState = screen,
                    transitionSpec = {
                        if (targetState != "main") {
                            (slideInHorizontally { it / 5 } + fadeIn()) togetherWith
                                (slideOutHorizontally { -it / 5 } + fadeOut())
                        } else {
                            (slideInHorizontally { -it / 5 } + fadeIn()) togetherWith
                                (slideOutHorizontally { it / 5 } + fadeOut())
                        }
                    },
                    label = "klda-screen",
                ) { current ->
                    when (current) {
                        "about" -> AboutScreen(onBack = { showAbout = false })
                        "settings" -> SettingsScreen(
                            followSystem = followSystem,
                            darkMode = darkMode,
                            onFollowSystemChange = { enabled ->
                                if (!enabled) {
                                    // Freeze the current effective theme so the
                                    // UI does not jump when follow-system turns off.
                                    manualDark = darkMode
                                    prefs.edit().putBoolean(KEY_DARK_MODE, manualDark).apply()
                                }
                                followSystem = enabled
                                prefs.edit()
                                    .putBoolean(KEY_THEME_FOLLOW_SYSTEM, enabled)
                                    .apply()
                            },
                            onBack = { showSettings = false },
                        )
                        else -> MainScreen(
                            state = state,
                            runner = runner,
                            version = runner.appVersionString(),
                            onSettings = { showSettings = true },
                            onAbout = { showAbout = true },
                            darkMode = darkMode,
                            onToggleTheme = {
                                if (followSystem) {
                                    followSystem = false
                                    manualDark = !darkMode
                                    prefs.edit()
                                        .putBoolean(KEY_THEME_FOLLOW_SYSTEM, false)
                                        .putBoolean(KEY_DARK_MODE, manualDark)
                                        .apply()
                                } else {
                                    manualDark = !manualDark
                                    prefs.edit()
                                        .putBoolean(KEY_DARK_MODE, manualDark)
                                        .apply()
                                }
                            },
                        )
                    }
                }
                if (showDisclaimer) {
                    DisclaimerDialog(onAcknowledge = {
                        prefs.edit().putBoolean(KEY_DISCLAIMER_ACK, true).apply()
                        showDisclaimer = false
                    })
                }
            }
        }
    }
}

@Composable
private fun DisclaimerDialog(onAcknowledge: () -> Unit) {
    Dialog(
        onDismissRequest = {},
        properties = DialogProperties(
            dismissOnBackPress = false,
            dismissOnClickOutside = false,
            usePlatformDefaultWidth = false,
        ),
    ) {
        Box(
            Modifier
                .fillMaxSize()
                .padding(horizontal = 24.dp),
            contentAlignment = Alignment.Center,
        ) {
            Column(
                Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(28.dp))
                    .background(KCard)
                    .padding(horizontal = 22.dp, vertical = 20.dp),
            ) {
                BasicText(
                    "免责声明",
                    style = TextStyle(
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold,
                        color = KText,
                    ),
                )
                Spacer(Modifier.height(10.dp))
                BasicText(
                    "免费应用 禁止倒卖",
                    modifier = Modifier.fillMaxWidth(),
                    style = TextStyle(
                        fontSize = 27.sp,
                        lineHeight = 33.sp,
                        fontWeight = FontWeight.Bold,
                        color = KRed,
                        textAlign = TextAlign.Center,
                    ),
                )
                Spacer(Modifier.height(12.dp))
                BasicText(
                    "仅在受支持的机型或内核上使用；提权过程可能触发内核崩溃或设备重启；" +
                        "提权后使用风险自负。\n\n本工具不会写入系统分区，也不会解锁 Bootloader。",
                    style = TextStyle(fontSize = 15.sp, lineHeight = 23.sp, color = KSub),
                )
                Spacer(Modifier.height(18.dp))
                Box(
                    Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .clip(RoundedCornerShape(24.dp))
                        .background(KAccent)
                        .clickable { onAcknowledge() },
                    contentAlignment = Alignment.Center,
                ) {
                    BasicText(
                        "我已知晓",
                        style = TextStyle(
                            fontSize = 17.sp,
                            fontWeight = FontWeight.Bold,
                            color = Color.White,
                        ),
                    )
                }
            }
        }
    }
}

private data class KPalette(
    val background: Color,
    val card: Color,
    val card2: Color,
    val text: Color,
    val sub: Color,
    val accent: Color,
    val green: Color,
    val greenBg: Color,
    val amber: Color,
    val amberBg: Color,
    val red: Color,
    val redBg: Color,
    val blueBg: Color,
    val switchOff: Color,
    val disabled: Color,
)

private val DarkKPalette = KPalette(
    background = Color(0xFF000000),
    card = Color(0xFF1C1C1E),
    card2 = Color(0xFF2A2A2D),
    text = Color(0xFFF2F2F7),
    sub = Color(0xFF9A9AA0),
    accent = Color(0xFF3B7DFF),
    green = Color(0xFF7ED957),
    greenBg = Color(0xFF17351F),
    amber = Color(0xFFFFB74D),
    amberBg = Color(0xFF352A17),
    red = Color(0xFFFF6B6B),
    redBg = Color(0xFF351B1B),
    blueBg = Color(0xFF16253D),
    switchOff = Color(0xFF3A3A3C),
    disabled = Color(0xFF3A3A3C),
)

private val LightKPalette = KPalette(
    background = Color(0xFFF3F4F6),
    card = Color(0xFFFFFFFF),
    card2 = Color(0xFFE8E9ED),
    text = Color(0xFF141418),
    sub = Color(0xFF62626A),
    accent = Color(0xFF2F6BFF),
    green = Color(0xFF2E7D32),
    greenBg = Color(0xFFE2F4E5),
    amber = Color(0xFF9A5B00),
    amberBg = Color(0xFFFFF1D6),
    red = Color(0xFFC62828),
    redBg = Color(0xFFFFE4E4),
    blueBg = Color(0xFFE4ECFF),
    switchOff = Color(0xFFB9BAC2),
    disabled = Color(0xFF8E8F98),
)

private val LocalKPalette = staticCompositionLocalOf { LightKPalette }

private val KBackground: Color
    @Composable get() = LocalKPalette.current.background
private val KCard: Color
    @Composable get() = LocalKPalette.current.card
private val KCard2: Color
    @Composable get() = LocalKPalette.current.card2
private val KText: Color
    @Composable get() = LocalKPalette.current.text
private val KSub: Color
    @Composable get() = LocalKPalette.current.sub
private val KAccent: Color
    @Composable get() = LocalKPalette.current.accent
private val KGreen: Color
    @Composable get() = LocalKPalette.current.green
private val KGreenBg: Color
    @Composable get() = LocalKPalette.current.greenBg
private val KAmber: Color
    @Composable get() = LocalKPalette.current.amber
private val KAmberBg: Color
    @Composable get() = LocalKPalette.current.amberBg
private val KRed: Color
    @Composable get() = LocalKPalette.current.red
private val KRedBg: Color
    @Composable get() = LocalKPalette.current.redBg
private val KBlueBg: Color
    @Composable get() = LocalKPalette.current.blueBg
private val KSwitchOff: Color
    @Composable get() = LocalKPalette.current.switchOff
private val KDisabled: Color
    @Composable get() = LocalKPalette.current.disabled

@Composable
private fun MainScreen(
    state: WinRootState,
    runner: WinRootRunner,
    version: String,
    onSettings: () -> Unit,
    onAbout: () -> Unit,
    darkMode: Boolean,
    onToggleTheme: () -> Unit,
) {
    Column(
        Modifier
            .fillMaxSize()
            .background(KBackground)
            .safeDrawingPadding(),
    ) {
        TopBar(
            onSettings = onSettings,
            onAbout = onAbout,
            darkMode = darkMode,
            onToggleTheme = onToggleTheme,
        )
        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth(),
            contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 6.dp, bottom = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            item { SupportCard(state, runner) }
            item { InfoCard(state) }
            item { ControlsCard(state, runner) }
            item { LogSection(state, runner) }
        }
        Column(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 10.dp),
        ) {
            if (version.isNotBlank()) {
                Spacer(Modifier.height(4.dp))
                BasicText(
                    "v$version",
                    modifier = Modifier.align(Alignment.End),
                    style = TextStyle(fontSize = 10.sp, color = KSub.copy(alpha = 0.75f)),
                )
            }
        }
    }
}

@Composable
private fun TopBar(
    onSettings: () -> Unit,
    onAbout: () -> Unit,
    darkMode: Boolean,
    onToggleTheme: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 20.dp, end = 20.dp, top = 10.dp, bottom = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        BasicText(
            "KLDA",
            style = TextStyle(fontSize = 40.sp, fontWeight = FontWeight.Bold, color = KText),
        )
        Spacer(Modifier.weight(1f))
        Box(
            Modifier
                .clip(RoundedCornerShape(20.dp))
                .background(KCard)
                .clickable { onToggleTheme() }
                .padding(horizontal = 12.dp, vertical = 8.dp),
        ) {
            BasicText(
                if (darkMode) "☀" else "☾",
                style = TextStyle(fontSize = 16.sp, color = KSub),
            )
        }
        Spacer(Modifier.width(8.dp))
        Box(
            Modifier
                .clip(RoundedCornerShape(20.dp))
                .background(KCard)
                .clickable { onSettings() }
                .padding(horizontal = 12.dp, vertical = 8.dp),
        ) {
            BasicText("⚙", style = TextStyle(fontSize = 16.sp, color = KSub))
        }
        Spacer(Modifier.width(8.dp))
        Box(
            Modifier
                .clip(RoundedCornerShape(20.dp))
                .background(KCard)
                .clickable { onAbout() }
                .padding(horizontal = 14.dp, vertical = 8.dp),
        ) {
            BasicText("关于", style = TextStyle(fontSize = 13.sp, color = KSub))
        }
    }
}

@Composable
private fun SupportCard(state: WinRootState, runner: WinRootRunner) {
    val authorized = state.shizuku.contains("已授权")
    val title = when {
        authorized -> "Shizuku 已授权"
        state.shizuku.contains("未授权") -> "需要授权"
        else -> "未连接"
    }
    val subtitle = if (authorized) {
        "公开 App 层：UI / 设备检测 / Shizuku / 清理参考实现，不含服务器匹配与引擎。"
    } else {
        "点此授权 Shizuku；公开 App 层不连接服务器，也不执行提权。"
    }
    val accent = if (authorized) KGreen else KAmber
    val bg = if (authorized) KGreenBg else KAmberBg
    Box(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(26.dp))
            .background(bg)
            .clickable { if (!authorized) runner.requestShizuku() }
            .padding(horizontal = 20.dp, vertical = 12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                BasicText(
                    title,
                    style = TextStyle(fontSize = 26.sp, fontWeight = FontWeight.Bold, color = KText),
                )
                Spacer(Modifier.height(4.dp))
                BasicText(subtitle, style = TextStyle(fontSize = 13.sp, color = KSub))
            }
            Box(
                Modifier
                    .offset(x = 18.dp)
                    .size(84.dp),
            ) {
                StatusGlyph(ok = authorized, color = accent)
            }
        }
    }
}

@Composable
private fun StatusGlyph(ok: Boolean, color: Color) {
    Canvas(Modifier.fillMaxSize()) {
        val stroke = 6.dp.toPx()
        drawCircle(
            color = color.copy(alpha = 0.55f),
            radius = size.minDimension / 2 - stroke / 2,
            style = Stroke(width = stroke),
        )
        if (ok) {
            val path = Path().apply {
                moveTo(size.width * 0.28f, size.height * 0.52f)
                lineTo(size.width * 0.45f, size.height * 0.68f)
                lineTo(size.width * 0.74f, size.height * 0.35f)
            }
            drawPath(path, color, style = Stroke(width = stroke, cap = StrokeCap.Round))
        } else {
            drawLine(
                color = color,
                start = Offset(size.width * 0.5f, size.height * 0.30f),
                end = Offset(size.width * 0.5f, size.height * 0.58f),
                strokeWidth = stroke,
                cap = StrokeCap.Round,
            )
            drawCircle(
                color = color,
                radius = stroke * 0.8f,
                center = Offset(size.width * 0.5f, size.height * 0.72f),
            )
        }
    }
}

@Composable
private fun InfoCard(state: WinRootState) {
    GlassCard {
        InfoRow("设备", prettyDeviceName(state).ifBlank { "读取中…" })
        Spacer(Modifier.height(16.dp))
        InfoRow("内核", state.kernel.ifBlank { "读取中…" })
        Spacer(Modifier.height(16.dp))
        InfoRow("Shizuku", state.shizuku)
        Spacer(Modifier.height(16.dp))
        InfoRow("提权路线", state.exploitRoute)
        Spacer(Modifier.height(12.dp))
        BasicText(
            "公开 App 层不包含服务器匹配、引擎和资产下载；此处只展示本机信息。",
            style = TextStyle(fontSize = 11.sp, lineHeight = 17.sp, color = KSub),
        )
    }
}

private fun prettyDeviceName(state: WinRootState): String {
    val model = Build.MODEL.orEmpty()
    val mapped = when (model) {
        "AAK-AN00" -> "荣耀 WIN RT"
        "MTN-AN00" -> "荣耀 X70"
        else -> ""
    }
    if (mapped.isNotBlank()) return mapped
    return listOf(Build.MANUFACTURER.orEmpty(), model)
        .filter { it.isNotBlank() }
        .joinToString(" ")
}

@Composable
private fun InfoRow(label: String, value: String) {
    Column(Modifier.fillMaxWidth()) {
        BasicText(
            label,
            style = TextStyle(fontSize = 18.sp, fontWeight = FontWeight.Bold, color = KText),
        )
        Spacer(Modifier.height(4.dp))
        BasicText(
            value,
            style = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, color = KSub),
        )
    }
}

@Composable
private fun ClickableInfoRow(label: String, value: String, onClick: () -> Unit) {
    Row(
        Modifier
            .fillMaxWidth()
            .clickable { onClick() },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.weight(1f)) {
            InfoRow(label, value)
        }
        BasicText("›", style = TextStyle(fontSize = 25.sp, color = KSub))
    }
}


@Composable
private fun LinkText(text: String, onClick: () -> Unit) {
    BasicText(
        text,
        modifier = Modifier.clickable { onClick() },
        style = TextStyle(fontSize = 12.sp, color = KAccent),
    )
}

@Composable
private fun ControlsCard(state: WinRootState, runner: WinRootRunner) {
    val context = LocalContext.current
    var managerExpanded by remember { mutableStateOf(false) }
    val authorized = state.shizuku.contains("已授权")
    GlassCard {
        ClickableInfoRow(
            label = "管理器",
            value = state.manager.ifBlank { "未选择" },
            onClick = { managerExpanded = !managerExpanded },
        )
        AnimatedVisibility(
            visible = managerExpanded,
            enter = expandVertically() + fadeIn(),
            exit = shrinkVertically() + fadeOut(),
        ) {
            Column(
                Modifier.padding(top = 10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (state.managerOptions.isEmpty()) {
                    BasicText(
                        "未检测到适配的管理器",
                        style = TextStyle(fontSize = 12.sp, color = KAmber),
                    )
                    LinkText("KernelSU 官方 ↗") {
                        openUrl(context, "https://github.com/tiann/KernelSU/releases")
                    }
                    LinkText("SukiSU Nova ↗") {
                        openUrl(context, "https://github.com/SukiSU-Nova/SukiSU-Nova/releases")
                    }
                } else {
                    for (opt in state.managerOptions) {
                        val supported = runner.managerSupported(opt.pkg)
                        DarkOptionRow(
                            title = opt.label,
                            subtitle = when {
                                !supported -> runner.managerUnsupportedHint(opt.pkg)
                                opt.pkg == state.managerPkg -> "当前"
                                else -> null
                            },
                            selected = opt.pkg == state.managerPkg,
                            enabled = supported,
                            onClick = {
                                runner.selectManager(opt.pkg)
                                managerExpanded = false
                            },
                        )
                    }
                }
            }
        }
        if (state.managerHint.isNotEmpty()) {
            Spacer(Modifier.height(6.dp))
            BasicText(state.managerHint, style = TextStyle(fontSize = 10.sp, color = KAmber))
        }
        Spacer(Modifier.height(18.dp))
        CleanTempRow(
            authorized = authorized,
            cleaning = state.cleaning,
            onClick = { runner.cleanTemp() },
        )
    }
}

@Composable
private fun CleanTempRow(
    authorized: Boolean,
    cleaning: Boolean,
    onClick: () -> Unit,
) {
    val enabled = !cleaning
    Row(
        Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            BasicText(
                "清空 /data/local/tmp",
                style = TextStyle(fontSize = 17.sp, fontWeight = FontWeight.Bold, color = KText),
            )
            Spacer(Modifier.height(2.dp))
            BasicText(
                when {
                    cleaning -> "正在清空…"
                    !authorized -> "需要 Shizuku 授权"
                    else -> "清空 /data/local/tmp 目录（全部文件）"
                },
                style = TextStyle(fontSize = 12.sp, color = KSub),
            )
        }
        Box(
            Modifier
                .clip(RoundedCornerShape(16.dp))
                .background(if (enabled) KAccent else KDisabled)
                .clickable(enabled) { onClick() }
                .padding(horizontal = 16.dp, vertical = 8.dp),
        ) {
            BasicText(
                "清空",
                style = TextStyle(fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = Color.White),
            )
        }
    }
}

@Composable
private fun ToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onToggle: (Boolean) -> Unit,
) {
    Row(
        Modifier
            .fillMaxWidth()
            .clickable { onToggle(!checked) },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            BasicText(
                title,
                style = TextStyle(fontSize = 17.sp, fontWeight = FontWeight.Bold, color = KText),
            )
            Spacer(Modifier.height(2.dp))
            BasicText(subtitle, style = TextStyle(fontSize = 12.sp, color = KSub))
        }
        ToggleSwitch(checked = checked, onCheckedChange = onToggle)
    }
}

@Composable
private fun ToggleSwitch(checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    Box(
        Modifier
            .width(50.dp)
            .height(30.dp)
            .clip(RoundedCornerShape(15.dp))
            .background(if (checked) KAccent else KSwitchOff)
            .clickable { onCheckedChange(!checked) },
    ) {
        Box(
            Modifier
                .offset(x = if (checked) 23.dp else 3.dp, y = 3.dp)
                .size(24.dp)
                .clip(CircleShape)
                .background(Color.White),
        )
    }
}

@Composable
private fun DarkOptionRow(
    title: String,
    subtitle: String?,
    selected: Boolean,
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    val alpha = if (enabled) 1f else 0.45f
    Box(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(
                when {
                    !enabled -> KCard2.copy(alpha = 0.5f)
                    selected -> KAccent.copy(alpha = 0.22f)
                    else -> KCard2
                }
            )
            .clickable(enabled = enabled) { onClick() }
            .padding(horizontal = 12.dp, vertical = 10.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                BasicText(
                    title,
                    style = TextStyle(
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = KText.copy(alpha = alpha),
                    ),
                )
                if (subtitle != null) {
                    BasicText(
                        subtitle,
                        style = TextStyle(fontSize = 11.sp, color = KSub.copy(alpha = alpha)),
                    )
                }
            }
            if (selected && enabled) {
                BasicText("✓", style = TextStyle(fontSize = 16.sp, color = KAccent))
            }
        }
    }
}


@Composable
private fun LogSection(state: WinRootState, runner: WinRootRunner) {
    var expanded by remember { mutableStateOf(false) }
    GlassCard {
        Row(
            Modifier
                .fillMaxWidth()
                .clickable { expanded = !expanded },
            verticalAlignment = Alignment.CenterVertically,
        ) {
            BasicText(
                "运行日志",
                style = TextStyle(fontSize = 15.sp, fontWeight = FontWeight.Bold, color = KText),
            )
            Spacer(Modifier.weight(1f))
            Box(
                Modifier
                    .clip(RoundedCornerShape(12.dp))
                    .background(KAccent.copy(alpha = 0.16f))
                    .clickable { runner.exportLogs() }
                    .padding(horizontal = 8.dp, vertical = 4.dp),
            ) {
                BasicText("导出", style = TextStyle(fontSize = 11.sp, color = KAccent))
            }
            Spacer(Modifier.width(8.dp))
            BasicText("${state.logs.size} 行", style = TextStyle(fontSize = 12.sp, color = KSub))
            BasicText(if (expanded) "  ▴" else "  ▾", style = TextStyle(fontSize = 12.sp, color = KSub))
        }
        if (expanded) {
            Spacer(Modifier.height(8.dp))
            BasicText("导出目录：Download/KLDA", style = TextStyle(fontSize = 10.sp, color = KSub))
            Spacer(Modifier.height(8.dp))
            val scroll = rememberScrollState()
            LaunchedEffect(state.logs.size) { scroll.animateScrollTo(scroll.maxValue) }
            SelectionContainer {
                BasicText(
                    if (state.logs.isEmpty()) "暂无日志" else state.logs.joinToString("\n"),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 280.dp)
                        .verticalScroll(scroll),
                    style = TextStyle(
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = KSub,
                    ),
                )
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    followSystem: Boolean,
    darkMode: Boolean,
    onFollowSystemChange: (Boolean) -> Unit,
    onBack: () -> Unit,
) {
    Column(
        Modifier
            .fillMaxSize()
            .background(KBackground)
            .safeDrawingPadding()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier
                    .clip(RoundedCornerShape(12.dp))
                    .clickable { onBack() }
                    .padding(horizontal = 10.dp, vertical = 6.dp),
            ) {
                BasicText("← 返回", style = TextStyle(fontSize = 13.sp, color = KSub))
            }
        }
        Spacer(Modifier.height(6.dp))
        BasicText("设置", style = TextStyle(
            fontSize = 32.sp, fontWeight = FontWeight.Bold, color = KText))
        Spacer(Modifier.height(16.dp))
        GlassCard {
            BasicText("外观", style = TextStyle(
                fontSize = 15.sp, fontWeight = FontWeight.Bold, color = KText))
            Spacer(Modifier.height(4.dp))
            BasicText("主题与显示", style = TextStyle(fontSize = 11.sp, color = KSub))
            Spacer(Modifier.height(14.dp))
            ToggleRow(
                title = "跟随系统主题",
                subtitle = if (followSystem) {
                    "已开启：日间/夜间跟随系统设置"
                } else {
                    "已关闭：使用顶栏 ☀/☾ 手动切换"
                },
                checked = followSystem,
                onToggle = onFollowSystemChange,
            )
            Spacer(Modifier.height(14.dp))
            Box(
                Modifier
                    .clip(RoundedCornerShape(10.dp))
                    .background(KCard2)
                    .padding(horizontal = 10.dp, vertical = 6.dp),
            ) {
                BasicText(
                    if (followSystem) {
                        "当前：跟随系统 · ${if (darkMode) "夜间" else "日间"}"
                    } else {
                        "当前：手动 · ${if (darkMode) "夜间" else "日间"}"
                    },
                    style = TextStyle(fontSize = 11.sp, color = KSub),
                )
            }
        }
        Spacer(Modifier.height(12.dp))
        GlassCard {
            BasicText("提示", style = TextStyle(
                fontSize = 15.sp, fontWeight = FontWeight.Bold, color = KText))
            Spacer(Modifier.height(8.dp))
            BasicText(
                "开启“跟随系统主题”后，App 会随系统的深色模式自动切换；" +
                    "此时点击顶栏的 ☀/☾ 仍可手动切换，手动切换会自动关闭跟随系统。",
                style = TextStyle(fontSize = 12.sp, lineHeight = 18.sp, color = KSub),
            )
        }
        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun AboutScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val version = remember {
        try {
            val pi = context.packageManager.getPackageInfo(context.packageName, 0)
            "${pi.versionName} (${pi.longVersionCode})"
        } catch (_: Throwable) {
            "?"
        }
    }
    val logDir = remember {
        Environment.getExternalStorageDirectory().absolutePath + "/Download/KLDA/"
    }
    Column(
        Modifier
            .fillMaxSize()
            .background(KBackground)
            .safeDrawingPadding()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier
                    .clip(RoundedCornerShape(12.dp))
                    .clickable { onBack() }
                    .padding(horizontal = 10.dp, vertical = 6.dp),
            ) {
                BasicText("← 返回", style = TextStyle(fontSize = 13.sp, color = KSub))
            }
        }
        Spacer(Modifier.height(6.dp))
        BasicText("关于", style = TextStyle(
            fontSize = 32.sp, fontWeight = FontWeight.Bold, color = KText))
        Spacer(Modifier.height(16.dp))
        GlassCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Image(
                    painter = painterResource(R.drawable.ic_launcher_foreground),
                    contentDescription = "KLDA",
                    modifier = Modifier
                        .size(64.dp)
                        .clip(RoundedCornerShape(18.dp)),
                    contentScale = ContentScale.Crop,
                )
                Spacer(Modifier.width(14.dp))
                Column {
                    BasicText("KLDA", style = TextStyle(
                        fontSize = 26.sp, fontWeight = FontWeight.Bold, color = KText))
                    Spacer(Modifier.height(2.dp))
                    BasicText("临时 Root · 一键提权", style = TextStyle(
                        fontSize = 12.sp, color = KSub))
                    Spacer(Modifier.height(6.dp))
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .background(KCard2)
                            .padding(horizontal = 8.dp, vertical = 4.dp),
                    ) {
                        BasicText("版本 $version", style = TextStyle(
                            fontSize = 11.sp, color = KSub))
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                AboutChip("UI 参考", KGreenBg, KGreen)
                AboutChip("Shizuku", KAmberBg, KAmber)
                AboutChip("Apache-2.0", KAmberBg, KAmber)
            }
        }
        Spacer(Modifier.height(12.dp))
        GlassCard {
            BasicText("核心特性", style = TextStyle(
                fontSize = 15.sp, fontWeight = FontWeight.Bold, color = KText))
            Spacer(Modifier.height(12.dp))
            AboutFeature("UI 参考", "公开 App 层只保留 Compose UI、设备检测与 Shizuku 调用。")
            Spacer(Modifier.height(10.dp))
            AboutFeature("不含引擎", "服务器匹配、引擎、payload、KO 与 profile 不在公开仓库中。")
            Spacer(Modifier.height(10.dp))
            AboutFeature("可自建", "自建服务器和引擎的实现由使用者自行接入并承担授权责任。")
        }
        Spacer(Modifier.height(12.dp))
        GlassCard {
            BasicText("感谢", style = TextStyle(
                fontSize = 15.sp, fontWeight = FontWeight.Bold, color = KText))
            Spacer(Modifier.height(10.dp))
            PersonRow(R.drawable.avatar_aoki, "青木信史", "CVE-2026-99491 / 53361 / 99233 研究")
            Spacer(Modifier.height(10.dp))
            PersonRow(R.drawable.avatar_k, "K'", "HAPT 作者 · 帮助与支持")
            Spacer(Modifier.height(8.dp))
            BasicText("KernelSU / SukiSU Nova：GPL-3.0 上游项目", style = TextStyle(
                fontSize = 11.sp, color = KSub))
        }
        Spacer(Modifier.height(12.dp))
        GlassCard {
            BasicText("相关上游仓库", style = TextStyle(
                fontSize = 15.sp, fontWeight = FontWeight.Bold, color = KText))
            Spacer(Modifier.height(6.dp))
            for (repo in EXPLOIT_REPOS) {
                RepoRow(repo)
            }
            Spacer(Modifier.height(6.dp))
            BasicText(
                "本 App 层不包含服务器匹配、引擎、payload 或 profile；上游仓库仅作研究参考。",
                style = TextStyle(fontSize = 11.sp, lineHeight = 17.sp, color = KSub),
            )
        }
        Spacer(Modifier.height(12.dp))
        GlassCard {
            BasicText("免责声明", style = TextStyle(
                fontSize = 15.sp, fontWeight = FontWeight.Bold, color = KText))
            Spacer(Modifier.height(4.dp))
            BasicText("使用前请阅读", style = TextStyle(fontSize = 11.sp, color = KSub))
            Spacer(Modifier.height(8.dp))
            BasicText(
                "本 App 层是 UI / 设备检测 / Shizuku 参考实现，不包含漏洞利用引擎，" +
                    "不会执行提权；请勿将其用于未经授权的设备。",
                style = TextStyle(fontSize = 12.sp, lineHeight = 18.sp, color = KAmber),
            )
            Spacer(Modifier.height(6.dp))
            BasicText(DISCLAIMER, style = TextStyle(
                fontSize = 11.sp, lineHeight = 17.sp, color = KSub))
            Spacer(Modifier.height(6.dp))
            BasicText("日志目录：$logDir", style = TextStyle(
                fontSize = 11.sp, color = KSub))
        }
        Spacer(Modifier.height(12.dp))
        GlassCard {
            BasicText("版权与开源许可", style = TextStyle(
                fontSize = 15.sp, fontWeight = FontWeight.Bold, color = KText))
            Spacer(Modifier.height(6.dp))
            BasicText("KLDA © 2026 AOKAOKA · App 层源码以 Apache-2.0 许可", style = TextStyle(
                fontSize = 12.sp, color = KText))
            Spacer(Modifier.height(6.dp))
            BasicText(
                "第三方组件：\n" +
                    "• CVE-2026-99491：GPL-2.0\n" +
                    "• CVE-2026-53361：MPL-2.0\n" +
                    "• CVE-2026-99233：MPL-2.0\n" +
                    "• KernelSU / SukiSU Nova：GPL-3.0\n" +
                    "• ko_patch：MIT\n" +
                    "• AndroidX / Compose / Kotlin / Miuix / Shizuku：Apache-2.0\n" +
                    "• eddsa：CC0-1.0",
                style = TextStyle(fontSize = 11.sp, lineHeight = 18.sp, color = KSub),
            )
            Spacer(Modifier.height(6.dp))
            BasicText(
                "完整许可证文本见 assets/licenses/。App 层源码以 Apache-2.0 公开；" +
                    "引擎、payload、KO、ksud 和 profile 不在本仓库。",
                style = TextStyle(fontSize = 11.sp, lineHeight = 17.sp, color = KSub),
            )
        }
        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun AboutChip(text: String, bg: Color, fg: Color) {
    Box(
        Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(bg)
            .padding(horizontal = 8.dp, vertical = 5.dp),
    ) {
        BasicText(text, style = TextStyle(fontSize = 10.sp, color = fg))
    }
}

@Composable
private fun AboutFeature(title: String, desc: String) {
    Row(verticalAlignment = Alignment.Top) {
        Box(
            Modifier
                .padding(top = 5.dp)
                .size(6.dp)
                .clip(CircleShape)
                .background(KAccent),
        )
        Spacer(Modifier.width(10.dp))
        Column {
            BasicText(title, style = TextStyle(
                fontSize = 13.sp, fontWeight = FontWeight.Bold, color = KText))
            Spacer(Modifier.height(2.dp))
            BasicText(desc, style = TextStyle(
                fontSize = 11.sp, lineHeight = 17.sp, color = KSub))
        }
    }
}

@Composable
private fun PersonRow(avatarRes: Int, name: String, desc: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Image(
            painter = painterResource(avatarRes),
            contentDescription = name,
            modifier = Modifier
                .size(46.dp)
                .clip(CircleShape),
            contentScale = ContentScale.Crop,
        )
        Spacer(Modifier.width(12.dp))
        Column {
            BasicText(name, style = TextStyle(
                fontSize = 14.sp, fontWeight = FontWeight.Bold, color = KText))
            BasicText(desc, style = TextStyle(fontSize = 11.sp, color = KSub))
        }
    }
}

@Composable
private fun RepoRow(repo: Repo) {
    val context = LocalContext.current
    Row(
        Modifier
            .fillMaxWidth()
            .clickable { openUrl(context, repo.url) }
            .padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            BasicText(repo.name, style = TextStyle(
                fontSize = 13.sp, fontWeight = FontWeight.Bold, color = KText))
            BasicText(repo.desc, style = TextStyle(fontSize = 11.sp, color = KSub))
        }
        BasicText("↗", style = TextStyle(fontSize = 14.sp, color = KSub))
    }
}

private fun openUrl(context: Context, url: String) {
    try {
        context.startActivity(
            Intent(Intent.ACTION_VIEW, Uri.parse(url))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        )
    } catch (_: Throwable) {
    }
}

@Composable
private fun GlassCard(content: @Composable ColumnScope.() -> Unit) {
    Column(
        Modifier
            .fillMaxWidth()
            .animateContentSize()
            .clip(RoundedCornerShape(24.dp))
            .background(KCard)
            .padding(20.dp),
    ) {
        content()
    }
}
