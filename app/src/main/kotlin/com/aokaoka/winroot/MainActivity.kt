package com.aokaoka.winroot

import android.app.Activity
import android.content.ContentValues
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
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
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import rikka.shizuku.Shizuku
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.darkColorScheme
import top.yukonga.miuix.kmp.theme.lightColorScheme
import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.util.zip.ZipInputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private const val REQ_SHIZUKU = 1001
private const val PREFS_NAME = "winroot"
private const val KEY_MANAGER_PKG = "manager_pkg"
private const val KEY_SERVER_TOKEN = "server_token"
private const val KEY_SERVER_TOKEN_EXPIRES = "server_token_expires"
private const val KEY_CLAIM_CODE = "claim_code"
private const val KEY_CLAIM_EXPIRES = "claim_expires"
private const val KEY_AUTO_UPLOAD = "auto_upload"
private const val KEY_AUTO_ROUTE = "auto_route"
private const val KEY_SAFE_MODE = "safe_mode"
private const val KEY_DISCLAIMER_ACK = "disclaimer_ack"
private const val KEY_DARK_MODE = "dark_mode"
private const val KEY_THEME_FOLLOW_SYSTEM = "theme_follow_system"
private const val KSU_MANAGER_332_VERSION_CODE = 32767L

private val MANAGER_PACKAGES = listOf(
    "me.weishu.kernelsu",
    "com.sukisu.nova",
)

private val EXPLOIT_ROUTES = listOf(
    "CVE-2026-99491",
    "CVE-2026-143204",
    "CVE-2026-53361",
    "CVE-2026-99233",
    "CVE-2026-99235",
    "CVE-2026-99490",
    "CVE-2026-43499",
)

private fun routeStatusLabel(status: String): String = when (status) {
    "verified" -> "可用"
    "static" -> "适配完成"
    "experimental" -> "测试中"
    "disabled" -> "不可用"
    else -> status
}

private fun routeStatusRank(status: String): Int = when (status) {
    "verified" -> 0
    "static" -> 1
    "experimental" -> 2
    else -> 3
}

private fun routeBlockedByManager(
    kernel: String,
    managerPkg: String?,
    route: String,
): Boolean = (route == "CVE-2026-99491" || route == "CVE-2026-99233") &&
    managerPkg == "com.sukisu.nova" &&
    kernel.contains("g08de1e2b38ba")

private fun parseIsoMillis(value: String?): Long =
    try {
        if (value.isNullOrBlank()) 0L else java.time.Instant.parse(value).toEpochMilli()
    } catch (_: Throwable) {
        0L
    }

/** 非阻断提示：g160d 的 53361 + Nova 管理器注册成功率明显低于官方 KernelSU。 */
private fun managerRouteHint(
    kernel: String,
    managerPkg: String?,
    route: String,
): String? =
    if (route == "CVE-2026-53361" &&
        managerPkg == "com.sukisu.nova" &&
        kernel.contains("g160d27909d27")
    ) {
        "53361 建议官方 KernelSU（Nova 管理器注册成功率低）"
    } else null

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
    Repo("CVE-2026-99235", "tracefs hist field-var UAF", "https://github.com/Aoki-Shinshi/CVE-2026-99235"),
    Repo("CVE-2026-99490", "Wacom shared->pen UAF 写", "https://github.com/Aoki-Shinshi/CVE-2026-99490"),
    Repo("CVE-2026-143204", "TCP OOO-queue UAF（Use-After-Rebirth）", "https://github.com/AwesomeHyper/CVE-2026-143204"),
    Repo("KernelSU", "官方管理器 / ksud / 6.6 LKM", "https://github.com/tiann/KernelSU"),
    Repo("SukiSU Nova", "SukiSU Nova 分支", "https://github.com/SukiSU-Nova/SukiSU-Nova"),
)

private const val DISCLAIMER =
    "免责声明：本工具仅供本人自有设备的学习、研究与备份使用，禁止用于未经授权的设备或非法用途。" +
        "工具仅在内存中临时提权，不写入 boot 或分区；仍可能导致设备不稳定或数据丢失，请自行承担风险。" +
        "作者不对因使用本工具造成的任何直接或间接损失负责。请遵守当地法律法规。"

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

data class ServerRouteSummary(
    val id: String,
    val status: String,
)

data class WinRootState(
    val device: String = "",
    val kernel: String = "",
    val shortKernel: String = "",
    val route: String? = null,
    // 服务器匹配成功后按 release 生成的设备键，用于本地没有内置表的新内核。
    val serverRouteKey: String? = null,
    val exploitRoute: String = "CVE-2026-99491",
    // 自动跟随服务器推荐的路线；手动选择后关闭，偏好会持久化。
    val autoRoute: Boolean = true,
    val shizuku: String = "未连接",
    val root: String = "未检查",
    val suggestReboot: Boolean = false,
    val manager: String = "未选择",
    val managerPkg: String? = null,
    val managerOptions: List<ManagerOption> = emptyList(),
    val managerHint: String = "",
    val serverStatus: String = "未绑定",
    val online: Boolean = true,
    val serverKernel: String = "",
    val serverRoutes: List<ServerRouteSummary> = emptyList(),
    val recommendedRoute: String? = null,
    val serverError: String = "",
    val updateRequired: Boolean = false,
    val updateMessage: String = "",
    val latestVersionName: String = "",
    val inviteCode: String = "",
    val claimCode: String = "",
    val claimExpires: String = "",
    val claiming: Boolean = false,
    val serverToken: String? = null,
    val serverTokenExpires: String? = null,
    val autoUpload: Boolean = true,
    val safeMode: Boolean = false,
    val running: Boolean = false,
    val starting: Boolean = false,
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
    private val server = ServerClient(context)
    private val connectivity: ConnectivityManager? =
        context.getSystemService(ConnectivityManager::class.java)
    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = updateOnline(true)
        override fun onLost(network: Network) = updateOnline(isNetworkAvailable())
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            updateOnline(caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))
        }
    }
    private var serverMatch: ServerMatch? = null
    @Volatile private var deviceKeyEnsured = false
    private val deviceKeyLock = Any()
    private var lastVersionCheck = 0L
    private var lastRootProbeAt = 0L
    private var pendingRun = false
    private var pendingClean = false
    private var claimPollJob: Job? = null
    private var child: Process? = null
    private var lastRunRoute: String? = null
    private var runSeq = 0
    private var wakeLock: PowerManager.WakeLock? = null

    private val liveLock = Any()
    private var liveUri: Uri? = null
    private var livePfd: ParcelFileDescriptor? = null
    private var liveOut: FileOutputStream? = null
    private var liveStamp: String? = null
    private var liveName: String? = null

    init {
        Shizuku.addRequestPermissionResultListener { requestCode, grantResult ->
            if (requestCode != REQ_SHIZUKU) return@addRequestPermissionResultListener
            refresh()
            append("[shizuku] " + if (grantResult == PackageManager.PERMISSION_GRANTED) "权限已授予" else "权限被拒绝")
            if (grantResult == PackageManager.PERMISSION_GRANTED) {
                if (pendingRun) {
                    pendingRun = false
                    launchRun()
                }
                if (pendingClean) {
                    pendingClean = false
                    cleanTemp()
                }
            } else {
                pendingRun = false
                pendingClean = false
                state = state.copy(starting = false)
            }
        }
        refresh()
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val token = prefs.getString(KEY_SERVER_TOKEN, null)
        val savedClaim = prefs.getString(KEY_CLAIM_CODE, null).orEmpty()
        val savedClaimExpires = prefs.getString(KEY_CLAIM_EXPIRES, null).orEmpty()
        val savedClaimExpMs = parseIsoMillis(savedClaimExpires)
        val restoreClaim = token.isNullOrBlank() && savedClaim.isNotBlank() &&
            (savedClaimExpMs == 0L || savedClaimExpMs > System.currentTimeMillis())
        if (savedClaim.isNotBlank() && (!restoreClaim || !token.isNullOrBlank())) {
            prefs.edit().remove(KEY_CLAIM_CODE).remove(KEY_CLAIM_EXPIRES).apply()
        }
        state = state.copy(
            serverToken = token,
            serverTokenExpires = prefs.getString(KEY_SERVER_TOKEN_EXPIRES, null),
            autoUpload = prefs.getBoolean(KEY_AUTO_UPLOAD, true),
            autoRoute = prefs.getBoolean(KEY_AUTO_ROUTE, true),
            safeMode = prefs.getBoolean(KEY_SAFE_MODE, false),
            claimCode = if (restoreClaim) savedClaim else "",
            claimExpires = if (restoreClaim) savedClaimExpires else "",
            serverStatus = if (token.isNullOrBlank()) "未绑定" else "匹配中",
        )
        refreshServer()
        if (restoreClaim) {
            append("[server] 已恢复未完成的绑定码：$savedClaim，继续等待群内确认")
            startClaimPolling(savedClaim, savedClaimExpires)
        }
        connectivity?.let { manager ->
            runCatching { manager.registerDefaultNetworkCallback(networkCallback) }
        }
    }

    fun close() {
        connectivity?.let { manager ->
            runCatching { manager.unregisterNetworkCallback(networkCallback) }
        }
        scope.cancel()
        closeLiveFile(null)
    }

    fun refresh() {
        val osv = System.getProperty("os.version") ?: ""
        val online = isNetworkAvailable()
        // 本地表只保留最早内置的两个内核。新内核由服务器 /v1/match 决定，
        // 新增内核时不需要改这里，也就不需要重新构建 App。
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
        } catch (t: Throwable) {
            "未连接"
        }
        val short = osv.substringBefore("-abogki").ifEmpty { osv }
        val options = installedManagerOptions()
        val persisted = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_MANAGER_PKG, null)
        val expectedManagers = expectedManagerPackages(route, state.exploitRoute)
        fun managerFits(pkg: String) = expectedManagers.isEmpty() || pkg in expectedManagers
        val manualSelected = (state.managerPkg ?: persisted)
            ?.takeIf { p -> options.any { it.pkg == p && managerFits(p) } }
        // 只有一个适配管理器时自动识别并选中；同时装了两个则保留手动选择。
        // 内核没有对应 KO 分支的管理器不参与自动选择（例如 g264 只有官方分支）。
        val selected = manualSelected ?: options.singleOrNull { managerFits(it.pkg) }?.pkg
        state = state.copy(
            device = "${Build.MANUFACTURER} ${Build.MODEL}",
            kernel = osv,
            shortKernel = short,
            route = route,
            online = online,
            shizuku = shizuku,
            manager = options.firstOrNull { it.pkg == selected }?.label ?: "未选择",
            managerPkg = selected,
            managerOptions = options,
            managerHint = managerMismatchHint(route, selected, options),
        )
        if (!online) {
            // 离线时立即清掉匹配结果，执行按钮必须保持不可点击。
            serverMatch = null
            state = state.copy(
                serverStatus = "连接失败",
                serverRoutes = emptyList(),
                recommendedRoute = null,
                serverRouteKey = null,
                serverError = "网络不可用",
            )
        }
        if (shizuku.contains("已授权") && !state.running) {
            // init 与 onResume 会连续触发 refresh；3 秒内只探测一次，避免日志重复。
            val now = System.currentTimeMillis()
            if (now - lastRootProbeAt > 3000L) {
                lastRootProbeAt = now
                scope.launch {
                    withContext(Dispatchers.IO) { checkRootInternal() }
                }
            }
        }
        if (!state.running && !state.serverToken.isNullOrBlank()) {
            refreshServer()
        }
        if (!state.running) {
            checkForUpdate()
        }
        if (!state.running && state.serverToken.isNullOrBlank() && state.claimCode.isNotBlank()) {
            resumeClaimPolling()
        }
    }

    private fun resumeClaimPolling() {
        val code = state.claimCode
        if (code.isBlank() || !state.serverToken.isNullOrBlank()) return
        val expires = state.claimExpires
        val expMs = parseIsoMillis(expires)
        if (expMs != 0L && expMs <= System.currentTimeMillis()) {
            clearPendingClaim(code, "绑定码已过期，请重新获取")
            return
        }
        if (claimPollJob?.isActive == true) return
        append("[server] 继续等待绑定码 $code 的群内确认")
        startClaimPolling(code, expires)
    }

    private fun persistClaim(code: String, expires: String) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_CLAIM_CODE, code)
            .putString(KEY_CLAIM_EXPIRES, expires)
            .apply()
    }

    private fun clearPendingClaim(code: String?, message: String? = null) {
        val target = code ?: return
        if (state.claimCode == target) {
            state = state.copy(claimCode = "", claimExpires = "", claiming = false)
        }
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (prefs.getString(KEY_CLAIM_CODE, null) == target) {
            prefs.edit().remove(KEY_CLAIM_CODE).remove(KEY_CLAIM_EXPIRES).apply()
        }
        if (!message.isNullOrBlank()) append("[server] $message")
    }

    private fun checkForUpdate() {
        val now = System.currentTimeMillis()
        if (now - lastVersionCheck < 5 * 60 * 1000L) return
        lastVersionCheck = now
        scope.launch {
            try {
                val info = withContext(Dispatchers.IO) { server.appVersion() }
                val current = server.appVersionCode()
                if (current < info.minSupportedCode) {
                    state = state.copy(
                        updateRequired = true,
                        updateMessage = info.message,
                        latestVersionName = info.latestName,
                    )
                } else if (state.updateRequired) {
                    state = state.copy(
                        updateRequired = false,
                        updateMessage = "",
                        latestVersionName = "",
                    )
                }
            } catch (_: Throwable) {
                // 离线或版本接口不可达时不弹更新框；运行门槛另有网络检查。
            }
        }
    }

    fun setAutoUpload(enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_AUTO_UPLOAD, enabled).apply()
        state = state.copy(autoUpload = enabled)
        append("[log] 自动上传日志 ${if (enabled) "开启" else "关闭"}")
    }

    fun setSafeMode(enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_SAFE_MODE, enabled).apply()
        state = state.copy(safeMode = enabled)
        append("[log] 安全模式 ${if (enabled) "开启" else "关闭"}")
    }

    fun claimBinding() {
        if (!state.serverToken.isNullOrBlank() || state.claiming) return
        val existing = state.claimCode
        if (existing.isNotBlank()) {
            val expMs = parseIsoMillis(state.claimExpires)
            if (expMs == 0L || expMs > System.currentTimeMillis()) {
                resumeClaimPolling()
                return
            }
            clearPendingClaim(existing)
        }
        state = state.copy(claiming = true, serverError = "")
        scope.launch {
            append("[server] 正在获取绑定码…")
            try {
                val (code, expires) = withContext(Dispatchers.IO) {
                    server.claimStart()
                }
                val exp = expires ?: ""
                state = state.copy(claimCode = code, claimExpires = exp, claiming = false)
                persistClaim(code, exp)
                append("[server] 绑定码：$code；在群里直接发送这 6 位（不用 @）")
                append("[server] 机器人处理后 App 会自动完成绑定，请保持 App 打开")
                if (exp.isNotBlank()) append("[server] 绑定码有效期至 $exp")
                startClaimPolling(code, exp)
            } catch (t: Throwable) {
                val reason = matchErrorText(t.message ?: t.toString())
                state = state.copy(serverError = reason, claiming = false)
                append("[server] 获取绑定码失败: $reason")
            }
        }
    }

    /** 获取绑定码后轮询：机器人在群里绑好，App 自动取码并兑换。 */
    private fun startClaimPolling(claimCode: String, expires: String = "") {
        claimPollJob?.cancel()
        claimPollJob = scope.launch {
            val expMs = parseIsoMillis(expires)
            val deadline = if (expMs > System.currentTimeMillis()) {
                expMs
            } else {
                System.currentTimeMillis() + 10 * 60 * 1000L
            }
            while (isActive && System.currentTimeMillis() < deadline) {
                delay(2_000)
                if (state.claimCode != claimCode) return@launch
                val status = try {
                    withContext(Dispatchers.IO) { server.claimStatus(claimCode) }
                } catch (e: CancellationException) {
                    throw e
                } catch (t: Throwable) {
                    val message = t.message ?: ""
                    if (message.contains("claim_expired") ||
                        message.contains("claim_used") ||
                        message.contains("claim_invalid")
                    ) {
                        clearPendingClaim(claimCode, "绑定码已失效，请点「获取绑定码」重新获取")
                        return@launch
                    }
                    continue
                }
                if (status.status == "bound") {
                    val invite = status.inviteCode
                    if (invite.isNullOrBlank()) {
                        append("[server] 服务器返回的绑定结果缺少绑定凭证，请联系管理员")
                        return@launch
                    }
                    state = state.copy(inviteCode = invite)
                    append("[server] 机器人已完成绑定，正在自动完成绑定…")
                    redeemInvite()
                    return@launch
                }
            }
            if (isActive && state.claimCode == claimCode) {
                clearPendingClaim(claimCode, "绑定码等待超时，请重新获取")
            }
        }
    }

    fun redeemInvite() {
        val code = state.inviteCode.trim()
        if (code.isEmpty()) {
            append("[server] 请先获取绑定码")
            return
        }
        scope.launch {
            state = state.copy(serverStatus = "绑定中", serverError = "")
            append("[server] 正在完成绑定…")
            try {
                val (token, expires) = withContext(Dispatchers.IO) {
                    server.redeem(code, server.appVersionCode())
                }
                context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                    .edit()
                    .putString(KEY_SERVER_TOKEN, token)
                    .putString(KEY_SERVER_TOKEN_EXPIRES, expires)
                    .remove(KEY_CLAIM_CODE)
                    .remove(KEY_CLAIM_EXPIRES)
                    .apply()
                claimPollJob?.cancel()
                claimPollJob = null
                serverMatch = null
                state = state.copy(
                    serverToken = token,
                    serverTokenExpires = expires,
                    serverStatus = "已绑定",
                    serverError = "",
                    inviteCode = "",
                    claimCode = "",
                    claimExpires = "",
                    claiming = false,
                )
                append("[server] 绑定成功")
                refreshServer()
            } catch (t: Throwable) {
                val message = t.message ?: t.toString()
                val tooOld = message.contains("app_version_too_old")
                val reason = matchErrorText(message)
                state = state.copy(
                    serverStatus = "绑定失败",
                    serverError = reason,
                    updateRequired = tooOld || state.updateRequired,
                    updateMessage = if (tooOld) {
                        "检测到新版本，当前版本已不再支持使用。请更新后再使用。"
                    } else {
                        state.updateMessage
                    },
                )
                append("[server] 绑定失败: $reason")
            }
        }
    }

    /**
     * KLDA API 每天 00:00-08:00（北京时间）停机；这个判断只用于把
     * HTTP 502/连接失败翻译成用户能看懂的原因，不改变实际匹配逻辑。
     */
    private fun inKldaMaintenanceWindow(): Boolean {
        // 服务端 2026-12-06 已取消 00:00-08:00 维护窗口，避免夜间把连接错误误报成维护。
        return false
    }

    /** 把服务器/网络的原始错误翻译成明确的匹配失败原因。 */
    private fun matchErrorText(raw: String): String {
        val message = raw.trim()
        val lower = message.lowercase()
        val http = Regex("""HTTP\s*(\d{3})""", RegexOption.IGNORE_CASE)
            .find(message)?.groupValues?.getOrNull(1)?.toIntOrNull()
        val suffix = if (http != null) "（HTTP $http）" else ""
        fun maintenanceOr(generic: String): String =
            if (inKldaMaintenanceWindow()) {
                "每日 00:00–08:00（北京时间）服务维护，08:00 后自动恢复；当前无法匹配"
            } else {
                generic
            }
        return when {
            lower.contains("claim_required") ->
                "请先在 KLDA App 绑定页点「获取绑定码」，再在群里直接发送这 6 位绑定码"
            lower.contains("claim_invalid") || lower.contains("claim_expired") || lower.contains("claim_used") ->
                "绑定码无效或已过期，请在 App 里重新获取"
            lower.contains("invite_bound_to_other_device") ->
                "绑定码已绑定其他设备；请在申请时的设备上操作，或重新获取绑定码"
            lower.contains("apk_signer") ->
                "当前 APK 未通过官方签名校验，请安装官方版本（改包/重签版会被服务器拒绝）"
            lower.contains("apk_hash_mismatch") ->
                "当前 APK 未通过服务器白名单（版本过旧或不是官方包），请更新后再试$suffix"
            lower.contains("app_version_too_old") ->
                "当前版本已停止支持，请更新到最新版后再试"
            lower.contains("fingerprint_mismatch") ->
                "内核指纹不匹配：系统可能更新过，服务器还没有这个 build 的适配"
            lower.contains("unsupported_kernel") ->
                "服务器没有这个内核的适配路线：${state.kernel.ifBlank { "当前内核" }}"
            lower.contains("rate_limited") || http == 429 ->
                "请求过于频繁，请稍后再试$suffix"
            lower.contains("invalid_invite") || lower.contains("invite_invalid") ->
                "绑定已失效。请在 App 点「获取绑定码」重新绑定"
            lower.contains("invite_expired") ->
                "绑定已过期。请在 App 点「获取绑定码」重新绑定"
            lower.contains("invite_exhausted") || lower.contains("invite_used") ->
                "绑定已失效（换手机/恢复出厂后常见）。请在 App 点「获取绑定码」重新绑定"
            lower.contains("device_revoked") ->
                "设备绑定已撤销。请在 App 点「获取绑定码」重新绑定"
            lower.contains("device_signature") || lower.contains("device_key") ||
                lower.contains("invalid_device_key") ->
                "设备签名校验失败。请先确认系统时间准确；仍失败请在 App 点「获取绑定码」重新绑定"
            lower.contains("invalid_token") || lower.contains("unauthorized") ||
                (lower.contains("token") && lower.contains("invalid")) ->
                "设备绑定已失效。请在 App 点「获取绑定码」重新绑定"
            lower.contains("no_route") || lower.contains("route_disabled") ||
                lower.contains("disabled") ->
                "这个内核的提权路线暂未开放"
            http == 502 || http == 503 || http == 504 ||
                lower.contains("bad gateway") || lower.contains("service unavailable") ||
                lower.contains("gateway timeout") ->
                maintenanceOr("服务器暂不可用$suffix（API 可能未启动或网关错误），请稍后再试")
            http == 426 -> "当前版本过旧，服务器拒绝服务，请更新"
            http == 403 -> "服务器拒绝访问（可能绑定状态、APK 哈希或设备异常）$suffix"
            lower.contains("connection reset") || lower.contains("broken pipe") ||
                lower.contains("unexpected end of stream") ->
                maintenanceOr("网络连接被重置，请重试或切换网络")
            lower.contains("failed to connect") || lower.contains("connectexception") ||
                lower.contains("timeout") || lower.contains("timed out") ||
                lower.contains("unable to resolve host") ||
                lower.contains("network is unreachable") ->
                maintenanceOr("无法连接服务器（网络或服务不可达），请检查网络后再试")
            else -> if (message.isBlank()) "匹配失败：服务器未返回原因" else "匹配失败：$message"
        }
    }

    fun refreshServer() {
        val token = state.serverToken
        if (!isNetworkAvailable()) {
            serverMatch = null
            val next = state.copy(
                online = false,
                serverStatus = "连接失败",
                serverRoutes = emptyList(),
                recommendedRoute = null,
                serverRouteKey = null,
                serverError = "网络不可用",
            )
            state = next.copy(
                managerHint = managerMismatchHint(
                    next.route, next.managerPkg, next.managerOptions, next.exploitRoute,
                ),
            )
            return
        }
        if (token.isNullOrBlank()) {
            state = state.copy(
                online = true,
                serverStatus = "未绑定",
                serverRoutes = emptyList(),
                recommendedRoute = null,
                serverRouteKey = null,
                serverError = "",
            )
            return
        }
        if (state.running) return
        scope.launch {
            state = state.copy(online = true, serverStatus = "匹配中", serverError = "")
            try {
                if (!deviceKeyEnsured) {
                    // 老 token 首次升级：把 Keystore 公钥补登记到服务器。
                    // 启动时可能有多个 refreshServer 并发，必须单飞；否则两个
                    // 协程并发生成同一个 Keystore 别名，会出现一个请求用旧键
                    // 签名、服务端却已登记新键的竞态。
                    withContext(Dispatchers.IO) {
                        synchronized(deviceKeyLock) {
                            if (!deviceKeyEnsured) {
                                server.ensureDeviceKey(token)
                                deviceKeyEnsured = true
                            }
                        }
                    }
                }
                val osv = System.getProperty("os.version") ?: ""
                val match = withContext(Dispatchers.IO) {
                    server.match(
                        token = token,
                        release = osv,
                        fingerprint = Build.FINGERPRINT ?: "",
                        appVersion = server.appVersionCode(),
                    )
                }
                serverMatch = match
                val routes = match.routes.map { ServerRouteSummary(it.id, it.status) }
                val recommended = match.recommended
                val blocked = { id: String ->
                    routeBlockedByManager(match.release, state.managerPkg, id)
                }
                val desired = when {
                    state.autoRoute -> autoPreferredRoute(routes, recommended, blocked)
                        ?: state.exploitRoute.takeIf { id ->
                            !blocked(id) && routes.any { it.id == id }
                        }
                        ?: routes.firstOrNull { it -> !blocked(it.id) }?.id
                        ?: routes.first().id
                    routes.any { it.id == state.exploitRoute } && !blocked(state.exploitRoute) ->
                        state.exploitRoute
                    else -> routes.firstOrNull { !blocked(it.id) }?.id ?: routes.first().id
                }
                val next = state.copy(
                    online = true,
                    serverStatus = "已连接",
                    serverKernel = match.device.ifBlank { match.release },
                    serverRoutes = routes,
                    recommendedRoute = recommended,
                    serverError = "",
                    exploitRoute = desired,
                    serverRouteKey = routeKeyFor(match.release),
                )
                state = next.copy(
                    managerHint = managerMismatchHint(
                        next.route, next.managerPkg, next.managerOptions, desired,
                    ),
                )
                append("[server] 匹配 ${match.device.ifBlank { match.release }} · " +
                    match.routes.joinToString("、") { "${it.id}(${routeStatusLabel(it.status)})" })
                if (state.autoRoute) {
                    val note = if (recommended != null && recommended != desired) {
                        "（服务器推荐 $recommended）"
                    } else ""
                    append("[server] 自动选择路线：$desired$note")
                }
            } catch (t: Throwable) {
                serverMatch = null
                val message = t.message ?: t.toString()
                val tooOld = message.contains("app_version_too_old")
                val reason = matchErrorText(message)
                val next = state.copy(
                    online = isNetworkAvailable(),
                    serverStatus = "连接失败",
                    serverRoutes = emptyList(),
                    recommendedRoute = null,
                    serverRouteKey = null,
                    serverError = reason,
                    updateRequired = tooOld || state.updateRequired,
                    updateMessage = if (tooOld) {
                        "检测到新版本，当前版本已不再支持使用。请更新后再使用。"
                    } else {
                        state.updateMessage
                    },
                )
                state = next.copy(
                    managerHint = managerMismatchHint(
                        next.route, next.managerPkg, next.managerOptions, next.exploitRoute,
                    ),
                )
                append("[server] 匹配失败: $reason")
            }
        }
    }

    private fun isNetworkAvailable(): Boolean {
        val manager = connectivity ?: return false
        return try {
            val network = manager.activeNetwork ?: return false
            val caps = manager.getNetworkCapabilities(network) ?: return false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        } catch (_: Throwable) {
            false
        }
    }

    private fun updateOnline(online: Boolean) {
        scope.launch {
            if (state.online == online) return@launch
            if (!online) {
                state = state.copy(online = false)
                if (!state.running) {
                    serverMatch = null
                    val next = state.copy(
                        serverStatus = "连接失败",
                        serverRoutes = emptyList(),
                        recommendedRoute = null,
                        serverRouteKey = null,
                        serverError = "网络不可用",
                    )
                    state = next.copy(
                        managerHint = managerMismatchHint(
                            next.route, next.managerPkg, next.managerOptions, next.exploitRoute,
                        ),
                    )
                }
            } else {
                state = state.copy(online = true)
                if (!state.running && !state.serverToken.isNullOrBlank()) {
                    refreshServer()
                }
            }
        }
    }

    fun clearServer() {
        val token = state.serverToken
        if (token.isNullOrBlank()) {
            clearLocalBinding()
            return
        }
        append("[server] 正在解除绑定…")
        scope.launch {
            try {
                withContext(Dispatchers.IO) { server.unbind(token) }
                clearLocalBinding()
                append("[server] 已解除绑定")
            } catch (t: Throwable) {
                val message = t.message ?: t.toString()
                when {
                    message.contains("unbind_locked") ->
                        append("[server] 绑定未满 24 小时，暂时不能解绑")
                    message.contains("invalid_token") || message.contains("token_expired") -> {
                        clearLocalBinding()
                        append("[server] 本地绑定已清除（服务器令牌已失效）")
                    }
                    else -> append("[server] 解绑失败：$message")
                }
            }
        }
    }

    private fun clearLocalBinding() {
        claimPollJob?.cancel()
        claimPollJob = null
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_SERVER_TOKEN)
            .remove(KEY_SERVER_TOKEN_EXPIRES)
            .remove(KEY_CLAIM_CODE)
            .remove(KEY_CLAIM_EXPIRES)
            .apply()
        serverMatch = null
        val next = state.copy(
            serverToken = null,
            serverTokenExpires = null,
            serverStatus = "未绑定",
            serverKernel = "",
            serverRoutes = emptyList(),
            recommendedRoute = null,
            serverRouteKey = null,
            serverError = "",
            claimCode = "",
            claimExpires = "",
            claiming = false,
        )
        state = next.copy(
            managerHint = managerMismatchHint(
                next.route, next.managerPkg, next.managerOptions, next.exploitRoute,
            ),
        )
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

    fun start() {
        if (!SignatureCheck.isOfficial(context)) {
            append("[security] 非官方签名，已禁止执行")
            return
        }
        if (state.running) {
            stop()
            return
        }
        if (state.starting) {
            append("[run] 正在准备提权，请稍候")
            return
        }
        if (!isNetworkAvailable()) {
            append("[server] 网络不可用，已禁止执行")
            updateOnline(false)
            return
        }
        if (!canRun(state)) {
            append("[server] 内核未匹配或服务器不可达，已禁止执行")
            refreshServer()
            return
        }
        try {
            if (!Shizuku.pingBinder()) {
                append("[shizuku] 未连接，请先启动 Shizuku")
                return
            }
            if (Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
                pendingRun = true
                state = state.copy(starting = true)
                append("[shizuku] 请求权限…")
                Shizuku.requestPermission(REQ_SHIZUKU)
                return
            }
        } catch (t: Throwable) {
            append("[shizuku] 调用失败: $t")
            return
        }
        launchRun()
    }

    private fun launchRun() {
        // Snapshot the selected route: the user may change the selector while
        // the run is being prepared.  Every decision in this run (match, asset
        // download, script branch, log upload) must use the route that was
        // selected when the run started, never the live UI state.
        val runRoute = state.exploitRoute
        lastRunRoute = runRoute
        val seq = ++runSeq
        state = state.copy(starting = true)
        var started = false
        try {
        // 下载资产前再检查一次：离线或内核未匹配时绝不启动提权引擎。
        if (!SignatureCheck.isOfficial(context)) {
            append("[security] 非官方签名，已禁止执行")
            return
        }
        if (!isNetworkAvailable()) {
            append("[server] 网络不可用，已禁止执行")
            updateOnline(false)
            return
        }
        if (!canRun(state)) {
            append("[server] 内核未匹配或服务器不可达，已禁止执行")
            refreshServer()
            return
        }
        // 内置内核用本地短键，其余内核用服务器 match 生成的键作为 staging 目录名。
        val route = state.route ?: state.serverRouteKey ?: return
        val token = state.serverToken
        val match = serverMatch
        if (token.isNullOrBlank() || match == null) {
            append("[server] 请先绑定服务器并等待匹配完成")
            refreshServer()
            return
        }
        val serverRoute = match.routes.firstOrNull { it.id == runRoute }
        if (serverRoute == null) {
            append("[server] 服务器没有 $runRoute 的可用路线")
            return
        }
        // 外置套件路线（assets.kit）声明所需管理器，但绝不代装；没装就由脚本报错退出。
        val kitRef = serverRoute.payload.optJSONObject("assets")?.optJSONObject("kit")
        val kitRoute = kitRef != null
        if (!kitRoute && (state.managerPkg == null ||
                state.managerOptions.none { it.pkg == state.managerPkg })) {
            append("[manager] 请先手动选择管理器")
            return
        }
        val chosenManager = state.managerPkg
        if (!kitRoute && chosenManager != null && !managerSupported(chosenManager)) {
            append("[manager] ${managerUnsupportedHint(chosenManager)}")
            return
        }
        if (kitRoute) {
            append("[manager] 外置套件路线：使用已安装的管理器，套件不代装")
        }
        // 98260 一旦 PARKED，本次开机就不能再跑；标记放应用外部私有目录，
        // 避免被 /data/local/tmp 的清理动作带走。
        if (runRoute == "CVE-2026-98260" && parkedThisBoot()) {
            append("[run] 本次开机 98260 已 PARKED，必须重启后再跑")
            state = state.copy(suggestReboot = true)
            toast("上次 98260 已 PARKED，请先重启")
            return
        }
        state = state.copy(running = true, starting = false, suggestReboot = false)
        started = true
        acquireWakeLock()
        try {
            beginLiveSession(route)
        } catch (t: Throwable) {
            append("[log] 实时日志创建失败: $t")
        }
        append("[run] 路线 $runRoute · 设备 $route · 管理器 " +
            (if (kitRoute) "按套件声明使用已安装管理器" else state.manager))
        if (state.managerHint.isNotEmpty()) append("[manager] ${state.managerHint}")
        // 测试者不再需要干等：跑满 3 分钟仍无结果时，自动把当前 live 日志
        // 作为 snapshot 上传一次（不停止引擎，不影响最终结果上传）。
        scope.launch {
            delay(3 * 60 * 1000L)
            if (state.running && seq == runSeq) {
                append("[snapshot] 已运行 3 分钟，自动上传当前日志")
                uploadRunLog(snapshot = true)
            }
        }
        var kitManagerPkg: String? = null
        val runAssetsDir = File(context.cacheDir, "run-assets")
        scope.launch {
            var exportOk = false
            try {
                withContext(Dispatchers.IO) {
                    val base = context.getExternalFilesDir(null)
                        ?: throw IllegalStateException("没有外部文件目录")
                    val stage = File(base, "winroot")
                    stage.deleteRecursively()
                    if (!stage.mkdirs() && !stage.isDirectory) {
                        throw IllegalStateException("无法创建 staging 目录")
                    }
                    // 运行票据 TTL 1 小时，且设备重绑会让旧票失效；下载前重新
                    // 匹配一次。注意 manifest 里的 sha256/size 是“用该次匹配票据
                    // 加密后的密文”，所以新票必须配新 manifest：整体换用新匹配，
                    // 匹配失败才回退到旧匹配（旧票+旧 manifest 仍然自洽）。
                    val refreshed = runCatching {
                        server.match(
                            token,
                            System.getProperty("os.version") ?: "",
                            Build.FINGERPRINT ?: "",
                            server.appVersionCode(),
                        )
                    }.getOrNull()
                    if (refreshed != null) serverMatch = refreshed
                    val activeMatch = refreshed ?: match
                    val activeRoute = activeMatch.routes.firstOrNull { it.id == runRoute }
                        ?: serverRoute
                    val activeKitRef = activeRoute.payload.optJSONObject("assets")
                        ?.optJSONObject("kit") ?: kitRef
                    val assets = activeRoute.payload.getJSONObject("assets")
                    // 服务器签发的资产只在本次运行内落地，运行结束即删除，
                    // 不保留可复用的明文缓存。
                    runAssetsDir.deleteRecursively()
                    runAssetsDir.mkdirs()
                    File(context.filesDir, "server-assets").deleteRecursively()
                    fun fetchAsset(ref: JSONObject): File {
                        val sha = ref.getString("sha256")
                        val size = ref.getLong("size")
                        val url = ref.getString("url")
                        val plainSha = ref.optString("plain_sha256").takeIf { it.isNotBlank() }
                        val plainSize = ref.optLong("plain_size", size)
                        val enc = ref.optJSONObject("enc")
                        val cacheKey = plainSha ?: sha
                        return server.downloadAsset(
                            token, url, File(runAssetsDir, cacheKey), sha, size,
                            plainSha, plainSize, enc, activeMatch.ticket,
                        )
                    }
                    // 引擎与配套脚本由服务器下发（App 不再内置），解压到对应
                    // 路线目录；运行结束随 runAssetsDir 一起删除。
                    val engineRef = assets.optJSONObject("engine")
                    fun stageEngine(dest: File) {
                        val ref = engineRef ?: throw IllegalStateException(
                            "服务器没有 $runRoute 的引擎包，请重新匹配"
                        )
                        dest.mkdirs()
                        unzipTo(fetchAsset(ref), dest)
                    }
                    val script: String
                    if (activeKitRef != null) {
                        append("[stage] 外置套件：下载 kit…")
                        val kitZip = fetchAsset(activeKitRef)
                        val kitDir = File(stage, "kit")
                        kitDir.mkdirs()
                        unzipTo(kitZip, kitDir)
                        val meta = JSONObject(File(kitDir, "kit.json").readText())
                        val engine = meta.optString("engine")
                        if (engine != "jdy98260") {
                            throw IllegalStateException("不支持的套件引擎: $engine")
                        }
                        val kitPkg = meta.optString("manager_pkg")
                        if (kitPkg != "me.weishu.kernelsu" && kitPkg != "com.sukisu.nova") {
                            throw IllegalStateException("套件管理器不受支持（只做官方 KernelSU / SukiSU Nova）: $kitPkg")
                        }
                        val managerLabel = meta.optString("manager_label", kitPkg)
                        // 套件路线要求指定管理器；没装就不要启动引擎，直接给出可执行的提示。
                        if (runCatching {
                                context.packageManager.getPackageInfo(kitPkg, 0)
                            }.isFailure) {
                            throw IllegalStateException(
                                "此路线需要先安装 $managerLabel（$kitPkg）；App 不会代装，请安装后重试"
                            )
                        }
                        kitManagerPkg = kitPkg
                        append("[stage] kit=$engine manager=$managerLabel($kitManagerPkg)")
                        script = buildScriptJdyKit(stage, kitManagerPkg ?: "")
                    } else {
                    val selectedPkg = state.managerPkg!!
                    val managerIdentities = resolveManagerIdentities()
                        .filter { it.pkg == selectedPkg }
                    val selectedManager = managerIdentities.firstOrNull()
                    if (managerIdentities.isNotEmpty()) {
                        append("[manager] 注册所选管理器: " +
                            managerIdentities.joinToString("、") {
                                "${it.pkg}(uid ${it.appid})"
                            })
                    } else {
                        append("[manager] 未找到所选管理器，无法注册")
                    }
                    append("[stage] 下载服务器资产…")
                    val branch = managerBranch(selectedPkg)
                    append("[stage] manager=$selectedPkg branch=$branch")
                    managerRouteHint(state.kernel, selectedPkg, runRoute)?.let {
                        append("[stage] 提示：$it")
                    }
                    // GT g08de 的 99491 Nova 会 KSU_SYSCALL_BROKEN；99233 的 Nova
                    // 通用 KO 在 GT 上 execve 会 -ENOSYS。官方 KernelSU 已验证可用。
                    if (runRoute == "CVE-2026-99491" &&
                        state.kernel.contains("g08de1e2b38ba") &&
                        selectedPkg == "com.sukisu.nova") {
                        throw IllegalStateException(
                            "荣耀 GT（g08de）上 SukiSU Nova 与 99491 不兼容，请改用官方 KernelSU"
                        )
                    }
                    if (runRoute == "CVE-2026-99233" &&
                        state.kernel.contains("g08de1e2b38ba") &&
                        selectedPkg == "com.sukisu.nova") {
                        throw IllegalStateException(
                            "荣耀 GT（g08de）上 99233 请改用官方 KernelSU，并在整机重启后再跑"
                        )
                    }

                    val profileRef = assets.getJSONObject("profile")
                    val koObject = assets.getJSONObject("ko")
                    val managerKsuInfo = if (branch == "official") managerVersionInfo(selectedPkg) else null
                    val legacyKsuManager = managerKsuInfo != null &&
                        managerKsuInfo.first in 1 until KSU_MANAGER_332_VERSION_CODE
                    val useLegacyOfficialKo = legacyKsuManager && koObject.has("official_legacy")
                    val symsRef = if (useLegacyOfficialKo && assets.has("syms_legacy")) {
                        assets.getJSONObject("syms_legacy")
                    } else {
                        assets.getJSONObject("syms")
                    }
                    val koRef = if (useLegacyOfficialKo) {
                        koObject.getJSONObject("official_legacy")
                    } else {
                        koObject.optJSONObject(branch)
                            ?: throw IllegalStateException("服务器没有 $branch 分支的 KO")
                    }
                    if (managerKsuInfo != null) {
                        val koMode = when {
                            useLegacyOfficialKo -> "3.3.1 兼容 KO"
                            legacyKsuManager -> "现有 KO（无旧版专用资产）"
                            else -> "当前 KO"
                        }
                        append("[stage] KernelSU 管理器 " +
                            "${managerKsuInfo.second} (${managerKsuInfo.first}) → $koMode")
                    }
                    val ksudRef = assets.optJSONObject("ksud")?.optJSONObject(branch)
                        ?: throw IllegalStateException("服务器没有 $branch 分支的 ksud")
                    val ksudFile = fetchAsset(ksudRef)
                    ksudFile.copyTo(File(stage, "ksud"), overwrite = true)
                    append("[stage] 管理器 ksud 就绪 branch=$branch")
                    val profileFile = fetchAsset(profileRef)
                    val symsFile = fetchAsset(symsRef)
                    val koFile = fetchAsset(koRef)
                    val revision = serverRoute.payload
                        .optJSONObject("route")?.optInt("revision", 0) ?: 0
                    append("[stage] 服务器资产就绪 route=${serverRoute.id} revision=$revision")

                    if (runRoute == "CVE-2026-53361") {
                        val d53361 = File(stage, "53361")
                        if (!d53361.mkdirs() && !d53361.isDirectory) {
                            throw IllegalStateException("无法创建 53361 staging 目录")
                        }
                        stageEngine(d53361)
                        profileFile.copyTo(File(d53361, "profile"), overwrite = true)
                        val routeDir = File(stage, route)
                        if (!routeDir.mkdirs() && !routeDir.isDirectory) {
                            throw IllegalStateException("无法创建 $route staging 目录")
                        }
                        symsFile.copyTo(File(routeDir, "syms"), overwrite = true)
                        koFile.copyTo(File(routeDir, "ksu.ko"), overwrite = true)
                        append("[stage] 53361 profile=profile")
                        script = buildScript53361(
                            stage,
                            route,
                            "profile",
                            selectedPkg,
                            selectedManager?.certSize ?: 0,
                            selectedManager?.certHash ?: "",
                            state.safeMode,
                        )
                    } else if (runRoute == "CVE-2026-99233") {
                        val d99233 = File(stage, "99233")
                        if (!d99233.mkdirs() && !d99233.isDirectory) {
                            throw IllegalStateException("无法创建 99233 staging 目录")
                        }
                        stageEngine(d99233)
                        profileFile.copyTo(File(d99233, "profile"), overwrite = true)
                        symsFile.copyTo(File(d99233, "syms"), overwrite = true)
                        koFile.copyTo(File(d99233, "kernelsu.ko"), overwrite = true)
                        ksudFile.copyTo(File(d99233, "ksud"), overwrite = true)
                        append("[stage] 99233 profile=profile manager=$selectedPkg")
                        script = buildScript99233(
                            stage,
                            state.kernel,
                            selectedPkg,
                            selectedManager?.certSize ?: 0,
                            selectedManager?.certHash ?: "",
                            state.safeMode,
                        )
                    } else if (runRoute == "CVE-2026-99235") {
                        val d99235 = File(stage, "99235")
                        if (!d99235.mkdirs() && !d99235.isDirectory) {
                            throw IllegalStateException("无法创建 99235 staging 目录")
                        }
                        stageEngine(d99235)
                        profileFile.copyTo(File(d99235, "99235.profile"), overwrite = true)
                        symsFile.copyTo(File(d99235, "99235-syms.txt"), overwrite = true)
                        koFile.copyTo(File(d99235, "manager.ko"), overwrite = true)
                        ksudFile.copyTo(File(d99235, "ksud"), overwrite = true)
                        append("[stage] 99235 profile=99235.profile manager=$selectedPkg")
                        script = buildScript99235(stage, state.kernel)
                    } else if (runRoute == "CVE-2026-99490") {
                        val d99490 = File(stage, "99490")
                        if (!d99490.mkdirs() && !d99490.isDirectory) {
                            throw IllegalStateException("无法创建 99490 staging 目录")
                        }
                        stageEngine(d99490)
                        if (File(d99490, "exp99490").isFile) {
                            append("[stage] 99490 g160 AVC 页写引擎 manager=$selectedPkg")
                            script = buildScript99490G160(stage, selectedPkg)
                        } else if (File(d99490, "hb99490-payload.txt").isFile &&
                                   File(d99490, "run-99490.sh").isFile &&
                                   File(d99490, "cve99490").isFile) {
                            profileFile.copyTo(File(d99490, "99490.profile"), overwrite = true)
                            symsFile.copyTo(File(d99490, "99490-syms.txt"), overwrite = true)
                            koFile.copyTo(File(d99490, "manager.ko"), overwrite = true)
                            ksudFile.copyTo(File(d99490, "ksud"), overwrite = true)
                            append("[stage] 99490 g554 AVC 页写引擎 manager=$selectedPkg")
                            script = buildScript99490G554(
                                stage,
                                state.kernel,
                                selectedPkg,
                                selectedManager?.certSize ?: 0,
                                selectedManager?.certHash ?: "",
                            )
                        } else {
                            profileFile.copyTo(File(d99490, "99490.profile"), overwrite = true)
                            symsFile.copyTo(File(d99490, "99490-syms.txt"), overwrite = true)
                            koFile.copyTo(File(d99490, "manager.ko"), overwrite = true)
                            ksudFile.copyTo(File(d99490, "ksud"), overwrite = true)
                            append("[stage] 99490 profile=99490.profile manager=$selectedPkg")
                            script = buildScript99490(stage, state.kernel)
                        }
                    } else if (runRoute == "CVE-2026-98260") {
                        val d98260 = File(stage, "98260")
                        if (!d98260.mkdirs() && !d98260.isDirectory) {
                            throw IllegalStateException("无法创建 98260 staging 目录")
                        }
                        stageEngine(d98260)
                        ksudFile.copyTo(File(d98260, "ksud"), overwrite = true)
                        profileFile.copyTo(File(d98260, "98260.profile"), overwrite = true)
                        symsFile.copyTo(
                            File(d98260, "ko-syms-${state.kernel}.txt"),
                            overwrite = true,
                        )
                        koFile.copyTo(File(d98260, "kernelsu.ko"), overwrite = true)
                        append("[stage] 98260 syms=ko-syms-${state.kernel}.txt " +
                            "manager=$selectedPkg")
                        script = buildScript98260(stage, state.kernel)
                    } else {
                        stageEngine(stage)
                        profileFile.copyTo(File(stage, "profile"), overwrite = true)
                        symsFile.copyTo(File(stage, "syms"), overwrite = true)
                        koFile.copyTo(File(stage, "ksu.ko"), overwrite = true)
                        // 飞坤 CGA KO 未获再分发授权，已移除；官方分支改用服务器
                        // 下发的官方 KO。g08de/x70 上它可能不是 CGA 版本，失败时
                        // 请改用 SukiSU Nova。
                        // g08de / x70 上官方 CGA KO 跳过 sucompat（L6a SKIPPED），
                        // 改用飞坤的用户态 su（su_lkm + overlay，不依赖 sucompat）。
                        // g264 官方 KO 自带 su_compat，暂不启用。
                        val suOverlay = (state.kernel.contains("g08de1e2b38ba") ||
                            state.kernel.contains("gaaa383620ebf")) &&
                            branch == "official"
                        if (suOverlay) {
                            val suDir = File(stage, "su")
                            if (!File(suDir, "su_lkm").isFile) {
                                throw IllegalStateException(
                                    "引擎包缺少 su overlay 文件，请重新匹配"
                                )
                            }
                            append("[stage] 官方 KernelSU 用户态 su overlay 已准备")
                        }
                        script = buildScript(stage, route, managerIdentities, suOverlay, state.safeMode)
                    }
                    }
                    append("[run] 引擎启动")
                    // 上一次失败/中断可能留下引擎子进程或 uhid fd，后续 run 的
                    // 锚点会选中旧节点读不到事件；按 comm 精确清理后再启动。
                    val prelude = "pkill -9 -x exp99491 cve99490 cve99233 cve99235 " +
                        "cve53361 exp53361 magicroot 2>/dev/null || true; sleep 0.5\n" +
                        "if [ -e /sys/module/kernelsu_lkm ] || [ -e /sys/module/kernelsu ] || " +
                        "   grep -qE '^(kernelsu|kernelsu_lkm) ' /proc/modules 2>/dev/null; then\n" +
                        "  echo '[precheck] 当前 boot 已加载 kernelsu 模块；请重启手机后再跑'\n" +
                        "  exit 9\n" +
                        "fi\n"
                    val process = newShizukuProcess(arrayOf("sh", "-c", prelude + script))
                    child = process
                    var managerRegistered = false
                    var managerFailed = false
                    var engineSawRoot = false
                    var safeModeHandledByEngine = false
                    var syscallBroken = false
                    var ksuHardFail = false
                    var engineLeakFailed = false
                    var parkedMarked = false
                    var precheckKeyring53361 = false
                    var precheckSelinux53361 = false
                    var ksudCopyFailed = false
                    var runTempDir: String? = null
                    BufferedReader(InputStreamReader(process.inputStream, StandardCharsets.UTF_8)).use { reader ->
                        var line: String?
                        while (reader.readLine().also { line = it } != null) {
                            val text = line!!
                            append("[OUT] $text")
                            if (!precheckSelinux53361 &&
                                text.contains("HB53361_SELINUX=not_permissive")
                            ) {
                                precheckSelinux53361 = true
                                append("[precheck] 53361 SELinux 未进入 permissive，利用链无法开始；请重启手机后再试，或改用 99491")
                            }
                            if (!precheckKeyring53361 &&
                                text.contains("add_key(cve53361b") &&
                                (text.contains("errno=13") || text.contains("errno=122"))
                            ) {
                                precheckKeyring53361 = true
                                append("[warn] 53361 密钥环预检告警（add_key errno=13/122），引擎会继续尝试；若最终失败请重启后再试")
                            }
                            if (!ksudCopyFailed && text.contains("cannot copy staged ksud")) {
                                ksudCopyFailed = true
                                append("[warn] ksud 无法写入 /data/adb（errno=13）；请重启手机后再试")
                            }
                            if (text.startsWith("WRAP dir=")) {
                                runTempDir = text.removePrefix("WRAP dir=").trim()
                            }
                            if (!parkedMarked &&
                                (text.contains("PARKED=1") || text.contains("parked_zombie"))) {
                                parkedMarked = true
                                markParkedThisBoot()
                                append("[guard] 98260 已 PARKED；本次开机禁止重跑（重启后自动解除）")
                            }
                            if (text.contains("KSU_MANAGER_CROWNED=") ||
                                text.contains("manager already crowned") ||
                                text.contains("manager crown rc=0") ||
                                text.contains("manager extension add: ok") ||
                                text.contains("manager registered via extension") ||
                                text.contains("manager registered via legacy ioctls") ||
                                text.contains("manager registered after install") ||
                                text.contains("HB53361_MANAGER=crowned") ||
                                text.contains("HB99233_MANAGER_ADD=ok") ||
                                text.contains("HB99233_SU=ok") ||
                                text.contains("HB99233_POST_DONE=1") ||
                                text.contains("HB_MANAGER=ok") ||
                                text.contains("AVC_LOAD loaded=true") ||
                                text.contains("HB99490_DONE=1") ||
                                text.contains("KIT_ROOTED") ||
                                text.contains("KSU_LOAD=OK") ||
                                text.contains("KIT_DONE")) {
                                managerRegistered = true
                            }
                            if (text.contains("context=u:r:ksu:s0") ||
                                text.contains("uid=0(root)")) {
                                engineSawRoot = true
                            }
                            // HB53361_MANAGER=uncertain 表示 manager add 已 rc=0 且 list 能查到，
                            // 只是 dmesg 里没抓到 "Crowning manager:" 行；管理器实际可用，
                            // 不能算失败（否则会误导用户去换管理器）。
                            if (text.contains("HB53361_MANAGER=fail") ||
                                text.contains("HB_MANAGER=fail") ||
                                text.contains("manager_module_mismatch") ||
                                text.contains("manager_lib_not_found") ||
                                text.contains("[!] ksu: manager registration failed") ||
                                text.contains("manager crown rc=-1") ||
                                text.contains("[!] ksu: manager crown failed")) {
                                managerFailed = true
                            }
                            if (text.contains("KSU_SYSCALL_BROKEN=1")) {
                                syscallBroken = true
                                ksuHardFail = true
                            }
                            if (text.contains("KSU_DONE rc=-1")) {
                                ksuHardFail = true
                            }
                            if (text.contains("KASLR leak failed") ||
                                text.contains("no evdev node for anchor") ||
                                text.contains("no event for report") ||
                                text.contains("leakprof anchor failed") ||
                                text.contains("uhid anchor leak failed") ||
                                text.contains("no MSC_SERIAL")) {
                                engineLeakFailed = true
                            }
                            if (text.contains("HB53361_SAFE_MODE=") ||
                                text.contains("HB99233_SAFE_MODE=")) {
                                safeModeHandledByEngine = true
                            }
                        }
                    }
                    val rc = try {
                        process.waitFor()
                    } catch (t: Throwable) {
                        append("[run] 等待引擎退出失败: ${t.message ?: t}；Shizuku 可能已断开，请重启后再试")
                        -1
                    }
                    append("[run] exit=$rc")
                    // 引擎明确报错（syscall 钩子损坏或 KSU_DONE rc=-1）时，
                    // 即使输出里出现过 u:r:ksu:s0 也不能算 root。
                    if (ksuHardFail) engineSawRoot = false
                    if (syscallBroken) {
                        append("[run] 内核 syscall 钩子异常，已尝试卸载模块；可切换其他路线再试，或重启手机后再跑" +
                            if (state.managerPkg == "com.sukisu.nova") {
                                "；SukiSU Nova 在此内核上可能不兼容，可改用官方 KernelSU"
                            } else "")
                        withContext(Dispatchers.Main) {
                            state = state.copy(root = "钩子异常", suggestReboot = true)
                        }
                        toast("内核钩子异常，可切换其他路线或重启后再试")
                    } else {
                    // 引擎在泄漏阶段就失败时不会加载任何模块；此时后置
                    // ksud debug su 若成功，只可能是上一轮遗留的模块，不能算本轮 root。
                    val leakFailedPreWrite = engineLeakFailed && !engineSawRoot && rc != 0
                    if (leakFailedPreWrite) {
                        append("[run] 引擎在泄漏阶段失败，本轮未加载模块；不计 root")
                    }
                    val rooted = checkRootInternal(managerRegistered, engineSawRoot) && !leakFailedPreWrite
                    if (rooted) {
                        val postKsud = if (runRoute == "CVE-2026-99490" ||
                            runRoute == "CVE-2026-143204"
                        ) {
                            restoreEnforcingAfterRun(runTempDir)
                        } else null
                        forceDisableSelinuxHide(postKsud)
                        if (!safeModeHandledByEngine) {
                            applySafeMode(state.safeMode)
                        } else if (state.safeMode) {
                            append("[safe] 引擎已处理安全模式")
                        }
                        append("[run] 完成；可以打开管理器")
                        if (managerFailed && !managerRegistered) {
                            append("[manager] 官方管理器注册失败；管理器可能不加载，建议重启或改用 SukiSU Nova")
                        }
                        if (managerRegistered) {
                            val pkg = if (kitRoute) kitManagerPkg else state.managerPkg
                            if (pkg != null) {
                                try {
                                    openManagerPackage(pkg)
                                    append("[manager] 已自动打开 $pkg")
                                } catch (t: Throwable) {
                                    append("[manager] 自动打开失败: $t")
                                }
                            }
                        }
                    } else if (rc == 0) {
                        append("[run] 完成，但未检测到 root；可切换其他路线后再试（提示需重启时请先重启）")
                        withContext(Dispatchers.Main) {
                            state = state.copy(suggestReboot = true)
                        }
                        toast("未检测到 root，可切换其他路线或重启后再试")
                    } else {
                        append("[run] 失败；可切换其他路线后再试，或重启手机后再跑并把日志发我")
                        withContext(Dispatchers.Main) {
                            state = state.copy(suggestReboot = true)
                        }
                        toast("提权未成功，可切换其他路线或重启后再试")
                    }
                    }
                }
                exportOk = if (liveUri != null) true else autoSaveLogs()
            } catch (t: Throwable) {
                val chainText = buildString {
                    var c: Throwable? = t
                    while (c != null) {
                        append(c.message ?: c.javaClass.simpleName)
                        append(' ')
                        c = c.cause
                    }
                }
                if (chainText.contains("InvocationTargetException") ||
                    chainText.contains("DeadObjectException") ||
                    chainText.contains("binder haven't been received") ||
                    chainText.contains("Shizuku")
                ) {
                    append("[run] 异常: Shizuku 已断开或未响应（重启 Shizuku 后再试）")
                } else {
                    append("[run] 异常: $t；可切换其他路线后再试")
                }
                exportOk = if (liveUri != null) true else autoSaveLogs()
            } finally {
                // 先做跑后清理，让清理结果进入日志和上传内容；再结束 live 会话。
                // 服务器签发的资产不留在设备上：运行副本、外部 staging、
                // 一次性下载目录和旧版明文缓存都在这里清掉。
                withContext(NonCancellable + Dispatchers.IO) {
                    try {
                        cleanInternal(postRun = true)
                    } catch (_: Throwable) {
                    }
                    runCatching { runAssetsDir.deleteRecursively() }
                    runCatching {
                        context.getExternalFilesDir(null)?.let {
                            File(it, "winroot").deleteRecursively()
                        }
                    }
                    runCatching {
                        File(context.filesDir, "server-assets").deleteRecursively()
                    }
                }
                finishLiveSession(exportOk)
                uploadRunLog()
                child = null
                releaseWakeLock()
                state = state.copy(running = false, starting = false)
            }
        }
        } finally {
            if (!started) state = state.copy(starting = false)
        }
    }

    /** 53361 的 chain2 失败会打几百行 attempt；上传前按 10:1 采样，保留所有
     *  summary/FAIL/关键标记，减少传输量但不丢诊断信息。 */
    private fun compactLogLines(lines: List<String>): List<String> {
        val out = ArrayList<String>(lines.size)
        var attemptSeen = 0
        var credleakSeen = 0
        for (line in lines) {
            val t = line.trim()
            // 53361 credleak 会逐个打印几十到上千个 kmalloc 候选（日志 1713
            // 单次 1393 行），上传时按 50:1 采样；关键阶段标记不受影响。
            if (t.contains("[credleak] cand ")) {
                credleakSeen++
                if (credleakSeen % 50 == 1) out.add(line)
                continue
            }
            if (t.contains("[chain2] attempt ") || t.contains("[chain2] safe gate ") ||
                t.contains("[chain2] safe layout ") || t.contains("[chain2] live OOB probe ") ||
                t.contains("[chain2] purge watch ") || t.contains("[chain2] MSG_OOB ")) {
                attemptSeen++
                if (attemptSeen % 10 == 1) out.add(line)
                continue
            }
            if (t.contains("summary") || t.contains("FAIL") || t.contains("HB53361_") ||
                t.contains("[key]") || t.contains("[run]") || t.contains("[root]")) {
                attemptSeen = 0
            }
            out.add(line)
        }
        return out
    }

    private fun uploadRunLog(snapshot: Boolean = false, force: Boolean = false) {
        if (!force && !state.autoUpload) return
        val token = state.serverToken ?: return
        val text = compactLogLines(state.logs).joinToString("\n")
        if (text.isBlank() || state.logs.size < 2) return
        val kernel = state.kernel
        val route = lastRunRoute ?: state.exploitRoute
        val manager = state.managerPkg ?: ""
        val result = when {
            snapshot -> "snapshot"
            state.root == "已就绪" -> "rooted"
            else -> "not_rooted"
        }
        val body = if (snapshot) "[snapshot] 运行中快照\n$text" else text
        scope.launch {
            try {
                val id = withContext(Dispatchers.IO) {
                    server.uploadLog(
                        token = token,
                        logText = body,
                        kernelRelease = kernel,
                        route = route,
                        managerPkg = manager,
                        appVersion = server.appVersionCode(),
                        result = result,
                    )
                }
                if (id > 0) {
                    append(if (snapshot) "[server] 当前日志已上传 #$id" else "[server] 运行日志已上传 #$id")
                }
            } catch (t: Throwable) {
                append("[server] 运行日志上传失败: ${t.message ?: t}")
            }
        }
    }

    /** 运行中手动上传当前 live 日志；不受自动上传开关影响。 */
    fun uploadCurrentLog() {
        if (!state.running) {
            toast("当前没有运行中的任务")
            return
        }
        if (state.serverToken.isNullOrBlank()) {
            toast("未绑定服务器，无法上传")
            return
        }
        append("[server] 手动上传当前日志…")
        uploadRunLog(snapshot = true, force = true)
    }

    fun stop() {
        try {
            child?.destroy()
            child = null
        } catch (_: Throwable) {
        }
        releaseWakeLock()
        append("[run] 用户已停止；如无 root 变更可重启后重试")
        state = state.copy(running = false, starting = true)
    }

    private fun acquireWakeLock() {
        try {
            val pm = context.getSystemService(Context.POWER_SERVICE) as PowerManager
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "KLDA:chain").apply {
                setReferenceCounted(false)
                acquire(10 * 60 * 1000L)
            }
        } catch (_: Throwable) {
        }
    }

    private fun releaseWakeLock() {
        try {
            wakeLock?.takeIf { it.isHeld }?.release()
        } catch (_: Throwable) {
        }
        wakeLock = null
    }

    private suspend fun checkRootInternal(
        managerRegistered: Boolean = false,
        engineSawRoot: Boolean = false,
    ): Boolean {
        if (engineSawRoot) {
            withContext(Dispatchers.Main) {
                state = state.copy(root = "已就绪", suggestReboot = false)
            }
            append("[root] 引擎输出已确认 root（u:r:ksu:s0）")
            return true
        }
        return try {
            val cmd = "K=/data/adb/ksud; [ -x \"\$K\" ] || K=/data/local/tmp/klda-ksud; " +
                "[ -x \"\$K\" ] || K=/data/local/tmp/ksud; [ -x \"\$K\" ] || K=/data/local/tmp/ksud99490; " +
                "[ -x \"\$K\" ] || K=/data/local/tmp/winroot/ksud; " +
                "export LD_LIBRARY_PATH=/data/adb/ksu/lib64:/data/adb/ksu/lib; " +
                "if [ -x \"\$K\" ]; then " +
                "printf 'id; getenforce; exit\\n' | \"\$K\" debug su 2>&1; " +
                "elif command -v su >/dev/null 2>&1; then su -c 'id; getenforce' 2>&1; " +
                "else getenforce 2>&1; echo \"ctx=$(cat /proc/self/attr/current 2>/dev/null)\"; fi"
            // Some kernels/module states make Shizuku's PATH lookup fail with
            // ENOSYS ("Cannot run program \"sh\"") after the LKM is live.
            // Try the absolute shell first, then the historical relative name.
            val process = try {
                newShizukuProcess(arrayOf("/system/bin/sh", "-c", cmd))
            } catch (_: Throwable) {
                newShizukuProcess(arrayOf("sh", "-c", cmd))
            }
            val text = process.inputStream.bufferedReader(StandardCharsets.UTF_8).readText().trim()
            try {
                process.waitFor()
            } catch (_: Throwable) {
            }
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
            if (!ready && text.contains("could not retrieve kernelsu driver fd")) {
                append("[manager] 取不到 KernelSU 驱动 fd；请重启后再试，或改用官方 KernelSU")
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

    /** 99490 的 SELinux 阶段会打开 permissive；跑后用仍在的 ksud 恢复 Enforcing。 */
    private fun restoreEnforcingAfterRun(tempDir: String?): File? {
        // 99490 的临时目录由 Shizuku shell（uid 2000）以 0700 创建，App 进程
        // 自身 File.isFile 看不到里面的 ksud（1764 日志误报找不到）。改为在
        // shell 内按候选路径查找并执行，和 forceDisableSelinuxHide 一致。
        val hintPath = tempDir?.let { File(it, "ksud").absolutePath.replace("'", "'\\''") }
        val hint = if (hintPath != null) "K='$hintPath'; " else "K=''; "
        return try {
            val cmd = hint +
                "if [ ! -x \"\$K\" ]; then K=/data/adb/ksud; " +
                "[ -x \"\$K\" ] || K=/data/local/tmp/klda-ksud; " +
                "[ -x \"\$K\" ] || K=/data/local/tmp/ksud; " +
                "[ -x \"\$K\" ] || K=/data/local/tmp/ksud99490; " +
                "[ -x \"\$K\" ] || K=/data/local/tmp/ksud-cleanroom; " +
                "[ -x \"\$K\" ] || K=/data/local/tmp/winroot/ksud; " +
                "if [ ! -x \"\$K\" ]; then for P in /data/local/tmp/winroot-*/ksud; " +
                "do [ -x \"\$P\" ] && { K=\"\$P\"; break; }; done; fi; fi; " +
                "export LD_LIBRARY_PATH=/data/adb/ksu/lib64:/data/adb/ksu/lib; " +
                "if [ -x \"\$K\" ]; then " +
                "printf 'getenforce; setenforce 1; getenforce; exit\\n' | \"\$K\" debug su 2>&1; " +
                "elif command -v su >/dev/null 2>&1; then su -c 'getenforce; setenforce 1; getenforce' 2>&1; " +
                "else getenforce 2>&1; setenforce 1 2>&1; getenforce 2>&1; fi"
            val process = newShizukuProcess(arrayOf("sh", "-c", cmd))
            val out = process.inputStream.bufferedReader(StandardCharsets.UTF_8).readText().trim()
            process.waitFor()
            val lines = out.lines().map { it.trim() }.filter { it.isNotEmpty() }
            val tail = lines.takeLast(2).joinToString(" → ").ifEmpty { "无输出" }
            append("[selinux] 跑后状态: $tail")
            if (lines.lastOrNull()?.contains("Enforcing") != true) {
                append("[selinux] 未能恢复 Enforcing；建议重启后再试")
            }
            tempDir?.let { File(it, "ksud") }
        } catch (t: Throwable) {
            append("[selinux] 跑后 Enforcing 恢复异常: $t")
            tempDir?.let { File(it, "ksud") }
        }
    }

    /** 路线脚本固定传 0；跑后再兜底把 selinux_hide 置 0，避免旧脚本默认开启。 */
    private fun forceDisableSelinuxHide(ksudHint: File? = null) {
        val value = "0"
        val hint = if (ksudHint != null) {
            "K='${ksudHint.absolutePath.replace("'", "'\\''")}'; "
        } else {
            "K=''; "
        }
        val cmd = hint +
                "if [ ! -x \"\$K\" ]; then " +
                "K=/data/adb/ksud; [ -x \"\$K\" ] || K=/data/local/tmp/klda-ksud; " +
                "[ -x \"\$K\" ] || K=/data/local/tmp/ksud; [ -x \"\$K\" ] || K=/data/local/tmp/ksud99490; " +
                "[ -x \"\$K\" ] || K=/data/local/tmp/ksud-cleanroom; [ -x \"\$K\" ] || K=/data/local/tmp/winroot/ksud; " +
                "if [ ! -x \"\$K\" ]; then for P in /data/local/tmp/winroot-*/ksud; do [ -x \"\$P\" ] && { K=\"\$P\"; break; }; done; fi; fi; " +
                "export LD_LIBRARY_PATH=/data/adb/ksu/lib64:/data/adb/ksu/lib; " +
                "if [ -x \"\$K\" ]; then " +
                "printf '%s\\nexit\\n' \"\$K feature set selinux_hide $value\" | \"\$K\" debug su 2>&1; " +
                "printf '%s\\nexit\\n' \"\$K feature get selinux_hide\" | \"\$K\" debug su 2>&1; " +
                "else SU=/data/adb/ksu/bin/su; [ -x \"\$SU\" ] || SU=su; " +
                "\"\$SU\" -c 'K=/data/adb/ksud; " +
                "for P in /data/adb/ksu/bin/ksud /data/local/tmp/klda-ksud /data/local/tmp/ksud " +
                "/data/local/tmp/ksud99490 /data/local/tmp/ksud-cleanroom /data/local/tmp/winroot/ksud; " +
                "do [ -x \"\$K\" ] || K=\"\$P\"; done; " +
                "if [ ! -x \"\$K\" ]; then for P in /data/local/tmp/winroot-*/ksud; " +
                "do [ -x \"\$P\" ] && { K=\"\$P\"; break; }; done; fi; " +
                "export LD_LIBRARY_PATH=/data/adb/ksu/lib64:/data/adb/ksu/lib; " +
                "if [ -x \"\$K\" ]; then " +
                "printf \"%s\\nexit\\n\" \"\$K feature set selinux_hide $value\" | \"\$K\" debug su 2>&1; " +
                "printf \"%s\\nexit\\n\" \"\$K feature get selinux_hide\" | \"\$K\" debug su 2>&1; " +
                "else ksud feature set selinux_hide $value 2>&1; fi' 2>&1; fi"
        try {
            val process = newShizukuProcess(arrayOf("sh", "-c", cmd))
            val out = process.inputStream.bufferedReader(StandardCharsets.UTF_8)
                .readText().trim()
            process.waitFor()
            append("[selinux] 关闭 SELinux 隐藏: " + out.replace("\n", " | "))
        } catch (t: Throwable) {
            append("[selinux] 关闭 SELinux 隐藏失败: $t")
        }
    }

    private fun applySafeMode(enabled: Boolean) {
        if (!enabled) return
        val inner = "n=0; for m in /data/adb/modules/*/; do [ -d \"\$m\" ] || continue; " +
                "touch \"\${m}disable\" 2>/dev/null && n=\$((n+1)); done; " +
                "echo \"safe mode: \$n module(s) disabled\""
        val cmd = "SU=/data/adb/ksu/bin/su; [ -x \"\$SU\" ] || SU=su; " +
                "\"\$SU\" -c '$inner' 2>&1"
        try {
            val process = newShizukuProcess(arrayOf("sh", "-c", cmd))
            val out = process.inputStream.bufferedReader(StandardCharsets.UTF_8)
                .readText().trim()
            process.waitFor()
            append("[safe] ${out.replace("\n", " | ")}")
        } catch (t: Throwable) {
            append("[safe] 切换失败: $t")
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

    private fun exportLogsInternal(snapshot: WinRootState, auto: Boolean = false) {
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        val name = "klda-$stamp.log"
        val text = buildString {
            appendLine("KLDA ${appVersionString()}")
            appendLine("exported=${SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())}")
            appendLine("device=${snapshot.device}")
            appendLine("kernel=${snapshot.kernel}")
            appendLine("exploit=${snapshot.exploitRoute}")
            appendLine("device_route=${snapshot.route ?: snapshot.serverRouteKey ?: "unsupported"}")
            appendLine("manager=${snapshot.manager} (${snapshot.managerPkg ?: "?"})")
            appendLine("manager_mode=manual")
            appendLine("manager_hint=${snapshot.managerHint.ifEmpty { "-" }}")
            appendLine("shizuku=${snapshot.shizuku}")
            appendLine("root=${snapshot.root}")
            appendLine("---- logs ----")
            append(snapshot.logs.joinToString("\n"))
            appendLine()
        }
        val path = writeLogToDownloads(name, text)
        val verb = if (auto) "已自动保存" else "已导出"
        append("[export] $verb: $path")
        toast("日志${verb}到 Download/KLDA/$name")
    }

    private suspend fun autoSaveLogs(): Boolean {
        return try {
            val snapshot = state
            withContext(Dispatchers.IO) { exportLogsInternal(snapshot, auto = true) }
            true
        } catch (t: Throwable) {
            append("[export] 自动保存失败: $t")
            false
        }
    }

    private fun beginLiveSession(route: String) {
        closeLiveFile(null)
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        val name = "klda-live-$stamp.log"
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, name)
            put(MediaStore.MediaColumns.MIME_TYPE, "text/plain")
            put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/KLDA")
            // Visible from the first byte: a hard reboot must leave the
            // partial log readable in Download, not hidden as IS_PENDING.
            put(MediaStore.MediaColumns.IS_PENDING, 0)
        }
        val resolver = context.contentResolver
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IllegalStateException("无法创建 Download/KLDA 实时日志")
        val pfd = try {
            resolver.openFileDescriptor(uri, "rw")
        } catch (t: Throwable) {
            resolver.delete(uri, null, null)
            throw t
        } ?: run {
            resolver.delete(uri, null, null)
            throw IllegalStateException("无法写入 Download/KLDA 实时日志")
        }
        val out = try {
            FileOutputStream(pfd.fileDescriptor)
        } catch (t: Throwable) {
            try {
                pfd.close()
            } catch (_: Throwable) {
            }
            resolver.delete(uri, null, null)
            throw t
        }
        synchronized(liveLock) {
            liveUri = uri
            livePfd = pfd
            liveOut = out
            liveStamp = stamp
            liveName = name
        }
        val now = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
        writeLiveRaw(
            buildString {
                appendLine("KLDA ${appVersionString()}")
                appendLine("started=$now")
                appendLine("device=${state.device}")
                appendLine("kernel=${state.kernel}")
                appendLine("exploit=${lastRunRoute ?: state.exploitRoute}")
                appendLine("device_route=$route")
                appendLine("manager=${state.manager} (${state.managerPkg ?: "?"})")
                appendLine("manager_mode=manual")
                appendLine("manager_hint=${state.managerHint.ifEmpty { "-" }}")
                appendLine("shizuku=${state.shizuku}")
                appendLine("root=运行前快照")
                appendLine("---- logs ----")
            },
        )
    }

    private fun writeLiveLine(line: String) {
        writeLiveRaw(line + "\n")
    }

    private fun writeLiveRaw(data: String) {
        val bytes = data.toByteArray(Charsets.UTF_8)
        synchronized(liveLock) {
            val out = liveOut ?: return
            try {
                out.write(bytes)
                out.flush()
                out.fd.sync()
            } catch (_: Throwable) {
            }
        }
    }

    /** Close the live file and optionally rename it in MediaStore. */
    private fun closeLiveFile(renameTo: String?): String? {
        val uri: Uri?
        val pfd: ParcelFileDescriptor?
        val name: String?
        synchronized(liveLock) {
            try {
                liveOut?.close()
            } catch (_: Throwable) {
            }
            liveOut = null
            uri = liveUri
            liveUri = null
            pfd = livePfd
            livePfd = null
            name = liveName
            liveName = null
            liveStamp = null
        }
        try {
            pfd?.close()
        } catch (_: Throwable) {
        }
        if (uri == null) return null
        if (renameTo != null) {
            val values = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, renameTo)
            }
            val updated = try {
                context.contentResolver.update(uri, values, null, null) > 0
            } catch (_: Throwable) {
                false
            }
            if (updated) return renameTo
        }
        return name
    }

    private fun finishLiveSession(exported: Boolean) {
        val stamp = synchronized(liveLock) { liveStamp }
        val finalName = if (exported && stamp != null) "klda-$stamp.log" else null
        val actual = closeLiveFile(finalName)
        if (exported && actual != null) {
            append("[export] 已保存: Download/KLDA/$actual")
            toast("日志已保存到 Download/KLDA/$actual")
        }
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
        if (state.running || state.starting || state.cleaning) {
            append("[clean] 提权过程中或正在清理，暂不清理")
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

    private fun currentBootId(): String = try {
        File("/proc/sys/kernel/random/boot_id").readText().trim()
    } catch (_: Throwable) {
        ""
    }

    private fun parkedMarkerFile(): File {
        // 外部私有目录：应用可直接读写，清缓存和清 /data/local/tmp 都不会带走；
        // 没有外部存储时退回内部 filesDir，守卫仍然有效。
        val base = context.getExternalFilesDir(null) ?: context.filesDir
        return File(base, "klda-parked-boot-id")
    }

    private fun markParkedThisBoot() {
        val bootId = currentBootId()
        if (bootId.isEmpty()) return
        runCatching {
            context.cacheDir.mkdirs()
            parkedMarkerFile().writeText(bootId)
        }
        append("[guard] PARKED 记录：${parkedMarkerFile().absolutePath}")
    }

    private fun parkedThisBoot(): Boolean {
        val bootId = currentBootId()
        if (bootId.isEmpty()) return false
        val saved = runCatching { parkedMarkerFile().readText().trim() }.getOrNull().orEmpty()
        if (saved.isEmpty()) return false
        if (saved == bootId) return true
        // 上一次开机留下的标记，重启后自动失效。
        runCatching { parkedMarkerFile().delete() }
        return false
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
            managerHint = managerMismatchHint(state.route, pkg, state.managerOptions),
        )
        append("[manager] 手动选择 ${opt.label}（$pkg）")
        if (state.managerHint.isNotEmpty()) append("[manager] ${state.managerHint}")
    }

    fun selectExploitRoute(route: String) {
        if (route !in EXPLOIT_ROUTES) return
        if (!state.online || state.serverStatus != "已连接") {
            append("[route] 服务器未连接，不能选择提权路线")
            return
        }
        val status = state.serverRoutes.firstOrNull { it.id == route }?.status
        if (status == null || status == "disabled") {
            append("[route] 服务器未开放 $route，不能选择")
            return
        }
        if (routeBlockedByManager(state.kernel, state.managerPkg, route)) {
            append("[route] 当前管理器不支持 $route，请改用官方 KernelSU")
            return
        }
        val next = state.copy(exploitRoute = route, autoRoute = false)
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_AUTO_ROUTE, false).apply()
        state = next.copy(
            managerHint = managerMismatchHint(
                next.route, next.managerPkg, next.managerOptions, route,
            ),
        )
        append("[route] 手动选择提权路线：$route（已关闭自动选择）")
    }

    /** 自动选择优先已验证可用的路线（verified），没有时可再退到
     *  static/experimental；同档优先服务器推荐与 99491。 */
    private fun autoPreferredRoute(
        routes: List<ServerRouteSummary>,
        recommended: String?,
        blocked: (String) -> Boolean = { false },
    ): String? {
        val usable = routes.filter { it.status != "disabled" && !blocked(it.id) }
        if (usable.isEmpty()) return null
        val bestRank = usable.minOf { routeStatusRank(it.status) }
        val tier = usable.filter { routeStatusRank(it.status) == bestRank }
        return recommended?.takeIf { id -> tier.any { it.id == id } }
            ?: tier.firstOrNull { it.id == "CVE-2026-99491" }?.id
            ?: tier.first().id
    }

    fun setAutoRoute(enabled: Boolean) {
        if (state.autoRoute == enabled) return
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_AUTO_ROUTE, enabled).apply()
        var next = state.copy(autoRoute = enabled)
        val recommended = state.recommendedRoute
        val blocked = { id: String ->
            routeBlockedByManager(state.kernel, state.managerPkg, id)
        }
        val preferred = if (enabled) {
            autoPreferredRoute(state.serverRoutes, recommended, blocked)
        } else {
            null
        }
        if (enabled && preferred != null) {
            next = next.copy(exploitRoute = preferred)
            val note = if (recommended != null && recommended != preferred) {
                "（服务器推荐 $recommended）"
            } else ""
            append("[route] 自动选择已开启：$preferred$note")
        } else if (enabled) {
            append("[route] 自动选择已开启（服务器暂无推荐，保留 ${state.exploitRoute}）")
        } else {
            append("[route] 自动选择已关闭，保留 ${state.exploitRoute}")
        }
        state = next.copy(
            managerHint = managerMismatchHint(
                next.route, next.managerPkg, next.managerOptions, next.exploitRoute,
            ),
        )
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

    private fun managerBranch(pkg: String?): String = when (pkg) {
        "com.sukisu.nova" -> "nova"
        else -> "official"
    }

    /**
     * 内置内核保留本地映射；其余内核直接看服务器 manifest 里实际提供的 KO 分支。
     * 这样新增内核只需要在服务器建 kernel/route/assets，不用重新构建 App。
     */
    private fun expectedManagerPackages(
        deviceRoute: String?,
        exploitRoute: String = state.exploitRoute,
    ): List<String> {
        if (deviceRoute == "g554" || deviceRoute == "gf171") {
            return MANAGER_PACKAGES
        }
        val match = serverMatch ?: return emptyList()
        val route = match.routes.firstOrNull { it.id == exploitRoute }
            ?: match.routes.firstOrNull()
            ?: return emptyList()
        val ko = route.payload.optJSONObject("assets")
            ?.optJSONObject("ko")
            ?: return emptyList()
        val packages = ArrayList<String>(3)
        if (ko.has("official")) packages.add("me.weishu.kernelsu")
        if (ko.has("nova")) packages.add("com.sukisu.nova")
        return packages
    }

    fun managerSupported(pkg: String): Boolean {
        val expected = expectedManagerPackages(state.route, state.exploitRoute)
        return expected.isEmpty() || pkg in expected
    }

    fun managerUnsupportedHint(pkg: String): String {
        val expected = expectedManagerPackages(state.route, state.exploitRoute)
        if (expected.isEmpty() || pkg in expected) return ""
        val expectedLabels = expected.map { managerLabel(it) }.joinToString(" / ")
        return "该内核暂无 ${managerBranch(pkg)} 分支的 KO；可选 $expectedLabels"
    }

    private fun managerMismatchHint(
        route: String?,
        selected: String?,
        options: List<ManagerOption>,
        exploitRoute: String = state.exploitRoute,
    ): String {
        val expected = expectedManagerPackages(route, exploitRoute)
        if (selected == null || expected.isEmpty() || selected in expected) return ""
        val expectedLabels = expected.map { managerLabel(it) }.joinToString(" / ")
        val selectedLabel = managerLabel(selected)
        return "该内核的 KO 分支是 $expectedLabels；$selectedLabel 不是同一分支，可能提示“需要更新管理器”或功能不完整。"
    }

    private fun managerVersionInfo(pkg: String): Pair<Long, String> = try {
        val pi = context.packageManager.getPackageInfo(pkg, 0)
        pi.longVersionCode to (pi.versionName ?: "?")
    } catch (_: Throwable) {
        0L to "?"
    }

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
        writeLiveLine(line)
        val update = {
            state = state.copy(logs = (state.logs + line).takeLast(2000))
        }
        if (Looper.myLooper() == Looper.getMainLooper()) update()
        else scope.launch(Dispatchers.Main) { update() }
    }

    /** 解压服务器下发的 kit zip；逐项校验规范化路径，拒绝目录穿越。 */
    private fun unzipTo(zip: File, dest: File) {
        dest.mkdirs()
        val root = dest.canonicalFile
        ZipInputStream(BufferedInputStream(FileInputStream(zip))).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                val out = File(root, entry.name).canonicalFile
                if (out != root && !out.path.startsWith(root.path + File.separator)) {
                    throw IllegalStateException("套件路径非法: ${entry.name}")
                }
                if (entry.isDirectory) {
                    out.mkdirs()
                } else {
                    out.parentFile?.mkdirs()
                    FileOutputStream(out).use { fos -> zis.copyTo(fos) }
                }
                zis.closeEntry()
                entry = zis.nextEntry
            }
        }
    }

    /** 把内核 release 变成文件系统安全的设备键；新内核的 staging 目录名由此而来。 */
    private fun routeKeyFor(release: String): String {
        val key = release.replace(Regex("[^A-Za-z0-9._-]"), "_")
            .trim('_')
            .take(80)
        return key.ifBlank { "server" }
    }

    private fun buildScript(
        stage: File,
        route: String,
        managers: List<ManagerIdentity>,
        suOverlay: Boolean = false,
        safeMode: Boolean = false,
    ): String {
        val ext = stage.absolutePath.replace("'", "'\\''")
        val apk = context.applicationInfo.sourceDir.replace("'", "'\\''")
        val r = route.replace("'", "'\\''")
        val managerEnv = if (managers.isNotEmpty()) {
            "export CVE99491_MANAGER_PKGS='${managers.joinToString(",") { it.pkg }}'\n" +
                    "export CVE99491_MANAGER_UIDS='${managers.joinToString(",") { it.appid.toString() }}'\n" +
                    "export CVE99491_MANAGER_CERT_SIZES='${managers.joinToString(",") { it.certSize.toString() }}'\n" +
                    "export CVE99491_MANAGER_CERT_HASHES='${managers.joinToString(",") { it.certHash }}'\n" +
                    "export CVE99491_MANAGER_VERSION_CODES='${managers.joinToString(",") { it.versionCode.toString() }}'\n"
        } else ""
        return "set -e\n" +
                "D=\$(mktemp -d /data/local/tmp/winroot-99491.XXXXXX 2>/dev/null) || D=/data/local/tmp/winroot-99491-\$\$\n" +
                "S='$ext'\n" +
                "R='$r'\n" +
                "APK='$apk'\n" +
                "rm -rf \"\$D\" 2>/dev/null || true\n" +
                "rm -f /data/local/tmp/hb-packages.list 2>/dev/null || true\n" +
                "mkdir -p \"\$D\"\n" +
                "if [ ! -r \"\$S/exp99491\" ]; then\n" +
                "  echo '[stage] external unreadable, unzip APK'\n" +
                "  unzip -o \"\$APK\" -d \"\$D\" >/dev/null 2>&1 || true\n" +
                "  S=\"\$D/assets\"\n" +
                "fi\n" +
                "if [ -r \"\$S/\$R/profile\" ]; then\n" +
                "  cp -f \"\$S/exp99491\" \"\$S/ksud\" \"\$S/\$R/profile\" \"\$S/\$R/syms\" \"\$S/\$R/ksu.ko\" \"\$D\"/\n" +
                "else\n" +
                "  cp -f \"\$S/exp99491\" \"\$S/ksud\" \"\$S/profile\" \"\$S/syms\" \"\$S/ksu.ko\" \"\$D\"/\n" +
                "fi\n" +
                "if [ -r \"\$S/magicroot\" ] && [ -r \"\$S/libmagicroot.so\" ]; then\n" +
                "  cp -f \"\$S/magicroot\" \"\$S/libmagicroot.so\" \"\$D\"/\n" +
                "  chmod 755 \"\$D/magicroot\" 2>/dev/null || true\n" +
                "  chmod 644 \"\$D/libmagicroot.so\" 2>/dev/null || true\n" +
                "fi\n" +
                "if [ -r \"\$S/manager_crown.sh\" ]; then\n" +
                "  cp -f \"\$S/manager_crown.sh\" \"\$D/manager_crown.sh\"\n" +
                "else\n" +
                "  cp -f \"\$S/99491/manager_crown.sh\" \"\$D/manager_crown.sh\"\n" +
                "fi\n" +
                "chmod 755 \"\$D/exp99491\" \"\$D/ksud\" \"\$D/manager_crown.sh\"\n" +
                "chmod 644 \"\$D/profile\" \"\$D/syms\" \"\$D/ksu.ko\"\n" +
                // 1.1.53 起 99491 改用唯一临时目录，但线上引擎仍硬编码读取
                // /data/local/tmp/ksu-a13.ko；不预置就会在 Enforcing 下走
                // extract_module → ensure_ksud，errno=13 提前失败。
                "cp -f \"\$D/ksu.ko\" /data/local/tmp/ksu-a13.ko 2>/dev/null || true\n" +
                "chmod 644 /data/local/tmp/ksu-a13.ko 2>/dev/null || true\n" +
                "SU_SRC=\"\$S/su\"\n" +
                "[ -d \"\$SU_SRC\" ] || SU_SRC=\"\$S/99491/su\"\n" +
                "if [ -d \"\$SU_SRC\" ]; then\n" +
                "  mkdir -p \"\$D/su\"\n" +
                "  cp -f \"\$SU_SRC/\"* \"\$D/su/\"\n" +
                "  chmod 755 \"\$D/su/\"*\n" +
                "fi\n" +
                (if (suOverlay) "export CVE99491_SU_OVERLAY=1\n" else "") +
                "export CVE99491_KO=\"\$D/ksu.ko\"\n" +
                "export CVE99491_KSUD=\"\$D/ksud\"\n" +
                "export CVE99491_PROFILE=\"\$D/profile\"\n" +
                "echo \"[diag] KSUD_ENV=\${CVE99491_KSUD:-}\"\n" +
                "ls -l \"\$D/ksud\" \"\$D/exp99491\" 2>&1 || true\n" +
                "ls -l /data/adb/ksud 2>&1 || true\n" +
                managerEnv +
                "export SELINUX_HIDE='0'\n" +
                "export SAFE_MODE='${if (safeMode) 1 else 0}'\n" +
                "cd \"\$D\"\n" +
                "PRE=\$(printf 'id\\nexit\\n' 2>/dev/null | LD_LIBRARY_PATH=/data/adb/ksu/lib64:/data/adb/ksu/lib \"\$D/ksud\" debug su 2>/dev/null | head -1) || true\n" +
                "case \"\$PRE\" in\n" +
                "  *uid=0*) echo '[precheck] 当前 boot 已有 root（KernelSU 模块已加载）；请重启手机后再跑，否则本轮会失败或误报'; exit 9;;\n" +
                "esac\n" +
                "OUT=\"\$D/run.out\"\n" +
                ": > \"\$OUT\"\n" +
                "run_engine() {\n" +
                "  rm -f \"\$D/run.rc\"\n" +
                "  ( set +e; ./exp99491 --profile \"\$D/profile\" --syms \"\$D/syms\" \"\$@\"; echo \$? > \"\$D/run.rc\" ) 2>&1 | tee -a \"\$OUT\"\n" +
                "}\n" +
                "run_engine || true\n" +
                "RC=\$(cat \"\$D/run.rc\" 2>/dev/null || echo 1)\n" +
                "if [ \"\$RC\" -ne 0 ] && grep -qE 'KASLR leak failed|no evdev node for anchor|no MSC_SERIAL' \"\$OUT\" && ! grep -qE '\\[\\+\\] worker\\.func|\\[ksu\\]|finit_module' \"\$OUT\"; then\n" +
                "  echo '[retry] 锚点读取失败（未发生内核写），2 秒后整轮重试一次'\n" +
                "  sleep 2\n" +
                "  run_engine || true\n" +
                "  RC=\$(cat \"\$D/run.rc\" 2>/dev/null || echo 1)\n" +
                "fi\n" +
                "if [ \"\$RC\" -ne 0 ] && grep -qE 'KASLR leak failed|no evdev node for anchor|no MSC_SERIAL' \"\$OUT\" && ! grep -qE '\\[\\+\\] worker\\.func|\\[ksu\\]|finit_module' \"\$OUT\" && [ -x \"\$D/magicroot\" ] && [ -f \"\$D/libmagicroot.so\" ]; then\n" +
                "  SLIDE=\$(CVE_SO=\"\$D/libmagicroot.so\" \"\$D/magicroot\" slide 2>/dev/null | sed -n 's/^SLIDE=//p' | tail -1)\n" +
                "  if [ -n \"\$SLIDE\" ]; then\n" +
                "    echo \"[retry2] 锚点泄漏失败，改用 magicroot slide=\$SLIDE 重跑一次\"\n" +
                "    run_engine --slide \"\$SLIDE\" || true\n" +
                "    RC=\$(cat \"\$D/run.rc\" 2>/dev/null || echo 1)\n" +
                "  fi\n" +
                "fi\n" +
                "exit \"\$RC\"\n"
    }

    private fun buildScript98260(stage: File, release: String): String {
        val ext = stage.absolutePath.replace("'", "'\\''")
        val rel = release.replace("'", "").replace("\n", "")
        return "set -e\n" +
                "D=/data/local/tmp/winroot-98260\n" +
                "S='$ext/98260'\n" +
                "R='$rel'\n" +
                "rm -rf \"\$D\"\n" +
                "mkdir -p \"\$D\"\n" +
                "cp -f \"\$S/magicroot\" \"\$S/libmagicroot.so\" \"\$S/run-klda.sh\" " +
                "\"\$S/root_stage.sh\" \"\$S/clean.sh\" \"\$D\"/\n" +
                "cp -f \"\$S/ksud\" \"\$D/ksud\"\n" +
                "cp -f \"\$S/kernelsu.ko\" \"\$D/kernelsu.ko\"\n" +
                "cp -f \"\$S/ko-syms-\$R.txt\" \"\$D/ko-syms-\$R.txt\"\n" +
                "cp -f \"\$S/98260.profile\" \"\$D/98260.profile\"\n" +
                "chmod 755 \"\$D/magicroot\" \"\$D/ksud\" \"\$D/run-klda.sh\" " +
                "\"\$D/root_stage.sh\" \"\$D/clean.sh\"\n" +
                "chmod 644 \"\$D/libmagicroot.so\" \"\$D/kernelsu.ko\" " +
                "\"\$D/ko-syms-\$R.txt\" \"\$D/98260.profile\"\n" +
                "cd \"\$D\"\n" +
                "exec sh \"\$D/run-klda.sh\"\n"
    }

    private fun buildScript99235(stage: File, release: String): String {
        val ext = stage.absolutePath.replace("'", "'\\''")
        val rel = release.replace("'", "").replace("\n", "")
        return "set +e\n" +
                "D=\$(mktemp -d /data/local/tmp/winroot-99235.XXXXXX 2>/dev/null)\n" +
                "if [ -z \"\$D\" ] || [ ! -d \"\$D\" ]; then\n" +
                "  D=/data/local/tmp/winroot-99235-\$\$\n" +
                "  rm -rf \"\$D\" 2>/dev/null || true\n" +
                "  mkdir -p \"\$D\" || { echo \"WRAP_FAIL=mkdir:\$D\"; exit 1; }\n" +
                "fi\n" +
                "echo \"WRAP dir=\$D\"\n" +
                "S='$ext/99235'\n" +
                "R='$rel'\n" +
                "echo \"WRAP stage=\$S\"\n" +
                "for f in cve99235 magicroot libmagicroot.so ko_patch run-99235.sh 99235.profile 99235-syms.txt manager.ko ksud; do\n" +
                "  [ -f \"\$S/\$f\" ] || echo \"WRAP_MISSING=\$f\"\n" +
                "done\n" +
                "cp -f \"\$S/cve99235\" \"\$S/magicroot\" \"\$S/libmagicroot.so\" " +
                "\"\$S/ko_patch\" \"\$S/run-99235.sh\" \"\$D\"/ || echo 'WRAP_CP_ENGINE=1'\n" +
                "cp -f \"\$S/99235.profile\" \"\$D/99235.profile\" || echo 'WRAP_CP_PROFILE=1'\n" +
                "cp -f \"\$S/99235-syms.txt\" \"\$D/99235-syms.txt\" || echo 'WRAP_CP_SYMS=1'\n" +
                "cp -f \"\$S/manager.ko\" \"\$D/manager.ko\" || echo 'WRAP_CP_KO=1'\n" +
                "cp -f \"\$S/ksud\" \"\$D/ksud\" || echo 'WRAP_CP_KSUD=1'\n" +
                "echo 'WRAP_CP_DONE'\n" +
                "chmod 755 \"\$D/cve99235\" \"\$D/magicroot\" \"\$D/ko_patch\" " +
                "\"\$D/run-99235.sh\" \"\$D/ksud\" || echo 'WRAP_CHMOD755=1'\n" +
                "chmod 644 \"\$D/libmagicroot.so\" \"\$D/99235.profile\" " +
                "\"\$D/99235-syms.txt\" \"\$D/manager.ko\" || echo 'WRAP_CHMOD644=1'\n" +
                "echo 'WRAP_CHMOD_DONE'\n" +
                "cd \"\$D\" || { echo 'WRAP_FAIL=cd'; exit 1; }\n" +
                "export CVE_KREL='$rel'\n" +
                "export CVE99235_PROFILE=\"\$D/99235.profile\"\n" +
                "export CVE99235_SYMS=\"\$D/99235-syms.txt\"\n" +
                "export CVE99235_KO_IN=\"\$D/manager.ko\"\n" +
                "PRE=\$(printf 'id\\nexit\\n' 2>/dev/null | LD_LIBRARY_PATH=/data/adb/ksu/lib64:/data/adb/ksu/lib \"\$D/ksud\" debug su 2>/dev/null | head -1) || true\n" +
                "case \"\$PRE\" in\n" +
                "  *uid=0*) echo '[precheck] 当前 boot 已有 root（KernelSU 模块已加载）；请重启手机后再跑，否则本轮会失败或误报'; exit 9;;\n" +
                "esac\n" +
                "echo 'WRAP_EXEC'\n" +
                "exec sh \"\$D/run-99235.sh\"\n"
    }

    private fun buildScript99490(stage: File, release: String): String {
        val ext = stage.absolutePath.replace("'", "'\\''")
        val rel = release.replace("'", "").replace("\n", "")
        return "set +e\n" +
                "D=\$(mktemp -d /data/local/tmp/winroot-99490.XXXXXX 2>/dev/null)\n" +
                "if [ -z \"\$D\" ] || [ ! -d \"\$D\" ]; then\n" +
                "  D=/data/local/tmp/winroot-99490-\$\$\n" +
                "  rm -rf \"\$D\" 2>/dev/null || true\n" +
                "  mkdir -p \"\$D\" || { echo \"WRAP_FAIL=mkdir:\$D\"; exit 1; }\n" +
                "fi\n" +
                "echo \"WRAP dir=\$D\"\n" +
                "S='$ext/99490'\n" +
                "R='$rel'\n" +
                "echo \"WRAP stage=\$S\"\n" +
                "for f in cve99490 ko_patch run-99490.sh 99490.profile 99490-syms.txt manager.ko ksud; do\n" +
                "  [ -f \"\$S/\$f\" ] || echo \"WRAP_MISSING=\$f\"\n" +
                "done\n" +
                "cp -f \"\$S/cve99490\" \"\$S/ko_patch\" \"\$S/run-99490.sh\" \"\$D\"/ || echo 'WRAP_CP_ENGINE=1'\n" +
                "cp -f \"\$S/99490.profile\" \"\$D/99490.profile\" || echo 'WRAP_CP_PROFILE=1'\n" +
                "cp -f \"\$S/99490-syms.txt\" \"\$D/99490-syms.txt\" || echo 'WRAP_CP_SYMS=1'\n" +
                "cp -f \"\$S/manager.ko\" \"\$D/manager.ko\" || echo 'WRAP_CP_KO=1'\n" +
                "cp -f \"\$S/ksud\" \"\$D/ksud\" || echo 'WRAP_CP_KSUD=1'\n" +
                "echo 'WRAP_CP_DONE'\n" +
                "chmod 755 \"\$D/cve99490\" \"\$D/ko_patch\" \"\$D/run-99490.sh\" \"\$D/ksud\" || echo 'WRAP_CHMOD755=1'\n" +
                "chmod 644 \"\$D/99490.profile\" \"\$D/99490-syms.txt\" \"\$D/manager.ko\" || echo 'WRAP_CHMOD644=1'\n" +
                "echo 'WRAP_CHMOD_DONE'\n" +
                "cd \"\$D\" || { echo 'WRAP_FAIL=cd'; exit 1; }\n" +
                "export CVE_KREL='$rel'\n" +
                "export CVE99490_PROFILE=\"\$D/99490.profile\"\n" +
                "export CVE99490_SYMS=\"\$D/99490-syms.txt\"\n" +
                "export CVE99490_KO_IN=\"\$D/manager.ko\"\n" +
                "echo 'WRAP_EXEC'\n" +
                "exec sh \"\$D/run-99490.sh\"\n"
    }

    /** g160 专用：AVC 节点写 + init libbase 页缓存钩子，管理器 KO/ksud 由 run99490.sh 从管理器 APK 提取。 */
    private fun buildScript99490G160(stage: File, managerPkg: String): String {
        val ext = stage.absolutePath.replace("'", "'\\''")
        val pkg = managerPkg.replace("'", "").replace("\n", "")
        return "set +e\n" +
                "D=\$(mktemp -d /data/local/tmp/winroot-99490g.XXXXXX 2>/dev/null)\n" +
                "if [ -z \"\$D\" ] || [ ! -d \"\$D\" ]; then\n" +
                "  D=/data/local/tmp/winroot-99490g-\$\$\n" +
                "  rm -rf \"\$D\" 2>/dev/null || true\n" +
                "  mkdir -p \"\$D\" || { echo \"WRAP_FAIL=mkdir:\$D\"; exit 1; }\n" +
                "fi\n" +
                "echo \"WRAP dir=\$D\"\n" +
                "S='$ext/99490'\n" +
                "echo \"WRAP stage=\$S\"\n" +
                "for f in exp99490 exp99490.profile hb99490-ko_patch hb99490-syms.txt hb99490-payload.txt hb99490-post.sh run99490.sh; do\n" +
                "  [ -f \"\$S/\$f\" ] || echo \"WRAP_MISSING=\$f\"\n" +
                "done\n" +
                "cp -f \"\$S/\"* \"\$D\"/ || echo 'WRAP_CP=1'\n" +
                "chmod 755 \"\$D/exp99490\" \"\$D/hb99490-ko_patch\" \"\$D/run99490.sh\" \"\$D/hb99490-post.sh\" 2>/dev/null || echo 'WRAP_CHMOD755=1'\n" +
                "chmod 644 \"\$D/exp99490.profile\" \"\$D/hb99490-syms.txt\" \"\$D/hb99490-payload.txt\" 2>/dev/null || echo 'WRAP_CHMOD644=1'\n" +
                "cd \"\$D\" || { echo 'WRAP_FAIL=cd'; exit 1; }\n" +
                "export CVE99491_MANAGER='$pkg'\n" +
                "echo 'WRAP_EXEC'\n" +
                "exec sh \"\$D/run99490.sh\"\n"
    }

    /** g554 专用：AVC 阈值预置 + init libbase 页缓存钩子 + 管理器 post。 */
    private fun buildScript99490G554(
        stage: File,
        release: String,
        managerPkg: String,
        certSize: Int,
        certHash: String,
    ): String {
        val ext = stage.absolutePath.replace("'", "'\\''")
        val rel = release.replace("'", "").replace("\n", "")
        val pkg = managerPkg.replace("'", "").replace("\n", "")
        val hash = certHash.replace("'", "").replace("\n", "")
        return "set +e\n" +
                "D=\$(mktemp -d /data/local/tmp/winroot-99490g554.XXXXXX 2>/dev/null)\n" +
                "if [ -z \"\$D\" ] || [ ! -d \"\$D\" ]; then\n" +
                "  D=/data/local/tmp/winroot-99490g554-\$\$\n" +
                "  rm -rf \"\$D\" 2>/dev/null || true\n" +
                "  mkdir -p \"\$D\" || { echo \"WRAP_FAIL=mkdir:\$D\"; exit 1; }\n" +
                "fi\n" +
                "echo \"WRAP dir=\$D\"\n" +
                "S='$ext/99490'\n" +
                "R='$rel'\n" +
                "echo \"WRAP stage=\$S\"\n" +
                "for f in cve99490 ko_patch run-99490.sh 99490.profile 99490-syms.txt manager.ko ksud hb99490-payload.txt hb99490-post.sh; do\n" +
                "  [ -f \"\$S/\$f\" ] || echo \"WRAP_MISSING=\$f\"\n" +
                "done\n" +
                "cp -f \"\$S/cve99490\" \"\$S/ko_patch\" \"\$S/run-99490.sh\" \"\$D\"/ || echo 'WRAP_CP_ENGINE=1'\n" +
                "cp -f \"\$S/99490.profile\" \"\$D/99490.profile\" || echo 'WRAP_CP_PROFILE=1'\n" +
                "cp -f \"\$S/99490-syms.txt\" \"\$D/99490-syms.txt\" || echo 'WRAP_CP_SYMS=1'\n" +
                "cp -f \"\$S/manager.ko\" \"\$D/manager.ko\" || echo 'WRAP_CP_KO=1'\n" +
                "cp -f \"\$S/ksud\" \"\$D/ksud\" || echo 'WRAP_CP_KSUD=1'\n" +
                "cp -f \"\$S/hb99490-payload.txt\" \"\$D/hb99490-payload.txt\" || echo 'WRAP_CP_PAYLOAD=1'\n" +
                "cp -f \"\$S/hb99490-post.sh\" \"\$D/hb99490-post.sh\" || echo 'WRAP_CP_POST=1'\n" +
                "echo 'WRAP_CP_DONE'\n" +
                "chmod 755 \"\$D/cve99490\" \"\$D/ko_patch\" \"\$D/run-99490.sh\" \"\$D/ksud\" || echo 'WRAP_CHMOD755=1'\n" +
                "chmod 644 \"\$D/99490.profile\" \"\$D/99490-syms.txt\" \"\$D/manager.ko\" \"\$D/hb99490-payload.txt\" \"\$D/hb99490-post.sh\" || echo 'WRAP_CHMOD644=1'\n" +
                "echo 'WRAP_CHMOD_DONE'\n" +
                "cd \"\$D\" || { echo 'WRAP_FAIL=cd'; exit 1; }\n" +
                "export CVE_KREL='$rel'\n" +
                "export CVE99490_PROFILE=\"\$D/99490.profile\"\n" +
                "export CVE99490_SYMS=\"\$D/99490-syms.txt\"\n" +
                "export CVE99490_KO_IN=\"\$D/manager.ko\"\n" +
                "export CVE99491_MANAGER='$pkg'\n" +
                "export CVE99490_CERT_SIZE='$certSize'\n" +
                "export CVE99490_CERT_HASH='$hash'\n" +
                "export CVE99490_SELINUX_HIDE='0'\n" +
                "echo 'WRAP_EXEC'\n" +
                "exec sh \"\$D/run-99490.sh\"\n"
    }

    /** 外置 98260 套件（jdy98260_ksu）：kit zip 已解到 stage/kit，运行脚本在 stage/98260。 */
    private fun buildScriptJdyKit(stage: File, managerPkg: String): String {
        val ext = stage.absolutePath.replace("'", "'\\''")
        val pkg = managerPkg.replace("'", "").replace("\n", "")
        return "set -e\n" +
                "D=/data/local/tmp/winroot-98260\n" +
                "S='$ext/kit'\n" +
                "B=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)\n" +
                "if [ -f \"\$D/PARKED\" ] && [ \"$(cat \"\$D/PARKED\" 2>/dev/null)\" = \"\$B\" ]; then\n" +
                "  echo 'KIT_FAIL=parked_zombie (same boot; reboot required)'\n" +
                "  exit 1\n" +
                "fi\n" +
                "export KIT_MANAGER_PKG='$pkg'\n" +
                "rm -rf \"\$D\"\n" +
                "mkdir -p \"\$D\"\n" +
                "cp -f \"\$S/\"* \"\$D\"/\n" +
                "chmod 755 \"\$D/jdy98260_ksu\" \"\$D/ksud\" " +
                "\"\$D/run-kit.sh\" \"\$D/magiskpolicy\" \"\$D/su_lkm\" " +
                "\"\$D/su_overlay_helper\" 2>/dev/null || true\n" +
                "chmod 644 \"\$D/kernelsu.ko\" \"\$D/ksu_syms.txt\" \"\$D/ksu_rules\" " +
                "\"\$D/manager.apk\" \"\$D/kit.json\" \"\$D/su_optional.sh\" 2>/dev/null || true\n" +
                "cd \"\$D\"\n" +
                "if [ -f \"\$D/run-kit.sh\" ]; then exec sh \"\$D/run-kit.sh\"; fi\n" +
                "echo 'KIT_FAIL=missing_run_kit (套件缺少 run-kit.sh)'\n" +
                "exit 1\n"
    }

    private fun buildScript53361(
        stage: File,
        route: String,
        profileName: String,
        selectedPkg: String?,
        managerCertSize: Int,
        managerCertHash: String,
        safeMode: Boolean = false,
    ): String {
        val ext = stage.absolutePath.replace("'", "'\\''")
        val apk = context.applicationInfo.sourceDir.replace("'", "'\\''")
        val r = route.replace("'", "'\\''")
        val p = profileName.replace("'", "'\\''")
        val pkg = (selectedPkg ?: "").replace("'", "'\\''")
        val certSize = managerCertSize.coerceAtLeast(0).toString()
        val certHash = managerCertHash.replace("'", "").replace("\n", "")
        return "set -e\n" +
                "D=/data/local/tmp\n" +
                "S='$ext'\n" +
                "R='$r'\n" +
                "APK='$apk'\n" +
                "P='$p'\n" +
                "PKG='$pkg'\n" +
                "rm -f \"\$D/cve53361\" \"\$D/ko_patch\" \"\$D/ksu_chain.sh\" " +
                "\"\$D/cve53361-post.sh\" \"\$D/hb-manager.ko\" \"\$D/hb-manager-patched.ko\" " +
                "\"\$D/syms_kernel.txt\" \"\$D/ksud-cleanroom\" \"\$D/cve53361.profile\" " +
                "\"\$D/cve53361.done\" \"\$D/cve53361_options\" \"\$D/cve53361_slide\" " +
                "\"\$D/cve53361_engine\" \"\$D/credinfo\" \"\$D/uaf_progress\" " +
                "\"\$D/credchild_\"* \"\$D/execprobe_\"* \"\$D/hb-sh-cap\"\n" +
                "if [ ! -r \"\$S/53361/exp53361\" ]; then\n" +
                "  mkdir -p \"\$D/53361assets\"\n" +
                "  unzip -o \"\$APK\" -d \"\$D/53361assets\" >/dev/null 2>&1 || true\n" +
                "  S=\"\$D/53361assets/assets\"\n" +
                "fi\n" +
                "cp -f \"\$S/53361/exp53361\" \"\$D/cve53361\"\n" +
                "cp -f \"\$S/53361/ko_patch\" \"\$D/ko_patch\"\n" +
                "cp -f \"\$S/53361/ksu_chain.sh\" \"\$D/ksu_chain.sh\"\n" +
                "cp -f \"\$S/53361/cve53361-post.sh\" \"\$D/cve53361-post.sh\"\n" +
                "cp -f \"\$S/53361/\$P\" \"\$D/cve53361.profile\"\n" +
                "cp -f \"\$S/\$R/ksu.ko\" \"\$D/hb-manager.ko\"\n" +
                "cp -f \"\$S/\$R/syms\" \"\$D/syms_kernel.txt\"\n" +
                "cp -f \"\$S/ksud\" \"\$D/ksud-cleanroom\"\n" +
                "chmod 755 \"\$D/cve53361\" \"\$D/ko_patch\" \"\$D/ksu_chain.sh\" " +
                "\"\$D/cve53361-post.sh\" \"\$D/ksud-cleanroom\"\n" +
                "chmod 644 \"\$D/cve53361.profile\" \"\$D/hb-manager.ko\" \"\$D/syms_kernel.txt\"\n" +
                "export HB53361_ENGINE=\"\$D/cve53361\"\n" +
                "export CVE53361_PROFILE=\"\$D/cve53361.profile\"\n" +
                "export CVE53361_KSUD=\"\$D/ksud-cleanroom\"\n" +
                "export CVE53361_MANAGER_PKG=\"\$PKG\"\n" +
                "export CVE53361_MANAGER_CERT_SIZE='$certSize'\n" +
                "export CVE53361_MANAGER_CERT_HASH='$certHash'\n" +
                "export SELINUX_HIDE='0'\n" +
                "export HB53361_SELINUX_HIDE='0'\n" +
                "export SAFE_MODE='${if (safeMode) 1 else 0}'\n" +
                "cd \"\$D\"\n" +
                "PRE=\$(printf 'id\\nexit\\n' 2>/dev/null | LD_LIBRARY_PATH=/data/adb/ksu/lib64:/data/adb/ksu/lib \"\$D/ksud-cleanroom\" debug su 2>/dev/null | head -1) || true\n" +
                "case \"\$PRE\" in\n" +
                "  *uid=0*) echo '[precheck] 当前 boot 已有 root（KernelSU 模块已加载）；请重启手机后再跑，否则本轮会失败或误报'; exit 9;;\n" +
                "esac\n" +
                "exec sh \"\$D/ksu_chain.sh\"\n"
    }

    private fun buildScript99233(
        stage: File,
        release: String,
        selectedPkg: String?,
        managerCertSize: Int,
        managerCertHash: String,
        safeMode: Boolean = false,
    ): String {
        val ext = stage.absolutePath.replace("'", "'\\''")
        val apk = context.applicationInfo.sourceDir.replace("'", "'\\''")
        val r = release.replace("'", "'\\''")
        val pkg = (selectedPkg ?: "").replace("'", "'\\''")
        val certSize = managerCertSize.coerceAtLeast(0).toString()
        val certHash = managerCertHash.replace("'", "").replace("\n", "")
        return "set -e\n" +
                "D=/data/local/tmp/klda-99233\n" +
                "S='$ext/99233'\n" +
                "APK='$apk'\n" +
                "R='$r'\n" +
                "rm -rf \"\$D\"\n" +
                "mkdir -p \"\$D\"\n" +
                "if [ ! -r \"\$S/cve99233\" ]; then\n" +
                "  mkdir -p /data/local/tmp/klda-99233-apk\n" +
                "  unzip -o \"\$APK\" -d /data/local/tmp/klda-99233-apk >/dev/null 2>&1 || true\n" +
                "  S=/data/local/tmp/klda-99233-apk/assets/99233\n" +
                "fi\n" +
                "cp -f \"\$S/cve99233\" \"\$S/cve99233-payload\" \"\$S/ko_patch\" " +
                "\"\$S/cve99233-post.sh\" \"\$S/profile\" \"\$S/syms\" " +
                "\"\$S/kernelsu.ko\" \"\$S/ksud\" \"\$D\"/\n" +
                "chmod 755 \"\$D/cve99233\" \"\$D/cve99233-payload\" \"\$D/ko_patch\" " +
                "\"\$D/cve99233-post.sh\" \"\$D/ksud\"\n" +
                "chmod 644 \"\$D/profile\" \"\$D/syms\" \"\$D/kernelsu.ko\"\n" +
                "printf '%s\\n' 'MANAGER_PKG=$pkg' 'MANAGER_CERT_SIZE=$certSize' " +
                "'MANAGER_CERT_HASH=$certHash' 'SELINUX_HIDE=0' " +
                "'SAFE_MODE=${if (safeMode) 1 else 0}' > \"\$D/cve99233-post.env\"\n" +
                "cp -f \"\$D/cve99233-post.sh\" /data/local/tmp/cve99233-post.sh\n" +
                "cp -f \"\$D/cve99233-post.env\" /data/local/tmp/cve99233-post.env\n" +
                "cp -f \"\$D/ksud\" /data/local/tmp/ksud\n" +
                "chmod 755 /data/local/tmp/ksud /data/local/tmp/cve99233-post.sh\n" +
                "export CC99233_PROFILE=\"\$D/profile\"\n" +
                "export CC_M9_PAYLOAD=\"\$D/cve99233-payload\"\n" +
                "export CC99233_REQUIRE_PROFILE=1\n" +
                "export SAFE_MODE='${if (safeMode) 1 else 0}'\n" +
                "cd \"\$D\"\n" +
                "echo \"HB99233_ENV uid=\$(id -u) selinux=\$(getenforce) uhid=\$(ls -l /dev/uhid 2>&1)\"\n" +
                "if [ ! -x \"\$D/cve99233\" ]; then echo 'HB99233_ENGINE=missing'; ls -l \"\$D\"; exit 1; fi\n" +
                "PRE=\$(printf 'id\\nexit\\n' 2>/dev/null | LD_LIBRARY_PATH=/data/adb/ksu/lib64:/data/adb/ksu/lib \"\$D/ksud\" debug su 2>/dev/null | head -1) || true\n" +
                "case \"\$PRE\" in\n" +
                "  *uid=0*) echo '[precheck] 当前 boot 已有 root（KernelSU 模块已加载）；请重启手机后再跑，否则本轮会失败或误报'; exit 9;;\n" +
                "esac\n" +
                "LEAK=\n" +
                "SLIDE=\n" +
                "i=0\n" +
                "while [ \"\$i\" -lt 3 ]; do\n" +
                "  i=\$((i+1))\n" +
                "  LEAK=\$(./cve99233 leakprof 2>&1) || true\n" +
                "  echo \"\$LEAK\"\n" +
                "  SLIDE=\$(printf '%s\\n' \"\$LEAK\" | sed -n 's/.*slide=0x\\([0-9a-f]*\\).*/\\1/p')\n" +
                "  if [ -n \"\$SLIDE\" ]; then break; fi\n" +
                "  echo \"HB99233_LEAK_RETRY=\$i\"\n" +
                "  sleep 2\n" +
                "done\n" +
                "if [ -z \"\$SLIDE\" ]; then echo 'HB99233_LEAK=fail'; ls -l \"\$D/profile\" \"\$D/cve99233\" 2>&1; exit 1; fi\n" +
                "echo \"HB99233_SLIDE=0x\$SLIDE\"\n" +
                "./ko_patch kernelsu.ko kernelsu-patched.ko syms \"0x\$SLIDE\" \"\$R\"\n" +
                "cp -f kernelsu-patched.ko /data/local/tmp/cve99233-manager-patched.ko\n" +
                "chmod 644 /data/local/tmp/cve99233-manager-patched.ko\n" +
                "exec ./cve99233 m9\n"
    }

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
        mutableStateOf(prefs.getBoolean(KEY_THEME_FOLLOW_SYSTEM, true))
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
                            safeMode = state.safeMode,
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
                            onSafeModeChange = { runner.setSafeMode(it) },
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
                if (state.updateRequired) {
                    UpdateRequiredDialog(
                        message = state.updateMessage,
                        latestVersion = state.latestVersionName,
                        onExit = { context.findActivity()?.finish() },
                    )
                } else if (showDisclaimer) {
                    DisclaimerDialog(onAcknowledge = {
                        prefs.edit().putBoolean(KEY_DISCLAIMER_ACK, true).apply()
                        showDisclaimer = false
                    })
                }
            }
        }
    }
}

private fun Context.findActivity(): Activity? {
    var ctx: Context? = this
    while (ctx is ContextWrapper) {
        if (ctx is Activity) return ctx
        ctx = ctx.baseContext
    }
    return null
}

@Composable
private fun UpdateRequiredDialog(
    message: String,
    latestVersion: String,
    onExit: () -> Unit,
) {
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
                    "版本已停止支持",
                    style = TextStyle(
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold,
                        color = KText,
                    ),
                )
                Spacer(Modifier.height(12.dp))
                BasicText(
                    if (latestVersion.isNotBlank()) {
                        "检测到新版本 $latestVersion，当前版本已不再支持使用。" +
                            "请通过官方渠道更新后再使用。"
                    } else {
                        message
                    },
                    style = TextStyle(fontSize = 15.sp, lineHeight = 23.sp, color = KSub),
                )
                Spacer(Modifier.height(18.dp))
                Box(
                    Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .clip(RoundedCornerShape(24.dp))
                        .background(KAccent)
                        .clickable { onExit() },
                    contentAlignment = Alignment.Center,
                ) {
                    BasicText(
                        "退出",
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
            item { InfoCard(state, runner) }
            item { ControlsCard(state, runner) }
            item { LogSection(state, runner) }
        }
        Column(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 10.dp),
        ) {
            ExecuteButton(state, runner)
            if (state.suggestReboot && !state.running && state.root != "已就绪") {
                Spacer(Modifier.height(6.dp))
                BasicText(
                    "提权未成功：可在上方「提权路线」切换其他路线后再试",
                    modifier = Modifier.align(Alignment.CenterHorizontally),
                    style = TextStyle(fontSize = 12.sp, color = KAmber),
                )
            }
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
    val matched = state.serverStatus == "已连接" && state.serverRouteKey != null
    val supported = state.online && matched
    val rooted = state.root == "已就绪"
    val running = state.running
    val title = when {
        running -> "执行中"
        rooted -> "Root 已就绪"
        !state.online -> "未联网"
        !matched -> when {
            state.serverStatus == "匹配中" -> "匹配中"
            state.serverStatus == "未绑定" -> "未绑定"
            state.serverError.contains("服务维护") -> "服务维护中"
            else -> "不支持"
        }
        !authorized -> "需要授权"
        else -> "受支持"
    }
    val subtitle = when {
        running -> "${state.exploitRoute} · ${state.manager}"
        rooted -> if (canRun(state)) {
            "可以打开管理器"
        } else {
            "联网并匹配内核后才可打开管理器"
        }
        !state.online -> "网络不可用，已禁止执行"
        !matched -> when {
            state.serverStatus == "匹配中" -> "正在匹配内核…"
            state.serverStatus == "未绑定" -> "请先获取绑定码完成服务器绑定"
            state.serverError.isNotBlank() -> state.serverError
            else -> "内核未匹配或服务器不可达"
        }
        !authorized -> "Shizuku 未授权，点此授权"
        else -> "Shizuku 已就绪"
    }
    val accent = when {
        running -> KAccent
        !supported -> KRed
        !authorized -> KAmber
        else -> KGreen
    }
    val bg = when {
        running -> KBlueBg
        !supported -> KRedBg
        !authorized -> KAmberBg
        else -> KGreenBg
    }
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
                StatusGlyph(ok = supported && authorized, color = accent)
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
private fun InfoCard(state: WinRootState, runner: WinRootRunner) {
    val context = LocalContext.current
    var routeExpanded by remember { mutableStateOf(false) }
    GlassCard {
        InfoRow("设备", prettyDeviceName(state).ifBlank { "读取中…" })
        Spacer(Modifier.height(16.dp))
        InfoRow("服务器", serverValue(state))
        Spacer(Modifier.height(6.dp))
        Row(
            Modifier
                .clip(RoundedCornerShape(8.dp))
                .clickable { openQqGroup(context, "127930421") }
                .padding(vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            BasicText(
                "QQ群：127930421　入群直接发送绑定码",
                style = TextStyle(fontSize = 12.sp, lineHeight = 18.sp, color = KAccent),
            )
            Spacer(Modifier.width(6.dp))
            BasicText("↗", style = TextStyle(fontSize = 12.sp, color = KAccent))
        }
        if (state.serverToken.isNullOrBlank()) {
            Spacer(Modifier.height(10.dp))
            InviteField(state, runner)
        } else {
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(18.dp)) {
                LinkText("重新匹配") { runner.refreshServer() }
                LinkText("解除绑定") { runner.clearServer() }
            }
        }
        if (state.serverError.isNotBlank()) {
            Spacer(Modifier.height(6.dp))
            BasicText(
                state.serverError,
                style = TextStyle(fontSize = 11.sp, color = KAmber),
            )
        }
        Spacer(Modifier.height(16.dp))
        InfoRow("内核", state.kernel.ifBlank { "读取中…" })
        Spacer(Modifier.height(16.dp))
        ClickableInfoRow(
            label = "提权路线",
            value = when {
                !state.online -> "网络不可用"
                state.serverStatus == "匹配中" -> "匹配中…"
                state.serverStatus != "已连接" || state.serverRouteKey == null -> "内核未匹配"
                else -> if (state.autoRoute) "自动 · ${state.exploitRoute}" else state.exploitRoute
            },
            onClick = { routeExpanded = !routeExpanded },
        )
        AnimatedVisibility(
            visible = routeExpanded,
            enter = expandVertically() + fadeIn(),
            exit = shrinkVertically() + fadeOut(),
        ) {
            Column(
                Modifier.padding(top = 10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                val recommended = state.recommendedRoute
                DarkOptionRow(
                    title = "自动选择路线",
                    subtitle = when {
                        !state.autoRoute -> "已关闭，手动选择"
                        recommended != null -> "服务器推荐：$recommended"
                        else -> "服务器暂无推荐，按可用顺序"
                    },
                    selected = state.autoRoute,
                    enabled = state.online && state.serverStatus == "已连接" &&
                        state.serverRouteKey != null,
                    onClick = { runner.setAutoRoute(!state.autoRoute) },
                )
                Spacer(Modifier.height(4.dp))
                for (route in EXPLOIT_ROUTES) {
                    val status = state.serverRoutes.firstOrNull { it.id == route }?.status
                    val blocked = routeBlockedByManager(state.kernel, state.managerPkg, route)
                    val available = state.online && state.serverStatus == "已连接" &&
                        status != null && status != "disabled" && !blocked
                    DarkOptionRow(
                        title = route,
                        subtitle = when {
                            blocked -> "不可用 · 请改用官方 KernelSU"
                            route == state.exploitRoute && available && route == recommended ->
                                "当前 · 服务器推荐"
                            route == state.exploitRoute && available -> "当前"
                            route == recommended -> "服务器推荐 · ${routeStatusLabel(status ?: "")}"
                            status != null -> "服务器：${routeStatusLabel(status)}"
                            state.serverStatus == "匹配中" -> "等待服务器匹配…"
                            else -> "服务器未开放"
                        },
                        selected = route == state.exploitRoute && available,
                        enabled = available,
                        onClick = {
                            if (available) {
                                runner.selectExploitRoute(route)
                                routeExpanded = false
                            }
                        },
                    )
                }
            }
        }
    }
}

/** 只有联网且服务器已匹配到内核时才允许执行提权。 */
private fun prettyDeviceName(state: WinRootState): String {
    val model = Build.MODEL.orEmpty()
    val mapped = when (model) {
        "AAK-AN00" -> "荣耀 WIN RT"
        "MTN-AN00" -> "荣耀 X70"
        else -> ""
    }
    if (mapped.isNotBlank()) return mapped
    val label = state.serverKernel.substringAfter("· ", "").trim()
    if (label.isNotBlank()) {
        return label
            .replace("HONOR", "荣耀", ignoreCase = true)
            .substringBefore(" (")
            .substringBefore(" 6.")
            .substringBefore(" 11.")
            .substringBefore(" 112sp")
            .substringBefore(" 110sp")
            .trim()
    }
    return listOf(Build.MANUFACTURER.orEmpty(), model)
        .filter { it.isNotBlank() }
        .joinToString(" ")
}

private fun canRun(state: WinRootState): Boolean =
    state.online &&
        state.serverStatus == "已连接" &&
        state.serverRouteKey != null &&
        state.serverRoutes.isNotEmpty()

private fun serverValue(state: WinRootState): String = when (state.serverStatus) {
    "已连接" -> state.serverKernel.ifBlank { "已连接" }
    "匹配中" -> "匹配中…"
    "绑定中" -> "绑定中…"
    "连接失败" -> "连接失败"
    "绑定失败" -> "绑定失败"
    else -> "未绑定"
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
private fun InviteField(state: WinRootState, runner: WinRootRunner) {
    val context = LocalContext.current
    Column(Modifier.fillMaxWidth()) {
        Row(
            Modifier
                .fillMaxWidth()
                .padding(top = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            BasicText(
                if (state.claiming) "获取中…" else "获取绑定码",
                modifier = Modifier
                    .clip(RoundedCornerShape(10.dp))
                    .clickable { if (!state.claiming) runner.claimBinding() }
                    .padding(horizontal = 8.dp, vertical = 6.dp),
                style = TextStyle(fontSize = 12.sp, color = KAccent),
            )
            if (state.claimCode.isNotEmpty()) {
                BasicText(
                    "绑定码：${state.claimCode}",
                    style = TextStyle(fontSize = 12.sp, color = KText),
                )
                BasicText(
                    "复制",
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .clickable {
                            val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            clipboard.setPrimaryClip(ClipData.newPlainText("KLDA 绑定码", state.claimCode))
                        }
                        .padding(horizontal = 8.dp, vertical = 6.dp),
                    style = TextStyle(fontSize = 12.sp, color = KAccent),
                )
            }
        }
        if (state.claimCode.isNotEmpty()) {
            BasicText(
                "在群里直接发送：${state.claimCode}（只发这 6 位，不用 @，App 会自动绑定）",
                modifier = Modifier.padding(top = 2.dp),
                style = TextStyle(fontSize = 11.sp, color = KSub),
            )
        }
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
                        val routeHint = managerRouteHint(state.kernel, opt.pkg, state.exploitRoute)
                        DarkOptionRow(
                            title = opt.label,
                            subtitle = when {
                                !supported -> runner.managerUnsupportedHint(opt.pkg)
                                opt.pkg == state.managerPkg && routeHint != null -> "当前 · $routeHint"
                                opt.pkg == state.managerPkg -> "当前"
                                routeHint != null -> routeHint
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
        ToggleRow(
            title = "自动上传日志",
            subtitle = if (state.autoUpload) "运行结束上传到服务器" else "已关闭",
            checked = state.autoUpload,
            onToggle = { runner.setAutoUpload(it) },
        )
        Spacer(Modifier.height(18.dp))
        CleanTempRow(
            authorized = authorized,
            busy = state.running || state.starting,
            cleaning = state.cleaning,
            onClick = { runner.cleanTemp() },
        )
    }
}

@Composable
private fun CleanTempRow(
    authorized: Boolean,
    busy: Boolean,
    cleaning: Boolean,
    onClick: () -> Unit,
) {
    val enabled = !busy && !cleaning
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
                    busy -> "提权过程中，暂不可清空"
                    cleaning -> "正在清空…"
                    !authorized -> "需要 Shizuku 授权"
                    else -> "提权前清空 /data/local/tmp 目录（全部文件）"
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
private fun ExecuteButton(state: WinRootState, runner: WinRootRunner) {
    val rooted = state.root == "已就绪"
    // 已 root 时的“打开管理器”同样受联网 + 内核匹配约束，不满足就置灰。
    val enabled = state.running || canRun(state)
    val label = when {
        state.running -> "停止"
        rooted -> "打开管理器"
        else -> "执行"
    }
    val bg = when {
        state.running -> KAmber
        rooted && enabled -> KGreen
        enabled -> KAccent
        else -> KDisabled
    }
    Box(
        Modifier
            .fillMaxWidth()
            .height(56.dp)
            .clip(RoundedCornerShape(28.dp))
            .background(bg)
            .clickable(enabled) {
                when {
                    state.running -> runner.stop()
                    rooted -> runner.openManager()
                    else -> runner.start()
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        BasicText(
            label,
            style = TextStyle(fontSize = 18.sp, fontWeight = FontWeight.Bold, color = Color.White),
        )
    }
}

@Composable
private fun LogSection(state: WinRootState, runner: WinRootRunner) {
    var expanded by remember { mutableStateOf(false) }
    LaunchedEffect(state.running) {
        if (state.running) expanded = true
    }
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
            if (state.running) {
                Box(
                    Modifier
                        .clip(RoundedCornerShape(12.dp))
                        .background(KAccent.copy(alpha = 0.16f))
                        .clickable { runner.uploadCurrentLog() }
                        .padding(horizontal = 8.dp, vertical = 4.dp),
                ) {
                    BasicText(
                        "上传当前日志",
                        style = TextStyle(fontSize = 11.sp, color = KAccent),
                    )
                }
                Spacer(Modifier.width(8.dp))
            }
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
    safeMode: Boolean,
    onFollowSystemChange: (Boolean) -> Unit,
    onSafeModeChange: (Boolean) -> Unit,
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
            BasicText("高级", style = TextStyle(
                fontSize = 15.sp, fontWeight = FontWeight.Bold, color = KText))
            Spacer(Modifier.height(4.dp))
            ToggleRow(
                title = "安全模式",
                subtitle = if (safeMode) {
                    "已开启：提权后禁用 /data/adb/modules 下所有模块（下次启动生效）"
                } else {
                    "已关闭：不修改已安装模块"
                },
                checked = safeMode,
                onToggle = onSafeModeChange,
            )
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
                AboutChip("99491 主力", KGreenBg, KGreen)
                AboutChip("53361 实验", KAmberBg, KAmber)
                AboutChip("99233 实验", KAmberBg, KAmber)
            }
        }
        Spacer(Modifier.height(12.dp))
        GlassCard {
            BasicText("核心特性", style = TextStyle(
                fontSize = 15.sp, fontWeight = FontWeight.Bold, color = KText))
            Spacer(Modifier.height(12.dp))
            AboutFeature("服务器驱动", "内核与路线由服务器匹配，只开放当前可用的组合。")
            Spacer(Modifier.height(10.dp))
            AboutFeature("临时提权", "重启失效，不写入 boot 或分区；请勿用于非自有设备。")
            Spacer(Modifier.height(10.dp))
            AboutFeature("免费使用", "免费应用，禁止倒卖；交流群 127930421。")
        }
        Spacer(Modifier.height(12.dp))
        GlassCard {
            BasicText("开发者", style = TextStyle(
                fontSize = 15.sp, fontWeight = FontWeight.Bold, color = KText))
            Spacer(Modifier.height(4.dp))
            Row(
                Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .clickable { openUrl(context, "https://github.com/KAILANGDEAO") }
                    .padding(vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    BasicText("KAILANGDEAO", style = TextStyle(
                        fontSize = 14.sp, fontWeight = FontWeight.Bold, color = KText))
                    Spacer(Modifier.height(2.dp))
                    BasicText("GitHub · App 开源仓库 / 问题反馈", style = TextStyle(
                        fontSize = 11.sp, color = KSub))
                }
                BasicText("↗", style = TextStyle(fontSize = 14.sp, color = KSub))
            }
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
            BasicText("提权相关仓库", style = TextStyle(
                fontSize = 15.sp, fontWeight = FontWeight.Bold, color = KText))
            Spacer(Modifier.height(6.dp))
            for (repo in EXPLOIT_REPOS) {
                RepoRow(repo)
            }
            Spacer(Modifier.height(6.dp))
            BasicText(
                "99491 为主力，53361 / 99233 / 43499 / 98260 为实验路线。内核资产由服务器按设备下发。",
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
                "仅在受支持的机型或内核上使用；提权过程可能触发内核崩溃或设备重启；" +
                    "提权后使用风险自负。",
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
            BasicText("KLDA © 2026 AOKAOKA · App 源码以 Apache-2.0 开源", style = TextStyle(
                fontSize = 12.sp, color = KText))
            Spacer(Modifier.height(6.dp))
            BasicText(
                "第三方组件：\n" +
                    "• CVE-2026-99491：GPL-2.0\n" +
                    "• CVE-2026-53361：MPL-2.0\n" +
                    "• CVE-2026-99233：MPL-2.0\n" +
                    "• CVE-2026-99235：MPL-2.0\n" +
                    "• CVE-2026-99490：MPL-2.0\n" +
                    "• CVE-2026-143204：GPL-2.0（AwesomeHyper 移植）\n" +
                    "• CVE-2026-98260：MIT（woshigenm 上游重建）\n" +
                    "• KernelSU / SukiSU Nova：GPL-3.0\n" +
                    "• ko_patch：MIT\n" +
                    "• AndroidX / Compose / Kotlin / Miuix / Shizuku：Apache-2.0\n" +
                    "• eddsa：CC0-1.0",
                style = TextStyle(fontSize = 11.sp, lineHeight = 18.sp, color = KSub),
            )
            Spacer(Modifier.height(6.dp))
            BasicText(
                "完整许可证文本随 APK 放在 assets/licenses/。App 源码开源；内核资产（profile、符号表、KO 与提权引擎包）不公开。" +
                    "CVE-2026-98260 使用 woshigenm 的 MIT 上游重建，完整声明见第三方许可。",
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

/** 直接打开 QQ 群资料卡；没有 QQ 时把群号复制到剪贴板。 */
private fun openQqGroup(context: Context, groupUin: String) {
    val deepLinks = listOf(
        "mqqapi://card/show_pslcard?src_type=internal&version=1&uin=$groupUin&card_type=group&source=qrcode",
        "mqq://im/chat?chat_type=group&uin=$groupUin&version=1&src_type=web",
    )
    // 优先明确指定 QQ，避免被浏览器接走。
    for (url in deepLinks) {
        try {
            context.startActivity(
                Intent(Intent.ACTION_VIEW, Uri.parse(url))
                    .setPackage("com.tencent.mobileqq")
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
            return
        } catch (_: Throwable) {
        }
    }
    // TIM / QQ HD 等变体。
    for (url in deepLinks) {
        try {
            context.startActivity(
                Intent(Intent.ACTION_VIEW, Uri.parse(url))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
            return
        } catch (_: Throwable) {
        }
    }
    try {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("KLDA QQ群", groupUin))
        Toast.makeText(context, "未找到 QQ，群号已复制：$groupUin", Toast.LENGTH_LONG).show()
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
