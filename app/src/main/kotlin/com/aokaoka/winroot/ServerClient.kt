package com.aokaoka.winroot

import android.content.Context
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import net.i2p.crypto.eddsa.EdDSAEngine
import net.i2p.crypto.eddsa.EdDSAPublicKey
import net.i2p.crypto.eddsa.spec.EdDSANamedCurveTable
import net.i2p.crypto.eddsa.spec.EdDSAPublicKeySpec
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.UUID
import java.util.zip.GZIPInputStream
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

const val SERVER_BASE_URL = "https://klda.aokaoka.top"
const val SERVER_KEY_ID = "25eee4754d48f78c"
const val SERVER_PUBLIC_KEY_B64 = "QiBK1iGdkaI4HSo9/SUqXxsRB4eY2JxmH5ly8RASzT0="

class ServerException(message: String) : Exception(message)

data class ServerRoute(
    val id: String,
    val status: String,
    val payload: JSONObject,
    val manifest: JSONObject,
)

/** 一次 match 的票据快照：下载和加密必须始终用同一对 header/key，
 *  不能被并发的另一次 match 改写。 */
data class RunTicket(
    val header: String,
    val key: ByteArray,
)

data class ServerMatch(
    val release: String,
    val device: String,
    val routes: List<ServerRoute>,
    val recommended: String? = null,
    val ticket: RunTicket? = null,
)

data class AppVersionInfo(
    val latestCode: Long,
    val latestName: String,
    val minSupportedCode: Long,
    val message: String,
)

data class ClaimStatus(
    val status: String,
    val inviteCode: String?,
)

class ServerClient(private val context: Context) {

    private val apkSha256Value: String by lazy {
        val digest = MessageDigest.getInstance("SHA-256")
        File(context.applicationInfo.sourceDir).inputStream().use { input ->
            val buffer = ByteArray(65536)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                digest.update(buffer, 0, read)
            }
        }
        digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    fun apkSha256(): String = apkSha256Value

    fun deviceHash(): String {
        val androidId = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        }.getOrNull().orEmpty()
        // 包名已改为 com.aokaoka.klda；设备哈希继续使用旧包名，
        // 避免换包后所有服务器设备绑定/令牌失效。
        val raw = "winroot|$androidId|com.aokaoka.winroot"
        return sha256Hex(raw.toByteArray())
    }

    private val deviceKeyAlias = "klda_device_signing_v1"

    /** 运行时读取自身签名证书摘要；改包重签后这里会变成攻击者的证书。 */
    private val apkSignerSha256: String by lazy {
        SignatureCheck.signerSha256(context).orEmpty()
    }

    /** Android Keystore 中的 ECDSA P-256 密钥；私钥不可导出。 */
    @Synchronized
    private fun deviceKeyPair(): KeyPair {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = keyStore.getEntry(deviceKeyAlias, null) as? KeyStore.PrivateKeyEntry
        if (existing != null) {
            return KeyPair(existing.certificate.publicKey, existing.privateKey)
        }
        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            "AndroidKeyStore",
        )
        generator.initialize(
            KeyGenParameterSpec.Builder(
                deviceKeyAlias,
                KeyProperties.PURPOSE_SIGN,
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
        )
        return generator.generateKeyPair()
    }

    private fun devicePublicKeyB64(): String =
        Base64.encodeToString(deviceKeyPair().public.encoded, Base64.NO_WRAP)

    private fun signatureHeaders(
        method: String,
        path: String,
        body: ByteArray?,
    ): List<Pair<String, String>> {
        val timestamp = System.currentTimeMillis() / 1000L
        val nonce = UUID.randomUUID().toString().replace("-", "")
        val signer = apkSignerSha256
        val canonical = buildString {
            append(method.uppercase())
            append('\n')
            append(path)
            append('\n')
            append(sha256Hex(body ?: ByteArray(0)))
            append('\n')
            append(timestamp)
            append('\n')
            append(nonce)
            // 签名证书摘要也进规范化串：中间人改不了，服务端才能把它当硬条件。
            if (signer.isNotBlank()) {
                append('\n')
                append(signer)
            }
        }
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(deviceKeyPair().private)
            update(canonical.toByteArray(Charsets.UTF_8))
            sign()
        }
        return listOf(
            "X-Device-Timestamp" to timestamp.toString(),
            "X-Device-Nonce" to nonce,
            "X-Device-Signature" to Base64.encodeToString(signature, Base64.NO_WRAP),
        )
    }

    /** 老设备迁移：把当前 Keystore 公钥登记到服务器；已登记同一把钥匙时幂等。 */
    fun ensureDeviceKey(token: String) {
        val body = JSONObject().put("device_pubkey", devicePublicKeyB64()).toString()
        try {
            request("/v1/auth/device-key", "POST", token, body)
        } catch (e: ServerException) {
            // 服务器已有旧密钥：不能静默覆盖，交给上层的重新绑定流程。
            if (!e.message.orEmpty().contains("device_key_already_set")) throw e
        }
    }

    fun appVersionCode(): Long = runCatching {
        context.packageManager.getPackageInfo(context.packageName, 0).longVersionCode
    }.getOrDefault(0L)

    fun claimStart(): Pair<String, String?> {
        val body = JSONObject()
            .put("device_hash", deviceHash())
            .put("app_version", appVersionCode())
        val json = JSONObject(request("/v1/auth/claim/start", "POST", null, body.toString(), retries = 2))
        if (!json.optBoolean("ok")) {
            throw ServerException(json.optString("error", "claim_failed"))
        }
        val code = json.optString("claim_code")
        if (code.isBlank()) throw ServerException("服务器没有返回绑定码")
        return code to json.optString("expires_at").takeIf { it.isNotBlank() }
    }

    /** 机器人处理绑定码后，App 轮询取回绑定到本设备的凭证。 */
    fun claimStatus(claimCode: String): ClaimStatus {
        val body = JSONObject()
            .put("claim_code", claimCode)
            .put("device_hash", deviceHash())
        val json = JSONObject(request("/v1/auth/claim/status", "POST", null, body.toString(), retries = 1))
        if (!json.optBoolean("ok")) {
            throw ServerException(json.optString("error", "claim_failed"))
        }
        return ClaimStatus(
            status = json.optString("status"),
            inviteCode = json.optString("invite_code").takeIf { it.isNotBlank() },
        )
    }

    fun redeem(inviteCode: String, appVersion: Long): Pair<String, String?> {
        val body = JSONObject()
            .put("invite_code", inviteCode)
            .put("device_hash", deviceHash())
            .put("app_version", appVersion)
            .put("device_pubkey", devicePublicKeyB64())
        val json = JSONObject(request("/v1/auth/redeem", "POST", null, body.toString()))
        if (!json.optBoolean("ok")) {
            throw ServerException(json.optString("error", "redeem_failed"))
        }
        val token = json.optString("token")
        if (token.isBlank()) throw ServerException("服务器没有返回 token")
        return token to json.optString("expires_at").takeIf { it.isNotBlank() }
    }

    fun unbind(token: String) {
        request("/v1/auth/unbind", "POST", token, "{}")
    }

    fun appVersion(): AppVersionInfo {
        val json = JSONObject(request("/v1/app/version", "GET", null, null, retries = 1))
        if (!json.optBoolean("ok")) {
            throw ServerException(json.optString("error", "version_check_failed"))
        }
        val latest = json.optJSONObject("latest") ?: JSONObject()
        val min = json.optJSONObject("min_supported") ?: JSONObject()
        return AppVersionInfo(
            latestCode = latest.optLong("code", 0L),
            latestName = latest.optString("name", ""),
            minSupportedCode = min.optLong("code", latest.optLong("code", 0L)),
            message = json.optString("message", "当前版本已不再支持使用，请更新后再使用。"),
        )
    }

    fun match(
        token: String,
        release: String,
        fingerprint: String,
        appVersion: Long,
    ): ServerMatch {
        val query = "release=${enc(release)}&fingerprint=${enc(fingerprint)}&app_version=$appVersion"
        val json = JSONObject(request("/v1/match?$query", "GET", token, null, retries = 1))
        if (!json.optBoolean("matched")) {
            throw ServerException(json.optString("reason", "unsupported_kernel"))
        }
        val runTicket = acceptRunTicket(json.optJSONObject("ticket"))
        val kernel = json.optJSONObject("kernel") ?: JSONObject()
        val routesJson = json.optJSONArray("routes") ?: JSONArray()
        val routes = ArrayList<ServerRoute>()
        for (i in 0 until routesJson.length()) {
            val route = routesJson.optJSONObject(i) ?: continue
            val manifest = route.optJSONObject("manifest") ?: continue
            verifyManifest(manifest)
            val payload = manifest.optJSONObject("payload") ?: continue
            routes.add(
                ServerRoute(
                    id = route.optString("route"),
                    status = route.optString("status"),
                    payload = payload,
                    manifest = manifest,
                )
            )
        }
        if (routes.isEmpty()) throw ServerException("服务器没有可用路线")
        val recommended = json.optString("recommended")
            .takeIf { it.isNotBlank() && routes.any { route -> route.id == it } }
        return ServerMatch(
            release = kernel.optString("release", release),
            device = kernel.optString("device"),
            routes = routes,
            recommended = recommended,
            ticket = runTicket,
        )
    }

    /**
     * 资产下载带自动重试：传输截断、校验失败和弱网异常（Socket/DNS/超时）
     * 都是偶发的，删掉缓存再拉即可；HTTP/鉴权类错误不重试。最多 3 次，
     * 间隔 1 s、2 s。
     */
    fun downloadAsset(
        token: String,
        url: String,
        out: File,
        expectedSha256: String,
        expectedSize: Long,
        plainSha256: String? = null,
        plainSize: Long = 0L,
        enc: JSONObject? = null,
        ticket: RunTicket? = null,
    ): File {
        var last: Throwable? = null
        for (attempt in 0..2) {
            try {
                return downloadAssetOnce(
                    token, url, out, expectedSha256, expectedSize,
                    plainSha256, plainSize, enc, ticket,
                )
            } catch (e: ServerException) {
                val message = e.message.orEmpty()
                val retryable = message.contains("大小不匹配") ||
                    message.contains("SHA-256 不匹配") ||
                    message.contains("明文校验失败") ||
                    message.contains("资产解密失败")
                if (!retryable) throw e
                last = e
            } catch (e: IOException) {
                // SocketException / UnknownHostException / 超时：重试而不是整轮失败。
                last = e
            }
            out.delete()
            File(out.parentFile, out.name + ".part").delete()
            if (attempt < 2) {
                try {
                    Thread.sleep(if (attempt == 0) 1000L else 2000L)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
        }
        val err = last
        if (err is IOException) throw err
        if (err is ServerException) throw err
        throw ServerException(err?.message ?: "资产下载失败")
    }

    private fun downloadAssetOnce(
        token: String,
        url: String,
        out: File,
        expectedSha256: String,
        expectedSize: Long,
        plainSha256: String?,
        plainSize: Long,
        enc: JSONObject?,
        ticket: RunTicket?,
    ): File {
        if (!url.startsWith(SERVER_BASE_URL + "/")) {
            throw ServerException("资产地址不在服务器域名下")
        }
        if (out.isFile) {
            val cached = out.readBytes()
            val cachedOk = if (plainSha256 != null) {
                cached.size.toLong() == plainSize && sha256Hex(cached) == plainSha256
            } else {
                cached.size.toLong() == expectedSize && sha256Hex(cached) == expectedSha256
            }
            if (cachedOk) return out
        }
        out.parentFile?.mkdirs()
        val tmp = File(out.parentFile, out.name + ".part")
        val assetUrl = URL(url)
        val conn = (assetUrl.openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 15_000
            readTimeout = 120_000
            setRequestProperty("Authorization", "Bearer $token")
            setRequestProperty("X-APK-SHA256", apkSha256())
            if (apkSignerSha256.isNotBlank()) {
                setRequestProperty("X-APK-SIGNER-SHA256", apkSignerSha256)
            }
            ticket?.header?.let { setRequestProperty("X-Run-Ticket", it) }
            // 与普通请求同一套设备签名；GET 无请求体，按空字节参与摘要。
            signatureHeaders("GET", assetUrl.file, null).forEach { (name, value) ->
                setRequestProperty(name, value)
            }
            setRequestProperty("Accept", "application/octet-stream")
            // 服务器已对 application/octet-stream 开 gzip；手动声明后系统不再
            // 透明解压，下面按 Content-Encoding 自行解压。
            setRequestProperty("Accept-Encoding", "gzip")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                val text = conn.errorStream?.bufferedReader(Charsets.UTF_8)
                    ?.use { it.readText() }.orEmpty()
                val error = runCatching { JSONObject(text).optString("error") }.getOrNull()
                throw ServerException(
                    if (error.isNullOrBlank()) "资产下载失败 HTTP $code"
                    else "$error (HTTP $code)"
                )
            }
            val gzipped = conn.contentEncoding?.contains("gzip", ignoreCase = true) == true
            conn.inputStream.use { raw ->
                val input = if (gzipped) GZIPInputStream(raw) else raw
                FileOutputStream(tmp).use { output ->
                    input.copyTo(output, 65536)
                }
            }
        } finally {
            conn.disconnect()
        }
        var data = tmp.readBytes()
        if (data.size.toLong() != expectedSize) {
            tmp.delete()
            throw ServerException("资产大小不匹配")
        }
        if (sha256Hex(data) != expectedSha256) {
            tmp.delete()
            throw ServerException("资产 SHA-256 不匹配")
        }
        if (enc != null) {
            if (plainSha256 == null) {
                tmp.delete()
                throw ServerException("服务器没有提供明文哈希")
            }
            val alg = enc.optString("alg")
            if (alg != "AES-256-GCM") {
                tmp.delete()
                throw ServerException("不支持的资产加密算法：$alg")
            }
            val assetId = enc.optInt("asset_id", -1)
            if (assetId <= 0) {
                tmp.delete()
                throw ServerException("资产缺少 asset_id")
            }
            data = try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(
                    Cipher.DECRYPT_MODE,
                    SecretKeySpec(deriveAssetKey(assetId, ticket), "AES"),
                    GCMParameterSpec(128, deriveAssetNonce(assetId, ticket)),
                )
                cipher.doFinal(data)
            } catch (t: Throwable) {
                tmp.delete()
                throw ServerException(
                    "资产解密失败：${t.message ?: t.javaClass.simpleName}"
                )
            }
        }
        if (plainSha256 != null) {
            if (data.size.toLong() != plainSize || sha256Hex(data) != plainSha256) {
                tmp.delete()
                throw ServerException("资产明文校验失败")
            }
        }
        tmp.writeBytes(data)
        if (out.exists()) out.delete()
        if (!tmp.renameTo(out)) {
            tmp.copyTo(out, overwrite = true)
            tmp.delete()
        }
        return out
    }

    private fun deriveAssetKey(assetId: Int, ticket: RunTicket?): ByteArray {
        val base = ticket?.key ?: throw ServerException("缺少运行票据，无法解密资产")
        return MessageDigest.getInstance("SHA-256").apply {
            update(base)
            update("|key|".toByteArray(Charsets.US_ASCII))
            update(assetId.toString().toByteArray(Charsets.US_ASCII))
        }.digest()
    }

    private fun deriveAssetNonce(assetId: Int, ticket: RunTicket?): ByteArray {
        val base = ticket?.key ?: throw ServerException("缺少运行票据，无法解密资产")
        return MessageDigest.getInstance("SHA-256").apply {
            update(base)
            update("|nonce|".toByteArray(Charsets.US_ASCII))
            update(assetId.toString().toByteArray(Charsets.US_ASCII))
        }.digest().copyOf(12)
    }

    private fun ed25519KeyFactory(): KeyFactory {
        val failures = ArrayList<String>()
        for (provider in listOf("AndroidOpenSSL", "Conscrypt", "BC")) {
            try {
                return KeyFactory.getInstance("Ed25519", provider)
            } catch (t: Throwable) {
                failures.add("$provider: ${t.message ?: t.javaClass.simpleName}")
            }
        }
        throw ServerException(
            "此设备没有可用的 Ed25519 KeyFactory（${failures.joinToString("; ")}）"
        )
    }

    private fun ed25519Signature(): Signature {
        val failures = ArrayList<String>()
        for (provider in listOf("AndroidOpenSSL", "Conscrypt", "BC")) {
            try {
                return Signature.getInstance("Ed25519", provider)
            } catch (t: Throwable) {
                failures.add("$provider: ${t.message ?: t.javaClass.simpleName}")
            }
        }
        throw ServerException(
            "此设备没有可用的 Ed25519 Signature（${failures.joinToString("; ")}）"
        )
    }

    fun verifyManifest(manifest: JSONObject) {
        val keyId = manifest.optString("key_id")
        if (keyId != SERVER_KEY_ID) {
            throw ServerException("manifest key_id 不匹配：$keyId")
        }
        val payloadB64 = manifest.optString("payload_b64")
        val signatureB64 = manifest.optString("signature")
        if (payloadB64.isBlank() || signatureB64.isBlank()) {
            throw ServerException("manifest 缺少签名数据")
        }
        verifyEd25519(Base64.decode(payloadB64, Base64.DEFAULT), signatureB64)
    }

    private fun acceptRunTicket(ticket: JSONObject?): RunTicket? {
        if (ticket == null) return null
        val keyId = ticket.optString("key_id")
        if (keyId != SERVER_KEY_ID) {
            throw ServerException("运行票据 key_id 不匹配：$keyId")
        }
        val payloadB64 = ticket.optString("payload_b64")
        val signatureB64 = ticket.optString("signature")
        if (payloadB64.isBlank() || signatureB64.isBlank()) {
            throw ServerException("运行票据缺少签名数据")
        }
        val payloadBytes = Base64.decode(payloadB64, Base64.DEFAULT)
        verifyEd25519(payloadBytes, signatureB64)
        val payload = JSONObject(String(payloadBytes, Charsets.UTF_8))
        if (payload.optInt("v") != 1) {
            throw ServerException("运行票据版本不支持")
        }
        val expiresAt = payload.optLong("exp", 0L)
        if (expiresAt < System.currentTimeMillis() / 1000L) {
            throw ServerException("运行票据已过期")
        }
        val key = Base64.decode(payload.optString("key_b64"), Base64.DEFAULT)
        if (key.size != 32) throw ServerException("运行票据密钥长度错误")
        return RunTicket(
            header = Base64.encodeToString(
                ticket.toString().toByteArray(Charsets.UTF_8),
                Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
            ),
            key = key,
        )
    }

    private fun verifyEd25519(payload: ByteArray, signatureB64: String) {
        val signature = Base64.decode(signatureB64, Base64.DEFAULT)
        val raw = Base64.decode(SERVER_PUBLIC_KEY_B64, Base64.DEFAULT)
        if (raw.size != 32) throw ServerException("内置公钥长度错误")

        // 1) 先用系统 provider（AndroidOpenSSL / Conscrypt / BC）。
        var platformError: Throwable? = null
        val platformVerifier = try {
            ed25519PlatformSignature(raw)
        } catch (t: Throwable) {
            platformError = t
            null
        }
        if (platformVerifier != null) {
            try {
                platformVerifier.update(payload)
                if (platformVerifier.verify(signature)) return
                throw ServerException("签名校验失败")
            } catch (t: ServerException) {
                throw t
            } catch (t: Throwable) {
                // provider 注册了算法却初始化/验签异常，同样退回内置实现。
                platformError = t
            }
        }

        // 2) 系统 provider 全部不可用时，用随包的纯 Java Ed25519 验签。
        try {
            verifyEd25519Bundled(raw, payload, signature)
        } catch (t: Throwable) {
            val system = platformError?.message ?: "没有可用的系统 Ed25519 实现"
            throw ServerException(
                "Ed25519 签名校验失败：系统校验器不可用（$system）；" +
                    "内置校验器：${t.message ?: t.javaClass.simpleName}"
            )
        }
    }

    private fun ed25519PlatformSignature(raw: ByteArray): Signature {
        // Ed25519 SubjectPublicKeyInfo DER header + 32-byte raw key.
        val header = byteArrayOf(
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
        )
        val spki = header + raw
        // AndroidKeyStore claims Ed25519 on some Android 17 builds but cannot
        // import a raw SPKI public key.  Never fall back to the default
        // provider: on those builds it resolves to AndroidKeyStore and throws
        // "use KeyPairGenerator ... KeyGenParameterSpec" instead of failing
        // cleanly.  Conscrypt's Android provider is named AndroidOpenSSL.
        val keyFactory = ed25519KeyFactory()
        val verifier = ed25519Signature()
        val publicKey = keyFactory.generatePublic(X509EncodedKeySpec(spki))
        verifier.initVerify(publicKey)
        return verifier
    }

    /**
     * 随包的纯 Java Ed25519 校验，不依赖任何 JCA provider。
     * 部分 ROM（如部分国行系统）没有在 AndroidOpenSSL / BC 注册 Ed25519，
     * 系统 provider 路径必然失败，这里保证验签仍然可用。
     */
    private fun verifyEd25519Bundled(raw: ByteArray, payload: ByteArray, signature: ByteArray) {
        val curve = EdDSANamedCurveTable.getByName(EdDSANamedCurveTable.ED_25519)
        val publicKey = EdDSAPublicKey(EdDSAPublicKeySpec(raw, curve))
        val verifier = EdDSAEngine(MessageDigest.getInstance("SHA-512"))
        verifier.initVerify(publicKey)
        verifier.update(payload)
        if (!verifier.verify(signature)) {
            throw ServerException("签名校验失败")
        }
    }

    fun uploadLog(
        token: String,
        logText: String,
        kernelRelease: String,
        route: String,
        managerPkg: String,
        appVersion: Long,
        result: String,
    ): Int {
        if (logText.isBlank()) return 0
        val body = JSONObject()
            .put("log", logText.take(1_900_000))
            .put("kernel_release", kernelRelease)
            .put("route", route)
            .put("manager_pkg", managerPkg)
            .put("app_version", appVersion)
            .put("result", result)
        val json = JSONObject(request("/v1/logs", "POST", token, body.toString()))
        if (!json.optBoolean("ok")) {
            throw ServerException(json.optString("error", "log_upload_failed"))
        }
        return json.optInt("id")
    }

    private fun isTransientReset(t: IOException): Boolean {
        val message = (t.message ?: "").lowercase()
        return message.contains("connection reset") ||
            message.contains("broken pipe") ||
            message.contains("unexpected end of stream") ||
            (t is java.net.SocketException && !message.contains("timeout"))
    }

    private fun request(
        path: String,
        method: String,
        token: String?,
        body: String?,
        retries: Int = 0,
    ): String {
        val bodyBytes = body?.toByteArray(Charsets.UTF_8)
        val url = URL(if (path.startsWith("http")) path else SERVER_BASE_URL + path)
        var attempt = 0
        while (true) {
            try {
                val conn = (url.openConnection() as HttpURLConnection).apply {
                    requestMethod = method
                    connectTimeout = 15_000
                    readTimeout = 60_000
                    setRequestProperty("Accept", "application/json")
                    setRequestProperty("X-APK-SHA256", apkSha256())
                    if (apkSignerSha256.isNotBlank()) {
                        setRequestProperty("X-APK-SIGNER-SHA256", apkSignerSha256)
                    }
                    if (token != null) {
                        setRequestProperty("Authorization", "Bearer $token")
                        // 服务器登记公钥后要求每个带 token 的请求都签名；
                        // 绝对地址按 URL 的 path+query 参与规范化，不能把域名算进去。
                        val signPath = if (path.startsWith("http")) url.file else path
                        signatureHeaders(method, signPath, bodyBytes).forEach { (name, value) ->
                            setRequestProperty(name, value)
                        }
                    }
                    if (body != null) {
                        doOutput = true
                        setRequestProperty("Content-Type", "application/json; charset=utf-8")
                    }
                }
                try {
                    if (bodyBytes != null) {
                        conn.outputStream.use { it.write(bodyBytes) }
                    }
                    val code = conn.responseCode
                    val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                    val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                    if (code !in 200..299) {
                        throw ServerException(parseError(code, text))
                    }
                    return text
                } finally {
                    conn.disconnect()
                }
            } catch (t: IOException) {
                if (attempt >= retries || !isTransientReset(t)) throw t
                attempt += 1
                runCatching { Thread.sleep(350L * attempt) }
            }
        }
    }

    private fun parseError(code: Int, text: String): String {
        val error = runCatching { JSONObject(text).optString("error") }.getOrNull()
        return if (error.isNullOrBlank()) "HTTP $code" else "$error (HTTP $code)"
    }

    private fun enc(value: String): String = URLEncoder.encode(value, "UTF-8")

    private fun sha256Hex(bytes: ByteArray): String {
        return MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }
}
