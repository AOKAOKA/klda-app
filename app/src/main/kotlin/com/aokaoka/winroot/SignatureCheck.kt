package com.aokaoka.winroot

import android.content.Context
import android.content.pm.PackageManager
import java.security.MessageDigest

object SignatureCheck {
    // 默认是官方签名证书的 SHA-256；开源自构建通过
    // -PkldaOfficialSha256=<你的证书哈希> 覆盖，留空则不校验签名。
    val OFFICIAL_SHA256: String = BuildConfig.OFFICIAL_SHA256

    fun signerSha256(context: Context): String? {
        return runCatching {
            val info = context.packageManager.getPackageInfo(
                context.packageName,
                PackageManager.GET_SIGNING_CERTIFICATES,
            )
            @Suppress("DEPRECATION")
            val signatures = info.signingInfo?.apkContentsSigners ?: info.signatures
            val signature = signatures?.firstOrNull() ?: return@runCatching null
            MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())
                .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        }.getOrNull()
    }

    fun isOfficial(context: Context): Boolean =
        OFFICIAL_SHA256.isBlank() || signerSha256(context) == OFFICIAL_SHA256
}
