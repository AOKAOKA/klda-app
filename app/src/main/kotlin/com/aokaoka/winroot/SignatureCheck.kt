package com.aokaoka.winroot

import android.content.Context
import android.content.pm.PackageManager
import java.security.MessageDigest

object SignatureCheck {
    // CN=WinRoot 的证书 SHA-256；改包重签后这个值会变。
    const val OFFICIAL_SHA256 =
        "10eb995a7f596ca4f60914a2db152f0960614f0ef5ccc23973fa0fde452ce749"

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

    fun isOfficial(context: Context): Boolean = signerSha256(context) == OFFICIAL_SHA256
}
