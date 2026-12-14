package io.github.dazedcoder1.sfe

import android.content.Context
import android.os.Build
import io.github.dazedcoder1.sfe.core.Updates
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException
import java.util.concurrent.TimeUnit

/**
 * The opt-in check for a newer release (see Updates in the core). Only offered
 * when the app was installed from the APK: an app store updates its own copies.
 */
object UpdateCheck {
    /** Installers that update the app themselves. */
    private val STORES = setOf(
        "com.android.vending", // Google Play
        "org.fdroid.fdroid",
        "org.fdroid.basic",
        "com.looker.droidify",
        "com.machiav3lli.fdroid", // Neo Store
        "dev.imranr.obtainium",
        "com.sec.android.app.samsungapps",
        "com.amazon.venezia",
        "com.huawei.appmarket",
    )

    fun installedFromApk(context: Context): Boolean {
        val pm = context.packageManager
        val installer = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(context.packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(context.packageName)
            }
        }.getOrNull()
        return installer == null || installer !in STORES
    }

    private val client by lazy {
        OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .followRedirects(false)
            .build()
    }

    /** Ask GitHub once. Throws IOException if it can't be reached. Call off the main thread. */
    fun fetch(current: String): Updates.Release? {
        val request = Request.Builder()
            .url(Updates.LATEST_URL)
            .header("User-Agent", Updates.USER_AGENT)
            .header("Accept", "application/vnd.github+json")
            .build()
        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) throw IOException("GitHub answered ${response.code}")
            val source = response.body?.source() ?: return null
            source.request(Updates.MAX_RESPONSE.toLong())
            val n = minOf(source.buffer.size, Updates.MAX_RESPONSE.toLong())
            return Updates.parse(source.buffer.readUtf8(n), current)
        }
    }
}
