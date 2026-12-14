package io.github.dazedcoder1.sfe

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.dazedcoder1.sfe.ui.SecureFileApp
import io.github.dazedcoder1.sfe.ui.SecureFileTheme
import io.github.dazedcoder1.sfe.ui.isDark
import kotlin.concurrent.thread

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()

    /** The app shows its text in the language picked in Settings (English unless changed). */
    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(L10n.wrap(newBase, Prefs(newBase).language))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        if (intent?.getBooleanExtra("selftest", false) == true) {
            thread(name = "sfe-selftest") {
                runCatching { SelfTest.run() }
                    .onSuccess { Log.i("SFE", it) }
                    .onFailure { Log.e("SFE", "SFE_SELFTEST FAILED: $it", it) }
            }
        }
        if (savedInstanceState == null) handle(intent)
        setContent {
            val dark = isDark(vm.theme)
            val work by vm.work.collectAsStateWithLifecycle()
            LaunchedEffect(vm.secureScreen) {
                if (vm.secureScreen) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
            val keepOn = work != null || vm.rooms.active
            LaunchedEffect(keepOn) {
                if (keepOn) window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                else window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            }
            SecureFileTheme(dark) { SecureFileApp(vm) }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    /** Files shared to the app, or opened with it, go to Encrypt or Decrypt depending on what they are. */
    private fun handle(intent: Intent?) {
        intent ?: return
        val uris = mutableListOf<Uri>()
        when (intent.action) {
            Intent.ACTION_SEND -> intent.stream()?.let(uris::add)
            Intent.ACTION_SEND_MULTIPLE -> uris += intent.streams()
            Intent.ACTION_VIEW -> intent.data?.let(uris::add)
        }
        if (uris.isNotEmpty()) vm.receive(uris)
    }

    @Suppress("DEPRECATION")
    private fun Intent.stream(): Uri? =
        if (Build.VERSION.SDK_INT >= 33) getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java) else getParcelableExtra(Intent.EXTRA_STREAM)

    @Suppress("DEPRECATION")
    private fun Intent.streams(): List<Uri> =
        (if (Build.VERSION.SDK_INT >= 33) getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java) else getParcelableArrayListExtra(Intent.EXTRA_STREAM))
            ?: emptyList()
}
