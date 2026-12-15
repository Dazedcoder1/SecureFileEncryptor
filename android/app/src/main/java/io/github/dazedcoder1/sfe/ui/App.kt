package io.github.dazedcoder1.sfe.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.outlined.FavoriteBorder
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.SwapHoriz
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.dazedcoder1.sfe.MainViewModel
import io.github.dazedcoder1.sfe.Mode
import io.github.dazedcoder1.sfe.R
import io.github.dazedcoder1.sfe.tr

private data class Tab(@androidx.annotation.StringRes val title: Int, val icon: androidx.compose.ui.graphics.vector.ImageVector)

private val tabs = listOf(
    Tab(R.string.encrypt, Icons.Outlined.Lock),
    Tab(R.string.decrypt, Icons.Outlined.LockOpen),
    Tab(R.string.rooms, Icons.Outlined.SwapHoriz),
    Tab(R.string.activity, Icons.Outlined.History),
    Tab(R.string.settings, Icons.Outlined.Settings),
)

@Composable
fun SecureFileApp(vm: MainViewModel) {
    val p = LocalPalette.current
    val work by vm.work.collectAsStateWithLifecycle()
    var pendingStart by rememberSaveable { mutableStateOf<String?>(null) }
    val chooseFolder = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { tree ->
        val start = pendingStart
        pendingStart = null
        if (tree != null) {
            vm.setOutput(tree)
            when (start) {
                Mode.ENCRYPT.name -> vm.startEncrypt()
                Mode.DECRYPT.name -> vm.startDecrypt()
            }
        }
    }
    val chooseOutput: (Mode?) -> Unit = { mode ->
        pendingStart = mode?.name
        chooseFolder.launch(vm.outputTree)
    }

    val snackbar = remember { SnackbarHostState() }
    val notice = vm.notice
    LaunchedEffect(notice) {
        if (notice != null && vm.encryptSummary == null && vm.decryptSummary == null) {
            snackbar.showSnackbar(notice)
            vm.notice = null
        }
    }

    Scaffold(
        containerColor = p.bg,
        contentWindowInsets = WindowInsets(0),
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            Column(Modifier.background(p.bar).statusBarsPadding()) {
                Row(Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    BrandMark(30.dp)
                    Text(
                        tr(R.string.app_name), color = p.text, fontWeight = FontWeight.Bold, fontSize = 17.sp,
                        maxLines = 1, overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.padding(start = 10.dp).weight(1f),
                    )
                    SupportButton()
                }
                HorizontalDivider(color = p.border)
            }
        },
        bottomBar = {
            NavigationBar(containerColor = p.bar, tonalElevation = 0.dp) {
                tabs.forEachIndexed { i, tab ->
                    NavigationBarItem(
                        selected = vm.page == i,
                        onClick = { vm.page = i },
                        icon = { Icon(tab.icon, contentDescription = null) },
                        label = { Text(tr(tab.title)) },
                        enabled = work == null || i >= 2 || vm.page == i,
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = p.accent, selectedTextColor = p.accent, indicatorColor = p.accentSoft,
                            unselectedIconColor = p.muted, unselectedTextColor = p.muted,
                        ),
                    )
                }
            }
        },
    ) { inner ->
        Column(Modifier.fillMaxSize().padding(inner)) {
            when (vm.page) {
                0 -> EncryptScreen(vm, chooseOutput)
                1 -> DecryptScreen(vm, chooseOutput)
                2 -> RoomsScreen(vm) { chooseOutput(null) }
                3 -> ActivityScreen(vm)
                MainViewModel.KEYS_PAGE -> KeysScreen(vm)
                else -> SettingsScreen(vm, chooseOutput)
            }
        }
    }
}

/** The project's Patreon page, linked from the top bar and from Settings. */
const val PATREON_URL = "https://patreon.com/ShamsTahzib"

/** A small "Support" pill at the right of the top bar that opens the Patreon page. */
@Composable
private fun SupportButton() {
    val p = LocalPalette.current
    val uri = LocalUriHandler.current
    val label = tr(R.string.support_on_patreon)
    Row(
        Modifier
            .clip(RoundedCornerShape(50))
            .background(p.accentSoft)
            .clickable(onClickLabel = label, role = Role.Button) { uri.openUri(PATREON_URL) }
            .semantics { contentDescription = label }
            .padding(horizontal = 12.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(Icons.Outlined.FavoriteBorder, contentDescription = null, tint = p.accent, modifier = Modifier.size(16.dp))
        Text(tr(R.string.support), color = p.accent, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, modifier = Modifier.padding(start = 6.dp))
    }
}
