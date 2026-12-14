package io.github.dazedcoder1.sfe.ui

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.text.format.DateUtils
import android.text.format.Formatter
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CreateNewFolder
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material.icons.outlined.NoteAdd
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.dazedcoder1.sfe.BuildConfig
import io.github.dazedcoder1.sfe.Item
import io.github.dazedcoder1.sfe.ItemState
import io.github.dazedcoder1.sfe.MainViewModel
import io.github.dazedcoder1.sfe.Mode
import io.github.dazedcoder1.sfe.Summary
import io.github.dazedcoder1.sfe.core.SecurityLevel

private val pagePadding = PaddingValues(start = 18.dp, end = 18.dp, top = 18.dp, bottom = 28.dp)

@Composable
internal fun PageList(content: LazyListScope.() -> Unit) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        LazyColumn(
            modifier = Modifier.widthIn(max = 640.dp).fillMaxSize().imePadding(),
            contentPadding = pagePadding,
            verticalArrangement = Arrangement.spacedBy(12.dp),
            content = content,
        )
    }
}

private fun Context.openOutput(item: Item, mime: String) {
    val uri = item.outputUri ?: return
    val intent = Intent(Intent.ACTION_VIEW).setDataAndType(uri, mime).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    try {
        startActivity(Intent.createChooser(intent, "Open ${item.outputName ?: "file"}"))
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(this, "No app on this phone can open this file.", Toast.LENGTH_SHORT).show()
    }
}

private fun Context.shareFiles(uris: List<Uri>, mime: String) {
    if (uris.isEmpty()) return
    val intent = if (uris.size == 1) {
        Intent(Intent.ACTION_SEND).setType(mime).putExtra(Intent.EXTRA_STREAM, uris[0])
    } else {
        Intent(Intent.ACTION_SEND_MULTIPLE).setType(mime).putParcelableArrayListExtra(Intent.EXTRA_STREAM, ArrayList(uris))
    }
    intent.clipData = ClipData.newRawUri("", uris[0]).apply { uris.drop(1).forEach { addItem(ClipData.Item(it)) } }
    intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    startActivity(Intent.createChooser(intent, "Share"))
}

@Composable
private fun SummaryBanner(summary: Summary?, notice: String?, onShare: (() -> Unit)?) {
    val p = LocalPalette.current
    if (notice != null) Banner(notice, good = false)
    if (summary == null) return
    val verb = if (summary.mode == Mode.ENCRYPT) "Encrypted" else "Decrypted"
    val text = when {
        summary.ok > 0 && summary.failed == 0 -> "$verb ${plural(summary.ok, "item")}. Saved in ${summary.folder}."
        summary.ok > 0 -> "$verb ${plural(summary.ok, "item")}, ${summary.failed} failed. See the list below."
        summary.failed > 0 -> "Nothing was ${verb.lowercase()}. See the list below."
        else -> return
    }
    Banner(text, good = summary.failed == 0)
    if (onShare != null && summary.ok > 0) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
            TextButton(onClick = onShare) {
                Icon(Icons.Outlined.Share, contentDescription = null, tint = p.accent, modifier = Modifier.size(18.dp))
                Text("  Share", color = p.accent, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

fun plural(n: Int, word: String) = if (n == 1) "1 $word" else "$n ${word}s"

// ---------------------------------------------------------------- encrypt

@Composable
fun EncryptScreen(vm: MainViewModel, chooseOutput: (Mode?) -> Unit) {
    val p = LocalPalette.current
    val context = LocalContext.current
    val work by vm.work.collectAsStateWithLifecycle()
    val busy = work != null
    val pickFiles = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { vm.addFiles(it, Mode.ENCRYPT) }
    val pickFolder = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { if (it != null) vm.addFolder(it) }

    val ready = vm.encryptItems.filter { it.readable && it.state != ItemState.DONE }
    val issues = vm.encryptIssues()
    val packing = vm.pack && ready.size >= 2

    PageList {
        item { PageHeader("Encrypt", "Lock files and folders with a password, or for the people you choose. Only they can open them.") }
        item {
            DropZone(Icons.Outlined.Lock, "Choose what to protect", "Add files from your phone, Drive or any app, or a whole folder.") {
                SecondaryButton("Add files", Icons.Outlined.NoteAdd, { pickFiles.launch(arrayOf("*/*")) }, enabled = !busy)
                SecondaryButton("Add folder", Icons.Outlined.CreateNewFolder, { pickFolder.launch(null) }, enabled = !busy)
            }
        }
        if (vm.encryptItems.isNotEmpty()) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    SectionTitle("${plural(vm.encryptItems.size, "item")} selected", Modifier.weight(1f).padding(top = 10.dp))
                    TextButton(onClick = { vm.clear(Mode.ENCRYPT) }, enabled = !busy) { Text("Clear", color = p.muted) }
                }
            }
            items(vm.encryptItems, key = { it.id }) { item ->
                ItemRow(item, busy, onRemove = { vm.remove(Mode.ENCRYPT, item.id) }, onOpen = null)
            }
        }
        item {
            SfeCard {
                SectionTitle("Lock with")
                Segmented(listOf(false to "Password", true to "Public key"), vm.lockWithKey) { if (!busy) vm.setLockWith(it) }
                Spacer(Modifier.height(8.dp))
                Text(
                    if (vm.lockWithKey) "Encrypt for people's public keys. Each opens it with their own key. No password to share."
                    else "Anyone with the password can open it.",
                    color = p.muted, fontSize = 13.sp, lineHeight = 18.sp,
                )
            }
        }
        if (vm.lockWithKey) {
            item { RecipientsCard(vm, busy) }
        } else item {
            SfeCard {
                SectionTitle("Password")
                PasswordField(vm.password, { vm.password = it; vm.suggested = null }, "Password", enabled = !busy, startVisible = vm.suggested != null)
                Spacer(Modifier.height(10.dp))
                PasswordField(
                    vm.confirm, { vm.confirm = it }, "Type it again", enabled = !busy,
                    isError = vm.confirm.isNotEmpty() && vm.confirm != vm.password,
                )
                Spacer(Modifier.height(12.dp))
                StrengthMeter(vm.password)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextButton(onClick = vm::suggestPassword, enabled = !busy, contentPadding = PaddingValues(0.dp)) {
                        Text("Suggest a strong password", color = p.accent, fontWeight = FontWeight.SemiBold)
                    }
                }
                if (vm.suggested != null) {
                    Text("Save this password somewhere safe, like a password manager, before you encrypt.", color = p.warning, fontSize = 13.sp, lineHeight = 18.sp)
                    Spacer(Modifier.height(6.dp))
                }
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(p.accentSoft).padding(10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(Icons.Outlined.Info, contentDescription = null, tint = p.accent, modifier = Modifier.size(18.dp))
                    Text(
                        "  There is no way to recover a forgotten password.",
                        color = p.text, fontSize = 13.sp,
                    )
                }
            }
        }
        item { SignCard(vm, busy) }
        item {
            SfeCard {
                SectionTitle("Options")
                SaveToRow(vm.outputLabel, enabled = !busy, onChoose = { chooseOutput(null) })
                Spacer(Modifier.height(6.dp))
                ToggleRow("Hide file names", "Encrypted files get random names, so the name gives nothing away.", vm.hideNames, enabled = !busy) { vm.hideNames = it }
                ToggleRow(
                    "Pack into one file",
                    if (ready.size >= 2) "Put everything into a single encrypted file. Easier to send." else "Add two or more items to pack them together.",
                    vm.pack && ready.size >= 2, enabled = !busy && ready.size >= 2,
                ) { vm.pack = it }
                if (packing) {
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = vm.packName, onValueChange = { vm.packName = it }, label = { Text("Name for the packed file") },
                        singleLine = true, enabled = !busy, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth(),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = p.accent, unfocusedBorderColor = p.border, focusedContainerColor = p.surface2,
                            unfocusedContainerColor = p.surface2, focusedLabelColor = p.accent, unfocusedLabelColor = p.muted, cursorColor = p.accent,
                        ),
                    )
                }
                if (!vm.lockWithKey) {
                    Spacer(Modifier.height(6.dp))
                    Text("Security: ${vm.level.label}. Change it in Settings.", color = p.muted, fontSize = 12.sp)
                }
            }
        }
        item {
            val w = work
            if (w != null && w.mode == Mode.ENCRYPT) {
                WorkCard(w.label, w.fraction, vm::cancel)
            } else {
                val count = if (packing) 1 else ready.size
                val hint = when {
                    ready.isEmpty() -> "Add a file or folder first."
                    issues.isNotEmpty() && (vm.lockWithKey || vm.password.isNotEmpty()) -> issues.first()
                    issues.isNotEmpty() -> "Choose a password."
                    vm.outputLabel == null -> "Choose where to save the encrypted files."
                    else -> null
                }
                Column {
                    PrimaryButton(
                        text = when {
                            packing -> "Encrypt into one file"
                            count == 0 -> "Encrypt"
                            else -> "Encrypt ${plural(count, "item")}"
                        },
                        icon = Icons.Outlined.Lock,
                        enabled = !busy && ready.isNotEmpty() && issues.isEmpty(),
                        onClick = { if (vm.needsOutputFolder()) chooseOutput(Mode.ENCRYPT) else vm.startEncrypt() },
                    )
                    if (hint != null) Text(hint, color = p.muted, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp, start = 4.dp))
                }
            }
        }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SummaryBanner(vm.encryptSummary, vm.notice.takeIf { work == null && vm.encryptSummary != null }) {
                    context.shareFiles(vm.shareable(Mode.ENCRYPT), "application/octet-stream")
                }
            }
        }
    }
}

// ---------------------------------------------------------------- decrypt

@Composable
fun DecryptScreen(vm: MainViewModel, chooseOutput: (Mode?) -> Unit) {
    val p = LocalPalette.current
    val context = LocalContext.current
    val work by vm.work.collectAsStateWithLifecycle()
    val busy = work != null
    val pickFiles = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { vm.addFiles(it, Mode.DECRYPT) }
    val ready = vm.decryptItems.filter { it.readable && it.state != ItemState.DONE }

    PageList {
        item { PageHeader("Decrypt", "Open .sfep files made by this app, the desktop app or the website, with their password or your key.") }
        item {
            DropZone(Icons.Outlined.LockOpen, "Choose encrypted files", "Pick one or more .sfep files. Folders inside them come back as folders.") {
                SecondaryButton("Add files", Icons.Outlined.NoteAdd, { pickFiles.launch(arrayOf("*/*")) }, enabled = !busy)
            }
        }
        if (vm.decryptItems.isNotEmpty()) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    SectionTitle("${plural(vm.decryptItems.size, "file")} selected", Modifier.weight(1f).padding(top = 10.dp))
                    TextButton(onClick = { vm.clear(Mode.DECRYPT) }, enabled = !busy) { Text("Clear", color = p.muted) }
                }
            }
            items(vm.decryptItems, key = { it.id }) { item ->
                val open = if (item.state == ItemState.DONE && !item.outputIsFolder && item.outputUri != null) {
                    { context.openOutput(item, vm.mimeFor(item.outputName ?: "")) }
                } else null
                ItemRow(item, busy, onRemove = { vm.remove(Mode.DECRYPT, item.id) }, onOpen = open)
                if (item.signerKeyText != null) {
                    TextButton(onClick = { vm.saveSignerKey(item) }, enabled = !busy, contentPadding = PaddingValues(horizontal = 4.dp)) {
                        Text("Save the signer's key", color = p.accent, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
        val needsKey = ready.any { it.publicKey }
        val needsPassword = ready.isEmpty() || ready.any { !it.publicKey }
        if (needsKey) item { YourKeyCard(vm, busy) }
        item {
            SfeCard {
                if (needsPassword) {
                    SectionTitle("Password")
                    PasswordField(vm.decryptPassword, { vm.decryptPassword = it }, "Password", enabled = !busy)
                    Spacer(Modifier.height(12.dp))
                }
                SaveToRow(vm.outputLabel, enabled = !busy, onChoose = { chooseOutput(null) })
            }
        }
        item {
            val w = work
            if (w != null && w.mode == Mode.DECRYPT) {
                WorkCard(w.label, w.fraction, vm::cancel)
            } else {
                Column {
                    PrimaryButton(
                        text = if (ready.isEmpty()) "Decrypt" else "Decrypt ${plural(ready.size, "file")}",
                        icon = Icons.Outlined.LockOpen,
                        enabled = !busy && vm.decryptIssue(ready) == null,
                        onClick = { if (vm.needsOutputFolder()) chooseOutput(Mode.DECRYPT) else vm.startDecrypt() },
                    )
                    val hint = vm.decryptIssue(ready) ?: if (vm.outputLabel == null) "Choose where to save the opened files." else null
                    if (hint != null) Text(hint, color = p.muted, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp, start = 4.dp))
                }
            }
        }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SummaryBanner(vm.decryptSummary, vm.notice.takeIf { work == null && vm.decryptSummary != null }, null)
                if (vm.decryptSummary?.ok ?: 0 > 0) {
                    Text("Tap a restored file to open it.", color = p.muted, fontSize = 13.sp)
                }
            }
        }
    }
}

// ---------------------------------------------------------------- activity

@Composable
fun ActivityScreen(vm: MainViewModel) {
    val p = LocalPalette.current
    val context = LocalContext.current
    PageList {
        item {
            Row(verticalAlignment = Alignment.Bottom) {
                Box(Modifier.weight(1f)) { PageHeader("Activity", if (vm.keepHistory) "What you encrypted and decrypted on this phone." else "History is off. Turn it on in Settings.") }
                if (vm.history.isNotEmpty()) {
                    TextButton(onClick = vm::clearHistory) {
                        Icon(Icons.Outlined.Delete, contentDescription = null, tint = p.muted, modifier = Modifier.size(18.dp))
                        Text(" Clear", color = p.muted)
                    }
                }
            }
        }
        if (vm.history.isEmpty()) {
            item {
                SfeCard {
                    Text("Nothing yet", color = p.text, fontWeight = FontWeight.SemiBold)
                    Text("Files you encrypt or decrypt will show up here. Passwords are never saved.", color = p.muted, fontSize = 13.sp)
                }
            }
        }
        items(vm.history, key = { "${it.time}-${it.name}-${it.encrypt}" }) { e ->
            Row(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(p.surface).padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    Modifier.size(36.dp).clip(CircleShape).background(if (e.ok) p.accentSoft else p.danger.copy(alpha = 0.12f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        if (e.encrypt) Icons.Outlined.Lock else Icons.Outlined.LockOpen, contentDescription = null,
                        tint = if (e.ok) p.accent else p.danger, modifier = Modifier.size(18.dp),
                    )
                }
                Column(Modifier.weight(1f).padding(start = 12.dp)) {
                    Text(e.name, color = p.text, fontWeight = FontWeight.SemiBold, maxLines = 1)
                    Text(e.detail, color = if (e.ok) p.muted else p.danger, fontSize = 12.sp, maxLines = 2)
                }
                Column(horizontalAlignment = Alignment.End, modifier = Modifier.padding(start = 8.dp)) {
                    Text(DateUtils.getRelativeTimeSpanString(e.time).toString(), color = p.muted, fontSize = 12.sp)
                    if (e.size > 0) Text(Formatter.formatShortFileSize(context, e.size), color = p.muted, fontSize = 12.sp)
                }
            }
        }
    }
}

// ---------------------------------------------------------------- settings

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun <T> Segmented(options: List<Pair<T, String>>, selected: T, onSelect: (T) -> Unit) {
    val p = LocalPalette.current
    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
        options.forEachIndexed { i, (value, label) ->
            SegmentedButton(
                selected = value == selected,
                onClick = { onSelect(value) },
                shape = SegmentedButtonDefaults.itemShape(i, options.size),
                colors = SegmentedButtonDefaults.colors(
                    activeContainerColor = p.accentSoft, activeContentColor = p.accent, activeBorderColor = p.border,
                    inactiveContainerColor = p.surface2, inactiveContentColor = p.text, inactiveBorderColor = p.border,
                ),
                label = { Text(label, maxLines = 1) },
            )
        }
    }
}

@Composable
fun SettingsScreen(vm: MainViewModel, chooseOutput: (Mode?) -> Unit) {
    val p = LocalPalette.current
    val uri = LocalUriHandler.current
    PageList {
        item { PageHeader("Settings", "Choices are saved on this phone.") }
        item {
            SfeCard {
                SectionTitle("Appearance")
                Segmented(listOf("system" to "System", "light" to "Light", "dark" to "Dark"), vm.theme, vm::setThemeChoice)
            }
        }
        item {
            SfeCard {
                SectionTitle("Security level for new files")
                Segmented(SecurityLevel.entries.map { it to it.label }, vm.level, vm::setLevelChoice)
                Spacer(Modifier.height(8.dp))
                Text(vm.level.blurb, color = p.muted, fontSize = 13.sp, lineHeight = 18.sp)
                if (vm.level == SecurityLevel.HIGH && vm.maxMemoryMiB() < 400) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "This phone gives the app ${vm.maxMemoryMiB()} MiB of memory. High needs about 280 MiB, so it may fail here and on other phones that open the file.",
                        color = p.warning, fontSize = 13.sp, lineHeight = 18.sp,
                    )
                }
                Spacer(Modifier.height(4.dp))
                Text("Files opened later always use the level they were made with.", color = p.muted, fontSize = 12.sp)
            }
        }
        item {
            SfeCard {
                SectionTitle("Saving")
                SaveToRow(vm.outputLabel, enabled = true, onChoose = { chooseOutput(null) })
                Spacer(Modifier.height(12.dp))
                Text("If a file with the same name exists", color = p.text, fontSize = 15.sp)
                Spacer(Modifier.height(6.dp))
                Segmented(listOf(false to "Keep both", true to "Replace it"), vm.replaceExisting, vm::setReplace)
                Spacer(Modifier.height(8.dp))
                ToggleRow("Hide file names by default", "New encrypted files get random names.", vm.hideNamesDefault) { vm.setHideNamesDefaultChoice(it) }
            }
        }
        item {
            SfeCard {
                SectionTitle("Keys")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        when (vm.myKeys.size) {
                            0 -> "No key yet. A key lets people encrypt files only you can open."
                            1 -> "You have 1 key and ${plural(vm.contacts.size, "contact")}."
                            else -> "You have ${vm.myKeys.size} keys and ${plural(vm.contacts.size, "contact")}."
                        },
                        color = p.muted, fontSize = 13.sp, lineHeight = 18.sp, modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.size(12.dp))
                    SecondaryButton("Manage", Icons.Outlined.Key, vm::openKeys)
                }
            }
        }
        item {
            SfeCard {
                SectionTitle("Rooms")
                var server by remember { mutableStateOf(vm.roomServer) }
                OutlinedTextField(
                    value = server,
                    onValueChange = { server = it; vm.setRoomServerChoice(it) },
                    label = { Text("Room server") },
                    placeholder = { Text(BuildConfig.SFE_RELAY_URL.ifEmpty { "https://…" }) },
                    singleLine = true, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth(),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = p.accent, unfocusedBorderColor = p.border, focusedContainerColor = p.surface2,
                        unfocusedContainerColor = p.surface2, focusedLabelColor = p.accent, unfocusedLabelColor = p.muted, cursorColor = p.accent,
                    ),
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    if (BuildConfig.SFE_RELAY_URL.isEmpty()) "The address of a room server. Rooms need one to work."
                    else "Leave empty to use the app's own room server. The server only passes on encrypted data.",
                    color = p.muted, fontSize = 12.sp, lineHeight = 16.sp,
                )
            }
        }
        item {
            SfeCard {
                SectionTitle("Privacy")
                ToggleRow("Keep activity history", "A list of what you encrypted and decrypted. Passwords are never saved.", vm.keepHistory) { vm.setKeepHistoryChoice(it) }
                ToggleRow("Block screenshots", "Hides the app in the recent apps screen and stops screenshots.", vm.secureScreen) { vm.setSecure(it) }
                if (vm.updatesOffered) {
                    ToggleRow(
                        "Tell me about new versions",
                        "Once a day the app asks GitHub for the newest version number. Nothing about you or your files is sent. Off by default.",
                        vm.checkUpdates,
                    ) { vm.setCheckUpdatesChoice(it) }
                    if (vm.checkUpdates) {
                        vm.updateStatus?.let { Text(it, color = p.muted, fontSize = 13.sp) }
                        Row {
                            TextButton(onClick = { vm.checkUpdatesNow() }, contentPadding = PaddingValues(0.dp)) {
                                Text("Check now", color = p.accent)
                            }
                            vm.newRelease?.let { r ->
                                Spacer(Modifier.size(16.dp))
                                TextButton(onClick = { uri.openUri(r.page) }, contentPadding = PaddingValues(0.dp)) {
                                    Text("Open release page", color = p.accent)
                                }
                            }
                        }
                    }
                }
            }
        }
        item {
            SfeCard {
                SectionTitle("About")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    BrandMark(40.dp)
                    Column(Modifier.padding(start = 12.dp)) {
                        Text("Secure File Encryptor", color = p.text, fontWeight = FontWeight.SemiBold)
                        Text("Version ${BuildConfig.VERSION_NAME}", color = p.muted, fontSize = 13.sp)
                    }
                }
                Spacer(Modifier.height(10.dp))
                Text(
                    "AES-256-GCM with Argon2id, or public keys with ML-KEM-768 + X25519. Files work with the desktop app and the website. Encrypting happens on this phone; nothing is uploaded. Rooms send files end-to-end encrypted through a room server.",
                    color = p.muted, fontSize = 13.sp, lineHeight = 18.sp,
                )
                Spacer(Modifier.height(4.dp))
                Row {
                    TextButton(onClick = { uri.openUri("https://github.com/Dazedcoder1/SecureFileEncryptor") }, contentPadding = PaddingValues(0.dp)) {
                        Icon(Icons.Outlined.Shield, contentDescription = null, tint = p.accent, modifier = Modifier.size(16.dp))
                        Text(" Source code", color = p.accent)
                    }
                    Spacer(Modifier.size(16.dp))
                    TextButton(onClick = { uri.openUri("https://dazedcoder1.github.io/SecureFileEncryptor/") }, contentPadding = PaddingValues(0.dp)) {
                        Text("Website", color = p.accent)
                    }
                    Spacer(Modifier.size(16.dp))
                    TextButton(onClick = { uri.openUri("https://dazedcoder1.github.io/SecureFileEncryptor/privacy.html") }, contentPadding = PaddingValues(0.dp)) {
                        Text("Privacy policy", color = p.accent)
                    }
                }
            }
        }
    }
}
