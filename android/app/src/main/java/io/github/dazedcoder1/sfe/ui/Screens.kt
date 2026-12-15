package io.github.dazedcoder1.sfe.ui

import android.app.Activity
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
import androidx.compose.material.icons.outlined.FavoriteBorder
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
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
import io.github.dazedcoder1.sfe.R
import io.github.dazedcoder1.sfe.Summary
import io.github.dazedcoder1.sfe.core.SecurityLevel
import io.github.dazedcoder1.sfe.message
import io.github.dazedcoder1.sfe.tr
import io.github.dazedcoder1.sfe.trn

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
        startActivity(Intent.createChooser(intent, item.outputName?.let { tr(R.string.open_name, it) } ?: tr(R.string.open_file)))
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(this, tr(R.string.no_app_on_this_phone_can), Toast.LENGTH_SHORT).show()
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
    startActivity(Intent.createChooser(intent, tr(R.string.share)))
}

@Composable
private fun SummaryBanner(summary: Summary?, notice: String?, onShare: (() -> Unit)?) {
    val p = LocalPalette.current
    if (notice != null) Banner(notice, good = false)
    if (summary == null) return
    val encrypted = summary.mode == Mode.ENCRYPT
    val items = trn(R.plurals.items, summary.ok)
    val text = when {
        summary.ok > 0 && summary.failed == 0 ->
            tr(if (encrypted) R.string.encrypted_saved_in else R.string.decrypted_saved_in, items, summary.folder)
        summary.ok > 0 ->
            tr(if (encrypted) R.string.encrypted_some_failed else R.string.decrypted_some_failed, items, summary.failed)
        summary.failed > 0 -> tr(if (encrypted) R.string.nothing_was_encrypted else R.string.nothing_was_decrypted)
        else -> return
    }
    Banner(text, good = summary.failed == 0)
    if (onShare != null && summary.ok > 0) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
            TextButton(onClick = onShare) {
                Icon(Icons.Outlined.Share, contentDescription = null, tint = p.accent, modifier = Modifier.size(18.dp))
                Text(("  " + tr(R.string.share)), color = p.accent, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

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
        item { PageHeader(tr(R.string.encrypt), tr(R.string.lock_files_and_folders_with_a)) }
        item {
            DropZone(Icons.Outlined.Lock, tr(R.string.choose_what_to_protect), tr(R.string.add_files_from_your_phone_drive)) {
                SecondaryButton(tr(R.string.add_files), Icons.Outlined.NoteAdd, { pickFiles.launch(arrayOf("*/*")) }, enabled = !busy)
                SecondaryButton(tr(R.string.add_folder), Icons.Outlined.CreateNewFolder, { pickFolder.launch(null) }, enabled = !busy)
            }
        }
        if (vm.encryptItems.isNotEmpty()) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    SectionTitle(tr(R.string.selected, trn(R.plurals.items, vm.encryptItems.size)), Modifier.weight(1f).padding(top = 10.dp))
                    TextButton(onClick = { vm.clear(Mode.ENCRYPT) }, enabled = !busy) { Text(tr(R.string.clear), color = p.muted) }
                }
            }
            items(vm.encryptItems, key = { it.id }) { item ->
                ItemRow(item, busy, onRemove = { vm.remove(Mode.ENCRYPT, item.id) }, onOpen = null)
            }
        }
        item {
            SfeCard {
                SectionTitle(tr(R.string.lock_with))
                Segmented(listOf(false to tr(R.string.password), true to tr(R.string.public_key)), vm.lockWithKey) { if (!busy) vm.setLockWith(it) }
                Spacer(Modifier.height(8.dp))
                Text(
                    if (vm.lockWithKey) tr(R.string.encrypt_for_people_s_public_keys)
                    else tr(R.string.anyone_with_the_password_can_open),
                    color = p.muted, fontSize = 13.sp, lineHeight = 18.sp,
                )
            }
        }
        if (vm.lockWithKey) {
            item { RecipientsCard(vm, busy) }
        } else item {
            SfeCard {
                SectionTitle(tr(R.string.password))
                PasswordField(vm.password, { vm.password = it; vm.suggested = null }, tr(R.string.password), enabled = !busy, startVisible = vm.suggested != null)
                Spacer(Modifier.height(10.dp))
                PasswordField(
                    vm.confirm, { vm.confirm = it }, tr(R.string.type_it_again), enabled = !busy,
                    isError = vm.confirm.isNotEmpty() && vm.confirm != vm.password,
                )
                Spacer(Modifier.height(12.dp))
                StrengthMeter(vm.password)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextButton(onClick = vm::suggestPassword, enabled = !busy, contentPadding = PaddingValues(0.dp)) {
                        Text(tr(R.string.suggest_a_strong_password), color = p.accent, fontWeight = FontWeight.SemiBold)
                    }
                }
                if (vm.suggested != null) {
                    Text(tr(R.string.save_this_password_somewhere_safe_like), color = p.warning, fontSize = 13.sp, lineHeight = 18.sp)
                    Spacer(Modifier.height(6.dp))
                }
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(p.accentSoft).padding(10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(Icons.Outlined.Info, contentDescription = null, tint = p.accent, modifier = Modifier.size(18.dp))
                    Text(
                        ("  " + tr(R.string.there_is_no_way_to_recover)),
                        color = p.text, fontSize = 13.sp,
                    )
                }
            }
        }
        item { SignCard(vm, busy) }
        item {
            SfeCard {
                SectionTitle(tr(R.string.options))
                SaveToRow(vm.outputLabel, enabled = !busy, onChoose = { chooseOutput(null) })
                Spacer(Modifier.height(6.dp))
                ToggleRow(tr(R.string.hide_file_names), tr(R.string.encrypted_files_get_random_names_so), vm.hideNames, enabled = !busy) { vm.hideNames = it }
                ToggleRow(
                    tr(R.string.pack_into_one_file),
                    if (ready.size >= 2) tr(R.string.put_everything_into_a_single_encrypted) else tr(R.string.add_two_or_more_items_to),
                    vm.pack && ready.size >= 2, enabled = !busy && ready.size >= 2,
                ) { vm.pack = it }
                if (packing) {
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = vm.packName, onValueChange = { vm.packName = it }, label = { Text(tr(R.string.name_for_the_packed_file)) },
                        singleLine = true, enabled = !busy, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth(),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = p.accent, unfocusedBorderColor = p.border, focusedContainerColor = p.surface2,
                            unfocusedContainerColor = p.surface2, focusedLabelColor = p.accent, unfocusedLabelColor = p.muted, cursorColor = p.accent,
                        ),
                    )
                }
                if (!vm.lockWithKey) {
                    Spacer(Modifier.height(6.dp))
                    Text(tr(R.string.security_change_it_in_settings, message(vm.level.label)), color = p.muted, fontSize = 12.sp)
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
                    ready.isEmpty() -> tr(R.string.add_a_file_or_folder_first)
                    issues.isNotEmpty() && (vm.lockWithKey || vm.password.isNotEmpty()) -> issues.first()
                    issues.isNotEmpty() -> tr(R.string.choose_a_password)
                    vm.outputLabel == null -> tr(R.string.choose_where_to_save_the_encrypted)
                    else -> null
                }
                Column {
                    PrimaryButton(
                        text = when {
                            packing -> tr(R.string.encrypt_into_one_file)
                            count == 0 -> tr(R.string.encrypt)
                            else -> tr(R.string.encrypt_2, trn(R.plurals.items, count))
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
        item { PageHeader(tr(R.string.decrypt), tr(R.string.open_sfep_files_made_by_this)) }
        item {
            DropZone(Icons.Outlined.LockOpen, tr(R.string.choose_encrypted_files), tr(R.string.pick_one_or_more_sfep_files)) {
                SecondaryButton(tr(R.string.add_files), Icons.Outlined.NoteAdd, { pickFiles.launch(arrayOf("*/*")) }, enabled = !busy)
            }
        }
        if (vm.decryptItems.isNotEmpty()) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    SectionTitle(tr(R.string.selected, trn(R.plurals.files, vm.decryptItems.size)), Modifier.weight(1f).padding(top = 10.dp))
                    TextButton(onClick = { vm.clear(Mode.DECRYPT) }, enabled = !busy) { Text(tr(R.string.clear), color = p.muted) }
                }
            }
            items(vm.decryptItems, key = { it.id }) { item ->
                val open = if (item.state == ItemState.DONE && !item.outputIsFolder && item.outputUri != null) {
                    { context.openOutput(item, vm.mimeFor(item.outputName ?: "")) }
                } else null
                ItemRow(item, busy, onRemove = { vm.remove(Mode.DECRYPT, item.id) }, onOpen = open)
                if (item.signerKeyText != null) {
                    TextButton(onClick = { vm.saveSignerKey(item) }, enabled = !busy, contentPadding = PaddingValues(horizontal = 4.dp)) {
                        Text(tr(R.string.save_the_signer_s_key), color = p.accent, fontWeight = FontWeight.SemiBold)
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
                    SectionTitle(tr(R.string.password))
                    PasswordField(vm.decryptPassword, { vm.decryptPassword = it }, tr(R.string.password), enabled = !busy)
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
                        text = if (ready.isEmpty()) tr(R.string.decrypt) else tr(R.string.decrypt_2, trn(R.plurals.files, ready.size)),
                        icon = Icons.Outlined.LockOpen,
                        enabled = !busy && vm.decryptIssue(ready) == null,
                        onClick = { if (vm.needsOutputFolder()) chooseOutput(Mode.DECRYPT) else vm.startDecrypt() },
                    )
                    val hint = vm.decryptIssue(ready) ?: if (vm.outputLabel == null) tr(R.string.choose_where_to_save_the_opened) else null
                    if (hint != null) Text(hint, color = p.muted, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp, start = 4.dp))
                }
            }
        }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SummaryBanner(vm.decryptSummary, vm.notice.takeIf { work == null && vm.decryptSummary != null }, null)
                if (vm.decryptSummary?.ok ?: 0 > 0) {
                    Text(tr(R.string.tap_a_restored_file_to_open), color = p.muted, fontSize = 13.sp)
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
                Box(Modifier.weight(1f)) { PageHeader(tr(R.string.activity), if (vm.keepHistory) tr(R.string.what_you_encrypted_and_decrypted_on) else tr(R.string.history_is_off_turn_it_on)) }
                if (vm.history.isNotEmpty()) {
                    TextButton(onClick = vm::clearHistory) {
                        Icon(Icons.Outlined.Delete, contentDescription = null, tint = p.muted, modifier = Modifier.size(18.dp))
                        Text((" " + tr(R.string.clear)), color = p.muted)
                    }
                }
            }
        }
        if (vm.history.isEmpty()) {
            item {
                SfeCard {
                    Text(tr(R.string.nothing_yet), color = p.text, fontWeight = FontWeight.SemiBold)
                    Text(tr(R.string.files_you_encrypt_or_decrypt_will), color = p.muted, fontSize = 13.sp)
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
    val activity = LocalContext.current as? Activity
    PageList {
        item { PageHeader(tr(R.string.settings), tr(R.string.choices_are_saved_on_this_phone)) }
        item {
            SfeCard {
                SectionTitle(tr(R.string.appearance))
                Segmented(listOf("system" to tr(R.string.system), "light" to tr(R.string.light), "dark" to tr(R.string.dark)), vm.theme, vm::setThemeChoice)
            }
        }
        item {
            SfeCard {
                SectionTitle(tr(R.string.language))
                // Each language is named in its own words, so anyone can find theirs.
                Segmented(
                    listOf("en" to "English", "hi" to "हिन्दी", "system" to tr(R.string.phone_language)),
                    vm.language,
                ) { choice ->
                    if (choice != vm.language) {
                        vm.setLanguageChoice(choice)
                        activity?.recreate()
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(tr(R.string.language_note), color = p.muted, fontSize = 12.sp, lineHeight = 16.sp)
            }
        }
        item {
            SfeCard {
                SectionTitle(tr(R.string.security_level_for_new_files))
                Segmented(SecurityLevel.entries.map { it to message(it.label) }, vm.level, vm::setLevelChoice)
                Spacer(Modifier.height(8.dp))
                Text(vm.level.blurb, color = p.muted, fontSize = 13.sp, lineHeight = 18.sp)
                if (vm.level == SecurityLevel.HIGH && vm.maxMemoryMiB() < 400) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        tr(R.string.this_phone_gives_the_app_mib, vm.maxMemoryMiB()),
                        color = p.warning, fontSize = 13.sp, lineHeight = 18.sp,
                    )
                }
                Spacer(Modifier.height(4.dp))
                Text(tr(R.string.files_opened_later_always_use_the), color = p.muted, fontSize = 12.sp)
            }
        }
        item {
            SfeCard {
                SectionTitle(tr(R.string.saving))
                SaveToRow(vm.outputLabel, enabled = true, onChoose = { chooseOutput(null) })
                Spacer(Modifier.height(12.dp))
                Text(tr(R.string.if_a_file_with_the_same), color = p.text, fontSize = 15.sp)
                Spacer(Modifier.height(6.dp))
                Segmented(listOf(false to tr(R.string.keep_both), true to tr(R.string.replace_it)), vm.replaceExisting, vm::setReplace)
                Spacer(Modifier.height(8.dp))
                ToggleRow(tr(R.string.hide_file_names_by_default), tr(R.string.new_encrypted_files_get_random_names), vm.hideNamesDefault) { vm.setHideNamesDefaultChoice(it) }
            }
        }
        item {
            SfeCard {
                SectionTitle(tr(R.string.keys))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        when (vm.myKeys.size) {
                            0 -> tr(R.string.no_key_yet_a_key_lets)
                            else -> tr(R.string.you_have_and, trn(R.plurals.keys, vm.myKeys.size), trn(R.plurals.contacts, vm.contacts.size))
                        },
                        color = p.muted, fontSize = 13.sp, lineHeight = 18.sp, modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.size(12.dp))
                    SecondaryButton(tr(R.string.manage), Icons.Outlined.Key, vm::openKeys)
                }
            }
        }
        item {
            SfeCard {
                SectionTitle(tr(R.string.rooms))
                var server by remember { mutableStateOf(vm.roomServer) }
                OutlinedTextField(
                    value = server,
                    onValueChange = { server = it; vm.setRoomServerChoice(it) },
                    label = { Text(tr(R.string.room_server)) },
                    placeholder = { Text(BuildConfig.SFE_RELAY_URL.ifEmpty { "https://…" }) },
                    singleLine = true, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth(),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = p.accent, unfocusedBorderColor = p.border, focusedContainerColor = p.surface2,
                        unfocusedContainerColor = p.surface2, focusedLabelColor = p.accent, unfocusedLabelColor = p.muted, cursorColor = p.accent,
                    ),
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    if (BuildConfig.SFE_RELAY_URL.isEmpty()) tr(R.string.the_address_of_a_room_server)
                    else tr(R.string.leave_empty_to_use_the_app),
                    color = p.muted, fontSize = 12.sp, lineHeight = 16.sp,
                )
            }
        }
        item {
            SfeCard {
                SectionTitle(tr(R.string.privacy))
                ToggleRow(tr(R.string.keep_activity_history), tr(R.string.a_list_of_what_you_encrypted), vm.keepHistory) { vm.setKeepHistoryChoice(it) }
                ToggleRow(tr(R.string.block_screenshots), tr(R.string.hides_the_app_in_the_recent), vm.secureScreen) { vm.setSecure(it) }
                if (vm.updatesOffered) {
                    ToggleRow(
                        tr(R.string.tell_me_about_new_versions),
                        tr(R.string.once_a_day_the_app_asks),
                        vm.checkUpdates,
                    ) { vm.setCheckUpdatesChoice(it) }
                    if (vm.checkUpdates) {
                        vm.updateStatus?.let { Text(it, color = p.muted, fontSize = 13.sp) }
                        Row {
                            TextButton(onClick = { vm.checkUpdatesNow() }, contentPadding = PaddingValues(0.dp)) {
                                Text(tr(R.string.check_now), color = p.accent)
                            }
                            vm.newRelease?.let { r ->
                                Spacer(Modifier.size(16.dp))
                                TextButton(onClick = { uri.openUri(r.page) }, contentPadding = PaddingValues(0.dp)) {
                                    Text(tr(R.string.open_release_page), color = p.accent)
                                }
                            }
                        }
                    }
                }
            }
        }
        item {
            SfeCard {
                SectionTitle(tr(R.string.about))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    BrandMark(40.dp)
                    Column(Modifier.padding(start = 12.dp)) {
                        Text(tr(R.string.app_name), color = p.text, fontWeight = FontWeight.SemiBold)
                        Text(tr(R.string.version, BuildConfig.VERSION_NAME), color = p.muted, fontSize = 13.sp)
                    }
                }
                Spacer(Modifier.height(10.dp))
                Text(
                    tr(R.string.aes_256_gcm_with_argon2id_or),
                    color = p.muted, fontSize = 13.sp, lineHeight = 18.sp,
                )
                Spacer(Modifier.height(4.dp))
                Row {
                    TextButton(onClick = { uri.openUri("https://github.com/Dazedcoder1/SecureFileEncryptor") }, contentPadding = PaddingValues(0.dp)) {
                        Icon(Icons.Outlined.Shield, contentDescription = null, tint = p.accent, modifier = Modifier.size(16.dp))
                        Text((" " + tr(R.string.source_code)), color = p.accent)
                    }
                    Spacer(Modifier.size(16.dp))
                    TextButton(onClick = { uri.openUri("https://dazedcoder1.github.io/SecureFileEncryptor/") }, contentPadding = PaddingValues(0.dp)) {
                        Text(tr(R.string.website), color = p.accent)
                    }
                    Spacer(Modifier.size(16.dp))
                    TextButton(onClick = { uri.openUri("https://dazedcoder1.github.io/SecureFileEncryptor/privacy.html") }, contentPadding = PaddingValues(0.dp)) {
                        Text(tr(R.string.privacy_policy), color = p.accent)
                    }
                }
                TextButton(onClick = { uri.openUri(PATREON_URL) }, contentPadding = PaddingValues(0.dp)) {
                    Icon(Icons.Outlined.FavoriteBorder, contentDescription = null, tint = p.accent, modifier = Modifier.size(16.dp))
                    Text((" " + tr(R.string.support_on_patreon)), color = p.accent)
                }
            }
        }
    }
}
