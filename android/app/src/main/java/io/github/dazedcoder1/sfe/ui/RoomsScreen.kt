package io.github.dazedcoder1.sfe.ui

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.text.format.Formatter
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.CreateNewFolder
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.InsertDriveFile
import androidx.compose.material.icons.outlined.Login
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.SwapHoriz
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.dazedcoder1.sfe.MainViewModel
import io.github.dazedcoder1.sfe.R
import io.github.dazedcoder1.sfe.Transfer
import io.github.dazedcoder1.sfe.core.Qr
import io.github.dazedcoder1.sfe.core.rooms.RoomSession
import io.github.dazedcoder1.sfe.core.rooms.RoomSession.State
import io.github.dazedcoder1.sfe.tr
import io.github.dazedcoder1.sfe.trn

private const val WEBSITE = "https://dazedcoder1.github.io/SecureFileEncryptor/"

@Composable
fun RoomsScreen(vm: MainViewModel, chooseSaveFolder: () -> Unit) {
    val rooms = vm.rooms
    val p = LocalPalette.current
    val context = LocalContext.current
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isNotEmpty()) rooms.add(uris)
    }
    val pickFolder = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { tree ->
        if (tree != null) rooms.addFolder(tree)
    }
    // Parts of files kept from a transfer that stopped part way, in the save folder.
    LaunchedEffect(vm.outputTree) { rooms.refreshUnfinished() }
    var confirmLeave by remember { mutableStateOf(false) }
    if (confirmLeave) {
        AlertDialog(
            onDismissRequest = { confirmLeave = false },
            title = { Text(tr(R.string.leave_the_room)) },
            text = { Text(tr(R.string.files_still_on_their_way_will)) },
            confirmButton = { TextButton(onClick = { confirmLeave = false; rooms.leave() }) { Text(tr(R.string.leave), color = p.danger) } },
            dismissButton = { TextButton(onClick = { confirmLeave = false }) { Text(tr(R.string.stay)) } },
        )
    }
    val leave: () -> Unit = {
        if (rooms.busy) confirmLeave = true else rooms.leave()
        Unit
    }
    var scanning by remember { mutableStateOf(false) }
    if (scanning) {
        ScanDialog(
            ScanKind.ROOM, tr(R.string.scan_a_room_code),
            onFound = { found ->
                scanning = false
                if (found is Qr.Scan.Room) {
                    rooms.joinText = found.code
                    rooms.joinProblem = null
                    rooms.reset()
                    rooms.join()
                }
            },
            onDismiss = { scanning = false },
        )
    }

    PageList {
        item { PageHeader(tr(R.string.rooms), tr(R.string.send_files_to_another_phone_or)) }

        if (rooms.relayUrl == null) {
            item {
                SfeCard {
                    SectionTitle(tr(R.string.not_set_up))
                    Text(
                        tr(R.string.this_copy_of_the_app_has),
                        color = p.text, fontSize = 14.sp, lineHeight = 20.sp,
                    )
                }
            }
            return@PageList
        }

        rooms.unfinished?.let { left ->
            item {
                SfeCard {
                    SectionTitle(tr(R.string.unfinished_from_earlier))
                    val saved = Formatter.formatShortFileSize(context, left.saved)
                    val size = Formatter.formatShortFileSize(context, left.size)
                    Text(
                        "${trn(R.plurals.n_of_files_arrived, left.files, left.arrived, saved, size)} " +
                            tr(R.string.if_the_same_files_are_sent),
                        color = p.muted, fontSize = 13.sp, lineHeight = 18.sp,
                    )
                    Spacer(Modifier.height(8.dp))
                    SecondaryButton(tr(R.string.discard), null, { rooms.discardUnfinished() }, enabled = rooms.state != State.CONNECTED || !rooms.busy)
                }
            }
        }

        when (rooms.state) {
            State.IDLE, State.CLOSED -> {
                rooms.message?.let { msg -> item { Banner(msg, good = false) } }
                item {
                    SfeCard {
                        SectionTitle(tr(R.string.start_a_room))
                        Text(tr(R.string.you_get_a_code_to_give), color = p.muted, fontSize = 13.sp, lineHeight = 18.sp)
                        Spacer(Modifier.height(12.dp))
                        PrimaryButton(tr(R.string.start_a_room), Icons.Outlined.SwapHoriz, enabled = true, onClick = { rooms.reset(); rooms.start() })
                    }
                }
                item {
                    SfeCard {
                        SectionTitle(tr(R.string.join_a_room))
                        OutlinedTextField(
                            value = rooms.joinText,
                            onValueChange = { rooms.joinText = it; rooms.joinProblem = null },
                            label = { Text(tr(R.string.room_code_like_7_guitar_orbit)) },
                            singleLine = true,
                            isError = rooms.joinProblem != null,
                            keyboardOptions = KeyboardOptions(
                                capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false,
                                keyboardType = KeyboardType.Password, imeAction = ImeAction.Go,
                            ),
                            keyboardActions = KeyboardActions(onGo = { rooms.reset(); rooms.join() }),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth(),
                            textStyle = androidx.compose.ui.text.TextStyle(fontFamily = FontFamily.Monospace, fontSize = 17.sp, color = p.text),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = p.accent, unfocusedBorderColor = p.border, focusedContainerColor = p.surface2,
                                unfocusedContainerColor = p.surface2, focusedLabelColor = p.accent, unfocusedLabelColor = p.muted, cursorColor = p.accent,
                            ),
                        )
                        val words = rooms.completions()
                        if (words.isNotEmpty()) {
                            Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                words.forEach { w ->
                                    Text(
                                        w, color = p.accent, fontSize = 14.sp,
                                        modifier = Modifier.clip(RoundedCornerShape(8.dp)).background(p.accentSoft)
                                            .clickable { rooms.complete(w) }.padding(horizontal = 10.dp, vertical = 6.dp),
                                    )
                                }
                            }
                        }
                        rooms.joinProblem?.let { Text(it, color = p.danger, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp)) }
                        Spacer(Modifier.height(12.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            PrimaryButton(tr(R.string.join), Icons.Outlined.Login, enabled = rooms.joinText.isNotBlank(), onClick = { rooms.reset(); rooms.join() })
                            SecondaryButton(tr(R.string.scan_code), Icons.Outlined.QrCodeScanner, { scanning = true })
                        }
                    }
                }
            }

            State.WAITING -> item {
                val code = rooms.code.orEmpty()
                SfeCard {
                    SectionTitle(tr(R.string.your_room_code))
                    Text(code, fontFamily = FontFamily.Monospace, fontSize = 28.sp, fontWeight = FontWeight.Bold, color = p.text)
                    if (code.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                            QrImage(Qr.roomLink(code), tr(R.string.room_code_as_a_qr_code, code), size = 200.dp)
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        tr(R.string.give_this_code_to_the_other),
                        color = p.muted, fontSize = 13.sp, lineHeight = 18.sp,
                    )
                    Spacer(Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        SecondaryButton(tr(R.string.copy), Icons.Outlined.ContentCopy, { context.copy(code) })
                        SecondaryButton(tr(R.string.share), Icons.Outlined.Share, { context.shareCode(code) })
                    }
                    Spacer(Modifier.height(14.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = p.accent)
                        Text(tr(R.string.waiting_for_them_to_join), color = p.muted, fontSize = 13.sp, modifier = Modifier.padding(start = 10.dp).weight(1f))
                        TextButton(onClick = { rooms.leave() }) { Text(tr(R.string.cancel), color = p.danger) }
                    }
                }
            }

            State.CONNECTING, State.VERIFYING -> item {
                SfeCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = p.accent)
                        Text(
                            when {
                                rooms.state == State.VERIFYING -> tr(R.string.checking_the_code_with_the_other)
                                rooms.code == null -> tr(R.string.opening_a_room)
                                else -> tr(R.string.reaching_the_room_server)
                            },
                            color = p.text, modifier = Modifier.padding(start = 10.dp).weight(1f),
                        )
                        TextButton(onClick = { rooms.leave() }) { Text(tr(R.string.cancel), color = p.danger) }
                    }
                }
            }

            State.CONNECTED -> {
                item {
                    SfeCard {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            val away = rooms.away
                            Box(Modifier.size(10.dp).clip(CircleShape).background(if (away == null) p.success else p.warning))
                            Column(Modifier.padding(start = 10.dp).weight(1f)) {
                                Text(
                                    when (away) {
                                        RoomSession.Away.SELF -> tr(R.string.reconnecting)
                                        RoomSession.Away.PEER -> tr(R.string.waiting_for_the_other_device)
                                        null -> tr(R.string.connected)
                                    },
                                    color = p.text, fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    when (away) {
                                        RoomSession.Away.SELF -> tr(R.string.this_phone_lost_its_connection_to)
                                        RoomSession.Away.PEER -> tr(R.string.it_stepped_away_for_example_to)
                                        null -> tr(R.string.end_to_end_encrypted_through_the, peerName(rooms.peerApp))
                                    },
                                    color = p.muted, fontSize = 12.sp, lineHeight = 16.sp,
                                )
                            }
                            TextButton(onClick = leave) { Text(tr(R.string.leave), color = p.danger) }
                        }
                    }
                }
                rooms.message?.let { msg -> item { Banner(msg, good = false) } }
                rooms.offer?.let { offer ->
                    item {
                        SfeCard {
                            SectionTitle(tr(R.string.they_want_to_send_you))
                            val size = Formatter.formatShortFileSize(context, offer.total)
                            val tops = offer.files.mapNotNull { it.folders.firstOrNull() }.distinct()
                            Text(
                                when {
                                    tops.isNotEmpty() -> trn(R.plurals.files_in_folders, offer.files.size, tops.joinToString(", "), size)
                                    offer.files.size == 1 -> "${offer.files[0].name} ($size)"
                                    else -> trn(R.plurals.files_in_all, offer.files.size, size)
                                },
                                color = p.text, fontWeight = FontWeight.SemiBold,
                            )
                            offer.files.take(5).takeIf { offer.files.size > 1 }?.forEach {
                                Text("• ${(it.folders + it.name).joinToString("/")}", color = p.muted, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            if (offer.files.size > 5) Text(tr(R.string.and_more, offer.files.size - 5), color = p.muted, fontSize = 13.sp)
                            Spacer(Modifier.height(10.dp))
                            if (vm.outputLabel == null || vm.needsOutputFolder()) {
                                Text(tr(R.string.choose_a_folder_to_save_them), color = p.warning, fontSize = 13.sp)
                                Spacer(Modifier.height(8.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    PrimaryButton(tr(R.string.choose_folder), null, enabled = true, onClick = chooseSaveFolder)
                                    SecondaryButton(tr(R.string.decline), null, { rooms.decline() })
                                }
                            } else {
                                Text(tr(R.string.they_go_to, vm.outputLabel.orEmpty()), color = p.muted, fontSize = 12.sp)
                                Spacer(Modifier.height(8.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    PrimaryButton(tr(R.string.accept), null, enabled = true, onClick = { rooms.accept() })
                                    SecondaryButton(tr(R.string.decline), null, { rooms.decline() })
                                }
                            }
                        }
                    }
                }
                item {
                    SfeCard {
                        SectionTitle(tr(R.string.send_files))
                        if (rooms.queue.isEmpty()) {
                            Text(tr(R.string.pick_files_or_a_folder_to), color = p.muted, fontSize = 13.sp, lineHeight = 18.sp)
                        }
                        rooms.queue.forEach { f ->
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(if (f.folder) Icons.Outlined.Folder else Icons.Outlined.InsertDriveFile, contentDescription = null, tint = p.accent, modifier = Modifier.size(18.dp))
                                Text(f.name, color = p.text, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(start = 8.dp).weight(1f))
                                val size = Formatter.formatShortFileSize(context, f.size)
                                Text(if (f.folder) "${f.files.size} ${if (f.files.size == 1) "file" else "files"} · $size" else size, color = p.muted, fontSize = 12.sp)
                                IconButton(onClick = { rooms.remove(f.uri) }, enabled = rooms.sending == null, modifier = Modifier.size(36.dp)) {
                                    Icon(Icons.Outlined.Close, contentDescription = tr(R.string.remove, f.name), tint = p.muted, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                        Spacer(Modifier.height(12.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            SecondaryButton(tr(R.string.add_files), Icons.Outlined.Add, { pick.launch(arrayOf("*/*")) }, enabled = rooms.sending == null)
                            SecondaryButton(tr(R.string.add_folder), Icons.Outlined.CreateNewFolder, { pickFolder.launch(null) }, enabled = rooms.sending == null)
                        }
                        Spacer(Modifier.height(10.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            PrimaryButton(
                                if (rooms.queuedFiles > 1) trn(R.plurals.send_n_files, rooms.queuedFiles) else tr(R.string.send),
                                Icons.Outlined.SwapHoriz,
                                enabled = rooms.queue.isNotEmpty() && rooms.sending == null,
                                onClick = { rooms.send() },
                            )
                        }
                    }
                }
            }
        }

        if (rooms.transfers.isNotEmpty()) {
            item { SectionTitle(tr(R.string.transfers), Modifier.padding(top = 4.dp)) }
            items(rooms.transfers) { t ->
                TransferRow(t, onStop = { rooms.stop(t) })
            }
        }
        if (rooms.received.isNotEmpty()) {
            item { SectionTitle(tr(R.string.received), Modifier.padding(top = 4.dp)) }
            items(rooms.received, key = { it.uri.toString() }) { r ->
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(p.surface)
                        .border(1.dp, p.border, RoundedCornerShape(12.dp))
                        .clickable { context.openFile(r.uri, vm.mimeFor(r.name), r.name) }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(Icons.Outlined.InsertDriveFile, contentDescription = null, tint = p.accent, modifier = Modifier.size(20.dp))
                    Text(r.name, color = p.text, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(start = 10.dp).weight(1f))
                    Text(Formatter.formatShortFileSize(context, r.size), color = p.muted, fontSize = 12.sp)
                }
            }
        }
        if (rooms.active) {
            item {
                Text(
                    tr(R.string.keep_the_app_open_while_files),
                    color = p.muted, fontSize = 12.sp, lineHeight = 16.sp,
                )
            }
        }
    }
}

@Composable
private fun TransferRow(t: Transfer, onStop: () -> Unit) {
    val p = LocalPalette.current
    val context = LocalContext.current
    SfeCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                if (t.incoming) tr(R.string.from_them, t.label) else tr(R.string.to_them, t.label),
                color = p.text, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f),
            )
            if (t.active && t.id >= 0) TextButton(onClick = onStop) { Text(tr(R.string.stop), color = p.danger) }
        }
        if (t.active && t.total > 0) {
            Spacer(Modifier.height(6.dp))
            LinearProgressIndicator(
                progress = { (t.done.toFloat() / t.total).coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)),
                color = p.accent, trackColor = p.border, drawStopIndicator = {},
            )
        }
        Spacer(Modifier.height(4.dp))
        Text(
            tr(R.string.of, t.status, Formatter.formatShortFileSize(context, t.done), Formatter.formatShortFileSize(context, t.total)),
            color = if (t.failed) p.danger else p.muted, fontSize = 12.sp,
        )
        Spacer(Modifier.width(1.dp))
    }
}

private fun peerName(app: String?): String = when (app) {
    "android" -> tr(R.string.they_re_on_the_android_app)
    "web" -> tr(R.string.they_re_on_the_website)
    else -> ""
}

private fun Context.copy(code: String) {
    val clip = getSystemService(ClipboardManager::class.java)
    clip?.setPrimaryClip(ClipData.newPlainText(tr(R.string.room_code), code))
    Toast.makeText(this, tr(R.string.code_copied), Toast.LENGTH_SHORT).show()
}

private fun Context.shareCode(code: String) {
    val text = tr(R.string.join_my_secure_file_encryptor_room, code, WEBSITE, code)
    val intent = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text)
    startActivity(Intent.createChooser(intent, tr(R.string.share_the_room_code)))
}

private fun Context.openFile(uri: android.net.Uri, mime: String, name: String) {
    val intent = Intent(Intent.ACTION_VIEW).setDataAndType(uri, mime).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    try {
        startActivity(Intent.createChooser(intent, tr(R.string.open_name, name)))
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(this, tr(R.string.no_app_on_this_phone_can), Toast.LENGTH_SHORT).show()
    }
}
