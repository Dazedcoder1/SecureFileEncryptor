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
import androidx.compose.material.icons.outlined.CreateNewFolder
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.ContentCopy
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
import io.github.dazedcoder1.sfe.core.Qr
import io.github.dazedcoder1.sfe.Transfer
import io.github.dazedcoder1.sfe.core.rooms.RoomSession
import io.github.dazedcoder1.sfe.core.rooms.RoomSession.State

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
            title = { Text("Leave the room?") },
            text = { Text("Files still on their way will stop.") },
            confirmButton = { TextButton(onClick = { confirmLeave = false; rooms.leave() }) { Text("Leave", color = p.danger) } },
            dismissButton = { TextButton(onClick = { confirmLeave = false }) { Text("Stay") } },
        )
    }
    val leave: () -> Unit = {
        if (rooms.busy) confirmLeave = true else rooms.leave()
        Unit
    }
    var scanning by remember { mutableStateOf(false) }
    if (scanning) {
        ScanDialog(
            ScanKind.ROOM, "Scan a room code",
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
        item { PageHeader("Rooms", "Send files to another phone or computer with a short code. Files are encrypted on this device and only the other device can open them.") }

        if (rooms.relayUrl == null) {
            item {
                SfeCard {
                    SectionTitle("Not set up")
                    Text(
                        "This copy of the app has no room server. Add one under Settings, in Rooms.",
                        color = p.text, fontSize = 14.sp, lineHeight = 20.sp,
                    )
                }
            }
            return@PageList
        }

        rooms.unfinished?.let { left ->
            item {
                SfeCard {
                    SectionTitle("Unfinished from earlier")
                    val saved = Formatter.formatShortFileSize(context, left.saved)
                    val size = Formatter.formatShortFileSize(context, left.size)
                    Text(
                        "${left.arrived} of ${left.files} ${if (left.files == 1) "file" else "files"} arrived ($saved of $size). " +
                            "If the same files are sent again, they continue where they stopped. What arrived is kept for 24 hours.",
                        color = p.muted, fontSize = 13.sp, lineHeight = 18.sp,
                    )
                    Spacer(Modifier.height(8.dp))
                    SecondaryButton("Discard", null, { rooms.discardUnfinished() }, enabled = rooms.state != State.CONNECTED || !rooms.busy)
                }
            }
        }

        when (rooms.state) {
            State.IDLE, State.CLOSED -> {
                rooms.message?.let { msg -> item { Banner(msg, good = false) } }
                item {
                    SfeCard {
                        SectionTitle("Start a room")
                        Text("You get a code to give the other person. Only one device can join.", color = p.muted, fontSize = 13.sp, lineHeight = 18.sp)
                        Spacer(Modifier.height(12.dp))
                        PrimaryButton("Start a room", Icons.Outlined.SwapHoriz, enabled = true, onClick = { rooms.reset(); rooms.start() })
                    }
                }
                item {
                    SfeCard {
                        SectionTitle("Join a room")
                        OutlinedTextField(
                            value = rooms.joinText,
                            onValueChange = { rooms.joinText = it; rooms.joinProblem = null },
                            label = { Text("Room code, like 7-guitar-orbit") },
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
                            PrimaryButton("Join", Icons.Outlined.Login, enabled = rooms.joinText.isNotBlank(), onClick = { rooms.reset(); rooms.join() })
                            SecondaryButton("Scan code", Icons.Outlined.QrCodeScanner, { scanning = true })
                        }
                    }
                }
            }

            State.WAITING -> item {
                val code = rooms.code.orEmpty()
                SfeCard {
                    SectionTitle("Your room code")
                    Text(code, fontFamily = FontFamily.Monospace, fontSize = 28.sp, fontWeight = FontWeight.Bold, color = p.text)
                    if (code.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                            QrImage(Qr.roomLink(code), "Room code $code as a QR code", size = 200.dp)
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Give this code to the other person. They can type it or scan the QR code in this app, or scan it with their phone's camera to join on the website. The code works once. Keep this screen open until they join.",
                        color = p.muted, fontSize = 13.sp, lineHeight = 18.sp,
                    )
                    Spacer(Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        SecondaryButton("Copy", Icons.Outlined.ContentCopy, { context.copy(code) })
                        SecondaryButton("Share", Icons.Outlined.Share, { context.shareCode(code) })
                    }
                    Spacer(Modifier.height(14.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = p.accent)
                        Text("Waiting for them to join…", color = p.muted, fontSize = 13.sp, modifier = Modifier.padding(start = 10.dp).weight(1f))
                        TextButton(onClick = { rooms.leave() }) { Text("Cancel", color = p.danger) }
                    }
                }
            }

            State.CONNECTING, State.VERIFYING -> item {
                SfeCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = p.accent)
                        Text(
                            when {
                                rooms.state == State.VERIFYING -> "Checking the code with the other device…"
                                rooms.code == null -> "Opening a room…"
                                else -> "Reaching the room server…"
                            },
                            color = p.text, modifier = Modifier.padding(start = 10.dp).weight(1f),
                        )
                        TextButton(onClick = { rooms.leave() }) { Text("Cancel", color = p.danger) }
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
                                        RoomSession.Away.SELF -> "Reconnecting…"
                                        RoomSession.Away.PEER -> "Waiting for the other device…"
                                        null -> "Connected"
                                    },
                                    color = p.text, fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    when (away) {
                                        RoomSession.Away.SELF -> "This phone lost its connection to the room. Getting back in, and nothing sent so far is lost."
                                        RoomSession.Away.PEER -> "It stepped away, for example to pick a file. The room stays open for a few minutes until it comes back."
                                        null -> "End-to-end encrypted through the room server. ${peerName(rooms.peerApp)}"
                                    },
                                    color = p.muted, fontSize = 12.sp, lineHeight = 16.sp,
                                )
                            }
                            TextButton(onClick = leave) { Text("Leave", color = p.danger) }
                        }
                    }
                }
                rooms.message?.let { msg -> item { Banner(msg, good = false) } }
                rooms.offer?.let { offer ->
                    item {
                        SfeCard {
                            SectionTitle("They want to send you")
                            val size = Formatter.formatShortFileSize(context, offer.total)
                            val tops = offer.files.mapNotNull { it.folders.firstOrNull() }.distinct()
                            Text(
                                when {
                                    tops.isNotEmpty() -> "${offer.files.size} ${if (offer.files.size == 1) "file" else "files"} in ${tops.joinToString(", ")}, $size in all"
                                    offer.files.size == 1 -> "${offer.files[0].name} ($size)"
                                    else -> "${offer.files.size} files, $size in all"
                                },
                                color = p.text, fontWeight = FontWeight.SemiBold,
                            )
                            offer.files.take(5).takeIf { offer.files.size > 1 }?.forEach {
                                Text("• ${(it.folders + it.name).joinToString("/")}", color = p.muted, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            if (offer.files.size > 5) Text("and ${offer.files.size - 5} more", color = p.muted, fontSize = 13.sp)
                            Spacer(Modifier.height(10.dp))
                            if (vm.outputLabel == null || vm.needsOutputFolder()) {
                                Text("Choose a folder to save them in first.", color = p.warning, fontSize = 13.sp)
                                Spacer(Modifier.height(8.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    PrimaryButton("Choose folder", null, enabled = true, onClick = chooseSaveFolder)
                                    SecondaryButton("Decline", null, { rooms.decline() })
                                }
                            } else {
                                Text("They go to ${vm.outputLabel}.", color = p.muted, fontSize = 12.sp)
                                Spacer(Modifier.height(8.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    PrimaryButton("Accept", null, enabled = true, onClick = { rooms.accept() })
                                    SecondaryButton("Decline", null, { rooms.decline() })
                                }
                            }
                        }
                    }
                }
                item {
                    SfeCard {
                        SectionTitle("Send files")
                        if (rooms.queue.isEmpty()) {
                            Text("Pick files or a folder to send. They see the names and sizes and choose whether to accept.", color = p.muted, fontSize = 13.sp, lineHeight = 18.sp)
                        }
                        rooms.queue.forEach { f ->
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(if (f.folder) Icons.Outlined.Folder else Icons.Outlined.InsertDriveFile, contentDescription = null, tint = p.accent, modifier = Modifier.size(18.dp))
                                Text(f.name, color = p.text, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(start = 8.dp).weight(1f))
                                val size = Formatter.formatShortFileSize(context, f.size)
                                Text(if (f.folder) "${f.files.size} ${if (f.files.size == 1) "file" else "files"} · $size" else size, color = p.muted, fontSize = 12.sp)
                                IconButton(onClick = { rooms.remove(f.uri) }, enabled = rooms.sending == null, modifier = Modifier.size(36.dp)) {
                                    Icon(Icons.Outlined.Close, contentDescription = "Remove ${f.name}", tint = p.muted, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                        Spacer(Modifier.height(12.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            SecondaryButton("Add files", Icons.Outlined.Add, { pick.launch(arrayOf("*/*")) }, enabled = rooms.sending == null)
                            SecondaryButton("Add folder", Icons.Outlined.CreateNewFolder, { pickFolder.launch(null) }, enabled = rooms.sending == null)
                        }
                        Spacer(Modifier.height(10.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            PrimaryButton(
                                if (rooms.queuedFiles > 1) "Send ${rooms.queuedFiles} files" else "Send",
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
            item { SectionTitle("Transfers", Modifier.padding(top = 4.dp)) }
            items(rooms.transfers) { t ->
                TransferRow(t, onStop = { rooms.stop(t) })
            }
        }
        if (rooms.received.isNotEmpty()) {
            item { SectionTitle("Received", Modifier.padding(top = 4.dp)) }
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
                    "Keep the app open while files are on their way. Both devices need to stay in the room.",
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
                (if (t.incoming) "From them: " else "To them: ") + t.label,
                color = p.text, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f),
            )
            if (t.active && t.id >= 0) TextButton(onClick = onStop) { Text("Stop", color = p.danger) }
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
            "${t.status} · ${Formatter.formatShortFileSize(context, t.done)} of ${Formatter.formatShortFileSize(context, t.total)}",
            color = if (t.status.startsWith("Could not")) p.danger else p.muted, fontSize = 12.sp,
        )
        Spacer(Modifier.width(1.dp))
    }
}

private fun peerName(app: String?): String = when (app) {
    "android" -> "They're on the Android app."
    "web" -> "They're on the website."
    else -> ""
}

private fun Context.copy(code: String) {
    val clip = getSystemService(ClipboardManager::class.java)
    clip?.setPrimaryClip(ClipData.newPlainText("Room code", code))
    Toast.makeText(this, "Code copied", Toast.LENGTH_SHORT).show()
}

private fun Context.shareCode(code: String) {
    val text = "Join my Secure File Encryptor room with the code $code, in the app or at ${WEBSITE}#room=$code"
    val intent = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text)
    startActivity(Intent.createChooser(intent, "Share the room code"))
}

private fun Context.openFile(uri: android.net.Uri, mime: String, name: String) {
    val intent = Intent(Intent.ACTION_VIEW).setDataAndType(uri, mime).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    try {
        startActivity(Intent.createChooser(intent, "Open $name"))
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(this, "No app on this phone can open this file.", Toast.LENGTH_SHORT).show()
    }
}
