package io.github.dazedcoder1.sfe.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.FileOpen
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.PersonAdd
import androidx.compose.material.icons.outlined.QrCode
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Save
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.dazedcoder1.sfe.BiometricAsk
import io.github.dazedcoder1.sfe.MainViewModel
import io.github.dazedcoder1.sfe.core.Keys
import io.github.dazedcoder1.sfe.core.Qr

// ---------------------------------------------------------------- pieces used on Encrypt and Decrypt

/** Encrypt page, "Lock with: Public key": tick the people who may open the files. */
@Composable
fun RecipientsCard(vm: MainViewModel, busy: Boolean) {
    val p = LocalPalette.current
    SfeCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            SectionTitle("Encrypt for", Modifier.weight(1f))
            TextButton(onClick = vm::openKeys, contentPadding = PaddingValues(0.dp)) {
                Text("Manage keys", color = p.accent, fontWeight = FontWeight.SemiBold)
            }
        }
        if (vm.myKeys.isEmpty() && vm.contacts.isEmpty()) {
            Text(
                "No keys yet. Create your own key, or add someone's public key, on the Keys page.",
                color = p.muted, fontSize = 13.sp, lineHeight = 18.sp,
            )
        }
        val rows = vm.myKeys.map { Triple(it.id, "${it.name} (you)", it.fingerprint) } +
            vm.contacts.map { Triple(it.id, it.name, it.fingerprint) }
        for ((id, label, fingerprint) in rows) {
            Row(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).clickable(enabled = !busy) { vm.toggleRecipient(id) },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Checkbox(
                    checked = id in vm.ticked, onCheckedChange = { vm.toggleRecipient(id) }, enabled = !busy,
                    colors = CheckboxDefaults.colors(checkedColor = p.accent, uncheckedColor = p.muted, checkmarkColor = p.accentText),
                )
                Text(label, color = p.text, fontSize = 15.sp, modifier = Modifier.weight(1f), maxLines = 1)
                Text(fingerprint.take(9), color = p.muted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
            }
        }
        if (rows.isNotEmpty()) {
            Spacer(Modifier.height(4.dp))
            Text("Tick yourself too if you want to open the files later.", color = p.muted, fontSize = 12.sp)
        }
    }
}

/** Encrypt page: sign the files with one of your keys, so people who open them see they came from you. */
@Composable
fun SignCard(vm: MainViewModel, busy: Boolean) {
    val p = LocalPalette.current
    SfeCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            SectionTitle("Sign as", Modifier.weight(1f))
            TextButton(onClick = vm::openKeys, contentPadding = PaddingValues(0.dp)) {
                Text("Manage keys", color = p.accent, fontWeight = FontWeight.SemiBold)
            }
        }
        if (vm.myKeys.isEmpty()) {
            Text(
                "Optional. Create your own key on the Keys page to sign files, so people can see they came from you.",
                color = p.muted, fontSize = 13.sp, lineHeight = 18.sp,
            )
            return@SfeCard
        }
        val chosen = vm.signer
        val rows = listOf<Pair<String?, String>>(null to "Don't sign") + vm.myKeys.map { it.id to it.name }
        for ((id, label) in rows) {
            Row(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).clickable(enabled = !busy) { vm.chooseSigner(id) },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(
                    selected = id == chosen?.id, onClick = { vm.chooseSigner(id) }, enabled = !busy,
                    colors = RadioButtonDefaults.colors(selectedColor = p.accent, unselectedColor = p.muted),
                )
                Text(label, color = p.text, fontSize = 15.sp, modifier = Modifier.weight(1f), maxLines = 1)
            }
        }
        Spacer(Modifier.height(6.dp))
        if (chosen != null) {
            PasswordField(vm.signPassphrase, { vm.signPassphrase = it }, "Passphrase of “${chosen.name}”", enabled = !busy)
            Spacer(Modifier.height(6.dp))
            Text(
                "Whoever opens the files sees they were signed with this key, and whether they changed after signing. They see your name only if they saved your public key.",
                color = p.muted, fontSize = 12.sp, lineHeight = 17.sp,
            )
        } else {
            Text("Optional. Signing shows who the files came from, and that no one changed them.", color = p.muted, fontSize = 12.sp, lineHeight = 17.sp)
        }
    }
}

/** Decrypt page: which of your keys opens files encrypted for you, and its passphrase. */
@Composable
fun YourKeyCard(vm: MainViewModel, busy: Boolean) {
    val p = LocalPalette.current
    SfeCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            SectionTitle("Your key", Modifier.weight(1f))
            TextButton(onClick = vm::openKeys, contentPadding = PaddingValues(0.dp)) {
                Text("Manage keys", color = p.accent, fontWeight = FontWeight.SemiBold)
            }
        }
        if (vm.myKeys.isEmpty()) {
            Text(
                "Some files here were encrypted for a public key. Import your key backup (.sfekey) on the Keys page to open them.",
                color = p.muted, fontSize = 13.sp, lineHeight = 18.sp,
            )
            return@SfeCard
        }
        if (vm.myKeys.size > 1) {
            for (key in vm.myKeys) {
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).clickable(enabled = !busy) { vm.chooseDecryptKey(key.id) },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(
                        selected = key.id == vm.decryptKeyId, onClick = { vm.chooseDecryptKey(key.id) }, enabled = !busy,
                        colors = RadioButtonDefaults.colors(selectedColor = p.accent, unselectedColor = p.muted),
                    )
                    Text(key.name, color = p.text, fontSize = 15.sp, modifier = Modifier.weight(1f), maxLines = 1)
                    Text(key.fingerprint.take(9), color = p.muted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                }
            }
        } else {
            val key = vm.myKeys.first()
            Text("${key.name} · ${key.fingerprint}", color = p.text, fontSize = 14.sp)
        }
        Spacer(Modifier.height(10.dp))
        val id = vm.decryptKeyId
        if (id != null && id == vm.unlockedKeyId) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.Fingerprint, contentDescription = null, tint = p.success, modifier = Modifier.size(18.dp))
                Text(" Unlocked with your fingerprint", color = p.success, fontSize = 14.sp, modifier = Modifier.weight(1f))
                TextButton(onClick = vm::forgetUnlockedKey, enabled = !busy) { Text("Lock", color = p.muted) }
            }
            return@SfeCard
        }
        if (id != null && id in vm.biometricOn && vm.biometric == BiometricAsk.Support.READY) {
            val ask = rememberBiometricAsk()
            SecondaryButton("Use fingerprint or face", Icons.Outlined.Fingerprint, { vm.unlockWithBiometric(ask) }, Modifier.fillMaxWidth(), enabled = !busy)
            Spacer(Modifier.height(8.dp))
        }
        PasswordField(vm.keyPassphrase, { vm.keyPassphrase = it }, "Key passphrase", enabled = !busy)
    }
}

/** Opens the system fingerprint or face prompt (Android 11 and newer). */
@Composable
fun rememberBiometricAsk(): MainViewModel.AskBiometric {
    val context = LocalContext.current
    return remember(context) {
        MainViewModel.AskBiometric { title, subtitle, cipher, done ->
            if (Build.VERSION.SDK_INT >= 30) BiometricAsk.ask(context, title, subtitle, cipher, done) else done(null)
        }
    }
}

// ---------------------------------------------------------------- the Keys page

private fun Context.copyText(label: String, text: String) {
    getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(this, "Copied", Toast.LENGTH_SHORT).show()
}

private fun Context.shareText(subject: String, text: String) {
    val intent = Intent(Intent.ACTION_SEND).setType("text/plain")
        .putExtra(Intent.EXTRA_SUBJECT, subject)
        .putExtra(Intent.EXTRA_TEXT, text)
    startActivity(Intent.createChooser(intent, "Share your public key"))
}

@Composable
private fun fieldColors() = LocalPalette.current.let { p ->
    OutlinedTextFieldDefaults.colors(
        focusedBorderColor = p.accent, unfocusedBorderColor = p.border, focusedContainerColor = p.surface2,
        unfocusedContainerColor = p.surface2, focusedLabelColor = p.accent, unfocusedLabelColor = p.muted, cursorColor = p.accent,
    )
}

@Composable
private fun KeyRow(
    name: String,
    fingerprint: String,
    extra: @Composable ColumnScope.() -> Unit = {},
    actions: @Composable RowScope.() -> Unit,
) {
    val p = LocalPalette.current
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(p.surface2).padding(12.dp)) {
        Text(name, color = p.text, fontWeight = FontWeight.SemiBold, maxLines = 1)
        Text("Fingerprint $fingerprint", color = p.muted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) { actions() }
        extra()
    }
}

@Composable
private fun Action(label: String, icon: androidx.compose.ui.graphics.vector.ImageVector, enabled: Boolean, danger: Boolean = false, onClick: () -> Unit) {
    val p = LocalPalette.current
    val color = if (danger) p.danger else p.accent
    TextButton(onClick = onClick, enabled = enabled, contentPadding = PaddingValues(horizontal = 6.dp)) {
        Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(16.dp))
        Text(" $label", color = color, fontSize = 13.sp)
    }
}

@Composable
fun KeysScreen(vm: MainViewModel) {
    val p = LocalPalette.current
    val context = LocalContext.current
    val working = vm.keysWorking != null
    BackHandler(onBack = vm::closeKeys)

    var backupId by rememberSaveable { mutableStateOf<String?>(null) }
    val saveBackup = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val id = backupId
        backupId = null
        if (uri != null && id != null) vm.backUpKey(id, uri)
    }
    val importFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> if (uri != null) vm.importKey(uri) }
    var confirmDelete by remember { mutableStateOf<Pair<String, String>?>(null) } // id, name
    var confirmRemove by remember { mutableStateOf<Pair<String, String>?>(null) }
    var turnOnFor by remember { mutableStateOf<Pair<String, String>?>(null) } // id, name
    var turnOnPass by remember { mutableStateOf("") }
    val askBiometric = rememberBiometricAsk()

    var newName by rememberSaveable { mutableStateOf("") }
    var newPass by rememberSaveable { mutableStateOf("") }
    var newConfirm by rememberSaveable { mutableStateOf("") }
    var pasted by rememberSaveable { mutableStateOf("") }
    var pastedName by rememberSaveable { mutableStateOf("") }
    val parsed = remember(pasted) { if (pasted.isBlank()) null else runCatching { Keys.parsePublicKey(pasted) } }
    var showQr by remember { mutableStateOf<Pair<String, String>?>(null) } // name, fingerprint
    var scanning by remember { mutableStateOf(false) }
    showQr?.let { (name, fp) -> FingerprintQrDialog(name, fp) { showQr = null } }
    if (scanning) {
        ScanDialog(
            ScanKind.FINGERPRINT, "Scan a key fingerprint",
            onFound = { found ->
                scanning = false
                if (found is Qr.Scan.Fingerprint) {
                    vm.keysMessage = matchFingerprint(found.fingerprint, vm, parsed?.getOrNull()?.fingerprint)
                }
            },
            onDismiss = { scanning = false },
        )
    }
    // A file's unknown signer, sent here with "Save key": put it in the "Add someone's key" box.
    LaunchedEffect(vm.pendingContact) {
        vm.pendingContact?.let { pasted = it; pastedName = "" }
        vm.pendingContact = null
    }

    PageList {
        item {
            Column {
                TextButton(onClick = vm::closeKeys, contentPadding = PaddingValues(0.dp)) {
                    Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = null, tint = p.accent, modifier = Modifier.size(18.dp))
                    Text(" Back", color = p.accent)
                }
                PageHeader(
                    "Keys",
                    "Give people your public key so they can encrypt files only you can open. Keep your key's passphrase to yourself.",
                )
            }
        }
        val message = vm.keysMessage
        if (message != null) item { Banner(message.first, good = message.second) }
        if (working) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = p.accent)
                    Text("  ${vm.keysWorking}", color = p.muted, fontSize = 13.sp)
                }
            }
        }

        item {
            SfeCard {
                SectionTitle("Your keys")
                if (vm.myKeys.isEmpty()) {
                    Text("You don't have a key on this phone yet. Create one below, or import a backup.", color = p.muted, fontSize = 13.sp, lineHeight = 18.sp)
                }
                Column(verticalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(8.dp)) {
                    for (key in vm.myKeys) {
                        KeyRow(key.name, key.fingerprint, extra = {
                            if (vm.biometric != BiometricAsk.Support.NONE) {
                                val on = key.id in vm.biometricOn
                                val ready = vm.biometric == BiometricAsk.Support.READY
                                ToggleRow(
                                    "Unlock with fingerprint or face",
                                    when {
                                        !ready && !on -> "Add a fingerprint or face in the phone's settings first."
                                        else -> "Optional. The passphrase always works too."
                                    },
                                    checked = on,
                                    enabled = !working && (ready || on),
                                ) { want ->
                                    if (want) {
                                        turnOnPass = ""
                                        turnOnFor = key.id to key.name
                                    } else {
                                        vm.turnOffBiometric(key.id)
                                    }
                                }
                            }
                        }) {
                            Action("Share", Icons.Outlined.Share, !working) {
                                vm.publicKeyText(key.id)?.let { context.shareText("${key.name} public key", it) }
                            }
                            Action("Copy", Icons.Outlined.ContentCopy, !working) {
                                vm.publicKeyText(key.id)?.let { context.copyText("Public key", it) }
                            }
                            Action("QR", Icons.Outlined.QrCode, !working) { showQr = key.name to key.fingerprint }
                            Action("Back up", Icons.Outlined.Save, !working) {
                                backupId = key.id
                                saveBackup.launch(vm.keyFileName(key.id, Keys.PRIVATE_EXTENSION))
                            }
                            Spacer(Modifier.weight(1f))
                            IconButton(onClick = { confirmDelete = key.id to key.name }, enabled = !working) {
                                Icon(Icons.Outlined.Delete, contentDescription = "Delete your key “${key.name}”", tint = p.muted, modifier = Modifier.size(18.dp))
                            }
                        }
                    }
                }
                if (vm.myKeys.any { !it.public.canSign }) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "To share a key that can also sign, use it once first: open a file with it or sign with it. Until then, Share gives the older key, which only encrypts.",
                        color = p.muted, fontSize = 12.sp, lineHeight = 17.sp,
                    )
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    "Share and Copy give your public key, which is safe to send. Back up saves your private key, still locked with its passphrase. Keep a backup: without it, a lost phone means lost files.",
                    color = p.muted, fontSize = 12.sp, lineHeight = 16.sp,
                )
            }
        }

        item {
            SfeCard {
                SectionTitle("Create a key")
                OutlinedTextField(
                    value = newName, onValueChange = { newName = it }, label = { Text("Name, like “Sam's phone”") },
                    singleLine = true, enabled = !working, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth(), colors = fieldColors(),
                )
                Spacer(Modifier.height(10.dp))
                PasswordField(newPass, { newPass = it }, "Passphrase", enabled = !working)
                Spacer(Modifier.height(10.dp))
                PasswordField(newConfirm, { newConfirm = it }, "Type it again", enabled = !working, isError = newConfirm.isNotEmpty() && newConfirm != newPass)
                Spacer(Modifier.height(12.dp))
                StrengthMeter(newPass)
                val issues = vm.passphraseIssues(newPass, newConfirm)
                Spacer(Modifier.height(10.dp))
                PrimaryButton(
                    "Create key", Icons.Outlined.Key,
                    enabled = !working && newName.isNotBlank() && issues.isEmpty(),
                    onClick = {
                        vm.createKey(newName, newPass) {
                            newName = ""
                            newPass = ""
                            newConfirm = ""
                        }
                    },
                )
                val hint = when {
                    newName.isBlank() -> "Give the key a name so people know whose it is."
                    newPass.isNotEmpty() && issues.isNotEmpty() -> issues.first()
                    else -> "The passphrase protects the key on this phone and in backups. It can't be recovered."
                }
                Text(hint, color = p.muted, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp, start = 4.dp))
            }
        }

        item {
            SfeCard {
                SectionTitle("Add someone's key")
                OutlinedTextField(
                    value = pasted, onValueChange = { pasted = it }, label = { Text("Paste their public key") },
                    minLines = 3, maxLines = 6, enabled = !working, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth(),
                    colors = fieldColors(), textStyle = androidx.compose.ui.text.TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = pastedName, onValueChange = { pastedName = it }, label = { Text("Name (optional)") },
                    placeholder = { Text(parsed?.getOrNull()?.name ?: "") },
                    singleLine = true, enabled = !working, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth(), colors = fieldColors(),
                )
                Spacer(Modifier.height(8.dp))
                parsed?.onSuccess {
                    Text("Fingerprint ${it.fingerprint}", color = p.text, fontSize = 13.sp, fontFamily = FontFamily.Monospace)
                    Text("Check it with them, in person or on a call, before you trust it.", color = p.muted, fontSize = 12.sp)
                }?.onFailure {
                    Text(it.message ?: "This is not a public key.", color = p.danger, fontSize = 13.sp)
                }
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(10.dp)) {
                    SecondaryButton(
                        "Add", Icons.Outlined.PersonAdd,
                        onClick = { vm.addContact(pasted, pastedName) { pasted = ""; pastedName = "" } },
                        enabled = !working && parsed?.isSuccess == true,
                    )
                    SecondaryButton("Import a file", Icons.Outlined.FileOpen, { importFile.launch(arrayOf("*/*")) }, enabled = !working)
                }
                Spacer(Modifier.height(6.dp))
                Text("Import takes a public key file (.sfepub) or your own key backup (.sfekey).", color = p.muted, fontSize = 12.sp)
            }
        }

        item {
            SfeCard {
                SectionTitle("People")
                if (vm.contacts.isEmpty()) {
                    Text("No one yet. Add the public keys of the people you send files to.", color = p.muted, fontSize = 13.sp)
                }
                Column(verticalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(8.dp)) {
                    for (c in vm.contacts) {
                        KeyRow(c.name, c.fingerprint) {
                            Action("Copy", Icons.Outlined.ContentCopy, !working) {
                                vm.publicKeyText(c.id)?.let { context.copyText("Public key", it) }
                            }
                            Spacer(Modifier.weight(1f))
                            IconButton(onClick = { confirmRemove = c.id to c.name }, enabled = !working) {
                                Icon(Icons.Outlined.Delete, contentDescription = "Remove “${c.name}”", tint = p.muted, modifier = Modifier.size(18.dp))
                            }
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
                SecondaryButton("Scan fingerprint", Icons.Outlined.QrCodeScanner, { scanning = true }, enabled = !working)
                Spacer(Modifier.height(6.dp))
                Text(
                    "To check a key, ask the person to show its QR code (Keys, then QR, on their phone or computer) and scan it. It's compared with the keys you saved and the one you are adding.",
                    color = p.muted, fontSize = 12.sp, lineHeight = 16.sp,
                )
            }
        }
    }

    confirmDelete?.let { (id, name) ->
        AlertDialog(
            onDismissRequest = { confirmDelete = null },
            title = { Text("Delete your key “$name”?") },
            text = { Text("Files encrypted for this key can't be opened on this phone any more. Only a backup brings it back.") },
            confirmButton = { TextButton(onClick = { confirmDelete = null; vm.deleteMine(id) }) { Text("Delete", color = p.danger) } },
            dismissButton = { TextButton(onClick = { confirmDelete = null }) { Text("Cancel") } },
        )
    }
    turnOnFor?.let { (id, name) ->
        AlertDialog(
            onDismissRequest = { turnOnFor = null; turnOnPass = "" },
            title = { Text("Fingerprint unlock for “$name”") },
            text = {
                Column {
                    Text(
                        "Type the key's passphrase once, then touch the sensor or look at the phone. " +
                            "The phone keeps a copy of the key that only your fingerprint or face can open. It never leaves this phone.",
                        lineHeight = 18.sp,
                    )
                    Spacer(Modifier.height(10.dp))
                    PasswordField(turnOnPass, { turnOnPass = it }, "Key passphrase", enabled = true)
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val pass = turnOnPass
                        turnOnFor = null
                        turnOnPass = ""
                        vm.turnOnBiometric(id, pass, askBiometric)
                    },
                    enabled = turnOnPass.isNotEmpty(),
                ) { Text("Continue", color = p.accent) }
            },
            dismissButton = { TextButton(onClick = { turnOnFor = null; turnOnPass = "" }) { Text("Cancel") } },
        )
    }
    confirmRemove?.let { (id, name) ->
        AlertDialog(
            onDismissRequest = { confirmRemove = null },
            title = { Text("Remove “$name”?") },
            text = { Text("You won't be able to encrypt files for them until you add their key again.") },
            confirmButton = { TextButton(onClick = { confirmRemove = null; vm.removeContact(id) }) { Text("Remove", color = p.danger) } },
            dismissButton = { TextButton(onClick = { confirmRemove = null }) { Text("Cancel") } },
        )
    }
}

/** What a scanned fingerprint matches: a saved contact, one of your keys, the key being added, or nothing. */
private fun matchFingerprint(found: String, vm: MainViewModel, pending: String?): Pair<String, Boolean> {
    vm.contacts.firstOrNull { it.fingerprint == found }?.let { return "It matches the key you saved for ${it.name}." to true }
    vm.myKeys.firstOrNull { it.fingerprint == found }?.let { return "It's your own key “${it.name}”." to true }
    if (pending != null && pending == found) return "It matches the key you are adding. You can add it." to true
    return "No key you saved has the fingerprint $found. Don't rely on a key until its fingerprint matches." to false
}
