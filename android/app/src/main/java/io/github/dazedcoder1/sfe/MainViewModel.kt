package io.github.dazedcoder1.sfe

import android.app.Application
import android.content.Intent
import android.net.Uri
import android.text.format.Formatter
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.dazedcoder1.sfe.core.CancelledException
import io.github.dazedcoder1.sfe.core.Engine
import io.github.dazedcoder1.sfe.core.Format
import io.github.dazedcoder1.sfe.core.FolderItem
import io.github.dazedcoder1.sfe.core.Kdf
import io.github.dazedcoder1.sfe.core.KeyRing
import io.github.dazedcoder1.sfe.core.Keys
import io.github.dazedcoder1.sfe.core.PrivateKey
import io.github.dazedcoder1.sfe.core.PublicKey
import io.github.dazedcoder1.sfe.core.Names
import io.github.dazedcoder1.sfe.core.NotEnoughMemoryException
import io.github.dazedcoder1.sfe.core.Passwords
import io.github.dazedcoder1.sfe.core.SecurityLevel
import io.github.dazedcoder1.sfe.core.SfeException
import io.github.dazedcoder1.sfe.core.Updates
import io.github.dazedcoder1.sfe.core.WrongPasswordException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

enum class Mode { ENCRYPT, DECRYPT }

enum class ItemState { READY, WORKING, DONE, FAILED }

data class Item(
    val id: Long,
    val uri: Uri,
    val name: String,
    val isFolder: Boolean,
    val size: Long?,
    val files: Int? = null,
    val details: String? = null,
    val state: ItemState = ItemState.READY,
    val message: String? = null,
    val outputUri: Uri? = null,
    val outputName: String? = null,
    val outputIsFolder: Boolean = false,
    /** For the decrypt list: false if the file is not a .sfep file. */
    val readable: Boolean = true,
    /** For the decrypt list: encrypted for a public key (format v3 or 5), so it opens with your key. */
    val publicKey: Boolean = false,
    /** For the decrypt list: the public key text of a signer you haven't saved, so it can be added. */
    val signerKeyText: String? = null,
)

data class Work(val mode: Mode, val fraction: Float, val label: String)

data class Summary(val mode: Mode, val ok: Int, val failed: Int, val folder: String)

class MainViewModel(app: Application) : AndroidViewModel(app) {
    init {
        L10n.ensure(app)
    }

    internal val storage = Storage(app)
    val prefs = Prefs(app)
    private val ids = AtomicLong()

    // Settings, mirrored as state.
    var theme by mutableStateOf(prefs.theme); private set
    var language by mutableStateOf(prefs.language); private set
    var level by mutableStateOf(prefs.level); private set
    var outputTree by mutableStateOf(prefs.outputTree); private set
    var outputLabel by mutableStateOf(prefs.outputTree?.let { runCatching { storage.treeLabel(it) }.getOrNull() }); private set
    var replaceExisting by mutableStateOf(prefs.replaceExisting); private set
    var hideNamesDefault by mutableStateOf(prefs.hideNames); private set
    var keepHistory by mutableStateOf(prefs.keepHistory); private set
    var secureScreen by mutableStateOf(prefs.secureScreen); private set
    var roomServer by mutableStateOf(prefs.roomServer); private set

    // Update notices: only offered for copies installed from the APK.
    val updatesOffered = UpdateCheck.installedFromApk(app)
    var checkUpdates by mutableStateOf(updatesOffered && prefs.checkUpdates); private set
    var newRelease by mutableStateOf<Updates.Release?>(null); private set
    var updateStatus by mutableStateOf<String?>(null); private set
    private var updateRunning = false

    // Encrypt page.
    val encryptItems = mutableStateListOf<Item>()
    var password by mutableStateOf("")
    var confirm by mutableStateOf("")
    var hideNames by mutableStateOf(prefs.hideNames)
    var pack by mutableStateOf(false)
    var packName by mutableStateOf(tr(R.string.my_files))
    var suggested by mutableStateOf<String?>(null)

    // Decrypt page.
    val decryptItems = mutableStateListOf<Item>()
    var decryptPassword by mutableStateOf("")

    // Work in progress.
    private val _work = MutableStateFlow<Work?>(null)
    val work: StateFlow<Work?> = _work
    private val cancelFlag = AtomicBoolean(false)
    var encryptSummary by mutableStateOf<Summary?>(null); private set
    var decryptSummary by mutableStateOf<Summary?>(null); private set
    var notice by mutableStateOf<String?>(null)

    val history = mutableStateListOf<HistoryEntry>().apply { addAll(prefs.loadHistory()) }

    var page by mutableStateOf(0)

    // Keys: your key pairs and other people's public keys, kept in app-private storage.
    internal val keyRing = KeyRing(File(app.filesDir, "keys"))
    val myKeys = mutableStateListOf<KeyRing.MyKey>()
    val contacts = mutableStateListOf<KeyRing.Contact>()
    var lockWithKey by mutableStateOf(prefs.lockWithKey); private set
    val ticked = mutableStateListOf<String>()
    var decryptKeyId by mutableStateOf(prefs.decryptKeyId); private set
    var keyPassphrase by mutableStateOf("")

    /** Encrypt page: sign with one of your keys (its id), or null. */
    var signWithId by mutableStateOf(prefs.signWith); private set
    var signPassphrase by mutableStateOf("")

    /** Keys page: public key text to put in the "Add someone's key" box (from a file's unknown signer). */
    var pendingContact by mutableStateOf<String?>(null)
    var keysWorking by mutableStateOf<String?>(null); private set
    /** The last result on the Keys page: text and whether it went well. */
    var keysMessage by mutableStateOf<Pair<String, Boolean>?>(null)
    private var keysReturnPage = 0

    // Optional fingerprint or face unlock (Android 11 and newer): a second, Keystore-sealed copy of a key.
    internal val vault = BiometricVault(File(app.filesDir, "keys/biometric"))
    var biometric by mutableStateOf(BiometricAsk.support(app)); private set
    val biometricOn = mutableStateListOf<String>()
    /** A key unlocked with a fingerprint for the next decrypt, and its id. Wiped after use. */
    private var unlockedKey: PrivateKey? = null
    var unlockedKeyId by mutableStateOf<String?>(null); private set

    init {
        checkUpdatesIfDue()
        Kdf.memoryGuard = { needed ->
            val rt = Runtime.getRuntime()
            fun free() = rt.maxMemory() - (rt.totalMemory() - rt.freeMemory())
            // Bouncy Castle's Argon2 keeps its blocks as Java objects: about 6% on top.
            val want = needed + needed / 16 + 24L * 1024 * 1024
            if (want > free()) {
                System.gc()
                if (want > free()) throw NotEnoughMemoryException(needed / (1024 * 1024))
            }
        }
    }

    val busy: Boolean get() = _work.value != null

    // ------------------------------------------------------------------ keys
    fun refreshKeys() {
        viewModelScope.launch(Dispatchers.IO) {
            val mine = keyRing.mine()
            val people = keyRing.contacts()
            val withBiometric = runCatching { vault.keysWithItOn() }.getOrDefault(emptySet())
            withContext(Dispatchers.Main) {
                myKeys.clear(); myKeys.addAll(mine)
                contacts.clear(); contacts.addAll(people)
                biometricOn.clear(); biometricOn.addAll(withBiometric.filter { id -> mine.any { it.id == id } })
                biometric = BiometricAsk.support(getApplication())
                val known = (mine.map { it.id } + people.map { it.id }).toSet()
                ticked.retainAll(known)
                if (mine.none { it.id == decryptKeyId }) decryptKeyId = mine.firstOrNull()?.id
            }
        }
    }

    fun openKeys() {
        if (page != KEYS_PAGE) keysReturnPage = page
        keysMessage = null
        biometric = BiometricAsk.support(getApplication())
        page = KEYS_PAGE
    }

    fun closeKeys() { page = keysReturnPage }

    fun setLockWith(key: Boolean) { lockWithKey = key; prefs.lockWithKey = key }

    fun chooseSigner(id: String?) {
        if (id != signWithId) signPassphrase = ""
        signWithId = id
        prefs.signWith = id
    }

    /** The key files are signed with, if any (and if it still exists). */
    val signer: KeyRing.MyKey? get() = myKeys.firstOrNull { it.id == signWithId }

    /** "Signed by …" for a checked signature: one of your keys, a saved contact, or an unknown key's fingerprint. */
    private fun signedBy(signer: PublicKey): String = when (val who = runCatching { keyRing.whoSigned(signer) }.getOrNull()) {
        is KeyRing.MyKey -> tr(R.string.signed_by_you, who.name)
        is KeyRing.Contact -> tr(R.string.signed_by, who.name)
        else -> tr(R.string.signed_by_a_key_you_haven, signer.fingerprint)
    }

    /** Keys page, with an unknown signer's key ready to add. */
    fun saveSignerKey(item: Item) {
        pendingContact = item.signerKeyText ?: return
        openKeys()
    }

    fun toggleRecipient(id: String) { if (id in ticked) ticked.remove(id) else ticked.add(id) }

    fun chooseDecryptKey(id: String) {
        if (id != decryptKeyId) forgetUnlockedKey()
        decryptKeyId = id
        prefs.decryptKeyId = id
    }

    /** The ticked people, your own keys first. */
    fun chosenRecipients(): List<PublicKey> =
        myKeys.filter { it.id in ticked }.map { it.public } + contacts.filter { it.id in ticked }.map { it.public }

    private fun keysJob(label: String, job: () -> String) {
        if (keysWorking != null) return
        keysWorking = label
        keysMessage = null
        viewModelScope.launch(Dispatchers.IO) {
            val result = runCatching(job)
            val keys = runCatching { keyRing.mine() to keyRing.contacts() }.getOrNull()
            val withBiometric = runCatching { vault.keysWithItOn() }.getOrDefault(emptySet())
            withContext(Dispatchers.Main) {
                keysWorking = null
                keysMessage = result.fold({ it to true }, { message(it) to false })
                if (keys != null) {
                    myKeys.clear(); myKeys.addAll(keys.first)
                    contacts.clear(); contacts.addAll(keys.second)
                    biometricOn.clear(); biometricOn.addAll(withBiometric.filter { id -> keys.first.any { it.id == id } })
                    if (keys.first.none { it.id == decryptKeyId }) decryptKeyId = keys.first.firstOrNull()?.id
                }
            }
        }
    }

    /** Problems with a new key's passphrase, in plain words. */
    fun passphraseIssues(passphrase: String, confirm: String): List<String> =
        Passwords.policyIssues(passphrase, confirm).map { L10n.message(it.replace("password", "passphrase").replace("Password", "Passphrase")) }

    fun createKey(name: String, passphrase: String, onCreated: () -> Unit) {
        keysJob(tr(R.string.creating_your_key)) {
            val key = keyRing.create(name, passphrase, SecurityLevel.STANDARD.params)
            viewModelScope.launch(Dispatchers.Main) { onCreated() }
            tr(R.string.created_your_key_back_it_up, key.name)
        }
    }

    fun importKey(uri: Uri) {
        keysJob(tr(R.string.importing)) {
            val size = storage.describe(uri).size ?: 0L
            if (size > 64 * 1024) throw IOException(tr(R.string.this_file_is_too_big_to))
            val data = storage.open(uri).use { it.readBytes() }
            when (val added = keyRing.importFile(data)) {
                is KeyRing.MyKey -> tr(R.string.added_your_key_its_passphrase_is, added.name)
                is KeyRing.Contact -> if (added.upgraded) {
                    tr(R.string.updated_with_the_key_they_sign, added.name, added.fingerprint)
                } else {
                    tr(R.string.added_check_the_fingerprint_with_them, added.name, added.fingerprint)
                }
                else -> tr(R.string.added)
            }
        }
    }

    fun addContact(text: String, name: String, onAdded: () -> Unit) {
        keysJob(tr(R.string.adding)) {
            val added = keyRing.addContact(text, name.ifBlank { null })
            viewModelScope.launch(Dispatchers.Main) { onAdded() }
            if (added.upgraded) {
                tr(R.string.updated_with_the_key_they_sign_2, added.name, added.fingerprint)
            } else {
                tr(R.string.added_2, added.name)
            }
        }
    }

    fun deleteMine(id: String) = keysJob(tr(R.string.deleting)) {
        keyRing.deleteMine(id)
        vault.turnOff(id)
        if (unlockedKeyId == id) viewModelScope.launch(Dispatchers.Main) { forgetUnlockedKey() }
        tr(R.string.deleted_the_key)
    }

    // ------------------------------------------------------------------ fingerprint or face unlock

    /** Asks for a fingerprint or face to unlock a cipher; given by the screen, which owns the prompt. */
    fun interface AskBiometric {
        fun ask(title: String, subtitle: String, cipher: javax.crypto.Cipher, done: (Result<javax.crypto.Cipher>?) -> Unit)
    }

    /** Turn on fingerprint unlock for one of your keys: check [passphrase], then a fingerprint, then keep the sealed copy. */
    fun turnOnBiometric(id: String, passphrase: String, ask: AskBiometric) {
        val key = myKeys.firstOrNull { it.id == id } ?: return
        if (keysWorking != null) return
        keysWorking = tr(R.string.checking_the_passphrase)
        keysMessage = null
        viewModelScope.launch(Dispatchers.IO) {
            val prepared = runCatching { key.unlock(passphrase) to vault.cipherToTurnOn(id) }
            withContext(Dispatchers.Main) {
                keysWorking = null
                val (unlocked, cipher) = prepared.getOrElse {
                    vault.turnOff(id)
                    keysMessage = message(it) to false
                    return@withContext
                }
                ask.ask(tr(R.string.turn_on_fingerprint_unlock), tr(R.string.for_your_key, key.name), cipher) { answer ->
                    if (answer == null || answer.isFailure) {
                        unlocked.seed.fill(0)
                        vault.turnOff(id)
                        answer?.exceptionOrNull()?.let { keysMessage = message(it) to false }
                        return@ask
                    }
                    keysJob(tr(R.string.saving_2)) {
                        try {
                            vault.turnOn(id, answer.getOrThrow(), unlocked)
                        } catch (e: Exception) {
                            vault.turnOff(id)
                            throw e
                        } finally {
                            unlocked.seed.fill(0)
                        }
                        tr(R.string.fingerprint_unlock_is_on_for_its, key.name)
                    }
                }
            }
        }
    }

    fun turnOffBiometric(id: String) {
        val name = myKeys.firstOrNull { it.id == id }?.name ?: return
        if (unlockedKeyId == id) forgetUnlockedKey()
        keysJob(tr(R.string.turning_off)) { vault.turnOff(id); tr(R.string.fingerprint_unlock_is_off_for_use, name) }
    }

    /** Decrypt page: unlock the chosen key with a fingerprint instead of its passphrase. */
    fun unlockWithBiometric(ask: AskBiometric) {
        val key = myKeys.firstOrNull { it.id == decryptKeyId } ?: return
        if (busy) return
        val cipher = try {
            vault.cipherToUnlock(key.id)
        } catch (e: Exception) {
            notice = message(e)
            refreshKeys()
            return
        }
        ask.ask(tr(R.string.unlock_your_key), "“${key.name}”", cipher) { answer ->
            if (answer == null) return@ask
            answer.onFailure { notice = message(it); return@ask }
            viewModelScope.launch(Dispatchers.IO) {
                val result = runCatching { vault.unlock(key.id, answer.getOrThrow(), key.info) }
                withContext(Dispatchers.Main) {
                    result.onSuccess {
                        forgetUnlockedKey()
                        unlockedKey = it
                        unlockedKeyId = key.id
                        notice = null
                    }.onFailure {
                        notice = message(it)
                        refreshKeys()
                    }
                }
            }
        }
    }

    /** Wipe a key unlocked with a fingerprint. */
    fun forgetUnlockedKey() {
        unlockedKey?.seed?.fill(0)
        unlockedKey = null
        unlockedKeyId = null
    }


    fun removeContact(id: String) = keysJob(tr(R.string.removing)) { keyRing.removeContact(id); tr(R.string.removed) }

    fun publicKeyText(id: String): String? =
        myKeys.firstOrNull { it.id == id }?.public?.toText() ?: contacts.firstOrNull { it.id == id }?.public?.toText()

    /** Save a copy of one of your keys (still sealed with its passphrase) to [target]. */
    fun backUpKey(id: String, target: Uri) {
        val key = myKeys.firstOrNull { it.id == id } ?: return
        keysJob(tr(R.string.saving_2)) {
            val data = key.file.readBytes()
            storage.write(target).use { it.write(data) }
            tr(R.string.saved_a_backup_of_it_still, key.name)
        }
    }

    /** The file name for a backup or a shared public key. */
    fun keyFileName(id: String, extension: String): String {
        val name = myKeys.firstOrNull { it.id == id }?.name ?: contacts.firstOrNull { it.id == id }?.name ?: "key"
        return Names.safeFilename(name, "key") + extension
    }

    fun maxMemoryMiB(): Long = Runtime.getRuntime().maxMemory() / (1024 * 1024)

    // ------------------------------------------------------------------ settings
    fun setThemeChoice(v: String) { theme = v; prefs.theme = v }
    fun setLanguageChoice(v: String) { language = v; prefs.language = v }
    fun setLevelChoice(v: SecurityLevel) { level = v; prefs.level = v }
    fun setReplace(v: Boolean) { replaceExisting = v; prefs.replaceExisting = v }
    fun setHideNamesDefaultChoice(v: Boolean) { hideNamesDefault = v; prefs.hideNames = v; hideNames = v }
    fun setSecure(v: Boolean) { secureScreen = v; prefs.secureScreen = v }
    fun setRoomServerChoice(v: String) { roomServer = v; prefs.roomServer = v.trim() }
    fun setCheckUpdatesChoice(v: Boolean) {
        checkUpdates = v && updatesOffered
        prefs.checkUpdates = checkUpdates
        if (checkUpdates) checkUpdatesIfDue() else { newRelease = null; updateStatus = null }
    }

    /** Ask GitHub at most once a day, and only if the user turned it on. */
    fun checkUpdatesIfDue() {
        if (checkUpdates && Updates.due(prefs.lastUpdateCheck, System.currentTimeMillis())) checkUpdatesNow()
    }

    fun checkUpdatesNow() {
        if (!checkUpdates || updateRunning) return
        updateRunning = true
        updateStatus = tr(R.string.checking)
        viewModelScope.launch(Dispatchers.IO) {
            val result = runCatching { UpdateCheck.fetch(BuildConfig.VERSION_NAME) }
            withContext(Dispatchers.Main) {
                updateRunning = false
                result.onSuccess { found ->
                    prefs.lastUpdateCheck = System.currentTimeMillis()
                    newRelease = found
                    updateStatus = if (found == null) tr(R.string.you_have_the_newest_version) else tr(R.string.version_is_out, found.version)
                    if (found != null && !busy && encryptSummary == null && decryptSummary == null) {
                        notice = tr(R.string.version_is_out_see_settings, found.version)
                    }
                }.onFailure {
                    updateStatus = tr(R.string.couldn_t_reach_github_the_app)
                    prefs.lastUpdateCheck = System.currentTimeMillis()
                }
            }
        }
    }

    /** Sending files to another device by room code. */
    val rooms = Rooms(this, viewModelScope)

    override fun onCleared() {
        forgetUnlockedKey()
        rooms.leave()
    }

    fun setKeepHistoryChoice(v: Boolean) {
        keepHistory = v
        prefs.keepHistory = v
        if (v) prefs.saveHistory(history) else prefs.clearHistory()
    }

    fun clearHistory() {
        history.clear()
        prefs.clearHistory()
    }

    fun setOutput(tree: Uri) {
        val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        runCatching { getApplication<Application>().contentResolver.takePersistableUriPermission(tree, flags) }
        prefs.outputTree?.takeIf { it != tree }?.let { old ->
            runCatching { getApplication<Application>().contentResolver.releasePersistableUriPermission(old, flags) }
        }
        prefs.outputTree = tree
        outputTree = tree
        outputLabel = runCatching { storage.treeLabel(tree) }.getOrDefault(tr(R.string.chosen_folder))
    }

    /** The save folder, if it is still there and writable. */
    internal fun usableOutput(): Uri? {
        val tree = outputTree ?: return null
        val granted = getApplication<Application>().contentResolver.persistedUriPermissions
            .any { it.uri == tree && it.isWritePermission }
        if (!granted) return null
        return runCatching { storage.names(tree, storage.rootDoc(tree)); tree }.getOrNull()
    }

    fun needsOutputFolder(): Boolean = usableOutput() == null

    init {
        refreshKeys()
    }

    // ------------------------------------------------------------------ adding items
    private fun size(bytes: Long?): String =
        if (bytes == null) tr(R.string.unknown_size) else Formatter.formatShortFileSize(getApplication(), bytes)

    fun addFiles(uris: List<Uri>, mode: Mode) {
        if (busy) return
        viewModelScope.launch(Dispatchers.IO) {
            for (uri in uris) {
                val d = storage.describe(uri)
                val item = if (mode == Mode.ENCRYPT) {
                    Item(ids.incrementAndGet(), uri, d.name, false, d.size, details = size(d.size))
                } else {
                    val prefix = storage.readPrefix(uri, 128)
                    val info = runCatching { Engine.inspect(prefix) }
                    Item(
                        ids.incrementAndGet(), uri, d.name, false, d.size,
                        details = info.fold(
                            {
                                "${size(d.size)} · " + when {
                                    it.formatVersion == 1 -> tr(R.string.older_format_v1)
                                    it.isPublicKey -> tr(R.string.public_key_for, trn(R.plurals.people, it.recipients))
                                    else -> it.kdf.substringBefore(",") + (" " + tr(R.string.format_v, it.formatVersion))
                                } + if (it.signed) (" " + tr(R.string.signed)) else ""
                            },
                            { size(d.size) },
                        ),
                        publicKey = info.getOrNull()?.isPublicKey == true,
                        readable = info.isSuccess,
                        message = info.exceptionOrNull()?.let { (it as? SfeException)?.message?.let(L10n::message) ?: tr(R.string.this_file_can_t_be_read) },
                        state = if (info.isSuccess) ItemState.READY else ItemState.FAILED,
                    )
                }
                withContext(Dispatchers.Main) {
                    val list = if (mode == Mode.ENCRYPT) encryptItems else decryptItems
                    if (list.none { it.uri == uri }) list += item
                    if (mode == Mode.ENCRYPT) encryptSummary = null else decryptSummary = null
                }
            }
        }
    }

    fun addFolder(tree: Uri) {
        if (busy) return
        val id = ids.incrementAndGet()
        viewModelScope.launch(Dispatchers.IO) {
            val name = runCatching { storage.treeName(tree) }.getOrDefault(tr(R.string.folder))
            withContext(Dispatchers.Main) {
                if (encryptItems.none { it.uri == tree }) {
                    encryptItems += Item(id, tree, name, true, null, details = tr(R.string.folder_counting_files))
                }
                encryptSummary = null
            }
            val listing = runCatching { storage.walk(tree) }
            withContext(Dispatchers.Main) {
                val i = encryptItems.indexOfFirst { it.id == id }
                if (i < 0) return@withContext
                listing.onSuccess { entries ->
                    val files = entries.count { !it.isDirectory }
                    val bytes = entries.filter { !it.isDirectory }.sumOf { it.size }
                    encryptItems[i] = encryptItems[i].copy(
                        files = files, size = bytes,
                        details = tr(R.string.folder_2, trn(R.plurals.files, files), size(bytes)),
                    )
                }.onFailure {
                    encryptItems[i] = encryptItems[i].copy(details = tr(R.string.folder), state = ItemState.FAILED, readable = false, message = tr(R.string.this_folder_can_t_be_read))
                }
            }
        }
    }

    /** Files shared to the app or opened with it: .sfep files go to Decrypt, the rest to Encrypt. */
    fun receive(uris: List<Uri>) {
        if (uris.isEmpty() || busy) return
        viewModelScope.launch(Dispatchers.IO) {
            val (enc, plain) = uris.partition { storage.readPrefix(it, 4).contentEquals(Format.MAGIC) }
            withContext(Dispatchers.Main) {
                if (plain.isNotEmpty()) addFiles(plain, Mode.ENCRYPT)
                if (enc.isNotEmpty()) addFiles(enc, Mode.DECRYPT)
                page = if (enc.isNotEmpty() && plain.isEmpty()) 1 else 0
            }
        }
    }

    fun remove(mode: Mode, id: Long) {
        if (busy) return
        val list = if (mode == Mode.ENCRYPT) encryptItems else decryptItems
        list.removeAll { it.id == id }
    }

    fun clear(mode: Mode) {
        if (busy) return
        if (mode == Mode.ENCRYPT) {
            encryptItems.clear()
            encryptSummary = null
        } else {
            decryptItems.clear()
            decryptSummary = null
        }
    }

    fun suggestPassword() {
        val pw = Passwords.generate()
        password = pw
        confirm = pw
        suggested = pw
    }

    fun cancel() = cancelFlag.set(true)

    // ------------------------------------------------------------------ running
    private fun record(encrypt: Boolean, name: String, size: Long, ok: Boolean, detail: String) {
        history.add(0, HistoryEntry(System.currentTimeMillis(), encrypt, name, size, ok, detail))
        while (history.size > Prefs.MAX_HISTORY) history.removeAt(history.size - 1)
        if (keepHistory) prefs.saveHistory(history)
    }

    private fun message(e: Throwable): String = when (e) {
        is SfeException -> e.message?.let(L10n::message) ?: tr(R.string.something_went_wrong)
        is OutOfMemoryError -> tr(R.string.the_phone_ran_out_of_memory)
        is SecurityException -> tr(R.string.the_app_lost_access_to_this)
        is IOException -> e.message?.takeIf { it.isNotBlank() }?.let { tr(R.string.could_not_read_or_write, L10n.message(it)) } ?: tr(R.string.could_not_read_or_write_the)
        else -> e.message?.let(L10n::message) ?: e.javaClass.simpleName
    }

    private suspend fun update(mode: Mode, id: Long, change: (Item) -> Item) = withContext(Dispatchers.Main) {
        val list = if (mode == Mode.ENCRYPT) encryptItems else decryptItems
        val i = list.indexOfFirst { it.id == id }
        if (i >= 0) list[i] = change(list[i])
    }

    /** Problems that stop encryption, in plain words. */
    fun encryptIssues(): List<String> =
        if (lockWithKey) {
            if (chosenRecipients().isEmpty()) listOf(tr(R.string.choose_at_least_one_person_to)) else emptyList()
        } else {
            Passwords.policyIssues(password, confirm).map(L10n::message)
        } + if (signer != null && signPassphrase.isEmpty()) listOf(tr(R.string.type_the_passphrase_of_the_key)) else emptyList()

    fun startEncrypt() {
        if (busy) return
        val tree = usableOutput() ?: return
        val todo = encryptItems.filter { it.readable && it.state != ItemState.DONE && !(it.isFolder && it.files == null) }
        if (todo.isEmpty() || encryptIssues().isNotEmpty()) return
        val recipients = if (lockWithKey) chosenRecipients() else emptyList()
        val pw = if (lockWithKey) null else password
        val hide = hideNames
        val packing = pack && todo.size >= 2
        val bundleName = Names.safeFilename(packName.trim(), tr(R.string.my_files))
        val params = level.params
        val replace = replaceExisting
        val signWith = signer
        val signPhrase = signPassphrase
        cancelFlag.set(false)
        encryptSummary = null
        _work.value = Work(Mode.ENCRYPT, 0f, if (signWith != null) tr(R.string.unlocking_the_key_you_sign_with) else tr(R.string.preparing))
        viewModelScope.launch(Dispatchers.IO) {
            // Unlock the signing key once for the whole run; a wrong passphrase stops before anything is written.
            val signing = signWith?.let { runCatching { it.unlock(signPhrase) } }
            val signKey = signing?.getOrElse { e ->
                todo.forEach { item -> update(Mode.ENCRYPT, item.id) { it.copy(state = ItemState.FAILED, message = message(e)) } }
                withContext(Dispatchers.Main) {
                    _work.value = null
                    encryptSummary = Summary(Mode.ENCRYPT, 0, todo.size, outputLabel ?: tr(R.string.the_save_folder))
                }
                return@launch
            }
            if (signKey != null) refreshKeys() // the full public key is remembered on first unlock
            val outDir = storage.rootDoc(tree)
            val total = todo.sumOf { (it.size ?: 0L) + 1024 }.coerceAtLeast(1)
            var doneBytes = 0L
            var ok = 0
            var failed = 0
            val jobs: List<Pair<List<Item>, String>> =
                if (packing) listOf(todo to bundleName) else todo.map { listOf(it) to it.name }
            for ((items, name) in jobs) {
                if (cancelFlag.get()) break
                val single = items.singleOrNull()
                items.forEach { update(Mode.ENCRYPT, it.id) { x -> x.copy(state = ItemState.WORKING, message = null) } }
                val base = doneBytes
                var created: Uri? = null
                val result = runCatching {
                    if (items.any { it.isFolder && storage.isInside(tree, it.uri) }) {
                        throw IOException(tr(R.string.choose_a_save_folder_outside_the))
                    }
                    _work.value = Work(Mode.ENCRYPT, base.toFloat() / total, if (pw == null) tr(R.string.encrypting, name) else tr(R.string.deriving_key_for, name))
                    val (uri, outName) = storage.newOutputFile(tree, outDir, Names.encryptedName(name, hide), replace, "application/octet-stream")
                    created = uri
                    val progress = { done: Long, _: Long ->
                        _work.value = Work(Mode.ENCRYPT, ((base + done).toFloat() / total).coerceIn(0f, 1f), tr(R.string.encrypting, name))
                    }
                    storage.write(uri).use { out ->
                        if (single != null && !single.isFolder) {
                            val d = storage.describe(single.uri)
                            val size = d.size ?: storage.sizeOf(single.uri)
                            storage.open(single.uri).use { input ->
                                Engine.encryptFile(
                                    input, size, single.name, d.mtimeMillis?.let { it / 1000.0 }, out, pw, params,
                                    progress = progress, cancel = cancelFlag::get, recipients = recipients, signer = signKey,
                                )
                            }
                        } else {
                            val entries = if (single != null) {
                                storage.walk(single.uri, cancelFlag::get)
                            } else {
                                bundle(items)
                            }
                            Engine.encryptFolder(
                                name, entries, out, pw, params,
                                progress = progress, cancel = cancelFlag::get, recipients = recipients, signer = signKey,
                            )
                        }
                    }
                    if (cancelFlag.get()) throw CancelledException()
                    uri to outName
                }
                doneBytes = base + items.sumOf { (it.size ?: 0L) + 1024 }
                result.onSuccess { (uri, outName) ->
                    ok += items.size
                    items.forEach { item ->
                        update(Mode.ENCRYPT, item.id) {
                            it.copy(state = ItemState.DONE, outputUri = uri, outputName = outName, message = if (packing) tr(R.string.packed_into, outName) else tr(R.string.saved_as, outName))
                        }
                    }
                    withContext(Dispatchers.Main) { record(true, name, items.sumOf { it.size ?: 0L }, true, tr(R.string.saved_as, outName)) }
                }.onFailure { e ->
                    created?.let { storage.delete(it) }
                    val cancelled = e is CancelledException
                    if (!cancelled) failed += items.size
                    items.forEach { item ->
                        update(Mode.ENCRYPT, item.id) { it.copy(state = if (cancelled) ItemState.READY else ItemState.FAILED, message = if (cancelled) null else message(e)) }
                    }
                    if (!cancelled) withContext(Dispatchers.Main) { record(true, name, items.sumOf { it.size ?: 0L }, false, message(e)) }
                }
            }
            signKey?.seed?.fill(0)
            withContext(Dispatchers.Main) {
                _work.value = null
                encryptSummary = Summary(Mode.ENCRYPT, ok, failed, outputLabel ?: tr(R.string.the_save_folder))
                if (failed == 0 && ok > 0) {
                    password = ""
                    confirm = ""
                    suggested = null
                    signPassphrase = ""
                }
                if (cancelFlag.get()) notice = tr(R.string.cancelled_nothing_was_left_half_written)
            }
        }
    }

    /** Several picked items packed as one folder: files at the top, folders with their contents. */
    private fun bundle(items: List<Item>): List<FolderItem> {
        val out = mutableListOf<FolderItem>()
        val taken = mutableSetOf<String>()
        for (item in items) {
            val top = Names.uniqueName(Names.safeFilename(item.name, "item")) { it in taken }.also { taken += it }
            if (item.isFolder) {
                out += FolderItem(top, true, mtimeSeconds = System.currentTimeMillis() / 1000)
                storage.walk(item.uri, cancelFlag::get).forEach { e ->
                    out += FolderItem("$top/${e.path}", e.isDirectory, e.size, e.mtimeSeconds, e.open)
                }
            } else {
                val d = storage.describe(item.uri)
                val size = d.size ?: storage.sizeOf(item.uri)
                out += FolderItem(top, false, size, (d.mtimeMillis ?: System.currentTimeMillis()) / 1000) { storage.open(item.uri) }
            }
        }
        return out
    }

    fun startDecrypt() {
        if (busy) return
        val tree = usableOutput() ?: return
        val todo = decryptItems.filter { it.readable && it.state != ItemState.DONE }
        if (todo.isEmpty() || decryptIssue(todo) != null) return
        val pw = decryptPassword.ifEmpty { null }
        val key = myKeys.firstOrNull { it.id == decryptKeyId }
        val phrase = keyPassphrase
        // Unlock the key once per run, and only if a file needs it. A fingerprint unlock already did.
        var unlocked: Result<PrivateKey>? = unlockedKey?.takeIf { key != null && unlockedKeyId == key.id }?.let { Result.success(it) }
        val identities: () -> List<PrivateKey> = {
            if (key == null) {
                emptyList()
            } else {
                val r = unlocked ?: runCatching { key.unlock(phrase) }.also { unlocked = it }
                listOf(r.getOrThrow())
            }
        }
        val replace = replaceExisting
        cancelFlag.set(false)
        decryptSummary = null
        _work.value = Work(Mode.DECRYPT, 0f, tr(R.string.preparing))
        viewModelScope.launch(Dispatchers.IO) {
            val outDir = storage.rootDoc(tree)
            val total = todo.sumOf { it.size ?: 0L }.coerceAtLeast(1)
            var doneBytes = 0L
            var ok = 0
            var failed = 0
            var wrongPassword = 0
            for (item in todo) {
                if (cancelFlag.get()) break
                update(Mode.DECRYPT, item.id) { it.copy(state = ItemState.WORKING, message = null) }
                val base = doneBytes
                val sink = SafSink(storage, tree, outDir, replace)
                _work.value = Work(
                    Mode.DECRYPT, base.toFloat() / total,
                    if (item.publicKey) tr(R.string.unlocking_your_key_for, item.name) else tr(R.string.checking_the_password_for, item.name),
                )
                val result = runCatching {
                    val size = item.size ?: storage.sizeOf(item.uri)
                    storage.open(item.uri).use { input ->
                        Engine.decrypt(input, size, item.name, pw, sink, { done, _ ->
                            _work.value = Work(Mode.DECRYPT, ((base + done).toFloat() / total).coerceIn(0f, 1f), tr(R.string.decrypting, item.name))
                        }, cancelFlag::get, identities)
                    }
                }
                doneBytes = base + (item.size ?: 0L)
                result.onSuccess { r ->
                    ok++
                    val outName = sink.createdName ?: r.name
                    val signedNote = r.signer?.let { signedBy(it) }
                    val unknownSigner = r.signer?.takeIf { s -> runCatching { keyRing.whoSigned(s) }.getOrNull() == null }
                    update(Mode.DECRYPT, item.id) {
                        it.copy(
                            state = ItemState.DONE, outputUri = sink.created, outputName = outName, outputIsFolder = sink.isFolder,
                            message = (if (sink.isFolder) tr(R.string.restored_the_folder, outName) else tr(R.string.restored_as, outName)) +
                                (signedNote?.let { s -> ". $s." } ?: ""),
                            signerKeyText = unknownSigner?.toText(),
                        )
                    }
                    withContext(Dispatchers.Main) { record(false, item.name, r.sizeBytes, true, tr(R.string.restored_as, outName)) }
                }.onFailure { e ->
                    sink.rollback()
                    val cancelled = e is CancelledException
                    if (e is WrongPasswordException) wrongPassword++
                    if (!cancelled) failed++
                    update(Mode.DECRYPT, item.id) { it.copy(state = if (cancelled) ItemState.READY else ItemState.FAILED, message = if (cancelled) null else message(e)) }
                    if (!cancelled) withContext(Dispatchers.Main) { record(false, item.name, item.size ?: 0, false, message(e)) }
                }
            }
            withContext(Dispatchers.Main) {
                _work.value = null
                decryptSummary = Summary(Mode.DECRYPT, ok, failed, outputLabel ?: tr(R.string.the_save_folder))
                if (failed == 0 && ok > 0) {
                    decryptPassword = ""
                    keyPassphrase = ""
                    forgetUnlockedKey()
                }
                if (todo.any { it.publicKey }) refreshKeys() // an unlocked key's full public key is now remembered
                if (cancelFlag.get()) notice = tr(R.string.cancelled_nothing_was_left_half_written)
            }
        }
    }

    /** What stops decrypting [todo], in plain words, or null. */
    fun decryptIssue(todo: List<Item> = decryptItems.filter { it.readable && it.state != ItemState.DONE }): String? = when {
        todo.isEmpty() -> tr(R.string.add_an_encrypted_file_first)
        todo.any { !it.publicKey } && decryptPassword.isEmpty() -> tr(R.string.type_the_password_used_to_encrypt)
        todo.any { it.publicKey } && myKeys.isEmpty() -> tr(R.string.add_your_key_on_the_keys)
        todo.any { it.publicKey } && keyPassphrase.isEmpty() && unlockedKeyId != decryptKeyId ->
            if (biometricOn.any { it == decryptKeyId }) tr(R.string.unlock_your_key_with_your_fingerprint) else tr(R.string.type_your_key_s_passphrase)
        else -> null
    }

    /** Files from the last run that can be shared (folders can't). */
    fun shareable(mode: Mode): List<Uri> =
        (if (mode == Mode.ENCRYPT) encryptItems else decryptItems)
            .filter { it.state == ItemState.DONE && !it.outputIsFolder }
            .mapNotNull { it.outputUri }
            .distinct()

    fun mimeFor(name: String) = storage.mimeFor(name)

    companion object {
        /** The Keys page, opened from Encrypt, Decrypt and Settings (it has no tab of its own). */
        const val KEYS_PAGE = 5
    }
}
