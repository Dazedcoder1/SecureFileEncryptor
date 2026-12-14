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
)

data class Work(val mode: Mode, val fraction: Float, val label: String)

data class Summary(val mode: Mode, val ok: Int, val failed: Int, val folder: String)

class MainViewModel(app: Application) : AndroidViewModel(app) {
    internal val storage = Storage(app)
    val prefs = Prefs(app)
    private val ids = AtomicLong()

    // Settings, mirrored as state.
    var theme by mutableStateOf(prefs.theme); private set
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
    var packName by mutableStateOf("My files")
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

    fun maxMemoryMiB(): Long = Runtime.getRuntime().maxMemory() / (1024 * 1024)

    // ------------------------------------------------------------------ settings
    fun setThemeChoice(v: String) { theme = v; prefs.theme = v }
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
        updateStatus = "Checking…"
        viewModelScope.launch(Dispatchers.IO) {
            val result = runCatching { UpdateCheck.fetch(BuildConfig.VERSION_NAME) }
            withContext(Dispatchers.Main) {
                updateRunning = false
                result.onSuccess { found ->
                    prefs.lastUpdateCheck = System.currentTimeMillis()
                    newRelease = found
                    updateStatus = if (found == null) "You have the newest version." else "Version ${found.version} is out."
                    if (found != null && !busy && encryptSummary == null && decryptSummary == null) {
                        notice = "Version ${found.version} is out. See Settings."
                    }
                }.onFailure {
                    updateStatus = "Couldn't reach GitHub. The app will try again tomorrow."
                    prefs.lastUpdateCheck = System.currentTimeMillis()
                }
            }
        }
    }

    /** Sending files to another device by room code. */
    val rooms = Rooms(this, viewModelScope)

    override fun onCleared() {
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
        outputLabel = runCatching { storage.treeLabel(tree) }.getOrDefault("Chosen folder")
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

    // ------------------------------------------------------------------ adding items
    private fun size(bytes: Long?): String =
        if (bytes == null) "Unknown size" else Formatter.formatShortFileSize(getApplication(), bytes)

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
                            { "${size(d.size)} · " + if (it.formatVersion == 1) "Older format (v1)" else it.kdf.substringBefore(",") + " · format v${it.formatVersion}" },
                            { size(d.size) },
                        ),
                        readable = info.isSuccess,
                        message = info.exceptionOrNull()?.let { (it as? SfeException)?.message ?: "This file can't be read." },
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
            val name = runCatching { storage.treeName(tree) }.getOrDefault("Folder")
            withContext(Dispatchers.Main) {
                if (encryptItems.none { it.uri == tree }) {
                    encryptItems += Item(id, tree, name, true, null, details = "Folder · counting files…")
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
                        details = "Folder · $files ${if (files == 1) "file" else "files"} · ${size(bytes)}",
                    )
                }.onFailure {
                    encryptItems[i] = encryptItems[i].copy(details = "Folder", state = ItemState.FAILED, readable = false, message = "This folder can't be read. Add it again.")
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
        is SfeException -> e.message ?: "Something went wrong."
        is OutOfMemoryError -> "The phone ran out of memory for this file."
        is SecurityException -> "The app lost access to this file or folder. Add it again."
        is IOException -> e.message?.takeIf { it.isNotBlank() }?.let { "Could not read or write: $it" } ?: "Could not read or write the file."
        else -> e.message ?: e.javaClass.simpleName
    }

    private suspend fun update(mode: Mode, id: Long, change: (Item) -> Item) = withContext(Dispatchers.Main) {
        val list = if (mode == Mode.ENCRYPT) encryptItems else decryptItems
        val i = list.indexOfFirst { it.id == id }
        if (i >= 0) list[i] = change(list[i])
    }

    /** Problems that stop encryption, in plain words. */
    fun encryptIssues(): List<String> = Passwords.policyIssues(password, confirm)

    fun startEncrypt() {
        if (busy) return
        val tree = usableOutput() ?: return
        val todo = encryptItems.filter { it.readable && it.state != ItemState.DONE && !(it.isFolder && it.files == null) }
        if (todo.isEmpty() || encryptIssues().isNotEmpty()) return
        val pw = password
        val hide = hideNames
        val packing = pack && todo.size >= 2
        val bundleName = Names.safeFilename(packName.trim(), "My files")
        val params = level.params
        val replace = replaceExisting
        cancelFlag.set(false)
        encryptSummary = null
        _work.value = Work(Mode.ENCRYPT, 0f, "Preparing…")
        viewModelScope.launch(Dispatchers.IO) {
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
                        throw IOException("Choose a save folder outside the folder being encrypted.")
                    }
                    _work.value = Work(Mode.ENCRYPT, base.toFloat() / total, "Deriving key for $name…")
                    val (uri, outName) = storage.newOutputFile(tree, outDir, Names.encryptedName(name, hide), replace, "application/octet-stream")
                    created = uri
                    val progress = { done: Long, _: Long ->
                        _work.value = Work(Mode.ENCRYPT, ((base + done).toFloat() / total).coerceIn(0f, 1f), "Encrypting $name")
                    }
                    storage.write(uri).use { out ->
                        if (single != null && !single.isFolder) {
                            val d = storage.describe(single.uri)
                            val size = d.size ?: storage.sizeOf(single.uri)
                            storage.open(single.uri).use { input ->
                                Engine.encryptFile(input, size, single.name, d.mtimeMillis?.let { it / 1000.0 }, out, pw, params, progress = progress, cancel = cancelFlag::get)
                            }
                        } else {
                            val entries = if (single != null) {
                                storage.walk(single.uri, cancelFlag::get)
                            } else {
                                bundle(items)
                            }
                            Engine.encryptFolder(name, entries, out, pw, params, progress = progress, cancel = cancelFlag::get)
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
                            it.copy(state = ItemState.DONE, outputUri = uri, outputName = outName, message = if (packing) "Packed into $outName" else "Saved as $outName")
                        }
                    }
                    withContext(Dispatchers.Main) { record(true, name, items.sumOf { it.size ?: 0L }, true, "Saved as $outName") }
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
            withContext(Dispatchers.Main) {
                _work.value = null
                encryptSummary = Summary(Mode.ENCRYPT, ok, failed, outputLabel ?: "the save folder")
                if (failed == 0 && ok > 0) {
                    password = ""
                    confirm = ""
                    suggested = null
                }
                if (cancelFlag.get()) notice = "Cancelled. Nothing was left half-written."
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
        if (todo.isEmpty() || decryptPassword.isEmpty()) return
        val pw = decryptPassword
        val replace = replaceExisting
        cancelFlag.set(false)
        decryptSummary = null
        _work.value = Work(Mode.DECRYPT, 0f, "Preparing…")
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
                _work.value = Work(Mode.DECRYPT, base.toFloat() / total, "Checking the password for ${item.name}…")
                val result = runCatching {
                    val size = item.size ?: storage.sizeOf(item.uri)
                    storage.open(item.uri).use { input ->
                        Engine.decrypt(input, size, item.name, pw, sink, { done, _ ->
                            _work.value = Work(Mode.DECRYPT, ((base + done).toFloat() / total).coerceIn(0f, 1f), "Decrypting ${item.name}")
                        }, cancelFlag::get)
                    }
                }
                doneBytes = base + (item.size ?: 0L)
                result.onSuccess { r ->
                    ok++
                    val outName = sink.createdName ?: r.name
                    update(Mode.DECRYPT, item.id) {
                        it.copy(
                            state = ItemState.DONE, outputUri = sink.created, outputName = outName, outputIsFolder = sink.isFolder,
                            message = if (sink.isFolder) "Restored the folder $outName" else "Restored as $outName",
                        )
                    }
                    withContext(Dispatchers.Main) { record(false, item.name, r.sizeBytes, true, "Restored as $outName") }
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
                decryptSummary = Summary(Mode.DECRYPT, ok, failed, outputLabel ?: "the save folder")
                if (failed == 0 && ok > 0) decryptPassword = ""
                if (cancelFlag.get()) notice = "Cancelled. Nothing was left half-written."
            }
        }
    }

    /** Files from the last run that can be shared (folders can't). */
    fun shareable(mode: Mode): List<Uri> =
        (if (mode == Mode.ENCRYPT) encryptItems else decryptItems)
            .filter { it.state == ItemState.DONE && !it.outputIsFolder }
            .mapNotNull { it.outputUri }
            .distinct()

    fun mimeFor(name: String) = storage.mimeFor(name)
}
