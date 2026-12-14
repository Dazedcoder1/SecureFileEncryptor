package io.github.dazedcoder1.sfe

import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import io.github.dazedcoder1.sfe.core.rooms.RelayConnector
import io.github.dazedcoder1.sfe.core.rooms.RelayEvents
import io.github.dazedcoder1.sfe.core.rooms.RelaySocket
import io.github.dazedcoder1.sfe.core.rooms.RoomCode
import io.github.dazedcoder1.sfe.core.rooms.RoomSaver
import io.github.dazedcoder1.sfe.core.rooms.RoomSession
import io.github.dazedcoder1.sfe.core.rooms.Unfinished
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Relay connections over OkHttp. IPv4 addresses are tried first: this OkHttp
 * tries one address at a time, so a network with broken IPv6 would otherwise
 * spend the whole wait on addresses that can't answer.
 */
class OkHttpConnector : RelayConnector {
    private val client = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.SECONDS)
        .dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> =
                Dns.SYSTEM.lookup(hostname).sortedBy { if (it is Inet4Address) 0 else 1 }
        })
        .build()

    override fun open(url: String, events: RelayEvents): RelaySocket {
        val closed = AtomicBoolean(false)
        fun closedOnce() {
            if (closed.compareAndSet(false, true)) events.onClosed()
        }
        val ws = client.newWebSocket(Request.Builder().url(url).build(), object : WebSocketListener() {
            override fun onMessage(webSocket: WebSocket, text: String) = events.onText(text)
            override fun onMessage(webSocket: WebSocket, bytes: ByteString) = events.onBinary(bytes.toByteArray())
            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                webSocket.close(1000, null)
                closedOnce()
            }
            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) = closedOnce()
            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) = closedOnce()
        })
        return object : RelaySocket {
            override fun send(bytes: ByteArray) = ws.send(bytes.toByteString())
            override fun sendText(text: String) = ws.send(text)
            override fun queued() = ws.queueSize()
            override fun close() {
                ws.close(1000, "bye")
            }
            // Not a 'bye': the relay keeps the room open for this device to come back.
            override fun drop() {
                ws.cancel()
                closedOnce()
            }
        }
    }
}

/** One line in the list of transfers on the Rooms screen. */
data class Transfer(
    val id: Long,
    val incoming: Boolean,
    val label: String,
    val done: Long,
    val total: Long,
    val status: String,
    val active: Boolean,
    val failed: Boolean = false,
)

data class ReceivedItem(val uri: Uri, val name: String, val size: Long)

/** Something picked to send: one file, or a folder and every file in it. */
data class Queued(val uri: Uri, val name: String, val size: Long, val folder: Boolean, val files: List<RoomSession.Outgoing>)

private fun shortList(names: List<String>): String {
    val shown = names.take(3).joinToString(", ")
    return if (names.size > 3) tr(R.string.names_and_more, shown, names.size - 3) else shown
}

/**
 * The Rooms screen's state: one room at a time, files go straight into the
 * save folder. All state changes happen on the main thread.
 */
class Rooms(private val vm: MainViewModel, private val scope: CoroutineScope) {
    private val storage get() = vm.storage

    var state by mutableStateOf(RoomSession.State.IDLE); private set
    var code by mutableStateOf<String?>(null); private set
    var message by mutableStateOf<String?>(null); private set
    var offer by mutableStateOf<RoomSession.Offer?>(null); private set
    var sending by mutableStateOf<Long?>(null); private set
    var peerApp by mutableStateOf<String?>(null); private set
    /** A dropped connection the room is waiting for: this device's or the other one's. */
    var away by mutableStateOf<RoomSession.Away?>(null); private set
    var joinText by mutableStateOf("")
    var joinProblem by mutableStateOf<String?>(null)
    val queue = mutableStateListOf<Queued>()
    /** Parts of files kept from a transfer that stopped part way, in the save folder. */
    var unfinished by mutableStateOf<Unfinished?>(null); private set
    /** Files that will go when Send is pressed. */
    val queuedFiles: Int get() = queue.sumOf { it.files.size }
    val transfers = mutableStateListOf<Transfer>()
    val received = mutableStateListOf<ReceivedItem>()

    private var session: RoomSession? = null

    /** The room server: the one set in Settings, or the one this build came with. */
    val relayUrl: String?
        get() = vm.roomServer.trim().ifEmpty { BuildConfig.SFE_RELAY_URL }.trim().ifEmpty { null }

    val active: Boolean get() = state != RoomSession.State.IDLE && state != RoomSession.State.CLOSED
    val busy: Boolean get() = sending != null || transfers.any { it.active }

    private fun main(block: () -> Unit) {
        scope.launch(Dispatchers.Main) { block() }
    }

    private fun newSession(): RoomSession? {
        val url = relayUrl ?: return null
        offer = null
        message = null
        peerApp = null
        away = null
        transfers.clear()
        var me: RoomSession? = null
        // A room that was left can still report late; only the current one updates the screen.
        fun mine(block: () -> Unit) = main { if (me != null && session === me) block() }
        val listener = object : RoomSession.Listener {
            override fun onState(state: RoomSession.State, error: String?, message: String?) = mine {
                this@Rooms.state = state
                if (state == RoomSession.State.CONNECTED) peerApp = session?.peerApp
                if (state == RoomSession.State.CLOSED) {
                    away = null
                    // A transfer to this phone that stopped part way can continue in a new room (protocol 2).
                    val kept = session?.protocol == 2 && transfers.any { it.active && it.incoming }
                    this@Rooms.message = listOfNotNull(
                        message?.let(L10n::message),
                        tr(R.string.what_arrived_is_kept_send_the).takeIf { kept },
                    ).joinToString(" ").ifEmpty { null }
                    offer = null
                    sending = null
                    for (i in transfers.indices) {
                        if (transfers[i].active) transfers[i] = transfers[i].copy(active = false, status = tr(R.string.stopped))
                    }
                    refreshUnfinished()
                }
            }
            override fun onCode(code: String) = mine { this@Rooms.code = code }
            override fun onAway(away: RoomSession.Away?) = mine { this@Rooms.away = away }
            override fun onOffer(offer: RoomSession.Offer) = mine { this@Rooms.offer = offer }
            override fun onProgress(progress: RoomSession.Progress) = mine { progress(progress) }
            override fun onReceived(id: Long) = mine { finish(id, true, tr(R.string.received), full = true) }
            override fun onSaveFailed(id: Long, message: String) = mine {
                finish(id, true, tr(R.string.could_not_save, L10n.message(message)), failed = true)
            }
            override fun onCancelled(incoming: Boolean, id: Long) = mine {
                finish(id, incoming, if (incoming) tr(R.string.the_sender_stopped) else tr(R.string.they_stopped_it))
            }
            override fun onChanged(incoming: Boolean, id: Long, names: List<String>) = mine {
                message = if (names.size == 1) {
                    tr(R.string.changed_since_last_time_send_it, shortList(names))
                } else {
                    tr(R.string.changed_since_last_time_send_them, shortList(names))
                }
            }
            override fun onFile(file: RoomSession.ReceivedFile) {
                val uri = file.result as? Uri ?: return
                // Shown with its folders; the name may have gained " (1)" if it was taken.
                val name = (file.file.folders + (runCatching { storage.describe(uri).name }.getOrNull() ?: file.file.name)).joinToString("/")
                mine { received.add(0, ReceivedItem(uri, name, file.file.size)) }
            }
        }
        val s = RoomSession(url, OkHttpConnector(), listener, app = "android", saver = saver)
        session = s
        me = s
        return s
    }

    fun start() {
        val s = newSession() ?: return
        code = null
        state = RoomSession.State.CONNECTING
        scope.launch(Dispatchers.IO) { s.host() }
    }

    fun join() {
        when (val p = RoomCode.parse(joinText)) {
            is RoomCode.Parsed.Problem -> joinProblem = L10n.message(p.message)
            is RoomCode.Parsed.Ok -> {
                joinProblem = null
                val s = newSession() ?: return
                code = p.code
                state = RoomSession.State.CONNECTING
                scope.launch(Dispatchers.IO) { s.join(p.code) }
            }
        }
    }

    fun leave() {
        session?.close()
        session = null
        state = RoomSession.State.IDLE
        code = null
        offer = null
        sending = null
        message = null
    }

    /** Back to the start screen after the room closed, keeping the received list. */
    fun reset() {
        if (state == RoomSession.State.CLOSED) {
            state = RoomSession.State.IDLE
            message = null
        }
    }

    fun completions(): List<String> {
        val last = joinText.trim().substringAfterLast('-').substringAfterLast(' ')
        if (last.isEmpty() || last.all { it.isDigit() }) return emptyList()
        return RoomCode.completions(last).filter { it != last.lowercase() }
    }

    fun complete(word: String) {
        val t = joinText.trim()
        val cut = maxOf(t.lastIndexOf('-'), t.lastIndexOf(' '))
        joinText = (if (cut >= 0) t.substring(0, cut + 1) else "") + word + if (t.count { it == '-' || it == ' ' } < 2) "-" else ""
    }

    // ------------------------------------------------------------ sending

    fun add(uris: List<Uri>) {
        scope.launch(Dispatchers.IO) {
            val picked = uris.map { uri ->
                val p = storage.describe(uri).let { p -> if (p.size == null) p.copy(size = storage.sizeOf(uri)) else p }
                val file = RoomSession.Outgoing(p.name, p.size ?: 0, storage.mimeFor(p.name), mtime = p.mtimeMillis?.let { it / 1000 }) { storage.open(uri) }
                Queued(uri, p.name, p.size ?: 0, false, listOf(file))
            }
            withContext(Dispatchers.Main) {
                picked.forEach { p -> if (queue.none { it.uri == p.uri }) queue += p }
            }
        }
    }

    /** A folder picked with the system folder picker: every file in it, keeping its folders. */
    fun addFolder(tree: Uri) {
        scope.launch(Dispatchers.IO) {
            val q = try {
                val top = storage.treeName(tree)
                val files = storage.walk(tree).filter { !it.isDirectory }.map { item ->
                    val parts = item.path.split('/')
                    RoomSession.Outgoing(parts.last(), item.size, storage.mimeFor(parts.last()), listOf(top) + parts.dropLast(1), item.mtimeSeconds.takeIf { it > 0 }, item.open)
                }
                Queued(tree, top, files.sumOf { it.size }, true, files)
            } catch (e: Exception) {
                withContext(Dispatchers.Main) { message = tr(R.string.could_not_read_that_folder) }
                return@launch
            }
            withContext(Dispatchers.Main) {
                when {
                    q.files.isEmpty() -> message = tr(R.string.has_no_files_to_send, q.name)
                    queue.none { it.uri == q.uri } -> queue += q
                }
            }
        }
    }

    fun remove(uri: Uri) = queue.removeAll { it.uri == uri }

    fun send() {
        val s = session ?: return
        val picked = queue.toList()
        val files = picked.flatMap { it.files }
        if (files.isEmpty() || sending != null) return
        queue.clear()
        val total = files.sumOf { it.size }
        val label = if (picked.size == 1) picked[0].name else trn(R.plurals.files, files.size)
        sending = -1
        scope.launch(Dispatchers.IO) {
            val result = try {
                s.send(files)
            } catch (e: IOException) {
                withContext(Dispatchers.Main) { message = e.message?.let(L10n::message) ?: tr(R.string.a_file_could_not_be_read) }
                RoomSession.SendResult.CANCELLED
            } catch (e: IllegalArgumentException) {
                // Nothing went (too many files, or folders to an older app): put them back to change.
                withContext(Dispatchers.Main) {
                    message = e.message?.let(L10n::message)
                    transfers.removeAll { !it.incoming && it.id == -1L }
                    queue.addAll(0, picked)
                    sending = null
                }
                return@launch
            } catch (e: IllegalStateException) {
                RoomSession.SendResult.CANCELLED
            }
            withContext(Dispatchers.Main) {
                val id = sending
                sending = null
                val status = when (result) {
                    RoomSession.SendResult.SENT -> tr(R.string.sent)
                    RoomSession.SendResult.DECLINED -> tr(R.string.they_declined)
                    RoomSession.SendResult.CANCELLED -> tr(R.string.stopped)
                }
                val i = transfers.indexOfFirst { !it.incoming && it.id == id }
                if (i >= 0) {
                    if (transfers[i].active) transfers[i] = transfers[i].copy(status = status, active = false)
                } else transfers.add(0, Transfer(0, false, label, 0, total, status, false))
            }
        }
        transfers.add(0, Transfer(-1, false, label, 0, total, tr(R.string.waiting_for_them_to_accept), true))
    }

    fun stop(t: Transfer) {
        session?.cancel(t.id)
    }

    // ------------------------------------------------------------ receiving

    /** Accept the offer. The caller makes sure there is a save folder first. */
    fun accept() {
        val o = offer ?: return
        offer = null
        val label = if (o.files.size == 1) o.files[0].name else trn(R.plurals.files, o.files.size)
        transfers.add(0, Transfer(o.id, true, label, 0, o.total, tr(R.string.receiving), true))
        session?.accept(o.id)
    }

    fun decline() {
        val o = offer ?: return
        offer = null
        session?.decline(o.id)
    }

    private fun progress(p: RoomSession.Progress) {
        if (!p.incoming && sending == -1L) {
            // The first progress of a send tells us its id.
            sending = p.id
            val i = transfers.indexOfFirst { !it.incoming && it.id == -1L }
            if (i >= 0) transfers[i] = transfers[i].copy(id = p.id)
        }
        val i = transfers.indexOfFirst { it.incoming == p.incoming && it.id == p.id }
        if (i < 0) return
        val t = transfers[i]
        if (!t.active) return
        transfers[i] = t.copy(done = p.done, status = if (p.incoming) tr(R.string.receiving) else tr(R.string.sending))
    }

    private fun finish(id: Long, incoming: Boolean, status: String, full: Boolean = false, failed: Boolean = false) {
        val i = transfers.indexOfFirst { it.incoming == incoming && it.id == id }
        if (i >= 0) {
            val t = transfers[i]
            transfers[i] = t.copy(status = status, active = false, failed = failed, done = if (full) t.total else t.done)
        }
    }

    /** Received files go into the save folder as it is when each transfer is accepted. Runs on the session's thread. */
    private val saver = object : RoomSession.Saver {
        private var current: RoomSaver? = null

        override fun plan(offer: RoomSession.Offer): Map<Int, Long> {
            val tree = vm.usableOutput() ?: throw IOException(tr(R.string.no_save_folder))
            return RoomSaver(SafFolder(storage, tree)).also { current = it }.plan(offer)
        }

        override fun open(offerId: Long, index: Int, file: RoomSession.IncomingFile, at: Long) =
            (current ?: throw IOException(tr(R.string.no_save_folder))).open(offerId, index, file, at)

        override fun done(offerId: Long) {
            current?.done(offerId)
            current = null
            refreshUnfinished()
        }

        override fun stop(offerId: Long, keep: Boolean) {
            current?.stop(offerId, keep)
            current = null
            refreshUnfinished()
        }
    }

    /** Look again for parts of files kept in the save folder (old ones are deleted). */
    fun refreshUnfinished() {
        scope.launch(Dispatchers.IO) {
            val left = runCatching { vm.usableOutput()?.let { RoomSaver(SafFolder(storage, it)).unfinished() } }.getOrNull()
            withContext(Dispatchers.Main) { unfinished = left?.takeIf { it.any } }
        }
    }

    /** Delete the kept parts. Files that arrived in full stay. */
    fun discardUnfinished() {
        scope.launch(Dispatchers.IO) {
            runCatching { vm.usableOutput()?.let { RoomSaver(SafFolder(storage, it)).discard() } }
            withContext(Dispatchers.Main) { unfinished = null }
        }
    }
}
