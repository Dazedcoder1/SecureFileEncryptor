package io.github.dazedcoder1.sfe.core.rooms

import io.github.dazedcoder1.sfe.core.Json
import io.github.dazedcoder1.sfe.core.Names
import java.io.IOException
import java.io.InputStream
import java.math.BigInteger
import java.security.MessageDigest
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** A WebSocket to the relay. send() must not block for long; it may queue. */
interface RelaySocket {
    fun send(bytes: ByteArray): Boolean
    fun sendText(text: String): Boolean
    /** Bytes queued but not yet written to the network. */
    fun queued(): Long
    /** Leave on purpose: the relay ends the room. */
    fun close()
    /** Let go of a connection that has stopped working, without leaving the room. */
    fun drop() = close()
}

/** Called from network threads. */
interface RelayEvents {
    fun onText(text: String)
    fun onBinary(bytes: ByteArray)
    fun onClosed()
}

fun interface RelayConnector {
    fun open(url: String, events: RelayEvents): RelaySocket
}

/**
 * A room session: two devices joined by a room code, sending files to each
 * other end-to-end encrypted. The protocol is in docs/ROOMS.md and matches
 * web/src/rooms/session.js. This side always uses the relay (no direct link).
 *
 * host() and join() block until the room is open, and send() blocks until the
 * transfer ends, so call them off the main thread. Listener methods run on the
 * session's own thread, one at a time.
 */
class RoomSession(
    relayUrl: String,
    private val connector: RelayConnector,
    private val listener: Listener,
    private val app: String = "android",
    /** How long one try at reaching the relay may take. */
    private val connectTimeoutMs: Long = CONNECT_TIMEOUT_MS,
    /** Highest protocol to speak; tests use 1 to act like an older app. */
    private val maxProtocol: Int = PROTOCOL_MAX,
    private val saver: Saver,
) {
    /** Received files go wherever [sinks] says; nothing is kept when a room closes part way. */
    constructor(
        relayUrl: String,
        connector: RelayConnector,
        listener: Listener,
        app: String = "android",
        connectTimeoutMs: Long = CONNECT_TIMEOUT_MS,
        maxProtocol: Int = PROTOCOL_MAX,
        sinks: (IncomingFile) -> Sink,
    ) : this(relayUrl, connector, listener, app, connectTimeoutMs, maxProtocol, object : Saver {
        override fun open(offerId: Long, index: Int, file: IncomingFile, at: Long): Sink = sinks(file)
    })

    enum class State { IDLE, WAITING, CONNECTING, VERIFYING, CONNECTED, CLOSED }
    /** While connected: this device is getting back into the room, or the other device stepped away. */
    enum class Away { SELF, PEER }
    enum class SendResult { SENT, DECLINED, CANCELLED }

    interface Listener {
        fun onState(state: State, error: String?, message: String?) {}
        fun onCode(code: String) {}
        fun onOffer(offer: Offer) {}
        fun onProgress(progress: Progress) {}
        fun onFile(file: ReceivedFile) {}
        fun onReceived(id: Long) {}
        fun onCancelled(incoming: Boolean, id: Long) {}
        /** A received file could not be saved; the transfer was stopped. */
        fun onSaveFailed(id: Long, message: String) {}
        /** A connection dropped and the room is waiting for it (null: both devices are back). */
        fun onAway(away: Away?) {}
        /**
         * Files that did not match their SHA-256 at the end (protocol 2), usually
         * because they changed since part of them was sent in an earlier room.
         * They were not kept; the rest of the transfer went on.
         */
        fun onChanged(incoming: Boolean, id: Long, names: List<String>) {}
    }

    /** Where a received file goes. Called on the session thread. */
    interface Sink {
        fun write(bytes: ByteArray, off: Int, len: Int)
        fun close(): Any?
        fun abort()
        /** The room closed part way: leave what arrived for a later room (protocol 2). */
        fun keep() = abort()
        /** Continuing a file: add the bytes already here to [digest], before any new ones. */
        fun hashKept(digest: MessageDigest) {}
    }

    /**
     * Where received files go, transfer by transfer. Called on the session thread:
     * [plan] when an offer is accepted, [open] for each file, then [done] or [stop].
     */
    interface Saver {
        /** Bytes of each offered file already here from an earlier room, to continue from (protocol 2). */
        fun plan(offer: Offer): Map<Int, Long> = emptyMap()
        fun open(offerId: Long, index: Int, file: IncomingFile, at: Long): Sink
        /** Everything arrived. */
        fun done(offerId: Long) {}
        /** The transfer stopped part way. [keep]: the room closed, so keep what arrived. */
        fun stop(offerId: Long, keep: Boolean) {}
    }

    /** A file to offer. [folders] (from the top folder down) and [mtime] (seconds) go in protocol 2 only. */
    class Outgoing(
        val name: String,
        val size: Long,
        val type: String = "",
        val folders: List<String> = emptyList(),
        val mtime: Long? = null,
        val open: () -> InputStream,
    )
    data class IncomingFile(
        val name: String,
        val size: Long,
        val type: String,
        /** Folders it goes into, cleaned, from the top folder down (protocol 2). */
        val folders: List<String> = emptyList(),
        /** When the sender's copy last changed, in seconds (protocol 2). */
        val mtime: Long? = null,
    )
    data class Offer(val id: Long, val files: List<IncomingFile>, val total: Long)
    data class Progress(val incoming: Boolean, val id: Long, val done: Long, val total: Long, val finished: Boolean = false)
    data class ReceivedFile(val id: Long, val index: Int, val file: IncomingFile, val result: Any?)

    private val base = relayUrl.trimEnd('/').replaceFirst(Regex("^http"), "ws")
    private val thread: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "sfe-room").apply { isDaemon = true }
    }

    @Volatile var state = State.IDLE
        private set
    @Volatile var code: String? = null
        private set
    @Volatile var role: String? = null
        private set
    /** The other device's hello message, once connected. */
    @Volatile var peerApp: String? = null
        private set
    /** 2 when both devices can send folders and continue a transfer (docs/ROOMS.md, "Protocol 2"). */
    @Volatile var protocol = 1
        private set

    @Volatile private var socket: RelaySocket? = null
    /** The relay connection in use; frames from older ones are ignored. */
    @Volatile private var conn: Conn? = null
    private class Conn {
        @Volatile var stale = false
        @Volatile var socket: RelaySocket? = null
        @Volatile var lastPing = 0L
        @Volatile var lastPong = 0L
    }
    // Coming back after a dropped connection (docs/ROOMS.md, "Resuming").
    private var nameplate: String? = null
    @Volatile private var token: String? = null
    @Volatile private var peerResume = false
    @Volatile var away: Away? = null
        private set
    /** Sealed frames are kept, not sent, until the other side says what reached it. Guarded by sendLock. */
    private var held = false
    private val ring = ArrayDeque<Pair<Long, ByteArray>>()
    private var ringBytes = 0L
    @Volatile private var reconnecting = false
    /** After asking to resume: sealed frames sent before the other side heard us are dropped; they come again. */
    private var awaitingResume = false
    private var keepAlive: ScheduledFuture<*>? = null
    private var exchangeTimer: ScheduledFuture<*>? = null
    private var w: BigInteger = BigInteger.ONE
    private var pake: Spake2.State? = null
    private var earlyPake: ByteArray? = null
    private var keys: Spake2.Result? = null
    private var confirmed = false
    private val sendLock = Any()
    private var sendKey: SecretKeySpec? = null
    private var recvKey: SecretKeySpec? = null
    private var sendCount = 0L
    private var recvCount = 0L
    private var gotHello = false
    @Volatile private var closing = false

    private class OutJob(val id: Long, val total: Long) {
        val reply = CompletableFuture<String>()
        val received = CompletableFuture<Boolean>()
        @Volatile var from: Any? = null
        @Volatile var changed: List<Int> = emptyList()
        @Volatile var sent = 0L
        @Volatile var acked = 0L
        @Volatile var cancelled = false
    }

    private class InJob(val id: Long, val files: List<IncomingFile>, val total: Long) {
        var accepted = false
        var planned = false
        var starts: Map<Int, Long> = emptyMap()
        var index = -1
        var sink: Sink? = null
        var digest: MessageDigest? = null
        val changed = mutableListOf<Int>()
        var fileBytes = 0L
        var received = 0L
        var lastAck = 0L
    }

    @Volatile private var outgoing: OutJob? = null
    private var incoming: InJob? = null
    private var discarding: Long? = null
    private var offerSeq = 0L

    private fun post(block: () -> Unit) {
        if (thread.isShutdown) return
        try {
            thread.execute {
                try {
                    block()
                } catch (e: SaveFailed) {
                    saveFailed(e)
                } catch (e: Exception) {
                    fail("protocol")
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
        }
    }

    private fun setState(s: State, error: String? = null) {
        state = s
        listener.onState(s, error, error?.let { MESSAGES[it] ?: MESSAGES["protocol"] })
    }

    // ------------------------------------------------------------ opening

    /** Open a new room. Returns the code to give the other person, or null if it failed (see onState). */
    fun host(): String? {
        role = "host"
        var networkTries = 0
        for (attempt in 0 until 12) {
            val nameplate = RoomCode.nameplateFor(attempt)
            val result = connect(nameplate, "host")
            if (closing) return null
            if (result == "taken") continue
            // A slow or dropped first connection is common on phones: try again.
            if (result == "network" && ++networkTries < CONNECT_TRIES) continue
            if (result != "ready") {
                post { fail(result) }
                return null
            }
            this.nameplate = nameplate
            val c = RoomCode.make(nameplate)
            w = Spake2.passwordScalar(c)
            code = c
            post {
                setState(State.WAITING)
                listener.onCode(c)
            }
            return c
        }
        post { fail("taken") }
        return null
    }

    /** Join the room for a code. Throws IllegalArgumentException with a message to show if the code is malformed. */
    fun join(text: String) {
        val parsed = RoomCode.parse(text)
        if (parsed is RoomCode.Parsed.Problem) throw IllegalArgumentException(parsed.message)
        parsed as RoomCode.Parsed.Ok
        role = "guest"
        code = parsed.code
        w = Spake2.passwordScalar(parsed.code)
        post { setState(State.CONNECTING) }
        var result = "network"
        for (tries in 0 until CONNECT_TRIES) {
            result = connect(parsed.nameplate, "guest")
            if (closing) return
            if (result != "network") break
        }
        if (result != "ready") {
            post { fail(result) }
            return
        }
        nameplate = parsed.nameplate
        post { beginExchange() }
    }

    private fun connect(nameplate: String, role: String, resume: String? = null): String {
        val result = CompletableFuture<String>()
        val mine = Conn()
        val sock = try {
            val back = if (resume != null) "&resume=$resume" else ""
            connector.open("$base/v1/rooms/$nameplate?role=$role$back", object : RelayEvents {
                override fun onText(text: String) {
                    if (text == "pong") {
                        mine.lastPong = System.currentTimeMillis()
                        return
                    }
                    val m = runCatching { Json.parse(text) as? Map<*, *> }.getOrNull() ?: return
                    if (!result.isDone) {
                        if (m["t"] == "ready") (m["resume"] as? String)?.let { token = it }
                        result.complete(if (m["t"] == "ready") "ready" else (reasonFor(m) ?: "bad-request"))
                        return
                    }
                    if (!mine.stale) post { if (!mine.stale) onRelayNotice(m) }
                }

                // Frames still arriving on a connection we gave up on are not counted.
                override fun onBinary(bytes: ByteArray) {
                    if (!mine.stale) post { if (!mine.stale) handleFrame(bytes) }
                }

                override fun onClosed() {
                    if (!result.isDone) result.complete("network")
                    else post { if (conn === mine) onRelayClosed() }
                }
            })
        } catch (e: Exception) {
            return "network"
        }
        mine.socket = sock
        val r = try {
            result.get(connectTimeoutMs, TimeUnit.MILLISECONDS)
        } catch (e: TimeoutException) {
            "network"
        } catch (e: Exception) {
            "network"
        }
        if (r == "ready" && closing) {
            runCatching { sock.close() }
            return "closed"
        }
        if (r == "ready") {
            mine.lastPong = System.currentTimeMillis()
            conn = mine
            socket = sock
            keepAlive?.cancel(false)
            keepAlive = thread.scheduleAtFixedRate({ ping(mine) }, 25, 25, TimeUnit.SECONDS)
        } else {
            mine.stale = true
            runCatching { sock.close() }
        }
        return r
    }

    private fun ping(c: Conn) {
        if (conn !== c) return
        val now = System.currentTimeMillis()
        // A phone that slept can keep a connection that looks open but is gone.
        if (c.lastPing > c.lastPong && now - c.lastPing > PONG_LATE_MS) return dropRelay(c)
        if (c.lastPong >= c.lastPing) c.lastPing = now
        if (c.socket?.sendText("ping") != true) dropRelay(c)
    }

    /** Both devices and the relay can pick up a dropped connection. */
    private fun resumable() = token != null && peerResume && state == State.CONNECTED

    /** Stop using a relay connection, as if it had closed. Runs on the session thread. */
    private fun dropRelay(c: Conn) {
        if (conn !== c) return
        runCatching { c.socket?.drop() }
        onRelayClosed()
    }

    private fun setAway(a: Away?) {
        if (away == a) return
        away = a
        if (state != State.CLOSED) listener.onAway(a)
    }

    private fun onRelayNotice(m: Map<*, *>) {
        when (m["t"]) {
            "peer" -> if (role == "host" && state == State.WAITING) beginExchange()
            // The other device dropped out, most likely to pick a file. Keep what
            // we send until it is back and says what it has.
            "away" -> if (resumable()) {
                synchronized(sendLock) { held = true }
                setAway(Away.PEER)
            }
            "back" -> if (away == Away.PEER) setAway(null)
            "closed", "error" -> fail(reasonFor(m) ?: "peer-left")
        }
    }

    private fun onRelayClosed() {
        if (state == State.CLOSED) return
        conn?.stale = true
        conn = null
        socket = null
        keepAlive?.cancel(false)
        if (resumable()) return reconnect()
        fail(if (state == State.CONNECTED) "peer-left" else "network")
    }

    /** Our connection to the relay dropped: get back into the room and carry on. */
    private fun reconnect() {
        if (reconnecting) return
        reconnecting = true
        synchronized(sendLock) { held = true }
        awaitingResume = true
        setAway(Away.SELF)
        val n = nameplate ?: return fail("lost-connection")
        val r = role ?: return fail("lost-connection")
        val t = token ?: return fail("lost-connection")
        Thread({
            val until = System.currentTimeMillis() + RESUME_MS
            try {
                while (state != State.CLOSED && !closing) {
                    val result = connect(n, r, t)
                    if (state == State.CLOSED || closing) {
                        conn?.socket?.close()
                        return@Thread
                    }
                    if (result == "ready") {
                        post {
                            setAway(null)
                            askResume()
                        }
                        return@Thread
                    }
                    // The room is gone: the other device left, or this one was away too long.
                    if (result != "network" || System.currentTimeMillis() >= until) {
                        post { fail("lost-connection") }
                        return@Thread
                    }
                    Thread.sleep(RESUME_RETRY_MS)
                }
            } catch (_: InterruptedException) {
            } finally {
                reconnecting = false
            }
        }, "sfe-room-reconnect").apply { isDaemon = true }.start()
    }

    /** Tell the other device how much reached us; it answers the same and sends what we missed. */
    private fun askResume() {
        synchronized(sendLock) { held = true }
        awaitingResume = true
        sendRaw(byteArrayOf(FRAME_RESUME, 0) + counterBytes(recvCount))
    }

    private fun onResumeFrame(frame: ByteArray) {
        if (frame.size != 10 || !confirmed || !peerResume) return fail("protocol")
        val theirs = readCounter(frame, 2)
        if (frame[1].toInt() == 0) {
            sendRaw(byteArrayOf(FRAME_RESUME, 1) + counterBytes(recvCount))
            resend(theirs)
        } else {
            awaitingResume = false
            if (synchronized(sendLock) { held }) resend(theirs)
        }
    }

    /** Send again every sealed frame from number `from` on, then carry on as normal. */
    private fun resend(from: Long) {
        synchronized(sendLock) {
            if (from > sendCount) return fail("protocol")
            val first = ring.firstOrNull()?.first ?: sendCount
            if (from < first) return fail("lost-connection")
            val s = socket
            for ((n, frame) in ring) {
                if (n < from) continue
                val again = ByteArray(frame.size + 8)
                again[0] = FRAME_RESENT
                counterBytes(n).copyInto(again, 1)
                frame.copyInto(again, 9, 1)
                if (s?.send(again) != true) {
                    post { onSendFailed() }
                    return
                }
            }
            held = false
        }
        if (away == Away.PEER) setAway(null)
        outgoing?.let { job -> synchronized(job) { (job as Object).notifyAll() } }
    }

    private fun onSendFailed() {
        if (state == State.CLOSED) return
        val c = conn
        if (resumable() && c != null) dropRelay(c) else if (!resumable()) fail("peer-left")
    }

    private fun beginExchange() {
        if (state == State.CLOSED) return
        setState(State.VERIFYING)
        val st = Spake2.start(if (role == "host") Spake2.Side.A else Spake2.Side.B, w)
        pake = st
        sendRaw(byteArrayOf(FRAME_PAKE) + st.message)
        exchangeTimer = thread.schedule({ if (state == State.VERIFYING) fail("timeout") }, 30, TimeUnit.SECONDS)
        earlyPake?.let {
            earlyPake = null
            handleFrame(it)
        }
    }

    // ------------------------------------------------------------ frames

    private fun sendRaw(frame: ByteArray) {
        synchronized(sendLock) {
            if (socket?.send(frame) != true) post { if (resumable()) onSendFailed() else fail("network") }
        }
    }

    private fun counterBytes(n: Long) = ByteArray(8).also { b -> for (i in 0 until 8) b[7 - i] = (n ushr (8 * i)).toByte() }
    private fun readCounter(b: ByteArray, at: Int): Long {
        var n = 0L
        for (i in 0 until 8) n = (n shl 8) or (b[at + i].toLong() and 0xff)
        return n
    }

    private fun nonce(n: Long) = ByteArray(12).also { b -> for (i in 0 until 8) b[11 - i] = (n ushr (8 * i)).toByte() }

    /** Encrypt and send one message, in order. Safe from any thread. */
    private fun seal(type: Byte, body: ByteArray, off: Int = 0, len: Int = body.size, evenIfClosed: Boolean = false): Boolean {
        synchronized(sendLock) {
            if (state == State.CLOSED && !evenIfClosed) return false
            val key = sendKey ?: return false
            val n = sendCount++
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce(n)))
            val frame = ByteArray(1 + 1 + len + 16)
            frame[0] = FRAME_SEALED
            var o = 1 + c.update(byteArrayOf(type), 0, 1, frame, 1)
            o += c.update(body, off, len, frame, o)
            c.doFinal(frame, o)
            if (peerResume || (confirmed && !gotHello)) keep(n, frame)
            if (held) return true
            val ok = socket?.send(frame) == true
            if (!ok && !evenIfClosed) post { onSendFailed() }
            return ok || (peerResume && token != null)
        }
    }

    /** Keep a sealed frame for sending again; old ones go once the ring is full. Under sendLock. */
    private fun keep(n: Long, frame: ByteArray) {
        ring.addLast(n to frame)
        ringBytes += frame.size
        while (ringBytes > RING_BYTES && ring.size > 1) ringBytes -= ring.removeFirst().second.size
    }

    private fun sendJson(vararg pairs: Pair<String, Any?>, evenIfClosed: Boolean = false): Boolean =
        seal(MSG_JSON, Json.obj(*pairs).toByteArray(Charsets.UTF_8), evenIfClosed = evenIfClosed)

    private fun handleFrame(frame: ByteArray) {
        if (state == State.CLOSED || frame.isEmpty()) return
        when (frame[0]) {
            FRAME_PAKE -> {
                if (keys != null) return fail("wrong-code")
                val st = pake ?: run {
                    earlyPake = frame
                    return
                }
                val result = Spake2.finish(st, frame.copyOfRange(1, frame.size))
                keys = result
                val (hg, gh) = Spake2.trafficKeys(result.Ke, result.TT)
                val host = role == "host"
                synchronized(sendLock) {
                    sendKey = SecretKeySpec(if (host) hg else gh, "AES")
                }
                recvKey = SecretKeySpec(if (host) gh else hg, "AES")
                sendRaw(byteArrayOf(FRAME_CONFIRM) + result.confirm)
            }
            FRAME_CONFIRM -> {
                val k = keys
                if (k == null || confirmed) return fail("wrong-code")
                if (!MessageDigest.isEqual(frame.copyOfRange(1, frame.size), k.expect)) return fail("wrong-code")
                confirmed = true
                exchangeTimer?.cancel(false)
                pake = null
                sendJson("t" to "hello", "v" to PROTOCOL, "max" to maxProtocol, "app" to app, "rtc" to false, "resume" to (token != null))
            }
            FRAME_RESUME -> onResumeFrame(frame)
            FRAME_SEALED, FRAME_RESENT -> {
                if (!confirmed) return fail("protocol")
                // Sent before the other side knew where we got to: it sends them again.
                if (frame[0] == FRAME_SEALED && awaitingResume) return
                var at = 1
                if (frame[0] == FRAME_RESENT) {
                    if (frame.size < 9) return fail("protocol")
                    val n = readCounter(frame, 1)
                    if (n < recvCount) return // already have it
                    if (n > recvCount) return fail("protocol")
                    at = 9
                }
                val c = Cipher.getInstance("AES/GCM/NoPadding")
                c.init(Cipher.DECRYPT_MODE, recvKey, GCMParameterSpec(128, nonce(recvCount++)))
                val plain = try {
                    c.doFinal(frame, at, frame.size - at)
                } catch (e: Exception) {
                    return fail("protocol")
                }
                when (plain[0]) {
                    MSG_JSON -> handleMessage(Json.parse(String(plain, 1, plain.size - 1, Charsets.UTF_8)) as? Map<*, *> ?: return fail("protocol"))
                    MSG_DATA -> handleData(plain, 1, plain.size - 1)
                }
            }
            else -> fail("protocol")
        }
    }

    private fun Map<*, *>.long(key: String): Long? = when (val v = this[key]) {
        is Long -> v
        is Double -> if (v == Math.floor(v) && kotlin.math.abs(v) < 9e15) v.toLong() else null
        else -> null
    }

    private fun handleMessage(m: Map<*, *>) {
        val id = m.long("id")
        when (m["t"]) {
            "hello" -> {
                if (gotHello) return
                if (m.long("v") != PROTOCOL.toLong()) return fail("protocol")
                gotHello = true
                peerApp = m["app"] as? String
                protocol = if ((m.long("max") ?: 1) >= 2 && maxProtocol >= 2) 2 else 1
                peerResume = m["resume"] == true
                if (!peerResume) synchronized(sendLock) {
                    ring.clear()
                    ringBytes = 0
                }
                // A web page that can go direct still falls back to the relay with us.
                setState(State.CONNECTED)
            }
            "rtc-offer" -> sendJson("t" to "rtc-off")
            "rtc-ready" -> sendJson("t" to "rtc-off")
            "offer" -> onOffer(m)
            "accept" -> outgoing?.takeIf { it.id == id }?.let { job ->
                job.from = m["from"]
                job.reply.complete("accept")
            }
            "decline" -> outgoing?.takeIf { it.id == id }?.reply?.complete("decline")
            "received" -> outgoing?.takeIf { it.id == id }?.let { job ->
                job.changed = (m["changed"] as? List<*>).orEmpty().mapNotNull { (it as? Number)?.toDouble() }
                    .filter { it == Math.floor(it) && it >= 0 }.map { it.toInt() }
                job.received.complete(true)
            }
            "ack" -> outgoing?.takeIf { it.id == id }?.let { job ->
                synchronized(job) {
                    job.acked = maxOf(job.acked, m.long("bytes") ?: 0)
                    (job as Object).notifyAll()
                }
            }
            "file" -> onFileStart(id, m.long("i"), if (m.containsKey("at")) m.long("at") ?: -1 else 0)
            "file-end" -> onFileEnd(id, m.long("i"), m.long("size"), m["sha256"])
            "offer-end" -> onOfferEnd(id)
            "cancel" -> onCancel(id)
            "bye" -> fail("peer-left")
        }
    }

    // ------------------------------------------------------------ sending

    /**
     * Offer files to the other device and send them if it accepts. Blocks until
     * the transfer ends. Throws IOException if a file can't be read.
     */
    fun send(files: List<Outgoing>): SendResult {
        check(state == State.CONNECTED) { "Not connected" }
        val two = protocol >= 2
        val limit = if (two) MAX_FILES_2 else MAX_FILES
        require(files.isNotEmpty() && files.size <= limit) { "Send between 1 and ${"%,d".format(limit)} files at a time." }
        require(two || files.none { it.folders.isNotEmpty() }) { "The other device needs an update to receive folders. Send the files on their own." }
        val total = files.sumOf { it.size }
        val job = synchronized(this) {
            check(outgoing == null) { "Already sending" }
            OutJob(++offerSeq, total).also { outgoing = it }
        }
        try {
            val list = files.map {
                val entry = linkedMapOf<String, Any?>("name" to it.name, "size" to it.size, "type" to it.type)
                if (two && it.folders.isNotEmpty()) entry["path"] = it.folders.joinToString("/")
                if (two && it.mtime != null) entry["mtime"] = it.mtime
                entry
            }
            sendJson("t" to "offer", "id" to job.id, "files" to list)
            val reply = job.reply.get()
            if (reply != "accept") return if (reply == "decline") SendResult.DECLINED else SendResult.CANCELLED
            val starts = if (two) startsFrom(job.from, files) else emptyMap()
            if (starts == null) {
                // Asked to continue from past the end of a file: not something to go along with.
                job.cancelled = true
                sendJson("t" to "cancel", "id" to job.id)
                return SendResult.CANCELLED
            }
            val buf = ByteArray(CHUNK)
            files.forEachIndexed { i, f ->
                val at = starts[i] ?: 0L
                val digest = if (two) MessageDigest.getInstance("SHA-256") else null
                var fileSent = 0L
                f.open().use { input ->
                    // The part the other device has already: read only for the whole file's hash.
                    while (fileSent < at) {
                        if (job.cancelled || state != State.CONNECTED) return SendResult.CANCELLED
                        val n = input.read(buf, 0, minOf(buf.size.toLong(), at - fileSent).toInt())
                        if (n < 0) throw IOException("${f.name} changed while it was being sent.")
                        digest!!.update(buf, 0, n)
                        fileSent += n
                    }
                    if (at > 0) {
                        sendJson("t" to "file", "id" to job.id, "i" to i, "at" to at)
                        job.sent += at
                        listener.onProgress(Progress(false, job.id, job.sent, total))
                    } else sendJson("t" to "file", "id" to job.id, "i" to i)
                    while (true) {
                        if (job.cancelled || state != State.CONNECTED) return SendResult.CANCELLED
                        val n = readFully(input, buf)
                        if (n <= 0) break
                        if (fileSent + n > f.size) throw IOException("${f.name} changed while it was being sent.")
                        synchronized(job) {
                            while (job.sent - job.acked > WINDOW && !job.cancelled && state == State.CONNECTED) (job as Object).wait(1000)
                        }
                        while ((socket?.queued() ?: 0) > 2 * 1024 * 1024 && state == State.CONNECTED) Thread.sleep(20)
                        if (!seal(MSG_DATA, buf, 0, n)) return SendResult.CANCELLED
                        digest?.update(buf, 0, n)
                        fileSent += n
                        job.sent += n
                        listener.onProgress(Progress(false, job.id, job.sent, total))
                    }
                }
                if (fileSent != f.size) throw IOException("${f.name} changed while it was being sent.")
                if (digest != null) sendJson("t" to "file-end", "id" to job.id, "i" to i, "size" to f.size, "sha256" to hex(digest.digest()))
                else sendJson("t" to "file-end", "id" to job.id, "i" to i, "size" to f.size)
            }
            sendJson("t" to "offer-end", "id" to job.id)
            // Once the other side says "received", the files are there, even if it leaves the room right after.
            if (!job.received.get()) return SendResult.CANCELLED
            listener.onProgress(Progress(false, job.id, total, total, finished = true))
            val changed = job.changed.filter { it < files.size }.distinct().sorted()
            if (two && changed.isNotEmpty()) listener.onChanged(false, job.id, changed.map { files[it].name })
            return SendResult.SENT
        } catch (e: IOException) {
            job.cancelled = true
            sendJson("t" to "cancel", "id" to job.id)
            throw e
        } finally {
            synchronized(this) { if (outgoing === job) outgoing = null }
        }
    }

    private fun readFully(input: InputStream, buf: ByteArray): Int {
        var n = 0
        while (n < buf.size) {
            val r = input.read(buf, n, buf.size - n)
            if (r < 0) break
            n += r
        }
        return n
    }

    /** Stop the transfer with this id, in either direction. */
    fun cancel(id: Long) {
        outgoing?.takeIf { it.id == id }?.let { job ->
            // Tell the other device first, so the cancel goes out before any new offer.
            sendJson("t" to "cancel", "id" to id)
            job.cancelled = true
            job.reply.complete("cancel")
            job.received.complete(false)
            synchronized(job) { (job as Object).notifyAll() }
            return
        }
        post {
            if (incoming?.id == id) {
                abortIncoming()
                sendJson("t" to "cancel", "id" to id)
            }
        }
    }

    // ------------------------------------------------------------ receiving

    private fun onOffer(m: Map<*, *>) {
        discarding = null
        val id = m.long("id")
        val two = protocol >= 2
        val all = (m["files"] as? List<*>).orEmpty()
        val raw = all.take(if (two) MAX_FILES_2 else MAX_FILES)
        val files = raw.mapNotNull { f ->
            val o = f as? Map<*, *> ?: return@mapNotNull null
            val name = o["name"] as? String ?: return@mapNotNull null
            val size = o.long("size")?.takeIf { it >= 0 } ?: return@mapNotNull null
            val folders = if (two && o.containsKey("path")) (o["path"] as? String)?.let(Names::safeFolders) ?: return@mapNotNull null else emptyList()
            val mtime = if (two) o.long("mtime") else null
            IncomingFile(Names.safeFilename(name, "file"), size, (o["type"] as? String)?.take(100) ?: "", folders, mtime)
        }
        if (id == null || files.isEmpty() || files.size != all.size || incoming != null) {
            sendJson("t" to "decline", "id" to id, "why" to if (incoming != null) "busy" else "invalid")
            return
        }
        val job = InJob(id, files, files.sumOf { it.size })
        incoming = job
        listener.onOffer(Offer(id, files, job.total))
    }

    fun accept(id: Long) = post {
        val job = incoming
        if (job != null && job.id == id && !job.accepted) {
            job.accepted = true
            job.starts = try {
                saver.plan(Offer(id, job.files, job.total))
            } catch (e: Exception) {
                throw SaveFailed(job.id, e)
            }.filter { (i, n) -> protocol >= 2 && i in job.files.indices && n > 0 && n <= job.files[i].size }
            job.planned = true
            if (job.starts.isNotEmpty()) {
                sendJson("t" to "accept", "id" to id, "from" to job.starts.toSortedMap().map { (i, n) -> mapOf("i" to i, "bytes" to n) })
            } else sendJson("t" to "accept", "id" to id)
            listener.onProgress(Progress(true, id, 0, job.total))
        }
    }

    fun decline(id: Long) = post {
        if (incoming?.id == id) {
            incoming = null
            sendJson("t" to "decline", "id" to id)
        }
    }

    private fun onFileStart(id: Long?, i: Long?, at: Long) {
        if (id != null && id == discarding) return
        val job = incoming
        if (job == null || !job.accepted || job.id != id || i != job.index + 1L || i >= job.files.size) return fail("protocol")
        // Only where this device asked to continue from.
        if (at != (job.starts[i.toInt()] ?: 0L)) return fail("protocol")
        job.index = i.toInt()
        job.fileBytes = at
        val sink = try {
            saver.open(job.id, job.index, job.files[job.index], at)
        } catch (e: Exception) {
            throw SaveFailed(job.id, e)
        }
        job.sink = sink
        job.digest = if (protocol >= 2) MessageDigest.getInstance("SHA-256") else null
        if (at > 0) {
            try {
                sink.hashKept(job.digest!!)
            } catch (e: Exception) {
                throw SaveFailed(job.id, e)
            }
            // Skipped bytes count as received; say so now, or the sender waits for its window.
            job.received += at
            job.lastAck = job.received
            sendJson("t" to "ack", "id" to job.id, "bytes" to job.received)
            listener.onProgress(Progress(true, job.id, job.received, job.total))
        }
    }

    private class SaveFailed(val id: Long, cause: Exception) : Exception(cause)

    /** Saving went wrong on this device: stop the transfer, keep the room. */
    private fun saveFailed(e: SaveFailed) {
        if (incoming?.id != e.id) return
        abortIncoming()
        sendJson("t" to "cancel", "id" to e.id)
        listener.onSaveFailed(e.id, e.cause?.message ?: "The file could not be saved.")
    }

    private fun handleData(b: ByteArray, off: Int, len: Int) {
        val job = incoming
        if (job == null && discarding != null) return
        val sink = job?.sink ?: return fail("protocol")
        if (job.fileBytes + len > job.files[job.index].size) return fail("protocol")
        try {
            sink.write(b, off, len)
        } catch (e: Exception) {
            throw SaveFailed(job.id, e)
        }
        job.digest?.update(b, off, len)
        job.fileBytes += len
        job.received += len
        if (job.received - job.lastAck >= ACK_EVERY) {
            job.lastAck = job.received
            sendJson("t" to "ack", "id" to job.id, "bytes" to job.received)
        }
        listener.onProgress(Progress(true, job.id, job.received, job.total))
    }

    private fun onFileEnd(id: Long?, i: Long?, size: Long?, sha256: Any?) {
        if (id != null && id == discarding) return
        val job = incoming
        val sink = job?.sink
        if (sink == null || job.id != id || i != job.index.toLong()) return fail("protocol")
        val meta = job.files[job.index]
        if (job.fileBytes != meta.size || size != meta.size) return fail("protocol")
        val digest = job.digest
        if (digest != null && !(sha256 is String && SHA256_HEX.matches(sha256))) return fail("protocol")
        if (digest != null && hex(digest.digest()) != sha256) {
            // Not the file that was sent (it changed since last time, or a kept part was damaged): not kept.
            job.sink = null
            runCatching { sink.abort() }
            job.changed += job.index
            sendJson("t" to "ack", "id" to job.id, "bytes" to job.received)
            return
        }
        val result = try {
            sink.close()
        } catch (e: Exception) {
            throw SaveFailed(job.id, e)
        }
        job.sink = null
        sendJson("t" to "ack", "id" to job.id, "bytes" to job.received)
        listener.onFile(ReceivedFile(job.id, job.index, meta, result))
    }

    private fun onOfferEnd(id: Long?) {
        if (id != null && id == discarding) return
        val job = incoming
        if (job == null || job.id != id || job.index != job.files.size - 1 || job.sink != null) return fail("protocol")
        incoming = null
        runCatching { saver.done(id) }
        if (job.changed.isNotEmpty()) sendJson("t" to "received", "id" to id, "changed" to job.changed.toList())
        else sendJson("t" to "received", "id" to id)
        listener.onProgress(Progress(true, id, job.total, job.total, finished = true))
        if (job.changed.isNotEmpty()) listener.onChanged(true, id, job.changed.map { job.files[it].name })
        listener.onReceived(id)
    }

    private fun onCancel(id: Long?) {
        if (id == null) return
        if (incoming?.id == id) {
            abortIncoming()
            listener.onCancelled(true, id)
        }
        outgoing?.takeIf { it.id == id }?.let { job ->
            job.cancelled = true
            job.reply.complete("cancel")
            job.received.complete(false)
            synchronized(job) { (job as Object).notifyAll() }
            listener.onCancelled(false, id)
        }
    }

    /** Stop receiving. [keep]: the room closed, so keep what arrived for a later room (protocol 2). */
    private fun abortIncoming(keep: Boolean = false) {
        val job = incoming ?: return
        incoming = null
        discarding = job.id
        val kept = keep && protocol >= 2
        runCatching { if (kept) job.sink?.keep() else job.sink?.abort() }
        if (job.planned) runCatching { saver.stop(job.id, kept) }
    }

    // ------------------------------------------------------------ closing

    private fun fail(code: String) {
        if (state != State.CLOSED) shut(code)
    }

    /** Leave the room. */
    fun close() {
        closing = true
        closeOnThread()
    }

    private fun closeOnThread() = post {
        if (state == State.CLOSED) return@post
        if (state == State.CONNECTED) {
            sendJson("t" to "bye", evenIfClosed = true)
        }
        shut(null)
    }

    private fun shut(code: String?) {
        if (state == State.CLOSED) return
        // Keep what arrived first, so the screen can say so when it hears the room closed.
        abortIncoming(keep = true)
        setState(State.CLOSED, code)
        exchangeTimer?.cancel(false)
        keepAlive?.cancel(false)
        outgoing?.let { job ->
            job.cancelled = true
            job.reply.complete("cancel")
            job.received.complete(false)
            synchronized(job) { (job as Object).notifyAll() }
        }
        conn?.stale = true
        conn = null
        synchronized(sendLock) {
            ring.clear()
            ringBytes = 0
        }
        val s = socket
        socket = null
        // close() tells the relay this device left on purpose, so the room ends now.
        runCatching { s?.close() }
        thread.schedule({ thread.shutdown() }, 100, TimeUnit.MILLISECONDS)
    }

    companion object {
        const val PROTOCOL = 1 // "v" in hello; never changes
        const val PROTOCOL_MAX = 2 // "max" in hello: protocol 2 adds folders and continuing
        const val CHUNK = 64 * 1024
        private const val WINDOW = 4L * 1024 * 1024
        private const val ACK_EVERY = 1024L * 1024
        private const val MAX_FILES = 1000
        private const val MAX_FILES_2 = 10_000
        private val SHA256_HEX = Regex("^[0-9a-f]{64}$")

        internal fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

        /** The bytes of each file the receiver has already ("from" in its accept), or null if that makes no sense. */
        internal fun startsFrom(raw: Any?, files: List<Outgoing>): Map<Int, Long>? {
            if (raw == null) return emptyMap()
            val list = raw as? List<*> ?: return null
            val out = HashMap<Int, Long>()
            val seen = HashSet<Int>()
            for (e in list) {
                val o = e as? Map<*, *> ?: return null
                val i = (o["i"] as? Number)?.toDouble() ?: return null
                val n = (o["bytes"] as? Number)?.toDouble() ?: return null
                if (i != Math.floor(i) || n != Math.floor(n) || i < 0 || i >= files.size || n < 0 || n > 9e15) return null
                val idx = i.toInt()
                if (n.toLong() > files[idx].size || !seen.add(idx)) return null
                if (n > 0) out[idx] = n.toLong()
            }
            return out
        }
        private const val FRAME_PAKE: Byte = 0x50
        private const val FRAME_CONFIRM: Byte = 0x43
        private const val FRAME_SEALED: Byte = 0x45
        private const val FRAME_RESUME: Byte = 0x52 // after a dropped connection: how many sealed frames arrived
        private const val FRAME_RESENT: Byte = 0x46 // a sealed frame sent again, with its number
        private const val MSG_JSON: Byte = 0x01
        private const val MSG_DATA: Byte = 0x02

        /** What to tell the person for each way a room can end. Same wording as the website, but "app" for "page". */
        val MESSAGES = mapOf(
            "no-room" to "There's no room with that code. Check the number, or ask for a new code.",
            "full" to "Someone has already joined that room. Ask the sender for a new code.",
            "wrong-code" to "The code didn't match, so the room closed. If you typed it, check it with the other person. A new room is needed either way.",
            "peer-left" to "The other device left the room.",
            "expired" to "The room closed because it was open too long.",
            "too-large" to "The room closed: a message was too large.",
            "taken" to "Could not open a room right now. Try again.",
            "network" to "Couldn't reach the room server. Check your internet connection and try again.",
            "timeout" to "The other device stopped responding.",
            "protocol" to "The other device sent something this version does not understand.",
            "bad-request" to "The room server refused the request.",
            "too-many" to "Too many attempts from this network. Try again later.",
            "away-too-long" to "The other device didn't come back in time, so the room closed.",
            "lost-connection" to "This device lost its connection to the room and couldn't get back in time, so the room closed.",
            "host-away" to "The device that made this room isn't answering anymore. Its page may have gone to sleep. Ask them for a new code, and to keep the room open on screen until you join.",
            "asleep" to "The room closed because this app was asleep when the other device tried to join. Start a new room, and keep the app open on screen until they join.",
        )

        /** One try at reaching the relay. */
        private const val CONNECT_TIMEOUT_MS = 15_000L
        private const val CONNECT_TRIES = 3
        private const val RESUME_MS = 3 * 60_000L
        private const val RESUME_RETRY_MS = 2000L
        private const val RING_BYTES = 12L * 1024 * 1024
        private const val PONG_LATE_MS = 20_000L

        /** The reason for a relay notice: newer relays explain more in "why". */
        private fun reasonFor(m: Map<*, *>): String? {
            val why = m["why"] as? String
            return if (why != null && MESSAGES.containsKey(why)) why else m["code"] as? String
        }
    }
}
