package io.github.dazedcoder1.sfe.core.rooms

import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/** The relay's rules (relay/src/index.js), in memory. Delivers on one thread, in order. */
class FakeRelay(private val awayMs: Long = 180_000) : RelayConnector {
    private val net = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "fake-net").apply { isDaemon = true } }
    private class Room {
        var host: Conn? = null
        var guest: Conn? = null
        var used = false
        val tokens = HashMap<String, String>()
        val away = HashSet<String>()
    }
    private val rooms = HashMap<String, Room>()
    private var tokenSeq = 0
    val relayed = AtomicLong()
    /** While true, new connections fail as if the device were offline. */
    @Volatile var offline = false

    inner class Conn(val nameplate: String, val role: String, val events: RelayEvents) : RelaySocket {
        @Volatile var open = true
        private fun room(): Room? = rooms[nameplate]
        fun other(): Conn? = synchronized(rooms) {
            room()?.let { if (role == "host") it.guest else it.host }
        }
        fun mineInRoom(): Boolean = synchronized(rooms) {
            room()?.let { (if (role == "host") it.host else it.guest) === this } ?: false
        }
        override fun send(bytes: ByteArray): Boolean {
            if (!open) return false
            val copy = bytes.copyOf()
            net.execute {
                if (!mineInRoom()) return@execute
                val o = other()
                if (o == null) {
                    // While the other device is away, frames go nowhere.
                    if (synchronized(rooms) { room()?.used } != true) events.onText("""{"t":"error","code":"no-peer"}""")
                } else if (o.open) {
                    relayed.addAndGet(copy.size.toLong())
                    o.events.onBinary(copy)
                }
            }
            return true
        }
        override fun sendText(text: String): Boolean {
            if (text == "ping") net.execute { if (open) events.onText("pong") }
            return open
        }
        override fun queued() = 0L

        /** Leaving on purpose ends the room. */
        override fun close() {
            if (!open) return
            open = false
            net.execute { leave() }
        }

        /** The connection just went: the room waits for this device. */
        override fun drop() {
            if (!open) return
            open = false
            net.execute {
                events.onClosed()
                val room = synchronized(rooms) { room() } ?: return@execute
                if (!mineInRoom()) return@execute
                val o = other()
                if (!room.used || o == null) return@execute leave(notify = false)
                synchronized(rooms) {
                    if (role == "host") room.host = null else room.guest = null
                    room.away.add(role)
                }
                o.events.onText("""{"t":"away"}""")
                net.schedule({
                    if (rooms[nameplate] === room && role in room.away) {
                        synchronized(rooms) { rooms.remove(nameplate) }
                        room.host?.let { it.open = false; it.events.onText("""{"t":"closed","code":"peer-left","why":"away-too-long"}"""); it.events.onClosed() }
                        room.guest?.let { it.open = false; it.events.onText("""{"t":"closed","code":"peer-left","why":"away-too-long"}"""); it.events.onClosed() }
                    }
                }, awayMs, TimeUnit.MILLISECONDS)
            }
        }

        private fun leave(notify: Boolean = true) {
            if (!mineInRoom()) {
                if (notify) events.onClosed()
                return
            }
            val o = other()
            synchronized(rooms) { rooms.remove(nameplate) }
            if (notify) events.onClosed()
            if (o != null && o.open) {
                o.open = false
                o.events.onText("""{"t":"closed","code":"peer-left"}""")
                o.events.onClosed()
            }
        }
    }

    /** The connection of this role in the (only) room just goes, like a phone losing it. */
    fun cut(role: String) {
        val c = synchronized(rooms) { rooms.values.firstNotNullOf { if (role == "host") it.host else it.guest } }
        c.drop()
    }

    override fun open(url: String, events: RelayEvents): RelaySocket {
        val m = Regex("/v1/rooms/(\\d+)\\?role=(host|guest)(?:&resume=([0-9a-z]+))?$").find(url) ?: error("bad url $url")
        val (n, role, resume) = m.destructured
        val conn = Conn(n, role, events)
        net.execute {
            if (offline) {
                conn.open = false
                events.onClosed()
                return@execute
            }
            var token = ""
            val error = synchronized(rooms) {
                val room = rooms[n]
                if (resume.isNotEmpty()) {
                    if (room == null || !room.used || room.tokens[role] != resume) "no-room"
                    else {
                        val old = if (role == "host") room.host else room.guest
                        old?.open = false
                        if (role == "host") room.host = conn else room.guest = conn
                        room.away.remove(role)
                        token = resume
                        null
                    }
                } else if (role == "host") {
                    if (room != null) "taken" else {
                        rooms[n] = Room().also { it.host = conn; token = "t${++tokenSeq}"; it.tokens["host"] = token }
                        null
                    }
                } else when {
                    room == null -> "no-room"
                    room.used -> "full"
                    else -> { room.used = true; room.guest = conn; token = "t${++tokenSeq}"; room.tokens["guest"] = token; null }
                }
            }
            if (error != null) {
                conn.open = false
                events.onText("""{"t":"error","code":"$error"}""")
                events.onClosed()
            } else if (resume.isNotEmpty()) {
                events.onText("""{"t":"ready","resume":"$token","resumed":true}""")
                conn.other()?.events?.onText("""{"t":"back"}""")
            } else {
                events.onText("""{"t":"ready","resume":"$token"}""")
                if (role == "guest") conn.other()?.events?.onText("""{"t":"peer"}""")
            }
        }
        return conn
    }
}
