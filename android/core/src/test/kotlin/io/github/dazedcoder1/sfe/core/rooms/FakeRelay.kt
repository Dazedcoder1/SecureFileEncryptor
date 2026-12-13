package io.github.dazedcoder1.sfe.core.rooms

import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

/** The relay's rules (relay/src/index.js), in memory. Delivers on one thread, in order. */
class FakeRelay : RelayConnector {
    private val net = Executors.newSingleThreadExecutor { r -> Thread(r, "fake-net").apply { isDaemon = true } }
    private class Room {
        var host: Conn? = null
        var guest: Conn? = null
        var used = false
    }
    private val rooms = HashMap<String, Room>()
    val relayed = AtomicLong()

    inner class Conn(val nameplate: String, val role: String, val events: RelayEvents) : RelaySocket {
        @Volatile var open = true
        fun other(): Conn? = synchronized(rooms) {
            rooms[nameplate]?.let { if (role == "host") it.guest else it.host }
        }
        override fun send(bytes: ByteArray): Boolean {
            if (!open) return false
            val copy = bytes.copyOf()
            net.execute {
                val o = other()
                if (o == null) events.onText("""{"t":"error","code":"no-peer"}""")
                else if (o.open) {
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
        override fun close() {
            if (!open) return
            open = false
            net.execute {
                val o = other()
                synchronized(rooms) { rooms.remove(nameplate) }
                events.onClosed()
                if (o != null && o.open) {
                    o.open = false
                    o.events.onText("""{"t":"closed","code":"peer-left"}""")
                    o.events.onClosed()
                }
            }
        }
    }

    override fun open(url: String, events: RelayEvents): RelaySocket {
        val m = Regex("/v1/rooms/(\\d+)\\?role=(host|guest)$").find(url) ?: error("bad url $url")
        val (n, role) = m.destructured
        val conn = Conn(n, role, events)
        net.execute {
            val error = synchronized(rooms) {
                val room = rooms[n]
                if (role == "host") {
                    if (room != null) "taken" else { rooms[n] = Room().also { it.host = conn }; null }
                } else when {
                    room == null -> "no-room"
                    room.used -> "full"
                    else -> { room.used = true; room.guest = conn; null }
                }
            }
            if (error != null) {
                conn.open = false
                events.onText("""{"t":"error","code":"$error"}""")
                events.onClosed()
            } else {
                events.onText("""{"t":"ready"}""")
                if (role == "guest") conn.other()?.events?.onText("""{"t":"peer"}""")
            }
        }
        return conn
    }
}
