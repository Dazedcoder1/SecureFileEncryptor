package io.github.dazedcoder1.sfe.core.rooms

import io.github.dazedcoder1.sfe.core.content
import io.github.dazedcoder1.sfe.core.sha
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit

/** One side of a room in a test, recording what happens. */
class Peer(url: String, connector: RelayConnector, val autoAccept: Boolean? = true) {
    @Volatile var failSave = false
    val saveFailures = CopyOnWriteArrayList<String>()
    val states = CopyOnWriteArrayList<RoomSession.State>()
    val errors = CopyOnWriteArrayList<String>()
    val files = CopyOnWriteArrayList<Pair<String, ByteArray>>()
    val offers = CopyOnWriteArrayList<RoomSession.Offer>()
    val connected = CompletableFuture<Unit>()
    val closed = CompletableFuture<String?>()
    var received = CompletableFuture<Long>()
    var onProgress: (RoomSession.Progress) -> Unit = {}

    lateinit var session: RoomSession

    init {
        session = RoomSession(url, connector, object : RoomSession.Listener {
        override fun onState(state: RoomSession.State, error: String?, message: String?) {
            states += state
            if (error != null) errors += error
            if (state == RoomSession.State.CONNECTED) connected.complete(Unit)
            if (state == RoomSession.State.CLOSED) closed.complete(error)
        }
        override fun onOffer(offer: RoomSession.Offer) {
            offers += offer
            when (autoAccept) {
                true -> session.accept(offer.id)
                false -> session.decline(offer.id)
                null -> {}
            }
        }
        override fun onProgress(progress: RoomSession.Progress) { this@Peer.onProgress(progress) }
        override fun onReceived(id: Long) { received.complete(id) }
        override fun onSaveFailed(id: Long, message: String) { saveFailures += message }
    }, app = "test") { meta ->
        if (failSave) throw java.io.IOException("disk full")
        val buf = ByteArrayOutputStream()
        object : RoomSession.Sink {
            override fun write(bytes: ByteArray, off: Int, len: Int) = buf.write(bytes, off, len)
            override fun close(): Any? = buf.toByteArray().also { files += meta.name to it }
            override fun abort() {}
        }
    }
    }
}

fun outgoing(name: String, data: ByteArray) = RoomSession.Outgoing(name, data.size.toLong()) { ByteArrayInputStream(data) }

@Timeout(60)
class RoomSessionTest {
    private val url = "https://relay.test"

    private fun pair(relay: RelayConnector = FakeRelay(), guestAccepts: Boolean? = true): Pair<Peer, Peer> {
        val host = Peer(url, relay)
        val guest = Peer(url, relay, guestAccepts)
        val code = host.session.host()
        assertNotNull(code)
        guest.session.join(code!!)
        host.connected.get(10, TimeUnit.SECONDS)
        guest.connected.get(10, TimeUnit.SECONDS)
        return host to guest
    }

    @Test
    fun sendsFilesBothWays() {
        val (host, guest) = pair()
        val big = content(5 * 1024 * 1024 + 123, 1)
        val res = host.session.send(listOf(outgoing("big.bin", big), outgoing("empty.txt", ByteArray(0)), outgoing("sub/../photo.jpg", byteArrayOf(1, 2, 3))))
        assertEquals(RoomSession.SendResult.SENT, res)
        guest.received.get(10, TimeUnit.SECONDS)
        assertEquals(listOf("big.bin", "empty.txt", "photo.jpg"), guest.files.map { it.first })
        assertEquals(sha(big), sha(guest.files[0].second))
        assertEquals(RoomSession.SendResult.SENT, guest.session.send(listOf(outgoing("back.txt", "hi".toByteArray()))))
        host.received.get(10, TimeUnit.SECONDS)
        assertEquals("hi", String(host.files.single().second))
        host.session.close()
        assertEquals("peer-left", guest.closed.get(10, TimeUnit.SECONDS))
        assertEquals(null, host.closed.get(10, TimeUnit.SECONDS))
    }

    @Test
    fun declines() {
        val (host, guest) = pair(guestAccepts = false)
        assertEquals(RoomSession.SendResult.DECLINED, host.session.send(listOf(outgoing("a.txt", "a".toByteArray()))))
        assertTrue(guest.files.isEmpty())
        host.session.close()
    }

    @Test
    fun cancelMidwayThenReuse() {
        val (host, guest) = pair()
        val started = CompletableFuture<Long>()
        host.onProgress = { if (!it.incoming && it.done > 512 * 1024) started.complete(it.id) }
        val sending = CompletableFuture.supplyAsync { host.session.send(listOf(outgoing("big.bin", content(20 * 1024 * 1024, 2)))) }
        host.session.cancel(started.get(10, TimeUnit.SECONDS))
        assertEquals(RoomSession.SendResult.CANCELLED, sending.get(10, TimeUnit.SECONDS))
        assertEquals(RoomSession.SendResult.SENT, host.session.send(listOf(outgoing("small.txt", "ok".toByteArray()))))
        guest.received.get(10, TimeUnit.SECONDS)
        assertEquals(listOf("small.txt"), guest.files.map { it.first })
        host.session.close()
    }

    @Test
    fun saveFailureStopsOnlyThatTransfer() {
        val (host, guest) = pair()
        guest.failSave = true
        assertEquals(RoomSession.SendResult.CANCELLED, host.session.send(listOf(outgoing("a.bin", content(300_000, 3)))))
        assertEquals(listOf("disk full"), guest.saveFailures)
        guest.failSave = false
        assertEquals(RoomSession.SendResult.SENT, host.session.send(listOf(outgoing("b.txt", "b".toByteArray()))))
        assertEquals(listOf("b.txt"), guest.files.map { it.first })
        host.session.close()
    }

    @Test
    fun wrongCodeClosesTheRoom() {
        val relay = FakeRelay()
        val host = Peer(url, relay)
        val guest = Peer(url, relay)
        val code = host.session.host()!!
        val parts = code.split('-')
        val other = RoomCode.WORDS.first { it != parts[2] }
        guest.session.join("${parts[0]}-${parts[1]}-$other")
        assertEquals("wrong-code", guest.closed.get(10, TimeUnit.SECONDS))
        val hostEnd = host.closed.get(10, TimeUnit.SECONDS)
        assertTrue(hostEnd == "wrong-code" || hostEnd == "peer-left", "host ended with $hostEnd")
        val third = Peer(url, relay)
        third.session.join(code)
        assertEquals("no-room", third.closed.get(10, TimeUnit.SECONDS))
    }

    @Test
    fun noSuchRoom() {
        val p = Peer(url, FakeRelay())
        p.session.join("42-guitar-orbit")
        assertEquals("no-room", p.closed.get(10, TimeUnit.SECONDS))
        assertTrue(RoomSession.MESSAGES.getValue("no-room").startsWith("There's no room"))
    }
}
