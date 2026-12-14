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
class Peer(
    url: String,
    connector: RelayConnector,
    val autoAccept: Boolean? = true,
    connectTimeoutMs: Long = 15_000,
    maxProtocol: Int = RoomSession.PROTOCOL_MAX,
    saver: RoomSession.Saver? = null,
) {
    val changed = CopyOnWriteArrayList<Pair<Boolean, List<String>>>()
    @Volatile var failSave = false
    val saveFailures = CopyOnWriteArrayList<String>()
    val states = CopyOnWriteArrayList<RoomSession.State>()
    val errors = CopyOnWriteArrayList<String>()
    val files = CopyOnWriteArrayList<Pair<String, ByteArray>>()
    val offers = CopyOnWriteArrayList<RoomSession.Offer>()
    val aways = CopyOnWriteArrayList<RoomSession.Away?>()
    val connected = CompletableFuture<Unit>()
    val closed = CompletableFuture<String?>()
    var received = CompletableFuture<Long>()
    var onProgress: (RoomSession.Progress) -> Unit = {}

    lateinit var session: RoomSession

    init {
        val listener = object : RoomSession.Listener {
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
        override fun onAway(away: RoomSession.Away?) { aways += away }
        override fun onChanged(incoming: Boolean, id: Long, names: List<String>) { changed += incoming to names }
    }
    session = if (saver != null) {
        RoomSession(url, connector, listener, app = "test", connectTimeoutMs = connectTimeoutMs, maxProtocol = maxProtocol, saver = saver)
    } else {
        RoomSession(url, connector, listener, app = "test", connectTimeoutMs = connectTimeoutMs, maxProtocol = maxProtocol) { meta ->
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

    // Phones often drop the connection while a file picker is open or the app is
    // in the background. The room waits, and the transfer carries on.
    private fun dropMidway(who: String) {
        val relay = FakeRelay()
        val (host, guest) = pair(relay)
        var cut = false
        guest.onProgress = {
            if (it.incoming && it.done > 1_500_000 && !cut) {
                cut = true
                relay.cut(who)
            }
        }
        val data = content(6 * 1024 * 1024 + 7, 7)
        val res = host.session.send(listOf(outgoing("whole.bin", data)))
        assertEquals(RoomSession.SendResult.SENT, res, "host ${host.errors} ${host.aways} guest ${guest.errors} ${guest.aways}")
        guest.received.get(10, TimeUnit.SECONDS)
        assertTrue(cut)
        assertEquals(sha(data), sha(guest.files.single().second))
        val (dropper, other) = if (who == "host") host to guest else guest to host
        assertEquals(RoomSession.Away.SELF, dropper.aways.first())
        assertEquals(null, dropper.aways.last())
        assertTrue(RoomSession.Away.PEER in other.aways)
        // Both ways still work afterwards.
        assertEquals(RoomSession.SendResult.SENT, guest.session.send(listOf(outgoing("after.txt", "after".toByteArray()))))
        host.received.get(10, TimeUnit.SECONDS)
        dropper.session.close()
        assertEquals("peer-left", other.closed.get(10, TimeUnit.SECONDS))
    }

    @Test
    fun carriesOnWhenTheReceiverDropsOut() = dropMidway("guest")

    @Test
    fun carriesOnWhenTheSenderDropsOut() = dropMidway("host")

    @Test
    fun closesWhenTheOtherDeviceDoesNotComeBack() {
        val relay = FakeRelay(awayMs = 300)
        val (host, guest) = pair(relay)
        relay.offline = true
        relay.cut("guest")
        assertEquals("away-too-long", host.closed.get(10, TimeUnit.SECONDS))
        assertEquals(RoomSession.Away.SELF, guest.aways.first())
        relay.offline = false
        assertEquals("lost-connection", guest.closed.get(10, TimeUnit.SECONDS))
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
        // "full" if the relay hasn't yet seen the host leave, "no-room" once it has.
        val thirdEnd = third.closed.get(10, TimeUnit.SECONDS)
        assertTrue(thirdEnd == "no-room" || thirdEnd == "full", "third ended with $thirdEnd")
    }

    @Test
    fun noSuchRoom() {
        val p = Peer(url, FakeRelay())
        p.session.join("42-guitar-orbit")
        assertEquals("no-room", p.closed.get(10, TimeUnit.SECONDS))
        assertTrue(RoomSession.MESSAGES.getValue("no-room").startsWith("There's no room"))
    }

    /** Stalls the first few connections without an answer, like a poor phone network. */
    private class Stalling(private val inner: RelayConnector, var stalls: Int) : RelayConnector {
        @Volatile var stalled = 0
        override fun open(url: String, events: RelayEvents): RelaySocket {
            if (stalled < stalls) {
                stalled++
                return object : RelaySocket {
                    override fun send(bytes: ByteArray) = false
                    override fun sendText(text: String) = false
                    override fun queued() = 0L
                    override fun close() {}
                }
            }
            return inner.open(url, events)
        }
    }

    @Test
    fun triesAgainWhenTheRelayDoesNotAnswer() {
        val relay = FakeRelay()
        val hostNet = Stalling(relay, 2)
        val guestNet = Stalling(relay, 1)
        val host = Peer(url, hostNet, connectTimeoutMs = 300)
        val guest = Peer(url, guestNet, connectTimeoutMs = 300)
        val code = host.session.host()
        assertNotNull(code)
        assertEquals(2, hostNet.stalled)
        guest.session.join(code!!)
        assertEquals(1, guestNet.stalled)
        host.connected.get(10, TimeUnit.SECONDS)
        guest.connected.get(10, TimeUnit.SECONDS)
        host.session.close()
    }

    @Test
    fun givesUpWhenTheRelayNeverAnswers() {
        val net = Stalling(FakeRelay(), 99)
        val p = Peer(url, net, connectTimeoutMs = 200)
        assertEquals(null, p.session.host())
        assertEquals("network", p.closed.get(10, TimeUnit.SECONDS))
        assertEquals(3, net.stalled)
    }

    @Test
    fun showsTheRelaysReasonWhenItGivesOne() {
        val net = RelayConnector { _, events ->
            Thread {
                events.onText("""{"t":"error","code":"no-room","why":"host-away"}""")
                events.onClosed()
            }.start()
            object : RelaySocket {
                override fun send(bytes: ByteArray) = false
                override fun sendText(text: String) = false
                override fun queued() = 0L
                override fun close() {}
            }
        }
        val p = Peer(url, net)
        p.session.join("42-guitar-orbit")
        assertEquals("host-away", p.closed.get(10, TimeUnit.SECONDS))
        // An unknown reason falls back to the code older apps know.
        val q = Peer(url, RelayConnector { _, events ->
            Thread {
                events.onText("""{"t":"error","code":"no-room","why":"something-new"}""")
                events.onClosed()
            }.start()
            object : RelaySocket {
                override fun send(bytes: ByteArray) = false
                override fun sendText(text: String) = false
                override fun queued() = 0L
                override fun close() {}
            }
        })
        q.session.join("42-guitar-orbit")
        assertEquals("no-room", q.closed.get(10, TimeUnit.SECONDS))
    }

    /** A relay that refuses every attempt with this JSON. */
    private fun refusing(json: String) = RelayConnector { _, events ->
        Thread {
            events.onText(json)
            events.onClosed()
        }.start()
        object : RelaySocket {
            override fun send(bytes: ByteArray) = false
            override fun sendText(text: String) = false
            override fun queued() = 0L
            override fun close() {}
        }
    }

    @Test
    fun saysWhenThereWereTooManyAttempts() {
        val tooMany = """{"t":"error","code":"bad-request","why":"too-many","retry":120}"""
        val guest = Peer(url, refusing(tooMany))
        guest.session.join("42-guitar-orbit")
        assertEquals("too-many", guest.closed.get(10, TimeUnit.SECONDS))
        assertEquals("Too many attempts from this network. Try again later.", RoomSession.MESSAGES["too-many"])
        // Opening a room stops at once too, without trying other room numbers.
        var tries = 0
        val host = Peer(url, RelayConnector { u, e -> tries++; refusing(tooMany).open(u, e) })
        assertEquals(null, host.session.host())
        assertEquals("too-many", host.closed.get(10, TimeUnit.SECONDS))
        assertEquals(1, tries)
    }
}
