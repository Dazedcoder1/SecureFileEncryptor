package io.github.dazedcoder1.sfe

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.dazedcoder1.sfe.core.rooms.RoomSession
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/**
 * This phone joins a room that the website's room engine opened on the computer
 * running the emulator (see scripts/emulator-check.sh), then files go both ways
 * through a real relay over OkHttp.
 */
@RunWith(AndroidJUnit4::class)
class RoomDeviceTest {
    private val args = InstrumentationRegistry.getArguments()

    private fun sha(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

    /** The same bytes as web/scripts/room-peer.mjs makes for name:size:seed. */
    private fun content(size: Int, seed: Int): ByteArray {
        val out = ByteArrayOutputStream()
        var block = MessageDigest.getInstance("SHA-256").digest(seed.toString().toByteArray())
        while (out.size() < size) {
            block = MessageDigest.getInstance("SHA-256").digest(block)
            out.write(block)
        }
        return out.toByteArray().copyOf(size)
    }

    @Test
    fun joinsAWebRoomAndSwapsFiles() {
        val relay = args.getString("roomRelay")
        val code = args.getString("roomCode")
        assumeTrue("no room to join", relay != null && code != null)
        val connected = CompletableFuture<Unit>()
        val received = CompletableFuture<Unit>()
        val closed = CompletableFuture<String?>()
        val files = mutableListOf<Pair<String, ByteArray>>()
        lateinit var session: RoomSession
        session = RoomSession(relay!!, OkHttpConnector(), object : RoomSession.Listener {
            override fun onState(state: RoomSession.State, error: String?, message: String?) {
                if (state == RoomSession.State.CONNECTED) connected.complete(Unit)
                if (state == RoomSession.State.CLOSED) {
                    closed.complete(error)
                    connected.completeExceptionally(IllegalStateException("closed: $error"))
                }
            }
            override fun onOffer(offer: RoomSession.Offer) = session.accept(offer.id)
            override fun onReceived(id: Long) { received.complete(Unit) }
        }) { meta ->
            val buf = ByteArrayOutputStream()
            object : RoomSession.Sink {
                override fun write(bytes: ByteArray, off: Int, len: Int) = buf.write(bytes, off, len)
                override fun close(): Any? = buf.toByteArray().also { synchronized(files) { files += meta.name to it } }
                override fun abort() {}
            }
        }
        session.join(code!!)
        connected.get(60, TimeUnit.SECONDS)
        val mine = content(1_500_000, 21)
        val result = session.send(listOf(RoomSession.Outgoing("from-android.bin", mine.size.toLong()) { ByteArrayInputStream(mine) }))
        assertEquals(RoomSession.SendResult.SENT, result)
        received.get(60, TimeUnit.SECONDS)
        assertEquals("from-web.bin", files.single().first)
        assertEquals(sha(content(400_000, 22)), sha(files.single().second))
        session.close()
        assertEquals(null, closed.get(10, TimeUnit.SECONDS))
    }
}
