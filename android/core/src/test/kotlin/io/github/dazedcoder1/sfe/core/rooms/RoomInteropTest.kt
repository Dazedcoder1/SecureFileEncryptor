package io.github.dazedcoder1.sfe.core.rooms

import io.github.dazedcoder1.sfe.core.content
import io.github.dazedcoder1.sfe.core.sha
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.io.File
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * The Android room engine and the website's (web/src/rooms/session.js) sending
 * files to each other through a real relay. Runs when SFE_ROOM_RELAY names a
 * running relay (for example `npx wrangler dev` in relay/) and node is installed
 * with web/node_modules in place.
 */
@Timeout(120)
class RoomInteropTest {
    private val relay = System.getenv("SFE_ROOM_RELAY")

    private fun repo(): File {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, "web/scripts/room-peer.mjs").exists()) dir = dir.parentFile
        return dir!!
    }

    /** The website's engine in a node process; lines it prints go to a queue. */
    private class WebPeer(repo: File, relay: String, mode: String, files: String) {
        val lines = LinkedBlockingQueue<String>()
        val process: Process = ProcessBuilder("node", "scripts/room-peer.mjs", relay, mode, files)
            .directory(File(repo, "web")).redirectErrorStream(true).start()
        init {
            Thread { process.inputStream.bufferedReader().forEachLine { lines.put(it) } }.apply { isDaemon = true }.start()
        }
        fun next(prefix: String): String {
            while (true) {
                val line = lines.poll(60, TimeUnit.SECONDS) ?: error("no $prefix from the web peer")
                if (line.startsWith(prefix)) return line
                if (line.startsWith("CLOSED")) error("web peer closed early: $line")
            }
        }
    }

    @Test
    fun androidJoinsAWebRoom() {
        assumeTrue(relay != null, "SFE_ROOM_RELAY not set")
        val web = WebPeer(repo(), relay!!, "host", "from-web.bin:700000:7")
        try {
            val code = web.next("CODE").split(' ')[1]
            val me = Peer(relay, JdkConnector())
            me.session.join(code)
            me.connected.get(30, TimeUnit.SECONDS)
            assertEquals("interop", me.session.peerApp)
            val big = content(2 * 1024 * 1024 + 5, 8)
            assertEquals(RoomSession.SendResult.SENT, me.session.send(listOf(outgoing("from-android.bin", big), outgoing("nothing.txt", ByteArray(0)))))
            assertEquals("FILE from-android.bin ${big.size} ${sha(big)}", web.next("FILE"))
            assertEquals("FILE nothing.txt 0 ${sha(ByteArray(0))}", web.next("FILE"))
            me.received.get(30, TimeUnit.SECONDS)
            assertEquals("from-web.bin", me.files.single().first)
            assertEquals(sha(content(700000, 7)), sha(me.files.single().second))
            me.session.close()
            assertEquals("CLOSED peer-left", web.next("CLOSED"))
        } finally {
            web.process.destroy()
        }
    }

    @Test
    fun webJoinsAnAndroidRoom() {
        assumeTrue(relay != null, "SFE_ROOM_RELAY not set")
        val me = Peer(relay!!, JdkConnector())
        val code = me.session.host()!!
        val web = WebPeer(repo(), relay, code, "one.bin:65536:9,two.bin:131073:10")
        try {
            me.connected.get(30, TimeUnit.SECONDS)
            me.received.get(30, TimeUnit.SECONDS)
            assertEquals(listOf("one.bin", "two.bin"), me.files.map { it.first })
            assertEquals(sha(content(131073, 10)), sha(me.files[1].second))
            val back = content(1_000_003, 11)
            assertEquals(RoomSession.SendResult.SENT, me.session.send(listOf(outgoing("back.bin", back))))
            assertEquals("FILE back.bin ${back.size} ${sha(back)}", web.next("FILE"))
            web.next("CLOSED")
            assertEquals("peer-left", me.closed.get(30, TimeUnit.SECONDS))
        } finally {
            web.process.destroy()
        }
    }
}
