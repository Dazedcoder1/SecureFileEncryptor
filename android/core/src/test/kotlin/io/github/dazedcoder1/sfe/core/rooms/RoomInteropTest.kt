package io.github.dazedcoder1.sfe.core.rooms

import io.github.dazedcoder1.sfe.core.content
import io.github.dazedcoder1.sfe.core.sha
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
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
    private class WebPeer(repo: File, relay: String, mode: String, files: String, old: Boolean = false) {
        val lines = LinkedBlockingQueue<String>()
        val process: Process = ProcessBuilder("node", "scripts/room-peer.mjs", relay, mode, files)
            .directory(File(repo, "web")).redirectErrorStream(true)
            .apply { if (old) environment()["SFE_PEER_MAX"] = "1" }
            .start()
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

    // Folders and continuing (protocol 2) between Android and the website. Leaving a room is
    // queued behind the data already here (up to the 4 MiB window), so big.bin is big enough
    // to still be part way when the room closes.
    private val webTrip = "Trip/big.bin:9437191:22,Trip/day 1/beach.jpg:700001:21,Trip/notes.txt:12:23"

    private fun webTrip(bigSeed: Int = 22) = listOf(
        "Trip/big.bin 9437191 ${sha(content(9437191, bigSeed))}",
        "Trip/day 1/beach.jpg 700001 ${sha(content(700001, 21))}",
        "Trip/notes.txt 12 ${sha(content(12, 23))}",
    )

    private fun treeShas(dir: File) = dir.walk().filter { it.isFile }.map {
        "${it.relativeTo(dir).invariantSeparatorsPath} ${it.length()} ${sha(it.readBytes())}"
    }.sorted().toList()

    /** Android hosts a room that the website sends [files] into, and leaves once [after] bytes are here. */
    private fun interruptedFromWeb(dir: File, files: String, after: Long) {
        val me = Peer(relay!!, JdkConnector(), saver = RoomSaver(FileFolder(dir)))
        var left = false
        me.onProgress = {
            if (it.incoming && it.done >= after && !left) {
                left = true
                me.session.close()
            }
        }
        val web = WebPeer(repo(), relay, me.session.host()!!, files)
        try {
            web.next("CLOSED")
            me.closed.get(30, TimeUnit.SECONDS)
            assertTrue(left)
        } finally {
            web.process.destroy()
        }
    }

    @Test
    fun androidSendsAFolderToTheWebsite() {
        assumeTrue(relay != null, "SFE_ROOM_RELAY not set")
        val web = WebPeer(repo(), relay!!, "host", "")
        try {
            val me = Peer(relay, JdkConnector())
            me.session.join(web.next("CODE").split(' ')[1])
            me.connected.get(30, TimeUnit.SECONDS)
            assertEquals(2, me.session.protocol)
            val big = content(2 * 1024 * 1024 + 5, 8)
            val files = listOf(inFolders("big.bin", big, listOf("Box", "In")), inFolders("note.txt", "hi".toByteArray(), listOf("Box")))
            assertEquals(RoomSession.SendResult.SENT, me.session.send(files))
            assertEquals("FILE Box/In/big.bin ${big.size} ${sha(big)}", web.next("FILE"))
            assertEquals("FILE Box/note.txt 2 ${sha("hi".toByteArray())}", web.next("FILE"))
            me.session.close()
        } finally {
            web.process.destroy()
        }
    }

    @Test
    fun websiteSendsAFolderAndAndroidContinuesIt(@TempDir dir: File) {
        assumeTrue(relay != null, "SFE_ROOM_RELAY not set")
        interruptedFromWeb(dir, webTrip, 2L * 1024 * 1024)
        val kept = RoomSaver(FileFolder(dir)).unfinished()
        assertEquals(3, kept.files)
        assertTrue(kept.saved >= 2L * 1024 * 1024 && kept.saved < 9L * 1024 * 1024, "saved ${kept.saved}")

        // The website sends the same folder in a new room: Android asks for the rest only.
        val me = Peer(relay!!, JdkConnector(), saver = RoomSaver(FileFolder(dir)))
        val done = java.util.concurrent.CopyOnWriteArrayList<Long>()
        me.onProgress = { if (it.incoming) done += it.done }
        val web = WebPeer(repo(), relay, me.session.host()!!, webTrip)
        try {
            me.received.get(60, TimeUnit.SECONDS)
            assertEquals(webTrip(), treeShas(dir))
            // Data arrives 64 KiB at a time; one step of megabytes is the part that was already here.
            assertTrue(done.zipWithNext { a, b -> b - a }.max() >= 2L * 1024 * 1024 - 64 * 1024, "$done")
            assertTrue(me.changed.isEmpty())
            me.session.close()
        } finally {
            web.process.destroy()
        }
    }

    @Test
    fun websiteSaysWhenAFileChangedSinceLastTime(@TempDir dir: File) {
        assumeTrue(relay != null, "SFE_ROOM_RELAY not set")
        interruptedFromWeb(dir, webTrip, 1024L * 1024)
        // Same name, size and date, other bytes: only the SHA-256 at the end can tell.
        val me = Peer(relay!!, JdkConnector(), saver = RoomSaver(FileFolder(dir)))
        val web = WebPeer(repo(), relay, me.session.host()!!, webTrip.replace(":22,", ":99,"))
        try {
            assertEquals("CHANGED big.bin", web.next("CHANGED"))
            me.received.get(60, TimeUnit.SECONDS)
            assertEquals(listOf(true to listOf("big.bin")), me.changed.toList())
            assertEquals(webTrip().drop(1), treeShas(dir))
            me.session.close()
        } finally {
            web.process.destroy()
        }
    }

    @Test
    fun foldersAndAnOlderWebsite() {
        assumeTrue(relay != null, "SFE_ROOM_RELAY not set")
        val web = WebPeer(repo(), relay!!, "host", "", old = true)
        try {
            val me = Peer(relay, JdkConnector())
            me.session.join(web.next("CODE").split(' ')[1])
            me.connected.get(30, TimeUnit.SECONDS)
            assertEquals(1, me.session.protocol)
            val note = "hi".toByteArray()
            assertThrows(IllegalArgumentException::class.java) { me.session.send(listOf(inFolders("note.txt", note, listOf("Box")))) }
            assertEquals(RoomSession.SendResult.SENT, me.session.send(listOf(outgoing("note.txt", note))))
            assertEquals("FILE note.txt 2 ${sha(note)}", web.next("FILE"))
            me.session.close()
        } finally {
            web.process.destroy()
        }
    }
}
