package io.github.dazedcoder1.sfe.core.rooms

import io.github.dazedcoder1.sfe.core.Json
import io.github.dazedcoder1.sfe.core.Names
import io.github.dazedcoder1.sfe.core.content
import io.github.dazedcoder1.sfe.core.sha
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/** A save folder on this computer's disk, like the app's folder through the Storage Access Framework. */
class FileFolder(val dir: File) : SaveFolder {
    private fun f(path: List<String>) = path.fold(dir) { d, p -> File(d, p) }
    override fun isDir(path: List<String>) = f(path).isDirectory
    override fun size(path: List<String>) = f(path).takeIf { it.isFile }?.length()
    override fun list(path: List<String>) = f(path).list()?.toList().orEmpty()
    override fun makeDir(path: List<String>) {
        check(f(path).mkdir()) { "could not make $path" }
    }
    override fun create(path: List<String>, type: String): OutputStream {
        check(f(path).createNewFile()) { "$path exists" }
        return FileOutputStream(f(path))
    }
    override fun append(path: List<String>, at: Long): OutputStream {
        RandomAccessFile(f(path), "rw").use { it.setLength(at) }
        return FileOutputStream(f(path), true)
    }
    override fun read(path: List<String>): InputStream = FileInputStream(f(path))
    override fun rename(path: List<String>, name: String) {
        check(f(path).renameTo(File(f(path).parentFile, name)))
    }
    override fun delete(path: List<String>) {
        f(path).delete()
    }
    override fun result(path: List<String>) = f(path)
}

/** Everything under [root], as "path size" lines, skipping the hidden record folder. */
fun tree(root: File): List<String> =
    root.walkTopDown().filter { it.isFile }.map { it.relativeTo(root).invariantSeparatorsPath to it.length() }
        .sortedBy { it.first }.map { "${it.first} ${it.second}" }.toList()

fun inFolders(name: String, data: ByteArray, folders: List<String>, mtime: Long? = 1_700_000_000) =
    RoomSession.Outgoing(name, data.size.toLong(), folders = folders, mtime = mtime) { ByteArrayInputStream(data) }

@Timeout(60)
class RoomFoldersTest {
    private val url = "https://relay.test"

    private fun pair(relay: FakeRelay = FakeRelay(), guestSaver: RoomSession.Saver? = null, guestMax: Int = RoomSession.PROTOCOL_MAX): Pair<Peer, Peer> {
        val host = Peer(url, relay)
        val guest = Peer(url, relay, maxProtocol = guestMax, saver = guestSaver)
        guest.session.join(host.session.host()!!)
        host.connected.get(10, TimeUnit.SECONDS)
        guest.connected.get(10, TimeUnit.SECONDS)
        return host to guest
    }

    private fun repo(): File {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, "tests/data/room-paths.json").exists()) dir = dir.parentFile
        return dir!!
    }

    @Test
    fun cleansFolderPathsLikeTheOtherApps() {
        val cases = (Json.parse(File(repo(), "tests/data/room-paths.json").readText()) as Map<*, *>)["cases"] as List<*>
        assertTrue(cases.size > 10)
        for (c in cases) {
            c as Map<*, *>
            assertEquals(c["out"], Names.safeFolders(c["in"] as String), "for ${c["in"]}")
        }
    }

    @Test
    fun checksWhereTheReceiverAsksToContinueFrom() {
        val files = listOf(inFolders("a", ByteArray(10), emptyList()), inFolders("b", ByteArray(0), emptyList()))
        fun from(vararg e: Pair<Any?, Any?>) = e.map { mapOf("i" to it.first, "bytes" to it.second) }
        assertEquals(emptyMap<Int, Long>(), RoomSession.startsFrom(null, files))
        assertEquals(mapOf(0 to 4L), RoomSession.startsFrom(from(0L to 4L), files))
        assertEquals(emptyMap<Int, Long>(), RoomSession.startsFrom(from(0L to 0L), files))
        assertNull(RoomSession.startsFrom(from(0L to 11L), files))
        assertNull(RoomSession.startsFrom(from(2L to 1L), files))
        assertNull(RoomSession.startsFrom(from(0L to 1L, 0L to 2L), files))
        assertNull(RoomSession.startsFrom(from(0L to -1L), files))
        assertNull(RoomSession.startsFrom(from(0.5 to 1L), files))
        assertNull(RoomSession.startsFrom(mapOf("i" to 0), files))
    }

    @Test
    fun sendsAFolderIntoANewFolderEachTime(@TempDir dir: File) {
        val saved = mutableListOf<String>()
        val saver = RoomSaver(FileFolder(dir)) { _, path -> saved += path.joinToString("/") }
        val (host, guest) = pair(guestSaver = saver)
        assertEquals(2, host.session.protocol)
        val trip = listOf(
            inFolders("a.jpg", content(200_000, 1), listOf("Trip", "Day 1")),
            inFolders("b.jpg", content(70_000, 2), listOf("Trip", "Day 1")),
            inFolders("notes.txt", "hi".toByteArray(), listOf("Trip")),
            inFolders("loose.txt", "x".toByteArray(), emptyList()),
        )
        assertEquals(RoomSession.SendResult.SENT, host.session.send(trip))
        guest.received.get(10, TimeUnit.SECONDS)
        assertEquals(listOf(listOf("Trip", "Day 1"), listOf("Trip", "Day 1"), listOf("Trip"), emptyList()), guest.offers.single().files.map { it.folders })
        assertEquals(1_700_000_000L, guest.offers.single().files[0].mtime)
        guest.received = CompletableFuture()
        assertEquals(RoomSession.SendResult.SENT, host.session.send(trip.take(1)))
        guest.received.get(10, TimeUnit.SECONDS)
        assertEquals(
            listOf("Trip (1)/Day 1/a.jpg 200000", "Trip/Day 1/a.jpg 200000", "Trip/Day 1/b.jpg 70000", "Trip/notes.txt 2", "loose.txt 1"),
            tree(dir),
        )
        assertEquals(sha(content(200_000, 1)), sha(File(dir, "Trip/Day 1/a.jpg").readBytes()))
        assertEquals(listOf("Trip/Day 1/a.jpg", "Trip/Day 1/b.jpg", "Trip/notes.txt", "loose.txt", "Trip (1)/Day 1/a.jpg"), saved)
        assertFalse(saver.unfinished().any)
        host.session.close()
    }

    @Test
    fun asksForAnUpdateBeforeSendingFoldersToAnOlderApp() {
        val (host, guest) = pair(guestMax = 1)
        assertEquals(1, host.session.protocol)
        val e = assertThrows<IllegalArgumentException> { host.session.send(listOf(inFolders("a.txt", "a".toByteArray(), listOf("Trip")))) }
        assertEquals("The other device needs an update to receive folders. Send the files on their own.", e.message)
        assertEquals(RoomSession.SendResult.SENT, host.session.send(listOf(inFolders("a.txt", "a".toByteArray(), emptyList()))))
        guest.received.get(10, TimeUnit.SECONDS)
        assertEquals(listOf("a.txt"), guest.files.map { it.first })
        assertNull(guest.offers.single().files.single().mtime)
        host.session.close()
    }

    @Test
    fun declinesAPathThatIsTooDeep() {
        val (host, guest) = pair()
        val deep = List(33) { "d$it" }
        assertEquals(RoomSession.SendResult.DECLINED, host.session.send(listOf(inFolders("a.txt", "a".toByteArray(), deep))))
        assertTrue(guest.offers.isEmpty())
        host.session.close()
    }

    /**
     * Sends [files] until the receiver has [after] bytes, then the receiver leaves the room.
     * The files must be bigger than [after] plus the sender's 4 MiB window, or the sender
     * can finish before the receiver leaves.
     */
    private fun interrupted(dir: File, files: List<RoomSession.Outgoing>, after: Long) {
        assertTrue(files.sumOf { it.size } > after + 6L * 1024 * 1024, "files too small to be cut off")
        val (host, guest) = pair(guestSaver = RoomSaver(FileFolder(dir)))
        var left = false
        guest.onProgress = {
            if (it.incoming && it.done >= after && !left) {
                left = true
                guest.session.close()
            }
        }
        assertEquals(RoomSession.SendResult.CANCELLED, host.session.send(files))
        assertTrue(left)
        host.closed.get(10, TimeUnit.SECONDS)
        guest.closed.get(10, TimeUnit.SECONDS)
    }

    @Test
    fun continuesAfterTheRoomClosed(@TempDir dir: File) {
        val first = content(300_000, 3)
        val big = content(12 * 1024 * 1024 + 11, 4)
        val files = listOf(inFolders("first.bin", first, listOf("Box")), inFolders("big.bin", big, listOf("Box", "In")))
        interrupted(dir, files, 5L * 1024 * 1024)
        val kept = RoomSaver(FileFolder(dir)).unfinished()
        assertEquals(Unfinished(2, 1, first.size + big.size.toLong(), kept.saved), kept)
        assertTrue(kept.saved > 4L * 1024 * 1024 && kept.saved < first.size + big.size, "saved ${kept.saved}")
        assertTrue(File(dir, RoomSaver.UNFINISHED).isDirectory)

        // The same files in a new room: only the rest of big.bin is sent.
        val saver = RoomSaver(FileFolder(dir))
        val (host, guest) = pair(guestSaver = saver)
        val progress = java.util.concurrent.CopyOnWriteArrayList<Long>()
        host.onProgress = { if (!it.incoming) progress += it.done }
        assertEquals(RoomSession.SendResult.SENT, host.session.send(files))
        guest.received.get(10, TimeUnit.SECONDS)
        // Data goes 64 KiB at a time, so a step of megabytes is the part that was already there.
        val steps = progress.zipWithNext { a, b -> b - a }
        assertTrue(steps.any { it > 4L * 1024 * 1024 }, "no big step in $progress")
        assertTrue(progress.size < (big.size - 4 * 1024 * 1024) / RoomSession.CHUNK + 10, "${progress.size} pieces sent")
        assertEquals(listOf("Box/In/big.bin ${big.size}", "Box/first.bin ${first.size}"), tree(dir))
        assertEquals(sha(big), sha(File(dir, "Box/In/big.bin").readBytes()))
        assertEquals(sha(first), sha(File(dir, "Box/first.bin").readBytes()))
        assertFalse(File(dir, RoomSaver.UNFINISHED).exists())
        assertTrue(guest.changed.isEmpty() && host.changed.isEmpty())
        host.session.close()
    }

    @Test
    fun saysWhenAFileChangedSinceLastTime(@TempDir dir: File) {
        val big = content(8 * 1024 * 1024, 5)
        interrupted(dir, listOf(inFolders("big.bin", big, emptyList()), inFolders("other.txt", "o".toByteArray(), emptyList())), 1024 * 1024)
        // Same size and date, different bytes near the start: only the SHA-256 can tell.
        val changed = big.copyOf().also { it[10] = (it[10] + 1).toByte() }
        val (host, guest) = pair(guestSaver = RoomSaver(FileFolder(dir)))
        assertEquals(RoomSession.SendResult.SENT, host.session.send(listOf(inFolders("big.bin", changed, emptyList()), inFolders("other.txt", "o".toByteArray(), emptyList()))))
        guest.received.get(10, TimeUnit.SECONDS)
        assertEquals(listOf(true to listOf("big.bin")), guest.changed.toList())
        assertEquals(listOf(false to listOf("big.bin")), host.changed.toList())
        assertEquals(listOf("other.txt 1"), tree(dir))
        host.session.close()
    }

    @Test
    fun aCancelOrDiscardKeepsNothing(@TempDir dir: File) {
        // Cancelled by the receiver: nothing kept.
        val (host, guest) = pair(guestSaver = RoomSaver(FileFolder(dir)))
        guest.onProgress = { if (it.incoming && it.done > 1024 * 1024) guest.session.cancel(it.id) }
        assertEquals(RoomSession.SendResult.CANCELLED, host.session.send(listOf(inFolders("big.bin", content(8 * 1024 * 1024, 6), listOf("F")))))
        Thread.sleep(200)
        assertEquals(emptyList<String>(), tree(dir))
        host.session.close()

        // Kept when the room closes, gone after Discard.
        interrupted(dir, listOf(inFolders("big.bin", content(8 * 1024 * 1024, 6), listOf("F"))), 1024 * 1024)
        val saver = RoomSaver(FileFolder(dir))
        assertTrue(saver.unfinished().any)
        saver.discard()
        assertFalse(saver.unfinished().any)
        assertEquals(emptyList<String>(), tree(dir))
    }

    @Test
    fun forgetsUnfinishedFilesAfterADay(@TempDir dir: File) {
        interrupted(dir, listOf(inFolders("big.bin", content(8 * 1024 * 1024, 7), emptyList())), 1024 * 1024)
        val later = RoomSaver(FileFolder(dir), now = { System.currentTimeMillis() + 23 * 3_600_000L })
        assertTrue(later.unfinished().any)
        val tooLate = RoomSaver(FileFolder(dir), now = { System.currentTimeMillis() + 25 * 3_600_000L })
        assertFalse(tooLate.unfinished().any)
        assertEquals(emptyList<String>(), tree(dir))
    }

    @Test
    fun startsOverWhereKeptFilesCannotBeWrittenAgain(@TempDir dir: File) {
        val big = content(8 * 1024 * 1024, 8)
        interrupted(dir, listOf(inFolders("big.bin", big, emptyList())), 1024 * 1024)
        val noAppend = object : SaveFolder by FileFolder(dir) {
            override val canContinue = false
        }
        val (host, guest) = pair(guestSaver = RoomSaver(noAppend))
        assertEquals(RoomSession.SendResult.SENT, host.session.send(listOf(inFolders("big.bin", big, emptyList()))))
        guest.received.get(10, TimeUnit.SECONDS)
        assertEquals(listOf("big.bin ${big.size}"), tree(dir))
        host.session.close()
    }
}
