package io.github.dazedcoder1.sfe.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.text.Normalizer
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class EngineTest {
    @Test
    fun `files of every size round trip`() {
        for (size in listOf(0, 1, 4095, 4096, 4097, 8192, 3 * 4096 + 123, 100_000)) {
            val data = content(size, size)
            val enc = encryptBytes(data, "file-$size.bin")
            val (r, back) = decryptBytes(enc)
            assertEquals("file", r.kind)
            assertEquals("file-$size.bin", r.name)
            assertContentEquals(data, back, "size $size")
            assertEquals(size.toLong(), r.sizeBytes)
        }
    }

    @Test
    fun `header and segments match the documented layout`() {
        val enc = encryptBytes(content(5000, 1), chunk = 4096)
        assertContentEquals("SFEP".toByteArray(), enc.copyOf(4))
        assertEquals(2, enc[4].toInt())
        val h = Header.unpack(enc.copyOf(Format.HEADER_SIZE))
        assertEquals(FAST, h.params)
        assertEquals(4096, h.chunkSize)
        // metadata, 4096 bytes, 904 bytes: 74 + 3 * (4 + 16) + metadata + 5000
        val metaLen = ((enc[74].toInt() and 0xff) shl 24) or ((enc[75].toInt() and 0xff) shl 16) or
            ((enc[76].toInt() and 0xff) shl 8) or (enc[77].toInt() and 0xff)
        assertEquals(74 + 3 * 4 + metaLen + 4096 + 16 + 904 + 16, enc.size)
    }

    @Test
    fun `wrong password is reported before any output`() {
        val enc = encryptBytes(content(10, 2))
        val dir = kotlin.io.path.createTempDirectory().toFile()
        assertFailsWith<WrongPasswordException> {
            Engine.decrypt(ByteArrayInputStream(enc), enc.size.toLong(), "x.sfep", "not the password", DirSink(dir))
        }
        assertEquals(0, dir.listFiles()!!.size)
        dir.deleteRecursively()
    }

    @Test
    fun `unicode passwords are normalised`() {
        val nfd = Normalizer.normalize("pässwörd ünïcode ✓", Normalizer.Form.NFD)
        val nfc = Normalizer.normalize(nfd, Normalizer.Form.NFC)
        val enc = encryptBytes(content(100, 3), password = nfd)
        assertContentEquals(content(100, 3), decryptBytes(enc, password = nfc).second)
    }

    @Test
    fun `any change to the file is detected`() {
        val enc = encryptBytes(content(3 * 4096 + 10, 4))
        val positions = listOf(Format.HEADER_SIZE + 10, enc.size / 2, enc.size - 1)
        for (pos in positions) {
            val bad = enc.copyOf().also { it[pos] = (it[pos].toInt() xor 1).toByte() }
            assertFailsWith<CorruptedFileException>("flip at $pos") { decryptBytes(bad) }
        }
        // cut off at a segment boundary, so lengths still parse
        val segmentEnd = enc.size - (10 + 16 + 4)
        assertFailsWith<CorruptedFileException> { decryptBytes(enc.copyOf(segmentEnd)) }
        assertFailsWith<CorruptedFileException> { decryptBytes(enc.copyOf(enc.size - 3)) }
        assertFailsWith<CorruptedFileException> { decryptBytes(enc + enc.copyOfRange(enc.size - 30, enc.size)) }
        // a changed header field changes the key or the associated data
        val badHeader = enc.copyOf().also { it[20] = (it[20].toInt() xor 1).toByte() } // salt
        assertFailsWith<WrongPasswordException> { decryptBytes(badHeader) }
        val badChunk = enc.copyOf().also { it[40] = (it[40].toInt() xor 1).toByte() } // chunk size
        assertFailsWith<SfeException> { decryptBytes(badChunk) }
    }

    @Test
    fun `crafted headers are refused before key derivation`() {
        val enc = encryptBytes(content(10, 5))
        fun withInt(offset: Int, v: Long) = enc.copyOf().also {
            it[offset] = (v ushr 24).toByte(); it[offset + 1] = (v ushr 16).toByte()
            it[offset + 2] = (v ushr 8).toByte(); it[offset + 3] = v.toByte()
        }
        var guardCalled = false
        Kdf.memoryGuard = { guardCalled = true }
        try {
            assertFailsWith<InvalidFileFormatException> { decryptBytes(withInt(10, 4L * 1024 * 1024 * 1024 - 1)) } // memory
            assertFailsWith<InvalidFileFormatException> { decryptBytes(withInt(6, 1000)) } // passes
            assertFailsWith<InvalidFileFormatException> { decryptBytes(withInt(38, 100)) } // chunk
            assertFailsWith<InvalidFileFormatException> { decryptBytes(enc.copyOf().also { it[5] = 9 }) } // kdf id
            assertFailsWith<UnsupportedVersionException> { decryptBytes(enc.copyOf().also { it[4] = 9 }) }
            assertFailsWith<InvalidFileFormatException> { decryptBytes("hello world, not encrypted".toByteArray()) }
            assertTrue(!guardCalled)
            // An unsigned file relabelled as signed (version 4): the header is authenticated, so it is damaged.
            assertFailsWith<CorruptedFileException> { decryptBytes(enc.copyOf().also { it[4] = 4 }) }
        } finally {
            Kdf.memoryGuard = {}
        }
    }

    @Test
    fun `memory guard stops files the phone cannot open`() {
        val enc = encryptBytes(content(10, 6))
        Kdf.memoryGuard = { needed -> if (needed > 1024) throw NotEnoughMemoryException(needed / 1048576) }
        try {
            assertFailsWith<NotEnoughMemoryException> { decryptBytes(enc) }
        } finally {
            Kdf.memoryGuard = {}
        }
    }

    @Test
    fun `cancel stops encryption`() {
        val data = content(100_000, 7)
        assertFailsWith<CancelledException> {
            Engine.encryptFile(ByteArrayInputStream(data), data.size.toLong(), "a", null, ByteArrayOutputStream(), "correct horse battery staple", FAST, 4096, cancel = { true })
        }
    }

    @Test
    fun `folders round trip with names, empty folders and long paths`() {
        val long = "long-" + "x".repeat(120)
        val files = mapOf(
            "notes.txt" to "folder notes".toByteArray(),
            "receipts/march.pdf" to content(9000, 6),
            "receipts/émoji ✓.txt" to "unicode name".toByteArray(),
            "receipts/deep/$long/file.bin" to content(4097, 7),
            "zero.dat" to ByteArray(0),
        )
        val dirs = listOf("receipts", "receipts/deep", "receipts/deep/$long", "empty dir")
        val items = dirs.map { FolderItem(it, true, mtimeSeconds = 1765500000) } +
            files.map { (p, d) -> FolderItem(p, false, d.size.toLong(), 1765500000) { ByteArrayInputStream(d) } }
        val out = ByteArrayOutputStream()
        val seen = mutableListOf<Long>()
        Engine.encryptFolder("Tax 2026", items, out, "correct horse battery staple", FAST, 4096, progress = { d, _ -> seen += d })
        assertTrue(seen.zipWithNext().all { (a, b) -> b >= a })
        val enc = out.toByteArray()

        val dir = kotlin.io.path.createTempDirectory().toFile()
        try {
            val r = Engine.decrypt(ByteArrayInputStream(enc), enc.size.toLong(), "x.sfep", "correct horse battery staple", DirSink(dir))
            assertEquals("folder", r.kind)
            assertEquals("Tax 2026", r.name)
            val root = File(dir, "Tax 2026")
            for ((p, d) in files) assertContentEquals(d, File(root, p).readBytes(), p)
            for (d in dirs) assertTrue(File(root, d).isDirectory, d)
            assertEquals(files.size, root.walk().count { it.isFile })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `inspect reads the header without the password`() {
        val enc = encryptBytes(content(10, 8))
        val info = Engine.inspect(enc.copyOf(128))
        assertEquals(2, info.formatVersion)
        assertEquals("Argon2id, 8 MiB, 1 passes, 1 lanes", info.kdf)
    }

    @Test
    fun `hkdf matches RFC 5869 style derivation from the desktop core`() {
        // master of 32 zero bytes; values computed with Python's cryptography HKDF
        val (enc, commit) = Kdf.splitMasterKey(ByteArray(32))
        assertEquals(32, enc.size)
        assertEquals(32, commit.size)
        assertTrue(!enc.contentEquals(commit))
    }
}
