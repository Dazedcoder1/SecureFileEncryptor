package io.github.dazedcoder1.sfe.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class TarTest {
    private fun raw(name: String, type: Char, data: ByteArray = ByteArray(0)): ByteArray {
        val out = ByteArrayOutputStream()
        val h = Tar.entryHeader(name, data.size.toLong(), 0, type == '5')
        // rewrite the type flag and checksum of the last header block
        val last = h.size - Tar.BLOCK
        h[last + 156] = type.code.toByte()
        for (i in 148..155) h[last + i] = ' '.code.toByte()
        val block = h.copyOfRange(last, h.size)
        val sum = java.lang.Long.toOctalString(Tar.checksum(block)).padStart(6, '0') + "\u0000 "
        sum.toByteArray().copyInto(h, last + 148)
        out.write(h)
        out.write(data)
        out.write(ByteArray(Tar.padding(data.size.toLong())))
        return out.toByteArray()
    }

    @Test
    fun `paths that leave the folder are refused`() {
        for (bad in listOf("../evil.txt", "a/../../evil", "/etc/passwd", "C:/x")) {
            val tar = raw(bad, '0', "x".toByteArray()) + ByteArray(1024)
            assertFailsWith<CorruptedFileException>(bad) { TarReader(ByteArrayInputStream(tar)).next() }
        }
    }

    @Test
    fun `links and special files are skipped`() {
        val tar = raw("top/link", '2') + raw("top/dev", '3') + raw("top/ok.txt", '0', "hi".toByteArray()) + ByteArray(1024)
        val r = TarReader(ByteArrayInputStream(tar))
        val e = r.next()!!
        assertEquals(listOf("top", "ok.txt"), e.path)
        assertEquals("hi", r.data.readBytes().decodeToString())
        assertNull(r.next())
    }

    @Test
    fun `long and unicode names use PAX headers`() {
        val name = "top/" + "ü".repeat(80) + "/" + "y".repeat(150)
        val out = ByteArrayOutputStream()
        TarWriter(out).apply {
            file(name, 3, 0) { it.write("abc".toByteArray()) }
            finish()
        }
        val r = TarReader(ByteArrayInputStream(out.toByteArray()))
        assertEquals(name.split('/'), r.next()!!.path)
        assertEquals("abc", r.data.readBytes().decodeToString())
        assertNull(r.next())
    }
}
