package io.github.dazedcoder1.sfe.core

import java.io.InputStream
import java.io.OutputStream

/**
 * A small POSIX (PAX) tar writer and a safe streaming reader for folders,
 * matching what Python's tarfile writes and reads (see web/src/core/tar.js).
 *
 * The writer emits ustar headers, with a PAX extended header whenever a name
 * is not plain ASCII or is too long, and owner names and ids cleared. The
 * reader returns regular files and folders only, and refuses absolute paths
 * and "..", like Python's "data" extraction filter.
 */
object Tar {
    const val BLOCK = 512
    private const val MAX_OCTAL_11 = 8589934591L // 8^11 - 1

    private fun writeString(h: ByteArray, offset: Int, length: Int, s: String) {
        val b = s.toByteArray(Charsets.UTF_8)
        b.copyInto(h, offset, 0, minOf(b.size, length))
    }

    private fun writeOctal(h: ByteArray, offset: Int, length: Int, value: Long) {
        val s = java.lang.Long.toOctalString(value).padStart(length - 1, '0')
        writeString(h, offset, length - 1, s)
        h[offset + length - 1] = 0
    }

    internal fun checksum(block: ByteArray): Long {
        var sum = 0L
        for (i in 0 until BLOCK) sum += if (i in 148..155) 32 else (block[i].toInt() and 0xff)
        return sum
    }

    private fun ustarHeader(name: String, size: Long, mode: Int, mtime: Long, type: Char): ByteArray {
        val h = ByteArray(BLOCK)
        writeString(h, 0, 100, name)
        writeOctal(h, 100, 8, mode.toLong())
        writeOctal(h, 108, 8, 0)
        writeOctal(h, 116, 8, 0)
        writeOctal(h, 124, 12, if (size <= MAX_OCTAL_11) size else 0)
        writeOctal(h, 136, 12, mtime.coerceIn(0, MAX_OCTAL_11))
        h[156] = type.code.toByte()
        writeString(h, 257, 6, "ustar\u0000")
        writeString(h, 263, 2, "00")
        writeOctal(h, 329, 8, 0)
        writeOctal(h, 337, 8, 0)
        val sum = checksum(h)
        writeString(h, 148, 8, java.lang.Long.toOctalString(sum).padStart(6, '0') + "\u0000 ")
        return h
    }

    private fun paxRecord(key: String, value: String): String {
        val body = " $key=$value\n"
        val bodyLen = body.toByteArray(Charsets.UTF_8).size
        var len = bodyLen + 1
        while (len.toString().length + bodyLen != len) len = len.toString().length + bodyLen
        return "$len$body"
    }

    private fun isPlainAscii(s: String) = s.all { it.code in 0x20..0x7e }

    /** Header blocks (PAX + ustar) for one entry; [name] uses "/" and folders end with "/". */
    fun entryHeader(name: String, size: Long, mtime: Long, isDir: Boolean): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val pax = StringBuilder()
        if (!isPlainAscii(name) || name.toByteArray(Charsets.UTF_8).size > 99) pax.append(paxRecord("path", name))
        if (size > MAX_OCTAL_11) pax.append(paxRecord("size", size.toString()))
        if (pax.isNotEmpty()) {
            val data = pax.toString().toByteArray(Charsets.UTF_8)
            out.write(ustarHeader("././@PaxHeader", data.size.toLong(), 0x1a4, mtime, 'x'))
            out.write(data)
            out.write(ByteArray(padding(data.size.toLong())))
        }
        val shortName = if (isPlainAscii(name)) name.take(99) else "entry"
        out.write(ustarHeader(shortName, if (isDir) 0 else size, if (isDir) 0x1ed else 0x1a4, mtime, if (isDir) '5' else '0'))
        return out.toByteArray()
    }

    fun padding(size: Long): Int = ((BLOCK - (size % BLOCK)) % BLOCK).toInt()

    /** Normalise a member name; throw if it would leave the destination. Empty result means "the root". */
    fun safeMemberPath(name: String): List<String> {
        val unsafe = { CorruptedFileException("The folder inside this file could not be unpacked safely.") }
        if (name.startsWith("/") || name.startsWith("\\") || Regex("^[A-Za-z]:").containsMatchIn(name)) throw unsafe()
        if (name.contains('\u0000')) throw unsafe()
        val parts = mutableListOf<String>()
        for (part in name.split('/')) {
            if (part.isEmpty() || part == ".") continue
            if (part == "..") throw unsafe()
            parts += part
        }
        return parts
    }
}

/** Writes a tar stream entry by entry. */
class TarWriter(private val out: OutputStream) {
    fun directory(path: String, mtime: Long) {
        out.write(Tar.entryHeader("$path/", 0, mtime, true))
    }

    /** Writes a file entry; [copy] must write exactly [size] bytes. */
    fun file(path: String, size: Long, mtime: Long, copy: (OutputStream) -> Unit) {
        out.write(Tar.entryHeader(path, size, mtime, false))
        val counting = CountingStream(out)
        copy(counting)
        if (counting.count != size) {
            throw java.io.IOException("$path changed size while it was being encrypted.")
        }
        out.write(ByteArray(Tar.padding(size)))
    }

    fun finish() {
        out.write(ByteArray(Tar.BLOCK * 2))
    }

    private class CountingStream(private val target: OutputStream) : OutputStream() {
        var count = 0L
        override fun write(b: Int) {
            target.write(b)
            count++
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            target.write(b, off, len)
            count += len
        }
    }
}

class TarEntry(val path: List<String>, val isDirectory: Boolean, val size: Long, val mtime: Long)

/**
 * Pull reader. Call [next] for each entry; while an entry is current, [data]
 * reads its contents. Links, devices and other special entries are skipped.
 */
class TarReader(private val input: InputStream) {
    private var remaining = 0L
    private var pad = 0
    private var done = false

    val data: InputStream = object : InputStream() {
        override fun read(): Int {
            if (remaining <= 0) return -1
            val b = input.read()
            if (b < 0) throw damaged()
            remaining--
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0) return -1
            val n = input.read(b, off, minOf(len.toLong(), remaining).toInt())
            if (n < 0) throw damaged()
            remaining -= n
            return n
        }
    }

    private fun damaged() = CorruptedFileException("The folder inside this file is damaged.")

    private fun skip(n: Long) {
        var left = n
        val scratch = ByteArray(64 * 1024)
        while (left > 0) {
            val r = input.read(scratch, 0, minOf(left, scratch.size.toLong()).toInt())
            if (r < 0) throw damaged()
            left -= r
        }
    }

    private fun readFully(n: Int): ByteArray {
        val b = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(b, off, n - off)
            if (r < 0) throw damaged()
            off += r
        }
        return b
    }

    private fun cString(b: ByteArray, offset: Int, length: Int): String {
        var end = offset
        while (end < offset + length && b[end] != 0.toByte()) end++
        return String(b, offset, end - offset, Charsets.UTF_8)
    }

    private fun parseNumber(b: ByteArray, offset: Int, length: Int): Long {
        if (b[offset].toInt() and 0x80 != 0) {
            var v = 0L
            for (i in 1 until length) v = (v shl 8) or (b[offset + i].toLong() and 0xff)
            return v
        }
        val s = cString(b, offset, length).trim()
        if (s.isEmpty()) return 0
        if (!s.all { it in '0'..'7' }) throw CorruptedFileException("The folder inside this file could not be unpacked safely.")
        return s.toLong(8)
    }

    private fun parsePax(data: ByteArray): Map<String, String> {
        val out = HashMap<String, String>()
        var pos = 0
        while (pos < data.size) {
            var sp = pos
            while (sp < data.size && data[sp] != ' '.code.toByte()) sp++
            if (sp >= data.size) break
            val len = String(data, pos, sp - pos, Charsets.US_ASCII).toIntOrNull()
            if (len == null || len <= 0 || pos + len > data.size || sp + 1 > pos + len - 1) {
                throw CorruptedFileException("The folder inside this file could not be unpacked safely.")
            }
            val rec = String(data, sp + 1, pos + len - 1 - (sp + 1), Charsets.UTF_8)
            val eq = rec.indexOf('=')
            if (eq > 0) out[rec.substring(0, eq)] = rec.substring(eq + 1)
            pos += len
        }
        return out
    }

    /** Next file or folder, or null at the end of the archive. */
    fun next(): TarEntry? {
        if (done) return null
        skip(remaining + pad)
        remaining = 0
        pad = 0
        var pax: Map<String, String> = emptyMap()
        var gnuName: String? = null
        while (true) {
            val block = readFully(Tar.BLOCK)
            if (block.all { it == 0.toByte() }) {
                done = true
                return null
            }
            val stored = parseNumber(block, 148, 8)
            var signed = 0L
            for (i in 0 until Tar.BLOCK) signed += if (i in 148..155) 32 else block[i].toLong()
            if (stored != Tar.checksum(block) && stored != signed) throw damaged()
            val type = if (block[156] == 0.toByte()) '0' else (block[156].toInt() and 0xff).toChar()
            var name = cString(block, 0, 100)
            if (cString(block, 257, 6).startsWith("ustar")) {
                val prefix = cString(block, 345, 155)
                if (prefix.isNotEmpty()) name = "$prefix/$name"
            }
            var size = parseNumber(block, 124, 12)
            var mtime = parseNumber(block, 136, 12)
            if (type != 'x' && type != 'g') {
                pax["path"]?.let { name = it } ?: gnuName?.let { name = it }
                pax["size"]?.let { size = it.toLongOrNull() ?: throw damaged() }
                pax["mtime"]?.let { v -> v.toDoubleOrNull()?.let { mtime = it.toLong() } }
            }
            if (size < 0) throw damaged()
            when (type) {
                'x', 'g', 'L' -> {
                    if (size > 1024 * 1024) throw damaged()
                    val data = readFully(size.toInt())
                    skip(Tar.padding(size).toLong())
                    when (type) {
                        'x' -> pax = parsePax(data)
                        'L' -> gnuName = cString(data, 0, data.size)
                    }
                    continue
                }
                '0', '7', '5' -> {
                    val isDir = type == '5'
                    val path = Tar.safeMemberPath(name)
                    val dataSize = if (isDir) 0 else size
                    remaining = dataSize
                    pad = Tar.padding(dataSize)
                    if (isDir && size > 0) {
                        // A folder entry carries no data; skip whatever is there.
                        remaining = 0
                        pad = 0
                        skip(size + Tar.padding(size))
                    }
                    if (path.isEmpty()) {
                        skip(remaining + pad)
                        remaining = 0
                        pad = 0
                        pax = emptyMap()
                        gnuName = null
                        continue
                    }
                    return TarEntry(path, isDir, dataSize, mtime)
                }
                else -> {
                    // Links, devices, fifos: never extracted.
                    skip(size + Tar.padding(size))
                    pax = emptyMap()
                    gnuName = null
                }
            }
        }
    }
}
