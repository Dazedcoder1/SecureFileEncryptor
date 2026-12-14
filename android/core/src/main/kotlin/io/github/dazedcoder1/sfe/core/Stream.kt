package io.github.dazedcoder1.sfe.core

import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The STREAM construction over AES-256-GCM, as in sfe/core/stream.py.
 * Nonce = prefix (7) || counter (4, big-endian) || final flag (1).
 */
internal fun segmentNonce(prefix: ByteArray, counter: Long, final: Boolean): ByteArray {
    val n = ByteArray(12)
    prefix.copyInto(n, 0)
    n[7] = (counter ushr 24).toByte()
    n[8] = (counter ushr 16).toByte()
    n[9] = (counter ushr 8).toByte()
    n[10] = counter.toByte()
    n[11] = if (final) 1 else 0
    return n
}

private const val MAX_SEGMENTS = (1L shl 32) - 1

private fun gcm(): Cipher = Cipher.getInstance("AES/GCM/NoPadding")

class SegmentWriter(
    private val out: OutputStream,
    key: ByteArray,
    private val noncePrefix: ByteArray,
    private val aad: ByteArray,
) {
    private val key = SecretKeySpec(key, "AES")
    private val cipher = gcm()
    private var counter = 0L
    private var finished = false

    init {
        require(noncePrefix.size == Format.NONCE_PREFIX_SIZE) { "bad nonce prefix size" }
    }

    fun writeSegment(data: ByteArray, offset: Int, length: Int, final: Boolean) {
        check(!finished) { "stream already finished" }
        if (counter >= MAX_SEGMENTS) throw CorruptedFileException("The file is too large for this format.")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, segmentNonce(noncePrefix, counter, final)))
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(data, offset, length)
        val len = ct.size
        out.write(byteArrayOf((len ushr 24).toByte(), (len ushr 16).toByte(), (len ushr 8).toByte(), len.toByte()))
        out.write(ct)
        counter++
        finished = final
    }

    fun writeSegment(data: ByteArray, final: Boolean) = writeSegment(data, 0, data.size, final)
}

/**
 * Reads and authenticates segments. A segment is final exactly when nothing
 * follows it, so cutting a file short or appending to it fails authentication.
 */
class SegmentReader(
    private val input: InputStream,
    key: ByteArray,
    private val noncePrefix: ByteArray,
    private val aad: ByteArray,
    maxSegment: Int,
) {
    private val key = SecretKeySpec(key, "AES")
    private val cipher = gcm()
    private val max = maxSegment + Format.TAG_SIZE
    private var counter = 0L
    private var pending = NONE
    var finished = false
        private set

    private fun readExact(n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        if (n > 0 && pending != NONE) {
            if (pending < 0) throw cutOff()
            buf[0] = pending.toByte()
            pending = NONE
            off = 1
        }
        while (off < n) {
            val r = input.read(buf, off, n - off)
            if (r < 0) throw cutOff()
            off += r
        }
        return buf
    }

    private fun cutOff() = CorruptedFileException("The file is incomplete (it may have been cut off).")

    fun readSegment(maxSize: Int? = null): Pair<ByteArray, Boolean> {
        if (finished) throw CorruptedFileException("Unexpected data after the end of the encrypted content.")
        if (pending == NONE) pending = input.read()
        if (pending < 0) throw cutOff()
        val l = readExact(4)
        val length = ((l[0].toLong() and 0xff) shl 24) or ((l[1].toLong() and 0xff) shl 16) or
            ((l[2].toLong() and 0xff) shl 8) or (l[3].toLong() and 0xff)
        val limit = if (maxSize != null) maxSize + Format.TAG_SIZE else max
        if (length < Format.TAG_SIZE || length > limit) {
            throw CorruptedFileException("The file is damaged (invalid segment length).")
        }
        val ct = readExact(length.toInt())
        pending = input.read()
        val final = pending < 0
        val pt = try {
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, segmentNonce(noncePrefix, counter, final)))
            cipher.updateAAD(aad)
            cipher.doFinal(ct)
        } catch (e: AEADBadTagException) {
            throw CorruptedFileException("The file is damaged or was modified after it was encrypted.", e)
        }
        counter++
        finished = final
        return pt to final
    }

    fun readMetadata(): ByteArray {
        val (data, final) = readSegment(Format.MAX_METADATA_SIZE)
        if (final) throw CorruptedFileException("The file is damaged (no content after the metadata).")
        return data
    }

    private companion object {
        const val NONE = -2
    }
}

/**
 * Buffers plaintext and writes full segments; the last chunk is held back until [finish].
 * [hasher] sees all plaintext, for signed files.
 */
class EncryptingOutputStream(
    private val segments: SegmentWriter,
    private val chunkSize: Int,
    private val progress: ((Long) -> Unit)? = null,
    private val cancel: (() -> Boolean)? = null,
    private val hasher: MessageDigest? = null,
) : OutputStream() {
    private val buf = ByteArray(chunkSize)
    private var filled = 0
    var bytesWritten = 0L
        private set

    override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

    override fun write(b: ByteArray, off: Int, len: Int) {
        if (cancel?.invoke() == true) throw CancelledException()
        hasher?.update(b, off, len)
        var o = off
        var remaining = len
        while (remaining > 0) {
            if (filled == chunkSize) {
                // More data follows, so the buffered chunk is not the last one.
                segments.writeSegment(buf, 0, chunkSize, final = false)
                filled = 0
            }
            val n = minOf(remaining, chunkSize - filled)
            System.arraycopy(b, o, buf, filled, n)
            filled += n
            o += n
            remaining -= n
        }
        bytesWritten += len
        progress?.invoke(bytesWritten)
    }

    /** Write the last content segment. Signed files pass `final = false`: their signature comes after it. */
    fun finish(final: Boolean = true) {
        segments.writeSegment(buf, 0, filled, final = final)
        filled = 0
    }

    override fun close() {} // the caller owns the underlying stream
}

/**
 * Plaintext of the payload segments of a file. For a signed file ([hasher] given)
 * the final segment is the signature segment, not content: it is kept in
 * [signature], and the content is fed to [hasher] as it is read.
 */
class DecryptingInputStream(
    private val segments: SegmentReader,
    private val progress: ((Long) -> Unit)? = null,
    private val cancel: (() -> Boolean)? = null,
    private val hasher: MessageDigest? = null,
    private val chunkSize: Int? = null,
) : InputStream() {
    private var buf = ByteArray(0)
    private var pos = 0
    private var contentSegments = 0
    var signature: ByteArray? = null
        private set
    var bytesRead = 0L
        private set

    private fun fill(): Boolean {
        if (segments.finished) return false
        if (cancel?.invoke() == true) throw CancelledException()
        val (data, final) = segments.readSegment()
        if (hasher != null) {
            if (final) {
                if (contentSegments == 0) throw CorruptedFileException("The file is damaged (no content before the signature).")
                signature = data
                buf = ByteArray(0)
                pos = 0
                return false
            }
            if (chunkSize != null && data.size > chunkSize) throw CorruptedFileException("The file is damaged (invalid segment length).")
            contentSegments++
            hasher.update(data)
        }
        buf = data
        pos = 0
        bytesRead += buf.size
        progress?.invoke(bytesRead)
        return true
    }

    override fun read(): Int {
        while (pos >= buf.size) if (!fill()) return -1
        return buf[pos++].toInt() and 0xff
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        while (pos >= buf.size) if (!fill()) return -1
        val n = minOf(len, buf.size - pos)
        System.arraycopy(buf, pos, b, off, n)
        pos += n
        return n
    }

    /** Read and authenticate everything left, up to the final segment. */
    fun drain() {
        while (fill()) Unit
    }
}
