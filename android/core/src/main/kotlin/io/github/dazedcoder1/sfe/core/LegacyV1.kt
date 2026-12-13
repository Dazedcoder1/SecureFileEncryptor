package io.github.dazedcoder1.sfe.core

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.params.KeyParameter
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Read-only support for files made by version 1.x of the app (see sfe/core/legacy_v1.py):
 * PBKDF2-HMAC-SHA256, a key check value, 4 MiB AES-GCM chunks, SHA-256 of the plaintext.
 */
object LegacyV1 {
    const val HEADER_SIZE = 85 // >4sBI16s4sQ16s32s
    private const val CHUNK = 4 * 1024 * 1024
    private const val TAG = 16
    private const val MAX_ITERATIONS = 10_000_000L

    private fun readFully(input: InputStream, n: Int): ByteArray? {
        val b = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(b, off, n - off)
            if (r < 0) return if (off == 0) null else b.copyOf(off)
            off += r
        }
        return b
    }

    fun iterations(header: ByteArray): Long {
        if (header.size != HEADER_SIZE) throw InvalidFileFormatException("The file is too short to be an encrypted file.")
        val it = ByteBuffer.wrap(header, 5, 4).int.toLong() and 0xffffffffL
        if (it < 1 || it > MAX_ITERATIONS) throw InvalidFileFormatException("The file header is damaged (bad iteration count).")
        return it
    }

    /** Decrypt a v1 file from [input] (positioned at 0) into [output]. Returns plaintext bytes written. */
    fun decrypt(
        input: InputStream,
        output: OutputStream,
        password: ByteArray,
        progress: ((Long) -> Unit)? = null,
        cancel: (() -> Boolean)? = null,
    ): Long {
        val header = readFully(input, HEADER_SIZE)?.takeIf { it.size == HEADER_SIZE }
            ?: throw InvalidFileFormatException("The file is too short to be an encrypted file.")
        val iterations = iterations(header)
        val buf = ByteBuffer.wrap(header)
        buf.position(9)
        val salt = ByteArray(16).also { buf.get(it) }
        val prefix = ByteArray(4).also { buf.get(it) }
        val total = buf.long
        val storedKcv = ByteArray(16).also { buf.get(it) }
        val storedHash = ByteArray(32).also { buf.get(it) }

        val gen = PKCS5S2ParametersGenerator(SHA256Digest())
        gen.init(password, salt, iterations.toInt())
        val material = (gen.generateDerivedParameters(48 * 8) as KeyParameter).key
        val key = material.copyOfRange(0, 32)
        val kcv = material.copyOfRange(32, 48)
        if (!MessageDigest.isEqual(kcv, storedKcv)) throw WrongPasswordException()

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val keySpec = SecretKeySpec(key, "AES")
        val digest = MessageDigest.getInstance("SHA-256")
        var written = 0L
        var index = 0L
        while (true) {
            if (cancel?.invoke() == true) throw CancelledException()
            val rawLen = readFully(input, 4) ?: break
            if (rawLen.size != 4) throw CorruptedFileException("The file is incomplete (it may have been cut off).")
            val length = ByteBuffer.wrap(rawLen).int.toLong() and 0xffffffffL
            if (length <= TAG || length > CHUNK + TAG) throw CorruptedFileException("The file is damaged (invalid segment length).")
            val ct = readFully(input, length.toInt())
            if (ct == null || ct.size != length.toInt()) throw CorruptedFileException("The file is incomplete (it may have been cut off).")
            val nonce = prefix + ByteBuffer.allocate(8).putLong(index).array()
            val pt = try {
                cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(128, nonce))
                cipher.updateAAD(header)
                cipher.doFinal(ct)
            } catch (e: AEADBadTagException) {
                throw CorruptedFileException("The file is damaged or was modified after it was encrypted.", e)
            }
            output.write(pt)
            digest.update(pt)
            written += pt.size
            index++
            progress?.invoke(written)
        }
        if (written != total || !MessageDigest.isEqual(digest.digest(), storedHash)) {
            throw CorruptedFileException("The file is incomplete or damaged.")
        }
        return written
    }
}
