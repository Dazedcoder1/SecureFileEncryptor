package io.github.dazedcoder1.sfe.core

import java.nio.ByteBuffer

/**
 * The .sfep container, format version 2. See docs/FORMAT.md.
 *
 * HEADER (74 bytes, the associated data of every segment)
 *   magic 4 "SFEP" | version 1 | kdf_id 1 | time_cost 4 | memory 4 | parallelism 1
 *   salt 16 | nonce_prefix 7 | chunk_size 4 | commitment 32
 */
object Format {
    val MAGIC = byteArrayOf('S'.code.toByte(), 'F'.code.toByte(), 'E'.code.toByte(), 'P'.code.toByte())
    const val VERSION = 2
    const val LEGACY_VERSION = 1
    const val EXTENSION = ".sfep"

    const val SALT_SIZE = 16
    const val NONCE_PREFIX_SIZE = 7
    const val TAG_SIZE = 16
    const val DEFAULT_CHUNK_SIZE = 1024 * 1024
    const val MIN_CHUNK_SIZE = 4 * 1024
    const val MAX_CHUNK_SIZE = 16 * 1024 * 1024
    const val MAX_METADATA_SIZE = 64 * 1024
    const val HEADER_SIZE = 4 + 1 + 1 + 4 + 4 + 1 + SALT_SIZE + NONCE_PREFIX_SIZE + 4 + Kdf.COMMITMENT_SIZE // 74

    /** Format version from the first 5 bytes of a file. */
    fun peekVersion(prefix: ByteArray): Int {
        if (prefix.size < 5 || !prefix.copyOfRange(0, 4).contentEquals(MAGIC)) {
            throw InvalidFileFormatException("This is not a file encrypted by Secure File Encryptor.")
        }
        val version = prefix[4].toInt() and 0xff
        if (version != LEGACY_VERSION && version != VERSION) {
            throw UnsupportedVersionException(
                "This file uses format version $version, which this version of the app cannot open.",
            )
        }
        return version
    }
}

class Header(
    val params: KdfParams,
    val salt: ByteArray,
    val noncePrefix: ByteArray,
    val chunkSize: Int,
    val commitment: ByteArray,
) {
    fun pack(): ByteArray {
        val buf = ByteBuffer.allocate(Format.HEADER_SIZE) // big-endian by default
        buf.put(Format.MAGIC)
        buf.put(Format.VERSION.toByte())
        buf.put(params.kdfId.toByte())
        buf.putInt(params.timeCost)
        buf.putInt(params.memory)
        buf.put(params.parallelism.toByte())
        buf.put(salt)
        buf.put(noncePrefix)
        buf.putInt(chunkSize)
        buf.put(commitment)
        return buf.array()
    }

    companion object {
        fun unpack(raw: ByteArray): Header {
            if (raw.size != Format.HEADER_SIZE) {
                throw InvalidFileFormatException("The file is too short to be an encrypted file.")
            }
            val buf = ByteBuffer.wrap(raw)
            val magic = ByteArray(4).also { buf.get(it) }
            if (!magic.contentEquals(Format.MAGIC)) {
                throw InvalidFileFormatException("This is not a file encrypted by Secure File Encryptor.")
            }
            val version = buf.get().toInt() and 0xff
            if (version != Format.VERSION) {
                throw UnsupportedVersionException(
                    "This file uses format version $version, which this version of the app cannot open.",
                )
            }
            val kdfId = buf.get().toInt() and 0xff
            val t = buf.int.toLong() and 0xffffffffL
            val m = buf.int.toLong() and 0xffffffffL
            val p = buf.get().toInt() and 0xff
            val salt = ByteArray(Format.SALT_SIZE).also { buf.get(it) }
            val prefix = ByteArray(Format.NONCE_PREFIX_SIZE).also { buf.get(it) }
            val chunk = buf.int.toLong() and 0xffffffffL
            val commitment = ByteArray(Kdf.COMMITMENT_SIZE).also { buf.get(it) }
            if (t > Int.MAX_VALUE || m > Int.MAX_VALUE) {
                if (kdfId != Kdf.ARGON2ID && kdfId != Kdf.SCRYPT) {
                    throw InvalidFileFormatException("The file uses an unknown key-derivation method.")
                }
                throw InvalidFileFormatException("The file's key-derivation settings are out of range.")
            }
            val params = KdfParams(kdfId, t.toInt(), m.toInt(), p)
            params.validate()
            if (chunk !in Format.MIN_CHUNK_SIZE..Format.MAX_CHUNK_SIZE) {
                throw InvalidFileFormatException("The file header is damaged (bad chunk size).")
            }
            return Header(params, salt, prefix, chunk.toInt(), commitment)
        }
    }
}
