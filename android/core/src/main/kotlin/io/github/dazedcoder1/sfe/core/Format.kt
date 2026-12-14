package io.github.dazedcoder1.sfe.core

import java.nio.ByteBuffer

/**
 * The .sfep container, format version 2 (4 when signed). See docs/FORMAT.md.
 *
 * HEADER (74 bytes, the associated data of every segment)
 *   magic 4 "SFEP" | version 1 | kdf_id 1 | time_cost 4 | memory 4 | parallelism 1
 *   salt 16 | nonce_prefix 7 | chunk_size 4 | commitment 32
 */
object Format {
    val MAGIC = byteArrayOf('S'.code.toByte(), 'F'.code.toByte(), 'E'.code.toByte(), 'P'.code.toByte())
    const val VERSION = 2
    const val LEGACY_VERSION = 1
    const val PUBKEY_VERSION = 3
    const val SIGNED_VERSION = 4 // version 2, signed
    const val SIGNED_PUBKEY_VERSION = 5 // version 3, signed
    val KNOWN_VERSIONS = setOf(LEGACY_VERSION, VERSION, PUBKEY_VERSION, SIGNED_VERSION, SIGNED_PUBKEY_VERSION)

    /** A signed file's last segment: kem_id 1 || public key 1216 || signing key 1984 || signature 3373. */
    const val SIGNATURE_SEGMENT_SIZE = 1 + Xwing.PUBLIC_KEY_SIZE + Sig.PUBLIC_KEY_SIZE + Sig.SIGNATURE_SIZE // 6574
    val SIGNED_FILE_DOMAIN = "SFEP signed file v1".toByteArray()

    fun isPubkey(version: Int) = version == PUBKEY_VERSION || version == SIGNED_PUBKEY_VERSION
    fun isSigned(version: Int) = version == SIGNED_VERSION || version == SIGNED_PUBKEY_VERSION

    /** What a signed file's signature covers ([contentHash] is SHA-512 over len(meta) || meta || content). */
    fun signedMessage(rawHeader: ByteArray, contentHash: ByteArray): ByteArray = SIGNED_FILE_DOMAIN + rawHeader + contentHash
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
        if (version !in KNOWN_VERSIONS) {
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
    val signed: Boolean = false,
) {
    fun pack(): ByteArray {
        val buf = ByteBuffer.allocate(Format.HEADER_SIZE) // big-endian by default
        buf.put(Format.MAGIC)
        buf.put((if (signed) Format.SIGNED_VERSION else Format.VERSION).toByte())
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
            if (version != Format.VERSION && version != Format.SIGNED_VERSION) {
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
            return Header(params, salt, prefix, chunk.toInt(), commitment, version == Format.SIGNED_VERSION)
        }
    }
}

/**
 * Public-key files, format version 3 (5 when signed). Same segments as v2; only the header differs:
 *
 *   magic 4 "SFEP" | version 1 (3 or 5) | kem_id 1 (1 = X-Wing) | nonce_prefix 7 | chunk_size 4 | count 2
 *   recipients count x (capsule 1120 || wrapped file key 48) | commitment 32
 *
 * The whole header is the segments' associated data; the first 19 bytes (the
 * prelude) are bound into every wrapped file key.
 */
class HeaderV3(
    val kemId: Int,
    val noncePrefix: ByteArray,
    val chunkSize: Int,
    val recipients: List<Recipient>,
    val commitment: ByteArray,
    val signed: Boolean = false,
) {
    class Recipient(val capsule: ByteArray, val wrappedKey: ByteArray)

    fun prelude(): ByteArray = prelude(kemId, noncePrefix, chunkSize, recipients.size, signed)

    fun pack(): ByteArray {
        val buf = ByteBuffer.allocate(PRELUDE_SIZE + recipients.size * RECIPIENT_SIZE + Kdf.COMMITMENT_SIZE)
        buf.put(prelude())
        recipients.forEach { buf.put(it.capsule).put(it.wrappedKey) }
        buf.put(commitment)
        return buf.array()
    }

    companion object {
        const val KEM_XWING = Keys.KEM_XWING
        const val KEM_NAME = "ML-KEM-768 + X25519 (X-Wing)"
        const val WRAPPED_KEY_SIZE = 32 + Format.TAG_SIZE
        const val RECIPIENT_SIZE = Xwing.CAPSULE_SIZE + WRAPPED_KEY_SIZE
        const val MAX_RECIPIENTS = 64
        const val PRELUDE_SIZE = 4 + 1 + 1 + Format.NONCE_PREFIX_SIZE + 4 + 2 // 19

        fun prelude(kemId: Int, noncePrefix: ByteArray, chunkSize: Int, count: Int, signed: Boolean = false): ByteArray =
            ByteBuffer.allocate(PRELUDE_SIZE)
                .put(Format.MAGIC).put((if (signed) Format.SIGNED_PUBKEY_VERSION else Format.PUBKEY_VERSION).toByte()).put(kemId.toByte())
                .put(noncePrefix).putInt(chunkSize).putShort(count.toShort())
                .array()

        /** Check the prelude; returns the number of recipients (the rest of the header follows it). */
        fun checkPrelude(prelude: ByteArray): Int {
            if (prelude.size != PRELUDE_SIZE) throw InvalidFileFormatException("The file is too short to be an encrypted file.")
            val buf = ByteBuffer.wrap(prelude)
            val magic = ByteArray(4).also { buf.get(it) }
            if (!magic.contentEquals(Format.MAGIC)) {
                throw InvalidFileFormatException("This is not a file encrypted by Secure File Encryptor.")
            }
            val version = buf.get().toInt() and 0xff
            if (!Format.isPubkey(version)) {
                throw UnsupportedVersionException(
                    "This file uses format version $version, which this version of the app cannot open.",
                )
            }
            if ((buf.get().toInt() and 0xff) != KEM_XWING) {
                throw UnsupportedVersionException("This file uses a kind of public-key encryption this app does not know.")
            }
            buf.position(buf.position() + Format.NONCE_PREFIX_SIZE)
            val chunk = buf.int.toLong() and 0xffffffffL
            if (chunk !in Format.MIN_CHUNK_SIZE..Format.MAX_CHUNK_SIZE) {
                throw InvalidFileFormatException("The file header is damaged (bad chunk size).")
            }
            val count = buf.short.toInt() and 0xffff
            if (count !in 1..MAX_RECIPIENTS) {
                throw InvalidFileFormatException("The file header is damaged (bad number of recipients).")
            }
            return count
        }

        fun sizeFor(count: Int) = PRELUDE_SIZE + count * RECIPIENT_SIZE + Kdf.COMMITMENT_SIZE

        /** Parse a whole v3 header (its exact bytes). */
        fun unpack(raw: ByteArray): HeaderV3 {
            if (raw.size < PRELUDE_SIZE) throw InvalidFileFormatException("The file is too short to be an encrypted file.")
            val count = checkPrelude(raw.copyOf(PRELUDE_SIZE))
            if (raw.size != sizeFor(count)) throw CorruptedFileException("The file is incomplete (it may have been cut off).")
            val buf = ByteBuffer.wrap(raw)
            buf.position(6)
            val prefix = ByteArray(Format.NONCE_PREFIX_SIZE).also { buf.get(it) }
            val chunk = buf.int
            buf.short
            val recipients = List(count) {
                Recipient(ByteArray(Xwing.CAPSULE_SIZE).also { buf.get(it) }, ByteArray(WRAPPED_KEY_SIZE).also { buf.get(it) })
            }
            val commitment = ByteArray(Kdf.COMMITMENT_SIZE).also { buf.get(it) }
            return HeaderV3(KEM_XWING, prefix, chunk, recipients, commitment, raw[4].toInt() == Format.SIGNED_PUBKEY_VERSION)
        }
    }
}
