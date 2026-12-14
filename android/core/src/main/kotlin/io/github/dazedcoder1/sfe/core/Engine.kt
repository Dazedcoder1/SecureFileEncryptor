package io.github.dazedcoder1.sfe.core

import java.io.BufferedInputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** One entry of a folder to encrypt. [path] is relative to the folder, using "/" (no leading folder name). */
class FolderItem(
    val path: String,
    val isDirectory: Boolean,
    val size: Long = 0,
    val mtimeSeconds: Long = 0,
    val open: () -> InputStream = { throw UnsupportedOperationException() },
)

/** Where decrypted output goes. The app writes through the Storage Access Framework; tests use the file system. */
interface DecryptSink {
    /** A single decrypted file called [name]. */
    fun file(name: String): OutputStream

    /** Start the decrypted folder called [name]. */
    fun folder(name: String)

    /** A subfolder; [path] is relative to the folder from [folder]. */
    fun folderDirectory(path: List<String>)

    /** A file inside the folder; [path] is relative to the folder from [folder]. */
    fun folderFile(path: List<String>): OutputStream
}

data class Metadata(val kind: String, val name: String, val size: Long?, val files: Long?, val mtime: Double?)

/** [signer] is who signed the file (the signature was checked), for signed files (formats 4 and 5). */
data class DecryptResult(
    val kind: String,
    val name: String,
    val sizeBytes: Long,
    val formatVersion: Int,
    val signer: PublicKey? = null,
)

/**
 * [kdf] is the password hashing for password files, or the public-key method for key files (then [recipients] > 0).
 * [signed]: who signed it is inside the encryption.
 */
data class FileInfo(val formatVersion: Int, val kdf: String, val chunkSize: Int?, val recipients: Int = 0) {
    val isPublicKey: Boolean get() = Format.isPubkey(formatVersion)
    val signed: Boolean get() = Format.isSigned(formatVersion)
}

typealias Progress = (done: Long, total: Long) -> Unit

/** High-level encrypt / decrypt / inspect, the same as sfe/core/engine.py. */
object Engine {
    const val KIND_FILE = "file"
    const val KIND_FOLDER = "folder"
    const val FILE_KEY_SIZE = 32

    private val INFO_WRAP = "SFEP v3 file key wrap".toByteArray()
    private val INFO_ENC = "SFEP v3 encryption key".toByteArray()
    private val INFO_COMMIT = "SFEP v3 key commitment".toByteArray()
    private val ZERO_NONCE = ByteArray(12)

    private val random = SecureRandom()

    private fun randomBytes(n: Int) = ByteArray(n).also { random.nextBytes(it) }

    private fun newHeader(password: ByteArray, params: KdfParams, chunkSize: Int, signed: Boolean): Pair<Header, ByteArray> {
        require(chunkSize in Format.MIN_CHUNK_SIZE..Format.MAX_CHUNK_SIZE) { "chunk_size out of range" }
        val salt = randomBytes(Format.SALT_SIZE)
        val master = Kdf.deriveMasterKey(password, salt, params)
        val (encKey, commitment) = Kdf.splitMasterKey(master)
        return Header(params, salt, randomBytes(Format.NONCE_PREFIX_SIZE), chunkSize, commitment, signed) to encKey
    }

    /** Make a random file key and seal it to every recipient's public key (format v3). */
    internal fun newHeaderV3(recipients: List<PublicKey>, chunkSize: Int, signed: Boolean = false): Pair<HeaderV3, ByteArray> {
        require(chunkSize in Format.MIN_CHUNK_SIZE..Format.MAX_CHUNK_SIZE) { "chunk_size out of range" }
        val unique = LinkedHashMap<String, PublicKey>()
        for (r in recipients) unique.putIfAbsent(r.key.joinToString("") { "%02x".format(it) }, r)
        if (unique.isEmpty()) throw RecipientsException("Choose at least one person to encrypt for.")
        if (unique.size > HeaderV3.MAX_RECIPIENTS) {
            throw RecipientsException("A file can be encrypted for at most ${HeaderV3.MAX_RECIPIENTS} people.")
        }
        val fileKey = randomBytes(FILE_KEY_SIZE)
        val noncePrefix = randomBytes(Format.NONCE_PREFIX_SIZE)
        val prelude = HeaderV3.prelude(HeaderV3.KEM_XWING, noncePrefix, chunkSize, unique.size, signed)
        val stanzas = unique.values.map { pk ->
            val (shared, capsule) = Xwing.encapsulate(pk.key)
            // Each wrapping key comes from a fresh KEM secret and is used once, so a fixed nonce is safe.
            val wrapped = gcm(Cipher.ENCRYPT_MODE, Kdf.hkdf(shared, INFO_WRAP), prelude).doFinal(fileKey)
            HeaderV3.Recipient(capsule, wrapped)
        }
        val header = HeaderV3(HeaderV3.KEM_XWING, noncePrefix, chunkSize, stanzas, Kdf.hkdf(fileKey, INFO_COMMIT), signed)
        return header to Kdf.hkdf(fileKey, INFO_ENC)
    }

    private fun gcm(mode: Int, key: ByteArray, aad: ByteArray): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, ZERO_NONCE))
            updateAAD(aad)
        }

    /**
     * Find the recipient entry one of [identities] can open; return the file key.
     * Entries carry no key ids, so every entry is tried with every key. The file key
     * must also match the header's commitment, so every recipient sees the same content.
     */
    fun unwrapFileKey(header: HeaderV3, identities: List<PrivateKey>): ByteArray {
        val prelude = header.prelude()
        for (identity in identities) {
            for (stanza in header.recipients) {
                val shared = Xwing.decapsulate(identity.seed, stanza.capsule)
                val fileKey = try {
                    gcm(Cipher.DECRYPT_MODE, Kdf.hkdf(shared, INFO_WRAP), prelude).doFinal(stanza.wrappedKey)
                } catch (e: AEADBadTagException) {
                    continue
                }
                if (fileKey.size != FILE_KEY_SIZE || !MessageDigest.isEqual(Kdf.hkdf(fileKey, INFO_COMMIT), header.commitment)) {
                    throw CorruptedFileException("The file is damaged or was modified after it was encrypted.")
                }
                return fileKey
            }
        }
        if (identities.size == 1) throw NotRecipientException("This file was not encrypted for your key.")
        throw NotRecipientException("This file was not encrypted for any of your keys.")
    }

    /** SHA-512 over len(metadata) || metadata || content: the part of a signed file's message that grows. */
    private fun contentHasher(metadata: ByteArray): MessageDigest = MessageDigest.getInstance("SHA-512").apply {
        update(java.nio.ByteBuffer.allocate(4).putInt(metadata.size).array())
        update(metadata)
    }

    /** Parse a signature segment and verify it. Returns the signer's full public key. */
    private fun checkSignature(block: ByteArray?, rawHeader: ByteArray, contentHash: ByteArray): PublicKey {
        if (block == null || block.size != Format.SIGNATURE_SEGMENT_SIZE) throw CorruptedFileException("The file's signature is damaged.")
        if ((block[0].toInt() and 0xff) != Keys.KEM_XWING) {
            throw CorruptedFileException("This file is signed with a kind of key this app does not know.")
        }
        val end = 1 + Xwing.PUBLIC_KEY_SIZE
        val signer = PublicKey(block.copyOfRange(1, end), "", block.copyOfRange(end, end + Sig.PUBLIC_KEY_SIZE))
        val valid = try {
            Sig.verify(signer.signingKey!!, Format.signedMessage(rawHeader, contentHash), block.copyOfRange(block.size - Sig.SIGNATURE_SIZE, block.size))
        } catch (e: InvalidKeyException) {
            throw CorruptedFileException("The file's signature is damaged.", e)
        }
        if (!valid) throw CorruptedFileException("The file's signature does not match: it was changed after it was signed.")
        return signer
    }

    private fun encrypt(
        output: OutputStream,
        password: String?,
        recipients: List<PublicKey>,
        params: KdfParams,
        chunkSize: Int,
        metadata: String,
        total: Long,
        progress: Progress?,
        cancel: (() -> Boolean)?,
        signer: PrivateKey?,
        body: (OutputStream) -> Unit,
    ) {
        val signed = signer != null
        val (raw, noncePrefix, key) = if (recipients.isNotEmpty()) {
            require(password == null) { "give a password or recipients, not both" }
            val (header, key) = newHeaderV3(recipients, chunkSize, signed)
            Triple(header.pack(), header.noncePrefix, key)
        } else {
            require(!password.isNullOrEmpty()) { "give a password or recipients" }
            val (header, key) = newHeader(Passwords.toBytes(password), params, chunkSize, signed)
            Triple(header.pack(), header.noncePrefix, key)
        }
        val meta = metadata.toByteArray(Charsets.UTF_8)
        val hasher = if (signed) contentHasher(meta) else null
        output.write(raw)
        val segments = SegmentWriter(output, key, noncePrefix, raw)
        segments.writeSegment(meta, final = false)
        val writer = EncryptingOutputStream(segments, chunkSize, progress?.let { p -> { n: Long -> p(minOf(n, total), total) } }, cancel, hasher)
        body(writer)
        writer.finish(final = !signed)
        if (signer != null && hasher != null) {
            val signature = signer.sign(Format.signedMessage(raw, hasher.digest()))
            val block = byteArrayOf(Keys.KEM_XWING.toByte()) + signer.publicKey + signer.signingKey + signature
            segments.writeSegment(block, final = true)
        }
        output.flush()
        progress?.invoke(total, total)
    }

    /** Encrypt one file's bytes. [output] receives the whole .sfep file. */
    fun encryptFile(
        input: InputStream,
        size: Long,
        name: String,
        mtimeSeconds: Double?,
        output: OutputStream,
        password: String?,
        params: KdfParams = SecurityLevel.STANDARD.params,
        chunkSize: Int = Format.DEFAULT_CHUNK_SIZE,
        progress: Progress? = null,
        cancel: (() -> Boolean)? = null,
        recipients: List<PublicKey> = emptyList(),
        signer: PrivateKey? = null,
    ) {
        val meta = Json.obj(
            "v" to 1,
            "kind" to KIND_FILE,
            "name" to name,
            "size" to size,
            "mtime" to (mtimeSeconds ?: (System.currentTimeMillis() / 1000.0)),
        )
        encrypt(output, password, recipients, params, chunkSize, meta, size, progress, cancel, signer) { w ->
            val buf = ByteArray(chunkSize.coerceAtMost(1024 * 1024))
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                if (n > 0) w.write(buf, 0, n)
            }
        }
    }

    /**
     * Pack a folder into one encrypted file. [name] is the folder's name; [items]
     * are its contents. Names, sizes and layout are all inside the encryption.
     */
    fun encryptFolder(
        name: String,
        items: List<FolderItem>,
        output: OutputStream,
        password: String?,
        params: KdfParams = SecurityLevel.STANDARD.params,
        chunkSize: Int = Format.DEFAULT_CHUNK_SIZE,
        mtimeSeconds: Long = System.currentTimeMillis() / 1000,
        progress: Progress? = null,
        cancel: (() -> Boolean)? = null,
        recipients: List<PublicKey> = emptyList(),
        signer: PrivateKey? = null,
    ) {
        val files = items.count { !it.isDirectory }
        val size = items.filter { !it.isDirectory }.sumOf { it.size }
        val total = size + 1024L * (files + 1)
        val meta = Json.obj("v" to 1, "kind" to KIND_FOLDER, "name" to name, "files" to files, "size" to size)
        encrypt(output, password, recipients, params, chunkSize, meta, total, progress, cancel, signer) { w ->
            val tar = TarWriter(w)
            tar.directory(name, mtimeSeconds)
            val buf = ByteArray(256 * 1024)
            for (item in items) {
                val path = "$name/${item.path}"
                if (item.isDirectory) {
                    tar.directory(path, item.mtimeSeconds)
                } else {
                    tar.file(path, item.size, item.mtimeSeconds) { out ->
                        item.open().use { input ->
                            while (true) {
                                val n = input.read(buf)
                                if (n < 0) break
                                out.write(buf, 0, n)
                            }
                        }
                    }
                }
            }
            tar.finish()
        }
    }

    /** An opened file: the segment reader positioned after the metadata; [hasher] is set for signed files. */
    private class Opened(
        val segments: SegmentReader,
        val meta: Metadata,
        val rawHeader: ByteArray,
        val chunkSize: Int,
        val hasher: MessageDigest?,
    )

    private fun segmentLimit(chunkSize: Int, signed: Boolean) =
        if (signed) maxOf(chunkSize, Format.SIGNATURE_SEGMENT_SIZE) else chunkSize

    /** Read the header and check the password. */
    private fun openV2(input: InputStream, password: ByteArray): Opened {
        val raw = readExactly(input, Format.HEADER_SIZE)
        val header = Header.unpack(raw)
        val master = Kdf.deriveMasterKey(password, header.salt, header.params)
        val (key, commitment) = Kdf.splitMasterKey(master)
        if (!MessageDigest.isEqual(commitment, header.commitment)) throw WrongPasswordException()
        val segments = SegmentReader(input, key, header.noncePrefix, raw, segmentLimit(header.chunkSize, header.signed))
        return readMetadata(segments, raw, header.chunkSize, header.signed)
    }

    private fun readMetadata(segments: SegmentReader, raw: ByteArray, chunkSize: Int, signed: Boolean): Opened {
        val bytes = segments.readMetadata()
        val meta = try {
            Json.parseMetadata(String(bytes, Charsets.UTF_8))
        } catch (e: IllegalArgumentException) {
            throw CorruptedFileException("The file's metadata is damaged.", e)
        }
        if (meta.kind != KIND_FILE && meta.kind != KIND_FOLDER) throw CorruptedFileException("The file's metadata is damaged.")
        return Opened(segments, meta, raw, chunkSize, if (signed) contentHasher(bytes) else null)
    }

    private fun wrongModePassword() =
        WrongModeException("This file was locked with a password, not a key. Enter its password to open it.")

    private fun openV3(input: InputStream, identities: (() -> List<PrivateKey>)?): Opened {
        val prelude = readExactly(input, HeaderV3.PRELUDE_SIZE)
        val count = HeaderV3.checkPrelude(prelude)
        val rest = ByteArray(HeaderV3.sizeFor(count) - HeaderV3.PRELUDE_SIZE)
        var off = 0
        while (off < rest.size) {
            val r = input.read(rest, off, rest.size - off)
            if (r < 0) throw CorruptedFileException("The file is incomplete (it may have been cut off).")
            off += r
        }
        val raw = prelude + rest
        val header = HeaderV3.unpack(raw)
        if (identities == null) {
            throw WrongModeException(
                "This file was encrypted for a public key, so it opens with the matching private key, not a password.",
            )
        }
        val keys = identities()
        if (keys.isEmpty()) throw NotRecipientException("This file was encrypted for a public key. Create or import your key first.")
        val fileKey = unwrapFileKey(header, keys)
        val limit = segmentLimit(header.chunkSize, header.signed)
        val segments = SegmentReader(input, Kdf.hkdf(fileKey, INFO_ENC), header.noncePrefix, raw, limit)
        return readMetadata(segments, raw, header.chunkSize, header.signed)
    }

    private fun readExactly(input: InputStream, n: Int): ByteArray {
        val b = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(b, off, n - off)
            if (r < 0) throw InvalidFileFormatException("The file is too short to be an encrypted file.")
            off += r
        }
        return b
    }

    /**
     * Decrypt [input] (a whole .sfep file of [totalSize] bytes, called [sourceName])
     * into [sink]. The caller removes what the sink created if this throws.
     */
    fun decrypt(
        input: InputStream,
        totalSize: Long,
        sourceName: String,
        password: String?,
        sink: DecryptSink,
        progress: Progress? = null,
        cancel: (() -> Boolean)? = null,
        identities: (() -> List<PrivateKey>)? = null,
    ): DecryptResult {
        val stream = BufferedInputStream(input, 256 * 1024)
        stream.mark(8)
        val version = Format.peekVersion(readExactly(stream, 5))
        stream.reset()
        val pubkey = Format.isPubkey(version)
        val pw = if (pubkey || password.isNullOrEmpty()) null else Passwords.toBytes(password)
        if (!pubkey && pw == null) throw wrongModePassword()
        val onBytes = progress?.let { p -> { n: Long -> p(minOf(n, totalSize), totalSize) } }
        val result = if (version == Format.LEGACY_VERSION) {
            val name = Names.safeFilename(Names.legacyOriginalName(sourceName))
            // Check the password before creating any output.
            val header = readExactly(stream.also { it.mark(LegacyV1.HEADER_SIZE + 1) }, LegacyV1.HEADER_SIZE)
            LegacyV1.iterations(header)
            stream.reset()
            var out: OutputStream? = null
            val lazyOut = object : OutputStream() {
                private fun target() = out ?: sink.file(name).also { out = it }
                override fun write(b: Int) = target().write(b)
                override fun write(b: ByteArray, off: Int, len: Int) = target().write(b, off, len)
            }
            val size = LegacyV1.decrypt(stream, lazyOut, pw!!, onBytes, cancel)
            (out ?: sink.file(name)).close()
            DecryptResult(KIND_FILE, name, size, version)
        } else {
            val opened = if (pubkey) openV3(stream, identities) else openV2(stream, pw!!)
            val meta = opened.meta
            val name = Names.safeFilename(meta.name)
            val reader = DecryptingInputStream(opened.segments, onBytes, cancel, opened.hasher, opened.chunkSize)
            val checkSignature = {
                opened.hasher?.let { checkSignature(reader.signature, opened.rawHeader, it.digest()) }
            }
            if (meta.kind == KIND_FILE) {
                var size = 0L
                var signer: PublicKey? = null
                sink.file(name).use { out ->
                    val buf = ByteArray(1024 * 1024)
                    while (true) {
                        val n = reader.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                        size += n
                    }
                    signer = checkSignature() // before the file is closed; the caller removes it if this throws
                }
                DecryptResult(KIND_FILE, name, size, version, signer)
            } else {
                var started = false
                val tar = TarReader(reader)
                val buf = ByteArray(256 * 1024)
                while (true) {
                    val entry = tar.next() ?: break
                    val top = entry.path.first()
                    if (top != meta.name && top != name) continue // outside the folder: ignored, as on desktop
                    if (!started) {
                        sink.folder(name)
                        started = true
                    }
                    val rel = entry.path.drop(1)
                    if (entry.isDirectory) {
                        if (rel.isNotEmpty()) sink.folderDirectory(rel)
                    } else if (rel.isNotEmpty()) {
                        sink.folderFile(rel).use { out ->
                            while (true) {
                                val n = tar.data.read(buf)
                                if (n < 0) break
                                out.write(buf, 0, n)
                            }
                        }
                    }
                }
                reader.drain()
                val signer = checkSignature()
                if (!started) throw CorruptedFileException("The folder inside this file is damaged.")
                DecryptResult(KIND_FOLDER, name, meta.size ?: 0, version, signer)
            }
        }
        progress?.invoke(totalSize, totalSize)
        return result
    }

    /** Describe an encrypted file from its first bytes, without the password. */
    fun inspect(prefix: ByteArray): FileInfo {
        val version = Format.peekVersion(prefix)
        return if (version == Format.LEGACY_VERSION) {
            val it = LegacyV1.iterations(prefix.copyOf(LegacyV1.HEADER_SIZE).takeIf { prefix.size >= LegacyV1.HEADER_SIZE }
                ?: throw InvalidFileFormatException("The file is too short to be an encrypted file."))
            FileInfo(version, "PBKDF2-HMAC-SHA256, %,d iterations".format(it), null)
        } else if (Format.isPubkey(version)) {
            val count = HeaderV3.checkPrelude(
                prefix.copyOf(HeaderV3.PRELUDE_SIZE).takeIf { prefix.size >= HeaderV3.PRELUDE_SIZE }
                    ?: throw InvalidFileFormatException("The file is too short to be an encrypted file."),
            )
            val chunk = java.nio.ByteBuffer.wrap(prefix, 13, 4).int
            FileInfo(version, HeaderV3.KEM_NAME, chunk, count)
        } else {
            if (prefix.size < Format.HEADER_SIZE) throw InvalidFileFormatException("The file is too short to be an encrypted file.")
            val header = Header.unpack(prefix.copyOf(Format.HEADER_SIZE))
            FileInfo(version, header.params.describe(), header.chunkSize)
        }
    }
}
