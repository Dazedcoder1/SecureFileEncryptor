package io.github.dazedcoder1.sfe.core

import java.io.BufferedInputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.security.SecureRandom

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

data class DecryptResult(val kind: String, val name: String, val sizeBytes: Long, val formatVersion: Int)

data class FileInfo(val formatVersion: Int, val kdf: String, val chunkSize: Int?)

typealias Progress = (done: Long, total: Long) -> Unit

/** High-level encrypt / decrypt / inspect, the same as sfe/core/engine.py. */
object Engine {
    const val KIND_FILE = "file"
    const val KIND_FOLDER = "folder"

    private val random = SecureRandom()

    private fun randomBytes(n: Int) = ByteArray(n).also { random.nextBytes(it) }

    private fun newHeader(password: ByteArray, params: KdfParams, chunkSize: Int): Pair<Header, ByteArray> {
        require(chunkSize in Format.MIN_CHUNK_SIZE..Format.MAX_CHUNK_SIZE) { "chunk_size out of range" }
        val salt = randomBytes(Format.SALT_SIZE)
        val master = Kdf.deriveMasterKey(password, salt, params)
        val (encKey, commitment) = Kdf.splitMasterKey(master)
        return Header(params, salt, randomBytes(Format.NONCE_PREFIX_SIZE), chunkSize, commitment) to encKey
    }

    private fun encrypt(
        output: OutputStream,
        password: String,
        params: KdfParams,
        chunkSize: Int,
        metadata: String,
        total: Long,
        progress: Progress?,
        cancel: (() -> Boolean)?,
        body: (OutputStream) -> Unit,
    ) {
        val (header, key) = newHeader(Passwords.toBytes(password), params, chunkSize)
        val raw = header.pack()
        output.write(raw)
        val segments = SegmentWriter(output, key, header.noncePrefix, raw)
        segments.writeSegment(metadata.toByteArray(Charsets.UTF_8), final = false)
        val writer = EncryptingOutputStream(segments, chunkSize, progress?.let { p -> { n: Long -> p(minOf(n, total), total) } }, cancel)
        body(writer)
        writer.finish()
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
        password: String,
        params: KdfParams = SecurityLevel.STANDARD.params,
        chunkSize: Int = Format.DEFAULT_CHUNK_SIZE,
        progress: Progress? = null,
        cancel: (() -> Boolean)? = null,
    ) {
        val meta = Json.obj(
            "v" to 1,
            "kind" to KIND_FILE,
            "name" to name,
            "size" to size,
            "mtime" to (mtimeSeconds ?: (System.currentTimeMillis() / 1000.0)),
        )
        encrypt(output, password, params, chunkSize, meta, size, progress, cancel) { w ->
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
        password: String,
        params: KdfParams = SecurityLevel.STANDARD.params,
        chunkSize: Int = Format.DEFAULT_CHUNK_SIZE,
        mtimeSeconds: Long = System.currentTimeMillis() / 1000,
        progress: Progress? = null,
        cancel: (() -> Boolean)? = null,
    ) {
        val files = items.count { !it.isDirectory }
        val size = items.filter { !it.isDirectory }.sumOf { it.size }
        val total = size + 1024L * (files + 1)
        val meta = Json.obj("v" to 1, "kind" to KIND_FOLDER, "name" to name, "files" to files, "size" to size)
        encrypt(output, password, params, chunkSize, meta, total, progress, cancel) { w ->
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

    /** Read the header and check the password; returns the segment reader positioned after the metadata. */
    private fun openV2(input: InputStream, password: ByteArray): Pair<SegmentReader, Metadata> {
        val raw = readExactly(input, Format.HEADER_SIZE)
        val header = Header.unpack(raw)
        val master = Kdf.deriveMasterKey(password, header.salt, header.params)
        val (key, commitment) = Kdf.splitMasterKey(master)
        if (!MessageDigest.isEqual(commitment, header.commitment)) throw WrongPasswordException()
        val segments = SegmentReader(input, key, header.noncePrefix, raw, header.chunkSize)
        val meta = try {
            Json.parseMetadata(String(segments.readMetadata(), Charsets.UTF_8))
        } catch (e: IllegalArgumentException) {
            throw CorruptedFileException("The file's metadata is damaged.", e)
        }
        if (meta.kind != KIND_FILE && meta.kind != KIND_FOLDER) throw CorruptedFileException("The file's metadata is damaged.")
        return segments to meta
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
        password: String,
        sink: DecryptSink,
        progress: Progress? = null,
        cancel: (() -> Boolean)? = null,
    ): DecryptResult {
        val stream = BufferedInputStream(input, 256 * 1024)
        stream.mark(8)
        val version = Format.peekVersion(readExactly(stream, 5))
        stream.reset()
        val pw = Passwords.toBytes(password)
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
            val size = LegacyV1.decrypt(stream, lazyOut, pw, onBytes, cancel)
            (out ?: sink.file(name)).close()
            DecryptResult(KIND_FILE, name, size, version)
        } else {
            val (segments, meta) = openV2(stream, pw)
            val name = Names.safeFilename(meta.name)
            val reader = DecryptingInputStream(segments, onBytes, cancel)
            if (meta.kind == KIND_FILE) {
                var size = 0L
                sink.file(name).use { out ->
                    val buf = ByteArray(1024 * 1024)
                    while (true) {
                        val n = reader.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                        size += n
                    }
                }
                DecryptResult(KIND_FILE, name, size, version)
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
                if (!started) throw CorruptedFileException("The folder inside this file is damaged.")
                DecryptResult(KIND_FOLDER, name, meta.size ?: 0, version)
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
        } else {
            if (prefix.size < Format.HEADER_SIZE) throw InvalidFileFormatException("The file is too short to be an encrypted file.")
            val header = Header.unpack(prefix.copyOf(Format.HEADER_SIZE))
            FileInfo(version, header.params.describe(), header.chunkSize)
        }
    }
}
