package io.github.dazedcoder1.sfe.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream
import java.security.MessageDigest

/** Cheap Argon2id settings so tests run fast. */
val FAST = KdfParams(Kdf.ARGON2ID, 1, 8 * 1024, 1)

fun sha(data: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

/** Deterministic bytes, the same generator as scripts/web_interop.py. */
fun content(size: Int, seed: Int): ByteArray {
    val out = ByteArrayOutputStream()
    var block = MessageDigest.getInstance("SHA-256").digest(seed.toString().toByteArray())
    while (out.size() < size) {
        block = MessageDigest.getInstance("SHA-256").digest(block)
        out.write(block)
    }
    return out.toByteArray().copyOf(size)
}

/** Decrypts into a real folder, like the desktop app. */
class DirSink(private val root: File) : DecryptSink {
    var top: File? = null
    var single: File? = null

    override fun file(name: String): OutputStream = FileOutputStream(File(root, name).also { single = it })

    override fun folder(name: String) {
        top = File(root, name).also { it.mkdirs() }
    }

    private fun resolve(path: List<String>): File {
        var f = top!!
        for (p in path) f = File(f, Names.safeFilename(p))
        return f
    }

    override fun folderDirectory(path: List<String>) {
        resolve(path).mkdirs()
    }

    override fun folderFile(path: List<String>): OutputStream {
        val f = resolve(path)
        f.parentFile.mkdirs()
        return FileOutputStream(f)
    }
}

fun encryptBytes(data: ByteArray, name: String = "a.bin", password: String = "correct horse battery staple", chunk: Int = 4096): ByteArray {
    val out = ByteArrayOutputStream()
    Engine.encryptFile(ByteArrayInputStream(data), data.size.toLong(), name, 1765500000.5, out, password, FAST, chunk)
    return out.toByteArray()
}

fun decryptBytes(file: ByteArray, password: String = "correct horse battery staple", sourceName: String = "x.sfep"): Pair<DecryptResult, ByteArray> {
    val dir = kotlin.io.path.createTempDirectory("sfe-test").toFile()
    try {
        val sink = DirSink(dir)
        val r = Engine.decrypt(ByteArrayInputStream(file), file.size.toLong(), sourceName, password, sink)
        return r to sink.single!!.readBytes()
    } finally {
        dir.deleteRecursively()
    }
}
