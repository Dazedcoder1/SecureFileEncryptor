package io.github.dazedcoder1.sfe

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import io.github.dazedcoder1.sfe.core.DecryptSink
import io.github.dazedcoder1.sfe.core.FolderItem
import io.github.dazedcoder1.sfe.core.Names
import io.github.dazedcoder1.sfe.core.rooms.SaveFolder
import java.io.BufferedOutputStream
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.FilterOutputStream
import java.io.InputStream
import java.io.OutputStream

/** Reading picked files and folders, and writing results, through the Storage Access Framework. */
class Storage(context: Context) {
    val resolver: ContentResolver = context.applicationContext.contentResolver

    data class Picked(val uri: Uri, val name: String, val size: Long?, val mtimeMillis: Long?)

    data class Child(val docId: String, val name: String, val isDir: Boolean, val size: Long, val mtimeMillis: Long)

    fun describe(uri: Uri): Picked {
        var name: String? = null
        var size: Long? = null
        var mtime: Long? = null
        runCatching {
            resolver.query(uri, null, null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    c.getColumnIndex(OpenableColumns.DISPLAY_NAME).takeIf { it >= 0 && !c.isNull(it) }?.let { name = c.getString(it) }
                    c.getColumnIndex(OpenableColumns.SIZE).takeIf { it >= 0 && !c.isNull(it) }?.let { size = c.getLong(it) }
                    c.getColumnIndex(Document.COLUMN_LAST_MODIFIED).takeIf { it >= 0 && !c.isNull(it) }?.let { mtime = c.getLong(it) }
                }
            }
        }
        val fallback = uri.lastPathSegment?.substringAfterLast('/')?.substringAfterLast(':') ?: "file"
        return Picked(uri, name?.takeIf { it.isNotBlank() } ?: fallback, size, mtime)
    }

    fun open(uri: Uri): InputStream = resolver.openInputStream(uri) ?: throw FileNotFoundException("Could not open the file.")

    /** First bytes of a file, or an empty array if it cannot be read. */
    fun readPrefix(uri: Uri, n: Int): ByteArray = runCatching {
        open(uri).use { input ->
            val buf = ByteArray(n)
            var off = 0
            while (off < n) {
                val r = input.read(buf, off, n - off)
                if (r < 0) break
                off += r
            }
            buf.copyOf(off)
        }
    }.getOrDefault(ByteArray(0))

    /** Exact size, counting the bytes if the provider did not say. */
    fun sizeOf(uri: Uri): Long = describe(uri).size ?: open(uri).use { input ->
        var total = 0L
        val buf = ByteArray(256 * 1024)
        while (true) {
            val r = input.read(buf)
            if (r < 0) break
            total += r
        }
        total
    }

    // ------------------------------------------------------------------ trees
    fun rootDocId(tree: Uri): String = DocumentsContract.getTreeDocumentId(tree)

    fun rootDoc(tree: Uri): Uri = DocumentsContract.buildDocumentUriUsingTree(tree, rootDocId(tree))

    fun docUri(tree: Uri, docId: String): Uri = DocumentsContract.buildDocumentUriUsingTree(tree, docId)

    fun treeName(tree: Uri): String = describe(rootDoc(tree)).name

    /** A readable place for a folder: "Phone storage › Documents › Secure". */
    fun treeLabel(tree: Uri): String {
        val id = runCatching { rootDocId(tree) }.getOrNull() ?: return treeName(tree)
        val colon = id.indexOf(':')
        if (colon < 0) return treeName(tree)
        val volume = id.substring(0, colon)
        val path = id.substring(colon + 1)
        val where = if (volume == "primary") tr(R.string.phone_storage) else tr(R.string.sd_card)
        return if (tree.authority == "com.android.externalstorage.documents") {
            listOf(where).plus(path.split('/').filter { it.isNotEmpty() }).joinToString(" › ")
        } else {
            treeName(tree)
        }
    }

    fun children(tree: Uri, parentDocId: String): List<Child> {
        val uri = DocumentsContract.buildChildDocumentsUriUsingTree(tree, parentDocId)
        val cols = arrayOf(
            Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE,
            Document.COLUMN_SIZE, Document.COLUMN_LAST_MODIFIED,
        )
        val out = mutableListOf<Child>()
        resolver.query(uri, cols, null, null, null)?.use { c ->
            while (c.moveToNext()) {
                val mime = c.getString(2)
                out += Child(
                    docId = c.getString(0),
                    name = c.getString(1) ?: continue,
                    isDir = mime == Document.MIME_TYPE_DIR,
                    size = if (c.isNull(3)) 0 else c.getLong(3),
                    mtimeMillis = if (c.isNull(4)) 0 else c.getLong(4),
                )
            }
        }
        return out.sortedBy { it.name.lowercase() }
    }

    /** Everything under a picked folder, as paths relative to it. */
    fun walk(tree: Uri, cancel: () -> Boolean = { false }): List<FolderItem> {
        val out = mutableListOf<FolderItem>()
        fun visit(docId: String, prefix: String, depth: Int) {
            if (depth > 64) return
            for (child in children(tree, docId)) {
                if (cancel()) return
                val path = if (prefix.isEmpty()) child.name else "$prefix/${child.name}"
                if (child.isDir) {
                    out += FolderItem(path, true, mtimeSeconds = child.mtimeMillis / 1000)
                    visit(child.docId, path, depth + 1)
                } else {
                    val uri = docUri(tree, child.docId)
                    out += FolderItem(path, false, child.size, child.mtimeMillis / 1000) { open(uri) }
                }
            }
        }
        visit(rootDocId(tree), "", 0)
        return out
    }

    /** True if [inner] is the same folder as [outer] or inside it (same storage provider). */
    fun isInside(inner: Uri, outer: Uri): Boolean {
        if (inner.authority != outer.authority) return false
        val a = runCatching { rootDocId(inner) }.getOrNull() ?: return false
        val b = runCatching { rootDocId(outer) }.getOrNull() ?: return false
        return a == b || a.startsWith("$b/") || (b.endsWith(":") && a.startsWith(b))
    }

    // ------------------------------------------------------------------ writing
    fun names(tree: Uri, dirDoc: Uri): MutableSet<String> =
        children(tree, DocumentsContract.getDocumentId(dirDoc)).map { it.name }.toMutableSet()

    fun findChild(tree: Uri, dirDoc: Uri, name: String): Child? =
        children(tree, DocumentsContract.getDocumentId(dirDoc)).firstOrNull { it.name == name }

    fun mimeFor(name: String): String {
        val ext = name.substringAfterLast('.', "").lowercase()
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
    }

    fun createFile(dirDoc: Uri, name: String, mime: String = mimeFor(name)): Uri =
        DocumentsContract.createDocument(resolver, dirDoc, mime, name)
            ?: throw FileNotFoundException("Could not create $name in the save folder.")

    fun createDir(dirDoc: Uri, name: String): Uri =
        DocumentsContract.createDocument(resolver, dirDoc, Document.MIME_TYPE_DIR, name)
            ?: throw FileNotFoundException("Could not create the folder $name.")

    fun delete(uri: Uri) {
        runCatching { DocumentsContract.deleteDocument(resolver, uri) }
    }

    fun write(uri: Uri): OutputStream =
        BufferedOutputStream(
            resolver.openOutputStream(uri, "w") ?: throw FileNotFoundException("Could not write to the save folder."),
            256 * 1024,
        )

    /**
     * A new file in [dirDoc] called [name], or "name (1)" if taken. With
     * [replace], an existing file of that name is removed first.
     */
    fun newOutputFile(tree: Uri, dirDoc: Uri, name: String, replace: Boolean, mime: String = mimeFor(name)): Pair<Uri, String> {
        if (replace) findChild(tree, dirDoc, name)?.takeIf { !it.isDir }?.let { delete(docUri(tree, it.docId)) }
        val taken = names(tree, dirDoc)
        val finalName = Names.uniqueName(name) { it in taken }
        val uri = createFile(dirDoc, finalName, mime)
        return uri to describe(uri).name
    }
}

/** Writes decrypted output into the save folder; [rollback] removes everything it made. */
class SafSink(
    private val storage: Storage,
    private val tree: Uri,
    private val outDir: Uri,
    private val replace: Boolean,
) : DecryptSink {
    var created: Uri? = null
        private set
    var createdName: String? = null
        private set
    var isFolder = false
        private set
    private val dirs = HashMap<List<String>, Uri>()
    private val used = HashMap<Uri, MutableSet<String>>()

    override fun file(name: String): OutputStream {
        val (uri, actual) = storage.newOutputFile(tree, outDir, name, replace)
        created = uri
        createdName = actual
        return storage.write(uri)
    }

    override fun folder(name: String) {
        val taken = storage.names(tree, outDir)
        val finalName = Names.uniqueName(name) { it in taken }
        val uri = storage.createDir(outDir, finalName)
        created = uri
        createdName = storage.describe(uri).name
        isFolder = true
        dirs[emptyList()] = uri
        used[uri] = mutableSetOf()
    }

    private fun claim(parent: Uri, name: String): String {
        val set = used.getOrPut(parent) { mutableSetOf() }
        val n = Names.uniqueName(Names.safeFilename(name, "item")) { it in set }
        set += n
        return n
    }

    private fun ensureDir(path: List<String>): Uri {
        dirs[path]?.let { return it }
        val parent = ensureDir(path.dropLast(1))
        val uri = storage.createDir(parent, claim(parent, path.last()))
        dirs[path] = uri
        return uri
    }

    override fun folderDirectory(path: List<String>) {
        ensureDir(path)
    }

    override fun folderFile(path: List<String>): OutputStream {
        val parent = ensureDir(path.dropLast(1))
        val name = claim(parent, path.last())
        return storage.write(storage.createFile(parent, name))
    }

    fun rollback() {
        created?.let { storage.delete(it) }
        created = null
    }
}

/**
 * The save folder as rooms see it (core/rooms/RoomSaver.kt): files in folders,
 * kept parts of unfinished transfers, and their records.
 */
class SafFolder(private val storage: Storage, private val tree: Uri) : SaveFolder {
    // Folders are looked up often and only ever made, so their documents are remembered.
    private val dirs = HashMap<List<String>, Uri>()

    private fun child(path: List<String>): Storage.Child? {
        val parent = dir(path.dropLast(1)) ?: return null
        return storage.findChild(tree, parent, path.last())
    }

    private fun dir(path: List<String>): Uri? {
        if (path.isEmpty()) return storage.rootDoc(tree)
        dirs[path]?.let { return it }
        val c = child(path)?.takeIf { it.isDir } ?: return null
        return storage.docUri(tree, c.docId).also { dirs[path] = it }
    }

    private fun uri(path: List<String>): Uri =
        child(path)?.let { storage.docUri(tree, it.docId) } ?: throw FileNotFoundException("${path.last()} is missing from the save folder.")

    override fun isDir(path: List<String>) = dir(path) != null

    override fun size(path: List<String>) = child(path)?.takeIf { !it.isDir }?.size

    override fun list(path: List<String>) = dir(path)?.let { d -> storage.children(tree, DocumentsContract.getDocumentId(d)).map { it.name } }.orEmpty()

    override fun makeDir(path: List<String>) {
        val parent = dir(path.dropLast(1)) ?: throw FileNotFoundException("The save folder changed.")
        dirs[path] = storage.createDir(parent, path.last())
    }

    // Always as plain bytes: some storage adds an extension that matches the type to the name.
    override fun create(path: List<String>, type: String): OutputStream {
        val parent = dir(path.dropLast(1)) ?: throw FileNotFoundException("The save folder changed.")
        return storage.write(storage.createFile(parent, path.last(), "application/octet-stream"))
    }

    override fun append(path: List<String>, at: Long): OutputStream {
        val pfd = storage.resolver.openFileDescriptor(uri(path), "rw") ?: throw FileNotFoundException("Could not open the unfinished file.")
        val out = FileOutputStream(pfd.fileDescriptor)
        out.channel.truncate(at)
        out.channel.position(at)
        return BufferedOutputStream(object : FilterOutputStream(out) {
            override fun write(b: ByteArray, off: Int, len: Int) = out.write(b, off, len)
            override fun close() {
                try {
                    out.close()
                } finally {
                    pfd.close()
                }
            }
        }, 256 * 1024)
    }

    override fun read(path: List<String>): InputStream = storage.open(uri(path))

    override fun rename(path: List<String>, name: String) {
        DocumentsContract.renameDocument(storage.resolver, uri(path), name) ?: throw FileNotFoundException("Could not name ${path.last()} $name.")
    }

    override fun delete(path: List<String>) {
        child(path)?.let { storage.delete(storage.docUri(tree, it.docId)) }
        dirs.keys.removeAll { it.size >= path.size && it.subList(0, path.size) == path }
    }

    override fun result(path: List<String>): Any = uri(path)

    // Phone storage can write into a kept part again; other providers may only write new files.
    override val canContinue: Boolean get() = tree.authority == "com.android.externalstorage.documents"
}
