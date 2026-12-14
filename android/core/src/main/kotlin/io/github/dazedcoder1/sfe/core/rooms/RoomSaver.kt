package io.github.dazedcoder1.sfe.core.rooms

import io.github.dazedcoder1.sfe.core.Json
import io.github.dazedcoder1.sfe.core.Names
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

/**
 * The folder received files go into, addressed by paths below it, like
 * ["Trip", "Day 1", "a.jpg"]. The app backs it with the Storage Access
 * Framework; tests use java.io.File.
 */
interface SaveFolder {
    /** True if there is a folder at [path] ([] is the save folder itself). */
    fun isDir(path: List<String>): Boolean
    /** Size of the file at [path], or null if there is no such file. */
    fun size(path: List<String>): Long?
    /** Names in the folder at [path], or nothing if there is no such folder. */
    fun list(path: List<String>): List<String>
    /** A new folder; its parent exists. */
    fun makeDir(path: List<String>)
    /** A new file; its folder exists. */
    fun create(path: List<String>, type: String): OutputStream
    /** An existing file, cut to [at] bytes and written from there. */
    fun append(path: List<String>, at: Long): OutputStream
    fun read(path: List<String>): InputStream
    /** Give the file at [path] the name [name], in the same folder. */
    fun rename(path: List<String>, name: String)
    /** Delete a file, or an empty folder. */
    fun delete(path: List<String>)
    /** What the room reports for a saved file (a content Uri in the app). */
    fun result(path: List<String>): Any? = path
    /** False where a kept part can't be written to again: transfers then start over. */
    val canContinue: Boolean get() = true
}

/** What is kept from transfers that stopped part way. */
data class Unfinished(val files: Int, val arrived: Int, val size: Long, val saved: Long) {
    val any: Boolean get() = files > 0
}

/**
 * Saves received files into a [SaveFolder], inside the folders the sender
 * picked, and keeps an unfinished transfer for 24 hours so the same files can
 * continue in a new room (docs/ROOMS.md, "Protocol 2"). Matches
 * sfe/rooms/files.py: each file is written to a hidden `.sfe-….partial` file
 * and gets its name when it is complete; a record in `.sfe-unfinished` lists
 * what an unfinished transfer has.
 *
 * [onSaved] is told about each file once it is saved.
 */
class RoomSaver(
    private val root: SaveFolder,
    private val now: () -> Long = System::currentTimeMillis,
    private val onSaved: (file: RoomSession.IncomingFile, path: List<String>) -> Unit = { _, _ -> },
) : RoomSession.Saver {
    private class Entry(
        val folders: List<String>,
        val name: String,
        val size: Long,
        val mtime: Long?,
        var done: String? = null, // where it was saved, below the save folder
        var part: String? = null, // the hidden partial file
    ) {
        val key get() = listOf(folders, name, size, mtime)
    }

    private class Record(val path: List<String>, val created: Long, val tops: MutableMap<String, String>, val files: List<Entry>)

    private var offer: Long? = null
    private var entries: List<Entry> = emptyList()
    private var dirs = HashMap<String, List<String>>()
    private var resume = HashMap<Int, Pair<String, List<String>>>() // index -> ("done" | "part", path)
    private var from = HashMap<Int, Long>()
    private var record: Record? = null
    private var lastSave = 0L

    // ------------------------------------------------------------ records

    private fun rel(path: List<String>) = path.joinToString("/")

    /** [rel] as a path, if it is a plain relative path. */
    private fun inside(rel: String?): List<String>? {
        if (rel.isNullOrEmpty() || rel.length > 4096) return null
        val parts = rel.split('/')
        if (parts.any { it.isEmpty() || it == "." || it == ".." || '\\' in it || ':' in it }) return null
        return parts
    }

    private fun isPartial(path: List<String>) = path.last().let { it.startsWith(".sfe-") && it.endsWith(".partial") }

    private fun save(r: Record) {
        val files = r.files.map { e ->
            val f = linkedMapOf<String, Any?>("name" to e.name, "size" to e.size)
            if (e.folders.isNotEmpty()) f["folders"] = e.folders
            e.mtime?.let { f["mtime"] = it }
            e.done?.let { f["done"] = it }
            e.part?.let { f["part"] = it }
            f
        }
        val text = Json.obj("v" to 1, "created" to r.created, "tops" to r.tops.toMap(), "files" to files)
        if (!root.isDir(listOf(UNFINISHED))) root.makeDir(listOf(UNFINISHED))
        val name = r.path.last()
        val tmp = listOf(UNFINISHED, name.removeSuffix(".json") + ".tmp")
        if (root.size(tmp) != null) root.delete(tmp)
        root.create(tmp, "application/json").use { it.write(text.toByteArray(Charsets.UTF_8)) }
        if (root.size(r.path) != null) root.delete(r.path)
        root.rename(tmp, name)
    }

    private fun load(path: List<String>): Record? = runCatching {
        val m = root.read(path).use { Json.parse(String(it.readBytes(), Charsets.UTF_8)) } as Map<*, *>
        val tops = (m["tops"] as? Map<*, *>).orEmpty().entries.associate { (k, v) -> k.toString() to v.toString() }.toMutableMap()
        val files = (m["files"] as List<*>).map { f ->
            f as Map<*, *>
            Entry(
                (f["folders"] as? List<*>).orEmpty().map { it.toString() },
                f["name"] as String,
                (f["size"] as Number).toLong(),
                (f["mtime"] as? Number)?.toLong(),
                f["done"] as? String,
                f["part"] as? String,
            )
        }
        Record(path, (m["created"] as Number).toLong(), tops, files)
    }.getOrNull()

    private fun records(): List<Record> =
        root.list(listOf(UNFINISHED)).filter { it.endsWith(".json") }.sorted().mapNotNull { load(listOf(UNFINISHED, it)) }

    /** Delete a record and the partial files it lists. Finished files stay. */
    private fun drop(r: Record, keepParts: Set<String> = emptySet()) {
        for (e in r.files) {
            if (e.part == null || e.part in keepParts) continue
            val p = inside(e.part) ?: continue
            if (isPartial(p)) runCatching { root.delete(p) }
        }
        runCatching { root.delete(r.path) }
        if (root.list(listOf(UNFINISHED)).isEmpty()) runCatching { root.delete(listOf(UNFINISHED)) }
    }

    /** Delete unfinished transfers older than 24 hours. */
    fun clean() {
        val t = now()
        for (r in records()) if (t - r.created > KEEP_FOR_MS || r.created > t + 3_600_000) drop(r)
    }

    /** Transfers into this folder that stopped part way (old ones are cleaned first). */
    fun unfinished(): Unfinished {
        clean()
        var files = 0
        var arrived = 0
        var size = 0L
        var saved = 0L
        for (r in records()) for (e in r.files) {
            files++
            size += e.size
            if (e.done != null) {
                arrived++
                saved += e.size
            }
            inside(e.part)?.let { p -> root.size(p)?.let { saved += minOf(it, e.size) } }
        }
        return Unfinished(files, arrived, size, saved)
    }

    /** Delete every kept partial file and its record. Finished files stay. */
    fun discard() {
        for (r in records()) drop(r)
    }

    // ------------------------------------------------------------ the saver

    /** The folder a file goes into. A top folder is new, never one that was there already. */
    private fun folder(folders: List<String>): List<String> {
        if (folders.isEmpty()) return emptyList()
        val base = dirs.getOrPut(folders[0]) {
            val taken = root.list(emptyList()).toSet()
            val name = Names.uniqueName(folders[0]) { it in taken }
            root.makeDir(listOf(name))
            record?.tops?.put(folders[0], name)
            listOf(name)
        }
        var path = base
        for (part in folders.drop(1)) {
            path = path + part
            if (!root.isDir(path)) root.makeDir(path)
        }
        return path
    }

    override fun plan(offer: RoomSession.Offer): Map<Int, Long> {
        clean()
        this.offer = offer.id
        dirs = HashMap()
        resume = HashMap()
        from = HashMap()
        entries = offer.files.map { Entry(it.folders, it.name, it.size, it.mtime) }
        val wanted = HashMap<List<Any?>, Int>()
        entries.forEachIndexed { i, e -> if (e.mtime != null) wanted.putIfAbsent(e.key, i) }
        val best = records().map { r -> r to r.files.count { it.mtime != null && it.key in wanted } }
            .filter { it.second > 0 }.maxByOrNull { it.second }?.first
        val reused = HashSet<String>()
        if (best != null) {
            for ((top, name) in best.tops) {
                if ('/' !in name && inside(name) != null && root.isDir(listOf(name))) dirs[top] = listOf(name)
            }
            for (e in best.files) {
                val i = wanted[e.key] ?: continue
                if (i in resume) continue
                val done = inside(e.done)
                val part = inside(e.part)
                if (done != null && root.size(done) == e.size) {
                    resume[i] = "done" to done
                    from[i] = e.size
                    entries[i].done = e.done
                } else if (part != null && isPartial(part) && root.canContinue) {
                    var have = minOf(root.size(part) ?: 0, e.size)
                    have -= have % PIECE
                    if (have > 0) {
                        resume[i] = "part" to part
                        from[i] = have
                        entries[i].part = e.part
                        reused += e.part!!
                    }
                }
            }
            drop(best, reused)
        }
        record = Record(listOf(UNFINISHED, Names.randomHex(8) + ".json"), now(), dirs.mapValues { it.value[0] }.toMutableMap(), entries)
        if (reused.isNotEmpty()) save(record!!)
        return from.filterValues { it > 0 }
    }

    override fun open(offerId: Long, index: Int, file: RoomSession.IncomingFile, at: Long): RoomSession.Sink {
        if (offerId != offer) throw IOException("No transfer to save")
        val dir = folder(file.folders)
        val (kind, path) = resume.remove(index) ?: ("" to null)
        if (at != (from[index] ?: 0L)) throw IOException("Nothing kept to continue from")
        val name = Names.safeFilename(file.name, "file")
        val e = entries[index]
        val sink = when {
            kind == "done" && at == file.size -> Existing(path!!)
            kind == "part" -> Partial(dir, name, path!!, at)
            else -> Partial(dir, name, null, 0)
        }
        if (sink is Partial) {
            e.done = null
            e.part = rel(sink.partial)
        }
        val t = now()
        if (record != null && t - lastSave > 2000) {
            lastSave = t
            runCatching { save(record!!) }
        }
        return object : RoomSession.Sink by sink {
            override fun close(): Any? {
                val saved = sink.finish()
                e.part = null
                e.done = rel(saved)
                onSaved(file, saved)
                return root.result(saved)
            }
            override fun abort() {
                sink.abort()
                e.part = null
                e.done = null
            }
        }
    }

    override fun done(offerId: Long) {
        if (offerId == offer) record?.let { drop(it) }
        reset()
    }

    override fun stop(offerId: Long, keep: Boolean) {
        val r = record
        if (offerId != offer || r == null) return
        if (keep && entries.any { it.part != null || it.done != null }) runCatching { save(r) } else drop(r)
        reset()
    }

    private fun reset() {
        offer = null
        record = null
        resume = HashMap()
        from = HashMap()
    }

    // ------------------------------------------------------------ sinks

    private fun hashFile(path: List<String>, length: Long, digest: MessageDigest) {
        root.read(path).use { input ->
            val buf = ByteArray(1024 * 1024)
            var left = length
            while (left > 0) {
                val n = input.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
                if (n < 0) throw IOException("The unfinished file is shorter than expected")
                digest.update(buf, 0, n)
                left -= n
            }
        }
    }

    private interface Finishing : RoomSession.Sink {
        fun finish(): List<String>
        override fun close(): Any? = finish()
    }

    /** A file that arrived in full last time: only checked. */
    private inner class Existing(val path: List<String>) : Finishing {
        override fun hashKept(digest: MessageDigest) = hashFile(path, root.size(path) ?: 0, digest)
        override fun write(bytes: ByteArray, off: Int, len: Int) = throw IOException("This file arrived in full last time.")
        override fun finish() = path
        override fun abort() {} // left as it is
        override fun keep() {}
    }

    /** Written to a hidden partial file, which gets its name when complete. */
    private inner class Partial(val dir: List<String>, val name: String, kept: List<String>?, val at: Long) : Finishing {
        val partial: List<String> = kept ?: (dir + ".sfe-${Names.randomHex(8)}.partial")
        private var out: OutputStream? = if (kept == null) root.create(partial, "application/octet-stream") else null

        init {
            if (kept != null && (root.size(kept) ?: -1) < at) throw IOException("The unfinished file is shorter than expected")
        }

        private fun stream(): OutputStream = out ?: root.append(partial, at).also { out = it }

        override fun hashKept(digest: MessageDigest) {
            hashFile(partial, at, digest)
            stream()
        }

        override fun write(bytes: ByteArray, off: Int, len: Int) = stream().write(bytes, off, len)

        override fun finish(): List<String> {
            stream().close()
            out = null
            val taken = root.list(dir).toSet()
            val final = Names.uniqueName(name) { it in taken }
            root.rename(partial, final)
            return dir + final
        }

        override fun abort() {
            runCatching { out?.close() }
            out = null
            runCatching { root.delete(partial) }
        }

        override fun keep() {
            runCatching { out?.close() }
            out = null
        }
    }

    companion object {
        const val UNFINISHED = ".sfe-unfinished"
        const val KEEP_FOR_MS = 24 * 3_600_000L
        /** A kept part is continued from a whole number of these. */
        const val PIECE = 64 * 1024L
    }
}
