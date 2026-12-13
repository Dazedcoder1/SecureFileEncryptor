package io.github.dazedcoder1.sfe.core

import java.security.SecureRandom

/** Output naming, matching sfe/core/paths.py. */
object Names {
    private val RESERVED = buildSet {
        addAll(listOf("CON", "PRN", "AUX", "NUL"))
        for (i in 1..9) {
            add("COM$i")
            add("LPT$i")
        }
    }
    private const val BAD = "<>:\"/\\|?*"
    private val random = SecureRandom()

    /** Reduce a name taken from inside an encrypted file to one plain file name. */
    fun safeFilename(name: String, fallback: String = "decrypted"): String {
        val last = name.replace('\\', '/').substringAfterLast('/')
        val sb = StringBuilder()
        last.codePoints().forEach { cp -> if (cp < 32 || BAD.indexOf(cp.toChar()) >= 0 && cp < 0x10000) sb.append('_') else sb.appendCodePoint(cp) }
        var out = sb.toString().trim().trimEnd('.')
        if (out.isEmpty() || out == "." || out == "..") return fallback
        if (out.substringBefore('.').uppercase() in RESERVED) out = "_$out"
        val cps = out.codePoints().toArray()
        return if (cps.size > 240) String(cps, 0, 240) else out
    }

    /** One folder name from a room path: cleaned like a file name, "" if nothing is left. */
    private fun cleanPart(part: String): String {
        val sb = StringBuilder()
        part.codePoints().forEach { cp -> if (cp < 32 || BAD.indexOf(cp.toChar()) >= 0 && cp < 0x10000) sb.append('_') else sb.appendCodePoint(cp) }
        var out = sb.toString().trim().trimEnd('.')
        if (out.isEmpty() || out == "." || out == "..") return ""
        if (out.substringBefore('.').uppercase() in RESERVED) out = "_$out"
        val cps = out.codePoints().toArray()
        return if (cps.size > 240) String(cps, 0, 240) else out
    }

    const val MAX_FOLDER_PATH = 1000
    const val MAX_FOLDER_DEPTH = 32

    /**
     * The folders a received file goes into, from the "/"-separated path the
     * other device sent (docs/ROOMS.md, "Protocol 2"). Each part is cleaned like
     * a file name. null if the path is too long or too deep to accept.
     * Matches safe_folders in sfe/core/paths.py (tests/data/room-paths.json).
     */
    fun safeFolders(path: String): List<String>? {
        if (path.codePointCount(0, path.length) > MAX_FOLDER_PATH) return null
        val parts = path.replace('\\', '/').split('/').map(::cleanPart).filter { it.isNotEmpty() }
        return if (parts.size <= MAX_FOLDER_DEPTH) parts else null
    }

    fun randomHex(bytes: Int): String {
        val b = ByteArray(bytes).also { random.nextBytes(it) }
        return b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    fun encryptedName(name: String, hideName: Boolean): String =
        if (hideName) randomHex(8) + Format.EXTENSION else name + Format.EXTENSION

    /** Name for a decrypted version 1 file, which kept no name inside. */
    fun legacyOriginalName(fileName: String): String =
        if (fileName.lowercase().endsWith(Format.EXTENSION) && fileName.length > Format.EXTENSION.length) {
            fileName.dropLast(Format.EXTENSION.length)
        } else {
            "$fileName.decrypted"
        }

    /** `name` if free, else `name (1).ext`, `name (2).ext`, ... */
    fun uniqueName(name: String, exists: (String) -> Boolean): String {
        if (!exists(name)) return name
        val (stem, suffix) = when {
            name.endsWith(Format.EXTENSION) -> name.dropLast(Format.EXTENSION.length) to Format.EXTENSION
            name.lastIndexOf('.') > 0 -> name.substring(0, name.lastIndexOf('.')) to name.substring(name.lastIndexOf('.'))
            else -> name to ""
        }
        for (i in 1 until 10_000) {
            val candidate = "$stem ($i)$suffix"
            if (!exists(candidate)) return candidate
        }
        throw java.io.IOException("Could not find a free name for $name")
    }
}
