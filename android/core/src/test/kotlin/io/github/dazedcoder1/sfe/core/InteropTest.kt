package io.github.dazedcoder1.sfe.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Cross-checks with the Python core (scripts/web_interop.py):
 * - SFE_PY_VECTORS: files made by Python, decrypted here;
 * - SFE_ANDROID_VECTORS: files made here, for Python to decrypt with `check`.
 */
class InteropTest {
    @Test
    fun `files made by the Python core decrypt here`() {
        val dirName = System.getenv("SFE_PY_VECTORS") ?: return println("SFE_PY_VECTORS not set, skipped")
        val dir = File(dirName)
        val manifest = JSONObject(File(dir, "manifest.json").readText())
        val cases = manifest.getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val file = File(dir, case.getString("file"))
            val out = kotlin.io.path.createTempDirectory().toFile()
            try {
                val sink = DirSink(out)
                val r = file.inputStream().use {
                    Engine.decrypt(it, file.length(), file.name, case.getString("password"), sink)
                }
                assertEquals(case.getString("kind"), r.kind, case.getString("file"))
                assertEquals(case.getString("name"), r.name, case.getString("file"))
                if (r.kind == "file") {
                    val data = sink.single!!.readBytes()
                    assertEquals(case.getLong("size"), data.size.toLong())
                    assertEquals(case.getString("sha256"), sha(data), case.getString("file"))
                } else {
                    val files = case.getJSONArray("files")
                    for (j in 0 until files.length()) {
                        val f = files.getJSONObject(j)
                        assertEquals(f.getString("sha256"), sha(File(out, f.getString("path")).readBytes()), f.getString("path"))
                    }
                    val dirs = case.optJSONArray("dirs") ?: JSONArray()
                    for (j in 0 until dirs.length()) assertTrue(File(out, dirs.getString(j)).isDirectory, dirs.getString(j))
                    assertEquals(files.length(), File(out, r.name).walk().count { it.isFile })
                }
                println("ok    ${case.getString("file")}")
            } finally {
                out.deleteRecursively()
            }
        }
        val strength = manifest.optJSONArray("strength") ?: JSONArray()
        for (i in 0 until strength.length()) {
            val s = strength.getJSONObject(i)
            val r = Passwords.estimate(s.getString("password"))
            assertEquals(s.getInt("strength"), r.strength.ordinal, "strength of ${s.getString("password")}")
            assertEquals(s.getString("hint"), r.hint, "hint for ${s.getString("password")}")
        }
        println("all ${cases.length()} Python vectors and ${strength.length()} strength samples match")
    }

    @Test
    fun `make files for the Python core to check`() {
        val dirName = System.getenv("SFE_ANDROID_VECTORS") ?: return println("SFE_ANDROID_VECTORS not set, skipped")
        val dir = File(dirName).also { it.mkdirs() }
        val password = "correct horse battery staple"
        val unicode = java.text.Normalizer.normalize("pässwörd ünïcode ✓", java.text.Normalizer.Form.NFD)
        val cases = JSONArray()
        fun addFile(label: String, name: String, data: ByteArray, pw: String = password, params: KdfParams = FAST, chunk: Int = 4096) {
            FileOutputStream(File(dir, "$label.sfep")).use {
                Engine.encryptFile(ByteArrayInputStream(data), data.size.toLong(), name, 1765500000.0, it, pw, params, chunk)
            }
            cases.put(JSONObject().put("file", "$label.sfep").put("password", pw).put("kind", "file").put("name", name)
                .put("size", data.size).put("sha256", sha(data)))
        }
        addFile("small", "hello.txt", "Hello from the Android app.\n".toByteArray())
        addFile("empty", "empty.bin", ByteArray(0))
        addFile("exact-chunks", "two-chunks.bin", content(8192, 1))
        addFile("multi-chunk", "photo.jpg", content(4096 * 3 + 123, 2))
        addFile("unicode", "café résumé ✓.txt", content(5000, 3), pw = unicode)
        addFile("scrypt", "scrypt.dat", content(10_000, 4), params = KdfParams(Kdf.SCRYPT, 14, 8, 1))
        addFile("standard", "default-settings.pdf", content(70_000, 5), params = SecurityLevel.STANDARD.params, chunk = Format.DEFAULT_CHUNK_SIZE)

        val long = "long-" + "x".repeat(120)
        val files = linkedMapOf(
            "notes.txt" to "folder notes".toByteArray(),
            "receipts/march.pdf" to content(9000, 6),
            "receipts/émoji ✓.txt" to "unicode name".toByteArray(),
            "receipts/deep/$long/file.bin" to content(4097, 7),
            "zero.dat" to ByteArray(0),
        )
        val dirs = listOf("receipts", "receipts/deep", "receipts/deep/$long", "empty dir")
        val items = dirs.map { FolderItem(it, true, mtimeSeconds = 1765500000) } +
            files.map { (p, d) -> FolderItem(p, false, d.size.toLong(), 1765500000) { ByteArrayInputStream(d) } }
        FileOutputStream(File(dir, "folder.sfep")).use { Engine.encryptFolder("Tax 2026", items, it, password, FAST, 4096) }
        val fileList = JSONArray()
        files.forEach { (p, d) -> fileList.put(JSONObject().put("path", "Tax 2026/$p").put("sha256", sha(d))) }
        val dirList = JSONArray().put("Tax 2026")
        dirs.forEach { dirList.put("Tax 2026/$it") }
        cases.put(JSONObject().put("file", "folder.sfep").put("password", password).put("kind", "folder")
            .put("name", "Tax 2026").put("files", fileList).put("dirs", dirList))

        File(dir, "manifest.json").writeText(JSONObject().put("cases", cases).toString(1))
        println("wrote ${cases.length()} vectors to $dir")
    }
}
