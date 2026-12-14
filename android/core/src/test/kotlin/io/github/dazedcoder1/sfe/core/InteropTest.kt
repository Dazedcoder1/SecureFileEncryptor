package io.github.dazedcoder1.sfe.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Cross-checks with the Python core (scripts/web_interop.py):
 * - SFE_PY_VECTORS: files made by Python, decrypted here;
 * - SFE_ANDROID_VECTORS: files made here, for Python to decrypt with `check`.
 */
class InteropTest {
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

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
                if (case.has("refuse")) {
                    // A forged file: it must not open, and nothing may be kept.
                    val me = if (case.has("seed")) listOf(PrivateKey(hex(case.getString("seed")))) else null
                    val e = assertFailsWith<CorruptedFileException>(case.getString("file")) {
                        file.inputStream().use {
                            Engine.decrypt(it, file.length(), file.name, case.optString("password").ifEmpty { null }, sink, identities = me?.let { k -> { k } })
                        }
                    }
                    assertTrue(e.message!!.contains(case.getString("refuse")), "refused for another reason: ${e.message}")
                    println("ok    ${case.getString("file")} (refused)")
                    continue
                }
                val r = if (case.has("seed")) {
                    // Version 3: ``seed`` opens it, ``others`` must not.
                    val others = case.optJSONArray("others") ?: JSONArray()
                    val otherKeys = (0 until others.length()).map { PrivateKey(hex(others.getString(it))) }
                    val notMine = kotlin.io.path.createTempDirectory().toFile()
                    try {
                        assertFailsWith<NotRecipientException>(case.getString("file")) {
                            file.inputStream().use { Engine.decrypt(it, file.length(), file.name, null, DirSink(notMine), identities = { otherKeys }) }
                        }
                    } finally {
                        notMine.deleteRecursively()
                    }
                    val mine = otherKeys + PrivateKey(hex(case.getString("seed")))
                    file.inputStream().use { Engine.decrypt(it, file.length(), file.name, null, sink, identities = { mine }) }
                } else {
                    file.inputStream().use { Engine.decrypt(it, file.length(), file.name, case.getString("password"), sink) }
                }
                assertEquals(case.optInt("version", r.formatVersion), r.formatVersion, case.getString("file"))
                assertEquals(case.getString("kind"), r.kind, case.getString("file"))
                assertEquals(case.getString("name"), r.name, case.getString("file"))
                if (case.has("signer")) {
                    assertEquals(case.getString("signer"), r.signer?.fingerprint, "signer of ${case.getString("file")}")
                } else {
                    assertEquals(null, r.signer, "unexpected signer in ${case.getString("file")}")
                }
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
        val keys = manifest.optJSONArray("keys") ?: JSONArray()
        for (i in 0 until keys.length()) {
            val k = keys.getJSONObject(i)
            val data = File(dir, k.getString("file")).readBytes()
            assertEquals(k.getString("name"), Keys.keyFileInfo(data).name, k.getString("file"))
            val unlocked = Keys.unlock(data, k.getString("passphrase"))
            assertEquals(k.getString("seed"), unlocked.seed.joinToString("") { "%02x".format(it) }, k.getString("file"))
            assertEquals(k.getString("fingerprint"), unlocked.public.fingerprint)
            if (k.has("fingerprint_v1")) assertEquals(k.getString("fingerprint_v1"), unlocked.public.fingerprintV1)
            val text = Keys.parsePublicKey(k.getString("text"))
            assertEquals(k.getString("fingerprint"), text.fingerprint)
            assertEquals(k.getString("text"), text.toText(), "public key text of ${k.getString("file")}")
            println("ok    ${k.getString("file")}")
        }
        val strength = manifest.optJSONArray("strength") ?: JSONArray()
        for (i in 0 until strength.length()) {
            val s = strength.getJSONObject(i)
            val r = Passwords.estimate(s.getString("password"))
            assertEquals(s.getInt("strength"), r.strength.ordinal, "strength of ${s.getString("password")}")
            assertEquals(s.getString("hint"), r.hint, "hint for ${s.getString("password")}")
        }
        println("all ${cases.length()} Python vectors, ${keys.length()} key files and ${strength.length()} strength samples match")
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

        // Version 3: encrypted for public keys, with the same seeds as scripts/web_interop.py.
        val alice = PrivateKey(content(32, 20), "Alice")
        val bob = PrivateKey(content(32, 21), "Bob")
        val carol = PrivateKey(content(32, 22), "Carol")
        fun pub(k: PrivateKey) = PublicKey(k.publicKey, k.name)
        fun hexOf(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        fun addV3(label: String, name: String, data: ByteArray, recipients: List<PrivateKey>, opener: PrivateKey) {
            FileOutputStream(File(dir, "$label.sfep")).use {
                Engine.encryptFile(
                    ByteArrayInputStream(data), data.size.toLong(), name, 1765500000.0, it, null, chunkSize = 4096,
                    recipients = recipients.map(::pub),
                )
            }
            cases.put(JSONObject().put("file", "$label.sfep").put("seed", hexOf(opener.seed)).put("others", JSONArray().put(hexOf(carol.seed)))
                .put("kind", "file").put("name", name).put("size", data.size).put("sha256", sha(data)).put("version", 3))
        }
        addV3("v3-alice", "for alice.txt", "Only Alice can read this.\n".toByteArray(), listOf(alice), alice)
        addV3("v3-two-bob", "shared.bin", content(4096 * 2 + 9, 23), listOf(alice, bob), bob)
        addV3("v3-empty", "empty.bin", ByteArray(0), listOf(bob), bob)
        val photo = content(5000, 24)
        FileOutputStream(File(dir, "v3-folder.sfep")).use {
            Engine.encryptFolder(
                "Photos", listOf(FolderItem("a.jpg", false, photo.size.toLong(), 1765500000) { ByteArrayInputStream(photo) }),
                it, null, chunkSize = 4096, recipients = listOf(pub(alice)),
            )
        }
        cases.put(JSONObject().put("file", "v3-folder.sfep").put("seed", hexOf(alice.seed)).put("others", JSONArray().put(hexOf(bob.seed)))
            .put("kind", "folder").put("name", "Photos").put("version", 3).put("dirs", JSONArray().put("Photos"))
            .put("files", JSONArray().put(JSONObject().put("path", "Photos/a.jpg").put("sha256", sha(photo)))))

        // Versions 4 and 5: signed by Dave. ``signer`` is his fingerprint; ``refuse`` files must not open.
        val dave = PrivateKey(content(32, 25), "Dave")
        fun addSigned(label: String, name: String, data: ByteArray, opener: PrivateKey?, recipients: List<PrivateKey> = emptyList()): File {
            val target = File(dir, "$label.sfep")
            FileOutputStream(target).use {
                Engine.encryptFile(
                    ByteArrayInputStream(data), data.size.toLong(), name, 1765500000.0, it, if (opener == null) password else null,
                    FAST, 4096, recipients = recipients.map(::pub), signer = dave,
                )
            }
            val case = JSONObject().put("file", target.name).put("kind", "file").put("name", name).put("size", data.size)
                .put("sha256", sha(data)).put("signer", dave.public.fingerprint).put("version", if (opener == null) 4 else 5)
            if (opener == null) case.put("password", password) else case.put("seed", hexOf(opener.seed)).put("others", JSONArray().put(hexOf(carol.seed)))
            cases.put(case)
            return target
        }
        val signed = addSigned("v5-signed", "signed.bin", content(4096 * 2 + 3, 26), bob, listOf(alice, bob))
        addSigned("v5-signed-empty", "empty.txt", ByteArray(0), alice, listOf(alice))
        addSigned("v4-signed", "signed with a password.txt", "Signed and locked.\n".toByteArray(), null)
        val notes = content(300, 27)
        FileOutputStream(File(dir, "v5-signed-folder.sfep")).use {
            Engine.encryptFolder(
                "Docs", listOf(FolderItem("b.txt", false, notes.size.toLong(), 1765500000) { ByteArrayInputStream(notes) }),
                it, null, chunkSize = 4096, recipients = listOf(pub(bob)), signer = dave,
            )
        }
        cases.put(JSONObject().put("file", "v5-signed-folder.sfep").put("seed", hexOf(bob.seed)).put("others", JSONArray().put(hexOf(carol.seed)))
            .put("kind", "folder").put("name", "Docs").put("version", 5).put("signer", dave.public.fingerprint).put("dirs", JSONArray().put("Docs"))
            .put("files", JSONArray().put(JSONObject().put("path", "Docs/b.txt").put("sha256", sha(notes)))))
        // Alice, a recipient of Dave's signed file, changes its content and keeps Dave's signature.
        val opened = openV5(signed.readBytes(), alice)
        val forged = writeSegments(opened, listOf(opened.segments.first(), "Changed by Alice.".toByteArray(), opened.segments.last()))
        File(dir, "v5-forged.sfep").writeBytes(forged)
        cases.put(JSONObject().put("file", "v5-forged.sfep").put("seed", hexOf(bob.seed)).put("others", JSONArray().put(hexOf(carol.seed)))
            .put("refuse", "signature").put("version", 5))

        val keyPhrase = java.text.Normalizer.normalize("kéy passphrase ✓", java.text.Normalizer.Form.NFD)
        val keys = JSONArray()
        for ((key, params) in listOf(alice to FAST, bob to KdfParams(Kdf.SCRYPT, 14, 8, 1))) {
            val file = "${key.name.lowercase()}.sfekey"
            File(dir, file).writeBytes(Keys.seal(key, keyPhrase, params))
            keys.put(JSONObject().put("file", file).put("passphrase", keyPhrase).put("name", key.name).put("seed", hexOf(key.seed))
                .put("fingerprint", key.public.fingerprint).put("fingerprint_v1", key.public.fingerprintV1).put("text", key.public.toText()))
        }

        File(dir, "manifest.json").writeText(JSONObject().put("cases", cases).put("keys", keys).toString(1))
        println("wrote ${cases.length()} vectors to $dir")
    }
}
