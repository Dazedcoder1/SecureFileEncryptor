package io.github.dazedcoder1.sfe

import io.github.dazedcoder1.sfe.core.DecryptSink
import io.github.dazedcoder1.sfe.core.Engine
import io.github.dazedcoder1.sfe.core.FolderItem
import io.github.dazedcoder1.sfe.core.KdfParams
import io.github.dazedcoder1.sfe.core.Passwords
import io.github.dazedcoder1.sfe.core.Kdf
import io.github.dazedcoder1.sfe.core.SecurityLevel
import io.github.dazedcoder1.sfe.core.WrongPasswordException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.security.MessageDigest

/**
 * A quick end-to-end check that the crypto core works inside the packaged (minified) app.
 * CI starts the activity with `--ez selftest true` and looks for "SFE_SELFTEST OK" in logcat.
 */
object SelfTest {
    fun run(): String {
        val sha = { b: ByteArray -> MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) } }
        val data = ByteArray(3 * 1024 * 1024 + 17) { (it * 31 + 7).toByte() }
        val params = SecurityLevel.STANDARD.params
        val enc = ByteArrayOutputStream()
        Engine.encryptFile(ByteArrayInputStream(data), data.size.toLong(), "photo.jpg", null, enc, "correct horse battery", params, chunkSize = 1 shl 20)

        val out = ByteArrayOutputStream()
        val sink = object : DecryptSink {
            override fun file(name: String): OutputStream { check(name == "photo.jpg"); return out }
            override fun folder(name: String) = error("not a folder")
            override fun folderDirectory(path: List<String>) = error("not a folder")
            override fun folderFile(path: List<String>): OutputStream = error("not a folder")
        }
        val bytes = enc.toByteArray()
        Engine.decrypt(ByteArrayInputStream(bytes), bytes.size.toLong(), "x.sfep", "correct horse battery", sink)
        check(sha(out.toByteArray()) == sha(data)) { "round trip mismatch" }

        val wrong = runCatching {
            Engine.decrypt(ByteArrayInputStream(bytes), bytes.size.toLong(), "x.sfep", "wrong", sink)
        }.exceptionOrNull()
        check(wrong is WrongPasswordException) { "wrong password not detected: $wrong" }

        // Folders, with the scrypt KDF as well.
        val enc2 = ByteArrayOutputStream()
        val items = listOf(
            FolderItem("a", true),
            FolderItem("a/b.txt", false, 5, 0) { ByteArrayInputStream("hello".toByteArray()) },
        )
        Engine.encryptFolder("Docs", items, enc2, "pw-for-folder-1", KdfParams(Kdf.SCRYPT, 14, 8, 1), chunkSize = 1 shl 16)
        val files = mutableMapOf<String, ByteArrayOutputStream>()
        val folderSink = object : DecryptSink {
            override fun file(name: String): OutputStream = error("not a file")
            override fun folder(name: String) { check(name == "Docs") }
            override fun folderDirectory(path: List<String>) {}
            override fun folderFile(path: List<String>): OutputStream = ByteArrayOutputStream().also { files[path.joinToString("/")] = it }
        }
        val b2 = enc2.toByteArray()
        Engine.decrypt(ByteArrayInputStream(b2), b2.size.toLong(), "d.sfep", "pw-for-folder-1", folderSink)
        check(files["a/b.txt"]?.toString() == "hello") { "folder round trip failed: ${files.keys}" }
        // The password checks use regular expressions, which run on Android's own regex engine.
        check(Passwords.policyIssues("Tr0ub4dor & 3 horses", "Tr0ub4dor & 3 horses").isEmpty()) { "strong password refused" }
        check(Passwords.estimate("Password1!").strength.ordinal <= 1) { "weak password not flagged" }
        check(Passwords.generate().length == 20)
        return "SFE_SELFTEST OK"
    }
}
