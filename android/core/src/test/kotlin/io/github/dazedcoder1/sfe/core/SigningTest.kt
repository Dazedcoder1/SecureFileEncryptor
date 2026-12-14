package io.github.dazedcoder1.sfe.core

import org.json.JSONObject
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Signed files (formats 4 and 5) and sfepub2 keys, against the same fixtures as the desktop app and the website. */
class SigningTest {
    private val data = File("../../tests/data")
    private val b64 = Base64.getDecoder()
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    private fun seed(start: Int) = ByteArray(32) { (start + it).toByte() }
    private val alice = PrivateKey(seed(64), "Alice")
    private val bob = PrivateKey(seed(32), "Bob")
    private val mallory = PrivateKey(seed(96), "Mallory")
    private val chunk = 4096

    // ------------------------------------------------------------ the algorithm

    @Test
    fun `RFC 10073 test vectors`() {
        val v = JSONObject(File(data, "composite-mldsa65-ed25519.json").readText())
        val (m, ctx, pk, sk) = listOf("m", "ctx", "pk", "sk").map { b64.decode(v.getString(it)) }
        assertContentEquals(pk, Sig.compositePublicKey(sk.copyOf(32), sk.copyOfRange(32, 64)))
        assertTrue(Sig.verify(pk, m, b64.decode(v.getString("s"))))
        assertTrue(Sig.verify(pk, m, b64.decode(v.getString("sWithContext")), ctx))
        assertFalse(Sig.verify(pk, m, b64.decode(v.getString("s")), ctx))
        val own = Sig.compositeSign(sk.copyOf(32), sk.copyOfRange(32, 64), m, ctx)
        assertEquals(Sig.SIGNATURE_SIZE, own.size)
        assertTrue(Sig.verify(pk, m, own, ctx))
    }

    @Test
    fun `both halves must verify`() {
        val sigBytes = alice.sign("hello".toByteArray())
        val pk = alice.signingKey
        assertTrue(Sig.verify(pk, "hello".toByteArray(), sigBytes))
        for (at in listOf(10, Sig.SIGNATURE_SIZE - 10)) { // in the ML-DSA half, then in the Ed25519 half
            val bad = sigBytes.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }
            assertFalse(Sig.verify(pk, "hello".toByteArray(), bad))
        }
        assertFalse(Sig.verify(pk, "hello".toByteArray(), sigBytes.copyOf(100)))
        assertFalse(Sig.verify(bob.signingKey, "hello".toByteArray(), sigBytes))
    }

    @Test
    fun `shared signing key vectors`() {
        val v = JSONObject(File(data, "signing-keys.json").readText())
        val message = b64.decode(v.getString("message"))
        val list = v.getJSONArray("keys")
        assertTrue(list.length() >= 2)
        for (i in 0 until list.length()) {
            val k = list.getJSONObject(i)
            val private = PrivateKey(hex(k.getString("seed")))
            val public = private.public
            assertEquals(k.getString("public"), public.encode())
            assertEquals(k.getString("fingerprint"), public.fingerprint)
            assertEquals(k.getString("fingerprint_v1"), public.fingerprintV1)
            assertEquals(k.getString("id"), public.id)
            assertTrue(Sig.verify(public.signingKey!!, message, b64.decode(k.getString("signature"))))
            assertTrue(Sig.verify(public.signingKey!!, message, private.sign(message)))
        }
    }

    // ------------------------------------------------------------------- keys

    @Test
    fun `sfepub2 round trip and sfepub1 still works`() {
        val text = alice.public.toText()
        assertTrue(text.lines().any { it.startsWith("sfepub2") })
        assertTrue(text.contains("# Fingerprint: ${alice.public.fingerprint}"))
        val back = Keys.parsePublicKey(text)
        assertEquals("Alice", back.name)
        assertTrue(back.canSign && back.sameSigner(alice.public))
        assertEquals(alice.public.id, Keys.keyId(alice.publicKey)) // the id stays the v1 fingerprint
        val old = Keys.parsePublicKey(Keys.publicKeyText(alice.publicKey, "Alice"))
        assertFalse(old.canSign)
        assertEquals(alice.public.fingerprintV1, old.fingerprint)
        assertEquals(alice.public.id, old.id)
        assertFalse(old.sameSigner(alice.public))
        assertFalse(alice.public.sameSigner(old))
    }

    @Test
    fun `damaged sfepub2 keys are refused`() {
        val line = alice.public.encode()
        assertThrows<InvalidKeyException> { Keys.decodePublicKey(line.dropLast(12)) }
        val body = Base64.getUrlDecoder().decode(line.substring(7)).let { it.copyOf(it.size - 4) }
        fun reencode(b: ByteArray, prefix: String = "sfepub2"): String {
            val sum = java.security.MessageDigest.getInstance("SHA-256").digest(b).copyOf(4)
            return prefix + Base64.getUrlEncoder().withoutPadding().encodeToString(b + sum)
        }
        // An Ed25519 half that is not a point on the curve.
        val badPoint = body.copyOf().also { b ->
            val at = 1 + Xwing.PUBLIC_KEY_SIZE + 1952
            for (i in 0 until 32) b[at + i] = 0xff.toByte()
            b[at + 31] = 0x7f
        }
        assertThrows<InvalidKeyException> { Keys.decodePublicKey(reencode(badPoint)) }
        // The right body with the wrong prefix: wrong length.
        assertThrows<InvalidKeyException> { Keys.decodePublicKey(reencode(body, "sfepub1")) }
        assertThrows<InvalidKeyException> { Keys.decodePublicKey(reencode(body.copyOf(body.size - 1))) }
    }

    // ------------------------------------------------------------ fixtures

    @Test
    fun `signed fixtures still open`() {
        val v4 = File(data, "v4-file-signed.sfep").readBytes()
        val (r4, text4) = decryptBytes(v4, password = "correct horse battery staple")
        assertEquals(4, r4.formatVersion)
        assertEquals("7CD2 AA88 BB66 B24A F5BD", r4.signer!!.fingerprint)
        assertTrue(r4.signer!!.sameSigner(alice.public))
        assertEquals("A version 4 file: locked with a password and signed.\n", String(text4))
        val v5 = File(data, "v5-file-signed.sfep").readBytes()
        val (r5, text5) = open(v5, PrivateKey(ByteArray(32) { it.toByte() }))
        assertEquals(5, r5.formatVersion)
        assertTrue(r5.signer!!.sameSigner(alice.public))
        assertEquals("A version 5 file: encrypted for a public key and signed.\n", String(text5))
        assertTrue(Engine.inspect(v5.copyOf(4096)).signed && Engine.inspect(v5.copyOf(4096)).isPublicKey)
        assertTrue(Engine.inspect(v4.copyOf(Format.HEADER_SIZE)).signed)
        assertFalse(Engine.inspect(File(data, "v3-folder.sfep").readBytes().copyOf(4096)).signed)
    }

    // ------------------------------------------------------------ round trips

    private fun encrypt(
        bytes: ByteArray,
        recipients: List<PublicKey> = listOf(bob.public),
        signer: PrivateKey? = alice,
        password: String? = null,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        Engine.encryptFile(
            ByteArrayInputStream(bytes), bytes.size.toLong(), "msg.bin", 1765500000.0, out, password, FAST, chunk,
            recipients = if (password == null) recipients else emptyList(), signer = signer,
        )
        return out.toByteArray()
    }

    private fun open(file: ByteArray, key: PrivateKey = bob): Pair<DecryptResult, ByteArray> {
        val dir = kotlin.io.path.createTempDirectory("sfe-sign").toFile()
        try {
            val sink = DirSink(dir)
            val r = Engine.decrypt(ByteArrayInputStream(file), file.size.toLong(), "x.sfep", null, sink, identities = { listOf(key) })
            return r to (sink.single?.readBytes() ?: ByteArray(0))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `signed round trip`() {
        for (size in listOf(0, 1, chunk, 3 * chunk + 7)) {
            val bytes = content(size, size)
            val pk = encrypt(bytes)
            assertEquals(5, pk[4].toInt())
            val (r, back) = open(pk)
            assertContentEquals(bytes, back)
            assertTrue(r.signer!!.sameSigner(alice.public))
            val pw = encrypt(bytes, password = "pw")
            assertEquals(4, pw[4].toInt())
            val (r2, back2) = decryptBytes(pw, password = "pw")
            assertContentEquals(bytes, back2)
            assertTrue(r2.signer!!.sameSigner(alice.public))
        }
    }

    @Test
    fun `signed folder`() {
        val out = ByteArrayOutputStream()
        val items = listOf(
            FolderItem("sub", true),
            FolderItem("sub/a.txt", false, 5, 1765500000) { ByteArrayInputStream("hello".toByteArray()) },
        )
        Engine.encryptFolder("Photos", items, out, null, FAST, chunk, recipients = listOf(bob.public), signer = alice)
        val enc = out.toByteArray()
        val dir = kotlin.io.path.createTempDirectory("sfe-sign").toFile()
        try {
            val r = Engine.decrypt(ByteArrayInputStream(enc), enc.size.toLong(), "f.sfep", null, DirSink(dir), identities = { listOf(bob) })
            assertEquals("hello", File(dir, "Photos/sub/a.txt").readText())
            assertTrue(r.signer!!.sameSigner(alice.public))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `unsigned files have no signer and the signature is inside the encryption`() {
        val plain = encrypt("x".toByteArray(), signer = null)
        assertEquals(3, plain[4].toInt())
        assertNull(open(plain).first.signer)
        val signed = encrypt("x".toByteArray())
        val hexOf = { b: ByteArray -> b.joinToString("") { "%02x".format(it) } }
        assertFalse(hexOf(signed).contains(hexOf(alice.publicKey.copyOf(64))))
        assertFalse(hexOf(signed).contains(hexOf(alice.signingKey.copyOf(64))))
    }

    // -------------------------------------------------------------- forgeries

    private fun rejected(file: ByteArray, key: PrivateKey, match: String) {
        val dir = kotlin.io.path.createTempDirectory("sfe-sign").toFile()
        try {
            val e = assertFailsWith<CorruptedFileException> {
                Engine.decrypt(ByteArrayInputStream(file), file.size.toLong(), "x.sfep", null, DirSink(dir), identities = { listOf(key) })
            }
            assertTrue(Regex(match).containsMatchIn(e.message!!), e.message)
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun contentHash(meta: ByteArray, content: ByteArray): ByteArray =
        java.security.MessageDigest.getInstance("SHA-512").run {
            update(java.nio.ByteBuffer.allocate(4).putInt(meta.size).array())
            update(meta)
            update(content)
            digest()
        }

    @Test
    fun `a recipient cannot change a signed file`() {
        val file = encrypt("Pay Bob 10 rupees.".toByteArray(), recipients = listOf(bob.public, mallory.public))
        val o = openV5(file, mallory)
        val (meta, _, block) = o.segments
        val changed = "Pay Mallory 10000.".toByteArray()
        rejected(writeSegments(o, listOf(meta, changed, block)), bob, "signature does not match")

        // Mallory's own signature over the changed file verifies, but shows Mallory, not Alice.
        val m = mallory.public
        val own = byteArrayOf(1) + m.key + m.signingKey!! + mallory.sign(Format.signedMessage(o.raw, contentHash(meta, changed)))
        assertTrue(open(writeSegments(o, listOf(meta, changed, own))).first.signer!!.sameSigner(m))

        // Alice's signing key with Mallory's signature: refused.
        val swapped = byteArrayOf(1) + alice.publicKey + alice.signingKey + own.copyOfRange(own.size - Sig.SIGNATURE_SIZE, own.size)
        rejected(writeSegments(o, listOf(meta, changed, swapped)), bob, "signature does not match")
    }

    @Test
    fun `signature segment layout is checked`() {
        val o = openV5(encrypt("hello".toByteArray()), bob)
        val (meta, content, block) = o.segments
        rejected(writeSegments(o, listOf(meta, block)), bob, "no content before the signature")
        rejected(writeSegments(o, listOf(meta, content, block.copyOf(block.size - 1))), bob, "signature is damaged")
        rejected(writeSegments(o, listOf(meta, content, byteArrayOf(2) + block.copyOfRange(1, block.size))), bob, "kind of key")
        rejected(writeSegments(o, listOf(meta, content)), bob, "no content before the signature|signature is damaged")
        // A content segment larger than the chunk size.
        rejected(writeSegments(o, listOf(meta, ByteArray(chunk + 1), block)), bob, "invalid segment length")
    }

    @Test
    fun `signature cannot be moved to another file`() {
        val one = openV5(encrypt("hello".toByteArray(), recipients = listOf(bob.public), signer = alice), bob)
        val two = openV5(encrypt("hello".toByteArray(), recipients = listOf(mallory.public), signer = bob), mallory)
        rejected(writeSegments(two, listOf(two.segments[0], two.segments[1], one.segments[2])), mallory, "signature does not match")
    }

    @Test
    fun `an unsigned file relabelled as signed is refused`() {
        val plain = encrypt("x".toByteArray(), signer = null).also { it[4] = 5 }
        val e = assertFailsWith<SfeException> { open(plain) }
        assertNotNull(e.message)
    }

    // ---------------------------------------------------------------- key ring

    @Test
    fun `the key ring keeps the full public key`() {
        val root = kotlin.io.path.createTempDirectory("sfe-ring").toFile()
        try {
            val ring = KeyRing(File(root, "a"))
            val mine = ring.create("Me", "passphrase", FAST)
            assertTrue(mine.public.canSign)
            assertEquals(mine.fingerprint, ring.mine()[0].fingerprint)
            assertTrue(File(root, "a/mine/${mine.id}.sfepub").exists())
            // A backup imported elsewhere learns its signing key on first unlock.
            val other = KeyRing(File(root, "b"))
            val imported = other.importPrivate(mine.file.readBytes())
            assertFalse(imported.public.canSign)
            assertEquals(mine.public.fingerprintV1, imported.fingerprint)
            imported.unlock("passphrase")
            assertTrue(other.mine()[0].public.sameSigner(mine.public))
            other.deleteMine(mine.id)
            assertTrue(File(root, "b/mine").listFiles()!!.isEmpty())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `contacts upgrade to sfepub2 and name the signer`() {
        val root = kotlin.io.path.createTempDirectory("sfe-ring").toFile()
        try {
            val ring = KeyRing(root)
            val old = ring.addContact(Keys.publicKeyText(alice.publicKey, "Alice"))
            assertNull(ring.whoSigned(alice.public)) // the old key can't vouch for a signing key
            val new = ring.addContact(alice.public.withName("").toText())
            assertTrue(new.upgraded)
            assertEquals("Alice", new.name)
            assertEquals(old.id, new.id)
            assertEquals("Alice", (ring.whoSigned(alice.public) as KeyRing.Contact).name)
            val e = assertThrows<InvalidKeyException> { ring.addContact(alice.public.toText()) }
            assertTrue(e.message!!.contains("already saved"))
            assertEquals(1, ring.contacts().size)
        } finally {
            root.deleteRecursively()
        }
    }
}
