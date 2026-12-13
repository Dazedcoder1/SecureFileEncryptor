package io.github.dazedcoder1.sfe.core

import org.json.JSONArray
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Public keys and format v3, checked against the same fixtures as the desktop app and the website. */
class KeysTest {
    private val data = File("../../tests/data")
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    private val seedA = ByteArray(32) { it.toByte() }
    private val seedB = ByteArray(32) { (it + 32).toByte() }

    @Test
    fun xwingMatchesPublishedVectors() {
        val vectors = JSONArray(File(data, "xwing-test-vectors.json").readText())
        assertTrue(vectors.length() >= 3)
        for (i in 0 until vectors.length()) {
            val v = vectors.getJSONObject(i)
            val seed = hex(v.getString("seed"))
            val pk = hex(v.getString("pk"))
            assertContentEquals(pk, Xwing.publicKey(seed))
            val (ss, ct) = Xwing.encapsulate(pk, hex(v.getString("eseed")))
            assertContentEquals(hex(v.getString("ct")), ct)
            assertContentEquals(hex(v.getString("ss")), ss)
            assertContentEquals(hex(v.getString("ss")), Xwing.decapsulate(seed, ct))
        }
    }

    @Test
    fun randomEncapsulationRoundTrips() {
        val seed = Xwing.newSeed()
        val (ss, ct) = Xwing.encapsulate(Xwing.publicKey(seed))
        assertEquals(Xwing.CAPSULE_SIZE, ct.size)
        assertContentEquals(ss, Xwing.decapsulate(seed, ct))
        // Another key gets an unrelated secret, not an error.
        assertTrue(!Xwing.decapsulate(seedA, ct).contentEquals(ss))
    }

    @Test
    fun badPublicKeysAreRefused() {
        val pk = Xwing.publicKey(seedA)
        assertThrows<InvalidKeyException> { Xwing.checkPublicKey(pk.copyOf(100)) }
        val bad = pk.copyOf().also { it[0] = 0xff.toByte(); it[1] = 0x0f } // coefficient 4095 >= q
        assertThrows<InvalidKeyException> { Xwing.checkPublicKey(bad) }
        val lowOrder = pk.copyOf().also { it.fill(0, 1184, 1216) }
        assertThrows<InvalidKeyException> { Xwing.encapsulate(lowOrder) }
    }

    @Test
    fun publicKeyFixture() {
        val key = Keys.parsePublicKey(File(data, "alice-fixture.sfepub").readText())
        assertEquals("Alice fixture", key.name)
        assertEquals("BD78 4BF9 FC6C BD3D 5E72", key.fingerprint)
        assertEquals("bd784bf9fc6cbd3d5e72", key.id)
        assertContentEquals(Xwing.publicKey(seedA), key.key)
        assertEquals(File(data, "alice-fixture.sfepub").readText(), key.toText())
    }

    @Test
    fun publicKeyTextErrors() {
        val text = Keys.publicKeyText(Xwing.publicKey(seedB), "Bob")
        val line = text.lines().first { it.startsWith("sfepub1") }
        // Wrapped over two lines, with comments: still one key.
        assertEquals("Bob", Keys.parsePublicKey(text.replace(line, line.chunked(80).joinToString("\n"))).name)
        assertThrows<InvalidKeyException> { Keys.parsePublicKey("hello") }
        assertThrows<InvalidKeyException> { Keys.parsePublicKey("# only a comment\n") }
        assertThrows<InvalidKeyException> { Keys.parsePublicKey(text + text) }
        val flipped = line.substring(0, 40) + (if (line[40] == 'A') 'B' else 'A') + line.substring(41)
        assertThrows<InvalidKeyException> { Keys.decodePublicKey(flipped) }
        assertThrows<InvalidKeyException> { Keys.decodePublicKey(line.dropLast(10)) }
    }

    @Test
    fun namesAreCleanedLikeTheDesktopApp() {
        assertEquals("Alice laptop", Keys.cleanName("  Alice \n\t laptop​ "))
        assertEquals("AliceLaptop", Keys.cleanName("  Alice\tLaptop  "))
        assertEquals("BobSmith", Keys.cleanName("Bob Smith"))
        assertEquals("é", Keys.cleanName("é"))
        assertEquals("x".repeat(64), Keys.cleanName("x".repeat(70)))
        assertEquals("linebreak", Keys.cleanName("line\nbreak"))
        assertEquals("😀 emoji", Keys.cleanName("😀  emoji "))
        assertEquals(64, Keys.cleanName("😀".repeat(70)).codePointCount(0, 128))
    }

    @Test
    fun privateKeyFixture() {
        val file = File(data, "alice-fixture.sfekey").readBytes()
        assertTrue(Keys.isKeyFile(file))
        val info = Keys.keyFileInfo(file)
        assertEquals("Alice fixture", info.name)
        assertEquals("BD78 4BF9 FC6C BD3D 5E72", info.fingerprint)
        assertThrows<WrongPasswordException> { Keys.unlock(file, "wrong passphrase") }
        val key = Keys.unlock(file, "fixture passphrase 1")
        assertContentEquals(seedA, key.seed)
        assertEquals("Alice fixture", key.name)
    }

    @Test
    fun sealAndUnlock() {
        val (key, file) = Keys.create("  Phone\tkey ", "kéy passphrase", FAST)
        assertEquals("Phonekey", key.name)
        val info = Keys.keyFileInfo(file)
        assertContentEquals(key.publicKey, info.publicKey)
        assertEquals(key.created, info.created)
        // The passphrase is NFC-normalised, like passwords.
        assertContentEquals(key.seed, Keys.unlock(file, "kéy passphrase").seed)
        for (i in listOf(10, 60, file.size - 1)) {
            val bad = file.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }
            assertThrows<SfeException> { Keys.unlock(bad, "kéy passphrase") }
        }
        assertThrows<InvalidKeyException> { Keys.keyFileInfo(file.copyOf(file.size - 1)) }
        assertThrows<InvalidKeyException> { Keys.keyFileInfo(file.copyOf().also { it[4] = 9 }) }
    }

    private fun open(file: ByteArray, vararg seeds: ByteArray, dir: File): DecryptResult =
        Engine.decrypt(ByteArrayInputStream(file), file.size.toLong(), "x.sfep", null, DirSink(dir), identities = {
            seeds.map { PrivateKey(it) }
        })

    @Test
    fun v3FixturesOpenForEachRecipient(@TempDir tmp: File) {
        val two = File(data, "v3-file-two-recipients.sfep").readBytes()
        for ((i, seed) in listOf(seedA, seedB).withIndex()) {
            val dir = File(tmp, "$i").also { it.mkdirs() }
            val result = open(two, seed, dir = dir)
            assertEquals(3, result.formatVersion)
            assertEquals("A version 3 file, encrypted for two public keys.\n", File(dir, result.name).readText())
        }
        val info = Engine.inspect(two.copyOf(64))
        assertTrue(info.isPublicKey)
        assertEquals(2, info.recipients)
        val folder = File(data, "v3-folder.sfep").readBytes()
        val result = open(folder, seedA, dir = tmp)
        assertEquals("folder fixture v3\n", File(tmp, "${result.name}/inner/n.txt").readText())
        val e = assertThrows<NotRecipientException> { open(folder, seedB, dir = File(tmp, "no").also { it.mkdirs() }) }
        assertEquals("This file was not encrypted for your key.", e.message)
        assertThrows<NotRecipientException> { open(folder, seedB, seedB, dir = File(tmp, "no2").also { it.mkdirs() }) }
        // The sealed fixture key opens it too.
        val key = Keys.unlock(File(data, "alice-fixture.sfekey").readBytes(), "fixture passphrase 1")
        open(two, key.seed, dir = File(tmp, "sealed").also { it.mkdirs() })
    }

    @Test
    fun wrongModeIsExplained(@TempDir tmp: File) {
        val v3 = File(data, "v3-folder.sfep").readBytes()
        assertThrows<WrongModeException> {
            Engine.decrypt(ByteArrayInputStream(v3), v3.size.toLong(), "x.sfep", "a password", DirSink(tmp))
        }
        val v2 = encryptBytes("hi".toByteArray())
        assertThrows<WrongModeException> { open(v2, seedA, dir = tmp) }
        assertThrows<NotRecipientException> {
            Engine.decrypt(ByteArrayInputStream(v3), v3.size.toLong(), "x.sfep", null, DirSink(tmp), identities = { emptyList() })
        }
    }

    private fun encryptFor(data: ByteArray, vararg seeds: ByteArray, chunk: Int = 4096): ByteArray {
        val out = ByteArrayOutputStream()
        Engine.encryptFile(
            ByteArrayInputStream(data), data.size.toLong(), "a.bin", 1765500000.0, out, null, chunkSize = chunk,
            recipients = seeds.map { PublicKey(Xwing.publicKey(it)) },
        )
        return out.toByteArray()
    }

    @Test
    fun roundTripsForSeveralPeople(@TempDir tmp: File) {
        for (size in listOf(0, 1, 4095, 4096, 3 * 4096 + 7)) {
            val plain = content(size, size)
            val file = encryptFor(plain, seedA, seedB, seedA) // duplicates count once
            assertEquals(3, file[4].toInt())
            assertEquals(2, Engine.inspect(file.copyOf(minOf(file.size, 64))).recipients)
            for ((i, seed) in listOf(seedA, seedB).withIndex()) {
                val dir = File(tmp, "$size-$i").also { it.mkdirs() }
                val result = open(file, seed, dir = dir)
                assertEquals(sha(plain), sha(File(dir, result.name).readBytes()))
            }
        }
    }

    @Test
    fun tamperingIsCaught(@TempDir tmp: File) {
        val file = encryptFor(content(10000, 3), seedA)
        // Prelude, capsule, wrapped key, commitment and body: every byte matters.
        for (i in listOf(6, 12, 15, 30, 19 + 1119, 19 + 1125, 19 + 1168 + 5, file.size - 3)) {
            val bad = file.copyOf().also { it[i] = (it[i].toInt() xor 0x40).toByte() }
            val dir = File(tmp, "$i").also { it.mkdirs() }
            assertThrows<SfeException> { open(bad, seedA, dir = dir) }
        }
        assertThrows<SfeException> { open(file.copyOf(500), seedA, dir = tmp) }
    }

    @Test
    fun recipientLimits() {
        assertThrows<IllegalArgumentException> { encryptFor(ByteArray(1)) } // neither a password nor people
        assertThrows<RecipientsException> { Engine.newHeaderV3(emptyList(), 4096) }
        val many = List(65) { i -> PublicKey(Xwing.publicKey(ByteArray(32) { i.toByte() })) }
        assertThrows<RecipientsException> { Engine.newHeaderV3(many, 4096) }
        assertEquals(64, Engine.newHeaderV3(many.take(64), 4096).first.recipients.size)
    }
}

class KeyRingTest {
    @Test
    fun keepsKeysAndContacts(@TempDir tmp: File) {
        val ring = KeyRing(File(tmp, "keys"))
        assertEquals(0, ring.mine().size)
        val mine = ring.create("Phone", "a passphrase", FAST)
        assertEquals(listOf("Phone"), ring.mine().map { it.name })
        assertContentEquals(Xwing.publicKey(mine.unlock("a passphrase").seed), mine.info.publicKey)
        assertThrows<InvalidKeyException> { ring.importPrivate(mine.file.readBytes()) }
        assertThrows<InvalidKeyException> { ring.addContact(mine.public.toText()) }

        val bob = PublicKey(Xwing.publicKey(ByteArray(32) { 7 }), "Bob")
        val contact = ring.addContact(bob.toText(), name = "Bob (work)")
        assertEquals("Bob (work)", contact.name)
        assertThrows<InvalidKeyException> { ring.addContact(bob.toText()) }
        assertEquals(listOf("Bob (work)"), KeyRing(File(tmp, "keys")).contacts().map { it.name })

        // Import picks the right kind from the file.
        val other = Keys.create("Laptop", "x", FAST).second
        assertTrue(ring.importFile(other) is KeyRing.MyKey)
        assertTrue(ring.importFile(PublicKey(Xwing.publicKey(ByteArray(32) { 9 }), "Carol").toText().toByteArray()) is KeyRing.Contact)
        assertThrows<InvalidKeyException> { ring.importFile(byteArrayOf(-1, -2, -3)) }
        assertEquals(2, ring.mine().size)
        assertEquals(2, ring.contacts().size)

        // Damaged files are skipped, never deleted.
        File(tmp, "keys/mine/broken.sfekey").writeBytes(byteArrayOf(1, 2, 3))
        assertEquals(2, ring.mine().size)
        assertTrue(File(tmp, "keys/mine/broken.sfekey").exists())

        ring.removeContact(contact.id)
        ring.deleteMine(mine.id)
        assertEquals(listOf("Laptop"), ring.mine().map { it.name })
        assertEquals(listOf("Carol"), ring.contacts().map { it.name })
        assertThrows<InvalidKeyException> { ring.deleteMine(mine.id) }
    }
}
