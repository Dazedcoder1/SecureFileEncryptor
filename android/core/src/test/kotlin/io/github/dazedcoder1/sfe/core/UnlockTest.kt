package io.github.dazedcoder1.sfe.core

import org.json.JSONObject
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.File
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

/** Unlock copies, checked against RFC 5869 and the vectors shared with the desktop app and the website. */
class UnlockTest {
    private val data = JSONObject(File("../../tests/data/unlock.json").readText())
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }
    private val id = "0123456789abcdef0123"
    private val out = ByteArray(32) { 0x11 }
    private val seed = ByteArray(32) { 0x22 }

    @Test
    fun hkdfMatchesRfc5869() {
        val cases = data.getJSONArray("hkdf_rfc5869")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val okm = Unlock.hkdf(hex(c.getString("ikm")), hex(c.getString("salt")), hex(c.getString("info")), c.getInt("length"))
            assertEquals(c.getString("okm"), okm.hex(), c.getString("case"))
        }
    }

    @Test
    fun matchesSharedVectors() {
        val vectors = data.getJSONArray("vectors")
        for (i in 0 until vectors.length()) {
            val v = vectors.getJSONObject(i)
            assertEquals(v.getString("prf_input"), Unlock.prfInput(v.getString("key_id")).hex())
            val copy = Unlock.seal(
                hex(v.getString("output")), hex(v.getString("seed")), v.getString("key_id"),
                hex(v.getString("credential")), v.getString("kind"),
                salt = hex(v.getString("salt")), nonce = hex(v.getString("nonce")),
            )
            assertEquals(v.getString("copy"), copy.sealed.hex())
            assertEquals(v.getString("seed"), Unlock.openSeed(copy, hex(v.getString("output"))).hex())
        }
    }

    @Test
    fun roundTripAndRefusals() {
        val a = Unlock.seal(out, seed, id, byteArrayOf(1, 2), Unlock.PASSKEY)
        val b = Unlock.seal(out, seed, id, byteArrayOf(1, 2), Unlock.PASSKEY)
        assertNotEquals(a.salt.hex(), b.salt.hex())
        assertContentEquals(seed, Unlock.openSeed(Unlock.fromJson(a.toJson()), out))
        assertThrows<WrongPasswordException> { Unlock.openSeed(a, ByteArray(32) { 0x12 }) }
        val moved = UnlockCopy(a.kind, a.keyId, byteArrayOf(1, 3), a.salt, a.nonce, a.sealed)
        assertThrows<WrongPasswordException> { Unlock.openSeed(moved, out) }
        assertThrows<InvalidKeyException> { Unlock.seal(ByteArray(16), seed, id, byteArrayOf(1), Unlock.PASSKEY) }
        assertThrows<InvalidKeyException> { Unlock.prfInput("ABC") }
    }

    @Test
    fun damagedJsonIsRefused() {
        val good = JSONObject(Unlock.seal(out, seed, id, byteArrayOf(1, 2), Unlock.PASSKEY).toJson())
        for ((k, v) in listOf("kind" to "password", "key" to "ABC", "salt" to "AAAA", "copy" to "AA", "credential" to "", "nonce" to "!!")) {
            val bad = JSONObject(good.toString()).put(k, v)
            assertThrows<InvalidKeyException>(k) { Unlock.fromJson(bad.toString()) }
        }
        val newer = assertThrows<InvalidKeyException> { Unlock.fromJson(JSONObject(good.toString()).put("v", 2).toString()) }
        assertEquals("This unlock was set up by a newer version of the app.", newer.message)
        assertThrows<InvalidKeyException> { Unlock.fromJson("[1]") }
        assertThrows<InvalidKeyException> { Unlock.fromJson("not json") }
    }

    @Test
    fun opensOnlyItsOwnKey() {
        val keySeed = Xwing.newSeed()
        val info = Keys.keyFileInfo(Keys.seal(PrivateKey(keySeed, "Laptop", 7), "a passphrase", FAST))
        val copy = Unlock.seal(out, keySeed, info.id, byteArrayOf(9), Unlock.SECURITY_KEY)
        val opened = Unlock.openKey(copy, out, info)
        assertContentEquals(keySeed, opened.seed)
        assertEquals("Laptop", opened.name)
        val other = Keys.keyFileInfo(Keys.seal(PrivateKey(Xwing.newSeed(), "Other", 8), "a passphrase", FAST))
        assertThrows<InvalidKeyException> { Unlock.openKey(copy, out, other) }
        val wrong = Unlock.seal(out, seed, info.id, byteArrayOf(9), Unlock.SECURITY_KEY)
        assertThrows<InvalidKeyException> { Unlock.openKey(wrong, out, info) }
    }
}
