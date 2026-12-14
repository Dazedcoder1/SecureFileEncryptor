package io.github.dazedcoder1.sfe

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.dazedcoder1.sfe.core.Kdf
import io.github.dazedcoder1.sfe.core.KdfParams
import io.github.dazedcoder1.sfe.core.KeyRing
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * The sealed copy behind fingerprint unlock, on the phone's real Android Keystore.
 * The Keystore key here needs no fingerprint (an emulator has no sensor); everything else is the same.
 */
@RunWith(AndroidJUnit4::class)
class BiometricVaultTest {
    private lateinit var root: File
    private lateinit var ring: KeyRing
    private lateinit var vault: BiometricVault
    private val fast = KdfParams(Kdf.ARGON2ID, 1, 8 * 1024, 1)

    @Before
    fun setUp() {
        root = File(InstrumentationRegistry.getInstrumentation().targetContext.cacheDir, "biometric-test-${System.nanoTime()}")
        ring = KeyRing(File(root, "keys"))
        vault = BiometricVault(File(root, "keys/biometric"), requireAuth = false)
    }

    @After
    fun tearDown() {
        for (id in vault.keysWithItOn()) vault.turnOff(id)
        root.deleteRecursively()
    }

    private fun turnOn(key: KeyRing.MyKey) {
        val unlocked = key.unlock("pass phrase")
        vault.turnOn(key.id, vault.cipherToTurnOn(key.id), unlocked)
    }

    @Test
    fun opensTheSameKeyAsThePassphrase() {
        val key = ring.create("Phone", "pass phrase", fast)
        assertFalse(vault.isOn(key.id))
        turnOn(key)
        assertTrue(vault.isOn(key.id))
        assertEquals(setOf(key.id), vault.keysWithItOn())

        val opened = vault.unlock(key.id, vault.cipherToUnlock(key.id), key.info)
        assertArrayEquals(key.unlock("pass phrase").seed, opened.seed)
        assertEquals("Phone", opened.name)
        // The passphrase still works and the key file is untouched.
        key.unlock("pass phrase")
    }

    @Test
    fun aDamagedCopyIsTurnedOff() {
        val key = ring.create("Phone", "pass phrase", fast)
        turnOn(key)
        val file = File(root, "keys/biometric/${key.id}.bin")
        val data = file.readBytes()
        data[data.size - 1] = (data[data.size - 1].toInt() xor 1).toByte()
        file.writeBytes(data)

        val cipher = vault.cipherToUnlock(key.id)
        assertThrows(BiometricChangedException::class.java) { vault.unlock(key.id, cipher, key.info) }
        assertFalse(vault.isOn(key.id))
        key.unlock("pass phrase")
    }

    @Test
    fun aCopyMovedToAnotherKeyIsRefused() {
        val a = ring.create("A", "pass phrase", fast)
        val b = ring.create("B", "pass phrase", fast)
        turnOn(a)
        turnOn(b)
        // Swap the files: each is sealed to its own key id, so neither opens as the other.
        val dir = File(root, "keys/biometric")
        val fa = File(dir, "${a.id}.bin").readBytes()
        File(dir, "${a.id}.bin").writeBytes(File(dir, "${b.id}.bin").readBytes())
        File(dir, "${b.id}.bin").writeBytes(fa)
        assertThrows(BiometricChangedException::class.java) { vault.unlock(a.id, vault.cipherToUnlock(a.id), a.info) }
        assertFalse(vault.isOn(a.id))
    }

    @Test
    fun aMissingKeystoreKeyTurnsItOff() {
        val key = ring.create("Phone", "pass phrase", fast)
        turnOn(key)
        // What Android does when a new fingerprint is added: the Keystore key is gone.
        val store = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        store.deleteEntry("sfe-biometric-${key.id}-test")
        assertThrows(BiometricChangedException::class.java) { vault.cipherToUnlock(key.id) }
        assertFalse(vault.isOn(key.id))
    }

    @Test
    fun turningOffRemovesTheCopy() {
        val key = ring.create("Phone", "pass phrase", fast)
        turnOn(key)
        vault.turnOff(key.id)
        assertFalse(vault.isOn(key.id))
        assertTrue(vault.keysWithItOn().isEmpty())
        assertThrows(BiometricChangedException::class.java) { vault.cipherToUnlock(key.id) }
    }

    @Test
    fun refusesOddKeyIds() {
        assertThrows(IllegalArgumentException::class.java) { vault.isOn("../mine/x") }
    }
}
