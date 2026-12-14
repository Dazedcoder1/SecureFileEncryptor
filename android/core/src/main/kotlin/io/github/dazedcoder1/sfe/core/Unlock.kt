package io.github.dazedcoder1.sfe.core

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Unlock copies: a key's seed sealed with the answer of a passkey or security key,
 * the same as sfe/core/unlock.py and docs/FORMAT.md ("Unlock copies").
 *
 * input = SHA-256("SFE unlock v1" || key id)
 * wrap  = HKDF-SHA256(output, salt = 32 random bytes, info = "SFE unlock wrap v1" || key id)
 * copy  = AES-256-GCM(wrap, 12-byte nonce, seed, aad = "SFE unlock v1" || key id || credential id)
 */
object Unlock {
    const val VERSION = 1
    const val PASSKEY = "passkey"
    const val SECURITY_KEY = "security-key"
    private val KINDS = setOf(PASSKEY, SECURITY_KEY)
    private val DOMAIN = "SFE unlock v1".toByteArray(Charsets.US_ASCII)
    private val WRAP_INFO = "SFE unlock wrap v1".toByteArray(Charsets.US_ASCII)
    private val random = SecureRandom()
    private val KEY_ID = Regex("[0-9a-f]{20}")

    private fun idBytes(keyId: String): ByteArray {
        if (!KEY_ID.matches(keyId)) throw InvalidKeyException("That key id is not valid.")
        return keyId.toByteArray(Charsets.US_ASCII)
    }

    /** The 32 bytes given to the passkey or security key for this key. */
    fun prfInput(keyId: String): ByteArray = MessageDigest.getInstance("SHA-256").digest(DOMAIN + idBytes(keyId))

    /** HKDF-SHA256 with a salt (an empty salt means none, as RFC 5869 says). */
    fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        val gen = HKDFBytesGenerator(SHA256Digest())
        gen.init(HKDFParameters(ikm, salt.takeIf { it.isNotEmpty() }, info))
        return ByteArray(length).also { gen.generateBytes(it, 0, it.size) }
    }

    private fun wrapKey(output: ByteArray, salt: ByteArray, keyId: String): ByteArray {
        if (output.size != 32) throw InvalidKeyException("The passkey or security key gave an answer of the wrong length.")
        return hkdf(output, salt, WRAP_INFO + idBytes(keyId))
    }

    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            updateAAD(aad)
        }

    /** Seal [seed] with the authenticator's [output]. [salt] and [nonce] are for test vectors only. */
    fun seal(
        output: ByteArray,
        seed: ByteArray,
        keyId: String,
        credential: ByteArray,
        kind: String,
        salt: ByteArray = ByteArray(32).also { random.nextBytes(it) },
        nonce: ByteArray = ByteArray(12).also { random.nextBytes(it) },
    ): UnlockCopy {
        require(kind in KINDS) { "unknown kind $kind" }
        require(seed.size == Xwing.SEED_SIZE && credential.size in 1..1023) { "bad seed or credential" }
        val sealed = gcm(Cipher.ENCRYPT_MODE, wrapKey(output, salt, keyId), nonce, DOMAIN + idBytes(keyId) + credential)
            .doFinal(seed)
        return UnlockCopy(kind, keyId, credential.copyOf(), salt.copyOf(), nonce.copyOf(), sealed, System.currentTimeMillis() / 1000)
    }

    /** The seed back. Throws [WrongPasswordException] if this passkey or security key isn't the one. */
    fun openSeed(copy: UnlockCopy, output: ByteArray): ByteArray {
        val key = wrapKey(output, copy.salt, copy.keyId)
        return try {
            gcm(Cipher.DECRYPT_MODE, key, copy.nonce, DOMAIN + idBytes(copy.keyId) + copy.credential).doFinal(copy.sealed)
        } catch (e: AEADBadTagException) {
            throw WrongPasswordException("This passkey or security key doesn't unlock this key.")
        }
    }

    /** Unlock the key described by [info] (read from its `.sfekey` file). */
    fun openKey(copy: UnlockCopy, output: ByteArray, info: KeyFileInfo): PrivateKey {
        if (copy.keyId != info.id) throw InvalidKeyException("This unlock belongs to another key.")
        val seed = openSeed(copy, output)
        if (!Xwing.publicKey(seed).contentEquals(info.publicKey)) throw InvalidKeyException("This unlock belongs to another key.")
        return PrivateKey(seed, info.name, info.created)
    }

    internal fun b64(data: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(data)

    internal fun unb64(text: Any?): ByteArray {
        if (text !is String || !Regex("[A-Za-z0-9_-]*").matches(text)) throw IllegalArgumentException("not base64url")
        return Base64.getUrlDecoder().decode(text)
    }

    /** Read a stored copy (the JSON shape shared with the desktop app and the website). */
    fun fromJson(text: String): UnlockCopy {
        val damaged = InvalidKeyException("The saved passkey or security key unlock is damaged. Turn it off and on again.")
        val m = try {
            Json.parse(text) as? Map<*, *>
        } catch (e: IllegalArgumentException) {
            null
        } ?: throw damaged
        if ((m["v"] as? Number)?.toLong() != VERSION.toLong()) {
            throw InvalidKeyException("This unlock was set up by a newer version of the app.")
        }
        val copy = try {
            UnlockCopy(
                kind = m["kind"] as? String ?: throw damaged,
                keyId = m["key"] as? String ?: throw damaged,
                credential = unb64(m["credential"]),
                salt = unb64(m["salt"]),
                nonce = unb64(m["nonce"]),
                sealed = unb64(m["copy"]),
                added = (m["added"] as? Number)?.toLong() ?: 0,
            )
        } catch (e: IllegalArgumentException) {
            throw damaged
        }
        if (copy.kind !in KINDS || !KEY_ID.matches(copy.keyId) || copy.credential.size !in 1..1023 ||
            copy.salt.size != 32 || copy.nonce.size != 12 || copy.sealed.size != Xwing.SEED_SIZE + 16
        ) {
            throw damaged
        }
        return copy
    }
}

/** A key's seed, sealed for one passkey or security key. Safe to store; useless without it. */
class UnlockCopy(
    val kind: String,
    val keyId: String,
    val credential: ByteArray,
    val salt: ByteArray,
    val nonce: ByteArray,
    val sealed: ByteArray,
    val added: Long = 0,
) {
    fun toJson(): String = Json.obj(
        "v" to Unlock.VERSION,
        "kind" to kind,
        "key" to keyId,
        "credential" to Unlock.b64(credential),
        "salt" to Unlock.b64(salt),
        "nonce" to Unlock.b64(nonce),
        "copy" to Unlock.b64(sealed),
        "added" to added,
    )
}
