package io.github.dazedcoder1.sfe.core

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.Normalizer
import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Key pairs for public-key encryption, matching sfe/core/keys.py and docs/FORMAT.md.
 *
 * A public key travels as text: a few `#` comment lines for people, then one
 * `sfepub2<base64url(kem_id || key || signing key || checksum)>` line (older keys:
 * `sfepub1…`, the encryption key alone). The signing key ([Sig]) comes from the same seed. A private key is a 32-byte
 * X-Wing seed, kept only as a `.sfekey` file sealed with AES-256-GCM under a key from
 * the passphrase (Argon2id). Name, creation time and public key are readable without
 * the passphrase and are authenticated with the seed.
 */
object Keys {
    const val KEM_XWING = 1
    const val PUBLIC_PREFIX = "sfepub1" // encryption key only
    const val PUBLIC_PREFIX_V2 = "sfepub2" // encryption key and signing key
    const val PUBLIC_EXTENSION = ".sfepub"
    const val PRIVATE_EXTENSION = ".sfekey"
    const val MAX_NAME_LENGTH = 64

    private val PRIV_MAGIC = "SFEK".toByteArray()
    private const val PRIV_VERSION = 1
    private const val PRIV_HEAD_SIZE = 54
    private const val TAG = 16
    private val PRIV_INFO = "SFE private key file v1".toByteArray()
    private val FINGERPRINT_DOMAIN = "SFE public key fingerprint v1".toByteArray()
    private val FINGERPRINT_DOMAIN_V2 = "SFE public key fingerprint v2".toByteArray()
    private val random = SecureRandom()

    private fun damagedPublic() = InvalidKeyException("This public key is damaged (it may have been copied incompletely).")
    private fun damagedPrivate() = InvalidKeyException("This private key file is damaged.")
    private fun unknownKem() = InvalidKeyException("This key uses a kind of encryption this version of the app does not know.")

    /** Trim and normalise a key's display name, as the desktop app does. Names are labels only. */
    fun cleanName(name: String): String {
        val nfc = Normalizer.normalize(name, Normalizer.Form.NFC)
        val kept = StringBuilder()
        nfc.codePoints().forEach { cp ->
            // Python's str.isprintable(): no control, format, private, unassigned or
            // separator characters, except the ordinary space.
            val printable = cp == ' '.code || when (Character.getType(cp).toByte()) {
                Character.CONTROL, Character.FORMAT, Character.PRIVATE_USE, Character.SURROGATE, Character.UNASSIGNED,
                Character.SPACE_SEPARATOR, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR,
                -> false
                else -> true
            }
            if (printable) kept.appendCodePoint(cp)
        }
        val squeezed = kept.split(' ').filter { it.isNotEmpty() }.joinToString(" ")
        val cps = squeezed.codePoints().toArray()
        return if (cps.size <= MAX_NAME_LENGTH) squeezed else String(cps, 0, MAX_NAME_LENGTH)
    }

    private fun sha256(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        parts.forEach { md.update(it) }
        return md.digest()
    }

    private fun grouped(digest: ByteArray): String =
        digest.copyOf(10).joinToString("") { "%02X".format(it) }.chunked(4).joinToString(" ")

    /**
     * 20 hex digits in groups of four, for checking a key with its owner. With a
     * [signingKey] it covers that too (fingerprint v2); without, the encryption key alone (v1).
     */
    fun fingerprint(publicKey: ByteArray, signingKey: ByteArray? = null): String =
        if (signingKey == null) {
            grouped(sha256(FINGERPRINT_DOMAIN, byteArrayOf(KEM_XWING.toByte()), publicKey))
        } else {
            grouped(sha256(FINGERPRINT_DOMAIN_V2, byteArrayOf(KEM_XWING.toByte()), publicKey, signingKey))
        }

    /** Version 1 fingerprint without spaces, lower case: the key's id and file name. It stays the same when the signing key is added. */
    fun keyId(publicKey: ByteArray): String = fingerprint(publicKey).replace(" ", "").lowercase()

    /** The one-line form: `sfepub2…` with a signing key, else `sfepub1…`. */
    fun encodePublicKey(publicKey: ByteArray, signingKey: ByteArray? = null): String {
        val body = byteArrayOf(KEM_XWING.toByte()) + publicKey + (signingKey ?: ByteArray(0))
        val prefix = if (signingKey != null) PUBLIC_PREFIX_V2 else PUBLIC_PREFIX
        return prefix + Base64.getUrlEncoder().withoutPadding().encodeToString(body + sha256(body).copyOf(4))
    }

    /** The text people send each other, as the desktop app writes it. */
    fun publicKeyText(publicKey: ByteArray, name: String = "", signingKey: ByteArray? = null): String {
        val lines = mutableListOf("# Secure File Encryptor public key")
        val clean = cleanName(name)
        if (clean.isNotEmpty()) lines += "# Name: $clean"
        lines += "# Fingerprint: ${fingerprint(publicKey, signingKey)}"
        lines += encodePublicKey(publicKey, signingKey)
        return lines.joinToString("\n") + "\n"
    }

    /** One `sfepub1…` or `sfepub2…` line; returns the encryption key only. */
    fun decodePublicKey(line: String): ByteArray = decodePublicKeyLine(line).key

    /** One `sfepub1…` or `sfepub2…` line (spaces and line breaks inside are ignored). */
    fun decodePublicKeyLine(line: String, name: String = ""): PublicKey {
        val compact = line.filterNot { it.isWhitespace() }
        val signed = compact.startsWith(PUBLIC_PREFIX_V2)
        if (!signed && !compact.startsWith(PUBLIC_PREFIX)) throw InvalidKeyException("This is not a Secure File Encryptor public key.")
        val data = compact.substring(PUBLIC_PREFIX.length)
        if (!data.all { it.isLetterOrDigit() && it.code < 128 || it == '-' || it == '_' } || data.length % 4 == 1) throw damagedPublic()
        val raw = try {
            Base64.getUrlDecoder().decode(data)
        } catch (e: IllegalArgumentException) {
            throw damagedPublic()
        }
        if (raw.size < 6) throw damagedPublic()
        val body = raw.copyOfRange(0, raw.size - 4)
        if (!MessageDigest.isEqual(sha256(body).copyOf(4), raw.copyOfRange(raw.size - 4, raw.size))) throw damagedPublic()
        if ((body[0].toInt() and 0xff) != KEM_XWING) throw unknownKem()
        val end = 1 + Xwing.PUBLIC_KEY_SIZE
        if (body.size != end + (if (signed) Sig.PUBLIC_KEY_SIZE else 0)) {
            throw InvalidKeyException("This public key has the wrong length.")
        }
        val key = body.copyOfRange(1, end)
        Xwing.checkPublicKey(key)
        val signingKey = if (signed) body.copyOfRange(end, body.size).also { Sig.checkPublicKey(it) } else null
        return PublicKey(key, name, signingKey)
    }

    /** A public key file or pasted text. The `# Name:` line is optional. */
    fun parsePublicKey(text: String): PublicKey {
        var name = ""
        var keyLine: String? = null
        for (raw in text.lines()) {
            val line = raw.trim()
            if (line.isEmpty()) continue
            if (line.startsWith("#")) {
                val comment = line.substring(1).trim()
                if (comment.lowercase().startsWith("name:") && name.isEmpty()) name = comment.substring(5).trim()
                continue
            }
            if (keyLine != null) {
                if (line.startsWith(PUBLIC_PREFIX) || line.startsWith(PUBLIC_PREFIX_V2)) {
                    throw InvalidKeyException("This text holds more than one public key. Add them one at a time.")
                }
                keyLine += line // a key wrapped over several lines
            } else {
                keyLine = line
            }
        }
        if (keyLine == null) throw InvalidKeyException("No public key was found in this text.")
        return decodePublicKeyLine(keyLine, cleanName(name))
    }

    // ------------------------------------------------------------ private key files

    fun isKeyFile(data: ByteArray): Boolean = data.size >= 4 && data.copyOf(4).contentEquals(PRIV_MAGIC)

    private class Parsed(val info: KeyFileInfo, val salt: ByteArray, val nonce: ByteArray, val clear: ByteArray, val sealed: ByteArray)

    private fun parse(data: ByteArray): Parsed {
        if (data.size < PRIV_HEAD_SIZE || !isKeyFile(data)) {
            throw InvalidKeyException("This is not a Secure File Encryptor private key file.")
        }
        val buf = ByteBuffer.wrap(data)
        buf.position(4)
        val version = buf.get().toInt() and 0xff
        if (version != PRIV_VERSION) {
            throw InvalidKeyException("This private key was made by a newer version of the app.")
        }
        if ((buf.get().toInt() and 0xff) != KEM_XWING) throw unknownKem()
        val params = KdfParams(buf.get().toInt() and 0xff, buf.int, buf.int, buf.get().toInt() and 0xff)
        val salt = ByteArray(16).also { buf.get(it) }
        val nonce = ByteArray(12).also { buf.get(it) }
        val created = buf.long
        val nameLength = buf.short.toInt() and 0xffff
        if (nameLength > 4 * MAX_NAME_LENGTH) throw damagedPrivate()
        val pkStart = PRIV_HEAD_SIZE + nameLength
        val pkEnd = pkStart + Xwing.PUBLIC_KEY_SIZE
        if (data.size != pkEnd + Xwing.SEED_SIZE + TAG) throw damagedPrivate()
        val name = try {
            params.validate()
            val decoder = Charsets.UTF_8.newDecoder()
            cleanName(decoder.decode(ByteBuffer.wrap(data, PRIV_HEAD_SIZE, nameLength)).toString())
        } catch (e: Exception) {
            throw damagedPrivate()
        }
        val info = KeyFileInfo(name, created, params, data.copyOfRange(pkStart, pkEnd))
        return Parsed(info, salt, nonce, data.copyOfRange(0, pkEnd), data.copyOfRange(pkEnd, data.size))
    }

    /** Name, creation time, password-hashing settings and public key, without the passphrase. */
    fun keyFileInfo(data: ByteArray): KeyFileInfo = parse(data).info

    private fun fileKey(passphrase: String, salt: ByteArray, params: KdfParams): ByteArray =
        Kdf.hkdf(Kdf.deriveMasterKey(Passwords.toBytes(passphrase), salt, params), PRIV_INFO)

    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            updateAAD(aad)
        }

    /** The `.sfekey` bytes for a seed. */
    fun seal(key: PrivateKey, passphrase: String, params: KdfParams = SecurityLevel.STANDARD.params): ByteArray {
        params.validate()
        val name = cleanName(key.name).toByteArray(Charsets.UTF_8)
        val salt = ByteArray(16).also { random.nextBytes(it) }
        val nonce = ByteArray(12).also { random.nextBytes(it) }
        val head = ByteBuffer.allocate(PRIV_HEAD_SIZE)
            .put(PRIV_MAGIC).put(PRIV_VERSION.toByte()).put(KEM_XWING.toByte())
            .put(params.kdfId.toByte()).putInt(params.timeCost).putInt(params.memory).put(params.parallelism.toByte())
            .put(salt).put(nonce).putLong(key.created).putShort(name.size.toShort())
            .array()
        val clear = head + name + key.publicKey
        return clear + gcm(Cipher.ENCRYPT_MODE, fileKey(passphrase, salt, params), nonce, clear).doFinal(key.seed)
    }

    /** Open a `.sfekey` file. A wrong passphrase gives [WrongPasswordException]. */
    fun unlock(data: ByteArray, passphrase: String): PrivateKey {
        val p = parse(data)
        val seed = try {
            gcm(Cipher.DECRYPT_MODE, fileKey(passphrase, p.salt, p.info.params), p.nonce, p.clear).doFinal(p.sealed)
        } catch (e: AEADBadTagException) {
            throw WrongPasswordException("The passphrase for the key “${p.info.name.ifEmpty { "unnamed" }}” is incorrect.")
        }
        if (!MessageDigest.isEqual(Xwing.publicKey(seed), p.info.publicKey)) throw damagedPrivate()
        return PrivateKey(seed, p.info.name, p.info.created)
    }

    /** A new key pair. Returns it with its sealed `.sfekey` bytes. */
    fun create(name: String, passphrase: String, params: KdfParams = SecurityLevel.STANDARD.params): Pair<PrivateKey, ByteArray> {
        val key = PrivateKey(Xwing.newSeed(), cleanName(name), System.currentTimeMillis() / 1000)
        return key to seal(key, passphrase, params)
    }
}

/**
 * Someone's public key; [name] is only a label. [signingKey] (1984 bytes) is there
 * for `sfepub2` keys, which can sign files; `sfepub1` keys have none.
 */
class PublicKey(val key: ByteArray, val name: String = "", val signingKey: ByteArray? = null) {
    val canSign: Boolean get() = signingKey != null
    val fingerprint: String get() = Keys.fingerprint(key, signingKey)

    /** The fingerprint of the encryption key alone (what `sfepub1` keys show). */
    val fingerprintV1: String get() = Keys.fingerprint(key)
    val id: String get() = Keys.keyId(key)
    fun toText(): String = Keys.publicKeyText(key, name, signingKey)
    fun encode(): String = Keys.encodePublicKey(key, signingKey)
    fun withName(name: String) = PublicKey(key, Keys.cleanName(name), signingKey)

    /** True if both are the same complete key, signing key included. */
    fun sameSigner(other: PublicKey): Boolean =
        signingKey != null && other.signingKey != null && key.contentEquals(other.key) && signingKey.contentEquals(other.signingKey)
}

/** An unlocked private key. Keep it only as long as it is needed. */
class PrivateKey(val seed: ByteArray, val name: String = "", val created: Long = 0) {
    val publicKey: ByteArray by lazy { Xwing.publicKey(seed) }
    val signingKey: ByteArray by lazy { Sig.publicKey(seed) }

    /** The full public key (`sfepub2`): encryption key and signing key. */
    val public: PublicKey get() = PublicKey(publicKey, name, signingKey)

    fun sign(message: ByteArray): ByteArray = Sig.sign(seed, message)
}

/** What a `.sfekey` file shows without its passphrase (the encryption key only; the signing key needs the seed). */
class KeyFileInfo(val name: String, val created: Long, val params: KdfParams, val publicKey: ByteArray) {
    val fingerprint: String get() = Keys.fingerprint(publicKey)
    val id: String get() = Keys.keyId(publicKey)
}
