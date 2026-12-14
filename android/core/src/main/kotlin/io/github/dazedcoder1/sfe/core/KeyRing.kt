package io.github.dazedcoder1.sfe.core

import java.io.File
import java.io.IOException

/**
 * Where the app keeps key pairs and other people's public keys, as the desktop
 * app does (sfe/storage/keyring.py):
 *
 *   keys/mine/<id>.sfekey        your key pairs (private part passphrase-encrypted)
 *   keys/mine/<id>.sfepub        their full public keys (with the signing key),
 *                                saved when a key is made or unlocked
 *   keys/contacts/<id>.sfepub    public keys of people you send files to
 *
 * `<id>` is the key's version 1 fingerprint (of the encryption key) without spaces,
 * so the same key is never stored twice.
 */
class KeyRing(val root: File) {
    private val mineDir = File(root, "mine")
    private val contactsDir = File(root, "contacts")

    /** One of your key pairs. [signingKey] comes from the saved full public key, once the key was made or unlocked here. */
    class MyKey(val file: File, val info: KeyFileInfo, val signingKey: ByteArray? = null) {
        val name: String get() = info.name.ifEmpty { "Unnamed key" }
        val id: String get() = info.id

        /** The full public key when known; else the encryption key alone (unlock the key once to fill it in). */
        val public: PublicKey get() = PublicKey(info.publicKey, info.name, signingKey)
        val fingerprint: String get() = public.fingerprint
        fun unlock(passphrase: String): PrivateKey =
            Keys.unlock(file.readBytes(), passphrase).also { if (signingKey == null) rememberPublic(file, it) }
    }

    /** [upgraded]: an `sfepub1` contact just got its signing key (its fingerprint changed). */
    class Contact(val file: File, val public: PublicKey, val upgraded: Boolean = false) {
        val name: String get() = public.name.ifEmpty { "Unnamed key" }
        val id: String get() = public.id
        val fingerprint: String get() = public.fingerprint
    }

    /** Your keys, oldest first. Unreadable or damaged files are skipped, never deleted. */
    fun mine(): List<MyKey> =
        (mineDir.listFiles { f -> f.name.endsWith(Keys.PRIVATE_EXTENSION) } ?: emptyArray())
            .mapNotNull { f ->
                runCatching { Keys.keyFileInfo(f.readBytes()).let { MyKey(f, it, savedSigningKey(f, it)) } }.getOrNull()
            }
            .sortedWith(compareBy({ it.info.created }, { it.name.lowercase() }))

    fun contacts(): List<Contact> =
        (contactsDir.listFiles { f -> f.name.endsWith(Keys.PUBLIC_EXTENSION) } ?: emptyArray())
            .mapNotNull { f -> runCatching { Contact(f, Keys.parsePublicKey(f.readText())) }.getOrNull() }
            .sortedBy { it.name.lowercase() }

    /** Make and keep a new key pair, sealed with [passphrase]. */
    fun create(name: String, passphrase: String, params: KdfParams = SecurityLevel.STANDARD.params): MyKey {
        require(passphrase.isNotEmpty()) { "passphrase must not be empty" }
        val (private, data) = Keys.create(name, passphrase, params)
        val key = importPrivate(data)
        rememberPublic(key.file, private)
        return MyKey(key.file, key.info, savedSigningKey(key.file, key.info))
    }

    /** Add a `.sfekey` backup. It stays encrypted; no passphrase is needed. */
    fun importPrivate(data: ByteArray): MyKey {
        val info = Keys.keyFileInfo(data)
        val file = File(mineDir, info.id + Keys.PRIVATE_EXTENSION)
        if (file.exists()) throw InvalidKeyException("You already have the key “${info.name.ifEmpty { "unnamed" }}”.")
        writeAtomically(file, data)
        return MyKey(file, info)
    }

    fun deleteMine(id: String) {
        val key = mine().firstOrNull { it.id == id } ?: throw InvalidKeyException("That key was not found.")
        key.file.delete()
        publicFile(key.file).delete()
    }

    /**
     * Add someone's public key from its text. A non-empty [name] replaces the one in the text.
     *
     * An `sfepub2` key for a contact saved as `sfepub1` replaces the old one (same
     * encryption key, now with the signing key). Its fingerprint changes, so the
     * result is marked [Contact.upgraded] and the user should compare it again.
     */
    fun addContact(text: String, name: String? = null): Contact {
        var public = Keys.parsePublicKey(text)
        val named = name != null && Keys.cleanName(name).isNotEmpty()
        if (named) public = public.withName(name!!)
        if (mine().any { it.info.publicKey.contentEquals(public.key) }) {
            throw InvalidKeyException("This is one of your own keys. It is already listed under Your keys.")
        }
        val file = File(contactsDir, public.id + Keys.PUBLIC_EXTENSION)
        if (file.exists()) {
            val existing = runCatching { Keys.parsePublicKey(file.readText()) }.getOrNull()
            if (existing != null && public.canSign && !existing.canSign && existing.key.contentEquals(public.key)) {
                if (!named) public = public.withName(existing.name.ifEmpty { public.name })
                writeAtomically(file, public.toText().toByteArray())
                return Contact(file, public, upgraded = true)
            }
            throw InvalidKeyException("This key is already saved as “${existing?.name?.ifEmpty { null } ?: "unnamed"}”.")
        }
        writeAtomically(file, public.toText().toByteArray())
        return Contact(file, public)
    }

    fun removeContact(id: String) {
        val contact = contacts().firstOrNull { it.id == id } ?: throw InvalidKeyException("That contact was not found.")
        contact.file.delete()
    }

    /** Import a `.sfekey` (your key) or a public key file (a contact). */
    fun importFile(data: ByteArray): Any {
        if (Keys.isKeyFile(data)) return importPrivate(data)
        val text = try {
            Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(data)).toString()
        } catch (e: java.nio.charset.CharacterCodingException) {
            throw InvalidKeyException("This file is not a key.")
        }
        return addContact(text)
    }

    /** Your key or the contact whose full public key (signing key included) is [signer]. */
    fun whoSigned(signer: PublicKey): Any? =
        mine().firstOrNull { it.public.sameSigner(signer) } ?: contacts().firstOrNull { it.public.sameSigner(signer) }

    private companion object {
        fun writeAtomically(target: File, data: ByteArray) {
            target.parentFile?.mkdirs()
            val tmp = File(target.parentFile, ".key-${System.nanoTime()}")
            try {
                tmp.writeBytes(data)
                if (!tmp.renameTo(target)) throw IOException("Could not save the key.")
            } finally {
                tmp.delete()
            }
        }

        fun publicFile(privateFile: File) =
            File(privateFile.parentFile, privateFile.name.removeSuffix(Keys.PRIVATE_EXTENSION) + Keys.PUBLIC_EXTENSION)

        /** Save the full public key beside the key file, so it can be shared without the passphrase. */
        fun rememberPublic(privateFile: File, private: PrivateKey) {
            // Only a convenience: if it fails, the passphrase is asked for again next time.
            runCatching { writeAtomically(publicFile(privateFile), (private.public.encode() + "\n").toByteArray()) }
        }

        fun savedSigningKey(privateFile: File, info: KeyFileInfo): ByteArray? {
            val saved = runCatching { Keys.parsePublicKey(publicFile(privateFile).readText()) }.getOrNull() ?: return null
            return if (saved.key.contentEquals(info.publicKey)) saved.signingKey else null
        }
    }
}
