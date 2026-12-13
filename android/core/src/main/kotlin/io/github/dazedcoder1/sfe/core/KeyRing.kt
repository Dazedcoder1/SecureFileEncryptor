package io.github.dazedcoder1.sfe.core

import java.io.File
import java.io.IOException

/**
 * Where the app keeps key pairs and other people's public keys, as the desktop
 * app does (sfe/storage/keyring.py):
 *
 *   keys/mine/<id>.sfekey        your key pairs (private part passphrase-encrypted)
 *   keys/contacts/<id>.sfepub    public keys of people you send files to
 *
 * `<id>` is the key's fingerprint without spaces, so the same key is never stored twice.
 */
class KeyRing(val root: File) {
    private val mineDir = File(root, "mine")
    private val contactsDir = File(root, "contacts")

    class MyKey(val file: File, val info: KeyFileInfo) {
        val name: String get() = info.name.ifEmpty { "Unnamed key" }
        val id: String get() = info.id
        val fingerprint: String get() = info.fingerprint
        val public: PublicKey get() = PublicKey(info.publicKey, info.name)
        fun unlock(passphrase: String): PrivateKey = Keys.unlock(file.readBytes(), passphrase)
    }

    class Contact(val file: File, val public: PublicKey) {
        val name: String get() = public.name.ifEmpty { "Unnamed key" }
        val id: String get() = public.id
        val fingerprint: String get() = public.fingerprint
    }

    /** Your keys, oldest first. Unreadable or damaged files are skipped, never deleted. */
    fun mine(): List<MyKey> =
        (mineDir.listFiles { f -> f.name.endsWith(Keys.PRIVATE_EXTENSION) } ?: emptyArray())
            .mapNotNull { f -> runCatching { MyKey(f, Keys.keyFileInfo(f.readBytes())) }.getOrNull() }
            .sortedWith(compareBy({ it.info.created }, { it.name.lowercase() }))

    fun contacts(): List<Contact> =
        (contactsDir.listFiles { f -> f.name.endsWith(Keys.PUBLIC_EXTENSION) } ?: emptyArray())
            .mapNotNull { f -> runCatching { Contact(f, Keys.parsePublicKey(f.readText())) }.getOrNull() }
            .sortedBy { it.name.lowercase() }

    private fun writeAtomically(target: File, data: ByteArray) {
        target.parentFile?.mkdirs()
        val tmp = File(target.parentFile, ".key-${System.nanoTime()}")
        try {
            tmp.writeBytes(data)
            if (!tmp.renameTo(target)) throw IOException("Could not save the key.")
        } finally {
            tmp.delete()
        }
    }

    /** Make and keep a new key pair, sealed with [passphrase]. */
    fun create(name: String, passphrase: String, params: KdfParams = SecurityLevel.STANDARD.params): MyKey {
        require(passphrase.isNotEmpty()) { "passphrase must not be empty" }
        val (_, data) = Keys.create(name, passphrase, params)
        return importPrivate(data)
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
    }

    /** Add someone's public key from its text. A non-empty [name] replaces the one in the text. */
    fun addContact(text: String, name: String? = null): Contact {
        var public = Keys.parsePublicKey(text)
        if (name != null && Keys.cleanName(name).isNotEmpty()) public = PublicKey(public.key, Keys.cleanName(name))
        if (mine().any { it.info.publicKey.contentEquals(public.key) }) {
            throw InvalidKeyException("This is one of your own keys. It is already listed under Your keys.")
        }
        val file = File(contactsDir, public.id + Keys.PUBLIC_EXTENSION)
        if (file.exists()) {
            val existing = runCatching { Keys.parsePublicKey(file.readText()).name }.getOrDefault("")
            throw InvalidKeyException("This key is already saved as “${existing.ifEmpty { "unnamed" }}”.")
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
}
