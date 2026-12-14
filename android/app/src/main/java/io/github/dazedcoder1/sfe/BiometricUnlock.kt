package io.github.dazedcoder1.sfe

import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import io.github.dazedcoder1.sfe.core.KeyFileInfo
import io.github.dazedcoder1.sfe.core.PrivateKey
import io.github.dazedcoder1.sfe.core.Xwing
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Fingerprint or face unlock no longer works for a key; the passphrase still does. */
class BiometricChangedException(message: String) : GeneralSecurityException(message)

/**
 * Optional fingerprint or face unlock for your private keys.
 *
 * Turning it on keeps a second copy of the key's secret seed, encrypted with
 * AES-256-GCM under a key that lives in the Android Keystore and is only usable
 * right after a strong biometric check (class 3). The `.sfekey` file and its
 * passphrase are not touched, so the passphrase always works. If someone adds a
 * fingerprint or face to the phone, Android destroys the Keystore key; the app
 * then turns this off for that key and asks for the passphrase.
 *
 * Copies live in app-private storage, which is excluded from backups, and the
 * Keystore key never leaves the phone.
 *
 * [requireAuth] is false only in tests, which can't touch a sensor.
 */
class BiometricVault(private val dir: File, private val requireAuth: Boolean = true) {
    private val keyStore: KeyStore by lazy { KeyStore.getInstance(STORE).apply { load(null) } }

    private fun check(keyId: String): String {
        require(ID.matches(keyId)) { "not a key id" }
        return keyId
    }

    private fun file(keyId: String) = File(dir, "${check(keyId)}.bin")
    private fun alias(keyId: String) = "sfe-biometric-${check(keyId)}${if (requireAuth) "" else "-test"}"
    private fun aad(keyId: String) = "sfe-biometric v1 $keyId".toByteArray()

    fun isOn(keyId: String): Boolean = file(keyId).isFile

    /** Ids of the keys that have it on. */
    fun keysWithItOn(): Set<String> =
        (dir.listFiles { f -> f.name.endsWith(".bin") } ?: emptyArray()).map { it.name.removeSuffix(".bin") }.filter(ID::matches).toSet()

    /** Step 1 of turning it on: a new Keystore key, and a cipher for the biometric prompt to unlock. */
    fun cipherToTurnOn(keyId: String): Cipher {
        val spec = KeyGenParameterSpec.Builder(alias(keyId), KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        if (requireAuth) {
            spec.setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(true)
            // Every use needs a fresh strong biometric check: no time window, no screen-lock PIN instead.
            if (Build.VERSION.SDK_INT >= 30) spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        }
        val key = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).apply { init(spec.build()) }.generateKey()
        return Cipher.getInstance(TRANSFORM).apply { init(Cipher.ENCRYPT_MODE, key) }
    }

    /** Step 2: [cipher] has been unlocked by the prompt; keep [key]'s seed encrypted with it. */
    fun turnOn(keyId: String, cipher: Cipher, key: PrivateKey) {
        cipher.updateAAD(aad(keyId))
        val sealed = cipher.doFinal(key.seed)
        val iv = cipher.iv
        check(iv.size == IV_BYTES)
        dir.mkdirs()
        val target = file(keyId)
        val tmp = File(dir, ".${target.name}.tmp")
        tmp.outputStream().use { it.write(byteArrayOf(VERSION) + iv + sealed); it.fd.sync() }
        if (!tmp.renameTo(target)) {
            tmp.delete()
            throw java.io.IOException("Couldn't save fingerprint unlock for this key.")
        }
    }

    /** A cipher for the prompt to unlock, to open [keyId]. Throws [BiometricChangedException] if that is no longer possible. */
    fun cipherToUnlock(keyId: String): Cipher {
        val data = runCatching { file(keyId).readBytes() }.getOrNull()
            ?: throw BiometricChangedException("Fingerprint unlock is off for this key. Type its passphrase.")
        if (data.size < 1 + IV_BYTES + TAG_BYTES || data[0] != VERSION) {
            turnOff(keyId)
            throw BiometricChangedException("Fingerprint unlock for this key was damaged and has been turned off. Type its passphrase.")
        }
        val key = try {
            keyStore.getKey(alias(keyId), null) as? SecretKey
        } catch (e: UnrecoverableKeyException) {
            null
        } ?: run {
            turnOff(keyId)
            throw BiometricChangedException(CHANGED)
        }
        return try {
            Cipher.getInstance(TRANSFORM).apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BYTES * 8, data, 1, IV_BYTES)) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            turnOff(keyId)
            throw BiometricChangedException(CHANGED)
        }
    }

    /** [cipher] has been unlocked by the prompt: the private key, checked against its public key. */
    fun unlock(keyId: String, cipher: Cipher, info: KeyFileInfo): PrivateKey {
        val data = file(keyId).readBytes()
        cipher.updateAAD(aad(keyId))
        val seed = try {
            cipher.doFinal(data, 1 + IV_BYTES, data.size - 1 - IV_BYTES)
        } catch (e: GeneralSecurityException) {
            turnOff(keyId)
            throw BiometricChangedException("Fingerprint unlock for this key was damaged and has been turned off. Type its passphrase.")
        }
        if (!MessageDigest.isEqual(Xwing.publicKey(seed), info.publicKey)) {
            seed.fill(0)
            turnOff(keyId)
            throw BiometricChangedException("Fingerprint unlock didn't match this key and has been turned off. Type its passphrase.")
        }
        return PrivateKey(seed, info.name, info.created)
    }

    /** Remove the copy and its Keystore key. The `.sfekey` file is not touched. */
    fun turnOff(keyId: String) {
        file(keyId).delete()
        runCatching { keyStore.deleteEntry(alias(keyId)) }
    }

    companion object {
        private const val STORE = "AndroidKeyStore"
        private const val TRANSFORM = "AES/GCM/NoPadding"
        private const val VERSION: Byte = 1
        private const val IV_BYTES = 12
        private const val TAG_BYTES = 16
        private val ID = Regex("[0-9a-f]{8,64}")
        private const val CHANGED =
            "Fingerprints or faces on this phone changed, so fingerprint unlock for this key was turned off. " +
                "Type its passphrase. You can turn it on again on the Keys page."
    }
}

/** The system's fingerprint or face prompt (Android 11 and newer). */
object BiometricAsk {
    enum class Support { READY, NOT_SET_UP, NONE }

    fun support(context: Context): Support {
        if (Build.VERSION.SDK_INT < 30) return Support.NONE
        val manager = context.getSystemService(BiometricManager::class.java) ?: return Support.NONE
        return when (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> Support.READY
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> Support.NOT_SET_UP
            else -> Support.NONE
        }
    }

    /**
     * Ask for a fingerprint or face to unlock [cipher]. [done] gets the unlocked cipher, a failure with a message
     * to show, or null when the person chose the passphrase or closed the prompt. Runs on the main thread.
     */
    @RequiresApi(30)
    fun ask(context: Context, title: String, subtitle: String, cipher: Cipher, done: (Result<Cipher>?) -> Unit) {
        val prompt = BiometricPrompt.Builder(context)
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setConfirmationRequired(false)
            .setNegativeButton(tr(R.string.use_passphrase), context.mainExecutor) { _, _ -> done(null) }
            .build()
        prompt.authenticate(
            BiometricPrompt.CryptoObject(cipher),
            CancellationSignal(),
            context.mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val unlocked = result.cryptoObject?.cipher
                    done(if (unlocked != null) Result.success(unlocked) else Result.failure(IllegalStateException(tr(R.string.the_fingerprint_check_didn_t_finish))))
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    when (errorCode) {
                        BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED, BiometricPrompt.BIOMETRIC_ERROR_CANCELED -> done(null)
                        else -> done(Result.failure(IllegalStateException(errString.toString())))
                    }
                }
                // A finger that didn't match: the prompt says so itself and lets the person try again.
            },
        )
    }
}
