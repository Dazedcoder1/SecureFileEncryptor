package io.github.dazedcoder1.sfe.core

import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.math.ec.rfc7748.X25519
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import java.security.SecureRandom

/**
 * X-Wing (draft-connolly-cfrg-xwing-kem): ML-KEM-768 and X25519 combined, as
 * sfe/core/pq.py. ML-KEM-768 (FIPS 203) and X25519 (RFC 7748) come from Bouncy
 * Castle; only the short combiner is written here, and it is checked against the
 * draft's published test vectors in the tests.
 *
 * A private key is a 32-byte seed. A public key is the ML-KEM-768 key (1184 bytes)
 * followed by the X25519 key (32). A capsule is the ML-KEM ciphertext (1088)
 * followed by an X25519 ephemeral public key (32).
 */
object Xwing {
    const val SEED_SIZE = 32
    const val PUBLIC_KEY_SIZE = 1216
    const val CAPSULE_SIZE = 1120
    private const val MLKEM_PK = 1184
    private const val MLKEM_CT = 1088
    private const val Q = 3329
    private val LABEL = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c) // "\.//^\"
    private val random = SecureRandom()

    private class Expanded(val mlkem: MLKEMPrivateKeyParameters, val x25519: ByteArray, val x25519Public: ByteArray)

    private fun expand(seed: ByteArray): Expanded {
        require(seed.size == SEED_SIZE) { "seed must be 32 bytes" }
        val shake = SHAKEDigest(256)
        shake.update(seed, 0, seed.size)
        val expanded = ByteArray(96)
        shake.doFinal(expanded, 0, expanded.size)
        val mlkem = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, expanded.copyOfRange(0, 64))
        val sk = expanded.copyOfRange(64, 96)
        val pk = ByteArray(32).also { X25519.scalarMultBase(sk, 0, it, 0) }
        return Expanded(mlkem, sk, pk)
    }

    private fun combine(ssM: ByteArray, ssX: ByteArray, ctX: ByteArray, pkX: ByteArray): ByteArray {
        val sha3 = SHA3Digest(256)
        for (part in listOf(ssM, ssX, ctX, pkX, LABEL)) sha3.update(part, 0, part.size)
        return ByteArray(32).also { sha3.doFinal(it, 0) }
    }

    fun newSeed(): ByteArray = ByteArray(SEED_SIZE).also { random.nextBytes(it) }

    /** The 1216-byte public key for a seed. */
    fun publicKey(seed: ByteArray): ByteArray {
        val e = expand(seed)
        return e.mlkem.publicKey + e.x25519Public
    }

    /**
     * Throws [InvalidKeyException] unless [pk] is a well-formed public key: the right
     * length, and every ML-KEM coefficient below q (the FIPS 203 encapsulation-key check).
     */
    fun checkPublicKey(pk: ByteArray) {
        if (pk.size != PUBLIC_KEY_SIZE) throw InvalidKeyException("This public key has the wrong length.")
        // 1152 bytes of 12-bit coefficients, then the 32-byte rho.
        var i = 0
        while (i < 1152) {
            val b0 = pk[i].toInt() and 0xff
            val b1 = pk[i + 1].toInt() and 0xff
            val b2 = pk[i + 2].toInt() and 0xff
            if ((b0 or ((b1 and 0x0f) shl 8)) >= Q || ((b1 ushr 4) or (b2 shl 4)) >= Q) {
                throw InvalidKeyException("This public key is not valid.")
            }
            i += 3
        }
    }

    /** Returns (shared secret, capsule) for the holder of [pk]. */
    fun encapsulate(pk: ByteArray): Pair<ByteArray, ByteArray> = encapsulate(pk, null)

    /** As [encapsulate], with the randomness fixed by [eseed] (64 bytes), for test vectors only. */
    internal fun encapsulate(pk: ByteArray, eseed: ByteArray?): Pair<ByteArray, ByteArray> {
        checkPublicKey(pk)
        val pkM = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, pk.copyOfRange(0, MLKEM_PK))
        val pkX = pk.copyOfRange(MLKEM_PK, PUBLIC_KEY_SIZE)
        val generator = MLKEMGenerator(random)
        val kem = if (eseed == null) {
            generator.generateEncapsulated(pkM)
        } else {
            generator.internalGenerateEncapsulated(pkM, eseed.copyOfRange(0, 32))
        }
        val ekX = eseed?.copyOfRange(32, 64) ?: ByteArray(32).also { random.nextBytes(it) }
        val ctX = ByteArray(32).also { X25519.scalarMultBase(ekX, 0, it, 0) }
        val ssX = ByteArray(32)
        // An all-zero result means a low-order point: not a real key.
        if (!X25519.calculateAgreement(ekX, 0, pkX, 0, ssX, 0)) throw InvalidKeyException("This public key is not valid.")
        return combine(kem.secret, ssX, ctX, pkX) to (kem.encapsulation + ctX)
    }

    /**
     * The shared secret in [capsule] for the private key [seed]. ML-KEM never fails on a
     * capsule made for another key (it gives an unrelated secret), so callers check the
     * result by authenticating something with it.
     */
    fun decapsulate(seed: ByteArray, capsule: ByteArray): ByteArray {
        if (capsule.size != CAPSULE_SIZE) throw CorruptedFileException("The file header is damaged (bad key capsule).")
        val e = expand(seed)
        val ssM = MLKEMExtractor(e.mlkem).extractSecret(capsule.copyOfRange(0, MLKEM_CT))
        val ctX = capsule.copyOfRange(MLKEM_CT, CAPSULE_SIZE)
        val ssX = ByteArray(32)
        if (!X25519.calculateAgreement(e.x25519, 0, ctX, 0, ssX, 0)) {
            throw CorruptedFileException("The file header is damaged (bad key capsule).")
        }
        return combine(ssM, ssX, ctX, e.x25519Public)
    }
}
