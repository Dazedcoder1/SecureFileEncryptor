package io.github.dazedcoder1.sfe.core

import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.math.ec.rfc8032.Ed25519
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import java.security.MessageDigest

/**
 * Hybrid post-quantum signatures: Composite ML-DSA, MLDSA65-Ed25519-SHA512, as in
 * sfe/core/sig.py and checked against RFC 10073's test vectors.
 *
 * ML-DSA-65 (FIPS 204) and Ed25519 (RFC 8032) both sign
 *
 *     M' = "CompositeAlgorithmSignatures2025" || label || len(ctx) || ctx || SHA-512(M)
 *
 * with ML-DSA's own context set to the label. A signature counts only if both
 * halves verify. Both come from Bouncy Castle.
 *
 * The signing key comes from the same 32-byte seed as the X-Wing key:
 *
 *     s = SHAKE256("SFE signing key v1" || seed, 64); ML-DSA from xi = s[0:32]; Ed25519 private key = s[32:64]
 */
object Sig {
    const val PUBLIC_KEY_SIZE = 1984
    const val SIGNATURE_SIZE = 3373

    private const val MLDSA_PK = 1952
    private const val MLDSA_SIG = 3309
    private val PREFIX = "CompositeAlgorithmSignatures2025".toByteArray()
    val LABEL = "COMPSIG-MLDSA65-Ed25519-SHA512".toByteArray()
    private val DERIVE = "SFE signing key v1".toByteArray()

    /** M' from RFC 10073: what both component algorithms sign. */
    fun messageRepresentative(message: ByteArray, ctx: ByteArray = ByteArray(0)): ByteArray {
        require(ctx.size <= 255) { "context too long" }
        val hash = MessageDigest.getInstance("SHA-512").digest(message)
        return PREFIX + LABEL + byteArrayOf(ctx.size.toByte()) + ctx + hash
    }

    private fun mldsa(seed: ByteArray) = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed)

    fun compositePublicKey(mldsaSeed: ByteArray, ed25519Private: ByteArray): ByteArray =
        mldsa(mldsaSeed).publicKey + Ed25519PrivateKeyParameters(ed25519Private, 0).generatePublicKey().encoded

    fun compositeSign(mldsaSeed: ByteArray, ed25519Private: ByteArray, message: ByteArray, ctx: ByteArray = ByteArray(0)): ByteArray {
        val rep = messageRepresentative(message, ctx)
        val ml = MLDSASigner().apply {
            init(true, ParametersWithContext(mldsa(mldsaSeed), LABEL))
            update(rep, 0, rep.size)
        }.generateSignature()
        val ed = Ed25519Signer().apply {
            init(true, Ed25519PrivateKeyParameters(ed25519Private, 0))
            update(rep, 0, rep.size)
        }.generateSignature()
        return ml + ed
    }

    /** Throws [InvalidKeyException] unless the signing key is well formed. */
    fun checkPublicKey(publicKey: ByteArray) {
        if (publicKey.size != PUBLIC_KEY_SIZE) throw InvalidKeyException("This signing key has the wrong length.")
        if (!Ed25519.validatePublicKeyPartial(publicKey, MLDSA_PK)) throw InvalidKeyException("This signing key is damaged.")
    }

    /** True only if both the ML-DSA-65 and the Ed25519 signature are valid. */
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray, ctx: ByteArray = ByteArray(0)): Boolean {
        checkPublicKey(publicKey)
        if (signature.size != SIGNATURE_SIZE) return false
        val rep = messageRepresentative(message, ctx)
        val ml = MLDSASigner().apply {
            init(false, ParametersWithContext(MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey.copyOf(MLDSA_PK)), LABEL))
            update(rep, 0, rep.size)
        }
        if (!ml.verifySignature(signature.copyOf(MLDSA_SIG))) return false
        val ed = Ed25519Signer().apply {
            init(false, Ed25519PublicKeyParameters(publicKey, MLDSA_PK))
            update(rep, 0, rep.size)
        }
        return ed.verifySignature(signature.copyOfRange(MLDSA_SIG, SIGNATURE_SIZE))
    }

    private fun derive(seed: ByteArray): Pair<ByteArray, ByteArray> {
        if (seed.size != Xwing.SEED_SIZE) throw InvalidKeyException("A private key seed must be 32 bytes.")
        val out = ByteArray(64)
        SHAKEDigest(256).apply {
            update(DERIVE, 0, DERIVE.size)
            update(seed, 0, seed.size)
            doFinal(out, 0, out.size)
        }
        return out.copyOf(32) to out.copyOfRange(32, 64)
    }

    /** The 1984-byte signing public key that belongs to a private key seed. */
    fun publicKey(seed: ByteArray): ByteArray = derive(seed).let { (ml, ed) -> compositePublicKey(ml, ed) }

    /** Sign [message] (empty context) with the signing key derived from [seed]. */
    fun sign(seed: ByteArray, message: ByteArray): ByteArray = derive(seed).let { (ml, ed) -> compositeSign(ml, ed, message) }
}
