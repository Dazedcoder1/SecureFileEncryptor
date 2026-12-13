package io.github.dazedcoder1.sfe.core.rooms

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.math.ec.ECPoint
import org.bouncycastle.util.encoders.Hex
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * SPAKE2 as in RFC 9382, suite SPAKE2-P256-SHA256-HKDF-HMAC, the same as
 * web/src/rooms/spake2.js. Point arithmetic is Bouncy Castle's.
 */
object Spake2 {
    const val ID_HOST = "sfe-room host"
    const val ID_GUEST = "sfe-room guest"
    const val AAD = "sfe-room v1"
    const val POINT_BYTES = 65

    private val curve = CustomNamedCurves.getByName("secp256r1")
    private val G: ECPoint = curve.g
    val ORDER: BigInteger = curve.n

    // RFC 9382 section 6.
    private val M: ECPoint = curve.curve.decodePoint(Hex.decode("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"))
    private val N: ECPoint = curve.curve.decodePoint(Hex.decode("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"))

    private val random = SecureRandom()

    fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val gen = HKDFBytesGenerator(SHA256Digest())
        gen.init(HKDFParameters(ikm, salt, info))
        return ByteArray(length).also { gen.generateBytes(it, 0, length) }
    }

    fun hmac(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(data)
        }

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    /** The scalar w for a room code. 48 bytes of HKDF output keep the reduction unbiased. */
    fun passwordScalar(code: String): BigInteger {
        val out = hkdf(code.toByteArray(Charsets.UTF_8), ByteArray(0), "$AAD password".toByteArray(), 48)
        val w = BigInteger(1, out).mod(ORDER)
        return if (w.signum() == 0) BigInteger.ONE else w
    }

    private fun randomScalar(): BigInteger {
        while (true) {
            val x = BigInteger(1, ByteArray(32).also(random::nextBytes))
            if (x.signum() > 0 && x < ORDER) return x
        }
    }

    enum class Side { A, B }

    class State internal constructor(val side: Side, internal val w: BigInteger, internal val x: BigInteger, val message: ByteArray)

    class Result(
        val Ke: ByteArray,
        val TT: ByteArray,
        val K: ByteArray,
        val Ka: ByteArray,
        val KcA: ByteArray,
        val KcB: ByteArray,
        /** Our confirmation MAC, to send. */
        val confirm: ByteArray,
        /** The MAC the other side must send. */
        val expect: ByteArray,
    )

    /** Begin the exchange: A is the host, B the guest. Send State.message (65 bytes). */
    fun start(side: Side, w: BigInteger, x: BigInteger = randomScalar()): State {
        val t = if (side == Side.A) M else N
        val msg = t.multiply(w).add(G.multiply(x)).normalize().getEncoded(false)
        return State(side, w, x, msg)
    }

    /** Finish with the other side's message. Throws IllegalArgumentException if it is not a valid point. */
    fun finish(
        state: State,
        peerMsg: ByteArray,
        idA: ByteArray = ID_HOST.toByteArray(),
        idB: ByteArray = ID_GUEST.toByteArray(),
        aad: ByteArray = AAD.toByteArray(),
    ): Result {
        require(peerMsg.size == POINT_BYTES && peerMsg[0] == 4.toByte()) { "bad key exchange message" }
        val peer = try {
            curve.curve.decodePoint(peerMsg)
        } catch (e: RuntimeException) {
            throw IllegalArgumentException("bad key exchange message", e)
        }
        require(peer.isValid && !peer.isInfinity) { "bad key exchange message" }
        val u = if (state.side == Side.A) N else M
        val k = peer.subtract(u.multiply(state.w)).multiply(state.x).normalize()
        require(!k.isInfinity) { "bad key exchange message" }
        val kBytes = k.getEncoded(false)
        val (pA, pB) = if (state.side == Side.A) state.message to peerMsg else peerMsg to state.message
        val tt = ByteArrayOutputStream().apply {
            for (part in listOf(idA, idB, pA, pB, kBytes, fixed(state.w, 32))) {
                write(le64(part.size.toLong()))
                write(part)
            }
        }.toByteArray()
        val digest = sha256(tt)
        val ke = digest.copyOfRange(0, 16)
        val ka = digest.copyOfRange(16, 32)
        val kc = hkdf(ka, ByteArray(0), "ConfirmationKeys".toByteArray() + aad, 32)
        val kcA = kc.copyOfRange(0, 16)
        val kcB = kc.copyOfRange(16, 32)
        val cA = hmac(kcA, tt)
        val cB = hmac(kcB, tt)
        return Result(
            Ke = ke, TT = tt, K = kBytes, Ka = ka, KcA = kcA, KcB = kcB,
            confirm = if (state.side == Side.A) cA else cB,
            expect = if (state.side == Side.A) cB else cA,
        )
    }

    /** The two AES-256-GCM keys used after the exchange, one per direction. */
    fun trafficKeys(ke: ByteArray, tt: ByteArray): Pair<ByteArray, ByteArray> {
        val salt = sha256(tt)
        return hkdf(ke, salt, "$AAD host->guest".toByteArray(), 32) to hkdf(ke, salt, "$AAD guest->host".toByteArray(), 32)
    }

    private fun le64(n: Long) = ByteArray(8) { i -> (n ushr (8 * i)).toByte() }

    private fun fixed(n: BigInteger, len: Int): ByteArray {
        val raw = n.toByteArray().let { if (it.size > len) it.copyOfRange(it.size - len, it.size) else it }
        return ByteArray(len - raw.size) + raw
    }
}
