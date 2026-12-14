package io.github.dazedcoder1.sfe.core

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.generators.SCrypt
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.HKDFParameters

/**
 * Password-based key derivation, the same as sfe/core/kdf.py.
 *
 * master     = Argon2id or scrypt (password NFC UTF-8, salt, params)   32 bytes
 * enc_key    = HKDF-SHA256(master, no salt, "SFEP v2 encryption key")  32 bytes
 * commitment = HKDF-SHA256(master, no salt, "SFEP v2 key commitment")  32 bytes
 */
object Kdf {
    const val ARGON2ID = 1
    const val SCRYPT = 2
    const val MASTER_KEY_SIZE = 32
    const val COMMITMENT_SIZE = 32

    private val INFO_ENC = "SFEP v2 encryption key".toByteArray(Charsets.US_ASCII)
    private val INFO_COMMIT = "SFEP v2 key commitment".toByteArray(Charsets.US_ASCII)
    internal const val MAX_MEMORY_BYTES = 1024L * 1024 * 1024

    /**
     * Checked before a key derivation allocates its memory, so a file that
     * needs more than the app may use fails with a clear message instead of
     * crashing. Replaced by the app with a check against its own heap.
     */
    @Volatile
    var memoryGuard: (Long) -> Unit = {}

    fun deriveMasterKey(password: ByteArray, salt: ByteArray, params: KdfParams): ByteArray {
        require(password.isNotEmpty()) { "password must not be empty" }
        params.validate()
        memoryGuard(params.memoryBytes)
        return try {
            when (params.kdfId) {
                ARGON2ID -> {
                    val spec = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                        .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                        .withIterations(params.timeCost)
                        .withMemoryAsKB(params.memory)
                        .withParallelism(params.parallelism)
                        .withSalt(salt)
                        .build()
                    val out = ByteArray(MASTER_KEY_SIZE)
                    Argon2BytesGenerator().apply { init(spec) }.generateBytes(password, out)
                    out
                }
                else -> SCrypt.generate(password, salt, 1 shl params.timeCost, params.memory, params.parallelism, MASTER_KEY_SIZE)
            }
        } catch (e: OutOfMemoryError) {
            throw NotEnoughMemoryException(params.memoryBytes / (1024 * 1024))
        }
    }

    /** Returns (encryption key, key commitment). */
    fun splitMasterKey(master: ByteArray): Pair<ByteArray, ByteArray> =
        hkdf(master, INFO_ENC) to hkdf(master, INFO_COMMIT)

    internal fun hkdf(ikm: ByteArray, info: ByteArray): ByteArray {
        val gen = HKDFBytesGenerator(SHA256Digest())
        gen.init(HKDFParameters(ikm, null, info))
        return ByteArray(32).also { gen.generateBytes(it, 0, it.size) }
    }
}

enum class SecurityLevel(val id: String, val label: String, val blurb: String) {
    STANDARD("standard", "Standard", "Argon2id, 64 MiB, 3 passes, 4 lanes. Fast to open."),
    HIGH("high", "High", "Argon2id, 256 MiB, 4 passes, 4 lanes. Slower to open, harder to guess.");

    val params: KdfParams
        get() = when (this) {
            STANDARD -> KdfParams(Kdf.ARGON2ID, 3, 64 * 1024, 4)
            HIGH -> KdfParams(Kdf.ARGON2ID, 4, 256 * 1024, 4)
        }

    companion object {
        fun fromId(id: String?): SecurityLevel = entries.firstOrNull { it.id == id } ?: STANDARD
    }
}

/**
 * KDF choice and cost, stored in every file header.
 * Argon2id: timeCost = passes, memory = KiB, parallelism = lanes.
 * scrypt: timeCost = log2(N), memory = r, parallelism = p.
 */
data class KdfParams(val kdfId: Int, val timeCost: Int, val memory: Int, val parallelism: Int) {
    val name: String
        get() = when (kdfId) {
            Kdf.ARGON2ID -> "Argon2id"
            Kdf.SCRYPT -> "scrypt"
            else -> "unknown ($kdfId)"
        }

    val memoryBytes: Long
        get() = when (kdfId) {
            Kdf.ARGON2ID -> memory.toLong() * 1024
            Kdf.SCRYPT -> 128L * memory * (1L shl timeCost.coerceIn(0, 40)) * parallelism
            else -> 0
        }

    fun describe(): String {
        val mib = memoryBytes / (1024 * 1024)
        return when (kdfId) {
            Kdf.ARGON2ID -> "Argon2id, $mib MiB, $timeCost passes, $parallelism lanes"
            Kdf.SCRYPT -> "scrypt, N=2^$timeCost, r=$memory, p=$parallelism ($mib MiB)"
            else -> name
        }
    }

    /** Reject parameters a legitimate file would never carry, before any work is done. */
    fun validate() {
        val ok = when (kdfId) {
            Kdf.ARGON2ID ->
                timeCost in 1..10 &&
                    memory in (8 * 1024)..(Kdf.MAX_MEMORY_BYTES / 1024).toInt() &&
                    parallelism in 1..16 &&
                    memory >= 8 * parallelism
            Kdf.SCRYPT ->
                timeCost in 14..22 && memory in 1..32 && parallelism in 1..4 && memoryBytes <= Kdf.MAX_MEMORY_BYTES
            else -> throw InvalidFileFormatException("The file uses an unknown key-derivation method.")
        }
        if (!ok) throw InvalidFileFormatException("The file's key-derivation settings are out of range.")
    }
}
