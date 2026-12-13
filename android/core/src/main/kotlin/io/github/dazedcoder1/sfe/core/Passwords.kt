package io.github.dazedcoder1.sfe.core

import java.security.SecureRandom
import java.text.Normalizer
import kotlin.math.ln

/**
 * Password strength, generation and encoding, matching sfe/core/passwords.py
 * so every app shows the same verdict for the same password.
 */
object Passwords {
    const val MIN_LENGTH = 8

    private val COMMON = setOf(
        "password", "passw0rd", "123456", "12345678", "123456789", "1234567890", "qwerty", "qwertyuiop",
        "abc123", "111111", "123123", "letmein", "welcome", "monkey", "dragon", "football", "baseball",
        "iloveyou", "admin", "login", "master", "sunshine", "princess", "shadow", "superman", "trustno1",
        "starwars", "whatever", "hello", "freedom", "secret", "computer", "michael", "jordan", "hunter",
        "charlie", "ashley", "batman", "access", "mustang", "flower", "summer", "winter", "india", "cricket",
        "asdfgh", "zxcvbn", "000000", "654321", "696969", "1q2w3e4r", "q1w2e3r4", "qazwsx", "pass", "test",
    )
    private val SEQUENCES = listOf("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiopasdfghjklzxcvbnm")

    enum class Strength(val label: String) { VERY_WEAK("Very weak"), WEAK("Weak"), FAIR("Fair"), STRONG("Strong"), VERY_STRONG("Very strong") }

    data class Report(val strength: Strength, val bits: Double, val hint: String) {
        /** 0 to 100 for a meter. */
        val score: Int get() = (bits * 100 / 80).toInt().coerceIn(0, 100)
    }

    /** NFC + UTF-8, so the same password gives the same key on every system. */
    fun toBytes(password: String): ByteArray = Normalizer.normalize(password, Normalizer.Form.NFC).toByteArray(Charsets.UTF_8)

    private val LOWER = Regex("[a-z]")
    private val UPPER = Regex("[A-Z]")
    // Python's Unicode classes spelled out, because Android's regex engine (ICU) has no (?U) flag.
    // \d = decimal digits; \s = str.isspace(); [\d\W_] = anything but letters and non-decimal numbers.
    private const val WS = "\\t\\n\\x{0B}\\f\\r\\x{1C}-\\x{1F}\\x{85}\\p{Z}"
    private const val NOT_WORDY = "[^\\p{L}\\p{Nl}\\p{No}]"
    private val DIGIT = Regex("\\p{Nd}")
    private val SYMBOL = Regex("[^a-zA-Z0-9$WS]")
    private val SPACE = Regex("[$WS]")
    private val TRAILING = Regex("$NOT_WORDY+$")
    private val CAP_WORD_SUFFIX = Regex("[A-Z][a-z]+$NOT_WORDY{1,4}")

    private fun codePoints(s: String): IntArray = s.codePoints().toArray()

    private fun charsetSize(pw: String): Int {
        var size = 0
        if (LOWER.containsMatchIn(pw)) size += 26
        if (UPPER.containsMatchIn(pw)) size += 26
        if (DIGIT.containsMatchIn(pw)) size += 10
        if (SYMBOL.containsMatchIn(pw)) size += 33
        if (SPACE.containsMatchIn(pw)) size += 1
        if (codePoints(pw).any { it > 127 }) size += 100
        return maxOf(size, 1)
    }

    private fun effectiveLength(pw: String): Double {
        val cps = codePoints(pw.lowercase())
        var length = 0.0
        var prev = ""
        for ((i, cp) in cps.withIndex()) {
            val ch = String(Character.toChars(cp))
            val inSeq = i > 0 && SEQUENCES.any { (prev + ch) in it || (ch + prev) in it }
            length += if (ch == prev || inSeq) 0.25 else 1.0
            prev = ch
        }
        return length
    }

    fun estimate(password: String): Report {
        if (password.isEmpty()) return Report(Strength.VERY_WEAK, 0.0, "Enter a password.")
        val lower = password.lowercase()
        val stripped = TRAILING.replace(lower, "")
        if (lower in COMMON || stripped in COMMON || codePoints(password).toSet().size <= 2) {
            return Report(Strength.VERY_WEAK, 5.0, "This is one of the first passwords anyone would try.")
        }
        var bits = effectiveLength(password) * (ln(charsetSize(password).toDouble()) / ln(2.0))
        for (word in COMMON) {
            if (word.length >= 4 && word in lower) bits -= word.length * 2.5
        }
        if (CAP_WORD_SUFFIX.matches(password)) bits *= 0.7
        bits = maxOf(bits, 1.0)

        if (codePoints(password).size < MIN_LENGTH) {
            return Report(Strength.VERY_WEAK, bits, "Use at least $MIN_LENGTH characters.")
        }
        return when {
            bits < 36 -> Report(Strength.WEAK, bits, "Make it longer. A few unrelated words work well.")
            bits < 50 -> Report(Strength.FAIR, bits, "Good start. Add another word or a few more characters.")
            bits < 70 -> Report(Strength.STRONG, bits, "Strong password.")
            else -> Report(Strength.VERY_STRONG, bits, "Excellent password.")
        }
    }

    /** Problems that block encryption: length, guessability and match. */
    fun policyIssues(password: String, confirmation: String?): List<String> {
        val issues = mutableListOf<String>()
        if (codePoints(password).size < MIN_LENGTH) {
            issues += "The password needs at least $MIN_LENGTH characters."
        } else if (estimate(password).strength == Strength.VERY_WEAK) {
            issues += "This password is too easy to guess."
        }
        if (confirmation != null && password != confirmation) issues += "The passwords don't match."
        return issues
    }

    private const val GEN_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.!@#%+=?"
    private val random = SecureRandom()

    /** Random password with at least one lower and upper case letter, digit and symbol. */
    fun generate(length: Int = 20): String {
        require(length >= 12) { "generated passwords are at least 12 characters" }
        while (true) {
            val pw = String(CharArray(length) { GEN_ALPHABET[random.nextInt(GEN_ALPHABET.length)] })
            if (pw.any { it.isLowerCase() } && pw.any { it.isUpperCase() } && pw.any { it.isDigit() } && pw.any { !it.isLetterOrDigit() }) {
                return pw
            }
        }
    }
}
