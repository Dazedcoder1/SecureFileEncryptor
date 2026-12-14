package io.github.dazedcoder1.sfe.core

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.google.zxing.qrcode.encoder.Encoder
import io.github.dazedcoder1.sfe.core.rooms.RoomCode
import java.net.URLDecoder

/**
 * QR codes for room codes and key fingerprints (docs/ROOMS.md "QR codes", docs/FORMAT.md
 * "Fingerprints in QR codes"). The text is the same on every platform:
 *
 * - a room: the website's join link, `…/SecureFileEncryptor/#room=7-guitar-orbit`, so a phone's own
 *   camera app can open the website with the code filled in;
 * - a fingerprint: `SFE-FINGERPRINT:3F1C98A0B2D40E7A51C9`.
 *
 * Only the code or the fingerprint is ever used from a scan; a scanned link is never opened.
 * Drawing and reading the codes is ZXing's (com.google.zxing:core).
 */
object Qr {
    const val WEBSITE = "https://dazedcoder1.github.io/SecureFileEncryptor/"
    private const val JOIN = "#room="
    private const val FINGERPRINT_PREFIX = "SFE-FINGERPRINT:"
    private val fingerprintRe = Regex("[0-9A-F]{20}")

    /** The text in a room's QR code. */
    fun roomLink(code: String): String = WEBSITE + JOIN + code

    /** The text in a fingerprint's QR code ("3F1C 98A0 …" in, no spaces out). */
    fun fingerprintText(fingerprint: String): String = FINGERPRINT_PREFIX + fingerprint.replace(" ", "").uppercase()

    /** What a scanned code holds: a room code, a fingerprint ("3F1C 98A0 …"), or nothing of ours. */
    sealed class Scan {
        data class Room(val code: String) : Scan()
        data class Fingerprint(val fingerprint: String) : Scan()
        data object Unknown : Scan()
    }

    /** Make sense of scanned text. Anything that isn't ours is [Scan.Unknown]. */
    fun read(raw: String): Scan {
        val text = raw.trim()
        if (text.length >= FINGERPRINT_PREFIX.length && text.substring(0, FINGERPRINT_PREFIX.length).uppercase() == FINGERPRINT_PREFIX) {
            val hex = text.substring(FINGERPRINT_PREFIX.length).replace(Regex("\\s"), "").uppercase()
            if (!fingerprintRe.matches(hex)) return Scan.Unknown
            return Scan.Fingerprint(hex.chunked(4).joinToString(" "))
        }
        val at = text.indexOf(JOIN)
        val candidate = when {
            at >= 0 -> text.substring(at + JOIN.length)
            "://" in text -> return Scan.Unknown
            else -> text
        }
        val decoded = try {
            percentDecode(candidate)
        } catch (_: IllegalArgumentException) {
            return Scan.Unknown
        }
        return when (val parsed = RoomCode.parse(decoded)) {
            is RoomCode.Parsed.Ok -> Scan.Room(parsed.code)
            is RoomCode.Parsed.Problem -> Scan.Unknown
        }
    }

    /** %xx decoding only, as in a URL fragment ("+" stays "+"). Throws on a bad escape or bad UTF-8. */
    private fun percentDecode(s: String): String {
        if ('%' !in s) return s
        val bytes = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '%') {
                require(i + 2 < s.length) { "bad escape" }
                val hex = s.substring(i + 1, i + 3)
                require(hex.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) { "bad escape" }
                bytes.write(hex.toInt(16))
                i += 3
            } else {
                bytes.write(c.toString().toByteArray(Charsets.UTF_8))
                i++
            }
        }
        val decoder = Charsets.UTF_8.newDecoder()
        return try {
            decoder.decode(java.nio.ByteBuffer.wrap(bytes.toByteArray())).toString()
        } catch (e: java.nio.charset.CharacterCodingException) {
            throw IllegalArgumentException("bad UTF-8", e)
        }
    }

    /** The code's dark modules, row by row, without the quiet zone (error correction level M). */
    fun matrix(text: String): List<BooleanArray> {
        val code = Encoder.encode(text, ErrorCorrectionLevel.M, mapOf(EncodeHintType.CHARACTER_SET to "UTF-8"))
        val m = code.matrix
        return List(m.height) { y -> BooleanArray(m.width) { x -> m.get(x, y).toInt() == 1 } }
    }

    private val reader = QRCodeReader()
    private val hints = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.CHARACTER_SET to "UTF-8",
    )

    /**
     * Find and read a QR code in a camera frame's brightness plane (the Y plane of YUV, one byte
     * per pixel). Returns its text, or null when there is no readable code in the frame.
     */
    @Synchronized
    fun decode(luminance: ByteArray, width: Int, height: Int, rowStride: Int = width): String? {
        val source = PlanarYUVLuminanceSource(luminance, rowStride, height, 0, 0, width, height, false)
        for (bitmap in listOf(BinaryBitmap(HybridBinarizer(source)), BinaryBitmap(HybridBinarizer(source.invert())))) {
            try {
                return reader.decode(bitmap, hints).text
            } catch (_: NotFoundException) {
            } catch (_: ReaderException) {
            } finally {
                reader.reset()
            }
        }
        return null
    }
}
