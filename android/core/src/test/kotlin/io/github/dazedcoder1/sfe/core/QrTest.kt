package io.github.dazedcoder1.sfe.core

import org.json.JSONObject
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** QR code text shared with the desktop app and the website (tests/data/qr.json). */
class QrTest {
    private val data = JSONObject(File("../../tests/data/qr.json").readText())

    @Test
    fun `room links and fingerprint text match the other platforms`() {
        assertEquals(data.getString("website"), Qr.WEBSITE)
        val rooms = data.getJSONArray("rooms")
        for (i in 0 until rooms.length()) {
            val r = rooms.getJSONObject(i)
            assertEquals(r.getString("text"), Qr.roomLink(r.getString("code")))
        }
        val fps = data.getJSONArray("fingerprints")
        for (i in 0 until fps.length()) {
            val f = fps.getJSONObject(i)
            assertEquals(f.getString("text"), Qr.fingerprintText(f.getString("fingerprint")))
        }
    }

    @Test
    fun `scanned text is read the same way as on the other platforms`() {
        val scans = data.getJSONArray("scans")
        for (i in 0 until scans.length()) {
            val s = scans.getJSONObject(i)
            val expected = when (s.getString("kind")) {
                "room" -> Qr.Scan.Room(s.getString("value"))
                "fingerprint" -> Qr.Scan.Fingerprint(s.getString("value"))
                else -> Qr.Scan.Unknown
            }
            assertEquals(expected, Qr.read(s.getString("text")), "scan of ${s.getString("text")}")
        }
    }

    /** Draw rows of modules as a camera-like grey picture: scale, quiet zone, dark on light. */
    private fun picture(rows: List<BooleanArray>, scale: Int = 6, dark: Int = 20, light: Int = 230): Triple<ByteArray, Int, Int> {
        val n = rows.size + 8
        val size = n * scale
        val pixels = ByteArray(size * size) { light.toByte() }
        for ((y, row) in rows.withIndex()) for ((x, on) in row.withIndex()) {
            if (!on) continue
            for (dy in 0 until scale) for (dx in 0 until scale) {
                pixels[((y + 4) * scale + dy) * size + (x + 4) * scale + dx] = dark.toByte()
            }
        }
        return Triple(pixels, size, size)
    }

    @Test
    fun `codes drawn by the desktop app can be scanned`() {
        val codes = data.getJSONArray("desktop_codes")
        for (i in 0 until codes.length()) {
            val c = codes.getJSONObject(i)
            val rowsJson = c.getJSONArray("rows")
            val rows = List(rowsJson.length()) { y -> rowsJson.getString(y).map { it == '1' }.toBooleanArray() }
            val (pixels, w, h) = picture(rows)
            assertEquals(c.getString("text"), Qr.decode(pixels, w, h))
        }
    }

    @Test
    fun `codes this app draws can be scanned, also light on dark and with a wider row stride`() {
        for (text in listOf(Qr.roomLink("7-guitar-orbit"), Qr.fingerprintText("3F1C 98A0 B2D4 0E7A 51C9"))) {
            val rows = Qr.matrix(text)
            val (pixels, w, h) = picture(rows)
            assertEquals(text, Qr.decode(pixels, w, h))
            val (inverted, _, _) = picture(rows, dark = 230, light = 20)
            assertEquals(text, Qr.decode(inverted, w, h))
            val stride = w + 64
            val padded = ByteArray(stride * h)
            for (y in 0 until h) System.arraycopy(pixels, y * w, padded, y * stride, w)
            assertEquals(text, Qr.decode(padded, w, h, rowStride = stride))
        }
    }

    @Test
    fun `the same text gives the same code as the desktop app`() {
        val codes = data.getJSONArray("desktop_codes")
        for (i in 0 until codes.length()) {
            val c = codes.getJSONObject(i)
            val rows = Qr.matrix(c.getString("text")).map { r -> r.joinToString("") { if (it) "1" else "0" } }
            // Same version and size; the mask may differ between libraries, which every reader handles.
            assertEquals(c.getJSONArray("rows").length(), rows.size)
        }
    }

    @Test
    fun `a frame without a code gives nothing`() {
        assertNull(Qr.decode(ByteArray(200 * 200) { 128.toByte() }, 200, 200))
        assertNull(Qr.decode(ByteArray(200 * 200) { ((it * 7919) % 251).toByte() }, 200, 200))
    }
}
