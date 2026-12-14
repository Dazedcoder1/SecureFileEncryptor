package io.github.dazedcoder1.sfe.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File

class UpdatesTest {
    private fun repo(): File {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, "tests/data/update-check.json").exists()) dir = dir.parentFile
        return dir!!
    }

    @Test
    fun decidesLikeTheDesktopApp() {
        val cases = (Json.parse(File(repo(), "tests/data/update-check.json").readText()) as Map<*, *>)["cases"] as List<*>
        assertTrue(cases.size > 10)
        for (c in cases) {
            c as Map<*, *>
            val found = Updates.newerRelease(c["tag"], c["current"] as String)
            assertEquals(c["newer"], found != null, "for ${c["tag"]} over ${c["current"]}")
        }
    }

    @Test
    fun buildsThePageFromTheTag() {
        val r = Updates.parse("""{"tag_name":"v2.2.0","html_url":"https://example.com/x","draft":false}""", "2.1.0")!!
        assertEquals("2.2.0", r.version)
        assertEquals("https://github.com/Dazedcoder1/SecureFileEncryptor/releases/tag/v2.2.0", r.page)
    }

    @Test
    fun ignoresDraftsPrereleasesAndOddAnswers() {
        assertNull(Updates.parse("""{"tag_name":"v9.0.0","draft":true}""", "2.1.0"))
        assertNull(Updates.parse("""{"tag_name":"v9.0.0","prerelease":true}""", "2.1.0"))
        assertNull(Updates.parse("not json", "2.1.0"))
        assertNull(Updates.parse("""["v9.0.0"]""", "2.1.0"))
        assertNull(Updates.parse("""{"tag_name":9}""", "2.1.0"))
        assertNull(Updates.parse("""{"tag_name":"v9.0.0"}""", "not a version"))
    }

    @Test
    fun checksOnceADay() {
        val day = Updates.CHECK_EVERY_MILLIS
        assertTrue(Updates.due(0, 1_000_000_000_000))
        assertFalse(Updates.due(1000, 1000 + day - 1))
        assertTrue(Updates.due(1000, 1000 + day))
        assertTrue(Updates.due(5000, 1000)) // clock went back
    }
}
