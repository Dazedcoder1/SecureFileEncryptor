package io.github.dazedcoder1.sfe.core.rooms

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File

class RoomCodeTest {
    @Test
    fun wordsMatchTheSharedList() {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, "docs/room-words.txt").exists()) dir = dir.parentFile
        val words = File(dir!!, "docs/room-words.txt").readLines().filter { it.isNotBlank() }
        assertEquals(words, RoomCode.WORDS)
        assertEquals(256, words.toSet().size)
    }

    @Test
    fun makesAndParsesCodes() {
        repeat(50) { attempt ->
            val n = RoomCode.nameplateFor(attempt)
            val code = RoomCode.make(n)
            val p = RoomCode.parse(" ${code.uppercase().replace('-', ' ')} ")
            assertEquals(RoomCode.Parsed.Ok(code, n), p)
        }
        assertTrue(RoomCode.nameplateFor(0).toInt() in 1..99)
        assertTrue(RoomCode.nameplateFor(9).toInt() in 1000..9999)
    }

    @Test
    fun explainsBadCodes() {
        assertTrue(RoomCode.parse("hello") is RoomCode.Parsed.Problem)
        assertTrue(RoomCode.parse("0-guitar-orbit") is RoomCode.Parsed.Problem)
        val p = RoomCode.parse("7-guitarr-orbit")
        assertTrue(p is RoomCode.Parsed.Problem && "guitarr" in p.message)
        assertEquals(listOf("guitar"), RoomCode.completions("guit"))
    }
}
