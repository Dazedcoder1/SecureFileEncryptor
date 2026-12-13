package io.github.dazedcoder1.sfe.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PasswordsTest {
    @Test
    fun `verdicts match the desktop app for common cases`() {
        assertEquals(Passwords.Strength.VERY_WEAK, Passwords.estimate("password").strength)
        assertEquals(Passwords.Strength.VERY_WEAK, Passwords.estimate("Password1!").strength)
        assertEquals(Passwords.Strength.VERY_WEAK, Passwords.estimate("abc").strength)
        assertTrue(Passwords.estimate("correct horse battery staple").strength >= Passwords.Strength.STRONG)
    }

    @Test
    fun `generated passwords are strong`() {
        repeat(50) {
            val pw = Passwords.generate()
            assertEquals(20, pw.length)
            assertEquals(Passwords.Strength.VERY_STRONG, Passwords.estimate(pw).strength, pw)
        }
    }

    @Test
    fun `policy blocks short, weak and mismatched passwords`() {
        assertEquals(1, Passwords.policyIssues("short", null).size)
        assertEquals(1, Passwords.policyIssues("password123", null).size)
        assertEquals(listOf("The passwords don't match."), Passwords.policyIssues("correct horse battery staple", "other"))
        assertTrue(Passwords.policyIssues("correct horse battery staple", "correct horse battery staple").isEmpty())
    }

    @Test
    fun `names are made safe`() {
        assertEquals("evil.txt", Names.safeFilename("../../evil.txt"))
        assertEquals("_CON.txt", Names.safeFilename("CON.txt"))
        assertEquals("a_b", Names.safeFilename("a:b"))
        assertEquals("decrypted", Names.safeFilename(".."))
        assertEquals("report (2).pdf", Names.uniqueName("report.pdf") { it in setOf("report.pdf", "report (1).pdf") })
        assertEquals("x (1).sfep", Names.uniqueName("x.sfep") { it == "x.sfep" })
        assertEquals("report.pdf", Names.legacyOriginalName("report.pdf.sfep"))
    }
}
