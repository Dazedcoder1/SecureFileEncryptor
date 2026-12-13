package io.github.dazedcoder1.sfe.core.rooms

import org.bouncycastle.util.encoders.Hex
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.math.BigInteger

class Spake2Test {
    private fun h(s: String) = Hex.decode(s)
    private fun hex(b: ByteArray) = Hex.toHexString(b)

    /** RFC 9382 appendix B, the P256-SHA256-HKDF-HMAC test vector with A="server", B="client". */
    @Test
    fun matchesRfc9382Vector() {
        val w = BigInteger("2ee57912099d31560b3a44b1184b9b4866e904c49d12ac5042c97dca461b1a5f", 16)
        val x = BigInteger("43dd0fd7215bdcb482879fca3220c6a968e66d70b1356cac18bb26c84a78d729", 16)
        val y = BigInteger("dcb60106f276b02606d8ef0a328c02e4b629f84f89786af5befb0bc75b6e66be", 16)
        val a = Spake2.start(Spake2.Side.A, w, x)
        val b = Spake2.start(Spake2.Side.B, w, y)
        assertEquals("04a56fa807caaa53a4d28dbb9853b9815c61a411118a6fe516a8798434751470f9010153ac33d0d5f2047ffdb1a3e42c9b4e6be662766e1eeb4116988ede5f912c", hex(a.message))
        assertEquals("0406557e482bd03097ad0cbaa5df82115460d951e3451962f1eaf4367a420676d09857ccbc522686c83d1852abfa8ed6e4a1155cf8f1543ceca528afb591a1e0b7", hex(b.message))
        val ids = arrayOf("server".toByteArray(), "client".toByteArray(), ByteArray(0))
        val ra = Spake2.finish(a, b.message, ids[0], ids[1], ids[2])
        val rb = Spake2.finish(b, a.message, ids[0], ids[1], ids[2])
        assertEquals("0412af7e89717850671913e6b469ace67bd90a4df8ce45c2af19010175e37eed69f75897996d539356e2fa6a406d528501f907e04d97515fbe83db277b715d3325", hex(ra.K))
        assertEquals("0e0672dc86f8e45565d338b0540abe69", hex(ra.Ke))
        assertEquals("15bdf72e2b35b5c9e5663168e960a91b", hex(ra.Ka))
        assertEquals("00c12546835755c86d8c0db7851ae86f", hex(ra.KcA))
        assertEquals("a9fa3406c3b781b93d804485430ca27a", hex(ra.KcB))
        assertEquals("58ad4aa88e0b60d5061eb6b5dd93e80d9c4f00d127c65b3b35b1b5281fee38f0", hex(ra.confirm))
        assertEquals("d3e2e547f1ae04f2dbdbf0fc4b79f8ecff2dff314b5d32fe9fcef2fb26dc459b", hex(rb.confirm))
        assertArrayEquals(ra.expect, rb.confirm)
        assertArrayEquals(ra.Ke, rb.Ke)
    }

    /** Values printed by web/src/rooms/spake2.js, so both apps derive the same keys. */
    @Test
    fun matchesTheWebsite() {
        val w = Spake2.passwordScalar("7-guitar-orbit")
        assertEquals("220924574dbcafa55f2d76706144253cff66bfa7578906190abb8ee491f753d6", w.toString(16))
        val a = Spake2.start(Spake2.Side.A, w, BigInteger.valueOf(5))
        val b = Spake2.start(Spake2.Side.B, w, BigInteger.valueOf(7))
        val ra = Spake2.finish(a, b.message)
        assertEquals("e61c102f9c811e857e5131a94140dd69", hex(ra.Ke))
        assertEquals("ddaaef3b3a834be1426856d7c4260f1da459ee4d9c2a0f7f45b1116f823b5425", hex(ra.confirm))
        val (hg, gh) = Spake2.trafficKeys(ra.Ke, ra.TT)
        assertEquals("3a9bf3d31c0fcf13cf3cefd8c0008f1c28d91273e85c85de8c2f73203fed8901", hex(hg))
        assertEquals("e7e713915a6be8736979d676a6430845424f964de8edf91b9c0d924ad26b8ebf", hex(gh))
    }

    @Test
    fun differentCodesGiveDifferentKeys() {
        val a = Spake2.start(Spake2.Side.A, Spake2.passwordScalar("7-guitar-orbit"))
        val b = Spake2.start(Spake2.Side.B, Spake2.passwordScalar("7-guitar-orbiT"))
        val ra = Spake2.finish(a, b.message)
        val rb = Spake2.finish(b, a.message)
        assertFalse(ra.Ke.contentEquals(rb.Ke))
        assertFalse(ra.expect.contentEquals(rb.confirm))
    }

    @Test
    fun rejectsBadPoints() {
        val a = Spake2.start(Spake2.Side.A, BigInteger.TEN)
        assertThrows<IllegalArgumentException> { Spake2.finish(a, ByteArray(65).also { it[0] = 4 }) }
        assertThrows<IllegalArgumentException> { Spake2.finish(a, ByteArray(33)) }
        val off = a.message.copyOf().also { it[64] = (it[64] + 1).toByte() }
        assertThrows<IllegalArgumentException> { Spake2.finish(a, off) }
    }
}
