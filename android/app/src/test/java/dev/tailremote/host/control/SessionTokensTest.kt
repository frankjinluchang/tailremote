package dev.tailremote.host.control

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionTokensTest {
    @Test
    fun formatIs64LowercaseHex() {
        assertTrue(SessionTokens.isWellFormed("a".repeat(64)))
        assertTrue(SessionTokens.isWellFormed("0123456789abcdef".repeat(4)))
        assertTrue(SessionTokens.constantTimeEquals("a".repeat(64), "a".repeat(64)))
        assertFalse(SessionTokens.constantTimeEquals("a".repeat(64), "a".repeat(63) + "b"))
        assertFalse(SessionTokens.constantTimeEquals("a".repeat(64), "a".repeat(64) + " "))
        assertFalse(SessionTokens.constantTimeEquals("a".repeat(64), "A".repeat(64)))
        assertFalse(SessionTokens.constantTimeEquals(null, "a".repeat(64)))
        assertFalse(SessionTokens.constantTimeEquals("a".repeat(64), null))
        assertFalse(SessionTokens.isWellFormed("a".repeat(63)))
        assertFalse(SessionTokens.isWellFormed("a".repeat(65)))
        assertFalse(SessionTokens.isWellFormed("A".repeat(64)))
        assertFalse(SessionTokens.isWellFormed(" " + "a".repeat(63)))
        assertFalse(SessionTokens.isWellFormed(null))
    }

    @Test
    fun hexEncodesBytesWithoutDerivingFromSessionId() {
        assertEquals("000102fefF".lowercase(), SessionTokens.hex(byteArrayOf(0, 1, 2, 0xFE.toByte(), 0xFF.toByte())))
        assertEquals(64, SessionTokens.hex(ByteArray(32) { it.toByte() }).length)
    }
}
