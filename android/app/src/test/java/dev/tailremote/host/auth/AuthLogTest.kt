package dev.tailremote.host.auth

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AuthLogTest {
    private val request = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    private val code = "QWERTY"
    private val device = "fedcba9876543210fedcba9876543210"

    @Test
    fun redactsPairingMaterialAndKeepsOperationalFields() {
        val raw = "pair_request request=$request code=$code name=Chrome on Linux platform=web autoApprove=false peer=192.168.1.50"
        val out = AuthLog.redact(raw)
        assertFalse(out.contains(request))
        assertFalse(out.contains(code))
        assertFalse(out.contains("Chrome on Linux"))
        assertTrue(out.contains("request=<redacted>"))
        assertTrue(out.contains("code=<redacted>"))
        assertTrue(out.contains("name=<redacted>"))
        assertTrue(out.contains("platform=web"))
        assertTrue(out.contains("autoApprove=false"))
        assertTrue(out.contains("peer=192.168.1.50"))
    }

    @Test
    fun redactsDeviceAndGrantIdsButKeepsCountsAndDecisions() {
        val raw = "pair_decision request=$request decision=persistent code=$code name=Pixel 8 device=$device"
        val out = AuthLog.redact(raw)
        assertFalse(out.contains(request))
        assertFalse(out.contains(code))
        assertFalse(out.contains(device))
        assertFalse(out.contains("Pixel 8"))
        assertTrue(out.contains("decision=persistent"))
        assertTrue(out.contains("device=<redacted>"))

        val revoke = "device_revoked id=$device grants=3 persisted=false"
        val rev = AuthLog.redact(revoke)
        assertEquals("device_revoked id=<redacted> grants=3 persisted=false", rev)
    }

    @Test
    fun redactsAtEndOfLineAndDoesNotTouchShortOrUnrelatedText() {
        assertEquals("pair_decision request=<redacted> decision=deny code=<redacted> name=<redacted>", AuthLog.redact("pair_decision request=$request decision=deny code=$code name=Bob"))
        assertEquals("ui_approve code=<redacted> device=<redacted>", AuthLog.redact("ui_approve code=$code device=$device"))
        // Short ids and unrelated messages are preserved.
        assertEquals("device_revoked id=abc grants=0 persisted=true", AuthLog.redact("device_revoked id=abc grants=0 persisted=true"))
        assertEquals("http_ready port=7444", AuthLog.redact("http_ready port=7444"))
        assertEquals("pair_request", AuthLog.redact("pair_request"))
    }
}
