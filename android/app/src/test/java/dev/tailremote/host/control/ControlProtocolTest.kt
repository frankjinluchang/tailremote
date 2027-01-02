package dev.tailremote.host.control

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ControlProtocolTest {
    @Test
    fun exactPaddedFramesAre32AsciiBytes() {
        assertEquals("input-control-hello" + " ".repeat(13), String(ControlProtocol.HELLO_FRAME, Charsets.US_ASCII))
        assertEquals("input-control-take" + " ".repeat(14), String(ControlProtocol.TAKE_FRAME, Charsets.US_ASCII))
        assertEquals("input-control-release" + " ".repeat(11), String(ControlProtocol.RELEASE_FRAME, Charsets.US_ASCII))
        for (frame in listOf(ControlProtocol.HELLO_FRAME, ControlProtocol.TAKE_FRAME, ControlProtocol.RELEASE_FRAME)) {
            assertEquals(32, frame.size)
            assertTrue(frame.all {
                val v = it.toInt()
                v == 0x20 || v == 0x2D || v in 0x61..0x7A
            })
        }
    }

    @Test
    fun classifiesOnlyExactPaddedFramesAsValid() {
        assertEquals(ParsedControl.Valid(ControlFrame.HELLO), ControlProtocol.classify(ControlProtocol.HELLO_FRAME))
        assertEquals(ParsedControl.Valid(ControlFrame.TAKE), ControlProtocol.classify(ControlProtocol.TAKE_FRAME))
        assertEquals(ParsedControl.Valid(ControlFrame.RELEASE), ControlProtocol.classify(ControlProtocol.RELEASE_FRAME))

        val invalids = listOf(
            "input-control-hello".toByteArray(Charsets.US_ASCII),
            ("input-control-hello" + " ".repeat(14)).toByteArray(Charsets.US_ASCII),
            ("input-control-take" + " ".repeat(12) + "x").toByteArray(Charsets.US_ASCII),
            ("input-control-hello\u0000" + " ".repeat(12)).toByteArray(Charsets.US_ASCII),
            "x".repeat(33).toByteArray(Charsets.US_ASCII),
            "input-control-unknown".toByteArray(Charsets.US_ASCII)
        )
        for (bad in invalids) {
            assertEquals("bytes=${bad.size}", ParsedControl.Invalid, ControlProtocol.classify(bad))
        }

        // Accepted legacy and short unknown non-control text is not a control frame.
        for (ok in listOf(
            "".toByteArray(),
            "request-keyframe".toByteArray(),
            "video-ready".toByteArray(),
            "sas".toByteArray(),
            "x".repeat(32).toByteArray(),
            "INPUT-CONTROL-HELLO".toByteArray()
        )) {
            assertEquals("text=${String(ok)}", ParsedControl.None, ControlProtocol.classify(ok))
        }
    }

    @Test
    fun stateHasCanonicalFieldOrderAndNoIds() {
        val text = ControlProtocol.state(7L, true, ControlController("Chrome", 1000L))
        assertEquals(
            "{\"type\":\"input-control-state\",\"protocol\":1,\"epoch\":7,\"youControl\":true," +
                "\"controller\":{\"label\":\"Chrome\",\"sinceMs\":1000}}",
            text
        )
        assertFalse(text.contains("session"))
        assertFalse(text.contains("grant"))
        assertFalse(text.contains("token"))
        val parsed = JSONObject(text)
        assertEquals("input-control-state", parsed.getString("type"))
        assertEquals(1, parsed.getInt("protocol"))
        assertEquals(7L, parsed.getLong("epoch"))
        assertTrue(parsed.getBoolean("youControl"))
        assertEquals("Chrome", parsed.getJSONObject("controller").getString("label"))
        assertEquals(1000L, parsed.getJSONObject("controller").getLong("sinceMs"))
    }

    @Test
    fun nullControllerForcesYouControlFalseAndLongLabelsAreNotCapped() {
        val noCtrl = ControlProtocol.state(0L, true, null)
        assertEquals(
            "{\"type\":\"input-control-state\",\"protocol\":1,\"epoch\":0,\"youControl\":false,\"controller\":null}",
            noCtrl
        )
        val longLabel = "a".repeat(64)
        val text = ControlProtocol.state(1L, false, ControlController(longLabel, 123L))
        assertTrue("host state JSON must not be capped at 32 bytes", text.length > 32)
        val parsed = JSONObject(text)
        assertFalse(parsed.getBoolean("youControl"))
        assertEquals(64, parsed.getJSONObject("controller").getString("label").length)
    }

    @Test
    fun stateSanitizesLabels() {
        val text = ControlProtocol.state(1L, false, ControlController("  Evil \u0000 ", 5L))
        assertEquals(ControlLabels.FALLBACK, JSONObject(text).getJSONObject("controller").getString("label"))
        assertEquals("a b", JSONObject(ControlProtocol.state(1L, false, ControlController("a\tb", 5L)))
            .getJSONObject("controller").getString("label"))
    }

    @Test
    fun deniedIsExactAndOnlySupportsSasAndRelease() {
        assertEquals(
            "{\"type\":\"input-control-denied\",\"protocol\":1,\"action\":\"release\",\"epoch\":9}",
            ControlProtocol.denied("release", 9L)
        )
        assertEquals(
            "{\"type\":\"input-control-denied\",\"protocol\":1,\"action\":\"sas\",\"epoch\":0}",
            ControlProtocol.denied("sas", 0L)
        )
        var threw = false
        try {
            ControlProtocol.denied("take", 1L)
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue(threw)
    }
}
