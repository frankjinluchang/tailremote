package dev.tailremote.host.rtc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class H264SdpTest {
    @Test
    fun spsProfileLevelIdFormatsAndValidates() {
        assertEquals("4d4032", H264Sdp.spsProfileLevelId(0x4d, 0x40, 0x32))
        assertEquals("4d001f", H264Sdp.spsProfileLevelId(0x4d, 0x00, 0x1f))
        assertEquals("42c01f", H264Sdp.spsProfileLevelId(0x42, 0xc0, 0x1f))
        assertNull(H264Sdp.spsProfileLevelId(0, 0x40, 0x32))
        assertNull(H264Sdp.spsProfileLevelId(0x4d, -1, 0x32))
        assertNull(H264Sdp.spsProfileLevelId(0x4d, 0x100, 0x32))
        assertNull(H264Sdp.spsProfileLevelId(0x4d, 0x40, 0))
        assertNull(H264Sdp.spsProfileLevelId(0x4d, 0x40, 0x100))
    }

    @Test
    fun rewritesH264FmtpProfileLevelIdAndKeepsOtherParameters() {
        val answer = "v=0\r\n" +
            "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" +
            "a=fmtp:96 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=4d001f\r\n" +
            "a=rtpmap:96 H264/90000\r\n"
        val r = H264Sdp.alignAnswerProfile(answer, 0x4d, 0x40, 0x32)
        assertTrue(r.changed)
        assertEquals("4d4032", r.profileLevelId)
        assertTrue(r.sdp.contains("a=fmtp:96 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=4d4032\r\n"))
        assertFalse(r.sdp.contains("4d001f"))
        // Everything else is byte-identical.
        assertEquals(
            answer.replace("profile-level-id=4d001f", "profile-level-id=4d4032"),
            r.sdp
        )
        // The first (and only) profile-level-id is extracted in lower case.
        assertEquals("4d4032", H264Sdp.profileLevelIdOf(r.sdp))
        assertEquals("4d001f", H264Sdp.profileLevelIdOf(answer.replace("profile-level-id=4d001f", "profile-level-id=4D001F")))
    }

    @Test
    fun alreadyAlignedIsANoOp() {
        val answer = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=fmtp:96 profile-level-id=4d4032\r\n"
        val r = H264Sdp.alignAnswerProfile(answer, 0x4d, 0x40, 0x32)
        assertFalse(r.changed)
        assertEquals("4d4032", r.profileLevelId)
        assertEquals(answer, r.sdp)
    }

    @Test
    fun unknownSpsOrMissingFmtpLeavesAnswerUnchanged() {
        val answer = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=fmtp:96 profile-level-id=4d001f\r\n"
        val unknown = H264Sdp.alignAnswerProfile(answer, 0, 0x40, 0x32)
        assertFalse(unknown.changed)
        assertEquals("4d001f", unknown.profileLevelId)
        assertEquals(answer, unknown.sdp)

        val noFmtp = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 H264/90000\r\n"
        val r = H264Sdp.alignAnswerProfile(noFmtp, 0x4d, 0x40, 0x32)
        assertFalse(r.changed)
        assertEquals("", r.profileLevelId)
        assertEquals(noFmtp, r.sdp)
    }

    @Test
    fun nonProfileFmtpLinesAreUntouched() {
        val answer = "v=0\r\n" +
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n" +
            "a=fmtp:111 minptime=10;useinbandfec=1\r\n" +
            "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" +
            "a=fmtp:96 profile-level-id=4d001f;packetization-mode=1\r\n"
        val r = H264Sdp.alignAnswerProfile(answer, 0x4d, 0x40, 0x32)
        assertTrue(r.changed)
        assertTrue(r.sdp.contains("a=fmtp:111 minptime=10;useinbandfec=1\r\n"))
        assertTrue(r.sdp.contains("a=fmtp:96 profile-level-id=4d4032;packetization-mode=1\r\n"))
    }

    @Test
    fun rewritesEveryFmtpLineWithSpsUppercaseHex() {
        val answer = "v=0\r\n" +
            "a=fmtp:96 profile-level-id=4D001F\r\n" +
            "a=fmtp:97 profile-level-id=640032\r\n"
        val r = H264Sdp.alignAnswerProfile(answer, 0x4d, 0x40, 0x32)
        assertTrue(r.changed)
        assertEquals(
            "v=0\r\n" +
                "a=fmtp:96 profile-level-id=4d4032\r\n" +
                "a=fmtp:97 profile-level-id=4d4032\r\n",
            r.sdp
        )
    }

    @Test
    fun preservesConstrainedBaselineNegotiatedByFirefoxWhenEncoderIsMain() {
        val answer = "v=0\r\n" +
            "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" +
            "a=fmtp:96 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e020\r\n" +
            "a=rtpmap:96 H264/90000\r\n"
        val r = H264Sdp.alignAnswerProfile(answer, 0x4d, 0x40, 0x32)
        assertFalse(r.changed)
        assertEquals("42e020", r.profileLevelId)
        assertEquals(answer, r.sdp)
    }

    @Test
    fun preservesHighProfileNegotiatedByChromeWhenEncoderIsMain() {
        val answer = "v=0\r\n" +
            "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" +
            "a=fmtp:96 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640020\r\n"
        val r = H264Sdp.alignAnswerProfile(answer, 0x4d, 0x40, 0x32)
        assertFalse(r.changed)
        assertEquals("640020", r.profileLevelId)
        assertEquals(answer, r.sdp)
    }
}
