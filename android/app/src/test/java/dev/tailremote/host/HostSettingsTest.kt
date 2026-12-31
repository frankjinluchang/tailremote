package dev.tailremote.host

import org.junit.Assert.assertEquals
import org.junit.Test

class HostSettingsTest {
    @Test
    fun defaultsAreInRange() {
        val d = HostSettings()
        assertEquals(d, d.sanitized())
    }

    @Test
    fun sanitizedClampsEveryFieldIntoSupportedRange() {
        val low = HostSettings(port = 1, maxEdge = 1, fps = 1, bitrate = 1, tailnetOnly = true)
        assertEquals(
            HostSettings(
                port = HostSettings.MIN_PORT,
                maxEdge = HostSettings.MIN_EDGE,
                fps = HostSettings.MIN_FPS,
                bitrate = HostSettings.MIN_BITRATE,
                tailnetOnly = true
            ),
            low.sanitized()
        )
        val high = HostSettings(port = 70000, maxEdge = 9000, fps = 240, bitrate = 99_000_000)
        assertEquals(
            HostSettings(
                port = HostSettings.MAX_PORT,
                maxEdge = HostSettings.MAX_EDGE,
                fps = HostSettings.MAX_FPS,
                bitrate = HostSettings.MAX_BITRATE
            ),
            high.sanitized()
        )
        val valid = HostSettings(7444, 1280, 30, 4_000_000, false)
        assertEquals(valid, valid.sanitized())
    }
}
