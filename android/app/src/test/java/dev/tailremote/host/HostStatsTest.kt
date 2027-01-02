package dev.tailremote.host

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Debug/status evidence contract for the Android host audio path. */
class HostStatsTest {
    @Test
    fun snapshotContainsStableAudioFields() {
        val o = HostStats.toJson()
        for (key in listOf(
            "audioPermissionRequested",
            "audioPermissionGranted",
            "audioAvailable",
            "audioCaptureAvailable",
            "audioCaptureActive",
            "audioCaptureStarts",
            "audioCaptureStops",
            "audioPcmFrames",
            "audioPacketsEncoded",
            "audioPacketsEncodedDropped",
            "audioPacketsDispatched",
            "audioPacketsDispatchedDropped",
            "audioBytesDispatched",
            "audioSessionPacketsSent",
            "audioSessionPacketsDropped",
            "audioNegotiatedSessions",
            "audioActiveSessions",
            "audioSource",
            "audioLastRtpTimestamp",
            "audioLastStage",
            "audioLastError"
        )) {
            assertTrue("missing audio field $key", o.has(key))
        }
        assertEquals(HostStats.audioCaptureActive, o.getBoolean("audioCaptureActive"))
        assertEquals(HostStats.audioPacketsEncoded, o.getLong("audioPacketsEncoded"))
    }
}
