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

    @Test
    fun snapshotContainsStableRemoteInputFields() {
        val o = HostStats.toJson()
        for (key in listOf(
            "inputFrames",
            "inputSuppressed",
            "inputDroppedBusy",
            "inputMalformed",
            "inputCommands",
            "remoteGestures",
            "remoteGestureErrors",
            "remoteTaps",
            "remoteLongPresses",
            "remoteSwipes",
            "remoteDrags",
            "remoteTextEdits",
            "remoteTextErrors",
            "remoteTextSkipped",
            "remoteBackActions",
            "remoteBackErrors",
            "remoteUnsupportedKeys",
            "inputSupNotSharing",
            "inputSupServiceUnbound",
            "inputSupAllowOff",
            "inputSupSessionClosed",
            "inputSupAdminUi",
            "inputSupKeyguard",
            "inputSupScreenOff"
        )) {
            assertTrue("missing remote input field $key", o.has(key))
        }
        assertEquals(HostStats.remoteTaps, o.getLong("remoteTaps"))
        assertEquals(HostStats.inputSupAllowOff, o.getLong("inputSupAllowOff"))
    }

    @Test
    fun inputProbeIsAJsonObjectOnlyForTheDebugFixture() {
        val previous = HostStats.inputProbeJson
        try {
            HostStats.inputProbeJson = ""
            assertEquals(0, HostStats.toJson().getJSONObject("inputProbe").length())
            HostStats.inputProbeJson = "{\"ready\":true,\"state\":{\"tapCount\":1}}"
            val parsed = HostStats.toJson().getJSONObject("inputProbe")
            assertTrue(parsed.getBoolean("ready"))
            assertEquals(1, parsed.getJSONObject("state").getInt("tapCount"))
            HostStats.inputProbeJson = "not-json"
            assertEquals(0, HostStats.toJson().getJSONObject("inputProbe").length())
        } finally {
            HostStats.inputProbeJson = previous
        }
    }
}
