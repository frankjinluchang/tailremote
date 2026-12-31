package dev.tailremote.host

import org.json.JSONArray
import org.json.JSONObject

/**
 * Debug-only counters and evidence for the P0 spike. Written into p0-results.json and
 * exposed (debug builds only) at GET /p0/debug.
 */
object P0Stats {
    @Volatile var stage: String = "init"
    @Volatile var consentRequests: Int = 0
    @Volatile var projectionStarts: Int = 0
    @Volatile var projectionStops: Int = 0
    @Volatile var offerCount: Int = 0
    @Volatile var rtcConnectedCount: Int = 0
    @Volatile var keyframeRequests: Int = 0
    @Volatile var bitrateUpdates: Int = 0
    @Volatile var framesSent: Long = 0
    @Volatile var keyframesSent: Long = 0
    @Volatile var framesDroppedBeforeReady: Long = 0
    @Volatile var captureActive: Boolean = false
    @Volatile var captureWidth: Int = 0
    @Volatile var captureHeight: Int = 0
    @Volatile var encoderName: String = ""
    @Volatile var encoderProfiles: String = ""
    @Volatile var chosenProfile: String = ""
    @Volatile var chosenLevel: String = ""
    @Volatile var csdSummary: String = ""
    @Volatile var spsProfileIdc: Int = -1
    @Volatile var spsConstraint: Int = -1
    @Volatile var spsLevelIdc: Int = -1
    @Volatile var firstKeyframeInBandSpsPps: Boolean = false
    @Volatile var firstKeyframeNalTypes: String = ""
    @Volatile var answerProfileLevelId: String = ""
    @Volatile var sdpProfileLevelId: String = ""
    @Volatile var lastError: String = ""
    @Volatile var resultsOk: Boolean = false
    @Volatile var resultsWritten: Boolean = false

    private val sessionIds = ArrayList<String>()
    private val streamingIds = ArrayList<String>()

    @Synchronized fun noteSession(id: String) {
        sessionIds.add(id)
    }

    @Synchronized fun noteSessionStreaming(id: String) {
        if (!streamingIds.contains(id)) {
            streamingIds.add(id)
        }
    }

    @Synchronized fun streamingCount(): Int = streamingIds.size

    @Synchronized fun snapshotSessionIds(): List<String> = ArrayList(sessionIds)

    @Synchronized fun snapshotStreamingIds(): List<String> = ArrayList(streamingIds)

    fun toJson(): JSONObject {
        val o = JSONObject()
        o.put("stage", stage)
        o.put("consentRequests", consentRequests)
        o.put("projectionStarts", projectionStarts)
        o.put("projectionStops", projectionStops)
        o.put("offerCount", offerCount)
        o.put("rtcConnectedCount", rtcConnectedCount)
        o.put("keyframeRequests", keyframeRequests)
        o.put("bitrateUpdates", bitrateUpdates)
        o.put("framesSent", framesSent)
        o.put("keyframesSent", keyframesSent)
        o.put("framesDroppedBeforeReady", framesDroppedBeforeReady)
        o.put("captureActive", captureActive)
        o.put("captureWidth", captureWidth)
        o.put("captureHeight", captureHeight)
        o.put("encoderName", encoderName)
        o.put("encoderProfiles", encoderProfiles)
        o.put("chosenProfile", chosenProfile)
        o.put("chosenLevel", chosenLevel)
        o.put("csdSummary", csdSummary)
        o.put("spsProfileIdc", spsProfileIdc)
        o.put("spsConstraint", spsConstraint)
        o.put("spsLevelIdc", spsLevelIdc)
        o.put("firstKeyframeInBandSpsPps", firstKeyframeInBandSpsPps)
        o.put("firstKeyframeNalTypes", firstKeyframeNalTypes)
        o.put("answerProfileLevelId", answerProfileLevelId)
        o.put("sdpProfileLevelId", sdpProfileLevelId)
        o.put("sessionsStreaming", streamingCount())
        o.put("sessionIds", JSONArray(snapshotSessionIds()))
        o.put("streamingSessionIds", JSONArray(snapshotStreamingIds()))
        o.put("relayMode", P0Config.relayMode)
        o.put("relayGuestPort", P0Config.relayGuestPort)
        o.put("relayBrowserPort", P0Config.relayBrowserPort)
        o.put("httpPort", P0Config.httpPort)
        o.put("lastError", lastError)
        o.put("resultsOk", resultsOk)
        o.put("resultsWritten", resultsWritten)
        return o
    }
}
