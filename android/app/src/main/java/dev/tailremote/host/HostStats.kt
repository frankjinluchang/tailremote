package dev.tailremote.host

import org.json.JSONArray
import org.json.JSONObject

/**
 * Counters and evidence for the host. Written into p0-results.json (P0 harness) /
 * p1-results.json (P1 harness) and exposed only in debug builds at GET /p0/debug.
 * Field names are kept stable because the CI harness and report tooling read them.
 */
object HostStats {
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
    @Volatile var activeSessionCount: Int = 0
    @Volatile var pendingApprovalCount: Int = 0
    @Volatile var trustedDeviceCount: Int = 0
    @Volatile var hostKey: String = ""
    @Volatile var captureResizes: Int = 0
    @Volatile var displayChangedNotifies: Int = 0
    @Volatile var approvalUiSecure: Boolean = false
    @Volatile var approvalUiObscuredFilter: Boolean = false
    @Volatile var devicesUiSecure: Boolean = false
    @Volatile var devicesUiObscuredFilter: Boolean = false
    @Volatile var settingsUiSecure: Boolean = false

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
        o.put("activeSessionCount", activeSessionCount)
        o.put("pendingApprovalCount", pendingApprovalCount)
        o.put("trustedDeviceCount", trustedDeviceCount)
        o.put("hostKey", hostKey)
        o.put("captureResizes", captureResizes)
        o.put("displayChangedNotifies", displayChangedNotifies)
        o.put("approvalUiSecure", approvalUiSecure)
        o.put("approvalUiObscuredFilter", approvalUiObscuredFilter)
        o.put("devicesUiSecure", devicesUiSecure)
        o.put("devicesUiObscuredFilter", devicesUiObscuredFilter)
        o.put("settingsUiSecure", settingsUiSecure)
        o.put("relayMode", HostConfig.relayMode)
        o.put("relayGuestPort", HostConfig.relayGuestPort)
        o.put("relayBrowserPort", HostConfig.relayBrowserPort)
        o.put("httpPort", HostConfig.httpPort)
        o.put("lastError", lastError)
        o.put("resultsOk", resultsOk)
        o.put("resultsWritten", resultsWritten)
        return o
    }
}
