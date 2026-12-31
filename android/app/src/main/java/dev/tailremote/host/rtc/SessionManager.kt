package dev.tailremote.host.rtc

import dev.tailremote.host.HostConfig
import dev.tailremote.host.HostLog
import dev.tailremote.host.HostStats
import dev.tailremote.host.LocalNet
import dev.tailremote.host.capture.EncodedFrame
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom

/**
 * Owns the tailrtc engine instance(s) for viewer sessions.
 *
 * P1a keeps one active session at a time: an offer from the same persistent grant replaces
 * its own previous session, an offer from a different viewer while a session is active is
 * rejected with "busy" (P1b adds multiple concurrent sessions). The capture pipeline is
 * independent: it lives for the whole sharing period and is never restarted for a viewer.
 */
class SessionManager(
    private val keyframeRequester: () -> Unit,
    private val bitrateSetter: (Int) -> Unit,
    private val onSessionEnded: (ownerGrantId: String, sessionId: String) -> Unit = { _, _ -> }
) : RtcListener, SessionApi {
    companion object {
        private const val HEX = "0123456789abcdef"
    }

    private val lock = Any()
    private val random = SecureRandom()
    private var handle: Long = 0L
    @Volatile private var currentSessionId: String? = null
    @Volatile private var currentOwnerGrantId: String? = null
    private var awaitingKeyframe = true
    private var sessionHadKeyframe = false
    @Volatile private var connected = false

    private fun nextSessionId(): String = randomHex(16)

    override fun createSession(offerSdp: String, ownerGrantId: String): JSONObject {
        synchronized(lock) {
            val existingId = currentSessionId
            if (existingId != null) {
                val oldOwner = currentOwnerGrantId ?: ownerGrantId
                endCurrentSessionLocked()
                // Same-grant reload replace: keep the single-use grant and let the router
                // rebind it to the new session id; a different owner's grant ends here.
                if (oldOwner != ownerGrantId) {
                    onSessionEnded(oldOwner, existingId)
                }
            }
            val newId = nextSessionId()
            val relay = HostConfig.relayMode
            val h = try {
                RtcNative.nativeCreate(this)
            } catch (t: Throwable) {
                HostLog.error("STAGE native_create_failed ${t.javaClass.simpleName}: ${t.message}")
                0L
            }
            if (h == 0L) {
                throw IllegalStateException("tailrtc_create failed")
            }
            RtcNative.nativePreferredCodec(h, "H264")
            RtcNative.nativeSetTailscaleOnly(h, HostConfig.tailnetOnly)
            RtcNative.nativeSetBitrateLimits(h, 300_000, HostConfig.maxBitrate)

            val offerForEngine = if (relay) rewriteOfferForRelay(offerSdp, HostConfig.relayGuestPort) else offerSdp
            val hostIps: Array<String> = if (relay) {
                arrayOf("127.0.0.1")
            } else {
                val ips = advertisedIps()
                if (ips.isEmpty()) arrayOf("127.0.0.1") else ips.toTypedArray()
            }
            val answer0: String? = try {
                RtcNative.nativeHandleOffer(h, offerForEngine, hostIps)
            } catch (t: Throwable) {
                HostLog.error("STAGE handle_offer_exception ${t.javaClass.simpleName}: ${t.message}")
                null
            }
            if (answer0 == null) {
                RtcNative.nativeDestroy(h)
                throw IllegalStateException("tailrtc_handle_offer failed")
            }
            val localPort = RtcNative.nativeLocalPort(h)
            val answer = if (relay) {
                rewriteAnswerForRelay(answer0, localPort, HostConfig.relayBrowserPort)
            } else {
                answer0
            }
            handle = h
            currentSessionId = newId
            currentOwnerGrantId = ownerGrantId
            awaitingKeyframe = true
            sessionHadKeyframe = false
            connected = false
            HostStats.offerCount = HostStats.offerCount + 1
            HostStats.noteSession(newId)
            HostStats.activeSessionCount = 1
            val answerProfile = Regex("profile-level-id=([0-9a-fA-F]{6})").find(answer)?.groupValues?.get(1) ?: ""
            HostStats.answerProfileLevelId = answerProfile
            val prof = Regex("(?:^|;)profile=([0-9a-fA-F]{6})(?:;|$)").find(RtcNative.nativeStats(h))?.groupValues?.get(1) ?: ""
            HostStats.sdpProfileLevelId = prof.ifEmpty { answerProfile }
            HostLog.stage(
                "offer_ok session=$newId relay=$relay localPort=$localPort profile=${HostStats.sdpProfileLevelId} offerLen=${offerSdp.length} answerLen=${answer.length}"
            )
            keyframeRequester()
            val out = JSONObject()
            out.put("sessionID", newId)
            out.put("sdp", answer)
            return out
        }
    }

    override fun deleteSession(sessionId: String, ownerGrantId: String): Boolean {
        synchronized(lock) {
            if (sessionId != currentSessionId || ownerGrantId != currentOwnerGrantId) return false
            endCurrentSessionLocked()
            onSessionEnded(ownerGrantId, sessionId)
            return true
        }
    }

    override fun ownsSession(sessionId: String, ownerGrantId: String): Boolean =
        sessionId == currentSessionId && ownerGrantId == currentOwnerGrantId

    override fun currentSessionIdForOwner(ownerGrantId: String): String? = synchronized(lock) {
        val sid = currentSessionId
        if (sid != null && currentOwnerGrantId == ownerGrantId) sid else null
    }

    override fun endSessionsForOwner(ownerGrantId: String): Int {
        synchronized(lock) {
            if (handle == 0L || currentOwnerGrantId != ownerGrantId) return 0
            val sid = currentSessionId
            endCurrentSessionLocked()
            if (sid != null) onSessionEnded(ownerGrantId, sid)
            return 1
        }
    }

    override fun statsFor(sessionId: String): String? = synchronized(lock) {
        if (sessionId == currentSessionId && handle != 0L) RtcNative.nativeStats(handle) else null
    }

    override fun activeCount(): Int = if (handle != 0L) 1 else 0

    override fun currentStats(): String = synchronized(lock) {
        if (handle == 0L) "" else RtcNative.nativeStats(handle)
    }

    /** True when a live session is owned by [grantId] (used by auth grant eviction). */
    fun isOwnerActive(grantId: String): Boolean = synchronized(lock) {
        handle != 0L && currentOwnerGrantId == grantId
    }

    fun endCurrentSession() {
        synchronized(lock) {
            val sid = currentSessionId
            val owner = currentOwnerGrantId
            endCurrentSessionLocked()
            if (sid != null && owner != null) onSessionEnded(owner, sid)
        }
    }

    private fun endCurrentSessionLocked() {
        val h = handle
        handle = 0L
        currentSessionId = null
        currentOwnerGrantId = null
        connected = false
        awaitingKeyframe = true
        sessionHadKeyframe = false
        HostStats.activeSessionCount = 0
        if (h != 0L) {
            try {
                RtcNative.nativeDestroy(h)
            } catch (t: Throwable) {
                HostLog.error("STAGE native_destroy_failed ${t.javaClass.simpleName}: ${t.message}")
            }
        }
    }

    fun onFrame(frame: EncodedFrame) {
        synchronized(lock) {
            val h = handle
            if (h == 0L) return
            if (!connected) {
                HostStats.framesDroppedBeforeReady = HostStats.framesDroppedBeforeReady + 1
                return
            }
            if (awaitingKeyframe && !frame.keyframe) {
                HostStats.framesDroppedBeforeReady = HostStats.framesDroppedBeforeReady + 1
                return
            }
            val sps = if (frame.keyframe) frame.sps else null
            val pps = if (frame.keyframe) frame.pps else null
            val rc = try {
                RtcNative.nativeSendVideoFrame(h, frame.data, frame.ptsUs, frame.keyframe, sps, pps)
            } catch (t: Throwable) {
                HostLog.error("STAGE send_frame_exception ${t.javaClass.simpleName}: ${t.message}")
                -1
            }
            if (rc <= 0) {
                HostStats.framesDroppedBeforeReady = HostStats.framesDroppedBeforeReady + 1
                if (rc < 0) HostStats.lastError = "nativeSendVideoFrame rc=$rc"
                return
            }
            if (awaitingKeyframe && frame.keyframe) {
                awaitingKeyframe = false
            }
            HostStats.framesSent = HostStats.framesSent + 1
            if (frame.keyframe) {
                HostStats.keyframesSent = HostStats.keyframesSent + 1
                val sid = currentSessionId
                if (sid != null && !sessionHadKeyframe) {
                    sessionHadKeyframe = true
                    HostStats.noteSessionStreaming(sid)
                    HostLog.stage(
                        "keyframe_sent session=$sid size=${frame.data.size} sps=${frame.sps?.size ?: 0} pps=${frame.pps?.size ?: 0} totalKeyframes=${HostStats.keyframesSent}"
                    )
                }
            }
        }
    }

    override fun debugInfo(): JSONObject {
        synchronized(lock) {
            val o = JSONObject()
            o.put("handleActive", handle != 0L)
            o.put("currentSessionId", currentSessionId ?: "")
            o.put("connected", connected)
            o.put("awaitingKeyframe", awaitingKeyframe)
            val active = JSONArray()
            val sid = currentSessionId
            if (sid != null) active.put(sid)
            o.put("activeSessionIds", active)
            val ids = JSONArray()
            for (id in HostStats.snapshotStreamingIds()) ids.put(id)
            o.put("streamingSessionIds", ids)
            return o
        }
    }

    // ---- RtcListener callbacks (tailrtc I/O thread). Never take `lock` from here. ----

    override fun onRtcConnected() {
        connected = true
        HostStats.rtcConnectedCount = HostStats.rtcConnectedCount + 1
        HostLog.stage("rtc_connected session=${currentSessionId}")
        keyframeRequester()
    }

    override fun onRtcDisconnected() {
        connected = false
        HostLog.stage("rtc_disconnected session=${currentSessionId}")
    }

    override fun onRtcKeyframeRequest() {
        HostStats.keyframeRequests = HostStats.keyframeRequests + 1
        keyframeRequester()
    }

    override fun onRtcTargetBitrate(bitrateBps: Int) {
        HostStats.bitrateUpdates = HostStats.bitrateUpdates + 1
        bitrateSetter(bitrateBps)
    }

    override fun onRtcDataChannelOpen(label: String) {
        HostLog.stage("dc_open label=$label")
    }

    override fun onRtcDataChannelMessage(data: ByteArray) {
        val text = String(data, Charsets.UTF_8)
        if (text == "request-keyframe") {
            HostStats.keyframeRequests = HostStats.keyframeRequests + 1
            keyframeRequester()
        }
        HostLog.stage("dc_message label_bytes=${data.size} text=${text.take(40)}")
    }

    // ---- helpers ----

    private fun advertisedIps(): List<String> {
        val all = LocalNet.localIpv4s()
        if (!HostConfig.tailnetOnly) return all
        return all.filter { LocalNet.isTailnetIp(it) }
    }

    private fun rewriteOfferForRelay(sdp: String, guestPort: Int): String {
        val lines = sdp.split("\r\n")
            .filter { !it.startsWith("a=candidate:") && !it.startsWith("a=end-of-candidates") }
            .toMutableList()
        while (lines.isNotEmpty() && lines[lines.size - 1].isEmpty()) {
            lines.removeAt(lines.size - 1)
        }
        // 10.0.2.2 is the emulator's alias for the host loopback; the relay listens on it.
        lines.add("a=candidate:1 1 udp 2122260223 10.0.2.2 $guestPort typ host generation 0")
        return lines.joinToString("\r\n") + "\r\n"
    }

    private fun rewriteAnswerForRelay(answer: String, localPort: Int, browserPort: Int): String {
        val needle = " 127.0.0.1 $localPort typ host"
        val replacement = " 127.0.0.1 $browserPort typ host"
        if (!answer.contains(needle)) {
            HostLog.warn("STAGE answer_candidate_not_rewritten localPort=$localPort")
            return answer
        }
        return answer.replace(needle, replacement)
    }

    private fun randomHex(bytes: Int): String {
        val b = ByteArray(bytes)
        random.nextBytes(b)
        val sb = StringBuilder(bytes * 2)
        for (x in b) {
            sb.append(HEX[(x.toInt() shr 4) and 0x0f])
            sb.append(HEX[x.toInt() and 0x0f])
        }
        return sb.toString()
    }
}
