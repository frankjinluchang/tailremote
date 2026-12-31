package dev.tailremote.host.rtc

import android.util.Log
import dev.tailremote.host.LocalNet
import dev.tailremote.host.P0Config
import dev.tailremote.host.P0Stats
import dev.tailremote.host.capture.EncodedFrame
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom

/**
 * Owns the single active tailrtc engine for the P0 spike.
 *
 * One capture pipeline serves every viewer session; a new /api/offer replaces the previous
 * tailrtc instance without touching MediaProjection/MediaCodec (reconnect without re-consent).
 */
class SessionManager(
    private val keyframeRequester: () -> Unit,
    private val bitrateSetter: (Int) -> Unit
) : RtcListener {
    companion object {
        private const val TAG = "TailRemoteP0"
        private const val HEX = "0123456789abcdef"
    }

    private val lock = Any()
    private val random = SecureRandom()
    private var handle: Long = 0L
    @Volatile private var currentSessionId: String? = null
    private var awaitingKeyframe = true
    private var sessionHadKeyframe = false
    @Volatile private var connected = false

    @Synchronized private fun nextSessionId(): String = randomHex(16)

    fun handleOffer(offerSdp: String): JSONObject {
        val newId = nextSessionId()
        synchronized(lock) {
            endCurrentSessionLocked()
            val relay = P0Config.relayMode
            val h = try {
                RtcNative.nativeCreate(this)
            } catch (t: Throwable) {
                Log.e(TAG, "P0_STAGE native_create_failed ${t.javaClass.simpleName}: ${t.message}")
                0L
            }
            if (h == 0L) {
                throw IllegalStateException("tailrtc_create failed")
            }
            RtcNative.nativePreferredCodec(h, "H264")
            RtcNative.nativeSetTailscaleOnly(h, false)
            RtcNative.nativeSetBitrateLimits(h, 300_000, P0Config.maxBitrate)

            val offerForEngine = if (relay) rewriteOfferForRelay(offerSdp, P0Config.relayGuestPort) else offerSdp
            val hostIps: Array<String> = if (relay) {
                arrayOf("127.0.0.1")
            } else {
                val ips = LocalNet.localIpv4s()
                if (ips.isEmpty()) arrayOf("127.0.0.1") else ips.toTypedArray()
            }
            val answer0: String? = try {
                RtcNative.nativeHandleOffer(h, offerForEngine, hostIps)
            } catch (t: Throwable) {
                Log.e(TAG, "P0_STAGE handle_offer_exception ${t.javaClass.simpleName}: ${t.message}")
                null
            }
            if (answer0 == null) {
                RtcNative.nativeDestroy(h)
                throw IllegalStateException("tailrtc_handle_offer failed")
            }
            val localPort = RtcNative.nativeLocalPort(h)
            val answer = if (relay) {
                rewriteAnswerForRelay(answer0, localPort, P0Config.relayBrowserPort)
            } else {
                answer0
            }
            handle = h
            currentSessionId = newId
            awaitingKeyframe = true
            sessionHadKeyframe = false
            connected = false
            P0Stats.offerCount = P0Stats.offerCount + 1
            P0Stats.noteSession(newId)
            val answerProfile = Regex("profile-level-id=([0-9a-fA-F]{6})").find(answer)?.groupValues?.get(1) ?: ""
            P0Stats.answerProfileLevelId = answerProfile
            val prof = Regex("(?:^|;)profile=([0-9a-fA-F]{6})(?:;|$)").find(RtcNative.nativeStats(h))?.groupValues?.get(1) ?: ""
            P0Stats.sdpProfileLevelId = prof.ifEmpty { answerProfile }
            Log.i(
                TAG,
                "P0_STAGE offer_ok session=$newId relay=$relay localPort=$localPort profile=${P0Stats.sdpProfileLevelId} offerLen=${offerSdp.length} answerLen=${answer.length}"
            )
            keyframeRequester()
            val out = JSONObject()
            out.put("sessionID", newId)
            out.put("sdp", answer)
            return out
        }
    }

    fun endCurrentSession() {
        synchronized(lock) {
            endCurrentSessionLocked()
        }
    }

    fun deleteSession(id: String): Boolean {
        synchronized(lock) {
            if (id == currentSessionId) {
                endCurrentSessionLocked()
                return true
            }
            return false
        }
    }

    private fun endCurrentSessionLocked() {
        val h = handle
        handle = 0L
        currentSessionId = null
        connected = false
        awaitingKeyframe = true
        sessionHadKeyframe = false
        if (h != 0L) {
            try {
                RtcNative.nativeDestroy(h)
            } catch (t: Throwable) {
                Log.e(TAG, "P0_STAGE native_destroy_failed ${t.javaClass.simpleName}: ${t.message}")
            }
        }
    }

    fun onFrame(frame: EncodedFrame) {
        synchronized(lock) {
            val h = handle
            if (h == 0L) return
            if (!connected) {
                P0Stats.framesDroppedBeforeReady = P0Stats.framesDroppedBeforeReady + 1
                return
            }
            if (awaitingKeyframe && !frame.keyframe) {
                P0Stats.framesDroppedBeforeReady = P0Stats.framesDroppedBeforeReady + 1
                return
            }
            val sps = if (frame.keyframe) frame.sps else null
            val pps = if (frame.keyframe) frame.pps else null
            val rc = try {
                RtcNative.nativeSendVideoFrame(h, frame.data, frame.ptsUs, frame.keyframe, sps, pps)
            } catch (t: Throwable) {
                Log.e(TAG, "P0_STAGE send_frame_exception ${t.javaClass.simpleName}: ${t.message}")
                -1
            }
            if (rc <= 0) {
                // 0 = engine not ready yet (should be rare after on_connected); -1 = bad args.
                P0Stats.framesDroppedBeforeReady = P0Stats.framesDroppedBeforeReady + 1
                if (rc < 0) P0Stats.lastError = "nativeSendVideoFrame rc=$rc"
                return
            }
            if (awaitingKeyframe && frame.keyframe) {
                awaitingKeyframe = false
            }
            P0Stats.framesSent = P0Stats.framesSent + 1
            if (frame.keyframe) {
                P0Stats.keyframesSent = P0Stats.keyframesSent + 1
                val sid = currentSessionId
                if (sid != null && !sessionHadKeyframe) {
                    sessionHadKeyframe = true
                    P0Stats.noteSessionStreaming(sid)
                    Log.i(
                        TAG,
                        "P0_STAGE keyframe_sent session=$sid size=${frame.data.size} sps=${frame.sps?.size ?: 0} pps=${frame.pps?.size ?: 0} totalKeyframes=${P0Stats.keyframesSent}"
                    )
                }
            }
        }
    }

    fun debugStats(): String = synchronized(lock) {
        if (handle == 0L) "" else RtcNative.nativeStats(handle)
    }

    fun debugInfo(): JSONObject {
        synchronized(lock) {
            val o = JSONObject()
            o.put("handleActive", handle != 0L)
            o.put("currentSessionId", currentSessionId ?: "")
            o.put("connected", connected)
            o.put("awaitingKeyframe", awaitingKeyframe)
            val ids = JSONArray()
            for (id in P0Stats.snapshotStreamingIds()) ids.put(id)
            o.put("streamingSessionIds", ids)
            return o
        }
    }

    // ---- RtcListener callbacks (tailrtc I/O thread). Never take `lock` from here. ----

    override fun onRtcConnected() {
        connected = true
        P0Stats.rtcConnectedCount = P0Stats.rtcConnectedCount + 1
        Log.i(TAG, "P0_STAGE rtc_connected session=${currentSessionId}")
        keyframeRequester()
    }

    override fun onRtcDisconnected() {
        connected = false
        Log.i(TAG, "P0_STAGE rtc_disconnected session=${currentSessionId}")
    }

    override fun onRtcKeyframeRequest() {
        P0Stats.keyframeRequests = P0Stats.keyframeRequests + 1
        keyframeRequester()
    }

    override fun onRtcTargetBitrate(bitrateBps: Int) {
        P0Stats.bitrateUpdates = P0Stats.bitrateUpdates + 1
        bitrateSetter(bitrateBps)
    }

    override fun onRtcDataChannelOpen(label: String) {
        Log.i(TAG, "P0_STAGE dc_open label=$label")
    }

    override fun onRtcDataChannelMessage(data: ByteArray) {
        val text = String(data, Charsets.UTF_8)
        if (text == "request-keyframe") {
            P0Stats.keyframeRequests = P0Stats.keyframeRequests + 1
            keyframeRequester()
        }
        Log.i(TAG, "P0_STAGE dc_message label_bytes=${data.size} text=${text.take(40)}")
    }

    // ---- SDP helpers ----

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
            Log.w(TAG, "P0_STAGE answer_candidate_not_rewritten localPort=$localPort")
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
