package dev.tailremote.host.rtc

import dev.tailremote.host.HostConfig
import dev.tailremote.host.HostLog
import dev.tailremote.host.HostStats
import dev.tailremote.host.LocalNet
import dev.tailremote.host.capture.EncodedFrame
import dev.tailremote.host.control.ControlArbiter
import dev.tailremote.host.control.ControlDelivery
import dev.tailremote.host.control.ControlLabels
import dev.tailremote.host.control.ControlSend
import dev.tailremote.host.control.HostControl
import dev.tailremote.host.control.SessionTokens
import dev.tailremote.host.input.InputProtocol
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Owns the tailrtc engine instances for the viewer sessions of one sharing period.
 *
 * Up to [maxSessions] concurrent sessions (default [HostConfig.maxSessions], relay-slot
 * limited in CI). Each session has its own tailrtc handle and RtcListener. The capture
 * pipeline is independent: it lives for the whole sharing period and fans frames out to
 * every connected session.
 *
 * Locking (handle lifetime): `lock` guards the session map, relay slots, per-session
 * keyframe state AND every call into a native tailrtc handle except the control-text send
 * path. That includes [RtcHandleOps.stats] (statsFor/currentStats),
 * [RtcHandleOps.sendVideoFrame] (onFrame), offer negotiation (createSession) and
 * [RtcHandleOps.destroy], because nativeDestroy frees the p0_rtc_t: any call on that
 * handle that overlaps or follows destroy is a use after free. Do not move stats, frame
 * sends or destroy outside `lock`. Control-text delivery is the deliberate exception:
 * [deliverControl] snapshots live recipients under `lock`, releases it, and then sends
 * while holding `deliveryGuard`; destroy also takes `deliveryGuard`, so a send cannot
 * overlap or follow the free while the input worker never holds the session map lock.
 *
 * tailrtc callbacks arrive on its I/O thread and never take `lock`, never use a handle and
 * never call destroy; a disconnected session is reaped ~[reapDelayMs] later on a private
 * single-thread executor (outside the callback thread). [onSessionEnded] is always invoked
 * after `lock` is released, so callbacks never re-enter this class's lock; HostService does
 * not pass a production callback now that approval no longer ties grants to sessions.
 */
class SessionManager private constructor(
    private val keyframeRequester: () -> Unit,
    private val bitrateSetter: (Int) -> Unit,
    private val onSessionEnded: (ownerGrantId: String, sessionId: String) -> Unit,
    private val maxSessions: () -> Int,
    private val relaySlotCount: () -> Int,
    private val reapDelayMs: Long,
    private val rtc: RtcHandleOps,
    private val onAudioActiveChanged: (Boolean) -> Unit,
    private val audioAvailable: () -> Boolean,
    private val onInputFrame: (sessionId: String, data: ByteArray) -> Unit,
    private val control: ControlArbiter
) : SessionApi {
    constructor(
        keyframeRequester: () -> Unit,
        bitrateSetter: (Int) -> Unit,
        onSessionEnded: (ownerGrantId: String, sessionId: String) -> Unit = { _, _ -> },
        maxSessions: () -> Int = { HostConfig.maxSessions },
        relaySlotCount: () -> Int = { HostConfig.relaySlots },
        reapDelayMs: Long = 10_000L,
        onAudioActiveChanged: (Boolean) -> Unit = {},
        audioAvailable: () -> Boolean = { true },
        onInputFrame: (sessionId: String, data: ByteArray) -> Unit = { _, _ -> },
        control: ControlArbiter = HostControl.arbiter
    ) : this(
        keyframeRequester,
        bitrateSetter,
        onSessionEnded,
        maxSessions,
        relaySlotCount,
        reapDelayMs,
        JniRtcHandleOps,
        onAudioActiveChanged,
        audioAvailable,
        onInputFrame,
        control
    )

    companion object {
        private const val HEX = "0123456789abcdef"
        private val PROFILE_RE = Regex("(?:^|;)profile=([0-9a-fA-F]{6})(?:;|$)")
        private val AUDIO_ENABLED_RE = Regex("(?:^|;)audio_enabled=([01])(?:;|$)")
        private val AUDIO_PT_RE = Regex("(?:^|;)audio_pt=([0-9]+)(?:;|$)")
        private val AUDIO_STEREO_RE = Regex("(?:^|;)audio_stereo=([01])(?:;|$)")

        /** JVM-test entry point: injects a fake native handle implementation. */
        internal fun forTest(
            rtc: RtcHandleOps,
            keyframeRequester: () -> Unit = {},
            bitrateSetter: (Int) -> Unit = {},
            onSessionEnded: (ownerGrantId: String, sessionId: String) -> Unit = { _, _ -> },
            maxSessions: () -> Int = { HostConfig.maxSessions },
            relaySlotCount: () -> Int = { HostConfig.relaySlots },
            reapDelayMs: Long = 10_000L,
            onAudioActiveChanged: (Boolean) -> Unit = {},
            audioAvailable: () -> Boolean = { true },
            onInputFrame: (sessionId: String, data: ByteArray) -> Unit = { _, _ -> },
            control: ControlArbiter = ControlArbiter()
        ): SessionManager = SessionManager(
            keyframeRequester,
            bitrateSetter,
            onSessionEnded,
            maxSessions,
            relaySlotCount,
            reapDelayMs,
            rtc,
            onAudioActiveChanged,
            audioAvailable,
            onInputFrame,
            control
        )
    }

    private class Session(
        val id: String,
        val ownerGrantId: String,
        /** Relay slot in relay mode (0..); -1 when not using the emulator relay. */
        val relaySlot: Int,
        val createdAtMs: Long,
        val listenerRef: AtomicReference<Session?>,
        val label: String,
        /** Per-session CSPRNG token; cleared when the session is removed. Never logged. */
        var token: String
    ) {
        @Volatile var handle: Long = 0L
        @Volatile var connected: Boolean = false
        @Volatile var awaitingKeyframe: Boolean = true
        @Volatile var hadKeyframe: Boolean = false
        @Volatile var streamingNoted: Boolean = false
        @Volatile var disconnectedAtMs: Long = 0L
        @Volatile var closed: Boolean = false
        @Volatile var audioWanted: Boolean = false
        @Volatile var audioNegotiated: Boolean = false
        @Volatile var audioStereo: Boolean = false
        @Volatile var audioPt: Int = 0
        val reapScheduled = AtomicBoolean(false)
    }

    private val lock = Any()
    /** Serializes control-text sends with handle destruction (see class locking note). */
    private val deliveryGuard = Any()
    private val random = SecureRandom()
    private val sessions = LinkedHashMap<String, Session>()
    private val usedSlots = HashSet<Int>()
    private val audioStateExecutor: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "tailremote-audio-state").apply { isDaemon = true }
    }
    /**
     * Set by [endAll] (sharing stopped): sessions may no longer be created. This closes the
     * stop-sharing TOCTOU where an in-flight offer's createSession runs after endAll removed
     * the existing sessions, which would otherwise add a session to the discarded manager.
     * Guarded by `lock`.
     */
    private var ended = false
    private val scheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "tailremote-session-reap").apply { isDaemon = true }
    }
    /** Snapshot of owner grant id -> live session count; read without `lock` by AuthState. */
    @Volatile private var ownerCounts: Map<String, Int> = emptyMap()

    private fun nextSessionId(): String = randomHex(16)

    private fun updateOwnerSnapshotLocked() {
        val m = HashMap<String, Int>()
        for (s in sessions.values) m[s.ownerGrantId] = (m[s.ownerGrantId] ?: 0) + 1
        ownerCounts = m
    }

    private inner class SessionListener(private val ref: AtomicReference<Session?>) : RtcListener {
        override fun onRtcConnected() {
            val s = ref.get() ?: return
            s.connected = true
            s.disconnectedAtMs = 0L
            s.reapScheduled.set(false)
            HostStats.rtcConnectedCount = HostStats.rtcConnectedCount + 1
            control.onConnected(s.id)
            HostLog.stage("rtc_connected session=${s.id}")
            keyframeRequester()
            scheduleAudioStateNotify()
        }

        override fun onRtcDisconnected() {
            val s = ref.get() ?: return
            val wasConnected = s.connected
            s.connected = false
            s.disconnectedAtMs = System.currentTimeMillis()
            control.onDisconnected(s.id)
            HostLog.stage("rtc_disconnected session=${s.id} wasConnected=$wasConnected")
            scheduleReap(s)
            scheduleAudioStateNotify()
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
            HostLog.stage("dc_open session=${ref.get()?.id} label=$label")
        }

        override fun onRtcDataChannelMessage(data: ByteArray) {
            val s = ref.get()
            if (s != null && !s.closed && data.isNotEmpty() &&
                InputProtocol.isInputOpcode(data[0].toInt() and 0xFF)
            ) {
                onInputFrame(s.id, data)
                return
            }
            if (s != null && !s.closed && control.handleDataMessage(s.id, data)) {
                HostLog.stage("dc_message session=${s.id} bytes=${data.size}")
                return
            }
            if (String(data, Charsets.UTF_8) == "request-keyframe") {
                HostStats.keyframeRequests = HostStats.keyframeRequests + 1
                keyframeRequester()
            }
            // Never log raw payload bytes/text: control frames and malformed input can
            // contain viewer keystrokes or text. Only the size is safe evidence.
            HostLog.stage("dc_message session=${s?.id} bytes=${data.size}")
        }
    }

    override fun createSession(
        offerSdp: String,
        ownerGrantId: String,
        audio: Boolean,
        label: String
    ): JSONObject {
        var newSessionId = ""
        val out = synchronized(lock) {
            // Sharing has stopped and this manager was discarded: never create a handle
            // after endAll (otherwise the new session would survive Stop sharing).
            if (ended) throw SessionBusyException("Sharing is not running.")
            val limit = maxOf(1, maxSessions())
            if (sessions.size >= limit) {
                throw SessionBusyException()
            }
            val relay = HostConfig.relayMode
            val slot = if (relay) {
                RelaySlots.nextFree(maxOf(1, relaySlotCount()), usedSlots) ?: throw SessionBusyException()
            } else {
                -1
            }
            val id = nextSessionId()
            val token = randomHex(32)
            val ref = AtomicReference<Session?>()
            val s = Session(
                id,
                ownerGrantId,
                slot,
                System.currentTimeMillis(),
                ref,
                ControlLabels.sanitize(label),
                token
            )
            s.audioWanted = audio
            ref.set(s)
            val listener = SessionListener(ref)
            val h = try {
                rtc.create(listener)
            } catch (t: Throwable) {
                HostLog.error("STAGE native_create_failed ${t.javaClass.simpleName}: ${t.message}")
                0L
            }
            if (h == 0L) {
                throw IllegalStateException("tailrtc_create failed")
            }
            try {
                rtc.preferCodec(h, "H264")
                rtc.setTailscaleOnly(h, HostConfig.tailnetOnly)
                rtc.setBitrateLimits(h, 300_000, HostConfig.maxBitrate)
                val guestPort = HostConfig.relayGuestPort + slot * RelaySlots.RELAY_PORT_STRIDE
                val browserPort = HostConfig.relayBrowserPort + slot * RelaySlots.RELAY_PORT_STRIDE
                val offerForEngine = if (relay) rewriteOfferForRelay(offerSdp, guestPort) else offerSdp
                val hostIps: Array<String> = if (relay) {
                    arrayOf("127.0.0.1")
                } else {
                    val ips = advertisedIps()
                    if (ips.isEmpty()) arrayOf("127.0.0.1") else ips.toTypedArray()
                }
                val answer0: String? = try {
                    rtc.handleOffer(h, offerForEngine, hostIps)
                } catch (t: Throwable) {
                    HostLog.error("STAGE handle_offer_exception ${t.javaClass.simpleName}: ${t.message}")
                    null
                }
                if (answer0 == null) throw IllegalStateException("tailrtc_handle_offer failed")
                val localPort = rtc.localPort(h)
                val answerRaw = if (relay) {
                    rewriteAnswerForRelay(answer0, localPort, browserPort)
                } else {
                    answer0
                }
                val engineStats = try {
                    rtc.stats(h)
                } catch (_: Throwable) {
                    ""
                }
                val engineProfile = PROFILE_RE.find(engineStats)?.groupValues?.get(1)?.lowercase()
                    ?: H264Sdp.profileLevelIdOf(answerRaw)
                val spsProfile = H264Sdp.spsProfileLevelId(
                    HostStats.spsProfileIdc,
                    HostStats.spsConstraint,
                    HostStats.spsLevelIdc
                )
                val aligned = H264Sdp.alignAnswerProfile(
                    answerRaw,
                    HostStats.spsProfileIdc,
                    HostStats.spsConstraint,
                    HostStats.spsLevelIdc
                )
                val answer = aligned.sdp
                s.audioNegotiated = audioEnabledIn(engineStats)
                s.audioStereo = audioStereoIn(engineStats)
                s.audioPt = audioPtIn(engineStats)
                s.handle = h
                sessions[id] = s
                if (relay) usedSlots.add(slot)
                updateOwnerSnapshotLocked()
                control.registerSession(id, ownerGrantId, s.label)
                if (s.connected) control.onConnected(id)
                newSessionId = id
                HostStats.offerCount = HostStats.offerCount + 1
                HostStats.noteSession(id)
                HostStats.activeSessionCount = sessions.size
                HostStats.sdpProfileLevelId = engineProfile
                HostStats.answerProfileLevelId = aligned.profileLevelId.ifEmpty { H264Sdp.profileLevelIdOf(answer) }
                HostLog.stage(
                    "offer_ok session=$id owner=$ownerGrantId relay=$relay slot=$slot localPort=$localPort " +
                        "engineProfile=$engineProfile profile=${HostStats.sdpProfileLevelId} offerLen=${offerSdp.length} answerLen=${answer.length}"
                )
                HostLog.stage(
                    "profile_aligned engine=$engineProfile answer=${HostStats.answerProfileLevelId} " +
                        "sps=${spsProfile ?: "missing"} aligned=${aligned.changed}"
                )
                keyframeRequester()
                val out = JSONObject()
                out.put("sessionID", id)
                out.put("sdp", answer)
                out.put("sessionToken", token)
                out
            } catch (t: Throwable) {
                s.closed = true
                s.handle = 0L
                // Still inside synchronized(lock): free the not-yet-published handle under
                // the same lock as every other native handle call.
                destroyHandleLocked(s.id, h)
                throw t
            }
        }
        // Capture start/stop is always evaluated after releasing `lock`: the callback may
        // start/stop AudioRecord and join the capture thread, which itself calls
        // onAudioPacket and needs this lock.
        scheduleAudioStateNotify()
        return out
    }

    /** Convenience overloads for existing callers/tests (label defaults to the fallback). */
    fun createSession(offerSdp: String, ownerGrantId: String, audio: Boolean): JSONObject =
        createSession(offerSdp, ownerGrantId, audio, "")

    fun createSession(offerSdp: String, ownerGrantId: String): JSONObject =
        createSession(offerSdp, ownerGrantId, false, "")

    /**
     * Late audio enable for an existing connected session. Owner is re-checked under the
     * handle lock (the router's earlier check is only a fast path). Offer and answer get
     * the same relay/port/profile post-processing as the initial negotiation.
     */
    override fun renegotiateAudio(sessionId: String, ownerGrantId: String, offerSdp: String): String? {
        // Call the host's availability predicate before taking `lock`: the capture
        // controller may hold its own lock while asking SessionManager whether an audio
        // session is still active.
        if (!audioAvailable()) throw AudioUnavailableException()
        val answer = synchronized(lock) {
            val s = sessions[sessionId] ?: return null
            if (s.ownerGrantId != ownerGrantId) return null
            val h = s.handle
            if (h == 0L) return null
            val relay = HostConfig.relayMode
            val guestPort = if (relay) {
                HostConfig.relayGuestPort + s.relaySlot * RelaySlots.RELAY_PORT_STRIDE
            } else {
                0
            }
            val browserPort = if (relay) {
                HostConfig.relayBrowserPort + s.relaySlot * RelaySlots.RELAY_PORT_STRIDE
            } else {
                0
            }
            val offerForEngine = if (relay) rewriteOfferForRelay(offerSdp, guestPort) else offerSdp
            val hostIps: Array<String> = if (relay) {
                arrayOf("127.0.0.1")
            } else {
                val ips = advertisedIps()
                if (ips.isEmpty()) arrayOf("127.0.0.1") else ips.toTypedArray()
            }
            val answer0: String? = try {
                rtc.renegotiateOffer(h, offerForEngine, hostIps)
            } catch (t: Throwable) {
                HostLog.error("STAGE renegotiate_audio_exception session=${s.id} ${t.javaClass.simpleName}: ${t.message}")
                null
            }
            if (answer0 == null) throw IllegalStateException("tailrtc_renegotiate_offer failed")
            val localPort = rtc.localPort(h)
            val answerRaw = if (relay) {
                rewriteAnswerForRelay(answer0, localPort, browserPort)
            } else {
                answer0
            }
            val engineStats = try {
                rtc.stats(h)
            } catch (_: Throwable) {
                ""
            }
            val engineProfile = PROFILE_RE.find(engineStats)?.groupValues?.get(1)?.lowercase()
                ?: H264Sdp.profileLevelIdOf(answerRaw)
            val aligned = H264Sdp.alignAnswerProfile(
                answerRaw,
                HostStats.spsProfileIdc,
                HostStats.spsConstraint,
                HostStats.spsLevelIdc
            )
            s.audioWanted = true
            s.audioNegotiated = audioEnabledIn(engineStats)
            s.audioStereo = audioStereoIn(engineStats)
            s.audioPt = audioPtIn(engineStats)
            HostStats.sdpProfileLevelId = engineProfile
            HostStats.answerProfileLevelId = aligned.profileLevelId.ifEmpty { H264Sdp.profileLevelIdOf(aligned.sdp) }
            HostLog.stage(
                "audio_renegotiated session=${s.id} owner=$ownerGrantId relay=$relay slot=${s.relaySlot} " +
                    "localPort=$localPort audioEnabled=${s.audioNegotiated} audioPt=${s.audioPt} " +
                    "offerLen=${offerSdp.length} answerLen=${aligned.sdp.length}"
            )
            aligned.sdp
        }
        scheduleAudioStateNotify()
        return answer
    }

    override fun deleteSession(sessionId: String, ownerGrantId: String): Boolean {
        val s = synchronized(lock) {
            val cur = sessions[sessionId] ?: return false
            if (cur.ownerGrantId != ownerGrantId) return false
            removeLocked(cur)
            cur
        }
        destroySession(s)
        onSessionEnded(ownerGrantId, sessionId)
        scheduleAudioStateNotify()
        return true
    }

    override fun ownsSession(sessionId: String, ownerGrantId: String): Boolean = synchronized(lock) {
        sessions[sessionId]?.ownerGrantId == ownerGrantId
    }

    override fun verifySessionToken(sessionId: String, ownerGrantId: String, token: String): Boolean =
        synchronized(lock) {
            val s = sessions[sessionId] ?: return false
            if (s.closed || s.ownerGrantId != ownerGrantId) return false
            if (s.token.length != 64 || token.length != 64) return false
            SessionTokens.constantTimeEquals(s.token, token)
        }

    private class ControlSendSnapshot(
        val session: Session,
        val handle: Long,
        val text: String,
        val requireConnected: Boolean
    )

    /**
     * Deliver an ordered control batch from the input worker. State sends to each recipient
     * stay serialized because the worker is single-threaded. Recipients are snapshotted
     * under `lock`, then the map lock is released before any native send (delivery sends
     * never run under the session map lock). `deliveryGuard` excludes handle destruction
     * for the duration of each send; a session closed or disconnected after the snapshot is
     * skipped in the guarded send. Control text is never logged.
     */
    fun deliverControl(delivery: ControlDelivery) {
        val snapshots = ArrayList<ControlSendSnapshot>(delivery.sends.size)
        synchronized(lock) {
            for (send in delivery.sends) {
                val s = sessions[send.sessionId] ?: continue
                if (s.closed || s.handle == 0L) continue
                if (send.requireConnected && !s.connected) continue
                snapshots.add(ControlSendSnapshot(s, s.handle, send.text, send.requireConnected))
            }
        }
        for (snapshot in snapshots) {
            synchronized(deliveryGuard) {
                val s = snapshot.session
                if (s.closed || s.handle != snapshot.handle) continue
                if (snapshot.requireConnected && !s.connected) continue
                try {
                    rtc.sendDataChannelText(snapshot.handle, snapshot.text)
                } catch (t: Throwable) {
                    HostLog.error(
                        "STAGE send_control_failed session=${s.id} ${t.javaClass.simpleName}: ${t.message}"
                    )
                }
            }
        }
    }

    override fun endSessionsForOwner(ownerGrantId: String): Int {
        val removed = synchronized(lock) {
            val list = sessions.values.filter { it.ownerGrantId == ownerGrantId }
            for (s in list) removeLocked(s)
            list
        }
        for (s in removed) {
            destroySession(s)
            onSessionEnded(ownerGrantId, s.id)
        }
        scheduleAudioStateNotify()
        return removed.size
    }

    /** Ends every session (service stop) and shuts the reaper down. */
    fun endAll() {
        val removed = synchronized(lock) {
            ended = true
            val list = sessions.values.toList()
            for (s in list) removeLocked(s)
            list
        }
        for (s in removed) {
            destroySession(s)
            onSessionEnded(s.ownerGrantId, s.id)
        }
        // Deliver the final inactive state, then stop accepting notifications. The
        // service also stops its AudioRecord explicitly in stopSharing.
        scheduleAudioStateNotify()
        try {
            audioStateExecutor.shutdown()
        } catch (_: Throwable) {
        }
        try {
            scheduler.shutdownNow()
        } catch (_: Throwable) {
        }
    }

    override fun statsFor(sessionId: String): String? = synchronized(lock) {
        val s = sessions[sessionId]
        if (s == null) {
            null
        } else {
            val h = s.handle
            // nativeStats while holding `lock`: destroySession cannot free the handle.
            if (h != 0L) rtc.stats(h) else null
        }
    }

    override fun activeCount(): Int = synchronized(lock) { sessions.size }

    override fun currentStats(): String = synchronized(lock) {
        val s = sessions.values.lastOrNull { it.handle != 0L }
        if (s == null) "" else rtc.stats(s.handle)
    }

    /** True when a live session is owned by [grantId] (read by AuthState grant eviction, no lock). */
    fun isOwnerActive(grantId: String): Boolean = (ownerCounts[grantId] ?: 0) > 0

    /**
     * Called after a capture resize (rotation). Every session drops non-keyframes until the
     * next keyframe, because the encoder restarted with a new SPS/PPS and size; then a fresh
     * keyframe is requested from the encoder.
     *
     * Deliberately does NOT send the viewer "display-configuration-changed": the existing
     * web viewer treats that message as "re-select the display from /api/status", which for
     * a touch viewer changes the offer max size (portrait vs landscape) and forces a full
     * reconnect (DELETE + new offer) on every rotation. Instead the host keeps the session
     * and the WebRTC track's resolution change reaches the viewer's video element directly;
     * /api/status already reports the new display width/height for the next metadata
     * refresh.
     */
    fun notifyDisplayChanged() {
        val count = synchronized(lock) {
            for (s in sessions.values) {
                s.awaitingKeyframe = true
                s.hadKeyframe = false
            }
            sessions.values.size
        }
        HostStats.displayChangedNotifies = HostStats.displayChangedNotifies + 1
        HostLog.stage("display_resize_notify sessions=$count")
        keyframeRequester()
    }

    /**
     * Fan an encoded Opus packet out to every connected session that wanted and actually
     * negotiated audio. Runs on the audio capture thread and always holds `lock` while
     * dereferencing a native handle, so a concurrent destroySession cannot free it.
     * Returns how many session handles accepted the packet.
     */
    fun onAudioPacket(opus: ByteArray, rtpTs: Int): Int {
        if (opus.isEmpty() || opus.size > 1200) {
            HostStats.audioSessionPacketsDropped += 1
            return 0
        }
        return synchronized(lock) {
            var sent = 0
            var dropped = 0
            for (s in sessions.values) {
                if (!audioActiveLocked(s)) continue
                val rc = try {
                    rtc.sendAudioPacket(s.handle, opus, rtpTs)
                } catch (t: Throwable) {
                    HostLog.error("STAGE send_audio_exception session=${s.id} ${t.javaClass.simpleName}: ${t.message}")
                    dropped++
                    continue
                }
                if (rc <= 0) {
                    dropped++
                    if (rc < 0) HostStats.audioLastError = "nativeSendAudioPacket rc=$rc"
                } else {
                    sent++
                }
            }
            if (sent > 0) HostStats.audioSessionPacketsSent += sent.toLong()
            if (dropped > 0) HostStats.audioSessionPacketsDropped += dropped.toLong()
            sent
        }
    }

    fun onFrame(frame: EncodedFrame) {
        synchronized(lock) {
            if (sessions.isEmpty()) return
            var anyConnected = false
            var sent = 0
            var dropped = 0
            for (s in sessions.values) {
                if (s.closed || !s.connected) continue
                anyConnected = true
                if (s.awaitingKeyframe && !frame.keyframe) {
                    dropped++
                    continue
                }
                val sps = if (frame.keyframe) frame.sps else null
                val pps = if (frame.keyframe) frame.pps else null
                val rc = try {
                    // Under `lock`: destroySession waits for this call to finish before
                    // freeing the handle.
                    rtc.sendVideoFrame(s.handle, frame.data, frame.ptsUs, frame.keyframe, sps, pps)
                } catch (t: Throwable) {
                    HostLog.error("STAGE send_frame_exception session=${s.id} ${t.javaClass.simpleName}: ${t.message}")
                    -1
                }
                if (rc <= 0) {
                    dropped++
                    if (rc < 0) HostStats.lastError = "nativeSendVideoFrame rc=$rc"
                    continue
                }
                sent++
                s.awaitingKeyframe = false
                if (frame.keyframe) {
                    HostStats.keyframesSent = HostStats.keyframesSent + 1
                    s.hadKeyframe = true
                    if (!s.streamingNoted) {
                        s.streamingNoted = true
                        HostStats.noteSessionStreaming(s.id)
                        HostLog.stage(
                            "keyframe_sent session=${s.id} size=${frame.data.size} sps=${frame.sps?.size ?: 0} pps=${frame.pps?.size ?: 0} totalKeyframes=${HostStats.keyframesSent}"
                        )
                    }
                }
            }
            if (sent > 0) HostStats.framesSent = HostStats.framesSent + sent
            if (!anyConnected || (sent == 0 && dropped > 0)) {
                HostStats.framesDroppedBeforeReady = HostStats.framesDroppedBeforeReady + 1
            }
        }
    }

    override fun debugInfo(): JSONObject = synchronized(lock) {
        val o = JSONObject()
        val latest = sessions.values.lastOrNull { it.handle != 0L } ?: sessions.values.lastOrNull()
        o.put("handleActive", sessions.values.any { it.handle != 0L })
        o.put("currentSessionId", latest?.id ?: "")
        o.put("connected", latest?.connected ?: false)
        o.put("awaitingKeyframe", latest?.awaitingKeyframe ?: true)
        o.put("sessionLimit", maxOf(1, maxSessions()))
        o.put("relaySlotLimit", if (HostConfig.relayMode) maxOf(1, relaySlotCount()) else 0)
        val active = JSONArray()
        val arr = JSONArray()
        var audioActive = 0
        var audioNegotiated = 0
        for (s in sessions.values) {
            val isAudioActive = audioActiveLocked(s)
            if (isAudioActive) audioActive++
            if (s.audioNegotiated) audioNegotiated++
            active.put(s.id)
            arr.put(
                JSONObject()
                    .put("id", s.id)
                    .put("connected", s.connected)
                    .put("awaitingKeyframe", s.awaitingKeyframe)
                    .put("hadKeyframe", s.hadKeyframe)
                    .put("relaySlot", s.relaySlot)
                    .put("createdAt", s.createdAtMs)
                    .put("disconnected", s.disconnectedAtMs > 0L && !s.connected)
                    .put("audioWanted", s.audioWanted)
                    .put("audioNegotiated", s.audioNegotiated)
                    .put("audioActive", isAudioActive)
                    .put("audioPt", s.audioPt)
                    .put("audioStereo", s.audioStereo)
            )
        }
        HostStats.audioActiveSessions = audioActive
        HostStats.audioNegotiatedSessions = audioNegotiated
        o.put("audioActiveSessions", audioActive)
        o.put("audioNegotiatedSessions", audioNegotiated)
        o.put("activeSessionIds", active)
        o.put("sessions", arr)
        val ids = JSONArray()
        for (id in HostStats.snapshotStreamingIds()) ids.put(id)
        o.put("streamingSessionIds", ids)
        o
    }

    // ---- internals ----

    private fun audioActiveLocked(s: Session): Boolean =
        !s.closed && s.connected && s.audioWanted && s.audioNegotiated && s.handle != 0L

    /** True while at least one connected session has audio enabled; safe for status/UI. */
    fun hasActiveAudio(): Boolean = synchronized(lock) {
        sessions.values.any { audioActiveLocked(it) }
    }

    fun audioActiveSessionCount(): Int = synchronized(lock) {
        sessions.values.count { audioActiveLocked(it) }
    }

    private fun audioEnabledIn(stats: String): Boolean =
        AUDIO_ENABLED_RE.find(stats)?.groupValues?.get(1) == "1"

    private fun audioStereoIn(stats: String): Boolean =
        AUDIO_STEREO_RE.find(stats)?.groupValues?.get(1) == "1"

    private fun audioPtIn(stats: String): Int =
        AUDIO_PT_RE.find(stats)?.groupValues?.get(1)?.toIntOrNull() ?: 0

    /**
     * Schedule audio start/stop evaluation on a private single-thread executor. Ordering
     * is serialized, and the latest session state is computed when the task runs, so an
     * older "start" notification can never restart capture after a newer "stop".
     */
    private fun scheduleAudioStateNotify() {
        try {
            audioStateExecutor.execute { emitAudioState() }
        } catch (_: Throwable) {
            // Manager already ended (executor shut down); endAll already delivered false.
        }
    }

    private fun emitAudioState() {
        var active = false
        var activeCount = 0
        var negotiated = 0
        synchronized(lock) {
            for (s in sessions.values) {
                if (audioActiveLocked(s)) activeCount++
                if (s.audioNegotiated) negotiated++
            }
            active = activeCount > 0
        }
        HostStats.audioActiveSessions = activeCount
        HostStats.audioNegotiatedSessions = negotiated
        try {
            onAudioActiveChanged(active)
        } catch (t: Throwable) {
            HostLog.error("STAGE audio_state_callback_failed ${t.javaClass.simpleName}: ${t.message}", t)
        }
    }

    /**
     * Removes from the map and frees the relay slot. The caller frees the handle afterwards
     * via [destroySession] or, when already under `lock`, [destroySessionLocked].
     */
    private fun removeLocked(s: Session) {
        sessions.remove(s.id)
        s.closed = true
        s.token = ""
        control.onSessionEnded(s.id)
        if (s.relaySlot >= 0) usedSlots.remove(s.relaySlot)
        HostStats.activeSessionCount = sessions.size
        updateOwnerSnapshotLocked()
    }

    /**
     * Frees a native handle. Caller MUST hold `lock`: [RtcHandleOps.destroy] invokes
     * nativeDestroy, which frees the p0_rtc_t; a concurrent or later native call on the
     * same handle is a use-after-free. The handle is cleared before the call so a second
     * teardown cannot double-free.
     */
    private fun destroyHandleLocked(sessionId: String, h: Long) {
        if (h == 0L) return
        try {
            // Control-text sends run outside `lock`; destroy must still exclude them.
            synchronized(deliveryGuard) { rtc.destroy(h) }
        } catch (t: Throwable) {
            HostLog.error("STAGE native_destroy_failed session=$sessionId ${t.javaClass.simpleName}: ${t.message}", t)
        }
    }

    /** Caller MUST hold `lock`. */
    private fun destroySessionLocked(s: Session) {
        val h = s.handle
        s.handle = 0L
        destroyHandleLocked(s.id, h)
    }

    /** Acquires `lock` before tearing the handle down; see the class locking note. */
    private fun destroySession(s: Session) {
        synchronized(lock) { destroySessionLocked(s) }
    }

    private fun scheduleReap(s: Session) {
        if (!s.reapScheduled.compareAndSet(false, true)) return
        try {
            scheduler.schedule({ reapSession(s) }, reapDelayMs, TimeUnit.MILLISECONDS)
        } catch (_: Throwable) {
            s.reapScheduled.set(false)
        }
    }

    private fun reapSession(s: Session) {
        var removed: Session? = null
        synchronized(lock) {
            val cur = sessions[s.id]
            if (cur == null) {
                s.reapScheduled.set(false)
                return
            }
            if (!cur.closed && !cur.connected && cur.disconnectedAtMs > 0L &&
                System.currentTimeMillis() - cur.disconnectedAtMs >= reapDelayMs
            ) {
                removeLocked(cur)
                removed = cur
            } else {
                s.reapScheduled.set(false)
            }
        }
        val r = removed ?: return
        HostLog.stage("session_reaped session=${r.id}")
        destroySession(r)
        onSessionEnded(r.ownerGrantId, r.id)
        scheduleAudioStateNotify()
    }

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
