package dev.tailremote.host.rtc

import dev.tailremote.host.control.ControlArbiter
import dev.tailremote.host.control.ControlDelivery
import dev.tailremote.host.control.ControlProtocol
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList

/**
 * SessionManager <-> ControlArbiter integration (JVM, fake RTC handle): per-session token
 * issuance/verification/clear, sole-session auto-grant, hello/Take/deny/disconnect lease
 * transitions, holder gate counters, control text delivery, and input opcode routing.
 */
class SessionManagerControlTest {
    private companion object {
        const val GRANT = "grant-a"
        const val GRANT_B = "grant-b"
        const val OFFER = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
        const val ANSWER = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
        const val STATS =
            "profile=4d001f;connected=1;audio_enabled=0;audio_pt=0;audio_stereo=0"
    }

    private class FakeRtc : RtcHandleOps {
        private val lock = Any()
        private var next = 100L
        private val listeners = LinkedHashMap<Long, RtcListener>()
        val sends = CopyOnWriteArrayList<Pair<Long, String>>()
        val destroyed = HashSet<Long>()

        override fun create(listener: RtcListener): Long = synchronized(lock) {
            val h = next++
            listeners[h] = listener
            h
        }

        fun listener(index: Int): RtcListener = synchronized(lock) {
            listeners.values.toList()[index]
        }

        fun listenerFor(handle: Long): RtcListener = synchronized(lock) {
            listeners[handle] ?: throw AssertionError("no listener for $handle")
        }

        override fun preferCodec(handle: Long, codec: String) {}
        override fun setTailscaleOnly(handle: Long, enabled: Boolean) {}
        override fun setBitrateLimits(handle: Long, minBps: Int, maxBps: Int) {}
        override fun handleOffer(handle: Long, offerSdp: String, hostIps: Array<String>): String? = ANSWER
        override fun renegotiateOffer(handle: Long, offerSdp: String, hostIps: Array<String>): String? = ANSWER
        override fun localPort(handle: Long): Int = 5000
        override fun sendVideoFrame(
            handle: Long,
            data: ByteArray,
            ptsUs: Long,
            keyframe: Boolean,
            sps: ByteArray?,
            pps: ByteArray?
        ): Int = 1

        override fun sendAudioPacket(handle: Long, opus: ByteArray, rtpTs: Int): Int = 1
        override fun stats(handle: Long): String = STATS

        override fun sendDataChannelText(handle: Long, text: String): Int {
            sends.add(handle to text)
            return 1
        }

        override fun destroy(handle: Long) {
            destroyed.add(handle)
        }
    }

    private fun manager(
        rtc: FakeRtc,
        arbiter: ControlArbiter,
        onInputFrame: (String, ByteArray) -> Unit = { _, _ -> },
        keyframeRequester: () -> Unit = {}
    ): SessionManager = SessionManager.forTest(
        rtc = rtc,
        keyframeRequester = keyframeRequester,
        maxSessions = { 4 },
        relaySlotCount = { 1 },
        control = arbiter,
        onInputFrame = onInputFrame
    )

    @Test
    fun sessionTokenIsIssuedVerifiedPerGrantAndClearedOnClose() {
        val rtc = FakeRtc()
        val arbiter = ControlArbiter()
        val mgr = manager(rtc, arbiter)
        val created = mgr.createSession(OFFER, GRANT, false, "Chrome on Linux")
        val sid = created.getString("sessionID")
        val token = created.getString("sessionToken")
        assertEquals(64, token.length)
        assertTrue(token.matches(Regex("^[0-9a-f]{64}$")))
        assertFalse("token must not be derived from or equal to the session id", token == sid)
        assertTrue(mgr.verifySessionToken(sid, GRANT, token))
        assertFalse(mgr.verifySessionToken(sid, GRANT, token.uppercase()))
        assertFalse(mgr.verifySessionToken(sid, GRANT, token.take(63)))
        assertFalse(mgr.verifySessionToken(sid, GRANT, "f".repeat(64)))
        assertFalse(mgr.verifySessionToken(sid, GRANT_B, token))
        assertFalse(mgr.verifySessionToken("0".repeat(32), GRANT, token))
        assertFalse("token must never appear in debug evidence", mgr.debugInfo().toString().contains(token))
        assertFalse(
            "token must never appear in control status",
            arbiter.statusJson().toString().contains(token)
        )
        assertTrue(mgr.deleteSession(sid, GRANT))
        assertFalse("closed session token must no longer bind", mgr.verifySessionToken(sid, GRANT, token))
    }

    @Test
    fun autoGrantOnlyForSoleConnectedSessionThenTakeAndDisconnectClear() {
        val rtc = FakeRtc()
        val deliveries = CopyOnWriteArrayList<ControlDelivery>()
        var mono = 10_000L
        val arbiter = ControlArbiter(
            nowMonoMs = { mono },
            nowWallMs = { 5_000L },
            onDelivery = { deliveries.add(it) }
        )
        val mgr = manager(rtc, arbiter)
        val a = mgr.createSession(OFFER, GRANT, false, "  Chrome\t on Linux  ").getString("sessionID")
        val b = mgr.createSession(OFFER, GRANT_B, false, "Firefox").getString("sessionID")
        val listenerA = rtc.listener(0)
        val listenerB = rtc.listener(1)

        listenerA.onRtcConnected()
        assertEquals(1, deliveries.size)
        val grantA = deliveries.last()
        assertNull(grantA.cancelReason)
        val stateA = parse(grantA.sends.single { it.sessionId == a }.text)
        assertEquals("input-control-state", stateA.getString("type"))
        assertEquals(1, stateA.getInt("protocol"))
        assertEquals(1L, stateA.getLong("epoch"))
        assertTrue(stateA.getBoolean("youControl"))
        assertEquals("Chrome on Linux", stateA.getJSONObject("controller").getString("label"))
        assertEquals(5_000L, stateA.getJSONObject("controller").getLong("sinceMs"))
        mgr.deliverControl(grantA)
        assertTrue(rtc.sends.any { it.second == grantA.sends.single { s -> s.sessionId == a }.text })
        val sendsAfterGrant = rtc.sends.size

        // A second connected session is watch-only: no auto-grant and no handover.
        listenerB.onRtcConnected()
        assertEquals(1, deliveries.size)
        assertEquals(sendsAfterGrant, rtc.sends.size)

        // Hello unicasts tailored state (epoch unchanged by hello).
        mono += 2_000
        listenerB.onRtcDataChannelMessage(ControlProtocol.HELLO_FRAME)
        val hello = deliveries.last()
        assertNull(hello.cancelReason)
        assertEquals(1, hello.sends.size)
        val stateB = parse(hello.sends.single().text)
        assertEquals(1L, stateB.getLong("epoch"))
        assertFalse(stateB.getBoolean("youControl"))
        assertEquals("Chrome on Linux", stateB.getJSONObject("controller").getString("label"))

        // Non-holder Release is denied with the current epoch and changes nothing.
        mono += 2_000
        listenerB.onRtcDataChannelMessage(ControlProtocol.RELEASE_FRAME)
        val denied = deliveries.last()
        assertEquals(1, denied.sends.size)
        val deniedJson = parse(denied.sends.single().text)
        assertEquals("input-control-denied", deniedJson.getString("type"))
        assertEquals("release", deniedJson.getString("action"))
        assertEquals(1L, deniedJson.getLong("epoch"))
        assertNull(denied.cancelReason)

        // Take swaps the holder, cancels the old holder, bumps epoch and broadcasts to all.
        mono += 2_000
        listenerB.onRtcDataChannelMessage(ControlProtocol.TAKE_FRAME)
        val take = deliveries.last()
        assertEquals(ControlArbiter.CANCEL_CHANGED, take.cancelReason)
        assertEquals(setOf(a, b), take.sends.map { it.sessionId }.toSet())
        assertTrue(parse(take.sends.single { it.sessionId == b }.text).getBoolean("youControl"))
        assertFalse(parse(take.sends.single { it.sessionId == a }.text).getBoolean("youControl"))
        val afterTake = arbiter.statusJson()
        assertEquals(2L, afterTake.getLong("epoch"))
        assertEquals("Firefox", afterTake.getJSONObject("controller").getString("label"))
        assertEquals(1L, afterTake.getJSONObject("counters").getLong("controlTakeovers"))

        // Atomic holder gate: old holder's frame is dropped and counted; new holder's passes.
        assertNull(arbiter.withHolder(a, countDropped = true) { 42 })
        assertEquals(42, arbiter.withHolder(b, countDropped = true) { 42 })
        assertEquals(
            1L,
            arbiter.statusJson().getJSONObject("counters").getLong("inputDroppedNotController")
        )

        // Holder disconnect clears with no auto-handover to the still-connected watcher.
        mono += 2_000
        listenerB.onRtcDisconnected()
        val disconnected = deliveries.last()
        assertEquals(ControlArbiter.CANCEL_CHANGED, disconnected.cancelReason)
        assertEquals(listOf(a), disconnected.sends.map { it.sessionId })
        val stateAfter = parse(disconnected.sends.single().text)
        assertEquals(3L, stateAfter.getLong("epoch"))
        assertFalse(stateAfter.getBoolean("youControl"))
        assertEquals(JSONObject.NULL, stateAfter.get("controller"))

        // Non-holder session end leaves epoch; it removes the session from arbitration.
        assertTrue(mgr.deleteSession(a, GRANT))
        assertEquals(3L, arbiter.statusJson().getLong("epoch"))
        assertEquals(JSONObject.NULL, arbiter.statusJson().get("controller"))
        assertNull(arbiter.withHolder(a, countDropped = false) { 1 })

        // Disconnected holder's session can be reaped/ended without changing the lease.
        assertTrue(mgr.deleteSession(b, GRANT_B))
        assertEquals(3L, arbiter.statusJson().getLong("epoch"))
    }

    @Test
    fun dataChannelRoutesInputOpcodesToInputAndControlTextToArbiter() {
        val rtc = FakeRtc()
        val deliveries = CopyOnWriteArrayList<ControlDelivery>()
        val arbiter = ControlArbiter(
            nowMonoMs = { 10_000L },
            nowWallMs = { 1_000L },
            onDelivery = { deliveries.add(it) }
        )
        var keyframes = 0
        val inputs = CopyOnWriteArrayList<Pair<String, ByteArray>>()
        val mgr = manager(
            rtc,
            arbiter,
            onInputFrame = { sid, data -> inputs.add(sid to data) },
            keyframeRequester = { keyframes++ }
        )
        val sid = mgr.createSession(OFFER, GRANT, false, "").getString("sessionID")
        val listener = rtc.listener(0)
        listener.onRtcConnected()
        val deliveriesAfterGrant = deliveries.size
        val keyframesBefore = keyframes

        // Binary input opcode 0x01 always goes to the input path (holder gating happens in
        // RemoteInputController's worker with the arbiter's atomic withHolder gate).
        val frame = ByteArray(10).also { it[0] = 0x01.toByte() }
        listener.onRtcDataChannelMessage(frame)
        assertEquals(1, inputs.size)
        assertEquals(sid, inputs[0].first)
        assertEquals(frame.toList(), inputs[0].second.toList())

        // Legacy request-keyframe remains a keyframe hint, not an invalid control frame.
        listener.onRtcDataChannelMessage("request-keyframe".toByteArray())
        assertEquals(keyframesBefore + 1, keyframes)
        assertEquals(
            0L,
            arbiter.statusJson().getJSONObject("counters").getLong("invalidControlFrames")
        )

        // Oversize/unknown control-channel text is counted invalid and produces no response.
        listener.onRtcDataChannelMessage(ByteArray(33) { 'a'.code.toByte() })
        assertEquals(
            1L,
            arbiter.statusJson().getJSONObject("counters").getLong("invalidControlFrames")
        )
        assertEquals(deliveriesAfterGrant, deliveries.size)
    }

    private fun parse(text: String): JSONObject = JSONObject(text)
}
