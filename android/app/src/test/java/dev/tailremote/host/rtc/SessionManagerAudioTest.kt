package dev.tailremote.host.rtc

import dev.tailremote.host.HostConfig
import dev.tailremote.host.HostStats
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Audio state and fan-out coverage for SessionManager:
 * - audio starts only for a connected session that wanted and negotiated it;
 * - late /api/sessions/<id>/audio renegotiation updates flags and rewrites relay/H.264;
 * - every send is serialized with handle destroy, callbacks run outside the manager lock;
 * - disconnect/delete/revoke/endAll stop audio and never send to a removed handle.
 */
class SessionManagerAudioTest {
    private companion object {
        const val GRANT = "grant-audio"
        const val GRANT2 = "grant-audio-2"
        const val OFFER =
            "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=fmtp:96 profile-level-id=4d001f\r\n" +
                "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n"
        const val OFFER_WITH_CANDIDATE =
            "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=fmtp:96 profile-level-id=4d001f\r\n" +
                "a=candidate:1 1 udp 2122260223 192.168.1.50 50000 typ host\r\n" +
                "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n"
        const val ANSWER =
            "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 H264/90000\r\n" +
                "a=fmtp:96 profile-level-id=4d001f;packetization-mode=1\r\n" +
                "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\na=sendonly\r\n"
        const val ANSWER_WITH_CANDIDATE =
            "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 H264/90000\r\n" +
                "a=fmtp:96 profile-level-id=4d001f;packetization-mode=1\r\n" +
                "a=candidate:1 1 udp 2122260223 127.0.0.1 5000 typ host\r\n" +
                "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\na=sendonly\r\n"
        const val STATS_AUDIO =
            "profile=4d001f;connected=1;audio_enabled=1;audio_pt=111;audio_stereo=1;audio_pkts=0;audio_bytes=0"
        const val STATS_NO_AUDIO =
            "profile=4d001f;connected=1;audio_enabled=0;audio_pt=0;audio_stereo=0"
    }

    private class FakeAudioRtc : RtcHandleOps {
        private val mu = Any()
        private var nextHandle = 100L
        private val listeners = HashMap<Long, RtcListener>()
        private val statsByHandle = HashMap<Long, String>()
        val createdHandles = CopyOnWriteArrayList<Long>()
        val destroyedHandles = HashSet<Long>()
        val sentAudioHandles = CopyOnWriteArrayList<Long>()

        @Volatile var initialStats: String = STATS_AUDIO
        @Volatile var renegotiatedStats: String = STATS_AUDIO
        @Volatile var initialAnswer: String = ANSWER
        @Volatile var renegotiateAnswer: String = ANSWER
        @Volatile var failRenegotiate: Boolean = false
        @Volatile var lastOffer: String? = null
        @Volatile var lastRenegotiateOffer: String? = null
        @Volatile var lastRenegotiateHostIps: Array<String>? = null
        @Volatile var sendCalls: Int = 0
        @Volatile var destroyCalls: Int = 0
        @Volatile var useAfterDestroy: Int = 0
        @Volatile var audioInFlight: Int = 0
        @Volatile var destroyWhileAudioInFlight: Boolean = false
        @Volatile var audioEntered: CountDownLatch? = null
        @Volatile var audioGate: CountDownLatch? = null

        private fun noteUseLocked(handle: Long) {
            if (handle in destroyedHandles) useAfterDestroy++
        }

        fun listenerFor(handle: Long): RtcListener = synchronized(mu) {
            listeners[handle] ?: throw AssertionError("no listener for $handle")
        }

        fun lastCreated(): Long = createdHandles.last()

        override fun create(listener: RtcListener): Long = synchronized(mu) {
            val h = nextHandle++
            listeners[h] = listener
            createdHandles.add(h)
            h
        }

        override fun preferCodec(handle: Long, codec: String) = synchronized(mu) {
            noteUseLocked(handle)
        }

        override fun setTailscaleOnly(handle: Long, enabled: Boolean) = synchronized(mu) {
            noteUseLocked(handle)
        }

        override fun setBitrateLimits(handle: Long, minBps: Int, maxBps: Int) = synchronized(mu) {
            noteUseLocked(handle)
        }

        override fun handleOffer(handle: Long, offerSdp: String, hostIps: Array<String>): String? =
            synchronized(mu) {
                noteUseLocked(handle)
                lastOffer = offerSdp
                statsByHandle[handle] = initialStats
                initialAnswer
            }

        override fun renegotiateOffer(handle: Long, offerSdp: String, hostIps: Array<String>): String? =
            synchronized(mu) {
                noteUseLocked(handle)
                lastRenegotiateOffer = offerSdp
                lastRenegotiateHostIps = hostIps
                if (failRenegotiate) {
                    null
                } else {
                    statsByHandle[handle] = renegotiatedStats
                    renegotiateAnswer
                }
            }

        override fun localPort(handle: Long): Int = synchronized(mu) {
            noteUseLocked(handle)
            5000
        }

        override fun sendVideoFrame(
            handle: Long,
            data: ByteArray,
            ptsUs: Long,
            keyframe: Boolean,
            sps: ByteArray?,
            pps: ByteArray?
        ): Int = synchronized(mu) {
            noteUseLocked(handle)
            1
        }

        override fun sendAudioPacket(handle: Long, opus: ByteArray, rtpTs: Int): Int {
            val entered = audioEntered
            val gate = audioGate
            synchronized(mu) {
                noteUseLocked(handle)
                sendCalls++
                audioInFlight++
            }
            sentAudioHandles.add(handle)
            entered?.countDown()
            gate?.await(5, TimeUnit.SECONDS)
            synchronized(mu) {
                audioInFlight--
            }
            return 1
        }

        override fun sendDataChannelText(handle: Long, text: String): Int = synchronized(mu) {
            noteUseLocked(handle)
            1
        }

        override fun stats(handle: Long): String = synchronized(mu) {
            noteUseLocked(handle)
            statsByHandle[handle] ?: STATS_NO_AUDIO
        }

        override fun destroy(handle: Long) {
            synchronized(mu) {
                if (audioInFlight > 0) destroyWhileAudioInFlight = true
                destroyedHandles.add(handle)
                destroyCalls++
            }
        }
    }

    private fun newManager(
        rtc: FakeAudioRtc,
        audioAvailable: () -> Boolean = { true },
        reapDelayMs: Long = 60_000L,
        onAudio: (Boolean) -> Unit = {}
    ): SessionManager = SessionManager.forTest(
        rtc = rtc,
        keyframeRequester = {},
        bitrateSetter = {},
        maxSessions = { 4 },
        relaySlotCount = { 1 },
        reapDelayMs = reapDelayMs,
        onAudioActiveChanged = onAudio,
        audioAvailable = audioAvailable
    )

    private fun await(timeoutMs: Long = 3000L, condition: () -> Boolean): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            if (condition()) return true
            Thread.sleep(10)
        }
        return condition()
    }

    private fun packet(): ByteArray = ByteArray(5) { i -> (0xFC - i).toByte() }

    @Test
    fun audioStartsOnlyAfterConnectedWantedAndNegotiatedAndStopsOnDisconnect() {
        val rtc = FakeAudioRtc()
        val states = CopyOnWriteArrayList<Boolean>()
        val manager = newManager(rtc) { states.add(it) }
        val sid = manager.createSession(OFFER, GRANT, true).getString("sessionID")
        val handle = rtc.lastCreated()

        // Wanted + engine negotiated, but not connected yet: no session send / capture.
        assertFalse(manager.hasActiveAudio())
        assertEquals(0, manager.audioActiveSessionCount())
        assertEquals(0, manager.onAudioPacket(packet(), 0))
        assertEquals(0, rtc.sendCalls)
        assertTrue(await { manager.debugInfo().getInt("audioNegotiatedSessions") == 1 })

        rtc.listenerFor(handle).onRtcConnected()
        assertTrue(manager.hasActiveAudio())
        assertEquals(1, manager.audioActiveSessionCount())
        assertTrue("active callback missing", await { states.contains(true) })
        assertEquals(1, manager.onAudioPacket(packet(), 960))
        assertEquals(1, rtc.sendCalls)
        assertEquals(listOf(handle), rtc.sentAudioHandles.toList())
        val session = manager.debugInfo().getJSONArray("sessions").getJSONObject(0)
        assertTrue(session.getBoolean("audioWanted"))
        assertTrue(session.getBoolean("audioNegotiated"))
        assertTrue(session.getBoolean("audioActive"))
        assertEquals(111, session.getInt("audioPt"))

        rtc.listenerFor(handle).onRtcDisconnected()
        assertFalse(manager.hasActiveAudio())
        assertEquals(0, manager.onAudioPacket(packet(), 1920))
        assertEquals(1, rtc.sendCalls)
        assertTrue("inactive callback missing", await { states.lastOrNull() == false })
        manager.endAll()
    }

    @Test
    fun audioFlagFalseDoesNotSendEvenWhenEngineNegotiatesThenLateRenegotiationStarts() {
        val rtc = FakeAudioRtc()
        rtc.initialStats = STATS_AUDIO
        val states = CopyOnWriteArrayList<Boolean>()
        val manager = newManager(rtc) { states.add(it) }
        val sid = manager.createSession(OFFER, GRANT, false).getString("sessionID")
        val handle = rtc.lastCreated()
        rtc.listenerFor(handle).onRtcConnected()

        // Engine may answer an audio m-line, but capture stays off until the viewer asks
        // through /api/sessions/<id>/audio (audio:true on the original offer is false).
        assertFalse(manager.hasActiveAudio())
        assertEquals(0, manager.onAudioPacket(packet(), 0))
        assertEquals(0, rtc.sendCalls)
        assertFalse(states.contains(true))

        val answer = manager.renegotiateAudio(sid, GRANT, OFFER)
        assertEquals(ANSWER, answer)
        assertTrue(manager.hasActiveAudio())
        assertEquals(1, manager.audioActiveSessionCount())
        assertTrue("late-audio active callback missing", await { states.lastOrNull() == true })
        assertEquals(1, manager.onAudioPacket(packet(), 960))
        val session = manager.debugInfo().getJSONArray("sessions").getJSONObject(0)
        assertTrue(session.getBoolean("audioWanted"))
        assertTrue(session.getBoolean("audioNegotiated"))
        assertTrue(session.getBoolean("audioStereo"))
        manager.endAll()
    }

    @Test
    fun lateAudioRejectsUnavailableUnknownOrForeignAndSurfacesEngineFailure() {
        val rtc = FakeAudioRtc()
        rtc.initialStats = STATS_NO_AUDIO
        val available = AtomicBoolean(false)
        val manager = newManager(rtc, audioAvailable = { available.get() })
        val sid = manager.createSession(OFFER, GRANT, false).getString("sessionID")

        try {
            manager.renegotiateAudio(sid, GRANT, OFFER)
            throw AssertionError("unavailable audio should throw AudioUnavailableException")
        } catch (_: AudioUnavailableException) {
        }
        assertNull(rtc.lastRenegotiateOffer)

        available.set(true)
        assertNull(manager.renegotiateAudio("0".repeat(32), GRANT, OFFER))
        assertNull(manager.renegotiateAudio(sid, "some-other-grant", OFFER))
        assertNull(rtc.lastRenegotiateOffer)

        rtc.failRenegotiate = true
        try {
            manager.renegotiateAudio(sid, GRANT, OFFER)
            throw AssertionError("engine failure should surface as an exception")
        } catch (_: IllegalStateException) {
        }
        val session = manager.debugInfo().getJSONArray("sessions").getJSONObject(0)
        assertFalse("failed renegotiation must not set audioWanted", session.getBoolean("audioWanted"))
        assertFalse(session.getBoolean("audioNegotiated"))
        assertFalse(manager.hasActiveAudio())

        rtc.failRenegotiate = false
        assertNotNull(manager.renegotiateAudio(sid, GRANT, OFFER))
        manager.endAll()
    }

    @Test
    fun renegotiationRewritesRelayOfferAnswerAndAlignsH264Profile() {
        HostConfig.relayGuestPort = 20000
        HostConfig.relayBrowserPort = 20001
        HostConfig.relaySlots = 1
        HostStats.spsProfileIdc = 0x4d
        HostStats.spsConstraint = 0x40
        HostStats.spsLevelIdc = 0x32
        try {
            val rtc = FakeAudioRtc()
            rtc.initialStats = STATS_NO_AUDIO
            rtc.renegotiatedStats = STATS_AUDIO
            rtc.initialAnswer = ANSWER
            rtc.renegotiateAnswer = ANSWER_WITH_CANDIDATE
            val manager = newManager(rtc)
            val sid = manager.createSession(OFFER_WITH_CANDIDATE, GRANT, false).getString("sessionID")
            val answer = manager.renegotiateAudio(sid, GRANT, OFFER_WITH_CANDIDATE)
            assertNotNull(answer)
            // Relay offer: browser candidates removed, guest relay candidate added.
            val engineOffer = rtc.lastRenegotiateOffer!!
            assertTrue(engineOffer.contains("a=candidate:1 1 udp 2122260223 10.0.2.2 20000 typ host"))
            assertFalse(engineOffer.contains("192.168.1.50"))
            assertEquals(listOf("127.0.0.1"), rtc.lastRenegotiateHostIps!!.toList())
            // Relay answer: engine local port rewritten to the browser-facing relay port.
            assertTrue(answer!!.contains("127.0.0.1 20001 typ host"))
            assertFalse(answer.contains("127.0.0.1 5000 typ host"))
            // H.264 profile alignment still runs on the late audio answer.
            assertTrue(answer.contains("profile-level-id=4d4032;packetization-mode=1"))
            assertEquals("4d001f", HostStats.sdpProfileLevelId)
            assertEquals("4d4032", HostStats.answerProfileLevelId)
            manager.endAll()
        } finally {
            HostConfig.relayGuestPort = 0
            HostConfig.relayBrowserPort = 0
            HostConfig.relaySlots = 1
            HostStats.spsProfileIdc = -1
            HostStats.spsConstraint = -1
            HostStats.spsLevelIdc = -1
            HostStats.sdpProfileLevelId = ""
            HostStats.answerProfileLevelId = ""
        }
    }

    @Test
    fun audioFanOutOnlyIncludesActiveSessionsAndStopsOnDeleteRevokeEnd() {
        val rtc = FakeAudioRtc()
        rtc.initialStats = STATS_AUDIO
        val manager = newManager(rtc)
        val audio1 = manager.createSession(OFFER, GRANT, true).getString("sessionID")
        val h1 = rtc.lastCreated()
        manager.createSession(OFFER, GRANT, false)
        val h2 = rtc.lastCreated()
        val audio2 = manager.createSession(OFFER, GRANT2, true).getString("sessionID")
        val h3 = rtc.lastCreated()
        rtc.listenerFor(h1).onRtcConnected()
        rtc.listenerFor(h2).onRtcConnected()
        rtc.listenerFor(h3).onRtcConnected()

        assertEquals(2, manager.audioActiveSessionCount())
        assertEquals(2, manager.onAudioPacket(packet(), 960))
        assertEquals(listOf(h1, h3), rtc.sentAudioHandles.toList())
        assertFalse("non-audio session must not receive audio", h2 in rtc.sentAudioHandles)

        // Revoking one grant removes its audio session but keeps another active.
        assertEquals(2, manager.endSessionsForOwner(GRANT))
        assertTrue(manager.hasActiveAudio())
        assertEquals(1, manager.onAudioPacket(packet(), 1920))
        assertEquals(listOf(h1, h3, h3), rtc.sentAudioHandles.toList())

        // Deleting the last audio session stops sends; no call touches the freed handle.
        assertTrue(manager.deleteSession(audio2, GRANT2))
        assertFalse(manager.hasActiveAudio())
        assertEquals(0, manager.onAudioPacket(packet(), 2880))
        assertEquals(3, rtc.sendCalls)
        assertEquals(0, rtc.useAfterDestroy)
        manager.endAll()
    }

    @Test
    fun audioSendIsSerializedWithHandleDestroyUnderManagerLock() {
        val rtc = FakeAudioRtc()
        val manager = newManager(rtc)
        val sid = manager.createSession(OFFER, GRANT, true).getString("sessionID")
        val handle = rtc.lastCreated()
        rtc.listenerFor(handle).onRtcConnected()
        assertTrue(manager.hasActiveAudio())

        val entered = CountDownLatch(1)
        val gate = CountDownLatch(1)
        rtc.audioEntered = entered
        rtc.audioGate = gate
        val sent = AtomicReference<Int?>()
        val sendThread = Thread {
            sent.set(manager.onAudioPacket(packet(), 960))
        }
        sendThread.start()
        assertTrue("audio send did not enter native call", entered.await(3, TimeUnit.SECONDS))

        val deleted = AtomicBoolean(false)
        val deleteStarted = CountDownLatch(1)
        val deleteThread = Thread {
            deleteStarted.countDown()
            deleted.set(manager.deleteSession(sid, GRANT))
        }
        deleteThread.start()
        assertTrue(deleteStarted.await(2, TimeUnit.SECONDS))
        Thread.sleep(200)
        assertFalse("destroy ran while sendAudioPacket was in flight", deleted.get())
        assertEquals(0, rtc.destroyCalls)

        gate.countDown()
        sendThread.join(3000)
        deleteThread.join(3000)
        assertFalse("send thread stuck", sendThread.isAlive)
        assertFalse("delete thread stuck", deleteThread.isAlive)
        assertTrue(deleted.get())
        assertEquals(1, sent.get())
        assertEquals(1, rtc.destroyCalls)
        assertEquals(0, rtc.useAfterDestroy)
        assertFalse(rtc.destroyWhileAudioInFlight)
        manager.endAll()
    }

    @Test
    fun audioStateCallbackRunsOutsideManagerLockAndBeforeEndAllFinalState() {
        val rtc = FakeAudioRtc()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val blockOnce = AtomicBoolean(true)
        val states = CopyOnWriteArrayList<Boolean>()
        val manager = newManager(rtc) { active ->
            states.add(active)
            if (active && blockOnce.compareAndSet(true, false)) {
                entered.countDown()
                release.await(5, TimeUnit.SECONDS)
            }
        }
        val sid = manager.createSession(OFFER, GRANT, true).getString("sessionID")
        val handle = rtc.lastCreated()
        rtc.listenerFor(handle).onRtcConnected()
        assertTrue("audio callback did not start", entered.await(3, TimeUnit.SECONDS))

        // If the callback ran under the manager's handle lock, this query would block.
        val queryDone = CountDownLatch(1)
        Thread {
            manager.hasActiveAudio()
            queryDone.countDown()
        }.start()
        assertTrue("SessionManager lock was held during audio state callback", queryDone.await(1, TimeUnit.SECONDS))
        release.countDown()

        // endAll removes the last audio session and delivers a final inactive callback.
        manager.endAll()
        assertTrue("final inactive callback missing", await { states.lastOrNull() == false })
        assertEquals(0, manager.onAudioPacket(packet(), 960))
        assertFalse(manager.deleteSession(sid, GRANT))
    }

    @Test
    fun audioStopsWhenTheSessionIsReaped() {
        val rtc = FakeAudioRtc()
        val states = CopyOnWriteArrayList<Boolean>()
        val manager = newManager(rtc, reapDelayMs = 80L) { states.add(it) }
        manager.createSession(OFFER, GRANT, true)
        val handle = rtc.lastCreated()
        rtc.listenerFor(handle).onRtcConnected()
        assertTrue(manager.hasActiveAudio())

        rtc.listenerFor(handle).onRtcDisconnected()
        assertFalse(manager.hasActiveAudio())
        assertTrue("session was not reaped", await(3000) { manager.activeCount() == 0 })
        assertTrue("inactive callback missing", await { states.lastOrNull() == false })
        assertEquals(0, manager.onAudioPacket(packet(), 960))
        manager.endAll()
    }
}
