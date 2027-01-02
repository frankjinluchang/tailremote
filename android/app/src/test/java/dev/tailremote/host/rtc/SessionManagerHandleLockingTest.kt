package dev.tailremote.host.rtc

import dev.tailremote.host.capture.EncodedFrame
import dev.tailremote.host.control.ControlDelivery
import dev.tailremote.host.control.ControlSend
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Regression coverage for the SessionManager handle-lifetime invariant (P1b verifier
 * finding): nativeDestroy frees the p0_rtc_t, so nativeStats/nativeSendVideoFrame/
 * nativeSendDataChannel must never run concurrently with (or after) it. The JVM cannot
 * load the native library, so [FakeRtc] stands in for the JNI handle operations and records
 * overlaps. These tests fail on the pre-fix code where statsFor/currentStats queried the
 * handle outside `lock` and destroySession freed it outside `lock`. Control-text delivery
 * also must not hold `lock` while sending, but still must not overlap destroy.
 */
class SessionManagerHandleLockingTest {
    private companion object {
        const val GRANT = "grant-1"
        const val OFFER = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=fmtp:96 profile-level-id=4d001f\r\n"
        const val ANSWER = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 profile-level-id=4d001f;packetization-mode=1\r\n"
        const val STATS = "profile=4d001f;connected=1"
    }

    /**
     * In-memory replacement for [RtcHandleOps]. A handle is "destroyed" when destroy() is
     * called; any handle use recorded after that, and any destroy that starts while a
     * stats/frame call is in flight, is flagged.
     */
    private class FakeRtc : RtcHandleOps {
        private val mu = Any()
        private var nextHandle = 100L
        private val listeners = HashMap<Long, RtcListener>()
        private val destroyed = HashSet<Long>()
        private var statsInFlight = 0
        private var framesInFlight = 0
        private var controlInFlight = 0

        @Volatile var lastCreated: Long = 0L
        @Volatile var createCalls = 0
        @Volatile var destroyCount = 0
        @Volatile var statsAfterDestroy = false
        @Volatile var useAfterDestroy = 0
        @Volatile var destroyWhileStatsInFlight = false
        @Volatile var destroyWhileFrameInFlight = false
        @Volatile var destroyWhileControlInFlight = false
        @Volatile var controlAfterDestroy = false
        @Volatile var statsEntered: CountDownLatch? = null
        @Volatile var statsGate: CountDownLatch? = null
        @Volatile var frameEntered: CountDownLatch? = null
        @Volatile var frameGate: CountDownLatch? = null
        @Volatile var controlEntered: CountDownLatch? = null
        @Volatile var controlGate: CountDownLatch? = null

        fun listenerFor(handle: Long): RtcListener = synchronized(mu) {
            listeners[handle] ?: throw AssertionError("no listener for handle $handle")
        }

        private fun noteUse(handle: Long, destroyedNow: Set<Long>) {
            if (handle in destroyedNow) useAfterDestroy++
        }

        override fun create(listener: RtcListener): Long = synchronized(mu) {
            createCalls++
            val h = nextHandle++
            listeners[h] = listener
            lastCreated = h
            h
        }

        override fun preferCodec(handle: Long, codec: String) = synchronized(mu) {
            noteUse(handle, destroyed)
        }

        override fun setTailscaleOnly(handle: Long, enabled: Boolean) = synchronized(mu) {
            noteUse(handle, destroyed)
        }

        override fun setBitrateLimits(handle: Long, minBps: Int, maxBps: Int) = synchronized(mu) {
            noteUse(handle, destroyed)
        }

        override fun handleOffer(handle: Long, offerSdp: String, hostIps: Array<String>): String? =
            synchronized(mu) {
                noteUse(handle, destroyed)
                ANSWER
            }

        override fun renegotiateOffer(handle: Long, offerSdp: String, hostIps: Array<String>): String? =
            synchronized(mu) {
                noteUse(handle, destroyed)
                ANSWER
            }

        override fun localPort(handle: Long): Int = synchronized(mu) {
            noteUse(handle, destroyed)
            5000
        }

        override fun sendVideoFrame(
            handle: Long,
            data: ByteArray,
            ptsUs: Long,
            keyframe: Boolean,
            sps: ByteArray?,
            pps: ByteArray?
        ): Int {
            val entered = frameEntered
            val gate = frameGate
            synchronized(mu) {
                noteUse(handle, destroyed)
                framesInFlight++
            }
            entered?.countDown()
            gate?.await(5, TimeUnit.SECONDS)
            synchronized(mu) { framesInFlight-- }
            return 1
        }

        override fun stats(handle: Long): String {
            val entered = statsEntered
            val gate = statsGate
            synchronized(mu) {
                if (handle in destroyed) statsAfterDestroy = true
                statsInFlight++
            }
            entered?.countDown()
            gate?.await(5, TimeUnit.SECONDS)
            synchronized(mu) { statsInFlight-- }
            return STATS
        }

        override fun sendAudioPacket(handle: Long, opus: ByteArray, rtpTs: Int): Int =
            synchronized(mu) {
                noteUse(handle, destroyed)
                1
            }

        override fun sendDataChannelText(handle: Long, text: String): Int {
            val entered = controlEntered
            val gate = controlGate
            synchronized(mu) {
                if (handle in destroyed) controlAfterDestroy = true
                noteUse(handle, destroyed)
                controlInFlight++
            }
            entered?.countDown()
            gate?.await(5, TimeUnit.SECONDS)
            synchronized(mu) { controlInFlight-- }
            return 1
        }

        override fun destroy(handle: Long) {
            synchronized(mu) {
                if (statsInFlight > 0) destroyWhileStatsInFlight = true
                if (framesInFlight > 0) destroyWhileFrameInFlight = true
                if (controlInFlight > 0) destroyWhileControlInFlight = true
                destroyed.add(handle)
                destroyCount++
            }
        }
    }

    private fun newManager(
        rtc: FakeRtc,
        onEnded: (ownerGrantId: String, sessionId: String) -> Unit = { _, _ -> }
    ): SessionManager = SessionManager.forTest(
        rtc = rtc,
        keyframeRequester = {},
        bitrateSetter = {},
        onSessionEnded = onEnded,
        maxSessions = { 4 },
        relaySlotCount = { 1 },
        reapDelayMs = 10_000L
    )

    private fun createSession(manager: SessionManager): String =
        manager.createSession(OFFER, GRANT).getString("sessionID")

    /**
     * Blocks inside nativeStats, starts a concurrent deleteSession, and asserts the delete
     * cannot free the handle until nativeStats returns; then asserts no native call occurs
     * after destroy. Runs the same scenario for statsFor and currentStats.
     */
    private fun assertStatsSerializedWithDestroy(
        expected: String,
        call: (SessionManager, String) -> String?
    ) {
        val rtc = FakeRtc()
        val ended = CopyOnWriteArrayList<String>()
        val manager = newManager(rtc) { _, sid -> ended.add(sid) }
        val sid = createSession(manager)
        val entered = CountDownLatch(1)
        val gate = CountDownLatch(1)
        rtc.statsEntered = entered
        rtc.statsGate = gate
        val result = AtomicReference<String?>()
        val statsError = AtomicReference<Throwable?>()
        val tStats = Thread {
            try {
                result.set(call(manager, sid))
            } catch (t: Throwable) {
                statsError.set(t)
            }
        }
        tStats.start()
        assertTrue("stats call did not enter nativeStats", entered.await(5, TimeUnit.SECONDS))

        val deleted = AtomicBoolean(false)
        val deleteError = AtomicReference<Throwable?>()
        val tDelete = Thread {
            try {
                deleted.set(manager.deleteSession(sid, GRANT))
            } catch (t: Throwable) {
                deleteError.set(t)
            }
        }
        tDelete.start()
        // While nativeStats is blocked, teardown must not free the handle. In the broken
        // code destroySession ran outside `lock` and freed it right here.
        Thread.sleep(300)
        assertEquals("destroy ran while nativeStats was in flight", 0, rtc.destroyCount)
        assertTrue("deleteSession finished while nativeStats was in flight", tDelete.isAlive)

        gate.countDown()
        tStats.join(5000)
        tDelete.join(5000)
        assertFalse("stats thread did not finish", tStats.isAlive)
        assertFalse("delete thread did not finish", tDelete.isAlive)
        assertNull("stats threw", statsError.get())
        assertNull("delete threw", deleteError.get())
        assertEquals(expected, result.get())
        assertTrue("deleteSession returned false", deleted.get())
        assertEquals(1, rtc.destroyCount)
        assertFalse("destroy overlapped nativeStats", rtc.destroyWhileStatsInFlight)
        assertFalse("nativeStats ran after destroy", rtc.statsAfterDestroy)
        assertEquals("no native use after destroy", 0, rtc.useAfterDestroy)
        assertEquals(listOf(sid), ended.toList())

        // The handle is gone from the map: no lookup can reach a freed handle.
        assertNull("statsFor after delete must be null", manager.statsFor(sid))
        assertEquals("", manager.currentStats())
        assertEquals("no native use after destroy", 0, rtc.useAfterDestroy)
    }

    @Test
    fun statsForIsSerializedWithDestroy() {
        assertStatsSerializedWithDestroy(STATS) { manager, sid -> manager.statsFor(sid) }
    }

    @Test
    fun currentStatsIsSerializedWithDestroy() {
        assertStatsSerializedWithDestroy(STATS) { manager, _ -> manager.currentStats() }
    }

    @Test
    fun frameSendIsSerializedWithDestroy() {
        val rtc = FakeRtc()
        val ended = CopyOnWriteArrayList<String>()
        val manager = newManager(rtc) { _, sid -> ended.add(sid) }
        val sid = createSession(manager)
        // Deliver the connect callback from the "tailrtc I/O thread" (here, the test
        // thread) so onFrame will forward frames; the listener must not take the lock.
        rtc.listenerFor(rtc.lastCreated).onRtcConnected()

        val entered = CountDownLatch(1)
        val gate = CountDownLatch(1)
        rtc.frameEntered = entered
        rtc.frameGate = gate
        val frameError = AtomicReference<Throwable?>()
        val tFrame = Thread {
            try {
                repeat(2) { i ->
                    manager.onFrame(EncodedFrame(byteArrayOf(0x65, 0x01), 1000L + i, true, null, null))
                }
            } catch (t: Throwable) {
                frameError.set(t)
            }
        }
        tFrame.start()
        assertTrue("onFrame did not enter nativeSendVideoFrame", entered.await(5, TimeUnit.SECONDS))

        val deleted = AtomicBoolean(false)
        val tDelete = Thread { deleted.set(manager.deleteSession(sid, GRANT)) }
        tDelete.start()
        Thread.sleep(300)
        assertEquals("destroy ran while nativeSendVideoFrame was in flight", 0, rtc.destroyCount)
        assertTrue("deleteSession finished while nativeSendVideoFrame was in flight", tDelete.isAlive)

        gate.countDown()
        tFrame.join(5000)
        tDelete.join(5000)
        assertFalse("frame thread did not finish", tFrame.isAlive)
        assertFalse("delete thread did not finish", tDelete.isAlive)
        assertNull("onFrame threw", frameError.get())
        assertTrue("deleteSession returned false", deleted.get())
        assertEquals(1, rtc.destroyCount)
        assertFalse("destroy overlapped nativeSendVideoFrame", rtc.destroyWhileFrameInFlight)
        assertEquals("no native use after destroy", 0, rtc.useAfterDestroy)
        assertEquals(listOf(sid), ended.toList())
    }

    @Test
    fun createSessionAfterEndAllIsRejected() {
        val rtc = FakeRtc()
        val manager = newManager(rtc)
        manager.endAll()
        // Stop sharing (endAll) completed before an in-flight offer reached createSession:
        // the discarded manager must not create a handle/session after the stop.
        var rejected = false
        try {
            manager.createSession(OFFER, GRANT)
        } catch (e: SessionBusyException) {
            rejected = true
        }
        assertTrue("createSession after endAll must be rejected", rejected)
        assertEquals("no native handle created after endAll", 0, rtc.createCalls)
        assertEquals(0, manager.activeCount())
        assertEquals("", manager.currentStats())
        assertEquals(0, rtc.destroyCount)
    }

    @Test
    fun controlDeliverySendsOutsideSessionLockButNotAcrossDestroy() {
        val rtc = FakeRtc()
        val manager = newManager(rtc)
        val sid = createSession(manager)
        val entered = CountDownLatch(1)
        val gate = CountDownLatch(1)
        rtc.controlEntered = entered
        rtc.controlGate = gate

        val sendError = AtomicReference<Throwable?>()
        val tSend = Thread {
            try {
                manager.deliverControl(
                    ControlDelivery(
                        cancelReason = null,
                        sends = listOf(ControlSend(sid, "control-state", requireConnected = false))
                    )
                )
            } catch (t: Throwable) {
                sendError.set(t)
            }
        }
        tSend.start()
        assertTrue("control send did not enter nativeSendDataChannel", entered.await(5, TimeUnit.SECONDS))

        // The session map lock must be free while the native send is in flight, so a
        // concurrent status lookup (and any other session operation) can proceed.
        val countError = AtomicReference<Throwable?>()
        val count = AtomicInteger(-1)
        val tCount = Thread {
            try {
                count.set(manager.activeCount())
            } catch (t: Throwable) {
                countError.set(t)
            }
        }
        tCount.start()
        tCount.join(2000)
        assertFalse("control send held the session map lock", tCount.isAlive)
        assertNull("activeCount threw", countError.get())
        assertEquals("session must still be counted while send is in flight", 1, count.get())

        val deleted = AtomicBoolean(false)
        val deleteError = AtomicReference<Throwable?>()
        val tDelete = Thread {
            try {
                deleted.set(manager.deleteSession(sid, GRANT))
            } catch (t: Throwable) {
                deleteError.set(t)
            }
        }
        tDelete.start()
        Thread.sleep(300)
        assertEquals("destroy ran while control send was in flight", 0, rtc.destroyCount)
        assertTrue("deleteSession finished while control send was in flight", tDelete.isAlive)

        gate.countDown()
        tSend.join(5000)
        tDelete.join(5000)
        assertFalse("send thread did not finish", tSend.isAlive)
        assertFalse("delete thread did not finish", tDelete.isAlive)
        assertNull("deliverControl threw", sendError.get())
        assertNull("deleteSession threw", deleteError.get())
        assertTrue("deleteSession returned false", deleted.get())
        assertEquals(1, rtc.destroyCount)
        assertFalse("destroy overlapped control send", rtc.destroyWhileControlInFlight)
        assertFalse("control send ran after destroy", rtc.controlAfterDestroy)
        assertEquals("no native use after destroy", 0, rtc.useAfterDestroy)
    }

    @Test
    fun noNativeCallAfterDelete() {
        val rtc = FakeRtc()
        val manager = newManager(rtc)
        val sid = createSession(manager)
        assertTrue(manager.deleteSession(sid, GRANT))
        assertEquals(1, rtc.destroyCount)
        assertNull(manager.statsFor(sid))
        assertEquals("", manager.currentStats())
        manager.onFrame(EncodedFrame(byteArrayOf(0x65), 1L, true, null, null))
        assertEquals("no native call after destroy", 0, rtc.useAfterDestroy)
        assertFalse("nativeStats ran after destroy", rtc.statsAfterDestroy)
    }
}
