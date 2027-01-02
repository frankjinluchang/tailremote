package dev.tailremote.host.control

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ControlArbiterTest {
    private class Rig {
        var mono: Long = 10_000L
        var wall: Long = 1_700_000_000_000L
        val deliveries = ArrayList<ControlDelivery>()
        val arbiter = ControlArbiter(
            nowMonoMs = { mono },
            nowWallMs = { wall },
            onDelivery = { deliveries.add(it) }
        )

        fun advance(ms: Long) {
            mono += ms
            wall += ms
        }

        fun deliver(d: ControlDelivery, session: String): JSONObject =
            JSONObject(d.sends.first { it.sessionId == session }.text)

        fun state(d: ControlDelivery, session: String): JSONObject {
            val s = deliver(d, session)
            assertEquals("input-control-state", s.getString("type"))
            assertEquals(1, s.getInt("protocol"))
            return s
        }

        fun status(): JSONObject = arbiter.statusJson()

        fun counters(): JSONObject = status().getJSONObject("counters")

        fun register(id: String, label: String = "Viewer $id", grant: String = "grant-$id") {
            arbiter.registerSession(id, grant, label)
        }

        fun connected(id: String) {
            arbiter.onConnected(id)
        }

        fun control(id: String, frame: ByteArray) {
            assertTrue(arbiter.handleDataMessage(id, frame, mono))
        }
    }

    @Test
    fun initialStatusShapeIsExactAndZero() {
        val r = Rig()
        val s = r.status()
        assertEquals(0L, s.getLong("epoch"))
        assertEquals(JSONObject.NULL, s.get("controller"))
        val c = s.getJSONObject("counters")
        assertEquals(0L, c.getLong("inputDroppedNotController"))
        assertEquals(0L, c.getLong("controlTakeovers"))
        assertEquals(0L, c.getLong("controlReleases"))
        assertEquals(0L, c.getLong("reloadRequiredDenials"))
        assertEquals(0L, c.getLong("invalidControlFrames"))
        assertEquals(0L, c.getLong("rateLimited"))
        val g = c.getJSONObject("gatedDenials")
        for (k in listOf("unlock", "wake", "clipboard", "upload", "dropTarget", "display")) {
            assertEquals(k, 0L, g.getLong(k))
        }
        assertFalse(s.toString().contains("session"))
    }

    @Test
    fun soleFirstConnectedSessionIsAutoGrantedAndObserversAreWatchOnly() {
        val r = Rig()
        r.register("a", "Chrome")
        r.register("b")
        r.connected("a")
        assertEquals(1, r.deliveries.size)
        val first = r.deliveries.single()
        assertNull(first.cancelReason)
        assertEquals(listOf("a"), first.sends.map { it.sessionId })
        val st = r.state(first, "a")
        assertEquals(1L, st.getLong("epoch"))
        assertTrue(st.getBoolean("youControl"))
        assertEquals("Chrome", st.getJSONObject("controller").getString("label"))
        assertEquals(1_700_000_000_000L, st.getJSONObject("controller").getLong("sinceMs"))
        assertTrue(first.sends.single().requireConnected)

        r.connected("b")
        assertEquals("watch-only observer must not trigger a broadcast", 1, r.deliveries.size)
        assertEquals(1L, r.status().getLong("epoch"))
        assertEquals(0L, r.counters().getLong("controlTakeovers"))
    }

    @Test
    fun autoGrantRequiresNoLeaseAndNoOtherConnectedSession() {
        val r = Rig()
        r.register("a")
        r.register("b")
        r.connected("a")
        assertEquals(1, r.deliveries.size)
        // Standing clear removes the lease while A stays connected. A duplicate connected
        // transition for A must not auto-grant, and a new session B connecting alongside A
        // must also stay watch-only.
        assertTrue(r.arbiter.clearLease())
        assertEquals(2, r.deliveries.size)
        assertEquals(2L, r.status().getLong("epoch"))
        r.connected("a")
        r.connected("b")
        assertEquals(2, r.deliveries.size)
        assertEquals(2L, r.status().getLong("epoch"))
        assertEquals(JSONObject.NULL, r.status().get("controller"))
    }

    @Test
    fun helloAnswersCurrentStateBeforeConnectedAndRespects500msLimit() {
        val r = Rig()
        r.register("a", "Chrome")
        r.control("a", ControlProtocol.HELLO_FRAME)
        assertEquals(1, r.deliveries.size)
        val d1 = r.deliveries[0]
        assertNull(d1.cancelReason)
        assertFalse(d1.sends.single().requireConnected)
        val s1 = r.state(d1, "a")
        assertEquals(0L, s1.getLong("epoch"))
        assertFalse(s1.getBoolean("youControl"))
        assertEquals(JSONObject.NULL, s1.get("controller"))

        r.advance(499)
        r.control("a", ControlProtocol.HELLO_FRAME)
        assertEquals(1, r.deliveries.size)
        assertEquals(1L, r.counters().getLong("rateLimited"))

        r.advance(1) // exactly 500 ms after the accepted hello
        r.control("a", ControlProtocol.HELLO_FRAME)
        assertEquals(2, r.deliveries.size)
        assertEquals(1L, r.counters().getLong("rateLimited"))
        assertEquals(0L, r.status().getLong("epoch"))
        assertFalse(r.deliveries[1].sends.single().requireConnected)

        // Connect auto-grants and broadcasts after the hello reply.
        r.connected("a")
        assertEquals(3, r.deliveries.size)
        assertEquals(1L, r.state(r.deliveries[2], "a").getLong("epoch"))
        assertTrue(r.state(r.deliveries[2], "a").getBoolean("youControl"))
    }

    @Test
    fun takeImmediatelyTransfersCancelsOldHolderAndTailorsStates() {
        val r = Rig()
        r.register("a", "Chrome A")
        r.register("b", "Firefox B")
        r.connected("a") // epoch 1
        r.connected("b") // watch-only
        r.advance(1000)
        r.control("b", ControlProtocol.TAKE_FRAME)

        assertEquals(2, r.deliveries.size)
        val d = r.deliveries[1]
        assertEquals(ControlArbiter.CANCEL_CHANGED, d.cancelReason)
        assertEquals(setOf("a", "b"), d.sends.map { it.sessionId }.toSet())
        val aState = r.state(d, "a")
        val bState = r.state(d, "b")
        assertEquals(2L, aState.getLong("epoch"))
        assertEquals(2L, bState.getLong("epoch"))
        assertFalse(aState.getBoolean("youControl"))
        assertTrue(bState.getBoolean("youControl"))
        assertEquals("Firefox B", aState.getJSONObject("controller").getString("label"))
        assertEquals("Firefox B", bState.getJSONObject("controller").getString("label"))
        assertEquals(1L, r.counters().getLong("controlTakeovers"))

        // Immediate second Take is rate-limited before the idempotent-holder action.
        r.control("b", ControlProtocol.TAKE_FRAME)
        assertEquals(2, r.deliveries.size)
        assertEquals(2L, r.status().getLong("epoch"))
        assertEquals(1L, r.counters().getLong("controlTakeovers"))
        assertEquals(1L, r.counters().getLong("rateLimited"))

        // An accepted holder Take after the window is an idempotent no-op that consumes the
        // shared 250 ms window, with no epoch/broadcast.
        r.advance(250)
        r.control("b", ControlProtocol.TAKE_FRAME)
        assertEquals(2, r.deliveries.size)
        assertEquals(2L, r.status().getLong("epoch"))
        assertEquals(1L, r.counters().getLong("controlTakeovers"))
        r.advance(100)
        r.control("b", ControlProtocol.RELEASE_FRAME)
        assertEquals(2, r.deliveries.size) // rate-limited by the no-op take
        assertEquals(2L, r.counters().getLong("rateLimited"))
        r.advance(150) // 250 ms after no-op take
        r.control("b", ControlProtocol.RELEASE_FRAME)
        assertEquals(3, r.deliveries.size)
        val rel = r.deliveries[2]
        assertEquals(ControlArbiter.CANCEL_CHANGED, rel.cancelReason)
        assertEquals(3L, r.state(rel, "a").getLong("epoch"))
        assertFalse(r.state(rel, "a").getBoolean("youControl"))
        assertEquals(JSONObject.NULL, r.state(rel, "a").get("controller"))
        assertEquals(1L, r.counters().getLong("controlReleases"))
    }

    @Test
    fun takeNeedsConnectedSessionButConsumesWindow() {
        val r = Rig()
        r.register("a")
        r.register("b")
        r.connected("a")
        r.control("b", ControlProtocol.TAKE_FRAME)
        assertEquals(1, r.deliveries.size)
        assertEquals(1L, r.status().getLong("epoch"))
        assertEquals(0L, r.counters().getLong("controlTakeovers"))
        r.connected("b") // would auto-grant only if lease none; A holds it, so watch-only
        r.control("b", ControlProtocol.TAKE_FRAME) // within 250 ms of the ignored take
        assertEquals(1, r.deliveries.size)
        assertEquals(1L, r.counters().getLong("rateLimited"))
    }

    @Test
    fun nonHolderReleaseIsDeniedWithSeparateOutputRateLimitAndNoEpochChange() {
        val r = Rig()
        r.register("a")
        r.register("b")
        r.connected("a")
        r.control("b", ControlProtocol.RELEASE_FRAME) // accepted, denied
        assertEquals(2, r.deliveries.size)
        val d = r.deliveries[1]
        assertNull(d.cancelReason)
        val msg = r.deliver(d, "b")
        assertEquals("input-control-denied", msg.getString("type"))
        assertEquals(1, msg.getInt("protocol"))
        assertEquals("release", msg.getString("action"))
        assertEquals(1L, msg.getLong("epoch"))
        assertFalse(msg.has("code"))
        assertFalse(msg.has("message"))
        assertEquals(1L, r.status().getLong("epoch"))
        assertEquals(0L, r.counters().getLong("controlReleases"))

        r.advance(100)
        r.control("b", ControlProtocol.RELEASE_FRAME) // take/release limiter drops it
        assertEquals(2, r.deliveries.size)
        assertEquals(1L, r.counters().getLong("rateLimited"))

        r.advance(150) // exactly 250 ms from the first release
        r.control("b", ControlProtocol.RELEASE_FRAME) // accepted but denied output limited
        assertEquals(2, r.deliveries.size)
        assertEquals(2L, r.counters().getLong("rateLimited"))

        r.advance(750) // exactly 1000 ms from the first denied output
        r.control("b", ControlProtocol.RELEASE_FRAME)
        assertEquals(3, r.deliveries.size)
        assertEquals(1L, r.deliver(r.deliveries[2], "b").getLong("epoch"))
        assertEquals(1L, r.status().getLong("epoch"))
        assertEquals(2L, r.counters().getLong("rateLimited"))
        assertEquals(0L, r.counters().getLong("controlReleases"))
    }

    @Test
    fun holderDisconnectClearsCancelsAndNeverHandsOver() {
        val r = Rig()
        r.register("a")
        r.register("b")
        r.connected("a")
        r.connected("b")
        r.arbiter.onDisconnected("a")
        assertEquals(2, r.deliveries.size)
        val d = r.deliveries[1]
        assertEquals(ControlArbiter.CANCEL_CHANGED, d.cancelReason)
        assertEquals(listOf("b"), d.sends.map { it.sessionId })
        val b = r.state(d, "b")
        assertEquals(2L, b.getLong("epoch"))
        assertFalse(b.getBoolean("youControl"))
        assertEquals(JSONObject.NULL, b.get("controller"))

        // Session end after disconnect is not a second lease change.
        r.arbiter.onSessionEnded("a")
        assertEquals(2, r.deliveries.size)
        assertEquals(2L, r.status().getLong("epoch"))

        // B is now connected but was not auto-granted; a duplicate connect does not grant.
        r.connected("b")
        assertEquals(2, r.deliveries.size)
        assertEquals(JSONObject.NULL, r.status().get("controller"))

        // A reconnect (connected transition) of the only connected session can auto-grant again.
        r.arbiter.onDisconnected("b")
        r.connected("b")
        assertEquals(3, r.deliveries.size)
        assertEquals(3L, r.state(r.deliveries[2], "b").getLong("epoch"))
        assertTrue(r.state(r.deliveries[2], "b").getBoolean("youControl"))
    }

    @Test
    fun nonHolderDisconnectOrEndLeavesLease() {
        val r = Rig()
        r.register("a")
        r.register("b")
        r.connected("a")
        r.connected("b")
        r.arbiter.onDisconnected("b")
        r.arbiter.onSessionEnded("b")
        assertEquals(1, r.deliveries.size)
        assertEquals(1L, r.status().getLong("epoch"))
        assertTrue(r.state(r.deliveries.single(), "a").getBoolean("youControl"))
    }

    @Test
    fun holderSessionEndBroadcastsToRemainingConnectedAndNoAutoGrant() {
        val r = Rig()
        r.register("a")
        r.register("b")
        r.connected("a")
        r.connected("b")
        r.arbiter.onSessionEnded("a")
        assertEquals(2, r.deliveries.size)
        val d = r.deliveries[1]
        assertEquals(ControlArbiter.CANCEL_CHANGED, d.cancelReason)
        assertEquals(listOf("b"), d.sends.map { it.sessionId })
        assertFalse(r.state(d, "b").getBoolean("youControl"))
        assertEquals(JSONObject.NULL, r.state(d, "b").get("controller"))
        assertEquals(2L, r.status().getLong("epoch"))
        assertEquals(2, r.deliveries.size) // B not auto-granted
    }

    @Test
    fun standingClearCancelsBroadcastsAndReenableDoesNotAutoGrant() {
        val r = Rig()
        r.register("a")
        r.register("b")
        r.connected("a")
        r.connected("b")
        assertTrue(r.arbiter.clearLease(ControlArbiter.CANCEL_ALLOW_OFF))
        assertEquals(2, r.deliveries.size)
        val d = r.deliveries[1]
        assertEquals(ControlArbiter.CANCEL_ALLOW_OFF, d.cancelReason)
        assertEquals(setOf("a", "b"), d.sends.map { it.sessionId }.toSet())
        for (id in listOf("a", "b")) {
            val s = r.state(d, id)
            assertFalse(s.getBoolean("youControl"))
            assertEquals(JSONObject.NULL, s.get("controller"))
            assertEquals(2L, s.getLong("epoch"))
        }
        assertEquals(2L, r.status().getLong("epoch"))

        // Nothing to clear on a second call: no epoch bump, no delivery.
        assertFalse(r.arbiter.clearLease())
        assertEquals(2, r.deliveries.size)
        assertEquals(2L, r.status().getLong("epoch"))

        // Duplicate/connected transition after re-enable must not auto-grant.
        r.connected("a")
        r.connected("b")
        assertEquals(2, r.deliveries.size)

        // An explicit Take after re-enable is allowed from lease none; no old holder to cancel.
        r.advance(300)
        r.control("b", ControlProtocol.TAKE_FRAME)
        assertEquals(3, r.deliveries.size)
        val t = r.deliveries[2]
        assertNull(t.cancelReason)
        assertTrue(r.state(t, "b").getBoolean("youControl"))
        assertFalse(r.state(t, "a").getBoolean("youControl"))
        assertEquals(3L, r.state(t, "b").getLong("epoch"))
        assertEquals(1L, r.counters().getLong("controlTakeovers"))
    }

    @Test
    fun invalidControlFramesAndLegacyClassification() {
        val r = Rig()
        r.register("a")
        r.connected("a")
        assertEquals(1, r.deliveries.size)

        r.control("a", "input-control-hello".toByteArray()) // unpadded
        r.control("a", ("input-control-hello" + " ".repeat(14)).toByteArray()) // 33 bytes
        r.control("a", "x".repeat(33).toByteArray())
        assertEquals(3L, r.counters().getLong("invalidControlFrames"))
        assertEquals(1, r.deliveries.size)
        assertEquals(1L, r.status().getLong("epoch"))

        // Legacy / short unknown text is ignored without a control counter or delivery.
        assertFalse(r.arbiter.handleDataMessage("a", "request-keyframe".toByteArray(), r.mono))
        assertFalse(r.arbiter.handleDataMessage("a", "video-ready".toByteArray(), r.mono))
        assertFalse(r.arbiter.handleDataMessage("a", "x".repeat(32).toByteArray(), r.mono))
        assertEquals(3L, r.counters().getLong("invalidControlFrames"))
        assertEquals(1, r.deliveries.size)
    }

    @Test
    fun atomicInputGateChecksHolderUnderLockAndCountsDroppedFrames() {
        val r = Rig()
        r.register("a")
        r.register("b")
        assertNull(r.arbiter.withHolder("a", true) { "nope" }) // no lease yet
        assertEquals(1L, r.counters().getLong("inputDroppedNotController"))
        r.connected("a")
        assertEquals("a-action", r.arbiter.withHolder("a", true) { "a-action" })
        assertNull(r.arbiter.withHolder("b", true) { "b-action" })
        assertEquals(2L, r.counters().getLong("inputDroppedNotController"))
        // Internal tick continuations do not count as dropped input frames.
        assertNull(r.arbiter.withHolder("b", false) { "b-action" })
        assertEquals(2L, r.counters().getLong("inputDroppedNotController"))
        // Unknown/ended sessions are not holder; frame counting still records the drop.
        assertNull(r.arbiter.withHolder("gone", true) { "x" })
        assertEquals(3L, r.counters().getLong("inputDroppedNotController"))
    }

    @Test
    fun labelIsSanitizedOnCaptureAndOnStatusAndState() {
        val r = Rig()
        r.register("a", "  Evil\u0000\nName  ")
        r.connected("a")
        val s = r.status()
        assertEquals(ControlLabels.FALLBACK, s.getJSONObject("controller").getString("label"))
        val st = r.state(r.deliveries.single(), "a")
        assertEquals(ControlLabels.FALLBACK, st.getJSONObject("controller").getString("label"))

        // A long sanitized label is emitted in full; the host state is not capped at 32 bytes.
        val r2 = Rig()
        r2.register("a", "a".repeat(64))
        r2.connected("a")
        val text = r2.deliveries.single().sends.single().text
        assertTrue(text.length > 32)
        assertEquals("a".repeat(64), JSONObject(text).getJSONObject("controller").getString("label"))
    }

    @Test
    fun reloadRequiredCounterAndOrderedDeliveries() {
        val r = Rig()
        r.arbiter.noteReloadRequiredDenial()
        r.arbiter.noteReloadRequiredDenial()
        assertEquals(2L, r.counters().getLong("reloadRequiredDenials"))

        r.register("a")
        r.register("b")
        r.control("a", ControlProtocol.HELLO_FRAME)
        r.connected("a")
        r.connected("b")
        r.advance(300)
        r.control("b", ControlProtocol.TAKE_FRAME)
        assertEquals(3, r.deliveries.size)
        assertEquals(listOf("a"), r.deliveries[0].sends.map { it.sessionId })
        assertNull(r.deliveries[0].cancelReason)
        assertEquals(listOf("a"), r.deliveries[1].sends.map { it.sessionId })
        assertNull(r.deliveries[1].cancelReason)
        assertEquals(ControlArbiter.CANCEL_CHANGED, r.deliveries[2].cancelReason)
        assertEquals(setOf("a", "b"), r.deliveries[2].sends.map { it.sessionId }.toSet())
        assertEquals(2L, r.status().getLong("epoch"))
        assertEquals(1L, r.counters().getLong("controlTakeovers"))
    }

    @Test
    fun holderReleaseClearsWithNoControllerAndCountsRelease() {
        val r = Rig()
        r.register("a")
        r.connected("a")
        r.control("a", ControlProtocol.RELEASE_FRAME)
        assertEquals(2, r.deliveries.size)
        assertNotNull(r.deliveries[1])
        assertEquals(ControlArbiter.CANCEL_CHANGED, r.deliveries[1].cancelReason)
        val s = r.state(r.deliveries[1], "a")
        assertFalse(s.getBoolean("youControl"))
        assertEquals(JSONObject.NULL, s.get("controller"))
        assertEquals(2L, s.getLong("epoch"))
        assertEquals(1L, r.counters().getLong("controlReleases"))
    }
}
