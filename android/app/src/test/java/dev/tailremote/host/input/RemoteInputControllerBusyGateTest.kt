package dev.tailremote.host.input

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.roundToInt

/**
 * Controller-level JVM tests for the busy gate, real [InputMapper] and the session mapper
 * resets. [ControllerHarness] mirrors the controller's single-active-gesture worker loop
 * using the production [PointerBusyGate] and the real mapper; Android gesture dispatch is
 * replaced by deterministic start/completion timing.
 */
class RemoteInputControllerBusyGateTest {
    private val config = MapperConfig(
        slopPx = 10f,
        longPressMs = 500L,
        longPressStrokeMs = 700L,
        tapDurationMs = 60L,
        dragSegmentMs = 120L,
        dragFinalMs = 80L,
        maxDragMs = 55_000L,
        swipeDurationMs = 180L,
        wheelLinePx = 48f,
        wheelMaxFraction = 0.25f,
        wheelCoalesceMs = 33L
    )

    private class ControllerHarness(private val config: MapperConfig) {
        private val mappers = HashMap<String, InputMapper>()
        private var activeSession: String? = null
        private var activeIsDrag: Boolean = false
        private var activeEndsAtMs: Long = 0L

        var droppedBusy: Int = 0
            private set
        val dispatched = ArrayList<InputCommand>()

        private fun mapper(sessionId: String): InputMapper =
            mappers.getOrPut(sessionId) {
                InputMapper(1080, 2400, config)
            }

        private fun resetSession(sessionId: String) {
            mappers[sessionId]?.reset()
        }

        private fun busy(): Boolean = activeSession != null

        private fun advanceOneShots(nowMs: Long) {
            val session = activeSession ?: return
            if (activeIsDrag || nowMs < activeEndsAtMs) return
            activeSession = null
            activeEndsAtMs = 0L
            PointerBusyGate.onOneShotFinished(session, ::resetSession)
        }

        private fun startOneShot(sessionId: String, durationMs: Long, nowMs: Long) {
            activeSession = sessionId
            activeIsDrag = false
            activeEndsAtMs = nowMs + durationMs
        }

        private fun dropCommand(sessionId: String) {
            droppedBusy += 1
            resetSession(sessionId)
        }

        private fun execute(
            sessionId: String,
            commands: List<InputCommand>,
            nowMs: Long
        ): List<InputCommand> {
            val accepted = ArrayList<InputCommand>()
            for (command in commands) {
                when (command) {
                    is TapCommand -> if (busy()) {
                        dropCommand(sessionId)
                    } else {
                        dispatched += command
                        accepted += command
                        startOneShot(sessionId, config.tapDurationMs, nowMs)
                    }

                    is LongPressCommand -> if (busy()) {
                        dropCommand(sessionId)
                    } else {
                        dispatched += command
                        accepted += command
                        startOneShot(sessionId, config.longPressStrokeMs, nowMs)
                    }

                    is SwipeCommand -> if (busy()) {
                        dropCommand(sessionId)
                    } else {
                        dispatched += command
                        accepted += command
                        startOneShot(sessionId, command.durationMs, nowMs)
                    }

                    else -> Unit
                }
            }
            return accepted
        }

        fun onFrame(sessionId: String, frame: InputFrame, nowMs: Long): List<InputCommand> {
            advanceOneShots(nowMs)
            if (PointerBusyGate.dropIfBusy(
                    frame,
                    sessionId,
                    activeSession,
                    activeIsDrag,
                    false
                ) { resetSession(it) }
            ) {
                droppedBusy += 1
                return emptyList()
            }
            val commands = mapper(sessionId).onFrame(frame, nowMs)
            return execute(sessionId, commands, nowMs)
        }

        fun onTick(sessionId: String, nowMs: Long): List<InputCommand> {
            advanceOneShots(nowMs)
            val commands = mapper(sessionId).tick(nowMs, allowWheelSwipe = activeSession == null)
            return execute(sessionId, commands, nowMs)
        }
    }

    private fun norm(px: Int, size: Int): Int =
        ((px.toDouble() / (size - 1).toDouble()) * 65535.0).roundToInt().coerceIn(0, 65535)

    private fun button(
        down: Boolean,
        button: Int,
        seq: Long,
        px: Int = 540,
        py: Int = 370
    ): MouseButtonFrame = MouseButtonFrame(
        down = down,
        mods = 0,
        button = button,
        x = norm(px, 1080),
        y = norm(py, 2400),
        seq = seq
    )

    private fun move(seq: Long, px: Int, py: Int): MouseMoveFrame = MouseMoveFrame(
        mods = 0,
        x = norm(px, 1080),
        y = norm(py, 2400),
        seq = seq
    )

    private fun harness(): ControllerHarness = ControllerHarness(config)
    private val longPress = LongPressCommand(540, 370)
    private val tap = TapCommand(540, 370)

    @Test
    fun rightClickRepeatedWithUpDroppedDuringLongPressStrokeDoesNotLoseNextClick() {
        val h = harness()
        // Each quick right click dispatches a 700 ms long-press stroke; its up arrives at 50 ms
        // and is dropped by the busy gate. The following right click must still register.
        assertEquals(listOf(longPress), h.onFrame("a", button(true, 2, seq = 1), 0))
        assertEquals(emptyList<InputCommand>(), h.onFrame("a", button(false, 2, seq = 2), 50))
        assertEquals(listOf(longPress), h.onFrame("a", button(true, 2, seq = 3), 800))
        assertEquals(emptyList<InputCommand>(), h.onFrame("a", button(false, 2, seq = 4), 850))
        assertEquals(listOf(longPress), h.onFrame("a", button(true, 2, seq = 5), 1600))
        assertEquals(listOf(longPress, longPress, longPress), h.dispatched)
        assertEquals(2, h.droppedBusy)
    }

    @Test
    fun heldLeftReleaseDroppedDuringLongPressStrokeDoesNotLoseNextClick() {
        val h = harness()
        // Hold about 600 ms: the mapper fires long press at 500 ms and starts a 700 ms stroke.
        // The real release at 600 ms lands inside the stroke and is dropped. The next full
        // left click must produce a Tap, not be swallowed by stale button-down state.
        assertEquals(emptyList<InputCommand>(), h.onFrame("a", button(true, 0, seq = 1), 0))
        assertEquals(listOf(longPress), h.onTick("a", 500))
        assertEquals(emptyList<InputCommand>(), h.onFrame("a", button(false, 0, seq = 2), 600))
        assertEquals(emptyList<InputCommand>(), h.onFrame("a", button(true, 0, seq = 3), 2000))
        assertEquals(listOf(tap), h.onFrame("a", button(false, 0, seq = 4), 2050))
        assertEquals(1, h.droppedBusy)
        assertEquals(listOf(longPress, tap), h.dispatched)
    }

    @Test
    fun oneShotCompletionResetsHeldStateWhenReleaseNeverArrives() {
        val h = harness()
        // Held left fires long press, but no up frame is delivered. The one-shot must reset
        // the mapper when its stroke completes so the next click is not swallowed.
        assertEquals(emptyList<InputCommand>(), h.onFrame("a", button(true, 0, seq = 1), 0))
        assertEquals(listOf(longPress), h.onTick("a", 500))
        assertEquals(emptyList<InputCommand>(), h.onFrame("a", button(true, 0, seq = 2), 2000))
        assertEquals(listOf(tap), h.onFrame("a", button(false, 0, seq = 3), 2050))
        assertEquals(0, h.droppedBusy)
        assertEquals(listOf(longPress, tap), h.dispatched)
    }

    @Test
    fun droppedMoveResetsHeldStateSoReleaseDoesNotGhostTap() {
        val h = harness()
        // Session B holds left while session A's tap stroke is in flight. B's move is
        // dropped; its later release must not synthesize a tap from half-dropped input.
        assertEquals(emptyList<InputCommand>(), h.onFrame("b", button(true, 0, seq = 1), 0))
        assertEquals(emptyList<InputCommand>(), h.onFrame("a", button(true, 0, seq = 1), 100))
        assertEquals(listOf(tap), h.onFrame("a", button(false, 0, seq = 2), 130))
        assertEquals(emptyList<InputCommand>(), h.onFrame("b", move(seq = 2, px = 600, py = 420), 150))
        assertEquals(emptyList<InputCommand>(), h.onFrame("b", button(false, 0, seq = 3), 300))
        assertEquals(1, h.droppedBusy)
        assertEquals(listOf(tap), h.dispatched)
    }

    @Test
    fun rapidLeftTapsInsideTapStrokeAreDroppedWithoutLeakingHeldState() {
        val h = harness()
        // A tap dispatches a 60 ms one-shot. A second press inside that stroke is dropped by
        // design; it must leave no held state, and a later click must register.
        assertEquals(emptyList<InputCommand>(), h.onFrame("a", button(true, 0, seq = 1), 0))
        assertEquals(listOf(tap), h.onFrame("a", button(false, 0, seq = 2), 70))
        assertEquals(emptyList<InputCommand>(), h.onFrame("a", button(true, 0, seq = 3), 90))
        assertEquals(emptyList<InputCommand>(), h.onFrame("a", button(false, 0, seq = 4), 120))
        assertTrue(h.droppedBusy == 2)
        assertEquals(emptyList<InputCommand>(), h.onFrame("a", button(true, 0, seq = 5), 500))
        assertEquals(listOf(tap), h.onFrame("a", button(false, 0, seq = 6), 550))
        assertEquals(listOf(tap, tap), h.dispatched)
    }
}
