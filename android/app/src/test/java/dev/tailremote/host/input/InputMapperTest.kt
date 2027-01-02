package dev.tailremote.host.input

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.roundToInt

class InputMapperTest {
    private val config = MapperConfig(
        slopPx = 10f,
        longPressMs = 500L,
        dragSegmentMs = 120L,
        dragFinalMs = 80L,
        maxDragMs = 55_000L,
        swipeDurationMs = 180L,
        wheelLinePx = 48f,
        wheelMaxFraction = 0.25f,
        wheelCoalesceMs = 33L
    )

    private fun norm(px: Int, size: Int): Int =
        ((px.toDouble() / (size - 1).toDouble()) * 65535.0).roundToInt().coerceIn(0, 65535)

    private fun move(px: Int, py: Int, seq: Long = 0, w: Int = 1080, h: Int = 2400): MouseMoveFrame =
        MouseMoveFrame(0, norm(px, w), norm(py, h), seq)

    private fun button(
        down: Boolean,
        button: Int = 0,
        px: Int = 0,
        py: Int = 0,
        seq: Long = 0,
        w: Int = 1080,
        h: Int = 2400
    ): MouseButtonFrame = MouseButtonFrame(down, 0, button, norm(px, w), norm(py, h), seq)

    private fun wheel(
        dx: Float,
        dy: Float,
        px: Int = 540,
        py: Int = 1200,
        pixel: Boolean = true,
        hasCoords: Boolean = true,
        w: Int = 1080,
        h: Int = 2400
    ): WheelFrame = WheelFrame(
        mods = 0,
        flags = (if (pixel) 1 else 0) or (if (hasCoords) 2 else 0),
        isPixel = pixel,
        hasCoords = hasCoords,
        isTouchGesture = false,
        x = if (hasCoords) norm(px, w) else 0,
        y = if (hasCoords) norm(py, h) else 0,
        dx = dx,
        dy = dy
    )

    private fun key(code: String, mods: Int = 0, repeat: Boolean = false, down: Boolean = true) =
        KeyFrame(down, mods, repeat, code)

    private fun mapper(w: Int = 1080, h: Int = 2400): InputMapper =
        InputMapper(w, h, config.copy(slopPx = 10f))

    @Test
    fun portraitAndLandscapeEndpointMapping() {
        val portrait = mapper(1080, 2400)
        val tap = portrait.onFrame(button(true, px = 0, py = 0), 0) +
            portrait.onFrame(button(false, px = 1079, py = 2399), 100)
        assertEquals(listOf(TapCommand(1079, 2399)), tap)

        val landscape = mapper(2400, 1080)
        landscape.setGeometry(2400, 1080)
        val tap2 = landscape.onFrame(button(true, px = 600, py = 270, w = 2400, h = 1080), 0)
        assertEquals(emptyList<InputCommand>(), tap2)
        val up = landscape.onFrame(button(false, px = 1799, py = 432, w = 2400, h = 1080), 100)
        assertEquals(listOf(TapCommand(1799, 432)), up)
        val center = landscape.onFrame(button(true, px = 1200, py = 540, w = 2400, h = 1080), 200)
        assertEquals(emptyList<InputCommand>(), center)
        val centerUp = landscape.onFrame(button(false, px = 1200, py = 540, w = 2400, h = 1080), 300)
        assertEquals(listOf(TapCommand(1200, 540)), centerUp)
    }

    @Test
    fun zeroAndMaxNormalizedCoordinatesClamp() {
        val m = InputMapper(101, 201)
        val down = m.onFrame(button(true, px = 0, py = 200, w = 101, h = 201), 0)
        assertEquals(emptyList<InputCommand>(), down)
        val up = m.onFrame(button(false, px = 100, py = 0, w = 101, h = 201), 10)
        assertEquals(listOf(TapCommand(100, 0)), up)
        val move = MouseMoveFrame(0, 65535, 65535, 0)
        assertEquals(emptyList<InputCommand>(), m.onFrame(move, 20))
        assertEquals(0, (m.onFrame(wheel(0f, 0f, w = 101, h = 201), 30)).size)
    }

    @Test
    fun tapDispatchesOnUpAndDoubleTapIsTwoTaps() {
        val m = mapper()
        assertEquals(emptyList<InputCommand>(), m.onFrame(button(true, px = 400, py = 500), 0))
        assertEquals(listOf(TapCommand(400, 500)), m.onFrame(button(false, px = 400, py = 500), 100))
        assertEquals(emptyList<InputCommand>(), m.onFrame(button(true, px = 400, py = 500), 200))
        assertEquals(listOf(TapCommand(400, 500)), m.onFrame(button(false, px = 400, py = 500), 300))
    }

    @Test
    fun tapUsesReleasePosition() {
        val m = mapper()
        m.onFrame(button(true, px = 400, py = 500), 0)
        val cmds = m.onFrame(button(false, px = 406, py = 505), 100)
        assertEquals(listOf(TapCommand(406, 505)), cmds)
    }

    @Test
    fun hoverOnlyUpdatesLastPointer() {
        val m = mapper()
        assertEquals(emptyList<InputCommand>(), m.onFrame(move(200, 300), 0))
        // No wheel pending, no hold pending.
        assertFalse(m.hasPendingHold())
        assertFalse(m.hasPendingWheel())
    }

    @Test
    fun dragStartToEndSequence() {
        val m = mapper()
        assertEquals(emptyList<InputCommand>(), m.onFrame(button(true, px = 100, py = 100), 0))
        val start = m.onFrame(move(130, 100), 20)
        assertEquals(listOf(DragStartCommand(100, 100, 130, 100)), start)
        val to = m.onFrame(move(150, 140), 40)
        assertEquals(listOf(DragToCommand(150, 140)), to)
        val end = m.onFrame(button(false, px = 170, py = 160), 100)
        assertEquals(listOf(DragEndCommand(170, 160)), end)
        assertFalse(m.hasPendingHold())
    }

    @Test
    fun movementBelowSlopStaysTap() {
        val m = mapper()
        m.onFrame(button(true, px = 100, py = 100), 0)
        assertEquals(emptyList<InputCommand>(), m.onFrame(move(105, 106), 20))
        assertEquals(listOf(TapCommand(106, 107)), m.onFrame(button(false, px = 106, py = 107), 100))
    }

    @Test
    fun longPressFiresOnceAndUpIsIgnored() {
        val m = mapper()
        m.onFrame(button(true, px = 300, py = 400), 1000)
        assertTrue(m.hasPendingHold())
        assertEquals(emptyList<InputCommand>(), m.tick(1499))
        val fired = m.tick(1500)
        assertEquals(listOf(LongPressCommand(300, 400)), fired)
        assertFalse(m.hasPendingHold())
        assertEquals(emptyList<InputCommand>(), m.tick(1600))
        assertEquals(emptyList<InputCommand>(), m.onFrame(move(500, 500), 1600))
        assertEquals(emptyList<InputCommand>(), m.onFrame(button(false, px = 300, py = 400), 1700))
    }

    @Test
    fun upAfterThresholdWithoutTickEmitsLongPress() {
        val m = mapper()
        m.onFrame(button(true, px = 10, py = 20), 0)
        assertEquals(listOf(LongPressCommand(10, 20)), m.onFrame(button(false, px = 50, py = 50), 500))
    }

    @Test
    fun rightButtonTriggersLongPressImmediatelyAndUpIsIgnored() {
        val m = mapper()
        assertEquals(listOf(LongPressCommand(600, 700)), m.onFrame(button(true, button = 2, px = 600, py = 700), 0))
        assertEquals(emptyList<InputCommand>(), m.onFrame(button(true, button = 2, px = 600, py = 700), 10))
        assertEquals(emptyList<InputCommand>(), m.onFrame(button(false, button = 2, px = 600, py = 700), 20))
        assertEquals(emptyList<InputCommand>(), m.onFrame(button(false, button = 2, px = 600, py = 700), 30))
    }

    @Test
    fun otherMouseButtonsAreIgnored() {
        val m = mapper()
        for (b in listOf(1, 3, 4)) {
            assertEquals(emptyList<InputCommand>(), m.onFrame(button(true, button = b, px = 10, py = 10), 0))
            assertEquals(emptyList<InputCommand>(), m.onFrame(button(false, button = b, px = 10, py = 10), 10))
        }
    }

    @Test
    fun duplicateDownAndUpAreIgnored() {
        val m = mapper()
        m.onFrame(button(true, px = 10, py = 10), 0)
        assertEquals(emptyList<InputCommand>(), m.onFrame(button(true, px = 20, py = 20), 10))
        assertEquals(listOf(TapCommand(10, 10)), m.onFrame(button(false, px = 10, py = 10), 20))
        assertEquals(emptyList<InputCommand>(), m.onFrame(button(false, px = 10, py = 10), 30))
    }

    @Test
    fun dragLifetimeCapEndsWithTerminalDragEnd() {
        val m = InputMapper(1080, 2400, config.copy(slopPx = 10f, maxDragMs = 1000L))
        m.onFrame(button(true, px = 100, py = 100), 0)
        assertEquals(listOf(DragStartCommand(100, 100, 120, 100)), m.onFrame(move(120, 100), 100))
        assertEquals(emptyList<InputCommand>(), m.tick(999))
        assertEquals(listOf(DragEndCommand(120, 100)), m.tick(1000))
        assertEquals(emptyList<InputCommand>(), m.onFrame(move(200, 200), 1010))
        assertEquals(emptyList<InputCommand>(), m.onFrame(button(false, px = 200, py = 200), 1020))
    }

    @Test
    fun dragEndAtUpWhenCapAlsoReachedEmitsSingleEnd() {
        val m = InputMapper(1080, 2400, config.copy(slopPx = 10f, maxDragMs = 100L))
        m.onFrame(button(true, px = 100, py = 100), 0)
        m.onFrame(move(130, 100), 10)
        val cmds = m.onFrame(button(false, px = 130, py = 100), 100)
        assertEquals(listOf(DragEndCommand(130, 100)), cmds)
        assertFalse(m.hasPendingHold())
    }

    @Test
    fun geometryChangeResetsPointerStateAndUsesNewSize() {
        val m = mapper()
        m.onFrame(button(true, px = 100, py = 100), 0)
        assertEquals(listOf(DragStartCommand(100, 100, 130, 100)), m.onFrame(move(130, 100), 20))
        m.setGeometry(2400, 1080)
        assertEquals(emptyList<InputCommand>(), m.onFrame(button(false, px = 200, py = 200, w = 2400, h = 1080), 30))
        m.onFrame(button(true, w = 2400, h = 1080, px = 250, py = 250), 40)
        assertEquals(
            listOf(TapCommand(250, 250)),
            m.onFrame(button(false, w = 2400, h = 1080, px = 250, py = 250), 50)
        )
    }

    @Test
    fun wheelBallisticDirectionAndLineScale() {
        val m = mapper()
        assertEquals(emptyList<InputCommand>(), m.onFrame(wheel(0f, 3f, pixel = false), 0))
        assertTrue(m.hasPendingWheel())
        assertEquals(emptyList<InputCommand>(), m.tick(32))
        val cmds = m.tick(33)
        assertEquals(1, cmds.size)
        val swipe = cmds[0] as SwipeCommand
        // Anchor (540, 1200), finger displacement -144 px in y, same x.
        assertEquals(SwipeCommand(540, 1200, 540, 1056, 180L), swipe)
        assertTrue(swipe.toY < swipe.fromY)
        assertEquals(swipe.fromY - swipe.toY, 144)
    }

    @Test
    fun wheelDeltaSignMappingForXAndY() {
        val up = mapper()
        up.onFrame(wheel(0f, 3f, pixel = false), 0)
        val upSwipe = up.tick(33).single() as SwipeCommand
        assertTrue(upSwipe.toY < upSwipe.fromY)

        val down = mapper()
        down.onFrame(wheel(0f, -3f, pixel = false), 0)
        val downSwipe = down.tick(33).single() as SwipeCommand
        assertTrue(downSwipe.toY > downSwipe.fromY)

        val left = mapper()
        left.onFrame(wheel(2f, 0f, pixel = false), 0)
        val leftSwipe = left.tick(33).single() as SwipeCommand
        assertTrue(leftSwipe.toX < leftSwipe.fromX)
        assertEquals(leftSwipe.fromX - leftSwipe.toX, 96)
    }

    @Test
    fun wheelAccumulatesBurstAndRespectsAllowFlag() {
        val m = mapper()
        m.onFrame(wheel(0f, 1f, pixel = false), 0)
        m.onFrame(wheel(0f, 1f, pixel = false), 20)
        assertEquals(emptyList<InputCommand>(), m.tick(33, allowWheelSwipe = false))
        assertTrue(m.hasPendingWheel())
        val cmds = m.tick(34, allowWheelSwipe = true)
        val swipe = cmds.single() as SwipeCommand
        assertEquals(96, swipe.fromY - swipe.toY)
        assertFalse(m.hasPendingWheel())
        assertEquals(emptyList<InputCommand>(), m.tick(100))
    }

    @Test
    fun wheelPixelModeUsesRawPixelsAndZeroDeltaIsIgnored() {
        val m = mapper()
        assertEquals(emptyList<InputCommand>(), m.onFrame(wheel(0f, 100f, pixel = true), 0))
        val swipe = m.tick(33).single() as SwipeCommand
        assertEquals(100, swipe.fromY - swipe.toY)

        val zero = mapper()
        assertEquals(emptyList<InputCommand>(), zero.onFrame(wheel(0f, 0f, pixel = true), 0))
        assertFalse(zero.hasPendingWheel())
    }

    @Test
    fun wheelUsesLastPointerOrCenterWhenCoordsAbsent() {
        val centered = mapper()
        centered.onFrame(wheel(0f, 1f, pixel = true, hasCoords = false), 0)
        val centerSwipe = centered.tick(33).single() as SwipeCommand
        assertEquals(540, centerSwipe.fromX)
        assertEquals(1200, centerSwipe.fromY)

        val moved = mapper()
        moved.onFrame(move(200, 300), 0)
        moved.onFrame(wheel(0f, 1f, pixel = true, hasCoords = false), 10)
        val hoverSwipe = moved.tick(43).single() as SwipeCommand
        assertEquals(200, hoverSwipe.fromX)
        assertEquals(300, hoverSwipe.fromY)
    }

    @Test
    fun wheelDistanceIsCapped() {
        val m = mapper()
        m.onFrame(wheel(0f, 1000f, pixel = true), 0)
        val swipe = m.tick(33).single() as SwipeCommand
        // min(1080, 2400) * 0.25 = 270 px cap.
        assertEquals(270, swipe.fromY - swipe.toY)
    }

    @Test
    fun wheelAtEdgeIsShiftedToStayInBounds() {
        val m = InputMapper(
            101,
            201,
            config.copy(wheelLinePx = 10f, wheelMaxFraction = 1f, wheelCoalesceMs = 33L)
        )
        m.onFrame(
            WheelFrame(
                mods = 0,
                flags = 3,
                isPixel = true,
                hasCoords = true,
                isTouchGesture = false,
                x = 65535,
                y = 0,
                dx = -10f,
                dy = -10f
            ),
            0
        )
        val swipe = m.tick(33).single() as SwipeCommand
        // Finger +10px in x and y from (100, 0): shifted to start (90, 0), end (100, 10).
        assertEquals(90, swipe.fromX)
        assertEquals(0, swipe.fromY)
        assertEquals(100, swipe.toX)
        assertEquals(10, swipe.toY)
    }

    @Test
    fun printableKeysUseUsLayoutShiftAndCaps() {
        fun text(code: String, mods: Int = 0): String =
            (mapper().onFrame(key(code, mods), 0).single() as TextInsertCommand).text

        assertEquals("a", text("KeyA"))
        assertEquals("A", text("KeyA", InputMapper.MOD_SHIFT))
        assertEquals("A", text("KeyA", InputMapper.MOD_CAPS))
        assertEquals("a", text("KeyA", InputMapper.MOD_SHIFT or InputMapper.MOD_CAPS))
        assertEquals("1", text("Digit1"))
        assertEquals("!", text("Digit1", InputMapper.MOD_SHIFT))
        assertEquals("1", text("Digit1", InputMapper.MOD_CAPS))
        assertEquals("-", text("Minus"))
        assertEquals("_", text("Minus", InputMapper.MOD_SHIFT))
        assertEquals("=", text("Equal"))
        assertEquals("+", text("Equal", InputMapper.MOD_SHIFT))
        assertEquals("[", text("BracketLeft"))
        assertEquals("{", text("BracketLeft", InputMapper.MOD_SHIFT))
        assertEquals("]", text("BracketRight"))
        assertEquals("}", text("BracketRight", InputMapper.MOD_SHIFT))
        assertEquals("\\", text("Backslash"))
        assertEquals("|", text("Backslash", InputMapper.MOD_SHIFT))
        assertEquals(";", text("Semicolon"))
        assertEquals(":", text("Semicolon", InputMapper.MOD_SHIFT))
        assertEquals("'", text("Quote"))
        assertEquals("\"", text("Quote", InputMapper.MOD_SHIFT))
        assertEquals("`", text("Backquote"))
        assertEquals("~", text("Backquote", InputMapper.MOD_SHIFT))
        assertEquals(",", text("Comma"))
        assertEquals("<", text("Comma", InputMapper.MOD_SHIFT))
        assertEquals(".", text("Period"))
        assertEquals(">", text("Period", InputMapper.MOD_SHIFT))
        assertEquals("/", text("Slash"))
        assertEquals("?", text("Slash", InputMapper.MOD_SHIFT))
        assertEquals(" ", text("Space"))
        assertEquals(" ", text("Space", InputMapper.MOD_SHIFT or InputMapper.MOD_CAPS))
    }

    @Test
    fun modifiedPrintableKeysDoNotInsertText() {
        for (mod in listOf(InputMapper.MOD_CTRL, InputMapper.MOD_ALT, InputMapper.MOD_META)) {
            val m = mapper()
            assertEquals(emptyList<InputCommand>(), m.onFrame(key("KeyA", mod), 0))
            assertEquals(emptyList<InputCommand>(), m.onFrame(key("Digit1", mod or InputMapper.MOD_SHIFT), 0))
            assertEquals(emptyList<InputCommand>(), m.onFrame(key("Minus", mod), 0))
            assertEquals(0, m.unsupportedKeyCount)
        }
    }

    @Test
    fun editAndNavigationKeysMapOnDownOnly() {
        val m = mapper()
        assertEquals(listOf(DeleteBackwardCommand), m.onFrame(key("Backspace"), 0))
        assertEquals(emptyList<InputCommand>(), m.onFrame(key("Backspace", down = false), 0))
        assertEquals(listOf(DeleteForwardCommand), m.onFrame(key("Delete"), 0))
        assertEquals(listOf(EnterCommand), m.onFrame(key("Enter"), 0))
        assertEquals(listOf(EnterCommand), m.onFrame(key("NumpadEnter"), 0))
        assertEquals(listOf(EnterCommand), m.onFrame(key("Enter", repeat = true), 0))
        assertEquals(listOf(GlobalBackCommand), m.onFrame(key("Escape"), 0))
        assertEquals(emptyList<InputCommand>(), m.onFrame(key("Escape", repeat = true), 0))
        assertEquals(emptyList<InputCommand>(), m.onFrame(key("Escape", down = false), 0))
    }

    @Test
    fun repeatedPrintableKeyDownInsertsAgain() {
        val m = mapper()
        assertEquals(listOf(TextInsertCommand("h")), m.onFrame(key("KeyH"), 0))
        assertEquals(listOf(TextInsertCommand("h")), m.onFrame(key("KeyH", repeat = true), 20))
        assertEquals(emptyList<InputCommand>(), m.onFrame(key("KeyH", down = false), 30))
    }

    @Test
    fun unsupportedKeysAreCountedAndIgnored() {
        val m = mapper()
        for (code in listOf("Tab", "ArrowUp", "Home", "Numpad0", "IntlRo", "F1", "AudioVolumeUp")) {
            assertEquals(emptyList<InputCommand>(), m.onFrame(key(code), 0))
        }
        assertEquals(7, m.unsupportedKeyCount)
        for (code in listOf("ShiftLeft", "ShiftRight", "ControlLeft", "AltLeft", "MetaLeft", "CapsLock", "ContextMenu")) {
            assertEquals(emptyList<InputCommand>(), m.onFrame(key(code), 0))
        }
        assertEquals(7, m.unsupportedKeyCount)
    }

    @Test
    fun textFrameInsertsCommitAndEmptyIsIgnored() {
        val m = mapper()
        assertEquals(listOf(TextInsertCommand("héllo 😀")), m.onFrame(TextFrame("héllo 😀"), 0))
        assertEquals(emptyList<InputCommand>(), m.onFrame(TextFrame(""), 0))
    }

    @Test
    fun magnifyAndPenAreIgnored() {
        val m = mapper()
        assertEquals(emptyList<InputCommand>(), m.onFrame(MagnifyFrame(0, 1, true, 1, 2, 0.5f), 0))
        assertEquals(emptyList<InputCommand>(), m.onFrame(PenFrame(1, 1, false, false, false, false, 1, 2, 3, 0, 0, 0, 0, 0), 0))
        assertFalse(m.hasPendingHold())
        assertFalse(m.hasPendingWheel())
    }

    @Test
    fun sequenceFilteringAcceptsNewerAndWraps() {
        val m = mapper()
        m.onFrame(move(100, 100, seq = 5), 0)
        // Rejected stale move must not update the pointer used by a coord-less wheel.
        m.onFrame(wheel(0f, 1f, pixel = true, hasCoords = false), 1)
        m.onFrame(move(200, 200, seq = 4), 2)
        val swipe = m.tick(34).single() as SwipeCommand
        assertEquals(100, swipe.fromX)
        assertEquals(100, swipe.fromY)
        // Seq 0 always accepted and does not alter the watermark.
        m.onFrame(move(300, 300, seq = 0), 40)
        m.onFrame(move(400, 400, seq = 6), 41)
        // Same sequence rejected.
        m.onFrame(move(500, 500, seq = 6), 42)
        // Seq 0 and the newer 6 were accepted in order; a jump to a wrapped value that
        // is not newer than 6 must be rejected.
        m.onFrame(move(600, 600, seq = 0xFFFFFFFEL), 43)
        m.onFrame(move(700, 700, seq = 1), 44)
        assertTrue(m.tick(90).isEmpty())
        assertTrue(m.onFrame(wheel(0f, 1f, pixel = true, hasCoords = false), 91).isEmpty())
        val rejectedSwipe = m.tick(124).single() as SwipeCommand
        assertEquals(400, rejectedSwipe.fromX)
        assertEquals(400, rejectedSwipe.fromY)

        // A fresh mapper at 0xFFFFFFFE accepts seq 1 across the 32-bit wrap.
        val wrap = mapper()
        wrap.onFrame(move(600, 600, seq = 0xFFFFFFFEL), 0)
        wrap.onFrame(move(700, 700, seq = 1), 1)
        wrap.onFrame(wheel(0f, 1f, pixel = true, hasCoords = false), 2)
        val afterWrap = wrap.tick(35).single() as SwipeCommand
        assertEquals(700, afterWrap.fromX)
        assertEquals(700, afterWrap.fromY)
    }

    @Test
    fun staleButtonSequenceStillProcessesOrderedAction() {
        val m = mapper()
        m.onFrame(move(100, 100, seq = 5), 0)
        m.onFrame(button(true, px = 10, py = 10, seq = 4), 10)
        assertEquals(listOf(TapCommand(10, 10)), m.onFrame(button(false, px = 10, py = 10, seq = 4), 20))
        // Button seq 4 did not move the watermark backwards, so a newer move is accepted.
        m.onFrame(move(300, 300, seq = 6), 30)
        m.onFrame(wheel(0f, 1f, pixel = true, hasCoords = false), 31)
        val swipe = m.tick(64).single() as SwipeCommand
        assertEquals(300, swipe.fromX)
        assertEquals(300, swipe.fromY)
    }

    @Test
    fun resetClearsPointerAndWheelState() {
        val m = mapper()
        m.onFrame(button(true, px = 100, py = 100), 0)
        m.onFrame(wheel(0f, 1f, pixel = true), 10)
        assertTrue(m.hasPendingHold())
        assertTrue(m.hasPendingWheel())
        m.reset()
        assertFalse(m.hasPendingHold())
        assertFalse(m.hasPendingWheel())
        assertEquals(emptyList<InputCommand>(), m.onFrame(button(false, px = 100, py = 100), 20))
    }
}
