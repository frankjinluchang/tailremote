package dev.tailremote.host.input

import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.min
import kotlin.math.roundToInt

/** Tunables shared by the pure mapper and the Android gesture executor. */
data class MapperConfig(
    val slopPx: Float = 24f,
    val longPressMs: Long = 500L,
    val longPressStrokeMs: Long = 700L,
    val tapDurationMs: Long = 60L,
    val dragSegmentMs: Long = 120L,
    val dragFinalMs: Long = 80L,
    val maxDragMs: Long = 55_000L,
    val swipeDurationMs: Long = 180L,
    val wheelLinePx: Float = 48f,
    val wheelMaxFraction: Float = 0.25f,
    val wheelCoalesceMs: Long = 33L
)

sealed interface InputCommand

data class TapCommand(val x: Int, val y: Int) : InputCommand
data class LongPressCommand(val x: Int, val y: Int) : InputCommand
data class DragStartCommand(val fromX: Int, val fromY: Int, val toX: Int, val toY: Int) : InputCommand
data class DragToCommand(val toX: Int, val toY: Int) : InputCommand
data class DragEndCommand(val toX: Int, val toY: Int) : InputCommand
data class SwipeCommand(val fromX: Int, val fromY: Int, val toX: Int, val toY: Int, val durationMs: Long) : InputCommand
data class TextInsertCommand(val text: String) : InputCommand
object DeleteBackwardCommand : InputCommand
object DeleteForwardCommand : InputCommand
object EnterCommand : InputCommand
object GlobalBackCommand : InputCommand

/**
 * Pure per-session planner: viewer wire frames in, semantic input commands out.
 *
 * Runs on the input worker; all time values are monotonic milliseconds supplied by the
 * caller. It never touches Android APIs and never dispatches a gesture itself. The
 * executor enforces one pointer gesture at a time and calls tick() for hold expiry, drag
 * lifetime and wheel coalescing.
 */
class InputMapper(
    width: Int,
    height: Int,
    private val config: MapperConfig = MapperConfig()
) {
    var width: Int = width
        private set
    var height: Int = height
        private set

    private var lastSeq: Long = 0L
    private var hasSeq: Boolean = false

    private var lastNormX: Int = 32768
    private var lastNormY: Int = 32768
    private var hasPointerPos: Boolean = false

    private var button0Down: Boolean = false
    private var button2Down: Boolean = false
    private var leftActive: Boolean = false
    private var downX: Int = 0
    private var downY: Int = 0
    private var downTimeMs: Long = 0L
    private var lastX: Int = 0
    private var lastY: Int = 0
    private var dragging: Boolean = false
    private var dragCapped: Boolean = false
    private var longPressFired: Boolean = false

    private var wheelPending: Boolean = false
    private var wheelFlushAtMs: Long = 0L
    private var wheelDispX: Float = 0f
    private var wheelDispY: Float = 0f
    private var wheelAnchorHasCoords: Boolean = false
    private var wheelAnchorNormX: Int = 32768
    private var wheelAnchorNormY: Int = 32768

    /** Number of printable keys this mapper ignored because they have no v1 mapping. */
    var unsupportedKeyCount: Int = 0
        private set

    init {
        require(width > 0 && height > 0) { "display size must be positive" }
    }

    /** Update injection geometry and drop any pointer/wheel state (rotation, resize). */
    fun setGeometry(width: Int, height: Int) {
        require(width > 0 && height > 0) { "display size must be positive" }
        this.width = width
        this.height = height
        resetPointerState()
    }

    /** Drop pointer and wheel state while keeping the sequence watermark. */
    fun reset() {
        resetPointerState()
    }

    fun hasPendingHold(): Boolean =
        leftActive && !dragging && !dragCapped && !longPressFired

    fun hasPendingWheel(): Boolean = wheelPending

    fun onFrame(frame: InputFrame, nowMs: Long): List<InputCommand> {
        val out = ArrayList<InputCommand>(2)
        when (frame) {
            is MouseMoveFrame -> handleMouseMove(frame, nowMs, out)
            is MouseButtonFrame -> handleMouseButton(frame, nowMs, out)
            is WheelFrame -> handleWheel(frame, nowMs)
            is KeyFrame -> if (frame.down) handleKeyDown(frame, out)
            is TextFrame -> if (frame.text.isNotEmpty()) out.add(TextInsertCommand(frame.text))
            is MagnifyFrame -> Unit
            is PenFrame -> Unit
        }
        return out
    }

    /**
     * Advance timers. [allowWheelSwipe] is false while the executor has another pointer
     * gesture in flight; wheel deltas then keep accumulating and are capped at flush time.
     */
    fun tick(nowMs: Long, allowWheelSwipe: Boolean = true): List<InputCommand> {
        val out = ArrayList<InputCommand>(2)
        if (leftActive && !dragging && !dragCapped && !longPressFired &&
            nowMs - downTimeMs >= config.longPressMs
        ) {
            longPressFired = true
            out.add(LongPressCommand(downX, downY))
        }
        maybeCapDrag(nowMs, out)
        if (wheelPending && nowMs >= wheelFlushAtMs && allowWheelSwipe) {
            val swipe = buildWheelSwipe()
            clearWheel()
            if (swipe != null) out.add(swipe)
        }
        return out
    }

    // ------------------------------------------------------------- mouse

    private fun handleMouseMove(frame: MouseMoveFrame, nowMs: Long, out: MutableList<InputCommand>) {
        if (!acceptMoveSeq(frame.seq)) return
        lastNormX = frame.x
        lastNormY = frame.y
        hasPointerPos = true
        val x = toX(frame.x)
        val y = toY(frame.y)
        if (!leftActive || !button0Down || dragCapped || longPressFired) return
        if (dragging) {
            lastX = x
            lastY = y
            out.add(DragToCommand(x, y))
            return
        }
        if (hypot((x - downX).toFloat(), (y - downY).toFloat()) > config.slopPx) {
            dragging = true
            lastX = x
            lastY = y
            out.add(DragStartCommand(downX, downY, x, y))
        }
    }

    private fun handleMouseButton(frame: MouseButtonFrame, nowMs: Long, out: MutableList<InputCommand>) {
        noteOrderedSeq(frame.seq)
        lastNormX = frame.x
        lastNormY = frame.y
        hasPointerPos = true
        val x = toX(frame.x)
        val y = toY(frame.y)
        when (frame.button) {
            0 -> if (frame.down) {
                if (button0Down) return
                button0Down = true
                leftActive = true
                dragging = false
                dragCapped = false
                longPressFired = false
                downX = x
                downY = y
                lastX = x
                lastY = y
                downTimeMs = nowMs
            } else {
                if (!button0Down) return
                button0Down = false
                if (!leftActive) return
                maybeCapDrag(nowMs, out)
                when {
                    dragging -> {
                        lastX = x
                        lastY = y
                        out.add(DragEndCommand(x, y))
                    }

                    longPressFired -> Unit
                    dragCapped -> Unit
                    nowMs - downTimeMs >= config.longPressMs ->
                        out.add(LongPressCommand(downX, downY))

                    else -> out.add(TapCommand(x, y))
                }
                clearPointerState()
            }

            2 -> {
                if (frame.down) {
                    if (button2Down) return
                    button2Down = true
                    out.add(LongPressCommand(x, y))
                } else {
                    button2Down = false
                }
            }

            else -> Unit
        }
    }

    private fun maybeCapDrag(nowMs: Long, out: MutableList<InputCommand>) {
        if (leftActive && dragging && !dragCapped && nowMs - downTimeMs >= config.maxDragMs) {
            dragCapped = true
            dragging = false
            out.add(DragEndCommand(lastX, lastY))
        }
    }

    private fun clearPointerState() {
        button0Down = false
        button2Down = false
        leftActive = false
        dragging = false
        dragCapped = false
        longPressFired = false
    }

    private fun resetPointerState() {
        clearPointerState()
        lastX = 0
        lastY = 0
        downX = 0
        downY = 0
        downTimeMs = 0L
        lastNormX = 32768
        lastNormY = 32768
        hasPointerPos = false
        clearWheel()
    }

    // ------------------------------------------------------------- wheel

    private fun handleWheel(frame: WheelFrame, nowMs: Long) {
        if (frame.dx == 0f && frame.dy == 0f) return
        if (!wheelPending) {
            wheelPending = true
            wheelFlushAtMs = nowMs + config.wheelCoalesceMs
        }
        if (frame.hasCoords) {
            wheelAnchorHasCoords = true
            wheelAnchorNormX = frame.x
            wheelAnchorNormY = frame.y
        }
        val scale = if (frame.isPixel) 1f else config.wheelLinePx
        // Wheel delta is the content movement; the finger moves the opposite way.
        wheelDispX -= frame.dx * scale
        wheelDispY -= frame.dy * scale
    }

    private fun buildWheelSwipe(): SwipeCommand? {
        var dx = wheelDispX
        var dy = wheelDispY
        if (dx == 0f && dy == 0f) return null
        val maxDisp = min(width, height).toFloat() * config.wheelMaxFraction
        val magnitude = maxOf(abs(dx), abs(dy))
        if (maxDisp > 0f && magnitude > maxDisp) {
            val scale = maxDisp / magnitude
            dx *= scale
            dy *= scale
        }
        val anchorX = when {
            wheelAnchorHasCoords -> wheelAnchorNormX
            hasPointerPos -> lastNormX
            else -> 32768
        }
        val anchorY = when {
            wheelAnchorHasCoords -> wheelAnchorNormY
            hasPointerPos -> lastNormY
            else -> 32768
        }
        val w = (width - 1).toFloat()
        val h = (height - 1).toFloat()
        var sx = toX(anchorX).toFloat()
        var sy = toY(anchorY).toFloat()
        var ex = sx + dx
        var ey = sy + dy
        val shiftX = when {
            ex < 0f -> -ex
            ex > w -> w - ex
            else -> 0f
        }
        val shiftY = when {
            ey < 0f -> -ey
            ey > h -> h - ey
            else -> 0f
        }
        sx += shiftX
        ex += shiftX
        sy += shiftY
        ey += shiftY
        val fromX = clampPx(sx, width)
        val fromY = clampPx(sy, height)
        val toX = clampPx(ex, width)
        val toY = clampPx(ey, height)
        if (fromX == toX && fromY == toY) return null
        return SwipeCommand(fromX, fromY, toX, toY, config.swipeDurationMs)
    }

    private fun clearWheel() {
        wheelPending = false
        wheelFlushAtMs = 0L
        wheelDispX = 0f
        wheelDispY = 0f
        wheelAnchorHasCoords = false
        wheelAnchorNormX = 32768
        wheelAnchorNormY = 32768
    }

    // ------------------------------------------------------------- keys

    private fun handleKeyDown(frame: KeyFrame, out: MutableList<InputCommand>) {
        val code = frame.code
        if (code == "Escape") {
            if (!frame.repeat) out.add(GlobalBackCommand)
            return
        }
        when (code) {
            "Backspace" -> {
                out.add(DeleteBackwardCommand)
                return
            }

            "Delete" -> {
                out.add(DeleteForwardCommand)
                return
            }

            "Enter", "NumpadEnter" -> {
                out.add(EnterCommand)
                return
            }

            "ShiftLeft", "ShiftRight", "ControlLeft", "ControlRight",
            "AltLeft", "AltRight", "MetaLeft", "MetaRight", "CapsLock",
            "OSLeft", "OSRight", "ContextMenu" -> return
        }
        if ((frame.mods and MOD_CTRL) != 0 ||
            (frame.mods and MOD_ALT) != 0 ||
            (frame.mods and MOD_META) != 0
        ) {
            // No shortcut/clipboard support in v1: suppress text for modified keys.
            if (!isPrintableCode(code)) unsupportedKeyCount++
            return
        }
        val text = printableText(code, frame.mods)
        if (text == null) {
            unsupportedKeyCount++
            return
        }
        out.add(TextInsertCommand(text))
    }

    private fun isPrintableCode(code: String): Boolean =
        code in LETTER_KEYS || code in DIGIT_KEYS || code in PUNCT_KEYS || code == "Space"

    private fun printableText(code: String, mods: Int): String? {
        val shift = (mods and MOD_SHIFT) != 0
        val caps = (mods and MOD_CAPS) != 0
        if (code == "Space") return " "
        if (code.length == 4 && code.startsWith("Key")) {
            val c = code[3]
            if (c !in 'A'..'Z') return null
            val upper = shift xor caps
            return (if (upper) c else c.lowercaseChar()).toString()
        }
        if (code.length == 6 && code.startsWith("Digit")) {
            val d = code[5]
            if (d !in '0'..'9') return null
            return if (shift) DIGIT_SHIFTED[d - '0'].toString() else d.toString()
        }
        val pair = PUNCT_KEYS[code] ?: return null
        return (if (shift) pair.second else pair.first).toString()
    }

    // ------------------------------------------------------------- sequence

    private fun acceptMoveSeq(seq: Long): Boolean {
        if (seq == 0L) return true
        if (hasSeq && !isNewer(seq, lastSeq)) return false
        lastSeq = seq
        hasSeq = true
        return true
    }

    private fun noteOrderedSeq(seq: Long) {
        if (seq == 0L) return
        if (!hasSeq || isNewer(seq, lastSeq)) {
            lastSeq = seq
            hasSeq = true
        }
    }

    private fun isNewer(seq: Long, previous: Long): Boolean {
        val diff = (seq - previous) and 0xFFFFFFFFL
        return diff != 0L && (diff and 0x80000000L) == 0L
    }

    // ------------------------------------------------------------- coordinates

    private fun toX(norm: Int): Int =
        ((norm.toDouble() / 65535.0) * (width - 1).toDouble()).roundToInt()
            .coerceIn(0, width - 1)

    private fun toY(norm: Int): Int =
        ((norm.toDouble() / 65535.0) * (height - 1).toDouble()).roundToInt()
            .coerceIn(0, height - 1)

    private fun clampPx(value: Float, size: Int): Int =
        value.roundToInt().coerceIn(0, size - 1)

    companion object {
        const val MOD_SHIFT = 0x01
        const val MOD_CTRL = 0x02
        const val MOD_ALT = 0x04
        const val MOD_META = 0x08
        const val MOD_CAPS = 0x10

        private val LETTER_KEYS: Set<String> = ('A'..'Z').map { "Key$it" }.toSet()
        private val DIGIT_KEYS: Set<String> = ('0'..'9').map { "Digit$it" }.toSet()
        private const val DIGIT_SHIFTED = ")!@#$%^&*("
        private val PUNCT_KEYS: Map<String, Pair<Char, Char>> = mapOf(
            "Minus" to ('-' to '_'),
            "Equal" to ('=' to '+'),
            "BracketLeft" to ('[' to '{'),
            "BracketRight" to (']' to '}'),
            "Backslash" to ('\\' to '|'),
            "Semicolon" to (';' to ':'),
            "Quote" to ('\'' to '"'),
            "Backquote" to ('`' to '~'),
            "Comma" to (',' to '<'),
            "Period" to ('.' to '>'),
            "Slash" to ('/' to '?')
        )
    }
}
