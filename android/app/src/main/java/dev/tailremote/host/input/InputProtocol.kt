package dev.tailremote.host.input

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** A decoded viewer input frame from the WebRTC data channel. */
sealed interface InputFrame

data class MouseMoveFrame(
    val mods: Int,
    val x: Int,
    val y: Int,
    val seq: Long
) : InputFrame

data class MouseButtonFrame(
    val down: Boolean,
    val mods: Int,
    val button: Int,
    val x: Int,
    val y: Int,
    val seq: Long
) : InputFrame

data class WheelFrame(
    val mods: Int,
    val flags: Int,
    val isPixel: Boolean,
    val hasCoords: Boolean,
    val isTouchGesture: Boolean,
    val x: Int,
    val y: Int,
    val dx: Float,
    val dy: Float
) : InputFrame

data class KeyFrame(
    val down: Boolean,
    val mods: Int,
    val repeat: Boolean,
    val code: String
) : InputFrame

data class TextFrame(val text: String) : InputFrame

data class MagnifyFrame(
    val phase: Int,
    val flags: Int,
    val hasPos: Boolean,
    val x: Int,
    val y: Int,
    val amount: Float
) : InputFrame

data class PenFrame(
    val phase: Int,
    val flags: Int,
    val barrel: Boolean,
    val eraser: Boolean,
    val hasTilt: Boolean,
    val hasRoll: Boolean,
    val x: Int,
    val y: Int,
    val pressure: Int,
    val tiltX: Int,
    val tiltY: Int,
    val azimuth: Int,
    val roll: Int,
    val seq: Long
) : InputFrame

/**
 * Pure decoder mirroring the viewer's wire layout (`shared/wire_frames.h`).
 *
 * Malformed frames return null instead of throwing, so a bad payload can never escape
 * into the RTC callback or the input worker. Input frames are never logged.
 */
object InputProtocol {
    const val OP_MOUSE_MOVE = 0x01
    const val OP_MOUSE_DOWN = 0x02
    const val OP_MOUSE_UP = 0x03
    const val OP_WHEEL = 0x04
    const val OP_KEY_DOWN = 0x05
    const val OP_KEY_UP = 0x06
    const val OP_TEXT = 0x07
    const val OP_MAGNIFY = 0x08
    const val OP_PEN = 0x09

    private const val MOUSE_BUTTON_COUNT = 5
    private const val WHEEL_FLAG_PIXEL = 0x01
    private const val WHEEL_FLAG_HAS_COORDS = 0x02
    private const val WHEEL_FLAG_TOUCH_GESTURE = 0x04
    private const val MAGNIFY_BEGIN = 0
    private const val MAGNIFY_END = 2
    private const val MAGNIFY_FLAG_HAS_POS = 0x01
    private const val PEN_RESERVED_FLAGS = 0xC0
    private const val PEN_MAX_TILT = 9000
    private const val PEN_MAX_AZIMUTH_ROLL = 36000

    /** True for the nine viewer input opcodes; control/host messages are not input. */
    fun isInputOpcode(op: Int): Boolean = op in OP_MOUSE_MOVE..OP_PEN

    fun decode(data: ByteArray): InputFrame? {
        if (data.isEmpty()) return null
        val len = data.size
        return when (val op = data[0].toInt() and 0xFF) {
            OP_MOUSE_MOVE -> {
                if (len != 10) return null
                MouseMoveFrame(
                    mods = data[1].toInt() and 0xFF,
                    x = readU16(data, 2),
                    y = readU16(data, 4),
                    seq = readU32(data, 6)
                )
            }

            OP_MOUSE_DOWN, OP_MOUSE_UP -> {
                if (len != 11) return null
                val button = data[2].toInt() and 0xFF
                if (button >= MOUSE_BUTTON_COUNT) return null
                MouseButtonFrame(
                    down = op == OP_MOUSE_DOWN,
                    mods = data[1].toInt() and 0xFF,
                    button = button,
                    x = readU16(data, 3),
                    y = readU16(data, 5),
                    seq = readU32(data, 7)
                )
            }

            OP_WHEEL -> {
                if (len != 15) return null
                val flags = data[2].toInt() and 0xFF
                val dx = readF32(data, 7)
                val dy = readF32(data, 11)
                if (!dx.isFinite() || !dy.isFinite()) return null
                WheelFrame(
                    mods = data[1].toInt() and 0xFF,
                    flags = flags,
                    isPixel = (flags and WHEEL_FLAG_PIXEL) != 0,
                    hasCoords = (flags and WHEEL_FLAG_HAS_COORDS) != 0,
                    isTouchGesture = (flags and WHEEL_FLAG_TOUCH_GESTURE) != 0,
                    x = readU16(data, 3),
                    y = readU16(data, 5),
                    dx = dx,
                    dy = dy
                )
            }

            OP_KEY_DOWN, OP_KEY_UP -> {
                if (len < 4) return null
                val codeLen = data[3].toInt() and 0xFF
                if (codeLen == 0 || len != 4 + codeLen) return null
                for (i in 4 until 4 + codeLen) {
                    if (data[i].toInt() == 0) return null
                }
                val code = decodeUtf8(data, 4, codeLen) ?: return null
                KeyFrame(
                    down = op == OP_KEY_DOWN,
                    mods = data[1].toInt() and 0xFF,
                    repeat = data[2].toInt() != 0,
                    code = code
                )
            }

            OP_TEXT -> {
                if (len < 3) return null
                val byteLen = readU16(data, 1)
                if (byteLen == 0 || len - 3 < byteLen) return null
                // The C parser accepts trailing bytes after the declared payload; mirror it
                // so a future reader extension cannot break older hosts.
                val text = decodeUtf8(data, 3, byteLen) ?: return null
                TextFrame(text)
            }

            OP_MAGNIFY -> {
                if (len != 11) return null
                val phase = data[1].toInt() and 0xFF
                if (phase > MAGNIFY_END) return null
                val flags = data[2].toInt() and 0xFF
                var amount = readF32(data, 7)
                if (!amount.isFinite()) {
                    if (phase != MAGNIFY_END) return null
                    amount = 0f
                }
                MagnifyFrame(
                    phase = phase,
                    flags = flags,
                    hasPos = (flags and MAGNIFY_FLAG_HAS_POS) != 0,
                    x = readU16(data, 3),
                    y = readU16(data, 5),
                    amount = amount
                )
            }

            OP_PEN -> {
                if (len != 20) return null
                val flags = data[1].toInt() and 0xFF
                if ((flags and PEN_RESERVED_FLAGS) != 0) return null
                val tiltX = readI16(data, 8)
                val tiltY = readI16(data, 10)
                val azimuth = readU16(data, 12)
                val roll = readU16(data, 14)
                if (tiltX < -PEN_MAX_TILT || tiltX > PEN_MAX_TILT) return null
                if (tiltY < -PEN_MAX_TILT || tiltY > PEN_MAX_TILT) return null
                if (azimuth >= PEN_MAX_AZIMUTH_ROLL || roll >= PEN_MAX_AZIMUTH_ROLL) return null
                PenFrame(
                    phase = flags and 0x03,
                    flags = flags,
                    barrel = (flags and 0x04) != 0,
                    eraser = (flags and 0x08) != 0,
                    hasTilt = (flags and 0x10) != 0,
                    hasRoll = (flags and 0x20) != 0,
                    x = readU16(data, 2),
                    y = readU16(data, 4),
                    pressure = readU16(data, 6),
                    tiltX = tiltX,
                    tiltY = tiltY,
                    azimuth = azimuth,
                    roll = roll,
                    seq = readU32(data, 16)
                )
            }

            else -> null
        }
    }

    private fun decodeUtf8(data: ByteArray, offset: Int, length: Int): String? {
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        return try {
            val buffer = ByteBuffer.wrap(data, offset, length)
            val decoded = decoder.decode(buffer)
            if (buffer.hasRemaining()) null else decoded.toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }

    private fun readU16(data: ByteArray, offset: Int): Int =
        (data[offset].toInt() and 0xFF) or ((data[offset + 1].toInt() and 0xFF) shl 8)

    private fun readI16(data: ByteArray, offset: Int): Int {
        val raw = readU16(data, offset)
        return if (raw >= 0x8000) raw - 0x10000 else raw
    }

    private fun readU32(data: ByteArray, offset: Int): Long =
        (data[offset].toLong() and 0xFF) or
            ((data[offset + 1].toLong() and 0xFF) shl 8) or
            ((data[offset + 2].toLong() and 0xFF) shl 16) or
            ((data[offset + 3].toLong() and 0xFF) shl 24)

    private fun readF32(data: ByteArray, offset: Int): Float =
        java.lang.Float.intBitsToFloat(readU32(data, offset).toInt())
}
