package dev.tailremote.host.input

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.random.Random

class InputProtocolTest {
    private fun build(size: Int, fill: (ByteBuffer) -> Unit): ByteArray {
        val b = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN)
        fill(b)
        return b.array()
    }

    private fun mouseMove(mods: Int, x: Int, y: Int, seq: Long): ByteArray = build(10) { b ->
        b.put(0x01)
        b.put(mods.toByte())
        b.putShort(x.toShort())
        b.putShort(y.toShort())
        b.putInt(seq.toInt())
    }

    private fun mouseButton(op: Int, mods: Int, button: Int, x: Int, y: Int, seq: Long): ByteArray =
        build(11) { b ->
            b.put(op.toByte())
            b.put(mods.toByte())
            b.put(button.toByte())
            b.putShort(x.toShort())
            b.putShort(y.toShort())
            b.putInt(seq.toInt())
        }

    private fun wheel(mods: Int, flags: Int, x: Int, y: Int, dx: Float, dy: Float): ByteArray =
        build(15) { b ->
            b.put(0x04)
            b.put(mods.toByte())
            b.put(flags.toByte())
            b.putShort(x.toShort())
            b.putShort(y.toShort())
            b.putFloat(dx)
            b.putFloat(dy)
        }

    private fun key(op: Int, mods: Int, repeat: Int, codeBytes: ByteArray): ByteArray {
        val b = ByteBuffer.allocate(4 + codeBytes.size).order(ByteOrder.LITTLE_ENDIAN)
        b.put(op.toByte())
        b.put(mods.toByte())
        b.put(repeat.toByte())
        b.put(codeBytes.size.toByte())
        b.put(codeBytes)
        return b.array()
    }

    private fun text(bytes: ByteArray, extra: ByteArray = ByteArray(0)): ByteArray {
        val b = ByteBuffer.allocate(3 + bytes.size + extra.size).order(ByteOrder.LITTLE_ENDIAN)
        b.put(0x07)
        b.putShort(bytes.size.toShort())
        b.put(bytes)
        b.put(extra)
        return b.array()
    }

    private fun magnify(phase: Int, flags: Int, x: Int, y: Int, amount: Float): ByteArray =
        build(11) { b ->
            b.put(0x08)
            b.put(phase.toByte())
            b.put(flags.toByte())
            b.putShort(x.toShort())
            b.putShort(y.toShort())
            b.putFloat(amount)
        }

    private fun pen(
        flags: Int,
        x: Int,
        y: Int,
        pressure: Int,
        tiltX: Int,
        tiltY: Int,
        azimuth: Int,
        roll: Int,
        seq: Long
    ): ByteArray = build(20) { b ->
        b.put(0x09)
        b.put(flags.toByte())
        b.putShort(x.toShort())
        b.putShort(y.toShort())
        b.putShort(pressure.toShort())
        b.putShort(tiltX.toShort())
        b.putShort(tiltY.toShort())
        b.putShort(azimuth.toShort())
        b.putShort(roll.toShort())
        b.putInt(seq.toInt())
    }

    @Test
    fun mouseMoveDecodesExactLittleEndianLayout() {
        val bytes = mouseMove(mods = 5, x = 0x1234, y = 0x5678, seq = 0x00000001L)
        assertEquals(
            listOf(0x01, 0x05, 0x34, 0x12, 0x78, 0x56, 0x01, 0x00, 0x00, 0x00),
            bytes.map { it.toInt() and 0xFF }
        )
        val frame = InputProtocol.decode(bytes) as MouseMoveFrame
        assertEquals(5, frame.mods)
        assertEquals(0x1234, frame.x)
        assertEquals(0x5678, frame.y)
        assertEquals(1L, frame.seq)
    }

    @Test
    fun mouseDownAndUpCarryButtonAndCoordinates() {
        val down = InputProtocol.decode(mouseButton(0x02, 1, 4, 0, 65535, 0xFFFFFFFFL)) as MouseButtonFrame
        assertTrue(down.down)
        assertEquals(4, down.button)
        assertEquals(0, down.x)
        assertEquals(65535, down.y)
        assertEquals(0xFFFFFFFFL, down.seq)
        val up = InputProtocol.decode(mouseButton(0x03, 1, 0, 65535, 0, 2)) as MouseButtonFrame
        assertFalse(up.down)
        assertEquals(0, up.button)
    }

    @Test
    fun mouseButtonOutOfRangeOrWrongLengthRejected() {
        assertNull(InputProtocol.decode(mouseButton(0x02, 0, 5, 0, 0, 0)))
        assertNull(InputProtocol.decode(mouseButton(0x02, 0, 0, 0, 0, 0).copyOf(10)))
        assertNull(InputProtocol.decode(mouseButton(0x02, 0, 0, 0, 0, 0) + byteArrayOf(0)))
        assertNull(InputProtocol.decode(mouseMove(0, 0, 0, 0).copyOf(9)))
        assertNull(InputProtocol.decode(mouseMove(0, 0, 0, 0) + byteArrayOf(0)))
    }

    @Test
    fun wheelFlagsAndFiniteFloats() {
        val bytes = wheel(8, 0x07, 100, 200, -2.5f, 3.25f)
        val frame = InputProtocol.decode(bytes) as WheelFrame
        assertEquals(8, frame.mods)
        assertEquals(0x07, frame.flags)
        assertTrue(frame.isPixel)
        assertTrue(frame.hasCoords)
        assertTrue(frame.isTouchGesture)
        assertEquals(100, frame.x)
        assertEquals(200, frame.y)
        assertEquals(-2.5f, frame.dx, 0f)
        assertEquals(3.25f, frame.dy, 0f)
        assertNull(InputProtocol.decode(wheel(0, 0, 0, 0, Float.NaN, 0f)))
        assertNull(InputProtocol.decode(wheel(0, 0, 0, 0, 0f, Float.POSITIVE_INFINITY)))
        assertNull(InputProtocol.decode(wheel(0, 0, 0, 0, 0f, 0f).copyOf(14)))
        assertNull(InputProtocol.decode(wheel(0, 0, 0, 0, 0f, 0f) + byteArrayOf(0)))
    }

    @Test
    fun keyFramesValidateLengthNulAndUtf8() {
        val down = InputProtocol.decode(
            key(0x05, mods = 1, repeat = 1, codeBytes = "KeyH".toByteArray())
        ) as KeyFrame
        assertTrue(down.down)
        assertEquals(1, down.mods)
        assertTrue(down.repeat)
        assertEquals("KeyH", down.code)
        val up = InputProtocol.decode(
            key(0x06, mods = 0, repeat = 0, codeBytes = "Enter".toByteArray())
        ) as KeyFrame
        assertFalse(up.down)

        assertNull(InputProtocol.decode(byteArrayOf(0x05, 0, 0, 0)))
        assertNull(InputProtocol.decode(key(0x05, 0, 0, ByteArray(0))))
        val nul = "Ke\u0000y".toByteArray()
        assertNull(InputProtocol.decode(key(0x05, 0, 0, nul)))
        assertNull(InputProtocol.decode(key(0x05, 0, 0, byteArrayOf(0xFF.toByte()))))
        assertNull(InputProtocol.decode(key(0x05, 0, 0, byteArrayOf(0xE2.toByte(), 0x82.toByte()))))
        val good = key(0x05, 0, 1, "KeyA".toByteArray())
        assertNull(InputProtocol.decode(good + byteArrayOf(0)))
        assertNull(InputProtocol.decode(good.copyOf(good.size - 1)))
    }

    @Test
    fun textFrameDecodesMultibyteAndMirrorsCTrailingBytes() {
        val phrase = "héllo 😀 中文"
        val bytes = text(phrase.toByteArray(Charsets.UTF_8))
        assertEquals(TextFrame(phrase), InputProtocol.decode(bytes))
        val withTrailing = text("ok".toByteArray(), byteArrayOf(0x7F))
        assertEquals(TextFrame("ok"), InputProtocol.decode(withTrailing))
    }

    @Test
    fun textFrameRejectsZeroLengthInvalidUtf8AndTruncation() {
        assertNull(InputProtocol.decode(byteArrayOf(0x07, 0, 0)))
        assertNull(InputProtocol.decode(text(ByteArray(0))))
        assertNull(InputProtocol.decode(text(byteArrayOf(0xC3.toByte(), 0x28.toByte()))))
        assertNull(InputProtocol.decode(text(byteArrayOf(0xE2.toByte(), 0x82.toByte()))))
        val good = text("abc".toByteArray())
        assertNull(InputProtocol.decode(good.copyOf(3 + 2)))
        assertNotNull(InputProtocol.decode(text("a\u0000b".toByteArray())))
    }

    @Test
    fun magnifyPhaseAndFiniteRules() {
        val begin = InputProtocol.decode(magnify(0, 1, 10, 20, 0.5f)) as MagnifyFrame
        assertEquals(0, begin.phase)
        assertTrue(begin.hasPos)
        assertEquals(10, begin.x)
        assertEquals(20, begin.y)
        assertEquals(0.5f, begin.amount, 0f)
        assertEquals(1, (InputProtocol.decode(magnify(1, 0, 0, 0, 0.25f)) as MagnifyFrame).phase)
        assertEquals(0f, (InputProtocol.decode(magnify(2, 0, 0, 0, Float.NaN)) as MagnifyFrame).amount, 0f)
        assertNull(InputProtocol.decode(magnify(3, 0, 0, 0, 0f)))
        assertNull(InputProtocol.decode(magnify(1, 0, 0, 0, Float.POSITIVE_INFINITY)))
        assertNull(InputProtocol.decode(magnify(0, 0, 0, 0, 0f).copyOf(10)))
    }

    @Test
    fun penFrameBoundsAndReservedFlags() {
        val frame = InputProtocol.decode(
            pen(0x3F, 100, 200, 4096, -9000, 9000, 35999, 0, 0xFFFFFFFFL)
        ) as PenFrame
        assertEquals(3, frame.phase)
        assertTrue(frame.barrel)
        assertTrue(frame.eraser)
        assertTrue(frame.hasTilt)
        assertTrue(frame.hasRoll)
        assertEquals(-9000, frame.tiltX)
        assertEquals(9000, frame.tiltY)
        assertEquals(35999, frame.azimuth)
        assertEquals(0, frame.roll)
        assertEquals(0xFFFFFFFFL, frame.seq)

        assertNull(InputProtocol.decode(pen(0xC0, 0, 0, 0, 0, 0, 0, 0, 0)))
        assertNull(InputProtocol.decode(pen(0x10, 0, 0, 0, 9001, 0, 0, 0, 0)))
        assertNull(InputProtocol.decode(pen(0x10, 0, 0, 0, 0, -9001, 0, 0, 0)))
        assertNull(InputProtocol.decode(pen(0x20, 0, 0, 0, 0, 0, 36000, 0, 0)))
        assertNull(InputProtocol.decode(pen(0x20, 0, 0, 0, 0, 0, 0, 36000, 0)))
        val valid = pen(0, 0, 0, 0, 0, 0, 0, 0, 0)
        assertNull(InputProtocol.decode(valid.copyOf(19)))
        assertNull(InputProtocol.decode(valid + byteArrayOf(0)))
    }

    @Test
    fun controlMessagesAndUnknownOpcodesAreNotInput() {
        assertNull(InputProtocol.decode("request-keyframe".toByteArray()))
        assertNull(InputProtocol.decode("video-ready".toByteArray()))
        assertNull(InputProtocol.decode("sas".toByteArray()))
        assertNull(InputProtocol.decode(byteArrayOf(0x00)))
        assertNull(InputProtocol.decode(byteArrayOf(0x0A)))
        assertNull(InputProtocol.decode(byteArrayOf(0x10, 1, 2, 3)))
        for (op in 0..0x20) {
            assertEquals(op in 1..9, InputProtocol.isInputOpcode(op))
        }
    }

    @Test
    fun fuzzTruncationsAndRandomPayloadsNeverThrow() {
        val seeds = listOf(
            mouseMove(0, 1, 2, 3),
            mouseButton(0x02, 0, 0, 1, 2, 3),
            wheel(0, 0, 1, 2, 3f, 4f),
            key(0x05, 0, 0, "KeyA".toByteArray()),
            text("hello".toByteArray()),
            magnify(0, 0, 0, 0, 1f),
            pen(0, 0, 0, 0, 0, 0, 0, 0, 0)
        )
        for (seed in seeds) {
            for (size in 0..seed.size) {
                InputProtocol.decode(seed.copyOf(size))
            }
        }
        val rng = Random(0x5eed)
        repeat(3000) {
            val len = rng.nextInt(0, 48)
            InputProtocol.decode(ByteArray(len) { rng.nextInt(0, 256).toByte() })
        }
    }

    @Test
    fun textFrameMaxLengthBoundary() {
        val data = ByteArray(65535) { 'a'.code.toByte() }
        val bytes = text(data)
        val decoded = InputProtocol.decode(bytes) as TextFrame
        assertEquals(65535, decoded.text.length)
        assertNull(InputProtocol.decode(byteArrayOf(0x07, 0xFF.toByte(), 0xFF.toByte())))
    }
}
