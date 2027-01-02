package dev.tailremote.host.capture

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test

class OpusEncoderTest {
    private class FakeNative : OpusNative {
        var createHandle: Long = 5L
        var returnLength: Int = 3
        var encodeCalls = 0
        var destroyCalls = 0
        var lastEncoder = 0L
        var lastPcm: ShortArray? = null

        override fun create(): Long = createHandle

        override fun encode(encoder: Long, pcm: ShortArray, out: ByteArray): Int {
            encodeCalls++
            lastEncoder = encoder
            lastPcm = pcm
            if (returnLength in 1..out.size) {
                out[0] = 0xFC.toByte()
                for (i in 1 until returnLength) out[i] = i.toByte()
            }
            return returnLength
        }

        override fun destroy(encoder: Long) {
            destroyCalls++
            lastEncoder = encoder
        }
    }

    @Test
    fun acceptsOnlyFull960FrameStereoAndReturnsPacketCopy() {
        val native = FakeNative()
        val encoder = OpusEncoder(native)
        assertEquals(1920, OpusEncoder.PCM_SAMPLES)
        assertNull(encoder.encode(ShortArray(1919)))
        assertNull(encoder.encode(ShortArray(1921)))
        assertEquals(0, native.encodeCalls)

        val pcm = ShortArray(1920) { i -> (i - 960).toShort() }
        val packet = encoder.encode(pcm)
        assertNotNull(packet)
        assertEquals(3, packet!!.size)
        assertEquals(0xFC.toByte(), packet[0])
        assertEquals(1, native.encodeCalls)
        assertEquals(5L, native.lastEncoder)
        assertSame(pcm, native.lastPcm)

        encoder.close()
        encoder.close()
        assertEquals(1, native.destroyCalls)
        assertNull(encoder.encode(pcm))
        assertEquals(1, native.encodeCalls)
    }

    @Test
    fun createFailureIsFailClosedAndCloseIsSafe() {
        val native = FakeNative().apply { createHandle = 0L }
        val encoder = OpusEncoder(native)
        assertNull(encoder.encode(ShortArray(1920)))
        assertEquals(0, native.encodeCalls)
        encoder.close()
        assertEquals(0, native.destroyCalls)
    }

    @Test
    fun invalidNativePacketLengthsBecomeNull() {
        val native = FakeNative()
        for (bad in listOf(0, -1, OpusEncoder.MAX_PACKET_BYTES + 1, 99999)) {
            native.returnLength = bad
            val encoder = OpusEncoder(native)
            assertNull("length=$bad", encoder.encode(ShortArray(1920)))
            encoder.close()
        }
    }
}
