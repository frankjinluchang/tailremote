package dev.tailremote.host.capture

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PcmFrameAssemblerTest {
    @Test
    fun partialReadsAccumulateUntilFull20msFrame() {
        val assembler = PcmFrameAssembler(960, 2)
        assertEquals(1920, assembler.frameLength)
        val first = ShortArray(1919) { i -> (i and 0x7fff).toShort() }
        assertTrue(assembler.add(first).isEmpty())
        assertEquals(1919, assembler.bufferedSamples)

        val frames = assembler.add(shortArrayOf(1234))
        assertEquals(1, frames.size)
        assertEquals(1920, frames[0].size)
        assertEquals(0, assembler.bufferedSamples)
        assertEquals(0, frames[0][0].toInt())
        assertEquals(1918, frames[0][1918].toInt())
        assertEquals(1234, frames[0][1919].toInt())
    }

    @Test
    fun emitsExactlyOneFramePer1920SamplesAndKeepsRemainder() {
        val assembler = PcmFrameAssembler()
        val input = ShortArray(1920 * 2 + 100) { i -> (i % 30000).toShort() }
        val frames = assembler.add(input)
        assertEquals(2, frames.size)
        assertEquals(100, assembler.bufferedSamples)
        assertEquals(0, frames[0][0].toInt())
        assertEquals(1919, frames[0][1919].toInt())
        assertEquals(1920, frames[1][0].toInt())
        assertEquals(3839, frames[1][1919].toInt())

        val tail = ShortArray(1820) { i -> (i + 7).toShort() }
        val last = assembler.add(tail)
        assertEquals(1, last.size)
        assertEquals(0, assembler.bufferedSamples)
        assertEquals(3840, last[0][0].toInt())
        assertEquals(7, last[0][100].toInt())
    }

    @Test
    fun underrunDoesNotPadOrResampleAndResetDropsPartialFrame() {
        val assembler = PcmFrameAssembler()
        assertTrue(assembler.add(ShortArray(0)).isEmpty())
        assertTrue(assembler.add(ShortArray(1000) { 9 }).isEmpty())
        assertEquals(1000, assembler.bufferedSamples)
        assembler.reset()
        assertEquals(0, assembler.bufferedSamples)
        // The next read starts a fresh frame; the dropped 1000 samples are not replayed.
        val frames = assembler.add(ShortArray(1920) { i -> (i + 1).toShort() })
        assertEquals(1, frames.size)
        assertEquals(1, frames[0][0].toInt())
        assertEquals(1920, frames[0][1919].toInt())
    }

    @Test
    fun rejectsInvalidRangesAndParameters() {
        for (bad in listOf(0, -1)) {
            try {
                PcmFrameAssembler(bad, 2)
                throw AssertionError("frameSamples=$bad should be rejected")
            } catch (_: IllegalArgumentException) {
            }
        }
        val assembler = PcmFrameAssembler()
        try {
            assembler.add(ShortArray(10), offset = 5, length = 6)
            throw AssertionError("out-of-range slice should be rejected")
        } catch (_: IllegalArgumentException) {
        }
        try {
            assembler.add(ShortArray(10), offset = -1, length = 1)
            throw AssertionError("negative offset should be rejected")
        } catch (_: IllegalArgumentException) {
        }
        assertFalse(assembler.add(ShortArray(0)).isNotEmpty())
    }

    @Test
    fun rtpClockStartsAtZeroPerCaptureAndAdvances960PerFrame() {
        val clock = AudioRtpClock()
        assertEquals(0, clock.next())
        assertEquals(960, clock.next())
        assertEquals(1920, clock.next())
        clock.reset()
        assertEquals(0, clock.next())
        assertEquals(960, clock.next())

        val custom = AudioRtpClock(480)
        assertEquals(0, custom.next())
        assertEquals(480, custom.next())
    }
}
