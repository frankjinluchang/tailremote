package dev.tailremote.host.rtc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class RelaySlotsTest {
    @Test
    fun allocatesLowestFreeSlotWithinLimit() {
        assertEquals(0, RelaySlots.nextFree(2, emptySet()))
        assertEquals(1, RelaySlots.nextFree(2, setOf(0)))
        assertEquals(0, RelaySlots.nextFree(2, setOf(1)))
        assertEquals(2, RelaySlots.nextFree(4, setOf(0, 1)))
        assertNull(RelaySlots.nextFree(2, setOf(0, 1)))
        assertNull(RelaySlots.nextFree(0, emptySet()))
        assertNull(RelaySlots.nextFree(-1, emptySet()))
        assertEquals(100, RelaySlots.RELAY_PORT_STRIDE)
    }
}
