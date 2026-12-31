package dev.tailremote.host.rtc

/**
 * Relay slot bookkeeping for the emulator CI harness. Slot k uses UDP ports
 * `relayGuestPort + k * RELAY_PORT_STRIDE` / `relayBrowserPort + k * RELAY_PORT_STRIDE`,
 * so the runner starts one udp-relay.mjs pair per concurrent session. Pure JVM.
 */
object RelaySlots {
    const val RELAY_PORT_STRIDE = 100

    /** Lowest free slot in 0 until [count], or null when all slots are in use. */
    fun nextFree(count: Int, used: Set<Int>): Int? {
        for (slot in 0 until maxOf(0, count)) {
            if (slot !in used) return slot
        }
        return null
    }
}
