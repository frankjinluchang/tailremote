package dev.tailremote.host

/**
 * Debug-only configuration for the P0 spike. Values are set by P0Instrumentation from
 * `am instrument` extras; the app has no production settings UI yet.
 */
object P0Config {
    @Volatile var autoApprove: Boolean = false
    @Volatile var relayGuestPort: Int = 0
    @Volatile var relayBrowserPort: Int = 0
    @Volatile var httpPort: Int = 7444
    @Volatile var expectSessions: Int = 2
    @Volatile var timeoutSec: Int = 180
    @Volatile var captureMaxEdge: Int = 1280
    @Volatile var fps: Int = 30
    @Volatile var maxBitrate: Int = 4_000_000

    /** Emulator-only UDP relay harness: engine talks to relayGuestPort, browser to relayBrowserPort. */
    val relayMode: Boolean
        get() = relayGuestPort > 0 && relayBrowserPort > 0
}
