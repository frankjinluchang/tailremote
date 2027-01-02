package dev.tailremote.host

/**
 * Effective runtime configuration for one sharing start.
 *
 * Product defaults live in [HostSettings] (persisted in SharedPreferences). The debug test
 * harness (P0Instrumentation / P1Instrumentation) overrides fields here before launching
 * the activity; those overrides only exist in debug builds and never come from the network.
 */
object HostConfig {
    /** Hard policy cap on concurrent viewer sessions (also relay-slot limited in CI). */
    const val MAX_SESSIONS = 4

    @Volatile var httpPort: Int = HostSettings.DEFAULT_PORT
    @Volatile var captureMaxEdge: Int = HostSettings.DEFAULT_MAX_EDGE
    @Volatile var fps: Int = HostSettings.DEFAULT_FPS
    @Volatile var maxBitrate: Int = HostSettings.DEFAULT_BITRATE
    @Volatile var tailnetOnly: Boolean = false

    // ---- debug harness overrides ----
    /**
     * Auto-approve pair requests for the debug P0 harness. Honoured only when
     * BuildConfig.DEBUG (set by instrumentation only). It uses the normal persistent
     * device/cookie approval path; the release approval UI only requests persistent trust.
     */
    @Volatile var autoApprove: Boolean = false
    @Volatile var relayGuestPort: Int = 0
    @Volatile var relayBrowserPort: Int = 0
    @Volatile var relaySlots: Int = 1
    @Volatile var expectSessions: Int = 2
    @Volatile var timeoutSec: Int = 180
    /** True when the debug harness owns the config (product UI must not overwrite it). */
    @Volatile var harnessActive: Boolean = false
    /** Debug harness only: skip the system device-auth prompt for Approve / revoke. */
    @Volatile var deviceAuthBypass: Boolean = false
    /** Debug harness only: >0 feeds a deterministic 48 kHz stereo sine instead of AudioRecord. */
    @Volatile var audioToneHz: Int = 0

    /** Emulator-only UDP relay harness: engine talks to relayGuestPort, browser to relayBrowserPort. */
    val relayMode: Boolean
        get() = relayGuestPort > 0 && relayBrowserPort > 0

    val maxSessions: Int
        get() = if (relayMode) minOf(MAX_SESSIONS, maxOf(1, relaySlots)) else MAX_SESSIONS

    fun applySettings(settings: HostSettings) {
        httpPort = settings.port
        captureMaxEdge = settings.maxEdge
        fps = settings.fps
        maxBitrate = settings.bitrate
        tailnetOnly = settings.tailnetOnly
    }

    fun resetHarnessOverrides() {
        harnessActive = false
        deviceAuthBypass = false
        autoApprove = false
        relayGuestPort = 0
        relayBrowserPort = 0
        relaySlots = 1
        expectSessions = 2
        timeoutSec = 180
        audioToneHz = 0
    }
}
