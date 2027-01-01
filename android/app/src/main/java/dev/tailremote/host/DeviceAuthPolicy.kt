package dev.tailremote.host

/**
 * How an admin action (Approve / revoke) handles the system device-auth prompt.
 *
 * A secure lock screen always requires the system prompt. A device with no secure lock
 * cannot show one, so it proceeds without device auth and the UI shows an inline note.
 * If the keyguard cannot be queried the decision is fail-closed (unavailable). Only the
 * debug instrumentation harness may bypass the prompt, and only in a debug build.
 */
object DeviceAuthPolicy {
    enum class Mode {
        /** Debug harness bypass: prompt skipped because the test requested it. */
        BYPASSED,
        /** KeyguardManager exists and reports that no secure lock screen is set. */
        NO_DEVICE_LOCK,
        /** A secure lock screen is set: require biometric or device credential. */
        REQUIRED,
        /** Status unknown (for example no KeyguardManager): do not authorize. */
        UNAVAILABLE,
    }

    fun bypassAllowed(debugBuild: Boolean, harnessActive: Boolean, bypassRequested: Boolean): Boolean =
        debugBuild && harnessActive && bypassRequested

    fun mode(
        debugBuild: Boolean,
        harnessActive: Boolean,
        bypassRequested: Boolean,
        keyguardAvailable: Boolean,
        deviceSecure: Boolean
    ): Mode = when {
        bypassAllowed(debugBuild, harnessActive, bypassRequested) -> Mode.BYPASSED
        !keyguardAvailable -> Mode.UNAVAILABLE
        !deviceSecure -> Mode.NO_DEVICE_LOCK
        else -> Mode.REQUIRED
    }
}
