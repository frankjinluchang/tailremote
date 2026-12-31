package dev.tailremote.host

/**
 * Whether an admin action (Always trust / revoke) may skip the system device-auth prompt.
 * Only the debug instrumentation harness may bypass it, and only in a debug build.
 */
object DeviceAuthPolicy {
    fun bypassAllowed(debugBuild: Boolean, harnessActive: Boolean, bypassRequested: Boolean): Boolean =
        debugBuild && harnessActive && bypassRequested
}
