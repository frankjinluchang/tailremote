package dev.tailremote.host.input

/**
 * Pure availability gate for remote input. Every injection path checks this fail-closed
 * predicate before acting. Reasons are stable identifiers used in debug counters.
 */
object RemoteInputPolicy {
    const val OK = "ok"
    const val NOT_SHARING = "not_sharing"
    const val SERVICE_UNBOUND = "service_unbound"
    const val ALLOW_OFF = "allow_off"
    const val SESSION_CLOSED = "session_closed"
    const val ADMIN_UI = "admin_ui"
    const val KEYGUARD = "keyguard"
    const val SCREEN_OFF = "screen_off"

    fun reason(
        sharing: Boolean,
        serviceBound: Boolean,
        allowRemoteControl: Boolean,
        sessionLive: Boolean,
        adminUiResumed: Boolean,
        keyguardLocked: Boolean,
        screenInteractive: Boolean
    ): String = when {
        !sharing -> NOT_SHARING
        !serviceBound -> SERVICE_UNBOUND
        !allowRemoteControl -> ALLOW_OFF
        !sessionLive -> SESSION_CLOSED
        adminUiResumed -> ADMIN_UI
        keyguardLocked -> KEYGUARD
        !screenInteractive -> SCREEN_OFF
        else -> OK
    }

    fun canInject(
        sharing: Boolean,
        serviceBound: Boolean,
        allowRemoteControl: Boolean,
        sessionLive: Boolean,
        adminUiResumed: Boolean,
        keyguardLocked: Boolean,
        screenInteractive: Boolean
    ): Boolean = reason(
        sharing,
        serviceBound,
        allowRemoteControl,
        sessionLive,
        adminUiResumed,
        keyguardLocked,
        screenInteractive
    ) == OK
}
