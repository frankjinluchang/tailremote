package dev.tailremote.host.rtc

import org.json.JSONObject

/** Host is at its viewer-session policy limit; the viewer's offer is rejected with 409. */
class SessionBusyException(message: String = "Host is busy.") : Exception(message)

/**
 * Session operations the Direct HTTP router needs. Implemented by [SessionManager]; kept as
 * an interface so router/auth unit tests can use a fake without JNI.
 */
interface SessionApi {
    /**
     * Negotiate a new tailrtc session from a viewer offer and bind it to [ownerGrantId].
     *
     * [replaceSid], when set, is a session id owned by the same grant that should be ended
     * first (a single-use grant's viewer reloaded before its DELETE landed). Throws
     * [SessionBusyException] when the host has no free session/relay slot.
     */
    fun createSession(offerSdp: String, ownerGrantId: String, replaceSid: String? = null): JSONObject

    /** Delete a session; returns true only when it existed and belonged to [ownerGrantId]. */
    fun deleteSession(sessionId: String, ownerGrantId: String): Boolean

    fun ownsSession(sessionId: String, ownerGrantId: String): Boolean

    /** A live session id owned by [ownerGrantId], or null (used for same-grant reload replace). */
    fun currentSessionIdForOwner(ownerGrantId: String): String?

    /** End every session owned by a revoked grant; returns how many were ended. */
    fun endSessionsForOwner(ownerGrantId: String): Int

    fun statsFor(sessionId: String): String?

    fun activeCount(): Int

    /** Stats string of the most recently created active session (P0 evidence shape). */
    fun currentStats(): String

    fun debugInfo(): JSONObject
}
