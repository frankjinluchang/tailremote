package dev.tailremote.host.rtc

import org.json.JSONObject

/** Host is at its viewer-session policy limit; the viewer's offer is rejected with 409. */
class SessionBusyException(message: String = "Host is busy.") : Exception(message)

/** Audio capture cannot be started on this host right now (permission/projection/device). */
class AudioUnavailableException(message: String = "Audio capture unavailable.") : Exception(message)

/**
 * Session operations the Direct HTTP router needs. Implemented by [SessionManager]; kept as
 * an interface so router/auth unit tests can use a fake without JNI.
 */
interface SessionApi {
    /**
     * Negotiate a new tailrtc session from a viewer offer and bind it to [ownerGrantId].
     *
     * Persistent grants may own concurrent sessions up to the host session policy. Throws
     * [SessionBusyException] when the host has no free session/relay slot.
     */
    fun createSession(
        offerSdp: String,
        ownerGrantId: String,
        audio: Boolean = false,
        label: String = ""
    ): JSONObject

    /**
     * Renegotiate an existing owned session with a late audio offer (viewer enabled Sound
     * after connecting). Returns the answer SDP, or null when the session is unknown/not
     * owned. Throws [AudioUnavailableException] when this host cannot capture audio, and
     * other exceptions when the engine rejects the offer.
     */
    fun renegotiateAudio(sessionId: String, ownerGrantId: String, offerSdp: String): String?

    /** Delete a session; returns true only when it existed and belonged to [ownerGrantId]. */
    fun deleteSession(sessionId: String, ownerGrantId: String): Boolean

    fun ownsSession(sessionId: String, ownerGrantId: String): Boolean

    /**
     * Constant-time session-token check for the token-bound HTTP routes. Returns true only
     * while the session is live, owned by [ownerGrantId], and [token] matches its 64-hex
     * per-session token.
     */
    fun verifySessionToken(sessionId: String, ownerGrantId: String, token: String): Boolean

    /** End every session owned by a revoked grant; returns how many were ended. */
    fun endSessionsForOwner(ownerGrantId: String): Int

    fun statsFor(sessionId: String): String?

    fun activeCount(): Int

    /** Stats string of the most recently created active session (P0 evidence shape). */
    fun currentStats(): String

    fun debugInfo(): JSONObject
}
