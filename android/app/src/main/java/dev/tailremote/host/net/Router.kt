package dev.tailremote.host.net

import dev.tailremote.host.auth.ApiOutcome
import dev.tailremote.host.auth.AuthCheck
import dev.tailremote.host.auth.AuthState
import dev.tailremote.host.control.ControlLabels
import dev.tailremote.host.control.SessionTokens
import dev.tailremote.host.rtc.SessionApi
import dev.tailremote.host.rtc.SessionBusyException
import dev.tailremote.host.rtc.AudioUnavailableException
import org.json.JSONObject

/**
 * Direct HTTP API subset matching what the existing `web/` viewer needs, with desktop
 * Direct auth parity (approval, cookies, deny/rate limits, same-origin enforcement).
 * There are no admin/approval/revocation/settings routes on the network: the phone UI is
 * the only authority. Pure JVM (unit-testable).
 */
class Router(
    private val assets: AssetSource,
    private val auth: AuthState,
    private val sessions: SessionApi,
    private val statusProvider: () -> JSONObject,
    private val debugProvider: (() -> JSONObject)? = null,
    private val debugEnabled: Boolean = false,
    private val onViewerReloadRequired: () -> Unit = {}
) {
    fun handle(req: HttpRequest): HttpResponse {
        val path = req.path
        val method = req.method
        val stateChange = method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE"

        // Debug-only evidence endpoint (never present in release builds; unauthenticated as in P0).
        if (path == "/p0/debug") {
            if (debugEnabled && method == "GET") {
                return json(200, debugProvider?.invoke() ?: JSONObject())
            }
            return notFound()
        }
        if (path.startsWith("/p0/")) return notFound()

        // Static shell (unauthenticated); /display/<id> is the SPA route.
        val isApi = path == "/api" || path.startsWith("/api/")
        if (!isApi && (method == "GET" || method == "HEAD")) {
            val resp = StaticAssets.serve(assets, path) ?: return notFound()
            return resp
        }

        // CSRF: a state-changing request that carries an Origin must match this host.
        if (stateChange) {
            val origin = req.headers["origin"]
            if (!origin.isNullOrEmpty() && !originMatches(origin, req.headers["host"])) {
                return json(403, err("Open this action from TailRemote."))
            }
        }

        if (!isApi) return notFound()

        val secure = req.secure
        // Unauthenticated approval endpoints.
        when (path) {
            "/api/auth-info" -> {
                if (method != "GET") return methodNotAllowed("GET")
                return outcome(auth.authInfo(req.peerIp, secure))
            }
            "/api/pair-request" -> {
                if (method != "POST") return methodNotAllowed("POST")
                return outcome(auth.pairRequest(parseJsonObject(req.body, AUTH_BODY_MAX), req.peerIp, secure))
            }
            "/api/pair-result" -> {
                if (method != "POST") return methodNotAllowed("POST")
                return outcome(auth.pairResult(parseJsonObject(req.body, AUTH_BODY_MAX), req.peerIp, secure))
            }
        }

        // Everything else under /api/ requires the approval cookie.
        val hasCookie = req.headers["cookie"]?.contains("tr_sess=") == true
        val grant = when (val check = auth.authenticate(req.headers["cookie"], req.peerIp, secure)) {
            is AuthCheck.Allowed -> check
            AuthCheck.Denied -> return denied(hasCookie)
            AuthCheck.Unauthorized -> {
                if (auth.isDenied(req.peerIp)) return denied(hasCookie)
                return unauthorized(hasCookie)
            }
        }

        // Cookie-authenticated state changes must carry a same-origin signal.
        if (stateChange) {
            val origin = req.headers["origin"]
            val site = req.headers["sec-fetch-site"]
            if (origin.isNullOrEmpty() && !site.equals("same-origin", ignoreCase = true)) {
                return json(403, err("Open this action from TailRemote."))
            }
        }

        if (path == "/api/auth") return notFound()
        if (path == "/api/status") {
            if (method != "GET") return methodNotAllowed("GET")
            return json(200, statusProvider())
        }
        if (path == "/api/offer") {
            if (method != "POST") return methodNotAllowed("POST")
            val body = parseJsonObject(req.body, OFFER_BODY_MAX) ?: return json(400, err("Invalid JSON body."))
            val sdp = body.opt("sdp") as? String ?: ""
            if (sdp.isEmpty()) return json(400, err("Missing sdp."))
            if (sdp.length > MAX_SDP_CHARS) return json(400, err("SDP offer too large."))
            val displayId = body.opt("displayID")
            if (displayId != null && displayId != JSONObject.NULL && displayId !is String) {
                return json(400, err("Invalid displayID."))
            }
            if (displayId is String && displayId.isNotEmpty() && displayId != "main") {
                return json(400, err("Unknown display."))
            }
            val audio = body.opt("audio")
            if (audio != null && audio != JSONObject.NULL && audio !is Boolean) {
                return json(400, err("Invalid audio flag."))
            }
            // Every approval grants persistent trust: offers simply open another session up
            // to the host policy limit. The offer has already been authenticated above.
            return try {
                val label = ControlLabels.sanitize(auth.grantLabel(grant.grantId))
                val answer = sessions.createSession(sdp, grant.grantId, audio == true, label)
                val sessionId = answer.optString("sessionID", "")
                if (!auth.isGrantActive(grant.grantId)) {
                    // The device was revoked while this offer was being negotiated. Do not
                    // leave a session owned by a dead grant: remove it, which also releases
                    // its native/relay resources, and deny. A revoke after this check
                    // returns true is covered by HostService.revokeDeviceFromUi ->
                    // endSessionsForOwner, which sees the already-added session.
                    sessions.deleteSession(sessionId, grant.grantId)
                    json(403, err("Approval required."))
                } else if (!sessions.ownsSession(sessionId, grant.grantId)) {
                    // The session ended between createSession and the liveness check
                    // (stop sharing/endAll, or a reap); there is nothing to reply to.
                    json(403, err("Approval required."))
                } else {
                    json(200, answer)
                }
            } catch (t: Throwable) {
                if (t is SessionBusyException) json(409, err("Host is busy.")) else json(400, err("SDP offer negotiation failed."))
            }
        }
        val match = SESSION_ROUTE.matchEntire(path)
        if (match != null) {
            val sid = match.groupValues[1]
            val sub = match.groupValues[2]
            // Token binding goes before method/sub handling: every /api/sessions/{id} request
            // must carry both headers naming this live session and its per-session token.
            if (!sessionBindingValid(req, sid, grant.grantId)) {
                return json(
                    403,
                    JSONObject()
                        .put("error", "Reload the viewer to use this action.")
                        .put("code", "viewer-reload-required")
                ).also {
                    try {
                        onViewerReloadRequired()
                    } catch (_: Throwable) {
                    }
                }
            }
            if (sub.isEmpty()) {
                if (method != "DELETE") return methodNotAllowed("DELETE")
                sessions.deleteSession(sid, grant.grantId)
                return json(200, JSONObject().put("ok", true))
            }
            return when (sub) {
                "stream" -> {
                    if (method != "POST") return methodNotAllowed("POST")
                    json(200, JSONObject().put("ok", true))
                }
                "audio" -> {
                    if (method != "POST") return methodNotAllowed("POST")
                    val body = parseJsonObject(req.body, OFFER_BODY_MAX)
                        ?: return json(400, err("Invalid JSON body."))
                    val sdp = body.opt("sdp") as? String ?: ""
                    if (sdp.isEmpty()) return json(400, err("Missing sdp."))
                    if (sdp.length > MAX_SDP_CHARS) return json(400, err("SDP offer too large."))
                    val answer = try {
                        sessions.renegotiateAudio(sid, grant.grantId, sdp)
                            ?: return json(404, err("Unknown session."))
                    } catch (_: AudioUnavailableException) {
                        return json(400, err("Audio capture unavailable."))
                    } catch (_: Throwable) {
                        return json(400, err("Audio negotiation failed."))
                    }
                    // A revoke racing the renegotiation must not hand a usable answer to
                    // a dead grant; endSessionsForOwner removes the session under its own
                    // lock, so re-check both the grant and the session here.
                    if (!auth.isGrantActive(grant.grantId) || !sessions.ownsSession(sid, grant.grantId)) {
                        json(403, err("Approval required."))
                    } else {
                        json(200, JSONObject().put("sdp", answer))
                    }
                }
                "stats" -> {
                    if (method != "GET") return methodNotAllowed("GET")
                    val st = sessions.statsFor(sid)
                    if (st == null) json(404, err("Unknown session."))
                    else json(200, JSONObject().put("stats", st))
                }
                else -> notFound()
            }
        }
        return notFound()
    }

    private fun sessionBindingValid(req: HttpRequest, pathSessionId: String, ownerGrantId: String): Boolean {
        val sessionHeader = header(req, SESSION_HEADER)
        val tokenHeader = header(req, TOKEN_HEADER)
        if (sessionHeader.isNullOrEmpty() || tokenHeader.isNullOrEmpty()) return false
        if (sessionHeader.any { it.isWhitespace() } || tokenHeader.any { it.isWhitespace() }) return false
        if (sessionHeader != pathSessionId) return false
        if (!SessionTokens.isWellFormed(tokenHeader)) return false
        return sessions.verifySessionToken(pathSessionId, ownerGrantId, tokenHeader)
    }

    private fun header(req: HttpRequest, name: String): String? {
        req.headers[name]?.let { return it }
        for ((k, v) in req.headers) {
            if (k.equals(name, ignoreCase = true)) return v
        }
        return null
    }

    private fun originMatches(origin: String, host: String?): Boolean {
        if (host.isNullOrEmpty()) return false
        return origin.trim().equals("https://$host", ignoreCase = true)
    }

    private fun parseJsonObject(body: ByteArray, maxBytes: Int): JSONObject? {
        if (body.isEmpty() || body.size > maxBytes) return null
        return try {
            JSONObject(String(body, Charsets.UTF_8))
        } catch (_: Throwable) {
            null
        }
    }

    private fun outcome(o: ApiOutcome): HttpResponse = HttpResponse(
        o.status,
        "application/json; charset=utf-8",
        o.body.toString().toByteArray(Charsets.UTF_8),
        listOf("Cache-Control" to "no-store") + o.headers
    )

    private fun unauthorized(clearCookie: Boolean): HttpResponse {
        val o = JSONObject()
            .put("error", "Authentication required.")
            .put("code", "auth_required")
            .put("authRequired", true)
            .put("approvalRequired", true)
        val headers = if (clearCookie) listOf("Set-Cookie" to CLEAR_COOKIE) else emptyList()
        return json(401, o, headers)
    }

    private fun denied(clearCookie: Boolean): HttpResponse {
        val headers = if (clearCookie) listOf("Set-Cookie" to CLEAR_COOKIE) else emptyList()
        return json(403, JSONObject().put("error", "Denied.").put("denied", true), headers)
    }

    private fun notFound(): HttpResponse = json(404, err("Not found."))

    private fun err(message: String): JSONObject = JSONObject().put("error", message)

    private fun methodNotAllowed(allow: String): HttpResponse =
        json(405, err("Method not allowed."), listOf("Allow" to allow))

    private fun json(
        status: Int,
        body: JSONObject,
        headers: List<Pair<String, String>> = emptyList()
    ): HttpResponse = HttpResponse(
        status,
        "application/json; charset=utf-8",
        body.toString().toByteArray(Charsets.UTF_8),
        listOf("Cache-Control" to "no-store") + headers
    )

    companion object {
        const val AUTH_BODY_MAX = 4096
        const val OFFER_BODY_MAX = 256 * 1024
        const val MAX_SDP_CHARS = 65536
        private const val CLEAR_COOKIE = "tr_sess=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Secure"
        private const val SESSION_HEADER = "x-tailremote-session"
        private const val TOKEN_HEADER = "x-tailremote-session-token"
        private val SESSION_ROUTE = Regex("^/api/sessions/([A-Za-z0-9_-]+)(?:/([a-z]+))?$")
    }
}
