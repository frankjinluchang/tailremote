package dev.tailremote.host.net

import android.content.res.AssetManager
import dev.tailremote.host.BuildConfig
import dev.tailremote.host.P0Stats
import dev.tailremote.host.auth.AuthStub
import dev.tailremote.host.rtc.SessionManager
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException

/**
 * P0 API subset + static web viewer serving. Only the endpoints the existing viewer
 * needs to boot, approve itself, show status, negotiate a WebRTC session, and reconnect
 * are implemented; everything else returns a JSON 404.
 */
class Router(
    private val assets: AssetManager,
    private val auth: AuthStub,
    private val sessions: SessionManager,
    private val statusProvider: () -> JSONObject
) {
    fun handle(req: HttpRequest): HttpResponse {
        val path = req.path
        val method = req.method

        // Static assets and SPA route /display/<id> (viewer is served verbatim from web/).
        if ((method == "GET" || method == "HEAD") && !path.startsWith("/api/") && !path.startsWith("/p0/")) {
            return serveStatic(path)
        }

        // Unauthenticated endpoints (approval flow).
        if (path == "/api/auth-info" && method == "GET") {
            return json(200, auth.authInfo())
        }
        if (path == "/api/pair-request" && method == "POST") {
            val outcome = auth.pairRequest(parseJson(req.body), req.peerIp)
            return jsonWith(outcome.status, outcome.body, outcome.headers)
        }
        if (path == "/api/pair-result" && method == "POST") {
            val outcome = auth.pairResult(parseJson(req.body), req.peerIp)
            return jsonWith(outcome.status, outcome.body, outcome.headers)
        }

        // Debug-only evidence endpoint (never present in release builds; P1 removes it).
        if (path == "/p0/debug" && method == "GET" && BuildConfig.DEBUG) {
            val o = P0Stats.toJson()
            o.put("rtcStats", sessions.debugStats())
            o.put("session", sessions.debugInfo())
            return json(200, o)
        }

        // Everything else under /api/ or /p0/ requires the approval cookie.
        if (path.startsWith("/api/") || path.startsWith("/p0/")) {
            if (!auth.authorized(req.headers["cookie"])) {
                val o = JSONObject()
                o.put("error", "Authentication required.")
                o.put("code", "auth_required")
                o.put("authRequired", true)
                o.put("approvalRequired", true)
                return json(401, o)
            }
        }

        if (path == "/api/status") {
            if (method != "GET") return methodNotAllowed("GET")
            return json(200, statusProvider())
        }

        if (path == "/api/offer") {
            if (method != "POST") return methodNotAllowed("POST")
            if (!sameOriginOk(req)) return json(403, err("Cross-origin request rejected."))
            val body = parseJson(req.body) ?: return json(400, err("Invalid JSON body."))
            val sdp = body.optString("sdp", "")
            if (sdp.isEmpty()) return json(400, err("Missing sdp."))
            return try {
                json(200, sessions.handleOffer(sdp))
            } catch (t: Throwable) {
                P0Stats.lastError = "offer: ${t.javaClass.simpleName}: ${t.message}"
                json(400, err("SDP offer negotiation failed."))
            }
        }

        val sessionMatch = SESSION_ROUTE.matchEntire(path)
        if (sessionMatch != null) {
            val sid = sessionMatch.groupValues[1]
            val sub = sessionMatch.groupValues[2]
            if (sub.isEmpty() && method == "DELETE") {
                sessions.deleteSession(sid)
                return json(200, JSONObject().put("ok", true))
            }
            if (sub == "stream" && method == "POST") {
                if (!sameOriginOk(req)) return json(403, err("Cross-origin request rejected."))
                if (sid != sessions.debugInfo().optString("currentSessionId", "")) {
                    return json(404, err("Unknown session."))
                }
                return json(200, JSONObject().put("ok", true))
            }
            if (sub == "audio" && method == "POST") {
                // Audio is out of scope for P0; the viewer treats this as audio unavailable.
                return json(400, JSONObject().put("error", "Audio capture is not implemented in P0."))
            }
            if (sub == "stats" && method == "GET") {
                return json(200, JSONObject().put("stats", sessions.debugStats()))
            }
            return json(404, err("Not found."))
        }

        return json(404, err("Not found."))
    }

    private fun sameOriginOk(req: HttpRequest): Boolean {
        val host = req.headers["host"] ?: return true
        val origin = req.headers["origin"]
        if (!origin.isNullOrEmpty()) {
            return origin == "https://$host" || origin == "http://$host"
        }
        val site = req.headers["sec-fetch-site"]
        return site == null || site == "same-origin" || site == "none" || site == "same-site"
    }

    private fun serveStatic(path: String): HttpResponse {
        val raw = path.trimStart('/')
        val name = when {
            raw.isEmpty() || raw == "index.html" -> "index.html"
            raw.startsWith("display/") -> "index.html"
            else -> raw
        }
        if (name.contains("..") || name.contains('\\') || name.contains('\u0000')) {
            return json(404, err("Not found."))
        }
        val bytes = try {
            assets.open(name).use { input -> readAll(input) }
        } catch (_: IOException) {
            null
        }
        if (bytes == null) {
            return json(404, err("Not found."))
        }
        val headers = if (name == "index.html") {
            listOf(
                "X-Frame-Options" to "DENY",
                "Content-Security-Policy" to "frame-ancestors 'none'"
            )
        } else {
            emptyList()
        }
        return HttpResponse(200, mimeType(name), bytes, headers)
    }

    private fun readAll(input: java.io.InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16384)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun mimeType(name: String): String {
        val ext = name.substringAfterLast('.', "").lowercase()
        return when (ext) {
            "html" -> "text/html; charset=utf-8"
            "js", "mjs" -> "text/javascript; charset=utf-8"
            "css" -> "text/css; charset=utf-8"
            "json" -> "application/json; charset=utf-8"
            "svg" -> "image/svg+xml"
            "png" -> "image/png"
            "jpg", "jpeg" -> "image/jpeg"
            "ico" -> "image/x-icon"
            "webmanifest" -> "application/manifest+json"
            "woff2" -> "font/woff2"
            "wasm" -> "application/wasm"
            "txt" -> "text/plain; charset=utf-8"
            else -> "application/octet-stream"
        }
    }

    private fun parseJson(body: ByteArray): JSONObject? {
        if (body.isEmpty()) return null
        return try {
            JSONObject(String(body, Charsets.UTF_8))
        } catch (_: Throwable) {
            null
        }
    }

    private fun err(message: String): JSONObject = JSONObject().put("error", message)

    private fun methodNotAllowed(allow: String): HttpResponse {
        val o = err("Method not allowed.")
        return json(405, o, listOf("Allow" to allow))
    }

    private fun jsonWith(
        status: Int,
        body: JSONObject?,
        headers: List<Pair<String, String>>
    ): HttpResponse = json(status, body ?: JSONObject(), headers)

    private fun json(
        status: Int,
        body: JSONObject,
        headers: List<Pair<String, String>> = emptyList()
    ): HttpResponse = HttpResponse(
        status,
        "application/json; charset=utf-8",
        body.toString().toByteArray(Charsets.UTF_8),
        headers
    )

    companion object {
        private val SESSION_ROUTE = Regex("^/api/sessions/([A-Za-z0-9_-]+)(?:/([a-z]+))?$")
    }
}
