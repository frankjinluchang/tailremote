package dev.tailremote.host.net

import dev.tailremote.host.auth.AuthState
import dev.tailremote.host.auth.AuthStoreData
import dev.tailremote.host.auth.DeviceRecord
import dev.tailremote.host.auth.RevokeResult
import dev.tailremote.host.auth.DeviceStore
import dev.tailremote.host.rtc.SessionApi
import dev.tailremote.host.rtc.SessionBusyException
import dev.tailremote.host.rtc.AudioUnavailableException
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class RouterTest {
    private class MemoryStore : DeviceStore {
        var devices: List<DeviceRecord> = emptyList()
        var denied: List<String> = emptyList()
        override fun load(): AuthStoreData = AuthStoreData(devices, denied)
        override fun save(data: AuthStoreData): Boolean {
            devices = data.devices.toList()
            denied = data.denied.toList()
            return true
        }
    }

    private class FakeSessions : SessionApi {
        val sessions = LinkedHashMap<String, String>()
        val tokens = LinkedHashMap<String, String>()
        private var next = 1
        var busy = false
        var failOffer = false
        var createCalls = 0
        var lastAudioFlag: Boolean? = null
        var lastLabel: String? = null
        var renegotiateCalls = 0
        var lastAudioOffer: String? = null
        var failAudio = false
        var audioUnavailable = false
        var audioAnswer = "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
        /** Test hook run after authentication and before the new session is inserted. */
        var onCreate: ((ownerGrantId: String) -> Unit)? = null

        override fun createSession(
            offerSdp: String,
            ownerGrantId: String,
            audio: Boolean,
            label: String
        ): JSONObject {
            createCalls++
            lastAudioFlag = audio
            lastLabel = label
            onCreate?.invoke(ownerGrantId)
            if (busy) throw SessionBusyException()
            if (failOffer) throw IllegalStateException("bad offer")
            val id = (next++).toString(16).padStart(32, '0')
            val token = "a" + (id + id).drop(1)
            sessions[id] = ownerGrantId
            tokens[id] = token
            return JSONObject()
                .put("sessionID", id)
                .put("sdp", "v=0\r\no=- test\r\n")
                .put("sessionToken", token)
        }

        override fun renegotiateAudio(sessionId: String, ownerGrantId: String, offerSdp: String): String? {
            renegotiateCalls++
            lastAudioOffer = offerSdp
            if (audioUnavailable) throw AudioUnavailableException()
            if (failAudio) throw IllegalStateException("bad audio offer")
            if (sessions[sessionId] != ownerGrantId) return null
            return audioAnswer
        }

        override fun deleteSession(sessionId: String, ownerGrantId: String): Boolean {
            if (sessions[sessionId] == ownerGrantId) {
                sessions.remove(sessionId)
                tokens.remove(sessionId)
                return true
            }
            return false
        }

        override fun ownsSession(sessionId: String, ownerGrantId: String): Boolean =
            sessions[sessionId] == ownerGrantId

        override fun verifySessionToken(sessionId: String, ownerGrantId: String, token: String): Boolean =
            sessions[sessionId] == ownerGrantId && tokens[sessionId] == token

        override fun endSessionsForOwner(ownerGrantId: String): Int {
            val ids = sessions.filter { it.value == ownerGrantId }.keys.toList()
            ids.forEach { sessions.remove(it) }
            tokens.keys.removeAll { it !in sessions }
            return ids.size
        }

        override fun statsFor(sessionId: String): String? =
            if (sessions.containsKey(sessionId)) "connected=1;frames=3" else null

        override fun activeCount(): Int = sessions.size

        override fun currentStats(): String = "connected=1;frames=3"

        override fun debugInfo(): JSONObject =
            JSONObject().put("activeSessionIds", JSONArray(sessions.keys.toList()))
    }

    private class Fixture(
        val store: MemoryStore,
        val auth: AuthState,
        val sessions: FakeSessions,
        val router: Router,
        val reloadDenials: AtomicInteger
    )

    private val host = "phone.local:7444"
    private val origin = "https://$host"
    private val ip = "192.168.1.50"
    private val ip2 = "192.168.1.51"
    private val sameOrigin = mapOf("origin" to origin)
    private val offerBody = JSONObject()
        .put("sdp", "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=video 9 UDPTLS/RTP/SAVPF 96\r\n")
        .put("displayID", "main")
        .put("audio", false)

    private val assets: Map<String, ByteArray> = mapOf(
        "index.html" to "<!doctype html><title>TailRemote</title>".toByteArray(Charsets.UTF_8),
        "app.js" to "export const x = 1;".toByteArray(Charsets.UTF_8),
        "i18n/en.json" to "{}".toByteArray(Charsets.UTF_8)
    )

    private fun fixture(
        store: MemoryStore = MemoryStore(),
        autoApprove: Boolean = false,
        debug: Boolean = false,
        debugPayload: JSONObject? = null,
        reloadDenials: AtomicInteger = AtomicInteger()
    ): Fixture {
        val sessions = FakeSessions()
        val auth = AuthState(
            hostKey = "host-key",
            deviceId = "device-id",
            store = store,
            autoApprove = { autoApprove },
            grantInUse = { gid -> sessions.sessions.containsValue(gid) },
            log = {}
        )
        val router = Router(
            assets = MemoryAssetSource(assets),
            auth = auth,
            sessions = sessions,
            statusProvider = { JSONObject().put("platform", "android").put("name", "Android test") },
            debugProvider = { debugPayload ?: JSONObject() },
            debugEnabled = debug,
            onViewerReloadRequired = { reloadDenials.incrementAndGet() }
        )
        return Fixture(store, auth, sessions, router, reloadDenials)
    }

    private fun req(
        method: String,
        path: String,
        body: String = "",
        cookie: String? = null,
        headers: Map<String, String> = emptyMap(),
        peer: String = ip
    ): HttpRequest {
        val h = LinkedHashMap<String, String>()
        h["host"] = host
        if (cookie != null) h["cookie"] = cookie
        h.putAll(headers)
        return HttpRequest(method, path, "", h, body.toByteArray(Charsets.UTF_8), peer, true)
    }

    private fun pairRequest(fx: Fixture, peer: String = ip, name: String = "Chrome"): HttpResponse =
        fx.router.handle(
            req(
                "POST",
                "/api/pair-request",
                JSONObject().put("name", name).put("platform", "web").toString(),
                headers = sameOrigin,
                peer = peer
            )
        )

    private fun pairResult(fx: Fixture, request: String, peer: String = ip): HttpResponse =
        fx.router.handle(
            req(
                "POST",
                "/api/pair-result",
                JSONObject().put("request", request).toString(),
                headers = sameOrigin,
                peer = peer
            )
        )

    private fun body(resp: HttpResponse): JSONObject = JSONObject(String(resp.body, Charsets.UTF_8))

    private fun cookieFrom(resp: HttpResponse): String {
        val sc = resp.headers.first { it.first == "Set-Cookie" }.second
        return "tr_sess=" + sc.substringAfter("tr_sess=").substringBefore(";")
    }

    private fun trustCookie(fx: Fixture, peer: String = ip, name: String = "Chrome"): String {
        val r = pairRequest(fx, peer, name)
        assertEquals(202, r.status)
        val request = body(r).getString("request")
        assertTrue(fx.auth.approvePersistent(request).ok)
        val res = pairResult(fx, request, peer)
        assertEquals(200, res.status)
        assertTrue(body(res).getBoolean("ok"))
        assertFalse("pair-result must not advertise a scope", body(res).has("scope"))
        val sc = res.headers.first { it.first == "Set-Cookie" }.second
        assertTrue(sc.contains("Max-Age=31536000"))
        return cookieFrom(res)
    }

    private fun offer(
        fx: Fixture,
        cookie: String,
        headers: Map<String, String> = sameOrigin,
        peer: String = ip,
        bodyObj: JSONObject = offerBody
    ): HttpResponse = fx.router.handle(req("POST", "/api/offer", bodyObj.toString(), cookie, headers, peer))

    private fun sessionHeaders(
        fx: Fixture,
        sid: String,
        extra: Map<String, String> = sameOrigin
    ): Map<String, String> = extra + mapOf(
        "x-tailremote-session" to sid,
        "x-tailremote-session-token" to (fx.sessions.tokens[sid] ?: "")
    )

    // ---------------------------------------------------------------- static shell

    @Test
    fun servesExistingViewerAssetsUnauthenticatedWithSafeHeaders() {
        val fx = fixture()
        val index = fx.router.handle(req("GET", "/"))
        assertEquals(200, index.status)
        assertEquals("text/html; charset=utf-8", index.contentType)
        assertTrue(String(index.body).contains("TailRemote"))
        assertEquals("DENY", index.headers.first { it.first == "X-Frame-Options" }.second)
        assertEquals("frame-ancestors 'none'", index.headers.first { it.first == "Content-Security-Policy" }.second)
        assertEquals("no-cache", index.headers.first { it.first == "Cache-Control" }.second)

        for (path in listOf("/index.html", "/display/main", "/display/abc-def_123")) {
            val r = fx.router.handle(req("GET", path))
            assertEquals(200, r.status)
            assertEquals("text/html; charset=utf-8", r.contentType)
            assertNotNull(r.headers.firstOrNull { it.first == "X-Frame-Options" })
        }
        val js = fx.router.handle(req("GET", "/app.js"))
        assertEquals(200, js.status)
        assertEquals("text/javascript; charset=utf-8", js.contentType)
        assertEquals("no-cache", js.headers.first { it.first == "Cache-Control" }.second)
        assertFalse(js.headers.any { it.first == "X-Frame-Options" })

        val json = fx.router.handle(req("GET", "/i18n/en.json"))
        assertEquals(200, json.status)
        assertEquals("application/json; charset=utf-8", json.contentType)

        for (path in listOf("/missing.js", "/../secret", "/..", "/a/../b", "/a//b", "/display/..", "/img/")) {
            val r = fx.router.handle(req("GET", path))
            assertEquals("path=$path", 404, r.status)
            assertEquals("application/json; charset=utf-8", r.contentType)
            assertEquals("no-store", r.headers.first { it.first == "Cache-Control" }.second)
        }
        // A state-changing method on a static path is not served and not authenticated.
        assertEquals(404, fx.router.handle(req("POST", "/index.html")).status)
    }

    // ---------------------------------------------------------------- auth gate

    @Test
    fun authInfoAndUnauthenticatedErrors() {
        val fx = fixture()
        val info = fx.router.handle(req("GET", "/api/auth-info"))
        assertEquals(200, info.status)
        assertEquals("application/json; charset=utf-8", info.contentType)
        assertEquals("no-store", info.headers.first { it.first == "Cache-Control" }.second)
        val infoBody = body(info)
        assertEquals("device-id", infoBody.getString("deviceId"))
        assertEquals("host-key", infoBody.getString("hostKey"))
        assertEquals("approval", infoBody.getJSONArray("methods").getString(0))
        assertEquals(1, infoBody.getJSONArray("methods").length())

        val unauth = fx.router.handle(req("GET", "/api/status"))
        assertEquals(401, unauth.status)
        val ub = body(unauth)
        assertEquals("Authentication required.", ub.getString("error"))
        assertEquals("auth_required", ub.getString("code"))
        assertTrue(ub.getBoolean("authRequired"))
        assertTrue(ub.getBoolean("approvalRequired"))
        assertFalse(unauth.headers.any { it.first == "Set-Cookie" })

        val bad = fx.router.handle(req("GET", "/api/status", cookie = "tr_sess=deadbeef"))
        assertEquals(401, bad.status)
        val clear = bad.headers.first { it.first == "Set-Cookie" }.second
        assertTrue(clear.startsWith("tr_sess=;"))
        assertTrue(clear.contains("Max-Age=0"))

        val unknown = fx.router.handle(req("GET", "/api/status", cookie = "tr_sess=" + "a".repeat(64)))
        assertEquals(401, unknown.status)
    }

    // ---------------------------------------------------------------- approval

    @Test
    fun approvalFlowPersistentGrantAndSessionLifecycle() {
        val fx = fixture()
        val pr = pairRequest(fx, name = "Chrome on Linux")
        assertEquals(202, pr.status)
        assertEquals("no-store", pr.headers.first { it.first == "Cache-Control" }.second)
        val request = body(pr).getString("request")

        val pending = pairResult(fx, request)
        assertEquals(202, pending.status)
        assertEquals("pending", body(pending).getString("status"))
        assertEquals(1, fx.auth.pendingCount())

        assertTrue(fx.auth.approvePersistent(request).ok)
        val approved = pairResult(fx, request)
        assertEquals(200, approved.status)
        assertTrue(body(approved).getBoolean("ok"))
        assertFalse("pair-result must not advertise a scope", body(approved).has("scope"))
        val sc = approved.headers.first { it.first == "Set-Cookie" }.second
        assertTrue(sc.contains("Path=/"))
        assertTrue(sc.contains("HttpOnly"))
        assertTrue(sc.contains("SameSite=Strict"))
        assertTrue(sc.contains("Secure"))
        assertTrue(sc.contains("Max-Age=31536000"))
        val cookie = cookieFrom(approved)
        // Cookie value is a 64-hex random token, never the request handle or a device id.
        assertTrue(cookie.removePrefix("tr_sess=").matches(Regex("^[0-9a-f]{64}$")))
        assertEquals(0, fx.auth.pendingCount())
        assertEquals(1, fx.auth.deviceCount())

        val status = fx.router.handle(req("GET", "/api/status", cookie = cookie))
        assertEquals(200, status.status)
        assertEquals("android", body(status).getString("platform"))

        val first = offer(fx, cookie)
        assertEquals(200, first.status)
        val sid = body(first).getString("sessionID")
        assertTrue(body(first).getString("sdp").startsWith("v=0"))
        val token = body(first).getString("sessionToken")
        assertEquals(64, token.length)
        assertTrue(token.matches(Regex("^[0-9a-f]{64}$")))
        assertEquals("no-store", first.headers.first { it.first == "Cache-Control" }.second)
        assertEquals("Chrome on Linux", fx.sessions.lastLabel)
        assertEquals(1, fx.sessions.sessions.size)
        // The session is bound to the internal grant id, not to the raw cookie.
        val owner = fx.sessions.sessions[sid]!!
        assertFalse(owner.contains("tr_sess"))
        assertTrue(owner.matches(Regex("^[0-9a-f]{32}$")))

        // Session routes work for the owner (details covered in sessionRoutesEnforceOwnership).
        val sh = sessionHeaders(fx, sid)
        assertEquals(200, fx.router.handle(req("POST", "/api/sessions/$sid/stream", cookie = cookie, headers = sh)).status)
        val audioOk = fx.router.handle(
            req(
                "POST",
                "/api/sessions/$sid/audio",
                JSONObject().put("sdp", "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n").toString(),
                cookie = cookie,
                headers = sh
            )
        )
        assertEquals(200, audioOk.status)
        assertTrue(body(audioOk).getString("sdp").startsWith("v=0"))

        // Session delete requires an authenticated owner + same-origin signal.
        assertEquals(401, fx.router.handle(req("DELETE", "/api/sessions/$sid", headers = sameOrigin)).status)
        assertEquals(
            403,
            fx.router.handle(req("DELETE", "/api/sessions/$sid", cookie = cookie, headers = mapOf("origin" to "https://evil.example"))).status
        )
        val untokened = fx.router.handle(req("DELETE", "/api/sessions/$sid", cookie = cookie, headers = sameOrigin))
        assertEquals(403, untokened.status)
        assertEquals("Reload the viewer to use this action.", body(untokened).getString("error"))
        assertEquals("viewer-reload-required", body(untokened).getString("code"))
        val del = fx.router.handle(req("DELETE", "/api/sessions/$sid", cookie = cookie, headers = sh))
        assertEquals(200, del.status)
        assertTrue(body(del).getBoolean("ok"))
        assertTrue(fx.sessions.sessions.isEmpty())

        // Deleting the session does not remove persistent trust: the same browser may
        // reconnect and open another session without asking to be approved again.
        assertEquals(200, fx.router.handle(req("GET", "/api/status", cookie = cookie)).status)
        val second = offer(fx, cookie)
        assertEquals(200, second.status)
        val sid2 = body(second).getString("sessionID")
        assertTrue(sid2 != sid)
        assertEquals(1, fx.sessions.sessions.size)
        assertEquals(owner, fx.sessions.sessions[sid2])
        assertEquals(1, fx.auth.deviceCount())
    }

    @Test
    fun persistentGrantOffersNeverReplaceItsOtherSessions() {
        val fx = fixture()
        val cookie = trustCookie(fx)
        assertEquals(200, offer(fx, cookie).status)
        assertEquals(200, offer(fx, cookie).status)
        assertEquals(2, fx.sessions.sessions.size)
    }

    @Test
    fun persistentDeviceSurvivesRouterRestartAndAllowsMultipleSessions() {
        val store = MemoryStore()
        val fx = fixture(store = store)
        val cookie = trustCookie(fx, name = "Approved browser")
        val a = offer(fx, cookie)
        assertEquals(200, a.status)
        val b = offer(fx, cookie)
        assertEquals(200, b.status)
        val sidA = body(a).getString("sessionID")
        val sidB = body(b).getString("sessionID")
        assertTrue(sidA != sidB)
        assertEquals(2, fx.sessions.sessions.size)
        assertTrue(fx.sessions.sessions.values.all { it == fx.sessions.sessions.values.first() })
        // Same persistent grant owns both and may delete both.
        assertEquals(200, fx.router.handle(req("DELETE", "/api/sessions/$sidA", cookie = cookie, headers = sessionHeaders(fx, sidA))).status)
        assertEquals(200, fx.router.handle(req("DELETE", "/api/sessions/$sidB", cookie = cookie, headers = sessionHeaders(fx, sidB))).status)
        // Deleting sessions does not remove the persistent grant.
        assertEquals(200, fx.router.handle(req("GET", "/api/status", cookie = cookie)).status)

        // "App restart": new AuthState over the same device store, fresh in-memory grants.
        val fx2 = fixture(store = store)
        assertEquals(200, fx2.router.handle(req("GET", "/api/status", cookie = cookie)).status)
        assertEquals(200, offer(fx2, cookie).status)
        // The persisted device JSON never contains a raw cookie.
        val saved = JSONObject().put("devices", JSONArray(store.devices.map {
            JSONObject().put("cookieSha256", it.cookieSha256).put("id", it.id)
        }))
        assertFalse(saved.toString().contains(cookie.removePrefix("tr_sess=")))
    }

    @Test
    fun revokeDuringInFlightOfferDeletesNewSessionAndDenies() {
        val fx = fixture()
        val cookie = trustCookie(fx)
        val deviceId = fx.auth.deviceViews().single().id
        var revoked: RevokeResult? = null
        // Recreate the verifier's race: authenticate succeeds, then the host revoke removes
        // the grant and runs endSessionsForOwner before the offer inserts its new session;
        // createSession then adds one for the removed grant and the post-create liveness
        // check must tear it down.
        fx.sessions.onCreate = { grantId ->
            revoked = fx.auth.revokeDevice(deviceId)
            fx.sessions.endSessionsForOwner(grantId)
        }
        val res = offer(fx, cookie)
        assertEquals(403, res.status)
        assertEquals("Approval required.", body(res).getString("error"))
        assertEquals(1, revoked!!.grants.size)
        assertEquals(1, fx.sessions.createCalls)
        // The just-created session must be torn down, not left owned by the revoked grant.
        assertTrue("session owned by revoked grant survived", fx.sessions.sessions.isEmpty())
        // Revoke is complete: old cookie dead, further offers denied, no grants left.
        assertEquals(401, fx.router.handle(req("GET", "/api/status", cookie = cookie)).status)
        // Further offers with the revoked cookie are unauthenticated (401), not pending.
        assertEquals(401, offer(fx, cookie).status)
        assertEquals(0, fx.auth.revokeDevice(deviceId).grants.size)
    }

    // ---------------------------------------------------------------- ownership

    @Test
    fun sessionRoutesEnforceOwnershipAndMethod() {
        val fx = fixture()
        val audioBody = JSONObject().put("sdp", "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n").toString()
        val cookieA = trustCookie(fx, peer = ip, name = "A")
        val cookieB = trustCookie(fx, peer = ip2, name = "B")
        val offerA = offer(fx, cookieA, peer = ip)
        assertEquals(200, offerA.status)
        val sid = body(offerA).getString("sessionID")

        // B cannot see, stream, stop or inspect A's session (a supplied token is still A's,
        // so B's grant ownership check fails with viewer-reload-required).
        for ((method, path, headers) in listOf(
            Triple("DELETE", "/api/sessions/$sid", sameOrigin),
            Triple("POST", "/api/sessions/$sid/stream", sameOrigin),
            Triple("POST", "/api/sessions/$sid/audio", sameOrigin),
            Triple("GET", "/api/sessions/$sid/stats", emptyMap())
        )) {
            val r = fx.router.handle(
                req(method, path, cookie = cookieB, headers = sessionHeaders(fx, sid, headers), peer = ip2)
            )
            assertEquals("$method $path", 403, r.status)
            assertEquals("Reload the viewer to use this action.", body(r).getString("error"))
            assertEquals("viewer-reload-required", body(r).getString("code"))
        }
        // A can use all of them.
        val sh = sessionHeaders(fx, sid)
        val stream = fx.router.handle(req("POST", "/api/sessions/$sid/stream", cookie = cookieA, headers = sh))
        assertEquals(200, stream.status)
        assertTrue(body(stream).getBoolean("ok"))
        val audio = fx.router.handle(req("POST", "/api/sessions/$sid/audio", audioBody, cookie = cookieA, headers = sh))
        assertEquals(200, audio.status)
        assertEquals(fx.sessions.audioAnswer, body(audio).getString("sdp"))
        val stats = fx.router.handle(req("GET", "/api/sessions/$sid/stats", cookie = cookieA, headers = sh))
        assertEquals(200, stats.status)
        assertEquals("connected=1;frames=3", body(stats).getString("stats"))
        // Wrong methods for owned routes.
        assertEquals(405, fx.router.handle(req("GET", "/api/sessions/$sid/stream", cookie = cookieA, headers = sh)).status)
        assertEquals(405, fx.router.handle(req("GET", "/api/sessions/$sid/audio", cookie = cookieA, headers = sh)).status)
        assertEquals(405, fx.router.handle(req("POST", "/api/sessions/$sid/stats", cookie = cookieA, headers = sh)).status)
        assertEquals(405, fx.router.handle(req("GET", "/api/sessions/$sid", cookie = cookieA, headers = sh)).status)
        // Unknown sub-route and unknown session.
        assertEquals(404, fx.router.handle(req("GET", "/api/sessions/$sid/bogus", cookie = cookieA, headers = sh)).status)
        val unknown = fx.router.handle(
            req("DELETE", "/api/sessions/" + "0".repeat(32), cookie = cookieA, headers = sameOrigin)
        )
        assertEquals(403, unknown.status)
        assertEquals("viewer-reload-required", body(unknown).getString("code"))
        assertEquals(404, fx.router.handle(req("DELETE", "/api/sessions/bad%2Fid", cookie = cookieA, headers = sameOrigin)).status)
        // Owner delete succeeds, then the session is gone.
        assertEquals(200, fx.router.handle(req("DELETE", "/api/sessions/$sid", cookie = cookieA, headers = sh)).status)
        val afterDelete = fx.router.handle(req("DELETE", "/api/sessions/$sid", cookie = cookieA, headers = sh))
        assertEquals(403, afterDelete.status)
        assertEquals("viewer-reload-required", body(afterDelete).getString("code"))
        assertEquals(200, fx.router.handle(req("GET", "/api/status", cookie = cookieA)).status)
    }

    @Test
    fun sessionTokenBindingRequiresBothExactHeadersBeforeMethodOrOwnership() {
        val fx = fixture()
        val cookie = trustCookie(fx)
        val offered = offer(fx, cookie)
        assertEquals(200, offered.status)
        val sid = body(offered).getString("sessionID")
        val token = body(offered).getString("sessionToken")
        assertTrue(token.matches(Regex("^[0-9a-f]{64}$")))
        assertFalse("token is a per-session secret, not the session id", token == sid)
        val base = mapOf(
            "x-tailremote-session" to sid,
            "x-tailremote-session-token" to token
        )
        fun stats(headers: Map<String, String>, cookieValue: String = cookie, peer: String = ip): HttpResponse =
            fx.router.handle(req("GET", "/api/sessions/$sid/stats", cookie = cookieValue, headers = headers, peer = peer))
        var expected = 0
        fun expectReload(label: String, response: HttpResponse) {
            expected++
            assertEquals(label, 403, response.status)
            assertEquals(label, "Reload the viewer to use this action.", body(response).getString("error"))
            assertEquals(label, "viewer-reload-required", body(response).getString("code"))
            assertEquals(label, expected, fx.reloadDenials.get())
        }

        expectReload("missing both", stats(emptyMap()))
        expectReload("missing token", stats(mapOf("x-tailremote-session" to sid)))
        expectReload("missing session", stats(mapOf("x-tailremote-session-token" to token)))
        expectReload("empty token", stats(base + ("x-tailremote-session-token" to "")))
        expectReload("wrong token", stats(base + ("x-tailremote-session-token" to "f".repeat(64))))
        expectReload("uppercase token", stats(base + ("x-tailremote-session-token" to token.uppercase())))
        expectReload("short token", stats(base + ("x-tailremote-session-token" to token.take(63))))
        expectReload("whitespace token", stats(base + ("x-tailremote-session-token" to token + " ")))
        expectReload("path/header mismatch", stats(base + ("x-tailremote-session" to "0".repeat(32))))

        // Another grant that knows the session id and token still cannot bind to it.
        val cookieB = trustCookie(fx, peer = ip2, name = "Other browser")
        expectReload("foreign grant", stats(base, cookieValue = cookieB, peer = ip2))
        // Binding is checked before the route's method dispatch: a GET on the base route
        // with missing headers is 403 reload-required, not 405.
        val wrongMethod = fx.router.handle(req("GET", "/api/sessions/$sid", cookie = cookie, headers = emptyMap()))
        expectReload("binding before method", wrongMethod)

        // The exact headers work, including case-insensitive HTTP header names.
        assertEquals(200, stats(base).status)
        val upper = mapOf(
            "X-TailRemote-Session" to sid,
            "X-TailRemote-Session-Token" to token
        )
        assertEquals(200, stats(upper).status)
        assertEquals(expected, fx.reloadDenials.get())

        // A closed session's token no longer binds.
        assertTrue(fx.sessions.tokens.containsKey(sid))
        val deleted = fx.router.handle(
            req("DELETE", "/api/sessions/$sid", cookie = cookie, headers = base + sameOrigin)
        )
        assertEquals(200, deleted.status)
        expectReload("closed session", stats(base))
    }

    // ---------------------------------------------------------------- CSRF / origin

    @Test
    fun originAndFetchMetadataRulesForStateChanges() {
        val fx = fixture()
        val cookie = trustCookie(fx)

        // Auth endpoint: an Origin, when present, must match this host (before any state).
        val badPair = fx.router.handle(
            req(
                "POST",
                "/api/pair-request",
                JSONObject().put("name", "Evil").put("platform", "web").toString(),
                headers = mapOf("origin" to "https://evil.example")
            )
        )
        assertEquals(403, badPair.status)
        assertEquals("Open this action from TailRemote.", body(badPair).getString("error"))
        assertEquals(0, fx.auth.pendingCount())

        // Origin without Host cannot be validated.
        val noHost = fx.router.handle(
            HttpRequest(
                "POST", "/api/pair-request",
                "", mapOf("origin" to origin), JSONObject().put("name", "X").put("platform", "web").toString().toByteArray(),
                ip, true
            )
        )
        assertEquals(403, noHost.status)

        // Authenticated offer: Origin mismatch rejected, regardless of Sec-Fetch-Site.
        val wrongOrigin = offer(fx, cookie, headers = mapOf("origin" to "https://evil.example", "sec-fetch-site" to "same-origin"))
        assertEquals(403, wrongOrigin.status)
        assertEquals("Open this action from TailRemote.", body(wrongOrigin).getString("error"))
        // No Origin and no same-origin fetch metadata: rejected.
        assertEquals(403, offer(fx, cookie, headers = emptyMap()).status)
        assertEquals(403, offer(fx, cookie, headers = mapOf("sec-fetch-site" to "cross-site")).status)
        assertEquals(403, offer(fx, cookie, headers = mapOf("sec-fetch-site" to "same-site")).status)
        // No Origin but Sec-Fetch-Site: same-origin is accepted (desktop parity).
        assertEquals(200, offer(fx, cookie, headers = mapOf("sec-fetch-site" to "same-origin")).status)
        // Origin is matched case-insensitively against the Host header.
        val upperHost = mapOf("origin" to origin.uppercase(), "host" to host.uppercase())
        val reqUpper = HttpRequest("POST", "/api/offer", "", upperHost, offerBody.toString().toByteArray(), ip, true)
        val cookieReq = HttpRequest(
            "POST", "/api/offer", "",
            mapOf("host" to host.uppercase(), "origin" to origin.uppercase(), "cookie" to cookie),
            offerBody.toString().toByteArray(), ip, true
        )
        assertEquals(200, fx.router.handle(cookieReq).status)
        assertNotNull(reqUpper)

        // GET requests with a cross-site Origin are not state changes and stay allowed.
        val getStatus = fx.router.handle(req("GET", "/api/status", cookie = cookie, headers = mapOf("origin" to "https://evil.example")))
        assertEquals(200, getStatus.status)

        // A failed CSRF check must not create a session; the same trusted cookie can retry.
        val fx2 = fixture()
        val cookie2 = trustCookie(fx2)
        assertEquals(403, offer(fx2, cookie2, headers = mapOf("origin" to "https://evil.example")).status)
        assertEquals(0, fx2.sessions.createCalls)
        assertEquals(200, offer(fx2, cookie2).status)
        assertEquals(1, fx2.sessions.createCalls)
    }

    // ---------------------------------------------------------------- denial

    @Test
    fun deniedIpGets403OnAuthAndUnauthenticatedApi() {
        val fx = fixture()
        val pr = pairRequest(fx)
        val request = body(pr).getString("request")
        assertTrue(fx.auth.deny(request))

        val result = pairResult(fx, request)
        assertEquals(403, result.status)
        assertTrue(body(result).getBoolean("denied"))
        assertTrue(result.headers.first { it.first == "Set-Cookie" }.second.startsWith("tr_sess=;"))

        val info = fx.router.handle(req("GET", "/api/auth-info"))
        assertEquals(403, info.status)
        assertTrue(body(info).getBoolean("denied"))
        assertFalse(info.headers.any { it.first == "Set-Cookie" })
        assertEquals(403, pairRequest(fx).status)

        // Unauthenticated API access from the denied IP is a denial (not a plain 401).
        val status = fx.router.handle(req("GET", "/api/status", cookie = "tr_sess=" + "a".repeat(64)))
        assertEquals(403, status.status)
        assertTrue(body(status).getBoolean("denied"))
        // Other IPs still see the normal 401/approval flow.
        val other = fx.router.handle(req("GET", "/api/status", peer = ip2))
        assertEquals(401, other.status)
        assertEquals(202, pairRequest(fx, peer = ip2).status)
    }

    @Test
    fun deniedSourcePersistsAcrossRouterRecreationAndClearAllowsFreshRequestWithoutApproval() {
        val store = MemoryStore()
        val fx = fixture(store = store)
        val pr = pairRequest(fx)
        val request = body(pr).getString("request")
        assertTrue(fx.auth.deny(request))
        assertEquals(listOf(ip), fx.auth.deniedViews())
        assertEquals(listOf(ip), store.denied)
        assertEquals(403, pairRequest(fx).status)
        assertEquals(403, fx.router.handle(req("GET", "/api/auth-info")).status)

        // A new HostService/AuthState (or app process) starts over the same persisted store.
        val restarted = fixture(store = store)
        assertEquals(listOf(ip), restarted.auth.deniedViews())
        assertEquals(403, restarted.router.handle(req("GET", "/api/auth-info")).status)
        assertEquals(403, pairRequest(restarted).status)

        val cleared = restarted.auth.clearDenied(ip)
        assertTrue(cleared.removed)
        assertTrue(cleared.persisted)
        assertTrue(store.denied.isEmpty())
        assertEquals(200, restarted.router.handle(req("GET", "/api/auth-info")).status)

        // Clearing the block only lets the source ask again: 202 + pending, no approval.
        val fresh = pairRequest(restarted)
        assertEquals(202, fresh.status)
        val freshRequest = body(fresh).getString("request")
        assertEquals(1, restarted.auth.pendingCount())
        assertEquals(0, restarted.auth.deviceCount())
        val pending = pairResult(restarted, freshRequest)
        assertEquals(202, pending.status)
        assertEquals("pending", body(pending).getString("status"))
        assertFalse(pending.headers.any { it.first == "Set-Cookie" })
        assertEquals(0, restarted.auth.deviceCount())

        // Still removed after another re-creation, and the fresh request is not auto-approved.
        val again = fixture(store = store)
        assertTrue(again.auth.deniedViews().isEmpty())
        assertEquals(202, pairRequest(again).status)
        assertEquals(0, again.auth.deviceCount())
    }

    // ---------------------------------------------------------------- offer validation / errors

    @Test
    fun offerValidationBusyAndFailedNegotiationRetry() {
        val fx = fixture()
        val cookie = trustCookie(fx)
        val badBodies = listOf(
            "not-json",
            "",
            "[]",
            "{}",
            JSONObject().put("sdp", "").toString(),
            JSONObject().put("sdp", 5).toString(),
            JSONObject().put("sdp", "v=0").put("displayID", 7).toString(),
            JSONObject().put("sdp", "v=0").put("displayID", "display-2").toString(),
            JSONObject().put("sdp", "v=0").put("audio", "yes").toString(),
            JSONObject().put("sdp", "x".repeat(Router.MAX_SDP_CHARS + 1)).toString()
        )
        for (raw in badBodies) {
            val r = fx.router.handle(req("POST", "/api/offer", raw, cookie, sameOrigin))
            assertEquals("body=${raw.take(40)}", 400, r.status)
            assertTrue(body(r).has("error"))
        }
        assertEquals(0, fx.sessions.createCalls)

        // Accepted variations: extra fields are ignored, displayID may be omitted, audio may be true.
        val ok1 = fx.router.handle(req("POST", "/api/offer", JSONObject().put("sdp", "v=0").toString(), cookie, sameOrigin))
        assertEquals(200, ok1.status)
        assertEquals(false, fx.sessions.lastAudioFlag)
        val ok2 = fx.router.handle(
            req(
                "POST", "/api/offer",
                JSONObject().put("sdp", "v=0").put("displayID", "main").put("audio", true)
                    .put("fps", 30).put("dataSaver", false).put("maxWidth", 1280).put("preferredCodec", "H264").toString(),
                cookie, sameOrigin
            )
        )
        assertEquals(200, ok2.status)
        assertEquals(true, fx.sessions.lastAudioFlag)

        // Busy policy -> 409; bad negotiation -> 400.
        fx.sessions.busy = true
        val busy = offer(fx, cookie)
        assertEquals(409, busy.status)
        assertEquals("Host is busy.", body(busy).getString("error"))
        fx.sessions.busy = false
        fx.sessions.failOffer = true
        val failed = offer(fx, cookie)
        assertEquals(400, failed.status)
        assertEquals("SDP offer negotiation failed.", body(failed).getString("error"))
        fx.sessions.failOffer = false
        assertEquals(200, offer(fx, cookie).status)
    }

    // ---------------------------------------------------------------- late audio

    @Test
    fun audioRenegotiationEndpoint() {
        val fx = fixture()
        val cookie = trustCookie(fx)
        val created = offer(
            fx,
            cookie,
            bodyObj = JSONObject().put("sdp", "v=0").put("audio", true)
        )
        assertEquals(200, created.status)
        assertEquals(true, fx.sessions.lastAudioFlag)
        val sid = body(created).getString("sessionID")
        val sh = sessionHeaders(fx, sid)
        val valid = JSONObject()
            .put("sdp", "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n")
            .toString()

        // The route keeps the normal auth + same-origin gates and requires POST.
        assertEquals(
            401,
            fx.router.handle(req("POST", "/api/sessions/$sid/audio", valid, headers = sameOrigin)).status
        )
        assertEquals(
            403,
            fx.router.handle(req("POST", "/api/sessions/$sid/audio", valid, cookie = cookie, headers = sameOrigin)).status
        )
        assertEquals(
            405,
            fx.router.handle(req("GET", "/api/sessions/$sid/audio", cookie = cookie, headers = sh)).status
        )

        // Same body/SDP validation and limits as /api/offer.
        for (raw in listOf(
            "",
            "not-json",
            "[]",
            JSONObject().put("sdp", "").toString(),
            JSONObject().put("sdp", 5).toString(),
            JSONObject().put("sdp", "x".repeat(Router.MAX_SDP_CHARS + 1)).toString()
        )) {
            val r = fx.router.handle(req("POST", "/api/sessions/$sid/audio", raw, cookie = cookie, headers = sh))
            assertEquals("body=${raw.take(40)}", 400, r.status)
            assertTrue(body(r).has("error"))
        }
        assertEquals(0, fx.sessions.renegotiateCalls)

        // A successful renegotiation returns the answer SDP (the viewer reads answer.sdp),
        // not an ok-only body, and forwards the exact offer under the internal grant id.
        val ok = fx.router.handle(req("POST", "/api/sessions/$sid/audio", valid, cookie = cookie, headers = sh))
        assertEquals(200, ok.status)
        assertEquals(fx.sessions.audioAnswer, body(ok).getString("sdp"))
        assertFalse(body(ok).has("ok"))
        assertEquals(1, fx.sessions.renegotiateCalls)
        assertEquals(
            JSONObject(valid).getString("sdp"),
            fx.sessions.lastAudioOffer
        )

        // Engine failure -> 400; unavailable capture -> specific 400 the viewer can mute on.
        fx.sessions.failAudio = true
        val failed = fx.router.handle(req("POST", "/api/sessions/$sid/audio", valid, cookie = cookie, headers = sh))
        assertEquals(400, failed.status)
        assertEquals("Audio negotiation failed.", body(failed).getString("error"))
        fx.sessions.failAudio = false
        fx.sessions.audioUnavailable = true
        val unavailable = fx.router.handle(req("POST", "/api/sessions/$sid/audio", valid, cookie = cookie, headers = sh))
        assertEquals(400, unavailable.status)
        assertEquals("Audio capture unavailable.", body(unavailable).getString("error"))
        fx.sessions.audioUnavailable = false

        // Unknown session -> binding failure before method/body validation.
        assertEquals(
            403,
            fx.router.handle(
                req("POST", "/api/sessions/" + "0".repeat(32) + "/audio", valid, cookie, sameOrigin)
            ).status
        )
    }

    // ---------------------------------------------------------------- misc / debug

    @Test
    fun unknownRoutesMethodNotAllowedAndDebugGate() {
        val fx = fixture()
        val cookie = trustCookie(fx)
        val offerResp = offer(fx, cookie)
        val sid = body(offerResp).getString("sessionID")

        assertEquals(404, fx.router.handle(req("GET", "/api/nope", cookie = cookie)).status)
        assertEquals(404, fx.router.handle(req("GET", "/api/auth", cookie = cookie)).status)
        assertEquals(404, fx.router.handle(req("POST", "/api/auth", cookie = cookie, headers = sameOrigin)).status)
        assertEquals(401, fx.router.handle(req("GET", "/api/auth")).status)
        assertEquals(404, fx.router.handle(req("GET", "/api", cookie = cookie)).status)
        assertEquals(401, fx.router.handle(req("GET", "/api")).status)

        val badStatus = fx.router.handle(req("POST", "/api/status", cookie = cookie, headers = sameOrigin))
        assertEquals(405, badStatus.status)
        assertEquals("GET", badStatus.headers.first { it.first == "Allow" }.second)
        val badOffer = fx.router.handle(req("GET", "/api/offer", cookie = cookie))
        assertEquals(405, badOffer.status)
        assertEquals("POST", badOffer.headers.first { it.first == "Allow" }.second)
        val badInfo = fx.router.handle(req("POST", "/api/auth-info", headers = sameOrigin))
        assertEquals(405, badInfo.status)
        assertEquals("GET", badInfo.headers.first { it.first == "Allow" }.second)
        assertEquals(405, fx.router.handle(req("GET", "/api/pair-request")).status)
        assertEquals(405, fx.router.handle(req("GET", "/api/pair-result")).status)
        assertEquals(405, fx.router.handle(req("PUT", "/api/offer", cookie = cookie, headers = sameOrigin)).status)
        assertNotNull(sid)

        // Debug endpoint: absent (404) unless debugEnabled, and unauthenticated when enabled.
        val debugOff = fixture(debug = false, debugPayload = JSONObject().put("offerCount", 7))
        assertEquals(404, debugOff.router.handle(req("GET", "/p0/debug")).status)
        assertEquals(404, debugOff.router.handle(req("POST", "/p0/debug")).status)
        assertEquals(404, debugOff.router.handle(req("GET", "/p0/anything")).status)

        val payload = JSONObject().put("offerCount", 7).put("streamingSessionIds", JSONArray().put("s1"))
        val debugOn = fixture(debug = true, debugPayload = payload)
        val dbg = debugOn.router.handle(req("GET", "/p0/debug"))
        assertEquals(200, dbg.status)
        assertEquals(7, body(dbg).getInt("offerCount"))
        assertEquals("s1", body(dbg).getJSONArray("streamingSessionIds").getString(0))
        assertEquals(404, debugOn.router.handle(req("POST", "/p0/debug")).status)
        assertEquals(404, debugOn.router.handle(req("GET", "/p0/anything")).status)
    }

    @Test
    fun authEndpointBodyAndFailureHandling() {
        val fx = fixture()
        // Malformed/oversized auth bodies are 400 for pair-request; a missing request handle
        // on pair-result is treated as unknown (410) and counts as a failure.
        assertEquals(400, fx.router.handle(req("POST", "/api/pair-request", "not-json", headers = sameOrigin)).status)
        assertEquals(400, fx.router.handle(req("POST", "/api/pair-request", "[]", headers = sameOrigin)).status)
        assertEquals(400, fx.router.handle(req("POST", "/api/pair-request", "", headers = sameOrigin)).status)
        val huge = JSONObject().put("name", "x".repeat(5000)).put("platform", "web").toString()
        assertTrue(huge.length > Router.AUTH_BODY_MAX)
        assertEquals(400, fx.router.handle(req("POST", "/api/pair-request", huge, headers = sameOrigin)).status)
        assertEquals(0, fx.auth.pendingCount())

        val missing = fx.router.handle(req("POST", "/api/pair-result", "not-json", headers = sameOrigin))
        assertEquals(410, missing.status)
        assertEquals("Approval request expired.", body(missing).getString("error"))
        for (i in 0 until 4) {
            assertEquals(410, pairResult(fx, "unknown").status)
        }
        val locked = pairRequest(fx)
        assertEquals(429, locked.status)
        assertEquals("Too many requests.", body(locked).getString("error"))
        assertEquals("60", locked.headers.first { it.first == "Retry-After" }.second)
    }
}
