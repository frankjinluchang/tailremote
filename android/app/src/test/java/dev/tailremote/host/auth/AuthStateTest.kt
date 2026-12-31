package dev.tailremote.host.auth

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AuthStateTest {
    private class FakeStore : DeviceStore {
        var devices: List<DeviceRecord> = emptyList()
        var failSave = false
        var saves = 0
        override fun load(): List<DeviceRecord> = devices
        override fun save(devices: List<DeviceRecord>): Boolean {
            saves++
            if (failSave) return false
            this.devices = devices.toList()
            return true
        }
    }

    private class Clock {
        var now = 1_700_000_000_000L
        fun advance(ms: Long) {
            now += ms
        }
    }

    private val ip = "192.168.1.50"
    private val ip2 = "192.168.1.51"
    private val hostKey = "test-host-key"
    private val deviceId = "test-device-id"

    private fun newAuth(
        store: FakeStore = FakeStore(),
        clock: Clock = Clock(),
        autoApprove: Boolean = false,
        grantInUse: (String) -> Boolean = { false },
        log: (String) -> Unit = {}
    ): Triple<AuthState, FakeStore, Clock> {
        val auth = AuthState(
            hostKey = hostKey,
            deviceId = deviceId,
            store = store,
            autoApprove = { autoApprove },
            clockMs = { clock.now },
            grantInUse = grantInUse,
            log = log
        )
        return Triple(auth, store, clock)
    }

    private fun pairRequest(auth: AuthState, name: String = "Chrome", platform: String = "web", peer: String = ip): ApiOutcome {
        val body = JSONObject().put("name", name).put("platform", platform)
        return auth.pairRequest(body, peer, true)
    }

    private fun requestId(outcome: ApiOutcome): String = outcome.body.getString("request")

    private fun setCookie(outcome: ApiOutcome): String =
        outcome.headers.first { it.first == "Set-Cookie" }.second

    private fun rawCookie(outcome: ApiOutcome): String =
        setCookie(outcome).substringAfter("tr_sess=").substringBefore(";")

    @Test
    fun authInfoAdvertisesApprovalOnly() {
        val (auth, _, _) = newAuth()
        val out = auth.authInfo(ip, true)
        assertEquals(200, out.status)
        assertEquals(deviceId, out.body.getString("deviceId"))
        assertEquals(hostKey, out.body.getString("hostKey"))
        val methods = out.body.getJSONArray("methods")
        assertEquals(1, methods.length())
        assertEquals("approval", methods.getString(0))
    }

    @Test
    fun pairRequestCreatesPendingWithDisplayCodeAndPairResultStaysPending() {
        val (auth, _, _) = newAuth()
        val r = pairRequest(auth, name = "  Chrome on Linux  ")
        assertEquals(202, r.status)
        val request = requestId(r)
        assertEquals(64, request.length)
        assertTrue(request.all { it in '0'..'9' || it in 'a'..'f' })
        val code = r.body.getString("code")
        assertEquals(6, code.length)
        assertTrue(code.all { AuthState.CODE_ALPHABET.contains(it) })
        assertEquals(600, r.body.getInt("expiresIn"))
        assertEquals(1, auth.pendingCount())
        val views = auth.pendingViews()
        assertEquals(1, views.size)
        assertEquals(request, views[0].request)
        assertEquals("Chrome on Linux", views[0].name)
        assertEquals("web", views[0].platform)
        assertEquals(ip, views[0].ip)

        val pending = auth.pairResult(JSONObject().put("request", request), ip, true)
        assertEquals(202, pending.status)
        assertEquals("pending", pending.body.getString("status"))
        assertTrue(auth.authenticate("tr_sess=" + "a".repeat(64), ip, true) is AuthCheck.Unauthorized)
    }

    @Test
    fun allowOnceIssuesSingleUseCookieBoundToOneSession() {
        val (auth, _, _) = newAuth()
        val request = requestId(pairRequest(auth))
        assertTrue(auth.approveOnce(request))
        assertFalse(auth.approveOnce(request))
        assertEquals(0, auth.pendingCount())
        val result = auth.pairResult(JSONObject().put("request", request), ip, true)
        assertEquals(200, result.status)
        assertEquals("once", result.body.getString("scope"))
        val header = setCookie(result)
        assertTrue(header.startsWith("tr_sess="))
        assertTrue(header.contains("Path=/"))
        assertTrue(header.contains("HttpOnly"))
        assertTrue(header.contains("SameSite=Strict"))
        assertTrue(header.contains("Secure"))
        assertFalse(header.contains("Max-Age"))
        val cookie = rawCookie(result)
        assertEquals(64, cookie.length)

        val check = auth.authenticate("tr_sess=$cookie", ip, true)
        assertTrue(check is AuthCheck.Allowed)
        val grant = check as AuthCheck.Allowed
        assertTrue(grant.once)
        assertNull(grant.deviceId)

        assertTrue(auth.reserveOffer(grant.grantId))
        assertFalse(auth.reserveOffer(grant.grantId))
        auth.releaseOffer(grant.grantId)
        assertTrue(auth.reserveOffer(grant.grantId))
        assertTrue(auth.bindSession(grant.grantId, "sid-1"))
        assertFalse(auth.reserveOffer(grant.grantId))

        auth.endSession(grant.grantId, "sid-1")
        assertTrue(auth.authenticate("tr_sess=$cookie", ip, true) is AuthCheck.Unauthorized)
        assertFalse(auth.reserveOffer(grant.grantId))
    }

    @Test
    fun onceGrantMayReplaceItsOwnSessionButNotAnother() {
        val (auth, _, _) = newAuth()
        val request = requestId(pairRequest(auth))
        assertTrue(auth.approveOnce(request))
        val cookie = rawCookie(auth.pairResult(JSONObject().put("request", request), ip, true))
        val g = auth.authenticate("tr_sess=$cookie", ip, true) as AuthCheck.Allowed
        assertTrue(auth.reserveOffer(g.grantId, null))
        assertTrue(auth.bindSession(g.grantId, "sid-1"))
        // Re-offer with the same grant while bound to sid-1: allowed only when it names
        // its own current session to replace.
        assertFalse(auth.reserveOffer(g.grantId, null))
        assertFalse(auth.reserveOffer(g.grantId, "other-sid"))
        assertTrue(auth.reserveOffer(g.grantId, "sid-1"))
        assertTrue(auth.bindSession(g.grantId, "sid-2"))
        // The old session ending must not remove the grant that now owns sid-2.
        auth.endSession(g.grantId, "sid-1")
        assertTrue(auth.authenticate("tr_sess=$cookie", ip, true) is AuthCheck.Allowed)
        assertFalse(auth.reserveOffer(g.grantId, null))
        assertTrue(auth.reserveOffer(g.grantId, "sid-2"))
    }

    @Test
    fun bindSessionFailsWhenPersistentGrantIsRevokedBetweenReserveAndBind() {
        val (auth, _, _) = newAuth()
        val req = requestId(pairRequest(auth, name = "A"))
        val devId = auth.approvePersistent(req).deviceId!!
        val cookie = rawCookie(auth.pairResult(JSONObject().put("request", req), ip, true))
        val g = auth.authenticate("tr_sess=$cookie", ip, true) as AuthCheck.Allowed
        assertTrue(auth.reserveOffer(g.grantId))
        // Host revoke completes while the offer is in flight: the grant is gone before
        // bind. bindSession must report that so the caller tears down the new session.
        val rev = auth.revokeDevice(devId)
        assertEquals(listOf(g.grantId), rev.grants)
        assertFalse("bindSession must report the grant is gone", auth.bindSession(g.grantId, "sid-late"))
        assertTrue(auth.authenticate("tr_sess=$cookie", ip, true) is AuthCheck.Unauthorized)
    }

    @Test
    fun bindSessionFailsWhenSingleUseGrantEndsDuringReloadOffer() {
        val (auth, _, _) = newAuth()
        val req = requestId(pairRequest(auth))
        assertTrue(auth.approveOnce(req))
        val cookie = rawCookie(auth.pairResult(JSONObject().put("request", req), ip, true))
        val g = auth.authenticate("tr_sess=$cookie", ip, true) as AuthCheck.Allowed
        assertTrue(auth.reserveOffer(g.grantId, null))
        assertTrue(auth.bindSession(g.grantId, "sid-1"))
        // Reload in flight: reserve replaces sid-1, then the old session ends (DELETE) and
        // removes the single-use grant before the new session can be bound.
        assertTrue(auth.reserveOffer(g.grantId, "sid-1"))
        auth.endSession(g.grantId, "sid-1")
        assertFalse("bindSession must report the single-use grant is gone", auth.bindSession(g.grantId, "sid-2"))
        assertTrue(auth.authenticate("tr_sess=$cookie", ip, true) is AuthCheck.Unauthorized)
    }

    @Test
    fun persistentCookieIsStoredHashedAndSurvivesRestart() {
        val store = FakeStore()
        val clock = Clock()
        val (auth, _, _) = newAuth(store, clock)
        val request = requestId(pairRequest(auth))
        val approved = auth.approvePersistent(request)
        assertTrue(approved.ok)
        assertNotNull(approved.deviceId)
        assertEquals(0, auth.pendingCount())
        assertEquals(1, auth.deviceCount())
        val stored = store.devices.single()
        assertEquals(approved.deviceId, stored.id)
        assertEquals("Chrome", stored.name)
        assertEquals("web", stored.platform)
        assertEquals(ip, stored.ip)
        assertTrue(stored.secure)
        assertEquals(64, stored.cookieSha256.length)
        assertTrue(stored.cookieSha256.all { it in '0'..'9' || it in 'a'..'f' })

        val result = auth.pairResult(JSONObject().put("request", request), ip, true)
        assertEquals(200, result.status)
        assertEquals("persistent", result.body.getString("scope"))
        val header = setCookie(result)
        assertTrue(header.contains("Max-Age=31536000"))
        assertTrue(header.contains("SameSite=Strict"))
        assertTrue(header.contains("HttpOnly"))
        val cookie = rawCookie(result)
        assertNotEquals(stored.cookieSha256, cookie)
        assertEquals(0, auth.pendingCount())

        val (restarted, _, _) = newAuth(store, clock)
        assertTrue(restarted.authenticate("tr_sess=$cookie", ip, true) is AuthCheck.Allowed)
        val g1 = restarted.authenticate("tr_sess=$cookie", ip, true) as AuthCheck.Allowed
        assertFalse(g1.once)
        assertTrue(restarted.reserveOffer(g1.grantId))
        assertTrue(restarted.bindSession(g1.grantId, "sid-a"))
        assertTrue(restarted.reserveOffer(g1.grantId))
        assertTrue(restarted.bindSession(g1.grantId, "sid-b"))
        restarted.endSession(g1.grantId, "sid-a")
        assertTrue(restarted.authenticate("tr_sess=$cookie", ip, true) is AuthCheck.Allowed)
        assertTrue(restarted.authenticate("tr_sess=deadbeef", ip, true) is AuthCheck.Unauthorized)
        assertTrue(restarted.authenticate("tr_sess=" + "0".repeat(64), ip, true) is AuthCheck.Unauthorized)
        assertTrue(restarted.authenticate("tr_sess=$cookie", ip, false) is AuthCheck.Unauthorized)
        assertTrue(restarted.authenticate("theme=dark; tr_sess=$cookie; other=1", ip, true) is AuthCheck.Allowed)
    }

    @Test
    fun pendingDeviceIsRemovedOnExpiryAndIfPairResultNeverDelivered() {
        val store = FakeStore()
        val clock = Clock()
        val (auth, _, _) = newAuth(store, clock)
        val request = requestId(pairRequest(auth))
        assertTrue(auth.approvePersistent(request).ok)
        assertEquals(1, auth.deviceCount())
        clock.advance(AuthState.PENDING_TTL_MS + 1)
        val late = auth.pairResult(JSONObject().put("request", request), ip, true)
        assertEquals(410, late.status)
        assertEquals(0, auth.deviceCount())
        assertTrue(store.devices.isEmpty())
        assertEquals(0, auth.pendingCount())
    }

    @Test
    fun revokeDeviceReportsPersistFailureButStillRevokesInMemory() {
        val store = FakeStore()
        val (auth, _, _) = newAuth(store)
        val req = requestId(pairRequest(auth, name = "A"))
        val dev = auth.approvePersistent(req).deviceId!!
        val cookie = rawCookie(auth.pairResult(JSONObject().put("request", req), ip, true))
        store.failSave = true
        val r = auth.revokeDevice(dev)
        assertEquals(1, r.grants.size)
        assertFalse(r.persisted)
        // In-memory revocation is immediate and complete even when the store write failed.
        assertEquals(0, auth.deviceCount())
        assertTrue(auth.authenticate("tr_sess=$cookie", ip, true) is AuthCheck.Unauthorized)
    }

    @Test
    fun deniedPendingEntriesDoNotOccupyApprovalQueue() {
        val (auth, _, _) = newAuth(FakeStore())
        // 16 different IPs each get one request denied; a denied pending entry must not
        // keep occupying one of the 16 queue slots until its TTL (finding J).
        for (i in 0 until 16) {
            val peer = "10.0.0.$i"
            val req = requestId(pairRequest(auth, name = "R$i", peer = peer))
            assertTrue(auth.deny(req))
            assertEquals(0, auth.pendingCount())
        }
        // The denied IP is still rejected at pair-result (from the denied-IP set).
        val denied = auth.pairResult(JSONObject().put("request", "0".repeat(32)), "10.0.0.0", true)
        assertEquals(403, denied.status)
        // And the queue is empty, so a fresh IP can enqueue immediately.
        val other = pairRequest(auth, name = "Other", peer = ip2)
        assertEquals(202, other.status)
        assertEquals(1, auth.pendingCount())
    }

    @Test
    fun denyBlocksIpForAllAuthEndpointsAndClearsCookie() {
        val (auth, _, _) = newAuth()
        val request = requestId(pairRequest(auth))
        assertTrue(auth.deny(request))
        assertFalse(auth.deny(request))
        assertEquals(0, auth.pendingCount())

        val denied = auth.pairResult(JSONObject().put("request", request), ip, true)
        assertEquals(403, denied.status)
        assertTrue(denied.body.getBoolean("denied"))
        val clear = setCookie(denied)
        assertTrue(clear.startsWith("tr_sess=;"))
        assertTrue(clear.contains("Max-Age=0"))

        val info = auth.authInfo(ip, true)
        assertEquals(403, info.status)
        assertFalse(info.headers.any { it.first == "Set-Cookie" })
        val again = pairRequest(auth, peer = ip)
        assertEquals(403, again.status)
        assertTrue(again.body.getBoolean("denied"))

        val other = pairRequest(auth, peer = ip2)
        assertEquals(202, other.status)
    }

    @Test
    fun expiredAndUnknownRequestsReturn410AndLockOutAfterFiveFailures() {
        val clock = Clock()
        val (auth, _, _) = newAuth(clock = clock)
        for (i in 0 until 4) {
            val out = auth.pairResult(JSONObject().put("request", "f".repeat(64)), ip, true)
            assertEquals(410, out.status)
            assertEquals("Approval request expired.", out.body.getString("error"))
        }
        assertEquals(410, auth.pairResult(JSONObject().put("request", "f".repeat(64)), ip, true).status)
        val locked = auth.authInfo(ip, true)
        assertEquals(429, locked.status)
        assertEquals("60", locked.headers.first { it.first == "Retry-After" }.second)
        val reqLocked = pairRequest(auth)
        assertEquals(429, reqLocked.status)
        assertEquals("60", reqLocked.headers.first { it.first == "Retry-After" }.second)
        assertEquals(202, pairRequest(auth, peer = ip2).status)

        clock.advance(61_000)
        val created = pairRequest(auth)
        assertEquals(202, created.status)
        val request = requestId(created)
        clock.advance(AuthState.PENDING_TTL_MS + 1)
        assertEquals(410, auth.pairResult(JSONObject().put("request", request), ip, true).status)
    }

    @Test
    fun pairRequestLimitsPerIpQueueAndRate() {
        val (auth, _, _) = newAuth()
        repeat(4) { assertEquals(202, pairRequest(auth).status) }
        val fifth = pairRequest(auth)
        assertEquals(429, fifth.status)
        assertEquals("Too many requests.", fifth.body.getString("error"))
        assertEquals("60", fifth.headers.first { it.first == "Retry-After" }.second)

        for (i in 0 until 12) {
            assertEquals(202, pairRequest(auth, peer = "10.0.0.$i").status)
        }
        val full = pairRequest(auth, peer = "10.0.1.1")
        assertEquals(429, full.status)
        assertEquals("Approval queue is full.", full.body.getString("error"))
        assertEquals("30", full.headers.first { it.first == "Retry-After" }.second)

        val (auth2, _, _) = newAuth(clock = Clock())
        repeat(10) {
            val r = pairRequest(auth2, peer = ip2)
            assertEquals(202, r.status)
            assertTrue(auth2.approvePersistent(requestId(r)).ok)
            assertEquals(200, auth2.pairResult(JSONObject().put("request", requestId(r)), ip2, true).status)
        }
        val over = pairRequest(auth2, peer = ip2)
        assertEquals(429, over.status)
        assertEquals("Too many requests.", over.body.getString("error"))
        assertEquals("60", over.headers.first { it.first == "Retry-After" }.second)
    }

    @Test
    fun labelsAreValidatedAndNameQuotesSanitized() {
        val (auth, _, _) = newAuth()
        fun raw(name: Any?, platform: Any?): ApiOutcome {
            val body = JSONObject()
            if (name != null) body.put("name", name)
            if (platform != null) body.put("platform", platform)
            return auth.pairRequest(body, ip, true)
        }
        assertEquals(400, raw(null, "web").status)
        assertEquals(400, raw("", "web").status)
        assertEquals(400, raw("   ", "web").status)
        assertEquals(400, raw("Chrome", null).status)
        assertEquals(400, raw("Chrome", "").status)
        assertEquals(400, raw(123, "web").status)
        assertEquals(400, raw("Chrome", 5).status)
        assertEquals(400, raw("bad\u0000name", "web").status)
        assertEquals(400, raw("bad\nname", "web").status)
        assertEquals(400, raw("x".repeat(129), "web").status)
        assertEquals(400, raw("Chrome", "p".repeat(33)).status)
        assertEquals(0, auth.pendingCount())

        val ok = raw("  A \"quoted\" name  ", "browser \"x\"")
        assertEquals(202, ok.status)
        val ok2 = raw("  Plain  ", "web")
        assertEquals(202, ok2.status)
        val views = auth.pendingViews()
        assertEquals(2, views.size)
        assertEquals("A 'quoted' name", views[0].name)
        assertEquals("browser \"x\"", views[0].platform)
        assertEquals("Plain", views[1].name)
    }

    @Test
    fun deviceLimitIs64AndFailedSaveRollsBack() {
        val (auth, _, _) = newAuth(FakeStore())
        for (i in 0 until 64) {
            val ipI = "10.0.1.$i"
            val r = pairRequest(auth, peer = ipI)
            assertEquals(202, r.status)
            val req = requestId(r)
            assertTrue(auth.approvePersistent(req).ok)
            // Deliver the cookie so the pending slot is released (desktop behavior).
            assertEquals(200, auth.pairResult(JSONObject().put("request", req), ipI, true).status)
        }
        assertEquals(64, auth.deviceCount())
        val overflow = pairRequest(auth, peer = ip)
        assertEquals(202, overflow.status)
        val refused = auth.approvePersistent(requestId(overflow))
        assertFalse(refused.ok)
        assertTrue(refused.error!!.contains("Device limit"))
        assertEquals(64, auth.deviceCount())
        assertEquals(1, auth.pendingCount())

        val store2 = FakeStore()
        val (auth2, _, _) = newAuth(store2)
        val r = pairRequest(auth2, peer = ip)
        store2.failSave = true
        val failed = auth2.approvePersistent(requestId(r))
        assertFalse(failed.ok)
        assertEquals(0, auth2.deviceCount())
        assertEquals(1, auth2.pendingCount())
        assertTrue(store2.devices.isEmpty())
        store2.failSave = false
        assertTrue(auth2.approvePersistent(requestId(r)).ok)
        assertEquals(1, auth2.deviceCount())
    }

    @Test
    fun revokeDeviceRemovesGrantsPendingAndStoreEntries() {
        val store = FakeStore()
        val (auth, _, _) = newAuth(store)
        val reqA = requestId(pairRequest(auth, name = "A"))
        val devA = auth.approvePersistent(reqA).deviceId!!
        val cookieA = rawCookie(auth.pairResult(JSONObject().put("request", reqA), ip, true))
        val reqB = requestId(pairRequest(auth, name = "B"))
        val devB = auth.approvePersistent(reqB).deviceId!!
        assertEquals(2, auth.deviceCount())
        val cookieB = rawCookie(auth.pairResult(JSONObject().put("request", reqB), ip, true))

        val revA = auth.revokeDevice(devA)
        assertTrue(revA.persisted)
        assertEquals(1, revA.grants.size)
        assertEquals(1, auth.deviceCount())
        assertTrue(auth.authenticate("tr_sess=$cookieA", ip, true) is AuthCheck.Unauthorized)
        assertTrue(auth.authenticate("tr_sess=$cookieB", ip, true) is AuthCheck.Allowed)
        assertEquals(1, store.devices.size)
        assertEquals(devB, store.devices[0].id)

        val revB = auth.revokeDevice(devB)
        assertTrue(revB.grants.isNotEmpty())
        assertTrue(revB.persisted)
        assertTrue(auth.authenticate("tr_sess=$cookieB", ip, true) is AuthCheck.Unauthorized)
        assertEquals(0, auth.deviceCount())
        assertTrue(store.devices.isEmpty())

        val reqC = requestId(pairRequest(auth, name = "C"))
        val devC = auth.approvePersistent(reqC).deviceId!!
        assertEquals(1, auth.deviceCount())
        val revC = auth.revokeDevice(devC)
        assertTrue(revC.grants.isEmpty())
        assertTrue(revC.persisted)
        assertEquals(0, auth.deviceCount())
        assertEquals(0, auth.pendingCount())
        assertEquals(410, auth.pairResult(JSONObject().put("request", reqC), ip, true).status)
    }

    @Test
    fun autoApproveHookMarksRequestsAsOnceOnly() {
        val (auth, _, _) = newAuth(autoApprove = true)
        val r = pairRequest(auth)
        assertEquals(202, r.status)
        assertEquals(0, auth.pendingCount())
        val result = auth.pairResult(JSONObject().put("request", requestId(r)), ip, true)
        assertEquals(200, result.status)
        assertEquals("once", result.body.getString("scope"))
        assertFalse(setCookie(result).contains("Max-Age"))
        assertEquals(0, auth.deviceCount())
    }

    @Test
    fun grantInUseIsConsultedWhenEvictingGrants() {
        val (auth, _, _) = newAuth(FakeStore(), Clock(), grantInUse = { true })
        val r = requestId(pairRequest(auth))
        assertTrue(auth.approvePersistent(r).ok)
        val c2 = rawCookie(auth.pairResult(JSONObject().put("request", r), ip, true))
        val g2 = auth.authenticate("tr_sess=$c2", ip, true) as AuthCheck.Allowed
        assertTrue(auth.reserveOffer(g2.grantId))
        assertEquals("Chrome", auth.deviceViews().single().name)
    }
}
