package dev.tailremote.host.auth

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom

/** JSON response produced by an auth endpoint (status + body + extra headers). */
data class ApiOutcome(
    val status: Int,
    val body: JSONObject,
    val headers: List<Pair<String, String>> = emptyList()
)

/** Pending browser request shown in the in-app approval UI. */
data class PendingView(
    val request: String,
    val code: String,
    val name: String,
    val platform: String,
    val ip: String,
    val createdAtMs: Long,
    val expiresAtMs: Long
)

/** Trusted device shown in the in-app devices UI (never contains cookie material). */
data class DeviceView(
    val id: String,
    val name: String,
    val platform: String,
    val ip: String,
    val createdAtMs: Long,
    val lastSeenMs: Long
)

data class ApproveResult(
    val ok: Boolean,
    val error: String? = null,
    val deviceId: String? = null
)

/** Result of revoking a trusted device: revoked grant ids + whether the store write succeeded. */
data class RevokeResult(
    val grants: List<String>,
    val persisted: Boolean
)

sealed class AuthCheck {
    data class Allowed(val grantId: String, val once: Boolean, val deviceId: String?) : AuthCheck()
    object Denied : AuthCheck()
    object Unauthorized : AuthCheck()
}

/**
 * In-app approval + device trust state machine, ported from the desktop Direct auth module
 * (`linux/src/host/direct/tr_direct_auth.c`): pending requests, 6-letter display codes,
 * single-use vs persistent ("Always trust") grants, SHA-256-hashed cookie storage, denied
 * IPs, per-IP failure tracking and pair-request rate limiting.
 *
 * Pure Kotlin (no Android imports) so every rule is exercised by JVM unit tests. All public
 * methods are thread-safe; state is serialized on [lock].
 */
class AuthState(
    private val hostKey: String,
    val deviceId: String,
    private val store: DeviceStore,
    private val autoApprove: () -> Boolean = { false },
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val random: SecureRandom = SecureRandom(),
    private val grantInUse: (String) -> Boolean = { false },
    private val log: (String) -> Unit = {}
) {
    companion object {
        const val MAX_DEVICES = 64
        const val MAX_PENDING = 16
        const val MAX_PENDING_PER_IP = 4
        const val PENDING_TTL_MS = 600_000L
        const val PAIR_RATE_MAX = 10
        const val PAIR_RATE_WINDOW_MS = 60_000L
        const val FAIL_MAX = 5
        const val MAX_GRANTS = 64
        const val COOKIE_MAX_AGE = 31_536_000
        const val MAX_DENIED = 64
        const val MAX_RATE = 64
        const val COOKIE_NAME = "tr_sess"
        const val CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ"
        private const val PVOID = 0
        private const val PONCE = 1
        private const val PPERSISTENT = 2
        private const val PDENY = 3
        private val HEX64 = Regex("^[0-9a-f]{64}$")
        private const val HEX = "0123456789abcdef"
    }

    private class Pending(
        val id: String,
        val code: String,
        val name: String,
        val platform: String,
        val ip: String,
        val secure: Boolean,
        val createdAt: Long,
        val expiresAt: Long
    ) {
        var decision: Int = PVOID
        var cookie: String = ""
        var deviceId: String = ""
    }

    private class Grant(
        val id: String,
        val cookie: String,
        val deviceId: String?,
        val once: Boolean,
        val secure: Boolean
    ) {
        var sid: String = ""
    }

    private class FailEntry(var windowStart: Long, var fails: Int = 0)
    private class RateEntry(var windowStart: Long, var count: Int = 0)

    private val lock = Any()
    private val pending = LinkedHashMap<String, Pending>()
    private val grants = ArrayList<Grant>()
    private val devices = ArrayList<DeviceRecord>()
    private val denied = LinkedHashSet<String>()
    private val fails = LinkedHashMap<String, FailEntry>()
    private val rates = LinkedHashMap<String, RateEntry>()
    private val offerPending = HashSet<String>()

    init {
        val loaded = try {
            store.load()
        } catch (_: Throwable) {
            emptyList()
        }
        for (d in loaded) {
            if (d.id.isEmpty() || d.name.isEmpty() || !HEX64.matches(d.cookieSha256)) continue
            if (devices.none { it.id == d.id }) devices.add(d)
        }
    }

    // ------------------------------------------------------------------ auth endpoints

    fun authInfo(peerIp: String, secure: Boolean): ApiOutcome {
        synchronized(lock) {
            reapLocked()
            if (isDeniedLocked(peerIp)) return deniedOutcome(clearCookie = false)
            if (attemptsLocked(peerIp).fails >= FAIL_MAX) return tooMany("Too many requests.", 60)
            val body = JSONObject()
                .put("deviceId", deviceId)
                .put("hostKey", hostKey)
                .put("methods", JSONArray().put("approval"))
            return ApiOutcome(200, body)
        }
    }

    fun pairRequest(body: JSONObject?, peerIp: String, secure: Boolean): ApiOutcome {
        synchronized(lock) {
            reapLocked()
            if (isDeniedLocked(peerIp)) return deniedOutcome(clearCookie = false)
            if (attemptsLocked(peerIp).fails >= FAIL_MAX) return tooMany("Too many requests.", 60)
            val name = validLabel(body?.opt("name"), 128, sanitizeQuotes = true)
                ?: return ApiOutcome(400, err("Bad request."))
            val platform = validLabel(body?.opt("platform"), 32, sanitizeQuotes = false)
                ?: return ApiOutcome(400, err("Bad request."))
            if (pending.values.count { it.decision == PVOID } >= MAX_PENDING) {
                return tooMany("Approval queue is full.", 30)
            }
            if (pending.values.count { it.decision == PVOID && it.ip == peerIp } >= MAX_PENDING_PER_IP) {
                return tooMany("Too many requests.", 60)
            }
            if (!rateAllowLocked(peerIp, consume = false)) return tooMany("Too many requests.", 60)
            if (pending.size >= MAX_PENDING) return tooMany("Approval queue is full.", 30)
            val request = randomHex(32)
            val code = generateCodeLocked() ?: return ApiOutcome(500, err("Internal error."))
            val now = clockMs()
            val p = Pending(request, code, name, platform, peerIp, secure, now, now + PENDING_TTL_MS)
            val auto = autoApprove()
            if (auto) p.decision = PONCE
            pending[request] = p
            rateAllowLocked(peerIp, consume = true)
            log("pair_request request=$request code=$code name=$name platform=$platform autoApprove=$auto peer=$peerIp")
            val out = JSONObject()
                .put("request", request)
                .put("expiresIn", (PENDING_TTL_MS / 1000L).toInt())
                .put("code", code)
            return ApiOutcome(202, out)
        }
    }

    fun pairResult(body: JSONObject?, peerIp: String, secure: Boolean): ApiOutcome {
        synchronized(lock) {
            reapLocked()
            if (isDeniedLocked(peerIp)) {
                // A denied IP is rejected before pending matching; drop its denied pending
                // entries so they do not occupy the approval queue until the TTL (finding J).
                val it = pending.values.iterator()
                while (it.hasNext()) {
                    val p = it.next()
                    if (p.decision == PDENY && p.ip == peerIp) it.remove()
                }
                return deniedOutcome(clearCookie = true)
            }
            val att = attemptsLocked(peerIp)
            if (att.fails >= FAIL_MAX) return tooMany("Too many requests.", 60)
            val request = (body?.opt("request") as? String) ?: ""
            val match = if (request.length == 64) {
                pending.values.firstOrNull { it.id == request && it.ip == peerIp }
            } else {
                null
            }
            if (match == null || match.secure != secure) {
                att.fails++
                return ApiOutcome(410, err("Approval request expired."))
            }
            when (match.decision) {
                PVOID -> return ApiOutcome(202, JSONObject().put("status", "pending"))
                PDENY -> {
                    pending.remove(match.id)
                    match.cookie = ""
                    return deniedOutcome(clearCookie = true)
                }
                PONCE -> {
                    val cookie = randomHex(32)
                    val g = Grant(randomHex(16), cookie, null, once = true, secure = secure)
                    if (!addGrantLocked(g)) return ApiOutcome(500, err("Internal error."))
                    pending.remove(match.id)
                    att.fails = 0
                    log("pair_approved request=${match.id} code=${match.code} name=${match.name} peer=$peerIp scope=once")
                    return ApiOutcome(
                        200,
                        JSONObject().put("ok", true).put("scope", "once"),
                        listOf("Set-Cookie" to cookieHeader(cookie, persistent = false))
                    )
                }
                PPERSISTENT -> {
                    val cookie = match.cookie
                    val devId = match.deviceId
                    if (cookie.isEmpty() || devId.isEmpty()) return ApiOutcome(500, err("Internal error."))
                    if (devices.none { it.id == devId }) return ApiOutcome(500, err("Internal error."))
                    val g = Grant(randomHex(16), cookie, devId, once = false, secure = secure)
                    if (!addGrantLocked(g)) return ApiOutcome(500, err("Internal error."))
                    pending.remove(match.id)
                    match.cookie = ""
                    att.fails = 0
                    log("pair_approved request=${match.id} code=${match.code} name=${match.name} peer=$peerIp scope=persistent")
                    return ApiOutcome(
                        200,
                        JSONObject().put("ok", true).put("scope", "persistent"),
                        listOf("Set-Cookie" to cookieHeader(cookie, persistent = true))
                    )
                }
                else -> return ApiOutcome(500, err("Internal error."))
            }
        }
    }

    /**
     * Validate `tr_sess` cookie. Returns [AuthCheck.Allowed] with the grant identity used to
     * bind sessions, or Unauthorized. First checks in-memory grants (once + persistent),
     * then the persisted device digests (creating a grant, desktop parity).
     */
    fun authenticate(cookieHeader: String?, peerIp: String, secure: Boolean): AuthCheck {
        synchronized(lock) {
            reapLocked()
            val cookie = parseCookie(cookieHeader, COOKIE_NAME) ?: return AuthCheck.Unauthorized
            if (!HEX64.matches(cookie)) return AuthCheck.Unauthorized
            val existing = grants.firstOrNull { it.cookie == cookie }
            if (existing != null) {
                if (existing.secure && !secure) return AuthCheck.Unauthorized
                val did = existing.deviceId
                if (did != null) {
                    if (devices.none { it.id == did }) {
                        grants.remove(existing)
                        return AuthCheck.Unauthorized
                    }
                    touchDeviceLocked(did)
                }
                return AuthCheck.Allowed(existing.id, existing.once, existing.deviceId)
            }
            val digest = sha256Hex(cookie)
            val dev = devices.firstOrNull { it.cookieSha256 == digest } ?: return AuthCheck.Unauthorized
            if (dev.secure && !secure) return AuthCheck.Unauthorized
            val g = Grant(randomHex(16), cookie, dev.id, once = false, secure = secure)
            if (!addGrantLocked(g)) return AuthCheck.Unauthorized
            touchDeviceLocked(dev.id)
            log("cookie_grant device=${dev.id} grant=${g.id} peer=$peerIp")
            return AuthCheck.Allowed(g.id, false, dev.id)
        }
    }

    fun isDenied(peerIp: String): Boolean = synchronized(lock) { isDeniedLocked(peerIp) }

    // ------------------------------------------------------------------ session binding

    /**
     * Reserve the right to create a session for a grant. Single-use grants allow at most one
     * session (and one in-flight offer) at a time; persistent grants are unlimited up to the
     * host session policy. Returns false when the client must be re-approved.
     */
    fun reserveOffer(grantId: String, replaceSid: String? = null): Boolean {
        synchronized(lock) {
            val g = grants.firstOrNull { it.id == grantId } ?: return false
            if (!g.once) return true
            // A single-use grant may replace its own currently bound session (viewer reload
            // before its DELETE lands), but never run a second concurrent session.
            if (g.sid.isNotEmpty() && g.sid != replaceSid) return false
            if (offerPending.contains(grantId)) return false
            offerPending.add(grantId)
            return true
        }
    }

    /**
     * Bind an in-flight offer's new session to its grant. Returns false when the grant no
     * longer exists: it was revoked, or a single-use grant ended because its old session
     * was deleted/reaped while this offer was negotiating. The caller MUST then tear down
     * the just-created session (`SessionManager.deleteSession`) and deny the response.
     *
     * This check closes the revoke/end TOCTOU: a revoke that removes the grant before this
     * call makes bind return false (the caller deletes the new session); a revoke after
     * this call returns true happens before HostService calls `endSessionsForOwner`, which
     * then sees the already-added session and removes it. Lock order stays AuthState-local:
     * the caller invokes this without holding the SessionManager lock.
     */
    fun bindSession(grantId: String, sessionId: String): Boolean {
        synchronized(lock) {
            offerPending.remove(grantId)
            val g = grants.firstOrNull { it.id == grantId } ?: return false
            if (g.once) g.sid = sessionId
            return true
        }
    }

    fun releaseOffer(grantId: String) {
        synchronized(lock) {
            offerPending.remove(grantId)
        }
    }

    /** Called when a session ends; removes a single-use grant bound to that session. */
    fun endSession(grantId: String, sessionId: String) {
        synchronized(lock) {
            offerPending.remove(grantId)
            val it = grants.iterator()
            while (it.hasNext()) {
                val g = it.next()
                if (g.once && g.id == grantId && g.sid == sessionId) {
                    it.remove()
                    return
                }
            }
        }
    }

    // ------------------------------------------------------------------ in-app decisions

    fun pendingViews(): List<PendingView> = synchronized(lock) {
        reapLocked()
        pending.values
            .filter { it.decision == PVOID }
            .sortedBy { it.createdAt }
            .map {
                PendingView(it.id, it.code, it.name, it.platform, it.ip, it.createdAt, it.expiresAt)
            }
    }

    fun pendingCount(): Int = synchronized(lock) {
        reapLocked()
        pending.values.count { it.decision == PVOID }
    }

    fun deviceViews(): List<DeviceView> = synchronized(lock) {
        devices.sortedBy { it.createdAt }.map {
            DeviceView(it.id, it.name, it.platform, it.ip, it.createdAt, it.lastSeen)
        }
    }

    fun deviceCount(): Int = synchronized(lock) { devices.size }

    fun approveOnce(request: String): Boolean {
        synchronized(lock) {
            reapLocked()
            val p = pending[request] ?: return false
            if (p.decision != PVOID) return false
            p.decision = PONCE
            log("pair_decision request=$request decision=once code=${p.code} name=${p.name}")
            return true
        }
    }

    fun approvePersistent(request: String): ApproveResult {
        synchronized(lock) {
            reapLocked()
            val p = pending[request] ?: return ApproveResult(false, "Request expired.")
            if (p.decision != PVOID) return ApproveResult(false, "Request already decided.")
            if (devices.size >= MAX_DEVICES) {
                return ApproveResult(false, "Device limit reached (${MAX_DEVICES}).")
            }
            val now = clockMs()
            val devId = randomHex(16)
            val rawCookie = randomHex(32)
            val digest = sha256Hex(rawCookie)
            val dev = DeviceRecord(
                id = devId,
                name = p.name,
                platform = p.platform,
                cookieSha256 = digest,
                transport = "direct",
                ip = p.ip,
                createdAt = now,
                lastSeen = now,
                secure = p.secure
            )
            devices.add(dev)
            if (!persistLocked()) {
                devices.remove(dev)
                return ApproveResult(false, "Could not save trusted device.")
            }
            p.decision = PPERSISTENT
            p.cookie = rawCookie
            p.deviceId = devId
            log("pair_decision request=$request decision=always code=${p.code} name=${p.name} device=$devId")
            return ApproveResult(true, null, devId)
        }
    }

    fun deny(request: String): Boolean {
        synchronized(lock) {
            reapLocked()
            val p = pending[request] ?: return false
            if (p.decision != PVOID) return false
            p.decision = PDENY
            p.cookie = ""
            addDeniedLocked(p.ip)
            // Finding J: an in-app deny is answered from the denied-IP set, so the pending
            // entry does not need to occupy the approval queue until the TTL.
            pending.remove(request)
            log("pair_decision request=$request decision=deny code=${p.code} name=${p.name} peer=${p.ip}")
            return true
        }
    }

    /**
     * Revoke a trusted device and every grant derived from it. Returns the revoked grant ids
     * and whether the device store write succeeded (finding E: the device is already gone
     * from memory; a failed save means it would come back after a restart, so the UI can
     * tell the user).
     */
    fun revokeDevice(deviceId: String): RevokeResult {
        synchronized(lock) {
            if (devices.none { it.id == deviceId }) return RevokeResult(emptyList(), true)
            devices.removeAll { it.id == deviceId }
            val removed = ArrayList<String>()
            val it = grants.iterator()
            while (it.hasNext()) {
                val g = it.next()
                if (g.deviceId == deviceId) {
                    removed.add(g.id)
                    it.remove()
                }
            }
            val pend = pending.values.iterator()
            while (pend.hasNext()) {
                val p = pend.next()
                if (p.decision == PPERSISTENT && p.deviceId == deviceId) {
                    p.cookie = ""
                    pend.remove()
                }
            }
            val persisted = persistLocked()
            log("device_revoked id=$deviceId grants=${removed.size} persisted=$persisted")
            return RevokeResult(removed, persisted)
        }
    }

    fun isDeniedIp(peerIp: String): Boolean = isDenied(peerIp)

    // ------------------------------------------------------------------ internals

    private fun reapLocked() {
        val now = clockMs()
        var devicesChanged = false
        val it = pending.values.iterator()
        while (it.hasNext()) {
            val p = it.next()
            if (now >= p.expiresAt) {
                if (p.decision == PPERSISTENT && p.deviceId.isNotEmpty()) {
                    if (devices.removeAll { it.id == p.deviceId }) devicesChanged = true
                }
                p.cookie = ""
                it.remove()
            }
        }
        if (devicesChanged) persistLocked()
    }

    private fun isDeniedLocked(peerIp: String): Boolean = peerIp.isNotEmpty() && denied.contains(peerIp)

    private fun addDeniedLocked(peerIp: String) {
        if (peerIp.isEmpty() || denied.contains(peerIp)) return
        while (denied.size >= MAX_DENIED) {
            val first = denied.firstOrNull() ?: break
            denied.remove(first)
        }
        denied.add(peerIp)
    }

    private fun attemptsLocked(peerIp: String): FailEntry {
        val now = clockMs()
        val e = fails[peerIp]
        if (e != null && now - e.windowStart < 60_000L) return e
        val ne = FailEntry(now, 0)
        fails.remove(peerIp)
        if (fails.size >= MAX_RATE) {
            val first = fails.keys.firstOrNull()
            if (first != null) fails.remove(first)
        }
        fails[peerIp] = ne
        return ne
    }

    private fun rateAllowLocked(peerIp: String, consume: Boolean): Boolean {
        val now = clockMs()
        val r = rates[peerIp]
        if (r != null) {
            if (now - r.windowStart >= PAIR_RATE_WINDOW_MS) {
                r.count = 0
                r.windowStart = now
            }
            if (consume) {
                if (r.count >= PAIR_RATE_MAX) return false
                r.count++
                return true
            }
            return r.count < PAIR_RATE_MAX
        }
        if (!consume) return true
        if (rates.size >= MAX_RATE) {
            val first = rates.keys.firstOrNull()
            if (first != null) rates.remove(first)
        }
        rates[peerIp] = RateEntry(now, 1)
        return true
    }

    private fun grantInUseLocked(g: Grant): Boolean {
        if (g.once && g.sid.isNotEmpty()) return true
        if (offerPending.contains(g.id)) return true
        return try {
            grantInUse(g.id)
        } catch (_: Throwable) {
            false
        }
    }

    private fun addGrantLocked(g: Grant): Boolean {
        val it = grants.iterator()
        while (it.hasNext()) {
            val x = it.next()
            val did = x.deviceId
            if (did != null && devices.none { it.id == did }) it.remove()
        }
        if (grants.size >= MAX_GRANTS) {
            val victim = grants.firstOrNull { !grantInUseLocked(it) } ?: return false
            grants.remove(victim)
        }
        grants.add(g)
        return true
    }

    private fun touchDeviceLocked(deviceId: String) {
        val idx = devices.indexOfFirst { it.id == deviceId }
        if (idx < 0) return
        val now = clockMs()
        val d = devices[idx]
        if (now - d.lastSeen < 60_000L) return
        devices[idx] = d.copy(lastSeen = now)
        persistLocked()
    }

    private fun persistLocked(): Boolean {
        return try {
            store.save(ArrayList(devices))
        } catch (_: Throwable) {
            false
        }
    }

    private fun generateCodeLocked(): String? {
        repeat(64) {
            val sb = StringBuilder(6)
            repeat(6) { sb.append(CODE_ALPHABET[random.nextInt(CODE_ALPHABET.length)]) }
            val code = sb.toString()
            if (pending.values.none { it.decision == PVOID && it.code == code }) return code
        }
        return null
    }

    private fun cookieHeader(cookie: String, persistent: Boolean): String {
        val maxAge = if (persistent) "; Max-Age=$COOKIE_MAX_AGE" else ""
        return "$COOKIE_NAME=$cookie; Path=/; HttpOnly; SameSite=Strict$maxAge; Secure"
    }

    private fun clearCookieHeader(): String =
        "$COOKIE_NAME=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Secure"

    private fun deniedOutcome(clearCookie: Boolean): ApiOutcome {
        val headers = if (clearCookie) listOf("Set-Cookie" to clearCookieHeader()) else emptyList()
        return ApiOutcome(403, JSONObject().put("error", "Denied.").put("denied", true), headers)
    }

    private fun tooMany(message: String, retryAfterSec: Int): ApiOutcome =
        ApiOutcome(429, err(message), listOf("Retry-After" to retryAfterSec.toString()))

    private fun err(message: String): JSONObject = JSONObject().put("error", message)

    private fun parseCookie(header: String?, name: String): String? {
        if (header.isNullOrEmpty()) return null
        for (part in header.split(';')) {
            val idx = part.indexOf('=')
            if (idx <= 0) continue
            if (part.substring(0, idx).trim() == name) {
                return part.substring(idx + 1).trim()
            }
        }
        return null
    }

    /**
     * Desktop `valid_label` parity: JSON string, no control characters / invalid UTF-16,
     * trim spaces and tabs, byte length 1..maxBytes, optionally replace double quotes for
     * display. Returns null when invalid.
     */
    private fun validLabel(value: Any?, maxBytes: Int, sanitizeQuotes: Boolean): String? {
        if (value !is String) return null
        for (i in value.indices) {
            val c = value[i]
            if (c.code < 0x20 || c.code == 0x7f) return null
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= value.length || !Character.isLowSurrogate(value[i + 1])) return null
            } else if (Character.isLowSurrogate(c)) {
                if (i == 0 || !Character.isHighSurrogate(value[i - 1])) return null
            }
        }
        var start = 0
        var end = value.length
        while (start < end && (value[start] == ' ' || value[start] == '\t')) start++
        while (end > start && (value[end - 1] == ' ' || value[end - 1] == '\t')) end--
        if (start >= end) return null
        val trimmed = value.substring(start, end)
        val bytes = trimmed.toByteArray(Charsets.UTF_8).size
        if (bytes < 1 || bytes > maxBytes) return null
        return if (sanitizeQuotes) trimmed.replace('"', '\'') else trimmed
    }

    private fun randomHex(bytes: Int): String {
        val b = ByteArray(bytes)
        random.nextBytes(b)
        val sb = StringBuilder(bytes * 2)
        for (x in b) {
            sb.append(HEX[(x.toInt() shr 4) and 0x0f])
            sb.append(HEX[x.toInt() and 0x0f])
        }
        return sb.toString()
    }

    private fun sha256Hex(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append(HEX[(b.toInt() shr 4) and 0x0f])
            sb.append(HEX[b.toInt() and 0x0f])
        }
        return sb.toString()
    }
}
