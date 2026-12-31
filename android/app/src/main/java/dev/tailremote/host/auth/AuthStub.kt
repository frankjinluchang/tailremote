package dev.tailremote.host.auth

import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom

/**
 * P0 approval/auth stub. Real approval is in-app (P1); for the spike the instrumentation
 * sets autoApprove so the viewer's existing approval UI flow can be exercised without a
 * second UI. Grants are session cookies; no remote admin routes exist.
 */
class AuthStub(
    val hostKey: String,
    val deviceId: String,
    private val autoApprove: Boolean
) {
    companion object {
        private const val TAG = "TailRemoteP0"
        private const val CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ"
        private const val COOKIE_NAME = "tr_sess"
        private const val PENDING_TTL_MS = 10 * 60 * 1000L
    }

    data class Outcome(
        val status: Int,
        val body: JSONObject?,
        val headers: List<Pair<String, String>> = emptyList()
    )

    private class Pending(
        val request: String,
        val code: String,
        val name: String,
        val platform: String,
        val createdMs: Long
    ) {
        var approved: Boolean = false
        var denied: Boolean = false
        var cookie: String? = null
    }

    private val lock = Any()
    private val random = SecureRandom()
    private val pending = LinkedHashMap<String, Pending>()
    private val grants = HashSet<String>()

    fun authInfo(): JSONObject {
        val o = JSONObject()
        o.put("deviceId", deviceId)
        o.put("hostKey", hostKey)
        o.put("methods", JSONArray().put("approval"))
        return o
    }

    fun pairRequest(body: JSONObject?, peerIp: String): Outcome {
        val rawName = body?.optString("name", "") ?: ""
        val rawPlatform = body?.optString("platform", "") ?: ""
        val name = if (rawName.isBlank()) "Web viewer" else rawName.take(128)
        val platform = if (rawPlatform.isBlank()) "web" else rawPlatform.take(32)
        synchronized(lock) {
            pruneExpiredLocked()
            val request = randomHex(16)
            var code: String
            do {
                code = randomCode()
            } while (pending.values.any { it.code == code })
            val p = Pending(request, code, name, platform, System.currentTimeMillis())
            if (autoApprove) p.approved = true
            pending[request] = p
            Log.i(
                TAG,
                "P0_STAGE pair_request request=$request code=$code name=$name platform=$platform autoApprove=$autoApprove peer=$peerIp"
            )
            val out = JSONObject()
            out.put("request", request)
            out.put("expiresIn", 600)
            out.put("code", code)
            return Outcome(202, out)
        }
    }

    fun pairResult(body: JSONObject?, peerIp: String): Outcome {
        val request = body?.optString("request", "") ?: ""
        synchronized(lock) {
            pruneExpiredLocked()
            val p = pending[request]
                ?: return Outcome(403, JSONObject().put("error", "Unknown or expired approval request."))
            if (p.denied) return Outcome(403, JSONObject().put("error", "Approval denied."))
            if (!p.approved) {
                return Outcome(202, JSONObject().put("status", "pending"))
            }
            var cookie = p.cookie
            if (cookie == null) {
                cookie = randomHex(32)
                p.cookie = cookie
                grants.add(cookie)
                Log.i(TAG, "P0_STAGE pair_approved request=$request code=${p.code} name=${p.name} peer=$peerIp")
            }
            val headers = listOf(
                "Set-Cookie" to "$COOKIE_NAME=$cookie; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=31536000"
            )
            return Outcome(200, JSONObject().put("status", "approved"), headers)
        }
    }

    fun authorized(cookieHeader: String?): Boolean {
        if (cookieHeader.isNullOrEmpty()) return false
        val cookie = parseCookie(cookieHeader, COOKIE_NAME) ?: return false
        synchronized(lock) {
            return grants.contains(cookie)
        }
    }

    fun grantCount(): Int = synchronized(lock) { grants.size }

    private fun pruneExpiredLocked() {
        val cutoff = System.currentTimeMillis() - PENDING_TTL_MS
        val it = pending.entries.iterator()
        while (it.hasNext()) {
            if (it.next().value.createdMs < cutoff) it.remove()
        }
    }

    private fun parseCookie(header: String, name: String): String? {
        for (part in header.split(';')) {
            val idx = part.indexOf('=')
            if (idx <= 0) continue
            if (part.substring(0, idx).trim() == name) {
                return part.substring(idx + 1).trim()
            }
        }
        return null
    }

    private fun randomHex(bytes: Int): String {
        val b = ByteArray(bytes)
        random.nextBytes(b)
        val sb = StringBuilder(bytes * 2)
        for (x in b) {
            sb.append("0123456789abcdef"[(x.toInt() shr 4) and 0x0f])
            sb.append("0123456789abcdef"[x.toInt() and 0x0f])
        }
        return sb.toString()
    }

    private fun randomCode(): String {
        val sb = StringBuilder(6)
        repeat(6) { sb.append(CODE_ALPHABET[random.nextInt(CODE_ALPHABET.length)]) }
        return sb.toString()
    }
}
