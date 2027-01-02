package dev.tailremote.host.net

import dev.tailremote.host.auth.AuthState
import dev.tailremote.host.auth.AuthStoreData
import dev.tailremote.host.auth.DeviceRecord
import dev.tailremote.host.auth.DeviceStore
import dev.tailremote.host.rtc.SessionApi
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/** End-to-end JVM test of the TLS listener + HTTP parser + router (no Android classes). */
class DirectServerTest {
    private class Store : DeviceStore {
        var devices: List<DeviceRecord> = emptyList()
        var denied: List<String> = emptyList()
        override fun load(): AuthStoreData = AuthStoreData(devices, denied)
        override fun save(data: AuthStoreData): Boolean {
            devices = data.devices.toList()
            denied = data.denied.toList()
            return true
        }
    }

    private class Sessions : SessionApi {
        val map = LinkedHashMap<String, String>()
        val tokens = LinkedHashMap<String, String>()
        override fun createSession(
            offerSdp: String,
            ownerGrantId: String,
            audio: Boolean,
            label: String
        ): JSONObject {
            val id = "5".repeat(32)
            val token = id + id
            map[id] = ownerGrantId
            tokens[id] = token
            return JSONObject().put("sessionID", id).put("sdp", "v=0\r\n").put("sessionToken", token)
        }
        override fun renegotiateAudio(sessionId: String, ownerGrantId: String, offerSdp: String): String? =
            if (map[sessionId] == ownerGrantId) "v=0\r\n" else null
        override fun deleteSession(sessionId: String, ownerGrantId: String): Boolean =
            if (map[sessionId] == ownerGrantId) {
                map.remove(sessionId)
                tokens.remove(sessionId)
                true
            } else {
                false
            }
        override fun ownsSession(sessionId: String, ownerGrantId: String): Boolean = map[sessionId] == ownerGrantId
        override fun verifySessionToken(sessionId: String, ownerGrantId: String, token: String): Boolean =
            map[sessionId] == ownerGrantId && tokens[sessionId] == token
        override fun endSessionsForOwner(ownerGrantId: String): Int {
            val n = map.count { it.value == ownerGrantId }
            map.entries.removeAll { it.value == ownerGrantId }
            tokens.keys.removeAll { it !in map }
            return n
        }
        override fun statsFor(sessionId: String): String? = if (map.containsKey(sessionId)) "connected=1" else null
        override fun activeCount(): Int = map.size
        override fun currentStats(): String = "connected=1"
        override fun debugInfo(): JSONObject = JSONObject()
    }

    private val index = "<html>viewer shell</html>".toByteArray()
    private val assets = MemoryAssetSource(mapOf("index.html" to index, "app.js" to "export {}".toByteArray()))
    private val sessions = Sessions()
    private val logs = java.util.Collections.synchronizedList(ArrayList<String>())

    private fun freePort(): Int = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }

    private fun clientContext(): SSLContext {
        val trustAll = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(trustAll), SecureRandom())
        return ctx
    }

    private fun exchange(port: Int, raw: String): String {
        val s = clientContext().socketFactory.createSocket("127.0.0.1", port) as SSLSocket
        try {
            s.soTimeout = 5000
            s.startHandshake()
            s.outputStream.write(raw.toByteArray(Charsets.ISO_8859_1))
            s.outputStream.flush()
            return String(s.inputStream.readBytes(), Charsets.ISO_8859_1)
        } finally {
            try {
                s.close()
            } catch (_: Throwable) {
            }
        }
    }

    private fun header(resp: String, name: String): String? {
        val head = resp.substringBefore("\r\n\r\n").split("\r\n").drop(1)
        for (line in head) {
            val idx = line.indexOf(':')
            if (idx > 0 && line.substring(0, idx).trim().equals(name, ignoreCase = true)) {
                return line.substring(idx + 1).trim()
            }
        }
        return null
    }

    private fun body(resp: String): String = resp.substringAfter("\r\n\r\n", "")
    private fun status(resp: String): Int = resp.lineSequence().first().split(" ")[1].toInt()

    @Test
    fun tlsHttpFlowPairingOfferAndErrorResponses() {
        val port = freePort()
        val identity = TlsIdentityFactory.generate(listOf("127.0.0.1"), listOf("localhost"))
        val auth = AuthState(
            hostKey = identity.hostKey,
            deviceId = "device-id-123",
            store = Store(),
            autoApprove = { true },
            log = { }
        )
        val router = Router(
            assets = assets,
            auth = auth,
            sessions = sessions,
            statusProvider = { JSONObject().put("platform", "android").put("name", "Android test") },
            debugProvider = { JSONObject().put("offerCount", 1) },
            debugEnabled = true
        )
        val server = DirectServer(port, router::handle, { msg -> logs.add(msg) })
        val ready = CountDownLatch(1)
        assertTrue(server.start(TlsIdentityFactory.buildSslContext(identity)) { ready.countDown() })
        assertTrue(ready.await(5, TimeUnit.SECONDS))
        val host = "127.0.0.1:$port"
        val origin = "https://$host"

        try {
            // Static shell.
            val root = exchange(port, "GET / HTTP/1.1\r\nHost: $host\r\n\r\n")
            assertEquals(200, status(root))
            assertEquals("text/html; charset=utf-8", header(root, "Content-Type"))
            assertEquals("no-cache", header(root, "Cache-Control"))
            assertEquals("DENY", header(root, "X-Frame-Options"))
            assertEquals("close", header(root, "Connection"))
            assertEquals("nosniff", header(root, "X-Content-Type-Options"))
            assertEquals("no-referrer", header(root, "Referrer-Policy"))
            assertEquals(String(index, Charsets.ISO_8859_1), body(root))

            // HEAD sends headers with the body's Content-Length but no body.
            val head = exchange(port, "HEAD / HTTP/1.1\r\nHost: $host\r\n\r\n")
            assertEquals(200, status(head))
            assertEquals(index.size.toString(), header(head, "Content-Length"))
            assertEquals("", body(head))

            // Unauthenticated status is 401 with the approval hints.
            val unauth = exchange(port, "GET /api/status HTTP/1.1\r\nHost: $host\r\n\r\n")
            assertEquals(401, status(unauth))
            assertTrue(body(unauth).contains("\"approvalRequired\":true"))

            // Auth info advertises approval and the host key (SPKI pin).
            val info = exchange(port, "GET /api/auth-info HTTP/1.1\r\nHost: $host\r\n\r\n")
            assertEquals(200, status(info))
            assertEquals(identity.hostKey, JSONObject(body(info)).getString("hostKey"))

            // Pair request (auto-approved in this fixture) -> cookie.
            val pairReqBody = JSONObject().put("name", "Chrome").put("platform", "web").toString()
            val pairReq = exchange(
                port,
                "POST /api/pair-request HTTP/1.1\r\nHost: $host\r\nOrigin: $origin\r\nContent-Type: application/json\r\n" +
                    "Content-Length: ${pairReqBody.length}\r\n\r\n$pairReqBody"
            )
            assertEquals(202, status(pairReq))
            val request = JSONObject(body(pairReq)).getString("request")
            val pairResBody = JSONObject().put("request", request).toString()
            val pairRes = exchange(
                port,
                "POST /api/pair-result HTTP/1.1\r\nHost: $host\r\nOrigin: $origin\r\nContent-Length: ${pairResBody.length}\r\n\r\n$pairResBody"
            )
            assertEquals(200, status(pairRes))
            val pairResJson = JSONObject(body(pairRes))
            assertTrue(pairResJson.getBoolean("ok"))
            assertFalse("pair-result must not advertise a scope", pairResJson.has("scope"))
            val setCookie = header(pairRes, "Set-Cookie")!!
            assertTrue(setCookie.contains("HttpOnly"))
            assertTrue(setCookie.contains("SameSite=Strict"))
            assertTrue(setCookie.contains("Secure"))
            assertTrue(setCookie.contains("Max-Age=31536000"))
            val cookie = "tr_sess=" + setCookie.removePrefix("tr_sess=").substringBefore(";")

            // Authenticated status + offer + stream + delete.
            val statusOk = exchange(port, "GET /api/status HTTP/1.1\r\nHost: $host\r\nCookie: $cookie\r\n\r\n")
            assertEquals(200, status(statusOk))
            assertEquals("android", JSONObject(body(statusOk)).getString("platform"))

            val offerBody = JSONObject().put("sdp", "v=0\r\n").put("displayID", "main").put("audio", false).toString()
            val offer = exchange(
                port,
                "POST /api/offer HTTP/1.1\r\nHost: $host\r\nOrigin: $origin\r\nCookie: $cookie\r\n" +
                    "Content-Length: ${offerBody.length}\r\n\r\n$offerBody"
            )
            assertEquals(200, status(offer))
            val offerJson = JSONObject(body(offer))
            val sid = offerJson.getString("sessionID")
            val sessionToken = offerJson.getString("sessionToken")
            assertEquals(64, sessionToken.length)
            assertTrue(sessionToken.matches(Regex("^[0-9a-f]{64}$")))
            assertEquals("no-store", header(offer, "Cache-Control"))
            val bindHeaders = "X-TailRemote-Session: $sid\r\nX-TailRemote-Session-Token: $sessionToken\r\n"
            val stream = exchange(
                port,
                "POST /api/sessions/$sid/stream HTTP/1.1\r\nHost: $host\r\nOrigin: $origin\r\nCookie: $cookie\r\n" +
                    bindHeaders + "Content-Length: 2\r\n\r\n{}"
            )
            assertEquals(200, status(stream))
            val del = exchange(
                port,
                "DELETE /api/sessions/$sid HTTP/1.1\r\nHost: $host\r\nOrigin: $origin\r\nCookie: $cookie\r\n" +
                    bindHeaders + "\r\n"
            )
            assertEquals(200, status(del))
            // Persistent trust survives session deletion: the same cookie can reconnect.
            assertEquals(200, status(exchange(port, "GET /api/status HTTP/1.1\r\nHost: $host\r\nCookie: $cookie\r\n\r\n")))
            val reconnect = exchange(
                port,
                "POST /api/offer HTTP/1.1\r\nHost: $host\r\nOrigin: $origin\r\nCookie: $cookie\r\n" +
                    "Content-Length: ${offerBody.length}\r\n\r\n$offerBody"
            )
            assertEquals(200, status(reconnect))

            // Debug endpoint is served unauthenticated when enabled.
            val dbg = exchange(port, "GET /p0/debug HTTP/1.1\r\nHost: $host\r\n\r\n")
            assertEquals(200, status(dbg))
            assertEquals(1, JSONObject(body(dbg)).getInt("offerCount"))

            // Malformed requests get JSON errors and close the connection.
            val badHeader = exchange(port, "GET / HTTP/1.1\r\nHost: $host\r\nNoColonHere\r\n\r\n")
            assertEquals(400, status(badHeader))
            assertTrue(body(badHeader).contains("Bad request."))
            val chunked = exchange(
                port,
                "POST /api/pair-request HTTP/1.1\r\nHost: $host\r\nOrigin: $origin\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            )
            assertEquals(400, status(chunked))
            val huge = exchange(port, "POST /api/offer HTTP/1.1\r\nHost: $host\r\nContent-Length: ${HttpParser.MAX_BODY_BYTES + 5}\r\n\r\n")
            assertEquals(413, status(huge))
            val badLine = exchange(port, "NONSENSE\r\n\r\n")
            assertEquals(400, status(badLine))

            // CSRF: cross-origin offer is rejected before touching the session manager.
            val cross = exchange(
                port,
                "POST /api/offer HTTP/1.1\r\nHost: $host\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\n\r\n{}"
            )
            assertEquals(403, status(cross))
            assertTrue(body(cross).contains("Open this action from TailRemote."))
        } finally {
            server.stop()
        }
        // Listener is closed after stop().
        var refused = false
        try {
            clientContext().socketFactory.createSocket("127.0.0.1", port).use { }
        } catch (_: ConnectException) {
            refused = true
        } catch (_: Exception) {
            // Some JVM TLS stacks surface a different exception type after close; the
            // important part is that no request is served.
            refused = true
        }
        assertTrue(refused)
        assertFalse(logs.isEmpty())
        assertTrue(logs.any { it.contains("http_ready") })
        assertTrue(logs.any { it.contains("GET /api/status") || it.contains("/api/status") })
    }

    @Test
    fun startAfterStopIsRejected() {
        val port = freePort()
        val identity = TlsIdentityFactory.generate(listOf("127.0.0.1"), listOf("localhost"))
        val server = DirectServer(port, { HttpResponse(200, "text/plain", "ok".toByteArray()) }, { msg -> logs.add(msg) })
        server.stop()
        var readyCalled = false
        val started = server.start(TlsIdentityFactory.buildSslContext(identity)) { readyCalled = true }
        assertFalse(started)
        assertFalse(readyCalled)
        var refused = false
        try {
            Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 1000) }
        } catch (_: Exception) {
            refused = true
        }
        assertTrue(refused)
        assertTrue(logs.any { it.contains("http_start_after_stop") })
    }
}
