package dev.tailremote.host.net

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

data class HttpRequest(
    val method: String,
    val path: String,
    val query: String,
    val headers: Map<String, String>,
    val body: ByteArray,
    val peerIp: String
)

data class HttpResponse(
    val status: Int,
    val contentType: String,
    val body: ByteArray,
    val headers: List<Pair<String, String>> = emptyList()
)

/**
 * Minimal HTTPS server for P0: one request per connection (Connection: close), manual
 * HTTP/1.1 parsing with hard limits, platform TLS (Conscrypt) from an SSLContext.
 */
class HttpsServer(
    private val port: Int,
    private val routes: (HttpRequest) -> HttpResponse,
    private val log: (String) -> Unit
) {
    private val pool: ExecutorService = Executors.newFixedThreadPool(8)
    @Volatile private var running = false
    @Volatile private var serverSocket: SSLServerSocket? = null
    @Volatile private var acceptThread: Thread? = null

    fun start(sslContext: SSLContext, onReady: () -> Unit) {
        val ss = sslContext.serverSocketFactory.createServerSocket() as SSLServerSocket
        ss.reuseAddress = true
        ss.bind(InetSocketAddress("0.0.0.0", port), 64)
        try {
            ss.enabledProtocols = arrayOf("TLSv1.2", "TLSv1.3")
        } catch (t: Throwable) {
            log("P0_STAGE tls_protocols_error ${t.javaClass.simpleName}: ${t.message}")
        }
        try {
            ss.needClientAuth = false
        } catch (_: Throwable) {
        }
        serverSocket = ss
        running = true
        val t = Thread({ acceptLoop(ss) }, "p0-https-accept")
        acceptThread = t
        t.start()
        log("P0_STAGE http_ready port=$port")
        onReady()
    }

    fun stop() {
        running = false
        try {
            serverSocket?.close()
        } catch (_: Throwable) {
        }
        serverSocket = null
        try {
            pool.shutdownNow()
        } catch (_: Throwable) {
        }
        try {
            acceptThread?.join(1500)
        } catch (_: Throwable) {
        }
        acceptThread = null
    }

    private fun acceptLoop(ss: SSLServerSocket) {
        while (running) {
            try {
                val socket = ss.accept() as SSLSocket
                try {
                    pool.execute { handle(socket) }
                } catch (t: Throwable) {
                    try {
                        socket.close()
                    } catch (_: Throwable) {
                    }
                }
            } catch (e: SocketException) {
                if (running) log("P0_STAGE accept_error ${e.message}")
            } catch (e: Exception) {
                if (running) log("P0_STAGE accept_error ${e.javaClass.simpleName}: ${e.message}")
            }
        }
    }

    private fun handle(socket: SSLSocket) {
        try {
            socket.soTimeout = 15000
            socket.startHandshake()
            val input = BufferedInputStream(socket.inputStream)
            val request = readRequest(input, socket) ?: return
            val response = try {
                routes(request)
            } catch (t: Throwable) {
                log("P0_STAGE route_error ${t.javaClass.simpleName}: ${t.message}")
                HttpResponse(
                    500,
                    "application/json; charset=utf-8",
                    "{\"error\":\"Internal error.\"}".toByteArray(Charsets.UTF_8)
                )
            }
            log("P0_HTTP ${request.method} ${request.path} -> ${response.status} bytes=${response.body.size}")
            writeResponse(socket.outputStream, response, request.method == "HEAD")
        } catch (e: SocketTimeoutException) {
            log("P0_STAGE connection_timeout")
        } catch (e: Exception) {
            log("P0_STAGE connection_error ${e.javaClass.simpleName}: ${e.message}")
        } finally {
            try {
                socket.close()
            } catch (_: Throwable) {
            }
        }
    }

    private fun readRequest(input: InputStream, socket: Socket): HttpRequest? {
        val headerBytes = ByteArrayOutputStream()
        var last4 = 0
        while (true) {
            val b = input.read()
            if (b < 0) return null
            headerBytes.write(b)
            if (headerBytes.size() > 32768) return null
            last4 = (last4 shl 8) or (b and 0xff)
            if (last4 == 0x0d0a0d0a) break
        }
        val headerText = headerBytes.toString("ISO-8859-1")
        val lines = headerText.split("\r\n")
        if (lines.isEmpty()) return null
        val requestLine = lines[0].split(" ")
        if (requestLine.size < 3) return null
        val method = requestLine[0].uppercase()
        val target = requestLine[1]
        val headers = HashMap<String, String>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) continue
            val idx = line.indexOf(':')
            if (idx <= 0) continue
            val k = line.substring(0, idx).trim().lowercase()
            val v = line.substring(idx + 1).trim()
            headers[k] = if (headers.containsKey(k)) headers[k] + ", " + v else v
        }
        if (headers.containsKey("transfer-encoding")) return null
        val contentLength = headers["content-length"]?.toIntOrNull() ?: 0
        if (contentLength < 0 || contentLength > 262144) return null
        val body = ByteArray(contentLength)
        var off = 0
        while (off < contentLength) {
            val n = input.read(body, off, contentLength - off)
            if (n < 0) return null
            off += n
        }
        val qIdx = target.indexOf('?')
        val path = if (qIdx >= 0) target.substring(0, qIdx) else target
        val query = if (qIdx >= 0) target.substring(qIdx + 1) else ""
        val peerIp = try {
            socket.inetAddress?.hostAddress ?: ""
        } catch (_: Throwable) {
            ""
        }
        return HttpRequest(method, path, query, headers, body, peerIp)
    }

    private fun writeResponse(out: OutputStream, resp: HttpResponse, headOnly: Boolean) {
        val sb = StringBuilder()
        sb.append("HTTP/1.1 ").append(resp.status).append(' ').append(reason(resp.status)).append("\r\n")
        sb.append("Content-Type: ").append(resp.contentType).append("\r\n")
        sb.append("Content-Length: ").append(resp.body.size).append("\r\n")
        sb.append("Connection: close\r\n")
        sb.append("Cache-Control: no-store\r\n")
        sb.append("X-Content-Type-Options: nosniff\r\n")
        for ((k, v) in resp.headers) {
            sb.append(k).append(": ").append(v).append("\r\n")
        }
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
        if (!headOnly) out.write(resp.body)
        out.flush()
    }

    private fun reason(code: Int): String = when (code) {
        200 -> "OK"
        202 -> "Accepted"
        204 -> "No Content"
        400 -> "Bad Request"
        401 -> "Unauthorized"
        403 -> "Forbidden"
        404 -> "Not Found"
        405 -> "Method Not Allowed"
        409 -> "Conflict"
        429 -> "Too Many Requests"
        500 -> "Internal Server Error"
        501 -> "Not Implemented"
        else -> "Status"
    }
}
