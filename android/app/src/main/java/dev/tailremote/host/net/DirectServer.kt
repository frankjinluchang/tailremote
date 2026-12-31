package dev.tailremote.host.net

import java.io.BufferedInputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

/**
 * Direct HTTPS server: Conscrypt/platform TLS (min TLS 1.2) with a self-signed ECDSA
 * identity, one request per connection (`Connection: close`), hard header/body limits and a
 * bounded worker pool. Pure JVM apart from the SSLContext passed in, so the parser and
 * router are unit-testable without a device.
 */
class DirectServer(
    private val port: Int,
    private val routes: (HttpRequest) -> HttpResponse,
    private val log: (String) -> Unit = {},
    private val maxConnections: Int = 16
) {
    private val pool: ExecutorService = Executors.newFixedThreadPool(maxConnections)
    private val permits = Semaphore(maxConnections)
    private val lifecycle = Any()
    @Volatile private var stopped = false
    @Volatile private var running = false
    @Volatile private var serverSocket: SSLServerSocket? = null
    @Volatile private var acceptThread: Thread? = null

    companion object {
        /** Total deadline for TLS handshake + request headers + body (finding H). */
        const val REQUEST_DEADLINE_MS = 15_000L
    }

    fun start(sslContext: SSLContext, onReady: () -> Unit): Boolean {
        synchronized(lifecycle) {
            if (stopped) {
                log("http_start_after_stop")
                return false
            }
            val ss = sslContext.serverSocketFactory.createServerSocket() as SSLServerSocket
            ss.reuseAddress = true
            ss.bind(InetSocketAddress("0.0.0.0", port), 64)
            try {
                ss.enabledProtocols = arrayOf("TLSv1.2", "TLSv1.3")
            } catch (t: Throwable) {
                log("tls_protocols_error ${t.javaClass.simpleName}: ${t.message}")
                closeServerQuietly(ss)
                return false
            }
            try {
                ss.needClientAuth = false
            } catch (_: Throwable) {
            }
            val ciphersOk = try {
                restrictCiphers(ss)
            } catch (t: Throwable) {
                log("tls_ciphers_error ${t.javaClass.simpleName}: ${t.message}")
                false
            }
            if (!ciphersOk) {
                log("tls_restriction_failed")
                closeServerQuietly(ss)
                return false
            }
            serverSocket = ss
            running = true
            val t = Thread({ acceptLoop(ss) }, "tailremote-https-accept")
            acceptThread = t
            t.start()
        }
        if (stopped) {
            log("http_start_after_stop")
            return false
        }
        log("http_ready port=$port")
        onReady()
        return true
    }

    fun stop() {
        val ss: SSLServerSocket?
        val t: Thread?
        synchronized(lifecycle) {
            stopped = true
            running = false
            ss = serverSocket
            serverSocket = null
            t = acceptThread
            acceptThread = null
        }
        try {
            ss?.close()
        } catch (_: Throwable) {
        }
        try {
            pool.shutdownNow()
        } catch (_: Throwable) {
        }
        try {
            t?.join(1500)
        } catch (_: Throwable) {
        }
    }

    private fun restrictCiphers(ss: SSLServerSocket): Boolean {
        val wanted = listOf(
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256"
        )
        val supported = try {
            ss.supportedCipherSuites.toSet()
        } catch (_: Throwable) {
            emptySet()
        }
        val chosen = wanted.filter { it in supported }
        if (chosen.isNotEmpty()) {
            ss.enabledCipherSuites = chosen.toTypedArray()
            log("tls_ciphers suites=${chosen.size}")
            return true
        }
        log("tls_ciphers none")
        return false
    }

    private fun acceptLoop(ss: SSLServerSocket) {
        while (running) {
            try {
                val socket = ss.accept() as SSLSocket
                if (!permits.tryAcquire()) {
                    log("conn_limit")
                    closeQuietly(socket)
                    continue
                }
                try {
                    pool.execute {
                        try {
                            handle(socket)
                        } finally {
                            permits.release()
                        }
                    }
                } catch (t: Throwable) {
                    permits.release()
                    closeQuietly(socket)
                }
            } catch (e: SocketException) {
                if (running) log("accept_error ${e.message}")
            } catch (e: Exception) {
                if (running) log("accept_error ${e.javaClass.simpleName}: ${e.message}")
            }
        }
    }

    private fun handle(socket: SSLSocket) {
        try {
            val deadline = System.currentTimeMillis() + REQUEST_DEADLINE_MS
            socket.soTimeout = 10_000
            socket.startHandshake()
            val input = BufferedInputStream(socket.inputStream)
            val peerIp = try {
                socket.inetAddress?.hostAddress ?: ""
            } catch (_: Throwable) {
                ""
            }
            val request = try {
                HttpParser.read(input, peerIp, true, deadline)
            } catch (e: HttpParseException) {
                log("parse_error status=${e.status} reason=${e.message}")
                writeResponse(socket.outputStream, errorResponse(e.status), false)
                return
            }
            val response = try {
                routes(request)
            } catch (t: Throwable) {
                log("route_error ${t.javaClass.simpleName}: ${t.message}")
                HttpResponse(
                    500,
                    "application/json; charset=utf-8",
                    "{\"error\":\"Internal error.\"}".toByteArray(Charsets.UTF_8),
                    listOf("Cache-Control" to "no-store")
                )
            }
            log("${request.method} ${request.path} -> ${response.status} bytes=${response.body.size}")
            writeResponse(socket.outputStream, response, request.method == "HEAD")
        } catch (e: SocketTimeoutException) {
            log("connection_timeout")
        } catch (e: Exception) {
            log("connection_error ${e.javaClass.simpleName}: ${e.message}")
        } finally {
            closeQuietly(socket)
        }
    }

    private fun errorResponse(status: Int): HttpResponse {
        val message = when (status) {
            413 -> "Request body too large."
            431 -> "Request headers too large."
            else -> "Bad request."
        }
        val body = org.json.JSONObject().put("error", message).toString().toByteArray(Charsets.UTF_8)
        return HttpResponse(
            status,
            "application/json; charset=utf-8",
            body,
            listOf("Cache-Control" to "no-store")
        )
    }

    private fun writeResponse(out: OutputStream, resp: HttpResponse, headOnly: Boolean) {
        val sb = StringBuilder()
        sb.append("HTTP/1.1 ").append(resp.status).append(' ').append(reason(resp.status)).append("\r\n")
        sb.append("Content-Type: ").append(resp.contentType).append("\r\n")
        sb.append("Content-Length: ").append(resp.body.size).append("\r\n")
        sb.append("Connection: close\r\n")
        sb.append("X-Content-Type-Options: nosniff\r\n")
        sb.append("Referrer-Policy: no-referrer\r\n")
        for ((k, v) in resp.headers) {
            if (k.equals("content-type", true) || k.equals("content-length", true) || k.equals("connection", true)) continue
            sb.append(k).append(": ").append(v).append("\r\n")
        }
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
        if (!headOnly) out.write(resp.body)
        out.flush()
    }

    private fun closeQuietly(socket: java.net.Socket) {
        try {
            socket.close()
        } catch (_: Throwable) {
        }
    }

    private fun closeServerQuietly(socket: SSLServerSocket) {
        try {
            socket.close()
        } catch (_: Throwable) {
        }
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
        408 -> "Request Timeout"
        409 -> "Conflict"
        410 -> "Gone"
        411 -> "Length Required"
        413 -> "Payload Too Large"
        415 -> "Unsupported Media Type"
        429 -> "Too Many Requests"
        431 -> "Request Header Fields Too Large"
        500 -> "Internal Server Error"
        501 -> "Not Implemented"
        503 -> "Service Unavailable"
        else -> "Status"
    }
}
