package dev.tailremote.host.net

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

data class HttpRequest(
    val method: String,
    val path: String,
    val query: String,
    val headers: Map<String, String>,
    val body: ByteArray,
    val peerIp: String,
    val secure: Boolean = true
)

data class HttpResponse(
    val status: Int,
    val contentType: String,
    val body: ByteArray,
    val headers: List<Pair<String, String>> = emptyList()
)

class HttpParseException(val status: Int, message: String) : Exception(message)

/**
 * Strict, bounded HTTP/1.1 request parser for the Direct server: one request per
 * connection, `Content-Length` only, no transfer codings, hard header/body limits.
 * Pure JVM (tested with ByteArrayInputStream).
 */
object HttpParser {
    const val MAX_HEADER_BYTES = 16 * 1024
    const val MAX_BODY_BYTES = 256 * 1024
    private const val MAX_REQUEST_LINE = 8 * 1024
    private val METHOD_TOKEN = Regex("^[A-Z]{1,16}$")

    fun read(
        input: InputStream,
        peerIp: String,
        secure: Boolean = true,
        deadlineMs: Long = 0L,
        nowMs: () -> Long = { System.currentTimeMillis() }
    ): HttpRequest {
        val headerBytes = ByteArrayOutputStream()
        var last4 = 0
        while (true) {
            if (deadlineMs > 0 && nowMs() > deadlineMs) {
                throw HttpParseException(408, "Request timeout.")
            }
            val b = input.read()
            if (b < 0) throw HttpParseException(400, "Incomplete request.")
            headerBytes.write(b)
            if (headerBytes.size() > MAX_HEADER_BYTES) {
                throw HttpParseException(431, "Request headers too large.")
            }
            last4 = (last4 shl 8) or (b and 0xff)
            if (last4 == 0x0d0a0d0a) break
        }
        val headerText = headerBytes.toString("ISO-8859-1")
        val lines = headerText.split("\r\n")
        if (lines.isEmpty() || lines[0].length > MAX_REQUEST_LINE) {
            throw HttpParseException(400, "Malformed request line.")
        }
        val requestLine = lines[0].split(" ")
        if (requestLine.size != 3) throw HttpParseException(400, "Malformed request line.")
        val method = requestLine[0]
        if (!METHOD_TOKEN.matches(method)) throw HttpParseException(400, "Malformed method.")
        val target = requestLine[1]
        val version = requestLine[2]
        if (!target.startsWith("/")) throw HttpParseException(400, "Malformed request target.")
        if (version != "HTTP/1.1" && version != "HTTP/1.0") {
            throw HttpParseException(400, "Unsupported HTTP version.")
        }
        for (c in target) {
            if (c.code < 0x21 || c.code == 0x7f) throw HttpParseException(400, "Malformed request target.")
        }
        val headers = LinkedHashMap<String, String>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) continue
            // Obs-fold continuation lines are not valid HTTP/1.1 (finding C).
            if (line[0] == ' ' || line[0] == '\t') {
                throw HttpParseException(400, "Malformed header.")
            }
            val idx = line.indexOf(':')
            if (idx <= 0) throw HttpParseException(400, "Malformed header.")
            val name = line.substring(0, idx).trim().lowercase()
            if (name.isEmpty() || !name.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }) {
                throw HttpParseException(400, "Malformed header name.")
            }
            val value = line.substring(idx + 1).trim()
            for (c in value) {
                if ((c.code < 0x20 && c.code != 0x09) || c.code == 0x7f) {
                    throw HttpParseException(400, "Malformed header value.")
                }
            }
            val prev = headers[name]
            if (prev != null) {
                if (name == "content-length") throw HttpParseException(400, "Duplicate Content-Length.")
                headers[name] = prev + ", " + value
            } else {
                headers[name] = value
            }
        }
        if (headers.containsKey("transfer-encoding")) {
            throw HttpParseException(400, "Transfer-Encoding is not supported.")
        }
        val rawLength = headers["content-length"]
        val contentLength = if (rawLength == null) {
            0
        } else {
            val v = rawLength.toIntOrNull() ?: throw HttpParseException(400, "Invalid Content-Length.")
            if (v < 0) throw HttpParseException(400, "Invalid Content-Length.")
            if (v > MAX_BODY_BYTES) throw HttpParseException(413, "Request body too large.")
            v
        }
        val body = ByteArray(contentLength)
        var off = 0
        while (off < contentLength) {
            if (deadlineMs > 0 && nowMs() > deadlineMs) {
                throw HttpParseException(408, "Request timeout.")
            }
            val n = input.read(body, off, contentLength - off)
            if (n < 0) throw HttpParseException(400, "Incomplete request body.")
            off += n
        }
        val qIdx = target.indexOf('?')
        val rawPath = if (qIdx >= 0) target.substring(0, qIdx) else target
        val query = if (qIdx >= 0) target.substring(qIdx + 1) else ""
        val path = decodePath(rawPath) ?: throw HttpParseException(400, "Malformed path.")
        return HttpRequest(method, path, query, headers, body, peerIp, secure)
    }

    /** Percent-decode a UTF-8 path; reject malformed escapes, control characters, NUL and invalid UTF-8. */
    fun decodePath(raw: String): String? {
        val out = ByteArrayOutputStream(raw.length)
        var i = 0
        while (i < raw.length) {
            val c = raw[i]
            if (c == '%') {
                if (i + 2 >= raw.length) return null
                val hi = raw[i + 1].digitToIntOrNull(16) ?: return null
                val lo = raw[i + 2].digitToIntOrNull(16) ?: return null
                val v = (hi shl 4) or lo
                if (v < 0x20 || v == 0x7f) return null
                out.write(v)
                i += 3
            } else {
                if (c.code < 0x20 || c.code == 0x7f) return null
                out.write(c.toString().toByteArray(Charsets.UTF_8))
                i++
            }
        }
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        return try {
            decoder.decode(ByteBuffer.wrap(out.toByteArray())).toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }
}
