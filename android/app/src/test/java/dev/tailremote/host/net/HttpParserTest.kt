package dev.tailremote.host.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class HttpParserTest {
    private fun parse(raw: String, peer: String = "192.168.1.50", secure: Boolean = true): HttpRequest =
        HttpParser.read(ByteArrayInputStream(raw.toByteArray(Charsets.ISO_8859_1)), peer, secure)

    private fun parseError(raw: String, expectedStatus: Int) {
        try {
            parse(raw)
            throw AssertionError("expected HttpParseException($expectedStatus)")
        } catch (e: HttpParseException) {
            assertEquals(expectedStatus, e.status)
        }
    }

    private fun parseErrorBytes(raw: ByteArray, expectedStatus: Int) {
        try {
            HttpParser.read(ByteArrayInputStream(raw), "127.0.0.1", true)
            throw AssertionError("expected HttpParseException($expectedStatus)")
        } catch (e: HttpParseException) {
            assertEquals(expectedStatus, e.status)
        }
    }

    @Test
    fun parsesGetWithHeadersAndNoBody() {
        val r = parse("GET /api/status HTTP/1.1\r\nHost: phone.local:7444\r\nCookie: tr_sess=abc\r\nX-Test: 1\r\n\r\n")
        assertEquals("GET", r.method)
        assertEquals("/api/status", r.path)
        assertEquals("", r.query)
        assertEquals("phone.local:7444", r.headers["host"])
        assertEquals("tr_sess=abc", r.headers["cookie"])
        assertEquals("1", r.headers["x-test"])
        assertEquals(0, r.body.size)
        assertEquals("192.168.1.50", r.peerIp)
        assertTrue(r.secure)
    }

    @Test
    fun parsesPostBodyQueryAndMergesRepeatedHeaders() {
        val body = "{\"sdp\":\"v=0\"}"
        val r = parse(
            "POST /api/offer?foo=1 HTTP/1.1\r\nHost: h\r\nContent-Length: ${body.length}\r\n" +
                "X-Multi: a\r\nX-Multi: b\r\n\r\n$body"
        )
        assertEquals("POST", r.method)
        assertEquals("/api/offer", r.path)
        assertEquals("foo=1", r.query)
        assertEquals(body, String(r.body))
        assertEquals("a, b", r.headers["x-multi"])
    }

    @Test
    fun decodesPercentEscapesInPathButNotQuery() {
        val r = parse("GET /display/a%20b?x=%20 HTTP/1.1\r\nHost: h\r\n\r\n")
        assertEquals("/display/a b", r.path)
        assertEquals("x=%20", r.query)
        val r2 = parse("GET /a%2Fb HTTP/1.1\r\nHost: h\r\n\r\n")
        assertEquals("/a/b", r2.path)
    }

    @Test
    fun decodePathRejectsMalformedOrControlEscapes() {
        assertEquals("/a/b", HttpParser.decodePath("/a%2Fb"))
        assertEquals("/ünï", HttpParser.decodePath("/%C3%BCn%C3%AF"))
        assertNull(HttpParser.decodePath("/a%zz"))
        assertNull(HttpParser.decodePath("/a%2"))
        assertNull(HttpParser.decodePath("/a%00"))
        assertNull(HttpParser.decodePath("/a%0a"))
        assertNull(HttpParser.decodePath("/a%0D"))
        assertNull(HttpParser.decodePath("/a%7f"))
        assertNull(HttpParser.decodePath("/a\u0001b"))
    }

    @Test
    fun rejectsTransferEncodingAndChunkedBodies() {
        parseError("POST /api/pair-request HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400)
        parseError("POST /api/pair-request HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\nContent-Length: 0\r\n\r\n", 400)
    }

    @Test
    fun rejectsOversizedBodyAndHeaders() {
        parseError("POST /api/offer HTTP/1.1\r\nHost: h\r\nContent-Length: ${HttpParser.MAX_BODY_BYTES + 1}\r\n\r\n", 413)
        parseError("GET / HTTP/1.1\r\nHost: h\r\nX-Pad: ${"a".repeat(HttpParser.MAX_HEADER_BYTES + 10)}\r\n\r\n", 431)
        // Boundary: exactly MAX_BODY is parsed (tested with a small stand-in for the limit's
        // accounting via the error path above; verify a valid body around a normal size).
        val body = "x".repeat(1024)
        val ok = parse("POST /api/offer HTTP/1.1\r\nHost: h\r\nContent-Length: ${body.length}\r\n\r\n$body")
        assertEquals(1024, ok.body.size)
    }

    @Test
    fun rejectsBadRequestLinesAndHeaders() {
        parseError("GET  / HTTP/1.1\r\nHost: h\r\n\r\n", 400) // extra space -> 4 parts
        parseError("get / HTTP/1.1\r\nHost: h\r\n\r\n", 400)
        parseError("GET / HTTP/2.0\r\nHost: h\r\n\r\n", 400)
        parseError("GET http://x/ HTTP/1.1\r\nHost: h\r\n\r\n", 400)
        parseError("GET /a b HTTP/1.1\r\nHost: h\r\n\r\n", 400)
        parseError("GET / HTTP/1.1\r\nBadHeader\r\n\r\n", 400)
        parseError("GET / HTTP/1.1\r\n: emptyname\r\n\r\n", 400)
        parseError("GET / HTTP/1.1\r\nBad Name: x\r\n\r\n", 400)
        parseError("GET / HTTP/1.1\r\nHost: h\r\nContent-Length: -1\r\n\r\n", 400)
        parseError("GET / HTTP/1.1\r\nHost: h\r\nContent-Length: abc\r\n\r\n", 400)
        parseError("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nab", 400) // truncated body
        parseError("GET / HTTP/1.1\r\nHost: h\r\n", 400) // truncated headers
        parseError("GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n", 400)
        parseError("GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n", 400)
        parseError("GET /a%00b HTTP/1.1\r\nHost: h\r\n\r\n", 400)
        parseError("GET /a\u0001b HTTP/1.1\r\nHost: h\r\n\r\n", 400)
        parseErrorBytes(ByteArray(0), 400)
    }

    @Test
    fun acceptsHttp10AndZeroLengthPost() {
        val r = parse("GET / HTTP/1.0\r\nHost: h\r\n\r\n")
        assertEquals("GET", r.method)
        assertEquals("/", r.path)
        val p = parse("POST /api/pair-result HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n")
        assertEquals(0, p.body.size)
        assertEquals("/api/pair-result", p.path)
    }
}
