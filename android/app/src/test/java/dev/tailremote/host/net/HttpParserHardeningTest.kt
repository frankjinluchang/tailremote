package dev.tailremote.host.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.InputStream

/** Finding C (CTL / obs-fold) and H (total request deadline) parser hardening tests. */
class HttpParserHardeningTest {
    private fun parseError(raw: String, expectedStatus: Int) {
        try {
            HttpParser.read(ByteArrayInputStream(raw.toByteArray(Charsets.ISO_8859_1)), "127.0.0.1", true)
            throw AssertionError("expected HttpParseException($expectedStatus)")
        } catch (e: HttpParseException) {
            assertEquals(expectedStatus, e.status)
        }
    }

    @Test
    fun rejectsObsFoldContinuationLines() {
        parseError("GET / HTTP/1.1\r\nHost: h\r\nX-A: 1\r\n continued: 2\r\n\r\n", 400)
        parseError("GET / HTTP/1.1\r\nHost: h\r\nX-A: 1\r\n\tcontinued: 2\r\n\r\n", 400)
        parseError("GET / HTTP/1.1\r\nHost: h\r\nX-A: 1\r\n  just text\r\n\r\n", 400)
        parseError("GET / HTTP/1.1\r\nHost: h\r\n X-Injected: yes\r\n\r\n", 400)
    }

    @Test
    fun rejectsControlCharactersInHeaderValues() {
        for (ctl in listOf('\u0000', '\u0001', '\u0008', '\u000b', '\u000c', '\u001f', '\u007f')) {
            parseError("GET / HTTP/1.1\r\nHost: h\r\nX-A: a${ctl}b\r\n\r\n", 400)
        }
        // A bare CR/LF inside a header already terminates/shifts lines and is rejected too.
        parseError("GET / HTTP/1.1\r\nHost: h\r\nX-A: a\rb\r\n\r\n", 400)
    }

    @Test
    fun allowsHorizontalTabInsideHeaderValue() {
        val r = HttpParser.read(
            ByteArrayInputStream("GET / HTTP/1.1\r\nHost: h\r\nX-A: a\tb\r\n\r\n".toByteArray(Charsets.ISO_8859_1)),
            "127.0.0.1",
            true
        )
        assertEquals("a\tb", r.headers["x-a"])
    }

    @Test
    fun headerDeadlineFiresWhenHeadersTrickleOrClockPassesDeadline() {
        val complete = "GET / HTTP/1.1\r\nHost: h\r\n\r\n"
        try {
            HttpParser.read(
                ByteArrayInputStream(complete.toByteArray(Charsets.ISO_8859_1)),
                "127.0.0.1",
                true,
                deadlineMs = 1_000L,
                nowMs = { 2_000L }
            )
            throw AssertionError("expected 408")
        } catch (e: HttpParseException) {
            assertEquals(408, e.status)
        }
        // Truncated/trickling headers hit the deadline instead of hanging.
        try {
            HttpParser.read(
                ByteArrayInputStream("GET / HTTP/1.1\r\nHost: h\r\n".toByteArray(Charsets.ISO_8859_1)),
                "127.0.0.1",
                true,
                deadlineMs = 1_000L,
                nowMs = { 1_001L }
            )
            throw AssertionError("expected 408")
        } catch (e: HttpParseException) {
            assertEquals(408, e.status)
        }
    }

    /** InputStream that advances a fake clock once [advanceAt] bytes have been consumed. */
    private class ClockStream(
        private val raw: ByteArray,
        private val clock: LongArray,
        private val advanceAt: Int,
        private val newValue: Long
    ) : InputStream() {
        private var pos = 0
        private fun advance() {
            if (pos >= advanceAt) clock[0] = newValue
        }

        override fun read(): Int {
            if (pos >= raw.size) return -1
            val b = raw[pos].toInt() and 0xff
            pos++
            advance()
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (pos >= raw.size) return -1
            val n = minOf(len, raw.size - pos)
            System.arraycopy(raw, pos, b, off, n)
            pos += n
            advance()
            return n
        }
    }

    @Test
    fun bodyDeadlineFiresBeforeBodyIsRead() {
        val head = "POST /api/offer HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n"
        val raw = (head + "0123456789").toByteArray(Charsets.ISO_8859_1)
        val clock = longArrayOf(0L)
        try {
            HttpParser.read(
                ClockStream(raw, clock, head.length, 10_000L),
                "127.0.0.1",
                true,
                deadlineMs = 5_000L,
                nowMs = { clock[0] }
            )
            throw AssertionError("expected 408")
        } catch (e: HttpParseException) {
            assertEquals(408, e.status)
        }
    }

    @Test
    fun requestCompletingBeforeDeadlineIsAccepted() {
        val head = "POST /api/offer HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n"
        val raw = (head + "abcd").toByteArray(Charsets.ISO_8859_1)
        val clock = longArrayOf(0L)
        // The clock only advances after the whole request was consumed, so every deadline
        // check inside the parser sees a time before the deadline.
        val r = HttpParser.read(
            ClockStream(raw, clock, raw.size + 1, 10_000L),
            "127.0.0.1",
            true,
            deadlineMs = 5_000L,
            nowMs = { clock[0] }
        )
        assertEquals("POST", r.method)
        assertEquals("/api/offer", r.path)
        assertEquals("abcd", String(r.body))
        assertTrue(clock[0] == 0L)
    }

    @Test
    fun deadlineZeroDisablesTimeoutChecking() {
        val r = HttpParser.read(
            ByteArrayInputStream("GET / HTTP/1.1\r\nHost: h\r\n\r\n".toByteArray(Charsets.ISO_8859_1)),
            "127.0.0.1",
            true,
            deadlineMs = 0L,
            nowMs = { Long.MAX_VALUE }
        )
        assertEquals("GET", r.method)
    }
}
