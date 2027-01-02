package dev.tailremote.host.control

import org.junit.Assert.assertEquals
import org.junit.Test

class ControlLabelsTest {
    @Test
    fun fallbackForNullEmptyAndWhitespaceOnly() {
        assertEquals(ControlLabels.FALLBACK, ControlLabels.sanitize(null))
        assertEquals(ControlLabels.FALLBACK, ControlLabels.sanitize(""))
        assertEquals(ControlLabels.FALLBACK, ControlLabels.sanitize(" \t  "))
        assertEquals(ControlLabels.FALLBACK, ControlLabels.sanitize("\t"))
    }

    @Test
    fun trimsCollapsesSpacesAndTabs() {
        assertEquals("Chrome on Linux", ControlLabels.sanitize("  \t Chrome \t  on \t Linux  "))
        assertEquals("a b", ControlLabels.sanitize("a\t \tb"))
        assertEquals("a b", ControlLabels.sanitize("a \t b"))
        assertEquals("x", ControlLabels.sanitize("\t x \t"))
    }

    @Test
    fun rejectsForbiddenControlsAndFormatCharacters() {
        val forbidden = listOf(
            "\u0000", "\u0001", "\u0008", "\u000A", "\u000B", "\u000C", "\u000D",
            "\u001F", "\u007F", "\u0080", "\u0085", "\u009F",
            "\u200B", "\u200C", "\u200D", "\u202A", "\u202E", "\u2066", "\u2069", "\uFEFF",
            "\u2028", "\u2029"
        )
        for (bad in forbidden) {
            assertEquals("U+%04X".format(bad[0].code), ControlLabels.FALLBACK, ControlLabels.sanitize("ok$bad"))
        }
        // TAB is the one Cc that is allowed; format characters are rejected even with a valid prefix.
        assertEquals("a b", ControlLabels.sanitize("a\u0009b"))
    }

    @Test
    fun rejectsUnpairedSurrogatesAndWholeLabelIsNotTruncatedAroundBadScalar() {
        assertEquals(ControlLabels.FALLBACK, ControlLabels.sanitize("ok\uD83D"))
        assertEquals(ControlLabels.FALLBACK, ControlLabels.sanitize("\uDE00ok"))
        assertEquals(ControlLabels.FALLBACK, ControlLabels.sanitize("a".repeat(64) + "\u0000"))
        assertEquals(ControlLabels.FALLBACK, ControlLabels.sanitize("a".repeat(64) + "\uD83D"))
    }

    @Test
    fun acceptsValidSupplementaryScalarsAndNoNormalization() {
        assertEquals("A😀B", ControlLabels.sanitize("A😀B"))
        val decomposed = "e\u0301"
        assertEquals(decomposed, ControlLabels.sanitize(decomposed))
        assertEquals(2, ControlLabels.sanitize(decomposed).codePointCount(0, 2))
    }

    @Test
    fun truncatesByScalarCountBoundary() {
        assertEquals("a".repeat(64), ControlLabels.sanitize("a".repeat(65)))
        assertEquals("a".repeat(64), ControlLabels.sanitize("a".repeat(64)))
        assertEquals("a".repeat(63), ControlLabels.sanitize("a".repeat(63) + " " + "b"))
    }

    @Test
    fun truncatesByUtf8ByteBoundaryWithoutSplittingScalars() {
        val emoji = "😀"
        assertEquals(emoji.repeat(32), ControlLabels.sanitize(emoji.repeat(33)))
        assertEquals(128, ControlLabels.sanitize(emoji.repeat(33)).toByteArray(Charsets.UTF_8).size)
        // 64 two-byte scalars reach both limits exactly.
        assertEquals("é".repeat(64), ControlLabels.sanitize("é".repeat(65)))
        assertEquals(128, ControlLabels.sanitize("é".repeat(65)).toByteArray(Charsets.UTF_8).size)
        // 62 two-byte scalars + one four-byte scalar = exactly 128 bytes / 63 scalars.
        val exact = "é".repeat(62) + emoji
        assertEquals(exact, ControlLabels.sanitize(exact))
        assertEquals(128, ControlLabels.sanitize(exact).toByteArray(Charsets.UTF_8).size)
        // A following one-byte scalar would exceed 128 bytes and is dropped whole.
        assertEquals(exact, ControlLabels.sanitize(exact + "a"))
        // A three-byte scalar followed by a four-byte scalar can both fit before the byte limit,
        // while the next scalar must be dropped whole.
        val prefix = "é".repeat(60) + "€" + emoji // 120 + 3 + 4 = 127 bytes, 62 scalars
        assertEquals(prefix, ControlLabels.sanitize(prefix + "é"))
    }
}
