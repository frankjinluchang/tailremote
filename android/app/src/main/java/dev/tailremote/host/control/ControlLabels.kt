package dev.tailremote.host.control

/**
 * Strict host-side sanitizer for approval device labels used in input-control state and
 * status. Mirrors tmp/fork13-control-protocol.md section 5: valid UTF-8/UTF-16, no Cc except
 * TAB, no Cf (BiDi, zero-width, BOM), no U+2028/U+2029; collapse SPACE/TAB runs to one SPACE;
 * trim; truncate on scalar boundaries to 64 scalars and 128 UTF-8 bytes; fallback if empty.
 */
object ControlLabels {
    const val FALLBACK = "Another viewer"
    const val MAX_SCALARS = 64
    const val MAX_BYTES = 128

    fun sanitize(raw: String?): String {
        if (raw == null) return FALLBACK
        val scalars = ArrayList<Int>(raw.length)
        var i = 0
        while (i < raw.length) {
            val c = raw[i]
            val cp: Int
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= raw.length || !Character.isLowSurrogate(raw[i + 1])) return FALLBACK
                cp = Character.toCodePoint(c, raw[i + 1])
                i += 2
            } else if (Character.isLowSurrogate(c)) {
                return FALLBACK
            } else {
                cp = c.code
                i += 1
            }
            if (forbidden(cp)) return FALLBACK
            if (cp == 0x20 || cp == 0x09) {
                // Collapse runs of SPACE/TAB into a single SPACE; trim leading whitespace.
                if (scalars.isNotEmpty() && scalars.last() != 0x20) scalars.add(0x20)
            } else {
                scalars.add(cp)
            }
        }
        while (scalars.isNotEmpty() && scalars.last() == 0x20) scalars.removeAt(scalars.size - 1)
        if (scalars.isEmpty()) return FALLBACK

        val out = StringBuilder()
        var scalarCount = 0
        var byteCount = 0
        for (cp in scalars) {
            val bytes = utf8Length(cp)
            if (scalarCount >= MAX_SCALARS || byteCount + bytes > MAX_BYTES) break
            out.appendCodePoint(cp)
            scalarCount += 1
            byteCount += bytes
        }
        while (out.isNotEmpty()) {
            val cp = Character.codePointBefore(out, out.length)
            if (cp != 0x20) break
            out.setLength(out.length - Character.charCount(cp))
        }
        return if (out.isEmpty()) FALLBACK else out.toString()
    }

    private fun forbidden(cp: Int): Boolean {
        if (cp == 0) return true
        if (cp == 0x2028 || cp == 0x2029) return true
        val type = Character.getType(cp)
        if (type == Character.CONTROL.toInt() && cp != 0x09) return true
        if (type == Character.FORMAT.toInt()) return true
        return false
    }

    private fun utf8Length(cp: Int): Int = when {
        cp <= 0x7F -> 1
        cp <= 0x7FF -> 2
        cp <= 0xFFFF -> 3
        else -> 4
    }
}
