package dev.tailremote.host.control

/**
 * Per-session bearer token helpers: 32 CSPRNG bytes rendered as 64 lowercase ASCII hex
 * characters, compared without early exit. The token is independent of the session id and
 * only ever leaves the host in the /api/offer JSON response as `sessionToken`.
 */
object SessionTokens {
    const val BYTES = 32
    const val LENGTH = 64
    private val FORMAT = Regex("^[0-9a-f]{64}$")

    fun isWellFormed(value: String?): Boolean = value != null && FORMAT.matches(value)

    fun hex(bytes: ByteArray): String {
        val hex = "0123456789abcdef"
        val out = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            out.append(hex[v ushr 4])
            out.append(hex[v and 0x0F])
        }
        return out.toString()
    }

    /**
     * Constant-time equality over the longer of the two values (no early exit for content or
     * length differences). ASCII expected values decode to their bytes; non-ASCII header
     * values replace to 0x3F, which can never equal the lowercase-hex expected token.
     */
    fun constantTimeEquals(expected: String?, provided: String?): Boolean {
        if (expected == null || provided == null) return false
        val e = expected.toByteArray(Charsets.US_ASCII)
        val p = provided.toByteArray(Charsets.US_ASCII)
        var diff = e.size xor p.size
        val n = maxOf(e.size, p.size)
        for (i in 0 until n) {
            val a = if (i < e.size) e[i].toInt() else 0
            val b = if (i < p.size) p[i].toInt() else 0
            diff = diff or (a xor b)
        }
        return diff == 0
    }
}
