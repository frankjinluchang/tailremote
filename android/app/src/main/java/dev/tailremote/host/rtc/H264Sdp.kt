package dev.tailremote.host.rtc

/**
 * H.264 SDP <-> SPS profile-level alignment (P0 finding).
 *
 * The tailrtc engine answers with its own H.264 profile-level-id (observed `4d001f`,
 * Main/level 31) while the MediaCodec encoder emits SPS with a different level (observed
 * `4d4032`, Main/constraint_set1/level 50). When the browser negotiated the same H.264
 * profile id, aligning the answer's level/constraint flags to the encoder SPS is cleaner
 * and matches what other hosts do. The profile id itself must stay within the profile the
 * browser offered: Firefox negotiates constrained baseline (`42e020`) while the encoder
 * emits Main (`4d4032`), and rewriting `42e020` to `4d4032` makes Firefox reject the answer
 * in setRemoteDescription (no ICE/DTLS/video). Pure JVM, unit-tested.
 */
data class H264ProfileAlign(
    val sdp: String,
    val changed: Boolean,
    val profileLevelId: String
)

object H264Sdp {
    private val PROFILE_RE = Regex("profile-level-id=([0-9a-fA-F]{6})")
    private val PROFILE_VALUE_RE = Regex("profile-level-id=[0-9a-fA-F]{6}")

    /** Format SPS bytes (profile_idc, constraint flags, level_idc) as a 6-hex profile-level-id. */
    fun spsProfileLevelId(profileIdc: Int, constraint: Int, levelIdc: Int): String? {
        if (profileIdc <= 0 || profileIdc > 255) return null
        if (constraint < 0 || constraint > 255) return null
        if (levelIdc <= 0 || levelIdc > 255) return null
        return hex2(profileIdc) + hex2(constraint) + hex2(levelIdc)
    }

    /** Extract the (first) profile-level-id from an SDP offer/answer, lowercased, or "". */
    fun profileLevelIdOf(sdp: String): String =
        PROFILE_RE.find(sdp)?.groupValues?.get(1)?.lowercase() ?: ""

    /**
     * Rewrite every H.264 `a=fmtp` line's `profile-level-id` to the encoder SPS value.
     * Returns the SDP unchanged when the SPS is unknown, the answer carries no
     * H.264 `profile-level-id`, or the negotiated profile id differs from the encoder SPS
     * profile id (the browser-negotiated profile is preserved so a browser that only
     * offered e.g. constrained baseline is not sent a Main-profile answer).
     * Non-H.264 fmtp lines and other fmtp parameters are untouched.
     */
    fun alignAnswerProfile(answerSdp: String, profileIdc: Int, constraint: Int, levelIdc: Int): H264ProfileAlign {
        val sps = spsProfileLevelId(profileIdc, constraint, levelIdc)
            ?: return H264ProfileAlign(answerSdp, false, profileLevelIdOf(answerSdp))
        val current = profileLevelIdOf(answerSdp)
        if (current.isEmpty()) return H264ProfileAlign(answerSdp, false, "")
        if (current == sps) return H264ProfileAlign(answerSdp, false, sps)
        // profile-level-id is profile_idc + constraint flags + level_idc (6 hex chars).
        // Never rewrite across H.264 profiles: the answer must stay in the profile the
        // remote browser offered and negotiated. Align level/constraint flags only when
        // the profile id matches the encoder SPS.
        if (current.substring(0, 2) != sps.substring(0, 2)) {
            return H264ProfileAlign(answerSdp, false, current)
        }
        var changed = false
        val lines = answerSdp.split("\r\n").map { line ->
            if (line.startsWith("a=fmtp:") && line.contains("profile-level-id=")) {
                val next = PROFILE_VALUE_RE.replace(line, "profile-level-id=$sps")
                if (next != line) changed = true
                next
            } else {
                line
            }
        }
        if (!changed) return H264ProfileAlign(answerSdp, false, current)
        return H264ProfileAlign(lines.joinToString("\r\n"), true, sps)
    }

    private fun hex2(v: Int): String {
        val s = Integer.toHexString(v and 0xff)
        return if (s.length == 1) "0$s" else s
    }
}
