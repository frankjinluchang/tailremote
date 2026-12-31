package dev.tailremote.host

import android.content.Context

/**
 * User-visible host settings, stored in app-private SharedPreferences. They take effect on
 * the next sharing start (the port/listener is created when sharing starts).
 */
data class HostSettings(
    val port: Int = DEFAULT_PORT,
    val maxEdge: Int = DEFAULT_MAX_EDGE,
    val fps: Int = DEFAULT_FPS,
    val bitrate: Int = DEFAULT_BITRATE,
    val tailnetOnly: Boolean = false
) {
    /** Clamp every field into the supported range (used to validate UI input). */
    fun sanitized(): HostSettings = copy(
        port = port.coerceIn(MIN_PORT, MAX_PORT),
        maxEdge = maxEdge.coerceIn(MIN_EDGE, MAX_EDGE),
        fps = fps.coerceIn(MIN_FPS, MAX_FPS),
        bitrate = bitrate.coerceIn(MIN_BITRATE, MAX_BITRATE)
    )

    companion object {
        const val DEFAULT_PORT = 7444
        const val DEFAULT_MAX_EDGE = 1280
        const val DEFAULT_FPS = 30
        const val DEFAULT_BITRATE = 4_000_000
        const val MIN_PORT = 1024
        const val MAX_PORT = 65535
        const val MIN_EDGE = 320
        const val MAX_EDGE = 1920
        const val MIN_FPS = 10
        const val MAX_FPS = 60
        const val MIN_BITRATE = 500_000
        const val MAX_BITRATE = 12_000_000
        private const val PREFS = "host_settings"

        fun load(context: Context): HostSettings {
            val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            return HostSettings(
                port = p.getInt("port", DEFAULT_PORT).coerceIn(MIN_PORT, MAX_PORT),
                maxEdge = p.getInt("maxEdge", DEFAULT_MAX_EDGE).coerceIn(MIN_EDGE, MAX_EDGE),
                fps = p.getInt("fps", DEFAULT_FPS).coerceIn(MIN_FPS, MAX_FPS),
                bitrate = p.getInt("bitrate", DEFAULT_BITRATE).coerceIn(MIN_BITRATE, MAX_BITRATE),
                tailnetOnly = p.getBoolean("tailnetOnly", false)
            )
        }

        fun save(context: Context, settings: HostSettings) {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putInt("port", settings.port.coerceIn(MIN_PORT, MAX_PORT))
                .putInt("maxEdge", settings.maxEdge.coerceIn(MIN_EDGE, MAX_EDGE))
                .putInt("fps", settings.fps.coerceIn(MIN_FPS, MAX_FPS))
                .putInt("bitrate", settings.bitrate.coerceIn(MIN_BITRATE, MAX_BITRATE))
                .putBoolean("tailnetOnly", settings.tailnetOnly)
                .apply()
        }
    }
}
