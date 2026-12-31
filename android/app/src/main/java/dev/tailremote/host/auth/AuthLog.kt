package dev.tailremote.host.auth

/**
 * Redacts approval-holder material from AuthState log lines in release builds (finding D):
 * pairing request handles, 6-letter display codes, viewer names and device ids never reach
 * logcat outside debug builds. Debug builds log the raw line for CI evidence; the in-app
 * approval UI reads pending views from memory, not from logs.
 */
object AuthLog {
    private val REQUEST = Regex("\\brequest=[0-9a-fA-F]{16,}")
    private val CODE = Regex("\\bcode=[A-Z]{6}\\b")
    private val SERIAL = Regex("\\bid=[0-9a-fA-F]{16,}\\b")
    private val DEVICE = Regex("\\bdevice=[0-9a-fA-F]{16,}")
    private val NAME = Regex("\\bname=.*?(?= (?:platform|peer|autoApprove|decision|code|request|device|scope|persisted|grants)=|$)")

    fun redact(message: String): String {
        var out = REQUEST.replace(message, "request=<redacted>")
        out = CODE.replace(out, "code=<redacted>")
        out = SERIAL.replace(out, "id=<redacted>")
        out = DEVICE.replace(out, "device=<redacted>")
        out = NAME.replace(out, "name=<redacted>")
        return out
    }
}
