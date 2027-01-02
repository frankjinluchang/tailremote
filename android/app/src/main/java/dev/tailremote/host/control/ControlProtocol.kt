package dev.tailremote.host.control

import org.json.JSONObject

/** Sanitized controller fields carried in state and status. */
data class ControlController(val label: String, val sinceMs: Long)

enum class ControlFrame { HELLO, TAKE, RELEASE }

sealed interface ParsedControl {
    data class Valid(val frame: ControlFrame) : ParsedControl
    object Invalid : ParsedControl
    object None : ParsedControl
}

/**
 * Canonical fork.13 input-control wire format (tmp/fork13-control-protocol.md sections 2-3).
 * Viewer -> host control frames are exact padded 32-byte ASCII text frames; host -> viewer
 * state/denied messages are JSON text with the documented field order and no session ids.
 */
object ControlProtocol {
    const val VERSION = 1
    const val FRAME_BYTES = 32
    private const val PREFIX = "input-control-"

    val HELLO_FRAME: ByteArray = frame("input-control-hello")
    val TAKE_FRAME: ByteArray = frame("input-control-take")
    val RELEASE_FRAME: ByteArray = frame("input-control-release")
    private val prefixBytes: ByteArray = PREFIX.toByteArray(Charsets.US_ASCII)

    private fun frame(keyword: String): ByteArray {
        val out = ByteArray(FRAME_BYTES) { 0x20 }
        val bytes = keyword.toByteArray(Charsets.US_ASCII)
        require(bytes.size <= FRAME_BYTES) { "control keyword too long" }
        System.arraycopy(bytes, 0, out, 0, bytes.size)
        return out
    }

    /**
     * Classify a non-input-channel-payload message as a valid focus. An exact padded frame is
     * valid; any other text-like payload beginning `input-control-` or longer than 32 bytes is
     * invalid (control counter); shorter unknown text is left to legacy handling ([None]).
     */
    fun classify(data: ByteArray): ParsedControl {
        if (data.contentEquals(HELLO_FRAME)) return ParsedControl.Valid(ControlFrame.HELLO)
        if (data.contentEquals(TAKE_FRAME)) return ParsedControl.Valid(ControlFrame.TAKE)
        if (data.contentEquals(RELEASE_FRAME)) return ParsedControl.Valid(ControlFrame.RELEASE)
        if (data.size > FRAME_BYTES || startsWithPrefix(data)) return ParsedControl.Invalid
        return ParsedControl.None
    }

    fun state(epoch: Long, youControl: Boolean, controller: ControlController?): String {
        val uc = controller != null && youControl
        val controllerJson = if (controller == null) {
            "null"
        } else {
            "{\"label\":" + JSONObject.quote(ControlLabels.sanitize(controller.label)) +
                ",\"sinceMs\":" + controller.sinceMs + "}"
        }
        return "{\"type\":\"input-control-state\",\"protocol\":$VERSION,\"epoch\":$epoch," +
            "\"youControl\":$uc,\"controller\":$controllerJson}"
    }

    fun denied(action: String, epoch: Long): String {
        require(action == "sas" || action == "release") { "invalid input-control-denied action" }
        return "{\"type\":\"input-control-denied\",\"protocol\":$VERSION," +
            "\"action\":\"$action\",\"epoch\":$epoch}"
    }

    private fun startsWithPrefix(data: ByteArray): Boolean {
        if (data.size < prefixBytes.size) return false
        for (i in prefixBytes.indices) {
            if (data[i] != prefixBytes[i]) return false
        }
        return true
    }
}
