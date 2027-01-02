package dev.tailremote.host.input

/**
 * Busy-gate policy for the controller's single in-flight pointer gesture.
 *
 * New pointer frames are dropped while a gesture is busy, but that drop must not leave
 * held-button state behind in the session's [InputMapper]. A dropped pointer frame resets
 * the frame's session mapper, and a one-shot gesture resets its session mapper when it
 * completes or is cancelled, because one-shot gestures have no terminal pointer-up routed
 * to the mapper. This is pure logic so it can be tested with the real mapper.
 */
internal object PointerBusyGate {
    fun isPointerFrame(frame: InputFrame): Boolean =
        frame is MouseMoveFrame || frame is MouseButtonFrame

    fun allowsPointer(
        sessionId: String,
        activeSessionId: String?,
        activeIsDrag: Boolean,
        activeEnding: Boolean
    ): Boolean {
        if (activeSessionId == null) return true
        return activeIsDrag && activeSessionId == sessionId && !activeEnding
    }

    /**
     * Gate one pointer frame. Returns true when the frame is dropped before the mapper;
     * [resetSession] is invoked for the dropped session so its held state cannot leak.
     */
    fun dropIfBusy(
        frame: InputFrame,
        sessionId: String,
        activeSessionId: String?,
        activeIsDrag: Boolean,
        activeEnding: Boolean,
        resetSession: (String) -> Unit
    ): Boolean {
        if (!isPointerFrame(frame)) return false
        if (allowsPointer(sessionId, activeSessionId, activeIsDrag, activeEnding)) return false
        resetSession(sessionId)
        return true
    }

    /**
     * Reset the mapper of a one-shot gesture's session after the gesture completes or is
     * cancelled. One-shot gestures do not receive a terminal pointer-up through the mapper.
     */
    fun onOneShotFinished(sessionId: String, resetSession: (String) -> Unit) {
        resetSession(sessionId)
    }
}
