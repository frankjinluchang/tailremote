package dev.tailremote.host.input

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import dev.tailremote.host.HostLog

/**
 * Dedicated accessibility service used only to execute input chosen by the host while
 * sharing with an approved viewer. The user enables it explicitly in Android Settings;
 * the app never enables or disables it and never inspects window content except the
 * focused editable node for an explicit text command.
 */
class RemoteInputAccessibilityService : AccessibilityService() {
    companion object {
        @Volatile
        private var instance: RemoteInputAccessibilityService? = null

        /** True only after the system connected the user-enabled service. */
        fun isBound(): Boolean = instance != null
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
        HostLog.stage("remote_input_service_connected")
        RemoteInputController.onServiceConnected(this)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) = Unit

    override fun onInterrupt() = Unit

    override fun onUnbind(intent: Intent?): Boolean {
        if (instance === this) {
            instance = null
            HostLog.stage("remote_input_service_unbound")
            RemoteInputController.onServiceLost()
        }
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        if (instance === this) {
            instance = null
            HostLog.stage("remote_input_service_destroyed")
            RemoteInputController.onServiceLost()
        }
        super.onDestroy()
    }

    // Thin executor API. All calls are made on the controller's input worker.

    fun dispatch(
        gesture: GestureDescription,
        callback: GestureResultCallback,
        handler: Handler
    ): Boolean = dispatchGesture(gesture, callback, handler)

    fun globalBack(): Boolean = performGlobalAction(GLOBAL_ACTION_BACK)

    /** Focused input node, or null when no window is active. Caller refreshes before use. */
    fun focusedInputNode(): AccessibilityNodeInfo? =
        rootInActiveWindow?.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)

    fun setNodeText(node: AccessibilityNodeInfo, text: String): Boolean {
        val args = Bundle()
        args.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
        return node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
    }

    fun setNodeSelection(node: AccessibilityNodeInfo, start: Int, end: Int): Boolean {
        val args = Bundle()
        args.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, start)
        args.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, end)
        return node.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, args)
    }

    @android.annotation.TargetApi(android.os.Build.VERSION_CODES.R)
    fun imeEnter(node: AccessibilityNodeInfo): Boolean =
        node.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.getId())
}
