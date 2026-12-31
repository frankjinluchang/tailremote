package dev.tailremote.host

/**
 * Pure helpers for the privileged in-app admin screens (approval/trust/devices/settings).
 *
 * Touch events flagged as coming from an overlay (another app drawing on top, tapjacking)
 * are rejected. The constants mirror android.view.MotionEvent.FLAG_WINDOW_IS_OBSCURED
 * and FLAG_WINDOW_IS_PARTIALLY_OBSCURED (API 29+).
 */
object AdminUi {
    const val FLAG_WINDOW_IS_OBSCURED = 0x00000080
    const val FLAG_WINDOW_IS_PARTIALLY_OBSCURED = 0x00000040

    fun isObscuredTouch(flags: Int): Boolean =
        (flags and FLAG_WINDOW_IS_OBSCURED) != 0 || (flags and FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0
}
