package dev.tailremote.host

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AdminUiTest {
    @Test
    fun flagsIdentifyOverlaidTouchEvents() {
        assertFalse(AdminUi.isObscuredTouch(0))
        assertTrue(AdminUi.isObscuredTouch(0x00000080))
        assertTrue(AdminUi.isObscuredTouch(0x00000040)) // partially obscured (Android 12+)
        assertTrue(AdminUi.isObscuredTouch(0x00000080 or 0x00000040))
        assertFalse(AdminUi.isObscuredTouch(0x00000001 or 0x00000008))
    }
}
