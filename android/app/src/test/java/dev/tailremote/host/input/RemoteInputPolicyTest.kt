package dev.tailremote.host.input

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RemoteInputPolicyTest {
    private fun reason(
        sharing: Boolean = true,
        serviceBound: Boolean = true,
        allowRemoteControl: Boolean = true,
        sessionLive: Boolean = true,
        adminUiResumed: Boolean = false,
        keyguardLocked: Boolean = false,
        screenInteractive: Boolean = true
    ) = RemoteInputPolicy.reason(
        sharing,
        serviceBound,
        allowRemoteControl,
        sessionLive,
        adminUiResumed,
        keyguardLocked,
        screenInteractive
    )

    @Test
    fun allConditionsOpenAllowsInjection() {
        assertEquals(RemoteInputPolicy.OK, reason())
        assertTrue(RemoteInputPolicy.canInject(true, true, true, true, false, false, true))
    }

    @Test
    fun eachClosedConditionFailsClosed() {
        assertEquals(RemoteInputPolicy.NOT_SHARING, reason(sharing = false))
        assertEquals(RemoteInputPolicy.SERVICE_UNBOUND, reason(serviceBound = false))
        assertEquals(RemoteInputPolicy.ALLOW_OFF, reason(allowRemoteControl = false))
        assertEquals(RemoteInputPolicy.SESSION_CLOSED, reason(sessionLive = false))
        assertEquals(RemoteInputPolicy.ADMIN_UI, reason(adminUiResumed = true))
        assertEquals(RemoteInputPolicy.KEYGUARD, reason(keyguardLocked = true))
        assertEquals(RemoteInputPolicy.SCREEN_OFF, reason(screenInteractive = false))
        assertFalse(RemoteInputPolicy.canInject(true, true, true, true, true, false, true))
        assertFalse(RemoteInputPolicy.canInject(true, true, true, true, false, true, true))
        assertFalse(RemoteInputPolicy.canInject(true, true, true, true, false, false, false))
    }

    @Test
    fun reasonPrecedenceIsStable() {
        assertEquals(
            RemoteInputPolicy.NOT_SHARING,
            reason(
                sharing = false,
                serviceBound = false,
                allowRemoteControl = false,
                sessionLive = false,
                adminUiResumed = true,
                keyguardLocked = true,
                screenInteractive = false
            )
        )
        assertEquals(
            RemoteInputPolicy.SERVICE_UNBOUND,
            reason(
                serviceBound = false,
                allowRemoteControl = false,
                sessionLive = false,
                adminUiResumed = true,
                keyguardLocked = true,
                screenInteractive = false
            )
        )
        assertEquals(
            RemoteInputPolicy.ALLOW_OFF,
            reason(
                allowRemoteControl = false,
                sessionLive = false,
                adminUiResumed = true,
                keyguardLocked = true,
                screenInteractive = false
            )
        )
        assertEquals(
            RemoteInputPolicy.ADMIN_UI,
            reason(adminUiResumed = true, keyguardLocked = true, screenInteractive = false)
        )
        assertEquals(
            RemoteInputPolicy.KEYGUARD,
            reason(keyguardLocked = true, screenInteractive = false)
        )
    }

    @Test
    fun truthTableExhaustive() {
        var allowed = 0
        for (mask in 0 until 128) {
            val sharing = (mask and 1) != 0
            val service = (mask and 2) != 0
            val allow = (mask and 4) != 0
            val session = (mask and 8) != 0
            val admin = (mask and 16) != 0
            val keyguard = (mask and 32) != 0
            val interactive = (mask and 64) != 0
            val expected = sharing && service && allow && session && !admin &&
                !keyguard && interactive
            val actual = RemoteInputPolicy.canInject(
                sharing,
                service,
                allow,
                session,
                admin,
                keyguard,
                interactive
            )
            assertEquals(expected, actual)
            if (actual) allowed++
        }
        assertEquals(1, allowed)
    }
}
