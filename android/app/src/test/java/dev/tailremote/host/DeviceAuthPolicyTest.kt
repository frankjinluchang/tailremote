package dev.tailremote.host

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertEquals
import org.junit.Test

class DeviceAuthPolicyTest {
    @Test
    fun bypassRequiresDebugBuildHarnessAndExplicitRequest() {
        assertTrue(DeviceAuthPolicy.bypassAllowed(debugBuild = true, harnessActive = true, bypassRequested = true))
        assertFalse(DeviceAuthPolicy.bypassAllowed(debugBuild = false, harnessActive = true, bypassRequested = true))
        assertFalse(DeviceAuthPolicy.bypassAllowed(debugBuild = true, harnessActive = false, bypassRequested = true))
        assertFalse(DeviceAuthPolicy.bypassAllowed(debugBuild = true, harnessActive = true, bypassRequested = false))
        assertFalse(DeviceAuthPolicy.bypassAllowed(debugBuild = false, harnessActive = false, bypassRequested = false))
    }

    @Test
    fun noSecureLockScreenSkipsDeviceAuth() {
        assertEquals(
            DeviceAuthPolicy.Mode.NO_DEVICE_LOCK,
            DeviceAuthPolicy.mode(
                debugBuild = false,
                harnessActive = false,
                bypassRequested = false,
                keyguardAvailable = true,
                deviceSecure = false
            )
        )
    }

    @Test
    fun secureLockScreenStillRequiresDeviceAuth() {
        assertEquals(
            DeviceAuthPolicy.Mode.REQUIRED,
            DeviceAuthPolicy.mode(
                debugBuild = false,
                harnessActive = false,
                bypassRequested = false,
                keyguardAvailable = true,
                deviceSecure = true
            )
        )
    }

    @Test
    fun unknownKeyguardAvailabilityFailsClosed() {
        for (deviceSecure in listOf(false, true)) {
            assertEquals(
                DeviceAuthPolicy.Mode.UNAVAILABLE,
                DeviceAuthPolicy.mode(
                    debugBuild = false,
                    harnessActive = false,
                    bypassRequested = false,
                    keyguardAvailable = false,
                    deviceSecure = deviceSecure
                )
            )
        }
    }

    @Test
    fun debugBypassTakesPrecedenceButOnlyForTheHarness() {
        assertEquals(
            DeviceAuthPolicy.Mode.BYPASSED,
            DeviceAuthPolicy.mode(
                debugBuild = true,
                harnessActive = true,
                bypassRequested = true,
                keyguardAvailable = true,
                deviceSecure = true
            )
        )
        assertEquals(
            DeviceAuthPolicy.Mode.NO_DEVICE_LOCK,
            DeviceAuthPolicy.mode(
                debugBuild = false,
                harnessActive = true,
                bypassRequested = true,
                keyguardAvailable = true,
                deviceSecure = false
            )
        )
        assertEquals(
            DeviceAuthPolicy.Mode.REQUIRED,
            DeviceAuthPolicy.mode(
                debugBuild = true,
                harnessActive = true,
                bypassRequested = false,
                keyguardAvailable = true,
                deviceSecure = true
            )
        )
    }
}
