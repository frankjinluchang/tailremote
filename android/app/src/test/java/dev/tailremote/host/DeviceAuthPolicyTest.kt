package dev.tailremote.host

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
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
}
