package dev.tailremote.host

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The release Always-trust prompt uses android.hardware.biometrics.BiometricPrompt, which
 * throws SecurityException without the normal USE_BIOMETRIC permission. Keep the manifest
 * declaration pinned so a release build cannot regress to the P1-bypass-masked failure.
 */
class ManifestPermissionsTest {
    @Test
    fun manifestDeclaresUseBiometricForDeviceAuth() {
        val manifest = manifestText()
        assertTrue(
            "android.permission.USE_BIOMETRIC must be declared for BiometricPrompt device auth",
            manifest.contains("android.permission.USE_BIOMETRIC")
        )
    }

    private fun manifestText(): String {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        repeat(5) {
            val here = dir ?: return@repeat
            val moduleManifest = File(here, "src/main/AndroidManifest.xml")
            if (moduleManifest.isFile) return moduleManifest.readText()
            val repoManifest = File(here, "android/app/src/main/AndroidManifest.xml")
            if (repoManifest.isFile) return repoManifest.readText()
            dir = here.parentFile
        }
        error("AndroidManifest.xml not found from ${System.getProperty("user.dir")}")
    }
}
