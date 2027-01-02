package dev.tailremote.host

import org.junit.Assert.assertTrue
import org.junit.Assert.assertFalse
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

    @Test
    fun manifestDeclaresRecordAudioForPlaybackCaptureWithoutMicrophoneService() {
        val manifest = manifestText()
        assertTrue(
            "android.permission.RECORD_AUDIO is required for system-playback capture",
            manifest.contains("android.permission.RECORD_AUDIO")
        )
        // v1 is playback only: no microphone FGS type/permission, and sharing stays a
        // mediaProjection foreground service (RECORD_AUDIO denial never blocks video).
        assertFalse(manifest.contains("FOREGROUND_SERVICE_MICROPHONE"))
        assertFalse(manifest.contains("android:foregroundServiceType=\"microphone\""))
        assertTrue(manifest.contains("android:foregroundServiceType=\"mediaProjection\""))
    }

    @Test
    fun manifestDeclaresRemoteInputAccessibilityServiceWithSystemOnlyBinding() {
        val manifest = manifestText()
        assertTrue(
            "remote input must use a dedicated accessibility service",
            manifest.contains("android:name=\".input.RemoteInputAccessibilityService\"")
        )
        assertTrue(
            "the accessibility service must be guarded by BIND_ACCESSIBILITY_SERVICE",
            manifest.contains("android:permission=\"android.permission.BIND_ACCESSIBILITY_SERVICE\"")
        )
        assertTrue(
            "the service needs the AccessibilityService intent filter",
            manifest.contains("android.accessibilityservice.AccessibilityService")
        )
        assertTrue(
            "the service needs accessibilityservice meta-data",
            manifest.contains("android:name=\"android.accessibilityservice\"")
        )
        // The guard is a service permission, not a requested app permission. The app must
        // never claim it as a uses-permission (only the system can bind this service).
        assertFalse(
            manifest.contains("<uses-permission android:name=\"android.permission.BIND_ACCESSIBILITY_SERVICE\"")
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
