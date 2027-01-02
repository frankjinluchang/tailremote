package dev.tailremote.host

import android.app.Activity
import android.app.KeyguardManager
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.util.TypedValue
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.TextView
import android.widget.Toast
import dev.tailremote.host.auth.AuthLog
import dev.tailremote.host.input.RemoteInputController

/**
 * Base for the privileged in-app admin screens (approval / trusted devices / settings):
 * FLAG_SECURE keeps their contents out of screenshots, recents and the MediaProjection
 * capture; touch events flagged as coming from an overlay are rejected (tapjacking);
 * while any admin screen is resumed HostRuntime.adminUiResumed is true so P2 remote input
 * can be gated. Device-auth gating for Approve / revoke lives here too.
 *
 * These activities are non-exported; the only authority for approval/trust/revoke is the
 * phone UI (no network admin routes exist).
 */
abstract class AdminActivity : Activity() {
    companion object {
        private const val REQ_DEVICE_AUTH = 3001
        protected const val BG = 0xFF0E1620.toInt()
        protected const val CARD = 0xFF16222E.toInt()
        protected const val TEXT = 0xFFEAF2F8.toInt()
        protected const val MUTED = 0xFF9FB6C9.toInt()
        protected const val ACCENT = 0xFF2B8CBE.toInt()
        protected const val STOP_COLOR = 0xFFB23A3A.toInt()
        protected const val ERROR_COLOR = 0xFFFF8A8A.toInt()
        protected const val OK_COLOR = 0xFF7FD1A0.toInt()
    }

    private var pendingDeviceAuth: ((Boolean) -> Unit)? = null
    private var authInFlight = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // FLAG_SECURE: no screenshots / recents thumbnails / MediaProjection capture of this screen.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    /** Root view of an admin screen: also blocks touches from obscured windows at View level. */
    protected fun <T : View> protectView(root: T): T {
        root.filterTouchesWhenObscured = true
        return root
    }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        if (AdminUi.isObscuredTouch(ev.flags)) return false
        return super.dispatchTouchEvent(ev)
    }

    override fun onResume() {
        super.onResume()
        HostRuntime.onAdminUiResumed()
        RemoteInputController.onAdminUiResumed()
    }

    override fun onPause() {
        HostRuntime.onAdminUiPaused()
        super.onPause()
    }

    /** Fallback when an admin screen does not provide its own inline no-auth notice. */
    protected open fun onDeviceAuthUnavailable(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    }

    /** Resolve the current device-auth path (bypass, no lock, required, or unavailable). */
    protected fun deviceAuthMode(): DeviceAuthPolicy.Mode {
        val keyguard = getSystemService(KeyguardManager::class.java)
        return DeviceAuthPolicy.mode(
            debugBuild = BuildConfig.DEBUG,
            harnessActive = HostConfig.harnessActive,
            bypassRequested = HostConfig.deviceAuthBypass,
            keyguardAvailable = keyguard != null,
            deviceSecure = keyguard?.isDeviceSecure == true
        )
    }

    /** True for a real no-lock device, not when the debug harness bypasses the prompt. */
    protected fun noDeviceLock(): Boolean = deviceAuthMode() == DeviceAuthPolicy.Mode.NO_DEVICE_LOCK

    protected fun requestDeviceAuth(reason: String, onResult: (Boolean) -> Unit) {
        requestDeviceAuth(reason, { message -> onDeviceAuthUnavailable(message) }, onResult)
    }

    /**
     * Confirm it's the device owner before a persistent trust or a revoke. The debug
     * instrumentation harness may bypass via [DeviceAuthPolicy] (debug build + harness flag
     * only). A device with no secure lock screen cannot show a prompt, so the action
     * proceeds without device authentication and the admin screen shows an inline note.
     * If the keyguard cannot be queried, [onUnavailable] receives a message and [onResult]
     * is called with false (fail-closed).
     *
     * API 30+ uses BiometricPrompt with strong biometric or device credential. A custom
     * negative button is intentionally not set: when DEVICE_CREDENTIAL is allowed the system
     * replaces the negative button with the device-credential fallback (cancelling still
     * arrives via onAuthenticationError). API 29 uses the system confirm-credential screen.
     */
    protected fun requestDeviceAuth(
        reason: String,
        onUnavailable: (String) -> Unit,
        onResult: (Boolean) -> Unit
    ) {
        if (authInFlight) return
        when (deviceAuthMode()) {
            DeviceAuthPolicy.Mode.BYPASSED -> {
                HostLog.stage("device_auth_bypass reason=$reason")
                onResult(true)
                return
            }
            DeviceAuthPolicy.Mode.NO_DEVICE_LOCK -> {
                HostLog.stage("device_auth_skipped reason=no_device_credential")
                onResult(true)
                return
            }
            DeviceAuthPolicy.Mode.UNAVAILABLE -> {
                HostLog.warn("STAGE device_auth_unavailable reason=keyguard_unavailable")
                onUnavailable("Device authentication is unavailable on this device.")
                onResult(false)
                return
            }
            DeviceAuthPolicy.Mode.REQUIRED -> Unit
        }
        val keyguard = getSystemService(KeyguardManager::class.java)
        if (keyguard == null) {
            // The mode above already checked availability; this is defensive only.
            HostLog.warn("STAGE device_auth_unavailable reason=keyguard_unavailable")
            onUnavailable("Device authentication is unavailable on this device.")
            onResult(false)
            return
        }
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                authInFlight = true
                val executor = mainExecutor
                val prompt = BiometricPrompt.Builder(this)
                    .setTitle("Confirm it's you")
                    .setSubtitle(reason)
                    .setAllowedAuthenticators(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL
                    )
                    .build()
                val signal = CancellationSignal()
                prompt.authenticate(signal, executor, object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                        authInFlight = false
                        onResult(true)
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                        authInFlight = false
                        HostLog.stage("device_auth_error code=$errorCode")
                        onResult(false)
                    }

                    override fun onAuthenticationFailed() {}
                })
                return
            } catch (t: Throwable) {
                authInFlight = false
                HostLog.warn("STAGE device_auth_prompt_failed ${t.javaClass.simpleName}: ${t.message}")
            }
        }
        val intent = try {
            keyguard.createConfirmDeviceCredentialIntent("Confirm it's you", reason)
        } catch (_: Throwable) {
            null
        }
        if (intent == null) {
            HostLog.warn("STAGE device_auth_unavailable reason=no_credential_intent")
            onUnavailable("Device authentication is unavailable right now.")
            onResult(false)
            return
        }
        pendingDeviceAuth = onResult
        try {
            startActivityForResult(intent, REQ_DEVICE_AUTH)
        } catch (t: Throwable) {
            pendingDeviceAuth = null
            HostLog.warn("STAGE device_auth_intent_failed ${t.javaClass.simpleName}: ${t.message}")
            onResult(false)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQ_DEVICE_AUTH) return
        val cb = pendingDeviceAuth
        pendingDeviceAuth = null
        cb?.invoke(resultCode == RESULT_OK)
    }

    /** Admin-action log line: raw in debug builds, approval material redacted in release. */
    protected fun adminLog(message: String) {
        HostLog.stage(if (BuildConfig.DEBUG) message else AuthLog.redact(message))
    }

    protected fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    protected fun label(text: String, sizeSp: Float, color: Int, bold: Boolean = false): TextView =
        TextView(this).apply {
            this.text = text
            setTextColor(color)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp)
            if (bold) setTypeface(typeface, Typeface.BOLD)
        }
}
