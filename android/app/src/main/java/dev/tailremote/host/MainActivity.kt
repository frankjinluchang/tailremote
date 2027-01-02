package dev.tailremote.host

import android.Manifest
import android.annotation.TargetApi
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.media.projection.MediaProjectionConfig
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import dev.tailremote.host.auth.DeviceAdmin
import dev.tailremote.host.auth.DeviceStores
import dev.tailremote.host.input.RemoteInputAccessibilityService
import dev.tailremote.host.input.RemoteInputController

/**
 * Product host screen: start/stop screen sharing, see status, viewer URLs and the host key.
 * Screen-capture consent is requested once per sharing start; the MediaProjection token is
 * single-use and handed to the foreground service (Android 14/16 ordering: consent result
 * -> startForegroundService -> service startForeground -> getMediaProjection ->
 * createVirtualDisplay).
 */
@Suppress("DEPRECATION")
class MainActivity : Activity() {
    companion object {
        /** Kept for the P0 harness: auto-start sharing shortly after launch. */
        const val EXTRA_AUTOSTART = "p0_autostart"

        /** Debug-harness mode: show the P0 blue test pattern instead of the product home. */
        const val EXTRA_TEST_PATTERN = "p0_test_pattern"
        private const val REQ_CONSENT = 1001
        private const val REQ_START_PERMISSIONS = 1002
        private const val BG = 0xFF0E1620.toInt()
        private const val TEXT = 0xFFEAF2F8.toInt()
        private const val MUTED = 0xFF9FB6C9.toInt()
        private const val ACCENT = 0xFF2B8CBE.toInt()
        private const val STOP_COLOR = 0xFFB23A3A.toInt()
        private const val ERROR_COLOR = 0xFFFF8A8A.toInt()
    }

    private lateinit var mpm: MediaProjectionManager
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var statusView: TextView
    private lateinit var detailView: TextView
    private lateinit var urlView: TextView
    private lateinit var keyView: TextView
    private lateinit var errorView: TextView
    private lateinit var startButton: Button
    private lateinit var stopButton: Button
    private lateinit var approvalView: TextView
    private lateinit var reviewButton: Button
    private lateinit var devicesView: TextView
    private lateinit var manageButton: Button
    private lateinit var remoteInputStatusView: TextView
    private lateinit var remoteAllowSwitch: Switch
    private lateinit var remoteAccessibilityButton: Button
    private lateinit var settingsButton: Button
    private var clockView: TextView? = null
    private var testPattern = false
    private var ticks = 0
    private var consentRequested = false
    private var consentUiOpen = false
    private var pendingStartAfterPermission = false
    private var wasSharing = false
    private val deviceAdmin by lazy { DeviceAdmin(DeviceStores.open(filesDir)) }
    private var cachedIdleDeviceCount = -1
    private var lastServiceAuthReady = false
    private var updatingRemoteSwitch = false

    private val tick = object : Runnable {
        override fun run() {
            refreshUi()
            if (testPattern) {
                ticks++
                clockView?.text = "Time " + java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date()) + "\nTick " + ticks
            }
            handler.postDelayed(this, 500)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        mpm = getSystemService(MediaProjectionManager::class.java)
        HostRuntime.activity = this
        RemoteInputController.init(applicationContext)
        testPattern = BuildConfig.DEBUG && intent?.getBooleanExtra(EXTRA_TEST_PATTERN, false) == true
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        setContentView(if (testPattern) buildTestPattern() else buildRoot())
        handler.post(tick)
        if (BuildConfig.DEBUG && intent?.getBooleanExtra(EXTRA_AUTOSTART, false) == true) {
            handler.postDelayed({ if (testPattern) beginSharing() else onStartClicked() }, 400)
        }
    }

    override fun onResume() {
        super.onResume()
        HostRuntime.activityResumed = true
        if (!HostConfig.harnessActive && !HostRuntime.sharing && !HostRuntime.serviceForeground) {
            HostConfig.applySettings(HostSettings.load(this))
        }
        // The trusted-device count is persisted app state; reload it on resume so returning
        // from DevicesActivity (idle revoke) or a cold idle launch shows the real count.
        if (HostRuntime.service?.hasAuthState() != true) {
            refreshIdleDeviceCount()
        }
        refreshUi()
    }

    override fun onPause() {
        HostRuntime.activityResumed = false
        super.onPause()
    }

    override fun onDestroy() {
        handler.removeCallbacks(tick)
        if (HostRuntime.activity === this) {
            HostRuntime.activity = null
            HostRuntime.activityResumed = false
        }
        super.onDestroy()
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun label(text: String, sizeSp: Float, color: Int): TextView = TextView(this).apply {
        this.text = text
        setTextColor(color)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp)
    }

    private fun buildRoot(): View {
        val scroll = ScrollView(this).apply {
            setBackgroundColor(BG)
            isFillViewport = true
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
        }
        root.addView(label("TailRemote", 30f, TEXT).apply { setTypeface(typeface, Typeface.BOLD) })
        root.addView(label("Share this phone's screen with a browser", 15f, MUTED).apply {
            setPadding(0, dp(4), 0, 0)
        })
        root.addView(label(
            "Audio shares this phone's system playback (media) only — the microphone is never captured. " +
                "Android asks for microphone permission for playback capture; denying it still shares video.",
            12f,
            MUTED
        ).apply {
            setPadding(0, dp(8), 0, 0)
        })

        statusView = label("Not sharing", 22f, TEXT).apply {
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, dp(24), 0, 0)
        }
        root.addView(statusView)
        detailView = label("", 14f, MUTED).apply { setPadding(0, dp(4), 0, 0) }
        root.addView(detailView)

        val buttons = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(16), 0, 0)
        }
        startButton = Button(this).apply {
            text = "Start sharing"
            setTextColor(Color.WHITE)
            backgroundTintList = ColorStateList.valueOf(ACCENT)
            setOnClickListener { onStartClicked() }
        }
        stopButton = Button(this).apply {
            text = "Stop"
            setTextColor(Color.WHITE)
            backgroundTintList = ColorStateList.valueOf(STOP_COLOR)
            setOnClickListener { onStopClicked() }
        }
        buttons.addView(startButton, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(8)
        })
        buttons.addView(stopButton, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginStart = dp(8)
        })
        root.addView(buttons)

        root.addView(label("ACCESS", 12f, MUTED).apply { setPadding(0, dp(24), 0, dp(4)) })
        approvalView = label("Approval needed: 0", 16f, TEXT).apply {
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, dp(8), 0, 0)
        }
        root.addView(approvalView)
        reviewButton = Button(this).apply {
            text = "Review approvals"
            setTextColor(Color.WHITE)
            backgroundTintList = ColorStateList.valueOf(ACCENT)
            setOnClickListener { startActivity(Intent(this@MainActivity, ApprovalActivity::class.java)) }
        }
        root.addView(reviewButton, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(6) })

        devicesView = label("Trusted devices: 0", 16f, TEXT).apply {
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, dp(16), 0, 0)
        }
        root.addView(devicesView)
        manageButton = Button(this).apply {
            text = "Manage trusted devices"
            setOnClickListener { startActivity(Intent(this@MainActivity, DevicesActivity::class.java)) }
        }
        root.addView(manageButton, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(6) })

        root.addView(label("REMOTE CONTROL", 12f, MUTED).apply { setPadding(0, dp(24), 0, dp(4)) })
        remoteInputStatusView = label(
            "Off: enable TailRemote remote control in Accessibility settings",
            14f,
            TEXT
        ).apply {
            setPadding(0, dp(4), 0, 0)
        }
        root.addView(remoteInputStatusView)
        remoteAllowSwitch = Switch(this).apply {
            text = "Allow remote control"
            setTextColor(TEXT)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            setPadding(0, dp(8), 0, 0)
            isEnabled = false
            setOnCheckedChangeListener { _, checked ->
                if (updatingRemoteSwitch) return@setOnCheckedChangeListener
                val ok = RemoteInputController.setAllowed(this@MainActivity, checked)
                if (!ok) {
                    updatingRemoteSwitch = true
                    isChecked = RemoteInputController.isAllowed()
                    updatingRemoteSwitch = false
                }
                refreshUi()
            }
        }
        root.addView(remoteAllowSwitch, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(6) })
        remoteAccessibilityButton = Button(this).apply {
            text = "Open Accessibility settings"
            setOnClickListener {
                try {
                    startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                } catch (_: Throwable) {
                    errorView.text =
                        "Could not open Accessibility settings. Open Android Settings > Accessibility > TailRemote remote control."
                    errorView.visibility = View.VISIBLE
                }
            }
        }
        root.addView(remoteAccessibilityButton, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(6) })
        root.addView(label(
            "Enable 'TailRemote remote control' in Android Settings > Accessibility. " +
                "On Android 13+, sideloaded apps may also need App info > Allow restricted settings.",
            12f,
            MUTED
        ).apply { setPadding(0, dp(8), 0, 0) })
        root.addView(label(
            "Approved viewers can tap, type and navigate while you share the screen. " +
                "Accessibility access can read on-screen content; TailRemote uses it only to edit " +
                "the focused text field and does not log it. Use the phone directly for passwords and payments.",
            12f,
            MUTED
        ).apply { setPadding(0, dp(6), 0, 0) })

        settingsButton = Button(this).apply {
            text = "Settings"
            setOnClickListener { startActivity(Intent(this@MainActivity, SettingsActivity::class.java)) }
        }
        root.addView(settingsButton, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(10) })

        root.addView(label("OPEN IN A BROWSER", 12f, MUTED).apply { setPadding(0, dp(24), 0, dp(4)) })
        urlView = label("—", 15f, ACCENT).apply {
            setTextIsSelectable(true)
            typeface = Typeface.MONOSPACE
        }
        root.addView(urlView)

        root.addView(label("HOST KEY (COMPARE OUT OF BAND)", 12f, MUTED).apply { setPadding(0, dp(20), 0, dp(4)) })
        keyView = label("—", 12f, TEXT).apply {
            setTextIsSelectable(true)
            typeface = Typeface.MONOSPACE
        }
        root.addView(keyView)

        errorView = label("", 13f, ERROR_COLOR).apply {
            setPadding(0, dp(16), 0, 0)
            visibility = View.GONE
        }
        root.addView(errorView)

        root.addView(label("Version ${BuildConfig.VERSION_NAME}", 12f, MUTED).apply {
            setPadding(0, dp(24), 0, 0)
        })

        scroll.addView(root)
        return scroll
    }

    /**
     * P0 harness view: the full-screen blue test pattern the existing viewer e2e checks
     * pixel-for-pixel. Only used when the debug harness passes EXTRA_TEST_PATTERN; the
     * product home is always shown for normal launches.
     */
    private fun buildTestPattern(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setBackgroundColor(0xFF1060A0.toInt())
            setPadding(48, 48, 48, 48)
        }
        root.addView(label("TailRemote", 42f, Color.WHITE).apply { gravity = Gravity.CENTER })
        root.addView(label("Screen sharing test pattern", 22f, 0xFFD0E8FF.toInt()).apply {
            gravity = Gravity.CENTER
        })
        clockView = label("", 28f, Color.WHITE).apply { gravity = Gravity.CENTER }
        root.addView(clockView)
        statusView = label("Idle", 16f, 0xFFD0E8FF.toInt()).apply { gravity = Gravity.CENTER }
        root.addView(statusView)
        return root
    }

    private fun onStartClicked() {
        if (HostRuntime.sharing || HostRuntime.serviceForeground || consentRequested) return
        if (!HostConfig.harnessActive) {
            HostConfig.applySettings(HostSettings.load(this))
        }
        val audioGranted = checkSelfPermission(Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED
        HostStats.audioPermissionGranted = audioGranted
        val missing = ArrayList<String>()
        if (!audioGranted) missing.add(Manifest.permission.RECORD_AUDIO)
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            missing.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        if (missing.isNotEmpty()) {
            pendingStartAfterPermission = true
            if (!audioGranted) {
                HostStats.audioPermissionRequested = true
                HostLog.stage("audio_permission_request")
            }
            requestPermissions(missing.toTypedArray(), REQ_START_PERMISSIONS)
            return
        }
        beginSharing()
    }

    private fun onStopClicked() {
        val svc = HostRuntime.service
        if (svc != null) {
            svc.stopFromUi()
        } else {
            consentRequested = false
            consentUiOpen = false
        }
        refreshUi()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_START_PERMISSIONS) {
            val audioGranted = checkSelfPermission(Manifest.permission.RECORD_AUDIO) ==
                PackageManager.PERMISSION_GRANTED
            HostStats.audioPermissionGranted = audioGranted
            HostLog.stage("start_permissions_result audioGranted=$audioGranted continue=true")
            val start = pendingStartAfterPermission
            pendingStartAfterPermission = false
            if (start) beginSharing()
        }
    }

    /** Request screen-capture consent exactly once per sharing start. */
    fun beginSharing() {
        if (consentRequested) return
        consentRequested = true
        consentUiOpen = true
        HostStats.consentRequests = HostStats.consentRequests + 1
        try {
            val intent = buildConsentIntent()
            HostLog.stage("consent_launch count=${HostStats.consentRequests}")
            startActivityForResult(intent, REQ_CONSENT)
        } catch (t: Throwable) {
            consentRequested = false
            consentUiOpen = false
            HostLog.error("STAGE consent_launch_failed ${t.javaClass.simpleName}: ${t.message}", t)
            HostStats.lastError = "consent launch failed: ${t.message}"
            refreshUi()
        }
    }

    private fun buildConsentIntent(): Intent =
        if (Build.VERSION.SDK_INT >= 34) consentIntentApi34() else mpm.createScreenCaptureIntent()

    @TargetApi(34)
    private fun consentIntentApi34(): Intent =
        mpm.createScreenCaptureIntent(MediaProjectionConfig.createConfigForDefaultDisplay())

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQ_CONSENT) return
        consentUiOpen = false
        if (resultCode != RESULT_OK || data == null) {
            HostLog.stage("consent_denied resultCode=$resultCode")
            HostStats.lastError = "consent denied resultCode=$resultCode"
            consentRequested = false
            refreshUi()
            return
        }
        HostLog.stage("consent_result_ok")
        val svc = Intent(this, HostService::class.java).setAction(HostService.ACTION_START)
        startForegroundService(svc)
        // Give the foreground service a moment to start before consuming the one-time token.
        handler.postDelayed({
            try {
                val projection = mpm.getMediaProjection(resultCode, data)
                if (projection == null) {
                    HostLog.error("STAGE get_media_projection_null")
                    HostStats.lastError = "getMediaProjection returned null"
                } else {
                    HostLog.stage("media_projection_obtained")
                    HostRuntime.attachProjection(projection)
                }
            } catch (t: Throwable) {
                HostLog.error("STAGE get_media_projection_failed ${t.javaClass.simpleName}: ${t.message}", t)
                HostStats.lastError = "getMediaProjection failed: ${t.message}"
            }
            refreshUi()
        }, 300)
    }

    private fun refreshUi() {
        if (!::statusView.isInitialized) return
        val sharing = HostRuntime.sharing
        val ready = HostRuntime.httpReady
        val svc = HostRuntime.service
        if (wasSharing && !sharing) {
            consentRequested = false
        }
        wasSharing = sharing
        if (!sharing && consentRequested && !consentUiOpen && HostRuntime.serviceStopped &&
            svc == null && !HostRuntime.serviceForeground
        ) {
            consentRequested = false
        }
        statusView.text = when {
            sharing && ready -> "Sharing"
            sharing -> "Sharing — starting server…"
            HostRuntime.serviceForeground -> "Starting…"
            consentRequested -> "Waiting for screen-capture consent…"
            else -> "Not sharing"
        }
        if (testPattern) return
        val viewers = HostStats.activeSessionCount
        val audioPermission = checkSelfPermission(Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED
        HostStats.audioPermissionGranted = audioPermission
        val audioStatus = when {
            HostStats.audioCaptureActive -> "Audio: capturing system playback"
            audioPermission && sharing -> "Audio: system playback (waiting for an audio-enabled viewer)"
            audioPermission -> "Audio: system playback only"
            else -> "Audio: off (microphone permission denied — video still shares)"
        }
        detailView.text = "Viewers: $viewers  ·  Port: ${HostConfig.httpPort}  ·  ${HostConfig.fps} fps  ·  long edge ${HostConfig.captureMaxEdge}px" +
            (if (HostConfig.tailnetOnly) "  ·  tailnet only" else "") +
            "\n$audioStatus"
        urlView.text = if (sharing && ready) {
            HostService.hostUrls(HostConfig.httpPort).joinToString("\n")
        } else {
            "—"
        }
        keyView.text = HostStats.hostKey.ifEmpty { "—" }
        errorView.text = HostStats.lastError
        errorView.visibility = if (HostStats.lastError.isEmpty()) View.GONE else View.VISIBLE
        startButton.isEnabled = !sharing && !HostRuntime.serviceForeground && !consentRequested
        stopButton.isEnabled = sharing || HostRuntime.serviceForeground || consentRequested
        val pending = HostStats.pendingApprovalCount
        approvalView.text = if (pending > 0) "Approval needed: $pending" else "No approval requests"
        approvalView.setTextColor(if (pending > 0) ACCENT else TEXT)
        reviewButton.text = if (pending > 0) "Review approvals ($pending)" else "Review approvals"
        reviewButton.isEnabled = sharing || pending > 0
        val authReady = svc != null && svc.hasAuthState()
        if (authReady) {
            lastServiceAuthReady = true
        } else {
            if (lastServiceAuthReady || cachedIdleDeviceCount < 0) refreshIdleDeviceCount()
            lastServiceAuthReady = false
        }
        val trustedCount = if (authReady) HostStats.trustedDeviceCount else cachedIdleDeviceCount.coerceAtLeast(0)
        devicesView.text = "Trusted devices: $trustedCount"
        // Idle management reads/revokes the app-private store directly; no HostService or
        // network listener is needed. Review approvals stays gated on sharing/pending above.
        manageButton.isEnabled = true
        if (::remoteInputStatusView.isInitialized && ::remoteAllowSwitch.isInitialized) {
            val bound = RemoteInputAccessibilityService.isBound()
            val allowed = RemoteInputController.isAllowed()
            remoteInputStatusView.text = when {
                !bound -> "Off: enable TailRemote remote control in Accessibility settings"
                !allowed -> "Ready: turn on Allow remote control"
                sharing -> "On: approved viewers can control this phone"
                else -> "On: control works while sharing with an approved viewer"
            }
            remoteAllowSwitch.isEnabled = bound
            if (remoteAllowSwitch.isChecked != allowed) {
                updatingRemoteSwitch = true
                remoteAllowSwitch.isChecked = allowed
                updatingRemoteSwitch = false
            }
        }
    }

    private fun refreshIdleDeviceCount() {
        cachedIdleDeviceCount = try {
            deviceAdmin.deviceCount()
        } catch (_: Throwable) {
            0
        }
    }
}
