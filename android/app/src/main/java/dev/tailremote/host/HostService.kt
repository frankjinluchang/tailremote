package dev.tailremote.host

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.hardware.display.DisplayManager
import android.media.projection.MediaProjection
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.DisplayMetrics
import android.view.WindowManager
import dev.tailremote.host.auth.ApproveResult
import dev.tailremote.host.auth.AuthLog
import dev.tailremote.host.auth.AuthState
import dev.tailremote.host.auth.ClearDeniedResult
import dev.tailremote.host.auth.DeviceStores
import dev.tailremote.host.auth.DeviceView
import dev.tailremote.host.auth.PendingView
import dev.tailremote.host.auth.RevokeResult
import dev.tailremote.host.capture.CaptureController
import dev.tailremote.host.capture.CaptureGeometry
import dev.tailremote.host.capture.PlaybackAudioCapture
import dev.tailremote.host.control.HostControl
import dev.tailremote.host.input.RemoteInputAccessibilityService
import dev.tailremote.host.input.RemoteInputController
import dev.tailremote.host.net.AndroidAssetSource
import dev.tailremote.host.net.AndroidKeyProtector
import dev.tailremote.host.net.DirectServer
import dev.tailremote.host.net.Router
import dev.tailremote.host.net.TlsIdentity
import dev.tailremote.host.net.TlsIdentityFactory
import dev.tailremote.host.net.TlsIdentityStore
import dev.tailremote.host.rtc.SessionManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom

/**
 * Foreground service (mediaProjection type) that owns the host while sharing:
 * MediaProjection -> VirtualDisplay -> MediaCodec capture, tailrtc viewer session(s), the
 * Direct HTTPS server and the approval/auth state. Started from the Activity only after
 * screen-capture consent is granted; becomes foreground immediately.
 */
class HostService : Service() {
    companion object {
        const val ACTION_START = "dev.tailremote.host.action.START"
        const val ACTION_STOP = "dev.tailremote.host.action.STOP"
        private const val CHANNEL_SHARING = "host_sharing"
        private const val CHANNEL_APPROVALS = "host_approvals"
        private const val NOTIF_SHARING = 1001
        const val NOTIF_APPROVALS = 1002
        private const val HEX = "0123456789abcdef"

        @Volatile var running: Boolean = false

        /** Viewer URLs for the current settings; localhost fallback when no network address. */
        fun hostUrls(port: Int): List<String> {
            val ips = LocalNet.advertisedIpv4s(HostConfig.tailnetOnly)
            if (ips.isEmpty()) return listOf("https://127.0.0.1:$port/")
            return ips.map { "https://$it:$port/" }
        }
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    @Volatile private var capture: CaptureController? = null
    @Volatile private var sessions: SessionManager? = null
    @Volatile private var audio: PlaybackAudioCapture? = null
    @Volatile private var projection: MediaProjection? = null
    @Volatile private var server: DirectServer? = null
    @Volatile private var identity: TlsIdentity? = null
    @Volatile private var auth: AuthState? = null
    private var deviceId: String = ""
    private var captureWidth: Int = 0
    private var captureHeight: Int = 0
    private var displayWidth: Int = 0
    private var displayHeight: Int = 0
    private var displayDensity: Int = 0
    private var started = false
    @Volatile private var stopping = false
    private var lastNotifText = ""
    private var lastApprovalCount = 0
    private var displayListener: DisplayManager.DisplayListener? = null

    private val ticker = object : Runnable {
        override fun run() {
            try {
                refreshPeriodicState()
            } catch (_: Throwable) {
            }
            mainHandler.postDelayed(this, 1000)
        }
    }

    override fun onCreate() {
        super.onCreate()
        HostRuntime.service = this
        HostRuntime.serviceStopped = false
        RemoteInputController.init(applicationContext)
        // The input-control arbiter is process-global; its delivery sink only posts to the
        // controller's single input worker so state sends stay FIFO and never run under the
        // arbiter lock.
        RemoteInputController.attachArbiter(HostControl.arbiter)
        RemoteInputController.setControlSender { delivery -> sessions?.deliverControl(delivery) }
        HostControl.attachDeliverySink { delivery -> RemoteInputController.postControlDelivery(delivery) }
        createChannel()
        mainHandler.post(ticker)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            if (started || running) stopSharing("user_stop") else stopSelf()
            return START_NOT_STICKY
        }
        // Android 16 enforces a 5 s deadline: become foreground before any other work.
        try {
            startForeground(
                NOTIF_SHARING,
                buildSharingNotification("Starting…"),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
            )
        } catch (t: Throwable) {
            HostLog.error("STAGE fgs_failed ${t.javaClass.simpleName}: ${t.message}", t)
            HostStats.lastError = "startForeground failed: ${t.message}"
            stopSelf()
            return START_NOT_STICKY
        }
        running = true
        HostRuntime.onServiceForeground(this)
        if (!started) {
            val pending = HostRuntime.takePendingProjection()
            if (pending != null) {
                beginSharing(pending)
            }
        }
        return START_NOT_STICKY
    }

    /** Called on the main thread with the one-time MediaProjection token. */
    fun beginSharing(projection: MediaProjection) {
        if (started || stopping) return
        started = true
        this.projection = projection
        deviceId = loadOrCreateDeviceId()
        val (w, h, density) = realDisplaySize()
        displayWidth = w
        displayHeight = h
        displayDensity = density
        val (cw, ch) = CaptureGeometry.compute(w, h, HostConfig.captureMaxEdge)
        captureWidth = cw
        captureHeight = ch
        HostLog.stage(
            "capture_config display=${w}x${h} density=$density capture=${captureWidth}x${captureHeight} fps=${HostConfig.fps} bitrate=${HostConfig.maxBitrate} tailnetOnly=${HostConfig.tailnetOnly}"
        )

        // Per-sharing-period audio controller reference captured by the session and
        // capture callbacks. It is assigned immediately below, before any HTTP route can
        // create a session, and cannot leak across a later sharing start.
        var audioRef: PlaybackAudioCapture? = null
        val sessionMgr = SessionManager(
            keyframeRequester = { capture?.requestKeyframe() },
            bitrateSetter = { bps -> capture?.setBitrate(bps) },
            onSessionEnded = { _, sessionId -> RemoteInputController.onSessionEnded(sessionId) },
            onAudioActiveChanged = { active -> audioRef?.setActive(active) },
            audioAvailable = { audioRef?.available == true },
            onInputFrame = { sessionId, data -> RemoteInputController.onSessionFrame(sessionId, data) },
            control = HostControl.arbiter
        )
        sessions = sessionMgr
        val audioCap = PlaybackAudioCapture(
            context = applicationContext,
            projection = projection,
            onPacket = { opus, rtpTs -> sessionMgr.onAudioPacket(opus, rtpTs) },
            shouldCapture = { sessionMgr.hasActiveAudio() },
            onFatalError = { reason ->
                mainHandler.post { audioRef?.failClosed(reason) }
            }
        )
        audioRef = audioCap
        audio = audioCap
        HostStats.audioCaptureAvailable = audioCap.available
        HostStats.audioCaptureActive = false
        HostStats.audioLastError = ""
        HostStats.audioLastStage = "audio_idle"
        val cap = CaptureController(
            onFrame = { frame -> sessionMgr.onFrame(frame) },
            onStopped = { mainHandler.post { stopSharing("projection_stopped") } },
            onResize = { cw, ch ->
                captureWidth = cw
                captureHeight = ch
                HostStats.captureWidth = cw
                HostStats.captureHeight = ch
                sessionMgr.notifyDisplayChanged()
                mainHandler.post {
                    try {
                        val (pw, ph, _) = realDisplaySize()
                        displayWidth = pw
                        displayHeight = ph
                        RemoteInputController.onDisplaySize(pw, ph)
                    } catch (_: Throwable) {
                    }
                }
            }
        )
        capture = cap
        try {
            cap.start(projection, captureWidth, captureHeight, density, HostConfig.fps, HostConfig.maxBitrate)
        } catch (t: Throwable) {
            HostLog.error("STAGE capture_start_failed ${t.javaClass.simpleName}: ${t.message}", t)
            HostStats.lastError = "capture start failed: ${t.message}"
            stopSharing("capture_start_failed")
            return
        }
        HostStats.captureActive = true
        HostStats.captureWidth = captureWidth
        HostStats.captureHeight = captureHeight
        HostStats.projectionStarts = HostStats.projectionStarts + 1
        HostStats.stage = "capture_started"
        HostStats.lastError = ""
        HostLog.stage(
            "audio_status permission=${HostStats.audioPermissionGranted} available=${audioCap.available} " +
                "source=system-playback"
        )
        HostRuntime.onSharingStarted()
        RemoteInputController.onSharingStarted(applicationContext, displayWidth, displayHeight)
        updateSharingNotification(force = true)
        registerDisplayFallback()
        mainHandler.post { refreshPendingNotification() }

        // Persistent identity (Keystore-wrapped) + HTTPS listener start off the main thread.
        Thread({
            try {
                val sanIps = (listOf("127.0.0.1") + LocalNet.advertisedIpv4s(HostConfig.tailnetOnly)).distinct()
                val sanDns = buildList {
                    add("localhost")
                    deviceHostName()?.let { add(it) }
                }.distinct()
                val store = TlsIdentityStore(File(filesDir, "tls"), AndroidKeyProtector())
                val stored = store.loadOrCreate(sanIps, sanDns)
                val id: TlsIdentity = stored.identity
                if (stopping) return@Thread
                identity = id
                HostStats.hostKey = id.hostKey
                HostLog.stage(
                    "tls_identity hostKey=${id.hostKey} keyReused=${stored.keyReused} createdKey=${stored.createdKey} " +
                        "renewedCert=${stored.renewedCert} stored=${stored.stored} san=${id.sanIps} dns=$sanDns"
                )
                val a = AuthState(
                    hostKey = id.hostKey,
                    deviceId = deviceId,
                    store = DeviceStores.open(filesDir),
                    // Debug P0 harness only; auto-approval uses the normal persistent
                    // device/cookie path and is not reachable from release builds.
                    autoApprove = { HostConfig.autoApprove && BuildConfig.DEBUG },
                    grantInUse = { gid -> sessionMgr.isOwnerActive(gid) },
                    log = { msg -> HostLog.stage(if (BuildConfig.DEBUG) msg else AuthLog.redact(msg)) }
                )
                auth = a
                val router = Router(
                    assets = AndroidAssetSource(assets),
                    auth = a,
                    sessions = sessionMgr,
                    statusProvider = { buildStatusJson(id) },
                    debugProvider = { buildDebugJson(id) },
                    debugEnabled = BuildConfig.DEBUG,
                    onViewerReloadRequired = { HostControl.arbiter.noteReloadRequiredDenial() }
                )
                val srv = DirectServer(
                    port = HostConfig.httpPort,
                    routes = router::handle,
                    log = { msg -> HostLog.http(msg) }
                )
                if (stopping) return@Thread
                server = srv
                val started = srv.start(TlsIdentityFactory.buildSslContext(id)) {
                    if (!stopping) {
                        HostRuntime.httpReady = true
                        HostStats.stage = "http_ready"
                    }
                }
                if (!started || stopping) {
                    HostLog.stage("server_start_aborted stopping=$stopping started=$started")
                    srv.stop()
                    server = null
                    HostRuntime.httpReady = false
                    return@Thread
                }
                HostLog.stage("host_key ${id.hostKey} san=${id.sanIps}")
                HostLog.stage("urls ${hostUrls(HostConfig.httpPort).joinToString(" ")}")
                mainHandler.post { updateSharingNotification(force = true) }
            } catch (t: Throwable) {
                HostLog.error("STAGE server_start_failed ${t.javaClass.simpleName}: ${t.message}", t)
                HostStats.lastError = "server start failed: ${t.message}"
                mainHandler.post { stopSharing("server_start_failed") }
            }
        }, "tailremote-server-start").start()
    }

    /** Product Stop button / notification Stop action. Safe to call on the main thread. */
    fun stopFromUi() {
        stopSharing("user_stop")
    }

    private fun stopSharing(reason: String) {
        if (stopping) return
        stopping = true
        HostLog.stage("stop_sharing reason=$reason")
        if (HostStats.captureActive) {
            HostStats.projectionStops = HostStats.projectionStops + 1
        }
        running = false
        HostStats.captureActive = false
        HostStats.activeSessionCount = 0
        HostStats.stage = "stopped:$reason"
        HostRuntime.onSharingStopped()
        RemoteInputController.onSharingStopped()
        unregisterDisplayFallback()
        cancelApprovalNotification()
        val srv = server
        server = null
        try {
            srv?.stop()
        } catch (_: Throwable) {
        }
        // Explicit audio stop alongside the session-state callback; idempotent and
        // fail-closed. Clear the field first so a racing session-state notification cannot
        // restart capture while sharing is being torn down.
        val audioCap = audio
        audio = null
        try {
            audioCap?.close()
        } catch (_: Throwable) {
        }
        HostStats.audioCaptureActive = false
        HostStats.audioCaptureAvailable = false
        val ss = sessions
        sessions = null
        try {
            ss?.endAll()
        } catch (_: Throwable) {
        }
        val cap = capture
        capture = null
        try {
            cap?.stop()
        } catch (_: Throwable) {
        }
        started = false
        auth = null
        identity = null
        projection = null
        HostRuntime.clearPendingProjection()
        HostRuntime.serviceStopped = true
        HostRuntime.serviceForeground = false
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Throwable) {
        }
        stopSelf()
    }

    override fun onDestroy() {
        mainHandler.removeCallbacks(ticker)
        if (!stopping) {
            stopSharing("service_destroy")
        }
        if (HostRuntime.service === this) {
            HostRuntime.service = null
            HostRuntime.serviceForeground = false
        }
        HostStats.captureActive = false
        HostRuntime.onSharingStopped()
        super.onDestroy()
    }

    fun debugRtcStats(): String = try {
        sessions?.currentStats() ?: ""
    } catch (_: Throwable) {
        ""
    }

    fun debugSessionInfo(): JSONObject = try {
        sessions?.debugInfo() ?: JSONObject()
    } catch (_: Throwable) {
        JSONObject()
    }

    private fun refreshPeriodicState() {
        val s = sessions
        val a = auth
        val audioCap = audio
        HostStats.audioCaptureActive = audioCap?.capturing == true
        HostStats.audioCaptureAvailable = audioCap?.available == true
        HostStats.audioAvailable = audioCap?.available == true
        HostStats.activeSessionCount = s?.activeCount() ?: 0
        val pending = a?.pendingCount() ?: 0
        HostStats.pendingApprovalCount = pending
        HostStats.trustedDeviceCount = a?.deviceCount() ?: 0
        HostStats.deniedSourceCount = a?.deniedCount() ?: 0
        if (HostRuntime.sharing) updateSharingNotification(force = false)
        refreshPendingNotification(pending)
    }

    // ---------------------------------------------------------------- in-process admin access
    // Only the app's own non-exported admin screens call these; there is no network admin route.

    fun pendingViews(): List<PendingView> = try {
        auth?.pendingViews() ?: emptyList()
    } catch (_: Throwable) {
        emptyList()
    }

    fun approvePersistent(request: String): ApproveResult =
        auth?.approvePersistent(request) ?: ApproveResult(false, "Sharing is not running.")

    fun denyRequest(request: String): Boolean {
        val denied = auth?.deny(request) ?: false
        if (denied) refreshPeriodicState()
        return denied
    }

    /** True while the sharing server's AuthState is initialized and authoritative. */
    fun hasAuthState(): Boolean = auth != null

    fun deviceViews(): List<DeviceView> = try {
        auth?.deviceViews() ?: emptyList()
    } catch (_: Throwable) {
        emptyList()
    }

    fun deniedViews(): List<String> = try {
        auth?.deniedViews() ?: emptyList()
    } catch (_: Throwable) {
        emptyList()
    }

    /**
     * Remove one blocked source through the live AuthState and persist it. Returns null when
     * auth is not initialized (service starting/tearing down): the caller must not write the
     * store directly during that window. Removing a block only lets the source ask again.
     */
    fun clearDenied(peerIp: String): ClearDeniedResult? {
        val a = auth ?: return null
        val r = a.clearDenied(peerIp)
        HostLog.stage(
            if (BuildConfig.DEBUG) {
                "ui_clear_denied source=$peerIp removed=${r.removed} persisted=${r.persisted}"
            } else {
                AuthLog.redact("ui_clear_denied source=$peerIp removed=${r.removed} persisted=${r.persisted}")
            }
        )
        refreshPeriodicState()
        return r
    }

    /**
     * Revoke through the live AuthState (in-memory grants + owned sessions) and persist.
     * Returns null when auth is not initialized (service starting/tearing down): the caller
     * must not claim a revoke or write the store directly during that window.
     */
    fun revokeDeviceFromUi(deviceId: String): RevokeResult? {
        val a = auth ?: return null
        val r = a.revokeDevice(deviceId)
        val s = sessions
        var ended = 0
        if (s != null) {
            for (gid in r.grants) {
                ended += s.endSessionsForOwner(gid)
            }
        }
        HostLog.stage(if (BuildConfig.DEBUG) "ui_revoke_device id=$deviceId grants=${r.grants.size} endedSessions=$ended persisted=${r.persisted}" else AuthLog.redact("ui_revoke_device id=$deviceId grants=${r.grants.size} endedSessions=$ended persisted=${r.persisted}"))
        refreshPeriodicState()
        return r
    }

    fun pendingViewCount(): Int = auth?.pendingCount() ?: 0

    // ---------------------------------------------------------------- display rotation fallback

    /**
     * API 29-33 fallback for rotation: the default display size change drives the same
     * CaptureController.resize path as API 34's onCapturedContentResize. API 34+ uses the
     * callback only, so the two sources never fight.
     */
    private fun registerDisplayFallback() {
        if (Build.VERSION.SDK_INT >= 34) return
        val dm = getSystemService(DisplayManager::class.java) ?: return
        val l = object : DisplayManager.DisplayListener {
            override fun onDisplayAdded(displayId: Int) {}
            override fun onDisplayRemoved(displayId: Int) {}
            override fun onDisplayChanged(displayId: Int) {
                if (displayId != android.view.Display.DEFAULT_DISPLAY) return
                val (w, h, _) = realDisplaySize()
                HostLog.stage("display_changed display=${w}x${h}")
                capture?.resize(w, h)
            }
        }
        try {
            dm.registerDisplayListener(l, mainHandler)
            displayListener = l
        } catch (t: Throwable) {
            HostLog.warn("STAGE display_listener_failed ${t.javaClass.simpleName}: ${t.message}")
        }
    }

    private fun unregisterDisplayFallback() {
        val l = displayListener
        displayListener = null
        if (l != null) {
            try {
                getSystemService(DisplayManager::class.java)?.unregisterDisplayListener(l)
            } catch (_: Throwable) {
            }
        }
    }

    private fun deviceHostName(): String? = try {
        val h = java.net.InetAddress.getLocalHost().hostName
        h?.takeIf { it.isNotBlank() && it != "localhost" }
    } catch (_: Throwable) {
        null
    }

    private fun loadOrCreateDeviceId(): String {
        val dir = File(filesDir, "host")
        val f = File(dir, "device-id")
        try {
            if (f.exists()) {
                val s = f.readText(Charsets.UTF_8).trim()
                if (s.length == 32 && s.all { it in '0'..'9' || it in 'a'..'f' }) return s
            }
        } catch (_: Throwable) {
        }
        val id = randomHex(16)
        try {
            dir.mkdirs()
            val tmp = File(dir, "device-id.tmp")
            tmp.writeText(id, Charsets.UTF_8)
            if (!tmp.renameTo(f)) {
                f.delete()
                if (!tmp.renameTo(f)) return id
            }
        } catch (_: Throwable) {
        }
        return id
    }

    @Suppress("DEPRECATION")
    private fun realDisplaySize(): Triple<Int, Int, Int> {
        val wm = getSystemService(WindowManager::class.java)
        if (Build.VERSION.SDK_INT >= 30) {
            val bounds = wm.maximumWindowMetrics.bounds
            val w = if (bounds.width() > 0) bounds.width() else resources.displayMetrics.widthPixels
            val h = if (bounds.height() > 0) bounds.height() else resources.displayMetrics.heightPixels
            return Triple(w, h, resources.configuration.densityDpi)
        }
        val dm = DisplayMetrics()
        wm.defaultDisplay.getRealMetrics(dm)
        return Triple(dm.widthPixels, dm.heightPixels, dm.densityDpi)
    }

    private fun buildStatusJson(id: TlsIdentity): JSONObject {
        val a = auth
        val s = sessions
        val debug = s?.debugInfo()
        val active = s?.activeCount() ?: 0
        val audioCap = audio
        val audioAvailable = audioCap?.available == true
        val audioCapturing = audioCap?.capturing == true
        HostStats.audioCaptureActive = audioCapturing
        HostStats.audioCaptureAvailable = audioAvailable
        HostStats.audioAvailable = audioAvailable
        val display = JSONObject()
            .put("id", "main")
            .put("name", "Phone screen")
            .put("width", captureWidth)
            .put("height", captureHeight)
            .put("pixelWidth", captureWidth)
            .put("pixelHeight", captureHeight)
            .put("refreshRate", HostConfig.fps)
            .put("primary", true)
            .put("isVirtual", false)
            .put("hdr", false)
            .put("modes", JSONArray())
        val sessionsArr = JSONArray()
        val sess = debug?.optJSONArray("sessions")
        if (sess != null) {
            for (i in 0 until sess.length()) {
                val o = sess.optJSONObject(i) ?: continue
                sessionsArr.put(
                    JSONObject().put("connected", o.optBoolean("connected", false))
                )
            }
        } else {
            val ids = debug?.optJSONArray("activeSessionIds") ?: JSONArray()
            for (i in 0 until ids.length()) {
                sessionsArr.put(
                    JSONObject().put("connected", debug?.optBoolean("connected", false) ?: false)
                )
            }
        }
        val root = JSONObject()
        root.put("deviceId", deviceId)
        root.put("hostKey", id.hostKey)
        root.put("name", "Android " + Build.MODEL)
        root.put("platform", "android")
        root.put("deviceType", "mobile")
        root.put("language", "en")
        root.put("codecs", JSONArray().put("H264"))
        root.put("screenRecording", HostStats.captureActive)
        root.put(
            "audio",
            JSONObject()
                .put("supported", audioAvailable)
                .put("available", audioAvailable)
                .put("buildSupported", true)
                .put("capturing", audioCapturing)
                .put("permissionGranted", HostStats.audioPermissionGranted)
                .put("mode", "system-playback")
                .put("codec", "opus")
                .put("sampleRate", 48000)
                .put("channels", 2)
                .put("source", if (HostStats.audioSource.isEmpty()) "playback" else HostStats.audioSource)
                .put("activeSessions", debug?.optInt("audioActiveSessions", HostStats.audioActiveSessions) ?: HostStats.audioActiveSessions)
                .put("negotiatedSessions", debug?.optInt("audioNegotiatedSessions", HostStats.audioNegotiatedSessions) ?: HostStats.audioNegotiatedSessions)
                .put("packetsSent", HostStats.audioSessionPacketsSent)
                .put("packetsDropped", HostStats.audioSessionPacketsDropped)
                .put("lastError", if (HostStats.audioLastError.isEmpty()) JSONObject.NULL else HostStats.audioLastError)
        )
        root.put(
            "accessibility",
            RemoteInputAccessibilityService.isBound() &&
                RemoteInputController.isAllowed() &&
                HostRuntime.sharing
        )
        root.put("stylus", false)
        root.put("supportsQualityMode", false)
        root.put("sameDevice", false)
        root.put("localSettings", JSONObject())
        root.put("displays", JSONArray().put(display))
        root.put("connections", active)
        root.put("networkError", false)
        root.put("launchAtLogin", false)
        root.put("remoteUnlock", false)
        root.put("canUnlock", false)
        root.put("sessionLocked", false)
        root.put("displayModes", false)
        root.put("virtualDisplays", false)
        root.put("virtualDisplayDriverInstalled", false)
        root.put("embeddedCursor", false)
        root.put("scrollDirection", "natural")
        root.put("access", JSONObject().put("pendingCount", a?.pendingCount() ?: 0).put("deviceCount", a?.deviceCount() ?: 0))
        root.put("sessions", sessionsArr)
        root.put("inputControl", HostControl.arbiter.statusJson())
        root.put("update", JSONObject().put("current", BuildConfig.VERSION_NAME))
        root.put("lastSessionError", if (HostStats.lastError.isEmpty()) JSONObject.NULL else HostStats.lastError)
        return root
    }

    private fun buildDebugJson(id: TlsIdentity): JSONObject {
        val o = HostStats.toJson()
        o.put("rtcStats", debugRtcStats())
        o.put("session", debugSessionInfo())
        o.put("authPending", auth?.pendingCount() ?: 0)
        o.put("authDevices", auth?.deviceCount() ?: 0)
        o.put("authDenied", auth?.deniedCount() ?: 0)
        o.put("hostKey", id.hostKey)
        o.put("serverReady", HostRuntime.httpReady)
        o.put("remoteInput", RemoteInputController.debugJson())
        o.put("inputControl", HostControl.arbiter.statusJson())
        return o
    }

    private fun createChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL_SHARING) == null) {
            val ch = NotificationChannel(CHANNEL_SHARING, "Screen sharing", NotificationManager.IMPORTANCE_LOW)
            ch.description = "Ongoing notification while the screen is shared"
            ch.setShowBadge(false)
            nm.createNotificationChannel(ch)
        }
        if (nm.getNotificationChannel(CHANNEL_APPROVALS) == null) {
            val ch = NotificationChannel(CHANNEL_APPROVALS, "Connection approval", NotificationManager.IMPORTANCE_HIGH)
            ch.description = "A browser is waiting for you to approve its connection"
            ch.setShowBadge(true)
            nm.createNotificationChannel(ch)
        }
    }

    @Suppress("DEPRECATION")
    private fun buildSharingNotification(text: String): Notification {
        val contentIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, HostService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopAction = Notification.Action.Builder(
            android.R.drawable.ic_menu_close_clear_cancel,
            "Stop",
            stopIntent
        ).build()
        return Notification.Builder(this, CHANNEL_SHARING)
            .setContentTitle("TailRemote")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_menu_share)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setContentIntent(contentIntent)
            .addAction(stopAction)
            .build()
    }

    private fun updateSharingNotification(force: Boolean) {
        val text = if (!HostRuntime.sharing) {
            "Starting…"
        } else {
            val n = sessions?.activeCount() ?: 0
            val audio = if (HostStats.audioCaptureActive) " + audio" else ""
            "Sharing screen$audio — $n viewer" + (if (n == 1) "" else "s")
        }
        if (!force && text == lastNotifText) return
        lastNotifText = text
        try {
            getSystemService(NotificationManager::class.java).notify(NOTIF_SHARING, buildSharingNotification(text))
        } catch (t: Throwable) {
            HostLog.warn("STAGE notify_failed ${t.message}")
        }
    }

    private fun refreshPendingNotification(count: Int = pendingViewCount()) {
        if (count == lastApprovalCount) return
        lastApprovalCount = count
        if (count > 0) postApprovalNotification(count) else cancelApprovalNotification()
    }

    /**
     * Approval notification: generic text only (no pairing code, viewer name, IP or host
     * key), private visibility with a generic public version, tap opens the approval
     * screen. Updated/removed by the 1 s ticker as the pending count changes.
     */
    private fun postApprovalNotification(count: Int) {
        try {
            if (Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED
            ) {
                return
            }
            val open = PendingIntent.getActivity(
                this,
                2,
                Intent(this, ApprovalActivity::class.java).addFlags(
                    Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_NEW_TASK
                ),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val text = if (count == 1) "A browser wants to connect." else "$count browsers want to connect."
            val publicVersion = Notification.Builder(this, CHANNEL_APPROVALS)
                .setContentTitle("TailRemote")
                .setContentText("Approval requested")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .setContentIntent(open)
                .setAutoCancel(true)
                .build()
            val n = Notification.Builder(this, CHANNEL_APPROVALS)
                .setContentTitle("Approval requested")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(publicVersion)
                .setCategory(Notification.CATEGORY_EVENT)
                .setContentIntent(open)
                .setAutoCancel(true)
                .setOnlyAlertOnce(true)
                .build()
            getSystemService(NotificationManager::class.java).notify(NOTIF_APPROVALS, n)
        } catch (t: Throwable) {
            HostLog.warn("STAGE approval_notify_failed ${t.message}")
        }
    }

    private fun cancelApprovalNotification() {
        lastApprovalCount = 0
        try {
            getSystemService(NotificationManager::class.java).cancel(NOTIF_APPROVALS)
        } catch (_: Throwable) {
        }
    }

    private fun randomHex(bytes: Int): String {
        val b = ByteArray(bytes)
        SecureRandom().nextBytes(b)
        val sb = StringBuilder(bytes * 2)
        for (x in b) {
            sb.append(HEX[(x.toInt() shr 4) and 0x0f])
            sb.append(HEX[x.toInt() and 0x0f])
        }
        return sb.toString()
    }
}
