package dev.tailremote.host

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.media.projection.MediaProjection
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.DisplayMetrics
import android.view.WindowManager
import dev.tailremote.host.auth.AuthState
import dev.tailremote.host.auth.FileDeviceStore
import dev.tailremote.host.capture.CaptureController
import dev.tailremote.host.net.AndroidAssetSource
import dev.tailremote.host.net.DirectServer
import dev.tailremote.host.net.Router
import dev.tailremote.host.net.TlsIdentity
import dev.tailremote.host.net.TlsIdentityFactory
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
        private const val NOTIF_SHARING = 1001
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
        deviceId = loadOrCreateDeviceId()
        val (w, h, density) = realDisplaySize()
        displayWidth = w
        displayHeight = h
        displayDensity = density
        val longEdge = maxOf(w, h, 1)
        val scale = minOf(1.0, HostConfig.captureMaxEdge.toDouble() / longEdge.toDouble())
        captureWidth = maxOf(2, ((w * scale).toInt() / 2) * 2)
        captureHeight = maxOf(2, ((h * scale).toInt() / 2) * 2)
        HostLog.stage(
            "capture_config display=${w}x${h} density=$density capture=${captureWidth}x${captureHeight} fps=${HostConfig.fps} bitrate=${HostConfig.maxBitrate} tailnetOnly=${HostConfig.tailnetOnly}"
        )

        val sessionMgr = SessionManager(
            keyframeRequester = { capture?.requestKeyframe() },
            bitrateSetter = { bps -> capture?.setBitrate(bps) },
            onSessionEnded = { gid, sid -> auth?.endSession(gid, sid) }
        )
        sessions = sessionMgr
        val cap = CaptureController(
            onFrame = { frame -> sessionMgr.onFrame(frame) },
            onStopped = { mainHandler.post { stopSharing("projection_stopped") } }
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
        HostRuntime.onSharingStarted()
        updateSharingNotification(force = true)

        // Identity generation + HTTPS listener start off the main thread.
        Thread({
            try {
                val sanIps = (listOf("127.0.0.1") + LocalNet.advertisedIpv4s(HostConfig.tailnetOnly)).distinct()
                val id = TlsIdentityFactory.generate(sanIps)
                if (stopping) return@Thread
                identity = id
                HostStats.hostKey = id.hostKey
                val a = AuthState(
                    hostKey = id.hostKey,
                    deviceId = deviceId,
                    store = FileDeviceStore(File(filesDir, "auth/devices.json")),
                    autoApprove = { HostConfig.autoApprove && BuildConfig.DEBUG },
                    grantInUse = { gid -> sessionMgr.isOwnerActive(gid) },
                    log = { msg -> HostLog.stage(msg) }
                )
                auth = a
                val router = Router(
                    assets = AndroidAssetSource(assets),
                    auth = a,
                    sessions = sessionMgr,
                    statusProvider = { buildStatusJson(id) },
                    debugProvider = { buildDebugJson(id) },
                    debugEnabled = BuildConfig.DEBUG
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
        val srv = server
        server = null
        try {
            srv?.stop()
        } catch (_: Throwable) {
        }
        val ss = sessions
        sessions = null
        try {
            ss?.endCurrentSession()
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
        HostStats.activeSessionCount = s?.activeCount() ?: 0
        HostStats.pendingApprovalCount = a?.pendingCount() ?: 0
        HostStats.trustedDeviceCount = a?.deviceCount() ?: 0
        if (HostRuntime.sharing) updateSharingNotification(force = false)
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
        val ids = debug?.optJSONArray("activeSessionIds") ?: JSONArray()
        for (i in 0 until ids.length()) {
            sessionsArr.put(
                JSONObject()
                    .put("id", ids.optString(i))
                    .put("connected", debug?.optBoolean("connected", false) ?: false)
            )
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
        root.put("accessibility", false)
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
        o.put("hostKey", id.hostKey)
        o.put("serverReady", HostRuntime.httpReady)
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
            "Sharing screen — $n viewer" + (if (n == 1) "" else "s")
        }
        if (!force && text == lastNotifText) return
        lastNotifText = text
        try {
            getSystemService(NotificationManager::class.java).notify(NOTIF_SHARING, buildSharingNotification(text))
        } catch (t: Throwable) {
            HostLog.warn("STAGE notify_failed ${t.message}")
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
