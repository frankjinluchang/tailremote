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
import android.util.Log
import android.view.WindowManager
import dev.tailremote.host.auth.AuthStub
import dev.tailremote.host.capture.CaptureController
import dev.tailremote.host.net.HttpsServer
import dev.tailremote.host.net.Router
import dev.tailremote.host.net.TlsIdentity
import dev.tailremote.host.net.TlsIdentityFactory
import dev.tailremote.host.rtc.SessionManager
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom

/**
 * Foreground service (mediaProjection type) that owns the P0 host: capture pipeline,
 * tailrtc engine and the minimal Direct HTTPS server. Started from the Activity only
 * after screen-capture consent is granted; becomes foreground immediately.
 */
class HostService : Service() {
    companion object {
        private const val TAG = "TailRemoteP0"
        const val ACTION_START = "dev.tailremote.host.action.START"
        private const val CHANNEL_ID = "p0_host"
        private const val NOTIF_ID = 42

        @Volatile var running: Boolean = false
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private var capture: CaptureController? = null
    private var sessions: SessionManager? = null
    private var server: HttpsServer? = null
    private var identity: TlsIdentity? = null
    private var auth: AuthStub? = null
    private var deviceId: String = ""
    private var captureWidth: Int = 0
    private var captureHeight: Int = 0
    private var displayWidth: Int = 0
    private var displayHeight: Int = 0
    private var displayDensity: Int = 0
    private var started = false
    @Volatile private var stopping = false

    override fun onCreate() {
        super.onCreate()
        P0Runtime.service = this
        P0Runtime.serviceStopped = false
        createChannel()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Android 16 enforces a 5 s deadline: become foreground before any other work.
        try {
            startForeground(
                NOTIF_ID,
                buildNotification("Starting..."),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
            )
        } catch (t: Throwable) {
            Log.e(TAG, "P0_STAGE fgs_failed ${t.javaClass.simpleName}: ${t.message}")
            P0Stats.lastError = "startForeground failed: ${t.message}"
            stopSelf()
            return START_NOT_STICKY
        }
        running = true
        P0Runtime.onServiceForeground(this)
        if (!started) {
            val pending = P0Runtime.takePendingProjection()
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
        deviceId = randomHex(16)
        val (w, h, density) = realDisplaySize()
        displayWidth = w
        displayHeight = h
        displayDensity = density
        val longEdge = maxOf(w, h, 1)
        val scale = minOf(1.0, P0Config.captureMaxEdge.toDouble() / longEdge.toDouble())
        captureWidth = maxOf(2, ((w * scale).toInt() / 2) * 2)
        captureHeight = maxOf(2, ((h * scale).toInt() / 2) * 2)
        Log.i(
            TAG,
            "P0_STAGE capture_config display=${w}x${h} density=$density capture=${captureWidth}x${captureHeight} fps=${P0Config.fps} bitrate=${P0Config.maxBitrate}"
        )

        val sessionMgr = SessionManager(
            keyframeRequester = { capture?.requestKeyframe() },
            bitrateSetter = { bps -> capture?.setBitrate(bps) }
        )
        sessions = sessionMgr
        val cap = CaptureController(
            onFrame = { frame -> sessionMgr.onFrame(frame) },
            onStopped = { mainHandler.post { stopSharing("projection_stopped") } }
        )
        capture = cap
        try {
            cap.start(projection, captureWidth, captureHeight, density, P0Config.fps, P0Config.maxBitrate)
        } catch (t: Throwable) {
            Log.e(TAG, "P0_STAGE capture_start_failed ${t.javaClass.simpleName}: ${t.message}")
            P0Stats.lastError = "capture start failed: ${t.message}"
            stopSharing("capture_start_failed")
            return
        }
        P0Stats.captureActive = true
        P0Stats.captureWidth = captureWidth
        P0Stats.captureHeight = captureHeight
        P0Stats.projectionStarts = P0Stats.projectionStarts + 1
        P0Stats.stage = "capture_started"
        updateNotification("Sharing screen on port ${P0Config.httpPort}")

        // Self-signed identity generation + HTTPS listener start off the main thread.
        Thread({
            try {
                val sanIps = (listOf("127.0.0.1") + LocalNet.localIpv4s()).distinct()
                val id = TlsIdentityFactory.generate(sanIps)
                if (stopping) return@Thread
                identity = id
                val a = AuthStub(
                    hostKey = id.hostKey,
                    deviceId = deviceId,
                    autoApprove = P0Config.autoApprove && BuildConfig.DEBUG
                )
                auth = a
                val router = Router(assets, a, sessionMgr) { buildStatusJson(id) }
                val srv = HttpsServer(P0Config.httpPort, router::handle) { msg -> Log.i(TAG, msg) }
                if (stopping) return@Thread
                server = srv
                srv.start(TlsIdentityFactory.buildSslContext(id)) {
                    P0Runtime.httpReady = true
                    P0Stats.stage = "http_ready"
                }
                Log.i(TAG, "P0_STAGE host_key ${id.hostKey} san=${id.sanIps}")
            } catch (t: Throwable) {
                Log.e(TAG, "P0_STAGE server_start_failed ${t.javaClass.simpleName}: ${t.message}", t)
                P0Stats.lastError = "server start failed: ${t.message}"
                mainHandler.post { stopSharing("server_start_failed") }
            }
        }, "p0-server-start").start()
    }

    private fun stopSharing(reason: String) {
        if (stopping) return
        stopping = true
        Log.i(TAG, "P0_STAGE stop_sharing reason=$reason")
        running = false
        P0Stats.captureActive = false
        P0Stats.stage = "stopped:$reason"
        P0Runtime.httpReady = false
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
        P0Runtime.serviceStopped = true
        P0Runtime.serviceForeground = false
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Throwable) {
        }
        stopSelf()
    }

    override fun onDestroy() {
        if (!stopping) {
            stopSharing("service_destroy")
        }
        if (P0Runtime.service === this) {
            P0Runtime.service = null
            P0Runtime.serviceForeground = false
        }
        P0Stats.captureActive = false
        P0Runtime.httpReady = false
        super.onDestroy()
    }

    fun debugRtcStats(): String = try {
        sessions?.debugStats() ?: ""
    } catch (_: Throwable) {
        ""
    }

    fun debugSessionInfo(): JSONObject = try {
        sessions?.debugInfo() ?: JSONObject()
    } catch (_: Throwable) {
        JSONObject()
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
        val display = JSONObject()
            .put("id", "main")
            .put("name", "Android screen")
            .put("width", captureWidth)
            .put("height", captureHeight)
            .put("pixelWidth", captureWidth)
            .put("pixelHeight", captureHeight)
            .put("refreshRate", P0Config.fps)
            .put("primary", true)
            .put("isVirtual", false)
            .put("hdr", false)
            .put("modes", JSONArray())
        val root = JSONObject()
        root.put("deviceId", deviceId)
        root.put("hostKey", id.hostKey)
        root.put("name", "Android " + Build.MODEL)
        root.put("platform", "android")
        root.put("deviceType", "mobile")
        root.put("language", "en")
        root.put("codecs", JSONArray().put("H264"))
        root.put("screenRecording", P0Stats.captureActive)
        root.put("accessibility", false)
        root.put("stylus", false)
        root.put("supportsQualityMode", false)
        root.put("sameDevice", false)
        root.put("localSettings", JSONObject())
        root.put("displays", JSONArray().put(display))
        root.put("connections", 0)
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
        root.put("access", JSONObject().put("pendingCount", 0).put("deviceCount", 1))
        root.put("sessions", JSONArray())
        root.put("update", JSONObject().put("current", "0.0.1-p0"))
        root.put("lastSessionError", if (P0Stats.lastError.isEmpty()) JSONObject.NULL else P0Stats.lastError)
        return root
    }

    private fun createChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            val ch = NotificationChannel(CHANNEL_ID, "TailRemote P0 screen sharing", NotificationManager.IMPORTANCE_LOW)
            ch.description = "Ongoing screen sharing notification"
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification {
        val pi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("TailRemote P0")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_menu_share)
            .setOngoing(true)
            .setContentIntent(pi)
            .build()
    }

    private fun updateNotification(text: String) {
        try {
            getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification(text))
        } catch (t: Throwable) {
            Log.w(TAG, "P0_STAGE notify_failed ${t.message}")
        }
    }

    private fun randomHex(bytes: Int): String {
        val b = ByteArray(bytes)
        SecureRandom().nextBytes(b)
        val sb = StringBuilder(bytes * 2)
        for (x in b) {
            sb.append("0123456789abcdef"[(x.toInt() shr 4) and 0x0f])
            sb.append("0123456789abcdef"[x.toInt() and 0x0f])
        }
        return sb.toString()
    }
}
