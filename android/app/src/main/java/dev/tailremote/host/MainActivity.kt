package dev.tailremote.host

import android.annotation.TargetApi
import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.media.projection.MediaProjectionConfig
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * P0 host screen: a full-screen, easily identifiable blue test pattern so the viewer's
 * rendered video can be checked pixel-for-pixel in the emulator proof. On Android 14+
 * the consent intent requests whole-display sharing; the MediaProjection token is
 * single-use, so consent is requested exactly once and reused for all reconnects.
 */
@Suppress("DEPRECATION")
class MainActivity : Activity() {
    companion object {
        private const val TAG = "TailRemoteP0"
        const val EXTRA_AUTOSTART = "p0_autostart"
        private const val REQ_CONSENT = 1001
        private const val BG_COLOR = 0xFF1060A0.toInt()
        private const val SUB_COLOR = 0xFFD0E8FF.toInt()
    }

    private lateinit var mpm: MediaProjectionManager
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var clockView: TextView
    private lateinit var statusView: TextView
    private var ticks = 0
    private var consentRequested = false

    private val tickRunnable = object : Runnable {
        override fun run() {
            ticks++
            clockView.text = "Time " + SimpleDateFormat("HH:mm:ss", Locale.US).format(Date()) + "\nTick " + ticks
            statusView.text = statusLine()
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        mpm = getSystemService(MediaProjectionManager::class.java)
        P0Runtime.activity = this
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        val root = LinearLayout(this)
        root.orientation = LinearLayout.VERTICAL
        root.gravity = Gravity.CENTER
        root.setBackgroundColor(BG_COLOR)
        root.setPadding(48, 48, 48, 48)

        val title = TextView(this).apply {
            text = "TailRemote P0"
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 42f)
            gravity = Gravity.CENTER
        }
        val sub = TextView(this).apply {
            text = "Android host spike"
            setTextColor(SUB_COLOR)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 22f)
            gravity = Gravity.CENTER
        }
        clockView = TextView(this).apply {
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 28f)
            gravity = Gravity.CENTER
        }
        statusView = TextView(this).apply {
            setTextColor(SUB_COLOR)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            gravity = Gravity.CENTER
            text = statusLine()
        }
        root.addView(title)
        root.addView(sub)
        root.addView(clockView)
        root.addView(statusView)
        setContentView(root)
        handler.post(tickRunnable)

        if (intent?.getBooleanExtra(EXTRA_AUTOSTART, false) == true) {
            handler.postDelayed({ beginSharing() }, 400)
        }
    }

    override fun onResume() {
        super.onResume()
        P0Runtime.activityResumed = true
        if (::statusView.isInitialized) statusView.text = statusLine()
    }

    override fun onPause() {
        P0Runtime.activityResumed = false
        super.onPause()
    }

    override fun onDestroy() {
        handler.removeCallbacks(tickRunnable)
        if (P0Runtime.activity === this) {
            P0Runtime.activity = null
            P0Runtime.activityResumed = false
        }
        super.onDestroy()
    }

    /** Request screen-capture consent exactly once per app process. */
    fun beginSharing() {
        if (consentRequested) return
        consentRequested = true
        P0Stats.consentRequests = P0Stats.consentRequests + 1
        try {
            val intent = buildConsentIntent()
            Log.i(TAG, "P0_STAGE consent_launch count=${P0Stats.consentRequests}")
            startActivityForResult(intent, REQ_CONSENT)
        } catch (t: Throwable) {
            consentRequested = false
            Log.e(TAG, "P0_STAGE consent_launch_failed ${t.javaClass.simpleName}: ${t.message}")
            P0Stats.lastError = "consent launch failed: ${t.message}"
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
        if (resultCode != RESULT_OK || data == null) {
            Log.e(TAG, "P0_STAGE consent_denied resultCode=$resultCode")
            P0Stats.lastError = "consent denied resultCode=$resultCode"
            consentRequested = false
            return
        }
        Log.i(TAG, "P0_STAGE consent_result_ok")
        val svc = Intent(this, HostService::class.java).setAction(HostService.ACTION_START)
        startForegroundService(svc)
        // Give the foreground service a moment to start before consuming the one-time token.
        handler.postDelayed({
            try {
                val projection = mpm.getMediaProjection(resultCode, data)
                if (projection == null) {
                    Log.e(TAG, "P0_STAGE get_media_projection_null")
                    P0Stats.lastError = "getMediaProjection returned null"
                } else {
                    Log.i(TAG, "P0_STAGE media_projection_obtained")
                    P0Runtime.attachProjection(projection)
                }
            } catch (t: Throwable) {
                Log.e(TAG, "P0_STAGE get_media_projection_failed ${t.javaClass.simpleName}: ${t.message}")
                P0Stats.lastError = "getMediaProjection failed: ${t.message}"
            }
        }, 300)
    }

    private fun statusLine(): String = when {
        P0Stats.captureActive && P0Runtime.httpReady -> "SHARING on https://<device-ip>:${P0Config.httpPort}/"
        P0Stats.captureActive -> "SHARING (starting HTTPS...)"
        P0Stats.consentRequests > 0 -> "Waiting for screen-capture consent..."
        else -> "Idle"
    }
}
