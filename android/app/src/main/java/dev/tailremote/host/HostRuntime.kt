package dev.tailremote.host

import android.media.projection.MediaProjection
import android.app.Activity

/**
 * Process-wide handoff between the Activity (consent + UI), the foreground service and the
 * debug harness. Main-thread lifecycle transitions happen on the main thread; the fields
 * are volatile so the UI polling loop and HTTP threads observe them safely.
 */
object HostRuntime {
    @Volatile var activity: MainActivity? = null
    @Volatile var activityResumed: Boolean = false
    @Volatile var service: HostService? = null
    @Volatile var serviceForeground: Boolean = false
    @Volatile var httpReady: Boolean = false
    @Volatile var serviceStopped: Boolean = false

    /** True between a successful capture start and capture teardown (UI-facing sharing state). */
    @Volatile var sharing: Boolean = false

    /** Set while a privileged in-app approval/revocation UI is resumed (input gate for P2). */
    @Volatile var adminUiResumed: Boolean = false

    /** Currently resumed privileged admin screen, if any (debug harness evidence). */
    @Volatile var adminActivity: Activity? = null
    @Volatile var approvalActivity: Activity? = null
    @Volatile var devicesActivity: Activity? = null
    @Volatile var settingsActivity: Activity? = null

    private val lock = Any()
    private var adminUiDepth: Int = 0
    private var pendingProjection: MediaProjection? = null

    /** Activity obtained the MediaProjection; hand it to the service (or queue until it is foreground). */
    fun attachProjection(projection: MediaProjection) {
        val svc: HostService?
        synchronized(lock) {
            val s = service
            if (s != null && serviceForeground) {
                svc = s
            } else {
                pendingProjection = projection
                svc = null
            }
        }
        if (svc != null) {
            svc.beginSharing(projection)
        }
    }

    /** HostService.onStartCommand calls this right after startForeground(). */
    fun onServiceForeground(svc: HostService) {
        synchronized(lock) {
            service = svc
            serviceForeground = true
            serviceStopped = false
        }
    }

    fun takePendingProjection(): MediaProjection? {
        synchronized(lock) {
            val p = pendingProjection
            pendingProjection = null
            return p
        }
    }

    fun clearPendingProjection() {
        synchronized(lock) {
            pendingProjection = null
        }
    }

    fun onAdminUiResumed() {
        synchronized(lock) {
            adminUiDepth += 1
            adminUiResumed = adminUiDepth > 0
        }
    }

    fun onAdminUiPaused() {
        synchronized(lock) {
            adminUiDepth = maxOf(0, adminUiDepth - 1)
            adminUiResumed = adminUiDepth > 0
        }
    }

    fun onSharingStarted() {
        sharing = true
        serviceStopped = false
    }

    fun onSharingStopped() {
        sharing = false
        httpReady = false
    }
}
