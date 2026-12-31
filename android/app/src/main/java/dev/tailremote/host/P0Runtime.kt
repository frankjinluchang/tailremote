package dev.tailremote.host

import android.media.projection.MediaProjection

/**
 * Minimal shared state for the P0 spike. All methods are called on the main thread
 * (Activity lifecycle, Service callbacks), so the handoff between the consent result
 * and the foreground service is deterministic.
 */
object P0Runtime {
    @Volatile var activity: MainActivity? = null
    @Volatile var activityResumed: Boolean = false
    @Volatile var service: HostService? = null
    @Volatile var serviceForeground: Boolean = false
    @Volatile var httpReady: Boolean = false
    @Volatile var serviceStopped: Boolean = false

    private val lock = Any()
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

    /** HostService.onStartCommand calls this right after startForeground(); returns a queued projection, if any. */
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
}
