package dev.tailremote.host.control

import org.json.JSONObject

/** One host -> viewer text message in a delivery batch. */
data class ControlSend(
    val sessionId: String,
    val text: String,
    val requireConnected: Boolean
)

/**
 * Ordered host-side work for one accepted control transition/hello/denial. The arbiter
 * enqueues this while holding its lock so FIFO order matches transition order; the delivery
 * sink must only post it asynchronously (never send a datachannel message or call back into
 * the arbiter synchronously). Android's worker task runs [cancelReason] first, then sends.
 */
data class ControlDelivery(
    val cancelReason: String?,
    val sends: List<ControlSend>
)

/**
 * Pure-JVM in-memory host input-control arbitration (fork.13):
 *  - per-session lease keyed by host session id, plus monotonic host-global epoch;
 *  - auto-grant only at RTC-connected when no lease and no other live connected session;
 *  - any live connected session may Take immediately; old holder is cancelled;
 *  - holder-only Release; non-holder Release is denied (rate-limited text message);
 *  - holder disconnect/session end clears the lease with no auto-handover;
 *  - standing clear (Android allow-switch off / service loss) clears without ending sessions;
 *  - strict frame validation, per-session hello/take+release/denied rate limits;
 *  - atomic input holder gate (check + inject under the arbiter lock) and counters;
 *  - no persistence and no ids/labels of other sessions in status.
 *
 * Locking: this class owns one lock. Callers must never hold a host/session state lock in a
 * direction opposite to `SessionManager.lock -> arbiter`; delivery callbacks run under the
 * arbiter lock and must not send or block. Input work executes a caller block while the
 * arbiter lock is held, serializing it with lease transitions.
 */
class ControlArbiter(
    private val nowMonoMs: () -> Long = { System.nanoTime() / 1_000_000L },
    private val nowWallMs: () -> Long = { System.currentTimeMillis() },
    private val onDelivery: (ControlDelivery) -> Unit = {}
) {
    companion object {
        const val HELLO_RATE_MS = 500L
        const val TAKE_RELEASE_RATE_MS = 250L
        const val DENIED_RATE_MS = 1000L
        const val CANCEL_CHANGED = "control_changed"
        const val CANCEL_ALLOW_OFF = "allow_off"
    }

    private data class Lease(
        val sessionId: String,
        val ownerGrantId: String,
        val label: String,
        val sinceMs: Long
    )

    private class LiveSession(
        val sessionId: String,
        val ownerGrantId: String,
        val label: String
    ) {
        var connected: Boolean = false
        var lastHelloMs: Long? = null
        var lastTakeReleaseMs: Long? = null
        var lastDeniedMs: Long? = null
    }

    private val lock = Any()
    private val live = LinkedHashMap<String, LiveSession>()
    private var lease: Lease? = null
    private var epoch: Long = 0L

    private var inputDroppedNotController: Long = 0L
    private var controlTakeovers: Long = 0L
    private var controlReleases: Long = 0L
    private var reloadRequiredDenials: Long = 0L
    private var invalidControlFrames: Long = 0L
    private var rateLimited: Long = 0L

    // ------------------------------------------------------------------ host lifecycle

    /** Register a freshly created live session; it is not connected and cannot own control yet. */
    fun registerSession(sessionId: String, ownerGrantId: String, label: String) {
        if (sessionId.isEmpty()) return
        val clean = ControlLabels.sanitize(label)
        synchronized(lock) {
            live[sessionId] = LiveSession(sessionId, ownerGrantId, clean)
        }
    }

    /** RTC connected transition: auto-grant only when no lease and no other live connected session. */
    fun onConnected(sessionId: String) {
        synchronized(lock) {
            val s = live[sessionId] ?: return
            if (s.connected) return
            s.connected = true
            if (lease == null) {
                var otherConnected = false
                for ((id, other) in live) {
                    if (id != sessionId && other.connected) {
                        otherConnected = true
                        break
                    }
                }
                if (!otherConnected) {
                    lease = Lease(sessionId, s.ownerGrantId, s.label, nowWallMs())
                    epoch += 1
                    broadcast(cancelReason = null)
                }
            }
        }
    }

    /**
     * RTC disconnected transition. A holder disconnect cancels and clears with no handover;
     * the session stays live until its end/reap. A disconnected non-holder leaves the lease.
     */
    fun onDisconnected(sessionId: String) {
        synchronized(lock) {
            val s = live[sessionId] ?: return
            if (!s.connected) return
            s.connected = false
            if (lease?.sessionId == sessionId) {
                lease = null
                epoch += 1
                broadcast(cancelReason = CANCEL_CHANGED)
            }
        }
    }

    /**
     * Session close/revoke/reap/sharing-stop. A holder end clears, cancels and broadcasts;
     * a non-holder end leaves the lease unchanged (no auto-handover).
     */
    fun onSessionEnded(sessionId: String) {
        synchronized(lock) {
            live.remove(sessionId) ?: return
            if (lease?.sessionId == sessionId) {
                lease = null
                epoch += 1
                broadcast(cancelReason = CANCEL_CHANGED)
            }
        }
    }

    /** Standing clear (Android allow-switch off, accessibility service lost). Returns true if a lease changed. */
    fun clearLease(cancelReason: String = CANCEL_CHANGED): Boolean = synchronized(lock) {
        if (lease == null) return false
        lease = null
        epoch += 1
        broadcast(cancelReason = cancelReason)
        true
    }

    // ------------------------------------------------------------------ data-channel control

    /**
     * Process one non-binary-input message from [sessionId]. Returns true when it was
     * control-related (valid or invalid); false means it is legacy/unknown text for the
     * caller to handle (request-keyframe/video-ready). Sends no response for invalid or
     * rate-limited frames. Delivery is enqueued in arbitration order while holding the lock.
     */
    fun handleDataMessage(sessionId: String, data: ByteArray, monoMs: Long = nowMonoMs()): Boolean {
        val parsed = ControlProtocol.classify(data)
        if (parsed is ParsedControl.None) return false
        if (parsed is ParsedControl.Invalid) {
            synchronized(lock) { invalidControlFrames += 1 }
            return true
        }
        parsed as ParsedControl.Valid
        synchronized(lock) {
            val s = live[sessionId] ?: return true
            when (parsed.frame) {
                ControlFrame.HELLO -> {
                    if (within(s.lastHelloMs, monoMs, HELLO_RATE_MS)) {
                        rateLimited += 1
                        return true
                    }
                    s.lastHelloMs = monoMs
                    val text = stateFor(sessionId)
                    dispatch(
                        ControlDelivery(
                            cancelReason = null,
                            sends = listOf(
                                ControlSend(sessionId, text, requireConnected = false)
                            )
                        )
                    )
                }

                ControlFrame.TAKE, ControlFrame.RELEASE -> {
                    if (within(s.lastTakeReleaseMs, monoMs, TAKE_RELEASE_RATE_MS)) {
                        rateLimited += 1
                        return true
                    }
                    // Rate check precedes the action; an accepted frame consumes the window even
                    // when the action is a holder no-op, a disconnect no-op, or a denial.
                    s.lastTakeReleaseMs = monoMs
                    if (parsed.frame == ControlFrame.TAKE) handleTake(s) else handleRelease(s, monoMs)
                }
            }
        }
        return true
    }

    private fun handleTake(session: LiveSession) {
        // Take is allowed only for a live connected session; no denied action exists for take.
        if (!session.connected) return
        if (lease?.sessionId == session.sessionId) return // idempotent holder no-op
        val hadHolder = lease != null
        lease = Lease(session.sessionId, session.ownerGrantId, session.label, nowWallMs())
        epoch += 1
        controlTakeovers += 1
        broadcast(cancelReason = if (hadHolder) CANCEL_CHANGED else null)
    }

    private fun handleRelease(session: LiveSession, monoMs: Long) {
        if (lease?.sessionId == session.sessionId) {
            lease = null
            epoch += 1
            controlReleases += 1
            broadcast(cancelReason = CANCEL_CHANGED)
            return
        }
        // Non-holder Release is denied (no state change). Denied output is bounded per session
        // and shares its one-second limiter across actions; suppression counts rateLimited.
        if (within(session.lastDeniedMs, monoMs, DENIED_RATE_MS)) {
            rateLimited += 1
            return
        }
        session.lastDeniedMs = monoMs
        dispatch(
            ControlDelivery(
                cancelReason = null,
                sends = listOf(
                    ControlSend(
                        session.sessionId,
                        ControlProtocol.denied("release", epoch),
                        requireConnected = false
                    )
                )
            )
        )
    }

    // ------------------------------------------------------------------ atomic input holder gate

    /**
     * Run [block] while holding the arbiter lock only if [sessionId] is live and the current
     * lease holder. Otherwise drop the work; when [countDropped] is true (binary input frames)
     * increment `inputDroppedNotController`. Callers use countDropped=false for internal tick
     * continuations that are not new input frames. The block must not call back into the
     * arbiter for control transitions or datachannel sends.
     */
    fun <T> withHolder(sessionId: String, countDropped: Boolean, block: () -> T): T? =
        synchronized(lock) {
            val s = live[sessionId]
            if (s != null && lease?.sessionId == sessionId) {
                block()
            } else {
                if (countDropped) inputDroppedNotController += 1
                null
            }
        }

    // ------------------------------------------------------------------ status / counters

    fun noteReloadRequiredDenial() {
        synchronized(lock) { reloadRequiredDenials += 1 }
    }

    /** Read-only inputControl block for /api/status and debug evidence; no ids or tokens. */
    fun statusJson(): JSONObject = synchronized(lock) {
        val controller = lease?.let {
            JSONObject()
                .put("label", ControlLabels.sanitize(it.label))
                .put("sinceMs", it.sinceMs)
        } ?: JSONObject.NULL
        val gated = JSONObject()
            .put("unlock", 0)
            .put("wake", 0)
            .put("clipboard", 0)
            .put("upload", 0)
            .put("dropTarget", 0)
            .put("display", 0)
        val counters = JSONObject()
            .put("inputDroppedNotController", inputDroppedNotController)
            .put("controlTakeovers", controlTakeovers)
            .put("controlReleases", controlReleases)
            .put("gatedDenials", gated)
            .put("reloadRequiredDenials", reloadRequiredDenials)
            .put("invalidControlFrames", invalidControlFrames)
            .put("rateLimited", rateLimited)
        JSONObject()
            .put("epoch", epoch)
            .put("controller", controller)
            .put("counters", counters)
    }

    // ------------------------------------------------------------------ internals

    private fun broadcast(cancelReason: String?) {
        val sends = ArrayList<ControlSend>(live.size)
        for (s in live.values) {
            if (!s.connected) continue
            sends.add(
                ControlSend(
                    s.sessionId,
                    stateFor(s.sessionId),
                    requireConnected = true
                )
            )
        }
        dispatch(ControlDelivery(cancelReason, sends))
    }

    private fun stateFor(sessionId: String): String {
        val l = lease
        return ControlProtocol.state(
            epoch = epoch,
            youControl = l?.sessionId == sessionId,
            controller = l?.let { ControlController(it.label, it.sinceMs) }
        )
    }

    private fun dispatch(delivery: ControlDelivery) {
        if (delivery.cancelReason == null && delivery.sends.isEmpty()) return
        // Enqueued while the arbiter lock is held to preserve FIFO order. The sink must be
        // non-blocking and must not send on the datachannel (Android posts to its input worker).
        try {
            onDelivery(delivery)
        } catch (_: Throwable) {
            // Delivery failures must never break lease/epoch state; the viewer can recover via
            // the next hello/transition.
        }
    }

    private fun within(last: Long?, now: Long, window: Long): Boolean =
        last != null && now >= last && now - last < window
}
