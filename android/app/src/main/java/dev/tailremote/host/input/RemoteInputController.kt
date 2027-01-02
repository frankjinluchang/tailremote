package dev.tailremote.host.input

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.app.KeyguardManager
import android.content.Context
import android.graphics.Path
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.PowerManager
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import dev.tailremote.host.HostLog
import dev.tailremote.host.HostRuntime
import dev.tailremote.host.HostStats
import dev.tailremote.host.control.ControlArbiter
import dev.tailremote.host.control.ControlDelivery
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap

/**
 * Single worker for remote input. Frames arrive from the RTC callback thread (cheap copy +
 * post), then decode, gate, map and execute entirely on one handler thread. There is no
 * network input path: only a live admitted RTC session supplies frames, and every
 * injection is checked against the remote-control availability gate.
 *
 * At most one pointer gesture is active. A drag keeps its stroke alive with continueStroke
 * continuations; one-shot taps, long presses and swipes wait for completion. A second
 * independent dispatchGesture while one is active would cancel the first, so new pointer
 * input is dropped while busy. Text and Back run through separate paths.
 */
object RemoteInputController {
    private const val THREAD_NAME = "tailremote-input"
    private const val TICK_FAST_MS = 16L
    private const val TICK_WATCHDOG_MS = 100L

    private val config = MapperConfig()

    @Volatile private var appContext: Context? = null
    @Volatile private var serviceRef: RemoteInputAccessibilityService? = null
    @Volatile private var allowed: Boolean = false
    @Volatile private var worker: Handler? = null
    private var workerThread: HandlerThread? = null
    @Volatile private var slopPx: Float = 24f
    /** Process-global input-control arbiter attached by HostService; null = fail closed. */
    @Volatile private var arbiter: ControlArbiter? = null
    /** Worker-side sender wired by HostService to the current SessionManager. */
    @Volatile private var controlSender: ((ControlDelivery) -> Unit)? = null

    @Volatile private var displayWidth: Int = 0
    @Volatile private var displayHeight: Int = 0

    /**
     * Session liveness is shared between the RTC callback (which adds) and the worker
     * (which removes). A tombstone closes the race where a frame callback re-adds a
     * session after onSessionEnded removed it; the generation drops queued work from an
     * earlier sharing period.
     */
    private val liveSessions = ConcurrentHashMap.newKeySet<String>()
    private val endedSessions = ConcurrentHashMap.newKeySet<String>()
    @Volatile private var sharingGeneration: Long = 0L

    private val mappers = HashMap<String, MapperState>()
    private var activeGesture: ActiveGesture? = null
    @Volatile private var gestureActiveFlag: Boolean = false
    private var nextGestureId: Int = 1
    private var tickDueAtMs: Long = 0L
    private var tickScheduled: Boolean = false

    private class MapperState(val mapper: InputMapper)

    private sealed interface ActiveGesture {
        val id: Int
        val sessionId: String

        data class OneShot(
            override val id: Int,
            override val sessionId: String,
            val kind: String
        ) : ActiveGesture

        data class Drag(
            override val id: Int,
            override val sessionId: String,
            val stroke: GestureDescription.StrokeDescription,
            val endpointX: Int,
            val endpointY: Int,
            val inFlight: Boolean,
            val ending: Boolean,
            val pendingX: Int?,
            val pendingY: Int?
        ) : ActiveGesture
    }

    private enum class EditKind { INSERT, BACKSPACE, DELETE, ENTER }

    private val tickRunnable = object : Runnable {
        override fun run() {
            tickDueAtMs = 0L
            handleTick()
        }
    }

    // ------------------------------------------------------------- lifecycle / API

    fun init(context: Context) {
        val app = context.applicationContext
        appContext = app
        slopPx = try {
            8f * app.resources.displayMetrics.density
        } catch (_: Throwable) {
            24f
        }
        ensureWorker()
    }

    /** Attach the process-global control arbiter (called from HostService.onCreate). */
    fun attachArbiter(control: ControlArbiter) {
        arbiter = control
    }

    /** Wire the ordered post-cancel delivery sink; called on the input worker only. */
    fun setControlSender(sender: ((ControlDelivery) -> Unit)?) {
        controlSender = sender
    }

    /**
     * Arbiter delivery sink: called while the arbiter lock is held, so only enqueue on the
     * single input worker. Runs cancel first, then sends, preserving FIFO with transition
     * order and keeping datachannel sends off the arbiter lock.
     */
    fun postControlDelivery(delivery: ControlDelivery) {
        val h = worker ?: ensureWorker()
        h.post { handleControlDelivery(delivery) }
    }

    private fun handleControlDelivery(delivery: ControlDelivery) {
        delivery.cancelReason?.let { cancelInput(it) }
        val sender = controlSender
        if (sender != null) {
            try {
                sender(delivery)
            } catch (t: Throwable) {
                HostLog.error("STAGE control_delivery_failed ${t.javaClass.simpleName}: ${t.message}")
            }
        }
    }

    @Synchronized
    private fun ensureWorker(): Handler {
        worker?.let { return it }
        val t = HandlerThread(THREAD_NAME)
        t.start()
        val h = Handler(t.looper)
        workerThread = t
        worker = h
        return h
    }

    /** Called from the accessibility service's onServiceConnected only. */
    fun onServiceConnected(service: RemoteInputAccessibilityService) {
        init(service)
        val ctx = service.applicationContext
        appContext = ctx
        serviceRef = service
        allowed = try {
            RemoteInputSettings.load(ctx)
        } catch (_: Throwable) {
            false
        }
        ensureWorker().post { handleServiceConnected() }
    }

    /** Called when the accessibility service unbinds or is destroyed. Fail closed. */
    fun onServiceLost() {
        serviceRef = null
        allowed = false
        arbiter?.clearLease(ControlArbiter.CANCEL_ALLOW_OFF)
        val ctx = appContext
        if (ctx != null) {
            try {
                RemoteInputSettings.clear(ctx)
            } catch (_: Throwable) {
            }
        }
        worker?.post { handleServiceLost() }
    }

    fun isAllowed(): Boolean = allowed && serviceRef != null

    /**
     * Persist the user's remote-control opt-in. Enabling while the accessibility service
     * is not bound is refused (fail closed); disabling cancels active input immediately.
     */
    fun setAllowed(context: Context, allow: Boolean): Boolean {
        init(context)
        if (allow && serviceRef == null) {
            allowed = false
            try {
                RemoteInputSettings.clear(context)
            } catch (_: Throwable) {
            }
            return false
        }
        val changed = allowed != allow
        allowed = allow
        try {
            if (allow) RemoteInputSettings.save(context, true) else RemoteInputSettings.clear(context)
        } catch (_: Throwable) {
            allowed = false
            return false
        }
        if (changed) HostLog.stage("remote_input_allow allowed=$allow")
        if (!allow) {
            arbiter?.clearLease(ControlArbiter.CANCEL_ALLOW_OFF)
            ensureWorker().post { cancelInput("allow_off") }
        }
        return true
    }

    /** A new sharing period starts: reset geometry and drop stale state. */
    fun onSharingStarted(context: Context, width: Int, height: Int) {
        init(context)
        sharingGeneration += 1
        liveSessions.clear()
        endedSessions.clear()
        ensureWorker().post { handleSharingStarted(width, height) }
    }

    fun onSharingStopped() {
        sharingGeneration += 1
        liveSessions.clear()
        ensureWorker().post { handleSharingStopped() }
    }

    fun onDisplaySize(width: Int, height: Int) {
        if (width <= 0 || height <= 0) return
        ensureWorker().post { handleDisplaySize(width, height) }
    }

    /**
     * Entry point from the RTC session listener. Must stay cheap: copy the payload and post
     * it to the input worker; never touch the accessibility API or SessionManager locks.
     */
    fun onSessionFrame(sessionId: String, data: ByteArray) {
        if (sessionId.isEmpty() || data.isEmpty()) return
        HostStats.inputFrames = HostStats.inputFrames + 1
        val generation = sharingGeneration
        if (endedSessions.contains(sessionId)) {
            recordSuppression(RemoteInputPolicy.SESSION_CLOSED)
            return
        }
        liveSessions.add(sessionId)
        val h = worker
        if (h == null) {
            liveSessions.remove(sessionId)
            return
        }
        val payload = data.copyOf()
        if (!h.post { handleFrame(sessionId, payload, generation) }) {
            liveSessions.remove(sessionId)
        }
    }

    /** Called after a session is closed/revoked/reaped; drops its per-session state. */
    fun onSessionEnded(sessionId: String) {
        if (sessionId.isEmpty()) return
        endedSessions.add(sessionId)
        liveSessions.remove(sessionId)
        worker?.post { handleSessionEnded(sessionId) }
    }

    /** Cancel an in-flight drag as soon as a privileged admin screen is resumed. */
    fun onAdminUiResumed() {
        worker?.post { cancelInput("admin_ui") }
    }

    // ------------------------------------------------------------- worker lifecycle

    private fun handleServiceConnected() {
        clearActiveGesture()
        mappers.clear()
        cancelScheduledTick()
        scheduleTickIfNeeded()
    }

    private fun handleServiceLost() {
        clearActiveGesture()
        mappers.clear()
        cancelScheduledTick()
        // The system cancels the service's gestures; no terminal continuation is possible.
    }

    private fun handleSharingStarted(width: Int, height: Int) {
        clearActiveGesture()
        mappers.clear()
        if (width > 0 && height > 0) {
            displayWidth = width
            displayHeight = height
        }
        cancelScheduledTick()
        scheduleTickIfNeeded()
    }

    private fun handleSharingStopped() {
        cancelActiveGesture("sharing_stopped")
        resetAllMappers()
        mappers.clear()
        cancelScheduledTick()
    }

    private fun handleDisplaySize(width: Int, height: Int) {
        if (width <= 0 || height <= 0) return
        if (width == displayWidth && height == displayHeight) return
        cancelActiveGesture("display_changed")
        displayWidth = width
        displayHeight = height
        for (state in mappers.values) {
            state.mapper.setGeometry(width, height)
        }
        scheduleTickIfNeeded()
    }

    private fun handleSessionEnded(sessionId: String) {
        mappers.remove(sessionId)
        val active = activeGesture
        if (active is ActiveGesture.Drag && active.sessionId == sessionId && !active.ending) {
            cancelActiveGesture("session_ended")
        }
        scheduleTickIfNeeded()
    }

    // ------------------------------------------------------------- frame handling

    private fun handleFrame(sessionId: String, payload: ByteArray, generation: Long) {
        if (generation != sharingGeneration) {
            recordSuppression(RemoteInputPolicy.NOT_SHARING)
            return
        }
        val control = arbiter ?: return
        // Atomic holder gate + drop counter for every binary input frame. Non-holder frames
        // never reach decode, mapping, text edits, global actions or gesture dispatch.
        control.withHolder(sessionId, countDropped = true) {
            handleFrameHeld(sessionId, payload)
        }
    }

    private fun handleFrameHeld(sessionId: String, payload: ByteArray) {
        val reason = gateReason(sessionId)
        if (reason != RemoteInputPolicy.OK) {
            recordSuppression(reason)
            cancelInput(reason)
            return
        }
        val frame = InputProtocol.decode(payload)
        if (frame == null) {
            HostStats.inputMalformed = HostStats.inputMalformed + 1
            return
        }
        val active = activeGesture
        val activeDrag = active as? ActiveGesture.Drag
        if (PointerBusyGate.dropIfBusy(
                frame,
                sessionId,
                active?.sessionId,
                activeDrag != null,
                activeDrag?.ending == true
            ) { resetMapper(it) }
        ) {
            HostStats.inputDroppedBusy = HostStats.inputDroppedBusy + 1
            return
        }
        val state = mappers[sessionId] ?: MapperState(newMapper()).also { mappers[sessionId] = it }
        val beforeUnsupported = state.mapper.unsupportedKeyCount
        val commands = state.mapper.onFrame(frame, SystemClock.uptimeMillis())
        val delta = state.mapper.unsupportedKeyCount - beforeUnsupported
        if (delta > 0) HostStats.remoteUnsupportedKeys = HostStats.remoteUnsupportedKeys + delta
        processCommands(sessionId, commands)
        scheduleTickIfNeeded()
    }

    private fun newMapper(): InputMapper {
        val svc = serviceRef
        val w = if (displayWidth > 0) {
            displayWidth
        } else {
            try {
                svc?.resources?.displayMetrics?.widthPixels ?: 1
            } catch (_: Throwable) {
                1
            }
        }
        val h = if (displayHeight > 0) {
            displayHeight
        } else {
            try {
                svc?.resources?.displayMetrics?.heightPixels ?: 1
            } catch (_: Throwable) {
                1
            }
        }
        return InputMapper(maxOf(1, w), maxOf(1, h), config.copy(slopPx = slopPx))
    }

    private fun processCommands(sessionId: String, commands: List<InputCommand>) {
        for (command in commands) {
            HostStats.inputCommands = HostStats.inputCommands + 1
            val reason = gateReason(sessionId)
            if (reason != RemoteInputPolicy.OK) {
                recordSuppression(reason)
                cancelInput(reason)
                return
            }
            if (!executeCommand(sessionId, command)) return
        }
    }

    // ------------------------------------------------------------- command execution

    private fun executeCommand(sessionId: String, command: InputCommand): Boolean {
        when (command) {
            is TapCommand -> {
                if (dropIfBusy(sessionId)) return true
                if (suppressIfGateClosed(sessionId)) return false
                val stroke = try {
                    GestureDescription.StrokeDescription(
                        strokePath(command.x, command.y, command.x, command.y),
                        0L,
                        config.tapDurationMs
                    )
                } catch (_: Throwable) {
                    HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
                    resetMapper(sessionId)
                    return true
                }
                dispatchOneShot(sessionId, "tap", stroke)
            }

            is LongPressCommand -> {
                if (dropIfBusy(sessionId)) return true
                if (suppressIfGateClosed(sessionId)) return false
                val stroke = try {
                    GestureDescription.StrokeDescription(
                        strokePath(command.x, command.y, command.x, command.y),
                        0L,
                        config.longPressStrokeMs
                    )
                } catch (_: Throwable) {
                    HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
                    resetMapper(sessionId)
                    return true
                }
                dispatchOneShot(sessionId, "long_press", stroke)
            }

            is SwipeCommand -> {
                if (dropIfBusy(sessionId)) return true
                if (suppressIfGateClosed(sessionId)) return false
                val stroke = try {
                    GestureDescription.StrokeDescription(
                        strokePath(command.fromX, command.fromY, command.toX, command.toY),
                        0L,
                        command.durationMs.coerceAtLeast(1L)
                    )
                } catch (_: Throwable) {
                    HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
                    resetMapper(sessionId)
                    return true
                }
                dispatchOneShot(sessionId, "swipe", stroke)
            }

            is DragStartCommand -> {
                if (activeGesture != null) {
                    HostStats.inputDroppedBusy = HostStats.inputDroppedBusy + 1
                    resetMapper(sessionId)
                    return true
                }
                if (suppressIfGateClosed(sessionId)) return false
                dispatchDragStart(sessionId, command.fromX, command.fromY, command.toX, command.toY)
            }

            is DragToCommand -> {
                val active = activeGesture
                if (active !is ActiveGesture.Drag || active.sessionId != sessionId || active.ending) {
                    HostStats.inputDroppedBusy = HostStats.inputDroppedBusy + 1
                    resetMapper(sessionId)
                    return true
                }
                if (suppressIfGateClosed(sessionId)) return false
                if (active.inFlight) {
                    setActive(
                        active.copy(
                            pendingX = command.toX,
                            pendingY = command.toY
                        )
                    )
                } else {
                    dispatchContinuation(active, command.toX, command.toY, willContinue = true)
                }
            }

            is DragEndCommand -> {
                val active = activeGesture
                if (active !is ActiveGesture.Drag || active.sessionId != sessionId || active.ending) {
                    HostStats.inputDroppedBusy = HostStats.inputDroppedBusy + 1
                    resetMapper(sessionId)
                    return true
                }
                if (suppressIfGateClosed(sessionId)) return false
                dispatchContinuation(active, command.toX, command.toY, willContinue = false)
            }

            is TextInsertCommand -> {
                if (!executeEdit(sessionId, EditKind.INSERT, command.text)) return false
            }

            DeleteBackwardCommand -> {
                if (!executeEdit(sessionId, EditKind.BACKSPACE, "")) return false
            }

            DeleteForwardCommand -> {
                if (!executeEdit(sessionId, EditKind.DELETE, "")) return false
            }

            EnterCommand -> {
                if (!executeEdit(sessionId, EditKind.ENTER, "")) return false
            }

            GlobalBackCommand -> {
                // Back cancels any held pointer before performing the global action. It is
                // the only global action in v1 and is not available while the gate is shut.
                cancelActiveGesture("back")
                resetAllMappers()
                if (suppressIfGateClosed(sessionId)) return false
                val svc = serviceRef
                val ok = try {
                    svc?.globalBack() == true
                } catch (_: Throwable) {
                    false
                }
                if (ok) {
                    HostStats.remoteBackActions = HostStats.remoteBackActions + 1
                } else {
                    HostStats.remoteBackErrors = HostStats.remoteBackErrors + 1
                }
                return false
            }
        }
        return true
    }

    private fun dropIfBusy(sessionId: String): Boolean {
        if (activeGesture == null) return false
        HostStats.inputDroppedBusy = HostStats.inputDroppedBusy + 1
        resetMapper(sessionId)
        return true
    }

    private fun suppressIfGateClosed(sessionId: String): Boolean {
        val reason = gateReason(sessionId)
        if (reason == RemoteInputPolicy.OK) return false
        recordSuppression(reason)
        cancelInput(reason)
        return true
    }

    // ------------------------------------------------------------- gesture dispatch

    private fun dispatchOneShot(sessionId: String, kind: String, stroke: GestureDescription.StrokeDescription) {
        val svc = serviceRef
        if (svc == null) {
            resetMapper(sessionId)
            return
        }
        val gesture = try {
            GestureDescription.Builder().addStroke(stroke).build()
        } catch (_: Throwable) {
            HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
            resetMapper(sessionId)
            return
        }
        val id = nextGestureId++
        setActive(ActiveGesture.OneShot(id, sessionId, kind))
        val ok = sendGesture(svc, gesture, id)
        if (!ok) {
            HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
            clearActiveGesture()
            resetMapper(sessionId)
            return
        }
        HostStats.remoteGestures = HostStats.remoteGestures + 1
        when (kind) {
            "tap" -> HostStats.remoteTaps = HostStats.remoteTaps + 1
            "long_press" -> HostStats.remoteLongPresses = HostStats.remoteLongPresses + 1
            "swipe" -> HostStats.remoteSwipes = HostStats.remoteSwipes + 1
        }
    }

    private fun dispatchDragStart(sessionId: String, fromX: Int, fromY: Int, toX: Int, toY: Int) {
        val svc = serviceRef
        if (svc == null) {
            resetMapper(sessionId)
            return
        }
        val stroke = try {
            GestureDescription.StrokeDescription(
                strokePath(fromX, fromY, toX, toY),
                0L,
                config.dragSegmentMs,
                true
            )
        } catch (_: Throwable) {
            HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
            resetMapper(sessionId)
            return
        }
        val gesture = try {
            GestureDescription.Builder().addStroke(stroke).build()
        } catch (_: Throwable) {
            HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
            resetMapper(sessionId)
            return
        }
        val id = nextGestureId++
        val active = ActiveGesture.Drag(
            id = id,
            sessionId = sessionId,
            stroke = stroke,
            endpointX = toX,
            endpointY = toY,
            inFlight = true,
            ending = false,
            pendingX = null,
            pendingY = null
        )
        setActive(active)
        val ok = sendGesture(svc, gesture, id)
        if (!ok) {
            HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
            clearActiveGesture()
            resetMapper(sessionId)
            return
        }
        HostStats.remoteGestures = HostStats.remoteGestures + 1
        HostStats.remoteDrags = HostStats.remoteDrags + 1
    }

    /**
     * Continue the active drag stroke to a new endpoint. willContinue=true keeps the
     * pointer down; false dispatches the terminal release. Only this continuation is
     * allowed while a gesture is active; no independent second gesture is dispatched.
     */
    private fun dispatchContinuation(
        active: ActiveGesture.Drag,
        toX: Int,
        toY: Int,
        willContinue: Boolean
    ): Boolean {
        val svc = serviceRef
        if (svc == null) {
            HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
            clearActiveGesture()
            resetAllMappers()
            return false
        }
        val duration = if (willContinue) config.dragSegmentMs else config.dragFinalMs
        val stroke = try {
            active.stroke.continueStroke(
                strokePath(active.endpointX, active.endpointY, toX, toY),
                0L,
                duration,
                willContinue
            )
        } catch (_: Throwable) {
            HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
            clearActiveGesture()
            resetMapper(active.sessionId)
            return false
        }
        val gesture = try {
            GestureDescription.Builder().addStroke(stroke).build()
        } catch (_: Throwable) {
            HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
            clearActiveGesture()
            resetMapper(active.sessionId)
            return false
        }
        val id = nextGestureId++
        val next = ActiveGesture.Drag(
            id = id,
            sessionId = active.sessionId,
            stroke = stroke,
            endpointX = toX,
            endpointY = toY,
            inFlight = true,
            ending = !willContinue,
            pendingX = null,
            pendingY = null
        )
        setActive(next)
        val ok = sendGesture(svc, gesture, id)
        if (!ok) {
            HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
            clearActiveGesture()
            resetMapper(active.sessionId)
            return false
        }
        HostStats.remoteGestures = HostStats.remoteGestures + 1
        return true
    }

    /**
     * End a held drag with a terminal continuation. This is a safety release, not new
     * user input, so it is allowed even when the gate has closed (unless the service is
     * gone, in which case the system cancels the gesture).
     */
    private fun cancelActiveGesture(reason: String) {
        val active = activeGesture
        if (active !is ActiveGesture.Drag || active.ending) return
        dispatchContinuation(active, active.endpointX, active.endpointY, willContinue = false)
        scheduleTickIfNeeded()
    }

    private fun handleGestureResult(id: Int, completed: Boolean) {
        val active = activeGesture
        if (active == null || active.id != id) return
        when (active) {
            is ActiveGesture.OneShot -> {
                if (!completed) HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
                clearActiveGesture()
                PointerBusyGate.onOneShotFinished(active.sessionId, ::resetMapper)
            }

            is ActiveGesture.Drag -> {
                if (!completed) {
                    HostStats.remoteGestureErrors = HostStats.remoteGestureErrors + 1
                    clearActiveGesture()
                    resetMapper(active.sessionId)
                } else {
                    handleDragSegmentDone(active)
                }
            }
        }
        scheduleTickIfNeeded()
    }

    private fun handleDragSegmentDone(active: ActiveGesture.Drag) {
        if (active.ending) {
            clearActiveGesture()
            return
        }
        val pendingX = active.pendingX
        val pendingY = active.pendingY
        val held = arbiter?.withHolder(active.sessionId, countDropped = false) { true } == true
        if (!held) {
            // The lease moved away while this segment was in flight: release the held pointer
            // with a terminal continuation, never a new drag segment for a non-holder.
            cancelActiveGesture(ControlArbiter.CANCEL_CHANGED)
            return
        }
        if (pendingX != null && pendingY != null) {
            val reason = gateReason(active.sessionId)
            if (reason != RemoteInputPolicy.OK) {
                recordSuppression(reason)
                cancelActiveGesture(reason)
                return
            }
            dispatchContinuation(active, pendingX, pendingY, willContinue = true)
            return
        }
        setActive(active.copy(inFlight = false))
    }

    private fun sendGesture(
        svc: RemoteInputAccessibilityService,
        gesture: GestureDescription,
        id: Int
    ): Boolean {
        val callback = object : AccessibilityService.GestureResultCallback() {
            override fun onCompleted(gestureDescription: GestureDescription?) {
                handleGestureResult(id, completed = true)
            }

            override fun onCancelled(gestureDescription: GestureDescription?) {
                handleGestureResult(id, completed = false)
            }
        }
        return try {
            svc.dispatch(gesture, callback, ensureWorker())
        } catch (_: Throwable) {
            false
        }
    }

    private fun strokePath(fromX: Int, fromY: Int, toX: Int, toY: Int): Path {
        val path = Path()
        path.moveTo(fromX.toFloat(), fromY.toFloat())
        if (toX != fromX || toY != fromY) {
            path.lineTo(toX.toFloat(), toY.toFloat())
        }
        return path
    }

    private fun setActive(gesture: ActiveGesture) {
        activeGesture = gesture
        gestureActiveFlag = true
    }

    private fun clearActiveGesture() {
        activeGesture = null
        gestureActiveFlag = false
    }

    // ------------------------------------------------------------- node text editing

    private fun executeEdit(sessionId: String, kind: EditKind, insert: String): Boolean {
        val svc = serviceRef
        if (svc == null) {
            HostStats.remoteTextSkipped = HostStats.remoteTextSkipped + 1
            return true
        }
        if (suppressIfGateClosed(sessionId)) return false
        val node = freshFocusedNode(svc)
        if (node == null) {
            HostStats.remoteTextSkipped = HostStats.remoteTextSkipped + 1
            return true
        }
        val reading = readEditableNode(node)
        if (reading == null) {
            HostStats.remoteTextSkipped = HostStats.remoteTextSkipped + 1
            return true
        }
        val text = reading.text
        val selStart = reading.selectionStart
        val selEnd = reading.selectionEnd
        if (kind == EditKind.ENTER) {
            if (Build.VERSION.SDK_INT >= 30) {
                val hasImeEnter = try {
                    node.actionList.any {
                        it.id == AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.getId()
                    }
                } catch (_: Throwable) {
                    false
                }
                if (hasImeEnter) {
                    if (suppressIfGateClosed(sessionId)) return false
                    val ok = try {
                        svc.imeEnter(node)
                    } catch (_: Throwable) {
                        false
                    }
                    if (ok) {
                        HostStats.remoteTextEdits = HostStats.remoteTextEdits + 1
                    } else {
                        HostStats.remoteTextErrors = HostStats.remoteTextErrors + 1
                    }
                    return true
                }
            }
            if (!node.isMultiLine) {
                HostStats.remoteTextSkipped = HostStats.remoteTextSkipped + 1
                return true
            }
            val edit = TextEditing.insert(text, selStart, selEnd, "\n")
            return applyEdit(svc, sessionId, node, text, selStart, selEnd, edit)
        }
        val edit = try {
            when (kind) {
                EditKind.INSERT -> TextEditing.insert(text, selStart, selEnd, insert)
                EditKind.BACKSPACE -> TextEditing.deleteBackward(text, selStart, selEnd)
                EditKind.DELETE -> TextEditing.deleteForward(text, selStart, selEnd)
                EditKind.ENTER -> TextEditing.insert(text, selStart, selEnd, "\n")
            }
        } catch (_: Throwable) {
            HostStats.remoteTextErrors = HostStats.remoteTextErrors + 1
            return true
        }
        return applyEdit(svc, sessionId, node, text, selStart, selEnd, edit)
    }

    private fun freshFocusedNode(svc: RemoteInputAccessibilityService): AccessibilityNodeInfo? {
        var node = try {
            svc.focusedInputNode()
        } catch (_: Throwable) {
            null
        } ?: return null
        if (refresh(node)) return node
        node = try {
            svc.focusedInputNode()
        } catch (_: Throwable) {
            null
        } ?: return null
        return if (refresh(node)) node else null
    }

    /**
     * The only place the controller reads node text, hint or selection. The eligibility
     * flags are checked before any reader runs, so password, disabled or non-editable nodes
     * are skipped without inspecting their content.
     */
    private fun readEditableNode(node: AccessibilityNodeInfo): TextEditing.NodeReading? = try {
        TextEditing.readEditableNode(
            isEditable = node.isEditable,
            isEnabled = node.isEnabled,
            isPassword = node.isPassword,
            readText = { node.text?.toString() },
            readHint = { node.hintText?.toString() },
            readSelectionStart = { node.textSelectionStart },
            readSelectionEnd = { node.textSelectionEnd }
        )
    } catch (_: Throwable) {
        null
    }

    private fun refresh(node: AccessibilityNodeInfo): Boolean = try {
        node.refresh()
    } catch (_: Throwable) {
        false
    }

    private fun applyEdit(
        svc: RemoteInputAccessibilityService,
        sessionId: String,
        node: AccessibilityNodeInfo,
        oldText: String,
        oldSelStart: Int,
        oldSelEnd: Int,
        edit: TextEditing.Edit
    ): Boolean {
        if (edit.text == oldText &&
            edit.selectionStart == oldSelStart &&
            edit.selectionEnd == oldSelEnd
        ) {
            HostStats.remoteTextSkipped = HostStats.remoteTextSkipped + 1
            return true
        }
        if (suppressIfGateClosed(sessionId)) return false
        val setOk = try {
            svc.setNodeText(node, edit.text)
        } catch (_: Throwable) {
            false
        }
        if (!setOk) {
            HostStats.remoteTextErrors = HostStats.remoteTextErrors + 1
            return true
        }
        // Read back through a refreshed, re-queried node. This both avoids the stale
        // accessibility snapshot after ACTION_SET_TEXT and verifies the update. Reject a
        // fresh focus that is not the same field, and re-check eligibility before reading,
        // so focus moving to a password node cannot expose that node's content.
        val after = freshFocusedNode(svc)
        val target = when {
            after != null -> if (after == node) after else null
            refresh(node) -> node
            else -> null
        }
        if (target == null) {
            HostStats.remoteTextErrors = HostStats.remoteTextErrors + 1
            return true
        }
        val observed = readEditableNode(target)?.text
        if (observed != edit.text) {
            HostStats.remoteTextErrors = HostStats.remoteTextErrors + 1
            return true
        }
        // ACTION_SET_TEXT leaves the cursor at the end; skip the extra selection action
        // when the computed caret is already there.
        val cursorAtEnd = edit.selectionStart == edit.text.length &&
            edit.selectionEnd == edit.text.length
        if (!cursorAtEnd) {
            val selOk = try {
                svc.setNodeSelection(target, edit.selectionStart, edit.selectionEnd)
            } catch (_: Throwable) {
                false
            }
            if (!selOk) {
                HostStats.remoteTextErrors = HostStats.remoteTextErrors + 1
                return true
            }
        }
        HostStats.remoteTextEdits = HostStats.remoteTextEdits + 1
        return true
    }

    // ------------------------------------------------------------- tick / watchdog

    private fun handleTick() {
        val now = SystemClock.uptimeMillis()
        val control = arbiter
        for ((sessionId, state) in mappers.toList()) {
            val held = control?.withHolder(sessionId, countDropped = false) {
                val beforeUnsupported = state.mapper.unsupportedKeyCount
                val commands = state.mapper.tick(now, allowWheelSwipe = activeGesture == null)
                val delta = state.mapper.unsupportedKeyCount - beforeUnsupported
                if (delta > 0) HostStats.remoteUnsupportedKeys = HostStats.remoteUnsupportedKeys + delta
                processCommands(sessionId, commands)
                true
            }
            // A non-holder (or an unattached arbiter) gets no tick-driven hold/wheel input.
            if (held != true) resetMapper(sessionId)
        }
        val active = activeGesture
        if (active is ActiveGesture.Drag) {
            val stillHolder = control?.withHolder(active.sessionId, countDropped = false) { true } == true
            if (!stillHolder) {
                cancelInput(ControlArbiter.CANCEL_CHANGED)
            } else {
                val reason = gateReason(active.sessionId)
                if (reason != RemoteInputPolicy.OK) {
                    recordSuppression(reason)
                    cancelInput(reason)
                }
            }
        }
        scheduleTickIfNeeded()
    }

    private fun scheduleTickIfNeeded() {
        val h = worker ?: return
        val holdOrWheel = mappers.values.any {
            it.mapper.hasPendingHold() || it.mapper.hasPendingWheel()
        }
        val delay = when {
            holdOrWheel -> TICK_FAST_MS
            activeGesture is ActiveGesture.Drag -> TICK_WATCHDOG_MS
            else -> return
        }
        val due = SystemClock.uptimeMillis() + delay
        if (tickScheduled && tickDueAtMs != 0L && tickDueAtMs <= due) return
        if (tickScheduled) h.removeCallbacks(tickRunnable)
        tickDueAtMs = due
        tickScheduled = true
        if (!h.postDelayed(tickRunnable, delay)) {
            tickScheduled = false
            tickDueAtMs = 0L
        }
    }

    private fun cancelScheduledTick() {
        worker?.removeCallbacks(tickRunnable)
        tickScheduled = false
        tickDueAtMs = 0L
    }

    // ------------------------------------------------------------- gate / counters

    private fun gateReason(sessionId: String): String = RemoteInputPolicy.reason(
        sharing = HostRuntime.sharing,
        serviceBound = serviceRef != null,
        allowRemoteControl = allowed,
        sessionLive = liveSessions.contains(sessionId),
        adminUiResumed = HostRuntime.adminUiResumed,
        keyguardLocked = keyguardLocked(),
        screenInteractive = screenInteractive()
    )

    private fun keyguardLocked(): Boolean {
        val ctx = appContext ?: return true
        return try {
            ctx.getSystemService(KeyguardManager::class.java)?.isKeyguardLocked ?: true
        } catch (_: Throwable) {
            true
        }
    }

    private fun screenInteractive(): Boolean {
        val ctx = appContext ?: return false
        return try {
            ctx.getSystemService(PowerManager::class.java)?.isInteractive ?: false
        } catch (_: Throwable) {
            false
        }
    }

    private fun cancelInput(reason: String) {
        cancelActiveGesture(reason)
        resetAllMappers()
        scheduleTickIfNeeded()
    }

    private fun resetAllMappers() {
        for (state in mappers.values) state.mapper.reset()
    }

    private fun resetMapper(sessionId: String) {
        mappers[sessionId]?.mapper?.reset()
    }

    private fun recordSuppression(reason: String) {
        HostStats.inputSuppressed = HostStats.inputSuppressed + 1
        when (reason) {
            RemoteInputPolicy.NOT_SHARING ->
                HostStats.inputSupNotSharing = HostStats.inputSupNotSharing + 1

            RemoteInputPolicy.SERVICE_UNBOUND ->
                HostStats.inputSupServiceUnbound = HostStats.inputSupServiceUnbound + 1

            RemoteInputPolicy.ALLOW_OFF ->
                HostStats.inputSupAllowOff = HostStats.inputSupAllowOff + 1

            RemoteInputPolicy.SESSION_CLOSED ->
                HostStats.inputSupSessionClosed = HostStats.inputSupSessionClosed + 1

            RemoteInputPolicy.ADMIN_UI ->
                HostStats.inputSupAdminUi = HostStats.inputSupAdminUi + 1

            RemoteInputPolicy.KEYGUARD ->
                HostStats.inputSupKeyguard = HostStats.inputSupKeyguard + 1

            RemoteInputPolicy.SCREEN_OFF ->
                HostStats.inputSupScreenOff = HostStats.inputSupScreenOff + 1
        }
    }

    // ------------------------------------------------------------- debug snapshot

    fun debugJson(): JSONObject = try {
        val bound = RemoteInputAccessibilityService.isBound() && serviceRef != null
        val allow = allowed && serviceRef != null
        val sharing = HostRuntime.sharing
        val admin = HostRuntime.adminUiResumed
        val keyguard = keyguardLocked()
        val interactive = screenInteractive()
        val reasons = JSONObject()
            .put("notSharing", HostStats.inputSupNotSharing)
            .put("serviceUnbound", HostStats.inputSupServiceUnbound)
            .put("allowOff", HostStats.inputSupAllowOff)
            .put("sessionClosed", HostStats.inputSupSessionClosed)
            .put("adminUi", HostStats.inputSupAdminUi)
            .put("keyguard", HostStats.inputSupKeyguard)
            .put("screenOff", HostStats.inputSupScreenOff)
        JSONObject()
            .put("available", bound && allow && sharing)
            .put("bound", bound)
            .put("allowed", allow)
            .put("sharing", sharing)
            .put("adminUiResumed", admin)
            .put("keyguardLocked", keyguard)
            .put("screenInteractive", interactive)
            .put("sessionCount", liveSessions.size)
            .put("gestureActive", gestureActiveFlag)
            .put("displayWidth", displayWidth)
            .put("displayHeight", displayHeight)
            .put("inputFrames", HostStats.inputFrames)
            .put("inputSuppressed", HostStats.inputSuppressed)
            .put("inputDroppedBusy", HostStats.inputDroppedBusy)
            .put("inputMalformed", HostStats.inputMalformed)
            .put("inputCommands", HostStats.inputCommands)
            .put("gestures", HostStats.remoteGestures)
            .put("gestureErrors", HostStats.remoteGestureErrors)
            .put("taps", HostStats.remoteTaps)
            .put("longPresses", HostStats.remoteLongPresses)
            .put("swipes", HostStats.remoteSwipes)
            .put("drags", HostStats.remoteDrags)
            .put("textEdits", HostStats.remoteTextEdits)
            .put("textErrors", HostStats.remoteTextErrors)
            .put("textSkipped", HostStats.remoteTextSkipped)
            .put("backActions", HostStats.remoteBackActions)
            .put("backErrors", HostStats.remoteBackErrors)
            .put("unsupportedKeys", HostStats.remoteUnsupportedKeys)
            .put("suppressedByReason", reasons)
    } catch (_: Throwable) {
        JSONObject()
    }
}
