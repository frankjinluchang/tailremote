package dev.tailremote.host

import android.app.Activity
import android.app.Instrumentation
import android.app.Notification
import android.app.NotificationManager
import android.app.UiAutomation
import android.content.Intent
import android.graphics.Rect
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.TextView
import dev.tailremote.host.auth.DeviceAdmin
import dev.tailremote.host.auth.DeviceRecord
import dev.tailremote.host.auth.DeviceStores
import dev.tailremote.host.auth.DeviceView
import dev.tailremote.host.auth.FileDeviceStore
import dev.tailremote.host.auth.PendingView
import dev.tailremote.host.control.HostControl
import dev.tailremote.host.input.RemoteInputAccessibilityService
import dev.tailremote.host.input.RemoteInputController
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Debug-only instrumented end-to-end driver for the Android host P1.
 *
 * Drives the PRODUCT flow on the phone, with no auto-approve and no test pattern:
 *   Start sharing (product button) -> system consent once -> in-app ApprovalActivity
 *   (FLAG_SECURE / obscured-touch filter / pairing code / generic notification) ->
 *   Approve (persistent trust; debug-only device-auth bypass; only Approve/Deny actions) ->
 *   persistent reload auto-connects without approval ->
 *   second viewer page (concurrent sessions) -> rotation while streaming ->
 *   trusted devices UI + revoke (bypass) -> denied request (in-app Deny) ->
 *   TLS identity survives a Stop/Start sharing restart (stable hostKey) ->
 *   Settings screen FLAG_SECURE.
 *
 * The headless-Chrome viewer driver (tests/android/viewer-e2e-p1.mjs) runs on the runner
 * concurrently and reacts to these host decisions. The runner triggers the rotation when
 * both viewer pages are ready. Evidence is written to files/p1-results.json and the
 * /p0/debug endpoint exposes the live counters used for cross-process synchronization.
 */
class P1Instrumentation : Instrumentation() {
    companion object {
        private const val TAG = HostLog.TAG
        private const val RESULT_FILE = "p1-results.json"
        // Runner coordination (test-only): set after the viewer has captured every
        // rotation/foreground scenario, so the device flow does not open the
        // trusted-devices screen while the runner is still rotating.
        private const val ROTATION_SCENARIOS_DONE = "dev.tailremote.p1_rotation_scenarios_done"
        // Blocked-source section wording required by the fork.12 access-management UI.
        private const val BLOCKED_TITLE = "Blocked sources"
        private const val BLOCKED_STORAGE_NOTE =
            "Denied sources are stored on disk and stay blocked until removed."
        private const val BLOCKED_REMOVE_NOTE =
            "Remove only lets the source ask again. It does not approve."
        private const val BLOCKED_EMPTY = "No blocked sources."
        private const val BLOCKED_REMOVE = "Remove"
    }

    private var flowThread: Thread? = null
    private var ui: UiAutomation? = null

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        val args = arguments ?: Bundle()
        // Real approval/trust flow: never auto-approve in the P1 harness.
        HostConfig.autoApprove = false
        HostConfig.relayGuestPort = argInt(args, "p1RelayGuest", 0)
        HostConfig.relayBrowserPort = argInt(args, "p1RelayBrowser", 0)
        HostConfig.relaySlots = argInt(args, "p1RelaySlots", 2)
        HostConfig.httpPort = argInt(args, "p1Port", 7444)
        HostConfig.captureMaxEdge = argInt(args, "p1MaxEdge", 1280)
        HostConfig.fps = argInt(args, "p1Fps", 30)
        HostConfig.maxBitrate = argInt(args, "p1Bitrate", 4_000_000)
        HostConfig.expectSessions = argInt(args, "p1ExpectSessions", 2)
        HostConfig.timeoutSec = argInt(args, "p1TimeoutSec", 300)
        HostConfig.deviceAuthBypass = argBool(args, "p1DeviceAuthBypass", true)
        HostConfig.harnessActive = true
        Log.i(
            TAG,
            "STAGE p1_instrumentation_create autoApprove=false relay=${HostConfig.relayMode} " +
                "guest=${HostConfig.relayGuestPort} browser=${HostConfig.relayBrowserPort} slots=${HostConfig.relaySlots} " +
                "port=${HostConfig.httpPort} expectSessions=${HostConfig.expectSessions} timeout=${HostConfig.timeoutSec} " +
                "maxEdge=${HostConfig.captureMaxEdge} deviceAuthBypass=${HostConfig.deviceAuthBypass}"
        )
        start()
    }

    override fun onStart() {
        super.onStart()
        val t = Thread({ runFlow() }, "p1-instrumentation-flow")
        flowThread = t
        t.start()
    }

    // ---------------------------------------------------------------- helpers

    @Suppress("DEPRECATION")
    private fun argBool(args: Bundle, key: String, def: Boolean): Boolean {
        val v = try {
            args.get(key)
        } catch (_: Throwable) {
            null
        }
        return when (v) {
            null -> def
            is Boolean -> v
            is Number -> v.toInt() != 0
            is String -> v.trim().equals("true", true) || v.trim() == "1"
            else -> def
        }
    }

    @Suppress("DEPRECATION")
    private fun argInt(args: Bundle, key: String, def: Int): Int {
        val v = try {
            args.get(key)
        } catch (_: Throwable) {
            null
        }
        return when (v) {
            null -> def
            is Number -> v.toInt()
            is String -> v.trim().toIntOrNull() ?: def
            else -> def
        }
    }

    private fun sleep(ms: Long) {
        try {
            Thread.sleep(ms)
        } catch (_: InterruptedException) {
        }
    }

    private fun waitUntil(timeoutMs: Long, cond: () -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (cond()) return true
            sleep(100)
        }
        return cond()
    }

    private fun rotationScenariosDone(): Boolean = try {
        Settings.Global.getInt(targetContext.contentResolver, ROTATION_SCENARIOS_DONE, 0) == 1
    } catch (_: Throwable) {
        false
    }

    /** True while any session holds the host input-control lease. */
    private fun controlHasHolder(): Boolean = try {
        !HostControl.arbiter.statusJson().isNull("controller")
    } catch (_: Throwable) {
        false
    }

    private fun pendingCount(): Int = try {
        HostRuntime.service?.pendingViewCount() ?: 0
    } catch (_: Throwable) {
        0
    }

    private fun pendingFirst(): PendingView? = try {
        HostRuntime.service?.pendingViews()?.firstOrNull()
    } catch (_: Throwable) {
        null
    }

    private fun currentDeviceViews(): List<DeviceView> = try {
        val svc = HostRuntime.service
        if (svc != null && svc.hasAuthState()) svc.deviceViews()
        else DeviceAdmin(DeviceStores.open(targetContext.filesDir)).deviceViews()
    } catch (_: Throwable) {
        emptyList()
    }

    private fun deviceViewsCount(): Int = currentDeviceViews().size

    private fun currentDeniedViews(): List<String> = try {
        val svc = HostRuntime.service
        if (svc != null && svc.hasAuthState()) svc.deniedViews()
        else DeviceAdmin(DeviceStores.open(targetContext.filesDir)).deniedViews()
    } catch (_: Throwable) {
        emptyList()
    }

    private fun deniedStoreViews(): List<String> = try {
        FileDeviceStore(DeviceStores.file(targetContext.filesDir)).load().denied
    } catch (_: Throwable) {
        emptyList()
    }

    private fun jsonStrings(o: JSONObject?, key: String): List<String> {
        val arr = o?.optJSONArray(key) ?: return emptyList()
        val out = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            val value = arr.opt(i)
            if (value is String) out.add(value)
        }
        return out
    }

    private fun hostServicePresent(): Boolean =
        HostRuntime.service != null || HostRuntime.serviceForeground || HostService.running

    private fun httpListenerOpen(): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", HostConfig.httpPort), 300)
            true
        }
    } catch (_: Throwable) {
        false
    }

    private data class ControlState(val found: Boolean, val enabled: Boolean)

    private fun controlState(automation: UiAutomation, label: String): ControlState = try {
        val node = activeNodes(automation).firstOrNull {
            (it.text?.toString() ?: "").trim().equals(label, ignoreCase = true)
        }
        ControlState(node != null, node?.isEnabled == true)
    } catch (_: Throwable) {
        ControlState(false, false)
    }

    private fun checkedSwitchByText(automation: UiAutomation, label: String): AccessibilityNodeInfo? = try {
        activeNodes(automation).firstOrNull { n ->
            val text = (n.text?.toString() ?: "").trim()
            val cls = n.className?.toString() ?: ""
            text.equals(label, ignoreCase = true) && cls.contains("Switch")
        }
    } catch (_: Throwable) {
        null
    }

    private fun seedIdleFixtureDevice(): Boolean {
        val store = FileDeviceStore(DeviceStores.file(targetContext.filesDir))
        val fixture = DeviceRecord(
            id = "idle-fixture-device",
            name = "Idle Firefox",
            platform = "web",
            cookieSha256 = "a".repeat(64),
            transport = "direct",
            ip = "192.168.50.10",
            createdAt = 1_700_000_000_000L,
            lastSeen = 1_700_000_060_000L,
            secure = true
        )
        return store.save(store.load().copy(devices = listOf(fixture)))
    }

    private fun idleStoreCount(): Int = try {
        DeviceAdmin(DeviceStores.open(targetContext.filesDir)).deviceCount()
    } catch (_: Throwable) {
        -1
    }

    private fun liveSessions(): List<JSONObject> {
        val out = ArrayList<JSONObject>()
        return try {
            val info = HostRuntime.service?.debugSessionInfo() ?: JSONObject()
            val arr = info.optJSONArray("sessions") ?: JSONArray()
            for (i in 0 until arr.length()) {
                arr.optJSONObject(i)?.let { out.add(it) }
            }
            out
        } catch (_: Throwable) {
            out
        }
    }

    private fun liveSessionCount(): Int = liveSessions().size

    private fun liveConnectedCount(): Int = liveSessions().count { it.optBoolean("connected", false) }

    private fun pendingJson(p: PendingView): JSONObject = JSONObject()
        .put("code", p.code)
        .put("name", p.name)
        .put("platform", p.platform)
        .put("ip", p.ip)
        .put("expiresInSec", maxOf(0L, (p.expiresAtMs - System.currentTimeMillis()) / 1000L))
        .put("requestLen", p.request.length)

    private fun shell(cmd: String) {
        try {
            ui?.executeShellCommand(cmd)?.close()
        } catch (t: Throwable) {
            Log.w(TAG, "STAGE p1_shell_failed cmd=$cmd ${t.javaClass.simpleName}: ${t.message}")
        }
    }

    // ---- UiAutomation node helpers ----

    private fun collectNodes(node: AccessibilityNodeInfo, out: MutableList<AccessibilityNodeInfo>, depth: Int) {
        if (depth > 30 || out.size >= 800) return
        out.add(node)
        val count = node.childCount
        for (i in 0 until count) {
            val child = try {
                node.getChild(i)
            } catch (_: Throwable) {
                null
            }
            if (child != null) collectNodes(child, out, depth + 1)
        }
    }

    private fun activeNodes(automation: UiAutomation): List<AccessibilityNodeInfo> {
        val root = try {
            automation.rootInActiveWindow
        } catch (_: Throwable) {
            null
        } ?: return emptyList()
        val nodes = ArrayList<AccessibilityNodeInfo>()
        try {
            collectNodes(root, nodes, 0)
        } catch (_: Throwable) {
        }
        return nodes
    }

    private fun nodeLabel(n: AccessibilityNodeInfo): String =
        (n.text?.toString() ?: "") + " " + (n.contentDescription?.toString() ?: "")

    private fun nodeTexts(automation: UiAutomation): List<String> {
        val out = ArrayList<String>()
        for (n in activeNodes(automation)) {
            val t = n.text?.toString() ?: ""
            if (t.isNotEmpty()) out.add(t)
            val d = n.contentDescription?.toString() ?: ""
            if (d.isNotEmpty()) out.add(d)
        }
        return out
    }

    /**
     * Poll the accessibility tree until a node text satisfies [pred], or [timeoutMs]
     * elapses. Returns the last observed texts in both cases so a timeout failure can show
     * what was actually on screen (activity transitions can leave the root briefly empty).
     */
    private fun waitForNodeTexts(
        automation: UiAutomation,
        timeoutMs: Long,
        pred: (String) -> Boolean
    ): List<String> {
        var last: List<String> = emptyList()
        waitUntil(timeoutMs) {
            last = nodeTexts(automation)
            last.any { pred(it.trim()) }
        }
        return last
    }

    private fun tapNode(automation: UiAutomation, node: AccessibilityNodeInfo) {
        val rect = Rect()
        node.getBoundsInScreen(rect)
        if (rect.width() <= 0 || rect.height() <= 0) return
        val x = rect.exactCenterX()
        val y = rect.exactCenterY()
        val downTime = SystemClock.uptimeMillis()
        val down = MotionEvent.obtain(downTime, downTime, MotionEvent.ACTION_DOWN, x, y, 0)
        val up = MotionEvent.obtain(downTime, downTime + 80, MotionEvent.ACTION_UP, x, y, 0)
        try {
            automation.injectInputEvent(down, true)
            automation.injectInputEvent(up, true)
            Log.i(TAG, "STAGE p1_tap x=$x y=$y")
        } catch (t: Throwable) {
            Log.w(TAG, "STAGE p1_tap_failed ${t.javaClass.simpleName}: ${t.message}")
        } finally {
            down.recycle()
            up.recycle()
        }
    }

    /**
     * Clicks the first (or last) clickable node whose text/content-description matches
     * [pred] in the active window. Falls back to a raw tap for non-clickable labels.
     */
    private fun clickText(
        automation: UiAutomation,
        what: String,
        timeoutMs: Long,
        last: Boolean = false,
        pred: (String) -> Boolean
    ): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            val nodes = activeNodes(automation)
            val matches = nodes.filter { n ->
                val label = nodeLabel(n).trim()
                label.isNotEmpty() && pred(label)
            }
            val clickable = matches.filter { it.isClickable }
            val target = when {
                clickable.isNotEmpty() -> if (last) clickable.last() else clickable.first()
                matches.isNotEmpty() -> if (last) matches.last() else matches.first()
                else -> null
            }
            if (target != null) {
                Log.i(
                    TAG,
                    "STAGE p1_click what=$what text=${target.text} desc=${target.contentDescription} " +
                        "id=${target.viewIdResourceName} clickable=${target.isClickable}"
                )
                var clicked = false
                try {
                    clicked = target.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                } catch (_: Throwable) {
                    clicked = false
                }
                if (!clicked) tapNode(automation, target)
                sleep(350)
                return true
            }
            sleep(150)
        }
        Log.w(TAG, "STAGE p1_click_timeout what=$what")
        return false
    }

    private fun findFilterViewCount(v: View): Int {
        var n = if (v.filterTouchesWhenObscured) 1 else 0
        if (v is ViewGroup) {
            for (i in 0 until v.childCount) n += findFilterViewCount(v.getChildAt(i))
        }
        return n
    }

    private fun collectViewTexts(v: View, out: MutableList<String>) {
        if (v is TextView) {
            val t = v.text?.toString() ?: ""
            if (t.isNotEmpty()) out.add(t)
        }
        if (v is ViewGroup) {
            for (i in 0 until v.childCount) collectViewTexts(v.getChildAt(i), out)
        }
    }

    private data class AdminViewSnapshot(val flags: Int, val filterCount: Int, val texts: List<String>)

    /** Snapshot an admin activity's window flags and view texts on the main thread. */
    private fun snapshotAdminView(act: Activity): AdminViewSnapshot {
        var flags = 0
        var filterCount = 0
        val texts = ArrayList<String>()
        runOnMainSync {
            flags = act.window.attributes.flags
            val decor = act.window.decorView
            filterCount = findFilterViewCount(decor)
            collectViewTexts(decor, texts)
        }
        return AdminViewSnapshot(flags, filterCount, texts)
    }

    /**
     * Poll an admin activity's view tree until [ready] holds, or [timeoutMs] elapses. The
     * returned snapshot is the last one observed, so if the expected content never appears
     * the caller still reports the real (false) fields instead of racing a one-shot dump.
     */
    private fun pollAdminView(
        act: Activity,
        timeoutMs: Long,
        ready: (AdminViewSnapshot) -> Boolean
    ): AdminViewSnapshot {
        val end = System.currentTimeMillis() + timeoutMs
        var snap = snapshotAdminView(act)
        while (!ready(snap) && System.currentTimeMillis() < end) {
            sleep(125)
            snap = snapshotAdminView(act)
        }
        return snap
    }

    // ---- system dialogs (capture consent, notification permission) ----

    private fun clickConsentDialog(automation: UiAutomation, timeoutMs: Int): Boolean {
        val start = SystemClock.uptimeMillis()
        var attempts = 0
        while (SystemClock.uptimeMillis() - start < timeoutMs) {
            if (HostStats.captureActive) return attempts > 0
            val nodes = activeNodes(automation)
            var target: AccessibilityNodeInfo? = null
            for (n in nodes) {
                val id = n.viewIdResourceName ?: ""
                if (id == "android:id/button1" ||
                    id.endsWith(":id/start_now") ||
                    id.endsWith(":id/start_now_button") ||
                    id.endsWith(":id/share_entire_screen") ||
                    id.endsWith(":id/permission_allow_button")
                ) {
                    target = n
                    break
                }
            }
            if (target == null) {
                for (n in nodes) {
                    if (!n.isClickable) continue
                    val text = (n.text?.toString() ?: "").trim()
                    if (text.isEmpty()) continue
                    if (isPositiveConsentText(text)) {
                        target = n
                        break
                    }
                }
            }
            if (target != null) {
                attempts++
                Log.i(
                    TAG,
                    "STAGE p1_system_click attempt=$attempts id=${target.viewIdResourceName} " +
                        "text=${target.text} clickable=${target.isClickable}"
                )
                var clicked = false
                try {
                    clicked = target.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                } catch (_: Throwable) {
                    clicked = false
                }
                if (!clicked) tapNode(automation, target)
                sleep(800)
                if (HostStats.captureActive) return true
                if (attempts >= 5) break
            }
            sleep(400)
        }
        return false
    }

    private fun isPositiveConsentText(text: String): Boolean {
        val t = text.trim().lowercase()
        if (t.contains("?") || t.contains("casting with")) return false
        if (t.contains("cancel") || t.contains("deny") || t.contains("stop") ||
            t.contains("single app") || t.contains("don't show")
        ) {
            return false
        }
        if (t == "start now" || t == "start" || t == "allow" || t == "share entire screen" ||
            t == "start recording" || t == "share screen"
        ) {
            return true
        }
        return t.contains("start now") || t.contains("start recording") || t.contains("share entire screen")
    }

    /** Tap the product Start sharing button, accept any system dialogs, wait for capture+HTTPS. */
    private fun startSharingViaUi(automation: UiAutomation): Boolean {
        waitUntil(5000) { HostRuntime.activityResumed }
        if (!clickText(automation, "Start sharing", 8000) { it.trim().equals("Start sharing", ignoreCase = true) }) {
            Log.w(TAG, "STAGE p1_start_button_not_found texts=${nodeTexts(automation).take(20)}")
            return false
        }
        val clicked = clickConsentDialog(automation, 30000)
        Log.i(TAG, "STAGE p1_start_consent clicked=$clicked")
        return clicked
    }

    private fun openApprovalUi(automation: UiAutomation): Boolean {
        waitUntil(4000) { HostRuntime.activityResumed }
        if (HostRuntime.approvalActivity != null) return true
        val ok = clickText(automation, "Review approvals", 6000) { it.trim().startsWith("Review approvals", ignoreCase = true) }
        if (!ok) return false
        return waitUntil(6000) { HostRuntime.approvalActivity != null }
    }

    private fun openDevicesUi(automation: UiAutomation): Boolean {
        waitUntil(4000) { HostRuntime.activityResumed }
        val ok = clickText(automation, "Manage trusted devices", 6000) { it.trim().equals("Manage trusted devices", ignoreCase = true) }
        if (!ok) return false
        return waitUntil(6000) { HostRuntime.devicesActivity != null }
    }

    private fun openSettingsUi(automation: UiAutomation): Boolean {
        waitUntil(4000) { HostRuntime.activityResumed }
        val ok = clickText(automation, "Settings", 6000) { it.trim().equals("Settings", ignoreCase = true) }
        if (!ok) return false
        return waitUntil(6000) { HostRuntime.settingsActivity != null }
    }

    // ---- evidence inspection on the admin screens (main-thread view access) ----

    private fun inspectApprovalUi(automation: UiAutomation, p: PendingView): JSONObject {
        val act = HostRuntime.approvalActivity as? Activity
            ?: return JSONObject().put("error", "approval activity missing")
        waitUntil(3000) { HostRuntime.adminUiResumed }
        // The pairing code row is populated on the main thread when ApprovalActivity's first
        // refresh runs; adminUiResumed can be visible before that happens. Poll briefly for
        // the code and keep the last snapshot for the evidence/assertions.
        val snap = pollAdminView(act, 6000) { s -> s.texts.any { it.trim() == p.code } }
        val flags = snap.flags
        val filterCount = snap.filterCount
        val texts = snap.texts
        val codeShown = texts.any { it.trim() == p.code }
        val o = JSONObject()
        o.put("secureFlag", (flags and WindowManager.LayoutParams.FLAG_SECURE) != 0)
        o.put("statsSecure", HostStats.approvalUiSecure)
        o.put("obscuredFilter", filterCount > 0)
        o.put("obscuredFilterViews", filterCount)
        o.put("statsObscuredFilter", HostStats.approvalUiObscuredFilter)
        o.put("adminUiResumed", HostRuntime.adminUiResumed)
        o.put("codeShown", codeShown)
        o.put("codeSixLetters", p.code.length == 6 && p.code.all { it in 'A'..'Z' })
        o.put("pendingCount", pendingCount())
        o.put("textCount", texts.size)
        o.put("pending", pendingJson(p))
        // The UI must not expose the raw pairing request handle.
        o.put("requestHandleNotShown", texts.none { it.contains(p.request) })
        // Product approval UI must offer only the persistent Approve action (plus Deny).
        val labels = texts.map { it.trim() }
        val actionTexts = labels.filter {
            it == "Approve" || it == "Deny" ||
                it.equals("Allow once", ignoreCase = true) ||
                it.equals("Always trust", ignoreCase = true)
        }
        val approveShown = labels.count { it == "Approve" } == 1
        val denyShown = labels.count { it == "Deny" } == 1
        val legacyOnceShown = labels.any { it.equals("Allow once", ignoreCase = true) }
        val legacyAlwaysTrustShown = labels.any { it.equals("Always trust", ignoreCase = true) }
        o.put("actionTexts", JSONArray(actionTexts))
        o.put("approveButtonShown", approveShown)
        o.put("denyButtonShown", denyShown)
        o.put("legacyAllowOnceShown", legacyOnceShown)
        o.put("legacyAlwaysTrustShown", legacyAlwaysTrustShown)
        o.put("onlyApproveAction", approveShown && denyShown && !legacyOnceShown && !legacyAlwaysTrustShown)
        o.put("autoApprove", HostConfig.autoApprove && BuildConfig.DEBUG)
        o.put("noLockNoteShown", labels.any { it.contains("No screen lock set:", ignoreCase = true) })
        return o
    }

    private fun inspectDevicesUi(automation: UiAutomation): JSONObject {
        val act = HostRuntime.devicesActivity as? Activity
            ?: return JSONObject().put("error", "devices activity missing")
        val svc = HostRuntime.service
        val authReady = svc?.hasAuthState() == true
        val views = currentDeviceViews()
        val first = views.firstOrNull()
        val expectedName = first?.name
        val expectedPlatform = first?.platform
        val blocked = currentDeniedViews()
        val expectedTitle = BLOCKED_TITLE
        val expectedStorage = BLOCKED_STORAGE_NOTE
        val expectedRemoveNote = BLOCKED_REMOVE_NOTE
        val expectedEmpty = BLOCKED_EMPTY
        val expectedRemove = BLOCKED_REMOVE
        // The activity's main-thread tick rebuilds both lists after creation. Wait for the
        // expected content instead of sampling a half-rendered first frame.
        val snap = pollAdminView(act, 8000) { s ->
            val t = s.texts.map { it.trim() }
            val trustedOk = if (expectedName == null || expectedPlatform == null) {
                true
            } else {
                t.any { it.contains(expectedName) } && t.any { it.contains(expectedPlatform) }
            }
            val titleOk = t.any { it == expectedTitle }
            val notesOk = t.any { it == expectedStorage } && t.any { it == expectedRemoveNote }
            val blockedOk = if (blocked.isEmpty()) {
                t.any { it == expectedEmpty }
            } else {
                blocked.all { ip -> t.any { it.contains(ip) } } &&
                    t.count { it == expectedRemove } >= blocked.size
            }
            trustedOk && titleOk && notesOk && blockedOk
        }
        val flags = snap.flags
        val filterCount = snap.filterCount
        val texts = snap.texts
        val o = JSONObject()
        o.put("secureFlag", (flags and WindowManager.LayoutParams.FLAG_SECURE) != 0)
        o.put("statsSecure", HostStats.devicesUiSecure)
        o.put("obscuredFilter", filterCount > 0)
        o.put("statsObscuredFilter", HostStats.devicesUiObscuredFilter)
        o.put("deviceViews", views.size)
        o.put("nameShown", first != null && texts.any { it.contains(first.name) })
        o.put("platformShown", first != null && texts.any { it.contains(first.platform) })
        o.put("blockedViews", blocked.size)
        o.put("blocked", JSONArray(blocked))
        o.put("blockedTitleShown", texts.any { it.trim() == expectedTitle })
        o.put("blockedStorageNoteShown", texts.any { it.trim() == expectedStorage })
        o.put("blockedRemoveNoteShown", texts.any { it.trim() == expectedRemoveNote })
        o.put("blockedStorageNote", texts.firstOrNull { it.trim() == expectedStorage }?.trim() ?: "")
        o.put("blockedRemoveNote", texts.firstOrNull { it.trim() == expectedRemoveNote }?.trim() ?: "")
        o.put("blockedEmptyShown", texts.any { it.trim() == expectedEmpty })
        o.put("blockedIpsShown", blocked.isNotEmpty() && blocked.all { ip -> texts.any { it.contains(ip) } })
        o.put("blockedRemoveButtons", texts.count { it.trim() == expectedRemove })
        o.put("textCount", texts.size)
        o.put("sourceIsStore", !authReady)
        o.put("authReady", authReady)
        o.put("servicePresent", svc != null)
        return o
    }

    private fun inspectSettingsUi(): JSONObject {
        val act = HostRuntime.settingsActivity as? Activity
            ?: return JSONObject().put("error", "settings activity missing")
        // SettingsActivity populates its fields during onCreate; wait for the rendered form
        // (bounded) instead of sampling the view tree on the first resume/field observation.
        val snap = pollAdminView(act, 5000) { s ->
            val t = s.texts
            t.any { it.trim().equals("Settings", ignoreCase = true) } &&
                t.any { it.trim().equals("Save", ignoreCase = true) } &&
                t.any { it.contains("HTTPS port") }
        }
        val flags = snap.flags
        val filterCount = snap.filterCount
        val texts = snap.texts
        return JSONObject()
            .put("secureFlag", (flags and WindowManager.LayoutParams.FLAG_SECURE) != 0)
            .put("statsSecure", HostStats.settingsUiSecure)
            .put("obscuredFilter", filterCount > 0)
            .put("hasSettingsTitle", texts.any { it.trim().equals("Settings", ignoreCase = true) })
            .put("hasSave", texts.any { it.trim().equals("Save", ignoreCase = true) })
            .put("hasPortField", texts.any { it.contains("HTTPS port") })
    }

    private fun inspectNotification(
        code: String,
        viewerName: String,
        timeoutMs: Long
    ): JSONObject {
        val nm = targetContext.getSystemService(NotificationManager::class.java)
        var n: Notification? = null
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            try {
                val active = nm.activeNotifications
                val match = active.firstOrNull { it.id == HostService.NOTIF_APPROVALS }
                if (match != null) {
                    n = match.notification
                    break
                }
            } catch (_: Throwable) {
            }
            sleep(200)
        }
        if (n == null) return JSONObject().put("seen", false).put("generic", false)
        val title = n.extras.getCharSequence(Notification.EXTRA_TITLE)?.toString() ?: ""
        val text = n.extras.getCharSequence(Notification.EXTRA_TEXT)?.toString() ?: ""
        val pub = n.publicVersion
        val pubTitle = pub?.extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString() ?: ""
        val pubText = pub?.extras?.getCharSequence(Notification.EXTRA_TEXT)?.toString() ?: ""
        val leaks = listOf(title, text, pubTitle, pubText).any {
            it.contains(code) || (viewerName.length >= 3 && it.contains(viewerName, ignoreCase = true))
        }
        val visibility = n.visibility
        val o = JSONObject()
        o.put("seen", true)
        o.put("title", title)
        o.put("text", text)
        o.put("visibility", visibility)
        o.put("publicTitle", pubTitle)
        o.put("publicText", pubText)
        o.put("hasPublicVersion", pub != null)
        o.put("leaksCodeOrName", leaks)
        // Generic content and a private lockscreen projection: never the code/viewer name.
        o.put("generic", !leaks && title.isNotEmpty() && visibility == Notification.VISIBILITY_PRIVATE)
        return o
    }

    private fun publishInputProbe(backReady: Boolean, done: Boolean) {
        HostStats.inputProbeJson = InputProbeActivity.snapshotJson(backReady, done).toString()
    }

    /**
     * Opens the debug fixture and publishes its state/targets through /p0/debug while the
     * viewer drives real taps, long-press, drag, wheel, text and Back through the product
     * input path. Returns only after the viewer's remote Back has returned to MainActivity.
     */
    private fun runInputProbePhase(): JSONObject {
        val main = HostRuntime.activity
            ?: throw IllegalStateException("MainActivity missing before input probe")
        if (!waitUntil(5000) { HostRuntime.activityResumed }) {
            throw IllegalStateException("MainActivity not resumed before input probe")
        }
        runOnMainSync {
            main.startActivity(Intent(main, InputProbeActivity::class.java))
        }
        Log.i(TAG, "STAGE p1_input_probe_start")

        var readySnapshot = JSONObject()
        var probeReady = false
        val readyDeadline = System.currentTimeMillis() + 15000
        while (System.currentTimeMillis() < readyDeadline) {
            publishInputProbe(backReady = false, done = false)
            if (InputProbeActivity.resumed && InputProbeActivity.ready) {
                probeReady = true
                readySnapshot = InputProbeActivity.snapshotJson(false, false)
                break
            }
            sleep(100)
        }
        if (!probeReady) {
            publishInputProbe(backReady = true, done = true)
            throw IllegalStateException(
                "input probe did not become ready (resumed=${InputProbeActivity.resumed} ready=${InputProbeActivity.ready})"
            )
        }
        Log.i(
            TAG,
            "STAGE p1_input_probe_ready resumed=${readySnapshot.optBoolean("resumed", false)} " +
                "targets=${readySnapshot.optJSONObject("targets")}"
        )

        var sawEditFocused = false
        var allActions = false
        var sawDragDone = false
        var lastSnapshot = JSONObject()
        val actionsDeadline = System.currentTimeMillis() + 120000
        while (System.currentTimeMillis() < actionsDeadline) {
            if (!InputProbeActivity.resumed) {
                publishInputProbe(backReady = true, done = true)
                throw IllegalStateException(
                    "input probe left the foreground before viewer actions completed; state=${lastSnapshot.optJSONObject("state")}"
                )
            }
            val snapshot = InputProbeActivity.snapshotJson(false, false)
            val state = snapshot.optJSONObject("state") ?: JSONObject()
            if (state.optBoolean("editFocused", false)) sawEditFocused = true
            val tapDone = state.optInt("tapCount", 0) >= 1
            val longPressDone = state.optInt("longPressCount", 0) >= 1
            val dragDone = state.optBoolean("dragFromUser", false) &&
                state.optInt("dragProgress", 0) >= 60
            if (dragDone) sawDragDone = true
            val scrollDone = state.optInt("scrollY", 0) > 0
            val textDone = state.optString("text", "") == "h"
            lastSnapshot = snapshot
            if (tapDone && longPressDone && dragDone && scrollDone && textDone && sawEditFocused) {
                allActions = true
                break
            }
            HostStats.inputProbeJson = snapshot.toString()
            sleep(100)
        }
        if (!allActions) {
            publishInputProbe(backReady = true, done = true)
            throw IllegalStateException(
                "viewer remote input actions incomplete; state=${lastSnapshot.optJSONObject("state")} " +
                    "editFocusedSeen=$sawEditFocused"
            )
        }
        Log.i(
            TAG,
            "STAGE p1_input_probe_actions ${lastSnapshot.optJSONObject("state")} editFocusedSeen=$sawEditFocused"
        )

        var backSeen = false
        // The viewer's multi-client control phase (Take/Release/Retake) runs after all probe
        // actions and before it presses Back; keep the back-ready wait well above that.
        val backDeadline = System.currentTimeMillis() + 90000
        while (System.currentTimeMillis() < backDeadline) {
            publishInputProbe(backReady = true, done = false)
            if (HostRuntime.activityResumed && !InputProbeActivity.resumed) {
                backSeen = true
                break
            }
            sleep(100)
        }
        val finalSnapshot = InputProbeActivity.snapshotJson(true, true)
        HostStats.inputProbeJson = finalSnapshot.toString()
        if (!backSeen) {
            throw IllegalStateException(
                "remote Back did not return to MainActivity " +
                    "(mainResumed=${HostRuntime.activityResumed} probeResumed=${InputProbeActivity.resumed} " +
                    "probeBackPressed=${InputProbeActivity.backPressed})"
            )
        }
        val state = finalSnapshot.optJSONObject("state") ?: JSONObject()
        val readyState = readySnapshot.optJSONObject("state") ?: JSONObject()
        val debug = RemoteInputController.debugJson()
        val evidence = JSONObject()
            .put("readySnapshot", readySnapshot)
            .put("finalSnapshot", finalSnapshot)
            .put("probeReady", probeReady)
            .put("editInitiallyFocused", readyState.optBoolean("editFocused", false))
            .put("editFocusedSeen", sawEditFocused)
            .put("inputTap", state.optInt("tapCount", 0) >= 1)
            .put("inputLongPress", state.optInt("longPressCount", 0) >= 1)
            .put("inputShortHold", state.optInt("longPressCount", 0) >= 2)
            .put("inputPostHoldTap", state.optInt("tapCount", 0) >= 2)
            .put(
                "inputDrag",
                sawDragDone && state.optBoolean("dragFromUser", false) &&
                    state.optInt("dragProgress", 0) >= 60
            )
            .put("inputScroll", state.optInt("scrollY", 0) > 0)
            .put("inputText", state.optString("text", "") == "h")
            .put("inputBack", backSeen)
            .put("backViaGlobalAction", backSeen)
            .put("backPressed", state.optBoolean("backPressed", false))
            .put("mainActivityResumed", HostRuntime.activityResumed)
            .put("serviceBound", RemoteInputAccessibilityService.isBound())
            .put("allowed", RemoteInputController.isAllowed())
            .put("remoteInput", debug)
        Log.i(
            TAG,
            "STAGE p1_input_probe_done tap=${state.optInt("tapCount", 0)} " +
                "long=${state.optInt("longPressCount", 0)} drag=${state.optInt("dragProgress", 0)} " +
                "scroll=${state.optInt("scrollY", 0)} text=${state.optString("text", "")} " +
                "back=${backSeen} backPressed=${state.optBoolean("backPressed", false)}"
        )
        return evidence
    }

    // ---------------------------------------------------------------- flow

    private fun runFlow() {
        var failure: String? = null
        val evidence = JSONObject()
        val assertions = JSONObject()
        val statsBeforeRestart = JSONObject()
        try {
            Log.i(TAG, "STAGE p1_flow_start")
            // Pre-start idle fixture: one previously trusted browser in the real app-private
            // store, with no HostService/HTTP listener. The idle UI must manage it from disk.
            if (!seedIdleFixtureDevice()) {
                throw IllegalStateException("could not seed idle trusted-device fixture")
            }
            Log.i(TAG, "STAGE p1_idle_fixture_seeded storeCount=${idleStoreCount()}")
            val intent = Intent(targetContext, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            val started = startActivitySync(intent)
            waitUntil(8000) { HostRuntime.activity != null && HostRuntime.activityResumed }
            val activity = HostRuntime.activity
                ?: throw IllegalStateException("MainActivity did not start")
            Log.i(TAG, "STAGE p1_activity_started class=${started?.javaClass?.name} resumed=${HostRuntime.activityResumed}")
            ui = try {
                // Keep the user-enabled accessibility service bound while the harness
                // drives the UI. The default UiAutomation connection suppresses other
                // accessibility services, which would break the remote-input proof.
                getUiAutomation(UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES)
            } catch (t: Throwable) {
                Log.w(TAG, "STAGE p1_ui_automation_error ${t.javaClass.simpleName}: ${t.message}")
                null
            }
            val automation = ui ?: throw IllegalStateException("UiAutomation unavailable")
            // Product home must be shown (not the P0 test pattern). Activity/resume can be
            // observed before the first frame is displayed and the accessibility root is
            // populated (cold-start race), so poll for the product's unique button rather
            // than asserting on a single node dump.
            val homeTexts = waitForNodeTexts(automation, 10000) {
                it.equals("Start sharing", ignoreCase = true)
            }
            if (homeTexts.none { it.trim().equals("Start sharing", ignoreCase = true) }) {
                throw IllegalStateException(
                    "product home not shown within 10s (resumed=${HostRuntime.activityResumed}); texts=${homeTexts.take(20)}"
                )
            }
            Log.i(TAG, "STAGE p1_home_ready texts=${homeTexts.size}")
            evidence.put("launch", JSONObject().put("productHome", true).put("homeTexts", JSONArray(homeTexts.take(24))))

            // ---- pre-start idle trusted-device management phase (no service, no listener) ----
            if (!waitUntil(10000) {
                    nodeTexts(automation).any { it.trim().equals("Trusted devices: 1", ignoreCase = true) }
                }
            ) {
                throw IllegalStateException(
                    "idle trusted-device count did not load from store; texts=${nodeTexts(automation).take(24)}"
                )
            }
            val idleHomeTexts = nodeTexts(automation)
            val idleManage = controlState(automation, "Manage trusted devices")
            val idleReview = controlState(automation, "Review approvals")
            val idleAccess = JSONObject()
                .put("trustedCountShown", idleHomeTexts.any { it.trim().equals("Trusted devices: 1", ignoreCase = true) })
                .put("manageFound", idleManage.found)
                .put("manageEnabled", idleManage.enabled)
                .put("reviewFound", idleReview.found)
                .put("reviewEnabled", idleReview.enabled)
                .put("storeCount", idleStoreCount())
                .put("servicePresent", hostServicePresent())
                .put("httpReady", HostRuntime.httpReady)
                .put("listenerOpen", httpListenerOpen())
            evidence.put("idleAccess", idleAccess)
            Log.i(TAG, "STAGE p1_idle_access $idleAccess")
            if (!openDevicesUi(automation)) throw IllegalStateException("idle DevicesActivity did not open")
            val idleDevices = inspectDevicesUi(automation)
            evidence.put("idleDevices", idleDevices)
            Log.i(TAG, "STAGE p1_idle_devices_ui $idleDevices")
            if (idleDevices.optInt("deviceViews", 0) != 1) {
                throw IllegalStateException("idle devices UI did not list fixture (deviceViews=${idleDevices.optInt("deviceViews", 0)})")
            }
            if (!clickText(automation, "idle Revoke row", 8000) { it.trim().equals("Revoke", ignoreCase = true) }) {
                throw IllegalStateException("idle Revoke button not found")
            }
            val idleConfirm = waitForNodeTexts(automation, 8000) { it.equals("Cancel", ignoreCase = true) }
            if (idleConfirm.none { it.trim().equals("Cancel", ignoreCase = true) }) {
                throw IllegalStateException("idle Revoke confirmation dialog not shown; texts=${idleConfirm.take(20)}")
            }
            if (!clickText(automation, "idle Revoke confirm", 8000, last = true) { it.trim().equals("Revoke", ignoreCase = true) }) {
                throw IllegalStateException("idle Revoke confirmation button not found")
            }
            if (!waitUntil(12000) { currentDeviceViews().isEmpty() && idleStoreCount() == 0 }) {
                throw IllegalStateException("idle revoke did not empty store (views=${currentDeviceViews().size} store=${idleStoreCount()})")
            }
            val idleEmptyTexts = waitForNodeTexts(automation, 8000) { it.trim().equals("No trusted devices.", ignoreCase = true) }
            val idleEmptyShown = idleEmptyTexts.any { it.trim().equals("No trusted devices.", ignoreCase = true) }
            val idleRevoke = JSONObject()
                .put("confirmed", true)
                .put("deviceViewsAfter", deviceViewsCount())
                .put("storeCountAfter", idleStoreCount())
                .put("emptyShown", idleEmptyShown)
                .put("servicePresent", hostServicePresent())
                .put("httpReady", HostRuntime.httpReady)
                .put("listenerOpen", httpListenerOpen())
                .put("deviceAuthBypass", HostConfig.deviceAuthBypass && BuildConfig.DEBUG)
            runOnMainSync { (HostRuntime.devicesActivity as? Activity)?.finish() }
            waitUntil(6000) { HostRuntime.devicesActivity == null }
            waitUntil(5000) { HostRuntime.activityResumed }
            val idleMainAfterTexts = waitForNodeTexts(automation, 8000) {
                it.trim().equals("Trusted devices: 0", ignoreCase = true)
            }
            val idleMainCountAfter = idleMainAfterTexts.any { it.trim().equals("Trusted devices: 0", ignoreCase = true) }
            idleRevoke.put("mainCountAfter", if (idleMainCountAfter) 0 else -1)
            evidence.put("idleRevoke", idleRevoke)
            Log.i(TAG, "STAGE p1_idle_revoke $idleRevoke")

            // ---- remote control setup: bound service + explicit allow opt-in ----
            if (!waitUntil(45000) { RemoteInputAccessibilityService.isBound() }) {
                throw IllegalStateException(
                    "remote input accessibility service is not bound; enable " +
                        "dev.tailremote.host/dev.tailremote.host.input.RemoteInputAccessibilityService " +
                        "in Settings or via adb settings (see dumpsys accessibility)"
                )
            }
            val allowOffBefore = !RemoteInputController.isAllowed()
            Log.i(TAG, "STAGE p1_remote_input_service_bound allow=$allowOffBefore")
            val readyStatusTexts = waitForNodeTexts(automation, 10000) {
                it.trim().equals("Ready: turn on Allow remote control", ignoreCase = true)
            }
            val readyStatusShown = readyStatusTexts.any {
                it.trim().equals("Ready: turn on Allow remote control", ignoreCase = true)
            }
            if (!waitUntil(5000) { checkedSwitchByText(automation, "Allow remote control") != null }) {
                throw IllegalStateException(
                    "Allow remote control switch not found; texts=${nodeTexts(automation).take(30)}"
                )
            }
            val switchBefore = checkedSwitchByText(automation, "Allow remote control")
            val allowSwitchEnabled = switchBefore?.isEnabled == true
            val allowSwitchDefaultOff = switchBefore != null && !switchBefore.isChecked
            val allowClicked = clickText(automation, "Allow remote control", 8000) {
                it.trim().equals("Allow remote control", ignoreCase = true)
            }
            val allowedAfter = waitUntil(6000) { RemoteInputController.isAllowed() }
            val switchAfter = if (waitUntil(5000) {
                    checkedSwitchByText(automation, "Allow remote control")?.isChecked == true
                }
            ) {
                checkedSwitchByText(automation, "Allow remote control")
            } else {
                null
            }
            val switchCheckedAfter = switchAfter?.isChecked == true
            val onStatusTexts = waitForNodeTexts(automation, 8000) {
                it.trim().equals("On: control works while sharing with an approved viewer", ignoreCase = true)
            }
            val onStatusShown = onStatusTexts.any {
                it.trim().equals("On: control works while sharing with an approved viewer", ignoreCase = true)
            }
            val remoteSetup = JSONObject()
                .put("serviceBound", true)
                .put("allowOffBefore", allowOffBefore)
                .put("allowSwitchFound", switchBefore != null)
                .put("allowSwitchEnabled", allowSwitchEnabled)
                .put("allowSwitchDefaultOff", allowSwitchDefaultOff)
                .put("allowSwitchClicked", allowClicked)
                .put("allowedAfterClick", allowedAfter)
                .put("allowSwitchCheckedAfter", switchCheckedAfter)
                .put("readyStatusShown", readyStatusShown)
                .put("onStatusShown", onStatusShown)
            evidence.put("remoteInputSetup", remoteSetup)
            Log.i(TAG, "STAGE p1_remote_input_setup $remoteSetup")

            // ---- start sharing through the product UI + system consent ----
            val startClicked = startSharingViaUi(automation)
            evidence.put("startViaUi", startClicked)
            if (!startClicked) throw IllegalStateException("Start sharing via UI/consent did not complete")
            if (!waitUntil(60000) { HostStats.captureActive && HostRuntime.httpReady }) {
                throw IllegalStateException("capture/http not ready (capture=${HostStats.captureActive} http=${HostRuntime.httpReady} lastError=${HostStats.lastError})")
            }
            evidence.optJSONObject("remoteInputSetup")?.put(
                "sharingAvailable",
                RemoteInputAccessibilityService.isBound() &&
                    RemoteInputController.isAllowed() &&
                    HostRuntime.sharing
            )
            val firstHostKey = HostStats.hostKey
            val consentBeforeRestart = HostStats.consentRequests
            val startsBeforeRestart = HostStats.projectionStarts
            val stopsBeforeRestart = HostStats.projectionStops
            val offersBeforeRestartBase = HostStats.offerCount
            evidence.put(
                "sharingReady",
                JSONObject()
                    .put("hostKey", firstHostKey)
                    .put("captureWidth", HostStats.captureWidth)
                    .put("captureHeight", HostStats.captureHeight)
                    .put("encoder", HostStats.encoderName)
                    .put("consentRequests", consentBeforeRestart)
            )
            Log.i(
                TAG,
                "STAGE p1_sharing_ready hostKey=$firstHostKey capture=${HostStats.captureWidth}x${HostStats.captureHeight} consent=$consentBeforeRestart"
            )

            // ---- Phase 1: Approve (real in-app approval UI; persistent trust) ----
            if (!waitUntil(120000) { pendingCount() >= 1 }) {
                throw IllegalStateException("viewer approval request did not arrive (phase approve)")
            }
            val p1 = pendingFirst() ?: throw IllegalStateException("pending request missing")
            Log.i(TAG, "STAGE p1_pending phase=approve code=${p1.code} name=${p1.name} platform=${p1.platform}")
            if (!openApprovalUi(automation)) throw IllegalStateException("ApprovalActivity did not open")
            val ui1 = inspectApprovalUi(automation, p1)
            evidence.put("approvalUiApprove", ui1)
            evidence.put("notificationApprove", inspectNotification(p1.code, p1.name, 8000))
            Log.i(TAG, "STAGE p1_approval_ui phase=approve $ui1")
            // Let the browser render the pairing code overlay before the host decides
            // (the viewer's pair-result poll is ~1.2 s); evidence must show the code was
            // displayed to the user.
            sleep(2200)
            if (!clickText(automation, "Approve", 8000) { it.trim().equals("Approve", ignoreCase = true) }) {
                throw IllegalStateException("Approve button not found")
            }
            if (!waitUntil(10000) { pendingCount() == 0 }) {
                throw IllegalStateException("pending not cleared after Approve (error=${HostStats.lastError})")
            }
            waitUntil(6000) { HostRuntime.approvalActivity == null }
            if (!waitUntil(12000) { HostStats.trustedDeviceCount >= 1 && deviceViewsCount() >= 1 }) {
                throw IllegalStateException("trusted device not created after Approve (count=${HostStats.trustedDeviceCount})")
            }
            if (!waitUntil(90000) { HostStats.offerCount >= 1 && HostStats.streamingCount() >= 1 && liveConnectedCount() >= 1 }) {
                throw IllegalStateException("viewer did not connect after Approve (offers=${HostStats.offerCount} streaming=${HostStats.streamingCount()} connected=${liveConnectedCount()})")
            }
            val storeFile = File(targetContext.filesDir, "auth/devices.json")
            val approveState = JSONObject()
                .put("pendingAfter", pendingCount())
                .put("trustedDevicesAfter", HostStats.trustedDeviceCount)
                .put("trustedDeviceCount", HostStats.trustedDeviceCount)
                .put("deviceViews", deviceViewsCount())
                .put("deviceStoreExists", storeFile.exists())
                .put("deviceStoreBytes", if (storeFile.exists()) storeFile.length() else 0L)
                .put("deviceAuthBypass", HostConfig.deviceAuthBypass && BuildConfig.DEBUG)
                .put("autoApprove", HostConfig.autoApprove && BuildConfig.DEBUG)
                .put("approvalActivityClosed", HostRuntime.approvalActivity == null)
                .put("offers", HostStats.offerCount)
                .put("streaming", HostStats.streamingCount())
                .put("liveSessions", liveSessionCount())
                .put("connectedSessions", liveConnectedCount())
            evidence.put("approve", approveState)
            Log.i(TAG, "STAGE p1_phase approve_done $approveState")

            // ---- Phase 2: persistent-cookie reload auto-connects without a new approval ----
            if (!waitUntil(150000) { HostStats.offerCount >= 2 && HostStats.streamingCount() >= 2 }) {
                throw IllegalStateException("persistent reload did not auto-connect (offers=${HostStats.offerCount} streaming=${HostStats.streamingCount()})")
            }
            sleep(1000)
            evidence.put(
                "persistentReload",
                JSONObject()
                    .put("offers", HostStats.offerCount)
                    .put("streaming", HostStats.streamingCount())
                    .put("pending", pendingCount())
                    .put("trustedDevices", HostStats.trustedDeviceCount)
                    .put("liveSessions", liveSessionCount())
            )
            Log.i(TAG, "STAGE p1_phase persistent_reload_done offers=${HostStats.offerCount} streaming=${HostStats.streamingCount()} pending=${pendingCount()}")

            // ---- Phase 3: second viewer client (isolated browser context) -> concurrent multi-session ----
            // The viewer can be driven fast enough that the second client's offer is already
            // counted when we get here. Never wait for "one more offer" after a baseline that
            // might already include it: three total offers (first approved session, persistent
            // reload, isolated second client) plus two live connected sessions is the absolute
            // minimum for this phase.
            val offersAtMulti = HostStats.offerCount
            if (!waitUntil(120000) {
                    HostStats.offerCount >= 3 && liveSessionCount() >= 2 && liveConnectedCount() >= 2
                }
            ) {
                val live = liveSessions()
                val liveSummary = live.joinToString(";") { s ->
                    val id = s.optString("id", "").take(8)
                    "id=$id up=${s.optBoolean("connected", false)} slot=${s.optInt("relaySlot", -1)}"
                }
                val transport = if (HostConfig.relayMode) {
                    "relay(127.0.0.1 guest=${HostConfig.relayGuestPort} browser=${HostConfig.relayBrowserPort})"
                } else {
                    "direct"
                }
                throw IllegalStateException(
                    "second concurrent session not established (offers=${HostStats.offerCount} offersAtMulti=$offersAtMulti " +
                        "live=${live.size} connected=${liveConnectedCount()} sessions=[$liveSummary] " +
                        "pending=${pendingCount()} trusted=${HostStats.trustedDeviceCount} " +
                        "transport=$transport relaySlots=${HostConfig.relaySlots})"
                )
            }
            sleep(1500)
            val multiSessions = liveSessions()
            val multiRelaySlots = JSONArray()
            for (s in multiSessions) multiRelaySlots.put(s.optInt("relaySlot", -1))
            val multi = JSONObject()
                .put("offers", HostStats.offerCount)
                .put("offersAtMulti", offersAtMulti)
                .put("streaming", HostStats.streamingCount())
                .put("liveSessions", multiSessions.size)
                .put("connectedSessions", liveConnectedCount())
                .put("sessionIds", JSONArray(multiSessions.map { it.optString("id") }))
                .put("relaySlots", multiRelaySlots)
                .put("relayMode", HostConfig.relayMode)
                .put("pending", pendingCount())
                .put("trustedDevices", HostStats.trustedDeviceCount)
            evidence.put("multiSession", multi)
            Log.i(TAG, "STAGE p1_phase multi_session_done $multi")

            // ---- Phase 3b: viewer remote control against a debug fixture ----
            val inputProbe = runInputProbePhase()
            evidence.put("inputProbe", inputProbe)
            Log.i(TAG, "STAGE p1_input_probe_recorded $inputProbe")

            // ---- Phase 4: rotation while both sessions stream (runner rotates the device) ----
            val framesBeforeRotation = HostStats.framesSent
            val keyframesBeforeRotation = HostStats.keyframesSent
            val offersBeforeRotation = HostStats.offerCount
            val capturePerRotation = JSONObject()
                .put("captureWidthBefore", HostStats.captureWidth)
                .put("captureHeightBefore", HostStats.captureHeight)
            if (!waitUntil(150000) { HostStats.captureResizes >= 1 }) {
                throw IllegalStateException("rotation resize did not happen (captureResizes=${HostStats.captureResizes})")
            }
            val landscapeSize = JSONObject()
                .put("captureResizes", HostStats.captureResizes)
                .put("captureWidth", HostStats.captureWidth)
                .put("captureHeight", HostStats.captureHeight)
                .put("framesSent", HostStats.framesSent)
                .put("connectedSessions", liveConnectedCount())
                .put("liveSessions", liveSessionCount())
                .put("offers", HostStats.offerCount)
            evidence.put("rotationLandscape", landscapeSize)
            Log.i(TAG, "STAGE p1_rotation landscape $landscapeSize")
            val framesAtLandscape = HostStats.framesSent
            if (!waitUntil(240000) {
                    HostStats.captureResizes >= 2 && rotationScenariosDone()
                }
            ) {
                throw IllegalStateException(
                    "rotation scenarios did not complete (captureResizes=${HostStats.captureResizes} " +
                        "done=${rotationScenariosDone()})"
                )
            }
            // SessionManager posts the second display_resize_notify from the session thread
            // just after the resize counter advances; wait briefly before snapshotting the
            // rotation evidence so displayChangedNotifies cannot lag the snapshot by a few ms.
            // The rotationHandled assertion still requires >= 6 (this wait is not the check).
            if (!waitUntil(10000) {
                    HostStats.captureResizes >= 2 && HostStats.displayChangedNotifies >= 2
                }
            ) {
                Log.w(
                    TAG,
                    "STAGE p1_rotation_notify_timeout resizes=${HostStats.captureResizes} " +
                        "notifies=${HostStats.displayChangedNotifies} frames=${HostStats.framesSent}"
                )
            }
            if (!waitUntil(30000) { HostStats.framesSent > framesAtLandscape + 3 }) {
                Log.w(TAG, "STAGE p1_rotation_frames_not_advancing frames=${HostStats.framesSent} atLandscape=$framesAtLandscape")
            }
            val rotation = JSONObject()
                .put("captureResizes", HostStats.captureResizes)
                .put("captureWidthAfter", HostStats.captureWidth)
                .put("captureHeightAfter", HostStats.captureHeight)
                .put("displayChangedNotifies", HostStats.displayChangedNotifies)
                .put("framesBefore", framesBeforeRotation)
                .put("framesAfter", HostStats.framesSent)
                .put("framesAtLandscape", framesAtLandscape)
                .put("keyframesBefore", keyframesBeforeRotation)
                .put("keyframesAfter", HostStats.keyframesSent)
                .put("offersBefore", offersBeforeRotation)
                .put("offersAfter", HostStats.offerCount)
                .put("liveSessionsAfter", liveSessionCount())
                .put("connectedSessionsAfter", liveConnectedCount())
                .put("pending", pendingCount())
                .put("trustedDevices", HostStats.trustedDeviceCount)
                .put("consentRequests", HostStats.consentRequests)
                .put("projectionStops", HostStats.projectionStops)
            evidence.put("rotation", JSONObject().put("captureWidthBefore", capturePerRotation.optInt("captureWidthBefore", 0)).put("captureHeightBefore", capturePerRotation.optInt("captureHeightBefore", 0)).put("details", rotation))
            Log.i(TAG, "STAGE p1_rotation done $rotation")

            // The viewer closes the second (controller) page after rotation_done. Wait for
            // the host-side lease to clear while page1 is still connected, so the viewer can
            // assert the no-auto-handover state before this phase revokes the device.
            if (!waitUntil(20000) { !controlHasHolder() }) {
                Log.w(TAG, "STAGE p1_control_disconnect_timeout ${HostControl.arbiter.statusJson()}")
            }

            // ---- Phase 5: trusted devices UI + revoke ----
            if (!openDevicesUi(automation)) throw IllegalStateException("DevicesActivity did not open")
            val devicesUi = inspectDevicesUi(automation)
            evidence.put("devicesUi", devicesUi)
            Log.i(TAG, "STAGE p1_devices_ui $devicesUi")
            if (devicesUi.optInt("deviceViews", 0) <= 0) throw IllegalStateException("devices UI has no trusted device to revoke")
            if (!clickText(automation, "Revoke row", 8000) { it.trim().equals("Revoke", ignoreCase = true) }) {
                throw IllegalStateException("Revoke button not found")
            }
            // The confirmation AlertDialog is its own window. Wait (bounded) for the dialog's
            // Cancel button before clicking its positive "Revoke": a fixed sleep can still
            // land on the row's Revoke button and reopen the dialog instead of confirming.
            val confirmTexts = waitForNodeTexts(automation, 8000) { it.equals("Cancel", ignoreCase = true) }
            if (confirmTexts.none { it.trim().equals("Cancel", ignoreCase = true) }) {
                throw IllegalStateException("Revoke confirmation dialog not shown; texts=${confirmTexts.take(20)}")
            }
            if (!clickText(automation, "Revoke confirm", 8000, last = true) { it.trim().equals("Revoke", ignoreCase = true) }) {
                throw IllegalStateException("Revoke confirmation button not found")
            }
            if (!waitUntil(12000) { HostStats.trustedDeviceCount == 0 && deviceViewsCount() == 0 }) {
                throw IllegalStateException("device was not revoked (count=${HostStats.trustedDeviceCount})")
            }
            if (!waitUntil(20000) { liveSessionCount() == 0 }) {
                throw IllegalStateException("revoke did not end owner sessions (live=${liveSessionCount()})")
            }
            val revoke = JSONObject()
                .put("trustedDevicesAfter", HostStats.trustedDeviceCount)
                .put("deviceViewsAfter", deviceViewsCount())
                .put("liveSessionsAfter", liveSessionCount())
                .put("connectedSessionsAfter", liveConnectedCount())
                .put("persisted", true)
            evidence.put("revoke", revoke)
            Log.i(TAG, "STAGE p1_revoke_done $revoke")
            // Close the devices screen from inside the app (no shell BACK dependency).
            runOnMainSync { (HostRuntime.devicesActivity as? Activity)?.finish() }
            waitUntil(6000) { HostRuntime.devicesActivity == null }
            waitUntil(5000) { HostRuntime.activityResumed }

            // ---- Phase 6: denied request (viewer reloads with the revoked cookie) ----
            if (!waitUntil(120000) { pendingCount() >= 1 }) {
                throw IllegalStateException("viewer approval request did not arrive after revoke")
            }
            val p3 = pendingFirst() ?: throw IllegalStateException("pending request missing (deny)")
            Log.i(TAG, "STAGE p1_pending phase=deny code=${p3.code} name=${p3.name} platform=${p3.platform}")
            if (!openApprovalUi(automation)) throw IllegalStateException("ApprovalActivity did not open (deny)")
            val ui3 = inspectApprovalUi(automation, p3)
            evidence.put("approvalUiDeny", ui3)
            Log.i(TAG, "STAGE p1_approval_ui phase=deny $ui3")
            sleep(1400)
            var denyAttempts = 0
            while (denyAttempts < 8 && pendingCount() > 0) {
                if (HostRuntime.approvalActivity == null) {
                    openApprovalUi(automation)
                }
                if (!clickText(automation, "Deny", 6000) { it.trim().equals("Deny", ignoreCase = true) }) break
                sleep(900)
                denyAttempts++
            }
            if (!waitUntil(8000) { pendingCount() == 0 }) {
                throw IllegalStateException("pending not cleared after Deny (pending=${pendingCount()})")
            }
            if (HostRuntime.approvalActivity != null) {
                runOnMainSync { (HostRuntime.approvalActivity as? Activity)?.finish() }
                waitUntil(4000) { HostRuntime.approvalActivity == null }
            }
            val deniedNow = currentDeniedViews()
            val deniedStoreNow = deniedStoreViews()
            if (deniedNow.isEmpty() || deniedNow != deniedStoreNow) {
                throw IllegalStateException(
                    "denied source was not persisted (live=$deniedNow store=$deniedStoreNow)"
                )
            }
            evidence.put(
                "deny",
                JSONObject()
                    .put("attempts", denyAttempts)
                    .put("pendingAfter", pendingCount())
                    .put("trustedDevices", HostStats.trustedDeviceCount)
                    .put("blockedSources", deniedNow.size)
                    .put("blocked", JSONArray(deniedNow))
                    .put("blockedStore", JSONArray(deniedStoreNow))
                    .put("hostStatBlocked", HostStats.deniedSourceCount)
            )
            Log.i(TAG, "STAGE p1_phase deny_done attempts=$denyAttempts pending=${pendingCount()} blocked=${deniedNow.size}")

            // Snapshot the main flow's device-side stats before the TLS restart test.
            val snap = HostStats.toJson()
            for (k in snap.keys()) statsBeforeRestart.put(k, snap.get(k))

            // Give the viewer time to see the denied message, screenshot and fetch /p0/debug.
            sleep(14000)

            // ---- Phase 6b: active Devices UI lists the blocked source ----
            if (!openDevicesUi(automation)) throw IllegalStateException("DevicesActivity did not open (blocked active)")
            val blockedActive = inspectDevicesUi(automation)
            evidence.put("blockedActive", blockedActive)
            Log.i(TAG, "STAGE p1_blocked_active $blockedActive")
            if (blockedActive.optInt("blockedViews", 0) != 1 ||
                !blockedActive.optBoolean("blockedIpsShown", false) ||
                blockedActive.optInt("blockedRemoveButtons", 0) != 1 ||
                !blockedActive.optBoolean("authReady", false) ||
                blockedActive.optBoolean("sourceIsStore", true) ||
                blockedActive.optBoolean("blockedEmptyShown", true) ||
                !blockedActive.optBoolean("blockedStorageNoteShown", false) ||
                !blockedActive.optBoolean("blockedRemoveNoteShown", false)
            ) {
                throw IllegalStateException("active Devices UI did not list the blocked source: $blockedActive")
            }
            runOnMainSync { (HostRuntime.devicesActivity as? Activity)?.finish() }
            waitUntil(6000) { HostRuntime.devicesActivity == null }
            waitUntil(5000) { HostRuntime.activityResumed }

            // ---- Phase 7: TLS identity survives Stop -> Start (stable hostKey) ----
            // The approval screen has already auto-finished; home is in front. Do NOT send
            // BACK here: BACK on the launcher activity would background/finish it.
            waitUntil(4000) { HostRuntime.activityResumed }
            if (!clickText(automation, "Stop", 8000) { it.trim().equals("Stop", ignoreCase = true) }) {
                throw IllegalStateException("Stop button not found")
            }
            if (!waitUntil(25000) {
                    !HostRuntime.sharing && HostRuntime.service == null && !HostRuntime.serviceForeground
                }
            ) {
                throw IllegalStateException("sharing did not stop (sharing=${HostRuntime.sharing} service=${HostRuntime.service != null})")
            }
            // Give MainActivity's 500 ms ticker time to reset consentRequested and re-enable Start.
            sleep(2500)

            // ---- Phase 7a: the blocked source persisted while idle; remove it from the UI ----
            if (!openDevicesUi(automation)) throw IllegalStateException("DevicesActivity did not open (blocked idle)")
            val blockedIdle = inspectDevicesUi(automation)
            evidence.put("blockedIdle", blockedIdle)
            val blockedIdleStore = deniedStoreViews()
            evidence.put("blockedIdleStore", JSONObject().put("denied", JSONArray(blockedIdleStore)))
            Log.i(TAG, "STAGE p1_blocked_idle $blockedIdle")
            if (blockedIdle.optInt("blockedViews", 0) != 1 ||
                !blockedIdle.optBoolean("blockedIpsShown", false) ||
                blockedIdle.optInt("blockedRemoveButtons", 0) != 1 ||
                !blockedIdle.optBoolean("sourceIsStore", false) ||
                blockedIdle.optBoolean("servicePresent", true) ||
                blockedIdle.optBoolean("blockedEmptyShown", true) ||
                !blockedIdle.optBoolean("blockedStorageNoteShown", false) ||
                !blockedIdle.optBoolean("blockedRemoveNoteShown", false) ||
                blockedIdleStore != deniedNow
            ) {
                throw IllegalStateException(
                    "idle Devices UI did not show the persisted blocked source: $blockedIdle store=$blockedIdleStore deniedAtStop=$deniedNow"
                )
            }
            if (hostServicePresent() || HostRuntime.httpReady || httpListenerOpen()) {
                throw IllegalStateException(
                    "blocked idle phase has a service or listener (service=${hostServicePresent()} http=${HostRuntime.httpReady} listener=${httpListenerOpen()})"
                )
            }
            if (!clickText(automation, "Blocked Remove", 8000) { it.trim().equals(BLOCKED_REMOVE, ignoreCase = true) }) {
                throw IllegalStateException("Blocked sources Remove button not found")
            }
            if (!waitUntil(12000) {
                    currentDeniedViews().isEmpty() && deniedStoreViews().isEmpty() &&
                        HostRuntime.service == null && !HostRuntime.serviceForeground
                }
            ) {
                throw IllegalStateException(
                    "idle remove did not clear the blocked store (views=${currentDeniedViews()} store=${deniedStoreViews()})"
                )
            }
            val blockedIdleAfter = inspectDevicesUi(automation)
            evidence.put("blockedIdleAfterRemove", blockedIdleAfter)
            val blockedEmptyTexts = waitForNodeTexts(automation, 8000) {
                it.trim().equals(BLOCKED_EMPTY, ignoreCase = true)
            }
            val blockedIdleRemove = JSONObject()
                .put("removed", true)
                .put("blockedAfter", currentDeniedViews().size)
                .put("storeDeniedAfter", deniedStoreViews().size)
                .put(
                    "emptyShown",
                    blockedIdleAfter.optBoolean("blockedEmptyShown", false) &&
                        blockedEmptyTexts.any { it.trim().equals(BLOCKED_EMPTY, ignoreCase = true) }
                )
                .put("blockedViewsAfter", blockedIdleAfter.optInt("blockedViews", -1))
                .put("removeButtonsAfter", blockedIdleAfter.optInt("blockedRemoveButtons", -1))
                .put("servicePresent", hostServicePresent())
                .put("httpReady", HostRuntime.httpReady)
                .put("listenerOpen", httpListenerOpen())
                .put("idle", true)
            evidence.put("blockedIdleRemove", blockedIdleRemove)
            Log.i(TAG, "STAGE p1_blocked_idle_remove $blockedIdleRemove")
            if (blockedIdleAfter.optInt("blockedViews", -1) != 0 ||
                blockedIdleAfter.optInt("blockedRemoveButtons", -1) != 0 ||
                !blockedIdleAfter.optBoolean("blockedEmptyShown", false) ||
                !blockedIdleAfter.optBoolean("sourceIsStore", false) ||
                blockedIdleAfter.optBoolean("servicePresent", true)
            ) {
                throw IllegalStateException("idle blocked UI did not settle to the empty state: $blockedIdleAfter")
            }
            runOnMainSync { (HostRuntime.devicesActivity as? Activity)?.finish() }
            waitUntil(6000) { HostRuntime.devicesActivity == null }
            waitUntil(5000) { HostRuntime.activityResumed }

            if (!startSharingViaUi(automation)) throw IllegalStateException("second Start sharing via UI/consent failed")
            if (!waitUntil(60000) { HostStats.captureActive && HostRuntime.httpReady }) {
                throw IllegalStateException("capture/http not ready after restart (lastError=${HostStats.lastError})")
            }
            if (!waitUntil(10000) {
                    val a = HostRuntime.service
                    a != null && a.hasAuthState() && a.deniedViews().isEmpty() &&
                        deniedStoreViews().isEmpty() && HostStats.deniedSourceCount == 0
                }
            ) {
                throw IllegalStateException(
                    "removed blocked source returned after Start sharing (service=${HostRuntime.service?.deniedViews()} store=${deniedStoreViews()} stat=${HostStats.deniedSourceCount})"
                )
            }
            val blockedAfterStart = HostRuntime.service?.deniedViews() ?: emptyList()
            val blockedStoreAfterStart = deniedStoreViews()
            val secondHostKey = HostStats.hostKey
            evidence.put(
                "tlsRestart",
                JSONObject()
                    .put("firstHostKey", firstHostKey)
                    .put("secondHostKey", secondHostKey)
                    .put("stable", firstHostKey.isNotEmpty() && firstHostKey == secondHostKey)
                    .put("consentRequestsAfter", HostStats.consentRequests)
                    .put("captureActive", HostStats.captureActive)
                    .put("httpReady", HostRuntime.httpReady)
                    .put("blockedAfterStart", JSONArray(blockedAfterStart))
                    .put("blockedStoreAfterStart", JSONArray(blockedStoreAfterStart))
                    .put("hostStatBlockedAfterStart", HostStats.deniedSourceCount)
            )
            Log.i(
                TAG,
                "STAGE p1_tls_restart first=$firstHostKey second=$secondHostKey stable=${firstHostKey == secondHostKey} " +
                    "blocked=${blockedAfterStart.size} storeBlocked=${blockedStoreAfterStart.size}"
            )

            // ---- Phase 8: Settings screen (FLAG_SECURE) ----
            if (!openSettingsUi(automation)) throw IllegalStateException("SettingsActivity did not open")
            waitUntil(1500) { HostStats.settingsUiSecure }
            val settingsUi = inspectSettingsUi()
            evidence.put("settingsUi", settingsUi)
            Log.i(TAG, "STAGE p1_settings_ui $settingsUi")
            shell("input keyevent 4")
            waitUntil(5000) { HostRuntime.settingsActivity == null }

            // ---- assertions (main-flow snapshot + restart result) ----
            val s = statsBeforeRestart
            val approveUi = evidence.optJSONObject("approvalUiApprove") ?: JSONObject()
            val denyUi = evidence.optJSONObject("approvalUiDeny") ?: JSONObject()
            val notif = evidence.optJSONObject("notificationApprove") ?: JSONObject()
            val approved = evidence.optJSONObject("approve") ?: JSONObject()
            val persistent = evidence.optJSONObject("persistentReload") ?: JSONObject()
            val multiEv = evidence.optJSONObject("multiSession") ?: JSONObject()
            val rotEv = evidence.optJSONObject("rotation")?.optJSONObject("details") ?: JSONObject()
            val devicesUiEv = evidence.optJSONObject("devicesUi") ?: JSONObject()
            val revokeEv = evidence.optJSONObject("revoke") ?: JSONObject()
            val denyEv = evidence.optJSONObject("deny") ?: JSONObject()
            val blockedActiveEv = evidence.optJSONObject("blockedActive") ?: JSONObject()
            val blockedIdleEv = evidence.optJSONObject("blockedIdle") ?: JSONObject()
            val blockedIdleStoreEv = evidence.optJSONObject("blockedIdleStore") ?: JSONObject()
            val blockedIdleAfterEv = evidence.optJSONObject("blockedIdleAfterRemove") ?: JSONObject()
            val blockedIdleRemoveEv = evidence.optJSONObject("blockedIdleRemove") ?: JSONObject()
            val settingsEv = evidence.optJSONObject("settingsUi") ?: JSONObject()
            val tlsEv = evidence.optJSONObject("tlsRestart") ?: JSONObject()
            val idleAccessEv = evidence.optJSONObject("idleAccess") ?: JSONObject()
            val idleDevicesEv = evidence.optJSONObject("idleDevices") ?: JSONObject()
            val idleRevokeEv = evidence.optJSONObject("idleRevoke") ?: JSONObject()
            val remoteSetupEv = evidence.optJSONObject("remoteInputSetup") ?: JSONObject()
            val inputProbeEv = evidence.optJSONObject("inputProbe") ?: JSONObject()

            assertions.put("remoteInputAccessibilityBound", remoteSetupEv.optBoolean("serviceBound", false))
            assertions.put(
                "remoteInputAllowSwitchDefaultOff",
                remoteSetupEv.optBoolean("allowOffBefore", false) &&
                    remoteSetupEv.optBoolean("allowSwitchDefaultOff", false)
            )
            assertions.put(
                "remoteInputAllowSwitchTurnsOn",
                remoteSetupEv.optBoolean("allowSwitchClicked", false) &&
                    remoteSetupEv.optBoolean("allowedAfterClick", false) &&
                    remoteSetupEv.optBoolean("allowSwitchCheckedAfter", false)
            )
            assertions.put(
                "remoteInputStatusText",
                remoteSetupEv.optBoolean("readyStatusShown", false) &&
                    remoteSetupEv.optBoolean("onStatusShown", false)
            )
            assertions.put(
                "remoteInputAvailableWhileSharing",
                remoteSetupEv.optBoolean("sharingAvailable", false)
            )
            assertions.put("inputProbeReady", inputProbeEv.optBoolean("probeReady", false))
            assertions.put("inputTap", inputProbeEv.optBoolean("inputTap", false))
            assertions.put("inputLongPress", inputProbeEv.optBoolean("inputLongPress", false))
            assertions.put("inputShortHold", inputProbeEv.optBoolean("inputShortHold", false))
            assertions.put("inputPostHoldTap", inputProbeEv.optBoolean("inputPostHoldTap", false))
            assertions.put("inputDrag", inputProbeEv.optBoolean("inputDrag", false))
            assertions.put("inputScroll", inputProbeEv.optBoolean("inputScroll", false))
            assertions.put("inputText", inputProbeEv.optBoolean("inputText", false))
            assertions.put("inputBack", inputProbeEv.optBoolean("inputBack", false))

            assertions.put("productHomeShown", evidence.optJSONObject("launch")?.optBoolean("productHome", false) == true)
            assertions.put(
                "idleManageEnabled",
                idleAccessEv.optBoolean("manageFound", false) && idleAccessEv.optBoolean("manageEnabled", false)
            )
            assertions.put(
                "idleTrustedCountFromStore",
                idleAccessEv.optBoolean("trustedCountShown", false) && idleAccessEv.optInt("storeCount", -1) == 1
            )
            assertions.put(
                "idleReviewGated",
                idleAccessEv.optBoolean("reviewFound", false) && !idleAccessEv.optBoolean("reviewEnabled", true)
            )
            assertions.put(
                "idleNoHostServiceOrListener",
                !idleAccessEv.optBoolean("servicePresent", true) &&
                    !idleAccessEv.optBoolean("listenerOpen", true) &&
                    !idleAccessEv.optBoolean("httpReady", true) &&
                    !idleRevokeEv.optBoolean("servicePresent", true) &&
                    !idleRevokeEv.optBoolean("listenerOpen", true) &&
                    !idleRevokeEv.optBoolean("httpReady", true)
            )
            assertions.put(
                "idleDeviceListedFromStore",
                idleDevicesEv.optBoolean("sourceIsStore", false) &&
                    idleDevicesEv.optBoolean("nameShown", false) &&
                    idleDevicesEv.optBoolean("platformShown", false) &&
                    idleDevicesEv.optInt("deviceViews", 0) == 1
            )
            assertions.put(
                "idleDevicesSecureFlag",
                idleDevicesEv.optBoolean("secureFlag", false) && idleDevicesEv.optBoolean("statsSecure", false)
            )
            assertions.put(
                "idleDevicesObscuredTouchFilter",
                idleDevicesEv.optBoolean("obscuredFilter", false) && idleDevicesEv.optBoolean("statsObscuredFilter", false)
            )
            assertions.put(
                "idleDevicesShowEmptyBlockedSection",
                idleDevicesEv.optBoolean("blockedTitleShown", false) &&
                    idleDevicesEv.optBoolean("blockedStorageNoteShown", false) &&
                    idleDevicesEv.optBoolean("blockedRemoveNoteShown", false) &&
                    idleDevicesEv.optString("blockedStorageNote", "") == BLOCKED_STORAGE_NOTE &&
                    idleDevicesEv.optString("blockedRemoveNote", "") == BLOCKED_REMOVE_NOTE &&
                    idleDevicesEv.optBoolean("blockedEmptyShown", false) &&
                    idleDevicesEv.optInt("blockedViews", -1) == 0 &&
                    idleDevicesEv.optInt("blockedRemoveButtons", -1) == 0
            )
            assertions.put("idleRevokeConfirmed", idleRevokeEv.optBoolean("confirmed", false))
            assertions.put(
                "idleRevokeDeviceAuthBypassDebugHarnessOnly",
                idleRevokeEv.optBoolean("deviceAuthBypass", false)
            )
            assertions.put(
                "idleRevokePersisted",
                idleRevokeEv.optBoolean("emptyShown", false) &&
                    idleRevokeEv.optInt("deviceViewsAfter", -1) == 0 &&
                    idleRevokeEv.optInt("storeCountAfter", -1) == 0
            )
            assertions.put("idleMainCountAfterRevoke", idleRevokeEv.optInt("mainCountAfter", -1) == 0)
            assertions.put("startViaUiAndConsent", startClicked)
            assertions.put("consentOnceInMainFlow", consentBeforeRestart == 1)
            assertions.put("projectionStarted", startsBeforeRestart >= 1)
            assertions.put("noProjectionStopInMainFlow", stopsBeforeRestart == 0)
            val approvalUis = listOf(approveUi, denyUi)
            assertions.put(
                "approvalUiOnlyApprove",
                approvalUis.all {
                    it.optBoolean("onlyApproveAction", false) &&
                        !it.optBoolean("legacyAllowOnceShown", true) &&
                        !it.optBoolean("legacyAlwaysTrustShown", true)
                }
            )
            assertions.put(
                "approvalNotAutoApproved",
                approvalUis.all {
                    it.optInt("pendingCount", 0) >= 1 && !it.optBoolean("autoApprove", true)
                }
            )
            assertions.put("approveClearedPending", approved.optInt("pendingAfter", -1) == 0)
            assertions.put(
                "approveCreatedTrustedDevice",
                approved.optInt("trustedDeviceCount", 0) >= 1 && approved.optInt("deviceViews", 0) >= 1
            )
            assertions.put(
                "approveDeviceStorePersisted",
                approved.optBoolean("deviceStoreExists", false) && approved.optLong("deviceStoreBytes", 0) > 10
            )
            assertions.put("approveUiClosed", approved.optBoolean("approvalActivityClosed", false))
            assertions.put(
                "approveSessionStreamed",
                approved.optInt("offers", 0) >= 1 && approved.optInt("streaming", 0) >= 1 &&
                    approved.optInt("connectedSessions", 0) >= 1
            )
            assertions.put("deviceAuthBypassDebugHarnessOnly", approved.optBoolean("deviceAuthBypass", false))
            assertions.put(
                "persistentReloadAutoConnect",
                persistent.optInt("offers", 0) >= 2 && persistent.optInt("streaming", 0) >= 2 &&
                    persistent.optInt("pending", -1) == 0 && persistent.optInt("trustedDevices", 0) == 1
            )
            assertions.put(
                "multiSessionConcurrent",
                multiEv.optInt("liveSessions", 0) >= 2 && multiEv.optInt("connectedSessions", 0) >= 2 &&
                    multiEv.optInt("offers", 0) >= 3
            )
            val multiSlotArr = multiEv.optJSONArray("relaySlots")
            val multiDistinctSlots = if (multiSlotArr == null) {
                0
            } else {
                (0 until multiSlotArr.length()).map { multiSlotArr.optInt(it, -1) }.filter { it >= 0 }.toSet().size
            }
            assertions.put("multiSessionTwoRelaySlots", !HostConfig.relayMode || multiDistinctSlots >= 2)
            assertions.put("approvalUiSecureFlag", approveUi.optBoolean("secureFlag", false) && denyUi.optBoolean("secureFlag", false))
            assertions.put("approvalUiStatsSecure", approveUi.optBoolean("statsSecure", false) && denyUi.optBoolean("statsSecure", false))
            assertions.put(
                "approvalUiObscuredTouchFilter",
                approveUi.optBoolean("obscuredFilter", false) && denyUi.optBoolean("obscuredFilter", false)
            )
            assertions.put(
                "approvalUiObscuredTouchStats",
                approveUi.optBoolean("statsObscuredFilter", false) && denyUi.optBoolean("statsObscuredFilter", false)
            )
            assertions.put("approvalUiAdminResumed", approveUi.optBoolean("adminUiResumed", false) && denyUi.optBoolean("adminUiResumed", false))
            assertions.put(
                "approvalCodeShownInUi",
                approveUi.optBoolean("codeShown", false) &&
                    denyUi.optBoolean("codeShown", false) && approveUi.optBoolean("codeSixLetters", false)
            )
            assertions.put("approvalUiHidesRawRequest", approveUi.optBoolean("requestHandleNotShown", false) && denyUi.optBoolean("requestHandleNotShown", false))
            assertions.put("notificationGenericAndPrivate", notif.optBoolean("seen", false) && notif.optBoolean("generic", false) && !notif.optBoolean("leaksCodeOrName", true))
            assertions.put(
                "rotationHandled",
                rotEv.optInt("captureResizes", 0) >= 6 &&
                    rotEv.optInt("captureWidthAfter", 0) == s.optInt("captureWidth", -1) &&
                    rotEv.optInt("captureHeightAfter", 0) == s.optInt("captureHeight", -1) &&
                    rotEv.optInt("displayChangedNotifies", 0) >= 2
            )
            assertions.put(
                "rotationFramesContinued",
                rotEv.optLong("framesAfter", 0) > rotEv.optLong("framesBefore", 0) &&
                    rotEv.optLong("framesAfter", 0) > rotEv.optLong("framesAtLandscape", 0) + 3
            )
            assertions.put(
                "rotationNoReofferOrReapproval",
                rotEv.optInt("offersAfter", -1) == rotEv.optInt("offersBefore", -2) &&
                    rotEv.optInt("pending", -1) == 0 && rotEv.optInt("trustedDevices", -1) == 1 &&
                    rotEv.optInt("consentRequests", -1) == consentBeforeRestart &&
                    rotEv.optInt("projectionStops", -1) == 0
            )
            assertions.put("rotationSessionsStayedConnected", rotEv.optInt("connectedSessionsAfter", 0) >= 1 && rotEv.optInt("liveSessionsAfter", 0) >= 1)
            assertions.put("devicesUiSecureFlag", devicesUiEv.optBoolean("secureFlag", false) && devicesUiEv.optBoolean("statsSecure", false))
            assertions.put("devicesUiObscuredTouchFilter", devicesUiEv.optBoolean("obscuredFilter", false) && devicesUiEv.optBoolean("statsObscuredFilter", false))
            assertions.put("devicesUiListsTrustedDevice", devicesUiEv.optBoolean("nameShown", false) && devicesUiEv.optBoolean("platformShown", false))
            assertions.put(
                "devicesUiShowsEmptyBlockedSectionWhileSharing",
                devicesUiEv.optBoolean("blockedTitleShown", false) &&
                    devicesUiEv.optBoolean("blockedStorageNoteShown", false) &&
                    devicesUiEv.optBoolean("blockedRemoveNoteShown", false) &&
                    devicesUiEv.optString("blockedStorageNote", "") == BLOCKED_STORAGE_NOTE &&
                    devicesUiEv.optString("blockedRemoveNote", "") == BLOCKED_REMOVE_NOTE &&
                    devicesUiEv.optBoolean("blockedEmptyShown", false) &&
                    devicesUiEv.optInt("blockedViews", -1) == 0 &&
                    devicesUiEv.optInt("blockedRemoveButtons", -1) == 0
            )
            assertions.put(
                "revokeRemovedDeviceAndEndedSessions",
                revokeEv.optInt("trustedDevicesAfter", -1) == 0 && revokeEv.optInt("deviceViewsAfter", -1) == 0 &&
                    revokeEv.optInt("liveSessionsAfter", -1) == 0
            )
            assertions.put("denyClearedPending", denyEv.optInt("pendingAfter", -1) == 0 && denyEv.optInt("attempts", 0) >= 1)
            val deniedAtDeny = jsonStrings(denyEv, "blocked")
            val deniedStoreAtDeny = jsonStrings(denyEv, "blockedStore")
            assertions.put(
                "denyBlockedSourceStored",
                denyEv.optInt("blockedSources", -1) == 1 &&
                    deniedAtDeny.size == 1 &&
                    deniedStoreAtDeny == deniedAtDeny &&
                    denyEv.optInt("hostStatBlocked", -1) == deniedAtDeny.size
            )
            assertions.put(
                "blockedSourceListedActiveDevicesUi",
                blockedActiveEv.optInt("blockedViews", 0) == 1 &&
                    blockedActiveEv.optBoolean("blockedIpsShown", false) &&
                    blockedActiveEv.optInt("blockedRemoveButtons", 0) == 1 &&
                    blockedActiveEv.optBoolean("authReady", false) &&
                    !blockedActiveEv.optBoolean("sourceIsStore", true) &&
                    blockedActiveEv.optBoolean("servicePresent", false) &&
                    !blockedActiveEv.optBoolean("blockedEmptyShown", true) &&
                    blockedActiveEv.optString("blockedStorageNote", "") == BLOCKED_STORAGE_NOTE &&
                    blockedActiveEv.optString("blockedRemoveNote", "") == BLOCKED_REMOVE_NOTE &&
                    jsonStrings(blockedActiveEv, "blocked") == deniedAtDeny
            )
            val idleBlocked = jsonStrings(blockedIdleEv, "blocked")
            val idleBlockedStore = jsonStrings(blockedIdleStoreEv, "denied")
            assertions.put(
                "blockedSourcePersistedWhileIdle",
                blockedIdleEv.optInt("blockedViews", 0) == 1 &&
                    blockedIdleEv.optBoolean("blockedIpsShown", false) &&
                    blockedIdleEv.optInt("blockedRemoveButtons", 0) == 1 &&
                    blockedIdleEv.optBoolean("sourceIsStore", false) &&
                    !blockedIdleEv.optBoolean("authReady", true) &&
                    !blockedIdleEv.optBoolean("servicePresent", true) &&
                    !blockedIdleEv.optBoolean("blockedEmptyShown", true) &&
                    blockedIdleEv.optString("blockedStorageNote", "") == BLOCKED_STORAGE_NOTE &&
                    blockedIdleEv.optString("blockedRemoveNote", "") == BLOCKED_REMOVE_NOTE &&
                    idleBlocked == deniedAtDeny &&
                    idleBlockedStore == deniedAtDeny
            )
            assertions.put(
                "blockedSourceRemovedWhileIdle",
                blockedIdleRemoveEv.optBoolean("removed", false) &&
                    blockedIdleRemoveEv.optBoolean("emptyShown", false) &&
                    blockedIdleRemoveEv.optInt("blockedAfter", -1) == 0 &&
                    blockedIdleRemoveEv.optInt("storeDeniedAfter", -1) == 0 &&
                    blockedIdleRemoveEv.optBoolean("idle", false) &&
                    !blockedIdleRemoveEv.optBoolean("servicePresent", true) &&
                    !blockedIdleRemoveEv.optBoolean("httpReady", true) &&
                    !blockedIdleRemoveEv.optBoolean("listenerOpen", true) &&
                    blockedIdleAfterEv.optInt("blockedViews", -1) == 0 &&
                    blockedIdleAfterEv.optInt("blockedRemoveButtons", -1) == 0 &&
                    blockedIdleAfterEv.optBoolean("blockedEmptyShown", false) &&
                    blockedIdleAfterEv.optBoolean("sourceIsStore", false) &&
                    !blockedIdleAfterEv.optBoolean("servicePresent", true)
            )
            assertions.put(
                "blockedSourceStaysRemovedAfterStart",
                jsonStrings(tlsEv, "blockedAfterStart").isEmpty() &&
                    jsonStrings(tlsEv, "blockedStoreAfterStart").isEmpty() &&
                    tlsEv.optInt("hostStatBlockedAfterStart", -1) == 0
            )
            assertions.put("settingsUiSecureFlag", settingsEv.optBoolean("secureFlag", false) && settingsEv.optBoolean("statsSecure", false))
            assertions.put("settingsUiRendered", settingsEv.optBoolean("hasSettingsTitle", false) && settingsEv.optBoolean("hasSave", false) && settingsEv.optBoolean("hasPortField", false))
            assertions.put("hostKeyStableAcrossRestart", tlsEv.optBoolean("stable", false) && tlsEv.optBoolean("captureActive", false) && tlsEv.optBoolean("httpReady", false))
            assertions.put("tlsRestartRequiredNewConsent", tlsEv.optInt("consentRequestsAfter", 0) == consentBeforeRestart + 1)

            // H.264: answer SDP profile-level-id aligned to the encoder's SPS.
            val spsHex = dev.tailremote.host.rtc.H264Sdp.spsProfileLevelId(
                s.optInt("spsProfileIdc", -1),
                s.optInt("spsConstraint", -1),
                s.optInt("spsLevelIdc", -1)
            )
            val answerProfile = s.optString("answerProfileLevelId", "")
            val engineProfile = s.optString("sdpProfileLevelId", "")
            assertions.put(
                "h264AnswerProfileAlignedToSps",
                spsHex != null && answerProfile == spsHex && spsHex != engineProfile
            )
            assertions.put("captureStillActive", s.optBoolean("captureActive", false))
            assertions.put("framesSent", s.optLong("framesSent", 0) > 0)
            assertions.put("keyframesSent", s.optLong("keyframesSent", 0) > 0)
            assertions.put("spsRecorded", s.optInt("spsLevelIdc", -1) != -1 || s.optBoolean("firstKeyframeInBandSpsPps", false))
            evidence.put("h264", JSONObject().put("spsProfileLevelId", spsHex ?: "").put("engineProfile", engineProfile).put("answerProfile", answerProfile))
            evidence.put("assertions", assertions)
            Log.i(TAG, "STAGE p1_assertions $assertions")
        } catch (t: Throwable) {
            failure = t.javaClass.simpleName + ": " + t.message
            Log.e(TAG, "STAGE p1_flow_failed $failure", t)
        }

        val assertionTotal = assertions.length()
        val failedAssertions = assertions.keys().asSequence().filter { !assertions.optBoolean(it, false) }.toList()
        if (failure == null) {
            failure = when {
                failedAssertions.isNotEmpty() ->
                    "assertion(s) failed (${failedAssertions.size}/$assertionTotal): " + failedAssertions.joinToString(", ")
                assertionTotal == 0 -> "no assertions recorded"
                else -> null
            }
        }
        val ok = failure == null && assertionTotal > 0 && failedAssertions.isEmpty()
        HostStats.resultsOk = ok
        HostStats.stage = if (ok) "done" else "failed"
        HostStats.resultsWritten = true
        try {
            writeResults(ok, failure, evidence, assertions, statsBeforeRestart)
        } catch (t: Throwable) {
            Log.e(TAG, "STAGE p1_results_write_failed ${t.javaClass.simpleName}: ${t.message}")
        }
        Log.i(TAG, "P1_RESULT_READY ok=$ok failure=${(failure ?: "none").replace('\n', ' ')}")
        // Keep the app (and its HTTPS server / /p0/debug) alive while the runner-side viewer
        // driver finalizes viewer-result.json, then finish.
        sleep(45000)
        Log.i(TAG, "STAGE p1_instrumentation_done")
        try {
            runOnMainSync {
                finish(if (ok) Activity.RESULT_OK else Activity.RESULT_CANCELED, Bundle())
            }
        } catch (t: Throwable) {
            Log.e(TAG, "STAGE p1_finish_failed ${t.javaClass.simpleName}: ${t.message}")
        }
    }

    private fun writeResults(
        ok: Boolean,
        failure: String?,
        evidence: JSONObject,
        assertions: JSONObject,
        statsBeforeRestart: JSONObject
    ) {
        val root = JSONObject()
        root.put("instrument", "p1")
        root.put("ok", ok)
        root.put("success", ok)
        root.put("phase", HostStats.stage)
        root.put("failure", failure ?: JSONObject.NULL)
        root.put("relayMode", HostConfig.relayMode)
        root.put("httpPort", HostConfig.httpPort)
        root.put("deviceAuthBypass", HostConfig.deviceAuthBypass)
        root.put("stats", HostStats.toJson())
        root.put("statsBeforeRestart", statsBeforeRestart)
        root.put("evidence", evidence)
        root.put("assertions", assertions)
        root.put("rtcStats", HostRuntime.service?.debugRtcStats() ?: "")
        root.put("session", HostRuntime.service?.debugSessionInfo() ?: JSONObject())
        val text = root.toString()
        Log.i(TAG, "P1_RESULT_JSON $text")
        val files = ArrayList<File>()
        files.add(File(targetContext.filesDir, RESULT_FILE))
        val ext = targetContext.getExternalFilesDir(null)
        if (ext != null) files.add(File(ext, RESULT_FILE))
        for (f in files) {
            try {
                f.parentFile?.mkdirs()
                val tmp = File(f.parentFile, f.name + ".tmp")
                FileOutputStream(tmp).use { out ->
                    out.write(text.toByteArray(Charsets.UTF_8))
                    out.flush()
                }
                if (!tmp.renameTo(f)) {
                    Log.w(TAG, "STAGE p1_results_rename_failed path=${f.absolutePath}")
                    FileOutputStream(f).use { out ->
                        out.write(text.toByteArray(Charsets.UTF_8))
                        out.flush()
                    }
                }
            } catch (t: Throwable) {
                Log.w(TAG, "STAGE p1_results_write_error path=${f.absolutePath} ${t.message}")
            }
        }
    }
}
