package dev.tailremote.host

import android.app.Activity
import android.app.Instrumentation
import android.app.UiAutomation
import android.content.Intent
import android.graphics.Rect
import android.os.Bundle
import android.os.SystemClock
import android.util.Log
import android.view.MotionEvent
import android.view.accessibility.AccessibilityNodeInfo
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream

/**
 * Debug-only instrumented end-to-end driver for the P0 spike.
 *
 * Launches MainActivity, triggers the MediaProjection consent request, clicks the
 * system consent dialog through UiAutomation, waits for the HTTPS server and for the
 * expected number of streaming viewer sessions, then writes p0-results.json somewhere
 * the CI runner can read it via `run-as`. The result file is the source of truth; the
 * `am instrument` exit code is not relied on.
 */
class P0Instrumentation : Instrumentation() {
    companion object {
        private const val TAG = "TailRemoteP0"
        private const val RESULT_FILE = "p0-results.json"
        private const val CONSENT_DUMP_FILE = "p0-consent-failure.txt"
    }

    private var flowThread: Thread? = null
    private var ui: UiAutomation? = null

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        val args = arguments ?: Bundle()
        P0Config.autoApprove = argBool(args, "p0AutoApprove", true)
        P0Config.relayGuestPort = argInt(args, "p0RelayGuest", 0)
        P0Config.relayBrowserPort = argInt(args, "p0RelayBrowser", 0)
        P0Config.httpPort = argInt(args, "p0Port", 7444)
        P0Config.expectSessions = argInt(args, "p0ExpectSessions", 2)
        P0Config.timeoutSec = argInt(args, "p0TimeoutSec", 180)
        P0Config.captureMaxEdge = argInt(args, "p0MaxEdge", 1280)
        P0Config.fps = argInt(args, "p0Fps", 30)
        P0Config.maxBitrate = argInt(args, "p0Bitrate", 4_000_000)
        Log.i(
            TAG,
            "P0_STAGE instrumentation_create autoApprove=${P0Config.autoApprove} relay=${P0Config.relayMode} guest=${P0Config.relayGuestPort} browser=${P0Config.relayBrowserPort} port=${P0Config.httpPort} expectSessions=${P0Config.expectSessions} timeout=${P0Config.timeoutSec} maxEdge=${P0Config.captureMaxEdge}"
        )
        // Instrumentation.onCreate runs on the main thread and nothing calls onStart() for us.
        // start() spawns the instrumentation thread, which invokes onStart() -> runFlow().
        start()
    }

    override fun onStart() {
        super.onStart()
        val t = Thread({ runFlow() }, "p0-instrumentation-flow")
        flowThread = t
        t.start()
    }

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

    private fun runFlow() {
        var failure: String? = null
        var consentClicked = false
        try {
            Log.i(TAG, "P0_STAGE instrumentation_start")
            val intent = Intent(targetContext, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                .putExtra(MainActivity.EXTRA_AUTOSTART, false)
            val started = startActivitySync(intent)
            waitUntil(5000) { P0Runtime.activity != null && P0Runtime.activityResumed }
            val activity = P0Runtime.activity
            if (activity == null) throw IllegalStateException("MainActivity did not start")
            Log.i(TAG, "P0_STAGE activity_started class=${started?.javaClass?.name} resumed=${P0Runtime.activityResumed}")

            ui = try {
                uiAutomation
            } catch (t: Throwable) {
                Log.w(TAG, "P0_STAGE ui_automation_error ${t.javaClass.simpleName}: ${t.message}")
                null
            }
            runOnMainSync { P0Runtime.activity?.beginSharing() }
            Log.i(TAG, "P0_STAGE consent_triggered")

            if (ui != null) {
                consentClicked = clickConsentDialog(ui!!, 25000)
                Log.i(TAG, "P0_STAGE consent_click_result clicked=$consentClicked")
            } else {
                Log.w(TAG, "P0_STAGE ui_automation_unavailable")
            }

            waitUntil(45000) { P0Stats.captureActive && P0Runtime.httpReady }
            if (!P0Stats.captureActive) {
                throw IllegalStateException("capture did not start (consentClicked=$consentClicked lastError=${P0Stats.lastError})")
            }
            if (!P0Runtime.httpReady) {
                throw IllegalStateException("HTTPS server did not become ready (lastError=${P0Stats.lastError})")
            }
            Log.i(TAG, "P0_STAGE capture_and_http_ready capture=${P0Stats.captureWidth}x${P0Stats.captureHeight}")

            val deadline = System.currentTimeMillis() + P0Config.timeoutSec * 1000L
            var lastLog = 0L
            while (System.currentTimeMillis() < deadline) {
                if (P0Stats.streamingCount() >= P0Config.expectSessions) break
                if (System.currentTimeMillis() - lastLog > 5000) {
                    lastLog = System.currentTimeMillis()
                    Log.i(
                        TAG,
                        "P0_STAGE waiting offers=${P0Stats.offerCount} streaming=${P0Stats.streamingCount()} frames=${P0Stats.framesSent} keyframes=${P0Stats.keyframesSent} stage=${P0Stats.stage} lastError=${P0Stats.lastError}"
                    )
                }
                Thread.sleep(250)
            }
            if (P0Stats.streamingCount() < P0Config.expectSessions) {
                throw IllegalStateException(
                    "expected ${P0Config.expectSessions} streaming sessions, got ${P0Stats.streamingCount()} (offers=${P0Stats.offerCount}, lastError=${P0Stats.lastError})"
                )
            }
            Log.i(
                TAG,
                "P0_STAGE target_sessions_reached streaming=${P0Stats.streamingCount()} offers=${P0Stats.offerCount} frames=${P0Stats.framesSent} keyframes=${P0Stats.keyframesSent}"
            )
        } catch (t: Throwable) {
            failure = t.javaClass.simpleName + ": " + t.message
            Log.e(TAG, "P0_STAGE flow_failed $failure")
        }

        val ok = failure == null
        P0Stats.resultsOk = ok
        P0Stats.stage = if (ok) "done" else "failed"
        P0Stats.resultsWritten = true
        try {
            writeResults(ok, failure, consentClicked)
        } catch (t: Throwable) {
            Log.e(TAG, "P0_STAGE results_write_failed ${t.javaClass.simpleName}: ${t.message}")
        }
        Log.i(TAG, "P0_RESULT_READY ok=$ok")
        // Keep the app (and its HTTPS server) alive long enough for the headless-Chrome E2E
        // driver to poll /p0/debug, capture round 2 and write viewer-result.json. The flow
        // can reach 2 streaming sessions before the viewer has finished decoding round 2;
        // 15 s was too tight once the runner-side polling/retry ran. The runner waits up to
        // 90 s for the instrumentation to finish after results are written.
        try {
            Thread.sleep(45000)
        } catch (_: InterruptedException) {
        }
        Log.i(TAG, "P0_STAGE instrumentation_done")
        try {
            runOnMainSync {
                finish(if (ok) Activity.RESULT_OK else Activity.RESULT_CANCELED, Bundle())
            }
        } catch (t: Throwable) {
            Log.e(TAG, "P0_STAGE finish_failed ${t.javaClass.simpleName}: ${t.message}")
        }
    }

    private fun writeResults(ok: Boolean, failure: String?, consentClicked: Boolean) {
        val root = JSONObject()
        root.put("instrument", "p0")
        root.put("ok", ok)
        root.put("success", ok)
        root.put("phase", P0Stats.stage)
        root.put("failure", failure ?: JSONObject.NULL)
        root.put("consentClicked", consentClicked)
        root.put("expectSessions", P0Config.expectSessions)
        root.put("relayMode", P0Config.relayMode)
        root.put("httpPort", P0Config.httpPort)
        root.put("stats", P0Stats.toJson())
        root.put("rtcStats", P0Runtime.service?.debugRtcStats() ?: "")
        root.put("session", P0Runtime.service?.debugSessionInfo() ?: JSONObject())
        val ids = JSONObject()
        val sessionIds = P0Stats.snapshotSessionIds()
        val streamingIds = P0Stats.snapshotStreamingIds()
        ids.put("offers", JSONArray(sessionIds))
        ids.put("streaming", JSONArray(streamingIds))
        ids.put("distinctStreaming", streamingIds.toSet().size)
        root.put("ids", ids)
        val assertions = JSONObject()
        assertions.put("consentOnce", P0Stats.consentRequests == 1)
        assertions.put("projectionStarted", P0Stats.projectionStarts >= 1)
        assertions.put("noUnexpectedProjectionStop", P0Stats.projectionStops == 0)
        assertions.put("offersAtLeastExpected", P0Stats.offerCount >= P0Config.expectSessions)
        assertions.put("streamingAtLeastExpected", P0Stats.streamingCount() >= P0Config.expectSessions)
        assertions.put("distinctSessionIds", sessionIds.toSet().size >= P0Config.expectSessions)
        assertions.put("captureStillActive", P0Stats.captureActive)
        assertions.put("framesSent", P0Stats.framesSent > 0)
        assertions.put("keyframesSent", P0Stats.keyframesSent > 0)
        root.put("assertions", assertions)
        val text = root.toString()
        Log.i(TAG, "P0_RESULT_JSON $text")
        val files = ArrayList<File>()
        files.add(File(targetContext.filesDir, RESULT_FILE))
        val ext = targetContext.getExternalFilesDir(null)
        if (ext != null) files.add(File(ext, RESULT_FILE))
        for (f in files) {
            try {
                f.parentFile?.mkdirs()
                // Write-then-rename so the CI poll never reads a partially written result.
                val tmp = File(f.parentFile, f.name + ".tmp")
                FileOutputStream(tmp).use { out ->
                    out.write(text.toByteArray(Charsets.UTF_8))
                    out.flush()
                }
                if (!tmp.renameTo(f)) {
                    Log.w(TAG, "P0_STAGE results_rename_failed path=${f.absolutePath}")
                    FileOutputStream(f).use { out ->
                        out.write(text.toByteArray(Charsets.UTF_8))
                        out.flush()
                    }
                }
            } catch (t: Throwable) {
                Log.w(TAG, "P0_STAGE results_write_error path=${f.absolutePath} ${t.message}")
            }
        }
    }

    private fun waitUntil(timeoutMs: Long, cond: () -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (cond()) return true
            try {
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                return false
            }
        }
        return cond()
    }

    // ---- Consent dialog automation ----

    private fun clickConsentDialog(automation: UiAutomation, timeoutMs: Int): Boolean {
        val start = SystemClock.uptimeMillis()
        var loggedDump = false
        var attempts = 0
        var lastDump = ""
        while (SystemClock.uptimeMillis() - start < timeoutMs) {
            // Consent may have been granted without our click, or just after a click whose
            // 800 ms check ran too early; report whether we actually clicked.
            if (P0Stats.captureActive) return attempts > 0
            val root = try {
                automation.rootInActiveWindow
            } catch (_: Throwable) {
                null
            }
            if (root != null) {
                val nodes = ArrayList<AccessibilityNodeInfo>()
                try {
                    collectNodes(root, nodes, 0)
                } catch (_: Throwable) {
                }
                lastDump = describeNodes(nodes)
                if (!loggedDump) {
                    loggedDump = true
                    Log.i(TAG, "P0_STAGE ui_dump $lastDump")
                }
                var target: AccessibilityNodeInfo? = null
                for (n in nodes) {
                    val id = n.viewIdResourceName ?: ""
                    if (id == "android:id/button1" ||
                        id.endsWith(":id/start_now") ||
                        id.endsWith(":id/start_now_button") ||
                        id.endsWith(":id/share_entire_screen")
                    ) {
                        target = n
                        break
                    }
                }
                if (target == null) {
                    // Text fallback for OEM dialogs without stable IDs. Only clickable nodes
                    // count: the dialog title ("Start recording or casting with ...?") also
                    // contains "start recording" and would otherwise be clicked instead.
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
                        "P0_STAGE consent_click_try attempt=$attempts id=${target.viewIdResourceName} text=${target.text} clickable=${target.isClickable}"
                    )
                    var clicked = false
                    try {
                        clicked = target.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                    } catch (_: Throwable) {
                        clicked = false
                    }
                    if (!clicked) {
                        tapNode(automation, target)
                    }
                    try {
                        Thread.sleep(800)
                    } catch (_: InterruptedException) {
                    }
                    if (P0Stats.captureActive) return true
                    if (attempts >= 4) {
                        break
                    }
                }
            }
            try {
                Thread.sleep(400)
            } catch (_: InterruptedException) {
                break
            }
        }
        try {
            val f = File(targetContext.filesDir, CONSENT_DUMP_FILE)
            FileOutputStream(f).use { out -> out.write(lastDump.toByteArray(Charsets.UTF_8)) }
            Log.i(TAG, "P0_STAGE consent_dump_written path=${f.absolutePath}")
        } catch (_: Throwable) {
        }
        return false
    }

    private fun collectNodes(node: AccessibilityNodeInfo, out: MutableList<AccessibilityNodeInfo>, depth: Int) {
        if (depth > 30 || out.size >= 500) return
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

    private fun describeNodes(nodes: List<AccessibilityNodeInfo>): String {
        val sb = StringBuilder()
        for (n in nodes) {
            val text = n.text?.toString() ?: ""
            val desc = n.contentDescription?.toString() ?: ""
            val id = n.viewIdResourceName ?: ""
            val cls = n.className?.toString() ?: ""
            if (text.isEmpty() && desc.isEmpty() && id.isEmpty()) continue
            sb.append("[id=").append(id)
                .append("|text=").append(text)
                .append("|desc=").append(desc)
                .append("|cls=").append(cls)
                .append("|click=").append(n.isClickable)
                .append("|enabled=").append(n.isEnabled)
                .append("] ")
        }
        return sb.toString()
    }

    private fun isPositiveConsentText(text: String): Boolean {
        val t = text.trim().lowercase()
        // Titles/questions are never buttons.
        if (t.contains("?") || t.contains("casting with")) return false
        if (t.contains("cancel") || t.contains("deny") || t.contains("stop") || t.contains("single app") || t.contains("don't show")) {
            return false
        }
        if (t == "start now" || t == "start" || t == "allow" || t == "share entire screen" ||
            t == "start recording" || t == "share screen" || t == "start now "
        ) {
            return true
        }
        return t.contains("start now") || t.contains("start recording") || t.contains("share entire screen")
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
            Log.i(TAG, "P0_STAGE consent_tap x=$x y=$y")
        } catch (t: Throwable) {
            Log.w(TAG, "P0_STAGE consent_tap_failed ${t.javaClass.simpleName}: ${t.message}")
        } finally {
            down.recycle()
            up.recycle()
        }
    }
}
