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
        private const val TAG = HostLog.TAG
        private const val RESULT_FILE = "p0-results.json"
        private const val CONSENT_DUMP_FILE = "p0-consent-failure.txt"
    }

    private var flowThread: Thread? = null
    private var ui: UiAutomation? = null

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        val args = arguments ?: Bundle()
        HostConfig.autoApprove = argBool(args, "p0AutoApprove", true)
        HostConfig.relayGuestPort = argInt(args, "p0RelayGuest", 0)
        HostConfig.relayBrowserPort = argInt(args, "p0RelayBrowser", 0)
        HostConfig.httpPort = argInt(args, "p0Port", 7444)
        HostConfig.expectSessions = argInt(args, "p0ExpectSessions", 2)
        HostConfig.timeoutSec = argInt(args, "p0TimeoutSec", 180)
        HostConfig.captureMaxEdge = argInt(args, "p0MaxEdge", 1280)
        HostConfig.fps = argInt(args, "p0Fps", 30)
        HostConfig.maxBitrate = argInt(args, "p0Bitrate", 4_000_000)
        HostConfig.relaySlots = argInt(args, "p0RelaySlots", 1)
        HostConfig.audioToneHz = argInt(args, "p0AudioTone", 0)
        HostConfig.harnessActive = true
        Log.i(
            TAG,
            "STAGE instrumentation_create autoApprove=${HostConfig.autoApprove} relay=${HostConfig.relayMode} guest=${HostConfig.relayGuestPort} browser=${HostConfig.relayBrowserPort} port=${HostConfig.httpPort} expectSessions=${HostConfig.expectSessions} timeout=${HostConfig.timeoutSec} maxEdge=${HostConfig.captureMaxEdge} relaySlots=${HostConfig.relaySlots} audioToneHz=${HostConfig.audioToneHz}"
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
            Log.i(TAG, "STAGE instrumentation_start")
            val intent = Intent(targetContext, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                .putExtra(MainActivity.EXTRA_AUTOSTART, false)
                .putExtra(MainActivity.EXTRA_TEST_PATTERN, true)
            val started = startActivitySync(intent)
            waitUntil(5000) { HostRuntime.activity != null && HostRuntime.activityResumed }
            val activity = HostRuntime.activity
            if (activity == null) throw IllegalStateException("MainActivity did not start")
            Log.i(TAG, "STAGE activity_started class=${started?.javaClass?.name} resumed=${HostRuntime.activityResumed}")

            ui = try {
                uiAutomation
            } catch (t: Throwable) {
                Log.w(TAG, "STAGE ui_automation_error ${t.javaClass.simpleName}: ${t.message}")
                null
            }
            runOnMainSync { HostRuntime.activity?.beginSharing() }
            Log.i(TAG, "STAGE consent_triggered")

            if (ui != null) {
                consentClicked = clickConsentDialog(ui!!, 25000)
                Log.i(TAG, "STAGE consent_click_result clicked=$consentClicked")
            } else {
                Log.w(TAG, "STAGE ui_automation_unavailable")
            }

            waitUntil(45000) { HostStats.captureActive && HostRuntime.httpReady }
            if (!HostStats.captureActive) {
                throw IllegalStateException("capture did not start (consentClicked=$consentClicked lastError=${HostStats.lastError})")
            }
            if (!HostRuntime.httpReady) {
                throw IllegalStateException("HTTPS server did not become ready (lastError=${HostStats.lastError})")
            }
            Log.i(TAG, "STAGE capture_and_http_ready capture=${HostStats.captureWidth}x${HostStats.captureHeight}")

            val deadline = System.currentTimeMillis() + HostConfig.timeoutSec * 1000L
            var lastLog = 0L
            while (System.currentTimeMillis() < deadline) {
                if (HostStats.streamingCount() >= HostConfig.expectSessions) break
                if (System.currentTimeMillis() - lastLog > 5000) {
                    lastLog = System.currentTimeMillis()
                    Log.i(
                        TAG,
                        "STAGE waiting offers=${HostStats.offerCount} streaming=${HostStats.streamingCount()} frames=${HostStats.framesSent} keyframes=${HostStats.keyframesSent} stage=${HostStats.stage} lastError=${HostStats.lastError}"
                    )
                }
                Thread.sleep(250)
            }
            if (HostStats.streamingCount() < HostConfig.expectSessions) {
                throw IllegalStateException(
                    "expected ${HostConfig.expectSessions} streaming sessions, got ${HostStats.streamingCount()} (offers=${HostStats.offerCount}, lastError=${HostStats.lastError})"
                )
            }
            Log.i(
                TAG,
                "STAGE target_sessions_reached streaming=${HostStats.streamingCount()} offers=${HostStats.offerCount} frames=${HostStats.framesSent} keyframes=${HostStats.keyframesSent}"
            )
            if (HostConfig.audioToneHz > 0) {
                val audioDeadline = System.currentTimeMillis() + 30000L
                while (System.currentTimeMillis() < audioDeadline) {
                    if (HostStats.audioPermissionGranted &&
                        HostStats.audioCaptureActive &&
                        HostStats.audioNegotiatedSessions > 0 &&
                        HostStats.audioPacketsEncoded > 0 &&
                        HostStats.audioSessionPacketsSent > 0
                    ) {
                        break
                    }
                    Thread.sleep(100)
                }
                if (!(HostStats.audioCaptureActive && HostStats.audioPacketsEncoded > 0 &&
                        HostStats.audioSessionPacketsSent > 0)
                ) {
                    throw IllegalStateException(
                        "synthetic audio did not start/send (permission=${HostStats.audioPermissionGranted} " +
                            "available=${HostStats.audioCaptureAvailable} active=${HostStats.audioCaptureActive} " +
                            "negotiated=${HostStats.audioNegotiatedSessions} encoded=${HostStats.audioPacketsEncoded} " +
                            "sent=${HostStats.audioSessionPacketsSent} lastError=${HostStats.audioLastError})"
                    )
                }
                Log.i(
                    TAG,
                    "STAGE audio_ready permission=${HostStats.audioPermissionGranted} " +
                        "active=${HostStats.audioCaptureActive} negotiated=${HostStats.audioNegotiatedSessions} " +
                        "encoded=${HostStats.audioPacketsEncoded} sent=${HostStats.audioSessionPacketsSent} " +
                        "bytes=${HostStats.audioBytesDispatched} source=${HostStats.audioSource}"
                )
            }
        } catch (t: Throwable) {
            failure = t.javaClass.simpleName + ": " + t.message
            Log.e(TAG, "STAGE flow_failed $failure")
        }

        val ok = failure == null
        HostStats.resultsOk = ok
        HostStats.stage = if (ok) "done" else "failed"
        HostStats.resultsWritten = true
        try {
            writeResults(ok, failure, consentClicked)
        } catch (t: Throwable) {
            Log.e(TAG, "STAGE results_write_failed ${t.javaClass.simpleName}: ${t.message}")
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
        Log.i(TAG, "STAGE instrumentation_done")
        try {
            runOnMainSync {
                finish(if (ok) Activity.RESULT_OK else Activity.RESULT_CANCELED, Bundle())
            }
        } catch (t: Throwable) {
            Log.e(TAG, "STAGE finish_failed ${t.javaClass.simpleName}: ${t.message}")
        }
    }

    private fun writeResults(ok: Boolean, failure: String?, consentClicked: Boolean) {
        val root = JSONObject()
        root.put("instrument", "p0")
        root.put("ok", ok)
        root.put("success", ok)
        root.put("phase", HostStats.stage)
        root.put("failure", failure ?: JSONObject.NULL)
        root.put("consentClicked", consentClicked)
        root.put("expectSessions", HostConfig.expectSessions)
        root.put("relayMode", HostConfig.relayMode)
        root.put("httpPort", HostConfig.httpPort)
        root.put("stats", HostStats.toJson())
        root.put("rtcStats", HostRuntime.service?.debugRtcStats() ?: "")
        root.put("session", HostRuntime.service?.debugSessionInfo() ?: JSONObject())
        val ids = JSONObject()
        val sessionIds = HostStats.snapshotSessionIds()
        val streamingIds = HostStats.snapshotStreamingIds()
        ids.put("offers", JSONArray(sessionIds))
        ids.put("streaming", JSONArray(streamingIds))
        ids.put("distinctStreaming", streamingIds.toSet().size)
        root.put("ids", ids)
        val assertions = JSONObject()
        assertions.put("consentOnce", HostStats.consentRequests == 1)
        assertions.put("projectionStarted", HostStats.projectionStarts >= 1)
        assertions.put("noUnexpectedProjectionStop", HostStats.projectionStops == 0)
        assertions.put("offersAtLeastExpected", HostStats.offerCount >= HostConfig.expectSessions)
        assertions.put("streamingAtLeastExpected", HostStats.streamingCount() >= HostConfig.expectSessions)
        assertions.put("distinctSessionIds", sessionIds.toSet().size >= HostConfig.expectSessions)
        assertions.put("captureStillActive", HostStats.captureActive)
        assertions.put("framesSent", HostStats.framesSent > 0)
        assertions.put("keyframesSent", HostStats.keyframesSent > 0)
        if (HostConfig.audioToneHz > 0) {
            assertions.put("audioPermissionGranted", HostStats.audioPermissionGranted)
            assertions.put("audioCaptureActive", HostStats.audioCaptureActive)
            assertions.put("audioNegotiated", HostStats.audioNegotiatedSessions > 0)
            assertions.put("audioPacketsEncoded", HostStats.audioPacketsEncoded > 0)
            assertions.put("audioPacketsSent", HostStats.audioSessionPacketsSent > 0)
        }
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
                    Log.w(TAG, "STAGE results_rename_failed path=${f.absolutePath}")
                    FileOutputStream(f).use { out ->
                        out.write(text.toByteArray(Charsets.UTF_8))
                        out.flush()
                    }
                }
            } catch (t: Throwable) {
                Log.w(TAG, "STAGE results_write_error path=${f.absolutePath} ${t.message}")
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
            if (HostStats.captureActive) return attempts > 0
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
                    Log.i(TAG, "STAGE ui_dump $lastDump")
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
                        "STAGE consent_click_try attempt=$attempts id=${target.viewIdResourceName} text=${target.text} clickable=${target.isClickable}"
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
                    if (HostStats.captureActive) return true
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
            Log.i(TAG, "STAGE consent_dump_written path=${f.absolutePath}")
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
            Log.i(TAG, "STAGE consent_tap x=$x y=$y")
        } catch (t: Throwable) {
            Log.w(TAG, "STAGE consent_tap_failed ${t.javaClass.simpleName}: ${t.message}")
        } finally {
            down.recycle()
            up.recycle()
        }
    }
}
