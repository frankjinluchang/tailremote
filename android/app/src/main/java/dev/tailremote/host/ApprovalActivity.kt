package dev.tailremote.host

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import dev.tailremote.host.auth.PendingView
import java.util.Locale

/**
 * In-app approval screen: shows pending browser connection requests (viewer name,
 * platform, source IP, 6-letter pairing code) with Allow once / Always trust / Deny.
 * Auto-refreshes while resumed; Always trust is gated by device auth (debug harness bypass
 * only). The pairing code is shown ONLY here and in the debug logcat; the notification is
 * generic and never contains it. FLAG_SECURE + obscured-touch filtering come from
 * [AdminActivity].
 */
class ApprovalActivity : AdminActivity() {
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var listView: LinearLayout
    private lateinit var emptyView: TextView
    private lateinit var noticeView: TextView
    private lateinit var countView: TextView
    private var snapshot: List<PendingView> = emptyList()
    private var errorText = ""
    private var lastSharing = false

    private val tick = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, 500)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        HostRuntime.approvalActivity = this
        HostStats.approvalUiSecure =
            (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        val root = protectView(buildRoot())
        HostStats.approvalUiObscuredFilter = root.filterTouchesWhenObscured
        setContentView(root)
        handler.post(tick)
    }

    override fun onDestroy() {
        handler.removeCallbacks(tick)
        if (HostRuntime.approvalActivity === this) HostRuntime.approvalActivity = null
        super.onDestroy()
    }

    private fun buildRoot(): View {
        val scroll = ScrollView(this).apply {
            setBackgroundColor(BG)
            isFillViewport = true
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(20), dp(20), dp(20))
        }
        root.addView(label("Approval requests", 26f, TEXT, bold = true))
        root.addView(label("A browser needs your permission to connect to this phone.", 14f, MUTED).apply {
            setPadding(0, dp(4), 0, 0)
        })
        noticeView = label("", 14f, MUTED).apply { setPadding(0, dp(8), 0, 0) }
        root.addView(noticeView)
        countView = label("", 13f, MUTED).apply { setPadding(0, dp(8), 0, 0) }
        root.addView(countView)
        emptyView = label("No approval requests.", 15f, MUTED).apply {
            setPadding(0, dp(24), 0, 0)
        }
        root.addView(emptyView)
        listView = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(listView)
        scroll.addView(root)
        return scroll
    }

    private fun refresh() {
        if (!::listView.isInitialized) return
        val svc = HostRuntime.service
        val sharing = HostRuntime.sharing
        val views = try {
            if (svc != null && sharing) svc.pendingViews() else emptyList()
        } catch (_: Throwable) {
            emptyList()
        }
        val stateChanged = sharing != lastSharing
        lastSharing = sharing
        if (stateChanged || views != snapshot) {
            snapshot = views
            rebuild(views)
        }
        noticeView.text = when {
            errorText.isNotEmpty() -> errorText
            !sharing -> "Start sharing first."
            else -> ""
        }
        noticeView.setTextColor(if (errorText.isNotEmpty()) ERROR_COLOR else MUTED)
        countView.text = if (sharing) "${views.size} pending" else ""
        emptyView.visibility = if (views.isEmpty()) View.VISIBLE else View.GONE
    }

    private fun rebuild(views: List<PendingView>) {
        listView.removeAllViews()
        val svc = HostRuntime.service ?: return
        for (p in views) {
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundColor(CARD)
                setPadding(dp(16), dp(14), dp(16), dp(14))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(14) }
            }
            card.addView(label(p.name, 18f, TEXT, bold = true))
            card.addView(label("${p.platform}  ·  ${p.ip}", 13f, MUTED))
            card.addView(label("PAIRING CODE", 11f, MUTED).apply { setPadding(0, dp(10), 0, 0) })
            val codeView = label(p.code, 34f, ACCENT, bold = true).apply {
                letterSpacing = 0.18f
                setPadding(0, dp(2), 0, 0)
                setTextIsSelectable(true)
            }
            card.addView(codeView)
            val remainSec = maxOf(0L, (p.expiresAtMs - System.currentTimeMillis()) / 1000L)
            card.addView(
                label(
                    String.format(Locale.US, "Expires in %d:%02d", remainSec / 60, remainSec % 60),
                    12f,
                    MUTED
                ).apply { setPadding(0, dp(2), 0, 0) }
            )
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(0, dp(12), 0, 0)
            }
            val allowOnce = button("Allow once", ACCENT).apply {
                setOnClickListener { allowOnce(p) }
            }
            val always = button("Always trust", 0xFF1F6F54.toInt()).apply {
                setOnClickListener { allowAlways(p) }
            }
            val deny = button("Deny", STOP_COLOR).apply {
                setOnClickListener { denyPending(p) }
            }
            row.addView(allowOnce, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            })
            row.addView(always, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(4)
                marginEnd = dp(4)
            })
            row.addView(deny, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(4)
            })
            card.addView(row)
            listView.addView(card)
        }
    }

    private fun button(text: String, color: Int): Button = Button(this).apply {
        this.text = text
        setTextColor(android.graphics.Color.WHITE)
        backgroundTintList = android.content.res.ColorStateList.valueOf(color)
        textSize = 13f
        setPadding(dp(4), dp(8), dp(4), dp(8))
    }

    private fun allowOnce(p: PendingView) {
        val svc = HostRuntime.service ?: return
        if (svc.approveOnce(p.request)) {
            adminLog("ui_approve_once code=${p.code} platform=${p.platform}")
            errorText = ""
            refresh()
            finishIfEmpty()
        } else {
            errorText = "That request is no longer pending."
            refresh()
        }
    }

    private fun allowAlways(p: PendingView) {
        requestDeviceAuth(
            "Trust \"${p.name}\" without asking again",
            { message ->
                errorText = message
                refresh()
            }
        ) { ok ->
            if (!ok) return@requestDeviceAuth
            val svc = HostRuntime.service ?: return@requestDeviceAuth
            val r = svc.approvePersistent(p.request)
            if (r.ok) {
                adminLog("ui_approve_always code=${p.code} device=${r.deviceId}")
                errorText = ""
            } else {
                errorText = r.error ?: "Could not approve."
            }
            refresh()
            if (r.ok) finishIfEmpty()
        }
    }

    private fun denyPending(p: PendingView) {
        val svc = HostRuntime.service ?: return
        if (svc.denyRequest(p.request)) {
            adminLog("ui_deny code=${p.code}")
            errorText = ""
            refresh()
            finishIfEmpty()
        } else {
            errorText = "That request is no longer pending."
            refresh()
        }
    }

    private fun finishIfEmpty() {
        val svc = HostRuntime.service
        if (svc == null || svc.pendingViewCount() == 0) {
            if (!isFinishing) finish()
        }
    }
}
