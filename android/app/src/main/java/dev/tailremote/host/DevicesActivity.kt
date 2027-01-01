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
import dev.tailremote.host.auth.DeviceAdmin
import dev.tailremote.host.auth.DeviceStores
import dev.tailremote.host.auth.DeviceView
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Trusted browsers (persistent devices). Each row shows what the host knows about the
 * device and offers Revoke, gated by device auth and a confirmation dialog. A device with
 * no secure lock screen revokes without device auth and shows an inline note. A revoke that
 * could not be persisted (device store write failure) is reported explicitly: the grant is
 * gone for this sharing period but would return after a restart.
 *
 * While sharing with an initialized auth state this uses the HostService (live grants and
 * owned sessions are cleaned up). When no host service exists it manages the app-private
 * persistent store directly, with no service or HTTP listener started. During a service
 * startup/teardown transition where auth is not ready yet, it shows the persisted store
 * read-only and disables Revoke.
 */
class DevicesActivity : AdminActivity() {
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var listView: LinearLayout
    private lateinit var emptyView: TextView
    private lateinit var noticeView: TextView
    private lateinit var lockNoteView: TextView
    private var snapshot: List<DeviceView> = emptyList()
    private var notice = ""
    private var noticeIsError = false
    private var canRevoke = true
    private val deviceAdmin by lazy { DeviceAdmin(DeviceStores.open(filesDir)) }

    private val tick = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        HostRuntime.devicesActivity = this
        HostStats.devicesUiSecure =
            (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        val root = protectView(buildRoot())
        HostStats.devicesUiObscuredFilter = root.filterTouchesWhenObscured
        setContentView(root)
        handler.post(tick)
    }

    override fun onDestroy() {
        handler.removeCallbacks(tick)
        if (HostRuntime.devicesActivity === this) HostRuntime.devicesActivity = null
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
        root.addView(label("Trusted devices", 26f, TEXT, bold = true))
        root.addView(label("Browsers that can reconnect without asking again.", 14f, MUTED).apply {
            setPadding(0, dp(4), 0, 0)
        })
        lockNoteView = label("", 14f, MUTED).apply { setPadding(0, dp(10), 0, 0) }
        root.addView(lockNoteView)
        noticeView = label("", 14f, MUTED).apply { setPadding(0, dp(10), 0, 0) }
        root.addView(noticeView)
        emptyView = label("No trusted devices.", 15f, MUTED).apply { setPadding(0, dp(20), 0, 0) }
        root.addView(emptyView)
        listView = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(listView)
        scroll.addView(root)
        return scroll
    }

    private fun refresh() {
        if (!::listView.isInitialized) return
        val svc = HostRuntime.service
        val authReady = svc?.hasAuthState() == true
        val views = try {
            if (svc != null && authReady) svc.deviceViews() else deviceAdmin.deviceViews()
        } catch (_: Throwable) {
            emptyList()
        }
        val can = svc == null || authReady
        if (views != snapshot || can != canRevoke) {
            snapshot = views
            canRevoke = can
            rebuild(views, can)
        }
        val serviceStarting = svc != null && !authReady
        noticeView.text = when {
            notice.isNotEmpty() -> notice
            serviceStarting -> "Sharing is starting. Try again in a moment."
            else -> ""
        }
        noticeView.setTextColor(if (notice.isNotEmpty() && noticeIsError) ERROR_COLOR else MUTED)
        lockNoteView.text = if (noDeviceLock()) {
            "No screen lock set: revoking without device authentication."
        } else {
            ""
        }
        emptyView.visibility = if (views.isEmpty()) View.VISIBLE else View.GONE
    }

    private fun rebuild(views: List<DeviceView>, canRevoke: Boolean) {
        listView.removeAllViews()
        val fmt = SimpleDateFormat("MMM d, HH:mm", Locale.US)
        for (d in views) {
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundColor(CARD)
                setPadding(dp(16), dp(14), dp(16), dp(14))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(14) }
            }
            card.addView(label(d.name.ifEmpty { "Unnamed browser" }, 18f, TEXT, bold = true))
            card.addView(label("${d.platform}  ·  ${d.ip}", 13f, MUTED))
            card.addView(
                label(
                    "Trusted ${fmt.format(Date(d.createdAtMs))}  ·  last seen ${fmt.format(Date(d.lastSeenMs))}",
                    12f,
                    MUTED
                ).apply { setPadding(0, dp(4), 0, 0) }
            )
            val revoke = Button(this).apply {
                text = "Revoke"
                setTextColor(android.graphics.Color.WHITE)
                backgroundTintList = android.content.res.ColorStateList.valueOf(STOP_COLOR)
                textSize = 13f
                isEnabled = canRevoke
                alpha = if (canRevoke) 1f else 0.5f
                setOnClickListener { confirmRevoke(d) }
            }
            card.addView(revoke, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(10) })
            listView.addView(card)
        }
    }

    private fun confirmRevoke(d: DeviceView) {
        android.app.AlertDialog.Builder(this)
            .setTitle("Revoke trusted browser?")
            .setMessage("${d.name.ifEmpty { "This browser" }} will have to request approval again, and any open viewer session from it will end.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Revoke") { _, _ ->
                requestDeviceAuth(
                    "Revoke \"${d.name}\"",
                    { message ->
                        notice = message
                        noticeIsError = true
                        refresh()
                    }
                ) { ok ->
                    if (ok) revoke(d)
                }
            }
            .show()
    }

    private fun revoke(d: DeviceView) {
        val svc = HostRuntime.service
        if (svc != null) {
            if (!svc.hasAuthState()) {
                notice = "Sharing is starting. Try again in a moment."
                noticeIsError = true
                adminLog("ui_revoke_device device=${d.id} unavailable=service_auth")
                refresh()
                return
            }
            val r = svc.revokeDeviceFromUi(d.id)
            if (r == null) {
                notice = "Sharing is starting. Try again in a moment."
                noticeIsError = true
                adminLog("ui_revoke_device device=${d.id} unavailable=missing_auth")
                refresh()
                return
            }
            adminLog("ui_revoke_device device=${d.id} grants=${r.grants.size} persisted=${r.persisted}")
            if (r.persisted) {
                notice = "Revoked."
                noticeIsError = false
            } else {
                notice = "Revoked for this session, but the change could not be saved. The browser may reappear after a restart."
                noticeIsError = true
            }
            refresh()
            return
        }
        // No host service: idle direct-store path. There are no live grants or sessions.
        val r = deviceAdmin.revokeDevice(d.id)
        adminLog("ui_revoke_device device=${d.id} grants=0 persisted=${r.persisted} idle=true")
        if (r.persisted) {
            notice = "Revoked."
            noticeIsError = false
        } else {
            notice = "Could not remove the trusted browser. It is still trusted."
            noticeIsError = true
        }
        refresh()
    }
}
