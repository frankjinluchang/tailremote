package dev.tailremote.host

import android.graphics.Typeface
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView

/**
 * Host settings (port, capture long edge, fps, bitrate, tailnet-only). Saved to
 * SharedPreferences and applied on the next sharing start; while a debug harness owns the
 * config (HostConfig.harnessActive) the form is read-only so instrumentation values are not
 * overwritten mid-run.
 */
class SettingsActivity : AdminActivity() {
    private lateinit var portIn: EditText
    private lateinit var edgeIn: EditText
    private lateinit var fpsIn: EditText
    private lateinit var bitrateIn: EditText
    private lateinit var tailnetSwitch: Switch
    private lateinit var noticeView: TextView
    private lateinit var saveButton: Button
    private lateinit var resetButton: Button

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        HostRuntime.settingsActivity = this
        HostStats.settingsUiSecure =
            (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        val root = protectView(buildRoot())
        setContentView(root)
        val s = HostSettings.load(this)
        portIn.setText(s.port.toString())
        edgeIn.setText(s.maxEdge.toString())
        fpsIn.setText(s.fps.toString())
        bitrateIn.setText((s.bitrate / 1000).toString())
        tailnetSwitch.isChecked = s.tailnetOnly
        val locked = HostConfig.harnessActive
        if (locked) {
            listOf(portIn, edgeIn, fpsIn, bitrateIn, tailnetSwitch).forEach { it.isEnabled = false }
            saveButton.isEnabled = false
            resetButton.isEnabled = false
            noticeView.text = "Managed by the test harness for this run."
        }
    }

    override fun onDestroy() {
        if (HostRuntime.settingsActivity === this) HostRuntime.settingsActivity = null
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
        root.addView(label("Settings", 26f, TEXT, bold = true))
        root.addView(label("Changes take effect the next time you start sharing.", 14f, MUTED).apply {
            setPadding(0, dp(4), 0, dp(18))
        })
        portIn = field(root, "HTTPS port (${HostSettings.MIN_PORT}–${HostSettings.MAX_PORT})", InputType.TYPE_CLASS_NUMBER)
        edgeIn = field(root, "Video long edge (${HostSettings.MIN_EDGE}–${HostSettings.MAX_EDGE} px)", InputType.TYPE_CLASS_NUMBER)
        fpsIn = field(root, "Frame rate (${HostSettings.MIN_FPS}–${HostSettings.MAX_FPS} fps)", InputType.TYPE_CLASS_NUMBER)
        bitrateIn = field(
            root,
            "Max bitrate (${HostSettings.MIN_BITRATE / 1000}–${HostSettings.MAX_BITRATE / 1000} kbps)",
            InputType.TYPE_CLASS_NUMBER
        )
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(10), 0, 0)
        }
        row.addView(label("Only accept tailnet addresses", 15f, TEXT), LinearLayout.LayoutParams(
            0,
            LinearLayout.LayoutParams.WRAP_CONTENT,
            1f
        ))
        tailnetSwitch = Switch(this).apply {
            isChecked = false
        }
        row.addView(tailnetSwitch)
        root.addView(row)

        noticeView = label("", 13f, ERROR_COLOR).apply { setPadding(0, dp(12), 0, 0) }
        root.addView(noticeView)

        saveButton = Button(this).apply {
            text = "Save"
            setTextColor(android.graphics.Color.WHITE)
            backgroundTintList = android.content.res.ColorStateList.valueOf(ACCENT)
            setOnClickListener { save() }
        }
        root.addView(saveButton, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(16) })
        resetButton = Button(this).apply {
            text = "Reset to defaults"
            setOnClickListener { resetDefaults() }
        }
        root.addView(resetButton, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(8) })

        root.addView(
            label(
                "Binding: ${if (HostConfig.tailnetOnly) "tailnet only" else "all interfaces (0.0.0.0)"}",
                12f,
                MUTED
            ).apply { setPadding(0, dp(18), 0, 0) }
        )
        scroll.addView(root)
        return scroll
    }

    private fun field(parent: LinearLayout, title: String, inputType: Int): EditText {
        parent.addView(label(title, 14f, MUTED).apply { setPadding(0, dp(14), 0, 0) })
        val e = EditText(this).apply {
            setInputType(inputType)
            setTextColor(TEXT)
            setHintTextColor(MUTED)
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 16f)
            typeface = Typeface.MONOSPACE
            setSingleLine(true)
        }
        parent.addView(e)
        return e
    }

    private fun parse(): HostSettings? {
        val port = portIn.text.toString().trim().toIntOrNull()
        val edge = edgeIn.text.toString().trim().toIntOrNull()
        val fps = fpsIn.text.toString().trim().toIntOrNull()
        val kbps = bitrateIn.text.toString().trim().toIntOrNull()
        if (port == null || edge == null || fps == null || kbps == null) return null
        return HostSettings(port, edge, fps, kbps * 1000, tailnetSwitch.isChecked).sanitized()
    }

    private fun save() {
        val s = parse()
        if (s == null) {
            noticeView.text = "Enter whole numbers for every field."
            return
        }
        HostSettings.save(this, s)
        if (!HostRuntime.sharing && !HostConfig.harnessActive) {
            HostConfig.applySettings(s)
        }
        noticeView.setTextColor(OK_COLOR)
        noticeView.text = "Saved. Takes effect next time you start sharing."
        HostLog.stage("settings_saved port=${s.port} maxEdge=${s.maxEdge} fps=${s.fps} bitrate=${s.bitrate} tailnetOnly=${s.tailnetOnly}")
    }

    private fun resetDefaults() {
        val d = HostSettings()
        portIn.setText(d.port.toString())
        edgeIn.setText(d.maxEdge.toString())
        fpsIn.setText(d.fps.toString())
        bitrateIn.setText((d.bitrate / 1000).toString())
        tailnetSwitch.isChecked = d.tailnetOnly
        noticeView.setTextColor(MUTED)
        noticeView.text = "Defaults loaded. Press Save to apply."
    }
}
