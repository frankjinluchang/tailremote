package dev.tailremote.host

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.util.DisplayMetrics
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.window.OnBackInvokedDispatcher
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.LinearLayout.LayoutParams as LinearLayoutParams
import android.widget.ScrollView
import android.widget.SeekBar
import android.widget.TextView
import org.json.JSONObject

/**
 * Debug-only fixture for the P1 remote-control proof. It is never part of the product UI.
 * The companion state is published by P1Instrumentation into HostStats.inputProbeJson so
 * the headless viewer can target real Android widgets through normalized coordinates.
 */
class InputProbeActivity : Activity() {
    companion object {
        @Volatile var resumed: Boolean = false
        @Volatile var ready: Boolean = false
        @Volatile var backPressed: Boolean = false
        @Volatile var tapCount: Int = 0
        @Volatile var longPressCount: Int = 0
        @Volatile var dragProgress: Int = 20
        @Volatile var dragFromUser: Boolean = false
        @Volatile var scrollY: Int = 0
        @Volatile var text: String = ""
        @Volatile var editFocused: Boolean = false
        @Volatile var displayWidth: Int = 0
        @Volatile var displayHeight: Int = 0
        @Volatile var targetsJson: JSONObject = JSONObject()

        fun resetState() {
            resumed = false
            ready = false
            backPressed = false
            tapCount = 0
            longPressCount = 0
            dragProgress = 20
            dragFromUser = false
            scrollY = 0
            text = ""
            editFocused = false
            displayWidth = 0
            displayHeight = 0
            targetsJson = JSONObject()
        }

        fun snapshotJson(backReady: Boolean, done: Boolean): JSONObject {
            val state = JSONObject()
                .put("tapCount", tapCount)
                .put("longPressCount", longPressCount)
                .put("dragProgress", dragProgress)
                .put("dragFromUser", dragFromUser)
                .put("scrollY", scrollY)
                .put("text", text)
                .put("editFocused", editFocused)
                .put("backPressed", backPressed)
            return JSONObject()
                .put("ready", ready)
                .put("resumed", resumed)
                .put("displayWidth", displayWidth)
                .put("displayHeight", displayHeight)
                .put("targets", targetsJson)
                .put("state", state)
                .put("backReady", backReady)
                .put("done", done)
        }
    }

    private var rootView: View? = null
    private var tapTarget: Button? = null
    private var seekBar: SeekBar? = null
    private var scrollView: ScrollView? = null
    private var editText: EditText? = null

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        resetState()
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.rgb(245, 247, 250))
            // The CI emulator is 320x640 at 160 dpi (1 px = 1 dp). Keep the bottom
            // padding clear of the gesture/navigation bar when the ScrollView below
            // absorbs the remaining height instead of using a fixed 280 dp height.
            setPadding(dp(24), dp(24), dp(24), dp(32))
            isFocusable = true
            isFocusableInTouchMode = true
        }
        root.addView(TextView(this).apply {
            text = "Remote input probe"
            setTextColor(Color.rgb(24, 34, 44))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 20f)
            setTypeface(typeface, Typeface.BOLD)
        })
        root.addView(TextView(this).apply {
            text = "Debug test fixture only. Not part of the product."
            setTextColor(Color.rgb(90, 105, 120))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(0, dp(4), 0, dp(8))
        })

        val tap = Button(this).apply {
            text = "Tap or hold here"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
            setOnClickListener {
                InputProbeActivity.tapCount = InputProbeActivity.tapCount + 1
            }
            setOnLongClickListener {
                InputProbeActivity.longPressCount = InputProbeActivity.longPressCount + 1
                true
            }
        }
        root.addView(tap, LinearLayout.LayoutParams(
            LinearLayoutParams.MATCH_PARENT,
            dp(96)
        ))
        tapTarget = tap

        root.addView(TextView(this).apply {
            text = "Drag the seek bar"
            setTextColor(Color.rgb(40, 52, 64))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setPadding(0, dp(16), 0, 0)
        })
        val seek = SeekBar(this).apply {
            max = 100
            progress = 20
            setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(seekBar: SeekBar?, progress: Int, fromUser: Boolean) {
                    if (fromUser) {
                        InputProbeActivity.dragProgress = progress
                        InputProbeActivity.dragFromUser = true
                    }
                }

                override fun onStartTrackingTouch(seekBar: SeekBar?) = Unit

                override fun onStopTrackingTouch(seekBar: SeekBar?) = Unit
            })
        }
        root.addView(seek, LinearLayout.LayoutParams(
            LinearLayoutParams.MATCH_PARENT,
            dp(56)
        ))
        seekBar = seek

        root.addView(TextView(this).apply {
            text = "Scroll this list with the wheel"
            setTextColor(Color.rgb(40, 52, 64))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setPadding(0, dp(16), 0, 0)
        })
        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.rgb(232, 237, 242))
            isFillViewport = false
            setOnScrollChangeListener { _, _, sy, _, _ ->
                InputProbeActivity.scrollY = sy
            }
        }
        val rows = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        for (i in 1..9) {
            rows.addView(TextView(this).apply {
                text = "Scroll row $i"
                setTextColor(Color.rgb(40, 52, 64))
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
                gravity = Gravity.CENTER
                setBackgroundColor(if (i % 2 == 0) Color.rgb(220, 228, 235) else Color.rgb(238, 242, 246))
            }, LinearLayout.LayoutParams(LinearLayoutParams.MATCH_PARENT, dp(100)))
        }
        scroll.addView(rows)
        root.addView(scroll, LinearLayout.LayoutParams(
            LinearLayoutParams.MATCH_PARENT,
            0,
            1f
        ))
        scrollView = scroll

        root.addView(TextView(this).apply {
            text = "Native text field"
            setTextColor(Color.rgb(40, 52, 64))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setPadding(0, dp(16), 0, 0)
        })
        val edit = EditText(this).apply {
            setSingleLine(true)
            inputType = InputType.TYPE_CLASS_TEXT
            showSoftInputOnFocus = false
            hint = "Tap, then type"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
            setTextColor(Color.rgb(24, 34, 44))
            setHintTextColor(Color.rgb(130, 140, 150))
            setBackgroundColor(Color.WHITE)
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setOnFocusChangeListener { _, hasFocus ->
                InputProbeActivity.editFocused = hasFocus
            }
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
                override fun afterTextChanged(s: Editable?) {
                    InputProbeActivity.text = s?.toString() ?: ""
                }
            })
        }
        root.addView(edit, LinearLayout.LayoutParams(
            LinearLayoutParams.MATCH_PARENT,
            dp(64)
        ).apply { topMargin = dp(4) })
        editText = edit

        setContentView(root)
        rootView = root
        root.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ -> updateTargets() }
        root.requestFocus()
        edit.clearFocus()
        root.post { updateTargets() }
        if (Build.VERSION.SDK_INT >= 33) {
            // Target 33+ can dispatch Back through the predictive-back dispatcher instead
            // of Activity.onBackPressed; register the same test flag on both paths.
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                OnBackInvokedDispatcher.PRIORITY_DEFAULT
            ) {
                backPressed = true
                finish()
            }
        }
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        rootView?.post { updateTargets() }
    }

    override fun onPause() {
        resumed = false
        ready = false
        editFocused = false
        super.onPause()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) updateTargets()
    }

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        backPressed = true
        super.onBackPressed()
    }

    private fun markNotReady() {
        ready = false
        targetsJson = JSONObject()
    }

    private fun updateTargets() {
        if (!resumed) {
            markNotReady()
            return
        }
        val dw: Int
        val dh: Int
        try {
            val wm = getSystemService(WindowManager::class.java)
            if (Build.VERSION.SDK_INT >= 30) {
                val bounds = wm.maximumWindowMetrics.bounds
                dw = if (bounds.width() > 0) bounds.width() else resources.displayMetrics.widthPixels
                dh = if (bounds.height() > 0) bounds.height() else resources.displayMetrics.heightPixels
            } else {
                val dm = DisplayMetrics()
                @Suppress("DEPRECATION")
                wm.defaultDisplay.getRealMetrics(dm)
                dw = dm.widthPixels
                dh = dm.heightPixels
            }
        } catch (_: Throwable) {
            markNotReady()
            return
        }
        if (dw <= 1 || dh <= 1) {
            markNotReady()
            return
        }
        displayWidth = dw
        displayHeight = dh

        fun targetOf(view: View?): JSONObject? {
            if (view == null || view.width <= 0 || view.height <= 0) return null
            val loc = IntArray(2)
            view.getLocationOnScreen(loc)
            val left = loc[0]
            val top = loc[1]
            val right = left + view.width
            val bottom = top + view.height
            val cx = (left + right) / 2
            val cy = (top + bottom) / 2
            if (cx < 0 || cx >= dw || cy < 0 || cy >= dh) return null
            return JSONObject()
                .put("left", left)
                .put("top", top)
                .put("right", right)
                .put("bottom", bottom)
                .put("x", cx)
                .put("y", cy)
                .put("nx", normalized(cx, dw))
                .put("ny", normalized(cy, dh))
        }

        val tap = targetOf(tapTarget)
        val drag = targetOf(seekBar)
        val scroll = targetOf(scrollView)
        val edit = targetOf(editText)
        if (tap == null || drag == null || scroll == null || edit == null) {
            markNotReady()
            return
        }
        try {
            val left = drag.getInt("left")
            val right = drag.getInt("right")
            val cy = drag.getInt("y")
            val width = right - left
            val fromX = left + (width * 0.2).toInt()
            val toX = left + (width * 0.8).toInt()
            drag.put("fromNx", normalized(fromX, dw))
                .put("fromNy", normalized(cy, dh))
                .put("toNx", normalized(toX, dw))
                .put("toNy", normalized(cy, dh))
        } catch (_: Throwable) {
            markNotReady()
            return
        }
        val targets = JSONObject()
            .put("tap", tap)
            .put("drag", drag)
            .put("scroll", scroll)
            .put("edit", edit)
        targetsJson = targets
        ready = true
    }

    private fun normalized(pixel: Int, size: Int): Double {
        if (size <= 1) return 0.0
        return (pixel.toDouble() / (size - 1).toDouble()).coerceIn(0.0, 1.0)
    }
}
