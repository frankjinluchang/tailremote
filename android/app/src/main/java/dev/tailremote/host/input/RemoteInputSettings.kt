package dev.tailremote.host.input

import android.content.Context

/**
 * App-private remote-control opt-in, separate from HostSettings so the settings screen's
 * Save cannot overwrite it. Default is off; unbinding the accessibility service clears it.
 */
object RemoteInputSettings {
    private const val PREFS = "remote_input"
    private const val KEY_ALLOW = "allow_remote_control"

    fun load(context: Context): Boolean =
        prefs(context).getBoolean(KEY_ALLOW, false)

    fun save(context: Context, allow: Boolean) {
        prefs(context).edit().putBoolean(KEY_ALLOW, allow).apply()
    }

    fun clear(context: Context) {
        prefs(context).edit().remove(KEY_ALLOW).commit()
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
