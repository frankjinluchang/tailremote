package dev.tailremote.host

import android.util.Log

/** Single logcat tag for the host app (debug harness + service + JNI). */
object HostLog {
    const val TAG = "TailRemote"

    fun stage(message: String) = Log.i(TAG, "STAGE $message")
    fun http(message: String) = Log.i(TAG, "HTTP $message")
    fun info(message: String) = Log.i(TAG, message)
    fun warn(message: String) = Log.w(TAG, message)
    fun error(message: String, t: Throwable? = null) {
        if (t != null) Log.e(TAG, message, t) else Log.e(TAG, message)
    }
}
