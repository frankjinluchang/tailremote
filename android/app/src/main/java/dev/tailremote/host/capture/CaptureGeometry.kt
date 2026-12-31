package dev.tailremote.host.capture

/**
 * Screen capture pixel geometry: scale the display so its long edge is at most `maxEdge`,
 * keeping both dimensions even (H.264 4:2:0 requires even dimensions), never below 2 px.
 * Shared by the initial capture start and rotation/resize (pure JVM, unit-tested).
 */
object CaptureGeometry {
    fun compute(displayWidth: Int, displayHeight: Int, maxEdge: Int): Pair<Int, Int> {
        val w = maxOf(displayWidth, 1)
        val h = maxOf(displayHeight, 1)
        val longEdge = maxOf(w, h)
        val edge = maxOf(2, maxEdge)
        val scale = minOf(1.0, edge.toDouble() / longEdge.toDouble())
        val cw = maxOf(2, ((w * scale).toInt() / 2) * 2)
        val ch = maxOf(2, ((h * scale).toInt() / 2) * 2)
        return cw to ch
    }
}
