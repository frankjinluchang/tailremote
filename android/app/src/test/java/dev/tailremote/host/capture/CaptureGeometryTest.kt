package dev.tailremote.host.capture

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CaptureGeometryTest {
    @Test
    fun scalesLongEdgeToMaxEdge() {
        assertEquals(576 to 1280, CaptureGeometry.compute(1080, 2400, 1280))
        assertEquals(1280 to 576, CaptureGeometry.compute(2400, 1080, 1280))
        assertEquals(720 to 1280, CaptureGeometry.compute(1080, 1920, 1280))
        // Already within the limit: unchanged.
        assertEquals(1080 to 1920, CaptureGeometry.compute(1080, 1920, 1920))
        assertEquals(720 to 1280, CaptureGeometry.compute(720, 1280, 1280))
    }

    @Test
    fun keepsDimensionsEvenAndAtLeastTwo() {
        assertEquals(720 to 1280, CaptureGeometry.compute(1081, 1921, 1280))
        assertEquals(450 to 1000, CaptureGeometry.compute(1079, 2399, 1001))
        assertEquals(100 to 200, CaptureGeometry.compute(100, 200, 1280))
        assertEquals(2 to 2, CaptureGeometry.compute(10, 10, 2))
        assertEquals(2 to 2, CaptureGeometry.compute(1, 1, 1280))
        assertEquals(2 to 2, CaptureGeometry.compute(0, 0, 1280))
    }

    @Test
    fun propertiesHoldAcrossManyDisplaysAndLimits() {
        for (w in listOf(480, 720, 1080, 1079, 1441, 2400)) {
            for (h in listOf(320, 1280, 1601, 1920, 2400, 3200)) {
                for (edge in listOf(320, 640, 1001, 1280, 1920)) {
                    val (cw, ch) = CaptureGeometry.compute(w, h, edge)
                    assertTrue("w=$w h=$h edge=$edge -> ${cw}x$ch", cw >= 2 && ch >= 2)
                    assertTrue("odd dims w=$w h=$h edge=$edge -> ${cw}x$ch", cw % 2 == 0 && ch % 2 == 0)
                    assertTrue("long edge w=$w h=$h edge=$edge -> ${cw}x$ch", maxOf(cw, ch) <= maxOf(edge, 2))
                }
            }
        }
    }
}
