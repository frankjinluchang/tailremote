package dev.tailremote.host.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StaticAssetsTest {
    private val source = MemoryAssetSource(
        mapOf(
            "index.html" to "<html>shell</html>".toByteArray(),
            "app.js" to "export {}".toByteArray(),
            "style.css" to "body{}".toByteArray(),
            "i18n/en.json" to "{}".toByteArray(),
            "icons/icon.svg" to "<svg/>".toByteArray()
        )
    )

    @Test
    fun mapsShellAndSpaRoutesToIndex() {
        assertEquals("index.html", StaticAssets.assetNameFor("/"))
        assertEquals("index.html", StaticAssets.assetNameFor("/index.html"))
        assertEquals("index.html", StaticAssets.assetNameFor("/display/main"))
        assertEquals("index.html", StaticAssets.assetNameFor("/display/abc-123_x"))
        assertEquals("app.js", StaticAssets.assetNameFor("/app.js"))
        assertEquals("i18n/en.json", StaticAssets.assetNameFor("/i18n/en.json"))
        assertEquals("icons/icon.svg", StaticAssets.assetNameFor("/icons/icon.svg"))
    }

    @Test
    fun rejectsTraversalAndMalformedAssetPaths() {
        for (bad in listOf(
            "/../secret", "/..", "/a/../b", "/a/./b", "/./x", "/a//b", "/a\\b", "/a\u0000b",
            "/display/../../etc/passwd", "//etc/passwd"
        )) {
            assertNull("path=$bad", StaticAssets.assetNameFor(bad))
        }
    }

    @Test
    fun servesIndexWithSecurityHeadersAndOtherAssetsWithMime() {
        val index = StaticAssets.serve(source, "/")
        assertNotNull(index)
        assertEquals(200, index!!.status)
        assertEquals("text/html; charset=utf-8", index.contentType)
        assertEquals("no-cache", index.headers.first { it.first == "Cache-Control" }.second)
        assertEquals("DENY", index.headers.first { it.first == "X-Frame-Options" }.second)
        assertEquals("frame-ancestors 'none'", index.headers.first { it.first == "Content-Security-Policy" }.second)

        val js = StaticAssets.serve(source, "/app.js")!!
        assertEquals("text/javascript; charset=utf-8", js.contentType)
        assertFalse(js.headers.any { it.first == "X-Frame-Options" })
        assertEquals("export {}", String(js.body))

        assertNull(StaticAssets.serve(source, "/missing.js"))
        assertNull(StaticAssets.serve(source, "/../index.html"))
        // An existing asset requested through the SPA route serves index, not the asset.
        val spa = StaticAssets.serve(source, "/display/app.js")!!
        assertEquals("text/html; charset=utf-8", spa.contentType)
    }

    @Test
    fun mimeTypesCoverViewerAssets() {
        assertEquals("text/html; charset=utf-8", StaticAssets.mimeType("index.html"))
        assertEquals("text/javascript; charset=utf-8", StaticAssets.mimeType("x.js"))
        assertEquals("text/javascript; charset=utf-8", StaticAssets.mimeType("x.mjs"))
        assertEquals("text/css; charset=utf-8", StaticAssets.mimeType("x.css"))
        assertEquals("application/json; charset=utf-8", StaticAssets.mimeType("x.json"))
        assertEquals("image/svg+xml", StaticAssets.mimeType("x.svg"))
        assertEquals("image/png", StaticAssets.mimeType("x.png"))
        assertEquals("image/jpeg", StaticAssets.mimeType("x.jpg"))
        assertEquals("image/x-icon", StaticAssets.mimeType("x.ico"))
        assertEquals("application/manifest+json", StaticAssets.mimeType("x.webmanifest"))
        assertEquals("font/woff2", StaticAssets.mimeType("x.woff2"))
        assertEquals("application/wasm", StaticAssets.mimeType("x.wasm"))
        assertEquals("text/plain; charset=utf-8", StaticAssets.mimeType("x.txt"))
        assertEquals("application/octet-stream", StaticAssets.mimeType("x.bin"))
        assertEquals("application/octet-stream", StaticAssets.mimeType("README"))
        assertTrue(StaticAssets.INDEX == "index.html")
    }
}
