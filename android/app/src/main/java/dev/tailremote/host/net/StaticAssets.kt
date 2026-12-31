package dev.tailremote.host.net

import android.content.res.AssetManager
import java.io.ByteArrayOutputStream
import java.io.IOException

/** Abstraction over the `web/` asset tree so the router is unit-testable on the JVM. */
interface AssetSource {
    fun read(name: String): ByteArray?
}

class AndroidAssetSource(private val assets: AssetManager) : AssetSource {
    override fun read(name: String): ByteArray? = try {
        assets.open(name).use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(16384)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
            }
            out.toByteArray()
        }
    } catch (_: IOException) {
        null
    }
}

class MemoryAssetSource(private val files: Map<String, ByteArray>) : AssetSource {
    override fun read(name: String): ByteArray? = files[name]
}

/**
 * Serves the existing upstream `web/` viewer unchanged: `/`, `/index.html` and the SPA
 * route `/display/<id>` return index.html; every other safe path maps to a `web/` asset.
 */
object StaticAssets {
    const val INDEX = "index.html"

    /** Map a request path to an asset name, or null when unsafe (traversal/NUL/backslash). */
    fun assetNameFor(path: String): String? {
        if (path.contains('\\') || path.contains('\u0000')) return null
        val raw = path.removePrefix("/")
        if (raw.startsWith("/") || raw.contains("//")) return null
        if (raw.split('/').any { it == ".." || it == "." }) return null
        val name = when {
            raw.isEmpty() || raw == INDEX -> INDEX
            raw == "display" || raw.startsWith("display/") -> INDEX
            else -> raw
        }
        if (name != INDEX && name.endsWith("/")) return null
        return name
    }

    fun serve(source: AssetSource, path: String): HttpResponse? {
        val name = assetNameFor(path) ?: return null
        val bytes = source.read(name) ?: return null
        val headers = ArrayList<Pair<String, String>>()
        headers.add("Cache-Control" to "no-cache")
        if (name == INDEX) {
            headers.add("X-Frame-Options" to "DENY")
            headers.add("Content-Security-Policy" to "frame-ancestors 'none'")
        }
        return HttpResponse(200, mimeType(name), bytes, headers)
    }

    fun mimeType(name: String): String {
        val ext = name.substringAfterLast('.', "").lowercase()
        return when (ext) {
            "html" -> "text/html; charset=utf-8"
            "js", "mjs" -> "text/javascript; charset=utf-8"
            "css" -> "text/css; charset=utf-8"
            "json" -> "application/json; charset=utf-8"
            "svg" -> "image/svg+xml"
            "png" -> "image/png"
            "jpg", "jpeg" -> "image/jpeg"
            "ico" -> "image/x-icon"
            "webmanifest" -> "application/manifest+json"
            "woff2" -> "font/woff2"
            "wasm" -> "application/wasm"
            "txt" -> "text/plain; charset=utf-8"
            else -> "application/octet-stream"
        }
    }
}
