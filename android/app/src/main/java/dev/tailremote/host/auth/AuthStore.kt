package dev.tailremote.host.auth

import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** A browser approved with persistent trust ("Approve"). Only the SHA-256 of its cookie is stored. */
data class DeviceRecord(
    val id: String,
    val name: String,
    val platform: String,
    val cookieSha256: String,
    val transport: String,
    val ip: String,
    val createdAt: Long,
    val lastSeen: Long,
    val secure: Boolean
)

interface DeviceStore {
    fun load(): List<DeviceRecord>
    fun save(devices: List<DeviceRecord>): Boolean
}

/**
 * Shared path/factory for the app-private trusted-device store. Both the sharing
 * HostService's AuthState and the idle in-app DeviceAdmin use this single path so they
 * cannot drift apart.
 */
object DeviceStores {
    const val PATH = "auth/devices.json"
    fun file(filesDir: File): File = File(filesDir, PATH)
    fun open(filesDir: File): DeviceStore = FileDeviceStore(file(filesDir))
}

/**
 * Shared DeviceRecord validation / dedup / view mapping so the live AuthState and the
 * store-only idle DeviceAdmin agree on which records are visible and in what order.
 */
internal object DeviceRecords {
    private val HEX64 = Regex("^[0-9a-f]{64}$")

    fun isValid(d: DeviceRecord): Boolean =
        d.id.isNotEmpty() && d.name.isNotEmpty() && HEX64.matches(d.cookieSha256)

    fun sanitize(loaded: List<DeviceRecord>): List<DeviceRecord> {
        val out = ArrayList<DeviceRecord>(loaded.size)
        for (d in loaded) {
            if (!isValid(d)) continue
            if (out.none { it.id == d.id }) out.add(d)
        }
        return out
    }

    fun view(d: DeviceRecord): DeviceView = DeviceView(
        id = d.id,
        name = d.name,
        platform = d.platform,
        ip = d.ip,
        createdAtMs = d.createdAt,
        lastSeenMs = d.lastSeen
    )

    fun views(devices: List<DeviceRecord>): List<DeviceView> =
        devices.sortedBy { it.createdAt }.map { view(it) }
}

/**
 * App-private JSON device store (`files/auth/devices.json`). Writes a temp file and renames
 * so a crash cannot leave a half-written store. Raw cookies are never persisted, only their
 * SHA-256 digest (desktop `tr_direct_auth.c` parity).
 */
class FileDeviceStore(private val file: File) : DeviceStore {
    override fun load(): List<DeviceRecord> {
        if (!file.exists()) return emptyList()
        return try {
            val root = JSONObject(file.readText(Charsets.UTF_8))
            val arr = root.optJSONArray("devices") ?: JSONArray()
            val out = ArrayList<DeviceRecord>(arr.length())
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val id = o.optString("id", "")
                val digest = o.optString("cookieSha256", "")
                val name = o.optString("name", "")
                if (id.isEmpty() || digest.isEmpty() || name.isEmpty()) continue
                out.add(
                    DeviceRecord(
                        id = id,
                        name = name,
                        platform = o.optString("platform", "web"),
                        cookieSha256 = digest,
                        transport = o.optString("transport", "direct"),
                        ip = o.optString("ip", ""),
                        createdAt = o.optLong("createdAt", 0L),
                        lastSeen = o.optLong("lastSeen", 0L),
                        secure = o.optBoolean("secure", true)
                    )
                )
            }
            out
        } catch (_: Throwable) {
            emptyList()
        }
    }

    override fun save(devices: List<DeviceRecord>): Boolean {
        return try {
            val parent = file.parentFile
            if (parent != null && !parent.exists() && !parent.mkdirs() && !parent.exists()) return false
            val arr = JSONArray()
            for (d in devices) {
                arr.put(
                    JSONObject()
                        .put("id", d.id)
                        .put("name", d.name)
                        .put("platform", d.platform)
                        .put("cookieSha256", d.cookieSha256)
                        .put("transport", d.transport)
                        .put("ip", d.ip)
                        .put("createdAt", d.createdAt)
                        .put("lastSeen", d.lastSeen)
                        .put("secure", d.secure)
                )
            }
            val root = JSONObject().put("version", 1).put("devices", arr)
            val tmp = File(parent, file.name + ".tmp")
            tmp.writeText(root.toString(), Charsets.UTF_8)
            if (!tmp.renameTo(file)) {
                file.delete()
                if (!tmp.renameTo(file)) {
                    tmp.delete()
                    return false
                }
            }
            true
        } catch (_: Throwable) {
            false
        }
    }
}
