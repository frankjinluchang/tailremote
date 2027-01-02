package dev.tailremote.host.auth

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetAddress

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

/**
 * One atomic snapshot of the app-private access store. Trusted devices and denied source
 * IPs share the same file and are always written together, so a device update cannot drop
 * the denied list and a denied-list update cannot drop the trusted devices.
 */
data class AuthStoreData(
    val devices: List<DeviceRecord> = emptyList(),
    val denied: List<String> = emptyList()
)

interface DeviceStore {
    fun load(): AuthStoreData
    fun save(data: AuthStoreData): Boolean
}

/**
 * Shared path/factory for the app-private access store (trusted devices and denied source
 * IPs). Both the sharing HostService's AuthState and the idle in-app DeviceAdmin use this
 * single path so they cannot drift apart.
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
 * Denied source IPs are keyed by the peer address text reported by the socket. Accept
 * canonical IPv4 or IPv6 (including IPv4-mapped IPv6 and an optional IPv6 zone), reject
 * anything else, keep insertion order, and retain the newest [AuthState.MAX_DENIED]
 * entries on load so the persisted list matches the FIFO eviction rule.
 */
internal object DeniedSources {
    private const val MAX_TEXT_LENGTH = 64
    private val IPV4_PART = Regex("^(0|[1-9][0-9]{0,2})$")
    private val IPV6_CHARS = Regex("^[0-9A-Fa-f:.]+$")
    private val ZONE_CHARS = Regex("^[A-Za-z0-9_.-]+$")

    fun isValid(value: String): Boolean {
        if (value.isEmpty() || value.length > MAX_TEXT_LENGTH) return false
        val percent = value.indexOf('%')
        val address = if (percent >= 0) value.substring(0, percent) else value
        if (address.isEmpty()) return false
        if (percent >= 0) {
            val zone = value.substring(percent + 1)
            if (zone.isEmpty() || zone.length > 32 || !ZONE_CHARS.matches(zone)) return false
            if (value.indexOf('%', percent + 1) >= 0) return false
            // A scope id is only meaningful for an IPv6 literal; never accept an IPv4 scope.
            if (!address.contains(':')) return false
        }
        if (address.contains(':')) {
            if (!IPV6_CHARS.matches(address)) return false
            return try {
                InetAddress.getByName(address)
                true
            } catch (_: Throwable) {
                false
            }
        }
        val parts = address.split('.')
        if (parts.size != 4) return false
        for (part in parts) {
            if (!IPV4_PART.matches(part)) return false
            if (part.toInt() > 255) return false
        }
        return true
    }

    fun sanitize(loaded: List<String>): List<String> {
        val out = LinkedHashSet<String>()
        for (value in loaded) {
            if (!isValid(value)) continue
            out.add(value)
            if (out.size > AuthState.MAX_DENIED) {
                val oldest = out.firstOrNull() ?: break
                out.remove(oldest)
            }
        }
        return out.toList()
    }
}

/**
 * App-private JSON access store (`files/auth/devices.json`): trusted devices plus denied
 * source IPs. Writes a temp file and renames so a crash cannot leave a half-written store.
 * Raw cookies are never persisted, only their SHA-256 digest (desktop
 * `tr_direct_auth.c` parity). A legacy file without the `denied` array still loads its
 * devices; the denied list is simply empty.
 */
class FileDeviceStore(private val file: File) : DeviceStore {
    override fun load(): AuthStoreData {
        if (!file.exists()) return AuthStoreData()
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
            val deniedArr = root.optJSONArray("denied") ?: JSONArray()
            val denied = ArrayList<String>(deniedArr.length())
            for (i in 0 until deniedArr.length()) {
                val value = deniedArr.opt(i) as? String ?: continue
                if (value.isNotEmpty()) denied.add(value)
            }
            AuthStoreData(
                devices = DeviceRecords.sanitize(out),
                denied = DeniedSources.sanitize(denied)
            )
        } catch (_: Throwable) {
            AuthStoreData()
        }
    }

    override fun save(data: AuthStoreData): Boolean {
        return try {
            val parent = file.parentFile
            if (parent != null && !parent.exists() && !parent.mkdirs() && !parent.exists()) return false
            val arr = JSONArray()
            for (d in data.devices) {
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
            val deniedArr = JSONArray()
            for (ip in data.denied) deniedArr.put(ip)
            val root = JSONObject().put("version", 1).put("devices", arr).put("denied", deniedArr)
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
