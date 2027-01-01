package dev.tailremote.host.auth

/**
 * Store-only trusted-device management for when screen sharing is stopped (no HostService
 * and no in-memory AuthState). It uses the same app-private DeviceStore, validation, dedup
 * and ordering as AuthState, but has no grants or live sessions to end. While a HostService
 * exists with initialized auth, the UI must use the service path instead so live grants and
 * owned sessions are cleaned up and a later AuthState persist cannot reintroduce a revoked
 * record.
 */
class DeviceAdmin(private val store: DeviceStore) {
    fun deviceViews(): List<DeviceView> = DeviceRecords.views(load())

    fun deviceCount(): Int = load().size

    /**
     * Remove [deviceId] from the persistent store. Returns the store write result (grants
     * is always empty: idle has no live grants). A missing id is an idempotent no-op and
     * does not write. A save failure returns persisted=false without pretending the device
     * was removed; callers must report that the browser is still trusted.
     */
    fun revokeDevice(deviceId: String): RevokeResult {
        val current = load()
        if (current.none { it.id == deviceId }) return RevokeResult(emptyList(), true)
        val remaining = current.filter { it.id != deviceId }
        val persisted = try {
            store.save(remaining)
        } catch (_: Throwable) {
            false
        }
        return RevokeResult(emptyList(), persisted)
    }

    private fun load(): List<DeviceRecord> = try {
        DeviceRecords.sanitize(store.load())
    } catch (_: Throwable) {
        emptyList()
    }
}
