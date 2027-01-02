package dev.tailremote.host.auth

/**
 * Store-only access management (trusted devices and denied source IPs) for when screen
 * sharing is stopped (no HostService and no in-memory AuthState). It uses the same
 * app-private DeviceStore, validation, dedup, ordering and 64-source FIFO cap as AuthState,
 * but has no grants or live sessions to end. While a HostService exists with initialized
 * auth, the UI must use the service path instead so live grants and owned sessions are
 * cleaned up and a later AuthState persist cannot reintroduce a revoked record or a removed
 * blocked source.
 */
class DeviceAdmin(private val store: DeviceStore) {
    fun deviceViews(): List<DeviceView> = DeviceRecords.views(load().devices)

    fun deviceCount(): Int = load().devices.size

    fun deniedViews(): List<String> = load().denied

    /**
     * Remove [deviceId] from the persistent store. Returns the store write result (grants
     * is always empty: idle has no live grants). A missing id is an idempotent no-op and
     * does not write. A save failure returns persisted=false without pretending the device
     * was removed; callers must report that the browser is still trusted.
     */
    fun revokeDevice(deviceId: String): RevokeResult {
        val current = load()
        if (current.devices.none { it.id == deviceId }) return RevokeResult(emptyList(), true)
        val remaining = current.devices.filter { it.id != deviceId }
        val persisted = try {
            store.save(current.copy(devices = remaining))
        } catch (_: Throwable) {
            false
        }
        return RevokeResult(emptyList(), persisted)
    }

    /**
     * Remove one source from the persisted deny list while preserving the trusted devices.
     * A missing source is an idempotent no-op and does not write. A save failure reports
     * removed=false, persisted=false; the source is still blocked.
     */
    fun clearDenied(peerIp: String): ClearDeniedResult {
        val current = load()
        if (peerIp.isEmpty() || current.denied.none { it == peerIp }) {
            return ClearDeniedResult(removed = false, persisted = true)
        }
        val remaining = current.denied.filter { it != peerIp }
        val persisted = try {
            store.save(current.copy(denied = remaining))
        } catch (_: Throwable) {
            false
        }
        return ClearDeniedResult(removed = persisted, persisted = persisted)
    }

    private fun load(): AuthStoreData = try {
        val loaded = store.load()
        AuthStoreData(
            devices = DeviceRecords.sanitize(loaded.devices),
            denied = DeniedSources.sanitize(loaded.denied)
        )
    } catch (_: Throwable) {
        AuthStoreData()
    }
}
