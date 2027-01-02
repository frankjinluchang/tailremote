package dev.tailremote.host.auth

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceAdminTest {
    private class FakeStore(
        var devices: List<DeviceRecord> = emptyList(),
        var denied: List<String> = emptyList()
    ) : DeviceStore {
        var failSave = false
        var saves = 0
        override fun load(): AuthStoreData = AuthStoreData(devices, denied)
        override fun save(data: AuthStoreData): Boolean {
            saves++
            if (failSave) return false
            devices = data.devices.toList()
            denied = data.denied.toList()
            return true
        }
    }

    private fun record(
        id: String,
        name: String = id,
        createdAt: Long = 1_700_000_000_000L,
        digest: String = "a".repeat(64)
    ) = DeviceRecord(
        id = id,
        name = name,
        platform = "web",
        cookieSha256 = digest,
        transport = "direct",
        ip = "192.168.1.50",
        createdAt = createdAt,
        lastSeen = createdAt + 60_000L,
        secure = true
    )

    @Test
    fun deviceViewsMatchesAuthStateFilteringDedupAndOrder() {
        val store = FakeStore(
            listOf(
                record("c", name = "Later", createdAt = 200L),
                record("bad-digest", name = "Bad", createdAt = 50L, digest = "not-a-sha256"),
                record("a", name = "Earlier", createdAt = 100L),
                record("c", name = "Duplicate", createdAt = 300L),
                record("", name = "Empty id", createdAt = 25L)
            )
        )
        val auth = AuthState(hostKey = "k", deviceId = "d", store = store)
        val admin = DeviceAdmin(store)
        assertEquals(auth.deviceCount(), admin.deviceCount())
        assertEquals(auth.deviceViews(), admin.deviceViews())
        assertEquals(listOf("Earlier", "Later"), admin.deviceViews().map { it.name })
        assertEquals(listOf(100L, 200L), admin.deviceViews().map { it.createdAtMs })
        assertEquals(listOf(60_100L, 60_200L), admin.deviceViews().map { it.lastSeenMs })
    }

    @Test
    fun revokeRemovesOnlyTheRequestedRecordAndPersistsTheRest() {
        val a = record("a", name = "A", createdAt = 1L)
        val b = record("b", name = "B", createdAt = 2L)
        val c = record("c", name = "C", createdAt = 3L)
        val store = FakeStore(listOf(a, b, c))
        val admin = DeviceAdmin(store)

        val result = admin.revokeDevice(b.id)
        assertTrue(result.persisted)
        assertTrue(result.grants.isEmpty())
        assertEquals(1, store.saves)
        assertEquals(listOf(a, c), store.devices)
        assertEquals(2, admin.deviceCount())
        assertEquals(listOf("A", "C"), admin.deviceViews().map { it.name })
    }

    @Test
    fun revokingMissingIdIsIdempotentAndDoesNotWrite() {
        val a = record("a")
        val store = FakeStore(listOf(a))
        val admin = DeviceAdmin(store)

        val missing = admin.revokeDevice("not-present")
        assertTrue(missing.persisted)
        assertTrue(missing.grants.isEmpty())
        assertEquals(0, store.saves)
        assertEquals(listOf(a), store.devices)

        assertTrue(admin.revokeDevice(a.id).persisted)
        assertEquals(1, store.saves)
        assertTrue(store.devices.isEmpty())

        val second = admin.revokeDevice(a.id)
        assertTrue(second.persisted)
        assertEquals(1, store.saves)
        assertTrue(store.devices.isEmpty())
    }

    @Test
    fun saveFailureReportsFalseAndLeavesTheStoredDeviceTrusted() {
        val a = record("a")
        val b = record("b")
        val store = FakeStore(listOf(a, b))
        val admin = DeviceAdmin(store)
        store.failSave = true

        val failed = admin.revokeDevice(a.id)
        assertFalse(failed.persisted)
        assertTrue(failed.grants.isEmpty())
        assertEquals(listOf(a, b), store.devices)
        assertEquals(2, admin.deviceCount())
        assertEquals(1, store.saves)

        store.failSave = false
        val retried = admin.revokeDevice(a.id)
        assertTrue(retried.persisted)
        assertEquals(listOf(b), store.devices)
        assertEquals(2, store.saves)
    }

    @Test
    fun deniedViewsMatchAuthStateFilteringOrderAndCap() {
        val store = FakeStore(
            denied = listOf("not-an-ip", "10.0.0.1") +
                (1..66).map { "10.0.6.$it" } +
                listOf("10.0.6.66", "", "fe80::1%wlan0")
        )
        val auth = AuthState(hostKey = "k", deviceId = "d", store = store)
        val admin = DeviceAdmin(store)
        val expected = (4..66).map { "10.0.6.$it" } + "fe80::1%wlan0"
        assertEquals(expected, admin.deniedViews())
        assertEquals(auth.deniedViews(), admin.deniedViews())
        assertEquals(64, admin.deniedViews().size)
    }

    @Test
    fun idleClearDeniedPreservesDevicesAndPersistsForLaterSharing() {
        val a = record("a")
        val removedIp = "192.168.1.50"
        val otherIp = "192.168.1.51"
        val store = FakeStore(devices = listOf(a), denied = listOf(removedIp, otherIp))
        val admin = DeviceAdmin(store)

        val cleared = admin.clearDenied(removedIp)
        assertTrue(cleared.removed)
        assertTrue(cleared.persisted)
        assertEquals(1, store.saves)
        assertEquals(listOf(a), store.devices)
        assertEquals(listOf(otherIp), store.denied)
        assertEquals(listOf(otherIp), admin.deniedViews())
        assertEquals(1, admin.deviceCount())

        // Starting sharing creates a new AuthState over the same store: the removed source
        // stays removed and can ask again; the other source stays blocked.
        val auth = AuthState(hostKey = "k", deviceId = "d", store = store)
        assertEquals(listOf(otherIp), auth.deniedViews())
        assertEquals(1, auth.deviceCount())
        assertEquals(403, auth.authInfo(otherIp, true).status)
        val fresh = auth.pairRequest(
            JSONObject().put("name", "Fresh").put("platform", "web"),
            removedIp,
            true
        )
        assertEquals(202, fresh.status)
        assertEquals(1, auth.pendingCount())
        assertEquals(1, auth.deviceCount())
    }

    @Test
    fun idleClearDeniedMissingIsIdempotentAndDoesNotWrite() {
        val store = FakeStore(denied = listOf("192.168.1.50"))
        val admin = DeviceAdmin(store)

        val missing = admin.clearDenied("10.0.0.9")
        assertFalse(missing.removed)
        assertTrue(missing.persisted)
        assertEquals(0, store.saves)

        assertTrue(admin.clearDenied("192.168.1.50").removed)
        assertEquals(1, store.saves)
        assertTrue(store.denied.isEmpty())

        val second = admin.clearDenied("192.168.1.50")
        assertFalse(second.removed)
        assertTrue(second.persisted)
        assertEquals(1, store.saves)
        assertTrue(admin.deniedViews().isEmpty())
    }

    @Test
    fun idleClearDeniedSaveFailureLeavesEntryBlocked() {
        val ip = "192.168.1.50"
        val store = FakeStore(denied = listOf(ip))
        val admin = DeviceAdmin(store)
        store.failSave = true

        val failed = admin.clearDenied(ip)
        assertFalse(failed.removed)
        assertFalse(failed.persisted)
        assertEquals(listOf(ip), store.denied)
        assertEquals(listOf(ip), admin.deniedViews())
        assertEquals(1, store.saves)

        store.failSave = false
        val retried = admin.clearDenied(ip)
        assertTrue(retried.removed)
        assertTrue(retried.persisted)
        assertTrue(store.denied.isEmpty())
        assertEquals(2, store.saves)
    }

    @Test
    fun revokeDevicePreservesDeniedSources() {
        val a = record("a")
        val ip = "192.168.1.50"
        val store = FakeStore(devices = listOf(a), denied = listOf(ip))
        val admin = DeviceAdmin(store)

        val revoked = admin.revokeDevice(a.id)
        assertTrue(revoked.persisted)
        assertTrue(store.devices.isEmpty())
        assertEquals(listOf(ip), store.denied)

        val auth = AuthState(hostKey = "k", deviceId = "d", store = store)
        assertTrue(auth.isDenied(ip))
        assertEquals(listOf(ip), auth.deniedViews())
        assertEquals(0, auth.deviceCount())
    }
}
