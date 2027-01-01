package dev.tailremote.host.auth

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceAdminTest {
    private class FakeStore(initial: List<DeviceRecord> = emptyList()) : DeviceStore {
        var devices: List<DeviceRecord> = initial
        var failSave = false
        var saves = 0
        override fun load(): List<DeviceRecord> = devices
        override fun save(devices: List<DeviceRecord>): Boolean {
            saves++
            if (failSave) return false
            this.devices = devices.toList()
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
}
