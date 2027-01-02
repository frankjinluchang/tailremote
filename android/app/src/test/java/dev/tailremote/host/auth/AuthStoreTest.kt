package dev.tailremote.host.auth

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class AuthStoreTest {
    private fun tempStore(): Pair<File, File> {
        val dir = Files.createTempDirectory("tailremote-auth-store").toFile()
        return File(dir, DeviceStores.PATH) to dir
    }

    private fun deleteTree(dir: File) {
        try {
            dir.deleteRecursively()
        } catch (_: Throwable) {
        }
    }

    private fun record(
        id: String,
        digest: String = "a".repeat(64),
        createdAt: Long = 1_700_000_000_000L
    ) = DeviceRecord(
        id = id,
        name = "Device $id",
        platform = "web",
        cookieSha256 = digest,
        transport = "direct",
        ip = "192.168.1.50",
        createdAt = createdAt,
        lastSeen = createdAt + 60_000L,
        secure = true
    )

    private fun recordJson(d: DeviceRecord): JSONObject = JSONObject()
        .put("id", d.id)
        .put("name", d.name)
        .put("platform", d.platform)
        .put("cookieSha256", d.cookieSha256)
        .put("transport", d.transport)
        .put("ip", d.ip)
        .put("createdAt", d.createdAt)
        .put("lastSeen", d.lastSeen)
        .put("secure", d.secure)

    @Test
    fun saveAndLoadRoundTripDevicesAndDeniedInOneAtomicFile() {
        val (file, dir) = tempStore()
        try {
            val store = FileDeviceStore(file)
            val first = record("a", createdAt = 1L)
            val second = record("b", digest = "b".repeat(64), createdAt = 2L)
            val denied = listOf("192.168.1.50", "2001:db8::1", "fe80::1%wlan0")
            assertTrue(store.save(AuthStoreData(listOf(first, second), denied)))
            assertFalse(File(file.parentFile, file.name + ".tmp").exists())

            val root = JSONObject(file.readText(Charsets.UTF_8))
            assertEquals(1, root.getInt("version"))
            assertEquals(2, root.getJSONArray("devices").length())
            val storedDenied = root.getJSONArray("denied")
            assertEquals(denied.size, storedDenied.length())
            for (i in denied.indices) assertEquals(denied[i], storedDenied.getString(i))

            val loaded = store.load()
            assertEquals(listOf(first, second), loaded.devices)
            assertEquals(denied, loaded.denied)
        } finally {
            deleteTree(dir)
        }
    }

    @Test
    fun legacyDeviceOnlyFileStillLoads() {
        val (file, dir) = tempStore()
        try {
            val store = FileDeviceStore(file)
            val device = record("legacy")
            assertTrue(store.save(AuthStoreData(devices = listOf(device))))
            val legacy = JSONObject(file.readText(Charsets.UTF_8)).apply { remove("denied") }
            file.writeText(legacy.toString(), Charsets.UTF_8)

            val loaded = store.load()
            assertEquals(listOf(device), loaded.devices)
            assertTrue(loaded.denied.isEmpty())
        } finally {
            deleteTree(dir)
        }
    }

    @Test
    fun deniedSourceValidationAcceptsCanonicalAddressesAndDropsMalformedOnReload() {
        val (file, dir) = tempStore()
        try {
            val store = FileDeviceStore(file)
            val candidates = listOf(
                "127.0.0.1",
                "192.168.1.50",
                "::1",
                "2001:db8::1",
                "::ffff:192.168.1.50",
                "fe80::1%wlan0",
                "not-an-ip",
                "1.2.3",
                "1.2.3.4.5",
                "256.1.1.1",
                "01.2.3.4",
                "1.2.3.4/24",
                "1.2.3.4 ",
                " 1.2.3.4",
                "1.2.3.4\n",
                "1.2.3.4%wlan0",
                "fe80::1%",
                "fe80::1%bad zone",
                "fe80::1%wlan0%x",
                "::gggg",
                "x".repeat(65)
            )
            assertTrue(store.save(AuthStoreData(denied = candidates)))

            val loaded = store.load()
            assertEquals(
                listOf(
                    "127.0.0.1",
                    "192.168.1.50",
                    "::1",
                    "2001:db8::1",
                    "::ffff:192.168.1.50",
                    "fe80::1%wlan0"
                ),
                loaded.denied
            )
        } finally {
            deleteTree(dir)
        }
    }

    @Test
    fun loadIgnoresMalformedEntriesDeduplicatesAndKeepsNewest64Denied() {
        val (file, dir) = tempStore()
        try {
            val good = record("good", digest = "b".repeat(64))
            val devices = JSONArray()
            devices.put(recordJson(good))
            devices.put("not-an-object")
            devices.put(
                JSONObject()
                    .put("id", "bad-digest")
                    .put("name", "Bad")
                    .put("cookieSha256", "not-a-sha256")
            )
            devices.put(
                JSONObject()
                    .put("id", "good")
                    .put("name", "Duplicate")
                    .put("cookieSha256", "c".repeat(64))
            )
            val denied = JSONArray()
            for (i in 1..70) denied.put("10.0.3.$i")
            denied.put("10.0.3.70")
            denied.put("not-an-ip")
            denied.put("1.2.3.999")
            denied.put("1.2.3.4/24")
            denied.put("1.2.3.4%wlan0")
            denied.put("01.2.3.4")
            denied.put("")
            denied.put(42)
            denied.put(JSONObject().put("ip", "10.0.3.1"))
            denied.put("fe80::1%wlan0")
            val root = JSONObject()
                .put("version", 1)
                .put("devices", devices)
                .put("denied", denied)
            file.parentFile?.mkdirs()
            file.writeText(root.toString(), Charsets.UTF_8)

            val loaded = FileDeviceStore(file).load()
            assertEquals(listOf(good), loaded.devices)
            val expected = (8..70).map { "10.0.3.$it" } + "fe80::1%wlan0"
            assertEquals(expected, loaded.denied)
            assertEquals(64, loaded.denied.size)
        } finally {
            deleteTree(dir)
        }
    }

    @Test
    fun missingOrCorruptFileLoadsEmptyState() {
        val (file, dir) = tempStore()
        try {
            val store = FileDeviceStore(file)
            assertEquals(AuthStoreData(), store.load())

            file.parentFile?.mkdirs()
            file.writeText("{not-json", Charsets.UTF_8)
            assertEquals(AuthStoreData(), store.load())
        } finally {
            deleteTree(dir)
        }
    }
}
