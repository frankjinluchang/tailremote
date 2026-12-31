package dev.tailremote.host.net

import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Base64

class TlsIdentityStoreTest {
    private val dirs = ArrayList<File>()
    private val fixedNow = 1_700_000_000_000L
    private val day = 24L * 3600L * 1000L

    private fun tempDir(): File {
        val d = Files.createTempDirectory("tls-identity-test").toFile()
        dirs.add(d)
        return d
    }

    @After
    fun cleanup() {
        for (d in dirs) d.deleteRecursively()
    }

    private fun independentHostKey(identity: TlsIdentity): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(identity.certificate.publicKey.encoded)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
    }

    @Test
    fun createsPersistsAndReloadReusesKeyAndCert() {
        val dir = tempDir()
        val ips = listOf("127.0.0.1", "10.0.0.5")
        val dns = listOf("localhost", "phone")
        val first = TlsIdentityStore(dir, PlainKeyProtector(), nowMs = { fixedNow })
            .loadOrCreate(ips, dns)
        assertTrue(first.createdKey)
        assertFalse(first.keyReused)
        assertFalse(first.renewedCert)
        assertTrue(first.stored)
        assertNotNull(first.identity.certificate)
        assertEquals(TlsIdentityFactory.hostKeyFor(first.identity.certificate.publicKey), first.identity.hostKey)
        assertEquals(independentHostKey(first.identity), first.identity.hostKey)
        val (sanIps, sanDns) = TlsIdentityFactory.certSans(first.identity.certificate)
        assertTrue(sanIps.containsAll(ips))
        assertTrue(sanDns.containsAll(dns))
        val file = File(dir, "identity.json")
        assertTrue(file.exists())
        val json = JSONObject(file.readText())
        assertEquals(1, json.getInt("version"))
        assertTrue(json.has("cert"))
        assertTrue(json.has("key"))

        val second = TlsIdentityStore(dir, PlainKeyProtector(), nowMs = { fixedNow })
            .loadOrCreate(ips, dns)
        assertTrue(second.keyReused)
        assertFalse(second.createdKey)
        assertFalse(second.renewedCert)
        assertTrue(second.stored)
        assertEquals(first.identity.hostKey, second.identity.hostKey)
        assertEquals(first.identity.certificate.serialNumber, second.identity.certificate.serialNumber)
        assertEquals(first.identity.certificate, second.identity.certificate)
    }

    @Test
    fun renewalNearExpiryKeepsTheKeyAndStableHostKey() {
        val dir = tempDir()
        val ips = listOf("127.0.0.1")
        val dns = listOf("localhost")
        val first = TlsIdentityStore(dir, PlainKeyProtector(), nowMs = { fixedNow }).loadOrCreate(ips, dns)
        val oldSerial = first.identity.certificate.serialNumber
        val oldNotAfter = first.identity.certificate.notAfter.time
        // 20 days before expiry: inside the 30.5-day renewal window.
        val nearExpiry = fixedNow + TlsIdentityFactory.VALIDITY_MS - 20 * day
        val renewed = TlsIdentityStore(dir, PlainKeyProtector(), nowMs = { nearExpiry }).loadOrCreate(ips, dns)
        assertTrue(renewed.keyReused)
        assertFalse(renewed.createdKey)
        assertTrue(renewed.renewedCert)
        assertTrue(renewed.stored)
        assertEquals(first.identity.hostKey, renewed.identity.hostKey)
        assertNotEquals(oldSerial, renewed.identity.certificate.serialNumber)
        assertTrue(renewed.identity.certificate.notAfter.time > oldNotAfter)

        // Immediate reload: fresh cert, nothing to renew, key still reused.
        val again = TlsIdentityStore(dir, PlainKeyProtector(), nowMs = { nearExpiry }).loadOrCreate(ips, dns)
        assertTrue(again.keyReused)
        assertFalse(again.renewedCert)
        assertEquals(renewed.identity.certificate.serialNumber, again.identity.certificate.serialNumber)
        assertEquals(renewed.identity.hostKey, again.identity.hostKey)
    }

    @Test
    fun sanChangeRenewsCertWithSameKeyAndUpdatesSanSets() {
        val dir = tempDir()
        val dns = listOf("localhost", "phone")
        val first = TlsIdentityStore(dir, PlainKeyProtector(), nowMs = { fixedNow })
            .loadOrCreate(listOf("127.0.0.1", "10.0.0.5"), dns)
        val moved = TlsIdentityStore(dir, PlainKeyProtector(), nowMs = { fixedNow })
            .loadOrCreate(listOf("127.0.0.1", "10.0.0.6"), dns)
        assertTrue(moved.keyReused)
        assertTrue(moved.renewedCert)
        assertEquals(first.identity.hostKey, moved.identity.hostKey)
        val (movedIps, _) = TlsIdentityFactory.certSans(moved.identity.certificate)
        assertTrue(movedIps.contains("10.0.0.6"))
        assertFalse(movedIps.contains("10.0.0.5"))

        // Moving back renews again rather than reusing a stale cert.
        val back = TlsIdentityStore(dir, PlainKeyProtector(), nowMs = { fixedNow })
            .loadOrCreate(listOf("127.0.0.1", "10.0.0.5"), dns)
        assertTrue(back.keyReused)
        assertTrue(back.renewedCert)
        assertEquals(first.identity.hostKey, back.identity.hostKey)
        val (backIps, _) = TlsIdentityFactory.certSans(back.identity.certificate)
        assertTrue(backIps.contains("10.0.0.5"))
        assertFalse(backIps.contains("10.0.0.6"))
    }

    @Test
    fun corruptStoreYieldsNewKeyAndRewritesFile() {
        val dir = tempDir()
        File(dir, "identity.json").writeText("{not valid json")
        val r = TlsIdentityStore(dir, PlainKeyProtector(), nowMs = { fixedNow }).loadOrCreate(listOf("127.0.0.1"))
        assertTrue(r.createdKey)
        assertFalse(r.keyReused)
        assertTrue(r.stored)
        // Rewritten file is valid now.
        val again = TlsIdentityStore(dir, PlainKeyProtector(), nowMs = { fixedNow }).loadOrCreate(listOf("127.0.0.1"))
        assertTrue(again.keyReused)
        assertFalse(again.createdKey)
        assertEquals(r.identity.hostKey, again.identity.hostKey)
    }

    @Test
    fun mismatchedPrivateKeyAndCertReplacesBoth() {
        val dirA = tempDir()
        val dirB = tempDir()
        val a = TlsIdentityStore(dirA, PlainKeyProtector(), nowMs = { fixedNow }).loadOrCreate(listOf("127.0.0.1"))
        val b = TlsIdentityStore(dirB, PlainKeyProtector(), nowMs = { fixedNow }).loadOrCreate(listOf("127.0.0.1"))
        assertNotEquals(a.identity.hostKey, b.identity.hostKey)
        // Put B's wrapped private key next to A's certificate.
        val objA = JSONObject(File(dirA, "identity.json").readText())
        val objB = JSONObject(File(dirB, "identity.json").readText())
        objA.put("key", objB.getString("key"))
        File(dirA, "identity.json").writeText(objA.toString())
        val r = TlsIdentityStore(dirA, PlainKeyProtector(), nowMs = { fixedNow }).loadOrCreate(listOf("127.0.0.1"))
        assertTrue(r.createdKey)
        assertFalse(r.keyReused)
        assertTrue(r.stored)
        assertNotEquals(a.identity.hostKey, r.identity.hostKey)
        assertNotEquals(b.identity.hostKey, r.identity.hostKey)
    }

    @Test
    fun failedWrapStillReturnsUsableIdentityForThisRun() {
        val dir = tempDir()
        val failing = object : KeyProtector {
            override fun wrap(plain: ByteArray): ByteArray? = null
            override fun unwrap(blob: ByteArray): ByteArray? = null
        }
        val r = TlsIdentityStore(dir, failing, nowMs = { fixedNow }).loadOrCreate(listOf("127.0.0.1"))
        assertTrue(r.createdKey)
        assertFalse(r.stored)
        assertNotNull(r.identity.certificate)
        assertTrue(r.identity.hostKey.isNotEmpty())
        assertFalse(File(dir, "identity.json").exists())
    }

    @Test
    fun unwrappableStoredKeyIsReplaced() {
        val dir = tempDir()
        TlsIdentityStore(dir, PlainKeyProtector(), nowMs = { fixedNow }).loadOrCreate(listOf("127.0.0.1"))
        val noUnwrap = object : KeyProtector {
            override fun wrap(plain: ByteArray): ByteArray = plain
            override fun unwrap(blob: ByteArray): ByteArray? = null
        }
        val r = TlsIdentityStore(dir, noUnwrap, nowMs = { fixedNow }).loadOrCreate(listOf("127.0.0.1"))
        assertTrue(r.createdKey)
        assertFalse(r.keyReused)
        assertTrue(r.stored)
    }

    @Test
    fun wrappedKeyIsNotStoredAsPlainPkcs8() {
        val dir = tempDir()
        val xor = object : KeyProtector {
            override fun wrap(plain: ByteArray): ByteArray = ByteArray(plain.size) { (plain[it].toInt() xor 0x5A).toByte() }
            override fun unwrap(blob: ByteArray): ByteArray = ByteArray(blob.size) { (blob[it].toInt() xor 0x5A).toByte() }
        }
        val r = TlsIdentityStore(dir, xor, nowMs = { fixedNow }).loadOrCreate(listOf("127.0.0.1"))
        assertTrue(r.stored)
        val json = JSONObject(File(dir, "identity.json").readText())
        val wrapped = Base64.getDecoder().decode(json.getString("key"))
        val plain = r.identity.privateKey.encoded
        assertFalse(wrapped.contentEquals(plain))
        assertTrue(xor.unwrap(wrapped)!!.contentEquals(plain))
        assertFalse(json.toString().contains(Base64.getEncoder().encodeToString(plain)))
        // Reload through the same protector reuses the key.
        val again = TlsIdentityStore(dir, xor, nowMs = { fixedNow }).loadOrCreate(listOf("127.0.0.1"))
        assertTrue(again.keyReused)
        assertEquals(r.identity.hostKey, again.identity.hostKey)
    }

    @Test
    fun unwritableTargetLeavesUsableIdentity() {
        val root = tempDir()
        val notADir = File(root, "not-a-dir")
        notADir.writeText("x")
        val r = TlsIdentityStore(notADir, PlainKeyProtector(), nowMs = { fixedNow }).loadOrCreate(listOf("127.0.0.1"))
        assertTrue(r.createdKey)
        assertFalse(r.stored)
        assertNotNull(r.identity.certificate)
        assertTrue(r.identity.hostKey.isNotEmpty())
    }
}
