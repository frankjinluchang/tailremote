package dev.tailremote.host.net

import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.x509.BasicConstraints
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.DataInputStream
import java.net.InetAddress
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.util.Base64
import java.util.Date
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class TlsIdentityTest {
    private val ips = listOf("127.0.0.1", "192.168.1.10", "100.64.1.2")

    @Test
    fun identityMatchesDesktopParityRequirements() {
        val before = System.currentTimeMillis()
        val id = TlsIdentityFactory.generate(ips)
        val after = System.currentTimeMillis()
        val cert = id.certificate

        assertEquals("CN=TailRemote", cert.subjectX500Principal.name)
        assertEquals("CN=TailRemote", cert.issuerX500Principal.name)
        assertEquals("SHA256withECDSA", cert.sigAlgName)
        assertEquals("EC", cert.publicKey.algorithm)
        assertTrue(cert.publicKey is ECPublicKey)
        assertEquals(256, (cert.publicKey as ECPublicKey).params.curve.field.fieldSize)
        cert.verify(cert.publicKey)
        assertTrue(cert.serialNumber > java.math.BigInteger.ZERO)

        // 397-day validity with a 1-hour backdate (desktop TR_CERT_VALID_SECONDS parity).
        val oneHour = 3600_000L
        val notBefore = cert.notBefore.time
        val notAfter = cert.notAfter.time
        assertTrue("notBefore=${Date(notBefore)}", notBefore in (before - oneHour - 120_000)..(after - oneHour + 120_000))
        val expectedAfter = after + 397L * 24 * 3600 * 1000
        assertTrue("notAfter=${Date(notAfter)}", notAfter in (before + 397L * 24 * 3600 * 1000 - 120_000)..(expectedAfter + 120_000))

        // Extensions: critical CA:FALSE, critical digitalSignature, non-critical serverAuth.
        assertTrue(cert.criticalExtensionOIDs.contains("2.5.29.19"))
        assertTrue(cert.criticalExtensionOIDs.contains("2.5.29.15"))
        assertFalse(cert.criticalExtensionOIDs.contains("2.5.29.37"))
        val basic = BasicConstraints.getInstance(
            ASN1OctetString.getInstance(cert.getExtensionValue("2.5.29.19")).octets
        )
        assertFalse(basic.isCA)
        val usage = cert.keyUsage
        assertNotNull(usage)
        assertEquals(1, usage.count { it })
        assertTrue(usage[0]) // digitalSignature
        assertTrue(cert.extendedKeyUsage.contains("1.3.6.1.5.5.7.3.1"))

        // SANs: localhost + exactly the requested IPs.
        val sans = cert.subjectAlternativeNames.map { Pair(it[0] as Int, it[1] as String) }.toSet()
        assertEquals(setOf(2 to "localhost", 7 to "127.0.0.1", 7 to "192.168.1.10", 7 to "100.64.1.2"), sans)

        // hostKey = base64url(SHA-256(SPKI)) without padding.
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
        val expected = Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
        assertEquals(expected, id.hostKey)
        assertEquals(43, id.hostKey.length)
        assertTrue(id.hostKey.matches(Regex("^[A-Za-z0-9_-]{43}$")))
        assertEquals(ips, id.sanIps)

        // Fresh identity each call: new key/serial, so hostKey differs (P1b persists it).
        val id2 = TlsIdentityFactory.generate(ips)
        assertTrue(id2.hostKey != id.hostKey)
        assertTrue(id2.certificate.serialNumber != cert.serialNumber)
    }

    @Test
    fun buildSslContextServesTheIdentityOverTls() {
        val id = TlsIdentityFactory.generate(listOf("127.0.0.1"), listOf("localhost"))
        val serverCtx = TlsIdentityFactory.buildSslContext(id)
        val ss = serverCtx.serverSocketFactory.createServerSocket(0, 5, InetAddress.getByName("127.0.0.1")) as SSLServerSocket
        ss.enabledProtocols = arrayOf("TLSv1.2", "TLSv1.3")
        val port = ss.localPort
        val serverError = AtomicReference<Throwable?>(null)
        val server = Thread {
            try {
                (ss.accept() as SSLSocket).use { s ->
                    s.soTimeout = 5000
                    s.startHandshake()
                    s.outputStream.write("pong".toByteArray(Charsets.US_ASCII))
                    s.outputStream.flush()
                    s.inputStream.read()
                }
            } catch (t: Throwable) {
                serverError.set(t)
            } finally {
                try {
                    ss.close()
                } catch (_: Throwable) {
                }
            }
        }
        server.start()
        val trustAll = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        val clientCtx = SSLContext.getInstance("TLS")
        clientCtx.init(null, arrayOf<TrustManager>(trustAll), SecureRandom())
        val client = clientCtx.socketFactory.createSocket("127.0.0.1", port) as SSLSocket
        try {
            client.soTimeout = 5000
            client.startHandshake()
            assertTrue(client.session.protocol == "TLSv1.2" || client.session.protocol == "TLSv1.3")
            val peer = client.session.peerCertificates[0] as X509Certificate
            assertEquals(id.certificate, peer)
            val peerHostKey = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(peer.publicKey.encoded))
            assertEquals(id.hostKey, peerHostKey)
            val buf = ByteArray(4)
            DataInputStream(client.inputStream).readFully(buf)
            assertEquals("pong", String(buf, Charsets.US_ASCII))
            client.outputStream.write("bye".toByteArray())
            client.outputStream.flush()
        } finally {
            try {
                client.close()
            } catch (_: Throwable) {
            }
        }
        server.join(5000)
        assertFalse(server.isAlive)
        assertNull(serverError.get())
    }
}
