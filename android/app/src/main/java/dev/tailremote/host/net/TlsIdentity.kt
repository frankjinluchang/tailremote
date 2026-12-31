package dev.tailremote.host.net

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.net.Socket
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.Date
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedKeyManager

data class TlsIdentity(
    val certificate: X509Certificate,
    val privateKey: PrivateKey,
    val hostKey: String,
    val sanIps: List<String>
)

/**
 * Self-signed ECDSA P-256 TLS identity generated with BouncyCastle, matching the desktop
 * Direct TLS identity (linux/src/host/direct/tr_direct_tls.c): CN=TailRemote, 397-day
 * validity with a 1-hour backdate, critical CA:FALSE + digitalSignature, serverAuth EKU,
 * SANs (localhost + current IPs), random positive serial, and
 * hostKey = base64url(SHA-256(SPKI)) without padding. The HTTPS server uses the platform
 * TLS stack (Conscrypt) via SSLContext.
 *
 * P1b keeps the key pair and certificate in [TlsIdentityStore] (Keystore-wrapped at rest)
 * so the hostKey stays stable across sharing starts and app restarts; this factory still
 * provides the pure key/cert/SAN primitives and is used directly by unit tests.
 */
object TlsIdentityFactory {
    /** Desktop `TR_CERT_RENEW_BEFORE`: 30 days + 12 hours before notAfter. */
    const val RENEW_BEFORE_MS = (30L * 24L + 12L) * 3600L * 1000L
    const val VALIDITY_MS = 397L * 24L * 3600L * 1000L

    fun generateKeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        return kpg.generateKeyPair()
    }

    fun hostKeyFor(publicKey: PublicKey): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(publicKey.encoded)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
    }

    fun buildCertificate(
        keyPair: KeyPair,
        sanIps: List<String>,
        sanDns: List<String> = listOf("localhost"),
        nowMs: Long = System.currentTimeMillis(),
        serial: BigInteger? = null
    ): X509Certificate {
        val serialValue = serial ?: run {
            val random = SecureRandom()
            val serialBytes = ByteArray(16)
            random.nextBytes(serialBytes)
            BigInteger(1, serialBytes).max(BigInteger.ONE)
        }
        val notBefore = Date(nowMs - 3600L * 1000L)
        val notAfter = Date(nowMs + VALIDITY_MS)
        val name = X500Name("CN=TailRemote")
        val builder = JcaX509v3CertificateBuilder(name, serialValue, notBefore, notAfter, name, keyPair.public)
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
        builder.addExtension(
            Extension.extendedKeyUsage,
            false,
            ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth)
        )
        val names = ArrayList<GeneralName>()
        for (dns in sanDns) names.add(GeneralName(GeneralName.dNSName, dns))
        for (ip in sanIps) names.add(GeneralName(GeneralName.iPAddress, ip))
        builder.addExtension(Extension.subjectAlternativeName, false, GeneralNames(names.toTypedArray()))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.private)
        val holder = builder.build(signer)
        return JcaX509CertificateConverter().getCertificate(holder)
    }

    fun generate(sanIps: List<String>, sanDns: List<String> = listOf("localhost")): TlsIdentity {
        val kp = generateKeyPair()
        val cert = buildCertificate(kp, sanIps, sanDns)
        return TlsIdentity(cert, kp.private, hostKeyFor(kp.public), sanIps)
    }

    /** SAN IPs (type 7) and DNS names (type 2) present in [cert]. */
    fun certSans(cert: X509Certificate): Pair<Set<String>, Set<String>> {
        val ips = HashSet<String>()
        val dns = HashSet<String>()
        val alt = try {
            cert.subjectAlternativeNames
        } catch (_: Throwable) {
            null
        } ?: return ips to dns
        for (entry in alt) {
            if (entry.size < 2) continue
            val type = when (val t = entry[0]) {
                is Int -> t
                is Number -> t.toInt()
                else -> -1
            }
            val value = entry[1] as? String ?: continue
            when (type) {
                7 -> ips.add(value)
                2 -> dns.add(value)
            }
        }
        return ips to dns
    }

    /**
     * Renewal policy: missing/empty SANs, less than 30.5 days left, SAN IP set differs from
     * the current addresses, or a required DNS name is missing. The key pair is retained
     * across renewal, so hostKey stays stable.
     */
    fun certNeedsRenewal(
        cert: X509Certificate?,
        sanIps: List<String>,
        sanDns: List<String> = listOf("localhost"),
        nowMs: Long = System.currentTimeMillis()
    ): Boolean {
        if (cert == null) return true
        val (ips, dns) = certSans(cert)
        if (ips.isEmpty() && dns.isEmpty()) return true
        if (cert.notAfter.time - nowMs < RENEW_BEFORE_MS) return true
        if (ips != sanIps.toSet()) return true
        if (!dns.containsAll(sanDns.toSet())) return true
        return false
    }

    fun buildSslContext(identity: TlsIdentity): SSLContext {
        val km: KeyManager = SingleKeyManager(identity.privateKey, arrayOf(identity.certificate))
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(arrayOf(km), null, SecureRandom())
        return ctx
    }

    private class SingleKeyManager(
        private val key: PrivateKey,
        private val chain: Array<X509Certificate>
    ) : X509ExtendedKeyManager() {
        override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = arrayOf(ALIAS)
        override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?): String = ALIAS
        override fun chooseEngineClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, engine: SSLEngine?): String = ALIAS
        override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = arrayOf(ALIAS)
        override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?): String = ALIAS
        override fun chooseEngineServerAlias(keyType: String?, issuers: Array<out Principal>?, engine: SSLEngine?): String = ALIAS
        override fun getCertificateChain(alias: String?): Array<X509Certificate>? = if (alias == ALIAS) chain else null
        override fun getPrivateKey(alias: String?): PrivateKey? = if (alias == ALIAS) key else null

        companion object {
            private const val ALIAS = "tailremote"
        }
    }
}
