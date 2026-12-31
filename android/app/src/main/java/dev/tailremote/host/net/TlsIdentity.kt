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
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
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
 */
object TlsIdentityFactory {
    fun generate(sanIps: List<String>, sanDns: List<String> = listOf("localhost")): TlsIdentity {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        val kp = kpg.generateKeyPair()
        val random = SecureRandom()
        val serialBytes = ByteArray(16)
        random.nextBytes(serialBytes)
        val serial = BigInteger(1, serialBytes).max(BigInteger.ONE)
        val now = System.currentTimeMillis()
        val notBefore = Date(now - 3600L * 1000L)
        val notAfter = Date(now + 397L * 24L * 3600L * 1000L)
        val name = X500Name("CN=TailRemote")
        val builder = JcaX509v3CertificateBuilder(name, serial, notBefore, notAfter, name, kp.public)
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
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(kp.private)
        val holder = builder.build(signer)
        val cert = JcaX509CertificateConverter().getCertificate(holder)
        val spki = kp.public.encoded
        val digest = MessageDigest.getInstance("SHA-256").digest(spki)
        val hostKey = Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
        return TlsIdentity(cert, kp.private, hostKey, sanIps)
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
            private const val ALIAS = "tailremote-p0"
        }
    }
}
