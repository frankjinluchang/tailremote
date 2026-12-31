package dev.tailremote.host.net

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.security.KeyFactory
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

/** Wraps/unwraps the PKCS#8 TLS private key at rest. */
interface KeyProtector {
    fun wrap(plain: ByteArray): ByteArray?
    fun unwrap(blob: ByteArray): ByteArray?
}

/** Identity protection for JVM unit tests and fallback: the bytes are stored as-is. */
class PlainKeyProtector : KeyProtector {
    override fun wrap(plain: ByteArray): ByteArray = plain
    override fun unwrap(blob: ByteArray): ByteArray = blob
}

data class StoredIdentity(
    val identity: TlsIdentity,
    val renewedCert: Boolean,
    val createdKey: Boolean,
    val keyReused: Boolean,
    val stored: Boolean
)

/**
 * Persistent TLS identity in app-private `files/tls/identity.json` (base64 DER cert +
 * protector-wrapped PKCS#8 key + SAN sets). On load:
 *  - a usable existing key pair is REUSED (stable hostKey) and the cert is renewed in place
 *    when it is missing, near expiry (< 30.5 days), or its SAN IP/DNS set no longer matches
 *    the current addresses (desktop `cert_needs_renewal` parity + SAN refresh);
 *  - a corrupt/unwrappable store or a key that does not match the cert is replaced by a new
 *    key pair + cert;
 *  - the file is written temp-then-rename, and a failed protector/write leaves the in-memory
 *    identity usable for the current sharing period (`stored=false`).
 * Pure JVM (BouncyCastle + JCA); the Keystore protector is [AndroidKeyProtector].
 */
class TlsIdentityStore(
    private val dir: File,
    private val protector: KeyProtector,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val random: SecureRandom = SecureRandom()
) {
    private val file: File get() = File(dir, "identity.json")

    fun loadOrCreate(sanIps: List<String>, sanDns: List<String> = listOf("localhost")): StoredIdentity {
        val ips = sanIps.distinct()
        val dns = sanDns.distinct()
        val existing = read()
        var loadedKey: KeyPair? = null
        if (existing != null && keyMatchesCert(existing.first, existing.second)) {
            loadedKey = existing.first
        }
        val keyReused = loadedKey != null
        val keyPair = loadedKey ?: TlsIdentityFactory.generateKeyPair()
        val oldCert = existing?.second
        val needsRenewal = TlsIdentityFactory.certNeedsRenewal(oldCert, ips, dns, nowMs())
        val keepCert = oldCert != null && keyReused && !needsRenewal
        val cert = if (keepCert) oldCert!! else TlsIdentityFactory.buildCertificate(keyPair, ips, dns, nowMs())
        val certChanged = !keepCert
        val identity = TlsIdentity(cert, keyPair.private, TlsIdentityFactory.hostKeyFor(keyPair.public), ips)
        val shouldStore = existing == null || !keepCert || keyReused.not()
        val stored = if (shouldStore) write(identity, dns, nowMs()) else true
        return StoredIdentity(
            identity = identity,
            renewedCert = certChanged && oldCert != null,
            createdKey = loadedKey == null,
            keyReused = keyReused,
            stored = stored
        )
    }

    private fun read(): Pair<KeyPair, X509Certificate>? {
        if (!file.exists()) return null
        return try {
            val root = JSONObject(file.readText(Charsets.UTF_8))
            val certDer = Base64.getDecoder().decode(root.getString("cert"))
            val wrapped = Base64.getDecoder().decode(root.getString("key"))
            val pkcs8 = protector.unwrap(wrapped) ?: return null
            val privateKey = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
            val cert = CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
            KeyPair(cert.publicKey, privateKey) to cert
        } catch (_: Throwable) {
            null
        }
    }

    /** True when the private key signs a fresh challenge that the certificate's key verifies. */
    private fun keyMatchesCert(keyPair: KeyPair, cert: X509Certificate): Boolean {
        return try {
            val challenge = ByteArray(32)
            random.nextBytes(challenge)
            val signer = Signature.getInstance("SHA256withECDSA")
            signer.initSign(keyPair.private)
            signer.update(challenge)
            val sig = signer.sign()
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(cert.publicKey)
            verifier.update(challenge)
            verifier.verify(sig)
        } catch (_: Throwable) {
            false
        }
    }

    private fun write(identity: TlsIdentity, sanDns: List<String>, now: Long): Boolean {
        return try {
            val wrapped = protector.wrap(identity.privateKey.encoded) ?: return false
            if (!dir.exists() && !dir.mkdirs() && !dir.exists()) return false
            val root = JSONObject()
                .put("version", 1)
                .put("cert", Base64.getEncoder().encodeToString(identity.certificate.encoded))
                .put("key", Base64.getEncoder().encodeToString(wrapped))
                .put("sanIps", JSONArray(identity.sanIps))
                .put("sanDns", JSONArray(sanDns))
                .put("createdAt", now)
            val tmp = File(dir, "identity.json.tmp")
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
