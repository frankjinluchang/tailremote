import CryptoKit
import CTailRTC
import Darwin
import Foundation
import Security

struct DirectIdentity: Sendable {
    let deviceID: String
    let hostKey: String
    let certificate: Data
    let dnsNames: [String]
    let ipAddresses: [String]
    let notAfter: Date
    fileprivate let key: Data

    static let shared = Result { try DirectIdentity(settings: SettingsStore.defaultURL) }

    init(
        settings: URL,
        hostName: String = ProcessInfo.processInfo.hostName,
        tailscaleHostname: String? = nil,
        dnsNames: [String]? = nil,
        ipAddresses: [String]? = nil,
        now: Date = Date(),
        forceRotate: Bool = false
    ) throws {
        guard let deviceID = SettingsStore.loadOrCreateDeviceID(from: settings) else {
            throw CocoaError(.fileWriteUnknown)
        }
        self.deviceID = deviceID

        let url = settings.deletingLastPathComponent().appendingPathComponent("direct-identity.json")
        let record = SettingsStore.readDictionary(from: url)

        let current = Date(timeIntervalSince1970: now.timeIntervalSince1970.rounded(.down))
        let resolvedDNS = HostTLSPolicy.normalizeDNSNames(
            dnsNames ?? HostTLSPolicy.directDNSNames(hostName: hostName, tailscaleHostname: tailscaleHostname)
        )
        let resolvedIPs = HostTLSPolicy.normalizeIPv4Addresses(
            ipAddresses ?? HostTLSPolicy.directIPv4Addresses()
        )
        let resolvedSANHash = HostTLSPolicy.canonicalSANHash(
            dnsNames: resolvedDNS,
            ipAddresses: resolvedIPs
        )

        // Reuse an existing key when possible. The private key is retained
        // across certificate renewal so hostKey (`SPKI` pin) stays stable.
        var existingKey: P256.Signing.PrivateKey?
        if let rawKey = record["key"] as? String,
           let keyBytes = Data(base64Encoded: rawKey),
           let parsed = try? P256.Signing.PrivateKey(rawRepresentation: keyBytes) {
            existingKey = parsed
        }

        let existingNotAfter = (record["notAfterEpoch"] as? NSNumber)?.doubleValue
            ?? (record["notAfterEpoch"] as? String).flatMap(Double.init)
        let storedSANHash = record["sanHash"] as? String
        let existingCertificate = (record["certificate"] as? String).flatMap { Data(base64Encoded: $0) }
        let renewBefore = current.addingTimeInterval(30 * 86_400)

        let reusableCert = existingCertificate.flatMap { cert -> Data? in
            guard !forceRotate,
                  storedSANHash == resolvedSANHash,
                  let notAfterEpoch = existingNotAfter,
                  notAfterEpoch > renewBefore.timeIntervalSince1970,
                  let x509 = SecCertificateCreateWithData(nil, cert as CFData),
                  let certKey = SecCertificateCopyKey(x509),
                  let certKeyData = SecKeyCopyExternalRepresentation(certKey, nil) as Data?,
                  let existingKey,
                  certKeyData == existingKey.publicKey.x963Representation else {
                return nil
            }
            return cert
        }

        let signingKey: P256.Signing.PrivateKey
        let cert: Data
        let notAfter: Date
        if let existingKey, let reusableCert {
            signingKey = existingKey
            cert = reusableCert
            notAfter = Date(timeIntervalSince1970: existingNotAfter ?? current.timeIntervalSince1970)
        } else {
            signingKey = existingKey ?? P256.Signing.PrivateKey()
            let newNotAfter = current.addingTimeInterval(397 * 86_400)
            let newCert = try Self.sign(
                signingKey,
                hostName: hostName,
                dnsNames: resolvedDNS,
                ipAddresses: resolvedIPs,
                notBefore: current.addingTimeInterval(-3600),
                notAfter: newNotAfter
            )
            guard let parsed = SecCertificateCreateWithData(nil, newCert as CFData),
                  let parsedKey = SecCertificateCopyKey(parsed),
                  let parsedKeyData = SecKeyCopyExternalRepresentation(parsedKey, nil) as Data?,
                  parsedKeyData == signingKey.publicKey.x963Representation else {
                throw CocoaError(.fileReadCorruptFile)
            }
            try SettingsStore.update(at: url) { current in
                current["key"] = signingKey.rawRepresentation.base64EncodedString()
                current["certificate"] = newCert.base64EncodedString()
                current["sanHash"] = resolvedSANHash
                current["notAfterEpoch"] = Int64(newNotAfter.timeIntervalSince1970)
            }
            cert = newCert
            notAfter = newNotAfter
        }

        key = signingKey.x963Representation
        certificate = cert
        self.dnsNames = resolvedDNS
        self.ipAddresses = resolvedIPs
        self.notAfter = notAfter
        hostKey = Data(SHA256.hash(data: signingKey.publicKey.derRepresentation)).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    var certificateFingerprint: String { HostTLSFingerprint.sha256Hex(certificate) }

    private static func sign(
        _ key: P256.Signing.PrivateKey,
        hostName: String,
        dnsNames: [String],
        ipAddresses: [String],
        notBefore: Date,
        notAfter: Date
    ) throws -> Data {
        let OID = (
            ecdsaWithSHA256: [UInt8]([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]),
            idEcPublicKey: [UInt8]([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            prime256v1: [UInt8]([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
            organization: [UInt8]([0x55, 0x04, 0x0A]),
            commonName: [UInt8]([0x55, 0x04, 0x03]),
            basicConstraints: [UInt8]([0x55, 0x1D, 0x13]),
            keyUsage: [UInt8]([0x55, 0x1D, 0x0F]),
            extendedKeyUsage: [UInt8]([0x55, 0x1D, 0x25]),
            serverAuth: [UInt8]([0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
            subjectAltName: [UInt8]([0x55, 0x1D, 0x11])
        )
        let signatureAlgorithm = HostTLSASN1.sequence([
            HostTLSASN1.oid(OID.ecdsaWithSHA256)
        ])

        var serialBytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, serialBytes.count, &serialBytes) == errSecSuccess else {
            throw CocoaError(.fileWriteUnknown)
        }
        serialBytes[0] &= 0x7F
        if serialBytes[0] == 0 { serialBytes[0] = 0x01 }
        let serial = Data(serialBytes)

        let common = commonNameFor(hostName)
        let name = HostTLSASN1.sequence([
            HostTLSASN1.set([
                HostTLSASN1.sequence([
                    HostTLSASN1.oid(OID.organization),
                    HostTLSASN1.utf8String("TailRemote")
                ])
            ]),
            HostTLSASN1.set([
                HostTLSASN1.sequence([
                    HostTLSASN1.oid(OID.commonName),
                    HostTLSASN1.utf8String("TailRemote " + common)
                ])
            ])
        ])
        let validity = HostTLSASN1.sequence([
            HostTLSASN1.validityTime(notBefore),
            HostTLSASN1.validityTime(notAfter)
        ])
        let algorithmIdentifier = HostTLSASN1.sequence([
            HostTLSASN1.oid(OID.idEcPublicKey),
            HostTLSASN1.oid(OID.prime256v1)
        ])
        let subjectPublicKeyInfo = HostTLSASN1.sequence([
            algorithmIdentifier,
            HostTLSASN1.bitString(key.publicKey.x963Representation)
        ])

        let basicConstraints = HostTLSASN1.sequence([])
        let keyUsage = HostTLSASN1.bitString(Data([0x80]), unusedBits: 7)
        let extendedKeyUsage = HostTLSASN1.sequence([
            HostTLSASN1.oid(OID.serverAuth)
        ])
        var generalNames: [Data] = []
        for dns in dnsNames {
            generalNames.append(HostTLSASN1.element(tag: 0x82, Data(dns.utf8)))
        }
        for ip in ipAddresses {
            guard let canonical = HostTLSPolicy.canonicalIPv4(ip),
                  let bytes = HostTLSIPv4.bytes(canonical) else { continue }
            generalNames.append(HostTLSASN1.element(tag: 0x87, Data(bytes)))
        }
        let subjectAltName = HostTLSASN1.sequence(generalNames)

        func extensionElement(oid: [UInt8], critical: Bool, derValue: Data) -> Data {
            var parts: [Data] = [HostTLSASN1.oid(oid)]
            if critical {
                parts.append(HostTLSASN1.booleanTrue)
            }
            parts.append(HostTLSASN1.octetString(derValue))
            return HostTLSASN1.sequence(parts)
        }

        let extensions = HostTLSASN1.sequence([
            extensionElement(oid: OID.basicConstraints, critical: true, derValue: basicConstraints),
            extensionElement(oid: OID.keyUsage, critical: true, derValue: keyUsage),
            extensionElement(oid: OID.extendedKeyUsage, critical: false, derValue: extendedKeyUsage),
            extensionElement(oid: OID.subjectAltName, critical: false, derValue: subjectAltName)
        ])
        let extensionsWrapper = HostTLSASN1.element(tag: 0xA3, extensions)

        let tbs = HostTLSASN1.sequence([
            HostTLSASN1.element(tag: 0xA0, HostTLSASN1.integer(Data([0x02]))),
            HostTLSASN1.integer(serial),
            signatureAlgorithm,
            name,
            validity,
            name,
            subjectPublicKeyInfo,
            extensionsWrapper
        ])
        let signature = try key.signature(for: tbs).derRepresentation
        guard signature.first == 0x30, signature.count > 8 else {
            throw CocoaError(.fileWriteUnknown)
        }
        return HostTLSASN1.sequence([
            tbs,
            signatureAlgorithm,
            HostTLSASN1.bitString(signature)
        ])
    }

    private static func commonNameFor(_ hostName: String) -> String {
        let trimmed = hostName.trimmingCharacters(in: .whitespacesAndNewlines)
        let base = trimmed.isEmpty ? "Mac" : trimmed
        let available = max(0, 64 - "TailRemote ".utf8.count)
        var output = Data()
        for scalar in base.unicodeScalars {
            let piece = String(scalar).data(using: .utf8) ?? Data()
            guard output.count + piece.count <= available else { break }
            output.append(piece)
        }
        return String(decoding: output as Data, as: UTF8.self)
    }
}

final class DirectTLS {
    private var context: OpaquePointer!
    private var output = Data()
    private var decoded = Data()
    enum Failure: Error { case tls }

    init(_ identity: DirectIdentity) throws {
        context = identity.key.withUnsafeBytes { key in
            identity.certificate.withUnsafeBytes { cert in
                tr_tls_new(key.bindMemory(to: UInt8.self).baseAddress, cert.bindMemory(to: UInt8.self).baseAddress,
                           cert.count, { ctx, data, count in
                    Unmanaged<DirectTLS>.fromOpaque(ctx!).takeUnretainedValue().output.append(data!, count: count)
                }, { ctx, data, count in
                    Unmanaged<DirectTLS>.fromOpaque(ctx!).takeUnretainedValue().decoded.append(data!, count: count)
                }, Unmanaged.passUnretained(self).toOpaque())
            }
        }
        guard context != nil else { throw Failure.tls }
    }

    deinit { if let context { tr_tls_free(context) } }

    func feed(_ data: Data) throws -> (Data, Data, Bool) {
        defer { decoded = Data(); output = Data() }
        let rc = data.withUnsafeBytes { tr_tls_feed(context, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
        guard rc >= 0 else { throw Failure.tls }
        return (decoded, output, rc == 1)
    }

    func encode(_ data: Data?) throws -> Data {
        defer { output = Data() }
        let rc = data?.withUnsafeBytes { tr_tls_send(context, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
            ?? tr_tls_close(context)
        guard rc == 0 else { throw Failure.tls }
        return output
    }
}
