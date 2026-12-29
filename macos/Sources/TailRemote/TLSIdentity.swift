import CryptoKit
import Darwin
import Foundation
import Security

// MARK: - Fingerprints

enum HostTLSFingerprint {
    static let shortAlphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func sha256Hex(_ string: String) -> String {
        sha256Hex(Data(string.utf8))
    }

    static func normalizeSHA256(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let normalized = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard normalized.utf8.count == 64 else { return nil }
        for byte in normalized.utf8 {
            let ok = (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
            if !ok { return nil }
        }
        return normalized
    }

    static func shortCode(fromDigest digest: Data) -> String? {
        guard digest.count >= 5 else { return nil }
        var value: UInt64 = 0
        for index in 0..<5 {
            value = (value << 8) | UInt64(digest[digest.startIndex + index])
        }
        var chars = ""
        chars.reserveCapacity(8)
        for index in stride(from: 7, through: 0, by: -1) {
            let shift = UInt64(index * 5)
            chars.append(shortAlphabet[Int((value >> shift) & 31)])
        }
        return String(chars.prefix(4)) + "-" + String(chars.dropFirst(4))
    }

    static func shortCode(fromDigestHex hex: String) -> String? {
        guard let digest = decodeHex(hex) else { return nil }
        return shortCode(fromDigest: digest)
    }

    static func shortCode(fromSHA256Hex hex: String) -> String? {
        guard let normalized = normalizeSHA256(hex), let digest = decodeHex(normalized) else { return nil }
        return shortCode(fromDigest: digest)
    }

    static func display(_ hex: String) -> String {
        let normalized = normalizeSHA256(hex) ?? hex.lowercased()
        var pairs: [String] = []
        pairs.reserveCapacity(normalized.count / 2)
        var index = normalized.startIndex
        while index < normalized.endIndex {
            let next = normalized.index(index, offsetBy: 2, limitedBy: normalized.endIndex) ?? normalized.endIndex
            pairs.append(String(normalized[index..<next]).uppercased())
            index = next
        }
        return pairs.joined(separator: ":")
    }

    static func decodeHex(_ raw: String) -> Data? {
        let chars = Array(raw.utf8)
        guard chars.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(chars.count / 2)
        var index = 0
        while index < chars.count {
            guard let high = hexNibble(chars[index]), let low = hexNibble(chars[index + 1]) else {
                return nil
            }
            bytes.append((high << 4) | low)
            index += 2
        }
        return Data(bytes)
    }

    private static func hexNibble(_ byte: UInt8) -> UInt8? {
        if byte >= 0x30 && byte <= 0x39 { return byte - 0x30 }
        if byte >= 0x61 && byte <= 0x66 { return byte - 0x61 + 10 }
        if byte >= 0x41 && byte <= 0x46 { return byte - 0x41 + 10 }
        return nil
    }
}

// MARK: - SAN policy

enum HostTLSPolicy {
    static let maxIPAddresses = 16
    static let maxDNSNames = 8

    static func directIPv4Addresses() -> [String] {
        var candidates = ["127.0.0.1"]
        candidates.append(contentsOf: DirectNetwork.interfaces().map(\.address))
        return normalizeIPv4Addresses(candidates)
    }

    static func directDNSNames(
        hostName: String = ProcessInfo.processInfo.hostName,
        tailscaleHostname: String? = nil
    ) -> [String] {
        let base = normalizeDNSName(hostName)
        var candidates = ["localhost"]
        if !base.isEmpty, canonicalIPv4(base) == nil {
            candidates.append(base)
            if base != "localhost", !base.contains("."), !base.hasSuffix(".local") {
                candidates.append(base + ".local")
            }
        }
        if let tailscaleHostname, !tailscaleHostname.isEmpty,
           canonicalIPv4(normalizeDNSName(tailscaleHostname)) == nil {
            candidates.append(tailscaleHostname)
        }
        return normalizeDNSNames(candidates)
    }

    static func normalizeDNSNames(_ raw: [String]) -> [String] {
        var result: [String] = []
        for entry in raw {
            let name = normalizedDNSName(entry)
            guard !name.isEmpty, !result.contains(name) else { continue }
            result.append(name)
            if result.count >= maxDNSNames { break }
        }
        return result
    }

    static func normalizeIPv4Addresses(_ raw: [String]) -> [String] {
        var result: [String] = []
        for entry in raw {
            guard let address = canonicalIPv4(entry), !result.contains(address) else { continue }
            result.append(address)
            if result.count >= maxIPAddresses { break }
        }
        return result
    }

    static func canonicalSANHash(dnsNames: [String], ipAddresses: [String]) -> String {
        let dns = Array(Set(normalizeDNSNames(dnsNames))).sorted()
        let ips = Array(Set(normalizeIPv4Addresses(ipAddresses))).sorted()
        let material = "dns=" + dns.joined(separator: ",") + "\nip=" + ips.joined(separator: ",")
        return HostTLSFingerprint.sha256Hex(material)
    }

    private static func normalizeDNSName(_ raw: String) -> String {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while value.hasSuffix(".") { value.removeLast() }
        return value
    }

    private static func normalizedDNSName(_ raw: String) -> String {
        let value = normalizeDNSName(raw)
        guard !value.isEmpty, value.utf8.count <= 253 else { return "" }
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty,
              labels.allSatisfy({
                  !$0.isEmpty && $0.count <= 63 && $0.first != "-" && $0.last != "-"
              }) else {
            return ""
        }
        for byte in value.utf8 {
            let ok = (byte >= 0x30 && byte <= 0x39)
                || (byte >= 0x61 && byte <= 0x7A)
                || byte == 0x2D
                || byte == 0x2E
            if !ok { return "" }
        }
        return value
    }

    static func canonicalIPv4(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var numbers: [Int] = []
        for part in parts {
            guard !part.isEmpty,
                  part.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
                  let value = Int(part), (0...255).contains(value) else {
                return nil
            }
            numbers.append(value)
        }
        return numbers.map(String.init).joined(separator: ".")
    }
}

// MARK: - Identity errors

enum HostTLSError: LocalizedError, Equatable, Sendable {
    case missingHostID
    case invalidDirectory(String)
    case fileError(String)
    case keyGeneration(String)
    case certificateCreation(String)

    var errorDescription: String? {
        switch self {
        case .missingHostID:
            return "Could not determine the host device ID for the Direct HTTPS certificate."
        case .invalidDirectory(let path):
            return "The Direct HTTPS certificate directory is not safe to use: \(path)"
        case .fileError(let message):
            return "Could not store the Direct HTTPS certificate: \(message)"
        case .keyGeneration(let message):
            return "Could not generate the Direct HTTPS key: \(message)"
        case .certificateCreation(let message):
            return "Could not create the Direct HTTPS certificate: \(message)"
        }
    }
}

// MARK: - Identity

struct HostTLSIdentity: @unchecked Sendable {
    let directory: URL
    let deviceID: String
    let secIdentity: SecIdentity
    let certDER: Data
    let keyX963: Data
    let dnsNames: [String]
    let ipAddresses: [String]
    let sanHash: String
    let notAfter: Date
    let commonName: String
    let sha256: String
    let shortCode: String

    var certURL: URL { directory.appendingPathComponent("cert.der") }
    var keyURL: URL { directory.appendingPathComponent("key.x963") }
    var metaURL: URL { directory.appendingPathComponent("meta.json") }
    var sha256Display: String { HostTLSFingerprint.display(sha256) }
    var notAfterISO8601: String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        return formatter.string(from: notAfter)
    }
    var subject: String { "O=TailRemote, CN=TailRemote \(commonName)" }
    var certPEM: String {
        let base64 = certDER.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN CERTIFICATE-----\n\(base64)\n-----END CERTIFICATE-----\n"
    }

    // MARK: Load / generate / rotate

    static func ensure(
        directory: URL,
        deviceID: String,
        tailscaleHostname: String? = nil,
        dnsNames: [String]? = nil,
        ipAddresses: [String]? = nil,
        hostName: String = ProcessInfo.processInfo.hostName,
        now: Date = Date(),
        forceRotate: Bool = false
    ) throws -> HostTLSIdentity {
        let resolvedDeviceID = deviceID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !resolvedDeviceID.isEmpty, resolvedDeviceID.utf8.count <= 128,
              !resolvedDeviceID.contains("\n"), !resolvedDeviceID.contains("\r") else {
            throw HostTLSError.missingHostID
        }
        // X.509 validity and meta.json use whole epoch seconds. Normalize once
        // so the first return, later loads, and the certificate all agree.
        let currentTime = Date(
            timeIntervalSince1970: now.timeIntervalSince1970.rounded(.down)
        )
        // The policy always covers local access. Explicit SAN lists are a
        // testing seam and may not drop localhost or 127.0.0.1.
        let rawDNS = dnsNames.map { ["localhost"] + $0 }
            ?? HostTLSPolicy.directDNSNames(tailscaleHostname: tailscaleHostname)
        let rawIPs = ipAddresses.map { ["127.0.0.1"] + $0 }
            ?? HostTLSPolicy.directIPv4Addresses()
        let resolvedDNS = HostTLSPolicy.normalizeDNSNames(rawDNS)
        let resolvedIPs = HostTLSPolicy.normalizeIPv4Addresses(rawIPs)
        let sanHash = HostTLSPolicy.canonicalSANHash(dnsNames: resolvedDNS, ipAddresses: resolvedIPs)
        let commonName = commonNameFor(hostName)

        let unsafeDirectoryPermissions = try prepareDirectory(directory)
        if !forceRotate, !unsafeDirectoryPermissions,
           let existing = try load(
               directory: directory,
               deviceID: resolvedDeviceID,
               dnsNames: resolvedDNS,
               ipAddresses: resolvedIPs,
               sanHash: sanHash,
               commonName: commonName,
               now: currentTime
           ) {
            return existing
        }
        return try generate(
            directory: directory,
            deviceID: resolvedDeviceID,
            dnsNames: resolvedDNS,
            ipAddresses: resolvedIPs,
            sanHash: sanHash,
            commonName: commonName,
            now: currentTime
        )
    }

    /// Explicit rotation: always generates a fresh key and certificate with
    /// the current advertised SAN policy. Identical to `ensure` with
    /// `forceRotate: true`, exposed for callers that don't use the boolean.
    static func rotate(
        directory: URL,
        deviceID: String,
        tailscaleHostname: String? = nil,
        dnsNames: [String]? = nil,
        ipAddresses: [String]? = nil,
        hostName: String = ProcessInfo.processInfo.hostName,
        now: Date = Date()
    ) throws -> HostTLSIdentity {
        try ensure(
            directory: directory,
            deviceID: deviceID,
            tailscaleHostname: tailscaleHostname,
            dnsNames: dnsNames,
            ipAddresses: ipAddresses,
            hostName: hostName,
            now: now,
            forceRotate: true
        )
    }

    private static func load(
        directory: URL,
        deviceID: String,
        dnsNames: [String],
        ipAddresses: [String],
        sanHash: String,
        commonName: String,
        now: Date
    ) throws -> HostTLSIdentity? {
        let certURL = directory.appendingPathComponent("cert.der")
        let keyURL = directory.appendingPathComponent("key.x963")
        let metaURL = directory.appendingPathComponent("meta.json")
        guard let certData = readStrictFile(at: certURL, maxBytes: 64 * 1024),
              let keyData = readStrictFile(at: keyURL, maxBytes: 1024),
              let metaData = readStrictFile(at: metaURL, maxBytes: 8 * 1024),
              keyData.count == 97 else {
            return nil
        }
        guard let meta = parseMeta(metaData),
              meta.deviceID == deviceID,
              meta.sanHash == sanHash,
              meta.notAfter > now.addingTimeInterval(30 * 86_400) else {
            return nil
        }
        guard let certificate = SecCertificateCreateWithData(nil, certData as CFData) else {
            return nil
        }
        let keyAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 256
        ]
        var keyError: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateWithData(
            keyData as CFData,
            keyAttrs as CFDictionary,
            &keyError
        ) else {
            return nil
        }
        guard let certificateKey = SecCertificateCopyKey(certificate),
              let certPublic = try? externalData(certificateKey),
              let publicKey = SecKeyCopyPublicKey(privateKey),
              let privatePublic = try? externalData(publicKey),
              certPublic == privatePublic,
              let identity = SecIdentityCreate(nil, certificate, privateKey) else {
            return nil
        }
        let actualCertData = SecCertificateCopyData(certificate) as Data
        guard actualCertData == certData else { return nil }
        let sha = HostTLSFingerprint.sha256Hex(certData)
        guard let short = HostTLSFingerprint.shortCode(fromSHA256Hex: sha) else { return nil }
        return HostTLSIdentity(
            directory: directory,
            deviceID: deviceID,
            secIdentity: identity,
            certDER: certData,
            keyX963: keyData,
            dnsNames: dnsNames,
            ipAddresses: ipAddresses,
            sanHash: sanHash,
            notAfter: meta.notAfter,
            commonName: commonName,
            sha256: sha,
            shortCode: short
        )
    }

    private static func generate(
        directory: URL,
        deviceID: String,
        dnsNames: [String],
        ipAddresses: [String],
        sanHash: String,
        commonName: String,
        now: Date
    ) throws -> HostTLSIdentity {
        guard let privateKey = createPrivateKey() else {
            throw HostTLSError.keyGeneration("Security framework returned no key.")
        }
        guard let publicKey = SecKeyCopyPublicKey(privateKey),
              let publicData = try? externalData(publicKey),
              publicData.count == 65,
              let privateData = try? externalData(privateKey),
              privateData.count == 97 else {
            throw HostTLSError.keyGeneration("Unexpected P-256 key representation.")
        }
        let notBefore = now.addingTimeInterval(-3600)
        let notAfter = now.addingTimeInterval(397 * 86_400)
        let certificateDER = try makeCertificate(
            privateKey: privateKey,
            publicKeyX963: publicData,
            commonName: commonName,
            dnsNames: dnsNames,
            ipAddresses: ipAddresses,
            notBefore: notBefore,
            notAfter: notAfter
        )
        guard let certificate = SecCertificateCreateWithData(nil, certificateDER as CFData) else {
            throw HostTLSError.certificateCreation("The generated DER was rejected by Security.")
        }
        let verifiedDER = SecCertificateCopyData(certificate) as Data
        guard verifiedDER == certificateDER,
              let certificateKey = SecCertificateCopyKey(certificate),
              let certificatePublic = try? externalData(certificateKey),
              certificatePublic == publicData else {
            throw HostTLSError.certificateCreation("The certificate public key does not match the generated key.")
        }
        guard let identity = SecIdentityCreate(nil, certificate, privateKey) else {
            throw HostTLSError.certificateCreation("Security could not create an identity from the certificate and key.")
        }

        let meta: [String: Any] = [
            "device_id": deviceID,
            "san_hash": sanHash,
            "not_after": Int64(notAfter.timeIntervalSince1970)
        ]
        let metaData: Data
        do {
            metaData = try JSONSerialization.data(withJSONObject: meta, options: [.sortedKeys])
        } catch {
            throw HostTLSError.fileError(error.localizedDescription)
        }
        do {
            try writeAtomicPrivateFile(certificateDER, to: directory.appendingPathComponent("cert.der"))
            try writeAtomicPrivateFile(privateData, to: directory.appendingPathComponent("key.x963"))
            // Metadata is written last so a partial write cannot make new
            // certificate/key material look like a valid old identity.
            try writeAtomicPrivateFile(metaData, to: directory.appendingPathComponent("meta.json"))
        } catch {
            throw HostTLSError.fileError(error.localizedDescription)
        }
        let sha = HostTLSFingerprint.sha256Hex(certificateDER)
        guard let short = HostTLSFingerprint.shortCode(fromSHA256Hex: sha) else {
            throw HostTLSError.certificateCreation("Could not derive the certificate short code.")
        }
        return HostTLSIdentity(
            directory: directory,
            deviceID: deviceID,
            secIdentity: identity,
            certDER: certificateDER,
            keyX963: privateData,
            dnsNames: dnsNames,
            ipAddresses: ipAddresses,
            sanHash: sanHash,
            notAfter: notAfter,
            commonName: commonName,
            sha256: sha,
            shortCode: short
        )
    }

    // MARK: Certificate DER

    private enum OID {
        static let ecdsaWithSHA256: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]
        static let idEcPublicKey: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
        static let prime256v1: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
        static let organization: [UInt8] = [0x55, 0x04, 0x0A]
        static let commonName: [UInt8] = [0x55, 0x04, 0x03]
        static let basicConstraints: [UInt8] = [0x55, 0x1D, 0x13]
        static let keyUsage: [UInt8] = [0x55, 0x1D, 0x0F]
        static let extendedKeyUsage: [UInt8] = [0x55, 0x1D, 0x25]
        static let serverAuth: [UInt8] = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]
        static let subjectAltName: [UInt8] = [0x55, 0x1D, 0x11]
    }

    private static func makeCertificate(
        privateKey: SecKey,
        publicKeyX963: Data,
        commonName: String,
        dnsNames: [String],
        ipAddresses: [String],
        notBefore: Date,
        notAfter: Date
    ) throws -> Data {
        let signatureAlgorithm = HostTLSASN1.sequence([
            HostTLSASN1.oid(OID.ecdsaWithSHA256)
        ])
        let serial = try randomSerial()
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
                    HostTLSASN1.utf8String("TailRemote " + commonName)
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
            HostTLSASN1.bitString(publicKeyX963)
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

        let extensions = HostTLSASN1.sequence([
            extensionElement(oid: OID.basicConstraints, critical: true, derValue: basicConstraints),
            extensionElement(oid: OID.keyUsage, critical: true, derValue: keyUsage),
            extensionElement(oid: OID.extendedKeyUsage, critical: false, derValue: extendedKeyUsage),
            extensionElement(oid: OID.subjectAltName, critical: false, derValue: subjectAltName)
        ])
        let extensionsWrapper = HostTLSASN1.element(tag: 0xA3, extensions)

        // RFC 5280 TBSCertificate order is issuer, validity, subject.
        // This identity is self-signed, so issuer and subject use the same name.
        let issuer = name
        let subject = name
        let tbs = HostTLSASN1.sequence([
            // version [0] EXPLICIT INTEGER 2 (v3)
            HostTLSASN1.element(tag: 0xA0, HostTLSASN1.integer(Data([0x02]))),
            HostTLSASN1.integer(serial),
            signatureAlgorithm,
            issuer,
            validity,
            subject,
            subjectPublicKeyInfo,
            extensionsWrapper
        ])

        var signatureError: Unmanaged<CFError>?
        guard let signatureCF = SecKeyCreateSignature(
            privateKey,
            .ecdsaSignatureMessageX962SHA256,
            tbs as CFData,
            &signatureError
        ) else {
            throw HostTLSError.certificateCreation(securityError(signatureError))
        }
        let signature = signatureCF as Data
        // kSecKeyAlgorithmECDSASignatureMessageX962SHA256 returns the X9.62
        // DER SEQUENCE { r INTEGER, s INTEGER }. Validate the basic shape so
        // malformed output is never embedded in a certificate.
        guard signature.first == 0x30, signature.count > 8 else {
            throw HostTLSError.certificateCreation("Unexpected ECDSA signature encoding.")
        }
        return HostTLSASN1.sequence([
            tbs,
            signatureAlgorithm,
            HostTLSASN1.bitString(signature)
        ])
    }

    private static func extensionElement(oid: [UInt8], critical: Bool, derValue: Data) -> Data {
        var parts: [Data] = [HostTLSASN1.oid(oid)]
        if critical {
            parts.append(HostTLSASN1.booleanTrue)
        }
        parts.append(HostTLSASN1.octetString(derValue))
        return HostTLSASN1.sequence(parts)
    }

    private static func randomSerial() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw HostTLSError.certificateCreation("Could not generate a certificate serial number.")
        }
        bytes[0] &= 0x7F
        if bytes[0] == 0 {
            bytes[0] = 0x01
        }
        return Data(bytes)
    }

    private static func createPrivateKey() -> SecKey? {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrIsPermanent as String: false
        ]
        var error: Unmanaged<CFError>?
        return SecKeyCreateRandomKey(attributes as CFDictionary, &error)
    }

    private static func externalData(_ key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(key, &error) else {
            throw HostTLSError.keyGeneration(securityError(error))
        }
        return data as Data
    }

    private static func securityError(_ error: Unmanaged<CFError>?) -> String {
        guard let error else { return "unknown Security framework error" }
        return (error.takeRetainedValue() as Error).localizedDescription
    }

    private static func commonNameFor(_ hostName: String) -> String {
        let trimmed = hostName.trimmingCharacters(in: .whitespacesAndNewlines)
        let base = trimmed.isEmpty ? "Mac" : trimmed
        let full = "TailRemote " + base
        let prefix = "TailRemote "
        let available = max(0, 64 - prefix.utf8.count)
        return truncateUTF8(base, maxBytes: available)
    }

    private static func truncateUTF8(_ value: String, maxBytes: Int) -> String {
        var output = Data()
        for scalar in value.unicodeScalars {
            let piece = String(scalar).data(using: .utf8) ?? Data()
            guard output.count + piece.count <= maxBytes else { break }
            output.append(piece)
        }
        return String(decoding: output, as: UTF8.self)
    }

    // MARK: Metadata

    private struct Meta {
        let deviceID: String
        let sanHash: String
        let notAfter: Date
    }

    private static func parseMeta(_ data: Data) -> Meta? {
        guard let object = try? JSONSerialization.jsonObject(with: data),
              let root = object as? [String: Any],
              let deviceID = root["device_id"] as? String,
              let sanHash = root["san_hash"] as? String,
              let notAfterNumber = root["not_after"] as? NSNumber else {
            return nil
        }
        let epoch = notAfterNumber.doubleValue
        guard epoch.isFinite else { return nil }
        return Meta(
            deviceID: deviceID,
            sanHash: sanHash,
            notAfter: Date(timeIntervalSince1970: epoch)
        )
    }

    // MARK: Storage hardening

    /// Returns true when an existing private directory had group/other bits
    /// removed. Such a directory is treated like any other bad permission:
    /// the current identity is replaced rather than trusted after the fix.
    private static func prepareDirectory(_ directory: URL) throws -> Bool {
        let uid = geteuid()
        var status = stat()
        let existing = Darwin.lstat(directory.path, &status) == 0
        if !existing {
            do {
                try FileManager.default.createDirectory(
                    at: directory,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
            } catch {
                throw HostTLSError.fileError(error.localizedDescription)
            }
        }
        guard Darwin.lstat(directory.path, &status) == 0,
              (status.st_mode & S_IFMT) == S_IFDIR else {
            throw HostTLSError.invalidDirectory(directory.path)
        }
        if status.st_uid == uid {
            if (status.st_mode & 0o777) != 0o700 {
                guard Darwin.chmod(directory.path, 0o700) == 0 else {
                    throw HostTLSError.fileError(String(cString: strerror(errno)))
                }
                return true
            }
        } else if !(status.st_uid == 0 && (status.st_mode & S_ISVTX) != 0) {
            throw HostTLSError.invalidDirectory(directory.path)
        }
        return false
    }

    private static func readStrictFile(at url: URL, maxBytes: Int) -> Data? {
        let uid = geteuid()
        let directory = url.deletingLastPathComponent()
        var directoryStatus = stat()
        guard Darwin.lstat(directory.path, &directoryStatus) == 0,
              (directoryStatus.st_mode & S_IFMT) == S_IFDIR,
              directoryStatus.st_uid == uid
                || (directoryStatus.st_uid == 0 && (directoryStatus.st_mode & S_ISVTX) != 0) else {
            return nil
        }
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { _ = Darwin.close(fd) }
        var fileStatus = stat()
        guard Darwin.fstat(fd, &fileStatus) == 0,
              (fileStatus.st_mode & S_IFMT) == S_IFREG,
              fileStatus.st_uid == uid,
              (fileStatus.st_mode & 0o077) == 0,
              fileStatus.st_size >= 0,
              fileStatus.st_size <= Int64(maxBytes) else {
            return nil
        }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)
        while true {
            let count = buffer.withUnsafeMutableBytes { raw in
                Darwin.read(fd, raw.baseAddress, raw.count)
            }
            if count < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if count == 0 { break }
            data.append(contentsOf: buffer.prefix(count))
            if data.count > maxBytes { return nil }
        }
        return data
    }
}

private enum HostTLSIPv4 {
    static func bytes(_ canonical: String) -> [UInt8]? {
        let parts = canonical.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var output: [UInt8] = []
        for part in parts {
            guard let value = Int(part), (0...255).contains(value) else { return nil }
            output.append(UInt8(value))
        }
        return output
    }
}

// MARK: - Minimal DER writer

private enum HostTLSASN1 {
    static let booleanTrue = Data([0x01, 0x01, 0xFF])

    static func length(_ count: Int) -> Data {
        guard count >= 0x80 else { return Data([UInt8(count)]) }
        var value = count
        var bytes: [UInt8] = []
        while value > 0 {
            bytes.append(UInt8(value & 0xFF))
            value >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)] + bytes.reversed())
    }

    static func element(tag: UInt8, _ content: Data) -> Data {
        var result = Data([tag])
        result.append(length(content.count))
        result.append(content)
        return result
    }

    static func sequence(_ parts: [Data]) -> Data {
        var content = Data()
        for part in parts { content.append(part) }
        return element(tag: 0x30, content)
    }

    static func set(_ parts: [Data]) -> Data {
        var content = Data()
        for part in parts { content.append(part) }
        return element(tag: 0x31, content)
    }

    static func integer(_ raw: Data) -> Data {
        var bytes = Array(raw)
        while bytes.count > 1 && bytes.first == 0 {
            bytes.removeFirst()
        }
        if bytes.isEmpty {
            bytes = [0]
        }
        if (bytes[0] & 0x80) != 0 {
            bytes.insert(0, at: 0)
        }
        return element(tag: 0x02, Data(bytes))
    }

    static func oid(_ content: [UInt8]) -> Data {
        element(tag: 0x06, Data(content))
    }

    static func bitString(_ bytes: Data, unusedBits: UInt8 = 0) -> Data {
        var content = Data([unusedBits])
        content.append(bytes)
        return element(tag: 0x03, content)
    }

    static func octetString(_ bytes: Data) -> Data {
        element(tag: 0x04, bytes)
    }

    static func utf8String(_ string: String) -> Data {
        element(tag: 0x0C, Data(string.utf8))
    }

    static func validityTime(_ date: Date) -> Data {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let components = calendar.dateComponents(
            [.year, .month, .day, .hour, .minute, .second],
            from: date
        )
        let year = components.year ?? 1970
        let month = components.month ?? 1
        let day = components.day ?? 1
        let hour = components.hour ?? 0
        let minute = components.minute ?? 0
        let second = components.second ?? 0
        if (1950...2049).contains(year) {
            let text = String(
                format: "%02d%02d%02d%02d%02d%02dZ",
                Int32(year % 100), Int32(month), Int32(day),
                Int32(hour), Int32(minute), Int32(second)
            )
            return element(tag: 0x17, Data(text.utf8))
        }
        let text = String(
            format: "%04d%02d%02d%02d%02d%02dZ",
            Int32(year), Int32(month), Int32(day),
            Int32(hour), Int32(minute), Int32(second)
        )
        return element(tag: 0x18, Data(text.utf8))
    }
}
