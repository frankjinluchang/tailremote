import CryptoKit
import Darwin
import Foundation
import Security
import XCTest
@testable import TailRemote

final class DirectTLSIdentityTests: XCTestCase {
    private static let vectorNow = Date(timeIntervalSince1970: 1_798_525_367)
    private static let fixtureBase64 = [
        "MIICEzCCAbqgAwIBAgIUe7cTjlOFzdtfXvfUGi8eatkM/sQwCgYIKoZIzj0EAwIwNjETMBEGA1UECgwKVGFpbFJlbW90ZTEfMB0GA1UEAwwWVGFpbFJlbW90ZSB2ZWN0b3ItaG9zdDAeFw0yNjEyMjkwNjIyNDdaFw0yODAxMzAwNjIyNDda",
        "MDYxEzARBgNVBAoMClRhaWxSZW1vdGUxHzAdBgNVBAMMFlRhaWxSZW1vdGUgdmVjdG9yLWhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARcAmNi+8Pr2rzXlpAmGpdbMgwcRQ/t/Y//7Q4XyHwAmg6ud49fihyMZFOXHmok/6zLCZOv",
        "FCRNmNsslK6nN0dSo4GlMIGiMB0GA1UdDgQWBBTvui+n8K1tf/otZgSPD1AXWqYgnTAfBgNVHSMEGDAWgBTvui+n8K1tf/otZgSPD1AXWqYgnTAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAt",
        "BgNVHREEJjAkgglsb2NhbGhvc3SCC3ZlY3Rvci1ob3N0hwR/AAABhwTAAAIKMAoGCCqGSM49BAMCA0cAMEQCICqTzD6CT0OsdSlhMuyol12EENiaak7lK0emtm6oCLj3AiA934frtUwJnIKWOx2EV1QtzUVbR8eRcgxrlwKizZZaGQ=="
    ].joined()
    private static let fixtureSHA = "3f1fd4b34fbcead61565bd9c67fffc84da3476e9d7dcc9b6688ce100cd8e9b41"
    private static let fixtureDisplay = "3F:1F:D4:B3:4F:BC:EA:D6:15:65:BD:9C:67:FF:FC:84:DA:34:76:E9:D7:DC:C9:B6:68:8C:E1:00:CD:8E:9B:41"

    private var root: URL!

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("TailRemote-tls-identity-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let root {
            try? FileManager.default.removeItem(at: root)
        }
        root = nil
    }

    // MARK: - Helpers

    private func makeWorkDir() -> URL {
        root.appendingPathComponent("case-\(UUID().uuidString)", isDirectory: true)
    }

    private func makeIdentity(
        in directory: URL,
        deviceID: String = "device-vector-0001",
        dnsNames: [String] = ["localhost", "vector-host"],
        ipAddresses: [String] = ["127.0.0.1", "192.0.2.10"],
        now: Date = DirectTLSIdentityTests.vectorNow
    ) throws -> HostTLSIdentity {
        try HostTLSIdentity.ensure(
            directory: directory,
            deviceID: deviceID,
            dnsNames: dnsNames,
            ipAddresses: ipAddresses,
            hostName: "vector-host",
            now: now
        )
    }

    private func fixtureDER() throws -> Data {
        try XCTUnwrap(Data(base64Encoded: Self.fixtureBase64))
    }

    private func mode(_ url: URL) throws -> mode_t {
        var status = stat()
        let result = Darwin.lstat(url.path, &status)
        XCTAssertEqual(result, 0, "lstat failed for \(url.path)")
        return status.st_mode & 0o777
    }

    private func contains(_ haystack: Data, _ needle: [UInt8]) -> Bool {
        haystack.range(of: Data(needle)) != nil
    }

    private func externalRepresentation(_ key: SecKey) -> Data? {
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(key, &error) else { return nil }
        return data as Data
    }

    private func parseJSON(_ data: Data) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    // MARK: - Vectors and policy

    func testFingerprintShortCodeAndURLVectors() throws {
        let fixture = try fixtureDER()
        let fixtureDigest = Data(SHA256.hash(data: fixture))
        XCTAssertEqual(fixture.count, 535)
        XCTAssertEqual(fixtureDigest.count, 32)
        XCTAssertEqual(HostTLSFingerprint.sha256Hex(fixture), Self.fixtureSHA)
        XCTAssertEqual(HostTLSFingerprint.display(Self.fixtureSHA), Self.fixtureDisplay)
        XCTAssertEqual(HostTLSFingerprint.shortCode(fromSHA256Hex: Self.fixtureSHA), "7WFX-9CTF")
        XCTAssertEqual(HostTLSFingerprint.shortCode(fromDigest: fixtureDigest), "7WFX-9CTF")
        XCTAssertEqual(HostTLSFingerprint.decodeHex(Self.fixtureSHA), fixtureDigest)
        XCTAssertEqual(HostTLSFingerprint.normalizeSHA256(Self.fixtureSHA.uppercased()), Self.fixtureSHA)
        XCTAssertNil(HostTLSFingerprint.normalizeSHA256(String(repeating: "g", count: 64)))
        XCTAssertNil(HostTLSFingerprint.shortCode(fromDigestHex: "abcd"))

        let algorithmVectors = [
            ("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "WERC-8GMR"),
            ("TailRemote TLS", "75ab9e768856cb273e61ac7ab2a1e647a8153d6e055330e88a5e226660e35148", "EPNS-WXM8"),
            ("tailremote.example", "aaed2233cab90f081b012e9138b55bca352134f420f37eb7b1255d9757e34cf9", "NBPJ-4CYA")
        ]
        for (input, expectedDigest, expectedCode) in algorithmVectors {
            let digest = HostTLSFingerprint.sha256Hex(Data(input.utf8))
            XCTAssertEqual(digest, expectedDigest)
            XCTAssertEqual(
                HostTLSFingerprint.shortCode(fromSHA256Hex: expectedDigest),
                expectedCode,
                input
            )
        }

        XCTAssertEqual(HostTLSFingerprint.display("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
                       "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF")

        let hash = Self.fixtureSHA
        XCTAssertEqual(
            DirectNetwork.baseURL(ip: "192.0.2.10", port: 7444, certSHA256: hash),
            "https://192.0.2.10:7444/#cert=\(hash)"
        )
        XCTAssertEqual(
            DirectNetwork.baseURL(ip: "192.0.2.10", port: 7444, certSHA256: nil),
            "https://192.0.2.10:7444/"
        )
        XCTAssertEqual(DirectNetwork.certFragment(nil), "")
        XCTAssertEqual(DirectNetwork.certFragment(hash.uppercased()), "#cert=\(hash)")
    }

    func testSANPolicyDeduplicationCapsAndHash() throws {
        let dnsInput = [
            "localhost", "LOCALHOST.", "Mac.Local", "mac.local.", "bad name", "",
            "bad..name", "-bad", "bad-", "a", "b", "c", "d", "e", "f", "g"
        ]
        let normalizedDNS = HostTLSPolicy.normalizeDNSNames(dnsInput)
        XCTAssertEqual(normalizedDNS, ["localhost", "mac.local", "a", "b", "c", "d", "e", "f"])
        XCTAssertEqual(normalizedDNS.count, HostTLSPolicy.maxDNSNames)

        let ipInput = [
            "127.0.0.1", "127.000.000.001", "192.168.001.010", "999.1.1.1", "1.2.3",
            " 10.0.0.1 ", "10.0.0.1", "169.254.1.2"
        ]
        XCTAssertEqual(
            HostTLSPolicy.normalizeIPv4Addresses(ipInput),
            ["127.0.0.1", "192.168.1.10", "10.0.0.1", "169.254.1.2"]
        )
        let manyIPs = (0..<20).map { "10.0.\($0).1" }
        XCTAssertEqual(HostTLSPolicy.normalizeIPv4Addresses(manyIPs).count, HostTLSPolicy.maxIPAddresses)

        XCTAssertEqual(
            HostTLSPolicy.directDNSNames(hostName: "MacBook-Pro.local", tailscaleHostname: "macbook.tail1234.ts.net"),
            ["localhost", "macbook-pro.local", "macbook.tail1234.ts.net"]
        )
        XCTAssertEqual(
            HostTLSPolicy.directDNSNames(hostName: "MacBook-Pro", tailscaleHostname: nil),
            ["localhost", "macbook-pro", "macbook-pro.local"]
        )
        XCTAssertEqual(
            HostTLSPolicy.directDNSNames(hostName: "localhost", tailscaleHostname: nil),
            ["localhost"]
        )
        XCTAssertEqual(
            HostTLSPolicy.directDNSNames(hostName: "mac.example.com", tailscaleHostname: nil),
            ["localhost", "mac.example.com"]
        )
        XCTAssertEqual(
            HostTLSPolicy.directDNSNames(hostName: "192.168.1.10", tailscaleHostname: "100.64.0.10"),
            ["localhost"]
        )

        let addresses = HostTLSPolicy.directIPv4Addresses()
        XCTAssertTrue(addresses.contains("127.0.0.1"))
        for iface in DirectNetwork.interfaces().prefix(HostTLSPolicy.maxIPAddresses - 1) {
            XCTAssertTrue(addresses.contains(iface.address), iface.address)
        }
        XCTAssertLessThanOrEqual(addresses.count, HostTLSPolicy.maxIPAddresses)

        let first = HostTLSPolicy.canonicalSANHash(
            dnsNames: ["b", "a"],
            ipAddresses: ["192.0.2.10", "127.0.0.1"]
        )
        let second = HostTLSPolicy.canonicalSANHash(
            dnsNames: ["A", "b", "a"],
            ipAddresses: ["127.000.000.001", "192.0.2.10"]
        )
        XCTAssertEqual(first, second)
    }

    // MARK: - Generated certificate and storage

    func testGeneratedIdentityProfileStorageAndReload() throws {
        let dir = makeWorkDir()
        let identity = try makeIdentity(in: dir)

        XCTAssertEqual(identity.directory.standardizedFileURL, dir.standardizedFileURL)
        XCTAssertEqual(identity.dnsNames, ["localhost", "vector-host"])
        XCTAssertEqual(identity.ipAddresses, ["127.0.0.1", "192.0.2.10"])
        XCTAssertEqual(identity.sanHash, HostTLSPolicy.canonicalSANHash(
            dnsNames: ["localhost", "vector-host"],
            ipAddresses: ["127.0.0.1", "192.0.2.10"]
        ))
        XCTAssertEqual(identity.notAfter.timeIntervalSince1970,
                       Self.vectorNow.addingTimeInterval(397 * 86_400).timeIntervalSince1970,
                       accuracy: 0.001)
        XCTAssertEqual(identity.notAfterISO8601, "2028-01-30T06:22:47Z")
        XCTAssertEqual(identity.subject, "O=TailRemote, CN=TailRemote vector-host")
        XCTAssertEqual(identity.sha256, HostTLSFingerprint.sha256Hex(identity.certDER))
        XCTAssertEqual(identity.shortCode, HostTLSFingerprint.shortCode(fromSHA256Hex: identity.sha256))
        XCTAssertEqual(identity.keyX963.count, 97)
        XCTAssertEqual(identity.certDER.first, 0x30)

        let der = identity.certDER
        XCTAssertTrue(contains(der, [0xA0, 0x03, 0x02, 0x01, 0x02]), "v3 version")
        let versionRange = try XCTUnwrap(der.range(of: Data([0xA0, 0x03, 0x02, 0x01, 0x02])))
        let serialTagOffset = versionRange.upperBound
        XCTAssertEqual(der[serialTagOffset], 0x02, "serial INTEGER")
        XCTAssertEqual(der[der.index(after: serialTagOffset)], 0x10, "16-byte serial")
        let serialFirstByte = der[der.index(serialTagOffset, offsetBy: 2)]
        XCTAssertGreaterThan(serialFirstByte, 0)
        XCTAssertLessThan(serialFirstByte, 0x80, "positive serial without a negative sign")
        XCTAssertTrue(contains(der, [0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00]),
                      "critical BasicConstraints CA:FALSE")
        XCTAssertTrue(contains(der, [0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80]),
                      "critical KeyUsage digitalSignature")
        XCTAssertTrue(contains(der, [0x06, 0x03, 0x55, 0x1D, 0x25, 0x04, 0x0C, 0x30, 0x0A, 0x06, 0x08,
                                      0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
                      "noncritical EKU serverAuth")
        XCTAssertFalse(contains(der, [0x06, 0x03, 0x55, 0x1D, 0x0E]), "no subject key identifier")
        XCTAssertFalse(contains(der, [0x06, 0x03, 0x55, 0x1D, 0x23]), "no authority key identifier")
        XCTAssertTrue(contains(der, [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]), "ecdsa-with-SHA256")
        XCTAssertTrue(contains(der, [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]), "id-ecPublicKey")
        XCTAssertTrue(contains(der, [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]), "prime256v1")
        XCTAssertTrue(contains(der, [0x82, 0x09] + Array("localhost".utf8)))
        XCTAssertTrue(contains(der, [0x82, 0x0B] + Array("vector-host".utf8)))
        XCTAssertTrue(contains(der, [0x87, 0x04, 0x7F, 0x00, 0x00, 0x01]))
        XCTAssertTrue(contains(der, [0x87, 0x04, 0xC0, 0x00, 0x02, 0x0A]))
        XCTAssertTrue(contains(der, [0x17, 0x0D] + Array("261229052247Z".utf8)), "notBefore now - 1h")
        XCTAssertTrue(contains(der, [0x17, 0x0D] + Array("280130062247Z".utf8)), "notAfter now + 397d")
        XCTAssertTrue(contains(der, Array("TailRemote".utf8)))
        XCTAssertTrue(contains(der, Array("TailRemote vector-host".utf8)))

        // RFC 5280 TBSCertificate order: issuer, validity, subject.
        let issuerName = try XCTUnwrap(der.range(of: Data("TailRemote vector-host".utf8)))
        let subjectName = try XCTUnwrap(
            der.range(of: Data("TailRemote vector-host".utf8), options: .backwards)
        )
        let validityRange = try XCTUnwrap(der.range(of: Data("261229052247Z".utf8)))
        XCTAssertLessThan(issuerName.lowerBound, validityRange.lowerBound, "issuer precedes validity")
        XCTAssertLessThan(validityRange.lowerBound, subjectName.lowerBound, "validity precedes subject")

        let certificate = try XCTUnwrap(SecCertificateCreateWithData(nil, der as CFData))
        let certKey = try XCTUnwrap(SecCertificateCopyKey(certificate))
        let certPublic = try XCTUnwrap(externalRepresentation(certKey))
        let keyAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 256
        ]
        var keyError: Unmanaged<CFError>?
        let privateKey = try XCTUnwrap(SecKeyCreateWithData(
            identity.keyX963 as CFData,
            keyAttrs as CFDictionary,
            &keyError
        ))
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(privateKey))
        XCTAssertEqual(try XCTUnwrap(externalRepresentation(publicKey)), certPublic)
        XCTAssertEqual(certPublic.count, 65)
        XCTAssertEqual(certPublic.first, 0x04)

        let pemLines = identity.certPEM.split(separator: "\n").map(String.init)
        XCTAssertEqual(pemLines.first, "-----BEGIN CERTIFICATE-----")
        XCTAssertEqual(pemLines.last, "-----END CERTIFICATE-----")
        XCTAssertEqual(
            Data(base64Encoded: pemLines.dropFirst().dropLast().joined()),
            der
        )

        XCTAssertEqual(try mode(dir), 0o700)
        XCTAssertEqual(try mode(identity.certURL), 0o600)
        XCTAssertEqual(try mode(identity.keyURL), 0o600)
        XCTAssertEqual(try mode(identity.metaURL), 0o600)
        let names = Set(try FileManager.default.contentsOfDirectory(atPath: dir.path))
        XCTAssertEqual(names, Set(["cert.der", "key.x963", "meta.json"]))
        XCTAssertEqual(try Data(contentsOf: identity.metaURL).count > 0, true)

        let metaData = try Data(contentsOf: identity.metaURL)
        let meta = try parseJSON(metaData)
        XCTAssertEqual(meta["device_id"] as? String, "device-vector-0001")
        XCTAssertEqual(meta["san_hash"] as? String, identity.sanHash)
        let metaNotAfter = try XCTUnwrap(meta["not_after"] as? NSNumber).doubleValue
        XCTAssertEqual(metaNotAfter,
                       Self.vectorNow.addingTimeInterval(397 * 86_400).timeIntervalSince1970,
                       accuracy: 0.001)
        XCTAssertEqual(
            meta["not_after"] as? Int,
            Int(Self.vectorNow.timeIntervalSince1970) + 397 * 86_400
        )

        let reloaded = try makeIdentity(in: dir)
        XCTAssertEqual(reloaded.sha256, identity.sha256)
        XCTAssertEqual(reloaded.certDER, identity.certDER)
        XCTAssertEqual(reloaded.keyX963, identity.keyX963)

        let rotated = try HostTLSIdentity.rotate(
            directory: dir,
            deviceID: "device-vector-0001",
            dnsNames: ["localhost", "vector-host"],
            ipAddresses: ["127.0.0.1", "192.0.2.10"],
            hostName: "vector-host",
            now: Self.vectorNow
        )
        XCTAssertNotEqual(rotated.sha256, identity.sha256)
        XCTAssertNotEqual(rotated.certDER, identity.certDER)
        XCTAssertNotEqual(rotated.keyX963, identity.keyX963)
        XCTAssertEqual(try Data(contentsOf: identity.certURL), rotated.certDER)
        XCTAssertEqual(try Data(contentsOf: identity.keyURL), rotated.keyX963)
        XCTAssertEqual(try makeIdentity(in: dir).sha256, rotated.sha256)
    }

    func testRotationTriggersDeviceIDSANExpiryPermissionsAndCorruption() throws {
        let fixture = try fixtureDER()

        do {
            let dir = makeWorkDir()
            let base = try makeIdentity(in: dir)
            let rotated = try makeIdentity(in: dir, deviceID: "device-other-0002")
            XCTAssertNotEqual(rotated.sha256, base.sha256)
            let meta = try parseJSON(try Data(contentsOf: rotated.metaURL))
            XCTAssertEqual(meta["device_id"] as? String, "device-other-0002")
        }

        do {
            let dir = makeWorkDir()
            let base = try makeIdentity(in: dir)
            let rotated = try makeIdentity(in: dir, dnsNames: ["localhost", "vector-host", "extra-host"])
            XCTAssertNotEqual(rotated.sha256, base.sha256)
            XCTAssertEqual(rotated.dnsNames, ["localhost", "vector-host", "extra-host"])
        }

        do {
            let dir = makeWorkDir()
            let base = try makeIdentity(in: dir)
            let later = Self.vectorNow.addingTimeInterval(368 * 86_400)
            let rotated = try makeIdentity(in: dir, now: later)
            XCTAssertNotEqual(rotated.sha256, base.sha256)
            XCTAssertEqual(rotated.notAfter.timeIntervalSince1970,
                           later.addingTimeInterval(397 * 86_400).timeIntervalSince1970,
                           accuracy: 0.001)
        }

        do {
            let dir = makeWorkDir()
            let base = try makeIdentity(in: dir)
            XCTAssertEqual(chmod(base.keyURL.path, 0o644), 0)
            let rotated = try makeIdentity(in: dir)
            XCTAssertNotEqual(rotated.sha256, base.sha256)
            XCTAssertNotEqual(rotated.keyX963, base.keyX963)
            XCTAssertEqual(try mode(rotated.keyURL), 0o600)
        }

        do {
            let dir = makeWorkDir()
            let base = try makeIdentity(in: dir)
            XCTAssertEqual(chmod(base.certURL.path, 0o640), 0)
            let rotated = try makeIdentity(in: dir)
            XCTAssertNotEqual(rotated.sha256, base.sha256)
            XCTAssertEqual(try mode(rotated.certURL), 0o600)
        }

        do {
            let dir = makeWorkDir()
            let base = try makeIdentity(in: dir)
            XCTAssertEqual(chmod(dir.path, 0o755), 0)
            let rotated = try makeIdentity(in: dir)
            XCTAssertNotEqual(rotated.sha256, base.sha256)
            XCTAssertEqual(try mode(dir), 0o700)
        }

        do {
            let dir = makeWorkDir()
            let base = try makeIdentity(in: dir)
            try writeAtomicPrivateFile(Data("{}".utf8), to: base.metaURL)
            let rotated = try makeIdentity(in: dir)
            XCTAssertNotEqual(rotated.sha256, base.sha256)
            let meta = try parseJSON(try Data(contentsOf: rotated.metaURL))
            XCTAssertEqual(meta["device_id"] as? String, "device-vector-0001")
        }

        do {
            let dir = makeWorkDir()
            let base = try makeIdentity(in: dir)
            try writeAtomicPrivateFile(fixture, to: base.certURL)
            let rotated = try makeIdentity(in: dir)
            XCTAssertNotEqual(rotated.sha256, base.sha256)
            XCTAssertNotEqual(rotated.sha256, Self.fixtureSHA)
            XCTAssertNotEqual(rotated.certDER, fixture)
        }
    }

    func testInvalidHostIDAndDirectoryFailures() throws {
        XCTAssertThrowsError(try HostTLSIdentity.ensure(
            directory: makeWorkDir(),
            deviceID: "   ",
            dnsNames: ["localhost"],
            ipAddresses: ["127.0.0.1"],
            hostName: "vector-host",
            now: Self.vectorNow
        )) { error in
            XCTAssertEqual(error as? HostTLSError, HostTLSError.missingHostID)
        }

        let blocker = root.appendingPathComponent("blocker-\(UUID().uuidString)")
        try Data("not a directory".utf8).write(to: blocker)
        XCTAssertThrowsError(try makeIdentity(in: blocker)) { error in
            XCTAssertEqual(error as? HostTLSError, HostTLSError.invalidDirectory(blocker.path))
        }

        let target = makeWorkDir()
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
        let link = root.appendingPathComponent("link-\(UUID().uuidString)")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
        XCTAssertThrowsError(try makeIdentity(in: link)) { error in
            XCTAssertEqual(error as? HostTLSError, HostTLSError.invalidDirectory(link.path))
        }
    }

    // MARK: - Host status and local-only TLS API

    @MainActor
    func testStatusTLSPayloadAndLocalOnlyTLSAPI() async throws {
        let dir = makeWorkDir()
        let settings = root.appendingPathComponent("settings-\(UUID().uuidString).json")
        let store = makeTestAccessStore(in: root)
        let approved = try await addTestApprovedDevice(to: store, label: "TLS Identity Browser")
        let host = HostController(accessStore: store, tlsDirectory: dir, settingsURL: settings)
        host.directConfig = DirectNetworkConfig(enabled: true, port: 7444)
        host.access = TSAccess(
            url: URL(string: "https://mac.ts.net:7443")!,
            addresses: ["100.64.0.10"],
            peers: []
        )
        let identity = try host.prepareDirectTLS()
        XCTAssertTrue(identity.dnsNames.contains("mac.ts.net"), "Tailscale MagicDNS SAN")
        host.installDirectTLS(identity)

        let directRequest = HostRequest(
            method: "GET",
            path: "/api/status",
            body: Data(),
            local: false,
            direct: true,
            clientIP: "192.168.1.50",
            hostHeader: "192.168.1.10:7444",
            deviceID: approved.device.id
        )
        let directResponse = await host.handle(directRequest)
        XCTAssertEqual(directResponse.status, 200)
        let directJSON = try parseJSON(directResponse.body)
        let directTLS = try XCTUnwrap(directJSON["tls"] as? [String: Any])
        XCTAssertEqual(directTLS["transport"] as? String, "https-direct")
        XCTAssertEqual(directTLS["selfSigned"] as? Bool, true)
        XCTAssertEqual(directTLS["certSha256"] as? String, identity.sha256)
        XCTAssertEqual(directTLS["sha256"] as? String, identity.sha256)
        XCTAssertEqual(directTLS["sha256Display"] as? String, identity.sha256Display)
        XCTAssertEqual(directTLS["shortCode"] as? String, identity.shortCode)
        XCTAssertEqual(directTLS["notAfter"] as? String, identity.notAfterISO8601)
        XCTAssertEqual(directTLS["subject"] as? String, identity.subject)
        XCTAssertEqual(directTLS["issuer"] as? String, identity.subject)
        for key in ["certPem", "certPath", "key", "privateKey"] {
            XCTAssertNil(directTLS[key], "\(key) must not be in status")
        }
        XCTAssertEqual(directJSON["sameDevice"] as? Bool, false)
        let directPayload = try XCTUnwrap(directJSON["direct"] as? [String: Any])
        XCTAssertNil(directPayload["token"])
        XCTAssertNil(directPayload["urls"])
        let directListTLS = try XCTUnwrap(directPayload["tls"] as? [String: Any])
        XCTAssertEqual(directListTLS["certSha256"] as? String, identity.sha256)
        let directAddresses = directPayload["addresses"] as? [[String: Any]] ?? []
        for row in directAddresses {
            let url = try XCTUnwrap(row["url"] as? String)
            XCTAssertTrue(url.hasPrefix("https://"))
            XCTAssertTrue(url.hasSuffix("#cert=\(identity.sha256)"))
        }

        let localRequest = HostRequest(
            method: "GET",
            path: "/api/status",
            body: Data(),
            local: true,
            direct: false,
            clientIP: "127.0.0.1",
            hostHeader: "127.0.0.1:17581"
        )
        let localResponse = await host.handle(localRequest)
        XCTAssertEqual(localResponse.status, 200)
        let localJSON = try parseJSON(localResponse.body)
        let localTLS = try XCTUnwrap(localJSON["tls"] as? [String: Any])
        XCTAssertEqual(localTLS["transport"] as? String, "http-loopback")
        XCTAssertEqual(localTLS["selfSigned"] as? Bool, false)
        XCTAssertNil(localTLS["certSha256"])
        XCTAssertNil(localTLS["sha256"])
        XCTAssertNil(localTLS["shortCode"])
        let localDirect = try XCTUnwrap(localJSON["direct"] as? [String: Any])
        XCTAssertNil(localDirect["token"])
        XCTAssertEqual(localDirect["approvalRequired"] as? Bool, true)
        XCTAssertEqual(try XCTUnwrap(localDirect["tls"] as? [String: Any])["certSha256"] as? String, identity.sha256)

        let serveRequest = HostRequest(
            method: "GET",
            path: "/api/status",
            body: Data(),
            local: false,
            direct: false,
            clientIP: "100.64.0.9",
            hostHeader: "mac.ts.net:7443"
        )
        let serveResponse = await host.handle(serveRequest)
        XCTAssertEqual(serveResponse.status, 200)
        let serveJSON = try parseJSON(serveResponse.body)
        let serveTLS = try XCTUnwrap(serveJSON["tls"] as? [String: Any])
        XCTAssertEqual(serveTLS["transport"] as? String, "https-serve")
        XCTAssertEqual(serveTLS["selfSigned"] as? Bool, false)
        XCTAssertNil(serveTLS["certSha256"])

        let exportRequest = HostRequest(
            method: "GET",
            path: "/api/tls",
            body: Data(),
            local: true,
            direct: false,
            clientIP: "127.0.0.1",
            hostHeader: "127.0.0.1:17581"
        )
        let exportResponse = await host.handle(exportRequest)
        XCTAssertEqual(exportResponse.status, 200)
        let exportJSON = try parseJSON(exportResponse.body)
        XCTAssertEqual(try XCTUnwrap(exportJSON["tls"] as? [String: Any])["certSha256"] as? String, identity.sha256)
        XCTAssertEqual(exportJSON["certPem"] as? String, identity.certPEM)
        XCTAssertEqual(exportJSON["certPath"] as? String, identity.certURL.path)
        XCTAssertFalse(String(decoding: exportResponse.body, as: UTF8.self).contains("key.x963"))

        let serveExport = await host.handle(HostRequest(
            method: "GET",
            path: "/api/tls",
            body: Data(),
            local: false,
            direct: false,
            clientIP: "100.64.0.9",
            hostHeader: "mac.ts.net:7443"
        ))
        XCTAssertEqual(serveExport.status, 403)

        let directExport = await host.handle(HostRequest(
            method: "GET",
            path: "/api/tls",
            body: Data(),
            local: false,
            direct: true,
            clientIP: "192.168.1.50",
            hostHeader: "192.168.1.10:7444",
            deviceID: approved.device.id
        ))
        XCTAssertEqual(directExport.status, 403)

        let directLocalExport = await host.handle(HostRequest(
            method: "GET",
            path: "/api/tls",
            body: Data(),
            local: true,
            direct: true,
            clientIP: "127.0.0.1",
            hostHeader: "127.0.0.1:17581"
        ))
        XCTAssertEqual(directLocalExport.status, 403)

        let rotateRequest = HostRequest(
            method: "POST",
            path: "/api/tls/rotate",
            body: Data(),
            local: true,
            direct: false,
            clientIP: "127.0.0.1",
            hostHeader: "127.0.0.1:17581"
        )
        let rotateResponse = await host.handle(rotateRequest)
        XCTAssertEqual(rotateResponse.status, 200)
        let rotateJSON = try parseJSON(rotateResponse.body)
        XCTAssertEqual(rotateJSON["rotated"] as? Bool, true)
        let rotatedIdentity = try XCTUnwrap(host.directTLS)
        XCTAssertNotEqual(rotatedIdentity.sha256, identity.sha256)
        XCTAssertEqual(try XCTUnwrap(rotateJSON["tls"] as? [String: Any])["certSha256"] as? String,
                       rotatedIdentity.sha256)
        XCTAssertEqual(rotateJSON["certPem"] as? String, rotatedIdentity.certPEM)
        XCTAssertEqual(rotateJSON["certPath"] as? String, rotatedIdentity.certURL.path)
        XCTAssertTrue(host.directTLSRotationNotice)
        XCTAssertNil(host.directError)

        let serveRotate = await host.handle(HostRequest(
            method: "POST",
            path: "/api/tls/rotate",
            body: Data(),
            local: false,
            direct: false,
            clientIP: "100.64.0.9",
            hostHeader: "mac.ts.net:7443"
        ))
        XCTAssertEqual(serveRotate.status, 403)

        let directRotate = await host.handle(HostRequest(
            method: "POST",
            path: "/api/tls/rotate",
            body: Data(),
            local: false,
            direct: true,
            clientIP: "192.168.1.50",
            hostHeader: "192.168.1.10:7444",
            deviceID: approved.device.id
        ))
        XCTAssertEqual(directRotate.status, 403)

        let afterRotate = await host.handle(directRequest)
        XCTAssertEqual(afterRotate.status, 200)
        let afterTLS = try XCTUnwrap(try parseJSON(afterRotate.body)["tls"] as? [String: Any])
        XCTAssertEqual(afterTLS["certSha256"] as? String, rotatedIdentity.sha256)

        let disabledHost = HostController(
            tlsDirectory: makeWorkDir(),
            settingsURL: root.appendingPathComponent("disabled-\(UUID().uuidString).json")
        )
        disabledHost.directConfig = DirectNetworkConfig(enabled: false, port: 7444)
        let disabledResponse = await disabledHost.handle(exportRequest)
        XCTAssertEqual(disabledResponse.status, 409)
        let disabledRotate = await disabledHost.handle(rotateRequest)
        XCTAssertEqual(disabledRotate.status, 409)
    }
}
