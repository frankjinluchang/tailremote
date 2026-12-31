import CryptoKit
import Foundation
import Security
import XCTest
@testable import TailRemote

final class DirectTLSIdentityTests: XCTestCase {
    private var root: URL!
    private var settings: URL!

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("TailRemote-tls-identity-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        settings = root.appendingPathComponent("settings.json")
    }

    override func tearDownWithError() throws {
        if let root { try? FileManager.default.removeItem(at: root) }
    }

    private let fixedNow = Date(timeIntervalSince1970: 1_800_000_000)

    func testCertificateHasSANValidityAndStableHostKey() throws {
        let identity = try DirectIdentity(
            settings: settings,
            hostName: "studio-host",
            tailscaleHostname: "mac.tail1234.ts.net",
            now: fixedNow
        )
        XCTAssertEqual(identity.dnsNames, ["localhost", "studio-host", "studio-host.local", "mac.tail1234.ts.net"])
        XCTAssertTrue(identity.ipAddresses.contains("127.0.0.1"))
        XCTAssertEqual(identity.hostKey.count, 43)
        XCTAssertFalse(identity.hostKey.contains("="))
        XCTAssertEqual(identity.certificateFingerprint.count, 64)
        let lifetime = identity.notAfter.timeIntervalSince(fixedNow)
        XCTAssertEqual(lifetime, 397 * 86_400, accuracy: 2)
        let cert = identity.certificate
        for dns in identity.dnsNames {
            let encoded = Data([0x82, UInt8(dns.utf8.count)]) + Data(dns.utf8)
            XCTAssertNotNil(cert.range(of: encoded), "SAN DNS \(dns) missing")
        }
        for ip in identity.ipAddresses {
            guard let canonical = HostTLSPolicy.canonicalIPv4(ip),
                  let bytes = HostTLSIPv4.bytes(canonical) else {
                XCTFail("invalid IPv4 \(ip)")
                continue
            }
            let encoded = Data([0x87, 0x04]) + Data(bytes)
            XCTAssertNotNil(cert.range(of: encoded), "SAN IP \(ip) missing")
        }
        let x509 = try XCTUnwrap(SecCertificateCreateWithData(nil, cert as CFData))
        XCTAssertNotNil(SecCertificateCopyKey(x509))
    }

    func testRenewalReusesKeyAndRotatesCertificateWithinWindow() throws {
        let first = try DirectIdentity(
            settings: settings,
            hostName: "studio-host",
            tailscaleHostname: "mac.tail1234.ts.net",
            now: fixedNow
        )
        // Well before the 30-day renewal window: same certificate and key.
        let same = try DirectIdentity(
            settings: settings,
            hostName: "studio-host",
            tailscaleHostname: "mac.tail1234.ts.net",
            now: fixedNow.addingTimeInterval(300 * 86_400)
        )
        XCTAssertEqual(same.hostKey, first.hostKey)
        XCTAssertEqual(same.certificate, first.certificate)
        XCTAssertEqual(same.notAfter, first.notAfter)

        // Inside the renewal window: reissue while retaining the hostKey pin.
        let renewed = try DirectIdentity(
            settings: settings,
            hostName: "studio-host",
            tailscaleHostname: "mac.tail1234.ts.net",
            now: fixedNow.addingTimeInterval(380 * 86_400)
        )
        XCTAssertEqual(renewed.hostKey, first.hostKey)
        XCTAssertNotEqual(renewed.certificate, first.certificate)
        XCTAssertGreaterThan(renewed.notAfter, first.notAfter)
        let lifetime = renewed.notAfter.timeIntervalSince(fixedNow.addingTimeInterval(380 * 86_400))
        XCTAssertEqual(lifetime, 397 * 86_400, accuracy: 2)
    }

    func testSANChangeReissuesCertificateButKeepsKey() throws {
        let first = try DirectIdentity(
            settings: settings,
            hostName: "studio-host",
            tailscaleHostname: "old.tail1234.ts.net",
            now: fixedNow
        )
        let changed = try DirectIdentity(
            settings: settings,
            hostName: "studio-host",
            tailscaleHostname: "new.tail1234.ts.net",
            now: fixedNow
        )
        XCTAssertEqual(changed.hostKey, first.hostKey)
        XCTAssertNotEqual(changed.certificate, first.certificate)
        XCTAssertTrue(changed.dnsNames.contains("new.tail1234.ts.net"))
        XCTAssertFalse(changed.dnsNames.contains("old.tail1234.ts.net"))
    }

    func testLegacyRecordWithoutSANMetadataIsReissuedWithSameKey() throws {
        let initial = try DirectIdentity(
            settings: settings,
            hostName: "studio-host",
            tailscaleHostname: "mac.tail1234.ts.net",
            now: fixedNow
        )
        let identityURL = root.appendingPathComponent("direct-identity.json")
        let record = SettingsStore.readDictionary(from: identityURL)
        // Simulate an upstream v1 record that stored only key + certificate.
        let legacy: [String: Any] = [
            "key": try XCTUnwrap(record["key"] as? String),
            "certificate": try XCTUnwrap(record["certificate"] as? String)
        ]
        try SettingsStore.writeDictionary(legacy, to: identityURL)
        let reissued = try DirectIdentity(
            settings: settings,
            hostName: "studio-host",
            tailscaleHostname: "mac.tail1234.ts.net",
            now: fixedNow
        )
        XCTAssertEqual(reissued.hostKey, initial.hostKey)
        XCTAssertNotEqual(reissued.certificate, initial.certificate)
        let refreshed = SettingsStore.readDictionary(from: identityURL)
        XCTAssertNotNil(refreshed["sanHash"])
        XCTAssertNotNil(refreshed["notAfterEpoch"])
    }

    func testHostTLSPolicyNormalizesAndCapsSAN() {
        let dns = HostTLSPolicy.normalizeDNSNames(["localhost", "LOCALHOST", "Studio.local.", "", "a", "b", "c", "d", "e", "f", "g", "h", "i"])
        XCTAssertEqual(Array(dns.prefix(3)), ["localhost", "studio.local", "a"])
        XCTAssertEqual(dns.count, HostTLSPolicy.maxDNSNames)
        let ips = HostTLSPolicy.normalizeIPv4Addresses(["127.0.0.1", "192.168.1.20", "not-an-ip", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8", "10.0.0.9", "10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14", "10.0.0.15", "10.0.0.16"])
        XCTAssertEqual(ips.first, "127.0.0.1")
        XCTAssertTrue(ips.contains("192.168.1.20"))
        XCTAssertLessThanOrEqual(ips.count, HostTLSPolicy.maxIPAddresses)
        XCTAssertEqual(ips.count, Set(ips).count)
    }
}
