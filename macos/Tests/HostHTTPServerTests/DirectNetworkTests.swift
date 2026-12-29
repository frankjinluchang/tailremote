import Darwin
import Foundation
import XCTest
@testable import TailRemote

final class DirectNetworkTests: XCTestCase {
    private var root: URL!
    private var server: HostHTTPServer!
    private var runTask: Task<Void, Error>!
    private var store: HostAccessStore!
    private var serveCookie = ""

    override func setUp() async throws {
        try await super.setUp()
        root = FileManager.default.temporaryDirectory.appendingPathComponent("TailRemote-short-qr-\(UUID())")
        let webRoot = root.appendingPathComponent("web")
        try FileManager.default.createDirectory(at: webRoot, withIntermediateDirectories: true)
        try Data("<!doctype html><html><body>ok</body></html>".utf8).write(to: webRoot.appendingPathComponent("index.html"))

        let accessStore = makeTestAccessStore(in: root)
        store = accessStore
        serveCookie = testDeviceCookie(try await addTestApprovedDevice(to: accessStore, label: "Direct Network Browser").token)
        server = HostHTTPServer(
            webRoot: webRoot,
            port: 0,
            handler: { req in
                try .json(["ok": true, "direct": req.direct, "device": req.deviceID ?? ""])
            },
            createUpload: { _, _, _, _, _, _ in
                throw PlatformError("unused", status: 500)
            },
            downloadLookup: { _ in nil },
            accessStore: accessStore,
            tlsDirectory: root.appendingPathComponent("tls"),
            tlsDeviceID: "test-device-short"
        )
        runTask = Task { try await server.run() }
        try await server.waitUntilListening()
    }

    override func tearDown() async throws {
        if let server { await server.stop() }
        runTask?.cancel()
        if let root { try? FileManager.default.removeItem(at: root) }
        try await super.tearDown()
    }

    private func reservePort() throws -> (Int32, UInt16) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = INADDR_ANY
        addr.sin_port = 0
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(bound, 0)
        XCTAssertEqual(Darwin.listen(fd, 4), 0)
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let got = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        XCTAssertEqual(got, 0)
        return (fd, UInt16(bigEndian: addr.sin_port))
    }

    private func unusedPort() throws -> UInt16 {
        let (fd, port) = try reservePort()
        Darwin.close(fd)
        return port
    }

    private func request(
        _ path: String,
        method: String = "GET",
        host: String = "127.0.0.1",
        headers: [String: String] = [:],
        body: Data = Data(),
        on port: UInt16
    ) throws -> WireResponse {
        let client = try TLSClient(host: host, port: port)
        var lines = ["\(method) \(path) HTTP/1.1", "Host: \(host):\(port)", "Connection: close"]
        for (k, v) in headers { lines.append("\(k): \(v)") }
        if !body.isEmpty { lines.append("Content-Length: \(body.count)") }
        try client.write(lines.joined(separator: "\r\n") + "\r\n\r\n")
        if !body.isEmpty { try client.write(body) }
        return try client.response()
    }

    func testBaseURLHelpersIncludeCertificateFragment() {
        XCTAssertEqual(
            DirectNetwork.baseURL(ip: "192.168.100.100", port: 7444),
            "https://192.168.100.100:7444/"
        )
        let hash = String(repeating: "ab", count: 32)
        XCTAssertEqual(
            DirectNetwork.baseURL(ip: "192.168.100.100", port: 7444, certSHA256: hash),
            "https://192.168.100.100:7444/#cert=\(hash)"
        )
        XCTAssertEqual(DirectNetwork.certFragment(hash), "#cert=\(hash)")
        XCTAssertEqual(DirectNetwork.certFragment(nil), "")
        XCTAssertEqual(DirectNetwork.certFragment(""), "")
        XCTAssertEqual(DirectNetwork.certFragment("not-a-sha256"), "")
    }

    func testStoredLegacyDirectTokenIsIgnoredAndNotResaved() throws {
        let dir = root.appendingPathComponent("legacy-token", isDirectory: true)
        let file = dir.appendingPathComponent("settings.json")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let legacy = "A3K9M7"
        let raw = "{\"directNetwork\":{\"enabled\":true,\"port\":7444,\"token\":\"\(legacy)\"}}"
        try Data(raw.utf8).write(to: file)

        let loaded = SettingsStore.loadDirectNetwork(from: file, tailscaleInstalled: { false })
        XCTAssertTrue(loaded.enabled)
        XCTAssertEqual(loaded.port, 7444)

        try SettingsStore.saveDirectNetwork(loaded, to: file)
        let saved = try String(contentsOf: file, encoding: .utf8)
        XCTAssertFalse(saved.contains("token"))
        XCTAssertFalse(saved.contains(legacy))
        let object = try JSONSerialization.jsonObject(with: Data(saved.utf8)) as? [String: Any]
        let direct = object?["directNetwork"] as? [String: Any]
        XCTAssertNil(direct?["token"])
        XCTAssertEqual(direct?["port"] as? Int, 7444)
    }

    func testRetiredDirectTokenPathsWaitForApproval() async throws {
        let directPort = try unusedPort()
        let retiredToken = "A3K9M7"
        try await server.configureDirect(DirectNetworkConfig(enabled: true, port: directPort))

        for path in ["/T/\(retiredToken)", "/t/\(retiredToken)"] {
            let response = try request(path, on: directPort)
            XCTAssertEqual(response.status, 401, path)
            XCTAssertEqual(response.json["approvalRequired"] as? Bool, true, path)
            XCTAssertNil(response.headers["set-cookie"], path)
            XCTAssertNil(response.headers["location"], path)
        }

        let page = try request("/?token=\(retiredToken)", headers: ["Accept": "text/html"], on: directPort)
        XCTAssertEqual(page.status, 200)
        let pageCookie = try XCTUnwrap(page.headers["set-cookie"])
        XCTAssertTrue(pageCookie.contains("tr_device="))
        XCTAssertFalse(pageCookie.contains("tr_direct="))
        XCTAssertFalse(String(decoding: page.body, as: UTF8.self).contains(retiredToken))

        let legacyCookie = try request("/api/state", headers: ["Cookie": "tr_direct=\(retiredToken)"], on: directPort)
        XCTAssertEqual(legacyCookie.status, 401)
        XCTAssertEqual(legacyCookie.json["approvalRequired"] as? Bool, true)

        let approved = try request("/api/state", headers: ["Cookie": serveCookie], on: directPort)
        XCTAssertEqual(approved.status, 200)
        XCTAssertEqual(approved.json["direct"] as? Bool, true)
    }

    func testSettingsStoreEnforcesAndRepairsPrivatePermissions() throws {
        let dir = root.appendingPathComponent("settings-acl", isDirectory: true)
        let file = dir.appendingPathComponent("settings.json")
        try SettingsStore.saveDirectNetwork(DirectNetworkConfig(enabled: true, port: 7444), to: file)

        var dst = stat()
        var fst = stat()
        XCTAssertEqual(Darwin.lstat(dir.path, &dst), 0)
        XCTAssertEqual(dst.st_mode & 0o777, 0o700)
        XCTAssertEqual(Darwin.lstat(file.path, &fst), 0)
        XCTAssertEqual(fst.st_mode & 0o777, 0o600)

        // Loosen permissions and verify load repairs both dir and file modes.
        XCTAssertEqual(Darwin.chmod(dir.path, 0o755), 0)
        XCTAssertEqual(Darwin.chmod(file.path, 0o644), 0)
        let loaded = SettingsStore.loadDirectNetwork(from: file)
        XCTAssertTrue(loaded.enabled)
        XCTAssertEqual(loaded.port, 7444)
        XCTAssertEqual(Darwin.lstat(dir.path, &dst), 0)
        XCTAssertEqual(dst.st_mode & 0o777, 0o700)
        XCTAssertEqual(Darwin.lstat(file.path, &fst), 0)
        XCTAssertEqual(fst.st_mode & 0o777, 0o600)
    }

    func testExcludedIPv4FiltersBenchmarkProxyRange() {
        for ip in ["127.0.0.1", "169.254.10.20", "198.18.0.1", "198.18.0.2", "198.19.0.1", "198.19.255.254"] {
            XCTAssertTrue(DirectNetwork.isExcludedIPv4(ip), "expected \(ip) to be excluded")
        }
        for ip in ["198.17.255.254", "198.20.0.1", "198.180.1.1", "192.168.1.42", "10.0.0.5", "172.16.0.5", "100.64.0.1"] {
            XCTAssertFalse(DirectNetwork.isExcludedIPv4(ip), "expected \(ip) to be allowed")
        }
    }

    func testResolveHostIPSupportsActiveLinkLocalWithoutDefaultLeak() {
        let lan = DirectNetworkInterface(name: "en0", address: "192.168.1.20", label: "LAN · 192.168.1.20")
        let llPrimary = DirectNetworkInterface(name: "en5", address: "169.254.10.20", label: "en5 · 169.254.10.20")
        let llAlt = DirectNetworkInterface(name: "en6", address: "169.254.88.5", label: "en6 · 169.254.88.5")

        // Explicit local 169.254.x.x Host header matches active local link-local interface
        XCTAssertEqual(
            DirectNetwork.resolveHostIP(hostHeader: "169.254.10.20:7444", clientIP: "169.254.42.9", active: [lan], linkLocal: [llPrimary, llAlt]),
            "169.254.10.20"
        )
        XCTAssertEqual(
            DirectNetwork.resolveHostIP(hostHeader: "[::ffff:169.254.10.20]:7444", clientIP: "::ffff:169.254.42.9", active: [lan], linkLocal: [llPrimary, llAlt]),
            "169.254.10.20"
        )
        XCTAssertEqual(
            DirectNetwork.resolveHostIP(hostHeader: "169.254.88.5:7444", clientIP: "169.254.42.9", active: [lan], linkLocal: [llPrimary, llAlt]),
            "169.254.88.5"
        )
        XCTAssertEqual(
            DirectNetwork.resolveHostIP(hostHeader: "169.254.10.20:7444", clientIP: "169.254.42.9", active: [], linkLocal: [llPrimary, llAlt]),
            "169.254.10.20"
        )

        // Link-local peer with non-IP Host header resolves to local link-local interface (/24 preferred, then /16)
        XCTAssertEqual(
            DirectNetwork.resolveHostIP(hostHeader: "mac.local:7444", clientIP: "169.254.88.99", active: [lan], linkLocal: [llPrimary, llAlt]),
            "169.254.88.5"
        )
        XCTAssertEqual(
            DirectNetwork.resolveHostIP(hostHeader: "mac.local:7444", clientIP: "::ffff:169.254.88.99", active: [lan], linkLocal: [llPrimary, llAlt]),
            "169.254.88.5"
        )
        XCTAssertEqual(
            DirectNetwork.resolveHostIP(hostHeader: "mac.local:7444", clientIP: "169.254.42.9", active: [lan], linkLocal: [llPrimary, llAlt]),
            "169.254.10.20"
        )
        XCTAssertEqual(
            DirectNetwork.resolveHostIP(hostHeader: "mac.local:7444", clientIP: "169.254.42.9", active: [], linkLocal: [llPrimary, llAlt]),
            "169.254.10.20"
        )

        // Spoofed/non-local 169.254.x.x Host header is rejected
        XCTAssertEqual(
            DirectNetwork.resolveHostIP(hostHeader: "169.254.99.99:7444", clientIP: "192.168.1.55", active: [lan], linkLocal: [llPrimary, llAlt]),
            "192.168.1.20"
        )
        XCTAssertNil(
            DirectNetwork.resolveHostIP(hostHeader: "169.254.99.99:7444", clientIP: "192.168.1.55", active: [], linkLocal: [llPrimary, llAlt])
        )
        XCTAssertEqual(
            DirectNetwork.resolveHostIP(hostHeader: "169.254.10.20:7444", clientIP: "192.168.1.55", active: [lan], linkLocal: []),
            "192.168.1.20"
        )

        // Normal non-link-local requests never fall back to link-local interfaces
        XCTAssertEqual(
            DirectNetwork.resolveHostIP(hostHeader: "192.168.1.20:7444", clientIP: "192.168.1.55", active: [lan], linkLocal: [llPrimary, llAlt]),
            "192.168.1.20"
        )
        XCTAssertNil(
            DirectNetwork.resolveHostIP(hostHeader: "mac.local:7444", clientIP: "192.168.1.55", active: [], linkLocal: [llPrimary, llAlt])
        )
    }

    func testOccupiedPortRecoveryAllowsPortChangeWhileDisabled() async throws {
        // Hold an occupied port on INADDR_ANY so enabling Direct Network on it fails.
        let (fd, occupiedPort) = try reservePort()
        defer { Darwin.close(fd) }

        do {
            try await server.configureDirect(DirectNetworkConfig(enabled: true, port: occupiedPort))
            XCTFail("expected occupied port to fail")
        } catch {
            // Expected bind failure
        }

        // Changing port while still disabled succeeds without binding.
        let freePort = try unusedPort()
        try await server.configureDirect(DirectNetworkConfig(enabled: false, port: freePort))

        // Enabling on the newly saved port succeeds.
        try await server.configureDirect(DirectNetworkConfig(enabled: true, port: freePort))
        let res = try request("/", headers: ["Cookie": serveCookie], on: freePort)
        XCTAssertEqual(res.status, 200)
    }

    func testFirstRunDirectNetworkDefaultDependsOnTailscaleInstallation() throws {
        let dir = root.appendingPathComponent("first-run-default", isDirectory: true)
        let file = dir.appendingPathComponent("settings.json")

        let unsetNoTS = SettingsStore.loadDirectNetwork(from: file, tailscaleInstalled: { false })
        XCTAssertTrue(unsetNoTS.enabled)
        XCTAssertEqual(unsetNoTS.port, DirectNetworkConfig.defaultPort)

        let unsetWithTS = SettingsStore.loadDirectNetwork(from: file, tailscaleInstalled: { true })
        XCTAssertFalse(unsetWithTS.enabled)
        XCTAssertEqual(unsetWithTS.port, DirectNetworkConfig.defaultPort)

        try SettingsStore.saveDirectNetwork(DirectNetworkConfig(enabled: false, port: 7444), to: file)
        let explicitFalseNoTS = SettingsStore.loadDirectNetwork(from: file, tailscaleInstalled: { false })
        XCTAssertFalse(explicitFalseNoTS.enabled)
        XCTAssertEqual(explicitFalseNoTS.port, 7444)

        try Data("{\"directNetwork\":{\"enabled\":false}}".utf8).write(to: file)
        let partialFalseNoTS = SettingsStore.loadDirectNetwork(from: file, tailscaleInstalled: { false })
        XCTAssertFalse(partialFalseNoTS.enabled)
        XCTAssertEqual(partialFalseNoTS.port, DirectNetworkConfig.defaultPort)

        try SettingsStore.saveDirectNetwork(DirectNetworkConfig(enabled: true, port: 8444), to: file)
        let explicitTrueWithTS = SettingsStore.loadDirectNetwork(from: file, tailscaleInstalled: { true })
        XCTAssertTrue(explicitTrueWithTS.enabled)
        XCTAssertEqual(explicitTrueWithTS.port, 8444)

        let missingBin = dir.appendingPathComponent("missing-tailscale").path
        XCTAssertFalse(TSAccess.isInstalled(candidates: [missingBin]))

        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let fakeBin = dir.appendingPathComponent("tailscale")
        try Data("#!/bin/sh\nexit 0\n".utf8).write(to: fakeBin)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakeBin.path)
        XCTAssertTrue(TSAccess.isInstalled(candidates: [missingBin, fakeBin.path]))
    }
}
