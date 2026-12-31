import CoreImage.CIFilterBuiltins
import Darwin
import Foundation
import XCTest
@testable import TailRemote

final class DirectNetworkTests: XCTestCase {
    private var root: URL!
    private var server: HostHTTPServer!
    private var runTask: Task<Void, Error>!
    private var adminEndpoint: AdminTestSupport.Endpoint!

    override func setUp() async throws {
        try await super.setUp()
        root = FileManager.default.temporaryDirectory.appendingPathComponent("TailRemote-direct-network-\(UUID())")
        let webRoot = root.appendingPathComponent("web")
        try FileManager.default.createDirectory(at: webRoot, withIntermediateDirectories: true)
        try Data("<!doctype html><html><body>ok</body></html>".utf8).write(to: webRoot.appendingPathComponent("index.html"))
        adminEndpoint = try AdminTestSupport.makeEndpoint()

        server = HostHTTPServer(
            webRoot: webRoot,
            port: 0,
            handler: { req in
                try .json(["ok": true, "direct": req.direct, "authorized": req.authorization != nil])
            },
            createUpload: { _, _, _, _, _, _ in
                throw PlatformError("unused", status: 500)
            },
            downloadLookup: { _ in nil },
            adminSocketURL: adminEndpoint.url,
            settings: root.appendingPathComponent("settings.json")
        )
        runTask = Task { try await server.run() }
        try await server.waitUntilListening()
    }

    override func tearDown() async throws {
        if let server { await server.stop() }
        runTask?.cancel()
        if let adminEndpoint { AdminTestSupport.remove(adminEndpoint) }
        adminEndpoint = nil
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
        on port: UInt16,
        tls: Bool = true
    ) throws -> WireResponse {
        let client: HTTPWireClient
        if tls {
            client = try TLSClient(host: host, port: port)
        } else {
            client = try TCPClient(host: host, port: port)
        }
        var lines = ["\(method) \(path) HTTP/1.1", "Host: \(host):\(port)", "Connection: close"]
        for (k, v) in headers { lines.append("\(k): \(v)") }
        if !body.isEmpty { lines.append("Content-Length: \(body.count)") }
        try client.write(lines.joined(separator: "\r\n") + "\r\n\r\n")
        if !body.isEmpty { try client.write(body) }
        return try client.response()
    }

    func testOriginOnlyHTTPSURLHelpersAndConfig() throws {
        XCTAssertEqual(DirectNetwork.shareURL(ip: "192.168.100.100", port: 7444), "https://192.168.100.100:7444/")
        XCTAssertEqual(DirectNetwork.shareURL(ip: "192.168.100.100", port: 7444, token: "ignored"), "https://192.168.100.100:7444/")
        XCTAssertEqual(DirectNetwork.qrURL(ip: "192.168.100.100", port: 7444), "https://192.168.100.100:7444/")
        XCTAssertEqual(DirectNetwork.qrURL(ip: "192.168.100.100", port: 7444, token: "ignored"), "https://192.168.100.100:7444/")
        XCTAssertEqual(DirectNetwork.baseURL(ip: "192.168.100.100", port: 7444), "https://192.168.100.100:7444")
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data((DirectNetwork.qrURL(ip: "192.168.100.100", port: 7444) ?? "").utf8)
        filter.correctionLevel = "L"
        XCTAssertNotNil(filter.outputImage)

        let config = DirectNetworkConfig(enabled: true, port: 7446)
        XCTAssertEqual(config.dictionary["token"] as? String, nil)
        XCTAssertEqual(DirectNetworkConfig(dictionary: ["enabled": true, "port": 7446, "token": "ignored"])?.port, 7446)

        let file = root.appendingPathComponent("settings.json")
        try SettingsStore.saveDirectNetwork(config, to: file)
        let loaded = SettingsStore.loadDirectNetwork(from: file)
        XCTAssertTrue(loaded.enabled)
        XCTAssertEqual(loaded.port, 7446)
    }

    func testRetiredCodePathsReturn404OverTLSAndPlaintextIsRejected() async throws {
        let directPort = try unusedPort()
        try await server.configureDirect(DirectNetworkConfig(enabled: true, port: directPort))
        let info = try request("/api/auth-info", on: directPort)
        XCTAssertEqual(info.status, 200)
        XCTAssertEqual(info.json["methods"] as? [String], ["approval", "credential"])
        XCTAssertNotNil(info.json["hostKey"] as? String)
        for path in ["/T/A3K9M7", "/t/a3k9m7"] {
            let retired = try request(path, on: directPort)
            XCTAssertEqual(retired.status, 404)
            XCTAssertNil(retired.headers["set-cookie"])
            XCTAssertNil(retired.headers["location"])
        }
        let unauthenticated = try request("/api/state", on: directPort)
        XCTAssertEqual(unauthenticated.status, 401)
        XCTAssertEqual(unauthenticated.json["authRequired"] as? Bool, true)
        XCTAssertEqual(unauthenticated.json["approvalRequired"] as? Bool, true)
        let admin = try request("/api/access", on: directPort)
        XCTAssertEqual(admin.status, 404)
        XCTAssertEqual(try request("/api/state", on: directPort, tls: false).status, 403)
    }

    func testRateLimitReturns429WithRetryAfter() async throws {
        let directPort = try unusedPort()
        try await server.configureDirect(DirectNetworkConfig(enabled: true, port: directPort))
        let origin = "https://127.0.0.1:\(directPort)"
        let id = UUID().uuidString.lowercased()
        let body = Data("{\"method\":\"credential\",\"id\":\"\(id)\",\"credential\":\"wrong\"}".utf8)
        for _ in 0..<5 {
            let r = try request("/api/auth", method: "POST", headers: ["Origin": origin], body: body, on: directPort)
            XCTAssertEqual(r.status, 401)
        }
        let limited = try request("/api/auth", method: "POST", headers: ["Origin": origin], body: body, on: directPort)
        XCTAssertEqual(limited.status, 429)
        let retryAfter = Int(limited.headers["retry-after"] ?? "") ?? 0
        XCTAssertTrue((1...60).contains(retryAfter), "expected Retry-After in 1...60, got \(retryAfter)")
        let admin = try request("/api/access", on: directPort)
        XCTAssertEqual(admin.status, 404)
    }

    func testCookieGuessesTriggerRateLimitAndClearStaleCookie() async throws {
        let directPort = try unusedPort()
        try await server.configureDirect(DirectNetworkConfig(enabled: true, port: directPort))
        let result = await server.addUnattendedDevice(label: "Cookie Test", secure: true)
        let added = try result.get()
        let valid = "tr_sess=" + added.cookieValue
        for i in 1...4 {
            let r = try request("/api/status", headers: ["Cookie": "tr_sess=BAD00\(i)"], on: directPort)
            XCTAssertEqual(r.status, 401)
            let sc = r.headers["set-cookie"] ?? ""
            XCTAssertTrue(sc.contains("tr_sess=;"), "stale cookie should be cleared on 401, got: \(sc)")
            XCTAssertTrue(sc.contains("Max-Age=0"), "stale cookie clear should include Max-Age=0, got: \(sc)")
            XCTAssertTrue(sc.contains("Secure"), "cleared cookie should be Secure, got: \(sc)")
        }
        let fifth = try request("/api/status", headers: ["Cookie": "tr_sess=BAD005"], on: directPort)
        XCTAssertEqual(fifth.status, 429)
        let retryFifth = Int(fifth.headers["retry-after"] ?? "") ?? 0
        XCTAssertTrue((1...60).contains(retryFifth))
        XCTAssertTrue((fifth.headers["set-cookie"] ?? "").contains("Max-Age=0"))
        let authenticated = try request("/api/state", headers: ["Cookie": valid], on: directPort)
        XCTAssertEqual(authenticated.status, 429)
        let retryValid = Int(authenticated.headers["retry-after"] ?? "") ?? 0
        XCTAssertTrue((1...60).contains(retryValid))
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

        XCTAssertEqual(Darwin.chmod(dir.path, 0o755), 0)
        XCTAssertEqual(Darwin.chmod(file.path, 0o644), 0)
        let loaded = SettingsStore.loadDirectNetwork(from: file)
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
        XCTAssertEqual(
            DirectNetwork.resolveHostIP(hostHeader: "192.168.1.20:7444", clientIP: "192.168.1.55", active: [lan], linkLocal: [llPrimary, llAlt]),
            "192.168.1.20"
        )
        XCTAssertNil(
            DirectNetwork.resolveHostIP(hostHeader: "mac.local:7444", clientIP: "192.168.1.55", active: [], linkLocal: [llPrimary, llAlt])
        )
    }

    func testOccupiedPortRecoveryAllowsPortChangeWhileDisabled() async throws {
        let (fd, occupiedPort) = try reservePort()
        defer { Darwin.close(fd) }

        do {
            try await server.configureDirect(DirectNetworkConfig(enabled: true, port: occupiedPort))
            XCTFail("expected occupied port to fail")
        } catch {}
        let freePort = try unusedPort()
        try await server.configureDirect(DirectNetworkConfig(enabled: false, port: freePort))
        try await server.configureDirect(DirectNetworkConfig(enabled: true, port: freePort))
        let res = try request("/", on: freePort)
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
