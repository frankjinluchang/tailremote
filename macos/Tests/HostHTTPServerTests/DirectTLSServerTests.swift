import Darwin
import Foundation
import XCTest
@testable import TailRemote

final class DirectTLSServerTests: XCTestCase {
    private var root: URL!
    private var webRoot: URL!
    private var host: HostController!
    private var server: HostHTTPServer!
    private var runTask: Task<Void, Error>!
    private var localPort: UInt16 = 0
    private var directPort: UInt16 = 0
    private var store: HostAccessStore!
    private var approvedToken = ""

    private var approvedCookie: String { testDeviceCookie(approvedToken) }

    override func setUp() async throws {
        try await super.setUp()
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("TailRemote-tls-server-\(UUID().uuidString)", isDirectory: true)
        webRoot = root.appendingPathComponent("Web", isDirectory: true)
        try FileManager.default.createDirectory(at: webRoot, withIntermediateDirectories: true)
        try Data("<!doctype html><html><body>ok</body></html>".utf8)
            .write(to: webRoot.appendingPathComponent("index.html"))

        let tlsDirectory = root.appendingPathComponent("tls", isDirectory: true)
        let settingsURL = root.appendingPathComponent("settings.json")
        let accessStore = makeTestAccessStore(in: root)
        store = accessStore
        approvedToken = try await addTestApprovedDevice(to: accessStore, label: "TLS Browser").token
        let controller = await MainActor.run {
            HostController(accessStore: accessStore, tlsDirectory: tlsDirectory, settingsURL: settingsURL)
        }
        host = controller
        let instance = HostHTTPServer(
            webRoot: webRoot,
            port: 0,
            handler: { request in await controller.handle(request) },
            createUpload: { _, _, _, _, _, _ in
                throw PlatformError("unused", status: 500)
            },
            downloadLookup: { _ in nil },
            tailscaleProxyVerifier: { _, _, _ in true },
            accessStore: accessStore,
            tlsDirectory: tlsDirectory,
            tlsDeviceID: "test-device-tls-server"
        )
        server = instance
        await MainActor.run {
            controller.onDirectConfigChanged = { [instance] config, identity, done in
                Task {
                    do {
                        try await instance.configureDirect(config, tlsIdentity: identity)
                        await MainActor.run { done(nil) }
                    } catch {
                        await MainActor.run { done(error) }
                    }
                }
            }
        }
        runTask = Task { try await instance.run() }
        try await instance.waitUntilListening()
        let boundPort = await instance.listeningPort
        localPort = try XCTUnwrap(boundPort)
    }

    override func tearDown() async throws {
        await server?.stop()
        runTask?.cancel()
        _ = await runTask?.result
        if let host = host {
            await MainActor.run {
                host.onDirectConfigChanged = nil
                host.onDirectTLSChanged = nil
                host.stopDirectTLSReaper()
            }
        }
        if let root {
            try? FileManager.default.removeItem(at: root)
        }
        host = nil
        server = nil
        store = nil
        runTask = nil
        root = nil
        webRoot = nil
        try await super.tearDown()
    }

    // MARK: - Helpers

    private func unusedPort() throws -> UInt16 {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { Darwin.close(fd) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        address.sin_port = 0
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(bound, 0)
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let name = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &length)
            }
        }
        XCTAssertEqual(name, 0)
        let port = UInt16(bigEndian: address.sin_port)
        XCTAssertTrue(DirectNetworkConfig.isValidPort(port))
        return port
    }

    private func parseJSON(_ data: Data) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    private func assertNoHSTS(
        _ response: WireResponse,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertNil(response.headers["strict-transport-security"], file: file, line: line)
    }

    @MainActor
    private func enableDirect(port: UInt16) async throws -> DirectNetworkConfig {
        directPort = port
        return try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<DirectNetworkConfig, Error>) in
            host.updateDirect(enabled: true, port: port) { result in
                continuation.resume(with: result)
            }
        }
    }

    /// Runs a blocking wire client off the main actor. The in-process server's
    /// request handler awaits the @MainActor HostController, so an @MainActor
    /// test must not block the main thread while waiting for a response.
    private static func runBlockingClient<T: Sendable>(
        _ operation: @escaping @Sendable () throws -> T
    ) async throws -> T {
        try await Task.detached(priority: .userInitiated) {
            try operation()
        }.value
    }

    @MainActor
    private func plainRequest(
        port: UInt16,
        method: String = "GET",
        path: String,
        headers: [String: String] = [:],
        body: Data = Data()
    ) async throws -> WireResponse {
        try await Self.runBlockingClient {
            try Self.plainRequestSync(
                port: port, method: method, path: path, headers: headers, body: body
            )
        }
    }

    private static func plainRequestSync(
        port: UInt16,
        method: String,
        path: String,
        headers: [String: String],
        body: Data
    ) throws -> WireResponse {
        var fields = headers
        if !fields.keys.contains(where: { $0.lowercased() == "content-length" }) {
            fields["Content-Length"] = String(body.count)
        }
        if !fields.keys.contains(where: { $0.lowercased() == "connection" }) {
            fields["Connection"] = "close"
        }
        let client = try TCPClient(port: port)
        try client.write(
            "\(method) \(path) HTTP/1.1\r\n" +
            fields.map { "\($0.key): \($0.value)\r\n" }.joined() +
            "\r\n"
        )
        if !body.isEmpty { try client.write(body) }
        return try client.response(head: method == "HEAD")
    }

    @MainActor
    private func localHTTP(
        method: String = "GET",
        path: String,
        headers: [String: String] = [:],
        body: Data = Data()
    ) async throws -> WireResponse {
        let port = localPort
        let localKey = server.localKey
        return try await Self.runBlockingClient {
            var fields = headers
            fields["Host"] = "127.0.0.1:\(port)"
            fields[LocalKeyStore.headerName] = localKey
            return try Self.plainRequestSync(
                port: port, method: method, path: path, headers: fields, body: body
            )
        }
    }

    @MainActor
    private func secureRequest(
        port: UInt16,
        method: String = "GET",
        path: String,
        headers: [String: String] = [:],
        body: Data = Data()
    ) async throws -> WireResponse {
        try await Self.runBlockingClient {
            try Self.secureRequestSync(
                port: port, method: method, path: path, headers: headers, body: body
            )
        }
    }

    private static func secureRequestSync(
        port: UInt16,
        method: String,
        path: String,
        headers: [String: String],
        body: Data
    ) throws -> WireResponse {
        var fields = headers
        if !fields.keys.contains(where: { $0.lowercased() == "host" }) {
            fields["Host"] = "127.0.0.1:\(port)"
        }
        if !fields.keys.contains(where: { $0.lowercased() == "content-length" }) {
            fields["Content-Length"] = String(body.count)
        }
        let client = try TLSClient(port: port)
        try client.write(
            "\(method) \(path) HTTP/1.1\r\n" +
            fields.map { "\($0.key): \($0.value)\r\n" }.joined() +
            "\r\n"
        )
        if !body.isEmpty { try client.write(body) }
        return try client.response(head: method == "HEAD")
    }

    // MARK: - Tests

    func testNonLoopbackListenerWithoutIdentityIsRejected() throws {
        XCTAssertThrowsError(try TailHTTPServer(host: "0.0.0.0", port: 0)) { error in
            XCTAssertEqual(
                error as? TailHTTPServerError,
                TailHTTPServerError.tlsIdentityRequired("0.0.0.0")
            )
        }
        XCTAssertThrowsError(try TailHTTPServer(host: "192.168.1.10", port: 0))
        XCTAssertNoThrow(try TailHTTPServer(host: "127.0.0.1", port: 0))
        XCTAssertNoThrow(try TailHTTPServer(host: "localhost", port: 0))
        XCTAssertNoThrow(try TailHTTPServer(host: "::1", port: 0))
        XCTAssertTrue(TailHTTPServer.isLoopbackHost("127.0.0.1"))
        XCTAssertTrue(TailHTTPServer.isLoopbackHost("127.4.5.6"))
        XCTAssertFalse(TailHTTPServer.isLoopbackHost("0.0.0.0"))
        XCTAssertFalse(TailHTTPServer.isLoopbackHost("127.0.0.1.evil"))
        XCTAssertFalse(TailHTTPServer.isLoopbackHost("10.0.0.1"))
    }

    @MainActor
    func testHTTPSDirectStatusCookiesOriginsAndPlaintextRejection() async throws {
        let port = try unusedPort()
        _ = try await enableDirect(port: port)
        let identity = try XCTUnwrap(host.directTLS)
        XCTAssertEqual(host.directConfig.port, port)

        // Direct /api/status over TLS has the HTTPS transport and certificate metadata.
        let directStatus = try await secureRequest(
            port: port,
            path: "/api/status",
            headers: ["Cookie": approvedCookie]
        )
        XCTAssertEqual(directStatus.status, 200)
        assertNoHSTS(directStatus)
        let directJSON = try parseJSON(directStatus.body)
        XCTAssertEqual(directJSON["sameDevice"] as? Bool, false)
        let tls = try XCTUnwrap(directJSON["tls"] as? [String: Any])
        XCTAssertEqual(tls["transport"] as? String, "https-direct")
        XCTAssertEqual(tls["selfSigned"] as? Bool, true)
        XCTAssertEqual(tls["certSha256"] as? String, identity.sha256)
        XCTAssertEqual(tls["sha256"] as? String, identity.sha256)
        XCTAssertEqual(tls["sha256Display"] as? String, identity.sha256Display)
        XCTAssertEqual(tls["shortCode"] as? String, identity.shortCode)
        XCTAssertEqual(tls["notAfter"] as? String, identity.notAfterISO8601)
        XCTAssertEqual(tls["subject"] as? String, identity.subject)
        XCTAssertEqual(tls["issuer"] as? String, identity.subject)
        XCTAssertNil(tls["certPem"])
        XCTAssertNil(tls["certPath"])
        let directPayload = try XCTUnwrap(directJSON["direct"] as? [String: Any])
        XCTAssertEqual(directPayload["listening"] as? Bool, true)
        XCTAssertNil(directPayload["token"])
        XCTAssertEqual(directPayload["approvalRequired"] as? Bool, true)
        XCTAssertNil(directPayload["urls"])
        XCTAssertEqual(
            try XCTUnwrap(directPayload["tls"] as? [String: Any])["certSha256"] as? String,
            identity.sha256
        )
        let addresses = directPayload["addresses"] as? [[String: Any]] ?? []
        for row in addresses {
            let url = try XCTUnwrap(row["url"] as? String)
            XCTAssertTrue(url.hasPrefix("https://"))
            XCTAssertTrue(url.hasSuffix("#cert=\(identity.sha256)"))
        }

        // An unapproved navigation over TLS gets the approval page and a
        // Secure, HttpOnly device cookie; a retired token query does not log in.
        let bootstrap = try await secureRequest(port: port, path: "/?token=retired-short-token")
        XCTAssertEqual(bootstrap.status, 200)
        assertNoHSTS(bootstrap)
        let bootstrapCookie = bootstrap.headers["set-cookie"] ?? ""
        XCTAssertTrue(bootstrapCookie.contains("tr_device="))
        XCTAssertFalse(bootstrapCookie.contains("tr_direct="))
        XCTAssertTrue(bootstrapCookie.contains("HttpOnly"))
        XCTAssertTrue(bootstrapCookie.contains("Secure"))
        XCTAssertTrue(bootstrapCookie.contains("SameSite=Lax"))
        XCTAssertTrue(String(decoding: bootstrap.body, as: UTF8.self).contains("Device approval required"))

        // HTTPS Origin is accepted for an approved state-changing request; HTTP is rejected.
        let goodOrigin = try await secureRequest(
            port: port,
            method: "POST",
            path: "/api/control-state",
            headers: ["Origin": "https://127.0.0.1:\(port)", "Cookie": approvedCookie],
            body: Data("{}".utf8)
        )
        XCTAssertEqual(goodOrigin.status, 200)
        assertNoHSTS(goodOrigin)
        XCTAssertEqual(try parseJSON(goodOrigin.body)["viewing"] as? Bool, false)

        let badOrigin = try await secureRequest(
            port: port,
            method: "POST",
            path: "/api/control-state",
            headers: ["Origin": "http://127.0.0.1:\(port)", "Cookie": approvedCookie],
            body: Data("{}".utf8)
        )
        XCTAssertEqual(badOrigin.status, 403)
        assertNoHSTS(badOrigin)

        // Keep-alive works across multiple requests on one TLS connection.
        let keepAliveCookie = approvedCookie
        let keepAliveRequest =
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nCookie: \(keepAliveCookie)\r\n\r\n"
        let keepAliveResponses = try await Self.runBlockingClient { () -> [WireResponse] in
            let keepAlive = try TLSClient(port: port)
            try keepAlive.write(keepAliveRequest)
            let first = try keepAlive.response()
            try keepAlive.write(keepAliveRequest)
            let second = try keepAlive.response()
            return [first, second]
        }
        let first = keepAliveResponses[0]
        XCTAssertEqual(first.status, 200)
        XCTAssertTrue(first.json["tls"] is [String: Any])
        let second = keepAliveResponses[1]
        XCTAssertEqual(second.status, 200)
        assertNoHSTS(first)
        assertNoHSTS(second)

        // A plaintext HTTP request to the Direct port must not yield HTTP bytes.
        let plaintextFailure = try await Self.runBlockingClient { () -> String? in
            let plaintext = try TCPClient(port: port)
            try plaintext.write("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\r\n")
            guard plaintext.readable(milliseconds: 3000) else {
                return "a plaintext HTTP client should be rejected or closed by the TLS listener"
            }
            // A TLS alert or a close is expected; neither is a valid HTTP response.
            do {
                let response = try plaintext.response()
                return "a plaintext HTTP client received HTTP status \(response.status)"
            } catch {
                return nil
            }
        }
        if let plaintextFailure { XCTFail(plaintextFailure) }

        // Loopback stays plain HTTP and reports the loopback transport.
        let localStatus = try await localHTTP(path: "/api/status")
        XCTAssertEqual(localStatus.status, 200)
        assertNoHSTS(localStatus)
        let localJSON = try parseJSON(localStatus.body)
        let localTLS = try XCTUnwrap(localJSON["tls"] as? [String: Any])
        XCTAssertEqual(localTLS["transport"] as? String, "http-loopback")
        XCTAssertEqual(localTLS["selfSigned"] as? Bool, false)
        XCTAssertNil(localTLS["certSha256"])
        let localDirect = try XCTUnwrap(localJSON["direct"] as? [String: Any])
        XCTAssertNil(localDirect["token"])
        XCTAssertEqual(localDirect["approvalRequired"] as? Bool, true)
        XCTAssertEqual(
            try XCTUnwrap(localDirect["tls"] as? [String: Any])["certSha256"] as? String,
            identity.sha256
        )

        // Local-only certificate export works on loopback and is rejected elsewhere.
        let localExport = try await localHTTP(path: "/api/tls")
        XCTAssertEqual(localExport.status, 200)
        assertNoHSTS(localExport)
        let exportJSON = try parseJSON(localExport.body)
        XCTAssertEqual(
            try XCTUnwrap(exportJSON["tls"] as? [String: Any])["certSha256"] as? String,
            identity.sha256
        )
        XCTAssertEqual(exportJSON["certPem"] as? String, identity.certPEM)
        XCTAssertEqual(exportJSON["certPath"] as? String, identity.certURL.path)

        let xffLocal = try await localHTTP(
            path: "/api/tls",
            headers: ["X-Forwarded-For": "203.0.113.9"]
        )
        XCTAssertEqual(xffLocal.status, 403)

        let directExport = try await secureRequest(
            port: port,
            path: "/api/tls",
            headers: ["Cookie": approvedCookie]
        )
        XCTAssertEqual(directExport.status, 403)

        await server.setRemoteURL(
            URL(string: "https://mac.ts.net:\(localPort)")!,
            selfIPs: ["100.64.0.1"]
        )
        let serveExport = try await plainRequest(
            port: localPort,
            path: "/api/tls",
            headers: [
                "Host": "mac.ts.net:\(localPort)",
                "X-Forwarded-For": "100.64.0.10",
                "Cookie": approvedCookie
            ]
        )
        XCTAssertEqual(serveExport.status, 403)
        assertNoHSTS(serveExport)
    }

    @MainActor
    func testLocalRotateRouteSwapsDirectListenerOnSamePort() async throws {
        let port = try unusedPort()
        _ = try await enableDirect(port: port)
        let oldIdentity = try XCTUnwrap(host.directTLS)

        let oldExport = try await localHTTP(path: "/api/tls")
        XCTAssertEqual(oldExport.status, 200)
        let oldPEM = try XCTUnwrap(try parseJSON(oldExport.body)["certPem"] as? String)
        XCTAssertEqual(oldPEM, oldIdentity.certPEM)

        let rotate = try await localHTTP(
            method: "POST",
            path: "/api/tls/rotate",
            headers: ["Origin": "http://127.0.0.1:\(localPort)"]
        )
        XCTAssertEqual(rotate.status, 200)
        assertNoHSTS(rotate)
        let rotateJSON = try parseJSON(rotate.body)
        XCTAssertEqual(rotateJSON["rotated"] as? Bool, true)
        let newIdentity = try XCTUnwrap(host.directTLS)
        XCTAssertNotEqual(newIdentity.sha256, oldIdentity.sha256)
        XCTAssertEqual(host.directConfig.port, port)
        XCTAssertTrue(host.directTLSRotationNotice)
        XCTAssertNil(host.directError)
        XCTAssertEqual(
            try XCTUnwrap(rotateJSON["tls"] as? [String: Any])["certSha256"] as? String,
            newIdentity.sha256
        )
        XCTAssertEqual(rotateJSON["certPem"] as? String, newIdentity.certPEM)
        XCTAssertEqual(rotateJSON["certPath"] as? String, newIdentity.certURL.path)
        XCTAssertEqual(try Data(contentsOf: newIdentity.certURL), newIdentity.certDER)

        // The same port now serves the new identity, while the approval is unchanged.
        let status = try await secureRequest(
            port: port,
            path: "/api/status",
            headers: ["Cookie": approvedCookie]
        )
        XCTAssertEqual(status.status, 200)
        let statusTLS = try XCTUnwrap(try parseJSON(status.body)["tls"] as? [String: Any])
        XCTAssertEqual(statusTLS["certSha256"] as? String, newIdentity.sha256)
        XCTAssertEqual(statusTLS["sha256Display"] as? String, newIdentity.sha256Display)
        let directPayload = try XCTUnwrap(try parseJSON(status.body)["direct"] as? [String: Any])
        XCTAssertEqual(
            try XCTUnwrap(directPayload["tls"] as? [String: Any])["certSha256"] as? String,
            newIdentity.sha256
        )

        let newExport = try await localHTTP(path: "/api/tls")
        XCTAssertEqual(newExport.status, 200)
        let newPEM = try XCTUnwrap(try parseJSON(newExport.body)["certPem"] as? String)
        XCTAssertEqual(newPEM, newIdentity.certPEM)
        XCTAssertNotEqual(newPEM, oldPEM)
        XCTAssertEqual(
            try XCTUnwrap(try parseJSON(newExport.body)["tls"] as? [String: Any])["certSha256"] as? String,
            newIdentity.sha256
        )
    }

    @MainActor
    func testRotationFailureKeepsOldListenerAndRetryUsesPreparedIdentity() async throws {
        let port = try unusedPort()
        _ = try await enableDirect(port: port)
        let oldIdentity = try XCTUnwrap(host.directTLS)

        let original = host.onDirectConfigChanged
        let changes = Locked(0)
        host.onDirectTLSChanged = { changes.withLock { $0 += 1 } }
        defer {
            host.onDirectConfigChanged = original
            host.onDirectTLSChanged = nil
        }

        host.onDirectConfigChanged = { _, _, done in
            done(NSError(
                domain: "DirectTLSServerTests",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "simulated listener failure"]
            ))
        }

        let failed = await host.refreshDirectTLS(forceRotate: true)
        guard case .failure(let error) = failed else {
            XCTFail("rotation should fail while the listener swap fails")
            return
        }
        XCTAssertTrue(error.localizedDescription.contains("simulated listener failure"))
        XCTAssertEqual(host.directTLS?.sha256, oldIdentity.sha256)
        XCTAssertNotNil(host.directError)
        XCTAssertEqual(changes.value, 0)
        XCTAssertEqual(host.directConfig.port, port)

        // The old identity is still served and reported after the failed swap.
        let statusAfterFailure = try await secureRequest(
            port: port,
            path: "/api/status",
            headers: ["Cookie": approvedCookie]
        )
        XCTAssertEqual(statusAfterFailure.status, 200)
        let oldTLS = try XCTUnwrap(try parseJSON(statusAfterFailure.body)["tls"] as? [String: Any])
        XCTAssertEqual(oldTLS["transport"] as? String, "https-direct")
        XCTAssertEqual(oldTLS["certSha256"] as? String, oldIdentity.sha256)

        host.onDirectConfigChanged = original
        let retried = await host.refreshDirectTLS()
        guard case .success(let newIdentity) = retried else {
            XCTFail("retry with a working listener should succeed: \(retried)")
            return
        }
        XCTAssertNotEqual(newIdentity.sha256, oldIdentity.sha256)
        XCTAssertEqual(host.directTLS?.sha256, newIdentity.sha256)
        XCTAssertEqual(host.directConfig.port, port)
        XCTAssertNil(host.directError)
        XCTAssertEqual(changes.value, 1)
        XCTAssertTrue(host.directTLSRotationNotice)

        let statusAfterRetry = try await secureRequest(
            port: port,
            path: "/api/status",
            headers: ["Cookie": approvedCookie]
        )
        XCTAssertEqual(statusAfterRetry.status, 200)
        let newTLS = try XCTUnwrap(try parseJSON(statusAfterRetry.body)["tls"] as? [String: Any])
        XCTAssertEqual(newTLS["transport"] as? String, "https-direct")
        XCTAssertEqual(newTLS["certSha256"] as? String, newIdentity.sha256)
        XCTAssertEqual(newTLS["sha256Display"] as? String, newIdentity.sha256Display)
        XCTAssertEqual(
            try XCTUnwrap(try parseJSON(statusAfterRetry.body)["direct"] as? [String: Any])["listening"] as? Bool,
            true
        )
    }
}
