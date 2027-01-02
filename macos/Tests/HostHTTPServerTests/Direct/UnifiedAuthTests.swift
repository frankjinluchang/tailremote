import CryptoKit
import Foundation
import Security
import XCTest
import os
@testable import TailRemote

private final class TLSProbe: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    let spki = OSAllocatedUnfairLock(initialState: "")
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = challenge.protectionSpace.serverTrust,
              let key = SecTrustCopyKey(trust),
              let x963 = SecKeyCopyExternalRepresentation(key, nil) as Data?,
              let pub = try? P256.Signing.PublicKey(x963Representation: x963) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let hash = Data(SHA256.hash(data: pub.derRepresentation)).base64EncodedString()
        spki.withLock { $0 = hash.replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "=", with: "") }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        for transaction in metrics.transactionMetrics where transaction.request.url?.scheme == "https" {
            XCTAssertEqual(transaction.negotiatedTLSProtocolVersion, .TLSv12)
            XCTAssertEqual(transaction.negotiatedTLSCipherSuite?.rawValue, 0xc02b)
        }
    }
}

final class UnifiedAuthTests: XCTestCase {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("Direct-\(UUID())")
    var settings: URL { root.appendingPathComponent("settings.json") }
    var server: HostHTTPServer!
    var host: HostController!
    var port: UInt16 = 0
    var localPort: UInt16 = 0
    private let probe = TLSProbe()
    private lazy var session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.tlsMaximumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 5
        return URLSession(configuration: config, delegate: probe, delegateQueue: nil)
    }()
    var denyList = DirectDenyList()
    let available = OSAllocatedUnfairLock(initialState: true)
    let choice = OSAllocatedUnfairLock<PairChoice?>(initialState: nil)
    let peer = OSAllocatedUnfairLock<PairPeer?>(initialState: nil)
    let client = ["name": "Studio iPad", "platform": "iPadOS"]
    var adminEndpoints: [AdminTestSupport.Endpoint] = []

    private func makeAdminEndpoint() throws -> AdminTestSupport.Endpoint {
        let endpoint = try AdminTestSupport.makeEndpoint()
        adminEndpoints.append(endpoint)
        return endpoint
    }

    func start(prompt: PairPrompt? = nil, preferredPort: UInt16 = 0) async throws {
        let approval = prompt ?? PairPrompt(available: { [available] in available.withLock { $0 } },
                                           show: { [choice, peer] request, _, _ in
            peer.withLock { $0 = request }
            while !Task.isCancelled {
                if let result = choice.withLock({ $0 }) { return result }
                try? await Task.sleep(for: .milliseconds(5))
            }
            return .unavailable
        })
        let config = DirectNetworkConfig(enabled: true, port: preferredPort)
        let controller = await MainActor.run {
            let host = HostController(directDenyList: denyList)
            host.directConfig = config
            host.access = TSAccess(url: URL(string: "https://mac.ts.net:7443")!, addresses: ["100.64.0.10"],
                                   peers: [TSAccess.Node(dictionary: ["ID": "viewer", "DNSName": "ipad.ts.net.",
                                            "OS": "iOS", "Online": true, "TailscaleIPs": ["100.64.0.11"]])!])
            return host
        }
        host = controller
        let adminEndpoint = try makeAdminEndpoint()
        let instance = HostHTTPServer(webRoot: root.appendingPathComponent("web"), port: 0,
                                      handler: { request in await controller.handle(request) },
                                      createUpload: { _, _, _, _, _, _ in throw CocoaError(.fileWriteUnknown) },
                                      downloadLookup: { _ in nil }, tailscaleProxyVerifier: { _, _, _ in true },
                                      adminSocketURL: adminEndpoint.url,
                                      settings: settings, prompt: approval, denied: denyList,
                                      onDeny: { controller.media.endDirectViewers(from: $0) },
                                      onRevoke: { controller.media.endDeviceSessions(deviceID: $0) },
                                      onActiveSessions: { controller.media.activeDeviceSessionCount(deviceID: $0) })
        server = instance
        _ = Task { try await instance.run() }
        try await instance.waitUntilListening()
        localPort = await instance.listeningPort!
        try await instance.configureDirect(config)
        port = await instance.directBoundPort
        await instance.setRemoteURL(URL(string: "https://mac.ts.net:7443"))
    }

    override func tearDown() async throws {
        session.invalidateAndCancel()
        await server?.stop()
        for endpoint in adminEndpoints { AdminTestSupport.remove(endpoint) }
        adminEndpoints.removeAll()
        try? FileManager.default.removeItem(at: root)
    }

    func call(_ path: String, _ json: [String: Any]? = nil, tls: Bool = false, cookie: String? = nil,
              delete: Bool = false, tailnet: Bool = false, local: Bool = false) async throws -> WireResponse {
        let fullPath = path.hasPrefix("/") ? path : "/api/" + path
        if local {
            let instance = try XCTUnwrap(server)
            let adminValue = await instance.adminSocketURL
            let adminURL = try XCTUnwrap(adminValue)
            let method = delete ? "DELETE" : json == nil ? "GET" : "POST"
            let body = try json.map { try JSONSerialization.data(withJSONObject: $0) }
            let response = try AdminHTTPClient.request(
                method: method,
                path: fullPath,
                body: body,
                timeout: 5,
                socketPath: adminURL.path
            )
            return WireResponse(status: response.status, headers: response.headers, body: response.body)
        }
        let base = (tls ? "https" : "http") + "://127.0.0.1:\(tailnet ? localPort : port)"
        var req = URLRequest(url: URL(string: base + fullPath)!)
        req.httpMethod = delete ? "DELETE" : json == nil ? "GET" : "POST"
        req.setValue(tailnet ? "https://mac.ts.net:7443" : base, forHTTPHeaderField: "Origin")
        req.setValue(cookie, forHTTPHeaderField: "Cookie")
        if tailnet {
            req.setValue("mac.ts.net:7443", forHTTPHeaderField: "Host")
            req.setValue("100.64.0.11", forHTTPHeaderField: "X-Forwarded-For")
        }
        if let json {
            req.httpBody = try JSONSerialization.data(withJSONObject: json)
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let (data, resp) = try await session.data(for: req)
        let http = resp as! HTTPURLResponse
        var headers = [String: String]()
        headers["set-cookie"] = http.value(forHTTPHeaderField: "Set-Cookie")
        return WireResponse(status: http.statusCode, headers: headers, body: data)
    }

    func adminCall(
        _ method: String,
        _ path: String,
        body: Data? = nil,
        headers: [String: String] = [:]
    ) async throws -> WireResponse {
        let instance = try XCTUnwrap(server)
        let adminValue = await instance.adminSocketURL
        let adminURL = try XCTUnwrap(adminValue)
        let response = try AdminHTTPClient.request(
            method: method,
            path: path,
            body: body,
            timeout: 5,
            socketPath: adminURL.path,
            headers: headers
        )
        return WireResponse(status: response.status, headers: response.headers, body: response.body)
    }

    private func deniedRequestBody(ip: String, transport: String) throws -> Data {
        try JSONSerialization.data(withJSONObject: ["ip": ip, "transport": transport])
    }

    func pair(_ decision: PairChoice, tls: Bool = true) async throws -> WireResponse {
        peer.withLock { $0 = nil }
        choice.withLock { $0 = nil }
        let result = try await call("pair-request", client, tls: tls)
        XCTAssertEqual(result.status, 202)
        let handle = try XCTUnwrap(result.json["request"] as? String)
        XCTAssertEqual(handle.count, 64)
        XCTAssertTrue(handle.allSatisfy(\.isHexDigit))
        XCTAssertEqual(result.json["expiresIn"] as? Int, 600)
        let code = try XCTUnwrap(result.json["code"] as? String)
        XCTAssertEqual(code.count, 6)
        XCTAssertTrue(code.allSatisfy(\.isUppercase))
        let pending = try await call("pair-result", ["request": handle], tls: tls)
        XCTAssertEqual(pending.status, 202)
        XCTAssertEqual(pending.json["status"] as? String, "pending")
        choice.withLock { $0 = decision }
        var decided: WireResponse?
        for _ in 0..<400 {
            let response = try await call("pair-result", ["request": handle], tls: tls)
            if response.status != 202 {
                decided = response
                break
            }
            try await Task.sleep(for: .milliseconds(5))
        }
        let approved = try XCTUnwrap(decided, "approval was not decided")
        XCTAssertEqual(approved.status, decision == .deny ? 403 : 200)
        let replay = try await call("pair-result", ["request": handle], tls: tls)
        XCTAssertEqual(replay.status, decision == .deny ? 403 : 410)
        return approved
    }

    func testTLSIdentityAuthInfoAndPersistentTrust() async throws {
        let preferred = DirectNetworkConfig.defaultPort
        XCTAssertEqual(preferred, 7444)
        let occupied = (try? TCPClient(port: preferred)) != nil
        try await start(preferredPort: occupied ? 0 : preferred)
        let info = try await call("auth-info", tls: true)
        XCTAssertEqual(info.status, 200)
        XCTAssertEqual(info.json["methods"] as? [String], ["approval", "credential"])
        let key = try XCTUnwrap(info.json["hostKey"] as? String)
        XCTAssertEqual(key.count, 43)
        XCTAssertEqual(key, probe.spki.withLock { $0 })
        let device = try XCTUnwrap(info.json["deviceId"] as? String)
        let trusted = try await pair(.persistent)
        XCTAssertEqual(trusted.status, 200)
        XCTAssertEqual(trusted.json["ok"] as? Bool, true)
        XCTAssertNil(trusted.json["scope"])
        let id = try XCTUnwrap(trusted.json["credentialId"] as? String)
        let secret = try XCTUnwrap(trusted.json["credential"] as? String)
        XCTAssertEqual(secret.count, 64)
        let cookie = try trusted.sessionCookie()
        XCTAssertEqual(trusted.headers["set-cookie"], cookie + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000; Secure")
        let stored = try String(contentsOf: settings)
        XCTAssertFalse(stored.contains(secret))
        XCTAssertFalse(stored.contains(String(cookie.dropFirst(8))))
        for file in [settings, root.appendingPathComponent("direct-identity.json")] {
            let attrs = try FileManager.default.attributesOfItem(atPath: file.path)
            XCTAssertEqual(attrs[.posixPermissions] as? Int, 0o600)
        }
        let authenticated = try await call("device", tls: true, cookie: cookie)
        XCTAssertEqual(authenticated.status, 200)
        await server.stop()
        try await start()
        let restarted = try await call("auth-info", tls: true)
        XCTAssertEqual(restarted.json["deviceId"] as? String, device)
        XCTAssertEqual(restarted.json["hostKey"] as? String, key)
        let restored = try await call("device", tls: true, cookie: cookie)
        XCTAssertEqual(restored.status, 200)
        let body = ["method": "credential", "id": id, "credential": secret]
        let login = try await call("auth", body, tls: true)
        let newCookie = try login.sessionCookie()
        XCTAssertNotEqual(newCookie, cookie)
        let access = try await call("device", tls: true, cookie: newCookie)
        XCTAssertEqual(access.status, 200)
        let admin = try await call("access", tls: true, cookie: newCookie)
        XCTAssertEqual(admin.status, 404)
        let revoke = try await call("direct/credentials/" + id, delete: true, local: true)
        XCTAssertEqual(revoke.status, 200)
        let missing = try await call("direct/credentials/" + id, delete: true, local: true)
        XCTAssertEqual(missing.status, 404)
        let invalid = try await call("auth", body, tls: true)
        XCTAssertEqual(invalid.status, 401)
        let expired = try await call("device", tls: true, cookie: newCookie)
        XCTAssertEqual(expired.status, 401)
    }

    func testAdminApproveRequiresEmptyObjectAndPairResultHasNoScope() async throws {
        try await start()
        let requested = try await call("pair-request", client, tls: true)
        XCTAssertEqual(requested.status, 202)
        let handle = try XCTUnwrap(requested.json["request"] as? String)
        let pending = try await call("pair-result", ["request": handle], tls: true)
        XCTAssertEqual(pending.status, 202)

        let approvePath = "/api/access/pending/\(handle)/approve"
        let instance = try XCTUnwrap(server)
        let adminValue = await instance.adminSocketURL
        let adminURL = try XCTUnwrap(adminValue)
        let invalidBodies: [(String, Data)] = [
            ("empty body", Data()),
            ("non-object JSON", Data("[]".utf8)),
            ("legacy once scope", Data("{\"scope\":\"once\"}".utf8)),
            ("legacy persistent scope", Data("{\"scope\":\"persistent\"}".utf8)),
            ("unknown key", Data("{\"unexpected\":true}".utf8))
        ]
        for (label, body) in invalidBodies {
            let response = try AdminHTTPClient.request(
                method: "POST",
                path: approvePath,
                body: body,
                timeout: 5,
                socketPath: adminURL.path
            )
            XCTAssertEqual(response.status, 400, label)
            let payload = try JSONSerialization.jsonObject(with: response.body) as? [String: Any]
            XCTAssertEqual(payload?["error"] as? String, "Invalid approval request.", label)
        }
        let stillPending = try await call("pair-result", ["request": handle], tls: true)
        XCTAssertEqual(stillPending.status, 202)
        let before = await server.accessSnapshot()
        XCTAssertTrue(before.devices.isEmpty)
        XCTAssertEqual(before.pending.count, 1)

        let approved = try await call("access/pending/\(handle)/approve", [:], local: true)
        XCTAssertEqual(approved.status, 200)
        XCTAssertEqual(approved.json["ok"] as? Bool, true)
        XCTAssertNil(approved.json["scope"])
        let deviceID = try XCTUnwrap(approved.json["deviceId"] as? String)
        XCTAssertFalse(deviceID.isEmpty)

        let decided = try await call("pair-result", ["request": handle], tls: true)
        XCTAssertEqual(decided.status, 200)
        XCTAssertEqual(decided.json["ok"] as? Bool, true)
        XCTAssertNil(decided.json["scope"])
        XCTAssertEqual(decided.json["credentialId"] as? String, deviceID)
        let secret = try XCTUnwrap(decided.json["credential"] as? String)
        XCTAssertEqual(secret.count, 64)
        let cookie = try decided.sessionCookie()
        XCTAssertEqual(
            decided.headers["set-cookie"],
            cookie + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000; Secure"
        )
        let authenticated = try await call("device", tls: true, cookie: cookie)
        XCTAssertEqual(authenticated.status, 200)
        let replay = try await call("pair-result", ["request": handle], tls: true)
        XCTAssertEqual(replay.status, 410)

        let gone = try await call("/T/A3K9M7", tls: true)
        XCTAssertEqual(gone.status, 404)
        let lower = try await call("/t/A3K9M7", tls: true)
        XCTAssertEqual(lower.status, 404)
    }

    func testDenyBlocksSourceAndDoesNotCreateDevice() async throws {
        try await start()
        let denied = try await pair(.deny)
        XCTAssertEqual(denied.status, 403)
        XCTAssertEqual(denied.json["denied"] as? Bool, true)
        let again = try await call("pair-request", client, tls: true)
        XCTAssertEqual(again.status, 403)
        let snapshot = await server.accessSnapshot()
        XCTAssertTrue(snapshot.devices.isEmpty)
        let local = await MainActor.run { host.directDenyList.contains("127.0.0.1") }
        XCTAssertTrue(local)
    }

    func testAccessDeniedListAdminContract() async throws {
        try await start()
        defer { denyList.clear() }

        let initial = try await call("access", local: true)
        XCTAssertEqual(initial.status, 200)
        let initialDenied = try XCTUnwrap(initial.json["denied"] as? [[String: Any]])
        XCTAssertTrue(initialDenied.isEmpty)

        denyList.insert("192.168.1.20", transport: .direct)
        denyList.insert("100.64.0.9", transport: .direct)
        denyList.insert("100.64.0.7", transport: .serve)
        denyList.insert("100.64.0.9", transport: .serve)

        let listed = try await call("access", local: true)
        XCTAssertEqual(listed.status, 200)
        let rows = try XCTUnwrap(listed.json["denied"] as? [[String: Any]])
        XCTAssertEqual(rows.count, 4)
        XCTAssertEqual(rows.compactMap { $0["transport"] as? String }, ["serve", "serve", "direct", "direct"])
        XCTAssertEqual(
            rows.compactMap { $0["ip"] as? String },
            ["100.64.0.7", "100.64.0.9", "100.64.0.9", "192.168.1.20"]
        )
        for row in rows {
            XCTAssertEqual(Set(row.keys), Set(["ip", "transport"]))
        }

        var invalidBodies: [(String, Data?)] = [
            ("no body", nil),
            ("empty body", Data()),
            ("invalid JSON", Data("not json".utf8)),
            ("non-object JSON", Data("[]".utf8)),
            ("null JSON", Data("null".utf8)),
            ("string JSON", Data("\"source\"".utf8)),
            ("missing ip", Data("{\"transport\":\"direct\"}".utf8)),
            ("missing transport", Data("{\"ip\":\"192.168.1.20\"}".utf8)),
            ("extra key", Data("{\"ip\":\"192.168.1.20\",\"transport\":\"direct\",\"extra\":1}".utf8)),
            ("numeric ip", Data("{\"ip\":123,\"transport\":\"direct\"}".utf8)),
            ("boolean transport", Data("{\"ip\":\"192.168.1.20\",\"transport\":true}".utf8)),
            ("empty ip", Data("{\"ip\":\"\",\"transport\":\"direct\"}".utf8)),
            ("unknown transport", Data("{\"ip\":\"192.168.1.20\",\"transport\":\"unattended\"}".utf8)),
            ("padded transport", Data("{\"ip\":\"192.168.1.20\",\"transport\":\"serve \"}".utf8))
        ]
        let overlongBody = try JSONSerialization.data(withJSONObject: [
            "ip": String(repeating: "1", count: 64),
            "transport": "direct"
        ])
        invalidBodies.append(("overlong ip", overlongBody))
        for (label, body) in invalidBodies {
            let response = try await adminCall("POST", "/api/access/denied/remove", body: body)
            XCTAssertEqual(response.status, 400, label)
            XCTAssertEqual(response.json["error"] as? String, "Invalid deny-list request.", label)
        }

        let badContentType = try await adminCall(
            "POST",
            "/api/access/denied/remove",
            body: Data("{\"ip\":\"192.168.1.20\",\"transport\":\"direct\"}".utf8),
            headers: ["Content-Type": "text/plain"]
        )
        XCTAssertEqual(badContentType.status, 400)
        XCTAssertEqual(badContentType.json["error"] as? String, "Invalid deny-list request.")

        let unknown = try await adminCall(
            "POST",
            "/api/access/denied/remove",
            body: try deniedRequestBody(ip: "192.168.1.20", transport: "serve")
        )
        XCTAssertEqual(unknown.status, 404)
        XCTAssertEqual(unknown.json["error"] as? String, "Unknown denied source.")
        XCTAssertTrue(denyList.contains("192.168.1.20", transport: .direct))
        XCTAssertFalse(denyList.contains("192.168.1.20", transport: .serve))

        for method in ["GET", "DELETE", "PUT"] {
            let response = try await adminCall(method, "/api/access/denied/remove")
            XCTAssertEqual(response.status, 405, method)
            XCTAssertEqual(response.json["error"] as? String, "Method not allowed.", method)
        }

        let directOnly = try await call(
            "access/denied/remove",
            ["ip": "192.168.1.20", "transport": "direct"],
            tls: true
        )
        XCTAssertEqual(directOnly.status, 404)
        let serveOnly = try await call(
            "access/denied/remove",
            ["ip": "192.168.1.20", "transport": "direct"],
            tailnet: true
        )
        XCTAssertEqual(serveOnly.status, 404)

        let removed = try await adminCall(
            "POST",
            "/api/access/denied/remove",
            body: try deniedRequestBody(ip: "192.168.1.20", transport: "direct")
        )
        XCTAssertEqual(removed.status, 200)
        XCTAssertEqual(removed.json["ok"] as? Bool, true)
        XCTAssertEqual(removed.json.count, 1)

        let repeated = try await adminCall(
            "POST",
            "/api/access/denied/remove",
            body: try deniedRequestBody(ip: "192.168.1.20", transport: "direct")
        )
        XCTAssertEqual(repeated.status, 404)
        XCTAssertEqual(repeated.json["error"] as? String, "Unknown denied source.")

        XCTAssertFalse(denyList.contains("192.168.1.20", transport: .direct))
        XCTAssertFalse(denyList.contains("192.168.1.20", transport: .serve))
        XCTAssertTrue(denyList.contains("100.64.0.9", transport: .direct))
        XCTAssertTrue(denyList.contains("100.64.0.7", transport: .serve))

        let after = try await call("access", local: true)
        let remainingRows = try XCTUnwrap(after.json["denied"] as? [[String: Any]])
        XCTAssertEqual(remainingRows.compactMap { $0["transport"] as? String }, ["serve", "serve", "direct"])
        XCTAssertEqual(
            remainingRows.compactMap { $0["ip"] as? String },
            ["100.64.0.7", "100.64.0.9", "100.64.0.9"]
        )
    }

    func testRemoveDeniedSourceUnblocksPairingWithoutGrantingAccess() async throws {
        try await start()
        defer { denyList.clear() }

        let approved = try await pair(.persistent)
        XCTAssertEqual(approved.status, 200)
        let approvedCookie = try approved.sessionCookie()
        let approvedDeviceID = try XCTUnwrap(approved.json["credentialId"] as? String)

        peer.withLock { $0 = nil }
        choice.withLock { $0 = nil }
        let request = try await call("pair-request", client, tls: true)
        XCTAssertEqual(request.status, 202)
        let deniedHandle = try XCTUnwrap(request.json["request"] as? String)
        let pending = try await call("pair-result", ["request": deniedHandle], tls: true)
        XCTAssertEqual(pending.status, 202)
        choice.withLock { $0 = .deny }
        var denied: WireResponse?
        for _ in 0..<400 {
            let result = try await call("pair-result", ["request": deniedHandle], tls: true)
            if result.status != 202 {
                denied = result
                break
            }
            try? await Task.sleep(for: .milliseconds(5))
        }
        XCTAssertEqual(denied?.status, 403)
        XCTAssertEqual(denied?.json["denied"] as? Bool, true)
        XCTAssertTrue(denyList.contains("127.0.0.1", transport: .direct))

        let blockedAgain = try await call("pair-request", client, tls: true)
        XCTAssertEqual(blockedAgain.status, 403)
        XCTAssertEqual(blockedAgain.json["denied"] as? Bool, true)
        let cookieWorksWhileDenied = try await call("device", tls: true, cookie: approvedCookie)
        XCTAssertEqual(cookieWorksWhileDenied.status, 200)

        let deniedView = try await call("access", local: true)
        let deniedRows = try XCTUnwrap(deniedView.json["denied"] as? [[String: Any]])
        XCTAssertTrue(deniedRows.contains {
            $0["ip"] as? String == "127.0.0.1" && $0["transport"] as? String == "direct"
        })
        let beforeRemoval = await server.accessSnapshot()
        XCTAssertEqual(beforeRemoval.devices.count, 1)
        XCTAssertEqual(beforeRemoval.devices.first?.id, approvedDeviceID)
        XCTAssertTrue(beforeRemoval.pending.isEmpty)

        let removalBody = try deniedRequestBody(ip: "127.0.0.1", transport: "direct")
        let removed = try await adminCall("POST", "/api/access/denied/remove", body: removalBody)
        XCTAssertEqual(removed.status, 200)
        XCTAssertEqual(removed.json["ok"] as? Bool, true)
        XCTAssertFalse(denyList.contains("127.0.0.1", transport: .direct))

        let oldHandle = try await call("pair-result", ["request": deniedHandle], tls: true)
        XCTAssertEqual(oldHandle.status, 410)
        let afterRemoval = try await call("access", local: true)
        let remainingRows = try XCTUnwrap(afterRemoval.json["denied"] as? [[String: Any]])
        XCTAssertFalse(remainingRows.contains {
            $0["ip"] as? String == "127.0.0.1" && $0["transport"] as? String == "direct"
        })
        let devicesAfterRemoval = try XCTUnwrap(afterRemoval.json["devices"] as? [[String: Any]])
        XCTAssertEqual(devicesAfterRemoval.count, 1)
        XCTAssertEqual(devicesAfterRemoval.first?["id"] as? String, approvedDeviceID)
        let cookieWorksAfterRemoval = try await call("device", tls: true, cookie: approvedCookie)
        XCTAssertEqual(cookieWorksAfterRemoval.status, 200)

        peer.withLock { $0 = nil }
        choice.withLock { $0 = nil }
        let fresh = try await call("pair-request", client, tls: true)
        XCTAssertEqual(fresh.status, 202)
        let freshHandle = try XCTUnwrap(fresh.json["request"] as? String)
        XCTAssertNotEqual(freshHandle, deniedHandle)
        let freshPending = try await call("pair-result", ["request": freshHandle], tls: true)
        XCTAssertEqual(freshPending.status, 202)
        XCTAssertEqual(freshPending.json["status"] as? String, "pending")
        for _ in 0..<400 {
            if peer.withLock({ $0 }) != nil { break }
            try? await Task.sleep(for: .milliseconds(5))
        }
        XCTAssertNotNil(peer.withLock { $0 })
        let afterFresh = await server.accessSnapshot()
        XCTAssertEqual(afterFresh.devices.count, 1)
        XCTAssertEqual(afterFresh.pending.count, 1)
        XCTAssertEqual(afterFresh.pending.first?.id, freshHandle)
        XCTAssertEqual(afterFresh.pending.first?.ip, "127.0.0.1")
        XCTAssertEqual(afterFresh.pending.first?.transport, "direct")
    }

    func testDeniedSourcesSurviveRestartAndRemovalStaysRemoved() async throws {
        try await start()
        let approved = try await pair(.persistent)
        XCTAssertEqual(approved.status, 200)
        let approvedCookie = try approved.sessionCookie()
        let approvedDeviceID = try XCTUnwrap(approved.json["credentialId"] as? String)

        let denied = try await pair(.deny)
        XCTAssertEqual(denied.status, 403)
        XCTAssertEqual(denied.json["denied"] as? Bool, true)
        XCTAssertTrue(denyList.contains("127.0.0.1", transport: .direct))

        let stored = SettingsStore.readDictionary(from: settings)
        let storedDenied = try XCTUnwrap(stored[DirectCredentials.deniedSourcesKey] as? [[String: Any]])
        XCTAssertEqual(storedDenied.count, 1)
        XCTAssertEqual(storedDenied.first?["ip"] as? String, "127.0.0.1")
        XCTAssertEqual(storedDenied.first?["transport"] as? String, "direct")
        XCTAssertEqual(Set(storedDenied[0].keys), Set(["ip", "transport"]))
        let storedDevices = try XCTUnwrap(stored["directCredentials"] as? [[String: Any]])
        XCTAssertEqual(storedDevices.count, 1)

        await server.stop()
        XCTAssertFalse(denyList.contains("127.0.0.1", transport: .direct))
        let afterStop = SettingsStore.readDictionary(from: settings)
        XCTAssertEqual((afterStop[DirectCredentials.deniedSourcesKey] as? [[String: Any]])?.count, 1)
        XCTAssertEqual((afterStop["directCredentials"] as? [[String: Any]])?.count, 1)

        denyList = DirectDenyList()
        try await start()
        XCTAssertTrue(denyList.contains("127.0.0.1", transport: .direct))
        let blocked = try await call("pair-request", client, tls: true)
        XCTAssertEqual(blocked.status, 403)
        XCTAssertEqual(blocked.json["denied"] as? Bool, true)
        let blockedView = try await call("access", local: true)
        let blockedRows = try XCTUnwrap(blockedView.json["denied"] as? [[String: Any]])
        XCTAssertEqual(blockedRows.count, 1)
        XCTAssertEqual(blockedRows.first?["ip"] as? String, "127.0.0.1")
        XCTAssertEqual(blockedRows.first?["transport"] as? String, "direct")
        let blockedSnapshot = await server.accessSnapshot()
        XCTAssertEqual(blockedSnapshot.denied, [AccessDeniedSource(ip: "127.0.0.1", transport: .direct)])
        XCTAssertEqual(blockedSnapshot.devices.map(\.id), [approvedDeviceID])
        let cookieWorksWhileBlocked = try await call("device", tls: true, cookie: approvedCookie)
        XCTAssertEqual(cookieWorksWhileBlocked.status, 200)

        let removed = try await adminCall(
            "POST",
            "/api/access/denied/remove",
            body: try deniedRequestBody(ip: "127.0.0.1", transport: "direct")
        )
        XCTAssertEqual(removed.status, 200)
        XCTAssertEqual(removed.json["ok"] as? Bool, true)
        XCTAssertFalse(denyList.contains("127.0.0.1", transport: .direct))
        XCTAssertNil(SettingsStore.readDictionary(from: settings)[DirectCredentials.deniedSourcesKey])
        XCTAssertEqual((SettingsStore.readDictionary(from: settings)["directCredentials"] as? [[String: Any]])?.count, 1)
        let cookieWorksAfterRemoval = try await call("device", tls: true, cookie: approvedCookie)
        XCTAssertEqual(cookieWorksAfterRemoval.status, 200)

        await server.stop()
        XCTAssertNil(SettingsStore.readDictionary(from: settings)[DirectCredentials.deniedSourcesKey])
        denyList = DirectDenyList()
        try await start()
        let reloaded = await server.accessSnapshot()
        XCTAssertTrue(reloaded.denied.isEmpty)
        XCTAssertEqual(reloaded.devices.map(\.id), [approvedDeviceID])
        let cookieWorksAfterRestart = try await call("device", tls: true, cookie: approvedCookie)
        XCTAssertEqual(cookieWorksAfterRestart.status, 200)

        peer.withLock { $0 = nil }
        choice.withLock { $0 = nil }
        let fresh = try await call("pair-request", client, tls: true)
        XCTAssertEqual(fresh.status, 202)
        let freshHandle = try XCTUnwrap(fresh.json["request"] as? String)
        let freshPending = try await call("pair-result", ["request": freshHandle], tls: true)
        XCTAssertEqual(freshPending.status, 202)
        XCTAssertEqual(freshPending.json["status"] as? String, "pending")
    }

    func testPendingQueueCapsAndHeadlessQueue() async throws {
        try await start()
        var handles: [String] = []
        for _ in 0..<4 {
            let result = try await call("pair-request", client, tls: true)
            XCTAssertEqual(result.status, 202)
            handles.append(try XCTUnwrap(result.json["request"] as? String))
        }
        let fifth = try await call("pair-request", client, tls: true)
        XCTAssertEqual(fifth.status, 429)
        let snapshot = await server.accessSnapshot()
        XCTAssertEqual(snapshot.pending.count, 4)
        let local = try await call("access", local: true)
        XCTAssertEqual(local.status, 200)
        let limits = try XCTUnwrap(local.json["limits"] as? [String: Any])
        XCTAssertEqual(limits["maxPending"] as? Int, 16)
        XCTAssertEqual(limits["maxPendingPerIp"] as? Int, 4)
        XCTAssertEqual(limits["maxDevices"] as? Int, 64)
        XCTAssertEqual(limits["pendingTtlSec"] as? Int, 600)
    }

    func testUnattendedProvisioningAndLocalOnlyAdmin() async throws {
        try await start()
        let created = await server.addUnattendedDevice(label: "build-runner", secure: true)
        let unattended = try created.get()
        let cookie = "tr_sess=" + unattended.cookieValue
        let authenticated = try await call("device", tls: true, cookie: cookie)
        XCTAssertEqual(authenticated.status, 200)
        let remoteAdmin = try await call("access", tls: true, cookie: cookie)
        XCTAssertEqual(remoteAdmin.status, 404)
        let list = try await call("access", local: true)
        XCTAssertEqual(list.status, 200)
        XCTAssertFalse(String(decoding: list.body, as: UTF8.self).contains(unattended.cookieValue))
        let revoke = try await call("access/devices/\(unattended.device.id)/revoke", [String: Any](), local: true)
        XCTAssertEqual(revoke.status, 200)
        let after = try await call("device", tls: true, cookie: cookie)
        XCTAssertEqual(after.status, 401)
    }

    func testTailnetOfferIncludesLANOnlyWithDirectEnabledAndRequiresCookie() async throws {
        try await start()
        guard await MainActor.run(body: { !host.displays.list().isEmpty }) else {
            throw XCTSkip("No display available for offer test")
        }
        let lan = DirectNetwork.interfaces().first?.address
        let body = try await offer()
        let unauthenticated = try await call("offer", body, tailnet: true)
        XCTAssertEqual(unauthenticated.status, 401)
        let created = await server.addUnattendedDevice(label: "Serve Test", secure: true)
        let unattended = try created.get()
        let cookie = "tr_sess=" + unattended.cookieValue
        for enabled in [true, false] {
            await MainActor.run { host.directConfig.enabled = enabled }
            let result = try await call("offer", body, cookie: cookie, tailnet: true)
            let answer = try XCTUnwrap(result.json["sdp"] as? String)
            let candidates = answer.components(separatedBy: "\r\n").filter { $0.hasPrefix("a=candidate:") }
            XCTAssertTrue(candidates.contains { $0.contains(" 100.64.0.10 ") })
            if let lan {
                XCTAssertEqual(candidates.contains { $0.contains(" \(lan) ") }, enabled)
            }
            let id = try XCTUnwrap(result.json["sessionID"] as? String)
            let close = try await call("sessions/\(id)", cookie: cookie, delete: true, tailnet: true)
            XCTAssertEqual(close.status, 200)
        }
        let request = try await call("pair-request", client, tailnet: true)
        XCTAssertEqual(request.status, 202)
    }

    func offer() async throws -> [String: Any] {
        let display = await MainActor.run { host.displays.list().first?["id"] as? String }
        return ["displayID": try XCTUnwrap(display), "fps": 60, "audio": false, "sdp": SessionOwnershipTests.sampleSDP]
    }
}
