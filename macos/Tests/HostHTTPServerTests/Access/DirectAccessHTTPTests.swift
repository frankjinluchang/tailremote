import Foundation
import XCTest
@testable import TailRemote

final class DirectAccessHTTPTests: XCTestCase {
    private var root: URL!
    private var server: HostHTTPServer!
    private var runTask: Task<Void, Error>!
    private var store: HostAccessStore!
    private var clock: AccessTestClock!
    private var directPort: UInt16 = 0

    override func setUp() async throws {
        try await super.setUp()
        root = try accessTestTempDirectory("access-http")
        let webRoot = root.appendingPathComponent("Web", isDirectory: true)
        try FileManager.default.createDirectory(at: webRoot, withIntermediateDirectories: true)
        let index = "<!doctype html><html><body><script></script>fixture</body></html>"
        try Data(index.utf8).write(to: webRoot.appendingPathComponent("index.html"))

        let testClock = AccessTestClock()
        clock = testClock
        let accessStore = HostAccessStore(
            path: root.appendingPathComponent("access.json"),
            now: { testClock.now }
        )
        store = accessStore
        directPort = try accessTestUnusedPort()
        server = HostHTTPServer(
            webRoot: webRoot,
            port: 0,
            handler: { req in
                try .json([
                    "method": req.method,
                    "path": req.path,
                    "direct": req.direct,
                    "local": req.local,
                    "deviceID": req.deviceID ?? "",
                    "clientIP": req.clientIP ?? "",
                    "host": req.hostHeader ?? ""
                ])
            },
            createUpload: { _, _, _, _, _, _ in
                throw PlatformError("unused", status: 500)
            },
            downloadLookup: { _ in nil },
            accessStore: accessStore,
            tlsDirectory: root.appendingPathComponent("tls"),
            tlsDeviceID: "test-device-direct-access"
        )
        runTask = Task { try await server.run() }
        try await server.waitUntilListening()
        try await server.configureDirect(
            DirectNetworkConfig(enabled: true, port: directPort)
        )
    }

    override func tearDown() async throws {
        if let server {
            await server.stop()
        }
        runTask?.cancel()
        _ = await runTask?.result
        if let root {
            try? FileManager.default.removeItem(at: root)
        }
        server = nil
        runTask = nil
        store = nil
        root = nil
        try await super.tearDown()
    }

    private func request(
        _ path: String,
        method: String = "GET",
        hostHeader: String? = nil,
        headers: [String: String] = [:],
        body: Data = Data()
    ) throws -> WireResponse {
        let client = try TLSClient(host: "127.0.0.1", port: directPort)
        var lines = [
            "\(method) \(path) HTTP/1.1",
            "Host: \(hostHeader ?? "127.0.0.1:\(directPort)")",
            "Connection: close"
        ]
        for (key, value) in headers {
            lines.append("\(key): \(value)")
        }
        if !body.isEmpty {
            lines.append("Content-Length: \(body.count)")
        }
        try client.write(lines.joined(separator: "\r\n") + "\r\n\r\n")
        if !body.isEmpty {
            try client.write(body)
        }
        return try client.response()
    }

    private func html(_ response: WireResponse) -> String {
        String(decoding: response.body, as: UTF8.self)
    }

    private func deviceToken(from response: WireResponse) throws -> String {
        let header = try XCTUnwrap(response.headers["set-cookie"])
        for part in header.split(separator: ";") {
            let trimmed = part.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("tr_device=") {
                return String(trimmed.dropFirst("tr_device=".count))
            }
        }
        throw NSError(domain: "DirectAccessHTTPTests", code: 1)
    }

    private func cookieHeader(_ token: String) -> String {
        "tr_device=\(token)"
    }

    private func assertSecureCookie(_ header: String, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(header.lowercased().contains("; secure"), file: file, line: line)
        XCTAssertFalse(header.lowercased().contains("domain="), file: file, line: line)
    }

    func testWaitingPageClaimApprovalAndNavigation() async throws {
        let page = try request("/", headers: [
            "Accept": "text/html",
            "User-Agent": "Probe/1.0"
        ])
        XCTAssertEqual(page.status, 200)
        let pageHTML = html(page)
        XCTAssertTrue(pageHTML.contains("Device approval required"))
        XCTAssertTrue(pageHTML.contains("Pairing code"))
        let cookie = try XCTUnwrap(page.headers["set-cookie"])
        XCTAssertTrue(cookie.contains("tr_device="))
        XCTAssertTrue(cookie.contains("HttpOnly"))
        XCTAssertTrue(cookie.contains("SameSite=Lax"))
        XCTAssertTrue(cookie.contains("Path=/"))
        XCTAssertTrue(cookie.contains("Max-Age=31536000"))
        assertSecureCookie(cookie)
        let token = try deviceToken(from: page)
        XCTAssertTrue(HostAccessCrypto.isValidToken(token))
        XCTAssertFalse(pageHTML.contains(token))
        XCTAssertTrue((page.headers["content-security-policy"] ?? "").contains("frame-ancestors 'none'"))
        XCTAssertEqual(page.headers["cache-control"], "no-store")
        XCTAssertEqual(page.headers["referrer-policy"], "no-referrer")

        let snapshot = await store.snapshot()
        let pending = try XCTUnwrap(snapshot.pending.first)
        XCTAssertEqual(pending.code.count, 6)
        XCTAssertTrue(pageHTML.contains(pending.code))
        XCTAssertEqual(pending.ip, "127.0.0.1")
        XCTAssertEqual(pending.peer, "127.0.0.1")
        XCTAssertTrue(pending.login.isEmpty)
        XCTAssertTrue(pending.name.isEmpty)
        XCTAssertEqual(pending.userAgent, "Probe/1.0")

        // Reloading with the pending cookie reuses the same request without
        // minting another pending entry or setting another cookie.
        let reload = try request("/", headers: [
            "Accept": "text/html",
            "Cookie": cookieHeader(token)
        ])
        XCTAssertEqual(reload.status, 200)
        XCTAssertNil(reload.headers["set-cookie"])
        let snapshotAfterReload = await store.snapshot()
        XCTAssertEqual(snapshotAfterReload.pending.count, 1)
        XCTAssertEqual(snapshotAfterReload.pending.first?.id, pending.id)

        let claimPending = try request("/api/access/claim", headers: [
            "Cookie": cookieHeader(token)
        ])
        XCTAssertEqual(claimPending.status, 200)
        XCTAssertEqual(claimPending.json["state"] as? String, "pending")
        XCTAssertEqual(claimPending.json["code"] as? String, pending.code)
        XCTAssertNotNil(claimPending.json["expiresAt"] as? NSNumber)
        XCTAssertEqual(claimPending.headers["cache-control"], "no-store")
        XCTAssertNil(claimPending.headers["set-cookie"])

        let approveResult = await store.approve(pendingID: pending.id)
        guard case .success(let device) = approveResult else {
            return XCTFail("Approval failed: \(approveResult)")
        }

        let claimApproved = try request("/api/access/claim", headers: [
            "Cookie": cookieHeader(token)
        ])
        XCTAssertEqual(claimApproved.status, 200)
        XCTAssertEqual(claimApproved.json["state"] as? String, "approved")
        XCTAssertNil(claimApproved.headers["set-cookie"])

        let state = try request("/api/state", headers: [
            "Cookie": cookieHeader(token),
            "User-Agent": "Probe/1.0"
        ])
        XCTAssertEqual(state.status, 200)
        XCTAssertEqual(state.json["method"] as? String, "GET")
        XCTAssertEqual(state.json["path"] as? String, "/api/state")
        XCTAssertEqual(state.json["direct"] as? Bool, true)
        XCTAssertEqual(state.json["local"] as? Bool, false)
        XCTAssertNil(state.json["token"])
        XCTAssertEqual(state.json["deviceID"] as? String, device.id)
        XCTAssertEqual(state.json["clientIP"] as? String, "127.0.0.1")

        let rootPage = try request("/", headers: [
            "Accept": "text/html",
            "Cookie": cookieHeader(token)
        ])
        XCTAssertEqual(rootPage.status, 200)
        let rootHTML = html(rootPage)
        XCTAssertTrue(rootHTML.contains("fixture"))
        XCTAssertTrue(rootHTML.contains("window.__trInitialStatus"))
        // The fixture handler returns the same introspection JSON for
        // /api/status, which is inlined into the approved SPA. Assert the
        // approved request identity and Direct classification it emits.
        XCTAssertTrue(rootHTML.contains("\"deviceID\":\"\(device.id)\""))
        XCTAssertTrue(rootHTML.contains("\"direct\":true"))
        XCTAssertTrue(rootHTML.contains("\"local\":false"))
        XCTAssertFalse(rootHTML.contains(token))
    }

    func testDirectTokenBootstrapAndAuthPathsCannotAuthenticate() async throws {
        let legacyToken = String(repeating: "0123456789abcdef", count: 4)
        XCTAssertTrue(HostAccessCrypto.isValidToken(legacyToken))

        // Former token bootstrap routes are ordinary unapproved requests now.
        for path in ["/T/\(legacyToken)", "/t/\(legacyToken)"] {
            let response = try request(path)
            XCTAssertEqual(response.status, 401)
            XCTAssertEqual(response.json["approvalRequired"] as? Bool, true)
            XCTAssertNil(response.headers["set-cookie"])
            XCTAssertNil(response.headers["location"])
        }

        let queryToken = try request("/?token=\(legacyToken)", headers: ["Accept": "text/html"])
        XCTAssertEqual(queryToken.status, 200)
        XCTAssertNil(queryToken.headers["location"])
        let queryCookie = try XCTUnwrap(queryToken.headers["set-cookie"])
        XCTAssertTrue(queryCookie.contains("tr_device="))
        XCTAssertFalse(queryCookie.contains("tr_direct="))
        XCTAssertFalse(queryCookie.contains("tr_auth="))
        XCTAssertFalse(html(queryToken).contains(legacyToken))
        XCTAssertTrue(html(queryToken).contains("Device approval required"))

        let apiQuery = try request("/api/state?token=\(legacyToken)")
        XCTAssertEqual(apiQuery.status, 401)
        XCTAssertEqual(apiQuery.json["approvalRequired"] as? Bool, true)
        XCTAssertTrue(apiQuery.json["authRequired"] as? Bool ?? false)

        let oldDirectCookie = try request("/api/state", headers: [
            "Cookie": "tr_direct=\(legacyToken)"
        ])
        XCTAssertEqual(oldDirectCookie.status, 401)
        XCTAssertEqual(oldDirectCookie.json["approvalRequired"] as? Bool, true)
        XCTAssertNil(oldDirectCookie.headers["set-cookie"])

        // Even a token with the correct 64-hex device-token shape does not
        // authenticate when it is not an approved device token in the store.
        let wrongDeviceCookie = try request("/api/state", headers: [
            "Cookie": "tr_device=\(legacyToken)"
        ])
        XCTAssertEqual(wrongDeviceCookie.status, 401)
        XCTAssertEqual(wrongDeviceCookie.json["approvalRequired"] as? Bool, true)
        let clear = try XCTUnwrap(wrongDeviceCookie.headers["set-cookie"])
        XCTAssertTrue(clear.hasPrefix("tr_device=;"))
        XCTAssertTrue(clear.contains("Max-Age=0"))
        assertSecureCookie(clear)

        let origin = "https://127.0.0.1:\(directPort)"
        let body = try JSONSerialization.data(withJSONObject: ["token": legacyToken])
        let sameOriginAuth = try request("/api/auth", method: "POST", headers: [
            "Origin": origin,
            "Content-Type": "application/json"
        ], body: body)
        XCTAssertEqual(sameOriginAuth.status, 401)
        XCTAssertEqual(sameOriginAuth.json["approvalRequired"] as? Bool, true)
        XCTAssertEqual(sameOriginAuth.json["authRequired"] as? Bool, true)
        XCTAssertNil(sameOriginAuth.headers["set-cookie"])

        let crossOriginAuth = try request("/api/auth", method: "POST", headers: [
            "Origin": "http://attacker.example",
            "Content-Type": "application/json"
        ], body: body)
        XCTAssertEqual(crossOriginAuth.status, 403)
        XCTAssertNil(crossOriginAuth.headers["set-cookie"])

        let crossOriginPost = try request("/api/state", method: "POST", headers: [
            "Origin": "http://attacker.example"
        ], body: Data("{}".utf8))
        XCTAssertEqual(crossOriginPost.status, 403)

        let snapshot = await store.snapshot()
        XCTAssertEqual(snapshot.pending.count, 1)
        XCTAssertEqual(snapshot.devices.count, 0)
    }

    func testPendingIdentityUsesSocketPeerAndUserAgentOnly() async throws {
        let page = try request("/", hostHeader: "attacker.example:7444", headers: [
            "Accept": "text/html",
            "User-Agent": "Probe/1.0",
            "X-Forwarded-For": "203.0.113.9",
            "X-Forwarded-Proto": "https",
            "Tailscale-User-Login": "attacker@example",
            "Tailscale-User-Name": "Attacker",
            "Tailscale-User-Profile-Pic": "https://attacker.example/p.png"
        ])
        XCTAssertEqual(page.status, 200)
        XCTAssertNotNil(page.headers["set-cookie"])
        let snapshot = await store.snapshot()
        let pending = try XCTUnwrap(snapshot.pending.first)
        XCTAssertEqual(pending.ip, "127.0.0.1")
        XCTAssertEqual(pending.peer, "127.0.0.1")
        XCTAssertEqual(pending.userAgent, "Probe/1.0")
        XCTAssertTrue(pending.login.isEmpty)
        XCTAssertTrue(pending.name.isEmpty)
    }

    func testApprovingOneDeviceDoesNotApproveAnotherAtSameIP() async throws {
        let pageA = try request("/", headers: ["Accept": "text/html", "User-Agent": "Same/1.0"])
        XCTAssertEqual(pageA.status, 200)
        let tokenA = try deviceToken(from: pageA)
        let snapshotA = await store.snapshot()
        let pendingA = try XCTUnwrap(snapshotA.pending.first)

        let pageB = try request("/", headers: ["Accept": "text/html", "User-Agent": "Same/1.0"])
        XCTAssertEqual(pageB.status, 200)
        let tokenB = try deviceToken(from: pageB)
        let snapshotB = await store.snapshot()
        XCTAssertEqual(snapshotB.pending.count, 2)
        let pendingB = try XCTUnwrap(snapshotB.pending.first(where: { $0.id != pendingA.id }))
        XCTAssertNotEqual(tokenA, tokenB)
        XCTAssertNotEqual(pendingB.code, pendingA.code)

        let approveResult = await store.approve(pendingID: pendingA.id)
        guard case .success(let deviceA) = approveResult else {
            return XCTFail("Approval failed: \(approveResult)")
        }

        let claimA = try request("/api/access/claim", headers: ["Cookie": cookieHeader(tokenA)])
        XCTAssertEqual(claimA.status, 200)
        XCTAssertEqual(claimA.json["state"] as? String, "approved")
        let claimB = try request("/api/access/claim", headers: ["Cookie": cookieHeader(tokenB)])
        XCTAssertEqual(claimB.status, 200)
        XCTAssertEqual(claimB.json["state"] as? String, "pending")
        XCTAssertEqual(claimB.json["code"] as? String, pendingB.code)

        let stateA = try request("/api/state", headers: ["Cookie": cookieHeader(tokenA)])
        XCTAssertEqual(stateA.status, 200)
        XCTAssertEqual(stateA.json["deviceID"] as? String, deviceA.id)
        let stateB = try request("/api/state", headers: ["Cookie": cookieHeader(tokenB)])
        XCTAssertEqual(stateB.status, 401)
        XCTAssertEqual(stateB.json["approvalRequired"] as? Bool, true)
        XCTAssertNil(stateB.headers["set-cookie"])

        let snapshotAfter = await store.snapshot()
        XCTAssertEqual(snapshotAfter.devices.map(\.id), [deviceA.id])
        XCTAssertEqual(snapshotAfter.pending.map(\.id), [pendingB.id])
    }

    func testClaimStatesAndCookieClearing() async throws {
        let missing = try request("/api/access/claim")
        XCTAssertEqual(missing.status, 404)
        XCTAssertEqual(missing.json["state"] as? String, "missing")
        XCTAssertNil(missing.headers["set-cookie"])

        let staleToken = String(repeating: "f", count: 64)
        let stale = try request("/api/access/claim", headers: ["Cookie": cookieHeader(staleToken)])
        XCTAssertEqual(stale.status, 404)
        XCTAssertEqual(stale.json["state"] as? String, "missing")
        let staleClear = try XCTUnwrap(stale.headers["set-cookie"])
        XCTAssertTrue(staleClear.hasPrefix("tr_device=;"))
        XCTAssertTrue(staleClear.contains("Max-Age=0"))
        assertSecureCookie(staleClear)

        let page = try request("/", headers: ["Accept": "text/html"])
        let token = try deviceToken(from: page)
        let snapshot = await store.snapshot()
        let pending = try XCTUnwrap(snapshot.pending.first)
        let denyResult = await store.deny(pendingID: pending.id)
        guard case .success = denyResult else {
            return XCTFail("Deny failed: \(denyResult)")
        }
        let denied = try request("/api/access/claim", headers: ["Cookie": cookieHeader(token)])
        XCTAssertEqual(denied.status, 200)
        XCTAssertEqual(denied.json["state"] as? String, "denied")
        let deniedClear = try XCTUnwrap(denied.headers["set-cookie"])
        XCTAssertTrue(deniedClear.hasPrefix("tr_device=;"))
        XCTAssertTrue(deniedClear.contains("Max-Age=0"))
        assertSecureCookie(deniedClear)

        let nextPage = try request("/", headers: ["Accept": "text/html"])
        XCTAssertEqual(nextPage.status, 200)
        let nextToken = try deviceToken(from: nextPage)
        let nextSnapshot = await store.snapshot()
        XCTAssertEqual(nextSnapshot.pending.count, 1)
        clock.advance(HostAccessStore.pendingTTL + 1)
        let expired = try request("/api/access/claim", headers: ["Cookie": cookieHeader(nextToken)])
        XCTAssertEqual(expired.status, 404)
        XCTAssertEqual(expired.json["state"] as? String, "expired")
        let expiredClear = try XCTUnwrap(expired.headers["set-cookie"])
        XCTAssertTrue(expiredClear.hasPrefix("tr_device=;"))
        XCTAssertTrue(expiredClear.contains("Max-Age=0"))
        assertSecureCookie(expiredClear)
    }

    func testPendingPerIPRateLimitOverHTTP() async throws {
        for _ in 0..<HostAccessStore.maxPendingPerIP {
            let page = try request("/", headers: ["Accept": "text/html"])
            XCTAssertEqual(page.status, 200)
            XCTAssertNotNil(page.headers["set-cookie"])
        }
        let fifth = try request("/", headers: ["Accept": "text/html"])
        XCTAssertEqual(fifth.status, 429)
        XCTAssertEqual(fifth.headers["retry-after"], "60")
        XCTAssertNil(fifth.headers["set-cookie"])
        XCTAssertTrue(html(fifth).contains("Too many approval requests"))
        let snapshot = await store.snapshot()
        XCTAssertEqual(snapshot.pending.count, HostAccessStore.maxPendingPerIP)
    }

    func testDirectAdminEndpointsAreForbiddenEvenForApprovedDevices() async throws {
        let page = try request("/", headers: ["Accept": "text/html"])
        let token = try deviceToken(from: page)
        let snapshot = await store.snapshot()
        let pending = try XCTUnwrap(snapshot.pending.first)
        let approveResult = await store.approve(pendingID: pending.id)
        guard case .success(let device) = approveResult else {
            return XCTFail("Approval failed: \(approveResult)")
        }
        let origin = "https://127.0.0.1:\(directPort)"

        let getAdmin = try request("/api/access", headers: ["Cookie": cookieHeader(token)])
        XCTAssertEqual(getAdmin.status, 403)
        XCTAssertEqual(getAdmin.json["error"] as? String, "Local access required.")

        let approveRemote = try request(
            "/api/access/pending/\(pending.id)/approve",
            method: "POST",
            headers: ["Cookie": cookieHeader(token), "Origin": origin]
        )
        XCTAssertEqual(approveRemote.status, 403)

        let revokeRemote = try request(
            "/api/access/devices/\(device.id)/revoke",
            method: "POST",
            headers: ["Origin": origin]
        )
        XCTAssertEqual(revokeRemote.status, 403)

        let claimPost = try request("/api/access/claim", method: "POST", headers: [
            "Cookie": cookieHeader(token),
            "Origin": origin
        ])
        XCTAssertEqual(claimPost.status, 403)

        let stillValid = await store.isValidDevice(device.id)
        XCTAssertTrue(stillValid)
    }

    func testApprovedStateChangingRequestsRequireSameOrigin() async throws {
        let page = try request("/", headers: ["Accept": "text/html"])
        let token = try deviceToken(from: page)
        let snapshot = await store.snapshot()
        let pending = try XCTUnwrap(snapshot.pending.first)
        let approveResult = await store.approve(pendingID: pending.id)
        guard case .success(let device) = approveResult else {
            return XCTFail("Approval failed: \(approveResult)")
        }
        let origin = "https://127.0.0.1:\(directPort)"

        let badOrigin = try request("/api/state", method: "POST", headers: [
            "Cookie": cookieHeader(token),
            "Origin": "http://attacker.example"
        ], body: Data("{}".utf8))
        XCTAssertEqual(badOrigin.status, 403)

        let missingOrigin = try request("/api/state", method: "POST", headers: [
            "Cookie": cookieHeader(token)
        ], body: Data("{}".utf8))
        XCTAssertEqual(missingOrigin.status, 403)

        let goodOrigin = try request("/api/state", method: "POST", headers: [
            "Cookie": cookieHeader(token),
            "Origin": origin
        ], body: Data("{}".utf8))
        XCTAssertEqual(goodOrigin.status, 200)
        XCTAssertEqual(goodOrigin.json["deviceID"] as? String, device.id)
        XCTAssertNil(goodOrigin.json["token"])
    }
    func testRetiredEnrollmentRoutesFollowNormalDirectGate() async throws {
        let origin = "https://127.0.0.1:\(directPort)"
        let pendingPage = try request("/", headers: ["Accept": "text/html"])
        let pendingToken = try deviceToken(from: pendingPage)
        let pendingCookie = cookieHeader(pendingToken)

        let arm = try request(
            "/api/enroll/arm",
            method: "POST",
            headers: ["Origin": origin, "Content-Type": "application/json"],
            body: Data("{\"challenge\":\"\(String(repeating: "a", count: 64))\"}".utf8)
        )
        XCTAssertEqual(arm.status, 401)
        XCTAssertEqual(arm.json["error"] as? String, "Device approval required.")
        XCTAssertEqual(arm.json["approvalRequired"] as? Bool, true)
        XCTAssertNil(arm.headers["set-cookie"])

        let exchange = try request(
            "/api/enroll/exchange",
            method: "POST",
            headers: ["Origin": origin, "Content-Type": "application/x-www-form-urlencoded"],
            body: Data("id=\(String(repeating: "0", count: 32))&verifier=\(String(repeating: "a", count: 64))".utf8)
        )
        XCTAssertEqual(exchange.status, 401)
        XCTAssertEqual(exchange.json["error"] as? String, "Device approval required.")
        XCTAssertEqual(exchange.json["approvalRequired"] as? Bool, true)
        XCTAssertNil(exchange.headers["set-cookie"])

        // `/enroll` without an HTML navigation Accept header follows the same
        // normal approval gate as any other path.
        let enroll = try request("/enroll", headers: ["Cookie": pendingCookie])
        XCTAssertEqual(enroll.status, 401)
        XCTAssertEqual(enroll.json["error"] as? String, "Device approval required.")
        XCTAssertNil(enroll.headers["set-cookie"])

        let snapshot = await store.snapshot()
        XCTAssertEqual(snapshot.pending.count, 1)
        XCTAssertEqual(snapshot.devices.count, 0)

        // Once approved, retired paths are ordinary unknown routes.
        let pending = try XCTUnwrap(snapshot.pending.first)
        let approved = await store.approve(pendingID: pending.id)
        guard case .success = approved else {
            return XCTFail("Approval failed: \(approved)")
        }
        let approvedEnroll = try request("/enroll", headers: ["Cookie": pendingCookie])
        XCTAssertEqual(approvedEnroll.status, 404)
    }

}
