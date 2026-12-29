import Foundation
import XCTest
@testable import TailRemote

final class ServeAccessHTTPTests: XCTestCase {
    private let serveHost = "mac.tail12345.ts.net:7443"
    private var serveOrigin: String { "https://\(serveHost)" }

    private enum LiveIPs {
        case automatic
        case provider([String]?)
    }

    private func makeStore(_ prefix: String) throws -> (HostAccessStore, URL) {
        let root = try accessTestTempDirectory(prefix)
        let store = HostAccessStore(
            path: root.appendingPathComponent("access.json"),
            hostName: { "Test Host" }
        )
        return (store, root)
    }

    private func withServeServer(
        store: HostAccessStore,
        serveURL: URL? = URL(string: "https://mac.tail12345.ts.net:7443"),
        selfIPs: [String] = ["100.64.0.1"],
        liveIPs: LiveIPs = .provider(["100.64.0.1"]),
        loopbackOwner: @escaping HostHTTPServer.LoopbackOwnerVerifier = { _, _, _ in true },
        body: (HostHTTPServer, UInt16) async throws -> Void
    ) async throws {
        let root = try accessTestTempDirectory("serve-access")
        defer { try? FileManager.default.removeItem(at: root) }
        let webRoot = root.appendingPathComponent("Web", isDirectory: true)
        try FileManager.default.createDirectory(at: webRoot, withIntermediateDirectories: true)
        try Data("<!doctype html><title>serve fixture</title>".utf8).write(
            to: webRoot.appendingPathComponent("index.html")
        )
        let host = await MainActor.run { HostController(accessStore: store) }
        var provider: HostHTTPServer.LiveSelfIPProvider?
        switch liveIPs {
        case .automatic:
            provider = nil
        case .provider(let ips):
            provider = { ips }
        }
        let server = HostHTTPServer(
            webRoot: webRoot,
            port: 0,
            handler: { req in await host.handle(req) },
            createUpload: { _, _, _, _, _, _ in
                throw PlatformError("unused", status: 500)
            },
            downloadLookup: { _ in nil },
            tailscaleProxyVerifier: { _, _, _ in true },
            loopbackOwnerVerifier: loopbackOwner,
            liveSelfIPProvider: provider,
            accessStore: store
        )
        let runTask = Task { try await server.run() }
        do {
            try await server.waitUntilListening()
            let listeningPort = await server.listeningPort
            let port = try XCTUnwrap(listeningPort)
            await server.setRemoteURL(serveURL, selfIPs: selfIPs)
            try await body(server, port)
        } catch {
            await server.stop()
            runTask.cancel()
            _ = await runTask.result
            throw error
        }
        await server.stop()
        runTask.cancel()
        _ = await runTask.result
    }

    private func serveRequest(
        port: UInt16,
        method: String = "GET",
        path: String,
        host: String? = nil,
        xff: String? = "100.64.0.99",
        headers: [String: String] = [:],
        body: Data = Data()
    ) throws -> WireResponse {
        let client = try TCPClient(host: "127.0.0.1", port: port)
        var fields = headers
        let resolvedHost = host ?? serveHost
        if !fields.keys.contains(where: { $0.lowercased() == "host" }) {
            fields["Host"] = resolvedHost
        }
        if let xff, !fields.keys.contains(where: { $0.lowercased() == "x-forwarded-for" }) {
            fields["X-Forwarded-For"] = xff
        }
        if !fields.keys.contains(where: { $0.lowercased() == "content-length" }) {
            fields["Content-Length"] = String(body.count)
        }
        var lines = ["\(method) \(path) HTTP/1.1", "Connection: close"]
        for (key, value) in fields {
            lines.append("\(key): \(value)")
        }
        try client.write(lines.joined(separator: "\r\n") + "\r\n\r\n")
        if !body.isEmpty {
            try client.write(body)
        }
        return try client.response(head: method == "HEAD")
    }

    private func cookieToken(_ setCookie: String) -> String? {
        for part in setCookie.split(separator: ";") {
            let trimmed = part.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("tr_device=") {
                let value = String(trimmed.dropFirst("tr_device=".count))
                return HostAccessCrypto.isValidToken(value) ? value : nil
            }
        }
        return nil
    }

    // MARK: - Remote Serve approval

    func testServeRemoteApprovalWaitingClaimAndApprovedRoutes() async throws {
        let (store, root) = try makeStore("serve-remote")
        defer { try? FileManager.default.removeItem(at: root) }
        try await withServeServer(store: store) { _, port in
            let unapproved = try serveRequest(port: port, path: "/api/device")
            XCTAssertEqual(unapproved.status, 401)
            XCTAssertEqual(unapproved.json["approvalRequired"] as? Bool, true)
            XCTAssertEqual(unapproved.json["authRequired"] as? Bool, true)
            XCTAssertNil(unapproved.headers["set-cookie"])
            let initial = await store.snapshot()
            XCTAssertEqual(initial.pending.count, 0)

            // A stale device cookie is cleared without creating pending state.
            let stale = try serveRequest(
                port: port,
                path: "/api/device",
                headers: ["Cookie": testDeviceCookie(String(repeating: "f", count: 64))]
            )
            XCTAssertEqual(stale.status, 401)
            XCTAssertEqual(stale.json["approvalRequired"] as? Bool, true)
            let staleClear = try XCTUnwrap(stale.headers["set-cookie"])
            XCTAssertTrue(staleClear.hasPrefix("tr_device=;"))
            XCTAssertTrue(staleClear.contains("Max-Age=0"))
            let afterStale = await store.snapshot()
            XCTAssertEqual(afterStale.pending.count, 0)

            let page = try serveRequest(
                port: port,
                path: "/",
                headers: [
                    "Accept": "text/html",
                    "User-Agent": "ServeProbe/1.0",
                    "Tailscale-User-Login": "alice@example",
                    "Tailscale-User-Name": "Alice"
                ]
            )
            XCTAssertEqual(page.status, 200)
            XCTAssertEqual(page.headers["cache-control"], "no-store")
            XCTAssertEqual(page.headers["referrer-policy"], "no-referrer")
            XCTAssertTrue(page.headers["content-security-policy"]?.contains("default-src 'none'") ?? false)
            let pageCookie = try XCTUnwrap(page.headers["set-cookie"])
            XCTAssertTrue(pageCookie.contains("Secure"))
            XCTAssertTrue(pageCookie.contains("HttpOnly"))
            XCTAssertTrue(pageCookie.contains("SameSite=Lax"))
            let token = try XCTUnwrap(cookieToken(pageCookie))
            let pageHTML = String(decoding: page.body, as: UTF8.self)
            XCTAssertFalse(pageHTML.contains(token))
            XCTAssertFalse(pageHTML.contains("tr_direct="))

            let afterPage = await store.snapshot()
            XCTAssertEqual(afterPage.pending.count, 1)
            let pending = try XCTUnwrap(afterPage.pending.first)
            XCTAssertEqual(pending.ip, "100.64.0.99")
            XCTAssertEqual(pending.peer, "100.64.0.99")
            XCTAssertEqual(pending.login, "alice@example")
            XCTAssertEqual(pending.name, "Alice")
            XCTAssertEqual(pending.userAgent, "ServeProbe/1.0")
            XCTAssertTrue(pageHTML.contains(pending.code))
            XCTAssertEqual(afterPage.devices.count, 0)

            let pendingAPI = try serveRequest(
                port: port,
                path: "/api/device",
                headers: ["Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(pendingAPI.status, 401)
            XCTAssertEqual(pendingAPI.json["approvalRequired"] as? Bool, true)
            XCTAssertNil(pendingAPI.headers["set-cookie"])

            let claimPending = try serveRequest(
                port: port,
                path: "/api/access/claim",
                headers: ["Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(claimPending.status, 200)
            XCTAssertEqual(claimPending.json["state"] as? String, "pending")
            XCTAssertEqual(claimPending.json["code"] as? String, pending.code)

            let approve = await store.approve(pendingID: pending.id)
            guard case .success(let device) = approve else {
                return XCTFail("approve failed: \(approve)")
            }
            let claimApproved = try serveRequest(
                port: port,
                path: "/api/access/claim",
                headers: ["Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(claimApproved.status, 200)
            XCTAssertEqual(claimApproved.json["state"] as? String, "approved")

            let approved = try serveRequest(
                port: port,
                path: "/api/device",
                headers: ["Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(approved.status, 200)
            XCTAssertEqual(approved.json["viewing"] as? Bool, false)
            XCTAssertNil(approved.headers["set-cookie"])

            let status = try serveRequest(
                port: port,
                path: "/api/status",
                headers: ["Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(status.status, 200)
            XCTAssertEqual(status.json["localSettings"] as? Bool, false)
            let direct = try XCTUnwrap(status.json["direct"] as? [String: Any])
            XCTAssertEqual(direct["approvalRequired"] as? Bool, true)

            let admin = try serveRequest(
                port: port,
                path: "/api/access",
                headers: ["Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(admin.status, 403)

            let state = await store.snapshot()
            XCTAssertEqual(state.pending.count, 0)
            XCTAssertEqual(state.devices.map(\.id), [device.id])
        }
    }

    func testServeRetiredTokenSurfacesWaitForApproval() async throws {
        let (store, root) = try makeStore("serve-retired-token")
        defer { try? FileManager.default.removeItem(at: root) }
        let legacy = String(repeating: "0123456789abcdef", count: 4)
        try await withServeServer(store: store) { _, port in
            for path in ["/T/\(legacy)", "/t/\(legacy)"] {
                let response = try serveRequest(port: port, path: path)
                XCTAssertEqual(response.status, 401, path)
                XCTAssertEqual(response.json["approvalRequired"] as? Bool, true, path)
                XCTAssertNil(response.headers["set-cookie"], path)
                XCTAssertNil(response.headers["location"], path)
            }
            let legacyCookie = try serveRequest(
                port: port,
                path: "/api/device",
                headers: ["Cookie": "tr_direct=\(legacy)"]
            )
            XCTAssertEqual(legacyCookie.status, 401)
            XCTAssertEqual(legacyCookie.json["approvalRequired"] as? Bool, true)

            let query = try serveRequest(
                port: port,
                path: "/?token=\(legacy)",
                headers: ["Accept": "text/html"]
            )
            XCTAssertEqual(query.status, 200)
            XCTAssertNil(query.headers["location"])
            let setCookie = try XCTUnwrap(query.headers["set-cookie"])
            XCTAssertTrue(setCookie.contains("tr_device="))
            XCTAssertFalse(setCookie.contains("tr_direct="))
            let html = String(decoding: query.body, as: UTF8.self)
            XCTAssertFalse(html.contains(legacy))
            XCTAssertTrue(html.contains("Device approval required"))
            let snapshot = await store.snapshot()
            XCTAssertEqual(snapshot.pending.count, 1)
            XCTAssertEqual(snapshot.devices.count, 0)
        }
    }

    func testServeEnrollmentRoutesAreNeverServedThroughServe() async throws {
        let (store, root) = try makeStore("serve-enroll-blocked")
        defer { try? FileManager.default.removeItem(at: root) }
        try await withServeServer(store: store) { _, port in
            let page = try serveRequest(port: port, path: "/enroll")
            XCTAssertEqual(page.status, 403)
            let arm = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/arm",
                headers: ["Origin": serveOrigin, "Content-Type": "application/json"],
                body: Data("{\"challenge\":\"\(String(repeating: "a", count: 64))\"}".utf8)
            )
            XCTAssertEqual(arm.status, 403)
            let snapshot = await store.snapshot()
            XCTAssertEqual(snapshot.pending.count, 0)
            XCTAssertEqual(snapshot.devices.count, 0)
            XCTAssertEqual(snapshot.selfEnroll, .inactive)
        }
    }

    // MARK: - Self-source Serve

    func testServeSelfSourceUnapprovedIsRejectedWithoutState() async throws {
        let (store, root) = try makeStore("serve-self-unapproved")
        defer { try? FileManager.default.removeItem(at: root) }
        try await withServeServer(
            store: store,
            selfIPs: ["100.64.0.9"],
            liveIPs: .provider(["100.64.0.9"])
        ) { _, port in
            let api = try serveRequest(port: port, path: "/api/device", xff: "100.64.0.9")
            XCTAssertEqual(api.status, 403)
            XCTAssertEqual(api.json["error"] as? String, "Self Tailscale Serve requests are not allowed.")
            XCTAssertNil(api.headers["set-cookie"])

            let page = try serveRequest(
                port: port,
                path: "/",
                xff: "100.64.0.9",
                headers: ["Accept": "text/html"]
            )
            XCTAssertEqual(page.status, 403)
            XCTAssertNil(page.headers["set-cookie"])

            let claim = try serveRequest(port: port, path: "/api/access/claim", xff: "100.64.0.9")
            XCTAssertEqual(claim.status, 403)
            XCTAssertNil(claim.headers["set-cookie"])

            let exchange = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/exchange",
                host: serveHost,
                xff: "100.64.0.9",
                headers: ["Origin": serveOrigin, "Content-Type": "application/x-www-form-urlencoded"],
                body: Data("id=\(String(repeating: "0", count: 32))&verifier=\(String(repeating: "a", count: 64))".utf8)
            )
            XCTAssertEqual(exchange.status, 403)
            XCTAssertNil(exchange.headers["set-cookie"])

            let snapshot = await store.snapshot()
            XCTAssertEqual(snapshot.pending.count, 0)
            XCTAssertEqual(snapshot.devices.count, 0)
            XCTAssertEqual(snapshot.selfEnroll, .inactive)
        }
    }

    func testServeSelfSourceApprovedCookieAllowsNormalRoutesButNeverClaimOrAdmin() async throws {
        let (store, root) = try makeStore("serve-self-approved")
        defer { try? FileManager.default.removeItem(at: root) }
        let approved = try await addTestApprovedDevice(to: store, label: "Existing Device")
        let cookie = testDeviceCookie(approved.token)
        try await withServeServer(
            store: store,
            selfIPs: ["100.64.0.9"],
            liveIPs: .provider(["100.64.0.9"])
        ) { _, port in
            let normal = try serveRequest(
                port: port,
                path: "/api/device",
                xff: "100.64.0.9",
                headers: ["Cookie": cookie]
            )
            XCTAssertEqual(normal.status, 200)

            let claim = try serveRequest(
                port: port,
                path: "/api/access/claim",
                xff: "100.64.0.9",
                headers: ["Cookie": cookie]
            )
            XCTAssertEqual(claim.status, 403)

            let admin = try serveRequest(
                port: port,
                path: "/api/access",
                xff: "100.64.0.9",
                headers: ["Cookie": cookie]
            )
            XCTAssertEqual(admin.status, 403)

            let enrollStart = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/access/self-enroll/start",
                xff: "100.64.0.9",
                headers: ["Origin": serveOrigin, "Cookie": cookie]
            )
            XCTAssertEqual(enrollStart.status, 403)

            let deviceAdd = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/access/devices",
                xff: "100.64.0.9",
                headers: ["Origin": serveOrigin, "Cookie": cookie, "Content-Type": "application/json"],
                body: Data("{\"label\":\"Nope\",\"unattended\":true}".utf8)
            )
            XCTAssertEqual(deviceAdd.status, 403)

            let snapshot = await store.snapshot()
            XCTAssertEqual(snapshot.pending.count, 0)
            XCTAssertEqual(snapshot.devices.count, 1)
        }
    }

    // MARK: - Fail-closed source classification

    func testServeSourceClassificationFailsClosed() async throws {
        let (store, root) = try makeStore("serve-fail-closed")
        defer { try? FileManager.default.removeItem(at: root) }
        let many = (1...33).map { "100.64.0.\($0)" }
        let cases: [(String, [String], LiveIPs, String?)] = [
            ("live unavailable", ["100.64.0.1"], .provider(nil), "100.64.0.99"),
            ("live empty and no cached", [], .provider([]), "100.64.0.99"),
            ("only non-tailnet addresses", ["192.168.1.10"], .provider(["10.0.0.1"]), "100.64.0.99"),
            ("overflow", [], .provider(many), "100.64.0.99"),
            ("missing caller", ["100.64.0.1"], .provider(["100.64.0.1"]), nil),
            ("non-tailnet caller", ["100.64.0.1"], .provider(["100.64.0.1"]), "192.168.1.99")
        ]
        for (name, selfIPs, live, xff) in cases {
            try await withServeServer(store: store, selfIPs: selfIPs, liveIPs: live) { _, port in
                let response = try serveRequest(
                    port: port,
                    path: "/api/device",
                    xff: xff,
                    headers: ["Accept": "text/html"]
                )
                XCTAssertEqual(response.status, 403, name)
                XCTAssertNil(response.headers["set-cookie"], name)
                let snapshot = await store.snapshot()
                XCTAssertEqual(snapshot.pending.count, 0, name)
                XCTAssertEqual(snapshot.devices.count, 0, name)
            }
        }
    }

    // MARK: - Loopback enrollment page and arm

    func testLoopbackEnrollPageAndArmContract() async throws {
        let (store, root) = try makeStore("serve-enroll-loopback")
        defer { try? FileManager.default.removeItem(at: root) }
        try await withServeServer(store: store) { _, port in
            let localHost = "127.0.0.1:\(port)"
            let idle = try serveRequest(port: port, path: "/enroll", host: localHost, xff: nil)
            XCTAssertEqual(idle.status, 200)
            XCTAssertEqual(idle.headers["content-type"], "text/html; charset=utf-8")
            XCTAssertFalse(idle.headers["content-security-policy"]?.contains("form-action") ?? true)
            let idleHTML = String(decoding: idle.body, as: UTF8.self)
            XCTAssertTrue(idleHTML.contains("No enrollment is in progress"))
            XCTAssertNil(idle.headers["set-cookie"])

            guard case .success(let expiresAt) = await store.beginSelfEnroll() else {
                return XCTFail("beginSelfEnroll failed")
            }
            let page = try serveRequest(port: port, path: "/enroll", host: localHost, xff: nil)
            XCTAssertEqual(page.status, 200)
            XCTAssertNil(page.headers["set-cookie"])
            XCTAssertEqual(page.headers["referrer-policy"], "no-referrer")
            XCTAssertEqual(page.headers["x-frame-options"], "DENY")
            let csp = try XCTUnwrap(page.headers["content-security-policy"])
            XCTAssertTrue(csp.contains("default-src 'none'"))
            XCTAssertTrue(csp.contains("frame-ancestors 'none'"))
            XCTAssertTrue(csp.contains("form-action \(serveOrigin)"))
            let pageHTML = String(decoding: page.body, as: UTF8.self)
            XCTAssertTrue(pageHTML.contains("action=\"\(serveOrigin)/api/enroll/exchange\""))
            XCTAssertTrue(pageHTML.contains("/api/enroll/arm"))
            XCTAssertTrue(pageHTML.contains("'X-TailRemote-Bootstrap':'1'"))
            XCTAssertFalse(pageHTML.contains("tr_device"))
            XCTAssertFalse(pageHTML.contains("verifier\":\""))

            // Same-owner loopback checks reject wrong Host, XFF, and non-GET.
            XCTAssertEqual(
                try serveRequest(port: port, path: "/enroll", host: "localhost:\(port)", xff: nil).status,
                403
            )
            XCTAssertEqual(
                try serveRequest(port: port, path: "/enroll", host: localHost, xff: "100.64.0.9").status,
                403
            )
            XCTAssertEqual(
                try serveRequest(port: port, method: "POST", path: "/enroll", host: localHost, xff: nil).status,
                405
            )

            let verifier = String(repeating: "b", count: 64)
            let challenge = try XCTUnwrap(HostAccessCrypto.sha256Hex(verifier))
            let armHeaders = [
                "Origin": "http://127.0.0.1:\(port)",
                "Content-Type": "application/json",
                "X-TailRemote-Bootstrap": "1"
            ]
            let arm = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/arm",
                host: localHost,
                xff: nil,
                headers: armHeaders,
                body: Data("{\"challenge\":\"\(challenge)\"}".utf8)
            )
            XCTAssertEqual(arm.status, 200)
            XCTAssertEqual((arm.json["id"] as? String)?.count, 32)
            XCTAssertEqual((arm.json["id"] as? String)?.allSatisfy { "0123456789abcdef".contains($0) }, true)
            XCTAssertEqual((arm.json["expiresAt"] as? NSNumber)?.int64Value, HostAccessTimestamp.epoch(expiresAt))
            let armedMode = await store.selfEnrollPageMode()
            XCTAssertEqual(armedMode, .armed)
            let armedPage = try serveRequest(port: port, path: "/enroll", host: localHost, xff: nil)
            XCTAssertEqual(armedPage.status, 200)
            XCTAssertFalse(armedPage.headers["content-security-policy"]?.contains("form-action") ?? true)
            XCTAssertFalse(String(decoding: armedPage.body, as: UTF8.self).contains("/api/enroll/arm"))

            let secondArm = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/arm",
                host: localHost,
                xff: nil,
                headers: armHeaders,
                body: Data("{\"challenge\":\"\(challenge)\"}".utf8)
            )
            XCTAssertEqual(secondArm.status, 409)

            let missingBootstrap = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/arm",
                host: localHost,
                xff: nil,
                headers: ["Origin": "http://127.0.0.1:\(port)", "Content-Type": "application/json"],
                body: Data("{\"challenge\":\"\(challenge)\"}".utf8)
            )
            XCTAssertEqual(missingBootstrap.status, 403)

            let wrongOrigin = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/arm",
                host: localHost,
                xff: nil,
                headers: [
                    "Origin": serveOrigin,
                    "Content-Type": "application/json",
                    "X-TailRemote-Bootstrap": "1"
                ],
                body: Data("{\"challenge\":\"\(challenge)\"}".utf8)
            )
            XCTAssertEqual(wrongOrigin.status, 403)

            let getArm = try serveRequest(port: port, path: "/api/enroll/arm", host: localHost, xff: nil)
            XCTAssertEqual(getArm.status, 405)

            let formArm = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/arm",
                host: localHost,
                xff: nil,
                headers: [
                    "Origin": "http://127.0.0.1:\(port)",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "X-TailRemote-Bootstrap": "1"
                ],
                body: Data("challenge=\(challenge)".utf8)
            )
            XCTAssertEqual(formArm.status, 400)

            let invalidChallenge = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/arm",
                host: localHost,
                xff: nil,
                headers: armHeaders,
                body: Data("{\"challenge\":\"short\"}".utf8)
            )
            XCTAssertEqual(invalidChallenge.status, 400)
        }
    }

    func testLoopbackEnrollRequiresSameOwnerAndServeAvailability() async throws {
        let (store, root) = try makeStore("serve-enroll-owner")
        defer { try? FileManager.default.removeItem(at: root) }
        guard case .success = await store.beginSelfEnroll() else {
            return XCTFail("beginSelfEnroll failed")
        }
        let verifier = String(repeating: "c", count: 64)
        let challenge = try XCTUnwrap(HostAccessCrypto.sha256Hex(verifier))
        try await withServeServer(
            store: store,
            loopbackOwner: { _, _, _ in false }
        ) { _, port in
            let localHost = "127.0.0.1:\(port)"
            XCTAssertEqual(
                try serveRequest(port: port, path: "/enroll", host: localHost, xff: nil).status,
                403
            )
            XCTAssertEqual(
                try serveRequest(
                    port: port,
                    method: "POST",
                    path: "/api/enroll/arm",
                    host: localHost,
                    xff: nil,
                    headers: [
                        "Origin": "http://127.0.0.1:\(port)",
                        "Content-Type": "application/json",
                        "X-TailRemote-Bootstrap": "1"
                    ],
                    body: Data("{\"challenge\":\"\(challenge)\"}".utf8)
                ).status,
                403
            )
        }
        let stillReady = await store.selfEnrollPageMode()
        XCTAssertEqual(stillReady, .ready)

        try await withServeServer(store: store, serveURL: nil) { _, port in
            let unavailable = try serveRequest(
                port: port,
                path: "/enroll",
                host: "127.0.0.1:\(port)",
                xff: nil
            )
            XCTAssertEqual(unavailable.status, 200)
            let html = String(decoding: unavailable.body, as: UTF8.self)
            XCTAssertTrue(html.contains("Tailscale Serve is not available"))
            XCTAssertFalse(html.contains("enroll-form"))
            XCTAssertFalse(unavailable.headers["content-security-policy"]?.contains("form-action") ?? true)
        }
    }

    // MARK: - Self-enrollment exchange

    func testSelfEnrollExchangeCreatesDeviceOnceAndSupportsBothContentTypes() async throws {
        let (store, root) = try makeStore("serve-exchange")
        defer { try? FileManager.default.removeItem(at: root) }
        let verifier = String(repeating: "d", count: 64)
        let challenge = try XCTUnwrap(HostAccessCrypto.sha256Hex(verifier))
        try await withServeServer(
            store: store,
            selfIPs: ["100.64.0.9"],
            liveIPs: .provider(["100.64.0.9"])
        ) { _, port in
            guard case .success = await store.beginSelfEnroll() else {
                return XCTFail("beginSelfEnroll failed")
            }
            guard case .success(let arm) = await store.armSelfEnroll(challenge: challenge) else {
                return XCTFail("armSelfEnroll failed")
            }
            let formBody = Data("id=\(arm.id)&verifier=\(verifier)".utf8)
            let exchangeOrigin = "http://127.0.0.1:\(port)"

            // Wrong Origin is rejected before the store consumes the enrollment.
            let badOrigin = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/exchange",
                xff: "100.64.0.9",
                headers: [
                    "Origin": "https://evil.example",
                    "Content-Type": "application/x-www-form-urlencoded"
                ],
                body: formBody
            )
            XCTAssertEqual(badOrigin.status, 403)
            XCTAssertNil(badOrigin.headers["set-cookie"])
            let stillArmed = await store.selfEnrollPageMode()
            XCTAssertEqual(stillArmed, .armed)

            let exchange = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/exchange",
                xff: "100.64.0.9",
                headers: [
                    "Origin": serveOrigin,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "User-Agent": "EnrollBrowser/1.0",
                    "Tailscale-User-Login": "attacker@example",
                    "Tailscale-User-Name": "Attacker"
                ],
                body: formBody
            )
            XCTAssertEqual(exchange.status, 302)
            XCTAssertEqual(exchange.headers["location"], "/")
            XCTAssertEqual(exchange.headers["cache-control"], "no-store")
            let setCookie = try XCTUnwrap(exchange.headers["set-cookie"])
            XCTAssertTrue(setCookie.contains("HttpOnly"))
            XCTAssertTrue(setCookie.contains("Secure"))
            XCTAssertTrue(setCookie.contains("SameSite=Lax"))
            XCTAssertTrue(setCookie.contains("Path=/"))
            XCTAssertTrue(setCookie.contains("Max-Age=31536000"))
            let token = try XCTUnwrap(cookieToken(setCookie))

            let state = await store.snapshot()
            XCTAssertEqual(state.pending.count, 0)
            XCTAssertEqual(state.selfEnroll, .inactive)
            XCTAssertEqual(state.devices.count, 1)
            let device = try XCTUnwrap(state.devices.first)
            XCTAssertEqual(device.name, "Test Host - this browser")
            XCTAssertEqual(device.peer, "this host")
            XCTAssertEqual(device.ip, "100.64.0.9")
            XCTAssertEqual(device.userAgent, "EnrollBrowser/1.0")
            XCTAssertEqual(device.login, "")
            XCTAssertEqual(device.unattended, false)
            let auth = await store.authenticate(token: token)
            XCTAssertEqual(auth, .approved(deviceID: device.id))

            // Approved self-source browser keeps normal routes but not claim/admin.
            let normal = try serveRequest(
                port: port,
                path: "/api/device",
                xff: "100.64.0.9",
                headers: ["Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(normal.status, 200)
            let claim = try serveRequest(
                port: port,
                path: "/api/access/claim",
                xff: "100.64.0.9",
                headers: ["Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(claim.status, 403)
            let admin = try serveRequest(
                port: port,
                path: "/api/access",
                xff: "100.64.0.9",
                headers: ["Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(admin.status, 403)

            // Single use: a matching replay is rejected and creates nothing.
            let replay = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/exchange",
                xff: "100.64.0.9",
                headers: [
                    "Origin": serveOrigin,
                    "Content-Type": "application/x-www-form-urlencoded"
                ],
                body: formBody
            )
            XCTAssertEqual(replay.status, 403)
            XCTAssertNil(replay.headers["set-cookie"])
            let afterReplay = await store.snapshot()
            XCTAssertEqual(afterReplay.devices.count, 1)
            XCTAssertEqual(afterReplay.pending.count, 0)

            // JSON exchange accepts the loopback page's Origin as well.
            guard case .success = await store.beginSelfEnroll() else {
                return XCTFail("second beginSelfEnroll failed")
            }
            guard case .success(let arm2) = await store.armSelfEnroll(challenge: challenge) else {
                return XCTFail("second armSelfEnroll failed")
            }
            let jsonExchange = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/exchange",
                xff: "100.64.0.9",
                headers: [
                    "Origin": exchangeOrigin,
                    "Content-Type": "application/json"
                ],
                body: Data("{\"id\":\"\(arm2.id)\",\"verifier\":\"\(verifier)\"}".utf8)
            )
            XCTAssertEqual(jsonExchange.status, 302)
            let jsonCookie = try XCTUnwrap(jsonExchange.headers["set-cookie"])
            XCTAssertNotNil(cookieToken(jsonCookie))
            let afterJSON = await store.snapshot()
            XCTAssertEqual(afterJSON.devices.count, 2)
            XCTAssertEqual(afterJSON.pending.count, 0)

            // A matching id with a wrong verifier consumes the enrollment.
            guard case .success = await store.beginSelfEnroll() else {
                return XCTFail("third beginSelfEnroll failed")
            }
            guard case .success(let arm3) = await store.armSelfEnroll(challenge: challenge) else {
                return XCTFail("third armSelfEnroll failed")
            }
            let wrongVerifier = String(repeating: "e", count: 64)
            let wrong = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/exchange",
                xff: "100.64.0.9",
                headers: [
                    "Origin": serveOrigin,
                    "Content-Type": "application/x-www-form-urlencoded"
                ],
                body: Data("id=\(arm3.id)&verifier=\(wrongVerifier)".utf8)
            )
            XCTAssertEqual(wrong.status, 403)
            XCTAssertNil(wrong.headers["set-cookie"])
            XCTAssertEqual(wrong.json["error"] as? String, "Enrollment failed or expired.")
            let consumed = await store.snapshot()
            XCTAssertEqual(consumed.selfEnroll, .inactive)
            XCTAssertEqual(consumed.devices.count, 2)

            let consumedReplay = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/exchange",
                xff: "100.64.0.9",
                headers: [
                    "Origin": serveOrigin,
                    "Content-Type": "application/x-www-form-urlencoded"
                ],
                body: Data(
                    String(decoding: formBody, as: UTF8.self)
                        .replacingOccurrences(of: idForm(arm.id), with: idForm(arm3.id))
                        .utf8
                )
            )
            XCTAssertEqual(consumedReplay.status, 403)
            let afterConsumed = await store.snapshot()
            XCTAssertEqual(afterConsumed.devices.count, 2)
        }
    }

    private func idForm(_ id: String) -> String {
        "id=\(id)&verifier=\(String(repeating: "d", count: 64))"
    }
}
