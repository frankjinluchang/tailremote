import Foundation
import XCTest
@testable import TailRemote

final class ServeAccessHTTPTests: XCTestCase {
    private let serveHost = "mac.tail12345.ts.net:7443"
    private var serveOrigin: String { "https://\(serveHost)" }

    private func makeStore(_ prefix: String) throws -> (HostAccessStore, URL) {
        let root = try accessTestTempDirectory(prefix)
        let store = HostAccessStore(
            path: root.appendingPathComponent("access.json")
        )
        return (store, root)
    }

    private func withServeServer(
        store: HostAccessStore,
        serveURL: URL? = URL(string: "https://mac.tail12345.ts.net:7443"),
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
        let server = HostHTTPServer(
            webRoot: webRoot,
            port: 0,
            handler: { req in await host.handle(req) },
            createUpload: { _, _, _, _, _, _ in
                throw PlatformError("unused", status: 500)
            },
            downloadLookup: { _ in nil },
            tailscaleProxyVerifier: { _, _, _ in true },
            accessStore: store
        )
        let runTask = Task { try await server.run() }
        do {
            try await server.waitUntilListening()
            let listeningPort = await server.listeningPort
            let port = try XCTUnwrap(listeningPort)
            await server.setRemoteURL(serveURL)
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

    // MARK: - Retired enrollment routes

    func testServeRetiredEnrollmentRoutesFollowNormalGate() async throws {
        let (store, root) = try makeStore("serve-retired-enroll")
        defer { try? FileManager.default.removeItem(at: root) }
        try await withServeServer(store: store) { _, port in
            // Non-navigation requests get the normal approval-required response
            // instead of any enrollment-specific rejection or page.
            let enroll = try serveRequest(port: port, path: "/enroll")
            XCTAssertEqual(enroll.status, 401)
            XCTAssertEqual(enroll.json["error"] as? String, "Device approval required.")
            XCTAssertEqual(enroll.json["approvalRequired"] as? Bool, true)
            XCTAssertNil(enroll.headers["set-cookie"])

            let arm = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/arm",
                headers: ["Origin": serveOrigin, "Content-Type": "application/json"],
                body: Data("{\"challenge\":\"\(String(repeating: "a", count: 64))\"}".utf8)
            )
            XCTAssertEqual(arm.status, 401)
            XCTAssertEqual(arm.json["error"] as? String, "Device approval required.")
            XCTAssertEqual(arm.json["approvalRequired"] as? Bool, true)
            XCTAssertNil(arm.headers["set-cookie"])

            let exchange = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/enroll/exchange",
                headers: ["Origin": serveOrigin, "Content-Type": "application/x-www-form-urlencoded"],
                body: Data("id=\(String(repeating: "0", count: 32))&verifier=\(String(repeating: "a", count: 64))".utf8)
            )
            XCTAssertEqual(exchange.status, 401)
            XCTAssertEqual(exchange.json["error"] as? String, "Device approval required.")
            XCTAssertEqual(exchange.json["approvalRequired"] as? Bool, true)
            XCTAssertNil(exchange.headers["set-cookie"])

            let snapshot = await store.snapshot()
            XCTAssertEqual(snapshot.pending.count, 0)
            XCTAssertEqual(snapshot.devices.count, 0)
        }
    }

    // MARK: - Host's own browser follows the normal pending/approval flow

    func testHostBrowserUnapprovedFollowsNormalWaitingAndClaimFlow() async throws {
        let (store, root) = try makeStore("serve-host-browser-unapproved")
        defer { try? FileManager.default.removeItem(at: root) }
        let ownIP = "100.64.0.9"
        try await withServeServer(store: store) { _, port in
            let api = try serveRequest(port: port, path: "/api/device", xff: ownIP)
            XCTAssertEqual(api.status, 401)
            XCTAssertEqual(api.json["approvalRequired"] as? Bool, true)
            XCTAssertNil(api.headers["set-cookie"])
            let afterAPI = await store.snapshot()
            XCTAssertEqual(afterAPI.pending.count, 0)

            let page = try serveRequest(
                port: port,
                path: "/",
                xff: ownIP,
                headers: ["Accept": "text/html", "User-Agent": "OwnBrowser/1.0"]
            )
            XCTAssertEqual(page.status, 200)
            let pageCookie = try XCTUnwrap(page.headers["set-cookie"])
            XCTAssertTrue(pageCookie.contains("tr_device="))
            let token = try XCTUnwrap(cookieToken(pageCookie))
            let pageHTML = String(decoding: page.body, as: UTF8.self)
            XCTAssertTrue(pageHTML.contains("Device approval required"))

            let snapshot = await store.snapshot()
            XCTAssertEqual(snapshot.pending.count, 1)
            let pending = try XCTUnwrap(snapshot.pending.first)
            XCTAssertEqual(pending.ip, ownIP)
            XCTAssertEqual(pending.peer, ownIP)
            XCTAssertEqual(pending.userAgent, "OwnBrowser/1.0")
            XCTAssertEqual(pending.code.count, 6)
            XCTAssertTrue(pageHTML.contains(pending.code))
            XCTAssertEqual(snapshot.devices.count, 0)

            // Claim works for the host browser's pending cookie.
            let claimPending = try serveRequest(
                port: port,
                path: "/api/access/claim",
                xff: ownIP,
                headers: ["Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(claimPending.status, 200)
            XCTAssertEqual(claimPending.json["state"] as? String, "pending")
            XCTAssertEqual(claimPending.json["code"] as? String, pending.code)

            let pendingAPI = try serveRequest(
                port: port,
                path: "/api/device",
                xff: ownIP,
                headers: ["Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(pendingAPI.status, 401)
            XCTAssertEqual(pendingAPI.json["approvalRequired"] as? Bool, true)

            // A pending cookie cannot approve itself: claim is GET-only and
            // admin routes stay local-only.
            let postClaim = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/access/claim",
                xff: ownIP,
                headers: ["Origin": serveOrigin, "Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(postClaim.status, 403)
            let selfApprove = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/access/pending/\(pending.id)/approve",
                xff: ownIP,
                headers: ["Origin": serveOrigin, "Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(selfApprove.status, 403)
            XCTAssertEqual(selfApprove.json["error"] as? String, "Local access required.")

            // Local admin approval moves it into the normal device path.
            let approve = await store.approve(pendingID: pending.id)
            guard case .success(let device) = approve else {
                return XCTFail("approve failed: \(approve)")
            }
            let claimApproved = try serveRequest(
                port: port,
                path: "/api/access/claim",
                xff: ownIP,
                headers: ["Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(claimApproved.status, 200)
            XCTAssertEqual(claimApproved.json["state"] as? String, "approved")
            let approvedAPI = try serveRequest(
                port: port,
                path: "/api/device",
                xff: ownIP,
                headers: ["Cookie": testDeviceCookie(token)]
            )
            XCTAssertEqual(approvedAPI.status, 200)

            let afterApproval = await store.snapshot()
            XCTAssertEqual(afterApproval.pending.count, 0)
            XCTAssertEqual(afterApproval.devices.map(\.id), [device.id])
        }
    }

    func testHostBrowserApprovedCookieUsesNormalRoutesAndClaim() async throws {
        let (store, root) = try makeStore("serve-host-browser-approved")
        defer { try? FileManager.default.removeItem(at: root) }
        let approved = try await addTestApprovedDevice(to: store, label: "Existing Device")
        let cookie = testDeviceCookie(approved.token)
        let ownIP = "100.64.0.9"
        try await withServeServer(store: store) { _, port in
            let normal = try serveRequest(
                port: port,
                path: "/api/device",
                xff: ownIP,
                headers: ["Cookie": cookie]
            )
            XCTAssertEqual(normal.status, 200)

            let spa = try serveRequest(
                port: port,
                path: "/",
                xff: ownIP,
                headers: ["Accept": "text/html", "Cookie": cookie]
            )
            XCTAssertEqual(spa.status, 200)
            let html = String(decoding: spa.body, as: UTF8.self)
            XCTAssertFalse(html.contains("Device approval required"))

            // Claim is the normal endpoint and reports the approved device.
            let claim = try serveRequest(
                port: port,
                path: "/api/access/claim",
                xff: ownIP,
                headers: ["Cookie": cookie]
            )
            XCTAssertEqual(claim.status, 200)
            XCTAssertEqual(claim.json["state"] as? String, "approved")

            // Admin, approval, enrollment, and local-key operations stay
            // forbidden on Serve even for an approved device.
            let admin = try serveRequest(
                port: port,
                path: "/api/access",
                xff: ownIP,
                headers: ["Cookie": cookie]
            )
            XCTAssertEqual(admin.status, 403)
            XCTAssertEqual(admin.json["error"] as? String, "Local access required.")

            let approve = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/access/pending/\(approved.device.id)/approve",
                xff: ownIP,
                headers: ["Origin": serveOrigin, "Cookie": cookie]
            )
            XCTAssertEqual(approve.status, 403)

            let enrollStart = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/access/self-enroll/start",
                xff: ownIP,
                headers: ["Origin": serveOrigin, "Cookie": cookie]
            )
            XCTAssertEqual(enrollStart.status, 403)

            let deviceAdd = try serveRequest(
                port: port,
                method: "POST",
                path: "/api/access/devices",
                xff: ownIP,
                headers: ["Origin": serveOrigin, "Cookie": cookie, "Content-Type": "application/json"],
                body: Data("{\"label\":\"Nope\",\"unattended\":true}".utf8)
            )
            XCTAssertEqual(deviceAdd.status, 403)

            let snapshot = await store.snapshot()
            XCTAssertEqual(snapshot.pending.count, 0)
            XCTAssertEqual(snapshot.devices.count, 1)
        }
    }
}
