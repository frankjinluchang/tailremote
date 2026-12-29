import Foundation
import XCTest
@testable import TailRemote

final class HostAccessAdminControllerTests: XCTestCase {
    private var root: URL!
    private var clock: AccessTestClock!
    private var store: HostAccessStore!

    override func setUpWithError() throws {
        root = try accessTestTempDirectory("access-admin")
        clock = AccessTestClock()
        let testClock = clock!
        store = HostAccessStore(
            path: root.appendingPathComponent("access.json"),
            now: { testClock.now }
        )
    }

    override func tearDownWithError() throws {
        if let root {
            try? FileManager.default.removeItem(at: root)
        }
        root = nil
        clock = nil
        store = nil
    }

    private func createPending(ip: String, userAgent: String) async throws -> (token: String, pending: HostAccessPending) {
        let start = await store.beginPending(
            identity: HostAccessIdentity.direct(peerIP: ip, userAgent: userAgent),
            token: nil
        )
        guard case .created(let token, let code, _) = start else {
            throw NSError(domain: "HostAccessAdminControllerTests", code: 1)
        }
        let snapshot = await store.snapshot()
        guard let pending = snapshot.pending.first(where: { $0.code == code }) else {
            throw NSError(domain: "HostAccessAdminControllerTests", code: 2)
        }
        return (token, pending)
    }

    private func localRequest(_ method: String, _ path: String, body: Data = Data()) -> HostRequest {
        HostRequest(
            method: method,
            path: path,
            body: body,
            local: true,
            direct: false,
            clientIP: "127.0.0.1",
            hostHeader: "127.0.0.1:17581"
        )
    }

    private func remoteRequest(_ method: String, _ path: String, body: Data = Data()) -> HostRequest {
        HostRequest(
            method: method,
            path: path,
            body: body,
            local: false,
            direct: false,
            clientIP: "100.64.0.9",
            hostHeader: "mac.ts.net:7443"
        )
    }

    private func parseJSON(_ data: Data) throws -> [String: Any] {
        let obj = try JSONSerialization.jsonObject(with: data)
        return try XCTUnwrap(obj as? [String: Any])
    }

    @MainActor
    func testAdminRequiresLocalAccessAndDoesNotLeakSecrets() async throws {
        let host = HostController(accessStore: store)
        let created = try await createPending(ip: "192.168.1.50", userAgent: "AdminProbe/1.0")
        let token = created.token
        let pending = created.pending

        let remoteList = await host.handle(remoteRequest("GET", "/api/access"))
        XCTAssertEqual(remoteList.status, 403)
        let remoteApprove = await host.handle(remoteRequest(
            "POST",
            "/api/access/pending/\(pending.id)/approve"
        ))
        XCTAssertEqual(remoteApprove.status, 403)

        let localList = await host.handle(localRequest("GET", "/api/access"))
        XCTAssertEqual(localList.status, 200)
        let localJSON = try parseJSON(localList.body)
        XCTAssertEqual(localJSON["enabled"] as? Bool, true)
        let pendingList = try XCTUnwrap(localJSON["pending"] as? [[String: Any]])
        XCTAssertEqual(pendingList.count, 1)
        XCTAssertEqual(pendingList.first?["id"] as? String, pending.id)
        XCTAssertEqual(pendingList.first?["code"] as? String, pending.code)
        let localText = String(decoding: localList.body, as: UTF8.self)
        XCTAssertFalse(localText.contains("tokenHash"))
        XCTAssertFalse(localText.contains(token))
        XCTAssertFalse(localText.contains("\"token\""))

        let approve = await host.handle(localRequest(
            "POST",
            "/api/access/pending/\(pending.id)/approve"
        ))
        XCTAssertEqual(approve.status, 200)
        XCTAssertEqual(try parseJSON(approve.body)["ok"] as? Bool, true)

        let approveAgain = await host.handle(localRequest(
            "POST",
            "/api/access/pending/\(pending.id)/approve"
        ))
        XCTAssertEqual(approveAgain.status, 404)

        let listAfter = await host.handle(localRequest("GET", "/api/access"))
        XCTAssertEqual(listAfter.status, 200)
        let listAfterJSON = try parseJSON(listAfter.body)
        let deviceList = try XCTUnwrap(listAfterJSON["devices"] as? [[String: Any]])
        XCTAssertEqual(deviceList.count, 1)
        XCTAssertEqual(deviceList.first?["ip"] as? String, "192.168.1.50", "IP should be the sanitized socket peer")
        XCTAssertEqual(deviceList.first?["userAgent"] as? String, "AdminProbe/1.0")
        XCTAssertEqual(deviceList.first?["activeSessions"] as? Int, 0)
        XCTAssertNil(deviceList.first?["tokenHash"])
        let afterText = String(decoding: listAfter.body, as: UTF8.self)
        XCTAssertFalse(afterText.contains("tokenHash"))
        XCTAssertFalse(afterText.contains(token))
        let snapshot = await host.accessSnapshot()
        XCTAssertEqual(snapshot.devices.count, 1)
        XCTAssertEqual(snapshot.devices.first?.id, deviceList.first?["id"] as? String)
        XCTAssertEqual(snapshot.devices.first?.activeSessions, 0)
    }

    @MainActor
    func testAdminApproveDenyRevokeStatuses() async throws {
        let host = HostController(accessStore: store)
        let a = try await createPending(ip: "192.168.1.60", userAgent: "A")
        let b = try await createPending(ip: "192.168.1.61", userAgent: "B")
        let c = try await createPending(ip: "192.168.1.62", userAgent: "C")
        XCTAssertEqual(host.deviceApprovalEnabled, true)

        let approveA = await host.handle(localRequest(
            "POST",
            "/api/access/pending/\(a.pending.id)/approve"
        ))
        XCTAssertEqual(approveA.status, 200)
        let snapshotAfterA = await store.snapshot()
        let deviceA = try XCTUnwrap(snapshotAfterA.devices.first)

        let approveA2 = await host.handle(localRequest(
            "POST",
            "/api/access/pending/\(a.pending.id)/approve"
        ))
        XCTAssertEqual(approveA2.status, 404)

        let denyB = await host.handle(localRequest(
            "POST",
            "/api/access/pending/\(b.pending.id)/deny"
        ))
        XCTAssertEqual(denyB.status, 200)
        let denyB2 = await host.handle(localRequest(
            "POST",
            "/api/access/pending/\(b.pending.id)/deny"
        ))
        XCTAssertEqual(denyB2.status, 409)
        let approveDeniedB = await host.handle(localRequest(
            "POST",
            "/api/access/pending/\(b.pending.id)/approve"
        ))
        XCTAssertEqual(approveDeniedB.status, 409)

        let denyC = await host.handle(localRequest(
            "POST",
            "/api/access/pending/\(c.pending.id)/deny"
        ))
        XCTAssertEqual(denyC.status, 200)
        let denyC2 = await host.handle(localRequest(
            "POST",
            "/api/access/pending/\(c.pending.id)/deny"
        ))
        XCTAssertEqual(denyC2.status, 409)
        let approveDeniedC = await host.handle(localRequest(
            "POST",
            "/api/access/pending/\(c.pending.id)/approve"
        ))
        XCTAssertEqual(approveDeniedC.status, 409)

        let wrongAction = await host.handle(localRequest(
            "POST",
            "/api/access/pending/\(c.pending.id)/frobnicate"
        ))
        XCTAssertEqual(wrongAction.status, 404)
        let wrongKind = await host.handle(localRequest(
            "POST",
            "/api/access/devices/\(deviceA.id)/approve"
        ))
        XCTAssertEqual(wrongKind.status, 404)
        let badIdentifier = await host.handle(localRequest(
            "POST",
            "/api/access/pending/bad:id/approve"
        ))
        XCTAssertEqual(badIdentifier.status, 404)
        let shortPath = await host.handle(localRequest(
            "POST",
            "/api/access/pending/\(c.pending.id)"
        ))
        XCTAssertEqual(shortPath.status, 404)
        let wrongMethod = await host.handle(localRequest(
            "GET",
            "/api/access/pending/\(c.pending.id)/approve"
        ))
        XCTAssertEqual(wrongMethod.status, 404)

        let revokeA = await host.handle(localRequest(
            "POST",
            "/api/access/devices/\(deviceA.id)/revoke"
        ))
        XCTAssertEqual(revokeA.status, 200)
        let revokeJSON = try parseJSON(revokeA.body)
        XCTAssertEqual(revokeJSON["ok"] as? Bool, true)
        XCTAssertEqual(revokeJSON["sessionsClosed"] as? Int, 0)
        let revokeA2 = await host.handle(localRequest(
            "POST",
            "/api/access/devices/\(deviceA.id)/revoke"
        ))
        XCTAssertEqual(revokeA2.status, 404)
        let revokeUnknown = await host.handle(localRequest(
            "POST",
            "/api/access/devices/unknown-device/revoke"
        ))
        XCTAssertEqual(revokeUnknown.status, 404)
    }

    @MainActor
    func testMissingStoreAdminBehaviorFailsClosed() async throws {
        let host = HostController()
        XCTAssertTrue(host.deviceApprovalEnabled)
        let list = await host.handle(localRequest("GET", "/api/access"))
        XCTAssertEqual(list.status, 200)
        let json = try parseJSON(list.body)
        XCTAssertEqual(json["enabled"] as? Bool, true)
        XCTAssertEqual((json["pending"] as? [[String: Any]])?.count, 0)
        XCTAssertEqual((json["devices"] as? [[String: Any]])?.count, 0)
        let selfEnroll = try XCTUnwrap(json["selfEnroll"] as? [String: Any])
        XCTAssertEqual(selfEnroll["active"] as? Bool, false)

        let approve = await host.handle(localRequest(
            "POST",
            "/api/access/pending/some-pending/approve"
        ))
        XCTAssertEqual(approve.status, 409)
        XCTAssertEqual(try parseJSON(approve.body)["error"] as? String, "Device approval is unavailable.")

        let deny = await host.handle(localRequest(
            "POST",
            "/api/access/pending/some-pending/deny"
        ))
        XCTAssertEqual(deny.status, 409)
        let revoke = await host.handle(localRequest(
            "POST",
            "/api/access/devices/some-device/revoke"
        ))
        XCTAssertEqual(revoke.status, 409)
    }

    @MainActor
    func testDirectStatusURLsAreTokenlessAndApprovalRequired() async throws {
        let tlsDirectory = root.appendingPathComponent("tls")
        let settingsFile = root.appendingPathComponent("settings.json")
        let host = HostController(
            accessStore: store,
            tlsDirectory: tlsDirectory,
            settingsURL: settingsFile
        )
        host.directConfig = DirectNetworkConfig(enabled: true, port: 7444)
        let identity = try host.prepareDirectTLS()
        host.installDirectTLS(identity)

        let payload = host.directStatusPayload(includeURLs: true)
        XCTAssertEqual(payload["approvalRequired"] as? Bool, true)
        XCTAssertNil(payload["token"])
        XCTAssertNil(payload["shareUrl"])
        XCTAssertNil(payload["qrUrl"])
        let tls = try XCTUnwrap(payload["tls"] as? [String: Any])
        XCTAssertEqual(tls["certSha256"] as? String, identity.sha256)
        XCTAssertEqual(tls["sha256"] as? String, identity.sha256)
        XCTAssertEqual(tls["transport"] as? String, "https-direct")
        XCTAssertEqual(tls["selfSigned"] as? Bool, true)

        let urls = payload["urls"] as? [String] ?? []
        for url in urls {
            XCTAssertFalse(url.contains("token"))
            XCTAssertFalse(url.contains("/t/"))
            XCTAssertFalse(url.contains("/T/"))
            XCTAssertTrue(url.hasPrefix("https://"))
            XCTAssertTrue(url.hasSuffix("#cert=\(identity.sha256)"))
        }
        let addresses = payload["addresses"] as? [[String: Any]] ?? []
        for row in addresses {
            let url = try XCTUnwrap(row["url"] as? String)
            XCTAssertNil(row["shareUrl"])
            XCTAssertNil(row["qrUrl"])
            XCTAssertFalse(url.contains("/t/"))
            XCTAssertFalse(url.contains("/T/"))
            XCTAssertTrue(url.hasPrefix("https://"))
        }

        let statusOnly = host.directStatusPayload(includeURLs: false)
        XCTAssertNil(statusOnly["urls"])
        XCTAssertNil(statusOnly["shareUrl"])
        XCTAssertNil(statusOnly["qrUrl"])
        XCTAssertEqual(statusOnly["approvalRequired"] as? Bool, true)
    }

}

final class HostAccessAdminHTTPTests: XCTestCase {
    private func send(
        port: UInt16,
        method: String,
        path: String,
        headers: [String: String] = [:],
        body: Data = Data()
    ) throws -> WireResponse {
        let client = try TCPClient(host: "127.0.0.1", port: port)
        var fields = headers
        if !fields.keys.contains(where: { $0.lowercased() == "host" }) {
            fields["Host"] = "127.0.0.1:\(port)"
        }
        if !fields.keys.contains(where: { $0.lowercased() == "content-length" }) {
            fields["Content-Length"] = String(body.count)
        }
        var head = "\(method) \(path) HTTP/1.1\r\n"
        for (key, value) in fields {
            head += "\(key): \(value)\r\n"
        }
        head += "Connection: close\r\n\r\n"
        try client.write(head)
        if !body.isEmpty {
            try client.write(body)
        }
        return try client.response()
    }

    func testLoopbackLocalKeyAdminEndpoint() async throws {
        let root = try accessTestTempDirectory("access-admin-http")
        defer { try? FileManager.default.removeItem(at: root) }
        let webRoot = root.appendingPathComponent("Web", isDirectory: true)
        try FileManager.default.createDirectory(at: webRoot, withIntermediateDirectories: true)
        try Data("<!doctype html><title>admin fixture</title>".utf8).write(
            to: webRoot.appendingPathComponent("index.html")
        )

        let clock = AccessTestClock()
        let store = HostAccessStore(
            path: root.appendingPathComponent("access.json"),
            now: { clock.now }
        )
        let start = await store.beginPending(
            identity: HostAccessIdentity.direct(peerIP: "192.168.1.150", userAgent: "HTTPAdmin"),
            token: nil
        )
        guard case .created(let token, let code, _) = start else {
            return XCTFail("Could not create pending request")
        }
        let snapshot = await store.snapshot()
        let pending = try XCTUnwrap(snapshot.pending.first(where: { $0.code == code }))
        let host = await MainActor.run { HostController(accessStore: store) }

        let server = HostHTTPServer(
            webRoot: webRoot,
            port: 0,
            handler: { req in await host.handle(req) },
            createUpload: { _, _, _, _, _, _ in
                throw PlatformError("unused", status: 500)
            },
            downloadLookup: { _ in nil },
            accessStore: store
        )
        let runTask = Task { try await server.run() }
        defer { runTask.cancel() }
        try await server.waitUntilListening()
        let listeningPort = await server.listeningPort
        let port = try XCTUnwrap(listeningPort)
        let origin = "http://127.0.0.1:\(port)"
        let key = server.localKey

        let noKeyList = try send(port: port, method: "GET", path: "/api/access")
        XCTAssertEqual(noKeyList.status, 403)
        let wrongKeyList = try send(
            port: port,
            method: "GET",
            path: "/api/access",
            headers: [LocalKeyStore.headerName: String(repeating: "0", count: LocalKeyStore.keyHexLength)]
        )
        XCTAssertEqual(wrongKeyList.status, 403)

        let list = try send(
            port: port,
            method: "GET",
            path: "/api/access",
            headers: [LocalKeyStore.headerName: key]
        )
        XCTAssertEqual(list.status, 200)
        let listJSON = list.json
        XCTAssertEqual(listJSON["enabled"] as? Bool, true)
        XCTAssertEqual((listJSON["pending"] as? [[String: Any]])?.count, 1)
        let listText = String(decoding: list.body, as: UTF8.self)
        XCTAssertFalse(listText.contains(token))
        XCTAssertFalse(listText.contains("tokenHash"))

        let noKeyApprove = try send(
            port: port,
            method: "POST",
            path: "/api/access/pending/\(pending.id)/approve",
            headers: ["Origin": origin]
        )
        XCTAssertEqual(noKeyApprove.status, 403)

        let approve = try send(
            port: port,
            method: "POST",
            path: "/api/access/pending/\(pending.id)/approve",
            headers: ["Origin": origin, LocalKeyStore.headerName: key]
        )
        XCTAssertEqual(approve.status, 200)
        XCTAssertEqual(approve.json["ok"] as? Bool, true)
        let afterApprove = await store.snapshot()
        let device = try XCTUnwrap(afterApprove.devices.first)
        XCTAssertEqual(afterApprove.pending.count, 0)

        let revoke = try send(
            port: port,
            method: "POST",
            path: "/api/access/devices/\(device.id)/revoke",
            headers: ["Origin": origin, LocalKeyStore.headerName: key]
        )
        XCTAssertEqual(revoke.status, 200)
        XCTAssertEqual(revoke.json["sessionsClosed"] as? Int, 0)
        let afterRevoke = await store.snapshot()
        XCTAssertEqual(afterRevoke.devices.count, 0)

        await server.stop()
        runTask.cancel()
        _ = await runTask.result
    }
    func testLocalAdminDeviceAddAndSelfEnrollEndpoints() async throws {
        let root = try accessTestTempDirectory("access-admin-http-add")
        defer { try? FileManager.default.removeItem(at: root) }
        let webRoot = root.appendingPathComponent("Web", isDirectory: true)
        try FileManager.default.createDirectory(at: webRoot, withIntermediateDirectories: true)
        try Data("<!doctype html><title>admin fixture</title>".utf8).write(
            to: webRoot.appendingPathComponent("index.html")
        )
        let clock = AccessTestClock()
        let store = HostAccessStore(
            path: root.appendingPathComponent("access.json"),
            now: { clock.now },
            hostName: { "Admin Mac" }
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
            accessStore: store
        )
        let runTask = Task { try await server.run() }
        defer { runTask.cancel() }
        try await server.waitUntilListening()
        let listeningPort = await server.listeningPort
        let port = try XCTUnwrap(listeningPort)
        let origin = "http://127.0.0.1:\(port)"
        let key = server.localKey
        let addBody = Data("{\"label\":\"  CLI Browser  \",\"unattended\":true}".utf8)

        let noKeyAdd = try send(
            port: port, method: "POST", path: "/api/access/devices",
            headers: ["Origin": origin], body: addBody
        )
        XCTAssertEqual(noKeyAdd.status, 403)

        let noOriginAdd = try send(
            port: port, method: "POST", path: "/api/access/devices",
            headers: [LocalKeyStore.headerName: key], body: addBody
        )
        XCTAssertEqual(noOriginAdd.status, 403)
        let afterForbidden = await store.snapshot()
        XCTAssertEqual(afterForbidden.devices.count, 0)

        let add = try send(
            port: port, method: "POST", path: "/api/access/devices",
            headers: [
                "Origin": origin,
                "Content-Type": "application/json",
                LocalKeyStore.headerName: key
            ],
            body: addBody
        )
        XCTAssertEqual(add.status, 201)
        XCTAssertEqual(add.json["ok"] as? Bool, true)
        let device = try XCTUnwrap(add.json["device"] as? [String: Any])
        XCTAssertEqual(device["name"] as? String, "CLI Browser")
        XCTAssertEqual(device["unattended"] as? Bool, true)
        XCTAssertEqual((device["lastSeen"] as? NSNumber)?.int64Value, 0)
        let cookie = try XCTUnwrap(add.json["cookie"] as? [String: Any])
        XCTAssertEqual(cookie["name"] as? String, "tr_device")
        let token = try XCTUnwrap(cookie["value"] as? String)
        XCTAssertTrue(HostAccessCrypto.isValidToken(token))
        XCTAssertEqual(cookie["attributes"] as? String, HostAccessStore.deviceCookieAttributes)
        XCTAssertEqual(cookie["setCookie"] as? String, HostAccessStore.setDeviceCookieHeader(token: token))

        let afterAdd = await store.snapshot()
        XCTAssertEqual(afterAdd.devices.count, 1)
        XCTAssertEqual(afterAdd.devices.first?.unattended, true)
        let addedDeviceID = try XCTUnwrap(afterAdd.devices.first?.id)
        let addedAuth = await store.authenticate(token: token)
        XCTAssertEqual(addedAuth, .approved(deviceID: addedDeviceID))

        let state = try send(
            port: port, method: "GET", path: "/api/access",
            headers: [LocalKeyStore.headerName: key]
        )
        XCTAssertEqual(state.status, 200)
        let stateText = String(decoding: state.body, as: UTF8.self)
        XCTAssertFalse(stateText.contains(token))
        XCTAssertFalse(stateText.contains("tokenHash"))
        let stateDevices = try XCTUnwrap(state.json["devices"] as? [[String: Any]])
        XCTAssertEqual(stateDevices.count, 1)
        XCTAssertEqual(stateDevices.first?["unattended"] as? Bool, true)
        let stateSelfEnroll = try XCTUnwrap(state.json["selfEnroll"] as? [String: Any])
        XCTAssertEqual(stateSelfEnroll["active"] as? Bool, false)

        let regularAdd = try send(
            port: port, method: "POST", path: "/api/access/devices",
            headers: [
                "Origin": origin,
                "Content-Type": "application/json",
                LocalKeyStore.headerName: key
            ],
            body: Data("{\"label\":\"Regular\",\"unattended\":false}".utf8)
        )
        XCTAssertEqual(regularAdd.status, 400)
        let unlabeledAdd = try send(
            port: port, method: "POST", path: "/api/access/devices",
            headers: [
                "Origin": origin,
                "Content-Type": "application/json",
                LocalKeyStore.headerName: key
            ],
            body: Data("{\"unattended\":true}".utf8)
        )
        XCTAssertEqual(unlabeledAdd.status, 400)
        let noTypeAdd = try send(
            port: port, method: "POST", path: "/api/access/devices",
            headers: ["Origin": origin, LocalKeyStore.headerName: key],
            body: addBody
        )
        XCTAssertEqual(noTypeAdd.status, 400)
        let extraFieldAdd = try send(
            port: port, method: "POST", path: "/api/access/devices",
            headers: [
                "Origin": origin,
                "Content-Type": "application/json",
                LocalKeyStore.headerName: key
            ],
            body: Data("{\"label\":\"Injected\",\"unattended\":true,\"id\":\"0123456789abcdef0123456789abcdef\"}".utf8)
        )
        XCTAssertEqual(extraFieldAdd.status, 400)
        let tooLarge = try send(
            port: port, method: "POST", path: "/api/access/devices",
            headers: [
                "Origin": origin,
                "Content-Type": "application/json",
                LocalKeyStore.headerName: key
            ],
            body: Data((String(repeating: "a", count: 3000)).utf8)
        )
        XCTAssertEqual(tooLarge.status, 400)
        let afterInvalidAdds = await store.snapshot()
        XCTAssertEqual(afterInvalidAdds.devices.count, 1)

        // Enrollment requires an online Serve URL.
        let unavailableStart = try send(
            port: port, method: "POST", path: "/api/access/self-enroll/start",
            headers: ["Origin": origin, LocalKeyStore.headerName: key]
        )
        XCTAssertEqual(unavailableStart.status, 409)

        await MainActor.run {
            host.access = TSAccess(
                url: URL(string: "https://mac.tail12345.ts.net:7443")!,
                addresses: ["100.64.0.10"],
                peers: []
            )
        }
        let noKeyStart = try send(
            port: port, method: "POST", path: "/api/access/self-enroll/start",
            headers: ["Origin": origin]
        )
        XCTAssertEqual(noKeyStart.status, 403)

        let start = try send(
            port: port, method: "POST", path: "/api/access/self-enroll/start",
            headers: ["Origin": origin, LocalKeyStore.headerName: key]
        )
        XCTAssertEqual(start.status, 200)
        XCTAssertEqual(start.json["url"] as? String, "http://127.0.0.1:\(port)/enroll")
        let expiresAt = (start.json["expiresAt"] as? NSNumber)?.int64Value
        XCTAssertGreaterThan(expiresAt ?? 0, HostAccessTimestamp.epoch(clock.now))
        let activeSnapshot = await store.snapshot()
        XCTAssertTrue(activeSnapshot.selfEnroll.active)
        XCTAssertEqual(activeSnapshot.selfEnroll.expiresAt, clock.now.addingTimeInterval(HostAccessStore.selfEnrollTTL))

        let activeState = try send(
            port: port, method: "GET", path: "/api/access",
            headers: [LocalKeyStore.headerName: key]
        )
        let activeStateSelfEnroll = try XCTUnwrap(activeState.json["selfEnroll"] as? [String: Any])
        XCTAssertEqual(activeStateSelfEnroll["active"] as? Bool, true)
        XCTAssertEqual(
            (activeStateSelfEnroll["expiresAt"] as? NSNumber)?.int64Value,
            HostAccessTimestamp.epoch(clock.now.addingTimeInterval(HostAccessStore.selfEnrollTTL))
        )

        let cancel = try send(
            port: port, method: "POST", path: "/api/access/self-enroll/cancel",
            headers: ["Origin": origin, LocalKeyStore.headerName: key]
        )
        XCTAssertEqual(cancel.status, 200)
        XCTAssertEqual(cancel.json["ok"] as? Bool, true)
        let canceledSnapshot = await store.snapshot()
        XCTAssertEqual(canceledSnapshot.selfEnroll, .inactive)

        let cancelAgain = try send(
            port: port, method: "POST", path: "/api/access/self-enroll/cancel",
            headers: ["Origin": origin, LocalKeyStore.headerName: key]
        )
        XCTAssertEqual(cancelAgain.status, 200)

        let unknownSubroute = try send(
            port: port, method: "POST", path: "/api/access/self-enroll/other",
            headers: ["Origin": origin, LocalKeyStore.headerName: key]
        )
        XCTAssertEqual(unknownSubroute.status, 404)

        await server.stop()
        _ = await runTask.result
    }

}
