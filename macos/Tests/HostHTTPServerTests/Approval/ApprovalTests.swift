import Foundation
import XCTest
@testable import TailRemote

final class ApprovalTests: XCTestCase {
    private var root: URL!
    private var settings: URL!

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("TailRemote-approval-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        settings = root.appendingPathComponent("settings.json")
    }

    override func tearDownWithError() throws {
        if let root { try? FileManager.default.removeItem(at: root) }
    }

    func testDeviceStoreIgnoresLegacyRowsAndUsesTLSBoundCookieHash() throws {
        let store = DirectCredentials(settings: settings)
        let device = try store.addDevice(
            name: "iPad",
            platform: "iPadOS",
            transport: "direct",
            ip: "192.168.1.20",
            login: "",
            cookieHash: DirectSecret.hash("tls-cookie"),
            nativeHash: DirectSecret.hash("native-secret"),
            secure: true,
            unattended: false
        )
        XCTAssertTrue(AccessValidation.isValidDeviceID(device.id))
        XCTAssertEqual(store.count, 1)
        XCTAssertEqual(store.device(id: device.id)?.name, "iPad")
        XCTAssertTrue(store.matches(id: device.id, secret: "native-secret"))
        XCTAssertFalse(store.matches(id: device.id, secret: "wrong"))
        XCTAssertEqual(store.device(cookieHash: DirectSecret.hash("tls-cookie"))?.id, device.id)
        XCTAssertNil(store.device(cookieHash: DirectSecret.hash("wrong")))

        // Legacy (pre-v2) rows are never imported: old browserHash credentials
        // must re-approve/re-provision.
        let legacyID = UUID().uuidString.lowercased()
        let legacy: [String: Any] = [
            "id": legacyID,
            "name": "Old Mac",
            "platform": "macOS",
            "createdAt": AccessTimestamp.iso(Date(timeIntervalSince1970: 1_700_000_000)),
            "lastSeen": AccessTimestamp.iso(Date(timeIntervalSince1970: 1_700_000_000)),
            "hash": DirectSecret.hash("legacy-secret"),
            "browserHash": DirectSecret.hash("legacy-browser")
        ]
        try SettingsStore.update(at: settings) { root in
            var rows = root["directCredentials"] as? [[String: Any]] ?? []
            rows.append(legacy)
            root["directCredentials"] = rows
        }
        XCTAssertEqual(store.count, 1)
        XCTAssertNil(store.device(id: legacyID))
        XCTAssertNil(store.device(cookieHash: DirectSecret.hash("legacy-browser")))
        XCTAssertFalse(store.matches(id: legacyID, secret: "legacy-secret"))

        let removed = try store.revoke(device.id)
        XCTAssertEqual(removed.id, device.id)
        XCTAssertEqual(store.count, 0)
        XCTAssertThrowsError(try store.revoke(device.id))
    }

    func testDeviceCapAndPendingRecordCaps() throws {
        let store = DirectCredentials(settings: settings)
        for index in 0..<AccessLimits.standard.maxDevices {
            _ = try store.addDevice(
                name: "Device \(index)",
                platform: "macOS",
                transport: "unattended",
                ip: "",
                login: "",
                cookieHash: DirectSecret.hash("cookie-\(index)"),
                nativeHash: DirectSecret.hash("secret-\(index)"),
                secure: true,
                unattended: true
            )
        }
        XCTAssertEqual(store.count, 64)
        XCTAssertThrowsError(try store.addDevice(
            name: "Overflow",
            platform: "macOS",
            transport: "unattended",
            ip: "",
            login: "",
            cookieHash: DirectSecret.hash("overflow"),
            nativeHash: nil,
            secure: true,
            unattended: true
        )) { error in
            XCTAssertEqual((error as? AccessAdminError)?.code, "device-limit")
            XCTAssertEqual((error as? AccessAdminError)?.status, 409)
        }
    }

    func testPendingQueueTTLDenyScopingAndCreationRate() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let denied = DirectDenyList()
        var auth = DirectAuth(denied: denied)
        let id = String(repeating: "a", count: 64)
        let expiredID = String(repeating: "b", count: 64)
        let record = AuthPendingRecord(
            id: id, code: "ABCDEF", name: "iPad", platform: "iPadOS",
            transport: .direct, ip: "192.168.1.20", login: "", secure: true,
            createdAt: now, expiresAt: now.addingTimeInterval(DirectAuth.pendingTTL)
        )
        var expired = AuthPendingRecord(
            id: expiredID, code: "GHIJKL", name: "iPad", platform: "iPadOS",
            transport: .direct, ip: "192.168.1.20", login: "", secure: true,
            createdAt: now, expiresAt: now.addingTimeInterval(-1)
        )
        expired.decision = .persistent
        expired.deviceID = UUID().uuidString.lowercased()
        auth.pending[id] = record
        auth.pendingOrder.append(id)
        auth.pending[expiredID] = expired
        auth.pendingOrder.append(expiredID)

        XCTAssertEqual(auth.pendingSnapshot(now: now).map(\.id), [id])
        XCTAssertEqual(auth.pendingCount(transport: .direct, ip: "192.168.1.20", now: now), 2)
        XCTAssertEqual(auth.pendingCount(transport: .serve, ip: "192.168.1.20", now: now), 0)
        XCTAssertEqual(auth.activePendingCount(now: now), 1)

        let rolledBack = auth.reap(now: now)
        XCTAssertEqual(rolledBack.map(\.id), [expiredID])
        XCTAssertNil(auth.pending[expiredID])
        XCTAssertNotNil(auth.pending[id])

        denied.insert("192.168.1.20", transport: .direct)
        XCTAssertTrue(denied.contains("192.168.1.20", transport: .direct))
        XCTAssertFalse(denied.contains("192.168.1.20", transport: .serve))
        denied.clear()
        XCTAssertFalse(denied.contains("192.168.1.20", transport: .direct))

        for _ in 0..<10 {
            XCTAssertTrue(auth.allowPendingCreation(transport: .direct, ip: "10.0.0.2", now: now))
        }
        XCTAssertFalse(auth.allowPendingCreation(transport: .direct, ip: "10.0.0.2", now: now))
        XCTAssertTrue(auth.allowPendingCreation(transport: .serve, ip: "10.0.0.2", now: now))
    }

    func testGrantTransportIsolationAndRevocation() {
        var auth = DirectAuth(denied: DirectDenyList())
        let direct = DirectAuthorization(credentialID: "device-1", secure: true, transport: .direct)
        let serve = DirectAuthorization(credentialID: "device-1", secure: true, transport: .serve)
        let directCookie = auth.issue(direct, token: String(repeating: "c", count: 64))
        let serveCookie = auth.issue(serve, token: String(repeating: "d", count: 64))
        XCTAssertTrue(directCookie.contains("; Secure"))
        XCTAssertTrue(directCookie.contains("; Max-Age=31536000"))
        XCTAssertEqual(auth.sessions.count, 2)
        auth.resetTransport(.direct)
        XCTAssertFalse(direct.active)
        XCTAssertTrue(serve.active)
        XCTAssertEqual(auth.sessions.count, 1)
        auth.revokeGrants(credentialID: "device-1")
        XCTAssertFalse(serve.active)
        XCTAssertTrue(auth.sessions.isEmpty)
        _ = serveCookie
    }
}
