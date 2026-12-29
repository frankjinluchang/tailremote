import Foundation
import XCTest
@testable import TailRemote

final class HostAccessStoreTests: XCTestCase {
    private var root: URL!

    override func setUpWithError() throws {
        root = try accessTestTempDirectory("access-store")
    }

    override func tearDownWithError() throws {
        if let root {
            try? FileManager.default.removeItem(at: root)
        }
        root = nil
    }

    private func makeStore(
        path: URL? = nil,
        clock: AccessTestClock
    ) -> HostAccessStore {
        let url = path ?? root.appendingPathComponent("access.json")
        return HostAccessStore(path: url, now: { clock.now })
    }

    private func startPending(
        _ store: HostAccessStore,
        ip: String = "192.168.1.10",
        userAgent: String = "StoreTests/1.0"
    ) async -> (token: String, pendingID: String, code: String)? {
        let start = await store.beginPending(
            identity: HostAccessIdentity.direct(peerIP: ip, userAgent: userAgent),
            token: nil
        )
        guard case .created(let token, let code, _) = start else {
            XCTFail("Expected a created pending request, got \(start)")
            return nil
        }
        let snapshot = await store.snapshot()
        guard let pending = snapshot.pending.first(where: { $0.code == code }) else {
            XCTFail("Created pending request was not listed in the snapshot")
            return nil
        }
        return (token, pending.id, code)
    }

    private func assertFailure<T>(
        _ result: Result<T, HostAccessAdminError>,
        status: Int,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        switch result {
        case .success:
            XCTFail("Expected failure, got success", file: file, line: line)
        case .failure(let error):
            XCTAssertEqual(error.status, status, error.message, file: file, line: line)
        }
    }

    func testCryptoPrimitivesAndCookieAttributes() throws {
        XCTAssertEqual(
            HostAccessCrypto.sha256Hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
        XCTAssertEqual(
            HostAccessCrypto.sha256Hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        let allowed = Set("ABCDEFGHJKLMNPQRSTUVWXYZ")
        for _ in 0..<32 {
            let code = try XCTUnwrap(HostAccessCrypto.randomPairingCode())
            XCTAssertEqual(code.count, HostAccessCrypto.maxPairingCodeLength)
            XCTAssertTrue(code.allSatisfy { allowed.contains($0) })
            XCTAssertTrue(HostAccessCrypto.isPairingCode(code))
        }

        let random = try XCTUnwrap(HostAccessCrypto.randomHex(byteCount: 32))
        XCTAssertEqual(random.count, 64)
        XCTAssertTrue(HostAccessCrypto.isValidToken(random))
        XCTAssertTrue(HostAccessCrypto.isValidHash(random))
        XCTAssertFalse(HostAccessCrypto.isValidToken(random.uppercased()))
        XCTAssertFalse(HostAccessCrypto.isValidToken(String(random.dropLast())))
        XCTAssertFalse(HostAccessCrypto.isValidToken(String(repeating: "a", count: 63) + "A"))
        XCTAssertNil(HostAccessCrypto.randomBytes(0))

        XCTAssertTrue(HostAccessCrypto.isValidIdentifier("device-A_123"))
        XCTAssertFalse(HostAccessCrypto.isValidIdentifier(""))
        XCTAssertFalse(HostAccessCrypto.isValidIdentifier("bad/id"))
        XCTAssertFalse(HostAccessCrypto.isValidIdentifier("bad\\id"))
        XCTAssertFalse(HostAccessCrypto.isValidIdentifier(String(repeating: "a", count: 65)))
        XCTAssertEqual(HostAccessCrypto.sanitizeLabel("  A\nB\tC  ", cap: 32), "A?B?C")
        XCTAssertEqual(HostAccessCrypto.sanitizeLabel(String(repeating: "x", count: 80), cap: 8), String(repeating: "x", count: 8))
        XCTAssertEqual(HostAccessCrypto.sanitizeLabel("   ", cap: 8), "")

        XCTAssertEqual(
            HostAccessStore.normalizePeerIP("::ffff:192.168.1.5"),
            "192.168.1.5"
        )
        XCTAssertEqual(HostAccessStore.normalizePeerIP("[::ffff:192.168.1.5]"), "192.168.1.5")
        XCTAssertEqual(HostAccessStore.normalizePeerIP(" 192.168.1.5 "), "192.168.1.5")
        XCTAssertEqual(HostAccessStore.normalizePeerIP(nil), "")

        let token = String(repeating: "0123456789abcdef", count: 4)
        let cookie = HostAccessStore.setDeviceCookieHeader(token: token)
        XCTAssertTrue(cookie.hasPrefix("tr_device=\(token)"))
        XCTAssertTrue(cookie.contains("HttpOnly"))
        XCTAssertTrue(cookie.contains("SameSite=Lax"))
        XCTAssertTrue(cookie.contains("Path=/"))
        XCTAssertTrue(cookie.contains("Max-Age=31536000"))
        XCTAssertTrue(cookie.contains("Secure"))
        XCTAssertFalse(cookie.contains("Domain"))

        let clear = HostAccessStore.clearDeviceCookieHeader
        XCTAssertTrue(clear.hasPrefix("tr_device=;"))
        XCTAssertTrue(clear.contains("Max-Age=0"))
        XCTAssertTrue(clear.contains("HttpOnly"))
        XCTAssertTrue(clear.contains("Secure"))
    }

    func testApprovePersistsOnlyHashWithPrivatePermissions() async throws {
        let clock = AccessTestClock()
        let path = root.appendingPathComponent("access.json")
        let store = makeStore(path: path, clock: clock)
        guard let started = await startPending(store) else { return }
        XCTAssertTrue(HostAccessCrypto.isValidToken(started.token))

        let initialAuth = await store.authenticate(token: started.token)
        guard case .pending = initialAuth else {
            return XCTFail("Unapproved token should authenticate as pending")
        }

        let approveResult = await store.approve(pendingID: started.pendingID)
        guard case .success(let device) = approveResult else {
            return XCTFail("Approval failed: \(approveResult)")
        }
        let approvedAuth = await store.authenticate(token: started.token)
        XCTAssertEqual(approvedAuth, .approved(deviceID: device.id))
        let isValid = await store.isValidDevice(device.id)
        XCTAssertTrue(isValid)

        let snapshot = await store.snapshot()
        XCTAssertEqual(snapshot.pending.count, 0)
        XCTAssertEqual(snapshot.devices.map(\.id), [device.id])
        XCTAssertEqual(snapshot.devices.first?.activeSessions, 0)
        XCTAssertEqual(snapshot.devices.first?.ip, "192.168.1.10")
        XCTAssertEqual(snapshot.devices.first?.userAgent, "StoreTests/1.0")

        let data = try Data(contentsOf: path)
        let text = String(decoding: data, as: UTF8.self)
        let hash = try XCTUnwrap(HostAccessCrypto.sha256Hex(started.token))
        XCTAssertTrue(text.contains(hash))
        XCTAssertFalse(text.contains(started.token))
        XCTAssertFalse(text.contains("\"token\""))
        XCTAssertFalse(text.contains("tokenHash\":\"\(started.token)"))

        let attributes = try FileManager.default.attributesOfItem(atPath: path.path)
        let permissions = (attributes[.posixPermissions] as? NSNumber)?.intValue ?? -1
        XCTAssertEqual(permissions & 0o777, 0o600)

        let serialized = try JSONSerialization.data(
            withJSONObject: snapshot.jsonPayload,
            options: [.sortedKeys]
        )
        let payloadText = String(decoding: serialized, as: UTF8.self)
        XCTAssertFalse(payloadText.contains("tokenHash"))
        XCTAssertFalse(payloadText.contains(started.token))
        XCTAssertTrue(payloadText.contains("\"enabled\":true"))
        XCTAssertTrue(payloadText.contains("\"id\":\"\(device.id)\""))
        XCTAssertTrue(payloadText.contains("\"activeSessions\":0"))

        let reloaded = makeStore(path: path, clock: clock)
        let reloadedSnapshot = await reloaded.snapshot()
        XCTAssertEqual(reloadedSnapshot.devices.map(\.id), [device.id])
        let reloadedAuth = await reloaded.authenticate(token: started.token)
        XCTAssertEqual(reloadedAuth, .approved(deviceID: device.id))
    }

    func testPendingReuseExpiryDenyAndRevocation() async throws {
        let clock = AccessTestClock()
        let path = root.appendingPathComponent("access.json")
        let store = makeStore(path: path, clock: clock)

        guard let first = await startPending(store, ip: "192.168.1.11") else { return }
        let reused = await store.beginPending(
            identity: HostAccessIdentity.direct(peerIP: "192.168.1.11", userAgent: "StoreTests/1.0"),
            token: first.token
        )
        guard case .reused(let reusedCode, _) = reused else {
            return XCTFail("Expected the pending request to be reused, got \(reused)")
        }
        XCTAssertEqual(reusedCode, first.code)
        let snapshotBefore = await store.snapshot()
        XCTAssertEqual(snapshotBefore.pending.count, 1)

        clock.advance(HostAccessStore.pendingTTL + 1)
        let expiredClaim = await store.claim(token: first.token)
        XCTAssertEqual(expiredClaim, .expired)
        let expiredAuth = await store.authenticate(token: first.token)
        XCTAssertEqual(expiredAuth, .stale)

        guard let second = await startPending(store, ip: "192.168.1.12") else { return }
        let denyResult = await store.deny(pendingID: second.pendingID)
        guard case .success = denyResult else {
            return XCTFail("Deny failed: \(denyResult)")
        }
        let deniedClaim = await store.claim(token: second.token)
        XCTAssertEqual(deniedClaim, .denied)
        let deniedAuth = await store.authenticate(token: second.token)
        XCTAssertEqual(deniedAuth, .stale)

        guard let third = await startPending(store, ip: "192.168.1.13") else { return }
        let approveResult = await store.approve(pendingID: third.pendingID)
        guard case .success(let device) = approveResult else {
            return XCTFail("Approval failed: \(approveResult)")
        }
        let activeClaim = await store.claim(token: third.token)
        XCTAssertEqual(activeClaim, .approved)
        let activeAuth = await store.authenticate(token: third.token)
        XCTAssertEqual(activeAuth, .approved(deviceID: device.id))

        let revokeResult = await store.revoke(deviceID: device.id)
        guard case .success = revokeResult else {
            return XCTFail("Revocation failed: \(revokeResult)")
        }
        let revokedClaim = await store.claim(token: third.token)
        XCTAssertEqual(revokedClaim, .missing)
        let revokedAuth = await store.authenticate(token: third.token)
        XCTAssertEqual(revokedAuth, .stale)
        let revokedStillValid = await store.isValidDevice(device.id)
        XCTAssertFalse(revokedStillValid)
        let afterSnapshot = await store.snapshot()
        XCTAssertEqual(afterSnapshot.devices.count, 0)
        XCTAssertEqual(afterSnapshot.pending.count, 0)

        let persisted = try String(contentsOf: path, encoding: .utf8)
        XCTAssertFalse(persisted.contains(device.id))
        XCTAssertFalse(persisted.contains(third.token))
    }

    func testPendingPerIPAndGlobalCaps() async throws {
        let clock = AccessTestClock()
        let path = root.appendingPathComponent("access.json")
        let store = makeStore(path: path, clock: clock)

        var pendingIDs: [String] = []
        for index in 0..<HostAccessStore.maxPendingPerIP {
            guard let started = await startPending(store, ip: "192.168.1.42", userAgent: "UA\(index)") else { return }
            pendingIDs.append(started.pendingID)
        }
        XCTAssertEqual(pendingIDs.count, HostAccessStore.maxPendingPerIP)
        let overPerIP = await store.beginPending(
            identity: HostAccessIdentity.direct(peerIP: "192.168.1.42", userAgent: "UA-over"),
            token: nil
        )
        guard case .rateLimited(let retryAfter) = overPerIP else {
            return XCTFail("Expected per-IP rate limit, got \(overPerIP)")
        }
        XCTAssertGreaterThan(retryAfter, 0)
        let beforeGlobal = await store.snapshot()
        XCTAssertEqual(beforeGlobal.pending.count, HostAccessStore.maxPendingPerIP)

        for index in 0..<(HostAccessStore.maxPending - HostAccessStore.maxPendingPerIP) {
            let ip = "192.168.2.\(index + 1)"
            guard let started = await startPending(store, ip: ip, userAgent: "Global\(index)") else { return }
            pendingIDs.append(started.pendingID)
        }
        XCTAssertEqual(pendingIDs.count, HostAccessStore.maxPending)
        let overGlobal = await store.beginPending(
            identity: HostAccessIdentity.direct(peerIP: "192.168.3.99", userAgent: "UA-global"),
            token: nil
        )
        guard case .rateLimited = overGlobal else {
            return XCTFail("Expected global pending limit, got \(overGlobal)")
        }
        let atGlobal = await store.snapshot()
        XCTAssertEqual(atGlobal.pending.count, HostAccessStore.maxPending)
    }

    func testDeviceLimitAndAdminErrors() async throws {
        let clock = AccessTestClock()
        let path = root.appendingPathComponent("access.json")
        let store = makeStore(path: path, clock: clock)

        let unknownApprove = await store.approve(pendingID: "unknown-device")
        assertFailure(unknownApprove, status: 404)
        let invalidApprove = await store.approve(pendingID: "bad/id")
        assertFailure(invalidApprove, status: 404)
        let unknownDeny = await store.deny(pendingID: "unknown-device")
        assertFailure(unknownDeny, status: 404)
        let unknownRevoke = await store.revoke(deviceID: "unknown-device")
        assertFailure(unknownRevoke, status: 404)
        let invalidRevoke = await store.revoke(deviceID: "bad/id")
        assertFailure(invalidRevoke, status: 404)

        guard let denied = await startPending(store, ip: "192.168.1.20") else { return }
        let denyResult = await store.deny(pendingID: denied.pendingID)
        guard case .success = denyResult else {
            return XCTFail("Deny failed: \(denyResult)")
        }
        let approveDenied = await store.approve(pendingID: denied.pendingID)
        assertFailure(approveDenied, status: 409)
        let denyAgain = await store.deny(pendingID: denied.pendingID)
        assertFailure(denyAgain, status: 409)

        guard let expiring = await startPending(store, ip: "192.168.1.21") else { return }
        clock.advance(HostAccessStore.pendingTTL + 1)
        let approveExpired = await store.approve(pendingID: expiring.pendingID)
        assertFailure(approveExpired, status: 409)
        let snapshotAfterExpiry = await store.snapshot()
        XCTAssertEqual(snapshotAfterExpiry.pending.filter { $0.id == expiring.pendingID }.count, 0)

        var deviceIDs: [String] = []
        for index in 0..<HostAccessStore.maxDevices {
            let ip = "10.0.\(index / 250).\(index % 250 + 1)"
            guard let started = await startPending(store, ip: ip, userAgent: "Device\(index)") else { return }
            let result = await store.approve(pendingID: started.pendingID)
            guard case .success(let device) = result else {
                return XCTFail("Approval \(index) failed: \(result)")
            }
            deviceIDs.append(device.id)
        }
        XCTAssertEqual(Set(deviceIDs).count, HostAccessStore.maxDevices)

        guard let overflow = await startPending(store, ip: "192.168.4.1") else { return }
        let overflowResult = await store.approve(pendingID: overflow.pendingID)
        assertFailure(overflowResult, status: 409)
        let overflowSnapshot = await store.snapshot()
        XCTAssertEqual(overflowSnapshot.devices.count, HostAccessStore.maxDevices)
        XCTAssertEqual(overflowSnapshot.pending.filter { $0.id == overflow.pendingID }.count, 1)

        let firstRevoke = await store.revoke(deviceID: deviceIDs[0])
        guard case .success = firstRevoke else {
            return XCTFail("Revocation failed: \(firstRevoke)")
        }
        let secondRevoke = await store.revoke(deviceID: deviceIDs[0])
        assertFailure(secondRevoke, status: 404)
    }

    func testPendingRateLimitWindowResets() async throws {
        let clock = AccessTestClock()
        let path = root.appendingPathComponent("access.json")
        let store = makeStore(path: path, clock: clock)
        let ip = "192.168.1.77"

        for _ in 0..<HostAccessStore.pendingRateMax {
            guard let started = await startPending(store, ip: ip) else { return }
            let denyResult = await store.deny(pendingID: started.pendingID)
            guard case .success = denyResult else {
                return XCTFail("Deny failed: \(denyResult)")
            }
            let claim = await store.claim(token: started.token)
            XCTAssertEqual(claim, .denied)
        }
        let blocked = await store.beginPending(
            identity: HostAccessIdentity.direct(peerIP: ip, userAgent: "Rate"),
            token: nil
        )
        guard case .rateLimited(let retryAfter) = blocked else {
            return XCTFail("Expected the pending request rate limit, got \(blocked)")
        }
        XCTAssertEqual(retryAfter, HostAccessStore.pendingRateWindow)

        clock.advance(HostAccessStore.pendingRateWindow + 1)
        let allowed = await store.beginPending(
            identity: HostAccessIdentity.direct(peerIP: ip, userAgent: "Rate"),
            token: nil
        )
        guard case .created = allowed else {
            return XCTFail("Expected a new pending request after the rate window, got \(allowed)")
        }
    }

    func testPersistenceRejectsLooseSymlinkMalformedAndOversizedFiles() async throws {
        let clock = AccessTestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let token = String(repeating: "a", count: 64)
        let hash = try XCTUnwrap(HostAccessCrypto.sha256Hex(token))
        let rootDevice: [String: Any] = [
            "id": "persisted-device-1",
            "tokenHash": hash,
            "login": "",
            "name": "Persisted Mac",
            "peer": "192.168.1.30",
            "ip": "192.168.1.30",
            "userAgent": "Persisted/1.0",
            "createdAt": 1_700_000_000,
            "lastSeen": 1_700_000_100
        ]
        let validPayload = try JSONSerialization.data(
            withJSONObject: ["version": 1, "devices": [rootDevice]]
        )

        let validPath = root.appendingPathComponent("valid.json")
        try validPayload.write(to: validPath)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: validPath.path)
        let loaded = makeStore(path: validPath, clock: clock)
        let loadedSnapshot = await loaded.snapshot()
        XCTAssertEqual(loadedSnapshot.devices.map(\.id), ["persisted-device-1"])
        XCTAssertEqual(loadedSnapshot.devices.first?.ip, "192.168.1.30")
        XCTAssertEqual(loadedSnapshot.devices.first?.name, "Persisted Mac")
        let loadedAuth = await loaded.authenticate(token: token)
        XCTAssertEqual(loadedAuth, .approved(deviceID: "persisted-device-1"))

        let loosePath = root.appendingPathComponent("loose.json")
        try validPayload.write(to: loosePath)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: loosePath.path)
        let loose = makeStore(path: loosePath, clock: clock)
        let looseSnapshot = await loose.snapshot()
        XCTAssertEqual(looseSnapshot.devices.count, 0)

        let realPath = root.appendingPathComponent("real.json")
        try validPayload.write(to: realPath)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: realPath.path)
        let symlinkPath = root.appendingPathComponent("symlink.json")
        try FileManager.default.createSymbolicLink(at: symlinkPath, withDestinationURL: realPath)
        let symlink = makeStore(path: symlinkPath, clock: clock)
        let symlinkSnapshot = await symlink.snapshot()
        XCTAssertEqual(symlinkSnapshot.devices.count, 0)

        let malformedPath = root.appendingPathComponent("malformed.json")
        try Data("{\"version\":1,\"devices\":[{\"id\":".utf8).write(to: malformedPath)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: malformedPath.path)
        let malformed = makeStore(path: malformedPath, clock: clock)
        let malformedSnapshot = await malformed.snapshot()
        XCTAssertEqual(malformedSnapshot.devices.count, 0)

        let oversizedPath = root.appendingPathComponent("oversized.json")
        try Data(repeating: 0x20, count: HostAccessStore.maxFileBytes + 1).write(to: oversizedPath)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: oversizedPath.path)
        let oversized = makeStore(path: oversizedPath, clock: clock)
        let oversizedSnapshot = await oversized.snapshot()
        XCTAssertEqual(oversizedSnapshot.devices.count, 0)

        let duplicateHash: [String: Any] = [
            "id": "persisted-device-2",
            "tokenHash": hash,
            "createdAt": 1_700_000_000,
            "lastSeen": 1_700_000_100
        ]
        let duplicateData = try JSONSerialization.data(
            withJSONObject: ["version": 1, "devices": [rootDevice, duplicateHash]]
        )
        let duplicatePath = root.appendingPathComponent("duplicate.json")
        try duplicateData.write(to: duplicatePath)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: duplicatePath.path)
        let duplicate = makeStore(path: duplicatePath, clock: clock)
        let duplicateSnapshot = await duplicate.snapshot()
        XCTAssertEqual(duplicateSnapshot.devices.map(\.id), ["persisted-device-1"])
    }

    func testSaveFailureRollsBackApprovalAndKeepsPending() async throws {
        let clock = AccessTestClock()
        let path = root.appendingPathComponent("access.json")
        // A directory at the target path makes the atomic rename fail after
        // the in-memory device record has been inserted.
        try FileManager.default.createDirectory(at: path, withIntermediateDirectories: true)
        let store = makeStore(path: path, clock: clock)
        guard let started = await startPending(store) else { return }
        let result = await store.approve(pendingID: started.pendingID)
        assertFailure(result, status: 500)
        let snapshot = await store.snapshot()
        XCTAssertEqual(snapshot.devices.count, 0)
        XCTAssertEqual(snapshot.pending.map(\.id), [started.pendingID])
        let auth = await store.authenticate(token: started.token)
        guard case .pending = auth else {
            return XCTFail("Pending request should survive a failed save")
        }
    }

    func testLastSeenPersistsOnFlushAfterInterval() async throws {
        let clock = AccessTestClock()
        let path = root.appendingPathComponent("access.json")
        let store = makeStore(path: path, clock: clock)
        guard let started = await startPending(store) else { return }
        let result = await store.approve(pendingID: started.pendingID)
        guard case .success(let device) = result else {
            return XCTFail("Approval failed: \(result)")
        }
        let initialData = try Data(contentsOf: path)
        let initialObject = try JSONSerialization.jsonObject(with: initialData) as? [String: Any]
        let initialRoot = try XCTUnwrap(initialObject)
        let initialDevices = try XCTUnwrap(initialRoot["devices"] as? [[String: Any]])
        let initialLastSeen = (initialDevices.first?["lastSeen"] as? NSNumber)?.int64Value

        clock.advance(120)
        let auth = await store.authenticate(token: started.token)
        XCTAssertEqual(auth, .approved(deviceID: device.id))
        let updatedData = try Data(contentsOf: path)
        let updatedObject = try JSONSerialization.jsonObject(with: updatedData) as? [String: Any]
        let updatedRoot = try XCTUnwrap(updatedObject)
        let updatedDevices = try XCTUnwrap(updatedRoot["devices"] as? [[String: Any]])
        let updatedLastSeen = (updatedDevices.first?["lastSeen"] as? NSNumber)?.int64Value
        XCTAssertGreaterThan(updatedLastSeen ?? 0, initialLastSeen ?? 0)

        clock.advance(10)
        await store.flush()
        XCTAssertTrue(FileManager.default.fileExists(atPath: path.path))
    }
    // MARK: - Unattended devices, enrollment, and legacy records

    func testUnattendedLabelValidation() {
        XCTAssertNil(HostAccessCrypto.normalizeUnattendedLabel(""))
        XCTAssertNil(HostAccessCrypto.normalizeUnattendedLabel("   \n\t "))
        XCTAssertNil(HostAccessCrypto.normalizeUnattendedLabel("line\nbreak"))
        XCTAssertNil(HostAccessCrypto.normalizeUnattendedLabel("tab\tlabel"))
        XCTAssertNil(HostAccessCrypto.normalizeUnattendedLabel("del\u{7F}"))
        XCTAssertNil(HostAccessCrypto.normalizeUnattendedLabel(String(repeating: "a", count: 129)))
        XCTAssertEqual(HostAccessCrypto.normalizeUnattendedLabel("  Studio Mac  "), "Studio Mac")
        let unicode = "Café 📱"
        XCTAssertEqual(HostAccessCrypto.normalizeUnattendedLabel(unicode), unicode)
        XCTAssertEqual(HostAccessCrypto.sanitizeUTF8Label("A\u{0}B\u{7F}C", maxBytes: 128), "ABC")
        XCTAssertEqual(HostAccessCrypto.sanitizeUTF8Label("  Mac  ", maxBytes: 128), "Mac")
        XCTAssertEqual(HostAccessCrypto.sanitizeUTF8Label("éé", maxBytes: 3), "é")
    }

    func testUnattendedAddPersistsHashOnlyAndReloads() async throws {
        let clock = AccessTestClock()
        let path = root.appendingPathComponent("unattended.json")
        let store = makeStore(path: path, clock: clock)
        let addedResult = await store.addUnattendedDevice(label: "  Studio Mac  ")
        guard case .success(let added) = addedResult else {
            return XCTFail("addUnattendedDevice failed: \(addedResult)")
        }
        XCTAssertEqual(added.device.name, "Studio Mac")
        XCTAssertTrue(added.device.unattended)
        XCTAssertEqual(added.device.lastSeen, Date(timeIntervalSince1970: 0))
        XCTAssertEqual(added.device.activeSessions, 0)
        XCTAssertTrue(HostAccessCrypto.isValidIdentifier(added.device.id))
        XCTAssertTrue(HostAccessCrypto.isValidToken(added.token))

        let snapshot = await store.snapshot()
        XCTAssertEqual(snapshot.devices.count, 1)
        XCTAssertEqual(snapshot.devices.first?.id, added.device.id)
        XCTAssertEqual(snapshot.devices.first?.unattended, true)
        XCTAssertEqual(snapshot.selfEnroll, .inactive)

        let data = try Data(contentsOf: path)
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(text.contains(added.token))
        XCTAssertFalse(text.contains("\"token\""))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let devices = try XCTUnwrap(object["devices"] as? [[String: Any]])
        XCTAssertEqual(devices.count, 1)
        XCTAssertEqual(devices.first?["tokenHash"] as? String, HostAccessCrypto.sha256Hex(added.token))
        XCTAssertEqual(devices.first?["unattended"] as? Bool, true)
        XCTAssertEqual((devices.first?["lastSeen"] as? NSNumber)?.int64Value, 0)
        XCTAssertNil(devices.first?["token"])
        XCTAssertFalse(text.contains("selfEnroll"))

        let attributes = try FileManager.default.attributesOfItem(atPath: path.path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o600)

        let reloaded = makeStore(path: path, clock: clock)
        let loaded = await reloaded.snapshot()
        XCTAssertEqual(loaded.devices.count, 1)
        XCTAssertEqual(loaded.devices.first?.id, added.device.id)
        XCTAssertEqual(loaded.devices.first?.name, "Studio Mac")
        XCTAssertEqual(loaded.devices.first?.unattended, true)
        XCTAssertEqual(loaded.devices.first?.lastSeen, Date(timeIntervalSince1970: 0))
        let auth = await reloaded.authenticate(token: added.token)
        XCTAssertEqual(auth, .approved(deviceID: added.device.id))
    }

    func testUnattendedDeviceCap() async throws {
        let clock = AccessTestClock()
        let store = makeStore(path: root.appendingPathComponent("cap.json"), clock: clock)
        for index in 0..<HostAccessStore.maxDevices {
            let result = await store.addUnattendedDevice(label: "Device \(index)")
            guard case .success = result else {
                return XCTFail("Expected device \(index) to be created, got \(result)")
            }
        }
        let overflow = await store.addUnattendedDevice(label: "Too Many")
        assertFailure(overflow, status: 409)
        let snapshot = await store.snapshot()
        XCTAssertEqual(snapshot.devices.count, HostAccessStore.maxDevices)
    }

    func testLegacyDeviceRecordLoadsAndIgnoresRetiredTokenField() async throws {
        let token = String(repeating: "a", count: 64)
        let hash = try XCTUnwrap(HostAccessCrypto.sha256Hex(token))
        let path = root.appendingPathComponent("legacy.json")
        let raw = """
        {"version":1,"devices":[{"id":"legacy-device","tokenHash":"\(hash)","token":"\(token)","name":"Old Mac","login":"legacy@example","peer":"100.64.0.2","ip":"100.64.0.2","userAgent":"Old/1.0","createdAt":1700000000,"lastSeen":1700000010,"extra":"ignored"}]}
        """
        try Data(raw.utf8).write(to: path)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path.path)
        let clock = AccessTestClock(Date(timeIntervalSince1970: 1_700_000_100))
        let store = makeStore(path: path, clock: clock)
        let snapshot = await store.snapshot()
        XCTAssertEqual(snapshot.devices.count, 1)
        XCTAssertEqual(snapshot.devices.first?.id, "legacy-device")
        XCTAssertEqual(snapshot.devices.first?.name, "Old Mac")
        XCTAssertEqual(snapshot.devices.first?.login, "legacy@example")
        XCTAssertEqual(snapshot.devices.first?.unattended, false)

        let auth = await store.authenticate(token: token)
        XCTAssertEqual(auth, .approved(deviceID: "legacy-device"))
        await store.flush()
        let saved = try String(contentsOf: path, encoding: .utf8)
        XCTAssertFalse(saved.contains(token))
        XCTAssertFalse(saved.contains("\"token\""))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(saved.utf8)) as? [String: Any])
        let devices = try XCTUnwrap(object["devices"] as? [[String: Any]])
        XCTAssertNil(devices.first?["unattended"])
        XCTAssertNil(devices.first?["extra"])

        let reloaded = makeStore(path: path, clock: clock)
        let reloadedAuth = await reloaded.authenticate(token: token)
        XCTAssertEqual(reloadedAuth, .approved(deviceID: "legacy-device"))
    }

    func testSelfEnrollLifecycleSingleUseAndPersistence() async throws {
        let clock = AccessTestClock()
        let path = root.appendingPathComponent("self-enroll.json")
        let store = HostAccessStore(path: path, now: { clock.now }, hostName: { "Studio Mac" })
        guard case .success(let expiresAt) = await store.beginSelfEnroll() else {
            return XCTFail("beginSelfEnroll failed")
        }
        XCTAssertEqual(expiresAt, clock.now.addingTimeInterval(HostAccessStore.selfEnrollTTL))
        let carrying = await store.snapshot()
        XCTAssertEqual(carrying.selfEnroll, HostAccessSelfEnrollState(active: true, expiresAt: expiresAt))
        let mode = await store.selfEnrollPageMode()
        XCTAssertEqual(mode, .ready)

        let verifier = String(repeating: "c", count: 64)
        let challenge = try XCTUnwrap(HostAccessCrypto.sha256Hex(verifier))
        guard case .success(let arm) = await store.armSelfEnroll(challenge: challenge) else {
            return XCTFail("armSelfEnroll failed")
        }
        XCTAssertEqual(arm.id.count, 32)
        XCTAssertTrue(HostAccessCrypto.isLowercaseHex(arm.id, count: 32))
        XCTAssertEqual(arm.expiresAt, expiresAt)
        let armedMode = await store.selfEnrollPageMode()
        XCTAssertEqual(armedMode, .armed)
        let secondArm = await store.armSelfEnroll(challenge: challenge)
        assertExchangeFailure(secondArm, status: 409)

        // A matching id consumes the enrollment even with a wrong verifier.
        let wrongVerifier = String(repeating: "d", count: 64)
        let consumed = await store.exchangeSelfEnroll(
            id: arm.id,
            verifier: wrongVerifier,
            userAgent: "Probe/1.0",
            peerIP: "100.64.0.9"
        )
        assertExchangeFailure(consumed, status: 403)
        let afterConsume = await store.snapshot()
        XCTAssertEqual(afterConsume.selfEnroll, .inactive)
        let replay = await store.exchangeSelfEnroll(
            id: arm.id,
            verifier: verifier,
            userAgent: "Probe/1.0",
            peerIP: "100.64.0.9"
        )
        assertExchangeFailure(replay, status: 403)

        guard case .success = await store.beginSelfEnroll() else {
            return XCTFail("second beginSelfEnroll failed")
        }
        guard case .success(let arm2) = await store.armSelfEnroll(challenge: challenge) else {
            return XCTFail("second armSelfEnroll failed")
        }
        let exchanged = await store.exchangeSelfEnroll(
            id: arm2.id,
            verifier: verifier,
            userAgent: "Probe/1.0",
            peerIP: "100.64.0.9"
        )
        guard case .success(let token) = exchanged else {
            return XCTFail("exchange failed: \(exchanged)")
        }
        XCTAssertTrue(HostAccessCrypto.isValidToken(token))
        let approvedSnapshot = await store.snapshot()
        XCTAssertEqual(approvedSnapshot.selfEnroll, .inactive)
        XCTAssertEqual(approvedSnapshot.devices.count, 1)
        let device = try XCTUnwrap(approvedSnapshot.devices.first)
        XCTAssertEqual(device.name, "Studio Mac - this browser")
        XCTAssertEqual(device.peer, "this host")
        XCTAssertEqual(device.ip, "100.64.0.9")
        XCTAssertEqual(device.userAgent, "Probe/1.0")
        XCTAssertEqual(device.login, "")
        XCTAssertEqual(device.unattended, false)
        let authenticated = await store.authenticate(token: token)
        XCTAssertEqual(authenticated, .approved(deviceID: device.id))

        // The enrollment record is never persisted, and the device stores only its hash.
        let data = try Data(contentsOf: path)
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(text.contains(token))
        XCTAssertFalse(text.contains("selfEnroll"))
        XCTAssertFalse(text.contains("challenge"))
        XCTAssertFalse(text.contains(verifier))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let deviceObject = try XCTUnwrap((object["devices"] as? [[String: Any]])?.first)
        XCTAssertEqual(deviceObject["tokenHash"] as? String, HostAccessCrypto.sha256Hex(token))

        let replaySuccess = await store.exchangeSelfEnroll(
            id: arm2.id,
            verifier: verifier,
            userAgent: "Probe/1.0",
            peerIP: "100.64.0.9"
        )
        assertExchangeFailure(replaySuccess, status: 403)
    }

    func testSelfEnrollExpiryCancelAndFallbackLabel() async throws {
        let clock = AccessTestClock()
        let path = root.appendingPathComponent("self-enroll-expiry.json")
        let store = HostAccessStore(path: path, now: { clock.now }, hostName: { "Bad\nHost" })
        let verifier = String(repeating: "e", count: 64)
        let challenge = try XCTUnwrap(HostAccessCrypto.sha256Hex(verifier))

        guard case .success = await store.beginSelfEnroll() else {
            return XCTFail("beginSelfEnroll failed")
        }
        clock.advance(HostAccessStore.selfEnrollTTL + 1)
        let expiredSnapshot = await store.snapshot()
        XCTAssertEqual(expiredSnapshot.selfEnroll, .inactive)
        let expiredArm = await store.armSelfEnroll(challenge: challenge)
        assertExchangeFailure(expiredArm, status: 409)

        guard case .success = await store.beginSelfEnroll() else {
            return XCTFail("beginSelfEnroll failed after expiry")
        }
        _ = await store.cancelSelfEnroll()
        let canceled = await store.snapshot()
        XCTAssertEqual(canceled.selfEnroll, .inactive)
        let canceledArm = await store.armSelfEnroll(challenge: challenge)
        assertExchangeFailure(canceledArm, status: 409)

        guard case .success = await store.beginSelfEnroll() else {
            return XCTFail("beginSelfEnroll failed after cancel")
        }
        guard case .success(let arm) = await store.armSelfEnroll(challenge: challenge) else {
            return XCTFail("armSelfEnroll failed after cancel")
        }
        let exchanged = await store.exchangeSelfEnroll(
            id: arm.id,
            verifier: verifier,
            userAgent: "Probe/1.0",
            peerIP: "100.64.0.9"
        )
        guard case .success(let token) = exchanged else {
            return XCTFail("exchange failed: \(exchanged)")
        }
        let snapshot = await store.snapshot()
        let device = try XCTUnwrap(snapshot.devices.first)
        XCTAssertEqual(device.name, "Browser on this host")
        let authenticated = await store.authenticate(token: token)
        XCTAssertEqual(authenticated, .approved(deviceID: device.id))
    }

    func testSelfEnrollInvalidAttemptsShareRateLimitBucket() async throws {
        let clock = AccessTestClock()
        let store = makeStore(path: root.appendingPathComponent("self-enroll-rate.json"), clock: clock)
        guard case .success = await store.beginSelfEnroll() else {
            return XCTFail("beginSelfEnroll failed")
        }
        let verifier = String(repeating: "f", count: 64)
        let challenge = try XCTUnwrap(HostAccessCrypto.sha256Hex(verifier))
        guard case .success(let arm) = await store.armSelfEnroll(challenge: challenge) else {
            return XCTFail("armSelfEnroll failed")
        }
        let wrongID = String(repeating: "0", count: HostAccessStore.selfEnrollIDHexLength)
        for _ in 0..<HostAccessStore.selfEnrollInvalidMax {
            let result = await store.exchangeSelfEnroll(
                id: wrongID,
                verifier: verifier,
                userAgent: "Probe/1.0",
                peerIP: "100.64.0.9"
            )
            assertExchangeFailure(result, status: 403)
        }
        let limited = await store.exchangeSelfEnroll(
            id: wrongID,
            verifier: verifier,
            userAgent: "Probe/1.0",
            peerIP: "100.64.0.9"
        )
        assertExchangeFailure(limited, status: 429)
        let limitedArm = await store.armSelfEnroll(challenge: challenge)
        assertExchangeFailure(limitedArm, status: 429)

        // A matching id still consumes the enrollment and the correct verifier succeeds.
        let exchanged = await store.exchangeSelfEnroll(
            id: arm.id,
            verifier: verifier,
            userAgent: "Probe/1.0",
            peerIP: "100.64.0.9"
        )
        guard case .success(let token) = exchanged else {
            return XCTFail("exchange failed after rate limit: \(exchanged)")
        }
        XCTAssertTrue(HostAccessCrypto.isValidToken(token))
    }

    func testSnapshotJSONIncludesSelfEnrollAndUnattendedWithoutSecrets() async throws {
        let clock = AccessTestClock()
        let store = makeStore(path: root.appendingPathComponent("snapshot.json"), clock: clock)
        let addedResult = await store.addUnattendedDevice(label: "CLI Browser")
        guard case .success(let added) = addedResult else {
            return XCTFail("addUnattendedDevice failed: \(addedResult)")
        }
        guard case .success(let expiresAt) = await store.beginSelfEnroll() else {
            return XCTFail("beginSelfEnroll failed")
        }
        let snapshot = await store.snapshot()
        let object = snapshot.jsonPayload
        let devices = try XCTUnwrap(object["devices"] as? [[String: Any]])
        XCTAssertEqual(devices.count, 1)
        XCTAssertEqual(devices.first?["unattended"] as? Bool, true)
        XCTAssertEqual(devices.first?["name"] as? String, "CLI Browser")
        let selfEnroll = try XCTUnwrap(object["selfEnroll"] as? [String: Any])
        XCTAssertEqual(selfEnroll["active"] as? Bool, true)
        XCTAssertEqual((selfEnroll["expiresAt"] as? NSNumber)?.int64Value, HostAccessTimestamp.epoch(expiresAt))
        let data = try JSONSerialization.data(withJSONObject: object)
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(text.contains(added.token))
        XCTAssertFalse(text.contains("tokenHash"))
    }
}

private func assertExchangeFailure<T>(
    _ result: Result<T, HostAccessAdminError>,
    status: Int,
    file: StaticString = #filePath,
    line: UInt = #line
) {
    switch result {
    case .success:
        XCTFail("Expected failure, got success", file: file, line: line)
    case .failure(let error):
        XCTAssertEqual(error.status, status, error.message, file: file, line: line)
    }
}

private func assertExchangeFailure(
    _ result: HostAccessSelfEnrollExchangeResult,
    status: Int,
    file: StaticString = #filePath,
    line: UInt = #line
) {
    switch result {
    case .success:
        XCTFail("Expected failure, got success", file: file, line: line)
    case .failure(let error):
        XCTAssertEqual(error.status, status, error.message, file: file, line: line)
    }
}
