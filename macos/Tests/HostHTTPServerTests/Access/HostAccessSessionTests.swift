import Foundation
import XCTest
@testable import TailRemote

final class HostAccessSessionTests: XCTestCase {
    private let sampleSDP = [
        "v=0",
        "o=- 123456789 2 IN IP4 127.0.0.1",
        "s=-",
        "t=0 0",
        "a=group:BUNDLE 0 1",
        "m=video 9 UDP/TLS/RTP/SAVPF 102",
        "c=IN IP4 0.0.0.0",
        "a=rtcp:9 IN IP4 0.0.0.0",
        "a=candidate:1 1 udp 2122260223 127.0.0.1 54321 typ host generation 0",
        "a=ice-ufrag:remufrag",
        "a=ice-pwd:remotepassword1234567890",
        "a=fingerprint:sha-256 11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00",
        "a=setup:actpass",
        "a=mid:0",
        "a=recvonly",
        "a=rtcp-mux",
        "a=rtpmap:102 H264/90000",
        "a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f",
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
        "c=IN IP4 0.0.0.0",
        "a=mid:1",
        "a=sctp-port:5000",
        ""
    ].joined(separator: "\r\n")

    private func parseJSON(_ data: Data) throws -> [String: Any] {
        let obj = try JSONSerialization.jsonObject(with: data)
        return try XCTUnwrap(obj as? [String: Any])
    }

    private func makeStore() throws -> (HostAccessStore, URL) {
        let root = try accessTestTempDirectory("access-session")
        let clock = AccessTestClock()
        let store = HostAccessStore(
            path: root.appendingPathComponent("access.json"),
            now: { clock.now }
        )
        return (store, root)
    }

    private func approvedDevice(
        store: HostAccessStore,
        ip: String,
        userAgent: String
    ) async -> HostAccessDevice? {
        let start = await store.beginPending(
            identity: HostAccessIdentity.direct(peerIP: ip, userAgent: userAgent),
            token: nil
        )
        guard case .created(_, let code, _) = start else {
            XCTFail("Could not create pending device")
            return nil
        }
        let snapshot = await store.snapshot()
        guard let pending = snapshot.pending.first(where: { $0.code == code }) else {
            XCTFail("Pending device not listed")
            return nil
        }
        let result = await store.approve(pendingID: pending.id)
        guard case .success(let device) = result else {
            XCTFail("Could not approve device: \(result)")
            return nil
        }
        return device
    }

    @MainActor
    private func directRequest(
        host: HostController,
        method: String,
        path: String,
        clientIP: String,
        deviceID: String? = nil,
        body: Data = Data(),
        local: Bool = false,
        direct: Bool = true
    ) -> HostRequest {
        HostRequest(
            method: method,
            path: path,
            body: body,
            local: local,
            direct: direct,
            clientIP: clientIP,
            hostHeader: direct ? "192.168.1.10:7444" : "127.0.0.1:17581",
            deviceID: deviceID
        )
    }

    @MainActor
    private func createDirectSession(
        host: HostController,
        device: HostAccessDevice,
        displayID: String,
        clientIP: String
    ) async throws -> String {
        let body = try JSONSerialization.data(withJSONObject: [
            "sdp": sampleSDP,
            "displayID": displayID,
            "fps": 60,
            "audio": false,
            "showCursor": false
        ])
        let response = await host.handle(directRequest(
            host: host,
            method: "POST",
            path: "/api/offer",
            clientIP: clientIP,
            deviceID: device.id,
            body: body
        ))
        XCTAssertEqual(response.status, 200)
        let payload = try parseJSON(response.body)
        return try XCTUnwrap(payload["sessionID"] as? String)
    }

    @MainActor
    func testDirectHandlerRequiresApprovedDeviceForNonLocalRequests() async throws {
        let (store, root) = try makeStore()
        defer { try? FileManager.default.removeItem(at: root) }
        let host = HostController(accessStore: store)
        host.directConfig = DirectNetworkConfig(enabled: true, port: 7444)
        guard let device = await approvedDevice(
            store: store,
            ip: "203.0.113.5",
            userAgent: "SessionTests/1.0"
        ) else { return }

        let approved = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/device",
            clientIP: "203.0.113.5",
            deviceID: device.id
        ))
        XCTAssertEqual(approved.status, 200)
        XCTAssertEqual(try parseJSON(approved.body)["viewing"] as? Bool, false)

        let missingDevice = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/device",
            clientIP: "203.0.113.5"
        ))
        XCTAssertEqual(missingDevice.status, 401)

        let unknownDevice = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/device",
            clientIP: "203.0.113.5",
            deviceID: "unknown-device"
        ))
        XCTAssertEqual(unknownDevice.status, 401)
        let unknownJSON = try parseJSON(unknownDevice.body)
        XCTAssertEqual(unknownJSON["approvalRequired"] as? Bool, true)
        XCTAssertEqual(unknownJSON["authRequired"] as? Bool, true)

        let nonLocalAdmin = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/access",
            clientIP: "203.0.113.5",
            deviceID: device.id
        ))
        XCTAssertEqual(nonLocalAdmin.status, 403)

        let localDevice = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/device",
            clientIP: "127.0.0.1",
            local: true,
            direct: false
        ))
        XCTAssertEqual(localDevice.status, 200)

        let revoke = await host.revokeAccess(deviceID: device.id)
        guard case .success(let closed) = revoke else {
            return XCTFail("Revoke failed: \(revoke)")
        }
        XCTAssertEqual(closed, 0)
        let revoked = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/device",
            clientIP: "203.0.113.5",
            deviceID: device.id
        ))
        XCTAssertEqual(revoked.status, 401)
    }

    @MainActor
    func testSessionsAreDeviceBoundAndRevokeClosesOnlyThatDevicesSessions() async throws {
        let (store, root) = try makeStore()
        defer { try? FileManager.default.removeItem(at: root) }
        let host = HostController(accessStore: store)
        defer { host.media.endDirectViewers() }

        guard let displayID = host.displays.list().first?["id"] as? String else {
            throw XCTSkip("No display available for offer test")
        }

        let peerA = "203.0.113.5"
        let peerB = "203.0.113.9"
        guard let deviceA = await approvedDevice(
            store: store,
            ip: peerA,
            userAgent: "DeviceA"
        ) else { return }
        guard let deviceB = await approvedDevice(
            store: store,
            ip: peerB,
            userAgent: "DeviceB"
        ) else { return }

        let sessionID = try await createDirectSession(
            host: host,
            device: deviceA,
            displayID: displayID,
            clientIP: peerA
        )
        XCTAssertEqual(host.media.sessionCount, 1)

        let snapshot = await host.accessSnapshot()
        XCTAssertEqual(snapshot.devices.first(where: { $0.id == deviceA.id })?.activeSessions, 1)
        XCTAssertEqual(snapshot.devices.first(where: { $0.id == deviceB.id })?.activeSessions, 0)

        // A's session follows A's approved device, not its IP address.
        let sameDeviceNewIP = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/sessions/\(sessionID)/stats",
            clientIP: "203.0.113.99",
            deviceID: deviceA.id
        ))
        XCTAssertEqual(sameDeviceNewIP.status, 200)

        // B at A's IP must not access A's session.
        let otherDeviceSameIP = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/sessions/\(sessionID)/stats",
            clientIP: peerA,
            deviceID: deviceB.id
        ))
        XCTAssertEqual(otherDeviceSameIP.status, 403)

        let revoke = await host.revokeAccess(deviceID: deviceA.id)
        guard case .success(let closed) = revoke else {
            return XCTFail("Revoke failed: \(revoke)")
        }
        XCTAssertEqual(closed, 1)
        XCTAssertEqual(host.media.sessionCount, 0)

        let snapshotAfter = await host.accessSnapshot()
        XCTAssertNil(snapshotAfter.devices.first(where: { $0.id == deviceA.id }))
        XCTAssertNotNil(snapshotAfter.devices.first(where: { $0.id == deviceB.id }))

        let revokedStats = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/sessions/\(sessionID)/stats",
            clientIP: peerA,
            deviceID: deviceA.id
        ))
        XCTAssertEqual(revokedStats.status, 401)

        let bStillApproved = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/device",
            clientIP: peerB,
            deviceID: deviceB.id
        ))
        XCTAssertEqual(bStillApproved.status, 200)

        let revokeB = await host.revokeAccess(deviceID: deviceB.id)
        guard case .success(let closedB) = revokeB else {
            return XCTFail("Revoke B failed: \(revokeB)")
        }
        XCTAssertEqual(closedB, 0)
        let finalSnapshot = await host.accessSnapshot()
        XCTAssertEqual(finalSnapshot.devices.count, 0)
    }

    @MainActor
    func testServeSessionsAreDeviceBoundAndRevokeClosesThem() async throws {
        let (store, root) = try makeStore()
        defer { try? FileManager.default.removeItem(at: root) }
        let host = HostController(accessStore: store)
        let peerA = "100.64.0.9"
        let peerB = "100.64.0.8"
        defer { host.media.endViewers(address: peerA) }

        guard let displayID = host.displays.list().first?["id"] as? String else {
            throw XCTSkip("No display available for offer test")
        }
        guard let deviceA = await approvedDevice(
            store: store,
            ip: peerA,
            userAgent: "ServeDeviceA"
        ) else { return }
        guard let deviceB = await approvedDevice(
            store: store,
            ip: peerB,
            userAgent: "ServeDeviceB"
        ) else { return }

        let viewer = try XCTUnwrap(TSAccess.Node(dictionary: [
            "ID": "peer-a",
            "DNSName": "",
            "OS": "macOS",
            "Online": true,
            "TailscaleIPs": [peerA]
        ]))
        host.access = TSAccess(
            url: URL(string: "https://mac.tail.ts.net:7443")!,
            addresses: ["100.64.0.10"],
            peers: [viewer],
            online: true
        )

        let body = try JSONSerialization.data(withJSONObject: [
            "sdp": sampleSDP,
            "displayID": displayID,
            "fps": 60,
            "audio": false,
            "showCursor": false
        ])
        let offer = await host.handle(directRequest(
            host: host,
            method: "POST",
            path: "/api/offer",
            clientIP: peerA,
            deviceID: deviceA.id,
            body: body,
            direct: false
        ))
        XCTAssertEqual(offer.status, 200)
        let offerPayload = try parseJSON(offer.body)
        let sessionID = try XCTUnwrap(offerPayload["sessionID"] as? String)
        XCTAssertEqual(host.media.sessionCount, 1)

        let snapshot = await host.accessSnapshot()
        XCTAssertEqual(snapshot.devices.first(where: { $0.id == deviceA.id })?.activeSessions, 1)
        XCTAssertEqual(snapshot.devices.first(where: { $0.id == deviceB.id })?.activeSessions, 0)

        let viewingA = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/device",
            clientIP: peerA,
            deviceID: deviceA.id,
            direct: false
        ))
        XCTAssertEqual(viewingA.status, 200)
        XCTAssertEqual(try parseJSON(viewingA.body)["viewing"] as? Bool, true)

        let viewingB = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/device",
            clientIP: peerA,
            deviceID: deviceB.id,
            direct: false
        ))
        XCTAssertEqual(viewingB.status, 200)
        XCTAssertEqual(try parseJSON(viewingB.body)["viewing"] as? Bool, false)

        // The session follows the approved device, not the tailnet IP.
        let sameDevice = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/sessions/\(sessionID)/stats",
            clientIP: peerB,
            deviceID: deviceA.id,
            direct: false
        ))
        XCTAssertEqual(sameDevice.status, 200)

        let otherDevice = await host.handle(directRequest(
            host: host,
            method: "GET",
            path: "/api/sessions/\(sessionID)/stats",
            clientIP: peerA,
            deviceID: deviceB.id,
            direct: false
        ))
        XCTAssertEqual(otherDevice.status, 403)

        let revoke = await host.revokeAccess(deviceID: deviceA.id)
        guard case .success(let closed) = revoke else {
            return XCTFail("Revoke failed: \(revoke)")
        }
        XCTAssertEqual(closed, 1)
        XCTAssertEqual(host.media.sessionCount, 0)
    }
}
