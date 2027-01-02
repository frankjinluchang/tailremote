import CoreGraphics
import Foundation
import CoreVideo
import WebKit
import XCTest
@testable import TailRemote

final class SessionOwnershipTests: XCTestCase {
    private let grant = DirectAuthorization()
    static let sampleSDP = [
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

    private struct CreatedSession {
        let id: String
        let token: String

        var headers: [String: String] {
            [
                "x-tailremote-session": id,
                "x-tailremote-session-token": token
            ]
        }
    }

    @MainActor
    private func createSession(
        host: HostController,
        displayID: String,
        clientIP: String,
        clientID: String? = "device-a-11111111",
        authorization: DirectAuthorization?
    ) async throws -> CreatedSession {
        var payload: [String: Any] = [
            "sdp": Self.sampleSDP,
            "displayID": displayID,
            "fps": 60,
            "audio": false,
            "showCursor": false
        ]
        if let clientID { payload["clientId"] = clientID }
        let body = try JSONSerialization.data(withJSONObject: payload)
        let isDirect = authorization?.transport == .direct
        let resp = await host.handle(HostRequest(
            method: "POST", path: "/api/offer", body: body,
            local: false, direct: isDirect, authorization: authorization,
            clientIP: clientIP, hostHeader: isDirect ? "192.168.1.10:7444" : "mac.ts.net:7443"
        ))
        XCTAssertEqual(resp.status, 200)
        XCTAssertEqual(resp.headers["cache-control"], "no-store")
        let json = try parseJSON(resp.body)
        let id = try XCTUnwrap(json["sessionID"] as? String)
        let token = try XCTUnwrap(json["sessionToken"] as? String)
        XCTAssertNotNil(token.range(of: "^[0-9a-f]{64}$", options: .regularExpression))
        return CreatedSession(id: id, token: token)
    }

    @MainActor
    func testConnectedQualityStatus() async throws {
        guard CGPreflightScreenCaptureAccess() else {
            throw XCTSkip("Screen Recording permission is unavailable on this test host")
        }
        guard HardwareVideoToolbox.h264HardwareEncoderAvailable else {
            throw XCTSkip("Hardware H.264 VideoToolbox encoder is unavailable on this test host")
        }
        let host = HostController()
        host.directConfig = DirectNetworkConfig(enabled: true, port: 7444)
        let display = try XCTUnwrap(host.displays.list().first?["id"] as? String)
        let peer = WKWebView()
        let offer = try await peer.callAsyncJavaScript("""
            window.pc = new RTCPeerConnection();
            pc.addTransceiver('video', {direction:'recvonly'});
            pc.createDataChannel('control');
            await pc.setLocalDescription(await pc.createOffer());
            return pc.localDescription.sdp;
            """, in: nil, contentWorld: .page)
        let result = try await host.media.answer(sdp: XCTUnwrap(offer as? String),
            displayID: XCTUnwrap(host.displays.resolve(display)), fps: 30, codec: "H264", audio: false,
            hostIPs: ["127.0.0.1"], viewer: nil, direct: true, allowLAN: true, switchDirection: false)
        let id = result.sessionID
        defer { host.media.close(sessionID: id) }
        let capture = try XCTUnwrap(host.media.capture(sessionID: id))
        func statusRow() async throws -> [String: Any] {
            let response = await host.handle(HostRequest(
                method: "GET", path: "/api/status", body: Data(), local: true, direct: false,
                clientIP: "127.0.0.1", hostHeader: "127.0.0.1:17581"
            ))
            XCTAssertEqual(response.status, 200)
            let status = try parseJSON(response.body)
            let sessions = try XCTUnwrap(status["sessions"] as? [[String: Any]])
            return try XCTUnwrap(sessions.first { $0["id"] as? String == id })
        }
        _ = try await peer.callAsyncJavaScript("await pc.setRemoteDescription({type:'answer',sdp});",
                                               arguments: ["sdp": result.sdp], in: nil, contentWorld: .page)
        var buffer: CVPixelBuffer?
        XCTAssertEqual(CVPixelBufferCreate(nil, 640, 480, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                                           [kCVPixelBufferIOSurfacePropertiesKey: [:]] as CFDictionary, &buffer), kCVReturnSuccess)
        let frame = try XCTUnwrap(buffer)
        for _ in 0..<100 where capture.stream == nil {
            try await Task.sleep(for: .milliseconds(50))
        }
        capture.removeOutput(from: try XCTUnwrap(capture.stream))
        for _ in 0..<100 {
            capture.pushCapturedFrame(frame, timestampNs: Int64(DispatchTime.now().uptimeNanoseconds), forceKeyFrame: true)
            try await Task.sleep(for: .milliseconds(50))
            if (try await statusRow()["framesEncoded"] as? Int ?? 0) > 0 { break }
        }
        let row = try await statusRow()
        XCTAssertEqual(row["displayId"] as? String, display)
        XCTAssertEqual(row["codec"] as? String, "H264")
        XCTAssertGreaterThan(try XCTUnwrap(row["codecProfile"] as? Int), 0)
        XCTAssertGreaterThan(try XCTUnwrap(row["codecLevel"] as? Int), 0)
        XCTAssertEqual(row["tailVisionMode"] as? String, "passthrough")
        XCTAssertGreaterThan(try XCTUnwrap(row["targetBitrateBps"] as? Int), 0)
        let before = try XCTUnwrap(row["settleRefinements"] as? Int)
        capture.pushCapturedFrame(frame, timestampNs: Int64(DispatchTime.now().uptimeNanoseconds))
        var after = before
        for _ in 0..<100 {
            try await Task.sleep(for: .milliseconds(50))
            let updated = try await statusRow()
            after = try XCTUnwrap(updated["settleRefinements"] as? Int)
            if after > before { break }
        }
        XCTAssertGreaterThan(after, before)
    }

    @MainActor
    func testViewerCoexistenceAcrossDirectGrants() async throws {
        try await checkCoexistence(grant, DirectAuthorization(), direct: true)
    }

    @MainActor
    func testViewerCoexistenceAcrossTailnetPeers() async throws {
        try await checkCoexistence(
            DirectAuthorization(transport: .serve),
            DirectAuthorization(transport: .serve),
            direct: false
        )
    }

    @MainActor
    private func checkCoexistence(_ a: DirectAuthorization?, _ b: DirectAuthorization?, direct: Bool) async throws {
        let host = HostController()
        let ipA = direct ? "203.0.113.5" : "100.64.0.2"
        let ipB = direct ? "203.0.113.5" : "100.64.0.3"
        if !direct {
            let peers = try [ipA, ipB].map { ip in
                try XCTUnwrap(TSAccess.Node(dictionary: ["ID": ip, "DNSName": "viewer.ts.net.",
                    "OS": "iOS", "Online": true, "TailscaleIPs": [ip]]))
            }
            host.access = TSAccess(url: URL(string: "https://mac.ts.net:7443")!, addresses: ["100.64.0.1"], peers: peers)
        } else {
            host.directConfig = DirectNetworkConfig(enabled: true, port: 7444)
        }
        guard let display = host.displays.list().first?["id"] as? String else {
            throw XCTSkip("No display available for offer test")
        }
        func sessions() async throws -> [String] {
            let response = await host.handle(HostRequest(
                method: "GET", path: "/api/status", body: Data(), local: true, direct: false,
                clientIP: "127.0.0.1", hostHeader: "127.0.0.1:17581"
            ))
            let rows = try XCTUnwrap(try parseJSON(response.body)["sessions"] as? [[String: Any]])
            return try rows.map { try XCTUnwrap($0["id"] as? String) }
        }
        let first = try await createSession(host: host, displayID: display, clientIP: ipA, clientID: "viewer-a", authorization: a)
        defer { host.media.close(sessionID: first.id) }
        let initial = try await sessions()
        XCTAssertEqual(initial, [first.id])
        let second = try await createSession(host: host, displayID: display, clientIP: ipB, clientID: "viewer-b", authorization: b)
        defer { host.media.close(sessionID: second.id) }
        let active = try await sessions()
        XCTAssertEqual(active.sorted(), [first.id, second.id].sorted())

        // A grant cannot reuse its own token to reach another tab's session, and
        // a session header/token pair from one grant cannot be borrowed by another.
        let ownStats = await host.handle(HostRequest(
            method: "GET", path: "/api/sessions/\(first.id)/stats", body: Data(),
            local: false, direct: direct, authorization: a, clientIP: ipA,
            hostHeader: direct ? "192.168.1.10:7444" : "mac.ts.net:7443",
            headers: first.headers
        ))
        XCTAssertEqual(ownStats.status, 200)
        let ownSecondStats = await host.handle(HostRequest(
            method: "GET", path: "/api/sessions/\(second.id)/stats", body: Data(),
            local: false, direct: direct, authorization: b, clientIP: ipB,
            hostHeader: direct ? "192.168.1.10:7444" : "mac.ts.net:7443",
            headers: second.headers
        ))
        XCTAssertEqual(ownSecondStats.status, 200)

        for (method, suffix, headers) in [
            ("GET", "/stats", first.headers),
            ("GET", "/stats", second.headers),
            ("POST", "/stream", second.headers),
            ("DELETE", "", second.headers)
        ] {
            let response = await host.handle(HostRequest(
                method: method, path: "/api/sessions/\(second.id)\(suffix)", body: Data(),
                local: false, direct: direct, authorization: a, clientIP: ipA,
                hostHeader: direct ? "192.168.1.10:7444" : "mac.ts.net:7443",
                headers: headers
            ))
            XCTAssertEqual(response.status, 403)
            XCTAssertEqual(try parseJSON(response.body)["code"] as? String, "viewer-reload-required")
        }
        let window = try await createSession(host: host, displayID: display, clientIP: ipB, clientID: "viewer-b", authorization: b)
        defer { host.media.close(sessionID: window.id) }
        let windows = try await sessions()
        XCTAssertEqual(windows.sorted(), [first.id, second.id, window.id].sorted())
    }

    @MainActor
    func testRemotePeerCannotAccessOrDeleteAnotherPeersSession() async throws {
        let host = HostController()
        host.directConfig = DirectNetworkConfig(enabled: true, port: 7444)
        defer { host.media.endDirectViewers() }

        guard let displayID = host.displays.list().first?["id"] as? String else {
            throw XCTSkip("No display available for offer test")
        }

        let peerA = "203.0.113.5"
        let peerB = "203.0.113.9"
        let session = try await createSession(host: host, displayID: displayID, clientIP: peerA, authorization: grant)
        let sessionID = session.id
        XCTAssertEqual(host.media.sessionCount, 1)

        let peerBStats = await host.handle(HostRequest(
            method: "GET", path: "/api/sessions/\(sessionID)/stats", body: Data(),
            local: false, direct: true, authorization: DirectAuthorization(),
            clientIP: peerB, hostHeader: "192.168.1.10:7444"
        ))
        XCTAssertEqual(peerBStats.status, 403)
        XCTAssertEqual(try parseJSON(peerBStats.body)["code"] as? String, "viewer-reload-required")

        let peerBStream = await host.handle(HostRequest(
            method: "POST", path: "/api/sessions/\(sessionID)/stream", body: Data("{\"maxBitrateMbps\":8,\"updateBitrate\":true}".utf8),
            local: false, direct: true, authorization: DirectAuthorization(),
            clientIP: peerB, hostHeader: "192.168.1.10:7444"
        ))
        XCTAssertEqual(peerBStream.status, 403)

        let peerBDisplay = await host.handle(HostRequest(
            method: "POST", path: "/api/sessions/\(sessionID)/display", body: Data("{\"displayId\":\"\(displayID)\"}".utf8),
            local: false, direct: true, authorization: DirectAuthorization(),
            clientIP: peerB, hostHeader: "192.168.1.10:7444"
        ))
        XCTAssertEqual(peerBDisplay.status, 403)

        let peerBAudio = await host.handle(HostRequest(
            method: "POST", path: "/api/sessions/\(sessionID)/audio", body: Data("{\"sdp\":\"v=0\"}".utf8),
            local: false, direct: true, authorization: DirectAuthorization(),
            clientIP: peerB, hostHeader: "192.168.1.10:7444"
        ))
        XCTAssertEqual(peerBAudio.status, 403)

        let peerBDelete = await host.handle(HostRequest(
            method: "DELETE", path: "/api/sessions/\(sessionID)", body: Data(),
            local: false, direct: true, authorization: DirectAuthorization(),
            clientIP: peerB, hostHeader: "192.168.1.10:7444"
        ))
        XCTAssertEqual(peerBDelete.status, 403)

        let nilCallerDelete = await host.handle(HostRequest(
            method: "DELETE", path: "/api/sessions/\(sessionID)", body: Data(),
            local: false, direct: true, authorization: DirectAuthorization(),
            clientIP: nil, hostHeader: "192.168.1.10:7444"
        ))
        XCTAssertEqual(nilCallerDelete.status, 403)

        let crossTransportStats = await host.handle(HostRequest(
            method: "GET", path: "/api/sessions/\(sessionID)/stats", body: Data(),
            local: false, direct: false,
            clientIP: peerA, hostHeader: "mac.ts.net:7443"
        ))
        XCTAssertEqual(crossTransportStats.status, 403)

        // Another grant cannot borrow the owner's valid session headers.
        let borrowedHeadersStats = await host.handle(HostRequest(
            method: "GET", path: "/api/sessions/\(sessionID)/stats", body: Data(),
            local: false, direct: true, authorization: DirectAuthorization(),
            clientIP: peerB, hostHeader: "192.168.1.10:7444",
            headers: session.headers
        ))
        XCTAssertEqual(borrowedHeadersStats.status, 403)

        // Wrong path/header pairing and a malformed token are binding failures.
        var mismatchedHeaders = session.headers
        mismatchedHeaders["x-tailremote-session"] = UUID().uuidString
        let mismatchedStats = await host.handle(HostRequest(
            method: "GET", path: "/api/sessions/\(sessionID)/stats", body: Data(),
            local: false, direct: true, authorization: grant,
            clientIP: peerA, hostHeader: "192.168.1.10:7444",
            headers: mismatchedHeaders
        ))
        XCTAssertEqual(mismatchedStats.status, 403)
        var wrongTokenHeaders = session.headers
        wrongTokenHeaders["x-tailremote-session-token"] = String(repeating: "0", count: 64)
        let wrongTokenStats = await host.handle(HostRequest(
            method: "GET", path: "/api/sessions/\(sessionID)/stats", body: Data(),
            local: false, direct: true, authorization: grant,
            clientIP: peerA, hostHeader: "192.168.1.10:7444",
            headers: wrongTokenHeaders
        ))
        XCTAssertEqual(wrongTokenStats.status, 403)

        XCTAssertEqual(host.media.sessionCount, 1)

        let peerAStats = await host.handle(HostRequest(
            method: "GET", path: "/api/sessions/\(sessionID)/stats", body: Data(),
            local: false, direct: true, authorization: grant,
            clientIP: peerA, hostHeader: "192.168.1.10:7444",
            headers: session.headers
        ))
        XCTAssertEqual(peerAStats.status, 200)

        let peerAMappedStream = await host.handle(HostRequest(
            method: "POST", path: "/api/sessions/\(sessionID)/stream", body: Data("{\"maxBitrateMbps\":8,\"updateBitrate\":true}".utf8),
            local: false, direct: true, authorization: grant,
            clientIP: "::ffff:\(peerA)", hostHeader: "192.168.1.10:7444",
            headers: session.headers
        ))
        XCTAssertEqual(peerAMappedStream.status, 200)

        let peerADelete = await host.handle(HostRequest(
            method: "DELETE", path: "/api/sessions/\(sessionID)", body: Data(),
            local: false, direct: true, authorization: grant,
            clientIP: peerA, hostHeader: "192.168.1.10:7444",
            headers: session.headers
        ))
        XCTAssertEqual(peerADelete.status, 200)
        XCTAssertEqual(host.media.sessionCount, 0)

        let missingStats = await host.handle(HostRequest(
            method: "GET", path: "/api/sessions/\(sessionID)/stats", body: Data(),
            local: false, direct: true, authorization: grant,
            clientIP: peerB, hostHeader: "192.168.1.10:7444",
            headers: session.headers
        ))
        XCTAssertEqual(missingStats.status, 403)
        XCTAssertEqual(try parseJSON(missingStats.body)["code"] as? String, "viewer-reload-required")
    }

    @MainActor
    func testSameDeviceMultiWindowAndLocalManagementRemainAllowed() async throws {
        let host = HostController()
        host.directConfig = DirectNetworkConfig(enabled: true, port: 7444)
        defer { host.media.endDirectViewers() }

        guard let displayID = host.displays.list().first?["id"] as? String else {
            throw XCTSkip("No display available for offer test")
        }

        let peerA = "203.0.113.5"
        let first = try await createSession(host: host, displayID: displayID, clientIP: peerA, authorization: grant)
        let second = try await createSession(host: host, displayID: displayID, clientIP: "::ffff:\(peerA)", authorization: grant)
        let firstID = first.id
        let secondID = second.id
        XCTAssertEqual(host.media.sessionCount, 2)

        let secondStatsFromIPv4 = await host.handle(HostRequest(
            method: "GET", path: "/api/sessions/\(secondID)/stats", body: Data(),
            local: false, direct: true, authorization: grant,
            clientIP: peerA, hostHeader: "192.168.1.10:7444",
            headers: second.headers
        ))
        XCTAssertEqual(secondStatsFromIPv4.status, 200)

        // Even the same grant cannot use one tab's token for another tab.
        let firstTokenOnSecond = await host.handle(HostRequest(
            method: "GET", path: "/api/sessions/\(secondID)/stats", body: Data(),
            local: false, direct: true, authorization: grant,
            clientIP: peerA, hostHeader: "192.168.1.10:7444",
            headers: first.headers
        ))
        XCTAssertEqual(firstTokenOnSecond.status, 403)

        let localStats = await host.handle(HostRequest(
            method: "GET", path: "/api/sessions/\(firstID)/stats", body: Data(),
            local: true, direct: false,
            clientIP: "127.0.0.1", hostHeader: "127.0.0.1:17581"
        ))
        XCTAssertEqual(localStats.status, 200)

        let localStream = await host.handle(HostRequest(
            method: "POST", path: "/api/sessions/\(firstID)/stream", body: Data("{\"maxBitrateMbps\":8,\"updateBitrate\":true}".utf8),
            local: true, direct: false,
            clientIP: "127.0.0.1", hostHeader: "127.0.0.1:17581"
        ))
        XCTAssertEqual(localStream.status, 200)

        let localDeleteFirst = await host.handle(HostRequest(
            method: "DELETE", path: "/api/sessions/\(firstID)", body: Data(),
            local: true, direct: false,
            clientIP: "127.0.0.1", hostHeader: "127.0.0.1:17581"
        ))
        XCTAssertEqual(localDeleteFirst.status, 200)
        XCTAssertEqual(host.media.sessionCount, 1)

        let localDeleteSecond = await host.handle(HostRequest(
            method: "DELETE", path: "/api/sessions/\(secondID)", body: Data(),
            local: true, direct: false,
            clientIP: nil, hostHeader: "127.0.0.1:17581"
        ))
        XCTAssertEqual(localDeleteSecond.status, 200)
        XCTAssertEqual(host.media.sessionCount, 0)
    }
}
