import Foundation
import XCTest
@testable import TailRemote

@MainActor
final class MultiClientHTTPTests: XCTestCase {
    private struct TestSession {
        let id: String
        let token: String

        var headers: [String: String] {
            [
                "x-tailremote-session": id,
                "x-tailremote-session-token": token
            ]
        }
    }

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

    private let directHost = "192.168.1.10:7444"
    private let directOrigin = "https://192.168.1.10:7444"

    private func parseJSON(_ data: Data) throws -> [String: Any] {
        let object = try JSONSerialization.jsonObject(with: data)
        return try XCTUnwrap(object as? [String: Any])
    }

    private func makeHost() throws -> (HostController, String) {
        let host = HostController()
        host.directConfig = DirectNetworkConfig(enabled: true, port: 7444)
        guard let displayID = host.displays.list().first?["id"] as? String else {
            throw XCTSkip("No display available for offer test")
        }
        return (host, displayID)
    }

    private func createSession(
        host: HostController,
        displayID: String,
        grant: DirectAuthorization,
        clientID: String = "viewer-a",
        clientIP: String = "203.0.113.5"
    ) async throws -> TestSession {
        let payload: [String: Any] = [
            "sdp": sampleSDP,
            "displayID": displayID,
            "fps": 60,
            "audio": false,
            "showCursor": false,
            "clientId": clientID
        ]
        let body = try JSONSerialization.data(withJSONObject: payload)
        let response = await host.handle(HostRequest(
            method: "POST",
            path: "/api/offer",
            body: body,
            local: false,
            direct: true,
            authorization: grant,
            clientIP: clientIP,
            hostHeader: directHost
        ))
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(response.headers["cache-control"], "no-store")
        let json = try parseJSON(response.body)
        let id = try XCTUnwrap(json["sessionID"] as? String)
        let token = try XCTUnwrap(json["sessionToken"] as? String)
        XCTAssertNotNil(token.range(of: "^[0-9a-f]{64}$", options: .regularExpression))
        return TestSession(id: id, token: token)
    }

    private func connect(_ host: HostController, _ session: TestSession) {
        _ = host.media.controlArbiter.markConnected(sessionID: session.id)
    }

    private func send(
        _ host: HostController,
        _ method: String,
        _ path: String,
        body: Data = Data(),
        local: Bool = false,
        direct: Bool = true,
        grant: DirectAuthorization? = nil,
        session: TestSession? = nil,
        headers: [String: String] = [:],
        query: [String: String] = [:],
        clientIP: String? = nil,
        hostHeader: String? = nil
    ) async -> HostResponse {
        var fields = session?.headers ?? [:]
        fields.merge(headers) { _, new in new }
        return await host.handle(HostRequest(
            method: method,
            path: path,
            body: body,
            local: local,
            direct: direct,
            authorization: grant,
            clientIP: clientIP ?? (local ? "127.0.0.1" : "203.0.113.5"),
            hostHeader: hostHeader ?? (direct ? directHost : "mac.ts.net:7443"),
            query: query,
            headers: fields
        ))
    }

    private func assertReloadRequired(
        _ response: HostResponse,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertEqual(response.status, 403, file: file, line: line)
        guard let object = try? JSONSerialization.jsonObject(with: response.body),
              let json = object as? [String: Any] else {
            XCTFail("Expected JSON error body", file: file, line: line)
            return
        }
        XCTAssertEqual(json["error"] as? String, "Reload the viewer to use this action.", file: file, line: line)
        XCTAssertEqual(json["code"] as? String, "viewer-reload-required", file: file, line: line)
    }

    private func assertControlRequired(
        _ response: HostResponse,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertEqual(response.status, 403, file: file, line: line)
        guard let object = try? JSONSerialization.jsonObject(with: response.body),
              let json = object as? [String: Any] else {
            XCTFail("Expected JSON error body", file: file, line: line)
            return
        }
        XCTAssertEqual(json["error"] as? String, "You do not have control.", file: file, line: line)
        XCTAssertEqual(json["code"] as? String, "control-required", file: file, line: line)
    }

    private func uploadRequest(
        local: Bool,
        direct: Bool,
        headers: [String: String],
        grant: DirectAuthorization? = nil
    ) -> HostRequest {
        HostRequest(
            method: "POST",
            path: "/api/files/upload",
            body: Data(),
            local: local,
            direct: direct,
            authorization: grant,
            clientIP: local ? "127.0.0.1" : "203.0.113.5",
            hostHeader: local ? "127.0.0.1:17581" : (direct ? directHost : "mac.ts.net:7443"),
            headers: headers
        )
    }

    func testOfferReturnsSessionTokenAndStatusShapes() async throws {
        let (host, displayID) = try makeHost()
        defer { host.media.endDirectViewers() }
        let grant = DirectAuthorization()
        let first = try await createSession(host: host, displayID: displayID, grant: grant, clientID: "viewer-a")
        let second = try await createSession(host: host, displayID: displayID, grant: grant, clientID: "viewer-a")
        XCTAssertNotEqual(first.id, second.id)
        XCTAssertNotEqual(first.token, second.token)
        XCTAssertEqual(host.media.sessionCount, 2)

        connect(host, first)
        XCTAssertTrue(host.media.controlArbiter.isHolder(sessionID: first.id))
        XCTAssertFalse(host.media.controlArbiter.isHolder(sessionID: second.id))

        let localResponse = await send(host, "GET", "/api/status", local: true, direct: false)
        XCTAssertEqual(localResponse.status, 200)
        let localJSON = try parseJSON(localResponse.body)
        let localSessions = try XCTUnwrap(localJSON["sessions"] as? [[String: Any]])
        XCTAssertEqual(Set(localSessions.compactMap { $0["id"] as? String }), Set([first.id, second.id]))

        // Read-only status is tokenless and lease-free; remote rows omit IDs.
        let remoteResponse = await send(host, "GET", "/api/status", direct: false, grant: grant)
        XCTAssertEqual(remoteResponse.status, 200)
        let remoteJSON = try parseJSON(remoteResponse.body)
        let remoteSessions = try XCTUnwrap(remoteJSON["sessions"] as? [[String: Any]])
        XCTAssertEqual(remoteSessions.count, 2)
        XCTAssertTrue(remoteSessions.allSatisfy { $0["id"] == nil })

        for json in [localJSON, remoteJSON] {
            let inputControl = try XCTUnwrap(json["inputControl"] as? [String: Any])
            XCTAssertEqual(Set(inputControl.keys), ["epoch", "controller", "counters"])
            XCTAssertEqual(inputControl["epoch"] as? Int, 1)
            let controller = try XCTUnwrap(inputControl["controller"] as? [String: Any])
            XCTAssertEqual(controller["label"] as? String, "Another viewer")
            XCTAssertNotNil(controller["sinceMs"] as? Int)
            let counters = try XCTUnwrap(inputControl["counters"] as? [String: Any])
            XCTAssertEqual(
                Set(counters.keys),
                [
                    "inputDroppedNotController", "controlTakeovers", "controlReleases",
                    "gatedDenials", "reloadRequiredDenials", "invalidControlFrames", "rateLimited"
                ]
            )
            let gated = try XCTUnwrap(counters["gatedDenials"] as? [String: Any])
            XCTAssertEqual(
                Set(gated.keys),
                ["unlock", "wake", "clipboard", "upload", "dropTarget", "display"]
            )
            for value in gated.values {
                XCTAssertEqual(value as? Int, 0)
            }
            for key in ["inputDroppedNotController", "controlTakeovers", "controlReleases",
                        "reloadRequiredDenials", "invalidControlFrames", "rateLimited"] {
                XCTAssertEqual(counters[key] as? Int, 0, key)
            }
        }
        let localBody = String(decoding: localResponse.body, as: UTF8.self)
        let remoteBody = String(decoding: remoteResponse.body, as: UTF8.self)
        XCTAssertFalse(localBody.contains(first.token))
        XCTAssertFalse(localBody.contains(second.token))
        XCTAssertFalse(remoteBody.contains(first.token))
        XCTAssertFalse(remoteBody.contains(second.token))
    }

    func testBindingErrorsRequireBothHeadersAndOwnerToken() async throws {
        let (host, displayID) = try makeHost()
        defer { host.media.endDirectViewers() }
        let grantA = DirectAuthorization()
        let grantB = DirectAuthorization()
        let first = try await createSession(host: host, displayID: displayID, grant: grantA)
        let second = try await createSession(host: host, displayID: displayID, grant: grantA, clientID: "viewer-b")

        let noHeaders = await send(host, "GET", "/api/sessions/\(first.id)/stats", grant: grantA)
        assertReloadRequired(noHeaders)
        let sessionOnly = await send(
            host, "GET", "/api/sessions/\(first.id)/stats",
            grant: grantA, headers: ["x-tailremote-session": first.id]
        )
        assertReloadRequired(sessionOnly)
        let tokenOnly = await send(
            host, "GET", "/api/sessions/\(first.id)/stats",
            grant: grantA, headers: ["x-tailremote-session-token": first.token]
        )
        assertReloadRequired(tokenOnly)
        let wrongSessionHeader = await send(
            host, "GET", "/api/sessions/\(first.id)/stats",
            grant: grantA,
            headers: [
                "x-tailremote-session": second.id,
                "x-tailremote-session-token": first.token
            ]
        )
        assertReloadRequired(wrongSessionHeader)
        let wrongGrant = await send(
            host, "GET", "/api/sessions/\(first.id)/stats",
            grant: grantB, session: first
        )
        assertReloadRequired(wrongGrant)
        let crossTab = await send(
            host, "GET", "/api/sessions/\(second.id)/stats",
            grant: grantA, session: first
        )
        assertReloadRequired(crossTab)
        var wrongToken = first.headers
        wrongToken["x-tailremote-session-token"] = String(repeating: "0", count: 64)
        let badToken = await send(
            host, "GET", "/api/sessions/\(first.id)/stats",
            grant: grantA, headers: wrongToken
        )
        assertReloadRequired(badToken)
        let deleteNoHeaders = await send(host, "DELETE", "/api/sessions/\(first.id)", grant: grantA)
        assertReloadRequired(deleteNoHeaders)
        let audioNoHeaders = await send(host, "POST", "/api/sessions/\(first.id)/audio", grant: grantA)
        assertReloadRequired(audioNoHeaders)
        let displayNoHeaders = await send(host, "POST", "/api/sessions/\(first.id)/display", grant: grantA)
        assertReloadRequired(displayNoHeaders)
        let streamSessionOnly = await send(
            host, "POST", "/api/sessions/\(first.id)/stream",
            grant: grantA, headers: ["x-tailremote-session": first.id]
        )
        assertReloadRequired(streamSessionOnly)
        let deleteSecondSessionOnly = await send(
            host, "DELETE", "/api/sessions/\(second.id)",
            grant: grantA, headers: ["x-tailremote-session": second.id]
        )
        assertReloadRequired(deleteSecondSessionOnly)
        XCTAssertEqual(host.media.sessionCount, 2)

        let ownerStats = await send(
            host, "GET", "/api/sessions/\(first.id)/stats",
            grant: grantA, session: first
        )
        XCTAssertEqual(ownerStats.status, 200)
        XCTAssertFalse(String(decoding: ownerStats.body, as: UTF8.self).contains(first.token))
        let ownerAudio = await send(
            host, "POST", "/api/sessions/\(first.id)/audio",
            body: Data("{}".utf8), grant: grantA, session: first
        )
        XCTAssertEqual(ownerAudio.status, 400)
        let ownerDelete = await send(
            host, "DELETE", "/api/sessions/\(first.id)",
            grant: grantA, session: first
        )
        XCTAssertEqual(ownerDelete.status, 200)
        XCTAssertEqual(host.media.sessionCount, 1)

        let closedStats = await send(
            host, "GET", "/api/sessions/\(first.id)/stats",
            grant: grantA, session: first
        )
        assertReloadRequired(closedStats)
        XCTAssertEqual(host.media.controlArbiter.snapshot().counters.reloadRequiredDenials, 13)

        let ownerDeleteSecond = await send(
            host, "DELETE", "/api/sessions/\(second.id)",
            grant: grantA, session: second
        )
        XCTAssertEqual(ownerDeleteSecond.status, 200)
        XCTAssertEqual(host.media.sessionCount, 0)
    }

    func testWatchOnlyOwnSessionRoutesSkipHolderCheck() async throws {
        let (host, displayID) = try makeHost()
        defer { host.media.endDirectViewers() }
        let grant = DirectAuthorization()
        let holder = try await createSession(host: host, displayID: displayID, grant: grant)
        let watcher = try await createSession(host: host, displayID: displayID, grant: grant, clientID: "viewer-b")
        connect(host, holder)
        connect(host, watcher)
        XCTAssertTrue(host.media.controlArbiter.isHolder(sessionID: holder.id))
        XCTAssertFalse(host.media.controlArbiter.isHolder(sessionID: watcher.id))

        let stats = await send(
            host, "GET", "/api/sessions/\(watcher.id)/stats",
            grant: grant, session: watcher
        )
        XCTAssertEqual(stats.status, 200)
        XCTAssertFalse(String(decoding: stats.body, as: UTF8.self).contains(watcher.token))

        // Own-session routes are authorized by token binding; their invalid
        // bodies reach the handler and fail validation instead of returning 403.
        let audio = await send(
            host, "POST", "/api/sessions/\(watcher.id)/audio",
            body: Data("{}".utf8), grant: grant, session: watcher
        )
        XCTAssertEqual(audio.status, 400)
        let display = await send(
            host, "POST", "/api/sessions/\(watcher.id)/display",
            body: Data("{}".utf8), grant: grant, session: watcher
        )
        XCTAssertEqual(display.status, 404)
        let stream = await send(
            host, "POST", "/api/sessions/\(watcher.id)/stream",
            body: Data("{\"maxBitrateMbps\":\"invalid\"}".utf8), grant: grant, session: watcher
        )
        XCTAssertEqual(stream.status, 400)

        let deleted = await send(
            host, "DELETE", "/api/sessions/\(watcher.id)",
            grant: grant, session: watcher
        )
        XCTAssertEqual(deleted.status, 200)
        XCTAssertEqual(host.media.sessionCount, 1)
        XCTAssertTrue(host.media.controlArbiter.isHolder(sessionID: holder.id))

        let afterDelete = await send(
            host, "GET", "/api/sessions/\(watcher.id)/stats",
            grant: grant, session: watcher
        )
        assertReloadRequired(afterDelete)
        XCTAssertEqual(host.media.controlArbiter.snapshot().counters.reloadRequiredDenials, 1)
        XCTAssertEqual(host.media.controlArbiter.snapshot().counters.gatedClipboard, 0)
        XCTAssertEqual(host.media.controlArbiter.snapshot().counters.gatedDisplay, 0)
    }

    func testGatedActionsRequireHolderExceptLocalAndCountDenials() async throws {
        let (host, displayID) = try makeHost()
        defer { host.media.endDirectViewers() }
        let grant = DirectAuthorization()
        let holder = try await createSession(host: host, displayID: displayID, grant: grant)
        let watcher = try await createSession(host: host, displayID: displayID, grant: grant, clientID: "viewer-b")
        connect(host, holder)
        connect(host, watcher)
        XCTAssertTrue(host.media.controlArbiter.isHolder(sessionID: holder.id))
        XCTAssertFalse(host.media.controlArbiter.isHolder(sessionID: watcher.id))

        let emptyJSON = Data("{}".utf8)

        // Holder requests pass token+holder gates and then fail validation.
        let holderClipboard = await send(host, "POST", "/api/clipboard", body: emptyJSON, grant: grant, session: holder)
        XCTAssertEqual(holderClipboard.status, 400)
        let holderDisplays = await send(host, "POST", "/api/displays", body: emptyJSON, grant: grant, session: holder)
        XCTAssertEqual(holderDisplays.status, 400)
        let holderDelete = await send(host, "DELETE", "/api/displays/missing", grant: grant, session: holder)
        XCTAssertEqual(holderDelete.status, 404)
        let holderMode = await send(host, "POST", "/api/displays/missing/mode", body: emptyJSON, grant: grant, session: holder)
        XCTAssertEqual(holderMode.status, 404)
        let holderGetOrigin = await send(
            host, "GET", "/api/drop-target",
            grant: grant, session: holder, headers: ["origin": directOrigin]
        )
        XCTAssertEqual(holderGetOrigin.status, 400)
        let holderGetSecFetch = await send(
            host, "GET", "/api/drop-target",
            grant: grant, session: holder, headers: ["sec-fetch-site": "same-origin"]
        )
        XCTAssertEqual(holderGetSecFetch.status, 400)
        let holderGetNoOrigin = await send(host, "GET", "/api/drop-target", grant: grant, session: holder)
        XCTAssertEqual(holderGetNoOrigin.status, 403)
        let holderPostOrigin = await send(
            host, "POST", "/api/drop-target", body: emptyJSON,
            grant: grant, session: holder, headers: ["origin": directOrigin]
        )
        XCTAssertEqual(holderPostOrigin.status, 400)
        let holderPostNoOrigin = await send(
            host, "POST", "/api/drop-target", body: emptyJSON,
            grant: grant, session: holder
        )
        XCTAssertEqual(holderPostNoOrigin.status, 403)
        XCTAssertNil(host.authorizeUpload(uploadRequest(local: false, direct: true, headers: holder.headers, grant: grant)))

        let directWake = await send(
            host, "POST", "/api/wake", body: emptyJSON,
            local: false, direct: true, grant: grant, session: holder
        )
        XCTAssertEqual(directWake.status, 403)
        XCTAssertEqual(try parseJSON(directWake.body)["error"] as? String, "Tailnet access required.")
        XCTAssertEqual(host.media.controlArbiter.snapshot().counters.gatedWake, 0)

        // Serve-style wake requests pass holder check and consume the per-session limit.
        let wakeOne = await send(
            host, "POST", "/api/wake", body: emptyJSON,
            local: false, direct: false, grant: grant, session: holder
        )
        XCTAssertEqual(wakeOne.status, 400)
        let wakeTwo = await send(
            host, "POST", "/api/wake", body: emptyJSON,
            local: false, direct: false, grant: grant, session: holder
        )
        XCTAssertEqual(wakeTwo.status, 429)
        let wakeLimitJSON = try parseJSON(wakeTwo.body)
        XCTAssertEqual(wakeLimitJSON["error"] as? String, "Too many wake requests.")
        XCTAssertEqual(wakeLimitJSON["code"] as? String, "rate-limited")
        XCTAssertEqual(Set(wakeLimitJSON.keys), ["error", "code"])

        // Watch-only live sessions are token-bound but not holders.
        assertControlRequired(await send(host, "POST", "/api/clipboard", body: emptyJSON, grant: grant, session: watcher))
        assertControlRequired(await send(host, "POST", "/api/displays", body: emptyJSON, grant: grant, session: watcher))
        assertControlRequired(await send(host, "DELETE", "/api/displays/missing", grant: grant, session: watcher))
        assertControlRequired(await send(host, "POST", "/api/displays/missing/mode", body: emptyJSON, grant: grant, session: watcher))
        assertControlRequired(await send(
            host, "GET", "/api/drop-target",
            grant: grant, session: watcher, headers: ["origin": directOrigin]
        ))
        assertControlRequired(await send(
            host, "POST", "/api/drop-target", body: emptyJSON,
            grant: grant, session: watcher, headers: ["origin": directOrigin]
        ))
        assertControlRequired(await send(
            host, "POST", "/api/wake", body: emptyJSON,
            local: false, direct: false, grant: grant, session: watcher
        ))
        let watcherUpload = try XCTUnwrap(host.authorizeUpload(uploadRequest(
            local: false, direct: true, headers: watcher.headers, grant: grant
        )))
        assertControlRequired(watcherUpload)

        // Old viewers (no token headers) fail binding even on gated actions.
        assertReloadRequired(await send(host, "POST", "/api/clipboard", body: emptyJSON, grant: grant))
        assertReloadRequired(await send(host, "POST", "/api/displays", body: emptyJSON, grant: grant))
        assertReloadRequired(await send(host, "DELETE", "/api/displays/missing", grant: grant))
        assertReloadRequired(await send(host, "POST", "/api/displays/missing/mode", body: emptyJSON, grant: grant))
        assertReloadRequired(await send(
            host, "GET", "/api/drop-target",
            grant: grant, headers: ["origin": directOrigin]
        ))
        assertReloadRequired(await send(
            host, "POST", "/api/drop-target", body: emptyJSON,
            grant: grant, headers: ["origin": directOrigin]
        ))
        assertReloadRequired(await send(
            host, "POST", "/api/wake", body: emptyJSON,
            local: false, direct: false, grant: grant
        ))
        let oldUpload = try XCTUnwrap(host.authorizeUpload(uploadRequest(
            local: false, direct: true, headers: [:], grant: grant
        )))
        assertReloadRequired(oldUpload)

        // Local/admin channel bypasses token, lease, and wake limits entirely.
        let localClipboard = await send(host, "POST", "/api/clipboard", body: emptyJSON, local: true, direct: false)
        XCTAssertEqual(localClipboard.status, 400)
        let localDisplays = await send(host, "POST", "/api/displays", body: emptyJSON, local: true, direct: false)
        XCTAssertEqual(localDisplays.status, 400)
        let localDelete = await send(host, "DELETE", "/api/displays/missing", local: true, direct: false)
        XCTAssertEqual(localDelete.status, 404)
        let localMode = await send(host, "POST", "/api/displays/missing/mode", body: emptyJSON, local: true, direct: false)
        XCTAssertEqual(localMode.status, 404)
        let localGet = await send(host, "GET", "/api/drop-target", local: true, direct: false)
        XCTAssertEqual(localGet.status, 400)
        let localPost = await send(host, "POST", "/api/drop-target", body: emptyJSON, local: true, direct: false)
        XCTAssertEqual(localPost.status, 400)
        let localWakeOne = await send(host, "POST", "/api/wake", body: emptyJSON, local: true, direct: false)
        XCTAssertEqual(localWakeOne.status, 400)
        let localWakeTwo = await send(host, "POST", "/api/wake", body: emptyJSON, local: true, direct: false)
        XCTAssertEqual(localWakeTwo.status, 400)
        XCTAssertNil(host.authorizeUpload(uploadRequest(local: true, direct: false, headers: [:], grant: nil)))

        let statusResponse = await send(host, "GET", "/api/status", local: true, direct: false)
        XCTAssertEqual(statusResponse.status, 200)
        let statusJSON = try parseJSON(statusResponse.body)
        let inputControl = try XCTUnwrap(statusJSON["inputControl"] as? [String: Any])
        let counters = try XCTUnwrap(inputControl["counters"] as? [String: Any])
        let gated = try XCTUnwrap(counters["gatedDenials"] as? [String: Any])
        XCTAssertEqual(gated["unlock"] as? Int, 0)
        XCTAssertEqual(gated["wake"] as? Int, 1)
        XCTAssertEqual(gated["clipboard"] as? Int, 1)
        XCTAssertEqual(gated["upload"] as? Int, 1)
        XCTAssertEqual(gated["dropTarget"] as? Int, 2)
        XCTAssertEqual(gated["display"] as? Int, 3)
        XCTAssertEqual(counters["reloadRequiredDenials"] as? Int, 8)
        XCTAssertEqual(counters["rateLimited"] as? Int, 1)
        XCTAssertEqual(counters["inputDroppedNotController"] as? Int, 0)
        XCTAssertEqual(counters["controlTakeovers"] as? Int, 0)
        XCTAssertEqual(counters["controlReleases"] as? Int, 0)
        XCTAssertEqual(counters["invalidControlFrames"] as? Int, 0)
    }

    func testDisplayModeBodySessionIDMustMatchHeader() async throws {
        let (host, displayID) = try makeHost()
        defer { host.media.endDirectViewers() }
        let grant = DirectAuthorization()
        let holder = try await createSession(host: host, displayID: displayID, grant: grant)
        let watcher = try await createSession(host: host, displayID: displayID, grant: grant, clientID: "viewer-b")
        connect(host, holder)
        connect(host, watcher)
        let path = "/api/displays/\(displayID)/mode"

        let mismatchBody = Data("{\"sessionID\":\"\(watcher.id)\",\"restore\":true}".utf8)
        assertReloadRequired(await send(
            host, "POST", path, body: mismatchBody,
            grant: grant, session: holder
        ))
        assertReloadRequired(await send(
            host, "POST", path, body: Data("{\"sessionID\":123,\"restore\":true}".utf8),
            grant: grant, session: holder
        ))

        // Non-holder is rejected before the body sessionID rule is evaluated.
        let watchBody = Data("{\"sessionID\":\"\(watcher.id)\",\"restore\":true}".utf8)
        assertControlRequired(await send(
            host, "POST", path, body: watchBody,
            grant: grant, session: watcher
        ))

        assertReloadRequired(await send(
            host, "POST", path, body: Data("{\"sessionID\":\"\(holder.id)\",\"restore\":true}".utf8),
            grant: grant
        ))

        let matchingInvalid = Data("{\"sessionID\":\"\(holder.id)\"}".utf8)
        let matchingResponse = await send(
            host, "POST", path, body: matchingInvalid,
            grant: grant, session: holder
        )
        XCTAssertEqual(matchingResponse.status, 400)
        let absentResponse = await send(
            host, "POST", path, body: Data("{}".utf8),
            grant: grant, session: holder
        )
        XCTAssertEqual(absentResponse.status, 400)

        let localResponse = await send(
            host, "POST", path, body: Data("{\"sessionID\":\"other\"}".utf8),
            local: true, direct: false
        )
        XCTAssertEqual(localResponse.status, 400)

        let counters = host.media.controlArbiter.snapshot().counters
        XCTAssertEqual(counters.gatedDisplay, 1)
        XCTAssertEqual(counters.reloadRequiredDenials, 3)
        XCTAssertEqual(counters.gatedUnlock, 0)
        XCTAssertEqual(counters.gatedWake, 0)
        XCTAssertEqual(counters.gatedClipboard, 0)
        XCTAssertEqual(counters.gatedUpload, 0)
        XCTAssertEqual(counters.gatedDropTarget, 0)
    }

    func testRetiredControlStateAndRemoteInstallRoutes() async throws {
        let host = HostController()
        for method in ["GET", "POST"] {
            for (local, direct) in [(true, false), (false, false), (false, true)] {
                let response = await send(
                    host, method, "/api/control-state",
                    local: local, direct: direct
                )
                XCTAssertEqual(response.status, 404, "\(method) control-state local=\(local) direct=\(direct)")
            }
        }
        for direct in [false, true] {
            let response = await send(
                host, "POST", "/api/update/install",
                body: Data("{}".utf8), local: false, direct: direct
            )
            XCTAssertEqual(response.status, 404, "remote install direct=\(direct)")
        }
    }
}
