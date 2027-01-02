import CoreGraphics
import Foundation
import XCTest
@testable import TailRemote

private final class ArbiterTestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var now: Int64

    init(_ now: Int64) {
        self.now = now
    }

    var ms: Int64 {
        lock.withLock { now }
    }

    func advance(_ milliseconds: Int64) {
        lock.withLock { now += milliseconds }
    }
}

private final class PostedEventLog: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [CGEvent] = []

    func append(_ event: CGEvent) {
        lock.withLock { storage.append(event) }
    }

    var events: [CGEvent] {
        lock.withLock { storage }
    }

    var types: [CGEventType] {
        events.map(\.type)
    }
}

final class ControlArbiterTests: XCTestCase {
    private func paddedFrame(_ keyword: String) -> Data {
        Data((keyword + String(repeating: " ", count: 32 - keyword.utf8.count)).utf8)
    }

    private func makeInput(_ log: PostedEventLog) -> PlatformInputSession {
        let input = PlatformInputSession(bounds: CGRect(x: 0, y: 0, width: 1001, height: 1001)) {
            log.append($0)
        }
        input.isSecureEventInputEnabled = { false }
        return input
    }

    @discardableResult
    private func register(
        _ arbiter: ControlArbiter,
        id: String,
        label: String = "Viewer",
        log: PostedEventLog
    ) -> PlatformInputSession {
        let input = makeInput(log)
        arbiter.register(sessionID: id, ownerGrantID: nil, label: label, input: input)
        return input
    }

    private func moveFrame(seq: UInt32) -> Data {
        Data([
            0x01, 0x00,
            0x00, 0x80,
            0x00, 0x80,
            UInt8(seq & 0xFF), UInt8((seq >> 8) & 0xFF),
            UInt8((seq >> 16) & 0xFF), UInt8((seq >> 24) & 0xFF)
        ])
    }

    private func buttonFrame(down: Bool, seq: UInt32) -> Data {
        Data([
            down ? 0x02 : 0x03, 0x00, 0x00,
            0x00, 0x80,
            0x00, 0x80,
            UInt8(seq & 0xFF), UInt8((seq >> 8) & 0xFF),
            UInt8((seq >> 16) & 0xFF), UInt8((seq >> 24) & 0xFF)
        ])
    }

    private func deliver(_ frame: Data, to arbiter: ControlArbiter, sessionID: String) {
        frame.withUnsafeBytes { raw in
            arbiter.receiveInput(sessionID: sessionID, bytes: raw)
        }
    }

    // MARK: - Wire parsing

    func testViewerFramesRequireExactPadded32Bytes() {
        let hello = paddedFrame("input-control-hello")
        let take = paddedFrame("input-control-take")
        let release = paddedFrame("input-control-release")
        XCTAssertEqual(hello.count, 32)
        XCTAssertEqual(take.count, 32)
        XCTAssertEqual(release.count, 32)
        XCTAssertEqual(ControlProtocol.parseViewerText(hello), .hello)
        XCTAssertEqual(ControlProtocol.parseViewerText(take), .take)
        XCTAssertEqual(ControlProtocol.parseViewerText(release), .release)

        XCTAssertEqual(ControlProtocol.parseViewerText(Data("input-control-hello".utf8)), .invalid)
        XCTAssertEqual(ControlProtocol.parseViewerText(Data("input-control-take ".utf8)), .invalid)
        XCTAssertEqual(ControlProtocol.parseViewerText(Data((String(repeating: "input-control-take", count: 1) + "   ").utf8)), .invalid)
        XCTAssertEqual(ControlProtocol.parseViewerText(hello + Data([0x20])), .invalid)
        XCTAssertEqual(ControlProtocol.parseViewerText(Data("input-control-unknown".utf8)), .invalid)
        XCTAssertEqual(ControlProtocol.parseViewerText(Data("input-control-".utf8)), .invalid)
        XCTAssertEqual(ControlProtocol.parseViewerText(Data(repeating: 0x61, count: 33)), .invalid)

        XCTAssertEqual(ControlProtocol.parseViewerText(Data("request-keyframe".utf8)), .ignored)
        XCTAssertEqual(ControlProtocol.parseViewerText(Data("video-ready".utf8)), .ignored)
        XCTAssertEqual(ControlProtocol.parseViewerText(Data("sas".utf8)), .ignored)
        XCTAssertEqual(ControlProtocol.parseViewerText(Data("short".utf8)), .ignored)
        XCTAssertEqual(ControlProtocol.parseViewerText(Data()), .ignored)
        XCTAssertEqual(ControlProtocol.parseViewerText(Data([0xFF, 0xFE])), .ignored)

        let arbiter = ControlArbiter()
        _ = arbiter.receiveControlText(sessionID: "missing", data: Data("input-control-hello".utf8))
        _ = arbiter.receiveControlText(sessionID: "missing", data: Data(repeating: 0x61, count: 33))
        _ = arbiter.receiveControlText(sessionID: "missing", data: Data("request-keyframe".utf8))
        _ = arbiter.receiveControlText(sessionID: "missing", data: Data("short".utf8))
        XCTAssertEqual(arbiter.snapshot().counters.invalidControlFrames, 2)
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 0)
    }

    func testDeniedJSONExactShape() {
        XCTAssertEqual(
            ControlProtocol.encodeDenied(ControlDeniedMessage(sessionID: "ignored", action: "release", epoch: 7)),
            "{\"type\":\"input-control-denied\",\"protocol\":1,\"action\":\"release\",\"epoch\":7}"
        )
        XCTAssertEqual(
            ControlProtocol.encodeDenied(ControlDeniedMessage(sessionID: "ignored", action: "sas", epoch: 0)),
            "{\"type\":\"input-control-denied\",\"protocol\":1,\"action\":\"sas\",\"epoch\":0}"
        )
    }

    // MARK: - Lease and epoch

    func testAutoGrantBroadcastsAndNoAutoHandover() {
        let clock = ArbiterTestClock(1_000)
        let arbiter = ControlArbiter(nowMs: { clock.ms })
        let log = PostedEventLog()
        register(arbiter, id: "a", label: "Viewer A", log: log)
        register(arbiter, id: "b", label: "Viewer B", log: log)
        register(arbiter, id: "c", label: "Viewer C", log: log)

        let beforeConnect = arbiter.receiveHello(sessionID: "a")
        XCTAssertEqual(
            beforeConnect.states,
            [ControlStateMessage(sessionID: "a", epoch: 0, youControl: false, controllerLabel: nil, controllerSinceMs: nil)]
        )
        XCTAssertNil(arbiter.snapshot().lease)
        XCTAssertEqual(arbiter.snapshot().epoch, 0)

        let granted = arbiter.markConnected(sessionID: "a")
        XCTAssertEqual(granted.states.count, 1)
        XCTAssertEqual(granted.states[0].sessionID, "a")
        XCTAssertEqual(granted.states[0].epoch, 1)
        XCTAssertTrue(granted.states[0].youControl)
        XCTAssertEqual(granted.states[0].controllerLabel, "Viewer A")
        XCTAssertEqual(granted.states[0].controllerSinceMs, 1_000)
        XCTAssertEqual(arbiter.snapshot().epoch, 1)
        XCTAssertEqual(arbiter.snapshot().lease?.sessionID, "a")
        XCTAssertEqual(arbiter.snapshot().lease?.label, "Viewer A")
        XCTAssertEqual(arbiter.snapshot().lease?.sinceMs, 1_000)
        XCTAssertEqual(arbiter.snapshot().counters.controlTakeovers, 0)
        XCTAssertTrue(arbiter.isHolder(sessionID: "a"))
        XCTAssertFalse(arbiter.isHolder(sessionID: "b"))

        let second = arbiter.markConnected(sessionID: "b")
        XCTAssertTrue(second.isEmpty)
        XCTAssertTrue(arbiter.isHolder(sessionID: "a"))
        XCTAssertFalse(arbiter.isHolder(sessionID: "b"))
        XCTAssertEqual(arbiter.snapshot().epoch, 1)

        let helloB = arbiter.receiveHello(sessionID: "b")
        XCTAssertEqual(helloB.states.count, 1)
        XCTAssertFalse(helloB.states[0].youControl)
        XCTAssertEqual(helloB.states[0].controllerLabel, "Viewer A")
        XCTAssertEqual(helloB.states[0].epoch, 1)

        let holderDisconnected = arbiter.markDisconnected(sessionID: "a")
        XCTAssertEqual(holderDisconnected.states.map(\.sessionID), ["b"])
        XCTAssertEqual(holderDisconnected.states[0].epoch, 2)
        XCTAssertFalse(holderDisconnected.states[0].youControl)
        XCTAssertNil(holderDisconnected.states[0].controllerLabel)
        XCTAssertNil(arbiter.snapshot().lease)
        XCTAssertEqual(arbiter.snapshot().epoch, 2)

        let third = arbiter.markConnected(sessionID: "c")
        XCTAssertTrue(third.isEmpty)
        XCTAssertNil(arbiter.snapshot().lease)
        XCTAssertEqual(arbiter.snapshot().epoch, 2)
        XCTAssertFalse(arbiter.isHolder(sessionID: "c"))

        XCTAssertTrue(arbiter.markDisconnected(sessionID: "b").isEmpty)
        XCTAssertTrue(arbiter.markDisconnected(sessionID: "c").isEmpty)
        XCTAssertEqual(arbiter.snapshot().epoch, 2)
        XCTAssertFalse(arbiter.isLive(sessionID: "missing"))
        XCTAssertTrue(arbiter.isLive(sessionID: "a"))
    }

    func testTakeAndReleaseTransitionEpochAndCounters() {
        let clock = ArbiterTestClock(5_000)
        let arbiter = ControlArbiter(nowMs: { clock.ms })
        let log = PostedEventLog()
        register(arbiter, id: "a", label: "Viewer A", log: log)
        register(arbiter, id: "b", label: "Viewer B", log: log)
        _ = arbiter.markConnected(sessionID: "a")
        _ = arbiter.markConnected(sessionID: "b")

        clock.advance(300)
        let taken = arbiter.receiveTake(sessionID: "b")
        XCTAssertEqual(taken.states.map(\.sessionID), ["a", "b"])
        XCTAssertEqual(taken.states[0].epoch, 2)
        XCTAssertFalse(taken.states[0].youControl)
        XCTAssertTrue(taken.states[1].youControl)
        XCTAssertEqual(taken.states[0].controllerLabel, "Viewer B")
        XCTAssertEqual(taken.states[1].controllerLabel, "Viewer B")
        XCTAssertEqual(taken.states[0].controllerSinceMs, 5_300)
        XCTAssertEqual(taken.states[1].controllerSinceMs, 5_300)
        XCTAssertEqual(arbiter.snapshot().epoch, 2)
        XCTAssertEqual(arbiter.snapshot().lease?.sessionID, "b")
        XCTAssertEqual(arbiter.snapshot().counters.controlTakeovers, 1)
        XCTAssertEqual(arbiter.snapshot().counters.controlReleases, 0)

        // Take and Release share the 250 ms action limiter.
        let immediateRelease = arbiter.receiveRelease(sessionID: "b")
        XCTAssertTrue(immediateRelease.isEmpty)
        XCTAssertEqual(arbiter.snapshot().lease?.sessionID, "b")
        XCTAssertEqual(arbiter.snapshot().epoch, 2)
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 1)

        clock.advance(250)
        let holderTake = arbiter.receiveTake(sessionID: "b")
        XCTAssertTrue(holderTake.isEmpty)
        XCTAssertEqual(arbiter.snapshot().counters.controlTakeovers, 1)
        XCTAssertEqual(arbiter.snapshot().epoch, 2)

        clock.advance(100)
        XCTAssertTrue(arbiter.receiveTake(sessionID: "b").isEmpty)
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 2)
        XCTAssertEqual(arbiter.snapshot().epoch, 2)

        clock.advance(150)
        let released = arbiter.receiveRelease(sessionID: "b")
        XCTAssertEqual(released.states.map(\.sessionID), ["a", "b"])
        XCTAssertEqual(released.states[0].epoch, 3)
        XCTAssertFalse(released.states[0].youControl)
        XCTAssertNil(released.states[0].controllerLabel)
        XCTAssertEqual(released.states[1].epoch, 3)
        XCTAssertNil(arbiter.snapshot().lease)
        XCTAssertEqual(arbiter.snapshot().epoch, 3)
        XCTAssertEqual(arbiter.snapshot().counters.controlReleases, 1)
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 2)

        XCTAssertTrue(arbiter.receiveRelease(sessionID: "b").isEmpty)
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 3)

        clock.advance(300)
        let firstDenial = arbiter.receiveRelease(sessionID: "a")
        XCTAssertTrue(firstDenial.states.isEmpty)
        XCTAssertEqual(firstDenial.denials.count, 1)
        XCTAssertEqual(firstDenial.denials[0].action, "release")
        XCTAssertEqual(firstDenial.denials[0].epoch, 3)
        XCTAssertEqual(arbiter.snapshot().counters.controlReleases, 1)
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 3)

        XCTAssertTrue(arbiter.receiveRelease(sessionID: "a").isEmpty)
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 4)

        clock.advance(250)
        XCTAssertTrue(arbiter.receiveRelease(sessionID: "a").isEmpty)
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 5)

        clock.advance(750)
        let secondDenial = arbiter.receiveRelease(sessionID: "a")
        XCTAssertTrue(secondDenial.states.isEmpty)
        XCTAssertEqual(secondDenial.denials.count, 1)
        XCTAssertEqual(secondDenial.denials[0].action, "release")
        XCTAssertEqual(secondDenial.denials[0].epoch, 3)
        XCTAssertEqual(arbiter.snapshot().counters.controlTakeovers, 1)
        XCTAssertEqual(arbiter.snapshot().counters.controlReleases, 1)
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 5)
    }

    func testHelloRateLimit() {
        let clock = ArbiterTestClock(1_000)
        let arbiter = ControlArbiter(nowMs: { clock.ms })
        let log = PostedEventLog()
        register(arbiter, id: "a", label: "Viewer A", log: log)
        _ = arbiter.markConnected(sessionID: "a")

        XCTAssertEqual(arbiter.receiveHello(sessionID: "a").states.count, 1)
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 0)

        XCTAssertTrue(arbiter.receiveHello(sessionID: "a").isEmpty)
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 1)
        XCTAssertEqual(arbiter.snapshot().epoch, 1)

        clock.advance(499)
        XCTAssertTrue(arbiter.receiveHello(sessionID: "a").isEmpty)
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 2)

        clock.advance(1)
        let accepted = arbiter.receiveHello(sessionID: "a")
        XCTAssertEqual(accepted.states.count, 1)
        XCTAssertEqual(accepted.states[0].epoch, 1)
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 2)
    }

    func testWakeRateLimitCountsAndResets() {
        let clock = ArbiterTestClock(1_000)
        let arbiter = ControlArbiter(nowMs: { clock.ms })
        let log = PostedEventLog()
        register(arbiter, id: "a", log: log)
        register(arbiter, id: "b", log: log)
        _ = arbiter.markConnected(sessionID: "a")

        XCTAssertTrue(arbiter.allowWake(sessionID: "a"))
        XCTAssertFalse(arbiter.allowWake(sessionID: "a"))
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 1)

        clock.advance(999)
        XCTAssertFalse(arbiter.allowWake(sessionID: "a"))
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 2)

        clock.advance(1)
        XCTAssertTrue(arbiter.allowWake(sessionID: "a"))
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 2)

        clock.advance(500)
        XCTAssertTrue(arbiter.allowWake(sessionID: "b"))
        XCTAssertFalse(arbiter.allowWake(sessionID: "missing"))
        XCTAssertEqual(arbiter.snapshot().counters.rateLimited, 2)
    }

    // MARK: - Input gating

    @MainActor
    func testNonHolderInputDroppedAndTakeCancelsHeldInput() {
        let clock = ArbiterTestClock(1_000)
        let arbiter = ControlArbiter(nowMs: { clock.ms })
        let log = PostedEventLog()
        register(arbiter, id: "a", label: "Viewer A", log: log)
        register(arbiter, id: "b", label: "Viewer B", log: log)

        deliver(moveFrame(seq: 1), to: arbiter, sessionID: "a")
        XCTAssertTrue(log.events.isEmpty)
        XCTAssertEqual(arbiter.snapshot().counters.inputDroppedNotController, 1)

        _ = arbiter.markConnected(sessionID: "a")
        _ = arbiter.markConnected(sessionID: "b")

        deliver(moveFrame(seq: 1), to: arbiter, sessionID: "a")
        XCTAssertEqual(log.types, [.mouseMoved])
        deliver(moveFrame(seq: 1), to: arbiter, sessionID: "b")
        XCTAssertEqual(log.types, [.mouseMoved])
        XCTAssertEqual(arbiter.snapshot().counters.inputDroppedNotController, 2)

        deliver(buttonFrame(down: true, seq: 2), to: arbiter, sessionID: "a")
        XCTAssertEqual(log.types, [.mouseMoved, .leftMouseDown])

        clock.advance(300)
        let taken = arbiter.receiveTake(sessionID: "b")
        XCTAssertEqual(taken.states.count, 2)
        XCTAssertEqual(taken.states[1].sessionID, "b")
        XCTAssertTrue(taken.states[1].youControl)
        XCTAssertEqual(log.types, [.mouseMoved, .leftMouseDown, .leftMouseUp])

        // The previous holder's queued input is dropped immediately after Take.
        deliver(moveFrame(seq: 3), to: arbiter, sessionID: "a")
        XCTAssertEqual(log.types, [.mouseMoved, .leftMouseDown, .leftMouseUp])
        XCTAssertEqual(arbiter.snapshot().counters.inputDroppedNotController, 3)

        deliver(moveFrame(seq: 1), to: arbiter, sessionID: "b")
        XCTAssertEqual(log.types, [.mouseMoved, .leftMouseDown, .leftMouseUp, .mouseMoved])

        let nonHolderUnregister = arbiter.unregister(sessionID: "a")
        XCTAssertTrue(nonHolderUnregister.isEmpty)
        XCTAssertTrue(arbiter.isHolder(sessionID: "b"))
        XCTAssertFalse(arbiter.isLive(sessionID: "a"))
        deliver(moveFrame(seq: 4), to: arbiter, sessionID: "a")
        XCTAssertEqual(arbiter.snapshot().counters.inputDroppedNotController, 4)
        XCTAssertEqual(log.types.count, 4)

        let holderUnregister = arbiter.unregister(sessionID: "b")
        XCTAssertTrue(holderUnregister.isEmpty)
        XCTAssertNil(arbiter.snapshot().lease)
        XCTAssertEqual(arbiter.snapshot().epoch, 3)
        XCTAssertEqual(arbiter.snapshot().counters.controlTakeovers, 1)
        XCTAssertEqual(arbiter.snapshot().counters.controlReleases, 0)
    }

    @MainActor
    func testHolderDisconnectAndUnregisterReleaseHeldInput() {
        let clock = ArbiterTestClock(1_000)
        let arbiter = ControlArbiter(nowMs: { clock.ms })
        let log = PostedEventLog()
        register(arbiter, id: "a", log: log)
        _ = arbiter.markConnected(sessionID: "a")
        deliver(buttonFrame(down: true, seq: 1), to: arbiter, sessionID: "a")
        XCTAssertEqual(log.types, [.leftMouseDown])

        let disconnected = arbiter.markDisconnected(sessionID: "a")
        XCTAssertTrue(disconnected.isEmpty)
        XCTAssertEqual(log.types, [.leftMouseDown, .leftMouseUp])
        XCTAssertNil(arbiter.snapshot().lease)
        XCTAssertEqual(arbiter.snapshot().epoch, 2)
        deliver(moveFrame(seq: 2), to: arbiter, sessionID: "a")
        XCTAssertEqual(log.types.count, 2)
        XCTAssertEqual(arbiter.snapshot().counters.inputDroppedNotController, 1)

        let secondLog = PostedEventLog()
        let secondArbiter = ControlArbiter(nowMs: { clock.ms })
        register(secondArbiter, id: "b", log: secondLog)
        _ = secondArbiter.markConnected(sessionID: "b")
        deliver(buttonFrame(down: true, seq: 1), to: secondArbiter, sessionID: "b")
        XCTAssertEqual(secondLog.types, [.leftMouseDown])

        let ended = secondArbiter.unregister(sessionID: "b")
        XCTAssertTrue(ended.isEmpty)
        XCTAssertEqual(secondLog.types, [.leftMouseDown, .leftMouseUp])
        XCTAssertNil(secondArbiter.snapshot().lease)
        XCTAssertEqual(secondArbiter.snapshot().epoch, 2)
    }

    // MARK: - JSON state

    func testHelloBeforeConnectAndStateJSONCanonicalOrder() {
        let clock = ArbiterTestClock(1_234)
        let arbiter = ControlArbiter(nowMs: { clock.ms })
        let log = PostedEventLog()
        register(arbiter, id: "a", label: "  Alice\tSmith  ", log: log)

        let preConnect = arbiter.receiveHello(sessionID: "a")
        XCTAssertEqual(preConnect.states.count, 1)
        XCTAssertEqual(
            ControlProtocol.encodeState(preConnect.states[0]),
            "{\"type\":\"input-control-state\",\"protocol\":1,\"epoch\":0,\"youControl\":false,\"controller\":null}"
        )

        let granted = arbiter.markConnected(sessionID: "a")
        XCTAssertEqual(granted.states[0].controllerLabel, "Alice Smith")
        XCTAssertEqual(
            ControlProtocol.encodeState(granted.states[0]),
            "{\"type\":\"input-control-state\",\"protocol\":1,\"epoch\":1,\"youControl\":true,\"controller\":{\"label\":\"Alice Smith\",\"sinceMs\":1234}}"
        )
    }

    func testStateJSONHasNo32ByteCapAndEscapesLabel() throws {
        let clock = ArbiterTestClock(2_000)
        let arbiter = ControlArbiter(nowMs: { clock.ms })
        let log = PostedEventLog()
        let longLabel = String(repeating: "L", count: 60)
        register(arbiter, id: "long", label: longLabel, log: log)
        let longState = arbiter.markConnected(sessionID: "long").states[0]

        let encoded = ControlProtocol.encodeState(longState)
        XCTAssertGreaterThan(encoded.utf8.count, 32)
        XCTAssertEqual(
            encoded,
            "{\"type\":\"input-control-state\",\"protocol\":1,\"epoch\":1,\"youControl\":true,\"controller\":{\"label\":\"\(longLabel)\",\"sinceMs\":2000}}"
        )
        let parsed = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(encoded.utf8)) as? [String: Any])
        XCTAssertEqual(parsed["type"] as? String, "input-control-state")
        XCTAssertEqual(parsed["protocol"] as? Int, 1)
        XCTAssertEqual(parsed["epoch"] as? Int, 1)
        XCTAssertEqual(parsed["youControl"] as? Bool, true)
        let controller = try XCTUnwrap(parsed["controller"] as? [String: Any])
        XCTAssertEqual(controller["label"] as? String, longLabel)
        XCTAssertEqual(controller["sinceMs"] as? Int, 2_000)

        let escapedLabel = "A\"B\\C"
        let escapedArbiter = ControlArbiter(nowMs: { clock.ms })
        register(escapedArbiter, id: "escaped", label: escapedLabel, log: log)
        let escapedState = escapedArbiter.markConnected(sessionID: "escaped").states[0]
        let escapedJSON = ControlProtocol.encodeState(escapedState)
        let escapedParsed = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(escapedJSON.utf8)) as? [String: Any])
        let escapedController = try XCTUnwrap(escapedParsed["controller"] as? [String: Any])
        XCTAssertEqual(escapedController["label"] as? String, escapedLabel)
        XCTAssertEqual(escapedParsed["epoch"] as? Int, 1)
        XCTAssertEqual(escapedParsed["youControl"] as? Bool, true)
    }

    // MARK: - Label sanitizer

    func testLabelSanitizerUsesStrictRules() {
        XCTAssertEqual(ControlLabel.defaultLabel, "Another viewer")
        XCTAssertEqual(ControlLabel.sanitize("  Alice\t\tSmith  "), "Alice Smith")
        XCTAssertEqual(ControlLabel.sanitize("\tA  B\tC\t"), "A B C")
        XCTAssertEqual(ControlLabel.sanitize("A\t \tB"), "A B")
        XCTAssertEqual(ControlLabel.sanitize(""), ControlLabel.defaultLabel)
        XCTAssertEqual(ControlLabel.sanitize("   \t\r\n  "), ControlLabel.defaultLabel)

        let forbidden: [Unicode.Scalar] = [
            "\u{0000}", "\u{0001}", "\u{000A}", "\u{000D}", "\u{000B}", "\u{000C}",
            "\u{001F}", "\u{007F}", "\u{0085}", "\u{009F}",
            "\u{200B}", "\u{200C}", "\u{200D}", "\u{202A}", "\u{202E}", "\u{2066}",
            "\u{2069}", "\u{FEFF}", "\u{2028}", "\u{2029}"
        ]
        for scalar in forbidden {
            let raw = "A" + String(scalar) + "B"
            XCTAssertEqual(
                ControlLabel.sanitize(raw),
                ControlLabel.defaultLabel,
                "U+\(String(scalar.value, radix: 16)) must reject the label"
            )
        }

        // No Unicode normalization: combining and precomposed forms stay distinct.
        let combining = "Cafe\u{0301}"
        let precomposed = "Caf\u{00E9}"
        XCTAssertEqual(ControlLabel.sanitize(combining), combining)
        XCTAssertEqual(ControlLabel.sanitize(precomposed), precomposed)
        XCTAssertNotEqual(ControlLabel.sanitize(combining), ControlLabel.sanitize(precomposed))
        XCTAssertEqual(ControlLabel.sanitize("😀 Viewer 漢字"), "😀 Viewer 漢字")

        // Sanitization is not markup escaping; the viewer renders with textContent.
        let markup = "<script>alert('x')</script>"
        XCTAssertEqual(ControlLabel.sanitize(markup), markup)

        XCTAssertEqual(
            ControlLabel.sanitize(String(repeating: "a", count: 65)),
            String(repeating: "a", count: 64)
        )
        let spaceAtCut = String(repeating: "a", count: 63) + "   tail"
        XCTAssertEqual(ControlLabel.sanitize(spaceAtCut), String(repeating: "a", count: 63))
        let truncatedMultibyte = ControlLabel.sanitize(String(repeating: "漢", count: 50))
        XCTAssertEqual(truncatedMultibyte, String(repeating: "漢", count: 42))
        XCTAssertEqual(truncatedMultibyte.utf8.count, 126)

        XCTAssertEqual(ControlLabel.sanitize(utf8: Data([0x41, 0xFF])), ControlLabel.defaultLabel)
        XCTAssertEqual(ControlLabel.sanitize(utf8: Data([0xED, 0xA0, 0x80])), ControlLabel.defaultLabel)
        XCTAssertEqual(ControlLabel.sanitize(utf8: Data([0xC0, 0xAF])), ControlLabel.defaultLabel)
        XCTAssertEqual(ControlLabel.sanitize(utf8: Data("  \t ".utf8)), ControlLabel.defaultLabel)
    }

    // MARK: - Token

    func testSessionTokenGenerationComparisonAndClear() throws {
        let bytes = [UInt8](repeating: 0xAB, count: 32)
        let token = SessionToken(bytes: bytes)
        XCTAssertEqual(token.hexString, String(repeating: "ab", count: 32))
        XCTAssertTrue(token.matches(token.hexString))
        XCTAssertFalse(token.matches(String(repeating: "AB", count: 32)))
        XCTAssertFalse(token.matches(String(repeating: "aa", count: 32)))
        XCTAssertFalse(token.matches(String(repeating: "ab", count: 31)))
        XCTAssertFalse(token.matches(String(repeating: "ag", count: 32)))
        XCTAssertFalse(token.matches(""))

        let generated = try SessionToken.generate()
        XCTAssertNotNil(
            generated.hexString.range(of: "^[0-9a-f]{64}$", options: .regularExpression)
        )
        XCTAssertTrue(generated.matches(generated.hexString))
        let other = try SessionToken.generate()
        XCTAssertNotEqual(generated.hexString, other.hexString)

        token.clear()
        XCTAssertFalse(token.matches(String(repeating: "ab", count: 32)))
        XCTAssertEqual(token.hexString, String(repeating: "00", count: 32))
    }

    // MARK: - Status payload and counters

    func testStatusPayloadShapeAndCounterMapping() throws {
        var counters = ControlCounters()
        counters.inputDroppedNotController = 2
        counters.controlTakeovers = 3
        counters.controlReleases = 4
        counters.gatedUnlock = 5
        counters.gatedWake = 6
        counters.gatedClipboard = 7
        counters.gatedUpload = 8
        counters.gatedDropTarget = 9
        counters.gatedDisplay = 10
        counters.reloadRequiredDenials = 11
        counters.invalidControlFrames = 12
        counters.rateLimited = 13
        let counterPayload = counters.payload()
        XCTAssertEqual(
            Set(counterPayload.keys),
            [
                "inputDroppedNotController", "controlTakeovers", "controlReleases",
                "gatedDenials", "reloadRequiredDenials", "invalidControlFrames", "rateLimited"
            ]
        )
        XCTAssertEqual(counterPayload["inputDroppedNotController"] as? Int, 2)
        XCTAssertEqual(counterPayload["controlTakeovers"] as? Int, 3)
        XCTAssertEqual(counterPayload["controlReleases"] as? Int, 4)
        XCTAssertEqual(counterPayload["reloadRequiredDenials"] as? Int, 11)
        XCTAssertEqual(counterPayload["invalidControlFrames"] as? Int, 12)
        XCTAssertEqual(counterPayload["rateLimited"] as? Int, 13)
        let gatedPayload = try XCTUnwrap(counterPayload["gatedDenials"] as? [String: Int])
        XCTAssertEqual(
            gatedPayload,
            [
                "unlock": 5, "wake": 6, "clipboard": 7,
                "upload": 8, "dropTarget": 9, "display": 10
            ]
        )

        let arbiter = ControlArbiter(nowMs: { 1_000 })
        let empty = arbiter.controlStatusPayload()
        XCTAssertEqual(Set(empty.keys), ["epoch", "controller", "counters"])
        XCTAssertEqual(empty["epoch"] as? Int, 0)
        XCTAssertTrue(empty["controller"] is NSNull)
        let nested = try XCTUnwrap(empty["counters"] as? [String: Any])
        XCTAssertEqual(
            Set(nested.keys),
            [
                "inputDroppedNotController", "controlTakeovers", "controlReleases",
                "gatedDenials", "reloadRequiredDenials", "invalidControlFrames", "rateLimited"
            ]
        )
        let nestedGated = try XCTUnwrap(nested["gatedDenials"] as? [String: Int])
        XCTAssertEqual(
            Set(nestedGated.keys),
            ["unlock", "wake", "clipboard", "upload", "dropTarget", "display"]
        )
        XCTAssertTrue(nestedGated.values.allSatisfy { $0 == 0 })

        let log = PostedEventLog()
        register(arbiter, id: "a", label: "  Bob\tViewer ", log: log)
        _ = arbiter.markConnected(sessionID: "a")
        let populated = arbiter.controlStatusPayload()
        XCTAssertEqual(populated["epoch"] as? Int, 1)
        let controller = try XCTUnwrap(populated["controller"] as? [String: Any])
        XCTAssertEqual(controller["label"] as? String, "Bob Viewer")
        XCTAssertEqual(controller["sinceMs"] as? Int, 1_000)

        let mappingArbiter = ControlArbiter()
        for action in ["unlock", "wake", "clipboard", "upload", "dropTarget", "display", "unknown"] {
            mappingArbiter.recordControlRequired(action: action)
        }
        mappingArbiter.recordReloadRequiredDenial()
        mappingArbiter.recordReloadRequiredDenial()
        _ = mappingArbiter.receiveControlText(sessionID: "missing", data: Data("input-control-hello".utf8))
        let mappedCounters = try XCTUnwrap(mappingArbiter.controlStatusPayload()["counters"] as? [String: Any])
        let mappedGated = try XCTUnwrap(mappedCounters["gatedDenials"] as? [String: Int])
        XCTAssertEqual(
            mappedGated,
            ["unlock": 1, "wake": 1, "clipboard": 1, "upload": 1, "dropTarget": 1, "display": 1]
        )
        XCTAssertEqual(mappedCounters["reloadRequiredDenials"] as? Int, 2)
        XCTAssertEqual(mappedCounters["invalidControlFrames"] as? Int, 1)
    }
}
