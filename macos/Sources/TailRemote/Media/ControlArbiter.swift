import Foundation

struct ControlLease: Equatable, Sendable {
    let sessionID: String
    let ownerGrantID: UUID?
    let label: String
    let sinceMs: Int64
}

struct ControlStateMessage: Equatable, Sendable {
    let sessionID: String
    let epoch: UInt64
    let youControl: Bool
    let controllerLabel: String?
    let controllerSinceMs: Int64?
}

struct ControlDeniedMessage: Equatable, Sendable {
    let sessionID: String
    let action: String
    let epoch: UInt64
}

struct ControlTransition: Sendable {
    let states: [ControlStateMessage]
    let denials: [ControlDeniedMessage]

    static let empty = ControlTransition(states: [], denials: [])
    var isEmpty: Bool { states.isEmpty && denials.isEmpty }
}

struct ControlCounters: Equatable, Sendable {
    var inputDroppedNotController = 0
    var controlTakeovers = 0
    var controlReleases = 0
    var gatedUnlock = 0
    var gatedWake = 0
    var gatedClipboard = 0
    var gatedUpload = 0
    var gatedDropTarget = 0
    var gatedDisplay = 0
    var reloadRequiredDenials = 0
    var invalidControlFrames = 0
    var rateLimited = 0

    func payload() -> [String: Any] {
        [
            "inputDroppedNotController": inputDroppedNotController,
            "controlTakeovers": controlTakeovers,
            "controlReleases": controlReleases,
            "gatedDenials": [
                "unlock": gatedUnlock,
                "wake": gatedWake,
                "clipboard": gatedClipboard,
                "upload": gatedUpload,
                "dropTarget": gatedDropTarget,
                "display": gatedDisplay
            ],
            "reloadRequiredDenials": reloadRequiredDenials,
            "invalidControlFrames": invalidControlFrames,
            "rateLimited": rateLimited
        ]
    }
}

struct ControlArbiterSnapshot: Equatable, Sendable {
    let epoch: UInt64
    let lease: ControlLease?
    let counters: ControlCounters
}

/// Strict label normalization for the approval device name shown to other
/// viewers. Forbidden scalars reject the whole label and fall back to the
/// generic viewer label.
enum ControlLabel {
    static let defaultLabel = "Another viewer"
    static let maxScalars = 64
    static let maxUTF8Bytes = 128

    static func sanitize(_ raw: String) -> String {
        sanitize(utf8: Data(raw.utf8))
    }

    static func sanitize(utf8: Data) -> String {
        guard let raw = String(data: utf8, encoding: .utf8) else { return defaultLabel }
        var collapsed = ""
        for scalar in raw.unicodeScalars {
            if scalar.value == 0 || scalar.value == 0x2028 || scalar.value == 0x2029 {
                return defaultLabel
            }
            if scalar == " " || scalar == "\t" {
                if !collapsed.isEmpty, collapsed.unicodeScalars.last != " " {
                    collapsed.unicodeScalars.append(" ")
                }
                continue
            }
            let category = scalar.properties.generalCategory
            if category == .control || category == .format {
                return defaultLabel
            }
            collapsed.unicodeScalars.append(scalar)
        }
        while collapsed.unicodeScalars.last == " " {
            collapsed.unicodeScalars.removeLast()
        }

        var result = ""
        var scalarCount = 0
        var byteCount = 0
        for scalar in collapsed.unicodeScalars {
            guard scalarCount < maxScalars else { break }
            let width = String(scalar).utf8.count
            guard byteCount + width <= maxUTF8Bytes else { break }
            result.unicodeScalars.append(scalar)
            scalarCount += 1
            byteCount += width
        }
        while result.unicodeScalars.last == " " {
            result.unicodeScalars.removeLast()
        }
        if result.isEmpty { return defaultLabel }
        return result
    }
}

enum ControlProtocol {
    static let stateType = "input-control-state"
    static let deniedType = "input-control-denied"
    static let hello = "input-control-hello"
    static let take = "input-control-take"
    static let release = "input-control-release"
    static let maxViewerControlBytes = 32

    private static let helloFrame = padded(hello)
    private static let takeFrame = padded(take)
    private static let releaseFrame = padded(release)

    enum ViewerCommand: Equatable {
        case hello
        case take
        case release
        case invalid
        case ignored
    }

    private static func padded(_ keyword: String) -> Data {
        precondition(keyword.utf8.count <= maxViewerControlBytes)
        return Data((keyword + String(repeating: " ", count: maxViewerControlBytes - keyword.utf8.count)).utf8)
    }

    static func parseViewerText(_ data: Data) -> ViewerCommand {
        if data == helloFrame { return .hello }
        if data == takeFrame { return .take }
        if data == releaseFrame { return .release }
        if data.count > maxViewerControlBytes { return .invalid }
        let prefix = Array("input-control-".utf8)
        if data.count >= prefix.count, Array(data.prefix(prefix.count)) == prefix {
            return .invalid
        }
        return .ignored
    }

    static func encodeState(_ message: ControlStateMessage) -> String {
        let controller: String
        if let label = message.controllerLabel, let sinceMs = message.controllerSinceMs {
            controller = "{\"label\":\(jsonString(ControlLabel.sanitize(label))),\"sinceMs\":\(sinceMs)}"
        } else {
            controller = "null"
        }
        return "{\"type\":\"input-control-state\",\"protocol\":1,\"epoch\":\(message.epoch),\"youControl\":\(message.youControl ? "true" : "false"),\"controller\":\(controller)}"
    }

    static func encodeDenied(_ message: ControlDeniedMessage) -> String {
        "{\"type\":\"input-control-denied\",\"protocol\":1,\"action\":\(jsonString(message.action)),\"epoch\":\(message.epoch)}"
    }

    private static func jsonString(_ value: String) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: [value]),
              let text = String(data: data, encoding: .utf8),
              text.count >= 2 else {
            return "\"\""
        }
        return String(text.dropFirst().dropLast())
    }
}

/// Off-MainActor input route handed to the RTC data-channel callback. It only
/// touches the arbiter and the per-session input queue, never MainActor or the
/// session membership map.
final class ControlInputRoute: @unchecked Sendable {
    private let arbiter: ControlArbiter
    private let sessionID: String

    init(arbiter: ControlArbiter, sessionID: String) {
        self.arbiter = arbiter
        self.sessionID = sessionID
    }

    func receiveInput(_ bytes: UnsafeRawBufferPointer) {
        arbiter.receiveInput(sessionID: sessionID, bytes: bytes)
    }
}

/// Host-wide input-control arbiter. The lock is the single serialization point
/// for lease transitions, check+inject input gating, and cancellation.
///
/// Lock order: membership (macOS MainActor) -> arbiter -> per-session input
/// queue. Input callbacks take only arbiter -> input. State broadcasts are
/// returned to the caller and are sent after the lock is released.
final class ControlArbiter: @unchecked Sendable {
    private struct SessionRecord {
        let ownerGrantID: UUID?
        let label: String
        let input: PlatformInputSession
        var connected = false
        var lastHelloMs: Int64?
        var lastActionMs: Int64?
        var lastDenialMs: Int64?
        var lastWakeMs: Int64?
    }

    private struct State {
        var epoch: UInt64 = 0
        var lease: ControlLease?
        var sessions: [String: SessionRecord] = [:]
        var counters = ControlCounters()
    }

    private let lock = NSLock()
    private let clockMs: @Sendable () -> Int64
    private var state = State()

    static let helloIntervalMs: Int64 = 500
    static let actionIntervalMs: Int64 = 250
    static let denialIntervalMs: Int64 = 1000
    static let wakeIntervalMs: Int64 = 1000

    init(nowMs: @escaping @Sendable () -> Int64 = {
        Int64(Date().timeIntervalSince1970 * 1000)
    }) {
        self.clockMs = nowMs
    }

    private func withState<T>(_ body: (inout State) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&state)
    }

    private static func rateLimited(_ last: Int64?, now: Int64, interval: Int64) -> Bool {
        guard let last else { return false }
        return now >= last && now - last < interval
    }

    private static func stateMessage(_ state: State, sessionID: String) -> ControlStateMessage {
        let lease = state.lease
        return ControlStateMessage(
            sessionID: sessionID,
            epoch: state.epoch,
            youControl: lease?.sessionID == sessionID,
            controllerLabel: lease?.label,
            controllerSinceMs: lease?.sinceMs
        )
    }

    private static func broadcastLocked(_ state: State, excluding: String? = nil) -> [ControlStateMessage] {
        state.sessions
            .filter { $0.key != excluding && $0.value.connected }
            .keys
            .sorted()
            .map { stateMessage(state, sessionID: $0) }
    }

    func register(sessionID: String, ownerGrantID: UUID?, label: String, input: PlatformInputSession) {
        withState { state in
            state.sessions[sessionID] = SessionRecord(
                ownerGrantID: ownerGrantID,
                label: ControlLabel.sanitize(label),
                input: input
            )
        }
    }

    func unregister(sessionID: String) -> ControlTransition {
        withState { state in
            guard let removed = state.sessions.removeValue(forKey: sessionID) else { return .empty }
            guard state.lease?.sessionID == sessionID else { return .empty }
            removed.input.releaseHeld()
            state.lease = nil
            state.epoch &+= 1
            return ControlTransition(states: Self.broadcastLocked(state), denials: [])
        }
    }

    func markConnected(sessionID: String) -> ControlTransition {
        let now = clockMs()
        return withState { state in
            guard var record = state.sessions[sessionID] else { return .empty }
            record.connected = true
            state.sessions[sessionID] = record
            let hasOtherConnected = state.sessions.contains {
                $0.key != sessionID && $0.value.connected
            }
            guard state.lease == nil, !hasOtherConnected else { return .empty }
            state.lease = ControlLease(
                sessionID: sessionID,
                ownerGrantID: record.ownerGrantID,
                label: record.label,
                sinceMs: now
            )
            state.epoch &+= 1
            return ControlTransition(states: Self.broadcastLocked(state), denials: [])
        }
    }

    func markDisconnected(sessionID: String) -> ControlTransition {
        withState { state in
            guard var record = state.sessions[sessionID] else { return .empty }
            record.connected = false
            state.sessions[sessionID] = record
            guard state.lease?.sessionID == sessionID else { return .empty }
            record.input.releaseHeld()
            state.lease = nil
            state.epoch &+= 1
            return ControlTransition(
                states: Self.broadcastLocked(state, excluding: sessionID),
                denials: []
            )
        }
    }

    /// Input callback path. Holds the arbiter lock across lease verification and
    /// synchronous injection; Take/release waits for in-flight injection and
    /// clears the lease before the next callback, so no frame is injected after
    /// a Take.
    func receiveInput(sessionID: String, bytes: UnsafeRawBufferPointer) {
        lock.lock()
        defer { lock.unlock() }
        guard let record = state.sessions[sessionID],
              record.connected,
              state.lease?.sessionID == sessionID else {
            state.counters.inputDroppedNotController += 1
            return
        }
        record.input.handle(bytes)
    }

    func receiveControlText(sessionID: String, data: Data) -> ControlTransition {
        switch ControlProtocol.parseViewerText(data) {
        case .hello:
            return receiveHello(sessionID: sessionID)
        case .take:
            return receiveTake(sessionID: sessionID)
        case .release:
            return receiveRelease(sessionID: sessionID)
        case .invalid:
            return withState { state in
                state.counters.invalidControlFrames += 1
                return .empty
            }
        case .ignored:
            return .empty
        }
    }

    func receiveHello(sessionID: String) -> ControlTransition {
        let now = clockMs()
        return withState { state in
            guard var record = state.sessions[sessionID] else { return .empty }
            if Self.rateLimited(record.lastHelloMs, now: now, interval: Self.helloIntervalMs) {
                state.counters.rateLimited += 1
                return .empty
            }
            record.lastHelloMs = now
            state.sessions[sessionID] = record
            return ControlTransition(
                states: [Self.stateMessage(state, sessionID: sessionID)],
                denials: []
            )
        }
    }

    func receiveTake(sessionID: String) -> ControlTransition {
        let now = clockMs()
        return withState { state in
            guard var record = state.sessions[sessionID] else { return .empty }
            if Self.rateLimited(record.lastActionMs, now: now, interval: Self.actionIntervalMs) {
                state.counters.rateLimited += 1
                return .empty
            }
            record.lastActionMs = now
            state.sessions[sessionID] = record
            guard record.connected else { return .empty }
            if state.lease?.sessionID == sessionID { return .empty }
            if let oldID = state.lease?.sessionID, let old = state.sessions[oldID] {
                old.input.releaseHeld()
            }
            state.lease = ControlLease(
                sessionID: sessionID,
                ownerGrantID: record.ownerGrantID,
                label: record.label,
                sinceMs: now
            )
            state.epoch &+= 1
            state.counters.controlTakeovers += 1
            return ControlTransition(states: Self.broadcastLocked(state), denials: [])
        }
    }

    func receiveRelease(sessionID: String) -> ControlTransition {
        let now = clockMs()
        return withState { state in
            guard var record = state.sessions[sessionID] else { return .empty }
            if Self.rateLimited(record.lastActionMs, now: now, interval: Self.actionIntervalMs) {
                state.counters.rateLimited += 1
                return .empty
            }
            record.lastActionMs = now
            if state.lease?.sessionID != sessionID {
                state.sessions[sessionID] = record
                return Self.deniedLocked(&state, sessionID: sessionID, action: "release", now: now)
            }
            record.input.releaseHeld()
            state.sessions[sessionID] = record
            state.lease = nil
            state.epoch &+= 1
            state.counters.controlReleases += 1
            return ControlTransition(states: Self.broadcastLocked(state), denials: [])
        }
    }

    private static func deniedLocked(
        _ state: inout State,
        sessionID: String,
        action: String,
        now: Int64
    ) -> ControlTransition {
        guard var record = state.sessions[sessionID] else { return .empty }
        if rateLimited(record.lastDenialMs, now: now, interval: denialIntervalMs) {
            state.counters.rateLimited += 1
            return .empty
        }
        record.lastDenialMs = now
        state.sessions[sessionID] = record
        return ControlTransition(
            states: [],
            denials: [ControlDeniedMessage(sessionID: sessionID, action: action, epoch: state.epoch)]
        )
    }

    func isHolder(sessionID: String) -> Bool {
        withState { $0.lease?.sessionID == sessionID }
    }

    func isLive(sessionID: String) -> Bool {
        withState { $0.sessions[sessionID] != nil }
    }

    func recordControlRequired(action: String) {
        withState { state in
            switch action {
            case "unlock": state.counters.gatedUnlock += 1
            case "wake": state.counters.gatedWake += 1
            case "clipboard": state.counters.gatedClipboard += 1
            case "upload": state.counters.gatedUpload += 1
            case "dropTarget": state.counters.gatedDropTarget += 1
            case "display": state.counters.gatedDisplay += 1
            default: break
            }
        }
    }

    func recordReloadRequiredDenial() {
        withState { state in
            state.counters.reloadRequiredDenials += 1
        }
    }

    /// Remote wake requests are limited to one per second per session. Local
    /// and admin callers bypass this check.
    func allowWake(sessionID: String) -> Bool {
        let now = clockMs()
        return withState { state in
            guard var record = state.sessions[sessionID] else { return false }
            if Self.rateLimited(record.lastWakeMs, now: now, interval: Self.wakeIntervalMs) {
                state.counters.rateLimited += 1
                return false
            }
            record.lastWakeMs = now
            state.sessions[sessionID] = record
            return true
        }
    }

    func snapshot() -> ControlArbiterSnapshot {
        withState { state in
            ControlArbiterSnapshot(epoch: state.epoch, lease: state.lease, counters: state.counters)
        }
    }

    func controlStatusPayload() -> [String: Any] {
        let snap = snapshot()
        let controller: Any
        if let lease = snap.lease {
            controller = [
                "label": ControlLabel.sanitize(lease.label),
                "sinceMs": Int(lease.sinceMs)
            ]
        } else {
            controller = NSNull()
        }
        return [
            "epoch": Int(snap.epoch),
            "controller": controller,
            "counters": snap.counters.payload()
        ]
    }
}
