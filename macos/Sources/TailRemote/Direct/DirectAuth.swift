import CryptoKit
import Foundation
import os

enum AuthTransport: String, Hashable, Sendable {
    case serve
    case direct
}

enum DirectSecret {
    static func generate() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        arc4random_buf(&bytes, bytes.count)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    static func hash(_ value: String) -> String {
        Data(SHA256.hash(data: Data(value.utf8))).base64EncodedString()
    }

    static func sha256Hex(_ value: String) -> String {
        Data(SHA256.hash(data: Data(value.utf8))).map { String(format: "%02x", $0) }.joined()
    }
}

enum DirectCookie {
    static let name = "tr_sess"
    static let maxAge = 31_536_000

    static func header(token: String) -> String {
        "\(name)=\(token); \(persistentAttributes)"
    }

    static let clear = "\(name)=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Secure"
    static let persistentAttributes = "Path=/; HttpOnly; SameSite=Strict; Max-Age=\(maxAge); Secure"
}

enum AccessTimestamp {
    static func epoch(_ date: Date) -> Int64 {
        Int64(date.timeIntervalSince1970)
    }

    static func iso(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date)
    }

    static func date(_ raw: Any?) -> Date? {
        if let text = raw as? String {
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime]
            if let parsed = formatter.date(from: text) { return parsed }
            formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let parsed = formatter.date(from: text) { return parsed }
            if let seconds = Double(text), seconds.isFinite {
                return Date(timeIntervalSince1970: seconds)
            }
            return nil
        }
        if let number = raw as? NSNumber {
            return Date(timeIntervalSince1970: number.doubleValue)
        }
        return nil
    }

    static func bool(_ raw: Any?, defaultValue: Bool) -> Bool {
        if let text = raw as? String {
            switch text.lowercased() {
            case "true", "1", "yes": return true
            case "false", "0", "no": return false
            default: return defaultValue
            }
        }
        if let number = raw as? NSNumber { return number.boolValue }
        return defaultValue
    }
}

enum AccessValidation {
    static func label(_ raw: String, maxBytes: Int = 128) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= maxBytes else { return nil }
        for scalar in trimmed.unicodeScalars {
            if CharacterSet.controlCharacters.contains(scalar) || CharacterSet.newlines.contains(scalar) {
                return nil
            }
        }
        return trimmed.replacingOccurrences(of: "\"", with: "'")
    }

    static func isLowercaseHex(_ value: String, count: Int) -> Bool {
        guard value.utf8.count == count else { return false }
        for byte in value.utf8 {
            let ok = (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
            if !ok { return false }
        }
        return true
    }

    static func isValidDeviceID(_ value: String) -> Bool {
        guard !value.isEmpty, value.utf8.count <= 128 else { return false }
        for byte in value.utf8 {
            let ok = (byte >= 0x30 && byte <= 0x39)
                || (byte >= 0x41 && byte <= 0x5A)
                || (byte >= 0x61 && byte <= 0x7A)
                || byte == 0x2D
                || byte == 0x5F
            if !ok { return false }
        }
        return true
    }
}

struct AccessLimits: Equatable, Sendable {
    let maxPending: Int
    let maxPendingPerIp: Int
    let maxDevices: Int
    let pendingTtlSec: Int

    static let standard = AccessLimits(
        maxPending: 16,
        maxPendingPerIp: 4,
        maxDevices: 64,
        pendingTtlSec: 600
    )

    var jsonPayload: [String: Any] {
        [
            "maxPending": maxPending,
            "maxPendingPerIp": maxPendingPerIp,
            "maxDevices": maxDevices,
            "pendingTtlSec": pendingTtlSec
        ]
    }
}

struct AccessDeniedSource: Equatable, Hashable, Sendable {
    let ip: String
    let transport: AuthTransport

    var jsonPayload: [String: Any] {
        [
            "ip": ip,
            "transport": transport.rawValue
        ]
    }
}

struct AccessPending: Equatable, Sendable {
    let id: String
    let code: String
    let name: String
    let platform: String
    let transport: String
    let ip: String
    let login: String?
    let createdAt: Date
    let expiresAt: Date

    var jsonPayload: [String: Any] {
        var payload: [String: Any] = [
            "id": id,
            "code": code,
            "name": name,
            "platform": platform,
            "transport": transport,
            "ip": ip,
            "createdAt": AccessTimestamp.epoch(createdAt),
            "expiresAt": AccessTimestamp.epoch(expiresAt)
        ]
        if let login, !login.isEmpty { payload["login"] = login }
        return payload
    }
}

struct AccessDevice: Equatable, Sendable {
    let id: String
    let name: String
    let platform: String
    let unattended: Bool
    let secure: Bool
    let transport: String
    let ip: String
    let login: String?
    let createdAt: Date
    var lastSeen: Date
    var activeSessions: Int
    let legacyCookie: Bool

    init(
        id: String,
        name: String,
        platform: String,
        unattended: Bool,
        secure: Bool,
        transport: String,
        ip: String,
        login: String?,
        createdAt: Date,
        lastSeen: Date,
        activeSessions: Int = 0,
        legacyCookie: Bool = false
    ) {
        self.id = id
        self.name = name
        self.platform = platform
        self.unattended = unattended
        self.secure = secure
        self.transport = transport
        self.ip = ip
        self.login = login
        self.createdAt = createdAt
        self.lastSeen = lastSeen
        self.activeSessions = activeSessions
        self.legacyCookie = legacyCookie
    }

    var jsonPayload: [String: Any] {
        var payload: [String: Any] = [
            "id": id,
            "name": name,
            "platform": platform,
            "unattended": unattended,
            "secure": secure,
            "transport": transport,
            "ip": ip,
            "createdAt": AccessTimestamp.epoch(createdAt),
            "lastSeen": AccessTimestamp.epoch(lastSeen),
            "activeSessions": activeSessions,
            "legacyCookie": legacyCookie
        ]
        if let login, !login.isEmpty { payload["login"] = login }
        return payload
    }

    var createdDevicePayload: [String: Any] {
        [
            "id": id,
            "name": name,
            "platform": platform,
            "unattended": unattended,
            "secure": secure,
            "createdAt": AccessTimestamp.epoch(createdAt)
        ]
    }
}

struct AccessSnapshot: Equatable, Sendable {
    let enabled: Bool
    let limits: AccessLimits
    let pending: [AccessPending]
    let devices: [AccessDevice]
    let denied: [AccessDeniedSource]

    init(
        enabled: Bool,
        limits: AccessLimits,
        pending: [AccessPending],
        devices: [AccessDevice],
        denied: [AccessDeniedSource] = []
    ) {
        self.enabled = enabled
        self.limits = limits
        self.pending = pending
        self.devices = devices
        self.denied = denied
    }

    static let empty = AccessSnapshot(
        enabled: true,
        limits: .standard,
        pending: [],
        devices: [],
        denied: []
    )

    var jsonPayload: [String: Any] {
        [
            "enabled": enabled,
            "limits": limits.jsonPayload,
            "pending": pending.map(\.jsonPayload),
            "devices": devices.map(\.jsonPayload),
            "denied": denied.map(\.jsonPayload)
        ]
    }
}

struct AccessAdminError: Error, LocalizedError, Equatable, Sendable {
    let status: Int
    let code: String?
    let message: String

    init(status: Int, code: String? = nil, message: String) {
        self.status = status
        self.code = code
        self.message = message
    }

    var errorDescription: String? { message }
}

struct UnattendedAccessDevice: Equatable, Sendable {
    let device: AccessDevice
    let cookieValue: String
    let credentialID: String
    let credentialSecret: String

    var cookieName: String { DirectCookie.name }
    var cookieAttributes: String { DirectCookie.persistentAttributes }

    var jsonPayload: [String: Any] {
        [
            "ok": true,
            "device": device.createdDevicePayload,
            "cookie": [
                "name": cookieName,
                "value": cookieValue,
                "attributes": cookieAttributes
            ],
            "credential": [
                "id": credentialID,
                "secret": credentialSecret
            ]
        ]
    }
}

final class DirectAuthorization: Sendable {
    let id = UUID()
    let credentialID: String?
    let secure: Bool
    let transport: AuthTransport
    let sourceIP: String?

    private struct State {
        var active = true
    }
    private let state = OSAllocatedUnfairLock(initialState: State())

    init(
        credentialID: String? = nil,
        secure: Bool = true,
        transport: AuthTransport = .direct,
        sourceIP: String? = nil
    ) {
        self.credentialID = credentialID
        self.secure = secure
        self.transport = transport
        self.sourceIP = sourceIP
    }

    var active: Bool { state.withLock { $0.active } }
    func invalidate() { state.withLock { $0.active = false } }
}

struct DirectCredentials: Sendable {
    let settings: URL
    static let rowVersion = "2"
    static let deniedSourcesKey = "directDeniedSources"

    private func rawRows() -> [[String: String]] {
        guard let rows = SettingsStore.readDictionary(from: settings)["directCredentials"] as? [[String: Any]] else {
            return []
        }
        return rows.map { row in
            var result: [String: String] = [:]
            for (key, value) in row {
                if let text = value as? String {
                    result[key] = text
                } else if let number = value as? NSNumber {
                    result[key] = number.stringValue
                }
            }
            return result
        }
    }

    private func currentRows() -> [[String: String]] {
        rawRows().filter { $0["v"] == Self.rowVersion }
    }

    private static func parseDeniedSource(_ raw: Any) -> AccessDeniedSource? {
        guard let row = raw as? [String: Any], row.count == 2,
              let ip = row["ip"] as? String, !ip.isEmpty, ip.utf8.count < 64,
              let rawTransport = row["transport"] as? String,
              let transport = AuthTransport(rawValue: rawTransport) else {
            return nil
        }
        return AccessDeniedSource(ip: ip, transport: transport)
    }

    private static func sortDeniedSources(_ sources: [AccessDeniedSource]) -> [AccessDeniedSource] {
        sources.sorted { lhs, rhs in
            if lhs.transport != rhs.transport { return lhs.transport == .serve }
            return lhs.ip < rhs.ip
        }
    }

    private static func parseDeniedSources(_ raw: Any?) -> [AccessDeniedSource] {
        guard let rows = raw as? [Any] else { return [] }
        var seen = Set<AccessDeniedSource>()
        var sources: [AccessDeniedSource] = []
        for row in rows {
            guard let source = parseDeniedSource(row), seen.insert(source).inserted else { continue }
            sources.append(source)
        }
        return sortDeniedSources(sources)
    }

    private static func deniedRows(_ sources: [AccessDeniedSource]) -> [[String: Any]] {
        sortDeniedSources(sources).map {
            ["ip": $0.ip, "transport": $0.transport.rawValue]
        }
    }

    private static func parse(_ row: [String: String]) -> AccessDevice? {
        guard let id = row["id"], !id.isEmpty, let name = row["name"], !name.isEmpty else { return nil }
        let createdAt = AccessTimestamp.date(row["createdAt"]) ?? Date(timeIntervalSince1970: 0)
        let lastSeen = AccessTimestamp.date(row["lastSeen"]) ?? createdAt
        let login = row["login"].flatMap { $0.isEmpty ? nil : $0 }
        return AccessDevice(
            id: id,
            name: name,
            platform: row["platform"] ?? "",
            unattended: AccessTimestamp.bool(row["unattended"], defaultValue: false),
            secure: AccessTimestamp.bool(row["secure"], defaultValue: true),
            transport: row["transport"].flatMap { $0.isEmpty ? nil : $0 } ?? "direct",
            ip: row["ip"] ?? "",
            login: login,
            createdAt: createdAt,
            lastSeen: lastSeen,
            activeSessions: 0,
            legacyCookie: false
        )
    }

    var devices: [AccessDevice] {
        currentRows().compactMap(Self.parse)
    }

    /// Persisted blocked sources. Only source IP and transport are stored; rows
    /// with missing, extra, or malformed fields are ignored on load.
    var deniedSources: [AccessDeniedSource] {
        Self.parseDeniedSources(SettingsStore.readDictionary(from: settings)[Self.deniedSourcesKey])
    }

    func saveDeniedSource(ip: String, transport: AuthTransport) throws {
        let source = AccessDeniedSource(ip: ip, transport: transport)
        try SettingsStore.update(at: settings) { root in
            var sources = Self.parseDeniedSources(root[Self.deniedSourcesKey])
            if !sources.contains(source) {
                sources.append(source)
            }
            root[Self.deniedSourcesKey] = Self.deniedRows(sources)
        }
    }

    @discardableResult
    func removeDeniedSource(ip: String, transport: AuthTransport) throws -> Bool {
        let source = AccessDeniedSource(ip: ip, transport: transport)
        var removed = false
        try SettingsStore.update(at: settings) { root in
            let sources = Self.parseDeniedSources(root[Self.deniedSourcesKey])
            let remaining = sources.filter { $0 != source }
            guard remaining.count != sources.count else { return }
            removed = true
            if remaining.isEmpty {
                root.removeValue(forKey: Self.deniedSourcesKey)
            } else {
                root[Self.deniedSourcesKey] = Self.deniedRows(remaining)
            }
        }
        return removed
    }

    var count: Int { currentRows().count }

    func device(id: String) -> AccessDevice? {
        guard let row = currentRows().first(where: { $0["id"] == id }) else { return nil }
        return Self.parse(row)
    }

    func matches(id: String, secret: String) -> Bool {
        guard let row = currentRows().first(where: { $0["id"] == id }),
              let stored = row["hash"], !stored.isEmpty else { return false }
        return DirectNetworkConfig.constantTimeEqual(stored, DirectSecret.hash(secret))
    }

    /// TLS-bound browser cookie restore. Legacy `browserHash` rows are never
    /// consulted; only `secureBrowserHash` written for TLS persistent trust is
    /// accepted.
    func device(cookieHash: String) -> AccessDevice? {
        for row in currentRows() {
            guard let stored = row["secureBrowserHash"], !stored.isEmpty,
                  DirectNetworkConfig.constantTimeEqual(stored, cookieHash),
                  let device = Self.parse(row), device.secure else { continue }
            return device
        }
        return nil
    }

    @discardableResult
    func addDevice(
        id: String? = nil,
        name: String,
        platform: String,
        transport: String,
        ip: String,
        login: String,
        cookieHash: String?,
        nativeHash: String?,
        secure: Bool = true,
        unattended: Bool = false,
        createdAt: Date = Date()
    ) throws -> AccessDevice {
        guard currentRows().count < AccessLimits.standard.maxDevices else {
            throw AccessAdminError(status: 409, code: "device-limit", message: "Device limit reached.")
        }
        let resolvedID = (id?.isEmpty == false ? id! : UUID().uuidString.lowercased())
        let row: [String: String] = [
            "v": Self.rowVersion,
            "id": resolvedID,
            "name": name,
            "platform": platform,
            "createdAt": AccessTimestamp.iso(createdAt),
            "lastSeen": AccessTimestamp.iso(createdAt),
            "hash": nativeHash ?? "",
            "secureBrowserHash": cookieHash ?? "",
            "unattended": unattended ? "true" : "false",
            "secure": secure ? "true" : "false",
            "legacyCookie": "false",
            "transport": transport,
            "ip": ip,
            "login": login
        ]
        try SettingsStore.update(at: settings) { root in
            var all = root["directCredentials"] as? [[String: Any]] ?? []
            all.append(row.mapValues { $0 as Any })
            root["directCredentials"] = all
        }
        guard let device = Self.parse(row) else {
            throw AccessAdminError(status: 500, message: "Could not save the device.")
        }
        return device
    }

    @discardableResult
    func revoke(_ id: String) throws -> AccessDevice {
        let rows = rawRows()
        guard let index = rows.firstIndex(where: { $0["v"] == Self.rowVersion && $0["id"] == id }),
              let removed = Self.parse(rows[index]) else {
            throw PlatformError("Unknown device.", status: 404)
        }
        var remaining = rows
        remaining.remove(at: index)
        try SettingsStore.update(at: settings) { root in
            root["directCredentials"] = remaining
        }
        return removed
    }

    /// Persists lastSeen at most once per 60 seconds per device.
    func updateLastSeen(id: String, at date: Date = Date()) {
        let rows = rawRows()
        guard let index = rows.firstIndex(where: { $0["v"] == Self.rowVersion && $0["id"] == id }) else { return }
        let previous = AccessTimestamp.date(rows[index]["lastSeen"])
        if let previous, date.timeIntervalSince(previous) < 60 { return }
        var updated = rows
        updated[index]["lastSeen"] = AccessTimestamp.iso(date)
        try? SettingsStore.update(at: settings) { root in
            root["directCredentials"] = updated
        }
    }
}

struct PairPeer: Sendable {
    let name: String
    let platform: String
    let ip: String

    init(name: String, platform: String, ip: String) {
        self.name = name
        self.platform = platform
        self.ip = ip
    }

    init(_ body: [String: Any], ip: String) throws {
        guard let rawName = body["name"] as? String,
              let name = AccessValidation.label(rawName, maxBytes: 128) else {
            throw PlatformError("Missing or invalid name.", status: 400)
        }
        guard let rawPlatform = body["platform"] as? String,
              let platform = AccessValidation.label(rawPlatform, maxBytes: 32) else {
            throw PlatformError("Missing or invalid platform.", status: 400)
        }
        self.name = name
        self.platform = platform
        self.ip = ip
    }
}

/// The native prompt returns `.persistent`, `.deny`, or `.unavailable`.
enum PairChoice: Sendable { case persistent, deny, unavailable }

struct PairPrompt: Sendable {
    let available: @Sendable () -> Bool
    let show: @MainActor @Sendable (PairPeer, String, Bool) async -> PairChoice
}

enum AuthDecision: Equatable, Sendable {
    case pending
    case persistent
    case deny
}

struct AuthPendingRecord: Equatable, Sendable {
    let id: String
    let code: String
    let name: String
    let platform: String
    let transport: AuthTransport
    let ip: String
    let login: String
    let secure: Bool
    let createdAt: Date
    let expiresAt: Date
    var decision: AuthDecision = .pending
    var cookie: String?
    var secret: String?
    var deviceID: String?
    var delivered = false

    var accessPending: AccessPending {
        AccessPending(
            id: id,
            code: code,
            name: name,
            platform: platform,
            transport: transport.rawValue,
            ip: ip,
            login: login.isEmpty ? nil : login,
            createdAt: createdAt,
            expiresAt: expiresAt
        )
    }
}

final class DirectDenyList: Sendable {
    static let process = DirectDenyList()
    private let entries = OSAllocatedUnfairLock(initialState: Set<AccessDeniedSource>())

    private static func transportOrder(_ transport: AuthTransport) -> Int {
        switch transport {
        case .serve: return 0
        case .direct: return 1
        }
    }

    func contains(_ ip: String, transport: AuthTransport = .direct) -> Bool {
        entries.withLock { $0.contains(AccessDeniedSource(ip: ip, transport: transport)) }
    }

    func insert(_ ip: String, transport: AuthTransport = .direct) {
        _ = entries.withLock { $0.insert(AccessDeniedSource(ip: ip, transport: transport)) }
    }

    @discardableResult
    func remove(_ ip: String, transport: AuthTransport) -> Bool {
        entries.withLock { $0.remove(AccessDeniedSource(ip: ip, transport: transport)) != nil }
    }

    func snapshot() -> [AccessDeniedSource] {
        entries.withLock { entries in
            entries.sorted { lhs, rhs in
                let lhsOrder = Self.transportOrder(lhs.transport)
                let rhsOrder = Self.transportOrder(rhs.transport)
                if lhsOrder != rhsOrder {
                    return lhsOrder < rhsOrder
                }
                return lhs.ip < rhs.ip
            }
        }
    }

    func clear() {
        entries.withLock { $0.removeAll() }
    }
}

struct DirectAuth {
    static let maxGrants = 64
    static let maxPending = AccessLimits.standard.maxPending
    static let maxPendingPerIP = AccessLimits.standard.maxPendingPerIp
    static let maxPendingCreationsPerMinute = 10
    static let pendingTTL: TimeInterval = TimeInterval(AccessLimits.standard.pendingTtlSec)

    var sessions: [String: DirectAuthorization] = [:]
    var pending: [String: AuthPendingRecord] = [:]
    var pendingOrder: [String] = []
    var promptTask: Task<Void, Never>?
    var promptPendingID: String?
    let denied: DirectDenyList
    var creationRates: [String: [Date]] = [:]
    var lastSeen: [String: Date] = [:]

    init(denied: DirectDenyList = .process, loadingDeniedFrom credentials: DirectCredentials? = nil) {
        self.denied = denied
        if let credentials {
            for source in credentials.deniedSources {
                denied.insert(source.ip, transport: source.transport)
            }
        }
    }

    mutating func reset() {
        promptTask?.cancel()
        promptTask = nil
        promptPendingID = nil
        pending.removeAll()
        pendingOrder.removeAll()
        creationRates.removeAll()
        lastSeen.removeAll()
        for grant in sessions.values { grant.invalidate() }
        sessions.removeAll()
    }

    mutating func resetTransport(_ transport: AuthTransport) {
        if let promptPendingID, pending[promptPendingID]?.transport == transport {
            promptTask?.cancel()
            promptTask = nil
            self.promptPendingID = nil
        }
        let transportKeys = sessions.filter { $0.value.transport == transport }.map(\.key)
        for key in transportKeys {
            sessions[key]?.invalidate()
            sessions[key] = nil
        }
    }

    mutating func revokeGrants(credentialID: String) {
        let credentialKeys = sessions.filter { $0.value.credentialID == credentialID }.map(\.key)
        for key in credentialKeys {
            sessions[key]?.invalidate()
            sessions[key] = nil
        }
        for id in pendingOrder where pending[id]?.deviceID == credentialID {
            pending[id] = nil
        }
        pendingOrder.removeAll { pending[$0] == nil }
        lastSeen.removeValue(forKey: credentialID)
    }

    /// Removes expired pending records and returns expired persistent
    /// decisions whose device has not yet been delivered so the caller can
    /// roll them back.
    mutating func reap(now: Date = Date()) -> [AuthPendingRecord] {
        var expired: [AuthPendingRecord] = []
        for id in pendingOrder {
            guard let record = pending[id], record.expiresAt <= now else { continue }
            if record.decision == .persistent, !record.delivered, record.deviceID != nil {
                expired.append(record)
            }
            pending[id] = nil
        }
        pendingOrder.removeAll { pending[$0] == nil }
        if let promptPendingID, pending[promptPendingID] == nil {
            promptTask?.cancel()
            promptTask = nil
            self.promptPendingID = nil
        }
        return expired
    }

    mutating func pendingSnapshot(now: Date = Date()) -> [AccessPending] {
        pendingOrder.compactMap { id -> AccessPending? in
            guard let record = pending[id], record.decision == .pending, record.expiresAt > now else { return nil }
            return record.accessPending
        }
    }

    // Counts resident non-deny queue records for one transport/IP, including
    // decided-but-undelivered and expired-but-unreaped records. Every request
    // path reaps before enforcing the per-IP cap, so expired records cannot
    // consume a slot in practice; counting them here keeps the cap tied to the
    // queue's resident state until reap(now:) releases it. `now` stays in the
    // signature for symmetry with the other queue queries.
    func pendingCount(transport: AuthTransport, ip: String, now: Date = Date()) -> Int {
        pending.values.filter {
            ($0.decision == .pending || $0.decision == .persistent)
                && $0.transport == transport && $0.ip == ip
        }.count
    }

    // Counts live (unexpired) non-deny queue records across all transports and
    // source IPs for the global cap. Expired records are reaped by request
    // paths before this is checked.
    func activePendingCount(now: Date = Date()) -> Int {
        pending.values.filter {
            ($0.decision == .pending || $0.decision == .persistent) && $0.expiresAt > now
        }.count
    }

    mutating func allowPendingCreation(transport: AuthTransport, ip: String, now: Date = Date()) -> Bool {
        let key = "\(transport.rawValue):\(ip)"
        var stamps = (creationRates[key] ?? []).filter { now.timeIntervalSince($0) < 60 }
        guard stamps.count < Self.maxPendingCreationsPerMinute else {
            creationRates[key] = stamps
            return false
        }
        stamps.append(now)
        creationRates[key] = stamps
        return true
    }

    func uniquePairingCode() -> String? {
        let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ")
        let activeCodes = Set(pending.values.filter { $0.decision == .pending || $0.decision == .persistent }.map(\.code))
        for _ in 0..<64 {
            var code = ""
            for _ in 0..<6 {
                code.append(alphabet[Int(arc4random_uniform(UInt32(alphabet.count)))])
            }
            if !activeCodes.contains(code) { return code }
        }
        return nil
    }

    mutating func issue(_ grant: DirectAuthorization, token: String = DirectSecret.generate()) -> String {
        sessions = sessions.filter { $0.value.active }
        if sessions.count >= Self.maxGrants {
            let keys = Array(sessions.keys.prefix(sessions.count - Self.maxGrants + 1))
            for key in keys {
                sessions[key]?.invalidate()
                sessions[key] = nil
            }
        }
        let key = Self.sessionKey(hash: DirectSecret.hash(token), transport: grant.transport)
        sessions[key] = grant
        return DirectCookie.header(token: token)
    }

    static func sessionKey(hash: String, transport: AuthTransport) -> String {
        "\(transport.rawValue):\(hash)"
    }

    mutating func rememberLastSeen(credentialID: String, at date: Date = Date()) {
        lastSeen[credentialID] = date
    }
}
