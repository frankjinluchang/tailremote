import CommonCrypto
import Darwin
import Foundation
import Security

struct HostAccessIdentity: Equatable, Sendable {
    let login: String
    let name: String
    let peer: String
    let ip: String
    let userAgent: String

    static let empty = HostAccessIdentity(login: "", name: "", peer: "", ip: "", userAgent: "")

    /// Direct Network peers have no Tailscale identity. Never derive anything
    /// here from X-Forwarded-For, Tailscale-User-*, or a client Host header.
    static func direct(peerIP: String?, userAgent: String?) -> HostAccessIdentity {
        let ip = HostAccessStore.normalizePeerIP(peerIP)
        return HostAccessIdentity(login: "", name: "", peer: ip, ip: ip, userAgent: userAgent ?? "")
    }
}

struct HostAccessPending: Equatable, Sendable {
    let id: String
    let code: String
    let login: String
    let name: String
    let peer: String
    let ip: String
    let userAgent: String
    let createdAt: Date
    let expiresAt: Date
}

struct HostAccessDevice: Equatable, Sendable {
    let id: String
    let login: String
    let name: String
    let peer: String
    let ip: String
    let userAgent: String
    let createdAt: Date
    let lastSeen: Date
    var activeSessions: Int = 0
    var unattended: Bool = false

    var jsonPayload: [String: Any] {
        [
            "id": id,
            "login": login,
            "name": name,
            "peer": peer,
            "ip": ip,
            "userAgent": userAgent,
            "createdAt": HostAccessTimestamp.epoch(createdAt),
            "lastSeen": HostAccessTimestamp.epoch(lastSeen),
            "activeSessions": activeSessions,
            "unattended": unattended
        ]
    }
}

struct HostAccessSelfEnrollState: Equatable, Sendable {
    let active: Bool
    let expiresAt: Date?

    static let inactive = HostAccessSelfEnrollState(active: false, expiresAt: nil)

    var jsonPayload: [String: Any] {
        let epoch: Int64
        if active, let expiresAt {
            epoch = HostAccessTimestamp.epoch(expiresAt)
        } else {
            epoch = 0
        }
        return [
            "active": active,
            "expiresAt": epoch
        ]
    }
}

struct HostAccessSnapshot: Equatable, Sendable {
    let enabled: Bool
    let pending: [HostAccessPending]
    let devices: [HostAccessDevice]
    let selfEnroll: HostAccessSelfEnrollState

    static let empty = HostAccessSnapshot(
        enabled: true,
        pending: [],
        devices: [],
        selfEnroll: .inactive
    )

    var jsonPayload: [String: Any] {
        [
            "enabled": enabled,
            "pending": pending.map { item in
                [
                    "id": item.id,
                    "code": item.code,
                    "login": item.login,
                    "name": item.name,
                    "peer": item.peer,
                    "ip": item.ip,
                    "userAgent": item.userAgent,
                    "createdAt": HostAccessTimestamp.epoch(item.createdAt),
                    "expiresAt": HostAccessTimestamp.epoch(item.expiresAt)
                ] as [String: Any]
            },
            "devices": devices.map(\.jsonPayload),
            "selfEnroll": selfEnroll.jsonPayload
        ]
    }
}

enum HostAccessTimestamp {
    static func epoch(_ date: Date) -> Int64 {
        Int64(date.timeIntervalSince1970.rounded())
    }
}

struct HostAccessSelfEnrollArm: Equatable, Sendable {
    let id: String
    let expiresAt: Date
}

struct HostAccessSelfEnrollStart: Equatable, Sendable {
    let url: URL
    let expiresAt: Date
}

struct HostAccessUnattendedAdd: Equatable, Sendable {
    let device: HostAccessDevice
    let token: String
}

enum HostAccessSelfEnrollExchangeResult: Equatable, Sendable {
    case success(token: String)
    case failure(HostAccessAdminError)
}

enum HostAccessSelfEnrollPageMode: Equatable, Sendable {
    case idle
    case ready
    case armed
}

enum HostAccessAuthResult: Equatable, Sendable {
    case approved(deviceID: String)
    case pending(code: String, expiresAt: Date)
    case stale
    case none
}

enum HostAccessPendingStart: Equatable, Sendable {
    case reused(code: String, expiresAt: Date)
    case created(token: String, code: String, expiresAt: Date)
    case rateLimited(retryAfter: TimeInterval)
    case failed(String)
}

enum HostAccessClaimState: Equatable, Sendable {
    case approved
    case pending(code: String, expiresAt: Date)
    case denied
    case expired
    case missing
}

struct HostAccessAdminError: Error, Equatable, Sendable {
    let status: Int
    let message: String
}

enum HostAccessCrypto {
    static let pairingAlphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ".utf8)
    static let maxPairingCodeLength = 6

    static func sha256Hex(_ value: String) -> String? {
        let bytes = Array(value.utf8)
        var ctx = CC_SHA256_CTX()
        CC_SHA256_Init(&ctx)
        bytes.withUnsafeBytes { raw in
            if let base = raw.baseAddress, raw.count > 0 {
                _ = CC_SHA256_Update(&ctx, base, CC_LONG(raw.count))
            }
        }
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        CC_SHA256_Final(&digest, &ctx)
        return hexString(digest)
    }

    static func hexString(_ bytes: [UInt8]) -> String {
        let alphabet = Array("0123456789abcdef".utf8)
        var out = [UInt8]()
        out.reserveCapacity(bytes.count * 2)
        for byte in bytes {
            out.append(alphabet[Int(byte >> 4)])
            out.append(alphabet[Int(byte & 0x0F)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    static func randomBytes(_ count: Int) -> [UInt8]? {
        guard count > 0 else { return nil }
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        return status == errSecSuccess ? bytes : nil
    }

    static func randomHex(byteCount: Int) -> String? {
        guard let bytes = randomBytes(byteCount) else { return nil }
        return hexString(bytes)
    }

    static func randomPairingCode() -> String? {
        let count = maxPairingCodeLength
        let alphabet = pairingAlphabet
        let alphabetCount = alphabet.count
        guard alphabetCount > 0 else { return nil }
        let limit = (256 / alphabetCount) * alphabetCount
        var out = [UInt8]()
        out.reserveCapacity(count)
        while out.count < count {
            guard let bytes = randomBytes(16) else { return nil }
            for byte in bytes {
                let value = Int(byte)
                guard value < limit else { continue }
                out.append(alphabet[value % alphabetCount])
                if out.count == count { break }
            }
        }
        return String(decoding: out, as: UTF8.self)
    }

    static func isValidToken(_ value: String) -> Bool {
        isLowercaseHex(value, count: 64)
    }

    static func isLowercaseHex(_ value: String, count: Int) -> Bool {
        guard count > 0, value.utf8.count == count else { return false }
        for byte in value.utf8 {
            let ok = (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
            if !ok { return false }
        }
        return true
    }

    static func isValidHash(_ value: String) -> Bool {
        isValidToken(value)
    }

    static func isValidIdentifier(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard !bytes.isEmpty, bytes.count <= 64 else { return false }
        for byte in bytes {
            let ok = (byte >= 0x30 && byte <= 0x39)
                || (byte >= 0x41 && byte <= 0x5A)
                || (byte >= 0x61 && byte <= 0x7A)
                || byte == 0x2D
                || byte == 0x5F
            if !ok { return false }
        }
        return true
    }

    static func isPairingCode(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard bytes.count == maxPairingCodeLength else { return false }
        let allowed = Set(pairingAlphabet)
        return bytes.allSatisfy { allowed.contains($0) }
    }

    static func sanitizeLabel(_ raw: String, cap: Int) -> String {
        guard cap > 0 else { return "" }
        var out = [UInt8]()
        out.reserveCapacity(min(cap, raw.utf8.count))
        var lastWasSpace = false
        for byte in raw.utf8 {
            var value = byte
            if value < 0x20 || value > 0x7E { value = 0x3F }
            if value == 0x20 {
                if out.isEmpty || lastWasSpace { continue }
                lastWasSpace = true
            } else {
                lastWasSpace = false
            }
            if out.count >= cap { break }
            out.append(value)
        }
        while out.last == 0x20 { out.removeLast() }
        return String(decoding: out, as: UTF8.self)
    }

    /// Validate an administrator-supplied unattended label. Returns the
    /// trimmed label with valid UTF-8 under the host's existing 128-byte name
    /// cap. Control characters (including CR/LF/TAB/NUL) are rejected rather
    /// than replaced so a label can never change shape across platforms.
    static func normalizeUnattendedLabel(_ raw: String) -> String? {
        for scalar in raw.unicodeScalars {
            let value = scalar.value
            if value < 0x20 || value == 0x7F { return nil }
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= 128 else { return nil }
        return trimmed
    }

    /// Defense-in-depth sanitizer for a persisted UTF-8 name. Unlike
    /// `sanitizeLabel`, which is used for ASCII identity fields, this keeps
    /// valid non-ASCII labels but still drops control characters and enforces
    /// the byte cap on a Character boundary.
    static func sanitizeUTF8Label(_ raw: String, maxBytes: Int) -> String {
        guard maxBytes > 0 else { return "" }
        var result = ""
        var count = 0
        for scalar in raw.unicodeScalars {
            let value = scalar.value
            if value < 0x20 || value == 0x7F { continue }
            let bytes = String(scalar).utf8.count
            if count + bytes > maxBytes { break }
            result += String(scalar)
            count += bytes
        }
        return result.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

private struct HostAccessPendingRecord {
    var active = false
    var denied = false
    var id = ""
    var deviceID = ""
    var tokenHash = ""
    var pairingCode = ""
    var login = ""
    var name = ""
    var peer = ""
    var ip = ""
    var userAgent = ""
    var createdAt = Date(timeIntervalSince1970: 0)
    var expiresAt = Date(timeIntervalSince1970: 0)
}

private struct HostAccessDeviceRecord {
    var active = false
    var id = ""
    var tokenHash = ""
    var login = ""
    var name = ""
    var peer = ""
    var ip = ""
    var userAgent = ""
    var createdAt = Date(timeIntervalSince1970: 0)
    var lastSeen = Date(timeIntervalSince1970: 0)
    var lastSeenPersistedAt: Date?
    var unattended = false
}

private struct HostAccessSelfEnrollRecord {
    var active = false
    var armed = false
    var id = ""
    var deviceID = ""
    var challenge = ""
    var createdAt = Date(timeIntervalSince1970: 0)
    var expiresAt = Date(timeIntervalSince1970: 0)
}

private struct HostAccessRateRecord {
    var ip = ""
    var windowStart = Date(timeIntervalSince1970: 0)
    var count = 0
}

/// Persistent approved-device registry and in-memory pending approval queue.
///
/// The browser holds the durable `tr_device` token. Only its SHA-256 hash is
/// kept in memory or written to access.json. Pending records are looked up
/// exclusively by token hash; there is no IP/UA fallback and the six-letter
/// pairing code is display-only and never accepted as authentication.
actor HostAccessStore {
    static let pendingTTL: TimeInterval = 600
    static let deviceCookieName = "tr_device"
    static let claimPath = "/api/access/claim"
    static let adminPrefix = "/api/access"
    static let deviceCookieMaxAge = 31_536_000
    static let maxPending = 16
    static let maxPendingPerIP = 4
    static let maxDevices = 64
    static let pendingRateMax = 10
    static let pendingRateWindow: TimeInterval = 60
    static let rateTrack = 64
    static let maxFileBytes = 512 * 1024
    static let lastSeenPersistInterval: TimeInterval = 60
    static let selfEnrollTTL: TimeInterval = 120
    static let selfEnrollIDHexLength = 32
    static let selfEnrollInvalidMax = 10
    static let selfEnrollInvalidBucket = "self-enroll-invalid"
    static let deviceCookieAttributes =
        "HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=\(deviceCookieMaxAge)"

    private let path: URL
    private let now: @Sendable () -> Date
    private let hostName: @Sendable () -> String
    private var pending: [HostAccessPendingRecord]
    private var devices: [HostAccessDeviceRecord]
    private var rate: [HostAccessRateRecord]
    private var selfEnroll = HostAccessSelfEnrollRecord()
    private var lastSeenDirty = false

    init(
        path: URL = SettingsStore.defaultAccessURL,
        now: @escaping @Sendable () -> Date = { Date() },
        hostName: @escaping @Sendable () -> String = { Host.current().localizedName ?? "Mac" }
    ) {
        self.path = path
        self.now = now
        self.hostName = hostName
        let emptyPending = HostAccessPendingRecord()
        let emptyRate = HostAccessRateRecord()
        self.pending = [HostAccessPendingRecord](repeating: emptyPending, count: Self.maxPending)
        self.rate = [HostAccessRateRecord](repeating: emptyRate, count: Self.rateTrack)
        let loaded = Self.loadDevices(from: path)
        var slots = [HostAccessDeviceRecord](repeating: HostAccessDeviceRecord(), count: Self.maxDevices)
        for (index, record) in loaded.enumerated() where index < slots.count {
            slots[index] = record
        }
        self.devices = slots
    }

    static func normalizePeerIP(_ raw: String?) -> String {
        guard let raw else { return "" }
        let normalized = DirectNetwork.normalizeMappedIPv4(raw)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        return normalized.isEmpty ? "" : normalized
    }

    static func setDeviceCookieHeader(token: String) -> String {
        // All browser cookie paths that set this cookie are Direct HTTPS
        // (Serve already terminates HTTPS). Never make Secure conditional on
        // forwarded headers.
        "\(deviceCookieName)=\(token); \(deviceCookieAttributes)"
    }

    static let clearDeviceCookieHeader =
        "\(deviceCookieName)=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"

    // MARK: - Browser state

    func authenticate(token: String?) async -> HostAccessAuthResult {
        guard let token else { return .none }
        let current = now()
        pruneLocked(now: current)
        guard !token.isEmpty,
              HostAccessCrypto.isValidToken(token),
              let hash = HostAccessCrypto.sha256Hex(token) else {
            return .stale
        }
        if let index = deviceIndex(tokenHash: hash) {
            devices[index].lastSeen = current
            lastSeenDirty = true
            maybePersistLastSeen(index: index, now: current)
            return .approved(deviceID: devices[index].id)
        }
        if let index = pendingIndex(tokenHash: hash),
           pending[index].active,
           !pending[index].denied,
           pending[index].expiresAt > current {
            return .pending(code: pending[index].pairingCode, expiresAt: pending[index].expiresAt)
        }
        return .stale
    }

    func beginPending(identity: HostAccessIdentity, token: String?) async -> HostAccessPendingStart {
        let current = now()
        pruneLocked(now: current)
        let candidate = token ?? ""
        if HostAccessCrypto.isValidToken(candidate),
           let hash = HostAccessCrypto.sha256Hex(candidate),
           let index = pendingIndex(tokenHash: hash) {
            if pending[index].active,
               !pending[index].denied,
               pending[index].expiresAt > current {
                return .reused(code: pending[index].pairingCode, expiresAt: pending[index].expiresAt)
            }
            pending[index] = HostAccessPendingRecord()
        }
        let activeCount = pending.reduce(0) { $0 + ($1.active && !$1.denied ? 1 : 0) }
        if activeCount >= Self.maxPending {
            return .rateLimited(retryAfter: Self.pendingRateWindow)
        }
        let safeIdentity = Self.sanitize(identity)
        let ipCount = pending.reduce(0) {
            $0 + ($1.active && !$1.denied && $1.ip == safeIdentity.ip ? 1 : 0)
        }
        if ipCount >= Self.maxPendingPerIP {
            return .rateLimited(retryAfter: Self.pendingRateWindow)
        }
        guard rateAllow(ip: safeIdentity.ip, now: current) else {
            return .rateLimited(retryAfter: Self.pendingRateWindow)
        }
        guard let slot = allocatePendingSlot() else {
            return .rateLimited(retryAfter: Self.pendingRateWindow)
        }
        guard let pendingID = Self.uniqueHex(byteCount: 16, used: pendingIDs()),
              let deviceID = Self.uniqueHex(byteCount: 16, used: deviceIDs()),
              let newToken = HostAccessCrypto.randomHex(byteCount: 32),
              let tokenHash = HostAccessCrypto.sha256Hex(newToken),
              let code = uniquePairingCode() else {
            return .failed("Could not create device approval request.")
        }
        let expiresAt = current.addingTimeInterval(Self.pendingTTL)
        pending[slot] = HostAccessPendingRecord(
            active: true,
            denied: false,
            id: pendingID,
            deviceID: deviceID,
            tokenHash: tokenHash,
            pairingCode: code,
            login: safeIdentity.login,
            name: safeIdentity.name,
            peer: safeIdentity.peer,
            ip: safeIdentity.ip,
            userAgent: safeIdentity.userAgent,
            createdAt: current,
            expiresAt: expiresAt
        )
        return .created(token: newToken, code: code, expiresAt: expiresAt)
    }

    func claim(token: String?) async -> HostAccessClaimState {
        guard let token, !token.isEmpty,
              HostAccessCrypto.isValidToken(token),
              let hash = HostAccessCrypto.sha256Hex(token) else {
            return .missing
        }
        if let index = deviceIndex(tokenHash: hash) {
            return devices[index].active ? .approved : .missing
        }
        guard let index = pendingIndex(tokenHash: hash), pending[index].active else {
            return .missing
        }
        let current = now()
        if current > pending[index].expiresAt {
            pending[index] = HostAccessPendingRecord()
            return .expired
        }
        if pending[index].denied {
            pending[index] = HostAccessPendingRecord()
            return .denied
        }
        return .pending(code: pending[index].pairingCode, expiresAt: pending[index].expiresAt)
    }

    func snapshot() async -> HostAccessSnapshot {
        pruneLocked(now: now())
        let pendingItems = pending
            .filter { $0.active && !$0.denied }
            .sorted { $0.createdAt < $1.createdAt }
            .map {
                HostAccessPending(
                    id: $0.id,
                    code: $0.pairingCode,
                    login: $0.login,
                    name: $0.name,
                    peer: $0.peer,
                    ip: $0.ip,
                    userAgent: $0.userAgent,
                    createdAt: $0.createdAt,
                    expiresAt: $0.expiresAt
                )
            }
        let deviceItems = devices
            .filter { $0.active }
            .sorted { $0.createdAt < $1.createdAt }
            .map {
                HostAccessDevice(
                    id: $0.id,
                    login: $0.login,
                    name: $0.name,
                    peer: $0.peer,
                    ip: $0.ip,
                    userAgent: $0.userAgent,
                    createdAt: $0.createdAt,
                    lastSeen: $0.lastSeen,
                    activeSessions: 0,
                    unattended: $0.unattended
                )
            }
        let enrollState: HostAccessSelfEnrollState
        if selfEnroll.active {
            enrollState = HostAccessSelfEnrollState(active: true, expiresAt: selfEnroll.expiresAt)
        } else {
            enrollState = .inactive
        }
        return HostAccessSnapshot(
            enabled: true,
            pending: pendingItems,
            devices: deviceItems,
            selfEnroll: enrollState
        )
    }

    // MARK: - Local admin actions

    func approve(pendingID: String) async -> Result<HostAccessDevice, HostAccessAdminError> {
        guard HostAccessCrypto.isValidIdentifier(pendingID) else {
            return .failure(HostAccessAdminError(status: 404, message: "Pending request not found."))
        }
        let current = now()
        guard let index = pending.firstIndex(where: { $0.active && $0.id == pendingID }) else {
            return .failure(HostAccessAdminError(status: 404, message: "Pending request not found."))
        }
        if pending[index].denied {
            return .failure(HostAccessAdminError(status: 409, message: "Pending request already handled."))
        }
        if current > pending[index].expiresAt {
            pending[index] = HostAccessPendingRecord()
            return .failure(HostAccessAdminError(status: 409, message: "Pending request expired."))
        }
        let activeDevices = devices.reduce(0) { $0 + ($1.active ? 1 : 0) }
        if activeDevices >= Self.maxDevices {
            return .failure(HostAccessAdminError(status: 409, message: "Device limit reached."))
        }
        guard let slot = allocateDeviceSlot() else {
            return .failure(HostAccessAdminError(status: 409, message: "Device limit reached."))
        }
        let record = pending[index]
        guard HostAccessCrypto.isValidIdentifier(record.deviceID),
              HostAccessCrypto.isValidHash(record.tokenHash),
              deviceIndex(tokenHash: record.tokenHash) == nil,
              !devices.contains(where: { $0.active && $0.id == record.deviceID }) else {
            return .failure(HostAccessAdminError(status: 500, message: "Failed to persist device approval."))
        }
        let device = HostAccessDeviceRecord(
            active: true,
            id: record.deviceID,
            tokenHash: record.tokenHash,
            login: record.login,
            name: record.name,
            peer: record.peer,
            ip: record.ip,
            userAgent: record.userAgent,
            createdAt: record.createdAt,
            lastSeen: current,
            lastSeenPersistedAt: current,
            unattended: false
        )
        devices[slot] = device
        guard saveDevices() else {
            devices[slot] = HostAccessDeviceRecord()
            return .failure(HostAccessAdminError(status: 500, message: "Failed to persist device approval."))
        }
        pending[index] = HostAccessPendingRecord()
        return .success(
            HostAccessDevice(
                id: device.id,
                login: device.login,
                name: device.name,
                peer: device.peer,
                ip: device.ip,
                userAgent: device.userAgent,
                createdAt: device.createdAt,
                lastSeen: device.lastSeen,
                activeSessions: 0,
                unattended: device.unattended
            )
        )
    }

    func deny(pendingID: String) async -> Result<Void, HostAccessAdminError> {
        guard HostAccessCrypto.isValidIdentifier(pendingID) else {
            return .failure(HostAccessAdminError(status: 404, message: "Pending request not found."))
        }
        guard let index = pending.firstIndex(where: { $0.active && $0.id == pendingID }) else {
            return .failure(HostAccessAdminError(status: 404, message: "Pending request not found."))
        }
        if pending[index].denied {
            return .failure(HostAccessAdminError(status: 409, message: "Pending request already handled."))
        }
        if now() > pending[index].expiresAt {
            pending[index] = HostAccessPendingRecord()
            return .failure(HostAccessAdminError(status: 409, message: "Pending request expired."))
        }
        pending[index].denied = true
        return .success(())
    }

    func revoke(deviceID: String) async -> Result<Void, HostAccessAdminError> {
        guard HostAccessCrypto.isValidIdentifier(deviceID) else {
            return .failure(HostAccessAdminError(status: 404, message: "Device not found."))
        }
        guard let index = devices.firstIndex(where: { $0.active && $0.id == deviceID }) else {
            return .failure(HostAccessAdminError(status: 404, message: "Device not found."))
        }
        let backup = devices[index]
        devices[index] = HostAccessDeviceRecord()
        guard saveDevices() else {
            devices[index] = backup
            return .failure(HostAccessAdminError(status: 500, message: "Failed to persist device revocation."))
        }
        return .success(())
    }

    func isValidDevice(_ deviceID: String) async -> Bool {
        devices.contains { $0.active && $0.id == deviceID }
    }

    // MARK: - Self-host browser enrollment (memory only)

    /// Creates a single-use, 120-second enrollment record. The record is never
    /// persisted; only the local administrator can start it, and it is armed
    /// once from the same-owner loopback page before the trusted-Serve
    /// exchange may use it.
    func beginSelfEnroll() async -> Result<Date, HostAccessAdminError> {
        let current = now()
        pruneLocked(now: current)
        guard let enrollID = HostAccessCrypto.randomHex(byteCount: 16),
              HostAccessCrypto.isLowercaseHex(enrollID, count: Self.selfEnrollIDHexLength),
              let deviceID = Self.uniqueHex(byteCount: 16, used: deviceIDs()) else {
            return .failure(HostAccessAdminError(status: 500, message: "Could not start enrollment."))
        }
        let expiresAt = current.addingTimeInterval(Self.selfEnrollTTL)
        selfEnroll = HostAccessSelfEnrollRecord(
            active: true,
            armed: false,
            id: enrollID,
            deviceID: deviceID,
            challenge: "",
            createdAt: current,
            expiresAt: expiresAt
        )
        return .success(expiresAt)
    }

    func cancelSelfEnroll() async {
        selfEnroll = HostAccessSelfEnrollRecord()
    }

    func armSelfEnroll(challenge: String) async -> Result<HostAccessSelfEnrollArm, HostAccessAdminError> {
        guard HostAccessCrypto.isValidToken(challenge) else {
            return .failure(HostAccessAdminError(status: 400, message: "Invalid enrollment challenge."))
        }
        let current = now()
        pruneLocked(now: current)
        guard selfEnroll.active else {
            return .failure(enrollInvalidFailure(
                now: current,
                status: 409,
                message: "No enrollment is in progress."
            ))
        }
        guard !selfEnroll.armed else {
            return .failure(enrollInvalidFailure(
                now: current,
                status: 409,
                message: "Enrollment is already in progress."
            ))
        }
        selfEnroll.armed = true
        selfEnroll.challenge = challenge
        return .success(HostAccessSelfEnrollArm(id: selfEnroll.id, expiresAt: selfEnroll.expiresAt))
    }

    func selfEnrollPageMode() async -> HostAccessSelfEnrollPageMode {
        pruneLocked(now: now())
        guard selfEnroll.active else { return .idle }
        return selfEnroll.armed ? .armed : .ready
    }

    /// Trusted-Serve self-source exchange. A matching id consumes the
    /// enrollment record whether or not the verifier matches; non-matching
    /// attempts leave the record alone but count against the shared invalid
    /// attempt bucket.
    func exchangeSelfEnroll(
        id: String,
        verifier: String,
        userAgent: String,
        peerIP: String
    ) async -> HostAccessSelfEnrollExchangeResult {
        let current = now()
        pruneLocked(now: current)
        guard selfEnroll.active,
              HostAccessCrypto.isLowercaseHex(id, count: Self.selfEnrollIDHexLength),
              DirectNetworkConfig.constantTimeEqual(id, selfEnroll.id) else {
            return .failure(enrollInvalidFailure(
                now: current,
                status: 403,
                message: "Enrollment failed or expired."
            ))
        }
        // Single-use: any attempt that matches the public enrollment id
        // consumes it, including a wrong or missing verifier.
        let record = selfEnroll
        selfEnroll = HostAccessSelfEnrollRecord()
        guard record.armed, current <= record.expiresAt,
              HostAccessCrypto.isValidToken(verifier),
              let challenge = HostAccessCrypto.sha256Hex(verifier),
              DirectNetworkConfig.constantTimeEqual(challenge, record.challenge) else {
            return .failure(enrollInvalidFailure(
                now: current,
                status: 403,
                message: "Enrollment failed or expired."
            ))
        }
        let activeDevices = devices.reduce(0) { $0 + ($1.active ? 1 : 0) }
        guard activeDevices < Self.maxDevices, let slot = allocateDeviceSlot() else {
            return .failure(HostAccessAdminError(status: 409, message: "Device limit reached."))
        }
        guard HostAccessCrypto.isValidIdentifier(record.deviceID),
              let token = HostAccessCrypto.randomHex(byteCount: 32),
              HostAccessCrypto.isValidToken(token),
              let tokenHash = HostAccessCrypto.sha256Hex(token),
              HostAccessCrypto.isValidHash(tokenHash),
              deviceIndex(tokenHash: tokenHash) == nil,
              !devices.contains(where: { $0.active && $0.id == record.deviceID }) else {
            return .failure(HostAccessAdminError(status: 500, message: "Could not approve device."))
        }
        let rawHost = HostAccessCrypto.normalizeUnattendedLabel(hostName()) ?? ""
        let deviceName = HostAccessCrypto.sanitizeUTF8Label(
            rawHost.isEmpty ? "Browser on this host" : rawHost + " - this browser",
            maxBytes: 128
        )
        let callerIP = HostAccessCrypto.sanitizeLabel(
            HostAccessStore.normalizePeerIP(peerIP),
            cap: 64
        )
        let device = HostAccessDeviceRecord(
            active: true,
            id: record.deviceID,
            tokenHash: tokenHash,
            login: "",
            name: deviceName,
            peer: "this host",
            ip: callerIP,
            userAgent: HostAccessCrypto.sanitizeLabel(userAgent, cap: 256),
            createdAt: current,
            lastSeen: current,
            lastSeenPersistedAt: current,
            unattended: false
        )
        devices[slot] = device
        guard saveDevices() else {
            devices[slot] = HostAccessDeviceRecord()
            return .failure(HostAccessAdminError(
                status: 500,
                message: "Failed to persist device approval."
            ))
        }
        return .success(token: token)
    }

    // MARK: - Unattended device creation (local admin)

    func addUnattendedDevice(label: String) async -> Result<HostAccessUnattendedAdd, HostAccessAdminError> {
        guard let normalized = HostAccessCrypto.normalizeUnattendedLabel(label) else {
            return .failure(HostAccessAdminError(status: 400, message: "Invalid label."))
        }
        let current = now()
        pruneLocked(now: current)
        let activeDevices = devices.reduce(0) { $0 + ($1.active ? 1 : 0) }
        guard activeDevices < Self.maxDevices, let slot = allocateDeviceSlot() else {
            return .failure(HostAccessAdminError(status: 409, message: "Device limit reached."))
        }
        guard let deviceID = Self.uniqueHex(byteCount: 16, used: deviceIDs()),
              let token = HostAccessCrypto.randomHex(byteCount: 32),
              HostAccessCrypto.isValidToken(token),
              let tokenHash = HostAccessCrypto.sha256Hex(token),
              HostAccessCrypto.isValidHash(tokenHash),
              deviceIndex(tokenHash: tokenHash) == nil else {
            return .failure(HostAccessAdminError(status: 500, message: "Could not create device."))
        }
        let epoch = Date(timeIntervalSince1970: 0)
        let record = HostAccessDeviceRecord(
            active: true,
            id: deviceID,
            tokenHash: tokenHash,
            login: "",
            name: normalized,
            peer: "",
            ip: "",
            userAgent: "",
            createdAt: current,
            lastSeen: epoch,
            lastSeenPersistedAt: epoch,
            unattended: true
        )
        devices[slot] = record
        guard saveDevices() else {
            devices[slot] = HostAccessDeviceRecord()
            return .failure(HostAccessAdminError(
                status: 500,
                message: "Failed to persist device approval."
            ))
        }
        return .success(HostAccessUnattendedAdd(
            device: HostAccessDevice(
                id: record.id,
                login: "",
                name: record.name,
                peer: "",
                ip: "",
                userAgent: "",
                createdAt: record.createdAt,
                lastSeen: record.lastSeen,
                activeSessions: 0,
                unattended: true
            ),
            token: token
        ))
    }

    func flush() async {
        guard lastSeenDirty else { return }
        _ = saveDevices()
    }

    // MARK: - Internal helpers

    private func deviceIndex(tokenHash: String) -> Int? {
        var found: Int?
        for index in devices.indices where devices[index].active {
            if DirectNetworkConfig.constantTimeEqual(devices[index].tokenHash, tokenHash) {
                found = index
            }
        }
        return found
    }

    private func pendingIndex(tokenHash: String) -> Int? {
        for index in pending.indices where pending[index].active {
            if DirectNetworkConfig.constantTimeEqual(pending[index].tokenHash, tokenHash) {
                return index
            }
        }
        return nil
    }

    private func pruneLocked(now current: Date) {
        for index in pending.indices where pending[index].active && current > pending[index].expiresAt {
            pending[index] = HostAccessPendingRecord()
        }
        if selfEnroll.active && current > selfEnroll.expiresAt {
            selfEnroll = HostAccessSelfEnrollRecord()
        }
    }

    private func enrollInvalidFailure(now current: Date, status: Int, message: String) -> HostAccessAdminError {
        if !rateAllow(ip: Self.selfEnrollInvalidBucket, now: current) {
            return HostAccessAdminError(status: 429, message: "Too many enrollment attempts.")
        }
        return HostAccessAdminError(status: status, message: message)
    }

    private func allocatePendingSlot() -> Int? {
        if let free = pending.firstIndex(where: { !$0.active }) { return free }
        let denied = pending.indices.filter { pending[$0].active && pending[$0].denied }
        guard let oldestDenied = denied.min(by: { pending[$0].createdAt < pending[$1].createdAt }) else {
            return nil
        }
        pending[oldestDenied] = HostAccessPendingRecord()
        return oldestDenied
    }

    private func allocateDeviceSlot() -> Int? {
        devices.firstIndex(where: { !$0.active })
    }

    private func pendingIDs() -> Set<String> {
        Set(pending.filter { $0.active }.map(\.id))
    }

    private func deviceIDs() -> Set<String> {
        Set(devices.filter { $0.active }.map(\.id))
    }

    private func uniquePairingCode() -> String? {
        let used = Set(pending.filter { $0.active }.map(\.pairingCode))
        for _ in 0..<8 {
            guard let code = HostAccessCrypto.randomPairingCode(), !used.contains(code) else { continue }
            return code
        }
        return nil
    }

    private static func uniqueHex(byteCount: Int, used: Set<String>) -> String? {
        for _ in 0..<8 {
            guard let value = HostAccessCrypto.randomHex(byteCount: byteCount) else { continue }
            if !used.contains(value) { return value }
        }
        return nil
    }

    private static func sanitize(_ identity: HostAccessIdentity) -> HostAccessIdentity {
        HostAccessIdentity(
            login: HostAccessCrypto.sanitizeLabel(identity.login, cap: 128),
            name: HostAccessCrypto.sanitizeLabel(identity.name, cap: 128),
            peer: HostAccessCrypto.sanitizeLabel(identity.peer, cap: 256),
            ip: HostAccessCrypto.sanitizeLabel(identity.ip, cap: 64),
            userAgent: HostAccessCrypto.sanitizeLabel(identity.userAgent, cap: 256)
        )
    }

    private func rateAllow(ip: String, now current: Date) -> Bool {
        var slot: Int?
        var oldest: Int?
        var oldestStart = Date.distantFuture
        for index in rate.indices {
            let record = rate[index]
            if !record.ip.isEmpty && current.timeIntervalSince(record.windowStart) < Self.pendingRateWindow {
                if record.ip == ip {
                    slot = index
                    break
                }
                if record.windowStart < oldestStart {
                    oldestStart = record.windowStart
                    oldest = index
                }
            } else if slot == nil {
                slot = index
            }
        }
        guard let chosen = slot ?? oldest else { return false }
        if rate[chosen].ip != ip || current.timeIntervalSince(rate[chosen].windowStart) >= Self.pendingRateWindow {
            rate[chosen] = HostAccessRateRecord(ip: ip, windowStart: current, count: 0)
        }
        if rate[chosen].count >= Self.pendingRateMax { return false }
        rate[chosen].count += 1
        return true
    }

    private func maybePersistLastSeen(index: Int, now current: Date) {
        let record = devices[index]
        let reference = record.lastSeenPersistedAt ?? Date(timeIntervalSince1970: 0)
        guard current.timeIntervalSince(reference) >= Self.lastSeenPersistInterval else { return }
        _ = saveDevices()
    }

    private func saveDevices() -> Bool {
        var list: [[String: Any]] = []
        for device in devices where device.active {
            var item: [String: Any] = [
                "id": device.id,
                "tokenHash": device.tokenHash,
                "login": device.login,
                "name": device.name,
                "peer": device.peer,
                "ip": device.ip,
                "userAgent": device.userAgent,
                "createdAt": Int64(device.createdAt.timeIntervalSince1970.rounded()),
                "lastSeen": Int64(device.lastSeen.timeIntervalSince1970.rounded())
            ]
            if device.unattended { item["unattended"] = true }
            list.append(item)
        }
        let root: [String: Any] = ["version": 1, "devices": list]
        guard let data = try? JSONSerialization.data(withJSONObject: root, options: []) else {
            return false
        }
        do {
            let lockFD = try acquirePrivateFileLock(for: path, createDir: true)
            defer { releasePrivateFileLock(lockFD) }
            try writeAtomicPrivateFile(data, to: path)
        } catch {
            return false
        }
        for index in devices.indices where devices[index].active {
            devices[index].lastSeenPersistedAt = devices[index].lastSeen
        }
        lastSeenDirty = false
        return true
    }

    private static func loadDevices(from url: URL) -> [HostAccessDeviceRecord] {
        guard let data = readPrivateFile(at: url, maxBytes: maxFileBytes),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let list = root["devices"] as? [[String: Any]] else {
            return []
        }
        var result: [HostAccessDeviceRecord] = []
        var seenIDs = Set<String>()
        var seenHashes = Set<String>()
        for item in list {
            guard result.count < maxDevices,
                  let id = item["id"] as? String,
                  HostAccessCrypto.isValidIdentifier(id),
                  let hash = item["tokenHash"] as? String,
                  HostAccessCrypto.isValidHash(hash),
                  !seenIDs.contains(id),
                  !seenHashes.contains(hash) else { continue }
            seenIDs.insert(id)
            seenHashes.insert(hash)
            let created = int64Value(item["createdAt"]).map { Date(timeIntervalSince1970: TimeInterval($0)) }
                ?? Date(timeIntervalSince1970: 0)
            let lastSeen = int64Value(item["lastSeen"]).map { Date(timeIntervalSince1970: TimeInterval($0)) }
                ?? created
            let unattended = JSONObject.bool(item, "unattended") ?? false
            let rawName = item["name"] as? String ?? ""
            result.append(HostAccessDeviceRecord(
                active: true,
                id: id,
                tokenHash: hash,
                login: HostAccessCrypto.sanitizeLabel(item["login"] as? String ?? "", cap: 128),
                name: unattended
                    ? HostAccessCrypto.sanitizeUTF8Label(rawName, maxBytes: 128)
                    : HostAccessCrypto.sanitizeLabel(rawName, cap: 128),
                peer: HostAccessCrypto.sanitizeLabel(item["peer"] as? String ?? "", cap: 256),
                ip: HostAccessCrypto.sanitizeLabel(item["ip"] as? String ?? "", cap: 64),
                userAgent: HostAccessCrypto.sanitizeLabel(item["userAgent"] as? String ?? "", cap: 256),
                createdAt: created,
                lastSeen: lastSeen,
                lastSeenPersistedAt: lastSeen,
                unattended: unattended
            ))
        }
        return result
    }

    private static func int64Value(_ value: Any?) -> Int64? {
        if let number = value as? NSNumber { return number.int64Value }
        if let integer = value as? Int64 { return integer }
        if let integer = value as? Int { return Int64(integer) }
        return nil
    }

    private static func readPrivateFile(at url: URL, maxBytes: Int) -> Data? {
        let uid = geteuid()
        let directory = url.deletingLastPathComponent()
        var dst = stat()
        guard Darwin.lstat(directory.path, &dst) == 0,
              (dst.st_mode & S_IFMT) == S_IFDIR,
              dst.st_uid == uid || (dst.st_uid == 0 && (dst.st_mode & S_ISVTX) != 0) else {
            return nil
        }
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { _ = Darwin.close(fd) }
        var fst = stat()
        guard Darwin.fstat(fd, &fst) == 0,
              (fst.st_mode & S_IFMT) == S_IFREG,
              fst.st_uid == uid,
              (fst.st_mode & 0o077) == 0,
              fst.st_size >= 0,
              fst.st_size <= Int64(maxBytes) else {
            return nil
        }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)
        while true {
            let count = buffer.withUnsafeMutableBytes { raw in
                Darwin.read(fd, raw.baseAddress, raw.count)
            }
            if count < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if count == 0 { break }
            data.append(contentsOf: buffer.prefix(count))
            if data.count > maxBytes { return nil }
        }
        return data
    }
}
