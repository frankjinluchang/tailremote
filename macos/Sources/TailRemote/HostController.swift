import AppKit
import IOKit

@MainActor
final class HostController {
    static var localDeviceID: String? { SettingsStore.localDeviceID }
    static let localDeviceType: String = {
        let battery = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleSmartBattery"))
        if battery != IO_OBJECT_NULL {
            IOObjectRelease(battery)
            return "laptop"
        }
        return "desktop"
    }()
    let displays: PlatformDisplays
    let transfer = PlatformTransfer()
    let dropProbe = DropTargetProbe()
    var nativeFileDrag = NativeFileDrag()
    let accessStore: HostAccessStore?
    let tlsDirectory: URL
    private let settingsURL: URL
    private(set) var directTLS: HostTLSIdentity?
    private(set) var directTLSRotationNotice = false
    private var tlsReaperTask: Task<Void, Never>?
    var onDirectTLSChanged: (() -> Void)?
    private static let tlsSeenSHA256Key = "DirectTLSSeenSHA256"

    init(
        displays: PlatformDisplays? = nil,
        accessStore: HostAccessStore? = nil,
        tlsDirectory: URL? = nil,
        settingsURL: URL = SettingsStore.defaultURL
    ) {
        self.displays = displays ?? PlatformDisplays()
        self.accessStore = accessStore
        self.tlsDirectory = tlsDirectory ?? SettingsStore.defaultTLSDirectory
        self.settingsURL = settingsURL
        self.directConfig = SettingsStore.loadDirectNetwork(from: settingsURL)
    }
    lazy var pasteAtAction: @MainActor (_ normX: Double, _ normY: Double, _ displayID: CGDirectDisplayID) async -> Bool = { [weak self] normX, normY, displayID in
        guard let self else { return false }
        return await self.dropProbe.pasteAt(normX: normX, normY: normY, displayID: displayID)
    }
    var deviceName: String { Host.current().localizedName ?? "Mac" }
    var access: TSAccess?
    var peersDiscoverer: (@Sendable ([TSAccess.Node], Bool) async throws -> [[String: Any]])?
    var networkError: String?
    var displayError: String?
    var directConfig: DirectNetworkConfig
    var localPort: UInt16 = TSAccess.localPort
    private var directListening = false
    var directError: String?
    var onDirectConfigChanged: ((DirectNetworkConfig, HostTLSIdentity?, @escaping @MainActor (Error?) -> Void) -> Void)?
    private var directUpdating = false
    private var directWaiters: [@MainActor () -> Void] = []
    var restoreTask: Task<Void, Never>?
    private var restoreTaskID: UInt64 = 0
    var displayRestoreDelay: Duration = .seconds(3)
    lazy var media: MediaEngine = {
        let engine = MediaEngine()
        engine.onAllSessionsClosed = { [weak self] in
            self?.scheduleDisplayRestore()
        }
        engine.onSessionCountChanged = { [weak self] count in
            if count > 0 { self?.cancelDisplayRestore() }
            self?.transfer.setWatching(count > 0)
        }
        transfer.onClipboardEvent = { [weak engine] frame in
            engine?.broadcastBinary(frame)
        }
        AppUpdater.shared.onStateChanged = { [weak engine] update in
            if let frame = BinaryControlFrame.encodeHostUpdate(from: update) {
                engine?.broadcastBinary(frame)
            }
        }
        return engine
    }()

    private func cancelDisplayRestore() {
        restoreTask?.cancel()
    }

    func waitForCancelledDisplayRestore() async {
        while let task = restoreTask {
            task.cancel()
            await task.value
        }
    }

    func scheduleDisplayRestore() {
        let previous = restoreTask
        previous?.cancel()
        restoreTaskID &+= 1
        let id = restoreTaskID
        let delay = displayRestoreDelay
        restoreTask = Task { @MainActor [weak self] in
            defer {
                if self?.restoreTaskID == id { self?.restoreTask = nil }
            }
            if let previous { await previous.value }
            try? await Task.sleep(for: delay)
            guard let self, !Task.isCancelled, self.restoreTaskID == id, self.media.sessionCount == 0 else { return }
            await self.displays.restoreMatchedModes()
        }
    }

    @inline(never)
    private func buildNextDirectConfig(enabled: Bool?, port: UInt16?) throws -> DirectNetworkConfig {
        var next = directConfig
        if let enabled { next.enabled = enabled }
        if let port {
            guard DirectNetworkConfig.isValidPort(port) else {
                throw PlatformError("Direct port must be between 1024 and 65535 (excluding 7443 and 17581).", status: 400)
            }
            next.port = port
        }
        return next
    }

    // MARK: - Direct HTTPS identity

    func prepareDirectTLS(forceRotate: Bool = false) throws -> HostTLSIdentity {
        guard let deviceID = SettingsStore.loadOrCreateDeviceID(from: settingsURL) else {
            throw HostTLSError.missingHostID
        }
        return try HostTLSIdentity.ensure(
            directory: tlsDirectory,
            deviceID: deviceID,
            tailscaleHostname: access?.url.host,
            forceRotate: forceRotate
        )
    }

    /// Adopts an identity that the Direct listener is actually serving (or an
    /// identity prepared for unit tests). It never installs the key anywhere
    /// outside the app's private TLS directory.
    func installDirectTLS(_ identity: HostTLSIdentity) {
        let previousSeen = UserDefaults.standard.string(forKey: Self.tlsSeenSHA256Key)
        let changedFromSeen = previousSeen.map { $0 != identity.sha256 } ?? false
        let changedFromActive = directTLS.map { $0.sha256 != identity.sha256 } ?? false
        directTLSRotationNotice = changedFromSeen || changedFromActive
        directTLS = identity
        UserDefaults.standard.set(identity.sha256, forKey: Self.tlsSeenSHA256Key)
        onDirectTLSChanged?()
    }

    private func clearDirectTLS() {
        directTLS = nil
        directTLSRotationNotice = false
        onDirectTLSChanged?()
    }

    func startDirectTLSReaper(interval: Duration = .seconds(30)) {
        guard tlsReaperTask == nil else { return }
        tlsReaperTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: interval)
                } catch {
                    return
                }
                guard let self, !Task.isCancelled else { return }
                guard self.directConfig.enabled, self.directListening else { continue }
                _ = await self.refreshDirectTLS()
            }
        }
    }

    func stopDirectTLSReaper() {
        tlsReaperTask?.cancel()
        tlsReaperTask = nil
    }

    @discardableResult
    func refreshDirectTLS(forceRotate: Bool = false) async -> Result<HostTLSIdentity, Error> {
        guard directConfig.enabled else {
            return .failure(PlatformError("Direct Network is disabled.", status: 409))
        }
        guard !directUpdating else {
            return .failure(PlatformError("Direct Network is being updated.", status: 409))
        }
        directUpdating = true
        defer { finishDirectUpdate() }
        let prepared: HostTLSIdentity
        do {
            prepared = try prepareDirectTLS(forceRotate: forceRotate)
        } catch {
            directError = error.localizedDescription
            return .failure(error)
        }
        if !forceRotate, let current = directTLS, current.sha256 == prepared.sha256 {
            directError = nil
            return .success(current)
        }
        guard let onDirectConfigChanged else {
            installDirectTLS(prepared)
            directError = nil
            return .success(prepared)
        }
        let config = directConfig
        let error: Error? = await withCheckedContinuation { (continuation: CheckedContinuation<Error?, Never>) in
            onDirectConfigChanged(config, prepared) { changeError in
                continuation.resume(returning: changeError)
            }
        }
        if let error {
            // A rotation failure keeps the old listener (and old identity)
            // serving. The periodic reaper will retry.
            directError = error.localizedDescription
            return .failure(error)
        }
        directError = nil
        installDirectTLS(prepared)
        return .success(prepared)
    }

    func updateDirect(
        enabled: Bool? = nil,
        port: UInt16? = nil,
        completion: @escaping @MainActor (Result<DirectNetworkConfig, Error>) -> Void
    ) {
        if directUpdating {
            directWaiters.append { [weak self] in
                guard let self else {
                    completion(.failure(PlatformError("Host unavailable.", status: 500)))
                    return
                }
                self.runUpdateDirect(enabled: enabled, port: port, completion: completion)
            }
            return
        }
        directUpdating = true
        runUpdateDirect(enabled: enabled, port: port, completion: completion)
    }

    private func finishDirectUpdate() {
        if directWaiters.isEmpty {
            directUpdating = false
        } else {
            let next = directWaiters.removeFirst()
            next()
        }
    }

    private func runUpdateDirect(
        enabled: Bool?,
        port: UInt16?,
        completion: @escaping @MainActor (Result<DirectNetworkConfig, Error>) -> Void
    ) {
        let next: DirectNetworkConfig
        do {
            next = try buildNextDirectConfig(enabled: enabled, port: port)
        } catch {
            directError = error.localizedDescription
            finishDirectUpdate()
            completion(.failure(error))
            return
        }
        let preparedIdentity: HostTLSIdentity?
        if next.enabled {
            do {
                preparedIdentity = try prepareDirectTLS()
            } catch {
                directError = error.localizedDescription
                finishDirectUpdate()
                completion(.failure(error))
                return
            }
        } else {
            preparedIdentity = nil
        }
        let applySave: @MainActor (Error?) -> Void = { [weak self] changeError in
            guard let self else {
                completion(.failure(changeError ?? PlatformError("Host unavailable.", status: 500)))
                return
            }
            if let changeError {
                self.directError = changeError.localizedDescription
                self.finishDirectUpdate()
                completion(.failure(changeError))
                return
            }
            do {
                try SettingsStore.saveDirectNetwork(next, to: self.settingsURL)
                if !next.enabled {
                    self.media.endDirectViewers()
                }
                self.directListening = next.enabled
                self.directConfig = next
                self.directError = nil
                if let preparedIdentity {
                    self.installDirectTLS(preparedIdentity)
                } else if !next.enabled {
                    self.clearDirectTLS()
                }
                self.finishDirectUpdate()
                completion(.success(next))
            } catch {
                let saveError = error
                let rollbackDone: @MainActor (Error?) -> Void = { [weak self] _ in
                    self?.directError = saveError.localizedDescription
                    self?.finishDirectUpdate()
                    completion(.failure(saveError))
                }
                if let onChanged = self.onDirectConfigChanged {
                    onChanged(self.directConfig, self.directTLS, rollbackDone)
                } else {
                    rollbackDone(nil)
                }
            }
        }
        if let onChanged = onDirectConfigChanged {
            onChanged(next, preparedIdentity, applySave)
        } else {
            applySave(nil)
        }
    }

    func directStatusPayload(includeURLs: Bool) -> [String: Any] {
        let effectiveTLS = activeOrPreparedTLSIdentity()
        let certSHA256 = effectiveTLS?.sha256
        let ifaces = DirectNetwork.interfaces()
        let addresses = ifaces.map { iface -> [String: Any] in
            [
                "interface": iface.name,
                "address": iface.address,
                "label": iface.label,
                "url": DirectNetwork.baseURL(
                    ip: iface.address,
                    port: directConfig.port,
                    certSHA256: certSHA256
                )
            ]
        }
        var payload: [String: Any] = [
            "enabled": directConfig.enabled,
            "listening": directListening,
            "port": Int(directConfig.port),
            "approvalRequired": true,
            "addresses": addresses
        ]
        if let effectiveTLS {
            payload["tls"] = directTLSMetadata(effectiveTLS)
        }
        if let directError { payload["error"] = directError }
        if includeURLs {
            payload["urls"] = ifaces.map {
                DirectNetwork.baseURL(
                    ip: $0.address,
                    port: directConfig.port,
                    certSHA256: certSHA256
                )
            }
        }
        return payload
    }

    func directTLSMetadata(_ identity: HostTLSIdentity) -> [String: Any] {
        [
            "transport": "https-direct",
            "selfSigned": true,
            "certSha256": identity.sha256,
            "sha256": identity.sha256,
            "sha256Display": identity.sha256Display,
            "shortCode": identity.shortCode,
            "notAfter": identity.notAfterISO8601,
            "subject": identity.subject,
            "issuer": identity.subject
        ]
    }

    func tlsStatusPayload(for req: HostRequest) -> [String: Any] {
        if req.direct {
            if let identity = activeOrPreparedTLSIdentity() {
                return directTLSMetadata(identity)
            }
            return ["transport": "https-direct", "selfSigned": true]
        }
        if req.local {
            return ["transport": "http-loopback", "selfSigned": false]
        }
        return ["transport": "https-serve", "selfSigned": false]
    }

    /// Status and local export queries must still describe the current Direct
    /// identity when a panel opens before `updateDirect` has adopted it. This
    /// never installs the identity in the listener and never changes listener state.
    private func activeOrPreparedTLSIdentity() -> HostTLSIdentity? {
        if let directTLS { return directTLS }
        guard directConfig.enabled else { return nil }
        return try? prepareDirectTLS()
    }

    var deviceApprovalEnabled: Bool { true }

    func accessSnapshot() async -> HostAccessSnapshot {
        guard let accessStore else { return .empty }
        let snapshot = await accessStore.snapshot()
        let devices = snapshot.devices.map { device -> HostAccessDevice in
            var updated = device
            updated.activeSessions = media.activeDeviceSessionCount(deviceID: device.id)
            return updated
        }
        return HostAccessSnapshot(
            enabled: true,
            pending: snapshot.pending,
            devices: devices,
            selfEnroll: snapshot.selfEnroll
        )
    }

    func approveAccess(pendingID: String) async -> Result<Void, HostAccessAdminError> {
        guard let accessStore else {
            return .failure(HostAccessAdminError(status: 409, message: "Device approval is unavailable."))
        }
        switch await accessStore.approve(pendingID: pendingID) {
        case .success:
            return .success(())
        case .failure(let error):
            return .failure(error)
        }
    }

    func denyAccess(pendingID: String) async -> Result<Void, HostAccessAdminError> {
        guard let accessStore else {
            return .failure(HostAccessAdminError(status: 409, message: "Device approval is unavailable."))
        }
        switch await accessStore.deny(pendingID: pendingID) {
        case .success:
            return .success(())
        case .failure(let error):
            return .failure(error)
        }
    }

    func revokeAccess(deviceID: String) async -> Result<Int, HostAccessAdminError> {
        guard let accessStore else {
            return .failure(HostAccessAdminError(status: 409, message: "Device approval is unavailable."))
        }
        switch await accessStore.revoke(deviceID: deviceID) {
        case .success:
            return .success(media.endDeviceSessions(deviceID: deviceID))
        case .failure(let error):
            return .failure(error)
        }
    }

    func startSelfEnroll(port: UInt16? = nil) async -> Result<HostAccessSelfEnrollStart, HostAccessAdminError> {
        guard let access, access.online,
              HostAccessSelfSource.validServeOrigin(access.url.absoluteString) != nil else {
            return .failure(HostAccessAdminError(
                status: 409,
                message: "Tailscale Serve is not available."
            ))
        }
        guard let accessStore else {
            return .failure(HostAccessAdminError(
                status: 409,
                message: "Device approval is unavailable."
            ))
        }
        let resolvedPort = port ?? localPort
        guard resolvedPort > 0 else {
            return .failure(HostAccessAdminError(status: 500, message: "Could not start enrollment."))
        }
        switch await accessStore.beginSelfEnroll() {
        case .success(let expiresAt):
            guard let url = HostAccessSelfSource.validLoopbackEnrollURL(
                "http://127.0.0.1:\(resolvedPort)/enroll"
            ) else {
                return .failure(HostAccessAdminError(status: 500, message: "Could not start enrollment."))
            }
            return .success(HostAccessSelfEnrollStart(url: url, expiresAt: expiresAt))
        case .failure(let error):
            return .failure(error)
        }
    }

    func cancelSelfEnroll() async -> Result<Void, HostAccessAdminError> {
        guard let accessStore else {
            return .failure(HostAccessAdminError(
                status: 409,
                message: "Device approval is unavailable."
            ))
        }
        await accessStore.cancelSelfEnroll()
        return .success(())
    }

    func addUnattendedDevice(label: String) async -> Result<HostAccessUnattendedAdd, HostAccessAdminError> {
        guard let accessStore else {
            return .failure(HostAccessAdminError(
                status: 409,
                message: "Device approval is unavailable."
            ))
        }
        return await accessStore.addUnattendedDevice(label: label)
    }

    @inline(never)
    func handleTLSExport(_ req: HostRequest) throws -> Any {
        guard req.local, !req.direct else {
            throw PlatformError("Local access required.", status: 403)
        }
        guard req.method == "GET" else {
            throw PlatformError("Method not allowed.", status: 405)
        }
        guard directConfig.enabled, let identity = activeOrPreparedTLSIdentity() else {
            throw PlatformError("Direct HTTPS is not active.", status: 409)
        }
        return [
            "tls": directTLSMetadata(identity),
            "certPem": identity.certPEM,
            "certPath": identity.certURL.path
        ]
    }

    @inline(never)
    func handleTLSRotate(_ req: HostRequest) async throws -> Any {
        guard req.local, !req.direct else {
            throw PlatformError("Local access required.", status: 403)
        }
        guard req.method == "POST" else {
            throw PlatformError("Method not allowed.", status: 405)
        }
        guard directConfig.enabled else {
            throw PlatformError("Direct HTTPS is not active.", status: 409)
        }
        let result = await refreshDirectTLS(forceRotate: true)
        switch result {
        case .success(let identity):
            return [
                "ok": true,
                "rotated": true,
                "tls": directTLSMetadata(identity),
                "certPem": identity.certPEM,
                "certPath": identity.certURL.path
            ]
        case .failure(let error):
            let status = (error as? PlatformError)?.status ?? 500
            throw PlatformError(error.localizedDescription, status: status)
        }
    }

    @inline(never)
    func handleAccessList(_ req: HostRequest) async throws -> Any {
        guard req.local, !req.direct else {
            throw PlatformError("Local access required.", status: 403)
        }
        guard req.method == "GET" else {
            throw PlatformError("Method not allowed.", status: 405)
        }
        return (await accessSnapshot()).jsonPayload
    }

    @inline(never)
    func handleAccessMutation(_ req: HostRequest) async throws -> Any {
        guard req.local, !req.direct else {
            throw PlatformError("Local access required.", status: 403)
        }
        guard req.method == "POST" else {
            throw PlatformError("Method not allowed.", status: 405)
        }
        let parts = req.path.split(separator: "/").map(String.init)
        if parts.count == 4,
           parts[0] == "api", parts[1] == "access", parts[2] == "self-enroll" {
            switch parts[3] {
            case "start":
                let port: UInt16?
                if let hostHeader = req.hostHeader {
                    guard let parsedPort = Self.loopbackPort(from: hostHeader) else {
                        throw PlatformError("Could not start enrollment.", status: 500)
                    }
                    port = parsedPort
                } else {
                    port = nil
                }
                switch await startSelfEnroll(port: port) {
                case .success(let start):
                    return [
                        "url": start.url.absoluteString,
                        "expiresAt": HostAccessTimestamp.epoch(start.expiresAt)
                    ]
                case .failure(let error):
                    throw PlatformError(error.message, status: error.status)
                }
            case "cancel":
                switch await cancelSelfEnroll() {
                case .success:
                    return ["ok": true]
                case .failure(let error):
                    throw PlatformError(error.message, status: error.status)
                }
            default:
                throw PlatformError("Unknown endpoint.", status: 404)
            }
        }
        guard parts.count == 5,
              parts[0] == "api",
              parts[1] == "access",
              (parts[2] == "pending" || parts[2] == "devices") else {
            throw PlatformError("Unknown endpoint.", status: 404)
        }
        let kind = parts[2]
        let identifier = parts[3]
        let action = parts[4]
        guard HostAccessCrypto.isValidIdentifier(identifier) else {
            throw PlatformError("Unknown endpoint.", status: 404)
        }
        if kind == "pending" {
            switch action {
            case "approve":
                switch await approveAccess(pendingID: identifier) {
                case .success:
                    return ["ok": true]
                case .failure(let error):
                    throw PlatformError(error.message, status: error.status)
                }
            case "deny":
                switch await denyAccess(pendingID: identifier) {
                case .success:
                    return ["ok": true]
                case .failure(let error):
                    throw PlatformError(error.message, status: error.status)
                }
            default:
                throw PlatformError("Unknown endpoint.", status: 404)
            }
        }
        guard action == "revoke" else {
            throw PlatformError("Unknown endpoint.", status: 404)
        }
        switch await revokeAccess(deviceID: identifier) {
        case .success(let closed):
            return ["ok": true, "sessionsClosed": closed]
        case .failure(let error):
            throw PlatformError(error.message, status: error.status)
        }
    }

    @inline(never)
    func handleAccessDeviceAdd(_ req: HostRequest) async throws -> [String: Any] {
        guard req.local, !req.direct else {
            throw PlatformError("Local access required.", status: 403)
        }
        guard req.method == "POST" else {
            throw PlatformError("Method not allowed.", status: 405)
        }
        guard Self.isJSONContentType(req.contentType) else {
            throw PlatformError("Expected JSON body.", status: 400)
        }
        guard !req.body.isEmpty, req.body.count <= 2048 else {
            throw PlatformError("Invalid request body.", status: 400)
        }
        guard let object = try? JSONObject.decode(req.body) else {
            throw PlatformError("Expected JSON body.", status: 400)
        }
        let allowedFields: Set<String> = ["label", "unattended"]
        guard object.keys.allSatisfy({ allowedFields.contains($0) }) else {
            throw PlatformError("Invalid request body.", status: 400)
        }
        guard JSONObject.bool(object, "unattended") == true else {
            throw PlatformError("Invalid request body.", status: 400)
        }
        guard let label = object["label"] as? String else {
            throw PlatformError("Label is required.", status: 400)
        }
        switch await addUnattendedDevice(label: label) {
        case .success(let added):
            return [
                "ok": true,
                "device": added.device.jsonPayload,
                "cookie": [
                    "name": HostAccessStore.deviceCookieName,
                    "value": added.token,
                    "attributes": HostAccessStore.deviceCookieAttributes,
                    "setCookie": HostAccessStore.setDeviceCookieHeader(token: added.token)
                ]
            ]
        case .failure(let error):
            throw PlatformError(error.message, status: error.status)
        }
    }

    private static func loopbackPort(from hostHeader: String) -> UInt16? {
        let prefix = "127.0.0.1:"
        guard hostHeader.hasPrefix(prefix) else { return nil }
        let value = String(hostHeader.dropFirst(prefix.count))
        guard let port = UInt16(value), port > 0 else { return nil }
        return port
    }

    private static func isJSONContentType(_ raw: String?) -> Bool {
        guard let raw, !raw.isEmpty else { return false }
        let prefix = "application/json"
        let lower = raw.lowercased()
        guard lower.hasPrefix(prefix) else { return false }
        if lower.count == prefix.count { return true }
        let next = lower[lower.index(lower.startIndex, offsetBy: prefix.count)]
        return next == ";" || next == " " || next == "\t"
    }

    func isSameDeviceRequest(_ req: HostRequest) -> Bool {
        if req.local { return true }
        if req.direct { return false }
        return req.clientIP.map { access?.addresses.contains($0) == true } == true
    }

    func handle(_ req: HostRequest) async -> HostResponse {
        do {
            if req.direct, !req.local {
                guard let accessStore,
                      let deviceID = req.deviceID,
                      await accessStore.isValidDevice(deviceID) else {
                    return .error(
                        "Device approval required.",
                        status: 401,
                        authRequired: true,
                        approvalRequired: true
                    )
                }
            }
            if req.path == "/api/access/devices" {
                let payload = try await handleAccessDeviceAdd(req)
                return try .json(payload, status: 201)
            }
            if let syncPayload = try handleSyncRoute(req) {
                return try .json(syncPayload)
            }
            let response: Any
            switch (req.method, req.path) {
            case ("GET", "/api/status"):
                AppUpdater.shared.checkIfStale()
                let system = await PlatformStatusCache.shared.snapshot()
                let sessions = await media.sessionSummaries()
                response = buildStatusPayload(req, sessions: sessions, system: system)
            case ("GET", "/api/access"):
                response = try await handleAccessList(req)
            case ("POST", let p) where p.hasPrefix("/api/access/"):
                response = try await handleAccessMutation(req)
            case ("GET", "/api/tls"):
                response = try handleTLSExport(req)
            case ("POST", "/api/tls/rotate"):
                response = try await handleTLSRotate(req)
            case ("GET", "/api/peers"):
                guard !req.direct else { throw PlatformError("Tailnet access required.", status: 403) }
                guard let access, access.online else {
                    response = [[String: Any]]()
                    break
                }
                let forceRefresh = req.query["refresh"] == "1"
                if let peersDiscoverer {
                    response = try await peersDiscoverer(access.peers, forceRefresh)
                } else {
                    response = try await PeerDiscovery.discoverJSONPayload(
                        nodes: access.peers,
                        forceRefresh: forceRefresh
                    )
                }
            case ("POST", "/api/wake"):
                response = try await handleWake(req)
            case ("POST", "/api/update/check"):
                guard req.local else { throw PlatformError("Local access required.", status: 403) }
                let checkError: String? = await withCheckedContinuation { cont in
                    AppUpdater.shared.checkForUpdates(manual: true, showAlerts: false) { cont.resume(returning: $0) }
                }
                var payload: [String: Any] = ["ok": checkError == nil, "update": AppUpdater.shared.remoteStatusPayload()]
                if let checkError { payload["error"] = checkError }
                response = payload
            case ("POST", "/api/direct"):
                let parsed = try parseDirectPost(req)
                _ = try await withCheckedThrowingContinuation { (cont: CheckedContinuation<DirectNetworkConfig, Error>) in
                    updateDirect(enabled: parsed.enabled, port: parsed.port) { cont.resume(with: $0) }
                }
                response = directStatusPayload(includeURLs: true)
            case ("POST", "/api/offer"):
                AppUpdater.shared.checkIfStale()
                response = try await handleOffer(req)
            case ("POST", let p) where p.hasPrefix("/api/sessions/"):
                response = try await handleSessionPost(req)
            case ("GET", let p) where p.hasPrefix("/api/sessions/") && p.hasSuffix("/stats"):
                let path = p.split(separator: "/")
                guard path.count == 4 else {
                    throw PlatformError("Session closed.", status: 404)
                }
                let sessionID = String(path[2])
                try authorizeSessionAccess(req, sessionID: sessionID)
                guard let stats = await media.stats(sessionID: sessionID) else {
                    throw PlatformError("Session closed.", status: 404)
                }
                response = stats
            case ("GET", "/api/drop-target"), ("POST", "/api/drop-target"):
                response = try await handleDropTarget(req)
            case ("POST", "/api/clipboard"):
                response = try await handleClipboardPost(req)
            case ("POST", "/api/displays"):
                response = try await handleDisplaysPost(req)
            case ("DELETE", let p) where p.hasPrefix("/api/displays/"):
                response = try await handleDisplayDelete(req)
            case ("POST", let p) where p.hasPrefix("/api/displays/") && p.hasSuffix("/mode"):
                response = try await handleDisplayModePost(req)
            default:
                throw PlatformError("Unknown endpoint.", status: 404)
            }
            return try .json(response)
        } catch is ReverseControlActive {
            return .error("Another device is already controlling this host.", status: 409, code: "reverse-control")
        } catch let error as PlatformError {
            return .error(error.localizedDescription, status: error.status)
        } catch {
            return .error(error.localizedDescription, status: 500)
        }
    }

    func wakeablePeersPayload(localLANs: [LANInterface], wolCacheURL: URL = SettingsStore.defaultURL) -> [[String: Any]] {
        guard !localLANs.isEmpty else { return [] }
        let cached = WakeOnLAN.loadCachedPeers(from: wolCacheURL)
        guard !cached.isEmpty else { return [] }
        let peersByID = Dictionary(uniqueKeysWithValues: (access?.peers ?? []).map { ($0.ID, $0) })
        return cached.values
            .compactMap { entry -> [String: Any]? in
                let node = peersByID[entry.id]
                guard node?.Online != true else { return nil }
                var matchedTarget: LANInterface?
                var matchedLocal: LANInterface?
                for iface in entry.lan {
                    if let local = WakeOnLAN.findMatchingLAN(interfaces: localLANs, subnet: iface.subnet, ip: iface.ip) {
                        matchedTarget = iface
                        matchedLocal = local
                        break
                    }
                }
                guard let matched = matchedTarget, let local = matchedLocal else { return nil }
                let broadcast = local.broadcast.isEmpty ? matched.broadcast : local.broadcast
                var item: [String: Any] = [
                    "id": entry.id,
                    "name": entry.name,
                    "mac": matched.mac,
                    "broadcast": broadcast,
                    "subnet": matched.subnet
                ]
                if let dt = entry.deviceType, !dt.isEmpty { item["deviceType"] = dt }
                if let rawLastSeen = node?.LastSeen, PeerDiscovery.parseRFC3339(rawLastSeen) != nil {
                    item["lastSeen"] = rawLastSeen
                }
                return item
            }
            .insertionSorted {
                let lhs = ($0["name"] as? String) ?? ""
                let rhs = ($1["name"] as? String) ?? ""
                return lhs.localizedStandardCompare(rhs) == .orderedAscending
            }
    }
}
