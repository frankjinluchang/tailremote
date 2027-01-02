import Foundation

extension HostHTTPServer {
    private static let authWindowSeconds: TimeInterval = 60
    private static let authMaxFailures = 5
    private static let authMaxTrackedPeers = 256
    private static let maxAdminBodyBytes = 4096

    enum AuthGateResult {
        case respond(HostResponse)
        case allowed(DirectAuthorization?)
    }

    // MARK: - Direct listener

    func httpResponseDirect(to request: HTTPRequest) async -> HostResponse {
        if AdminRoutePolicy.isAdminOnly(method: request.method, path: request.path) {
            return .error("Not found.", status: 404)
        }
        let ip = DirectNetwork.normalizeMappedIPv4(request.clientIP).lowercased()
        let headers = request.headers
        guard directConfig.enabled else { return .error("Direct access denied.", status: 403) }
        guard headers["tailscale-funnel-request"] == nil,
              let host = headers["host"], !host.isEmpty else {
            return .error("Direct access denied.", status: 403)
        }
        // HTTPS is mandatory on the Direct listener. Non-loopback plaintext is
        // already closed before HTTP parsing; this is the loopback app gate.
        guard request.isTLS else { return .error("HTTPS required.", status: 403) }
        let origin = "https://" + host

        switch await authGate(to: request, transport: .direct, ip: ip, secure: true, origin: origin) {
        case .respond(let response):
            return response
        case .allowed(let grant):
            return await response(
                to: request,
                local: false,
                direct: true,
                origin: origin,
                clientIP: ip,
                hostHeader: host,
                inlineStatus: grant != nil,
                authorization: grant
            )
        }
    }

    // MARK: - Shared transport-neutral auth gate

    func authGate(
        to request: HTTPRequest,
        transport: AuthTransport,
        ip: String,
        secure: Bool,
        origin: String
    ) async -> AuthGateResult {
        reapAuth()
        let path = request.path
        let method = request.method

        // The shared Direct code link is retired. Never redirect or set a
        // cookie from /T/<code> or /t/<code>.
        if path.hasPrefix("/T/") || path.hasPrefix("/t/") {
            return .respond(.error("Not found.", status: 404))
        }

        if method == "GET", path == "/api/auth-info" {
            let deviceID = identity?.deviceID ?? SettingsStore.localDeviceID ?? ""
            var payload: [String: Any] = [
                "deviceId": deviceID,
                "methods": ["approval", "credential"]
            ]
            if transport == .direct, let identity {
                payload["hostKey"] = identity.hostKey
            }
            return .respond((try? HostResponse.json(payload)) ?? .error("Could not build auth info.", status: 500))
        }

        if method == "POST", ["/api/pair-request", "/api/pair-result", "/api/auth"].contains(path) {
            guard originMatches(request.headers["origin"], expected: origin) else {
                return .respond(.error("Open this action from TailRemote.", status: 403))
            }
            do {
                let data = try await request.readBodyData(maxBytes: Self.maxAdminBodyBytes)
                let body = try JSONObject.decode(data)
                switch path {
                case "/api/pair-request":
                    return .respond(try requestPair(
                        body,
                        transport: transport,
                        ip: ip,
                        secure: secure,
                        login: request.headers["tailscale-user-login"] ?? ""
                    ))
                case "/api/pair-result":
                    return .respond(try pairResult(body, transport: transport, ip: ip, secure: secure))
                default:
                    return .respond(try authenticateCredential(body, transport: transport, ip: ip, secure: secure))
                }
            } catch HTTPBodyError.payloadTooLarge {
                return .respond(.error("Request body too large.", status: 413))
            } catch let error as TailHTTPConnection.FramingError {
                return .respond(.error("Invalid HTTP request body.", status: error.status))
            } catch let error as PlatformError {
                return .respond(.error(error.localizedDescription, status: error.status))
            } catch {
                return .respond(.error("Could not complete authentication.", status: 500))
            }
        }

        let hasSessionCookie = request.headers["cookie"]?.split(separator: ";")
            .map({ $0.trimmingCharacters(in: .whitespaces) })
            .contains(where: { $0.hasPrefix("\(DirectCookie.name)=") }) == true
        if hasSessionCookie, let retry = rateLimitRetryAfter(transport: transport, ip: ip) {
            return .respond(rateLimitedResponse(retryAfter: retry))
        }
        let cookieResult = authenticateCookie(request, transport: transport, ip: ip, secure: secure)
        if let grant = cookieResult.grant {
            if let credentialID = grant.credentialID {
                auth.rememberLastSeen(credentialID: credentialID)
                credentials.updateLastSeen(id: credentialID)
            }
            return .allowed(grant)
        }

        if path.hasPrefix("/api/") {
            if let retry = rateLimitRetryAfter(transport: transport, ip: ip) {
                return .respond(rateLimitedResponse(retryAfter: retry, clearCookie: cookieResult.staleCookie))
            }
            let headers = cookieResult.staleCookie ? ["Set-Cookie": DirectCookie.clear] : [:]
            return .respond(.error(
                "Authentication required.",
                status: 401,
                authRequired: true,
                approvalRequired: true,
                extraHeaders: headers
            ))
        }
        return .allowed(nil)
    }

    private func authenticateCookie(
        _ request: HTTPRequest,
        transport: AuthTransport,
        ip: String,
        secure: Bool
    ) -> (grant: DirectAuthorization?, staleCookie: Bool) {
        guard let rawCookie = request.headers["cookie"]?.split(separator: ";")
            .map({ $0.trimmingCharacters(in: .whitespaces) })
            .first(where: { $0.hasPrefix("\(DirectCookie.name)=") }) else {
            return (nil, false)
        }
        let token = String(rawCookie.dropFirst(DirectCookie.name.count + 1))
        guard AccessValidation.isLowercaseHex(token, count: 64) else {
            recordAuthFailure(transport: transport, ip: ip)
            return (nil, true)
        }
        let hash = DirectSecret.hash(token)
        let key = DirectAuth.sessionKey(hash: hash, transport: transport)
        if let session = auth.sessions[key], session.active, (!session.secure || secure) {
            if let credentialID = session.credentialID, credentials.device(id: credentialID) == nil {
                session.invalidate()
                auth.sessions[key] = nil
                recordAuthFailure(transport: transport, ip: ip)
                return (nil, true)
            }
            return (session, false)
        }
        if let device = credentials.device(cookieHash: hash), device.secure, secure {
            let grant = DirectAuthorization(
                credentialID: device.id,
                secure: true,
                transport: transport,
                sourceIP: ip
            )
            _ = auth.issue(grant, token: token)
            return (grant, false)
        }
        recordAuthFailure(transport: transport, ip: ip)
        return (nil, true)
    }

    private func requestPair(
        _ body: [String: Any],
        transport: AuthTransport,
        ip: String,
        secure: Bool,
        login: String
    ) throws -> HostResponse {
        guard !auth.denied.contains(ip, transport: transport) else {
            return .error("Denied.", status: 403, extraFields: ["denied": true])
        }
        if let retry = rateLimitRetryAfter(transport: transport, ip: ip) {
            return rateLimitedResponse(retryAfter: retry)
        }
        let peer = try PairPeer(body, ip: ip)
        let now = Date()
        if auth.pendingCount(transport: transport, ip: ip, now: now) >= DirectAuth.maxPendingPerIP {
            return rateLimitedResponse(retryAfter: 60, message: "Too many requests.")
        }
        if auth.activePendingCount(now: now) >= DirectAuth.maxPending {
            return rateLimitedResponse(retryAfter: 30, message: "Approval queue is full.")
        }
        guard auth.allowPendingCreation(transport: transport, ip: ip, now: now) else {
            return rateLimitedResponse(retryAfter: 60, message: "Too many requests.")
        }
        guard let code = auth.uniquePairingCode() else {
            return .error("Could not create approval request.", status: 500)
        }
        let handle = DirectSecret.generate()
        let record = AuthPendingRecord(
            id: handle,
            code: code,
            name: peer.name,
            platform: peer.platform,
            transport: transport,
            ip: ip,
            login: login,
            secure: secure,
            createdAt: now,
            expiresAt: now.addingTimeInterval(DirectAuth.pendingTTL)
        )
        auth.pending[handle] = record
        auth.pendingOrder.append(handle)
        schedulePromptIfNeeded()
        return try .json(
            ["request": handle, "expiresIn": Int(DirectAuth.pendingTTL), "code": code],
            status: 202,
            extraHeaders: ["Referrer-Policy": "no-referrer"]
        )
    }

    private func pairResult(
        _ body: [String: Any],
        transport: AuthTransport,
        ip: String,
        secure: Bool
    ) throws -> HostResponse {
        if let retry = rateLimitRetryAfter(transport: transport, ip: ip) {
            return rateLimitedResponse(retryAfter: retry)
        }
        guard let handle = body["request"] as? String,
              AccessValidation.isLowercaseHex(handle, count: 64),
              let record = auth.pending[handle],
              record.expiresAt > Date(),
              record.transport == transport,
              record.ip == ip,
              record.secure == secure else {
            recordAuthFailure(transport: transport, ip: ip)
            return .error("Request expired or invalid.", status: 410)
        }
        switch record.decision {
        case .pending:
            return try .json(["status": "pending"], status: 202)
        case .deny:
            return .error(
                "Denied.",
                status: 403,
                extraFields: ["denied": true],
                extraHeaders: ["Set-Cookie": DirectCookie.clear]
            )
        case .persistent:
            guard let deviceID = record.deviceID, let token = record.cookie,
                  credentials.device(id: deviceID) != nil else {
                removePending(handle)
                return .error("Request expired or invalid.", status: 410)
            }
            let grant = DirectAuthorization(
                credentialID: deviceID,
                secure: true,
                transport: transport,
                sourceIP: ip
            )
            let cookie = auth.issue(grant, token: token)
            var payload: [String: Any] = ["ok": true]
            if record.platform != "web", let secret = record.secret, !secret.isEmpty {
                payload["credentialId"] = deviceID
                payload["credential"] = secret
            }
            removePending(handle)
            clearAuthFailures(transport: transport, ip: ip)
            return try .json(payload, extraHeaders: ["Set-Cookie": cookie])
        }
    }

    private func removePending(_ handle: String) {
        auth.pending[handle] = nil
        auth.pendingOrder.removeAll { $0 == handle }
    }

    private func authenticateCredential(
        _ body: [String: Any],
        transport: AuthTransport,
        ip: String,
        secure: Bool
    ) throws -> HostResponse {
        guard let method = body["method"] as? String, method == "credential" else {
            return .error("Unsupported authentication method.", status: 400)
        }
        guard let id = body["id"] as? String, !id.isEmpty,
              let secret = body["credential"] as? String, !secret.isEmpty else {
            return .error("Invalid authentication request.", status: 400)
        }
        if let retry = rateLimitRetryAfter(transport: transport, ip: ip) {
            return rateLimitedResponse(retryAfter: retry)
        }
        guard AccessValidation.isValidDeviceID(id),
              let device = credentials.device(id: id),
              device.secure,
              credentials.matches(id: id, secret: secret) else {
            recordAuthFailure(transport: transport, ip: ip)
            return .error("Authentication failed.", status: 401, authRequired: true)
        }
        clearAuthFailures(transport: transport, ip: ip)
        let grant = DirectAuthorization(
            credentialID: device.id,
            secure: true,
            transport: transport,
            sourceIP: ip
        )
        let cookie = auth.issue(grant)
        auth.rememberLastSeen(credentialID: device.id)
        credentials.updateLastSeen(id: device.id)
        return try .json(["ok": true], extraHeaders: ["Set-Cookie": cookie])
    }

    // MARK: - Prompt scheduling

    private func schedulePromptIfNeeded() {
        guard auth.promptTask == nil, prompt.available() else { return }
        let now = Date()
        guard let record = auth.pendingOrder.compactMap({ auth.pending[$0] })
            .first(where: { $0.decision == .pending && $0.expiresAt > now }) else { return }
        let prompt = self.prompt
        let pendingID = record.id
        let peer = PairPeer(name: record.name, platform: record.platform, ip: record.ip)
        let code = record.code
        let allowApprove = credentials.count < AccessLimits.standard.maxDevices
        auth.promptPendingID = pendingID
        auth.promptTask = Task { [weak self] in
            let choice = await prompt.show(peer, code, allowApprove)
            guard !Task.isCancelled else { return }
            await self?.applyPromptChoice(pendingID: pendingID, choice: choice)
        }
    }

    private func applyPromptChoice(pendingID: String, choice: PairChoice) async {
        guard auth.promptPendingID == pendingID else { return }
        auth.promptPendingID = nil
        auth.promptTask = nil
        guard let record = auth.pending[pendingID],
              record.decision == .pending,
              record.expiresAt > Date() else {
            schedulePromptIfNeeded()
            return
        }
        switch choice {
        case .unavailable:
            break
        case .persistent:
            _ = await approveAccess(pendingID: pendingID)
        case .deny:
            _ = await denyAccess(pendingID: pendingID)
        }
        schedulePromptIfNeeded()
    }

    private func cancelPrompt(pendingID: String) {
        if auth.promptPendingID == pendingID {
            auth.promptTask?.cancel()
            auth.promptTask = nil
            auth.promptPendingID = nil
        }
    }

    // MARK: - Local access administration

    func reapAuth(now: Date = Date()) {
        let expired = auth.reap(now: now)
        for record in expired {
            guard let deviceID = record.deviceID else { continue }
            _ = try? credentials.revoke(deviceID)
        }
    }

    func accessSnapshot() async -> AccessSnapshot {
        reapAuth()
        let pending = auth.pendingSnapshot()
        var devices = credentials.devices
        for index in devices.indices {
            let id = devices[index].id
            devices[index].activeSessions = await onActiveSessions(id)
            if let last = auth.lastSeen[id], last > devices[index].lastSeen {
                devices[index].lastSeen = last
            }
        }
        return AccessSnapshot(
            enabled: true,
            limits: .standard,
            pending: pending,
            devices: devices,
            denied: auth.denied.snapshot()
        )
    }

    func accessPendingCount() async -> Int {
        reapAuth()
        return auth.pendingSnapshot().count
    }

    /// Applies an operator approval, always creating a persistent trusted device.
    func approveAccess(pendingID: String) async -> Result<AccessDevice, AccessAdminError> {
        reapAuth()
        guard let record = auth.pending[pendingID], record.expiresAt > Date() else {
            return .failure(AccessAdminError(status: 404, message: "Unknown approval request."))
        }
        guard record.decision == .pending else {
            return .failure(AccessAdminError(status: 409, message: "Approval request was already decided."))
        }
        cancelPrompt(pendingID: pendingID)
        guard credentials.count < AccessLimits.standard.maxDevices else {
            return .failure(AccessAdminError(
                status: 409,
                code: "device-limit",
                message: "Device limit reached."
            ))
        }
        let cookie = DirectSecret.generate()
        let secret: String? = record.platform != "web" && record.secure ? DirectSecret.generate() : nil
        do {
            let device = try credentials.addDevice(
                name: record.name,
                platform: record.platform,
                transport: record.transport.rawValue,
                ip: record.ip,
                login: record.login,
                cookieHash: DirectSecret.hash(cookie),
                nativeHash: secret.map(DirectSecret.hash),
                secure: record.secure,
                unattended: false,
                createdAt: record.createdAt
            )
            auth.pending[pendingID]?.decision = .persistent
            auth.pending[pendingID]?.cookie = cookie
            auth.pending[pendingID]?.secret = secret
            auth.pending[pendingID]?.deviceID = device.id
            return .success(device)
        } catch let error as AccessAdminError {
            return .failure(error)
        } catch {
            return .failure(AccessAdminError(status: 500, message: "Could not save the device."))
        }
    }

    func denyAccess(pendingID: String) async -> Result<Void, AccessAdminError> {
        reapAuth()
        guard let record = auth.pending[pendingID], record.expiresAt > Date() else {
            return .failure(AccessAdminError(status: 404, message: "Unknown approval request."))
        }
        guard record.decision == .pending else {
            return .failure(AccessAdminError(status: 409, message: "Approval request was already decided."))
        }
        do {
            try credentials.saveDeniedSource(ip: record.ip, transport: record.transport)
        } catch {
            return .failure(AccessAdminError(status: 500, message: "Could not save the denied source."))
        }
        cancelPrompt(pendingID: pendingID)
        auth.pending[pendingID]?.decision = .deny
        auth.denied.insert(record.ip, transport: record.transport)
        return .success(())
    }

    /// Removes only the persisted blocked source and stale deny tombstones for
    /// one source. Approved devices, grants, cookies, sessions, and other
    /// pending requests are left untouched.
    func removeDeniedSource(ip: String, transport: AuthTransport) async -> Result<Void, AccessAdminError> {
        reapAuth()
        guard auth.denied.contains(ip, transport: transport) else {
            return .failure(AccessAdminError(status: 404, message: "Unknown denied source."))
        }
        do {
            _ = try credentials.removeDeniedSource(ip: ip, transport: transport)
        } catch {
            return .failure(AccessAdminError(status: 500, message: "Could not remove the denied source."))
        }
        _ = auth.denied.remove(ip, transport: transport)
        let tombstones = auth.pending.compactMap { handle, record -> String? in
            guard record.decision == .deny,
                  record.transport == transport,
                  record.ip == ip else { return nil }
            return handle
        }
        for handle in tombstones {
            removePending(handle)
        }
        return .success(())
    }

    func revokeAccess(deviceID: String) async -> Result<Int, AccessAdminError> {
        reapAuth()
        guard AccessValidation.isValidDeviceID(deviceID) else {
            return .failure(AccessAdminError(status: 404, message: "Unknown device."))
        }
        do {
            _ = try credentials.revoke(deviceID)
        } catch let error as PlatformError {
            return .failure(AccessAdminError(status: error.status, message: error.localizedDescription))
        } catch {
            return .failure(AccessAdminError(status: 500, message: "Could not revoke the device."))
        }
        auth.revokeGrants(credentialID: deviceID)
        if let promptID = auth.promptPendingID, auth.pending[promptID] == nil {
            cancelPrompt(pendingID: promptID)
        }
        let closed = await onRevoke(deviceID)
        return .success(closed)
    }

    func addUnattendedDevice(label: String, secure: Bool = true) async -> Result<UnattendedAccessDevice, AccessAdminError> {
        reapAuth()
        guard secure else {
            return .failure(AccessAdminError(
                status: 400,
                code: "https-required",
                message: "HTTPS is required for remote access; plaintext Direct is not supported."
            ))
        }
        guard let normalized = AccessValidation.label(label, maxBytes: 128) else {
            return .failure(AccessAdminError(status: 400, message: "Invalid device label."))
        }
        guard credentials.count < AccessLimits.standard.maxDevices else {
            return .failure(AccessAdminError(
                status: 409,
                code: "device-limit",
                message: "Device limit reached."
            ))
        }
        let token = DirectSecret.generate()
        do {
            let device = try credentials.addDevice(
                name: normalized,
                platform: "automation",
                transport: "unattended",
                ip: "",
                login: "",
                cookieHash: DirectSecret.hash(token),
                nativeHash: DirectSecret.hash(token),
                secure: true,
                unattended: true
            )
            return .success(UnattendedAccessDevice(
                device: device,
                cookieValue: token,
                credentialID: device.id,
                credentialSecret: token
            ))
        } catch let error as AccessAdminError {
            return .failure(error)
        } catch {
            return .failure(AccessAdminError(status: 500, message: "Could not save the device."))
        }
    }

    func handleLocalAdmin(
        method: String,
        path: String,
        body: Data,
        origin: String,
        contentType: String?
    ) async -> HostResponse? {
        let isAccess = path == "/api/access" || path.hasPrefix("/api/access/")
        let isDirectCredentials = path == "/api/direct/credentials" || path.hasPrefix("/api/direct/credentials/")
        guard isAccess || isDirectCredentials else { return nil }

        if path == "/api/access" {
            guard method == "GET" else { return .error("Method not allowed.", status: 405) }
            let snapshot = await accessSnapshot()
            return (try? HostResponse.json(snapshot.jsonPayload)) ?? .error("Could not load access.", status: 500)
        }
        if path == "/api/access/denied/remove" {
            guard method == "POST" else { return .error("Method not allowed.", status: 405) }
            guard Self.isJSONContentType(contentType),
                  !body.isEmpty, body.count <= Self.maxAdminBodyBytes,
                  let object = try? JSONObject.decode(body),
                  object.count == 2,
                  let ip = object["ip"] as? String, !ip.isEmpty, ip.utf8.count < 64,
                  let rawTransport = object["transport"] as? String,
                  let transport = AuthTransport(rawValue: rawTransport) else {
                return .error("Invalid deny-list request.", status: 400)
            }
            switch await removeDeniedSource(ip: ip, transport: transport) {
            case .success:
                return (try? HostResponse.json(["ok": true])) ?? .error("Could not remove the denied source.", status: 500)
            case .failure(let error):
                return .error(error.message, status: error.status, code: error.code)
            }
        }
        if path == "/api/direct/credentials" {
            guard method == "GET" else { return .error("Method not allowed.", status: 405) }
            let rows = credentials.devices.map { device -> [String: Any] in
                [
                    "id": device.id,
                    "name": device.name,
                    "platform": device.platform,
                    "createdAt": AccessTimestamp.iso(device.createdAt)
                ]
            }
            return (try? HostResponse.json(rows)) ?? .error("Could not load credentials.", status: 500)
        }
        if path == "/api/access/devices" {
            guard method == "POST" else { return .error("Method not allowed.", status: 405) }
            guard Self.isJSONContentType(contentType) else {
                return .error("Expected a JSON request body.", status: 400)
            }
            guard !body.isEmpty, body.count <= Self.maxAdminBodyBytes else {
                return .error("Invalid request body.", status: 400)
            }
            guard let object = try? JSONObject.decode(body) else {
                return .error("Invalid request body.", status: 400)
            }
            let allowed: Set<String> = ["label", "unattended", "secure"]
            guard object.keys.allSatisfy({ allowed.contains($0) }) else {
                return .error("Invalid request body.", status: 400)
            }
            guard JSONObject.bool(object, "unattended") == true else {
                return .error("Invalid request body.", status: 400)
            }
            var secure = true
            if object["secure"] != nil {
                guard let flag = JSONObject.bool(object, "secure") else {
                    return .error("Invalid request body.", status: 400)
                }
                secure = flag
            }
            guard let label = object["label"] as? String else {
                return .error("Label is required.", status: 400)
            }
            switch await addUnattendedDevice(label: label, secure: secure) {
            case .success(let added):
                return (try? HostResponse.json(added.jsonPayload, status: 201, extraHeaders: [
                    "Referrer-Policy": "no-referrer"
                ])) ?? .error("Could not create the device.", status: 500)
            case .failure(let error):
                return .error(error.message, status: error.status, code: error.code)
            }
        }

        let parts = path.split(separator: "/").map(String.init)
        if parts.count == 5, parts[0] == "api", parts[1] == "access", parts[2] == "pending" {
            let identifier = parts[3]
            let action = parts[4]
            guard AccessValidation.isLowercaseHex(identifier, count: 64) else {
                return .error("Unknown approval request.", status: 404)
            }
            if action == "approve" {
                guard method == "POST" else { return .error("Method not allowed.", status: 405) }
                guard Self.isJSONContentType(contentType) else {
                    return .error("Expected a JSON request body.", status: 400)
                }
                guard !body.isEmpty, body.count <= Self.maxAdminBodyBytes,
                      let object = try? JSONObject.decode(body),
                      object.isEmpty else {
                    return .error("Invalid approval request.", status: 400)
                }
                switch await approveAccess(pendingID: identifier) {
                case .success(let device):
                    let payload: [String: Any] = ["ok": true, "deviceId": device.id]
                    return (try? HostResponse.json(payload)) ?? .error("Could not approve the request.", status: 500)
                case .failure(let error):
                    return .error(error.message, status: error.status, code: error.code)
                }
            }
            if action == "deny" {
                guard method == "POST" else { return .error("Method not allowed.", status: 405) }
                guard body.isEmpty || body.count <= Self.maxAdminBodyBytes else {
                    return .error("Invalid request body.", status: 400)
                }
                if !body.isEmpty, (try? JSONObject.decode(body)) == nil {
                    return .error("Invalid request body.", status: 400)
                }
                switch await denyAccess(pendingID: identifier) {
                case .success:
                    return (try? HostResponse.json(["ok": true])) ?? .error("Could not deny the request.", status: 500)
                case .failure(let error):
                    return .error(error.message, status: error.status, code: error.code)
                }
            }
            return .error("Unknown endpoint.", status: 404)
        }

        if parts.count == 5, parts[0] == "api", parts[1] == "access", parts[2] == "devices", parts[4] == "revoke" {
            guard method == "POST" else { return .error("Method not allowed.", status: 405) }
            return await revokeResponse(deviceID: parts[3])
        }
        if parts.count == 4, parts[0] == "api", parts[1] == "access", parts[2] == "devices" {
            guard method == "DELETE" else { return .error("Method not allowed.", status: 405) }
            return await revokeResponse(deviceID: parts[3])
        }
        if parts.count == 4, parts[0] == "api", parts[1] == "direct", parts[2] == "credentials" {
            guard method == "DELETE" else { return .error("Method not allowed.", status: 405) }
            return await revokeResponse(deviceID: parts[3])
        }
        return .error("Unknown endpoint.", status: 404)
    }

    private func revokeResponse(deviceID: String) async -> HostResponse {
        switch await revokeAccess(deviceID: deviceID) {
        case .success(let closed):
            return (try? HostResponse.json(["ok": true, "sessionsClosed": closed])) ?? .error("Could not revoke the device.", status: 500)
        case .failure(let error):
            return .error(error.message, status: error.status, code: error.code)
        }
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

    // MARK: - Failure/rate tracking

    private func failureKey(_ transport: AuthTransport, _ ip: String) -> String {
        "\(transport.rawValue):\(ip)"
    }

    func rateLimitRetryAfter(transport: AuthTransport, ip: String) -> Int? {
        let now = Date()
        let key = failureKey(transport, ip)
        let recent = (authFailures[key] ?? []).filter { now.timeIntervalSince($0) < Self.authWindowSeconds }
        authFailures[key] = recent.isEmpty ? nil : recent
        guard recent.count >= Self.authMaxFailures, let oldest = recent.first else { return nil }
        let remaining = Int(ceil(Self.authWindowSeconds - now.timeIntervalSince(oldest)))
        return max(1, min(Int(Self.authWindowSeconds), remaining))
    }

    func recordAuthFailure(transport: AuthTransport, ip: String) {
        let now = Date()
        if authFailures.count >= Self.authMaxTrackedPeers {
            for (key, stamps) in authFailures {
                let kept = stamps.filter { now.timeIntervalSince($0) < Self.authWindowSeconds }
                authFailures[key] = kept.isEmpty ? nil : kept
            }
            if authFailures.count >= Self.authMaxTrackedPeers,
               let oldest = authFailures.min(by: { ($0.value.last ?? .distantPast) < ($1.value.last ?? .distantPast) })?.key {
                authFailures.removeValue(forKey: oldest)
            }
        }
        let key = failureKey(transport, ip)
        var recent = (authFailures[key] ?? []).filter { now.timeIntervalSince($0) < Self.authWindowSeconds }
        recent.append(now)
        authFailures[key] = recent
    }

    func clearAuthFailures(transport: AuthTransport, ip: String) {
        authFailures.removeValue(forKey: failureKey(transport, ip))
    }

    func clearAuthFailures(transport: AuthTransport) {
        let prefix = "\(transport.rawValue):"
        authFailures = authFailures.filter { !$0.key.hasPrefix(prefix) }
    }

    private func rateLimitedResponse(
        retryAfter: Int,
        message: String = "Too many requests. Try again later.",
        clearCookie: Bool = false
    ) -> HostResponse {
        var extra = ["Retry-After": String(retryAfter)]
        if clearCookie { extra["Set-Cookie"] = DirectCookie.clear }
        return .error(message, status: 429, authRequired: true, extraHeaders: extra)
    }

    func clearAllAuthFailures() {
        authFailures.removeAll()
    }
}
