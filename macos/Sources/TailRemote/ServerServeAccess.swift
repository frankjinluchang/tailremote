import Foundation

extension HostHTTPServer {
    // MARK: - Trusted-Serve gate

    /// Returns a terminal response for unapproved remote requests, or nil plus
    /// the approved device id for a request that should continue to normal
    /// routing. Local-key requests never reach this function.
    func serveAccessResponse(
        to request: HTTPRequest,
        origin: String,
        peerIP: String?,
        store: HostAccessStore
    ) async -> (response: HostResponse?, deviceID: String?) {
        let path = request.path
        let token = Self.deviceToken(from: request)

        if request.method == "GET" && path == HostAccessStore.claimPath {
            let state = await store.claim(token: token)
            return (Self.claimResponse(state, hadCookie: token != nil), nil)
        }
        if Self.isDirectApprovalAdminPath(path) {
            return (.error("Local access required.", status: 403), nil)
        }
        let auth = await store.authenticate(token: token)
        switch auth {
        case .approved(let deviceID):
            return (nil, deviceID)
        case .pending:
            if Self.isDirectApprovalNavigation(request) {
                let identity = Self.serveIdentity(request: request, peerIP: peerIP)
                let start = await store.beginPending(identity: identity, token: token)
                return (Self.waitingPageResponse(
                    start,
                    isHead: request.method == "HEAD",
                    staleCookie: false
                ), nil)
            }
            return (Self.approvalRequiredResponse(clearCookie: false), nil)
        case .stale:
            if Self.isDirectApprovalNavigation(request) {
                let identity = Self.serveIdentity(request: request, peerIP: peerIP)
                let start = await store.beginPending(identity: identity, token: token)
                return (Self.waitingPageResponse(
                    start,
                    isHead: request.method == "HEAD",
                    staleCookie: true
                ), nil)
            }
            return (Self.approvalRequiredResponse(clearCookie: true), nil)
        case .none:
            if Self.isDirectApprovalNavigation(request) {
                let identity = Self.serveIdentity(request: request, peerIP: peerIP)
                let start = await store.beginPending(identity: identity, token: token)
                return (Self.waitingPageResponse(
                    start,
                    isHead: request.method == "HEAD",
                    staleCookie: false
                ), nil)
            }
            return (Self.approvalRequiredResponse(clearCookie: false), nil)
        }
    }

    private static func serveIdentity(request: HTTPRequest, peerIP: String?) -> HostAccessIdentity {
        let headers = request.headers
        let peer = HostAccessStore.normalizePeerIP(peerIP)
        return HostAccessIdentity(
            login: headers["tailscale-user-login"] ?? "",
            name: headers["tailscale-user-name"] ?? "",
            peer: peer,
            ip: peer,
            userAgent: headers["user-agent"] ?? ""
        )
    }
}
