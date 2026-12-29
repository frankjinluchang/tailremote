import Foundation

extension HostHTTPServer {
    // MARK: - Direct Network (LAN / VPN) Handler

    /// Direct Network browser authentication is approval-only. The former
    /// shared token bootstrap endpoints (`/T/`, `/t/`, `?token=`, `/api/auth`),
    /// the `tr_direct` cookie, and their rate limiter are intentionally gone:
    /// those requests now fall through the normal approval gate.
    func httpResponseDirect(to request: HTTPRequest) async -> HostResponse {
        guard directConfig.enabled else {
            return .error("Direct Network is disabled.", status: 403)
        }
        let headers = request.headers
        guard headers["tailscale-funnel-request"] == nil,
              let host = headers["host"], !host.isEmpty else {
            return .error("Direct connection required.", status: 403)
        }

        // The Direct Network listener is HTTPS-only on LAN/VPN. Derive the
        // scheme from this known transport; never trust client-supplied
        // X-Forwarded-Proto or X-Forwarded-For headers.
        let origin = "https://" + host
        let peerIP = request.clientIP
        return await directApprovalResponse(
            to: request,
            host: host,
            origin: origin,
            peerIP: peerIP,
            store: accessStore
        )
    }
}
