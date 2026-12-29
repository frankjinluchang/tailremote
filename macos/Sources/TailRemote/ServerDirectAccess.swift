import Foundation

extension HostHTTPServer {
    /// Device-approval flow for the Direct Network (LAN / VPN) listener.
    ///
    /// Approval is the only Direct browser authentication. Former token
    /// surfaces (`tr_direct`, `/T/`, `/t/`, `?token=`, POST `/api/auth`) are
    /// not registered and fall through this normal gate. Direct identity is
    /// the socket peer address + User-Agent only.
    func directApprovalResponse(
        to request: HTTPRequest,
        host: String,
        origin: String,
        peerIP: String,
        store: HostAccessStore
    ) async -> HostResponse {
        let token = Self.deviceToken(from: request)
        let path = request.path

        // Loopback-owner enrollment routes are never served on Direct, and
        // the Serve self-enroll exchange is not available here. Reject before
        // any claim or pending state can be touched.
        if path == "/enroll" || path == "/api/enroll/arm" {
            return .error("Enrollment is only available on this host.", status: 403)
        }
        if path == "/api/enroll/exchange" {
            return .error("Self Tailscale Serve requests are not allowed.", status: 403)
        }
        if request.method == "GET" && path == HostAccessStore.claimPath {
            let state = await store.claim(token: token)
            return Self.claimResponse(state, hadCookie: token != nil)
        }
        if Self.isDirectApprovalAdminPath(path) {
            return .error("Local access required.", status: 403)
        }
        // Every state-changing request must prove same-origin intent before it
        // can reach authenticated handling. The origin is derived from the
        // HTTPS-only Direct listener, never from forwarded headers.
        if request.method != "GET" && request.method != "HEAD" {
            let actualOrigin = request.headers["origin"]
            if let actualOrigin, !actualOrigin.isEmpty,
               !originMatches(actualOrigin, expected: origin) {
                return .error("Open this action from TailRemote.", status: 403)
            }
        }

        let auth = await store.authenticate(token: token)
        switch auth {
        case .approved(let deviceID):
            return await response(
                to: request,
                local: false,
                direct: true,
                origin: origin,
                clientIP: peerIP,
                hostHeader: host,
                inlineStatus: true,
                deviceID: deviceID
            )
        case .pending:
            if Self.isDirectApprovalNavigation(request) {
                let identity = HostAccessIdentity.direct(
                    peerIP: peerIP,
                    userAgent: request.headers["user-agent"]
                )
                let start = await store.beginPending(identity: identity, token: token)
                return Self.waitingPageResponse(
                    start,
                    isHead: request.method == "HEAD",
                    staleCookie: false
                )
            }
            return Self.approvalRequiredResponse(clearCookie: false)
        case .stale:
            if Self.isDirectApprovalNavigation(request) {
                let identity = HostAccessIdentity.direct(
                    peerIP: peerIP,
                    userAgent: request.headers["user-agent"]
                )
                let start = await store.beginPending(identity: identity, token: token)
                return Self.waitingPageResponse(
                    start,
                    isHead: request.method == "HEAD",
                    staleCookie: true
                )
            }
            return Self.approvalRequiredResponse(clearCookie: true)
        case .none:
            if Self.isDirectApprovalNavigation(request) {
                let identity = HostAccessIdentity.direct(
                    peerIP: peerIP,
                    userAgent: request.headers["user-agent"]
                )
                let start = await store.beginPending(identity: identity, token: token)
                return Self.waitingPageResponse(
                    start,
                    isHead: request.method == "HEAD",
                    staleCookie: false
                )
            }
            return Self.approvalRequiredResponse(clearCookie: false)
        }
    }

    // MARK: - Request classification and cookies

    static func deviceToken(from request: HTTPRequest) -> String? {
        guard let cookieHeader = request.headers["cookie"] else { return nil }
        for part in cookieHeader.split(separator: ";") {
            let trimmed = part.trimmingCharacters(in: .whitespaces)
            guard let eq = trimmed.firstIndex(of: "=") else { continue }
            if String(trimmed[..<eq]) == HostAccessStore.deviceCookieName {
                return String(trimmed[trimmed.index(after: eq)...])
            }
        }
        return nil
    }

    static func isDirectApprovalNavigation(_ request: HTTPRequest) -> Bool {
        guard request.method == "GET" || request.method == "HEAD" else { return false }
        if request.path == "/" || request.path == "/index.html" || request.path.hasPrefix("/display/") {
            return true
        }
        if let accept = request.headers["accept"], accept.contains("text/html") {
            return true
        }
        return false
    }

    static func isDirectApprovalAdminPath(_ path: String) -> Bool {
        path == HostAccessStore.adminPrefix || path.hasPrefix(HostAccessStore.adminPrefix + "/")
    }

    // MARK: - Static responses

    static func approvalRequiredResponse(clearCookie: Bool) -> HostResponse {
        var extra: [String: String] = [:]
        if clearCookie {
            extra["Set-Cookie"] = HostAccessStore.clearDeviceCookieHeader
        }
        return .error(
            "Device approval required.",
            status: 401,
            authRequired: true,
            approvalRequired: true,
            extraHeaders: extra
        )
    }

    static func waitingPageResponse(
        _ start: HostAccessPendingStart,
        isHead: Bool,
        staleCookie: Bool
    ) -> HostResponse {
        switch start {
        case .reused(let code, _):
            return waitingPageResponse(code: code, isHead: isHead, setCookie: nil)
        case .created(let newToken, let code, _):
            return waitingPageResponse(
                code: code,
                isHead: isHead,
                setCookie: HostAccessStore.setDeviceCookieHeader(token: newToken)
            )
        case .rateLimited(let retryAfter):
            return rateLimitedPageResponse(
                retryAfter: max(1, Int(retryAfter.rounded(.up))),
                clearCookie: staleCookie
            )
        case .failed(let message):
            return .error(message, status: 500)
        }
    }

    static func waitingPageResponse(
        code: String,
        isHead: Bool,
        setCookie: String?
    ) -> HostResponse {
        var headers: [String: String] = [
            "content-type": "text/html; charset=utf-8",
            "cache-control": "no-store",
            "referrer-policy": "no-referrer",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "content-security-policy":
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'"
        ]
        if let setCookie {
            headers["set-cookie"] = setCookie
        }
        let html = waitingPageTemplate.replacingOccurrences(of: "__PAIRING_CODE__", with: code)
        return HostResponse(
            status: 200,
            headers: headers,
            body: isHead ? Data() : Data(html.utf8)
        )
    }

    static func rateLimitedPageResponse(retryAfter: Int, clearCookie: Bool) -> HostResponse {
        var headers: [String: String] = [
            "content-type": "text/html; charset=utf-8",
            "cache-control": "no-store",
            "referrer-policy": "no-referrer",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "retry-after": String(retryAfter)
        ]
        if clearCookie {
            headers["set-cookie"] = HostAccessStore.clearDeviceCookieHeader
        }
        return HostResponse(status: 429, headers: headers, body: Data(rateLimitedPage.utf8))
    }

    static func claimResponse(_ state: HostAccessClaimState, hadCookie: Bool) -> HostResponse {
        var status = 200
        var payload: [String: Any] = ["state": "missing"]
        var clearCookie = false
        switch state {
        case .approved:
            payload = ["state": "approved"]
        case .pending(let code, let expiresAt):
            payload = [
                "state": "pending",
                "code": code,
                "expiresAt": Int64(expiresAt.timeIntervalSince1970.rounded())
            ]
        case .denied:
            payload = ["state": "denied"]
            clearCookie = true
        case .expired:
            status = 404
            payload = ["state": "expired"]
            clearCookie = true
        case .missing:
            status = 404
            payload = ["state": "missing"]
            clearCookie = hadCookie
        }
        var extra: [String: String] = ["Referrer-Policy": "no-referrer"]
        if clearCookie {
            extra["Set-Cookie"] = HostAccessStore.clearDeviceCookieHeader
        }
        return (try? HostResponse.json(payload, status: status, extraHeaders: extra))
            ?? .error("Could not render device approval state.", status: 500)
    }

    private static let waitingPageTemplate = """
    <!doctype html>
    <html lang="en">
    <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>TailRemote - Device approval</title>
    <style>
    :root { color-scheme: light dark; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, sans-serif;
      background: #f6f6f8; color: #1d1d1f; display: flex; min-height: 100vh;
      align-items: center; justify-content: center; }
    main { width: min(420px, calc(100vw - 32px)); background: #fff; border-radius: 16px;
      padding: 28px; box-shadow: 0 10px 40px rgba(0,0,0,.12); text-align: center; }
    h1 { font-size: 20px; margin: 0 0 12px; }
    p { font-size: 14px; line-height: 1.5; color: #555; margin: 10px 0; }
    #pairing-code { display: inline-block; margin: 8px 0 14px; padding: 8px 16px;
      border-radius: 10px; background: #f0f1f4; font: 700 26px ui-monospace, monospace;
      letter-spacing: 4px; }
    #status { min-height: 20px; font-size: 13px; color: #777; }
    @media (prefers-color-scheme: dark) {
      body { background: #111113; color: #f5f5f7; }
      main { background: #1c1c1f; box-shadow: none; }
      p { color: #b6b6bb; }
      #pairing-code { background: #2a2a2e; }
      #status { color: #a1a1a6; }
    }
    </style>
    </head>
    <body>
    <main>
    <h1>Device approval required</h1>
    <p>Pairing code: <strong id="pairing-code">__PAIRING_CODE__</strong></p>
    <p>Open TailRemote Hub on the host Mac and approve this request from the Access tab.</p>
    <p id="status">Waiting for approval…</p>
    </main>
    <script>
    (function () {
      var status = document.getElementById('status');
      var code = document.getElementById('pairing-code');
      function poll() {
        fetch('/api/access/claim', { cache: 'no-store', credentials: 'same-origin' })
          .then(function (r) { return r.json(); })
          .then(function (j) {
            if (!j || !j.state) { return; }
            if (j.state === 'approved') {
              status.textContent = 'Approved. Loading…';
              window.location.reload();
              return;
            }
            if (j.state === 'denied') {
              status.textContent = 'Access denied. Reload this page to request access again.';
              return;
            }
            if (j.state === 'expired') {
              status.textContent = 'Approval session expired. Reload this page to request access again.';
              return;
            }
            if (j.state === 'missing') {
              status.textContent = 'Approval session expired. Reload this page to request access again.';
              return;
            }
            if (j.state === 'pending') {
              if (j.code && code) { code.textContent = j.code; }
              setTimeout(poll, 2000);
            }
          })
          .catch(function () {
            status.textContent = 'Waiting for the host…';
            setTimeout(poll, 3000);
          });
      }
      setTimeout(poll, 1500);
    })();
    </script>
    </body>
    </html>
    """

    private static let rateLimitedPage = """
    <!doctype html>
    <html lang="en">
    <head><meta charset="utf-8"><title>TailRemote - Device approval</title></head>
    <body><main><h1>Too many approval requests</h1>
    <p>Wait a minute, then reload this page.</p></main></body>
    </html>
    """
}
