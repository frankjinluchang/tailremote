import Foundation

extension HostHTTPServer {
    static func isLocalEnrollPath(_ path: String) -> Bool {
        path == "/enroll" || path == "/api/enroll/arm"
    }

    // MARK: - Loopback-owner enrollment page and arm

    func handleLocalEnroll(
        _ request: HTTPRequest,
        store: HostAccessStore,
        boundPort: UInt16
    ) async -> HostResponse {
        switch request.path {
        case "/enroll":
            return await handleEnrollPage(request, store: store)
        case "/api/enroll/arm":
            return await handleEnrollArm(request, store: store, boundPort: boundPort)
        default:
            return .error("Not found.", status: 404)
        }
    }

    private func handleEnrollPage(
        _ request: HTTPRequest,
        store: HostAccessStore
    ) async -> HostResponse {
        guard request.method == "GET" else {
            return .error("Method not allowed.", status: 405)
        }
        guard let serveOrigin = serveOrigin, serveAvailable else {
            return enrollHTMLResponse(
                html: Self.enrollUnavailablePage,
                csp: "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
            )
        }
        let mode = await store.selfEnrollPageMode()
        let heading = "Use this browser on this host"
        let message: String
        let showButton: Bool
        switch mode {
        case .ready:
            message = "Approve this browser once to open the host's Tailscale Serve URL. "
                + "This works only for a browser on this host running as your user."
            showButton = true
        case .armed:
            message = "An enrollment is already in progress. Finish it in the browser that "
                + "opened this page, or start again from the TailRemote Hub."
            showButton = false
        case .idle:
            message = "No enrollment is in progress. Open the TailRemote Hub on this host, "
                + "go to the Access tab, and choose Use this browser."
            showButton = false
        }
        let html = Self.renderEnrollPage(
            serveOrigin: serveOrigin,
            heading: heading,
            message: message,
            showButton: showButton
        )
        let csp: String
        if showButton {
            csp = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                + "connect-src 'self'; form-action \(serveOrigin); frame-ancestors 'none'; base-uri 'none'"
        } else {
            csp = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
        }
        return enrollHTMLResponse(html: html, csp: csp)
    }

    private func enrollHTMLResponse(html: String, csp: String) -> HostResponse {
        HostResponse(
            status: 200,
            type: "text/html; charset=utf-8",
            body: Data(html.utf8),
            extraHeaders: [
                "Content-Security-Policy": csp,
                "Referrer-Policy": "no-referrer"
            ]
        )
    }

    private func handleEnrollArm(
        _ request: HTTPRequest,
        store: HostAccessStore,
        boundPort: UInt16
    ) async -> HostResponse {
        guard request.method == "POST" else {
            return .error("Method not allowed.", status: 405)
        }
        let loopbackOrigin = "http://127.0.0.1:\(boundPort)"
        guard originMatches(request.headers["origin"], expected: loopbackOrigin) else {
            return .error("Enrollment requires this host's browser.", status: 403)
        }
        guard request.headers["x-tailremote-bootstrap"] == "1" else {
            return .error("Enrollment requires this host's browser.", status: 403)
        }
        guard Self.contentType(request.headers["content-type"], is: "application/json") else {
            return .error("Expected JSON enrollment body.", status: 400)
        }
        let body: Data
        do {
            body = try await request.readBodyData(maxBytes: 1024)
        } catch {
            return .error("Expected JSON enrollment body.", status: 400)
        }
        guard !body.isEmpty,
              let object = try? JSONObject.decode(body) else {
            return .error("Expected JSON enrollment body.", status: 400)
        }
        let challenge = object["challenge"] as? String ?? ""
        switch await store.armSelfEnroll(challenge: challenge) {
        case .success(let arm):
            do {
                return try .json([
                    "id": arm.id,
                    "expiresAt": HostAccessTimestamp.epoch(arm.expiresAt)
                ])
            } catch {
                return .error("Could not arm enrollment.", status: 500)
            }
        case .failure(let error):
            return .error(error.message, status: error.status)
        }
    }

    // MARK: - Trusted-Serve gate

    /// Returns a terminal response for self-source and unapproved remote
    /// requests, or nil plus the approved device id for a remote request that
    /// should continue to normal routing. Local-key requests never reach this
    /// function.
    func serveAccessResponse(
        to request: HTTPRequest,
        origin: String,
        loopbackOrigin: String,
        selfSource: Bool,
        peerIP: String?,
        store: HostAccessStore
    ) async -> (response: HostResponse?, deviceID: String?) {
        let path = request.path
        let token = Self.deviceToken(from: request)

        if selfSource {
            if request.method == "POST" && path == "/api/enroll/exchange" {
                let exchangeResponse = await handleServeSelfEnrollExchange(
                    request,
                    origin: origin,
                    loopbackOrigin: loopbackOrigin,
                    peerIP: peerIP,
                    store: store
                )
                return (exchangeResponse, nil)
            }
            if path == HostAccessStore.claimPath {
                return (.error("Self Tailscale Serve requests are not allowed.", status: 403), nil)
            }
            let auth = await store.authenticate(token: token)
            if case .approved(let deviceID) = auth {
                return (nil, deviceID)
            }
            return (.error("Self Tailscale Serve requests are not allowed.", status: 403), nil)
        }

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

    private func handleServeSelfEnrollExchange(
        _ request: HTTPRequest,
        origin: String,
        loopbackOrigin: String,
        peerIP: String?,
        store: HostAccessStore
    ) async -> HostResponse {
        guard request.method == "POST" else {
            return .error("Method not allowed.", status: 405)
        }
        guard let serveOrigin = HostAccessSelfSource.validServeOrigin(origin) else {
            return .error("Self Tailscale Serve requests are not allowed.", status: 403)
        }
        let actualOrigin = request.headers["origin"]
        guard originMatches(actualOrigin, expected: serveOrigin) ||
            originMatches(actualOrigin, expected: loopbackOrigin) else {
            return .error("Open this action from TailRemote.", status: 403)
        }

        var body = Data()
        var parsed = false
        if let contentType = request.headers["content-type"],
           Self.contentType(contentType, is: "application/x-www-form-urlencoded") ||
            Self.contentType(request.headers["content-type"], is: "application/json") {
            do {
                body = try await request.readBodyData(maxBytes: 2048)
                parsed = true
            } catch {
                parsed = false
            }
        }

        var id = ""
        var verifier = ""
        if parsed {
            if Self.contentType(request.headers["content-type"], is: "application/json") {
                if let object = try? JSONObject.decode(body) {
                    id = object["id"] as? String ?? ""
                    verifier = object["verifier"] as? String ?? ""
                }
            } else if let text = String(data: body, encoding: .utf8) {
                let parsedID = Self.formField(text, name: "id")
                let parsedVerifier = Self.formField(text, name: "verifier")
                if let parsedID, let parsedVerifier {
                    id = parsedID
                    verifier = parsedVerifier
                }
            }
        }

        // Malformed input is still an exchange attempt: the store validates
        // id/verifier shape, counts the attempt against the shared invalid
        // bucket, and returns the generic failure without creating a cookie
        // or a pending request.
        switch await store.exchangeSelfEnroll(
            id: id,
            verifier: verifier,
            userAgent: request.headers["user-agent"] ?? "",
            peerIP: peerIP ?? ""
        ) {
        case .success(let token):
            return HostResponse(
                status: 302,
                headers: [
                    "location": "/",
                    "cache-control": "no-store",
                    "referrer-policy": "no-referrer",
                    "x-frame-options": "DENY",
                    "x-content-type-options": "nosniff",
                    "set-cookie": HostAccessStore.setDeviceCookieHeader(token: token)
                ]
            )
        case .failure(let error):
            return .error(error.message, status: error.status)
        }
    }

    private static func contentType(_ raw: String?, is prefix: String) -> Bool {
        guard let raw, !raw.isEmpty else { return false }
        let lower = raw.lowercased()
        guard lower.hasPrefix(prefix) else { return false }
        if lower.count == prefix.count { return true }
        let next = lower[lower.index(lower.startIndex, offsetBy: prefix.count)]
        return next == ";" || next == " " || next == "\t"
    }

    private static func formField(_ body: String, name: String) -> String? {
        var found: String?
        for pair in body.split(separator: "&", omittingEmptySubsequences: true) {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let key = parts.first,
                  String(key).removingPercentEncoding == name else { continue }
            let raw = parts.count > 1 ? String(parts[1]) : ""
            guard let value = raw.removingPercentEncoding else { return nil }
            if found != nil { return nil }
            found = value
        }
        return found
    }

    // MARK: - Enrollment HTML

    private static func renderEnrollPage(
        serveOrigin: String,
        heading: String,
        message: String,
        showButton: Bool
    ) -> String {
        var controls = ""
        if showButton {
            let action = serveOrigin + "/api/enroll/exchange"
            controls = """
            <form id="enroll-form" method="post" action="\(action)" autocomplete="off">
            <input type="hidden" name="id" id="enroll-id">
            <input type="hidden" name="verifier" id="enroll-verifier">
            <button type="button" id="enroll-go">Approve this browser</button>
            </form>
            <p id="note"></p>
            <script>(function(){
            var go=document.getElementById('enroll-go');
            var note=document.getElementById('note');
            var form=document.getElementById('enroll-form');
            if(!go||!note||!form){return;}
            function hex(buf){var s='';for(var i=0;i<buf.length;i++){
            var h=buf[i].toString(16);s+=(h.length<2?'0':'')+h;}return s;}
            go.addEventListener('click',function(){
            if(go.disabled)return;go.disabled=true;note.textContent='Confirming...';
            var b=new Uint8Array(32);crypto.getRandomValues(b);
            var verifier=hex(b);
            crypto.subtle.digest('SHA-256',new TextEncoder().encode(verifier)).then(function(d){
            var challenge=hex(new Uint8Array(d));
            return fetch('/api/enroll/arm',{method:'POST',cache:'no-store',
            credentials:'same-origin',
            headers:{'Content-Type':'application/json','X-TailRemote-Bootstrap':'1'},
            body:JSON.stringify({challenge:challenge})});
            }).then(function(r){if(!r.ok)throw new Error('arm');return r.json();})
            .then(function(j){if(!j||!j.id)throw new Error('id');
            document.getElementById('enroll-id').value=j.id;
            document.getElementById('enroll-verifier').value=verifier;
            form.submit();
            }).catch(function(){go.disabled=false;
            note.textContent='Enrollment failed or expired. Start again from the TailRemote Hub.';});
            });
            })();</script>
            """
        }
        return """
        <!doctype html>
        <html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>TailRemote - Use this browser</title>
        <style>
        body{font-family:system-ui,sans-serif;background:#111;color:#eee;margin:0;padding:32px;}
        main{max-width:560px;margin:0 auto;}
        h1{font-size:20px;margin:0 0 12px;}
        p{font-size:14px;line-height:1.5;color:#bbb;}
        button{background:#2f6fed;color:#fff;border:0;border-radius:8px;padding:10px 16px;
        font-size:14px;cursor:pointer;}
        button[disabled]{background:#444;color:#999;cursor:default;}
        #note{min-height:20px;color:#e0a030;font-size:13px;}
        </style></head><body><main>
        <h1>\(heading)</h1><p>\(message)</p>\(controls)
        </main></body></html>
        """
    }

    private static let enrollUnavailablePage = """
    <!doctype html>
    <html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>TailRemote - Use this browser</title>
    <style>
    body{font-family:system-ui,sans-serif;background:#111;color:#eee;margin:0;padding:32px;}
    main{max-width:560px;margin:0 auto;}
    h1{font-size:20px;margin:0 0 12px;}
    p{font-size:14px;line-height:1.5;color:#bbb;}
    </style></head><body><main>
    <h1>Use this browser on this host</h1>
    <p>Tailscale Serve is not available on this host. Connect Tailscale and try again
    from the TailRemote Hub Access tab.</p>
    </main></body></html>
    """
}
