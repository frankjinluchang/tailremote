"""Browser approval flow checks in headless Chrome.

The viewer never submits a pairing code: it requests approval, shows the
display-only code from the host, polls pair-result, and connects after the
host approves. The mock host exposes the design-approval HTTP contract.
"""

import base64
import hashlib
import json
import os
import socket
import ssl
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import CheckResult
from .cdp import CDPClient
from .web_harness import Diagnostics, SmokeHTTPHandler


def certificate_spki(cert: bytes) -> bytes:
    def tlv(offset: int) -> tuple[int, int]:
        length = cert[offset + 1]
        start = offset + 2
        if length & 0x80:
            count = length & 0x7f
            length = int.from_bytes(cert[start:start + count], "big")
            start += count
        return start, start + length

    tbs, _ = tlv(0)
    field, end = tlv(tbs)
    if cert[field] == 0xa0:  # explicit version
        _, field = tlv(field)
    for _ in range(5):  # serialNumber, signature, issuer, validity, subject
        _, field = tlv(field)
    _, stop = tlv(field)
    if cert[field] != 0x30 or stop > end:
        raise ValueError("Invalid SubjectPublicKeyInfo")
    return cert[field:stop]


def tls_host_key(origin: str) -> str:
    url = urlsplit(origin)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((url.hostname, url.port or 443), timeout=8) as conn:
        with context.wrap_socket(conn, server_hostname=url.hostname) as tls:
            cert = tls.getpeercert(binary_form=True)
    spki = certificate_spki(cert)
    return base64.urlsafe_b64encode(hashlib.sha256(spki).digest()).decode().rstrip("=")


def verify_direct_auth(cdp: CDPClient, session: str, origin: str, timeout: float) -> CheckResult:
    """Verify Direct TLS SPKI + approval-only auth-info (no code login)."""
    key = tls_host_key(origin)
    deadline = time.monotonic() + timeout
    while not (info := cdp.evaluate("window.__smoke.authInfo", session)):
        if time.monotonic() >= deadline:
            raise RuntimeError("Missing HTTP GET /api/auth-info")
        time.sleep(.05)
    if not isinstance(info.get("deviceId"), str) or not info["deviceId"].strip():
        raise RuntimeError("Missing Direct deviceId")
    methods = info.get("methods")
    if not isinstance(methods, list) or "approval" not in methods or "code" in methods:
        raise RuntimeError(f"Unexpected auth-info methods: {methods!r}")
    if "hostKey" in info and info.get("hostKey") != key:
        raise RuntimeError("TLS SPKI mismatch in HTTP auth-info")
    if "credential" in info:
        raise RuntimeError("credential exposed in HTTP auth-info")
    session_cookie = None
    cookies = []
    while time.monotonic() < deadline:
        cookies = cdp.call("Network.getCookies", {"urls": [origin]}, session_id=session)["cookies"]
        session_cookie = next((c for c in cookies if c["name"] == "tr_sess" and c["value"]), None)
        if session_cookie:
            break
        time.sleep(.1)
    if not session_cookie or not session_cookie.get("httpOnly") or not session_cookie.get("secure"):
        raise RuntimeError(f"Expected HttpOnly Secure tr_sess after approval: {cookies!r}")
    return CheckResult("1a. Direct", True, f"{origin}, TLS 1.2 SPKI matches hostKey, approval flow, Secure tr_sess, no code login")


class AuthSmokeHTTPHandler(SmokeHTTPHandler):
    auth_active = False
    info_methods = ["approval", "credential"]
    requests = []
    request_statuses = []
    results = []
    polls = []
    pair_requests = 0
    code = "KLMNOP"
    expires_in = 60
    request_retry_after = "1"
    result_retry_after = "1"
    auth_requests = []
    i18n_requests = []
    accepted = threading.Event()
    poll_gate = threading.Event()
    poll_seen = threading.Event()

    def end_headers(self):
        if getattr(self, "issue_cookie", False):
            self.send_header("Set-Cookie", "tr_sess=accepted; Path=/; HttpOnly; SameSite=Strict")
        if getattr(self, "retry_after", None):
            self.send_header("Retry-After", str(self.retry_after))
        super().end_headers()

    def do_GET(self):
        # Locale packs are ordinary static assets served from the staged web
        # root, so let the base handler serve them instead of special-casing.
        if urlsplit(self.path).path.startswith("/i18n/"):
            type(self).i18n_requests.append(self.path)
        if self.path == "/api/auth-info":
            return self._send_json({
                "deviceId": "desktop",
                "hostKey": "key",
                "methods": list(self.info_methods),
            })
        if self.path == "/api/status":
            cookie = self.headers.get("Cookie", "")
            if self.auth_active and "tr_sess=accepted" not in cookie:
                return self._send_json({
                    "error": "Authentication required.",
                    "authRequired": True,
                    "approvalRequired": True,
                }, 401)
            if self.auth_active:
                self.accepted.set()
        super().do_GET()

    def do_POST(self):
        self.issue_cookie = False
        self.retry_after = None
        if self.path == "/api/pair-request":
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.requests.append(body)
            type(self).pair_requests += 1
            status = self.request_statuses.pop(0) if self.request_statuses else 202
            if status == 202:
                try:
                    return self._send_json({
                        "request": "handle",
                        "expiresIn": self.expires_in,
                        "code": self.code,
                    }, 202)
                except (BrokenPipeError, ConnectionResetError):
                    return
            if status in (429, 409):
                self.retry_after = self.request_retry_after
                return self._send_json({"error": "Too many requests."}, status)
            if status == 403:
                return self._send_json({"error": "Denied.", "denied": True}, 403)
            return self._send_json({"error": "Bad request."}, status)
        if self.path == "/api/pair-result":
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert body == {"request": "handle"}, body
            self.polls.append(time.monotonic())
            self.poll_seen.set()
            self.poll_gate.wait(10)
            status = self.results.pop(0) if self.results else 202
            try:
                if status == 200:
                    self.issue_cookie = True
                    return self._send_json({"ok": True, "scope": "once"})
                if status == 202:
                    return self._send_json({"status": "pending"}, 202)
                if status == 429:
                    self.retry_after = self.result_retry_after
                    return self._send_json({"error": "Too many requests."}, 429)
                if status == 403:
                    return self._send_json({"error": "Denied.", "denied": True}, 403)
                if status == 410:
                    return self._send_json({"error": "Expired."}, 410)
                return self._send_json({"error": "Failure."}, status)
            except (BrokenPipeError, ConnectionResetError):
                return
        if self.path == "/api/auth":
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.auth_requests.append(body)
            return self._send_json({"error": "Unsupported."}, 400)
        if self.path == "/api/status":
            cookie = self.headers.get("Cookie", "")
            if self.auth_active and "tr_sess=accepted" not in cookie:
                return self._send_json({
                    "error": "Authentication required.",
                    "authRequired": True,
                    "approvalRequired": True,
                }, 401)
            if self.auth_active:
                self.accepted.set()
        super().do_POST()


def run_auth_checks(ws_url, url, handler):
    saved_status = handler.status_state
    handler.status_state = dict(saved_status, displays=[], codecs=["H264"], platform="macos")
    handler.auth_active = True
    handler.poll_gate.set()
    handler.accepted.clear()
    handler.requests = []
    handler.request_statuses = []
    handler.results = []
    handler.polls = []
    handler.pair_requests = 0
    handler.auth_requests = []
    handler.i18n_requests = []
    handler.info_methods = ["approval", "credential"]
    handler.code = "KLMNOP"
    handler.expires_in = 60
    handler.request_retry_after = "1"
    handler.result_retry_after = "1"
    handler.poll_seen.clear()

    cdp = CDPClient(ws_url, timeout=15, handshake_timeout=15)
    target = cdp.call("Target.createTarget", {"url": "about:blank"})["targetId"]
    session = cdp.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
    cdp.call("Page.enable", session_id=session)
    diag = Diagnostics()
    network_requests = []

    def on_event(method, params):
        diag.handle_event(method, params)
        if method == "Network.requestWillBeSent":
            request_url = str((params.get("request") or {}).get("url") or "")
            if request_url:
                network_requests.append(request_url)

    cdp.on_event(on_event)
    cdp.call("Runtime.enable", session_id=session)
    cdp.call("Network.enable", session_id=session)

    def js(expression):
        return cdp.evaluate(expression, session)

    def wait_js(expression, message, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if js(expression):
                return
            time.sleep(.03)
        raise AssertionError(f"Auth check timeout: {message}: {expression}")

    def wait_py(predicate, message, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(.03)
        raise AssertionError(f"Auth check timeout: {message}")

    def configure(*, request_statuses=None, results=None, expires_in=60,
                  code="KLMNOP", info_methods=None, request_retry_after="1",
                  result_retry_after="1", poll_gate=True):
        handler.request_statuses = list(request_statuses or [])
        handler.results = list(results or [])
        handler.expires_in = expires_in
        handler.code = code
        handler.info_methods = ["approval", "credential"] if info_methods is None else list(info_methods)
        handler.request_retry_after = request_retry_after
        handler.result_retry_after = result_retry_after
        if poll_gate:
            handler.poll_gate.set()
        else:
            handler.poll_gate.clear()
        handler.accepted.clear()

    def capture(name):
        folder = os.environ.get("WEB_SMOKE_SCREEN_DIR")
        if folder:
            path = Path(folder)
            path.mkdir(parents=True, exist_ok=True)
            data = cdp.call("Page.captureScreenshot", {"format": "png"}, session_id=session)["data"]
            (path / (name + ".png")).write_bytes(base64.b64decode(data))

    def open_auth(wait_pair=True, query="?id=host&k=key&token=old&keep=1#test"):
        before = handler.pair_requests
        cdp.call("Network.deleteCookies", {"name": "tr_sess", "url": url}, session_id=session)
        cdp.call("Page.navigate", {"url": url + query}, session_id=session)
        wait_js("document.getElementById('authForm')?.hidden === false", "auth form did not open")
        if wait_pair:
            wait_py(lambda: handler.pair_requests > before, "pair-request was not sent")

    def blank_page():
        cdp.call("Page.navigate", {"url": "about:blank"}, session_id=session)
        wait_js("document.readyState === 'complete'", "about:blank did not load")

    def waiting(code="KLMNOP"):
        wait_js(
            "document.getElementById('approvalStatus').textContent === 'Waiting for host approval…'"
            f" && document.getElementById('approvalCode').textContent === {json.dumps(code)}"
            " && !document.getElementById('approvalCodeWrap').hidden"
            " && !document.getElementById('approvalStatus').hidden",
            "waiting approval panel with code",
        )

    def error_text(expected, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if js(
                "!document.getElementById('authError').hidden"
                f" && document.getElementById('authError').textContent === {json.dumps(expected)}"
            ):
                return
            time.sleep(.03)
        raise AssertionError(
            f"Auth error text timeout: expected {expected!r}, got "
            f"{js('({hidden: document.getElementById(\"authError\").hidden, text: document.getElementById(\"authError\").textContent})')!r}"
        )

    def screen(name, width=1280, height=800):
        cdp.call("Emulation.setDeviceMetricsOverride", {
            "width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 500,
        }, session_id=session)
        cdp.call("Emulation.setEmulatedMedia", {"features": [
            {"name": "prefers-color-scheme", "value": "dark"},
            {"name": "prefers-reduced-motion", "value": "reduce"},
        ]}, session_id=session)
        js("document.fonts.ready.then(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))))")
        assert js("""(() => {
          const card = document.querySelector('.connectionCard').getBoundingClientRect();
          const code = document.getElementById('approvalCode').getBoundingClientRect();
          const cancel = document.getElementById('approvalCancel').getBoundingClientRect();
          return card.x >= 0 && card.right <= innerWidth && card.bottom <= innerHeight &&
            code.width >= 120 && code.height >= 44 && code.x >= card.x && code.right <= card.right &&
            cancel.width >= 44 && cancel.right <= card.right && cancel.bottom <= card.bottom;
        })()"""), f"Approval panel layout failed on {name}"
        assert js("""(() => {
          const form = document.getElementById('authForm');
          const design = document.querySelector('.connectionCard');
          return getComputedStyle(design).borderColor === 'rgba(255, 255, 255, 0.16)' &&
            form.querySelectorAll('input').length === 0;
        })()"""), f"Approval panel design failed on {name}"
        capture(name)

    try:
        # 1) Waiting panel: display-only code, no code inputs, legacy query stripped, polling.
        configure()
        open_auth()
        assert js("location.search === '?keep=1' && location.hash === '#test'"), "Legacy query/hash not preserved correctly"
        assert js("""(() => {
          const form = document.getElementById('authForm');
          return form.querySelectorAll('input').length === 0 &&
            !document.getElementById('authToken') &&
            !document.getElementById('authDigit2') &&
            !document.querySelector('.authCode') &&
            !form.querySelector('button[type=submit]');
        })()"""), "Code entry inputs or submit button returned to the approval form"
        waiting()
        assert js("""(() => {
          const title = document.getElementById('connectionTitle');
          return title.textContent === 'Host approval required' &&
            document.getElementById('approvalPanel').checkVisibility() &&
            document.getElementById('approvalInstructions').checkVisibility() &&
            document.getElementById('approvalCancel').checkVisibility() &&
            !document.getElementById('approvalRetry').checkVisibility() &&
            document.getElementById('authError').hidden;
        })()"""), "Waiting panel visibility/title mismatch"
        assert handler.requests and handler.requests[-1].get("platform") == "web"
        assert handler.requests[-1].get("name", "").startswith(("Chrome", "Chromium", "Edge", "Safari", "Firefox", "Web Viewer"))
        wait_py(lambda: len(handler.polls) >= 1, "pair-result poll did not start")
        screen("approval-desktop")
        screen("approval-mobile", 390, 844)
        cdp.call("Emulation.clearDeviceMetricsOverride", session_id=session)

        # 2) Language change refreshes status and static labels without resubmitting.
        # No test base override: the default host-relative /i18n must be used.
        assert js("typeof window.__TAILREMOTE_I18N_BASE__ === 'undefined'"), (
            "test must exercise the default host-relative i18n base"
        )
        assert js("Object.defineProperty(navigator, 'languages', {configurable: true, value: ['zh-Hans']});"
                  "dispatchEvent(new Event('languagechange')); true"), "could not switch browser languages"
        wait_js(
            "document.getElementById('approvalStatus').textContent === '正在等待主机批准…'"
            " && document.getElementById('approvalInstructions').textContent.includes('TailRemote')",
            "approval status did not localize to zh-Hans",
        )
        wait_py(
            lambda: any(path.startswith("/i18n/zh-Hans.json") for path in handler.i18n_requests),
            "locale pack was not fetched from the host",
        )
        origin = url.rstrip("/")
        external = [
            request_url
            for request_url in network_requests
            if not (
                request_url == origin
                or request_url.startswith(origin + "/")
                or request_url.startswith(("about:", "data:", "blob:", "chrome:", "chrome-extension:", "devtools:"))
            )
        ]
        assert not external, f"viewer requested external web resources: {external}"
        capture("approval-zh")
        assert js("delete navigator.languages; dispatchEvent(new Event('languagechange'))")
        wait_js(
            "document.getElementById('approvalStatus').textContent === 'Waiting for host approval…'",
            "approval status did not return to English",
        )

        # 3) Cancel stops polling and reconnect starts a new request; then approve.
        polls_before = len(handler.polls)
        js("document.getElementById('approvalCancel').click(); true")
        wait_js(
            "document.getElementById('authForm').hidden && document.getElementById('reconnect').checkVisibility()",
            "cancel did not return to failed connection with reconnect",
        )
        time.sleep(1.5)
        assert len(handler.polls) == polls_before, "Cancel kept polling pair-result"
        configure(request_statuses=[], poll_gate=False)
        polls_before = len(handler.polls)
        pair_before = handler.pair_requests
        js("document.getElementById('reconnect').click(); true")
        wait_js("document.getElementById('authForm')?.hidden === false", "reconnect did not reopen approval")
        wait_py(lambda: handler.pair_requests == pair_before + 1, "reconnect did not request approval")
        waiting()
        wait_py(lambda: len(handler.polls) > polls_before, "reconnect poll did not start")
        # Release the in-flight poll as an approval and confirm the session cookie + status.
        handler.results = [200]
        handler.poll_gate.set()
        assert handler.accepted.wait(5), "approved browser did not authenticate /api/status"
        wait_js(
            "document.getElementById('authForm').hidden && !document.getElementById('connection').hidden",
            "approved session did not leave the approval panel",
        )
        cookies = cdp.call("Network.getCookies", {"urls": [url]}, session_id=session)["cookies"]
        sess = next((c for c in cookies if c["name"] == "tr_sess"), None)
        assert sess and sess["value"] == "accepted" and sess["httpOnly"] and sess.get("sameSite") == "Strict", cookies
        assert not handler.auth_requests, handler.auth_requests

        # 4) Pair-result 403: denied state, no further polling, retry starts a new request.
        blank_page()
        configure(results=[403], poll_gate=True)
        open_auth()
        error_text("The host denied access. Ask the host to approve a new request.")
        wait_js(
            "document.getElementById('approvalRetry').checkVisibility()"
            " && document.getElementById('approvalCodeWrap').hidden"
            " && document.getElementById('approvalInstructions').hidden",
            "denied state controls mismatch",
        )
        polls_after_deny = len(handler.polls)
        time.sleep(1.5)
        assert len(handler.polls) == polls_after_deny, "Polling continued after denial"
        pair_before = handler.pair_requests
        configure(results=[], poll_gate=True)
        js("document.getElementById('approvalRetry').click(); true")
        wait_py(lambda: handler.pair_requests == pair_before + 1, "retry after denial did not request approval")
        waiting()
        assert js("document.getElementById('authError').hidden")
        capture("approval-denied-retry")

        # 5) Pair-result 410: expired state allows retry.
        blank_page()
        configure(results=[410], poll_gate=True)
        open_auth()
        error_text("This approval request expired. Try connecting again.")
        wait_js("document.getElementById('approvalRetry').checkVisibility()", "expired state missing retry")
        pair_before = handler.pair_requests
        configure(results=[], poll_gate=True)
        js("document.getElementById('approvalRetry').click(); true")
        wait_py(lambda: handler.pair_requests == pair_before + 1, "retry after expiry did not request approval")
        waiting()

        # 6) Pair-result 429: surfaces limit message, keeps code, backs off >= 2.4s.
        blank_page()
        configure(results=[429, 202], poll_gate=True, result_retry_after="1")
        polls_before = len(handler.polls)
        open_auth()
        wait_py(lambda: len(handler.polls) >= polls_before + 1, "pair-result 429 was not polled")
        error_text("Too many approval requests. Wait a moment and try again.")
        assert js("!document.getElementById('approvalCodeWrap').hidden && document.getElementById('approvalCancel').checkVisibility()"), "429 lost pending code/cancel"
        wait_py(lambda: len(handler.polls) >= polls_before + 2, "429 backoff did not poll again", timeout=8)
        elapsed = handler.polls[-1] - handler.polls[-2]
        assert elapsed >= 2.3, f"Pair-result 429 backoff was only {elapsed:.2f}s"
        wait_js("document.getElementById('authError').hidden && document.getElementById('approvalStatus').textContent === 'Waiting for host approval…'", "202 after 429 did not restore waiting state")

        # 7) Pair-request 429: retries after Retry-After, then accepts; exhausted attempts stop.
        blank_page()
        configure(request_statuses=[429, 202], poll_gate=True, request_retry_after="1")
        pair_before = handler.pair_requests
        open_auth(wait_pair=True)
        wait_py(lambda: handler.pair_requests >= pair_before + 2, "pair-request 429 did not retry", timeout=8)
        waiting()
        assert handler.requests[-1].get("platform") == "web"

        blank_page()
        configure(request_statuses=[429, 429, 429, 429], poll_gate=True, request_retry_after="0")
        pair_before = handler.pair_requests
        open_auth(wait_pair=True)
        error_text("Too many attempts. Wait a minute and try again.")
        wait_js("document.getElementById('approvalRetry').checkVisibility()", "exhausted pair-request missing retry")
        assert handler.pair_requests >= pair_before + 4, handler.pair_requests

        # 8) Pair-request 403: denied message, no polling.
        blank_page()
        configure(request_statuses=[403], poll_gate=True)
        poll_before = len(handler.polls)
        open_auth()
        error_text("The host denied access. Ask the host to approve a new request.")
        time.sleep(.5)
        assert len(handler.polls) == poll_before, "Pair-request denial still polled pair-result"

        # 9) Host without the approval method: unsupported message, no pair-request.
        blank_page()
        configure(info_methods=["credential"], poll_gate=True)
        pair_before = handler.pair_requests
        open_auth(wait_pair=False)
        error_text("This viewer cannot request approval. Ask the host to approve this browser from the TailRemote Access view.")
        assert handler.pair_requests == pair_before, "Unsupported host still sent pair-request"

        # 10) Client-side expiry stops polling and shows conn.approvalExpired.
        blank_page()
        configure(expires_in=1, poll_gate=True)
        open_auth()
        waiting()
        error_text("This approval request expired. Try connecting again.", timeout=8)
        polls_expired = len(handler.polls)
        time.sleep(1.5)
        assert len(handler.polls) == polls_expired, "Polling continued after client-side expiry"

        # 11) pageshow(persisted) reconnects through approval again.
        handler.auth_active = False
        configure(poll_gate=True)
        pair_before = handler.pair_requests
        assert js("""(() => {
          dispatchEvent(new PopStateEvent('popstate'));
          return new Promise(r => setTimeout(() => r(true), 50));
        })()""")
        wait_js("document.getElementById('authForm').hidden", "authenticated status did not load after popstate")
        handler.auth_active = True
        js("dispatchEvent(new PageTransitionEvent('pageshow', {persisted: true})); true")
        wait_py(lambda: handler.pair_requests == pair_before + 1, "pageshow(persisted) did not request approval")
        wait_js("document.getElementById('authForm')?.hidden === false", "pageshow did not show approval")

        with diag.lock:
            allowed = (
                f"HTTP 401 {url}api/status",
                f"HTTP 403 {url}api/pair-request",
                f"HTTP 403 {url}api/pair-result",
                f"HTTP 410 {url}api/pair-result",
                f"HTTP 429 {url}api/pair-request",
                f"HTTP 429 {url}api/pair-result",
            )
            unexpected = [error for error in diag.http_errors if error not in allowed]
            assert not (diag.console_errors or diag.page_errors or unexpected), (
                diag.console_errors, diag.page_errors, unexpected)
        assert not handler.auth_requests, f"Viewer submitted a code/auth request: {handler.auth_requests}"
        print(
            "web_smoke.py: approval waiting/code display, no code inputs, language, cancel/reconnect, "
            "approval cookie, denied, expired, 429 backoff, bounded retries, unsupported, "
            "client expiry, pageshow reconnect, layout PASS"
        )
    finally:
        handler.poll_gate.set()
        handler.poll_gate.clear()
        handler.status_state = saved_status
        handler.auth_active = False
        cdp.call("Target.closeTarget", {"targetId": target})
        cdp.close()
