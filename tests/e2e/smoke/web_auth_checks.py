"""Approval-only browser auth checks in headless Chrome."""

import json
import time
import urllib.parse

from .cdp import CDPClient
from .web_harness import Diagnostics, SmokeHTTPHandler

LEGACY_TOKEN = '0123456789abcdef' * 2
WAITING_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TailRemote - Device approval</title></head>
<body><main>
<h1>Device approval required</h1>
<p id="msg">Waiting for this device to be approved on the host...</p>
<p>Pairing code: <strong id="pairing-code">ABCDEF</strong></p>
</main></body></html>
"""
APPROVAL_ERROR = {
    'error': 'Device approval required.',
    'authRequired': True,
    'approvalRequired': True,
}


class AuthSmokeHTTPHandler(SmokeHTTPHandler):
    approval_active = False
    approval_accepted = False
    approval_spa_budget = 0
    approval_spa_served = 0
    approval_reject_offer_once = False
    approval_empty_displays = False
    request_paths = []

    def end_headers(self):
        # The host serves the viewer entry points with Cache-Control: no-cache;
        # this test uses no-store so a reload during approval always reaches
        # the handler instead of reusing a cached SPA document.
        headers = getattr(self, '_headers_buffer', [])
        is_html = any(
            line.lower().startswith(b'content-type:') and b'text/html' in line.lower()
            for line in headers
        )
        has_cache = any(line.lower().startswith(b'cache-control:') for line in headers)
        if is_html and not has_cache:
            self.send_header('Cache-Control', 'no-store')
        super().end_headers()

    def _send_waiting_page(self):
        body = WAITING_PAGE.encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        type(self).request_paths.append(path)
        if type(self).approval_active:
            if path == '/api/status':
                if not type(self).approval_accepted:
                    self._send_json(dict(APPROVAL_ERROR), 401)
                    return
                if type(self).approval_empty_displays:
                    self._send_json({**self.status_state, 'displays': []})
                    return
            is_navigation = (
                path in ('/', '/index.html')
                or path.startswith('/display/')
                or path.startswith('/T/')
                or path.startswith('/t/')
            )
            if not type(self).approval_accepted and is_navigation:
                budget = type(self).approval_spa_budget
                if budget == 0:
                    self._send_waiting_page()
                    return
                if budget > 0:
                    type(self).approval_spa_budget = budget - 1
                type(self).approval_spa_served += 1
                self.path = '/index.html'
        super().do_GET()

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        type(self).request_paths.append(path)
        if path == '/api/auth':
            length = int(self.headers.get('Content-Length') or 0)
            if length > 0:
                self.rfile.read(length)
            self._send_json({'error': 'Not found.'}, 404)
            return
        if path == '/api/offer' and type(self).approval_active and type(self).approval_reject_offer_once:
            type(self).approval_reject_offer_once = False
            type(self).approval_accepted = False
            length = int(self.headers.get('Content-Length') or 0)
            raw = self.rfile.read(length) if length > 0 else b''
            try:
                type(self).offer_requests.append(json.loads(raw.decode('utf-8')) if raw else {})
            except ValueError:
                type(self).offer_requests.append({})
            self._send_json(dict(APPROVAL_ERROR), 401)
            return
        super().do_POST()


def run_auth_checks(ws_url, url, handler):
    handler.approval_active = True
    handler.approval_accepted = False
    handler.approval_spa_budget = 0
    handler.approval_spa_served = 0
    handler.approval_reject_offer_once = False
    handler.approval_empty_displays = False
    handler.request_paths.clear()

    cdp = CDPClient(ws_url, timeout=15, handshake_timeout=15)
    target = cdp.call('Target.createTarget', {'url': 'about:blank'})['targetId']
    session = cdp.call('Target.attachToTarget', {'targetId': target, 'flatten': True})['sessionId']
    cdp.call('Page.enable', session_id=session)
    diag = Diagnostics()
    cdp.on_event(diag.handle_event)
    cdp.call('Runtime.enable', session_id=session)
    cdp.call('Network.enable', session_id=session)

    def js(expression):
        return cdp.evaluate(expression, session)

    def wait(expression, message='Approval timeout'):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if js(expression):
                return
            time.sleep(.03)
        raise AssertionError(f'{message}: {expression}')

    host_name = json.dumps(str(handler.status_state.get('name') or 'smoke-host'))

    def wait_for_offer(offers_before, message):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if len(handler.offer_requests) > offers_before:
                return
            time.sleep(.03)
        raise AssertionError(message)

    no_token_form = (
        "!document.getElementById('authForm') && "
        "!document.getElementById('authToken') && "
        "!document.getElementById('authSubmit') && "
        "!document.getElementById('authHelp')"
    )

    def require_waiting_page():
        wait("document.querySelector('h1')?.textContent === 'Device approval required' && "
             + no_token_form, 'Host waiting page did not load')

    def require_approved_viewer():
        expression = """(() => {
          const viewer = document.getElementById('viewer');
          const add = document.getElementById('addVirtualButton');
          return Boolean(viewer && !viewer.hidden &&
            (document.title.includes(__HOST__) || (add && !add.hidden)) &&
            !document.getElementById('authForm') &&
            !document.getElementById('authToken') &&
            !document.getElementById('authSubmit') &&
            !document.getElementById('authHelp'));
        })()""".replace('__HOST__', host_name)
        wait(expression, 'Approved viewer did not load')

    def storage_lacks(value):
        return js("""(() => {
          let stored = '';
          try { stored += JSON.stringify(localStorage) + JSON.stringify(sessionStorage); }
          catch (error) { return false; }
          return !stored.includes(""" + json.dumps(value) + """);
        })()""")

    try:
        approval_text = 'Device approval required. Approve this browser in TailRemote Hub on the host, then reconnect.'
        # Establish the page origin before touching per-tab storage.
        cdp.call('Page.navigate', {'url': url}, session_id=session)
        require_waiting_page()
        js('sessionStorage.clear()')

        # 1) Old ?token= links do not authenticate and never reach /api/auth.
        # The host approval gate applies; the page has no credential form and
        # stores nothing from the legacy URL.
        cdp.call('Page.navigate', {'url': url + '?token=' + LEGACY_TOKEN}, session_id=session)
        require_waiting_page()
        assert '/api/auth' not in handler.request_paths
        assert storage_lacks(LEGACY_TOKEN), 'Legacy token URL value was stored by the browser page'

        # 2) A legacy /T/<token> path gets the same approval gate.
        cdp.call('Page.navigate', {'url': url + 'T/' + LEGACY_TOKEN}, session_id=session)
        require_waiting_page()
        assert '/api/auth' not in handler.request_paths
        assert storage_lacks(LEGACY_TOKEN), 'Legacy token path value was stored by the browser page'

        # 3) Startup 401 while the tab still has a viewer document: one reload
        # lands on the host waiting page, which has no credential form.
        handler.approval_accepted = False
        handler.approval_spa_budget = 1
        handler.approval_spa_served = 0
        handler.approval_reject_offer_once = False
        handler.approval_empty_displays = False
        js('sessionStorage.clear()')
        cdp.call('Page.navigate', {'url': url}, session_id=session)
        require_waiting_page()
        assert handler.approval_spa_served == 1, handler.approval_spa_served

        # 4) Approved status, then a 401 on the session offer: the session path
        # routes to the waiting page instead of showing any credential form.
        handler.approval_accepted = True
        handler.approval_reject_offer_once = True
        handler.approval_spa_budget = 0
        offers_before = len(handler.offer_requests)
        cdp.call('Page.navigate', {'url': url}, session_id=session)
        require_waiting_page()
        wait_for_offer(offers_before, 'Session offer was not attempted')
        assert handler.approval_accepted is False

        # 5) A later /api/status 401 while the viewer is open also reloads to
        # the waiting page (empty displays avoid a parallel offer retry loop).
        handler.approval_accepted = True
        handler.approval_reject_offer_once = False
        handler.approval_empty_displays = True
        cdp.call('Page.navigate', {'url': url}, session_id=session)
        require_approved_viewer()
        handler.approval_accepted = False
        js("window.dispatchEvent(new Event('popstate'))")
        require_waiting_page()
        handler.approval_empty_displays = False

        # 6) If the host keeps serving the SPA while approval is pending, at
        # most one reload happens; the viewer then shows a clear approval
        # message with manual Reconnect and no credential form.
        handler.approval_accepted = False
        handler.approval_spa_budget = -1
        handler.approval_spa_served = 0
        handler.approval_reject_offer_once = False
        js('sessionStorage.clear()')
        cdp.call('Page.navigate', {'url': url}, session_id=session)
        wait("document.getElementById('connectionTitle')?.textContent === " + json.dumps(approval_text) +
             " && " + no_token_form,
             'Approval fallback message did not appear')
        time.sleep(.3)
        assert handler.approval_spa_served == 2, handler.approval_spa_served
        assert js("""(() => {
          const reconnect = document.getElementById('reconnect');
          return reconnect && !reconnect.hidden && """ + no_token_form + """;
        })()"""), 'Approval fallback must keep manual retry and no credential form'

        # 7) An explicit reconnect retry is allowed to navigate to the host page.
        handler.approval_spa_budget = 0
        js("document.getElementById('reconnect').click()")
        require_waiting_page()
        assert handler.approval_spa_served == 2, handler.approval_spa_served

        assert '/api/auth' not in handler.request_paths, handler.request_paths
        assert '/auth-token.js' not in handler.request_paths, handler.request_paths

        with diag.lock:
            unexpected = [error for error in diag.http_errors
                          if error not in (f'HTTP 401 {url}api/status', f'HTTP 401 {url}api/offer')]
            assert not (diag.console_errors or diag.page_errors or unexpected), (
                diag.console_errors, diag.page_errors, unexpected)
        print('web_smoke.py: approval-only browser auth (legacy token URLs ignored, waiting page, reload guard, reconnect, no credential form) PASS')
    finally:
        handler.approval_active = False
        handler.approval_accepted = False
        handler.approval_reject_offer_once = False
        handler.approval_empty_displays = False
        handler.approval_spa_budget = 0
        cdp.call('Target.closeTarget', {'targetId': target})
        cdp.close()
