"""Direct Network access token checks in headless Chrome."""

import base64
import json
import os
import threading
import time
import urllib.parse
from pathlib import Path

from .cdp import CDPClient
from .web_harness import Diagnostics, SmokeHTTPHandler


AUTO_TOKEN = 'abcdef0123456789' * 2
CUSTOM_TOKEN = 'AbCdEfOoIiLl0123456789._~-XyZoOIiLl'
MAX_TOKEN = ('AbCdEf0123456789._~-' * 4)[:64]
LEGACY_RAW = 'a-ob-i cl'
LEGACY_TOKEN = 'A0B1C1'
WRONG_TOKEN = 'f' * 32
ACCEPTED_TOKENS = frozenset((AUTO_TOKEN, CUSTOM_TOKEN, MAX_TOKEN, LEGACY_TOKEN, 'ABCDEF'))


class AuthSmokeHTTPHandler(SmokeHTTPHandler):
    auth_active = False
    auth_accepted = False
    auth_requests = []
    auth_gate = threading.Event()
    auth_seen = threading.Event()
    auth_rate_limit = False
    auth_retry_after = 30

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == '/api/status' and self.auth_active and not self.auth_accepted:
            self._send_json({'authRequired': True}, 401)
            return
        if path.startswith('/T/') or path.startswith('/t/'):
            self.path = '/index.html'
        super().do_GET()

    def do_POST(self):
        if self.path == '/api/auth':
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            token = body['token']
            self.auth_requests.append(token)
            self.auth_seen.set()
            self.auth_gate.wait(10)
            if type(self).auth_rate_limit:
                payload = json.dumps({
                    'error': 'Too many failed attempts. Try again in a minute.',
                    'authRequired': True,
                }).encode('utf-8')
                self.send_response(429)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Cache-Control', 'no-store')
                self.send_header('Retry-After', str(type(self).auth_retry_after))
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            type(self).auth_accepted = token in ACCEPTED_TOKENS
            self._send_json({} if self.auth_accepted else {'error': 'Invalid access token.'},
                            200 if self.auth_accepted else 401)
            return
        super().do_POST()


def run_auth_checks(ws_url, url, handler):
    handler.auth_active = True
    handler.auth_accepted = False
    handler.auth_rate_limit = False
    handler.auth_gate.clear()
    handler.auth_seen.clear()
    handler.auth_requests.clear()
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

    def wait(expression):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if js(expression):
                return
            time.sleep(.03)
        raise AssertionError(f'Access token timeout: {expression}')

    def type_text(text):
        for char in text:
            cdp.call('Input.insertText', {'text': char}, session_id=session)

    def paste(text):
        js("(() => { const data = new DataTransfer(); data.setData('text/plain', " + json.dumps(text) +
           "); document.activeElement.dispatchEvent(new ClipboardEvent('paste', {clipboardData: data, bubbles: true, cancelable: true})); })()")

    def press_enter():
        for kind in ('keyDown', 'keyUp'):
            cdp.call('Input.dispatchKeyEvent', {
                'type': kind, 'key': 'Enter', 'code': 'Enter',
                'windowsVirtualKeyCode': 13, 'nativeVirtualKeyCode': 13,
                'text': '\r' if kind == 'keyDown' else '',
            }, session_id=session)

    def auth_design():
        assert js("""(() => {
          const title = document.getElementById('connectionTitle');
          const card = document.querySelector('.connectionCard');
          const form = document.getElementById('authForm');
          const input = document.getElementById('authToken');
          return title.textContent === 'Enter access token to connect' &&
            [...card.querySelectorAll('*')].filter(e => e.checkVisibility() && e.textContent.trim() === 'Enter access token to connect').length === 1 &&
            !document.querySelector('.connectionBadge').checkVisibility() &&
            !document.querySelector('.alertIcon').checkVisibility() &&
            getComputedStyle(card).borderColor === 'rgba(255, 255, 255, 0.16)' &&
            form.getAttribute('aria-labelledby') === title.id &&
            input.getAttribute('aria-label') === 'Access token' &&
            input.getAttribute('aria-describedby') === 'connectionTitle authHelp authError' &&
            document.getElementById('authHelp').textContent.trim() === 'Paste a 32–64 character access token, or a 6-character code for older hosts. Long tokens are case-sensitive; codes are not.' &&
            document.getElementById('authSubmit').textContent.trim() === 'Connect';
        })()"""), 'Access token title, badge, card, or accessible label'

    def screen(name, width=1280, height=800):
        cdp.call('Emulation.setDeviceMetricsOverride', {
            'width': width, 'height': height, 'deviceScaleFactor': 1, 'mobile': width < 500,
        }, session_id=session)
        cdp.call('Emulation.setEmulatedMedia', {'features': [
            {'name': 'prefers-color-scheme', 'value': 'dark'},
            {'name': 'prefers-reduced-motion', 'value': 'reduce'},
        ]}, session_id=session)
        js('document.fonts.ready.then(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))))')
        assert js("""(() => {
          const card = document.querySelector('.connectionCard').getBoundingClientRect();
          const input = document.getElementById('authToken').getBoundingClientRect();
          const submit = document.getElementById('authSubmit').getBoundingClientRect();
          return card.x >= 0 && card.right <= innerWidth && card.y >= 0 && card.bottom <= innerHeight &&
            input.x >= card.x && input.right <= card.right && input.width >= 240 && input.height >= 44 &&
            submit.x >= card.x && submit.right <= card.right && submit.height >= 44;
        })()"""), name
        assert js("getComputedStyle(document.querySelector('.authTokenField')).animationName === 'none'")
        auth_design()
        folder = os.environ.get('WEB_SMOKE_SCREEN_DIR')
        if folder and name in ('desktop-dark', 'desktop-dark-error', 'mobile-dark'):
            path = Path(folder)
            path.mkdir(parents=True, exist_ok=True)
            data = cdp.call('Page.captureScreenshot', {'format': 'png'}, session_id=session)['data']
            (path / (name + '.png')).write_bytes(base64.b64decode(data))

    def open_auth(navigate_url=None):
        handler.auth_accepted = False
        handler.auth_rate_limit = False
        handler.auth_gate.clear()
        handler.auth_seen.clear()
        cdp.call('Page.navigate', {'url': navigate_url or url}, session_id=session)
        wait("document.getElementById('authForm')?.hidden === false && document.activeElement.id === 'authToken'")

    def submit_expect(expected, trigger='click'):
        handler.auth_gate.clear()
        handler.auth_seen.clear()
        before = len(handler.auth_requests)
        if trigger == 'enter':
            press_enter()
        else:
            js("document.getElementById('authSubmit').click()")
        wait("document.getElementById('authForm').classList.contains('pending')")
        assert handler.auth_seen.wait(5), 'Missing auth request'
        assert handler.auth_requests[before:] == [expected], handler.auth_requests[before:]
        assert js("document.getElementById('authSubmit').disabled && document.getElementById('authToken').readOnly")
        assert js("document.getElementById('authToken').value === " + json.dumps(expected)), 'submitted token was not normalized'
        handler.auth_gate.set()

    try:
        # The long ?token= handoff is stripped without losing unrelated URL parts.
        open_auth(url + '?token=' + AUTO_TOKEN + '&keep=1#frag')
        assert js("location.pathname === '/' && location.search === '?keep=1' && location.hash === '#frag'"), 'query token not stripped'
        assert js("""(() => {
          const form = document.getElementById('authForm');
          const input = document.getElementById('authToken');
          const submit = document.getElementById('authSubmit');
          return input.type === 'text' &&
            input.maxLength === 64 &&
            input.getAttribute('maxlength') === '64' &&
            input.getAttribute('autocapitalize') === 'none' &&
            input.getAttribute('autocomplete') === 'off' &&
            input.getAttribute('autocorrect') === 'off' &&
            input.getAttribute('spellcheck') === 'false' &&
            input.getAttribute('aria-label') === 'Access token' &&
            input.getAttribute('aria-describedby') === 'connectionTitle authHelp authError' &&
            input.placeholder === 'Access token' &&
            form.getAttribute('aria-labelledby') === 'connectionTitle' &&
            form.hasAttribute('novalidate') &&
            submit.getAttribute('type') === 'submit' &&
            document.querySelectorAll('#authForm input').length === 1 &&
            !document.getElementById('authDigit2') &&
            !document.querySelector('.authCode');
        })()"""), 'long access token field attributes'
        screen('desktop-dark-empty')

        # A single legacy /T/ path segment is also removed from the address bar.
        open_auth(url + 'T/' + AUTO_TOKEN)
        assert js("location.pathname === '/' && location.search === '' && location.hash === ''"), 'path token not stripped'

        # Typed lowercase token preserves case; six characters must not auto-submit.
        handler.auth_gate.clear()
        handler.auth_seen.clear()
        before = len(handler.auth_requests)
        type_text(AUTO_TOKEN[:6])
        assert js("document.getElementById('authToken').value === 'abcdef'" ), 'typed prefix changed'
        assert js("!document.getElementById('authForm').classList.contains('pending') && !document.getElementById('authSubmit').disabled")
        assert not handler.auth_seen.is_set() and len(handler.auth_requests) == before
        screen('desktop-dark-partial')
        type_text(AUTO_TOKEN[6:])
        assert js("document.getElementById('authToken').value === " + json.dumps(AUTO_TOKEN)), 'typed token did not preserve lowercase'
        assert js("!document.getElementById('authForm').classList.contains('pending')")
        screen('desktop-dark-full')
        submit_expect(AUTO_TOKEN)
        wait("document.getElementById('authForm').hidden")

        # Pasted mixed-case custom token with URL-safe punctuation submits exactly.
        open_auth()
        before = len(handler.auth_requests)
        paste(CUSTOM_TOKEN)
        assert js("document.getElementById('authToken').value === " + json.dumps(CUSTOM_TOKEN)), 'pasted token changed'
        assert js("!document.getElementById('authForm').classList.contains('pending') && !document.getElementById('authSubmit').disabled")
        assert not handler.auth_seen.is_set() and len(handler.auth_requests) == before
        submit_expect(CUSTOM_TOKEN, trigger='enter')
        wait("document.getElementById('authForm').hidden")

        # Pasted surrounding whitespace is removed; 64 characters is the accepted maximum.
        open_auth()
        paste('  ' + AUTO_TOKEN + '\n')
        assert js("document.getElementById('authToken').value === " + json.dumps(AUTO_TOKEN)), 'padded paste not normalized'
        submit_expect(AUTO_TOKEN)
        wait("document.getElementById('authForm').hidden")

        open_auth()
        paste(MAX_TOKEN + 'ZZ')
        assert js("document.getElementById('authToken').value === " + json.dumps(MAX_TOKEN)), 'paste was not capped at 64 characters'
        assert len(MAX_TOKEN) == 64
        submit_expect(MAX_TOKEN)
        wait("document.getElementById('authForm').hidden")

        # A legacy six-character code is kept raw while typing and normalized only on submit.
        open_auth()
        before = len(handler.auth_requests)
        type_text(LEGACY_RAW)
        assert js("document.getElementById('authToken').value === " + json.dumps(LEGACY_RAW)), 'legacy code changed while typing'
        assert js("!document.getElementById('authForm').classList.contains('pending') && !document.getElementById('authSubmit').disabled")
        assert not handler.auth_seen.is_set() and len(handler.auth_requests) == before
        submit_expect(LEGACY_TOKEN)
        wait("document.getElementById('authForm').hidden")

        # IME composition does not auto-submit and commits case-preserved text.
        open_auth()
        before = len(handler.auth_requests)
        for text in ('A', 'Ab'):
            cdp.call('Input.imeSetComposition', {
                'text': text, 'selectionStart': len(text), 'selectionEnd': len(text),
            }, session_id=session)
            assert js("document.activeElement.id === 'authToken' && document.querySelectorAll('#authForm input').length === 1")
            assert len(handler.auth_requests) == before
        cdp.call('Input.insertText', {'text': 'Ab'}, session_id=session)
        wait("document.getElementById('authToken').value === 'Ab'")
        type_text(CUSTOM_TOKEN[2:])
        wait("document.getElementById('authToken').value === " + json.dumps(CUSTOM_TOKEN))
        submit_expect(CUSTOM_TOKEN)
        wait("document.getElementById('authForm').hidden")

        # Invalid legacy codes, lengths, and characters are rejected locally; no auth request is sent.
        for bad in ('ABCDEU', 'ABCDE', 'ABCDEFG', 'A' * 31, '!' * 32):
            open_auth()
            before = len(handler.auth_requests)
            paste(bad)
            js("document.getElementById('authSubmit').click()")
            wait("!document.getElementById('authError').hidden")
            assert js("""(() => {
              const form = document.getElementById('authForm');
              const input = document.getElementById('authToken');
              return document.getElementById('authError').textContent === 'Enter a 6-character code or a 32–64 character access token.' &&
                form.classList.contains('invalid') &&
                input.getAttribute('aria-invalid') === 'true' &&
                !input.readOnly &&
                !form.classList.contains('pending') &&
                document.activeElement === input;
            })()"""), f'invalid token error state for {bad!r}'
            assert len(handler.auth_requests) == before

        open_auth()
        paste('ABCDEU')
        js("document.getElementById('authSubmit').click()")
        wait("!document.getElementById('authError').hidden")
        js("document.getElementById('authToken').focus(); document.getElementById('authToken').select();")
        type_text('x')
        wait("document.getElementById('authToken').value === 'x' && document.getElementById('authError').hidden && !document.getElementById('authForm').classList.contains('invalid')")

        # A valid-shaped but incorrect token gets the host's 401 and keeps the typed value.
        open_auth()
        handler.auth_gate.clear()
        handler.auth_seen.clear()
        before = len(handler.auth_requests)
        paste(WRONG_TOKEN)
        js("document.getElementById('authSubmit').click()")
        wait("document.getElementById('authForm').classList.contains('pending')")
        assert handler.auth_seen.wait(5), 'Missing rejected auth request'
        assert handler.auth_requests[before:] == [WRONG_TOKEN]
        assert js("document.getElementById('authSubmit').disabled && document.getElementById('authToken').readOnly")
        handler.auth_gate.set()
        wait("document.getElementById('authError').textContent === 'Incorrect access token.'")
        assert js("""(() => {
          const form = document.getElementById('authForm');
          const input = document.getElementById('authToken');
          return form.classList.contains('invalid') &&
            input.getAttribute('aria-invalid') === 'true' &&
            input.value === 'ffffffffffffffffffffffffffffffff' &&
            !input.readOnly &&
            !form.classList.contains('pending') &&
            document.activeElement === input;
        })()"""), '401 error state'
        cdp.call('Emulation.setEmulatedMedia', {'features': [
            {'name': 'prefers-reduced-motion', 'value': 'no-preference'},
        ]}, session_id=session)
        assert js("getComputedStyle(document.querySelector('.authTokenField')).animationName === 'authShake'")
        screen('desktop-dark-error')
        js("(() => { const i = document.getElementById('authToken'); i.value = " + json.dumps(AUTO_TOKEN) +
           "; i.dispatchEvent(new Event('input', {bubbles: true})); })()")
        wait("document.getElementById('authError').hidden && !document.getElementById('authForm').classList.contains('invalid')")
        submit_expect(AUTO_TOKEN)
        wait("document.getElementById('authForm').hidden")

        # Authenticated throttle responses surface the retry window and allow a later retry.
        open_auth()
        handler.auth_rate_limit = True
        handler.auth_retry_after = 30
        paste(AUTO_TOKEN)
        handler.auth_gate.clear()
        handler.auth_seen.clear()
        js("document.getElementById('authSubmit').click()")
        wait("document.getElementById('authForm').classList.contains('pending')")
        assert handler.auth_seen.wait(5), 'Missing throttled auth request'
        assert handler.auth_requests[-1] == AUTO_TOKEN
        handler.auth_gate.set()
        wait("!document.getElementById('authError').hidden")
        assert js("""(() => {
          const form = document.getElementById('authForm');
          const input = document.getElementById('authToken');
          return document.getElementById('authError').textContent === 'Too many attempts. Try again in 30s.' &&
            form.classList.contains('invalid') &&
            input.getAttribute('aria-invalid') === 'true' &&
            input.value === """ + json.dumps(AUTO_TOKEN) + """ &&
            !input.readOnly &&
            !form.classList.contains('pending') &&
            document.activeElement === input;
        })()"""), '429 error state'
        js("(() => { const i = document.getElementById('authToken'); i.dispatchEvent(new Event('input', {bubbles: true})); })()")
        wait("document.getElementById('authError').hidden && !document.getElementById('authForm').classList.contains('invalid')")
        handler.auth_rate_limit = False
        submit_expect(AUTO_TOKEN)
        wait("document.getElementById('authForm').hidden")

        # Final responsive screenshots show the long field and explicit submit.
        open_auth()
        type_text(AUTO_TOKEN[:8])
        screen('desktop-dark')
        screen('mobile-dark', 390, 844)
        with diag.lock:
            unexpected = [error for error in diag.http_errors
                          if error not in (f'HTTP 401 {url}api/status', f'HTTP 401 {url}api/auth',
                                           f'HTTP 429 {url}api/auth')]
            assert not (diag.console_errors or diag.page_errors or unexpected), (
                diag.console_errors, diag.page_errors, unexpected)
        print('web_smoke.py: access token typing, legacy code, case, paste, maxlength, submit, rejection, throttle, IME, bootstrap, design, layout PASS')
    finally:
        handler.auth_active = False
        handler.auth_rate_limit = False
        handler.auth_gate.set()
        cdp.call('Target.closeTarget', {'targetId': target})
        cdp.close()
