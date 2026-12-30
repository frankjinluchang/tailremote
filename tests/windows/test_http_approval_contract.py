"""Raw TCP approval contract tests for the production Windows host.

Device approval is always on. The launcher is given a private per-test
``access.json`` path so no ProgramData state is touched.
"""
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

EXE = Path(os.environ['LOCALAPPDATA']) / 'TailRemoteBuild-tailrtc/build-x64/Release/tailremote-http-test.exe'
if '--host' in sys.argv:
    i = sys.argv.index('--host')
    EXE = Path(sys.argv[i + 1]); del sys.argv[i:i + 2]

class Wire:
    def __init__(self, port, tls=None):
        raw = socket.create_connection(('127.0.0.1', port), timeout=5)
        self.sock = tls.wrap_socket(raw, server_hostname='127.0.0.1') if tls is not None else raw
        self.sock.settimeout(5)
        self.buf = b''
    def __enter__(self): return self
    def __exit__(self, *args): self.close()
    def close(self, reset=False):
        if reset: self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('HH', 1, 0))
        self.sock.close()
    def send(self, data): self.sock.sendall(data.encode() if isinstance(data, str) else data)
    def read(self, n):
        while len(self.buf) < n:
            data = self.sock.recv(max(65536, n - len(self.buf)))
            if not data: raise EOFError('connection closed')
            self.buf += data
        out, self.buf = self.buf[:n], self.buf[n:]
        return out
    def line(self):
        while b'\r\n' not in self.buf: self.buf += self.read_more()
        line, self.buf = self.buf.split(b'\r\n', 1)
        return line
    def read_more(self):
        data = self.sock.recv(65536)
        if not data: raise EOFError('connection closed')
        return data
    def response(self, head=False):
        status = int(self.line().split()[1]); headers = {}
        while True:
            line = self.line()
            if not line: break
            k, v = line.split(b':', 1); headers[k.decode().lower()] = v.strip().decode('utf-8')
        body = b''
        if not head and status >= 200 and status not in (204, 304):
            if headers.get('transfer-encoding') == 'chunked':
                while True:
                    n = int(self.line().split(b';')[0], 16)
                    if not n:
                        assert self.line() == b''
                        break
                    body += self.read(n); assert self.read(2) == b'\r\n'
            else: body = self.read(int(headers.get('content-length', 0)))
        return status, headers, body

def unused_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0)); return s.getsockname()[1]

class ApprovalHTTPContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='tailremote-approval-')
        self.root = Path(self.tmp.name); self.web = self.root / 'Web'; self.web.mkdir()
        self.files = self.root / 'files'; self.files.mkdir()
        self.index = b'<!doctype html><title>HTTP approval fixture</title>'
        (self.web / 'index.html').write_bytes(self.index)
        for name in ['app.js', 'style.css']:
            (self.web / name).write_bytes(('fixture:' + name).encode())
        self.log = open(self.root / 'host.log', 'w')
        self.key_path = self.root / 'local.key'
        self.access_path = self.root / 'access.json'
        self.tls_dir = self.root / 'tls'
        self.ssl_context = None
        self.cert_der = None
        env = os.environ.copy()
        env['TAILREMOTE_HTTP_TEST_ACCESS_FILE'] = str(self.access_path)
        env['TAILREMOTE_HTTP_TEST_TLS_DIR'] = str(self.tls_dir)
        self.proc = subprocess.Popen([str(EXE), str(self.web), str(self.files), str(self.key_path)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log,
                                     text=True, env=env)
        self.addCleanup(self.stop_host)
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put(self.proc.stdout.readline()), daemon=True).start()
        self.port = int(ready.get(timeout=15).strip())
        self.local_key = self.key_path.read_text(encoding='utf-8').strip()
        self.assertEqual(len(self.local_key), 64)
        self.origin = f'http://127.0.0.1:{self.port}'
        self.wait(lambda: self.request()[0] == 200)

    def stop_host(self):
        try:
            try:
                self.proc.stdin.write('stop\n'); self.proc.stdin.flush()
            except OSError:
                pass
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill(); self.proc.wait(); self.fail('isolated fixture did not stop')
        finally:
            for h in (self.proc.stdin, self.proc.stdout, self.log):
                try:
                    h.close()
                except OSError:
                    pass
            self.tmp.cleanup()
        self.assertEqual(self.proc.returncode, 0)

    def wait(self, predicate):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if predicate(): return
            time.sleep(.01)
        self.fail('condition did not become true within 5 seconds')
    def direct_tls(self, refresh=False):
        """Load the generated Direct certificate as the sole trust anchor."""
        if refresh or self.ssl_context is None:
            self.cert_der = (self.tls_dir / 'cert.der').read_bytes()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(self.cert_der))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self.ssl_context = ctx
        return self.ssl_context

    def header(self, path='/', method='GET', headers=None, body=b'', port=None, include_local_key=True):
        p = port or self.port
        h = {'Host': f'127.0.0.1:{p}'}
        if include_local_key and p == self.port:
            h['X-TailRemote-Local'] = self.local_key
        h.update(headers or {})
        lower = {k.lower() for k in h}
        if 'content-length' not in lower and 'transfer-encoding' not in lower:
            h['Content-Length'] = str(len(body))
        return (f'{method} {path} HTTP/1.1\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in h.items()) + '\r\n').encode()

    def request(self, path='/', method='GET', headers=None, body=b'', port=None, include_local_key=True):
        p = port or self.port
        with Wire(p, None if p == self.port else self.direct_tls()) as c:
            c.send(self.header(path, method, headers, body, port, include_local_key=include_local_key)); c.send(body)
            return c.response(head=method == 'HEAD')

    def post(self, path, body=b'{}', **kw):
        h = {'Origin': self.origin, 'Content-Type': 'application/json'}
        h.update(kw.pop('headers', {}))
        return self.request(path, 'POST', h, body, **kw)

    def enable_approval_direct(self):
        p = unused_port(); cfg = self.post('/api/direct', json.dumps({'enabled': True, 'port': p}).encode())
        self.assertEqual(cfg[0], 200, cfg)
        cfg = json.loads(cfg[2])
        self.tls_dir.mkdir(exist_ok=True)
        self.wait(lambda: (self.tls_dir / 'cert.der').exists())
        self.direct_tls(refresh=True)
        # Readiness probe: a plain '/' navigation would itself create a pending
        # request on the approval listener, so use an API call that is gated 401.
        self.wait(lambda: self.request('/api/device', port=p)[0] == 401)
        return p, cfg

    @staticmethod
    def set_cookie(headers):
        return headers.get('set-cookie', '')

    @staticmethod
    def cookie_token(headers):
        sc = headers.get('set-cookie', '')
        for part in sc.split(';'):
            part = part.strip()
            if part.startswith('tr_device='):
                return part[len('tr_device='):]
        return ''

    @staticmethod
    def pairing_code(body):
        m = re.search(rb'id="pairing-code">([A-Z]{6})', body)
        return m.group(1).decode() if m else ''

    def admin_state(self):
        r = self.request('/api/access')
        self.assertEqual(r[0], 200, r)
        return json.loads(r[2])

    def test_approval_lifecycle(self):
        # 1. Status and enable expose approvalRequired and never hand out a retired token.
        st = self.request('/api/status')
        self.assertEqual(st[0], 200)
        status = json.loads(st[2])
        self.assertIs(status['direct']['approvalRequired'], True)
        p, cfg = self.enable_approval_direct()
        self.assertIs(cfg['approvalRequired'], True)
        self.assertNotIn('token', cfg)
        self.assertNotIn('shareUrl', json.dumps(cfg))
        self.assertTrue(all(u.startswith('https://') and '#cert=' in u for u in cfg.get('urls', [])))
        self.assertTrue(all('url' in a and 'shareUrl' not in a and 'qrUrl' not in a
                            for a in cfg.get('addresses', [])))
        self.assertTrue(all(a['url'].startswith('https://') for a in cfg.get('addresses', [])))
        direct_origin = f'https://127.0.0.1:{p}'

        # 2. First navigation issues only a pre-issued tr_device token and shows a pair code.
        headers = {'User-Agent': 'approval-py-agent', 'Accept': 'text/html',
                   'X-Forwarded-For': '203.0.113.7', 'Tailscale-User-Login': 'evil@example.test',
                   'Tailscale-User-Name': 'Evil'}
        r = self.request('/?token=ignored-legacy', port=p, include_local_key=False, headers=headers)
        self.assertEqual(r[0], 200, r)
        sc = self.set_cookie(r[1])
        self.assertTrue(sc.startswith('tr_device='), sc)
        self.assertNotIn('tr_direct=', sc)
        for attr in ['HttpOnly', 'SameSite=Lax', 'Path=/', 'Max-Age=31536000']:
            self.assertIn(attr, sc)
        self.assertIn('Secure', sc)
        self.assertNotIn('Domain=', sc)
        token = self.cookie_token(r[1])
        self.assertEqual(len(token), 64)
        code = self.pairing_code(r[2])
        self.assertEqual(len(code), 6)

        # Admin access is local-key only; the Direct listener never serves it.
        self.assertEqual(self.request('/api/access', include_local_key=False)[0], 403)
        self.assertEqual(self.request('/api/access', headers={'X-TailRemote-Local': '0' * 64},
                                      include_local_key=False)[0], 403)
        self.assertEqual(self.request('/api/access', port=p, headers={'Cookie': 'tr_device=' + token})[0], 403)

        state = self.admin_state()
        self.assertIs(state['enabled'], True)
        self.assertEqual(len(state['pending']), 1)
        pending = state['pending'][0]
        self.assertEqual(pending['code'], code)
        self.assertEqual(pending['ip'], '127.0.0.1')
        self.assertEqual(pending['login'], '')
        self.assertEqual(pending['name'], '')
        self.assertEqual(pending['userAgent'], 'approval-py-agent')
        self.assertEqual(self.request('/api/access/claim', port=p)[0], 404)

        with Wire(p, self.direct_tls()) as c:
            c.send(self.header('/api/status', port=p, headers={'Cookie': 'tr_device=' + token}))
            gate = c.response()
        self.assertEqual(gate[0], 401)
        self.assertEqual(gate[1].get('referrer-policy'), 'no-referrer')
        self.assertNotIn('set-cookie', gate[1])
        err = json.loads(gate[2])
        self.assertEqual(err, {'error': 'Device approval required.', 'authRequired': True, 'approvalRequired': True})

        # Reloading the waiting page reuses the pending request; the claim reports its code.
        r = self.request('/', port=p, headers={'Cookie': 'tr_device=' + token, 'Accept': 'text/html'})
        self.assertEqual(r[0], 200)
        self.assertNotIn('set-cookie', r[1])
        self.assertEqual(self.pairing_code(r[2]), code)
        r = self.request('/api/access/claim', port=p, headers={'Cookie': 'tr_device=' + token})
        self.assertEqual(r[0], 200)
        claim = json.loads(r[2])
        self.assertEqual((claim['state'], claim['code']), ('pending', code))
        self.assertGreater(claim['expiresAt'], int(time.time()))

        # 3. Local approval activates the existing cookie.
        r = self.post('/api/access/pending/' + pending['id'] + '/approve')
        self.assertEqual(r[0], 200, r)
        self.assertEqual(json.loads(r[2]), {'ok': True})
        r = self.request('/api/access/claim', port=p, headers={'Cookie': 'tr_device=' + token})
        self.assertEqual((r[0], json.loads(r[2])), (200, {'state': 'approved'}))
        r = self.request('/api/status', port=p, headers={'Cookie': 'tr_device=' + token})
        self.assertEqual(r[0], 200, r)
        self.assertFalse(json.loads(r[2])['localSettings'])
        self.assertIs(json.loads(r[2])['direct']['approvalRequired'], True)

        # Shared-token paths stay closed: no /api/auth mint, no /T/ redirect, no tr_direct acceptance.
        r = self.request('/api/auth', 'POST', {'Cookie': 'tr_device=' + token, 'Origin': direct_origin},
                         b'{"token":"A3K9M7"}', port=p)
        self.assertEqual(r[0], 404)
        self.assertNotIn('set-cookie', r[1])
        r = self.request('/T/A3K9M7', port=p)
        self.assertEqual(r[0], 401)
        self.assertNotIn('location', r[1])
        self.assertNotIn('tr_direct=', self.set_cookie(r[1]))
        r = self.request('/T/A3K9M7', port=p, headers={'Cookie': 'tr_device=' + token})
        self.assertEqual(r[0], 404)
        self.assertNotIn('location', r[1])
        self.assertNotIn('tr_direct=', self.set_cookie(r[1]))
        r = self.request('/t/A3K9M7', port=p, headers={'Cookie': 'tr_device=' + token})
        self.assertEqual(r[0], 404)
        self.assertNotIn('set-cookie', r[1])
        r = self.request('/api/status', port=p, headers={'Cookie': 'tr_direct=A3K9M7'})
        self.assertEqual(r[0], 401)
        self.assertIs(json.loads(r[2])['approvalRequired'], True)

        state = self.admin_state()
        self.assertEqual(len(state['pending']), 0)
        self.assertEqual(len(state['devices']), 1)
        device = state['devices'][0]
        self.assertEqual(len(device['id']), 32)
        self.assertIs(device['unattended'], False)
        self.assertNotIn('selfEnroll', state)
        self.assertEqual(sorted(state), ['devices', 'enabled', 'pending'])
        self.assertNotIn('tokenHash', json.dumps(state))
        self.assertNotIn(token, json.dumps(state))

        # The registry is hash-only and does not retain pending pairing codes.
        registry = self.access_path.read_text(encoding='utf-8')
        self.assertIn('"tokenHash"', registry)
        self.assertIn(device['id'], registry)
        self.assertNotIn(token, registry)
        self.assertNotIn(code, registry)

        # Unsupported methods and unknown ids are rejected explicitly.
        self.assertEqual(self.request('/api/access/pending/' + pending['id'] + '/approve')[0], 405)
        self.assertEqual(self.post('/api/access/pending/not-a-valid-id/approve')[0], 404)
        self.assertEqual(self.post('/api/access/pending/' + pending['id'] + '/approve')[0], 404)

        # 4. Revocation kills the cookie and leaves an empty registry.
        r = self.post('/api/access/devices/' + device['id'] + '/revoke')
        self.assertEqual(r[0], 200, r)
        self.assertEqual(json.loads(r[2]), {'ok': True, 'sessionsClosed': 0})
        r = self.request('/api/status', port=p, headers={'Cookie': 'tr_device=' + token})
        self.assertEqual(r[0], 401)
        self.assertIs(json.loads(r[2])['approvalRequired'], True)
        self.assertIn('Max-Age=0', self.set_cookie(r[1]))
        self.assertIn('Secure', self.set_cookie(r[1]))
        r = self.request('/api/access/claim', port=p, headers={'Cookie': 'tr_device=' + token})
        self.assertEqual(r[0], 404)
        self.assertEqual(json.loads(r[2]), {'state': 'missing'})
        self.assertIn('Max-Age=0', self.set_cookie(r[1]))
        self.assertIn('Secure', self.set_cookie(r[1]))
        state = self.admin_state()
        self.assertEqual(state['devices'], [])
        self.assertEqual(state['pending'], [])

    def test_unattended_device_admin(self):
        p, cfg = self.enable_approval_direct()
        state = self.admin_state()
        self.assertIs(state['enabled'], True)
        self.assertEqual(state['pending'], [])
        self.assertEqual(state['devices'], [])
        self.assertEqual(sorted(state), ['devices', 'enabled', 'pending'])
        # The retired self-enroll admin routes are ordinary unmatched paths.
        for path in ('/api/access/self-enroll/start', '/api/access/self-enroll/cancel'):
            r = self.post(path)
            self.assertEqual(r[0], 404, (path, r))

        # Unattended add: the raw token appears exactly once in the response
        # body and is never repeated in a Set-Cookie header or later state.
        r = self.post('/api/access/devices',
                      json.dumps({'label': 'Automation box', 'unattended': True}).encode())
        self.assertEqual(r[0], 201, r)
        self.assertNotIn('set-cookie', r[1])
        body = json.loads(r[2])
        self.assertIs(body['ok'], True)
        device = body['device']
        cookie = body['cookie']
        self.assertEqual(device['unattended'], True)
        self.assertEqual(device['name'], 'Automation box')
        self.assertEqual(device['login'], '')
        self.assertEqual(device['peer'], '')
        self.assertEqual(device['ip'], '')
        self.assertEqual(device['userAgent'], '')
        self.assertEqual(device['lastSeen'], 0)
        self.assertEqual(device['activeSessions'], 0)
        self.assertEqual(len(device['id']), 32)
        raw = cookie['value']
        self.assertEqual(cookie['name'], 'tr_device')
        self.assertEqual(len(raw), 64)
        attrs = 'HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=31536000'
        self.assertEqual(cookie['attributes'], attrs)
        self.assertEqual(cookie['setCookie'], 'tr_device=' + raw + '; ' + attrs)

        state = self.admin_state()
        self.assertEqual(len(state['devices']), 1)
        listed = state['devices'][0]
        self.assertEqual(listed['id'], device['id'])
        self.assertIs(listed['unattended'], True)
        self.assertEqual(listed['lastSeen'], 0)
        self.assertNotIn(raw, json.dumps(state))
        registry = self.access_path.read_text(encoding='utf-8')
        self.assertIn('"unattended": true', registry)
        self.assertNotIn(raw, registry)

        # The unattended cookie authenticates the Direct listener and updates
        # lastSeen without ever changing the raw-token storage invariant.
        r = self.request('/api/status', port=p, headers={'Cookie': 'tr_device=' + raw})
        self.assertEqual(r[0], 200, r)
        state = self.admin_state()
        self.assertGreater(state['devices'][0]['lastSeen'], 0)
        self.assertNotIn(raw, self.access_path.read_text(encoding='utf-8'))

        # Admin input validation: Origin, JSON content type, exact fields,
        # label rules, and the loopback/local-key boundary.
        good = json.dumps({'label': 'Valid', 'unattended': True}).encode()
        no_origin = self.request('/api/access/devices', 'POST',
                                 {'Content-Type': 'application/json'}, good)
        self.assertEqual(no_origin[0], 403)
        wrong_origin = self.request('/api/access/devices', 'POST',
                                    {'Origin': 'https://attacker.test',
                                     'Content-Type': 'application/json'}, good)
        self.assertEqual(wrong_origin[0], 403)
        wrong_ct = self.request('/api/access/devices', 'POST',
                                {'Origin': self.origin, 'Content-Type': 'text/plain'}, good)
        self.assertEqual(wrong_ct[0], 400)
        bad_payloads = [
            b'{}',
            json.dumps({'label': 'x', 'unattended': False}).encode(),
            json.dumps({'label': 'x', 'unattended': True, 'extra': 1}).encode(),
            json.dumps({'label': '', 'unattended': True}).encode(),
            json.dumps({'label': '   ', 'unattended': True}).encode(),
            json.dumps({'label': 'a' * 129, 'unattended': True}).encode(),
            json.dumps({'label': 'line\nbreak', 'unattended': True}).encode(),
            b'{"label":"bad\xff","unattended":true}',
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                r = self.post('/api/access/devices', payload)
                self.assertEqual(r[0], 400, r)
        for extra in [{}, {'Origin': self.origin, 'Content-Type': 'application/json',
                           'X-Forwarded-For': '100.64.0.9'}]:
            r = self.request('/api/access/devices', 'POST', extra, good)
            self.assertEqual(r[0], 403)
        r = self.request('/api/access', headers={'X-Forwarded-For': '100.64.0.9'})
        self.assertEqual(r[0], 403)
        self.assertEqual(self.request('/api/access', port=p,
                                      headers={'Cookie': 'tr_device=' + raw})[0], 403)

        # Retired enrollment paths are ordinary paths on the Direct listener:
        # an approved device falls through to the normal router, and an
        # unapproved caller hits the normal approval gate.
        outer_cookie = {'Cookie': 'tr_device=' + raw}
        self.assertEqual(self.request('/', 'GET', outer_cookie, port=p)[0], 200)
        for path, method in [('/enroll', 'GET'), ('/api/enroll/arm', 'POST'),
                             ('/api/enroll/exchange', 'POST')]:
            approved = dict(outer_cookie, Origin=f'https://127.0.0.1:{p}',
                            **{'Content-Type': 'application/json'})
            self.assertEqual(self.request(path, method, approved, b'{}', port=p)[0],
                             404, path)
            unapproved = {'Origin': f'https://127.0.0.1:{p}',
                          'Content-Type': 'application/json'}
            r = self.request(path, method, unapproved, b'{}', port=p)
            self.assertEqual(r[0], 401, (path, r))
            self.assertIs(json.loads(r[2])['approvalRequired'], True)

        # Revoking the unattended device closes the cookie and clears it.
        r = self.post('/api/access/devices/' + device['id'] + '/revoke')
        self.assertEqual(r[0], 200, r)
        self.assertEqual(json.loads(r[2]), {'ok': True, 'sessionsClosed': 0})
        r = self.request('/api/status', port=p, headers={'Cookie': 'tr_device=' + raw})
        self.assertEqual(r[0], 401)
        self.assertIn('Max-Age=0', self.set_cookie(r[1]))
        self.assertIn('Secure', self.set_cookie(r[1]))
        self.assertEqual(self.admin_state()['devices'], [])

    def test_deny_expiry_and_empty_claim(self):
        p, _ = self.enable_approval_direct()
        # Missing cookie claims are 404 without a cookie-clearing header.
        r = self.request('/api/access/claim', port=p)
        self.assertEqual(r[0], 404)
        self.assertEqual(json.loads(r[2]), {'state': 'missing'})
        self.assertNotIn('set-cookie', r[1])

        def new_pending(ua):
            r = self.request('/', port=p, headers={'Accept': 'text/html', 'User-Agent': ua})
            self.assertEqual(r[0], 200)
            token = self.cookie_token(r[1])
            self.assertEqual(len(token), 64)
            state = self.admin_state()
            self.assertEqual(len(state['pending']), 1)
            return token, state['pending'][0]['id']

        # Deny tombstone: claim reports denied once, then the request is gone.
        token, pending = new_pending('agent-deny')
        self.assertEqual(self.request('/api/access/pending/' + pending + '/approve')[0], 405)
        r = self.post('/api/access/pending/' + pending + '/deny')
        self.assertEqual(r[0], 200, r)
        self.assertEqual(json.loads(r[2]), {'ok': True})
        r = self.post('/api/access/pending/' + pending + '/approve')
        self.assertEqual(r[0], 409)
        self.assertEqual(json.loads(r[2])['error'], 'Pending request already handled.')
        r = self.request('/api/access/claim', port=p, headers={'Cookie': 'tr_device=' + token})
        self.assertEqual(r[0], 200)
        self.assertEqual(json.loads(r[2]), {'state': 'denied'})
        self.assertIn('Max-Age=0', self.set_cookie(r[1]))
        r = self.post('/api/access/pending/' + pending + '/approve')
        self.assertEqual(r[0], 404)
        self.assertEqual(json.loads(r[2])['error'], 'Pending request not found.')

        # Per-IP pending cap stops the fifth unpaired browser with a 429 page.
        for _ in range(4):
            r = self.request('/', port=p, headers={'Accept': 'text/html', 'User-Agent': 'agent-cap'})
            self.assertEqual(r[0], 200)
        r = self.request('/', port=p, headers={'Accept': 'text/html', 'User-Agent': 'agent-cap'})
        self.assertEqual(r[0], 429)
        self.assertEqual(r[1].get('retry-after'), '60')
        self.assertIn(b'Too many approval requests', r[2])
        self.assertEqual(len(self.admin_state()['pending']), 4)

        # Clean the queue so the registry returns to a known state.
        for row in self.admin_state()['pending']:
            self.assertEqual(self.post('/api/access/pending/' + row['id'] + '/deny')[0], 200)

    def test_local_key_boundaries_and_disable_clears_pending(self):
        p, _ = self.enable_approval_direct()
        # An authenticated cookie does not open admin routes from the Direct listener.
        r = self.request('/', port=p, headers={'Accept': 'text/html'})
        token = self.cookie_token(r[1])
        self.assertEqual(self.request('/api/access', port=p, headers={'Cookie': 'tr_device=' + token})[0], 403)
        self.assertEqual(self.request('/api/access/claim', port=p)[0], 404)
        # Missing or wrong local key on the main listener is rejected.
        for extra in [{}, {'X-TailRemote-Local': '0' * 64}]:
            r = self.request('/api/access', headers=extra, include_local_key=False)
            self.assertEqual(r[0], 403)
        # Turning Direct off drops pending requests while the listener stops.
        self.assertEqual(len(self.admin_state()['pending']), 1)
        r = self.post('/api/direct', b'{"enabled":false}')
        self.assertEqual(r[0], 200, r)
        cfg = json.loads(r[2])
        self.assertIs(cfg['enabled'], False)
        self.assertIs(cfg['approvalRequired'], True)
        self.wait(lambda: self.admin_state()['pending'] == [])
        self.assertEqual(self.admin_state()['devices'], [])

    def test_https_certificate_in_approval_mode(self):
        # The admin loopback listener stays plaintext HTTP; the Direct listener
        # is HTTPS and exposes the certificate metadata only to loopback callers.
        status = json.loads(self.request('/api/status')[2])
        self.assertEqual(status['tls'], {'transport': 'http-loopback', 'selfSigned': False})

        p, cfg = self.enable_approval_direct()
        der = (self.tls_dir / 'cert.der').read_bytes()
        sha = hashlib.sha256(der).hexdigest()
        for u in cfg.get('urls', []):
            self.assertTrue(u.startswith('https://'), u)
            self.assertIn('#cert=' + sha, u)
        for address in cfg.get('addresses', []):
            self.assertTrue(address['url'].startswith('https://'), address)
            self.assertIn('#cert=' + sha, address['url'])

        local_tls = self.request('/api/tls')
        self.assertEqual(local_tls[0], 200, local_tls)
        body = json.loads(local_tls[2])
        self.assertEqual(body['tls']['transport'], 'https-direct')
        self.assertIs(body['tls']['selfSigned'], True)
        for key in ['certSha256', 'sha256']:
            self.assertEqual(body['tls'][key], sha)
        self.assertRegex(body['tls']['shortCode'],
                         r'^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$')
        self.assertIn('TailRemote', body['tls'].get('subject', ''))
        self.assertEqual(''.join(body['certPem'].split()),
                         ''.join(ssl.DER_cert_to_PEM_cert(der).split()))
        self.assertEqual(Path(body['certPath']).resolve(), (self.tls_dir / 'cert.der').resolve())
        self.assertEqual(self.request('/api/tls', include_local_key=False)[0], 403)
        self.assertEqual(self.request('/api/tls', headers={'X-Forwarded-For': '203.0.113.9'})[0], 403)

        # Approve a browser, then confirm `/api/tls` is still refused on Direct.
        r = self.request('/', port=p, headers={'Accept': 'text/html'})
        self.assertEqual(r[0], 200)
        token = self.cookie_token(r[1])
        pending = self.admin_state()['pending'][0]
        self.assertEqual(self.post('/api/access/pending/' + pending['id'] + '/approve')[0], 200)
        self.assertEqual(
            self.request('/api/tls', port=p, headers={'Cookie': 'tr_device=' + token})[0], 403)

        # Plaintext HTTP cannot reach the Direct listener.
        with socket.create_connection(('127.0.0.1', p), timeout=5) as plain:
            plain.sendall(self.header('/api/status', port=p, include_local_key=False))
            try:
                data = plain.recv(4096)
            except ConnectionResetError:
                data = b''
        self.assertNotIn(b'HTTP/', data)
        with self.assertRaises(ssl.SSLCertVerificationError):
            with ssl.create_default_context().wrap_socket(
                    socket.create_connection(('127.0.0.1', p), timeout=5),
                    server_hostname='127.0.0.1'):
                pass

if __name__ == '__main__': unittest.main(verbosity=2)
