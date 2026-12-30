"""Raw TCP tests of production Windows routes; no HTTP client/server library.
"""
import concurrent.futures
import hashlib
import json
import os
import queue
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib.parse import quote

EXE = Path(os.environ['LOCALAPPDATA']) / 'TailRemoteBuild-tailrtc/build-x64/Release/tailremote-http-test.exe'
if '--host' in sys.argv:
    i = sys.argv.index('--host')
    EXE = Path(sys.argv[i + 1]); del sys.argv[i:i + 2]

def payload(n):
    return (bytes(range(256)) * ((n + 255) // 256))[:n]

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
                        assert self.line() == b''; break
                    body += self.read(n); assert self.read(2) == b'\r\n'
            else: body = self.read(int(headers.get('content-length', 0)))
        return status, headers, body

def unused_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0)); return s.getsockname()[1]

class HTTPContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='tailremote-http-')
        self.root = Path(self.tmp.name); self.web = self.root / 'Web'; self.web.mkdir()
        self.files = self.root / 'files'; self.files.mkdir()
        self.index = b'<!doctype html><title>HTTP contract fixture</title>'
        (self.web / 'index.html').write_bytes(self.index)
        (self.root / 'private.txt').write_bytes(b'private parent resource')
        for name in ['app.js', 'style.css', 'image.webp', 'icon.png', 'icon.svg', 'app.webmanifest']:
            (self.web / name).write_bytes(('fixture:' + name).encode())
        self.log = open(self.root / 'host.log', 'w')
        self.key_path = self.root / 'local.key'
        self.access_path = self.root / 'access.json'
        self.tls_dir = self.root / 'tls'
        self.ssl_context = None
        self.cert_der = None
        self.last_direct_cfg = None
        env = os.environ.copy()
        env['TAILREMOTE_HTTP_TEST_ACCESS_FILE'] = str(self.access_path)
        env['TAILREMOTE_HTTP_TEST_TLS_DIR'] = str(self.tls_dir)
        self.proc = subprocess.Popen([str(EXE), str(self.web), str(self.files), str(self.key_path)],
                                     stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=self.log, text=True, env=env)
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
            self.assertFalse(self.key_path.exists())
        finally:
            for h in (self.proc.stdin, self.proc.stdout, self.log):
                try: h.close()
                except OSError: pass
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
        if 'content-length' not in lower and 'transfer-encoding' not in lower: h['Content-Length'] = str(len(body))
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
    def direct(self, port=None, **fields):
        fields.setdefault('enabled', True)
        if port: fields['port'] = port
        result = self.post('/api/direct', json.dumps(fields).encode())
        self.assertEqual(result[0], 200, result)
        return json.loads(result[2])
    def enable(self):
        p = unused_port(); cfg = self.direct(p)
        self.tls_dir.mkdir(exist_ok=True)
        self.wait(lambda: (self.tls_dir / 'cert.der').exists())
        self.direct_tls(refresh=True)
        self.wait(lambda: self.request('/api/status', port=p)[0] == 401)
        self.last_direct_cfg = cfg
        token, self.last_device_id = self.add_device()
        return p, token
    def add_device(self, label='Test unattended device'):
        r = self.post('/api/access/devices',
                      json.dumps({'label': label, 'unattended': True}).encode())
        self.assertEqual(r[0], 201, r)
        body = json.loads(r[2])
        return body['cookie']['value'], body['device']['id']
    def upload(self, name, body, chunked=False, **kw):
        h = {'Origin': self.origin, 'X-Filename': name}; h.update(kw.pop('headers', {}))
        if chunked:
            h['Transfer-Encoding'] = 'chunked'
            body = b''.join(f'{len(b):x}\r\n'.encode() + b + b'\r\n' for b in body) + b'0\r\n\r\n'
        r = self.request('/api/files/upload', 'POST', h, body, **kw)
        self.assertEqual(r[0], 200, r)
        return json.loads(r[2])
    def test_fragmented_headers_sequential_keepalive(self):
        with Wire(self.port) as c:
            for b in self.header(): c.send(bytes([b]))
            self.assertEqual(c.response()[2], self.index)
            for path, method in [('/style.css', 'HEAD'), ('/app.js', 'GET'), ('/api/device', 'GET')]:
                c.send(self.header(path, method)); r = c.response(head=method == 'HEAD')
                self.assertEqual(r[0], 200)
                if method == 'HEAD': self.assertEqual(r[2], b'')
    def test_shutdown_with_idle_keepalive(self):
        with Wire(self.port) as c:
            c.send(self.header())
            self.assertEqual(c.response()[0], 200)
            self.proc.stdin.write('stop\n')
            self.proc.stdin.flush()
            self.assertEqual(self.proc.wait(timeout=4), 0)
    def test_expect_continue(self):
        b = payload(65536)
        with Wire(self.port) as c:
            c.send(self.header('/api/files/upload', 'POST', {'Origin': self.origin, 'X-Filename': 'expect.bin', 'Expect': '100-continue'}, b))
            self.assertEqual(c.response()[0], 100)
            c.send(b); self.assertEqual(c.response()[0], 200)
        self.assertEqual((self.files / 'expect.bin').read_bytes(), b)
    def test_chunked_single_multiple_empty(self):
        for chunks in [[b'hello'], [b'one', b'two', b'three'], []]:
            with self.subTest(chunks=len(chunks)):
                name = f'chunk-{len(chunks)}.bin'; r = self.upload(name, chunks, True)
                self.assertEqual(r['size'], len(b''.join(chunks)))
                self.assertEqual((self.files / name).read_bytes(), b''.join(chunks))
    def test_large_content_length_upload(self):
        b = payload(8 * 1024 * 1024 + 73); r = self.upload('large.bin', b)
        self.assertEqual(r['size'], len(b)); self.assertEqual(hashlib.sha256((self.files / 'large.bin').read_bytes()).digest(), hashlib.sha256(b).digest())
    def test_large_chunked_upload(self):
        b = payload(8 * 1024 * 1024 + 37); r = self.upload('large.bin', [b[i:i+65536] for i in range(0, len(b), 65536)], True)
        self.assertEqual(r['size'], len(b)); self.assertEqual((self.files / 'large.bin').read_bytes(), b)
    def test_lowercase_headers_filename_destination(self):
        b = b'lowercase headers'
        r = self.request('/api/files/upload', 'POST', {'origin': self.origin, 'x-filename': 'lower.bin', 'x-destination': 'Downloads'}, b)
        self.assertEqual(r[0], 200); self.assertEqual(json.loads(r[2]), {'name': 'lower.bin', 'path': 'lower.bin', 'destination': 'downloads', 'size': len(b)})
        self.assertEqual((self.files / 'lower.bin').read_bytes(), b)
    def test_malformed_chunk_cleanup(self):
        with Wire(self.port) as c:
            c.send(self.header('/api/files/upload', 'POST', {'Origin': self.origin, 'X-Filename': 'bad.bin', 'Transfer-Encoding': 'chunked'}))
            c.send(b'3\r\nabc\r\ninvalid\r\n')
            r = c.response(); self.assertEqual(r[0], 500)
            self.assertEqual(json.loads(r[2])["error"], "File upload failed")
        self.wait(lambda: not (self.files / 'bad.bin').exists()); self.assertEqual(self.request()[0], 200)
    def interrupted(self, chunked=False, reset=False):
        name = 'partial.bin'; file = self.files / name; c = Wire(self.port)
        h = {'Origin': self.origin, 'X-Filename': name}
        h.update({'Transfer-Encoding': 'chunked'} if chunked else {'Content-Length': str(8*1024*1024)})
        c.send(self.header('/api/files/upload', 'POST', h))
        c.send((b'10000\r\n' if chunked else b'') + payload(65536) + (b'\r\n' if chunked else b''))
        self.wait(lambda: file.exists() and file.stat().st_size > 0)
        c.close(reset); self.wait(lambda: not file.exists())
        self.assertEqual(self.request()[0], 200)
    def test_disconnect_fin_cleanup(self): self.interrupted()
    def test_disconnect_reset_cleanup(self): self.interrupted(reset=True)
    def test_chunked_premature_eof_cleanup(self): self.interrupted(chunked=True)
    def test_large_download_utf8_unknown_token(self):
        b = payload(8*1024*1024+97); (self.files / '文件 café.png').write_bytes(b)
        r = self.request('/api/files/download?token=known'); self.assertEqual(r[0], 200); self.assertEqual(r[2], b)
        self.assertEqual(r[1]['content-type'], 'application/octet-stream')
        self.assertEqual(r[1]['content-disposition'], 'attachment; filename="______ caf__.png"; filename*=UTF-8\'\'' + quote('文件 café.png'))
        for path in ['/api/files/download', '/api/files/download?token=unknown']:
            self.assertEqual(self.request(path)[0], 404)
    def test_empty_and_head_download_reuse(self):
        file = self.files / '文件 café.png'
        file.write_bytes(b'')
        with Wire(self.port) as c:
            c.send(self.header('/api/files/download?token=known', 'HEAD'))
            h = c.response(head=True)
            self.assertEqual(h[0], 200); self.assertEqual(h[2], b''); self.assertEqual(int(h[1]['content-length']), 0)
            self.assertIn('attachment;', h[1]['content-disposition'])
            c.send(self.header('/api/files/download?token=known', 'GET'))
            g = c.response()
            self.assertEqual(g[0], 200); self.assertEqual(g[2], b''); self.assertEqual(int(g[1]['content-length']), 0)
        def released():
            try: file.unlink(); return True
            except PermissionError: return False
        self.wait(released)
    def test_stalled_download_other_connections_and_release(self):
        file = self.files / '文件 café.png'
        with file.open('wb') as f: f.truncate(64*1024*1024)
        with Wire(self.port) as c:
            c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
            c.send(self.header('/api/files/download?token=known'))
            self.assertEqual(c.response(head=True)[0], 200)
            start = time.monotonic(); self.assertEqual(self.request('/api/device')[0], 200)
            self.assertLess(time.monotonic() - start, 2)
        # Windows denies delete while the production ifstream is held.
        def released():
            try: file.unlink(); return True
            except PermissionError: return False
        self.wait(released)
    def test_static_mime_head_traversal(self):
        for path in ['/', '/display/1']:
            r = self.request(path); self.assertEqual(r[0], 200); self.assertEqual(r[2], self.index)
            self.assertEqual(r[1]['content-type'], 'text/html; charset=utf-8')
            self.assertEqual(r[1]['x-frame-options'], 'DENY'); self.assertEqual(r[1]['x-content-type-options'], 'nosniff')
        for file, mime in [('app.js', 'text/javascript'), ('style.css','text/css'), ('image.webp','image/webp'), ('icon.png','image/png'), ('icon.svg','image/svg+xml'), ('app.webmanifest','application/octet-stream')]:
            with self.subTest(file=file):
                r = self.request('/'+file); self.assertEqual(r[0], 200); self.assertEqual(r[1]['content-type'], mime)
                self.assertEqual(r[2], ('fixture:'+file).encode()); head=self.request('/'+file, 'HEAD'); self.assertEqual(head[0],200); self.assertEqual(head[2], b''); self.assertEqual(int(head[1]['content-length']),len(r[2]))
        for p in ['/../private.txt', '/%2e%2e/private.txt', '/sub/file.js', '/missing.js']:
            self.assertEqual(self.request(p)[0], 404)
    def test_loopback_security(self):
        for h in [{'Tailscale-Funnel-Request':'true'}, {'Host':'unknown.test'}, {'X-Forwarded-For':'100.64.0.9'}, {'Host':'unknown.test','X-Forwarded-For':'100.64.0.9'}]:
            self.assertEqual(self.request(headers=h)[0], 403)
        for path in ['/api/offer', '/api/files/upload']:
            for h in [{}, {'Origin':'http://attacker.test'},
                      {'Origin':'https://127.0.0.1:'+str(self.port)}]:
                self.assertEqual(self.request(path, 'POST', h)[0], 403)
        with Wire(self.port) as c:
            c.send('GET / HTTP/1.1\r\n\r\n'); self.assertEqual(c.response()[0], 403)
    def test_direct_approval_only_bootstrap_and_auth(self):
        p, token = self.enable()
        origin = f'https://127.0.0.1:{p}'
        cookie = {'Cookie': 'tr_device=' + token}
        # An approved tr_device cookie is the only browser credential.
        r = self.request('/api/status', headers=dict(cookie, **{'X-Forwarded-For': '203.0.113.5'}), port=p)
        self.assertEqual(r[0], 200)
        self.assertFalse(json.loads(r[2])['localSettings'])
        # Legacy shared-token material is never accepted and never sets tr_direct.
        for path in ['/T/A3K9M7', '/t/A3K9M7', '/api/auth']:
            r = self.request(path, 'POST' if path == '/api/auth' else 'GET',
                             dict(cookie, Origin=origin), b'{"token":"A3K9M7"}', port=p)
            self.assertEqual(r[0], 404, (path, r))
            self.assertNotIn('location', r[1])
            self.assertNotIn('tr_direct=', r[1].get('set-cookie', ''))
            self.assertNotIn('set-cookie', r[1])
        for cookie_value in ['tr_direct=A3K9M7', 'tr_auth=A3K9M7']:
            r = self.request('/api/status', headers={'Cookie': cookie_value}, port=p)
            self.assertEqual(r[0], 401)
            self.assertIs(json.loads(r[2])['approvalRequired'], True)
        # Unapproved navigation gets a pre-issued tr_device cookie and waiting page.
        r = self.request('/?token=A3K9M7&other=value', port=p,
                         headers={'Accept': 'text/html'})
        self.assertEqual(r[0], 200)
        self.assertIn('text/html', r[1]['content-type'])
        sc = r[1].get('set-cookie', '')
        self.assertTrue(sc.startswith('tr_device='), sc)
        self.assertNotIn('tr_direct=', sc)
        for text in ['HttpOnly', 'SameSite=Lax', 'Path=/', 'Max-Age=31536000', 'Secure']:
            self.assertIn(text, sc)
        self.assertNotIn('Domain=', sc)
        pending_cookie = sc.split(';', 1)[0]
        r = self.request('/api/status', headers={'Cookie': pending_cookie}, port=p)
        self.assertEqual(r[0], 401)
        self.assertNotIn('set-cookie', r[1])
        self.assertEqual(json.loads(r[2]),
                         {'error': 'Device approval required.', 'authRequired': True,
                          'approvalRequired': True})
        # Unknown or cleared cookies are rejected and cleared, with exact attrs.
        for bad_cookie in ['tr_device=wrong', 'tr_device=']:
            r = self.request('/api/status', headers={'Cookie': bad_cookie}, port=p)
            self.assertEqual(r[0], 401)
            clear = r[1].get('set-cookie', '')
            self.assertTrue(clear.startswith('tr_device=;'), clear)
            for text in ['HttpOnly', 'Secure', 'SameSite=Lax', 'Path=/', 'Max-Age=0']:
                self.assertIn(text, clear)
        # Legacy token paths, even with an approved cookie, are 404; admin paths are 403.
        for path in ['/api/direct', '/api/settings', '/api/peers']:
            self.assertEqual(self.request(path, port=p)[0], 403)
            self.assertEqual(self.request(path, headers=cookie, port=p)[0], 403)
            self.assertEqual(self.post(path, b'{}', headers=dict(cookie, Origin=origin), port=p)[0], 403)
        self.assertEqual(self.request('/', port=p, headers=dict(cookie, Origin=origin))[0], 200)
        # Retired enrollment paths are ordinary paths: an approved device
        # passes the Direct gate and falls through to the normal router (404),
        # while an unapproved caller hits the normal approval gate (401).
        for path in ['/enroll', '/api/enroll/arm', '/api/enroll/exchange']:
            r = self.request(path, 'POST' if path != '/enroll' else 'GET',
                             dict(cookie, Origin=origin, **{'Content-Type': 'application/json'}),
                             b'{}', port=p)
            self.assertEqual(r[0], 404, (path, r))
        for path, method in [('/enroll', 'GET'), ('/api/enroll/arm', 'POST'),
                             ('/api/enroll/exchange', 'POST')]:
            r = self.request(path, method,
                             {'Origin': origin, 'Content-Type': 'application/json'},
                             b'{}', port=p)
            self.assertEqual(r[0], 401, (path, r))
            self.assertIs(json.loads(r[2])['approvalRequired'], True)
        self.assertEqual(self.request(headers=dict(cookie, **{'Tailscale-Funnel-Request': 'true'}),
                                      port=p)[0], 403)
        # Approved browser state changes require the exact Direct origin.
        for extra in [{}, {'Origin': 'http://127.0.0.1:' + str(p)},
                      {'Origin': 'https://wrong.test'}]:
            self.assertEqual(self.request('/api/files/upload', 'POST',
                                          dict(cookie, **extra), b'abc', port=p)[0], 403)
    def test_direct_https_tls_contract(self):
        # Direct is HTTPS-only: a fresh self-signed identity is generated,
        # served with a #cert fragment, and `/api/tls` remains loopback-only.
        p, token = self.enable()
        der = (self.tls_dir / 'cert.der').read_bytes()
        self.assertEqual((self.tls_dir / 'key.pkcs8').exists(), True)
        sha = hashlib.sha256(der).hexdigest()
        display = ':'.join(sha[i:i + 2] for i in range(0, len(sha), 2)).upper()

        cfg = self.last_direct_cfg
        self.assertNotIn('error', cfg)
        for address in cfg.get('addresses', []):
            self.assertTrue(address['url'].startswith('https://'), address)
            self.assertTrue(address['url'].endswith('#cert=' + sha), address)
        for u in cfg.get('urls', []):
            self.assertTrue(u.startswith('https://'), u)
            self.assertIn('#cert=' + sha, u)

        status = json.loads(self.request('/api/status')[2])
        self.assertEqual(status['tls'], {'transport': 'http-loopback', 'selfSigned': False})
        self.assertTrue(all(a['url'].startswith('https://') for a in status['direct'].get('addresses', [])))

        direct_resp = self.request('/api/status', headers={'Cookie': 'tr_device=' + token}, port=p)
        direct_status = json.loads(direct_resp[2])
        tls = direct_status['tls']
        self.assertEqual(tls['transport'], 'https-direct')
        self.assertIs(tls['selfSigned'], True)
        for key in ['certSha256', 'sha256']:
            self.assertEqual(tls[key], sha)
        for key in ['certSha256Display', 'sha256Display']:
            self.assertEqual(tls[key], display)
        self.assertRegex(tls['shortCode'], r'^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$')
        self.assertNotIn('certPem', tls)
        self.assertNotIn('certPath', tls)
        self.assertTrue(all(a['url'].startswith('https://') and a['url'].endswith('#cert=' + sha)
                            for a in direct_status['direct'].get('addresses', [])))
        self.assertNotIn('strict-transport-security', direct_resp[1])

        local_tls = self.request('/api/tls')
        self.assertEqual(local_tls[0], 200, local_tls)
        body = json.loads(local_tls[2])
        self.assertEqual(body['tls']['certSha256'], sha)
        self.assertEqual(body['tls']['transport'], 'https-direct')
        self.assertIs(body['tls']['selfSigned'], True)
        self.assertEqual(body['tls']['shortCode'], tls['shortCode'])
        self.assertEqual(''.join(body['certPem'].split()), ''.join(ssl.DER_cert_to_PEM_cert(der).split()))
        self.assertEqual(Path(body['certPath']).resolve(), (self.tls_dir / 'cert.der').resolve())

        self.assertEqual(self.request('/api/tls', include_local_key=False)[0], 403)
        self.assertEqual(self.request('/api/tls', headers={'X-Forwarded-For': '203.0.113.9'})[0], 403)
        self.assertEqual(
            self.request('/api/tls', port=p, headers={'Cookie': 'tr_device=' + token})[0], 403)

        # Direct HTTPS serves the certificate-backed listener, never plaintext HTTP.
        with socket.create_connection(('127.0.0.1', p), timeout=5) as plain:
            plain.sendall(self.header('/api/status', port=p, include_local_key=False))
            try:
                data = plain.recv(4096)
            except ConnectionResetError:
                data = b''
        self.assertNotIn(b'HTTP/', data)
        self.assertNotIn(b'200 OK', data)

        # The self-signed certificate is not in the system trust store.
        untrusted = ssl.create_default_context()
        with self.assertRaises(ssl.SSLCertVerificationError):
            with untrusted.wrap_socket(socket.create_connection(('127.0.0.1', p), timeout=5),
                                       server_hostname='127.0.0.1'):
                pass
    def test_direct_certificate_rotation(self):
        p, token = self.enable()
        old_sha = hashlib.sha256((self.tls_dir / 'cert.der').read_bytes()).hexdigest()
        old_context = self.direct_tls()
        cfg = self.direct(p, rotateCertificate=True)
        new_sha = hashlib.sha256((self.tls_dir / 'cert.der').read_bytes()).hexdigest()
        self.assertNotEqual(old_sha, new_sha)
        for address in cfg.get('addresses', []):
            self.assertIn('#cert=' + new_sha, address['url'])
        for u in cfg.get('urls', []):
            self.assertIn('#cert=' + new_sha, u)

        # Old trust anchor no longer verifies; the refreshed anchor does.
        with self.assertRaises(ssl.SSLCertVerificationError):
            with Wire(p, old_context):
                pass
        self.direct_tls(refresh=True)
        self.assertEqual(
            self.request('/api/status', headers={'Cookie': 'tr_device=' + token}, port=p)[0], 200)
        status = json.loads(
            self.request('/api/status', headers={'Cookie': 'tr_device=' + token}, port=p)[2])
        self.assertEqual(status['tls']['certSha256'], new_sha)
        self.assertEqual(status['direct']['port'], p)
        self.assertNotIn('error', status['direct'])
    def test_direct_tls_keepalive_and_pipelining(self):
        p, token = self.enable()
        cookie = {'Cookie': 'tr_device=' + token}
        with Wire(p, self.direct_tls()) as c:
            # Sequential keep-alive requests reuse one TLS stream/context.
            for _ in range(3):
                c.send(self.header('/api/status', port=p, headers=cookie))
                status, headers, body = c.response()
                self.assertEqual(status, 200, body)
                self.assertEqual(json.loads(body)['tls']['transport'], 'https-direct')
            # Two requests coalesced into one write exercise buffered plaintext
            # and TLS record/extra-ciphertext handling on the same connection.
            c.send(self.header('/api/status', port=p, headers=cookie) +
                   self.header('/api/device', port=p, headers=cookie))
            first = c.response()
            second = c.response()
            self.assertEqual(first[0], 200, first)
            self.assertEqual(second[0], 200, second)
            self.assertEqual(json.loads(first[2])['direct']['port'], p)
            self.assertEqual(json.loads(second[2])['service'], 'tailremote')
    def test_direct_file_auth_origin(self):
        p, token = self.enable(); cookie = {'Cookie':'tr_device='+token}; origin=f'https://127.0.0.1:{p}'
        b=payload(32768); (self.files/'文件 café.png').write_bytes(b)
        for path, method in [('/api/files/upload','POST'),('/api/files/download?token=known','GET')]:
            r=self.request(path,method,{'Origin':origin},port=p); self.assertEqual(r[0],401); self.assertTrue(json.loads(r[2])['authRequired'])
        for h in [cookie,dict(cookie,Origin='http://127.0.0.1:'+str(p)),
                  dict(cookie,Origin='https://wrong.test')]:
            self.assertEqual(self.request('/api/files/upload','POST',h,port=p)[0],403)
        self.upload('direct.bin',b,headers=dict(cookie,Origin=origin),port=p)
        self.assertEqual((self.files/'direct.bin').read_bytes(),b)
        self.assertEqual(self.request('/api/files/download?token=known',headers=cookie,port=p)[2],b)
    def test_direct_device_revocation_and_invalid_cookie(self):
        p, token = self.enable()
        for t in ['wrong', '']:
            r = self.request('/api/status', headers={'Cookie': 'tr_device=' + t}, port=p)
            self.assertEqual(r[0], 401)
            self.assertIn('tr_device=;', r[1].get('set-cookie', ''))
            self.assertIn('Max-Age=0', r[1].get('set-cookie', ''))
        r = self.request('/api/status', headers={'Cookie': 'tr_direct=old; tr_auth=old'}, port=p)
        self.assertEqual(r[0], 401)
        second, second_id = self.add_device('Second device')
        self.assertNotEqual(second, token)
        r = self.post('/api/access/devices/' + self.last_device_id + '/revoke')
        self.assertEqual(r[0], 200, r)
        self.assertEqual(json.loads(r[2]), {'ok': True, 'sessionsClosed': 0})
        self.assertEqual(self.request('/api/status', headers={'Cookie': 'tr_device=' + token},
                                      port=p)[0], 401)
        self.assertEqual(self.request('/api/status', headers={'Cookie': 'tr_device=' + second},
                                      port=p)[0], 200)
    def test_direct_pending_cap(self):
        p, _ = self.enable()
        for _ in range(4):
            r = self.request('/', headers={'Accept': 'text/html'}, port=p)
            self.assertEqual(r[0], 200, r)
            self.assertTrue(r[1].get('set-cookie', '').startswith('tr_device='))
        r = self.request('/', headers={'Accept': 'text/html'}, port=p)
        self.assertEqual(r[0], 429)
        self.assertEqual(r[1].get('retry-after'), '60')
        self.assertIn(b'Too many approval requests', r[2])
        state = json.loads(self.request('/api/access')[2])
        self.assertEqual(len(state['pending']), 4)
    def test_direct_hot_swap_rollback_disable(self):
        p,token=self.enable(); q=unused_port(); self.direct(q)
        cookie = {'Cookie':'tr_device='+token}
        self.wait(lambda:self.request('/api/status',headers=cookie,port=q)[0]==200)
        with self.assertRaises(OSError): socket.create_connection(('127.0.0.1',p),timeout=1)
        with socket.socket() as held:
            held.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            held.bind(('0.0.0.0',0)); held.listen(); occupied=held.getsockname()[1]
            r=self.post('/api/direct',json.dumps({'enabled':True,'port':occupied,'rotateCertificate':True}).encode()); self.assertEqual(r[0],500)
            self.assertEqual(self.request('/api/status',headers=cookie,port=q)[0],200)
        self.direct(enabled=False)
        with self.assertRaises(OSError): socket.create_connection(('127.0.0.1',q),timeout=1)
        self.assertEqual(self.request()[0],200)
    def test_api_body_limits(self):
        # /api/settings is forbidden in test mode after body parsing; no settings are written.
        for path,limit,accepted in [('/api/settings',512*1024,403),('/api/clipboard',4*1024*1024,400)]:
            r=self.post(path,b' '*limit); self.assertEqual(r[0],accepted)
            with Wire(self.port) as c:
                c.send(self.header(path,'POST',{'Origin':self.origin,'Content-Length':str(limit+1)}))
                self.assertEqual(c.response()[0],413)
    def test_chunked_api_and_malformed_json(self):
        p,token=self.enable()
        origin=f'https://127.0.0.1:{p}'
        r=self.request('/api/offer','POST',
                       {'Cookie':'tr_device='+token,'Origin':origin,'Transfer-Encoding':'chunked'},
                       b'2\r\n{}\r\n0\r\n\r\n',p)
        self.assertEqual(r[0],411)
        self.assertEqual(self.post('/api/wake',b'{')[0],400)
    def test_coalesced_keepalive(self):
        body = b'abc'
        upload = self.header('/api/files/upload', 'POST', {'Origin': self.origin}, body)
        with Wire(self.port) as c:
            c.send(self.header('/app.js') + upload + body + self.header('/api/device', headers={'Connection':'close'}))
            self.assertEqual(c.response()[2],b'fixture:app.js')
            r = c.response(); self.assertEqual(r[0],200); self.assertEqual(json.loads(r[2])['size'],3)
            self.assertEqual(c.response()[0],200)
            with self.assertRaises(EOFError): c.response()
    def assert_rejected(self, connection, status):
        actual, headers, _ = connection.response()
        self.assertEqual(actual, status)
        self.assertEqual(headers['connection'], 'close')
        self.assertEqual(connection.buf, b'')
        self.assertEqual(connection.sock.recv(1), b'')
    def test_rejected_post_unread_body(self):
        direct, _ = self.enable()
        for port, path, headers, status in [
            (direct, '/api/files/upload', {}, 401),
            (self.port, '/api/settings', {'Origin': self.origin, 'Content-Length': str(512*1024+1)}, 413),
            (self.port, '/api/offer', {}, 403),
        ]:
            with self.subTest(status=status), Wire(port, None if port == self.port else self.direct_tls()) as c:
                c.send(self.header(path, 'POST', headers, b'abc', port) + b'abc' + self.header(port=port))
                self.assert_rejected(c, status)
    def test_expect_rejection_without_body(self):
        port, token = self.enable()
        cookie = {'Cookie':'tr_device='+token}
        origin = f'https://127.0.0.1:{port}'
        for path, headers, status in [
            ('/api/files/upload', {}, 401),
            ('/api/files/upload', dict(cookie, Origin='https://wrong.test'), 403),
            ('/api/offer', dict(cookie, Origin=origin, **{'Content-Length':str(512*1024+1)}), 413),
        ]:
            with self.subTest(status=status), Wire(port, self.direct_tls()) as c:
                c.send(self.header(path, 'POST', dict(headers, Expect='100-continue'), b'abc', port))
                self.assert_rejected(c, status)
    def test_oversized_header(self):
        with Wire(self.port) as c:
            c.send(self.header(headers={'X-Large':'a'*65536}))
            self.assert_rejected(c, 431)
        self.assertEqual(self.request()[0],200)
    def test_unsupported_api_transfer_encoding(self):
        with Wire(self.port) as c:
            c.send(self.header('/api/offer','POST',{'Origin':self.origin,'Transfer-Encoding':'gzip'}))
            self.assert_rejected(c, 400)
    def test_invalid_content_length(self):
        for value in ['invalid','18446744073709551616','-1']:
            with self.subTest(value=value), Wire(self.port) as c:
                c.send(self.header('/api/settings','POST',{'Origin':self.origin,'Content-Length':value}))
                self.assert_rejected(c, 400)
    def test_transfer_encoding_with_content_length(self):
        with Wire(self.port) as c:
            h = self.header('/api/files/upload','POST',{'Origin':self.origin,'X-Filename':'tecl.bin',
                            'Transfer-Encoding':'chunked','Content-Length':'5'})
            c.send(h + b'0\r\n\r\n' + self.header())
            self.assert_rejected(c, 400)
            self.assertFalse((self.files/'tecl.bin').exists())
    def test_conflicting_duplicate_content_lengths(self):
        with Wire(self.port) as c:
            h = self.header('/api/files/upload','POST',{'Origin':self.origin,'X-Filename':'duplicate.bin','Content-Length':'3'})
            c.send(h[:-2] + b'Content-Length: 9\r\n\r\nabc' + self.header())
            self.assert_rejected(c, 400)
            self.assertFalse((self.files/'duplicate.bin').exists())
    def test_chunk_extensions_trailers_and_pipeline(self):
        with Wire(self.port) as c:
            h = self.header('/api/files/upload', 'POST', {'Origin':self.origin,'Transfer-Encoding':'chunked',
                            'X-Filename':'extended.bin'})
            c.send(h + b'3;name=value\r\nabc\r\n0\r\nX-Checksum: ok\r\n\r\n' + self.header())
            self.assertEqual(c.response()[0], 200)
            self.assertEqual(c.response()[2], self.index)
            self.assertEqual((self.files/'extended.bin').read_bytes(), b'abc')
    def test_direct_api_body_limit_and_origin(self):
        p,token=self.enable(); origin=f'https://127.0.0.1:{p}'; cookie={'Cookie':'tr_device='+token}
        for h in [cookie,
                  dict(cookie,Origin='https://wrong.test'),
                  dict(cookie,Origin=f'http://127.0.0.1:{p}')]:
            self.assertEqual(self.request('/api/files/upload','POST',h,b'abc',p)[0],403)
        with Wire(p, self.direct_tls()) as c:
            c.send(self.header('/api/offer','POST',dict(cookie,Origin=origin,
                          **{'Content-Length':str(512*1024+1),'Connection':'close'}),port=p))
            self.assertEqual(c.response()[0],413)
        r=self.post('/api/files/upload',b'x',headers=dict(cookie,Origin=origin.upper(),
                   **{'X-Filename':'upper.bin'}),port=p)
        self.assertEqual(r[0],200)
    def test_upload_filename_sanitization_and_exclusive_collision(self):
        self.upload('../leaf.bin',b'first')
        r=self.upload('leaf.bin',b'second')
        self.assertEqual(r['name'],'leaf (1).bin')
        self.assertEqual((self.files/'leaf.bin').read_bytes(),b'first')
        self.assertEqual((self.files/'leaf (1).bin').read_bytes(),b'second')
    def test_twenty_concurrent_mixed_requests(self):
        def run(i):
            if i%3==0: self.assertEqual(self.request('/style.css')[2],b'fixture:style.css')
            elif i%3==1: self.assertEqual(json.loads(self.request('/api/device')[2])['service'],'tailremote')
            else:
                b=payload(128*1024+i); self.upload(f'concurrent-{i}.bin',b); self.assertEqual((self.files/f'concurrent-{i}.bin').read_bytes(),b)
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool: list(pool.map(run,range(20)))
    def test_loopback_management_requires_local_key(self):
        wrong = '0' * 64
        for path, method, extra in [
            ('/', 'GET', {}),
            ('/api/status', 'GET', {}),
            ('/api/peers', 'GET', {}),
            ('/api/direct', 'POST', {'Origin': self.origin}),
            ('/api/settings', 'POST', {'Origin': self.origin}),
        ]:
            body = b'{}' if method == 'POST' else b''
            self.assertEqual(self.request(path, method, extra, body, include_local_key=False)[0], 403)
            self.assertEqual(self.request(path, method, dict(extra, **{'X-TailRemote-Local': wrong}), body, include_local_key=False)[0], 403)
        st_resp = self.request('/api/status')
        self.assertEqual(st_resp[0], 200)
        st_json = json.loads(st_resp[2])
        dev_resp = self.request('/api/device')
        self.assertEqual(dev_resp[0], 200)
        dev_json = json.loads(dev_resp[2])
        self.assertTrue(isinstance(st_json.get('deviceId'), str) and len(st_json['deviceId']) >= 16)
        self.assertEqual(st_json['deviceId'], dev_json.get('deviceId'))
        self.assertEqual(self.request('/api/direct', 'POST', {}, b'{}')[0], 403)
        self.assertEqual(self.post('/api/direct', b'{}')[0], 200)

if __name__ == '__main__': unittest.main(verbosity=2)
