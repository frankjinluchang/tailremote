#!/usr/bin/env python3
"""Raw TCP contract, security, and chaos stress suite for Linux tailhttp."""

import base64
import concurrent.futures
import contextlib
import http.client
import select
import ssl
import hashlib
import json
import os
from pathlib import Path
import queue
import socket
import struct
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest


HOST_BIN = Path('/tmp/tailremote-build/tailhttp_test_host')
if '--host' in sys.argv:
    idx = sys.argv.index('--host')
    HOST_BIN = Path(sys.argv[idx + 1])
    del sys.argv[idx:idx + 2]


def make_payload(n: int) -> bytes:
    block = bytes(range(256))
    return (block * ((n + 255) // 256))[:n]


def proc_fd_count(pid: int) -> int:
    return len(os.listdir(f'/proc/{pid}/fd'))


def proc_rss_kb(pid: int) -> int:
    with open(f'/proc/{pid}/status', 'r', encoding='utf-8') as f:
        for line in f:
            if line.startswith('VmRSS:'):
                return int(line.split()[1])
    return 0


class RawWire:
    def __init__(self, port: int, timeout: float = 10.0):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b''

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self, reset: bool = False):
        if reset:
            try:
                self.sock.setsockopt(
                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)
                )
            except OSError:
                pass
        try:
            self.sock.close()
        except OSError:
            pass

    def send(self, data):
        raw = data.encode('latin-1') if isinstance(data, str) else data
        self.sock.sendall(raw)

    def _read_more(self) -> bytes:
        chunk = self.sock.recv(65536)
        if not chunk:
            raise EOFError('connection closed')
        return chunk

    def read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(max(65536, n - len(self.buf)))
            if not chunk:
                raise EOFError('connection closed')
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_line(self) -> bytes:
        while b'\r\n' not in self.buf:
            self.buf += self._read_more()
        line, self.buf = self.buf.split(b'\r\n', 1)
        return line

    def read_response(self):
        status_line = self.read_line()
        parts = status_line.split(b' ', 2)
        status = int(parts[1])
        headers = {}
        while True:
            line = self.read_line()
            if not line:
                break
            k, v = line.split(b':', 1)
            headers[k.decode('latin-1').lower()] = v.strip().decode('latin-1')
        body = b''
        if status >= 200 and status not in (204, 304):
            cl = int(headers.get('content-length', '0'))
            if cl > 0:
                body = self.read_exact(cl)
        return status, headers, body


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path, timeout=5.0):
        super().__init__('localhost', timeout=timeout)
        self.socket_path = str(socket_path)

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


class TailHTTPContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not HOST_BIN.exists():
            raise RuntimeError(f'tailhttp_test_host binary not found: {HOST_BIN}')
        cls.tmp = tempfile.TemporaryDirectory(prefix='tailhttp-contract-')
        cls.root = Path(cls.tmp.name)
        cls.web = cls.root / 'web'
        cls.uploads = cls.root / 'uploads'
        cls.web.mkdir()
        cls.uploads.mkdir()

        cls.index_bytes = b'<!doctype html><title>tailhttp</title>'
        (cls.web / 'index.html').write_bytes(cls.index_bytes)
        (cls.web / 'app.js').write_bytes(b'console.log("tailhttp");')
        (cls.web / 'style.css').write_bytes(b'body { margin: 0; }')
        cls.i18n_locales = ('zh-Hans', 'zh-Hant', 'ja', 'ko', 'de', 'fr', 'es', 'pt')
        cls.i18n_dir = cls.web / 'i18n'
        cls.i18n_dir.mkdir()
        cls.i18n_packs = {}
        for lang in cls.i18n_locales:
            payload = ('{"stage.aria":"fixture:' + lang + '"}').encode()
            cls.i18n_packs[lang] = payload
            (cls.i18n_dir / f'{lang}.json').write_bytes(payload)
        (cls.root / 'private.txt').write_bytes(b'TOP_SECRET_OUTSIDE_WEBROOT')
        os.symlink(cls.root / 'private.txt', cls.web / 'escape.txt')

        cls.log_file = open(cls.root / 'host.log', 'w', encoding='utf-8')
        cls.proc = subprocess.Popen(
            [str(HOST_BIN), str(cls.web), str(cls.uploads)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=cls.log_file,
            text=True,
        )
        ready = queue.Queue()
        threading.Thread(
            target=lambda: ready.put(cls.proc.stdout.readline()), daemon=True
        ).start()
        port_line = ready.get(timeout=10).strip()
        cls.port = int(port_line)
        cls.pid = cls.proc.pid

    @classmethod
    def tearDownClass(cls):
        try:
            if cls.proc.stdin:
                cls.proc.stdin.write('stop\n')
                cls.proc.stdin.flush()
            cls.proc.wait(timeout=10)
        except Exception:
            cls.proc.kill()
            cls.proc.wait()
        finally:
            for h in (cls.proc.stdin, cls.proc.stdout, cls.log_file):
                try:
                    if h:
                        h.close()
                except OSError:
                    pass
            cls.tmp.cleanup()
        if cls.proc.returncode != 0:
            raise AssertionError(f'tailhttp_test_host exited with {cls.proc.returncode}')

    def build_head(self, path='/', method='GET', headers=None, body=b''):
        h = {'Host': f'127.0.0.1:{self.port}'}
        if headers:
            h.update(headers)
        lower = {k.lower() for k in h}
        if 'content-length' not in lower and 'transfer-encoding' not in lower and body:
            h['Content-Length'] = str(len(body))
        lines = [f'{method} {path} HTTP/1.1'] + [f'{k}: {v}' for k, v in h.items()]
        return ('\r\n'.join(lines) + '\r\n\r\n').encode('latin-1')

    def request(self, path='/', method='GET', headers=None, body=b'', timeout=10.0):
        with RawWire(self.port, timeout=timeout) as w:
            w.send(self.build_head(path, method, headers, body))
            if body:
                w.send(body)
            return w.read_response()

    def chunked_encode(self, chunks, ext='', trailers=None):
        parts = []
        for idx, c in enumerate(chunks):
            suffix = f';{ext}' if (ext and idx == 0) else ''
            parts.append(f'{len(c):x}{suffix}\r\n'.encode('ascii'))
            parts.append(c)
            parts.append(b'\r\n')
        parts.append(b'0\r\n')
        if trailers:
            for k, v in trailers.items():
                parts.append(f'{k}: {v}\r\n'.encode('latin-1'))
        parts.append(b'\r\n')
        return b''.join(parts)

    def wait_for(self, pred, timeout=3.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if pred():
                return True
            time.sleep(0.02)
        return pred()

    def test_01_basic_routes_query_and_cookie(self):
        st, hdrs, body = self.request('/api/ping')
        self.assertEqual(st, 200)
        self.assertIn('application/json', hdrs['content-type'])
        data = json.loads(body)
        self.assertTrue(data['ok'])
        self.assertEqual(data['port'], self.port)

        st, _, body = self.request('/api/query?k=hello%20world+1', headers={'Cookie': 'a=1; c=tok_99'})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body), {'k': 'hello world 1', 'c': 'tok_99'})

        st, hdrs, body = self.request('/api/echo', 'POST', body=b'ping-pong-123')
        self.assertEqual(st, 200)
        self.assertEqual(body, b'ping-pong-123')
        self.assertEqual(hdrs['x-body-len'], '13')

        st, _, _ = self.request('/api/unhandled')
        self.assertEqual(st, 404)

        st, hdrs, body = self.request('/')
        self.assertEqual(st, 200)
        self.assertEqual(body, self.index_bytes)
        self.assertIn('text/html', hdrs['content-type'])

        # Host-served locale packs live in a nested i18n/ directory, are public
        # static assets, and ignore the cache-busting query string.
        for lang in self.i18n_locales:
            with self.subTest(i18n=lang):
                st, hdrs, body = self.request(f'/i18n/{lang}.json?v=889493d705d2')
                self.assertEqual(st, 200)
                self.assertEqual(body, self.i18n_packs[lang])
                self.assertIn('application/json', hdrs['content-type'])
                self.assertEqual(hdrs.get('cache-control'), 'no-cache')

    def test_02_concurrent_mixed_requests(self):
        total = 36

        def worker(i: int):
            kind = i % 5
            if kind == 0:
                st, _, body = self.request('/api/ping')
                assert st == 200 and json.loads(body)['ok'] is True
            elif kind == 1:
                st, hdrs, body = self.request('/app.js')
                assert st == 200 and body == b'console.log("tailhttp");'
                assert 'javascript' in hdrs['content-type']
            elif kind == 2:
                data = make_payload(32768 + i * 17)
                st, _, body = self.request('/api/echo', 'POST', body=data)
                assert st == 200 and body == data
            elif kind == 3:
                st, _, _ = self.request(f'/api/does-not-exist-{i}')
                assert st == 404
            else:
                data = make_payload(131072 + i * 31)
                name = f'conc-{i}.bin'
                chunks = [data[j:j + 16384] for j in range(0, len(data), 16384)]
                encoded = self.chunked_encode(chunks)
                st, _, body = self.request(
                    '/api/upload',
                    'POST',
                    headers={'X-Filename': name, 'Transfer-Encoding': 'chunked'},
                    body=encoded,
                )
                assert st == 200
                info = json.loads(body)
                assert info['size'] == len(data)
                disk = (self.uploads / name).read_bytes()
                assert hashlib.sha256(disk).digest() == hashlib.sha256(data).digest()

        with concurrent.futures.ThreadPoolExecutor(max_workers=36) as pool:
            futs = [pool.submit(worker, i) for i in range(total)]
            for f in futs:
                f.result()

    def test_03_chunked_streaming_upload_large_and_varying_chunks(self):
        varying = [b'a', b'bc', make_payload(17), make_payload(4099), make_payload(65537), b'z']
        expected_var = b''.join(varying)
        encoded_var = self.chunked_encode(
            varying, ext='foo=bar', trailers={'X-Checksum': 'deadbeef'}
        )
        st, _, body = self.request(
            '/api/upload',
            'POST',
            headers={'X-Filename': 'varying.bin', 'Transfer-Encoding': 'chunked'},
            body=encoded_var,
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)['size'], len(expected_var))
        self.assertEqual((self.uploads / 'varying.bin').read_bytes(), expected_var)

        st, _, body = self.request(
            '/api/upload',
            'POST',
            headers={'X-Filename': 'empty.bin', 'Transfer-Encoding': 'chunked'},
            body=b'0\r\n\r\n',
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)['size'], 0)
        self.assertEqual((self.uploads / 'empty.bin').read_bytes(), b'')

        large = make_payload(6 * 1024 * 1024 + 137)
        chunk_sizes = [1, 7, 511, 4096, 65536, 131072, 262144]
        chunks = []
        off = 0
        ci = 0
        while off < len(large):
            sz = chunk_sizes[ci % len(chunk_sizes)]
            chunks.append(large[off:off + sz])
            off += sz
            ci += 1
        encoded_large = self.chunked_encode(chunks)
        st, _, body = self.request(
            '/api/upload',
            'POST',
            headers={'X-Filename': 'large-chunked.bin', 'Transfer-Encoding': 'chunked'},
            body=encoded_large,
            timeout=20.0,
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)['size'], len(large))
        disk_hash = hashlib.sha256((self.uploads / 'large-chunked.bin').read_bytes()).hexdigest()
        self.assertEqual(disk_hash, hashlib.sha256(large).hexdigest())

        large_cl = make_payload(5 * 1024 * 1024 + 73)
        st, _, body = self.request(
            '/api/upload',
            'POST',
            headers={'X-Filename': 'large-cl.bin'},
            body=large_cl,
            timeout=20.0,
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)['size'], len(large_cl))
        disk_hash_cl = hashlib.sha256((self.uploads / 'large-cl.bin').read_bytes()).hexdigest()
        self.assertEqual(disk_hash_cl, hashlib.sha256(large_cl).hexdigest())

    def test_04_abrupt_fin_rst_and_slowloris_aborts(self):
        fd_before = proc_fd_count(self.pid)

        for reset in (False, True):
            w = RawWire(self.port)
            w.send('GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Half: ')
            time.sleep(0.02)
            w.close(reset=reset)

            w2 = RawWire(self.port)
            w2.send('GE')
            time.sleep(0.02)
            w2.close(reset=reset)

            name = f'abort-{"rst" if reset else "fin"}.bin'
            w3 = RawWire(self.port)
            w3.send(
                self.build_head(
                    '/api/upload',
                    'POST',
                    headers={'X-Filename': name, 'Transfer-Encoding': 'chunked'},
                )
            )
            w3.send(b'10000\r\n' + make_payload(16384))
            time.sleep(0.05)
            w3.close(reset=reset)
            self.assertTrue(
                self.wait_for(lambda: not (self.uploads / name).exists(), timeout=3.0),
                f'partial file {name} was not cleaned up',
            )

        def burst_rst(i: int):
            w = RawWire(self.port)
            if i % 2 == 0:
                w.send('GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1\r\n')
            else:
                w.send(
                    self.build_head(
                        '/api/echo', 'POST', headers={'Content-Length': '1048576'}
                    )
                )
                w.send(b'x' * 512)
            w.close(reset=True)

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            list(pool.map(burst_rst, range(20)))

        st, _, body = self.request('/api/ping')
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(body)['ok'])

        self.assertTrue(
            self.wait_for(lambda: proc_fd_count(self.pid) == fd_before, timeout=3.0),
            f'FD count did not return to baseline {fd_before} (got {proc_fd_count(self.pid)})',
        )

    def test_05_oversized_headers_and_oversized_non_streaming_body(self):
        with RawWire(self.port) as w:
            w.send(self.build_head('/api/ping', headers={'X-Huge': 'A' * 70000}))
            st, _, _ = w.read_response()
            self.assertIn(st, (400, 431))

        many_headers = {f'X-Hdr-{i:03d}': 'B' * 2048 for i in range(40)}
        with RawWire(self.port) as w:
            w.send(self.build_head('/api/ping', headers=many_headers))
            st, _, _ = w.read_response()
            self.assertIn(st, (400, 431))

        with RawWire(self.port) as w:
            w.send(
                self.build_head(
                    '/api/echo', 'POST', headers={'Content-Length': str(4 * 1024 * 1024 + 1)}
                )
            )
            st, _, _ = w.read_response()
            self.assertEqual(st, 413)

        over_body = make_payload(4 * 1024 * 1024 + 4096)
        chunks = [over_body[i:i + 65536] for i in range(0, len(over_body), 65536)]
        with RawWire(self.port) as w:
            w.send(
                self.build_head(
                    '/api/echo', 'POST', headers={'Transfer-Encoding': 'chunked'}
                )
            )
            try:
                w.send(self.chunked_encode(chunks))
            except OSError:
                pass
            st, _, _ = w.read_response()
            self.assertEqual(st, 413)

        self.assertEqual(self.request('/api/ping')[0], 200)

    def test_06_path_traversal_and_symlink_escape(self):
        traversal_paths = [
            '/../private.txt',
            '/%2e%2e/private.txt',
            '/%2e%2e%2fprivate.txt',
            '/..%2fprivate.txt',
            '/i18n/../private.txt',
            '/i18n/%2e%2e/private.txt',
            '/i18n/..%2fprivate.txt',
            '/i18n/..\\private.txt',
            '/i18n/../../private.txt',
            '/../etc/passwd',
            '/%2e%2e/etc/passwd',
            '/..\\private.txt',
            '/escape.txt',
            '/%00index.html',
        ]
        for path in traversal_paths:
            with self.subTest(path=path):
                st, _, body = self.request(path)
                self.assertIn(st, (400, 403, 404))
                self.assertNotIn(b'TOP_SECRET_OUTSIDE_WEBROOT', body)
                self.assertNotIn(b'root:x:', body)
        for path in ['/i18n/missing.json', '/i18n/unknown.json', '/i18n/zh-Hans.json/extra']:
            with self.subTest(path=path):
                st, _, body = self.request(path)
                self.assertEqual(st, 404)
                self.assertNotIn(b'TOP_SECRET_OUTSIDE_WEBROOT', body)

    def test_07_malformed_http_content_length_and_invalid_hex_chunk(self):
        malformed_raw = [
            b'BADREQUESTLINE\r\n\r\n',
            b'GET /missing-version\r\n\r\n',
            b'GET / HTTP/9.9\r\nHost: 127.0.0.1\r\n\r\n',
            b'AAAAAAAAAAAAAAAAAAAA / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n',
            b'GET / HTTP/1.1\r\nMalformedHeaderWithoutColon\r\n\r\n',
        ]
        for raw in malformed_raw:
            with self.subTest(raw=raw[:32]):
                with RawWire(self.port) as w:
                    w.send(raw)
                    st, _, _ = w.read_response()
                    self.assertEqual(st, 400)

        for bad_cl in ['invalid', '-1', '12abc', '99999999999999999999999999', '']:
            with self.subTest(bad_cl=bad_cl):
                with RawWire(self.port) as w:
                    w.send(
                        self.build_head(
                            '/api/echo', 'POST', headers={'Content-Length': bad_cl}
                        )
                    )
                    st, _, _ = w.read_response()
                    self.assertEqual(st, 400)

        with RawWire(self.port) as w:
            w.send(
                b'POST /api/echo HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                b'Content-Length: 3\r\nContent-Length: 9\r\n\r\nabc'
            )
            st, _, _ = w.read_response()
            self.assertEqual(st, 400)

        with RawWire(self.port) as w:
            w.send(
                b'POST /api/upload HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                b'X-Filename: tecl.bin\r\nTransfer-Encoding: chunked\r\n'
                b'Content-Length: 5\r\n\r\n0\r\n\r\n'
            )
            st, _, _ = w.read_response()
            self.assertEqual(st, 400)
            self.assertFalse((self.uploads / 'tecl.bin').exists())

        bad_chunks = [
            b'zzzz\r\n',
            b'3xyz\r\nabc\r\n0\r\n\r\n',
            b'-1\r\n',
            b'3\r\nabcXX0\r\n\r\n',
        ]
        for idx, chunk_bytes in enumerate(bad_chunks):
            with self.subTest(bad_chunk=idx):
                name = f'badchunk-{idx}.bin'
                with RawWire(self.port) as w:
                    w.send(
                        self.build_head(
                            '/api/upload',
                            'POST',
                            headers={'X-Filename': name, 'Transfer-Encoding': 'chunked'},
                        )
                    )
                    w.send(chunk_bytes)
                    st, _, _ = w.read_response()
                    self.assertEqual(st, 400)
                self.assertFalse((self.uploads / name).exists())

                with RawWire(self.port) as w:
                    w.send(
                        self.build_head(
                            '/api/echo',
                            'POST',
                            headers={'Transfer-Encoding': 'chunked'},
                        )
                    )
                    w.send(chunk_bytes)
                    st, _, _ = w.read_response()
                    self.assertEqual(st, 400)

        self.assertEqual(self.request('/api/ping')[0], 200)

    def test_08_strict_transfer_encoding_and_nul_ctl_hardening(self):
        for bad_te in ['gzip, chunked', 'chunked, gzip', 'chunked, chunked', 'gzip', '']:
            with self.subTest(bad_te=bad_te):
                with RawWire(self.port) as w:
                    w.send(
                        self.build_head(
                            '/api/upload',
                            'POST',
                            headers={'X-Filename': 'badte.bin', 'Transfer-Encoding': bad_te},
                        )
                    )
                    w.send(b'0\r\n\r\n')
                    st, _, _ = w.read_response()
                    self.assertEqual(st, 400)
                self.assertFalse((self.uploads / 'badte.bin').exists())

        with RawWire(self.port) as w:
            w.send(
                b'POST /api/upload HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                b'X-Filename: dupte.bin\r\nTransfer-Encoding: chunked\r\n'
                b'Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n'
            )
            st, _, _ = w.read_response()
            self.assertEqual(st, 400)
        self.assertFalse((self.uploads / 'dupte.bin').exists())

        st, _, body = self.request(
            '/api/echo',
            'POST',
            headers={'Transfer-Encoding': '  CHUNKED  '},
            body=b'3\r\nabc\r\n0\r\n\r\n',
        )
        self.assertEqual(st, 200)
        self.assertEqual(body, b'abc')

        bad_wire_requests = [
            b'GET /api/ping\x00 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n',
            b'GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Foo: a\x00b\r\n\r\n',
            b'GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Fo\x00o: bar\r\n\r\n',
            b'GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Ctl: a\x01b\r\n\r\n',
            b'GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Del: a\x7fb\r\n\r\n',
            b'GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nX(Bad): 1\r\n\r\n',
            b'GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nX/Bad: 1\r\n\r\n',
        ]
        for raw in bad_wire_requests:
            with self.subTest(raw=raw):
                with RawWire(self.port) as w:
                    w.send(raw)
                    st, _, _ = w.read_response()
                    self.assertEqual(st, 400)

        for path, extra in [
            ('/api/upload', {'X-Filename': 'nulchunk.bin'}),
            ('/api/echo', {}),
        ]:
            with self.subTest(nul_chunk_path=path):
                hdrs = {'Transfer-Encoding': 'chunked'}
                hdrs.update(extra)
                with RawWire(self.port) as w:
                    w.send(self.build_head(path, 'POST', headers=hdrs))
                    w.send(b'3\x00\r\nabc\r\n0\r\n\r\n')
                    st, _, _ = w.read_response()
                    self.assertEqual(st, 400)
        self.assertFalse((self.uploads / 'nulchunk.bin').exists())

    def test_09_fd_and_rss_leak_check_240_mixed_and_chaos(self):
        self.assertEqual(self.request('/api/ping')[0], 200)
        time.sleep(0.1)
        fd_before = proc_fd_count(self.pid)
        rss_before = proc_rss_kb(self.pid)
        t0 = time.monotonic()

        def op(i: int):
            m = i % 6
            if m == 0:
                st, _, _ = self.request('/api/ping')
                assert st == 200
            elif m == 1:
                st, _, body = self.request('/style.css')
                assert st == 200 and body == b'body { margin: 0; }'
            elif m == 2:
                data = make_payload(8192 + (i % 13))
                st, _, body = self.request('/api/echo', 'POST', body=data)
                assert st == 200 and body == data
            elif m == 3:
                st, _, _ = self.request('/api/missing')
                assert st == 404
            elif m == 4:
                w = RawWire(self.port)
                w.send('GET /api/ping HTTP/1.1\r\nX-Drop: 1')
                w.close(reset=(i % 2 == 0))
            else:
                with RawWire(self.port) as w:
                    w.send(b'BADLINE\r\n\r\n')
                    st, _, _ = w.read_response()
                    assert st == 400

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            futs = [pool.submit(op, i) for i in range(240)]
            for f in futs:
                f.result()

        elapsed = time.monotonic() - t0
        self.assertTrue(
            self.wait_for(lambda: proc_fd_count(self.pid) == fd_before, timeout=3.0),
            f'FD leak detected: before={fd_before}, after={proc_fd_count(self.pid)}',
        )
        fd_after = proc_fd_count(self.pid)
        rss_after = proc_rss_kb(self.pid)
        rss_delta_kb = rss_after - rss_before
        print(
            f'\n[tailhttp_metrics] ops=240 elapsed={elapsed:.3f}s '
            f'fd_before={fd_before} fd_after={fd_after} fd_delta={fd_after - fd_before} '
            f'rss_before_kb={rss_before} rss_after_kb={rss_after} rss_delta_kb={rss_delta_kb}',
            flush=True,
        )
        self.assertEqual(fd_after - fd_before, 0)
        self.assertLess(rss_delta_kb, 8192)


class DirectTransportTest(unittest.TestCase):
    @contextlib.contextmanager
    def standalone(self, root):
        admin_sock = root / 'admin.sock'
        port_file = root / 'local-admin.port'
        for stale in (admin_sock, port_file):
            try:
                stale.unlink()
            except FileNotFoundError:
                pass
        env = dict(
            os.environ,
            HOME=str(root),
            TAILREMOTE_SETTINGS_PATH=str(root / 'settings.json'),
            TAILREMOTE_ADMIN_SOCKET=str(admin_sock),
            XDG_CONFIG_HOME=str(root / 'xdg'),
            XDG_RUNTIME_DIR=str(root),
            TAILREMOTE_WOL_CACHE_PATH=str(root / 'wol-cache.json'),
        )
        for name in ('DISPLAY', 'WAYLAND_DISPLAY', 'HYPRLAND_INSTANCE_SIGNATURE',
                     'TAILREMOTE_HOST_PORT'):
            env.pop(name, None)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        args = [HOST_BIN.with_name('tailremote'), 'up', '--direct', '--port', str(port),
                '--no-serve', '--web-dir', str(root / 'web')]
        host = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if host.poll() is not None:
                    self.fail('tailremote exited: ' + host.stderr.read())
                if (admin_sock.is_socket() and port_file.exists() and
                        port_file.read_text().strip() == str(port)):
                    break
                time.sleep(0.05)
            else:
                self.fail('timed out waiting for Direct host startup')
            self.admin_sock = admin_sock
            yield port
        finally:
            host.terminate()
            try:
                rc = host.wait(timeout=5)
            except subprocess.TimeoutExpired:
                host.kill()
                host.wait(timeout=5)
                raise
            finally:
                host.stderr.close()
            self.assertEqual(rc, 0)
            self.assertFalse(admin_sock.exists(), 'admin socket left behind')
            self.assertFalse(port_file.exists(), 'local-admin.port left behind')

    def call(self, port, method, path, payload=None, tls=True, headers=None,
             status=200, context=None, with_origin=True):
        if tls:
            ctx = context or ssl._create_unverified_context()
            conn = http.client.HTTPSConnection('127.0.0.1', port, timeout=5, context=ctx)
        else:
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        hdrs = dict(headers or {})
        body = None
        if payload is not None:
            body = json.dumps(payload)
            hdrs.setdefault('Content-Type', 'application/json')
        if body is not None and with_origin:
            hdrs.setdefault('Origin', f'https://127.0.0.1:{port}')
        try:
            conn.request(method, path, body=body, headers=hdrs)
            reply = conn.getresponse()
            data = reply.read()
            status_got = reply.status
            resp_headers = {k.lower(): v for k, v in reply.getheaders()}
        finally:
            conn.close()
        self.assertEqual(status_got, status, (method, path, data))
        return data, resp_headers

    def admin_call(self, method, path, payload=None, headers=None, status=200):
        conn = UnixHTTPConnection(self.admin_sock, timeout=5)
        hdrs = dict(headers or {})
        body = None
        if payload is not None:
            body = json.dumps(payload)
            hdrs.setdefault('Content-Type', 'application/json')
        try:
            conn.request(method, path, body=body, headers=hdrs)
            reply = conn.getresponse()
            data = reply.read()
            status_got = reply.status
            resp_headers = {k.lower(): v for k, v in reply.getheaders()}
        finally:
            conn.close()
        self.assertEqual(status_got, status, (method, path, data))
        self.assertNotIn('set-cookie', resp_headers)
        self.assertIn('no-store', resp_headers.get('cache-control', ''))
        return data, resp_headers

    def plaintext_closed(self, port, request):
        with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
            sock.settimeout(3)
            sock.sendall(request)
            try:
                data = sock.recv(1024)
            except (ConnectionResetError, BrokenPipeError):
                data = b''
            except socket.timeout:
                self.fail('server kept a plaintext TCP connection open')
        self.assertEqual(data, b'', 'plaintext TCP must not yield an HTTP response')

    def test_direct_transport_and_persistent_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'web').mkdir()
            asset = make_payload(320000)
            (root / 'web' / 'test.js').write_bytes(asset)
            with self.standalone(root) as port:
                # Public Direct listeners are TLS-only: plaintext requests are
                # dropped before any HTTP response, even with legacy headers.
                self.plaintext_closed(
                    port,
                    f'GET /api/auth-info HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n'
                    f'Connection: close\r\n\r\n'.encode('ascii'))
                self.plaintext_closed(
                    port,
                    f'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n'
                    f'X-TailRemote-Local: {("0" * 64)}\r\n'
                    f'Origin: http://127.0.0.1:{port}\r\nConnection: close\r\n\r\n'.encode('ascii'))

                hostile = {
                    'Origin': 'http://evil.example',
                    'X-TailRemote-Local': '0' * 64,
                    'X-Forwarded-For': '203.0.113.9',
                    'X-Real-IP': '203.0.113.9',
                    'Forwarded': 'for=203.0.113.9',
                }
                status_data = json.loads(
                    self.admin_call('GET', '/api/status', headers=hostile)[0])
                self.assertTrue(status_data['localSettings'])
                self.assertRegex(status_data['deviceId'], r'^[0-9a-f]{32}$')
                self.assertTrue(status_data['direct']['enabled'])
                self.assertEqual(status_data['direct']['port'], port)
                self.assertNotIn('token', status_data['direct'])

                # Only the admin allowlist exists on the AF_UNIX channel.
                for method, path, payload in (
                    ('GET', '/api/device', None),
                    ('GET', '/api/auth-info', None),
                    ('POST', '/api/auth', {'method': 'code', 'code': 'A3K9M7'}),
                    ('POST', '/api/pair-request', {'name': 'X', 'platform': 'Linux'}),
                    ('GET', '/', None),
                    ('GET', '/index.html', None),
                    ('GET', '/T/pair', None),
                    ('POST', '/api/offer', {}),
                ):
                    self.admin_call(method, path, payload=payload, status=404)
                for method in ('GET', 'DELETE'):
                    wrong, _ = self.admin_call(
                        method, '/api/access/denied/remove', status=405)
                    self.assertEqual(json.loads(wrong),
                                     {'error': 'Method not allowed.'})
                denied = self.admin_call(
                    'POST', '/api/direct', payload={'enabled': False}, status=403)[0]
                self.assertIn('Local access required.', json.loads(denied)['error'])

                info = json.loads(self.call(port, 'GET', '/api/auth-info')[0])
                self.assertEqual(info['methods'], ['approval', 'credential'])
                self.assertRegex(info['hostKey'], '^[A-Za-z0-9_-]{43}$')
                self.assertRegex(info['deviceId'], '^[0-9a-f]{32}$')
                self.assertEqual(status_data['deviceId'], info['deviceId'])
                self.assertNotIn('code', info)

                self.call(port, 'GET', '/api/device', status=401)
                self.call(port, 'GET', '/api/device', headers={'Cookie': 'tr_auth=A3K9M7'}, status=401)
                self.call(port, 'GET', '/api/device', headers={'Cookie': 'tr_sess=A3K9M7'}, status=401)
                self.call(port, 'POST', '/api/access/denied/remove',
                          {'ip': '127.0.0.4', 'transport': 'direct'}, status=404)
                for path in ('/T/pair', '/t/A3K9M7', '/T/A3K9M7?id=' + info['deviceId'] + '&k=' + info['hostKey']):
                    self.call(port, 'GET', path, status=404)
                self.call(port, 'POST', '/api/auth', {'method': 'code', 'code': 'A3K9M7'}, status=400)
                self.call(port, 'POST', '/api/auth', {'token': 'A3K9M7'}, status=400)

                handle = json.loads(self.call(
                    port, 'POST', '/api/pair-request',
                    {'name': 'Test', 'platform': 'Linux'}, status=202)[0])
                self.assertEqual(handle['expiresIn'], 600)
                pending = json.loads(self.admin_call('GET', '/api/access')[0])['pending']
                self.assertEqual([row['id'] for row in pending], [handle['request']])

                # Admin actions need no Origin header on the AF_UNIX socket.
                approve_path = f"/api/access/pending/{handle['request']}/approve"
                for bad in (None, [], {'scope': 'once'}, {'scope': 'persistent'}):
                    rejected, _ = self.admin_call(
                        'POST', approve_path, bad, status=400)
                    self.assertEqual(json.loads(rejected),
                                     {'error': 'Invalid approval request.'})
                pending = json.loads(self.admin_call('GET', '/api/access')[0])['pending']
                self.assertEqual([row['id'] for row in pending], [handle['request']])
                approved = json.loads(self.admin_call('POST', approve_path, {})[0])
                self.assertEqual(set(approved), {'ok', 'deviceId'})
                self.assertTrue(approved['ok'])
                self.assertNotIn('scope', approved)
                self.assertRegex(approved['deviceId'], '^[0-9a-f]{32}$')
                # Hostile browser/proxy headers are ignored on the admin socket.
                cursor = self.admin_call(
                    'POST', '/api/embedded-cursor', {'enabled': True},
                    headers=hostile)[0]
                self.assertTrue(json.loads(cursor)['enabled'])

                result, rh = self.call(port, 'POST', '/api/pair-result',
                                       {'request': handle['request']})
                result = json.loads(result)
                self.assertEqual(set(result), {'ok', 'credentialId', 'credential'})
                self.assertTrue(result['ok'])
                self.assertNotIn('scope', result)
                self.assertEqual(result['credentialId'], approved['deviceId'])
                self.assertRegex(result['credentialId'], '^[0-9a-f]{32}$')
                self.assertRegex(result['credential'], '^[0-9a-f]{64}$')
                self.assertRegex(rh['set-cookie'],
                                 r'^tr_sess=[0-9a-f]{64}; Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000; Secure$')
                cookie = rh['set-cookie'].split(';', 1)[0]
                for path in ('/api/device', '/api/status'):
                    data = json.loads(self.call(port, 'GET', path, headers={'Cookie': cookie})[0])
                    self.assertEqual(data['deviceId'], info['deviceId'])
                    self.assertEqual(data['hostKey'], info['hostKey'])
                self.assertEqual(self.call(port, 'GET', '/test.js')[0], asset)

                login, lh = self.call(port, 'POST', '/api/auth', {
                    'method': 'credential', 'id': result['credentialId'],
                    'credential': result['credential']})
                self.assertEqual(json.loads(login), {'ok': True})
                self.assertIn('tr_sess=', lh['set-cookie'])
                self.call(port, 'POST', '/api/auth', {
                    'method': 'credential', 'id': result['credentialId'],
                    'credential': '0' * 64}, status=401)

                for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                    ctx = ssl._create_unverified_context()
                    ctx.minimum_version = ctx.maximum_version = version
                    if version == ssl.TLSVersion.TLSv1_2:
                        ctx.set_ciphers('ECDHE-ECDSA-AES128-GCM-SHA256')
                    ctx.set_ecdh_curve('prime256v1')
                    data = json.loads(self.call(port, 'GET', '/api/auth-info', context=ctx)[0])
                    self.assertEqual(data, info)
                    self.assertEqual(self.call(port, 'GET', '/test.js', context=ctx)[0], asset)
                    conn = http.client.HTTPSConnection('127.0.0.1', port, timeout=5, context=ctx)
                    with contextlib.closing(conn):
                        conn.connect()
                        cert = conn.sock.getpeercert(binary_form=True)
                    public = subprocess.check_output(
                        ['openssl', 'x509', '-inform', 'DER', '-pubkey', '-noout'], input=cert)
                    der = subprocess.check_output(
                        ['openssl', 'pkey', '-pubin', '-outform', 'DER'], input=public)
                    key = base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode().rstrip('=')
                    self.assertEqual(key, info['hostKey'])

                for name in ('direct.pem', 'settings.json', 'local-admin.port'):
                    self.assertEqual((root / name).stat().st_mode & 0o777, 0o600, name)
                self.assertEqual(int((root / 'local-admin.port').read_text().strip()), port)
                self.assertFalse((root / 'local.key').exists())
                self.assertTrue(stat.S_ISSOCK(self.admin_sock.stat().st_mode))
                self.assertEqual(self.admin_sock.stat().st_mode & 0o777, 0o600)
                lock = root / 'admin.sock.lock'
                self.assertEqual(lock.stat().st_mode & 0o777, 0o600)

            with self.standalone(root) as port:
                restarted = json.loads(self.call(port, 'GET', '/api/auth-info')[0])
                self.assertEqual(restarted, info)
                data = json.loads(self.call(
                    port, 'GET', '/api/device', headers={'Cookie': cookie})[0])
                self.assertEqual(data['deviceId'], info['deviceId'])
                listing = json.loads(self.admin_call('GET', '/api/access')[0])
                self.assertEqual(len(listing['devices']), 1)
                self.assertIn('denied', listing)
                self.assertEqual(listing['denied'], [])
                self.assertNotIn(result['credential'], json.dumps(listing))
                self.assertNotIn(cookie.split('=', 1)[1], json.dumps(listing))
                self.assertFalse((root / 'local.key').exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
