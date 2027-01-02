"""Raw TCP tests of production Windows routes; no HTTP client/server library.
"""
import base64
import ctypes
import ssl
import concurrent.futures
import hashlib
import json
import os
import queue
from pathlib import Path
import socket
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
    def __init__(self, port, tls=False, source=None):
        self.sock = socket.create_connection(
            ('127.0.0.1', port), timeout=5,
            source_address=(source, 0) if source else None)
        self.sock.settimeout(5)
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.sock = ctx.wrap_socket(self.sock, server_hostname="localhost")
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

INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_REPARSE_POINT = 0x400

SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x00000001
DACL_SECURITY_INFORMATION = 0x00000004
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
SE_DACL_PROTECTED = 0x1000
TOKEN_QUERY = 0x0008
TOKEN_USER_CLASS = 1
ACL_SIZE_INFORMATION_CLASS = 2
ACCESS_ALLOWED_ACE_TYPE = 0

def file_attributes(path):
    """GetFileAttributesW: reliably observes AF_UNIX socket reparse points."""
    kernel32 = ctypes.windll.kernel32
    kernel32.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
    kernel32.GetFileAttributesW.restype = ctypes.c_uint32
    return kernel32.GetFileAttributesW(str(path))

class _AclSizeInformation(ctypes.Structure):
    _fields_ = [('AceCount', ctypes.c_uint32),
                ('AclBytesInUse', ctypes.c_uint32),
                ('AclBytesFree', ctypes.c_uint32)]

class _AceHeader(ctypes.Structure):
    _fields_ = [('AceType', ctypes.c_ubyte),
                ('AceFlags', ctypes.c_ubyte),
                ('AceSize', ctypes.c_uint16)]

class _AccessAllowedAce(ctypes.Structure):
    _fields_ = [('Header', _AceHeader),
                ('Mask', ctypes.c_uint32),
                ('SidStart', ctypes.c_uint32)]

def sid_to_string(sid_ptr):
    """Convert a binary SID pointer to its S-1-... string form."""
    if not sid_ptr:
        raise OSError('null SID pointer')
    advapi32 = ctypes.windll.advapi32
    kernel32 = ctypes.windll.kernel32
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.ConvertSidToStringSidW.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    out = ctypes.c_void_p()
    if not advapi32.ConvertSidToStringSidW(ctypes.c_void_p(sid_ptr), ctypes.byref(out)) or not out.value:
        raise OSError('ConvertSidToStringSidW failed')
    try:
        return ctypes.wstring_at(out.value)
    finally:
        kernel32.LocalFree(out)

def current_user_sid():
    """Return the SID string of the current process token user."""
    kernel32 = ctypes.windll.kernel32
    advapi32 = ctypes.windll.advapi32
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    advapi32.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                          ctypes.POINTER(ctypes.c_void_p)]
    advapi32.OpenProcessToken.restype = ctypes.c_int
    advapi32.GetTokenInformation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
                                             ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
    advapi32.GetTokenInformation.restype = ctypes.c_int
    token = ctypes.c_void_p()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY,
                                     ctypes.byref(token)) or not token.value:
        raise OSError('OpenProcessToken failed')
    try:
        size = ctypes.c_uint32(0)
        advapi32.GetTokenInformation(token, TOKEN_USER_CLASS, None, 0, ctypes.byref(size))
        if size.value == 0:
            raise OSError('GetTokenInformation size query failed')
        buf = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(token, TOKEN_USER_CLASS,
                                            ctypes.cast(buf, ctypes.c_void_p),
                                            size.value, ctypes.byref(size)):
            raise OSError('GetTokenInformation failed')
        sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
        return sid_to_string(sid_ptr)
    finally:
        kernel32.CloseHandle(token)

def apply_private_file_acl(path, sid):
    """Apply the product's canonical protected private DACL to a fixture file."""
    sddl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)'
    if sid != 'S-1-5-18':
        sddl += f'(A;;0x1301bf;;;{sid})'
    advapi32 = ctypes.windll.advapi32
    kernel32 = ctypes.windll.kernel32
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_uint32)]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_int
    advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_int)]
    advapi32.GetSecurityDescriptorDacl.restype = ctypes.c_int
    advapi32.SetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_int, ctypes.c_uint32,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    advapi32.SetNamedSecurityInfoW.restype = ctypes.c_uint32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    sd = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(sd), None) or not sd.value:
        raise OSError('ConvertStringSecurityDescriptorToSecurityDescriptorW failed')
    try:
        present = ctypes.c_int()
        dacl = ctypes.c_void_p()
        defaulted = ctypes.c_int()
        if not advapi32.GetSecurityDescriptorDacl(
                sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)) or \
                not present.value or not dacl.value:
            raise OSError('GetSecurityDescriptorDacl failed')
        rc = advapi32.SetNamedSecurityInfoW(
            str(path), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None, None, dacl, None)
        if rc != 0:
            raise OSError(rc, f'SetNamedSecurityInfoW failed for {path}')
    finally:
        kernel32.LocalFree(sd)

def verify_private_file_acl(path, sid):
    """Assert the fixture file has the protected private legacy-key ACL."""
    attrs = file_attributes(path)
    if attrs == INVALID_FILE_ATTRIBUTES:
        raise AssertionError(f'{path} does not exist')
    if attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT):
        raise AssertionError(f'{path} is not a regular file (attributes {attrs:#x})')
    advapi32 = ctypes.windll.advapi32
    kernel32 = ctypes.windll.kernel32
    advapi32.GetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_int, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetNamedSecurityInfoW.restype = ctypes.c_uint32
    advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint16), ctypes.POINTER(ctypes.c_uint32)]
    advapi32.GetSecurityDescriptorControl.restype = ctypes.c_int
    advapi32.GetAclInformation.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int]
    advapi32.GetAclInformation.restype = ctypes.c_int
    advapi32.GetAce.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetAce.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    sd = ctypes.c_void_p()
    rc = advapi32.GetNamedSecurityInfoW(
        str(path), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(sd))
    if rc != 0:
        raise OSError(rc, f'GetNamedSecurityInfoW failed for {path}')
    try:
        if not owner.value:
            raise AssertionError(f'{path} has no owner SID')
        owner_sid = sid_to_string(owner.value)
        trusted = {'S-1-5-18', 'S-1-5-32-544'}
        if sid != 'S-1-5-18':
            trusted.add(sid)
        if owner_sid not in trusted:
            raise AssertionError(f'{path} owner {owner_sid} is not trusted')
        control = ctypes.c_uint16()
        revision = ctypes.c_uint32()
        if not advapi32.GetSecurityDescriptorControl(
                sd, ctypes.byref(control), ctypes.byref(revision)):
            raise OSError('GetSecurityDescriptorControl failed')
        if not (control.value & SE_DACL_PROTECTED):
            raise AssertionError(f'{path} DACL is not protected (control {control.value:#x})')
        if not dacl.value:
            raise AssertionError(f'{path} has no DACL')
        info = _AclSizeInformation()
        if not advapi32.GetAclInformation(
                dacl, ctypes.byref(info), ctypes.sizeof(info), ACL_SIZE_INFORMATION_CLASS):
            raise OSError('GetAclInformation failed')
        allow_sids = []
        user_mask = None
        for index in range(info.AceCount):
            ace_ptr = ctypes.c_void_p()
            if not advapi32.GetAce(dacl, index, ctypes.byref(ace_ptr)) or not ace_ptr.value:
                raise OSError(f'GetAce failed at index {index}')
            ace = ctypes.cast(ace_ptr, ctypes.POINTER(_AccessAllowedAce)).contents
            if int(ace.Header.AceType) != ACCESS_ALLOWED_ACE_TYPE:
                continue
            mask = int(ace.Mask)
            sid_ptr = ctypes.addressof(ace) + _AccessAllowedAce.SidStart.offset
            ace_sid = sid_to_string(sid_ptr)
            if ace_sid not in trusted:
                raise AssertionError(
                    f'{path} has untrusted ACE for {ace_sid} (mask {mask:#x})')
            allow_sids.append(ace_sid)
            if ace_sid == sid:
                user_mask = mask
        if len(allow_sids) != len(trusted) or set(allow_sids) != trusted:
            raise AssertionError(
                f'{path} allow ACEs {allow_sids!r} do not match {sorted(trusted)!r}')
        if sid != 'S-1-5-18' and (user_mask is None or (user_mask & 0x1301bf) != 0x1301bf):
            raise AssertionError(f'{path} user ACE mask {user_mask!r} lacks read/write access')
    finally:
        kernel32.LocalFree(sd)

def protect_private_file(path):
    """Give a fixture file the private legacy-key ACL the host requires.

    The hosted runner's %TEMP% can copy its Authenticated Users grant onto new
    entries as an explicit ACE, which icacls /inheritance:r leaves in place.
    Replace the whole DACL instead, then verify what was written.
    """
    sid = current_user_sid()
    apply_private_file_acl(path, sid)
    verify_private_file_acl(path, sid)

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
        self.i18n_locales = ['zh-Hans', 'zh-Hant', 'ja', 'ko', 'de', 'fr', 'es', 'pt']
        (self.web / 'i18n').mkdir()
        for lang in self.i18n_locales:
            (self.web / 'i18n' / f'{lang}.json').write_bytes(self.i18n_pack(lang))
        self.addCleanup(self.tmp.cleanup)
        self.start_host()
    @staticmethod
    def i18n_pack(lang):
        return ('{"stage.aria":"fixture:' + lang + '"}').encode()
    def start_host(self):
        self.log = open(self.root / 'host.log', 'w')
        self.key_path = self.root / 'local.key'
        self.admin_socket = None
        self.admin_port = None
        # Write a retired per-boot local key: the host must delete it once the
        # AF_UNIX admin channel is live, and must never authenticate with it.
        self.key_path.write_text('0' * 64, encoding='utf-8')
        protect_private_file(self.key_path)
        env = os.environ.copy()
        env.pop('TAILREMOTE_ADMIN_SOCKET', None)
        self.proc = subprocess.Popen([str(EXE), str(self.web), str(self.files), str(self.root)],
                                     stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=self.log, text=True, env=env)
        self.addCleanup(self.stop_host)
        try:
            ready = queue.Queue()
            def read_lines():
                for _ in range(2):
                    ready.put(self.proc.stdout.readline())
            threading.Thread(target=read_lines, daemon=True).start()
            self.port = int(ready.get(timeout=15).strip())
            # The fixture prints a test-only TCP<->AF_UNIX proxy port after the
            # real Serve port. Admin-channel requests in this harness target
            # that proxy so the production AF_UNIX listener is exercised.
            self.admin_port = int(ready.get(timeout=15).strip())
            self.assertEqual(self.admin_port > 0, True)
            self.admin_socket = self.root / f'admin-{self.port}.sock'
            self.origin = f'https://127.0.0.1:{self.port}'
            self.wait(lambda: self.request()[0] == 200)
            self.wait(lambda: self.admin('/api/status')[0] == 200)
            self.assertEqual(file_attributes(self.key_path), INVALID_FILE_ATTRIBUTES,
                             'legacy local key was not removed')
            self.assertNotEqual(file_attributes(self.admin_socket), INVALID_FILE_ATTRIBUTES,
                                'admin socket was not created')
        except Exception:
            self.dump_diagnostics('fixture start failed')
            raise
    def host_diagnostics(self, reason):
        """Best-effort snapshot of the fixture process and its stderr log."""
        lines = [f'--- host diagnostics: {reason} ---']
        try:
            rc = self.proc.poll()
            lines.append(f'process: pid={self.proc.pid} returncode={rc if rc is not None else "still running"}')
        except Exception as exc:
            lines.append(f'process: unavailable ({exc!r})')
        try:
            lines.append(f'legacy local key attributes: {file_attributes(self.key_path):#x}')
            try:
                lines.append(f'admin socket attributes: {file_attributes(self.admin_socket):#x}')
            except Exception:
                pass
        except Exception:
            pass
        text = ''
        try:
            text = (self.root / 'host.log').read_text(encoding='utf-8', errors='replace')
        except OSError as exc:
            lines.append(f'host.log: unreadable ({exc})')
        else:
            log_lines = text.splitlines()
            if log_lines:
                shown = log_lines[-120:]
                if len(log_lines) > len(shown):
                    lines.append(f'host.log: {len(log_lines)} lines, last {len(shown)}:')
                else:
                    lines.append(f'host.log: {len(log_lines)} lines:')
                lines.extend(shown)
            else:
                lines.append('host.log: empty')
        try:
            base = Path(os.environ.get('TAILREMOTE_HTTP_ARTIFACTS') or
                        Path(tempfile.gettempdir()) / 'tailremote-http-artifacts')
            target = base / f'{self._testMethodName}-{os.getpid()}'
            target.mkdir(parents=True, exist_ok=True)
            (target / 'host.log').write_text(text, encoding='utf-8')
            (target / 'diagnostics.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
            lines.append(f'artifacts: {target}')
        except Exception:
            pass
        return '\n'.join(lines)
    def dump_diagnostics(self, reason):
        try:
            print(self.host_diagnostics(reason), file=sys.stderr, flush=True)
        except Exception:
            pass
    def stop_host(self):
        if self.log.closed: return
        timed_out = False
        try:
            try:
                self.proc.stdin.write('stop\n'); self.proc.stdin.flush()
            except OSError:
                pass
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                timed_out = True
                self.proc.kill(); self.proc.wait()
        finally:
            diag = ''
            try:
                if timed_out or self.proc.returncode != 0 or self.key_path.exists():
                    diag = self.host_diagnostics('fixture stop timed out' if timed_out else 'fixture stop')
            except Exception:
                pass
            for h in (self.proc.stdin, self.proc.stdout, self.log):
                try: h.close()
                except OSError: pass
        if timed_out:
            self.fail('isolated fixture did not stop\n' + diag)
        self.assertEqual(file_attributes(self.key_path), INVALID_FILE_ATTRIBUTES,
                         'legacy local key was not removed on exit\n' + diag)
        if self.admin_socket is not None:
            self.assertEqual(file_attributes(self.admin_socket), INVALID_FILE_ATTRIBUTES,
                             'admin socket was not removed on exit\n' + diag)
        self.assertEqual(self.proc.returncode, 0, 'isolated fixture exited abnormally\n' + diag)
    def wait(self, predicate):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if predicate(): return
            time.sleep(.01)
        self.fail('condition did not become true within 5 seconds')
    def header(self, path='/', method='GET', headers=None, body=b'', port=None):
        p = port or self.port
        h = {'Host': f'127.0.0.1:{p}'}
        h.update(headers or {})
        lower = {k.lower() for k in h}
        if 'content-length' not in lower and 'transfer-encoding' not in lower: h['Content-Length'] = str(len(body))
        return (f'{method} {path} HTTP/1.1\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in h.items()) + '\r\n').encode()
    def request(self, path='/', method='GET', headers=None, body=b'', port=None, tls=False,
                source=None):
        try:
            with Wire(port or self.port, tls, source=source) as c:
                c.send(self.header(path, method, headers, body, port)); c.send(body)
                return c.response(head=method == 'HEAD')
        except Exception as exc:
            if self.proc.poll() is not None or isinstance(exc, (EOFError, TimeoutError, ssl.SSLError)):
                self.dump_diagnostics(f'request {method} {path} failed: {exc!r}')
            raise
    def admin(self, path='/', method='GET', headers=None, body=b''):
        """Request the AF_UNIX admin channel through the fixture's test proxy."""
        return self.request(path, method, headers, body, port=self.admin_port)
    def post(self, path, body=b'{}', **kw):
        # Management POSTs target the admin channel unless a test explicitly
        # selects the TCP Serve or Direct listener.
        if 'port' not in kw and 'tls' not in kw:
            kw['port'] = self.admin_port
        h = {'Origin': self.origin}; h.update(kw.pop('headers', {}))
        return self.request(path, 'POST', h, body, **kw)
    def direct(self, port=None, **fields):
        fields.setdefault('enabled', True)
        if port: fields['port'] = port
        result = self.post('/api/direct', json.dumps(fields).encode())
        self.assertEqual(result[0], 200, result)
        return json.loads(result[2])
    def enable(self):
        p = unused_port(); cfg = self.direct(p)
        self.wait_direct(p)
        return p, cfg
    def upload(self, name, body, chunked=False, **kw):
        # Positive functional uploads run on the local/admin channel; remote
        # token+holder gating is covered by the negative remote tests.
        if 'port' not in kw:
            kw['port'] = self.admin_port
        h = {'Origin': self.origin, 'X-Filename': name}; h.update(kw.pop('headers', {}))
        if chunked:
            h['Transfer-Encoding'] = 'chunked'
            body = b''.join(f'{len(b):x}\r\n'.encode() + b + b'\r\n' for b in body) + b'0\r\n\r\n'
        r = self.request('/api/files/upload', 'POST', h, body, **kw)
        self.assertEqual(r[0], 200, r)
        return json.loads(r[2])
    @staticmethod
    def offer_sdp():
        return "\r\n".join([
            "v=0", "o=- 6003 2 IN IP4 127.0.0.1", "s=-", "t=0 0", "a=group:BUNDLE 0",
            "m=video 9 UDP/TLS/RTP/SAVPF 104", "c=IN IP4 127.0.0.1",
            "a=ice-ufrag:candufrag", "a=ice-pwd:candpassword123456789012",
            "a=fingerprint:sha-256 " + ":".join(["11"] * 32),
            "a=setup:actpass", "a=mid:0", "a=recvonly", "a=rtcp-mux",
            "a=rtpmap:104 H264/90000", "a=fmtp:104 packetization-mode=1;profile-level-id=640032", ""
        ])
    @staticmethod
    def session_headers(sid, token, **extra):
        headers = {'X-TailRemote-Session': sid, 'X-TailRemote-Session-Token': token}
        headers.update(extra)
        return headers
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
        with Wire(self.admin_port) as c:
            c.send(self.header('/api/files/upload', 'POST', {'Origin': self.origin, 'X-Filename': 'expect.bin', 'Expect': '100-continue'}, b, port=self.admin_port))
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
        r = self.request('/api/files/upload', 'POST', {'origin': self.origin, 'x-filename': 'lower.bin', 'x-destination': 'Downloads'}, b, port=self.admin_port)
        self.assertEqual(r[0], 200); self.assertEqual(json.loads(r[2]), {'name': 'lower.bin', 'path': 'lower.bin', 'destination': 'downloads', 'size': len(b)})
        self.assertEqual((self.files / 'lower.bin').read_bytes(), b)
    def test_malformed_chunk_cleanup(self):
        with Wire(self.admin_port) as c:
            c.send(self.header('/api/files/upload', 'POST', {'Origin': self.origin, 'X-Filename': 'bad.bin', 'Transfer-Encoding': 'chunked'}, port=self.admin_port))
            c.send(b'3\r\nabc\r\ninvalid\r\n')
            r = c.response(); self.assertEqual(r[0], 500)
            self.assertEqual(json.loads(r[2])["error"], "File upload failed")
        self.wait(lambda: not (self.files / 'bad.bin').exists()); self.assertEqual(self.request()[0], 200)
    def interrupted(self, chunked=False, reset=False):
        name = 'partial.bin'; file = self.files / name; c = Wire(self.admin_port)
        h = {'Origin': self.origin, 'X-Filename': name}
        h.update({'Transfer-Encoding': 'chunked'} if chunked else {'Content-Length': str(8*1024*1024)})
        c.send(self.header('/api/files/upload', 'POST', h, port=self.admin_port))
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
        for file, mime in [('app.js', 'text/javascript'), ('style.css','text/css'), ('image.webp','image/webp'), ('icon.png','image/png'), ('icon.svg','image/svg+xml'), ('app.webmanifest','application/manifest+json')]:
            with self.subTest(file=file):
                r = self.request('/'+file); self.assertEqual(r[0], 200); self.assertEqual(r[1]['content-type'], mime)
                self.assertEqual(r[2], ('fixture:'+file).encode()); head=self.request('/'+file, 'HEAD'); self.assertEqual(head[0],200); self.assertEqual(head[2], b''); self.assertEqual(int(head[1]['content-length']),len(r[2]))
        # Host-served locale packs live in a nested i18n/ directory and must be
        # reachable without an approval cookie even with the cache-busting query.
        for lang in self.i18n_locales:
            with self.subTest(i18n=lang):
                r = self.request(f'/i18n/{lang}.json?v=889493d705d2')
                self.assertEqual(r[0], 200)
                self.assertEqual(r[1]['content-type'], 'application/json')
                self.assertEqual(r[2], self.i18n_pack(lang))
                head = self.request(f'/i18n/{lang}.json?v=889493d705d2', 'HEAD')
                self.assertEqual(head[0], 200); self.assertEqual(head[2], b'')
                self.assertEqual(int(head[1]['content-length']), len(r[2]))
        for p in ['/../private.txt', '/%2e%2e/private.txt', '/sub/file.js', '/missing.js',
                  '/i18n/../private.txt', '/i18n/%2e%2e/private.txt', '/i18n/..%2fprivate.txt',
                  '/i18n/missing.json', '/i18n/zh-Hans.json/extra', '/sub/i18n/zh-Hans.json']:
            self.assertEqual(self.request(p)[0], 404, p)
    def test_loopback_security(self):
        for h in [{'Tailscale-Funnel-Request':'true'}, {'Host':'unknown.test'}, {'X-Forwarded-For':'100.64.0.9'}, {'Host':'unknown.test','X-Forwarded-For':'100.64.0.9'}]:
            self.assertEqual(self.request(headers=h)[0], 403)
        for path in ['/api/offer', '/api/files/upload']:
            for h in [{}, {'Origin':'https://attacker.test'}, {'Origin':self.origin.upper()}]:
                self.assertEqual(self.request(path, 'POST', h)[0], 403)
        with Wire(self.port) as c:
            c.send('GET / HTTP/1.1\r\n\r\n'); self.assertEqual(c.response()[0], 403)
    def api(self, p, path, data, tls=False, source=None, **headers):
        scheme = "https" if tls else "http"
        headers["Origin"] = f"{scheme}://127.0.0.1:{p}"
        return self.request("/api/" + path, "POST", headers, json.dumps(data).encode(), p, tls=tls,
                            source=source)
    def session(self, response):
        self.assertEqual(response[0], 200, response)
        header = response[1]['set-cookie']
        parts = header.split('; ')
        self.assertRegex(parts[0], r'^tr_sess=[a-f0-9]{64}$')
        expected = ['Path=/', 'HttpOnly', 'SameSite=Strict', 'Secure', 'Max-Age=31536000']
        self.assertEqual(parts[1:], expected)
        return {'Cookie': parts[0]}
    def tray(self, **fields):
        return self.post('/api/pair-prompt', json.dumps(dict(pid=os.getpid(), **fields)).encode())
    def wait_direct(self, p):
        def ready():
            try:
                return self.request('/api/auth-info', port=p, tls=True)[0] == 200
            except OSError:
                return False
        self.wait(ready)
    def pair_request(self, p, client, tls=True, source=None):
        info = self.request('/api/auth-info', port=p, tls=tls)
        self.assertEqual(info[0], 200, info)
        methods = json.loads(info[2])['methods']
        self.assertEqual(methods, ['approval', 'credential'])
        result = self.api(p, 'pair-request', client, tls, source=source)
        self.assertEqual(result[0], 202, result)
        pending = json.loads(result[2])
        self.assertEqual(pending.pop('expiresIn'), 600)
        self.assertRegex(pending['request'], r'^[0-9a-f]{64}$')
        self.assertRegex(pending['code'], r'^[A-HJ-NP-Z]{6}$')
        self.assertEqual(set(pending), {'request', 'code'})
        return pending
    def pair_result(self, p, request, tls=True, source=None):
        return self.api(p, 'pair-result', {'request': request}, tls, source=source)
    def approve(self, request):
        result = self.post('/api/access/pending/' + request + '/approve', b'{}')
        self.assertEqual(result[0], 200, result)
        data = json.loads(result[2])
        self.assertTrue(data.get('ok'), result)
        self.assertIn('deviceId', data)
        self.assertNotIn('scope', data)
        self.assertRegex(data['deviceId'], r'^[a-f0-9]{64}$')
        return data
    def deny(self, request):
        result = self.post('/api/access/pending/' + request + '/deny', b'{}')
        self.assertEqual(result[0], 200, result)
    def revoke(self, device_id):
        result = self.post('/api/access/devices/' + device_id + '/revoke', b'{}')
        self.assertEqual(result[0], 200, result)
        return json.loads(result[2])
    def pair(self, p, decision='persistent', platform='Windows', name='Kitchen iPad', tls=True):
        self.assertEqual(self.tray()[0], 200)
        client = {'name': name, 'platform': platform}
        pending = self.pair_request(p, client, tls)
        self.assertEqual(self.pair_result(p, pending['request'], tls)[0], 202)
        prompt = json.loads(self.tray()[2])
        self.assertEqual(prompt, dict(client, ip='127.0.0.1', request=pending['request'],
                                      code=pending['code'], allowApprove=True))
        self.assertEqual(self.tray(decision=decision, request=pending['request'])[0], 200)
        return self.pair_result(p, pending['request'], tls)
    def pair_admin(self, p, platform='Windows', name='Kitchen iPad', tls=True):
        client = {'name': name, 'platform': platform}
        pending = self.pair_request(p, client, tls)
        self.approve(pending['request'])
        return self.pair_result(p, pending['request'], tls)
    def test_direct_tls_identity_and_restart(self):
        p, _ = self.enable()
        info = json.loads(self.request('/api/auth-info', port=p, tls=True)[2])
        self.assertEqual(info['methods'], ['approval', 'credential'])
        self.assertEqual(json.loads(self.request('/api/device')[2])['deviceId'], info['deviceId'])
        self.assertRegex(info['hostKey'], r'^[A-Za-z0-9_-]{43}$')
        direct = json.loads(self.admin('/api/status')[2])['direct']
        self.assertTrue(direct['enabled'])
        self.assertNotIn('token', direct)
        for row in direct['addresses']:
            for key in ('url', 'shareUrl', 'qrUrl'):
                self.assertTrue(row[key].startswith('https://'), row)
                self.assertNotIn('token', row[key])
                self.assertNotIn('/T/', row[key])
            self.assertTrue(row['qrUrl'].endswith('/'))
        with Wire(p, True) as wire:
            self.assertEqual(wire.sock.version(), 'TLSv1.2')
            self.assertEqual(wire.sock.cipher()[0], 'ECDHE-ECDSA-AES128-GCM-SHA256')
            cert = wire.sock.getpeercert(binary_form=True)
            start = cert.index(bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d03010703420004'))
            pin = hashlib.sha256(cert[start:start+91]).digest()
            self.assertEqual(base64.urlsafe_b64encode(pin).decode().rstrip('='), info['hostKey'])
            wire.send(self.header('/api/auth-info', port=p) * 2)
            for _ in range(2): self.assertEqual(json.loads(wire.response()[2]), info)
        result = self.pair_admin(p, platform='web', name='Browser')
        self.assertEqual(json.loads(result[2]), {'ok': True})
        cookie = self.session(result)
        self.assertEqual(self.request('/api/device', headers=cookie, port=p, tls=True)[0], 200)
        data = payload(131073)
        # Remote Direct uploads require a token-bound session; positive
        # functional upload runs on the admin channel, while Direct keeps the
        # HTTPS download and the negative upload gates.
        self.upload('tls.bin', data)
        self.assertEqual((self.files/'tls.bin').read_bytes(), data)
        (self.files/'文件 café.png').write_bytes(data)
        download = self.request('/api/files/download?token=known', headers=cookie, port=p, tls=True)
        self.assertEqual(download[2], data)
        self.stop_host()
        self.start_host()
        p, _ = self.enable()
        self.assertEqual(json.loads(self.request('/api/auth-info', port=p, tls=True)[2]), info)
        with Wire(p, True) as wire: self.assertEqual(wire.sock.getpeercert(binary_form=True), cert)
        # The persistent browser cookie is restored over TLS after a host restart.
        self.assertEqual(self.request('/api/device', headers=cookie, port=p, tls=True)[0], 200)
    def test_pair_persistent_revoke_and_restart(self):
        p, _ = self.enable()
        browser_result = self.pair_admin(p, platform='web', name='Browser')
        self.assertEqual(json.loads(browser_result[2]), {'ok': True})
        browser = self.session(browser_result)
        secure = self.pair_admin(p, platform='Windows', name='Laptop')
        data = json.loads(secure[2])
        self.assertEqual(set(data), {'ok', 'credential', 'credentialId'})
        self.assertRegex(data['credential'], r'^[a-f0-9]{64}$')
        self.assertRegex(data['credentialId'], r'^[a-f0-9]{64}$')
        native = self.session(secure)
        store = (self.root/'trusted.json').read_text()
        self.assertNotIn(data['credential'], store)
        self.assertIn(hashlib.sha256(data['credential'].encode()).hexdigest(), store)
        self.assertTrue(all(row.get('v') == 2 for row in json.loads(store)))
        auth = dict(method='credential', id=data['credentialId'], credential=data['credential'])
        self.assertEqual(self.api(p, 'auth', dict(auth, credential='invalid'), True)[0], 401)
        self.assertEqual(self.request('/api/device', headers=native, port=p, tls=True)[0], 200)
        self.stop_host()
        self.start_host()
        p, _ = self.enable()
        creds = json.loads(self.admin('/api/direct/credentials')[2])
        self.assertEqual(len(creds), 2)
        self.assertEqual(self.request('/api/device', headers=browser, port=p, tls=True)[0], 200)
        new = self.session(self.api(p, 'auth', auth, True))
        self.assertNotEqual(new, native)
        path = '/api/access/devices/' + auth['id'] + '/revoke'
        self.assertEqual(self.request(path, 'POST', dict(new, Origin=f'https://127.0.0.1:{p}'), b'{}',
                                      port=p, tls=True)[0], 403)
        self.assertEqual(self.post(path, b'{}')[0], 200)
        self.assertEqual(self.request('/api/device', headers=new, port=p, tls=True)[0], 401)
        self.assertEqual(self.api(p, 'auth', auth, True)[0], 401)
        self.assertEqual(self.request('/api/device', headers=browser, port=p, tls=True)[0], 200)
    def test_pair_prompt_and_legacy_scope_rejected(self):
        p, _ = self.enable()
        pending = self.pair_request(p, {'name': 'Waiting', 'platform': 'web'})
        self.assertEqual(self.pair_result(p, pending['request'])[0], 202)
        prompt = self.tray()
        self.assertEqual(prompt[0], 200, prompt)
        prompt_body = json.loads(prompt[2])
        self.assertEqual(prompt_body['request'], pending['request'])
        self.assertTrue(prompt_body['allowApprove'])

        # The prompt accepts only persistent/deny/unavailable decisions.
        rejected = self.tray(decision='once', request=pending['request'])
        self.assertEqual(rejected[0], 400, rejected)
        self.assertEqual(json.loads(rejected[2]), {'error': 'Invalid decision.'})
        self.assertEqual(self.pair_result(p, pending['request'])[0], 202)

        # unavailable dismisses the prompt but leaves the request pending.
        self.assertEqual(self.tray(decision='unavailable', request=pending['request'])[0], 200)
        self.assertEqual(self.pair_result(p, pending['request'])[0], 202)

        # Legacy scope fields, empty/non-object and unknown-key approval bodies
        # are rejected without modifying the pending request.
        for body in (b'', b'[]', b'{"unexpected":true}', b'{"scope":"once"}',
                     b'{"scope":"persistent"}'):
            with self.subTest(approval_body=body):
                r = self.post('/api/access/pending/' + pending['request'] + '/approve', body)
                self.assertEqual(r[0], 400, (body, r))
                self.assertEqual(json.loads(r[2]), {'error': 'Invalid approval request.'})
                self.assertEqual(self.pair_result(p, pending['request'])[0], 202)

        # The empty approval body succeeds with a persistent cookie and no scope.
        data = self.approve(pending['request'])
        self.assertRegex(data['deviceId'], r'^[a-f0-9]{64}$')
        approved = self.pair_result(p, pending['request'])
        self.assertEqual(approved[0], 200, approved)
        self.assertEqual(json.loads(approved[2]), {'ok': True})
        cookie = self.session(approved)
        self.assertEqual(self.request('/api/device', headers=cookie, port=p, tls=True)[0], 200)
    def test_denied_source_persists_across_restart(self):
        p, _ = self.enable()
        browser = self.session(self.pair_admin(p, platform='web', name='Browser'))
        denied = self.pair(p, decision='deny', platform='web', name='Blocked')
        self.assertEqual(denied[0], 403, denied)
        self.assertTrue(json.loads(denied[2])['denied'])
        access = json.loads(self.admin('/api/access')[2])
        self.assertEqual(access['pending'], [])
        expected = [{'ip': '127.0.0.1', 'transport': 'direct'}]
        self.assertEqual(access['denied'], expected)
        store = self.root / 'denied.json'
        self.assertEqual(json.loads(store.read_text(encoding='utf-8')), expected)
        verify_private_file_acl(store, current_user_sid())
        again = self.api(p, 'pair-request', {'name': 'Again', 'platform': 'web'}, True)
        self.assertEqual(again[0], 403, again)
        # Deny blocks new requests from the address; it does not revoke existing devices.
        self.assertEqual(self.request('/api/device', headers=browser, port=p, tls=True)[0], 200)
        self.assertEqual(self.request('/api/device', port=p, tls=True)[0], 403)
        self.assertEqual(self.request('/api/auth-info', port=p, tls=True)[0], 200)
        self.assertEqual(self.request('/T/ABCDEF', port=p, tls=True)[0], 404)
        self.stop_host()
        self.start_host()
        p, _ = self.enable()
        access = json.loads(self.admin('/api/access')[2])
        self.assertEqual(access['denied'], expected)
        self.assertEqual(access['pending'], [])
        self.assertEqual(len(access['devices']), 1)
        self.assertEqual(self.request('/api/device', headers=browser, port=p, tls=True)[0], 200)
        blocked = self.api(p, 'pair-request', {'name': 'Still blocked', 'platform': 'web'}, True)
        self.assertEqual(blocked[0], 403, blocked)
        self.assertTrue(json.loads(blocked[2])['denied'])
        remove = self.admin('/api/access/denied/remove', 'POST', None,
                            json.dumps(expected[0]).encode())
        self.assertEqual(remove[0], 200, remove)
        self.assertEqual(json.loads(remove[2]), {'ok': True})
        self.assertEqual(json.loads(self.admin('/api/access')[2])['denied'], [])
        self.assertEqual(json.loads(store.read_text(encoding='utf-8')), [])
        self.stop_host()
        self.start_host()
        p, _ = self.enable()
        access = json.loads(self.admin('/api/access')[2])
        self.assertEqual(access['denied'], [])
        self.assertEqual(len(access['devices']), 1)
        fresh = self.api(p, 'pair-request', {'name': 'Fresh', 'platform': 'web'}, True)
        self.assertEqual(fresh[0], 202, fresh)
        pending = json.loads(fresh[2])
        prompt = self.tray()
        self.assertEqual(prompt[0], 200, prompt)
        prompt_body = json.loads(prompt[2])
        self.assertEqual(prompt_body['request'], pending['request'])
        self.assertEqual(prompt_body['ip'], '127.0.0.1')
        self.assertEqual(self.pair_result(p, pending['request'])[0], 202)
        self.approve(pending['request'])
        self.assertEqual(self.pair_result(p, pending['request'])[0], 200)
    def test_denied_store_malformed_and_devices_load(self):
        p, _ = self.enable()
        browser = self.session(self.pair_admin(p, platform='web', name='Saved'))
        self.stop_host()
        store = self.root / 'denied.json'
        store.write_text('{not json', encoding='utf-8')
        protect_private_file(store)
        self.start_host()
        p, _ = self.enable()
        access = json.loads(self.admin('/api/access')[2])
        self.assertEqual(access['denied'], [])
        self.assertEqual(len(access['devices']), 1)
        self.assertEqual(self.request('/api/device', headers=browser, port=p, tls=True)[0], 200)
        fresh = self.pair_request(p, {'name': 'After corrupt store', 'platform': 'web'})
        self.assertEqual(self.pair_result(p, fresh['request'])[0], 202)
    def test_denied_store_load_cap_and_remove(self):
        p, _ = self.enable()
        browser = self.session(self.pair_admin(p, platform='web', name='Saved'))
        self.stop_host()
        entries = [{'ip': '127.0.0.1', 'transport': 'direct'},
                   {'ip': '127.0.0.2', 'transport': 'direct'}]
        entries += [{'ip': f'100.64.1.{i}', 'transport': 'serve' if i % 2 else 'direct'}
                    for i in range(63)]
        self.assertEqual(len(entries), 65)
        store = self.root / 'denied.json'
        store.write_text(json.dumps(entries), encoding='utf-8')
        protect_private_file(store)
        self.start_host()
        p, _ = self.enable()
        access = json.loads(self.admin('/api/access')[2])
        self.assertEqual(len(access['denied']), 64)
        # The API order is transport rank (serve before direct), then IP
        # ascending, not lexicographic transport labels.
        transport_order = {'serve': 0, 'direct': 1}
        expected_loaded = sorted(
            entries[:64],
            key=lambda row: (transport_order[row['transport']], row['ip']))
        self.assertEqual(access['denied'], expected_loaded)
        self.assertIn(entries[0], access['denied'])
        self.assertIn(entries[1], access['denied'])
        self.assertNotIn(entries[64], access['denied'])
        self.assertEqual(len(access['devices']), 1)
        self.assertEqual(self.request('/api/device', headers=browser, port=p, tls=True)[0], 200)
        for source in ('127.0.0.1', '127.0.0.2'):
            blocked = self.api(p, 'pair-request', {'name': 'Blocked', 'platform': 'web'},
                               True, source=source)
            self.assertEqual(blocked[0], 403, blocked)
            self.assertTrue(json.loads(blocked[2])['denied'])
        remove = self.admin('/api/access/denied/remove', 'POST', None,
                            json.dumps(entries[0]).encode())
        self.assertEqual(remove[0], 200, remove)
        access = json.loads(self.admin('/api/access')[2])
        self.assertEqual(len(access['denied']), 63)
        self.assertNotIn(entries[0], access['denied'])
        self.assertIn(entries[1], access['denied'])
        self.stop_host()
        self.start_host()
        p, _ = self.enable()
        access = json.loads(self.admin('/api/access')[2])
        self.assertEqual(len(access['denied']), 63)
        self.assertNotIn(entries[0], access['denied'])
        self.assertIn(entries[1], access['denied'])
        self.assertEqual(len(access['devices']), 1)
        still = self.api(p, 'pair-request', {'name': 'Still blocked', 'platform': 'web'},
                         True, source='127.0.0.2')
        self.assertEqual(still[0], 403, still)
        self.assertTrue(json.loads(still[2])['denied'])
        fresh = self.api(p, 'pair-request', {'name': 'Fresh', 'platform': 'web'}, True)
        self.assertEqual(fresh[0], 202, fresh)
        pending = json.loads(fresh[2])
        prompt = self.tray()
        self.assertEqual(prompt[0], 200, prompt)
        self.assertEqual(json.loads(prompt[2])['request'], pending['request'])
    def test_denied_source_list_and_remove(self):
        p, _ = self.enable()
        browser = self.session(self.pair_admin(p, platform='web', name='Browser'))
        other_source = '127.0.0.2'
        pending_a = self.pair_request(p, {'name': 'Blocked A', 'platform': 'web'})
        pending_b = self.pair_request(p, {'name': 'Blocked B', 'platform': 'web'}, True,
                                      source=other_source)
        self.deny(pending_a['request'])
        self.deny(pending_b['request'])
        expected_denied = [
            {'ip': '127.0.0.1', 'transport': 'direct'},
            {'ip': other_source, 'transport': 'direct'},
        ]
        access = json.loads(self.admin('/api/access')[2])
        self.assertEqual(access['denied'], expected_denied)
        self.assertEqual(access['pending'], [])
        self.assertEqual(len(access['devices']), 1)
        # Deny blocks new requests from both sources but keeps the existing
        # browser cookie working.
        for source in ('127.0.0.1', other_source):
            r = self.api(p, 'pair-request', {'name': 'Again', 'platform': 'web'}, True,
                         source=source)
            self.assertEqual(r[0], 403, r)
            self.assertTrue(json.loads(r[2])['denied'])
        self.assertEqual(self.request('/api/device', headers=browser, port=p, tls=True)[0], 200)

        path = '/api/access/denied/remove'
        for body in (b'', b'[]', b'{}', b'{"ip":"127.0.0.1"}', b'{"transport":"direct"}',
                     b'{"ip":"127.0.0.1","transport":"direct","extra":true}',
                     b'{"ip":1,"transport":"direct"}', b'{"ip":"127.0.0.1","transport":1}',
                     b'{"ip":"","transport":"direct"}',
                     b'{"ip":"127.0.0.1","transport":"tcp"}',
                     b'{"ip":"' + b'1' * 64 + b'","transport":"direct"}'):
            with self.subTest(remove_body=body):
                r = self.admin(path, 'POST', None, body)
                self.assertEqual(r[0], 400, r)
                self.assertEqual(json.loads(r[2]), {'error': 'Invalid deny-list request.'})
        self.assertEqual(json.loads(self.admin('/api/access')[2])['denied'], expected_denied)
        for body in (b'{"ip":"127.0.0.1","transport":"serve"}',
                     b'{"ip":"127.0.0.99","transport":"direct"}'):
            with self.subTest(remove_unknown=body):
                r = self.admin(path, 'POST', None, body)
                self.assertEqual(r[0], 404, r)
                self.assertEqual(json.loads(r[2]), {'error': 'Unknown denied source.'})
        for method in ('GET', 'DELETE'):
            r = self.admin(path, method, None, b'')
            self.assertEqual(r[0], 405, r)
            self.assertEqual(json.loads(r[2]), {'error': 'Method not allowed.'})

        # Removing the second source clears only its entry. The first source
        # stays blocked, and device/pending state is unchanged.
        remove_b = json.dumps({'ip': other_source, 'transport': 'direct'}).encode()
        r = self.admin(path, 'POST', None, remove_b)
        self.assertEqual(r[0], 200, r)
        self.assertEqual(json.loads(r[2]), {'ok': True})
        access = json.loads(self.admin('/api/access')[2])
        self.assertEqual(access['denied'], [{'ip': '127.0.0.1', 'transport': 'direct'}])
        self.assertEqual(len(access['devices']), 1)
        self.assertIn(self.pair_result(p, pending_b['request'], True, source=other_source)[0],
                      (410, 404))
        r = self.api(p, 'pair-request', {'name': 'Still blocked', 'platform': 'web'}, True)
        self.assertEqual(r[0], 403, r)
        fresh_b = self.pair_request(p, {'name': 'Fresh B', 'platform': 'web'}, True,
                                    source=other_source)
        prompt = self.tray()
        self.assertEqual(prompt[0], 200, prompt)
        prompt_body = json.loads(prompt[2])
        self.assertEqual(prompt_body['request'], fresh_b['request'])
        self.assertEqual(prompt_body['ip'], other_source)
        self.assertTrue(prompt_body['allowApprove'])
        self.assertEqual(self.pair_result(p, fresh_b['request'], True, source=other_source)[0], 202)
        self.assertEqual(len(json.loads(self.admin('/api/access')[2])['devices']), 1)

        # Removing the first source while the fresh B request is pending leaves
        # that pending row untouched and exposes a fresh A request and prompt.
        remove_a = json.dumps({'ip': '127.0.0.1', 'transport': 'direct'}).encode()
        r = self.admin(path, 'POST', None, remove_a)
        self.assertEqual(r[0], 200, r)
        access = json.loads(self.admin('/api/access')[2])
        self.assertEqual(access['denied'], [])
        self.assertEqual([row['id'] for row in access['pending']], [fresh_b['request']])
        self.assertEqual(len(access['devices']), 1)
        r = self.admin(path, 'POST', None, remove_a)
        self.assertEqual(r[0], 404, r)
        self.assertEqual(json.loads(r[2]), {'error': 'Unknown denied source.'})
        self.assertIn(self.pair_result(p, pending_a['request'], True)[0], (410, 404))
        fresh_a = self.pair_request(p, {'name': 'Fresh A', 'platform': 'web'})
        access = json.loads(self.admin('/api/access')[2])
        self.assertCountEqual([row['id'] for row in access['pending']],
                              [fresh_b['request'], fresh_a['request']])
        self.approve(fresh_b['request'])
        self.assertEqual(self.pair_result(p, fresh_b['request'], True, source=other_source)[0], 200)
        prompt = self.tray()
        self.assertEqual(prompt[0], 200, prompt)
        prompt_body = json.loads(prompt[2])
        self.assertEqual(prompt_body['request'], fresh_a['request'])
        self.assertEqual(prompt_body['ip'], '127.0.0.1')
        self.assertEqual(self.pair_result(p, fresh_a['request'], True)[0], 202)
        self.assertEqual(self.request('/api/device', headers=browser, port=p, tls=True)[0], 200)
    def test_viewer_takeover_across_grants(self):
        port, _ = self.enable()
        paired = self.pair_admin(port, platform='Windows', name='Laptop')
        data = json.loads(paired[2])
        self.session(paired)
        auth = {'method': 'credential', 'id': data['credentialId'], 'credential': data['credential']}
        a = self.session(self.api(port, 'auth', auth, True))
        b = self.session(self.api(port, 'auth', auth, True))
        self.assertNotEqual(a, b)
        def status():
            return json.loads(self.admin('/api/status')[2])
        def sessions():
            return [row['id'] for row in status()['sessions']]
        display = status()['displays'][0]['id']
        def offer(cookie, client):
            result = self.api(port, 'offer', dict(displayID=display, clientId=client, sdp=self.offer_sdp(), fps=30), True, **cookie)
            self.assertEqual(result[0], 200, result)
            self.assertEqual(result[1].get('cache-control'), 'no-store')
            doc = json.loads(result[2])
            self.assertRegex(doc['sessionToken'], r'^[0-9a-f]{64}$')
            return doc['sessionID'], doc['sessionToken']
        first, first_token = offer(a, 'viewer-a')
        self.assertEqual(sessions(), [first])
        second, second_token = offer(b, 'viewer-b')
        # Multi-client: a new viewer must not displace sessions sharing or
        # differing in clientId; both offers coexist.
        self.assertCountEqual(sessions(), [first, second])
        self.assertNotEqual(first_token, second_token)
        self.assertNotEqual(first_token, first)
        path = '/api/sessions/' + second
        origin = f'https://127.0.0.1:{port}'
        # Old-viewer calls (no token headers) fail reload-required. Own-session
        # stats are watch-only and succeed; another grant's token or cookie
        # cannot inspect or delete the session.
        self.assertEqual(self.request(path + '/stats', headers=b, port=port, tls=True)[0], 403)
        self.assertEqual(self.request(path + '/stats',
                                      headers={**b, **self.session_headers(second, second_token)},
                                      port=port, tls=True)[0], 200)
        self.assertEqual(self.request(path + '/stats',
                                      headers={**a, **self.session_headers(second, second_token)},
                                      port=port, tls=True)[0], 403)
        self.assertEqual(self.request(path + '/stats',
                                      headers={**b, **self.session_headers(second, first_token)},
                                      port=port, tls=True)[0], 403)
        self.assertEqual(self.request(path, 'DELETE',
                                      {**a, 'Origin': origin, **self.session_headers(second, second_token)},
                                      port=port, tls=True)[0], 403)
        self.assertEqual(self.request(path, 'DELETE',
                                      {**b, 'Origin': origin, **self.session_headers(second, second_token)},
                                      port=port, tls=True)[0], 200)
        self.assertEqual(self.request(path + '/stats',
                                      headers={**b, **self.session_headers(second, second_token)},
                                      port=port, tls=True)[0], 403)
        window, window_token = offer(b, 'viewer-b')
        self.assertCountEqual(sessions(), [first, window])
        # Remote status omits session ids and carries inputControl; admin status
        # retains ids.
        remote = json.loads(self.request('/api/status', headers=b, port=port, tls=True)[2])
        self.assertIn('inputControl', remote)
        for row in remote['sessions']:
            self.assertNotIn('id', row)
    def test_session_token_and_control_gates(self):
        port, _ = self.enable()
        paired = self.pair_admin(port, platform='Windows', name='Laptop')
        cookie = self.session(paired)
        origin = f'https://127.0.0.1:{port}'
        admin_status = json.loads(self.admin('/api/status')[2])
        initial = admin_status['inputControl']
        self.assertEqual(set(initial), {'epoch', 'controller', 'counters'})
        self.assertIsNone(initial['controller'])
        self.assertEqual(initial['epoch'], 0)
        self.assertEqual(set(initial['counters']['gatedDenials']),
                         {'unlock', 'wake', 'clipboard', 'upload', 'dropTarget', 'display'})
        display = admin_status['displays'][0]['id']
        offer_result = self.api(port, 'offer',
                                dict(displayID=display, clientId='viewer', sdp=self.offer_sdp(), fps=30),
                                True, **cookie)
        self.assertEqual(offer_result[0], 200, offer_result)
        self.assertEqual(offer_result[1].get('cache-control'), 'no-store')
        offer = json.loads(offer_result[2])
        self.assertRegex(offer['sessionToken'], r'^[0-9a-f]{64}$')
        self.assertNotEqual(offer['sessionToken'], offer['sessionID'])
        sid, token = offer['sessionID'], offer['sessionToken']
        admin_status = json.loads(self.admin('/api/status')[2])
        self.assertIn(sid, [row['id'] for row in admin_status['sessions']])
        self.assertNotIn(token, json.dumps(admin_status))
        remote_status = json.loads(self.request('/api/status', headers=cookie, port=port, tls=True)[2])
        self.assertIn('inputControl', remote_status)
        self.assertEqual(remote_status['inputControl']['controller'], None)
        for row in remote_status['sessions']:
            self.assertNotIn('id', row)
        self.assertNotIn(token, json.dumps(remote_status))
        self.assertNotIn(token, (self.root / 'host.log').read_text(encoding='utf-8', errors='replace'))

        path = '/api/sessions/' + sid
        before = self.admin('/api/status')[2]
        before = json.loads(before)['inputControl']['counters']
        bad_headers = [
            {},
            {'X-TailRemote-Session': sid},
            {'X-TailRemote-Session-Token': token},
            {'X-TailRemote-Session': sid, 'X-TailRemote-Session-Token': '0' * 64},
            {'X-TailRemote-Session': sid, 'X-TailRemote-Session-Token': token.upper()},
            {'X-TailRemote-Session': sid, 'X-TailRemote-Session-Token': token + '0'},
            {'X-TailRemote-Session': 'missing', 'X-TailRemote-Session-Token': token},
        ]
        for headers in bad_headers:
            r = self.request(path + '/stats', headers={**cookie, **headers}, port=port, tls=True)
            self.assertEqual(r[0], 403, r)
            self.assertEqual(json.loads(r[2])['code'], 'viewer-reload-required')
        r = self.request('/api/sessions/' + sid + 'x/stats',
                         headers={**cookie, **self.session_headers(sid, token)},
                         port=port, tls=True)
        self.assertEqual(r[0], 403, r)
        self.assertEqual(json.loads(r[2])['code'], 'viewer-reload-required')
        r = self.request(path + '/stats', headers={**cookie, **self.session_headers(sid, token)},
                         port=port, tls=True)
        self.assertEqual(r[0], 200, r)

        modes = ('clipboard', 'upload', 'dropTarget', 'dropTarget', 'wake', 'display', 'display', 'display')
        actions = [
            ('POST', '/api/clipboard', {'Origin': origin, 'Content-Type': 'application/json'},
             b'{"text":"blocked"}'),
            ('POST', '/api/files/upload', {'Origin': origin, 'X-Filename': 'blocked.bin'}, b'blocked'),
            ('GET', '/api/drop-target?x=0.5&y=0.5', {'Sec-Fetch-Site': 'same-origin'}, b''),
            ('POST', '/api/drop-target', {'Origin': origin, 'Content-Type': 'application/json'},
             b'{"x":0.5,"y":0.5}'),
            ('POST', '/api/wake', {'Origin': origin, 'Content-Type': 'application/json'},
             b'{"mac":"00:00:00:00:00:00"}'),
            ('POST', '/api/displays', {'Origin': origin, 'Content-Type': 'application/json'}, b'{}'),
            ('DELETE', '/api/displays/virtual', {'Origin': origin}, b''),
            ('POST', '/api/displays/' + display + '/mode',
             {'Origin': origin, 'Content-Type': 'application/json'},
             json.dumps({'sessionID': sid, 'restore': True}).encode()),
        ]
        for (method, action_path, headers, body), action_name in zip(actions, modes):
            r = self.request(action_path, method, {**cookie, **headers}, body, port=port, tls=True)
            self.assertEqual(r[0], 403, r)
            self.assertEqual(json.loads(r[2])['code'], 'viewer-reload-required')
            r = self.request(action_path, method,
                             {**cookie, **headers, **self.session_headers(sid, token)},
                             body, port=port, tls=True)
            self.assertEqual(r[0], 403, r)
            self.assertEqual(json.loads(r[2])['code'], 'control-required', action_name)
        self.assertFalse((self.files / 'blocked.bin').exists())
        for body in [
            json.dumps({'sessionID': 'another-session', 'restore': True}).encode(),
            json.dumps({'sessionID': 123, 'restore': True}).encode(),
        ]:
            r = self.request('/api/displays/' + display + '/mode', 'POST',
                             {**cookie, 'Origin': origin, 'Content-Type': 'application/json',
                              **self.session_headers(sid, token)},
                             body, port=port, tls=True)
            self.assertEqual(r[0], 403, r)
            self.assertEqual(json.loads(r[2])['code'], 'viewer-reload-required')
        # Direct wake keeps its existing 403 (never reaches the token gate);
        # Serve wake needs a token, so old viewers reload before any WoL.
        r = self.request('/api/wake', 'POST',
                         {**cookie, 'Origin': origin, **self.session_headers(sid, token)},
                         b'{"mac":"00:00:00:00:00:00"}', port=port, tls=True)
        self.assertEqual(r[0], 403, r)
        self.assertEqual(json.loads(r[2])['error'], 'Tailnet access required.')
        r = self.request('/api/wake', 'POST',
                         {'Origin': self.origin, 'Content-Type': 'application/json'},
                         b'{"mac":"00:00:00:00:00:00"}', port=self.port)
        self.assertEqual(r[0], 403, r)
        self.assertEqual(json.loads(r[2])['code'], 'viewer-reload-required')
        # Retired control-state and local-only update install.
        self.assertEqual(self.request('/api/control-state', port=port, tls=True)[0], 401)
        self.assertEqual(self.request('/api/control-state', headers=cookie, port=port, tls=True)[0], 404)
        self.assertEqual(self.request('/api/control-state', port=self.port)[0], 404)
        self.assertEqual(self.admin('/api/control-state')[0], 404)
        self.assertEqual(self.request('/api/update/install', 'POST', {'Origin': origin}, b'{}',
                                      port=port, tls=True)[0], 401)
        self.assertEqual(self.request('/api/update/install', 'POST',
                                      {**cookie, 'Origin': origin}, b'{}', port=port, tls=True)[0], 404)
        self.assertEqual(self.request('/api/update/install', 'POST', {'Origin': self.origin}, b'{}',
                                      port=self.port)[0], 404)
        self.assertEqual(self.admin('/api/update/install', 'POST', {'Origin': origin}, b'{}')[0], 409)

        after = json.loads(self.admin('/api/status')[2])['inputControl']['counters']
        self.assertEqual(after['reloadRequiredDenials'] - before['reloadRequiredDenials'], 19)
        expected_gated = {'unlock': 0, 'wake': 1, 'clipboard': 1, 'upload': 1,
                          'dropTarget': 2, 'display': 3}
        for key, value in expected_gated.items():
            self.assertEqual(after['gatedDenials'][key] - before['gatedDenials'][key], value, key)
        for key in ('inputDroppedNotController', 'controlTakeovers', 'controlReleases',
                    'invalidControlFrames', 'rateLimited'):
            self.assertEqual(after[key], before[key], key)
        r = self.request(path, 'DELETE',
                         {**cookie, 'Origin': origin, **self.session_headers(sid, token)},
                         port=port, tls=True)
        self.assertEqual(r[0], 200, r)
        r = self.request(path + '/stats', headers={**cookie, **self.session_headers(sid, token)},
                         port=port, tls=True)
        self.assertEqual(r[0], 403, r)
        self.assertNotIn(sid, [row['id'] for row in json.loads(self.admin('/api/status')[2])['sessions']])

    def test_direct_bootstrap_cookie_and_auth(self):
        p, _ = self.enable()
        plain = self.request('/api/auth-info', port=p)
        self.assertEqual(plain[0], 403)
        self.assertIn(b'HTTPS required.', plain[2])
        info = json.loads(self.request('/api/auth-info', port=p, tls=True)[2])
        self.assertEqual(info['methods'], ['approval', 'credential'])
        self.assertNotIn('code', info['methods'])
        access = json.loads(self.admin('/api/access')[2])
        self.assertEqual(access['pending'], [])
        self.assertEqual(access['denied'], [])
        self.assertEqual(access['limits']['maxDevices'], 64)
        self.assertEqual(access['limits']['pendingTtlSec'], 600)
        self.assertNotIn('set-cookie', self.request('/T/ABCDEF', port=p, tls=True)[1])
        self.assertNotIn('set-cookie', self.request('/t/abcdef', port=p, tls=True)[1])
        for path in ('/T/ABCDEF', '/t/abcdef'):
            self.assertEqual(self.request(path, port=p, tls=True)[0], 404)
        for body in ({'token': '0123456789abcdef0123456789abcdef'}, {'method': 'code', 'code': 'ABCDEF'}):
            self.assertEqual(self.api(p, 'auth', body, True)[0], 400)
        unauthenticated = self.request('/api/status', port=p, tls=True)
        self.assertEqual(unauthenticated[0], 401)
        body = json.loads(unauthenticated[2])
        self.assertTrue(body['authRequired']); self.assertTrue(body['approvalRequired'])
        for cookie in ('tr_direct=0123456789abcdef0123456789abcdef', 'tr_sess=wrong'):
            self.assertEqual(self.request('/api/device', headers={'Cookie': cookie}, port=p, tls=True)[0], 401)
        cookie = self.session(self.pair_admin(p, platform='web', name='Browser'))
        r = self.request('/api/status', headers={'Cookie': 'other=a; ' + cookie['Cookie'],
                                                 'X-Forwarded-For': '203.0.113.5'}, port=p, tls=True)
        self.assertEqual(r[0], 200)
        self.assertFalse(json.loads(r[2])['localSettings'])
        for path in ['/api/direct', '/api/settings', '/api/peers', '/api/pair-prompt', '/api/direct/credentials']:
            self.assertEqual(self.request(path, port=p, tls=True)[0], 403)
            self.assertEqual(self.request(path, headers=cookie, port=p, tls=True)[0], 403)
        self.assertEqual(self.request(headers={'Tailscale-Funnel-Request': 'true'}, port=p, tls=True)[0], 403)
    def test_direct_file_auth_origin(self):
        p, _ = self.enable()
        cookie = self.session(self.pair_admin(p, platform='web', name='Browser'))
        origin = f'https://127.0.0.1:{p}'
        b = payload(32768); (self.files/'文件 café.png').write_bytes(b)
        for path, method in [('/api/files/upload', 'POST'), ('/api/files/download?token=known', 'GET')]:
            r = self.request(path, method, {'Origin': origin}, port=p, tls=True)
            self.assertEqual(r[0], 401, r); self.assertTrue(json.loads(r[2])['authRequired'])
        for h in [cookie, dict(cookie, Origin='https://wrong.test'), dict(cookie, Origin=f'http://127.0.0.1:{p}')]:
            self.assertEqual(self.request('/api/files/upload', 'POST', h, b'x', port=p, tls=True)[0], 403)
        # A cookie-only Direct upload is an old-viewer call: no session token,
        # so it must reload and must not stage the file.
        r = self.request('/api/files/upload', 'POST', dict(cookie, Origin=origin), b, port=p, tls=True)
        self.assertEqual(r[0], 403, r)
        self.assertEqual(json.loads(r[2])['code'], 'viewer-reload-required')
        self.assertFalse((self.files/'direct.bin').exists())
        # Positive functional upload coverage runs on the local/admin channel;
        # remote download remains a tokenless read-only GET.
        self.upload('direct.bin', b, headers=dict(cookie, Origin=origin))
        self.assertEqual((self.files/'direct.bin').read_bytes(), b)
        self.assertEqual(self.request('/api/files/download?token=known', headers=cookie, port=p, tls=True)[2], b)
    def test_direct_wrong_empty_rotated_cookie(self):
        p, _ = self.enable()
        paired = self.pair_admin(p, platform='Windows', name='Laptop')
        data = json.loads(paired[2])
        auth = {'method': 'credential', 'id': data['credentialId'], 'credential': data['credential']}
        cookie = self.session(self.api(p, 'auth', auth, True))
        for t in ['wrong', '']:
            self.assertEqual(self.request('/api/device', headers={'Cookie': 'tr_sess=' + t}, port=p, tls=True)[0], 401)
        # The retired rotateToken field is ignored, and cannot invalidate a live session.
        rotated = self.direct(p, rotateToken=True)
        self.assertNotIn('token', rotated)
        self.assertEqual(self.request('/api/device', headers=cookie, port=p, tls=True)[0], 200)
        self.direct(enabled=False)
        q = unused_port(); self.direct(q)
        self.wait_direct(q)
        # Disabling Direct clears its transport grants; the device remains and can re-authenticate.
        self.assertEqual(self.request('/api/device', headers=cookie, port=q, tls=True)[0], 401)
        fresh = self.session(self.api(q, 'auth', auth, True))
        self.assertEqual(self.request('/api/device', headers=fresh, port=q, tls=True)[0], 200)
    def test_direct_rate_limit_peer_ip(self):
        p, _ = self.enable()
        paired = self.pair_admin(p, platform='web', name='Browser')
        cookie = self.session(paired)
        paths = self.pair_request(p, {'name': 'Laptop', 'platform': 'Windows'})
        self.approve(paths['request'])
        native = self.pair_result(p, paths['request'])
        self.assertEqual(native[0], 200)
        data = json.loads(native[2])
        auth = {'method': 'credential', 'id': data['credentialId'], 'credential': data['credential']}
        bad = json.dumps({'method': 'credential', 'id': '0'*64, 'credential': '0'*64}).encode()
        for i in range(6):
            r = self.post('/api/auth', bad, headers={'Origin': f'https://127.0.0.1:{p}',
                                                     'X-Forwarded-For': f'203.0.113.{i}'}, port=p, tls=True)
            self.assertEqual(r[0], 401 if i < 5 else 429)
            self.assertTrue(json.loads(r[2])['authRequired'])
            if i == 5: self.assertIn('retry-after', r[1])
        # 429 gates auth/pair-result, but existing authenticated sessions keep working.
        self.assertEqual(self.request('/api/device', headers=cookie, port=p, tls=True)[0], 200)
        self.assertEqual(self.api(p, 'auth', auth, True)[0], 429)
        self.assertEqual(self.api(p, 'pair-result', {'request': '0'*64}, True)[0], 429)
        self.assertEqual(self.api(p, 'pair-request', {'name': 'A', 'platform': 'web'}, True)[0], 202)
    def test_direct_hot_swap_rollback_disable(self):
        p, _ = self.enable()
        paired = self.pair_admin(p, platform='Windows', name='Laptop')
        data = json.loads(paired[2])
        cookie = self.session(self.api(p, 'auth', {'method': 'credential', 'id': data['credentialId'],
                                                   'credential': data['credential']}, True))
        q = unused_port(); self.direct(q)
        self.wait_direct(q)
        with self.assertRaises(OSError): socket.create_connection(('127.0.0.1', p), timeout=1)
        with socket.socket() as held:
            held.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            held.bind(('0.0.0.0', 0)); held.listen(); occupied = held.getsockname()[1]
            r = self.post('/api/direct', json.dumps({'enabled': True, 'port': occupied, 'rotateToken': True}).encode())
            self.assertEqual(r[0], 500)
            self.assertEqual(self.request('/api/device', headers=cookie, port=q, tls=True)[0], 200)
        self.direct(enabled=False)
        with self.assertRaises(OSError): socket.create_connection(('127.0.0.1', q), timeout=1)
        self.assertEqual(self.request()[0], 200)
    def test_direct_first_enable_bind_failure_status(self):
        with socket.socket() as held:
            held.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            held.bind(('0.0.0.0', 0)); held.listen(); occupied = held.getsockname()[1]
            r = self.post('/api/direct', json.dumps({'enabled': True, 'port': occupied}).encode())
            self.assertEqual(r[0], 500)
            expected = f'Could not bind Direct Network port {occupied}'
            self.assertEqual(json.loads(r[2]).get('error'), expected)
            st = self.admin('/api/status')
            self.assertEqual(st[0], 200)
            direct = json.loads(st[2])['direct']
            self.assertFalse(direct['enabled'])
            self.assertEqual(direct.get('error'), expected)
            self.direct(enabled=False)
            direct = json.loads(self.admin('/api/status')[2])['direct']
            self.assertNotIn('error', direct)
            r = self.post('/api/direct', json.dumps({'enabled': True, 'port': occupied}).encode())
            self.assertEqual(r[0], 500)
            free_port = unused_port()
            self.direct(free_port)
            direct = json.loads(self.admin('/api/status')[2])['direct']
            self.assertTrue(direct['enabled'])
            self.assertEqual(direct['port'], free_port)
            self.assertNotIn('error', direct)
        self.direct(enabled=False)
    def test_api_body_limits(self):
        # Both routes live on the local/admin channel. An exactly-at-limit body
        # reaches the handler and fails JSON parsing (400); one byte over is
        # rejected with 413 before the handler.
        for path,limit,accepted,port in [('/api/settings',512*1024,400,self.admin_port),
                                         ('/api/clipboard',4*1024*1024,400,self.admin_port)]:
            r=self.post(path,b' '*limit,port=port); self.assertEqual(r[0],accepted)
            with Wire(port) as c:
                c.send(self.header(path,'POST',{'Origin':self.origin,'Content-Length':str(limit+1)},port=port))
                self.assertEqual(c.response()[0],413)
    def test_chunked_api_and_malformed_auth_json(self):
        p,_ = self.enable()
        for path,port,origin,tls in [('/api/offer',self.port,self.origin,False),('/api/auth',p,f'https://127.0.0.1:{p}',True)]:
            self.assertEqual(self.request(path,'POST',{'Origin':origin,'Transfer-Encoding':'chunked'},b'2\r\n{}\r\n0\r\n\r\n',port,tls=tls)[0],411)
        self.assertEqual(self.post('/api/auth',b'{',headers={'Origin':f'https://127.0.0.1:{p}'},port=p,tls=True)[0],400)
    def test_coalesced_keepalive(self):
        body = b'abc'
        upload = self.header('/api/files/upload', 'POST', {'Origin': self.origin}, body, port=self.admin_port)
        with Wire(self.admin_port) as c:
            c.send(upload + body + self.header('/api/status', headers={'Connection':'close'}, port=self.admin_port))
            r = c.response(); self.assertEqual(r[0],200); self.assertEqual(json.loads(r[2])['size'],3)
            status = c.response(); self.assertEqual(status[0],200)
            self.assertIn('inputControl', json.loads(status[2]))
            with self.assertRaises(EOFError): c.response()
    def assert_rejected(self, connection, status):
        actual, headers, _ = connection.response()
        self.assertEqual(actual, status)
        self.assertEqual(headers['connection'], 'close')
        self.assertEqual(connection.buf, b'')
        self.assertEqual(connection.sock.recv(1), b'')
    def test_rejected_post_unread_body(self):
        direct, _ = self.enable()
        with self.subTest(status=401), Wire(direct, tls=True) as c:
            headers = {'Origin': f'https://127.0.0.1:{direct}'}
            c.send(self.header('/api/files/upload', 'POST', headers, b'abc', direct) + b'abc' + self.header(port=direct))
            self.assert_rejected(c, 401)
        for port, path, headers, status in [
            (self.port, '/api/settings', {'Origin': self.origin, 'Content-Length': str(512*1024+1)}, 413),
            (self.port, '/api/offer', {}, 403),
        ]:
            with self.subTest(status=status), Wire(port) as c:
                c.send(self.header(path, 'POST', headers, b'abc', port) + b'abc' + self.header(port=port))
                self.assert_rejected(c, status)
    def test_expect_rejection_without_body(self):
        port, _ = self.enable()
        cookie = self.session(self.pair_admin(port, platform='web', name='Browser'))
        for path, headers, status in [
            ('/api/files/upload', {'Origin': f'https://127.0.0.1:{port}'}, 401),
            ('/api/files/upload', dict(cookie, Origin='https://wrong.test'), 403),
            ('/api/auth', {'Origin': f'https://127.0.0.1:{port}', 'Content-Length': str(512*1024+1)}, 413),
        ]:
            with self.subTest(status=status), Wire(port, True) as c:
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
        with Wire(self.admin_port) as c:
            h = self.header('/api/files/upload', 'POST', {'Origin':self.origin,'Transfer-Encoding':'chunked',
                            'X-Filename':'extended.bin'}, port=self.admin_port)
            c.send(h + b'3;name=value\r\nabc\r\n0\r\nX-Checksum: ok\r\n\r\n' + self.header('/api/status', port=self.admin_port))
            self.assertEqual(c.response()[0], 200)
            status = c.response(); self.assertEqual(status[0], 200); self.assertIn('inputControl', json.loads(status[2]))
            self.assertEqual((self.files/'extended.bin').read_bytes(), b'abc')
    def test_direct_api_body_limit_and_origin(self):
        p,_=self.enable(); origin=f'https://127.0.0.1:{p}'
        for h in [{},{'Origin':'https://wrong.test'}]:
            self.assertEqual(self.request('/api/auth','POST',h,b'{}',p,tls=True)[0],403)
        with Wire(p, True) as c:
            c.send(self.header('/api/auth','POST',{'Origin':origin,'Content-Length':str(512*1024+1),'Connection':'close'},port=p))
            self.assertEqual(c.response()[0],413)
        r=self.post('/api/auth',json.dumps({'method':'code','code':'ABCDEF'}).encode(),headers={'Origin':origin.upper()},port=p,tls=True)
        self.assertEqual(r[0],400)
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
    def test_admin_channel_and_tcp_route_separation(self):
        # The admin channel's authority is the private AF_UNIX socket; browser
        # Host/Origin headers and the retired key header carry no authority.
        hostile = {'Host': 'evil.example', 'Origin': 'https://evil.example',
                   'X-TailRemote-Local': 'deadbeef', 'X-Forwarded-For': '203.0.113.9'}
        st_resp = self.admin('/api/status', headers=hostile)
        self.assertEqual(st_resp[0], 200)
        self.assertNotIn('set-cookie', st_resp[1])
        self.assertEqual(st_resp[1].get('cache-control'), 'no-store')
        st_json = json.loads(st_resp[2])
        self.assertTrue(st_json.get('localSettings'))
        self.assertTrue(isinstance(st_json.get('deviceId'), str) and len(st_json['deviceId']) >= 16)
        dev_resp = self.request('/api/device')
        self.assertEqual(dev_resp[0], 200)
        dev_json = json.loads(dev_resp[2])
        self.assertEqual(st_json['deviceId'], dev_json.get('deviceId'))

        # Admin-only management routes do not exist on the TCP Serve listener,
        # even with a same-origin request or the retired local-key header.
        for method, path, body in [
            ('GET', '/api/access', b''),
            ('GET', '/api/direct/credentials', b''),
            ('POST', '/api/settings', b'{}'),
            ('POST', '/api/direct', b'{}'),
            ('POST', '/api/update/check', b'{}'),
            ('POST', '/api/pair-prompt', b'{}'),
            ('POST', '/api/access/devices', b'{}'),
            ('POST', '/api/access/denied/remove', b'{}'),
            ('POST', '/api/access/denied/remove',
             b'{"ip":"127.0.0.1","transport":"direct"}'),
            ('GET', '/api/access/denied/remove', b''),
            ('DELETE', '/api/access/denied/remove', b''),
            ('POST', '/api/access/pending/' + '0' * 64 + '/approve', b'{}'),
            ('GET', '/api/control-state', b''),
            ('POST', '/api/update/install', b'{}'),
        ]:
            with self.subTest(tcp_absent=path):
                self.assertEqual(self.request(path, method, {'Origin': self.origin}, body)[0], 404)
                self.assertEqual(self.request(path, method,
                                              {'Origin': self.origin,
                                               'X-TailRemote-Local': 'deadbeef'}, body)[0], 404)

        # The denied-remove endpoint is absent on the Direct TLS listener too,
        # for malformed and valid POST bodies and for wrong methods. Legacy
        # Direct admin-prefix paths below keep their pre-existing 403.
        direct_port, _ = self.enable()
        for method, body in [
            ('POST', b'{}'),
            ('POST', b'{"ip":"127.0.0.1","transport":"direct"}'),
            ('GET', b''),
            ('DELETE', b''),
        ]:
            with self.subTest(direct_tls_absent=(method, body)):
                r = self.request('/api/access/denied/remove', method,
                                 {'Origin': self.origin}, body,
                                 port=direct_port, tls=True)
                self.assertEqual(r[0], 404, r)
        for method, path, body in [
            ('GET', '/api/access', b''),
            ('POST', '/api/access', b'{}'),
            ('GET', '/api/direct/credentials', b''),
            ('POST', '/api/settings', b'{}'),
        ]:
            with self.subTest(direct_tls_legacy_admin=(method, path)):
                r = self.request(path, method, {'Origin': self.origin}, body,
                                 port=direct_port, tls=True)
                self.assertEqual(r[0], 403, r)

        # TCP status remains readable for tailnet viewers without granting
        # local management privileges.
        tcp_status = self.request('/api/status')
        self.assertEqual(tcp_status[0], 200)
        self.assertFalse(json.loads(tcp_status[2])['localSettings'])

        # The admin channel exposes only the explicit management allowlist.
        for method, path, body in [
            ('GET', '/api/status', b''),
            ('GET', '/api/peers', b''),
            ('GET', '/api/access', b''),
            ('GET', '/api/direct/credentials', b''),
            ('POST', '/api/settings', b'{}'),
            ('POST', '/api/direct', b'{}'),
            ('POST', '/api/pair-prompt', b'{"pid":1}'),
        ]:
            with self.subTest(admin_allowed=path):
                r = self.admin(path, method, hostile, body)
                self.assertEqual(r[0], 200, r)
                self.assertNotIn('set-cookie', r[1])
                self.assertEqual(r[1].get('cache-control'), 'no-store')
        r = self.admin('/api/access/denied/remove', 'POST', hostile, b'{}')
        self.assertEqual(r[0], 400, r)
        self.assertNotIn('set-cookie', r[1])
        self.assertEqual(r[1].get('cache-control'), 'no-store')
        # Option A allowlist additions: exactly the four transfer routes.
        # Clipboard is reached (invalid JSON -> 400); the body-limit test
        # covers the same route at 4 MB. Upload, drop-target, and update
        # install are functional on the local/admin channel.
        r = self.admin('/api/clipboard', 'POST', hostile, b'{')
        self.assertEqual(r[0], 400, r)
        self.assertNotIn('set-cookie', r[1])
        self.assertEqual(r[1].get('cache-control'), 'no-store')
        r = self.admin('/api/drop-target?x=0.5&y=0.5', 'GET', hostile)
        self.assertEqual(r[0], 200, r)
        self.assertIn('kind', json.loads(r[2]))
        r = self.admin('/api/drop-target', 'POST', hostile, b'{"x":0.5,"y":0.5}')
        self.assertEqual(r[0], 200, r)
        self.assertIn('kind', json.loads(r[2]))
        upload = self.upload('admin-route.bin', b'admin-route')
        self.assertEqual(upload['name'], 'admin-route.bin')
        self.assertEqual((self.files / 'admin-route.bin').read_bytes(), b'admin-route')
        r = self.admin('/api/update/install', 'POST', hostile, b'{}')
        self.assertEqual(r[0], 409, r)
        r = self.admin('/api/control-state', 'POST', hostile, b'{}')
        self.assertEqual(r[0], 404, r)
        for method in ('GET', 'DELETE'):
            r = self.admin('/api/access/denied/remove', method, hostile, b'')
            self.assertEqual(r[0], 405, r)
        for method, path, body in [
            ('GET', '/', b''),
            ('GET', '/api/device', b''),
            ('GET', '/api/auth-info', b''),
            ('POST', '/api/pair-request', b'{}'),
            ('POST', '/api/offer', b'{}'),
            ('GET', '/api/sessions/x', b''),
            ('GET', '/api/sessions/x/stats', b''),
            ('GET', '/api/control-state', b''),
            ('POST', '/api/control-state', b'{}'),
            ('GET', '/api/clipboard', b''),
            ('GET', '/api/files/upload', b''),
            ('GET', '/api/files/download?token=known', b''),
            ('GET', '/api/drop-target/extra', b''),
            ('GET', '/api/accessevil', b''),
            ('POST', '/api/access/devices/', b'{}'),
            ('POST', '/api/access/devices/a/b/revoke', b'{}'),
        ]:
            with self.subTest(admin_denied=path):
                self.assertEqual(self.admin(path, method, hostile, body)[0], 404)

if __name__ == '__main__': unittest.main(verbosity=2)
