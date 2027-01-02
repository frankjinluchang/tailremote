import contextlib
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest


HOST, CLI = sys.argv[1:3]
HOST = str(Path(HOST).resolve())
CLI = str(Path(CLI).resolve())
REPO_ROOT = Path(__file__).resolve().parents[3]
del sys.argv[1:3]
DEVICE = {"name": "iPad", "platform": "iPadOS"}
TAILNET = {"Host": "desk.ts.net:7443", "X-Forwarded-For": "100.64.0.2"}
CLEAR_COOKIE = "tr_sess=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Secure"
PERSISTENT_COOKIE = re.compile(
    r"^tr_sess=([0-9a-f]{64}); Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000; Secure$")
OFFER_SDP = "\r\n".join([
    "v=0", "o=- 6003 2 IN IP4 127.0.0.1", "s=-", "t=0 0", "a=group:BUNDLE 0",
    "m=video 9 UDP/TLS/RTP/SAVPF 104", "c=IN IP4 127.0.0.1",
    "a=ice-ufrag:candufrag", "a=ice-pwd:candpassword123456789012",
    "a=fingerprint:sha-256 " + ":".join(["11"] * 32),
    "a=setup:actpass", "a=mid:0", "a=recvonly", "a=rtcp-mux",
    "a=rtpmap:104 H264/90000", "a=fmtp:104 packetization-mode=1;profile-level-id=640032",
    "",
])


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path, timeout=5.0):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = str(socket_path)

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


class DirectProtocol(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "web").mkdir()
        (self.root / "web" / "asset.txt").write_text("asset-body")
        self.admin_sock = self.root / "admin.sock"
        self.env = dict(
            os.environ,
            HOME=str(self.root),
            TAILREMOTE_SETTINGS_PATH=str(self.root / "settings.json"),
            TAILREMOTE_ADMIN_SOCKET=str(self.admin_sock),
            XDG_CONFIG_HOME=str(self.root / "xdg"),
            XDG_RUNTIME_DIR=str(self.root),
            TAILREMOTE_WOL_CACHE_PATH=str(self.root / "wol-cache.json"),
        )
        for name in ("DISPLAY", "WAYLAND_DISPLAY", "HYPRLAND_INSTANCE_SIGNATURE",
                     "TAILREMOTE_HOST_PORT"):
            self.env.pop(name, None)

    @contextlib.contextmanager
    def host(self, mode="on"):
        with subprocess.Popen([HOST, mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              env=self.env, cwd=str(REPO_ROOT)) as proc:
            self.proc = proc
            line = proc.stdout.readline()
            self.assertTrue(line, "host produced no port line")
            self.main, self.direct = map(int, line.split())
            if self.direct == 0:
                self.direct = self.main
            self.env["TAILREMOTE_HOST_PORT"] = str(self.main)
            self.assertTrue(self.admin_sock.is_socket(),
                            "admin socket missing after direct_host startup")
            self.assertFalse((self.root / "local.key").exists())
            try:
                yield
            finally:
                if proc.stdin:
                    proc.stdin.close()
                self.assertEqual(proc.wait(timeout=5), 0)
                self.remaining = set(proc.stdout.read().decode().splitlines())
                self.assertFalse(self.admin_sock.exists(),
                                 "admin socket left behind after shutdown")

    def call(self, path, body=None, *, tls=False, tailnet=False, cookie=None,
             method=None, status=200, source="127.0.0.1", raw_body=None,
             headers=None):
        opts = dict(timeout=5, source_address=(source, 0))
        if tailnet:
            port = self.main
            cls = http.client.HTTPConnection
            hdr = dict(TAILNET)
        elif tls:
            port = self.direct
            cls = http.client.HTTPSConnection
            opts["context"] = ssl._create_unverified_context()
            hdr = {}
        else:
            port = self.main
            cls = http.client.HTTPConnection
            hdr = {}
        hdr.update(headers or {})
        if body is not None or raw_body is not None:
            hdr.setdefault("Content-Type", "application/json")
        if cookie:
            hdr["Cookie"] = cookie
        payload = raw_body if raw_body is not None else (
            None if body is None else json.dumps(body).encode())
        conn = cls("127.0.0.1", port, **opts)
        try:
            conn.request(method or ("POST" if payload is not None else "GET"),
                         path, payload, hdr)
            response = conn.getresponse()
            raw = response.read()
            out_headers = {}
            for key, value in response.getheaders():
                lkey = key.lower()
                out_headers[lkey] = (out_headers[lkey] + ", " + value
                                     if lkey in out_headers else value)
            if status is not None:
                self.assertEqual(response.status, status, (path, raw))
            try:
                parsed = json.loads(raw) if raw else None
            except (ValueError, UnicodeDecodeError):
                parsed = raw
            return response.status, parsed, out_headers
        finally:
            conn.close()

    def admin_call(self, method, path, body=None, *, status=200, headers=None):
        hdr = dict(headers or {})
        if body is not None:
            hdr["Content-Type"] = "application/json"
        conn = UnixHTTPConnection(self.admin_sock, timeout=5)
        try:
            conn.request(method, path, None if body is None else json.dumps(body), hdr)
            response = conn.getresponse()
            raw = response.read()
            out_headers = {k.lower(): v for k, v in response.getheaders()}
            if status is not None:
                self.assertEqual(response.status, status, (path, raw))
            self.assertNotIn("set-cookie", out_headers)
            self.assertIn("no-store", out_headers.get("cache-control", ""))
            try:
                parsed = json.loads(raw) if raw else None
            except (ValueError, UnicodeDecodeError):
                parsed = raw
            return response.status, parsed, out_headers
        finally:
            conn.close()

    def plaintext_closed(self, port, request):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.settimeout(3)
            sock.sendall(request)
            try:
                data = sock.recv(1024)
            except (ConnectionResetError, BrokenPipeError):
                data = b""
            except socket.timeout:
                self.fail("server kept a plaintext TCP connection open")
        self.assertEqual(data, b"", "plaintext TCP must not yield an HTTP response")

    def cli(self, args, *, check=True, timeout=15):
        result = subprocess.run([CLI, *args], env=self.env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, timeout=timeout)
        if check:
            self.assertEqual(result.returncode, 0,
                             (args, result.stdout, result.stderr))
        return result

    def pair_request(self, *, tls=False, tailnet=False, source="127.0.0.1",
                     device=DEVICE, status=202, req_headers=None):
        _, data, _ = self.call("/api/pair-request", device, tls=tls, tailnet=tailnet,
                               source=source, status=status, headers=req_headers)
        if status == 202:
            self.assertRegex(data["request"], r"^[0-9a-f]{64}$")
            self.assertRegex(data["code"], r"^[A-Z]{6}$")
            self.assertEqual(data["expiresIn"], 600)
        return data

    def wait_result(self, handle, *, tls=False, tailnet=False, source="127.0.0.1",
                    expected=200, timeout=3.0, req_headers=None):
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            status, data, headers = self.call(
                "/api/pair-result", {"request": handle["request"]}, tls=tls,
                tailnet=tailnet, source=source, status=None, headers=req_headers)
            last = (status, data)
            if status != 202:
                self.assertEqual(status, expected, (handle, data))
                return data, headers
            time.sleep(0.02)
        self.fail(f"pair-result never left pending: {last}")

    def prompt_decide(self, handle, char, *, tls=False, tailnet=False,
                      source="127.0.0.1", expected=200, req_headers=None):
        self.proc.stdin.write(char.encode())
        self.proc.stdin.flush()
        return self.wait_result(handle, tls=tls, tailnet=tailnet, source=source,
                                expected=expected, req_headers=req_headers)

    def session(self, set_cookie):
        self.assertIsNotNone(set_cookie)
        return set_cookie.split(";", 1)[0]

    def pending_json(self):
        return json.loads(self.cli(["access", "pending", "--json"]).stdout)

    def denied_store_file(self):
        return self.root / "denied-sources.json"

    def denied_store_rows(self):
        path = self.denied_store_file()
        self.assertTrue(path.is_file(), "denied-source store missing")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        doc = json.loads(path.read_text())
        self.assertEqual(set(doc), {"v", "denied"})
        self.assertEqual(doc["v"], 1)
        rows = doc["denied"]
        self.assertIsInstance(rows, list)
        for row in rows:
            self.assertEqual(set(row), {"ip", "transport"})
            self.assertIn(row["transport"], ("serve", "direct"))
        return rows

    def assert_denied_store(self, expected):
        rows = self.denied_store_rows()
        self.assertEqual(len(rows), len(expected))
        self.assertEqual({(row["transport"], row["ip"]) for row in rows},
                         set(expected))

    def approve_device(self, *, tls=False, tailnet=False):
        handle = self.pair_request(tls=tls, tailnet=tailnet)
        data, headers = self.prompt_decide(handle, "y", tls=tls, tailnet=tailnet)
        self.assertIs(data.get("ok"), True)
        self.assertNotIn("scope", data)
        return self.session(headers.get("set-cookie"))

    def make_offer(self, *, tls=False, tailnet=False, cookie, client_id="probe"):
        origin = f"https://127.0.0.1:{self.direct}" if tls else "https://desk.ts.net:7443"
        status, data, _ = self.call(
            "/api/offer",
            {"displayID": "monitor", "clientId": client_id, "sdp": OFFER_SDP, "fps": 30},
            tls=tls, tailnet=tailnet, cookie=cookie, headers={"Origin": origin})
        self.assertEqual(status, 200, data)
        return data["sdp"]

    @staticmethod
    def offer_candidate_ips(sdp):
        return re.findall(r"^a=candidate:\d+ 1 udp \d+ (\S+) \d+ typ host", sdp, re.M)

    def peer_certificate(self):
        ctx = ssl._create_unverified_context()
        with socket.create_connection(("127.0.0.1", self.direct), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                der = tls.getpeercert(binary_form=True)
        pem_path = self.root / "peer-cert.pem"
        pem_path.write_text(ssl.DER_cert_to_PEM_cert(der))
        return ssl._ssl._test_decode_cert(str(pem_path))

    @staticmethod
    def cert_sans(cert):
        sans = set()
        for kind, value in cert.get("subjectAltName", []):
            if kind == "IP Address":
                value = str(ipaddress.ip_address(value))
            elif kind == "DNS":
                value = value.lower()
            sans.add((kind, value))
        return sans

    # ------------------------------------------------------------------
    def test_auth_info_legacy_routes_and_unauthenticated(self):
        with self.host():
            status, info, _ = self.call("/api/auth-info", tls=True)
            self.assertEqual(status, 200)
            self.assertEqual(info["methods"], ["approval", "credential"])
            self.assertNotIn("code", info)
            self.assertRegex(info["deviceId"], r"^[0-9a-f]{32}$")
            self.assertRegex(info["hostKey"], r"^[A-Za-z0-9_-]{43}$")

            _, sinfo, _ = self.call("/api/auth-info", tailnet=True)
            self.assertEqual(sinfo["methods"], ["approval", "credential"])
            self.assertEqual(sinfo["deviceId"], info["deviceId"])
            self.assertNotIn("hostKey", sinfo)
            self.assertNotIn("code", sinfo)

            self.plaintext_closed(
                self.direct,
                f"GET /api/auth-info HTTP/1.1\r\nHost: 127.0.0.1:{self.direct}\r\n"
                f"Connection: close\r\n\r\n".encode("ascii"))

            for payload in ({"method": "code", "code": "A3K9M7"},
                            {"token": "A3K9M7"}, {}):
                _, data, _ = self.call("/api/auth", payload, tls=True, status=400)
                self.assertIsInstance(data, dict)
            self.call("/api/auth", raw_body=b"{", tls=True, status=400)

            for path in ("/T/ABCDEF", "/t/ABCDEF", "/T/pair", "/t/", "/T/"):
                self.call(path, tls=True, status=404)
            # Admin-only routes are absent from both TCP listeners.
            self.call("/api/access", status=404)
            self.call("/api/direct", {"enabled": False}, status=404)

            _, data, headers = self.call("/api/device", tls=True, status=401)
            self.assertTrue(data["authRequired"])
            self.assertTrue(data["approvalRequired"])
            self.assertNotIn("set-cookie", headers)

            _, data, headers = self.call("/api/device", tls=True,
                                         cookie="tr_sess=" + "0" * 64, status=401)
            self.assertTrue(data["authRequired"])
            self.assertEqual(headers.get("set-cookie"), CLEAR_COOKIE)

            _, body, _ = self.call("/approval.js", tls=True)
            self.assertIn(b"Helpers for the browser approval flow", body)

    def test_persistent_direct_approval_and_revoke(self):
        with self.host():
            handle = self.pair_request(tls=True)
            pending = self.pending_json()["pending"]
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0]["id"], handle["request"])
            self.assertEqual(pending[0]["code"], handle["code"])
            self.assertEqual(pending[0]["transport"], "direct")
            self.assertEqual(pending[0]["platform"], "iPadOS")

            _, pending_res, _ = self.call("/api/pair-result",
                                          {"request": handle["request"]}, tls=True,
                                          status=202)
            self.assertEqual(pending_res, {"status": "pending"})

            data, headers = self.prompt_decide(handle, "y", tls=True)
            self.assertIs(data.get("ok"), True)
            self.assertNotIn("scope", data)
            self.assertRegex(data["credentialId"], r"^[0-9a-f]{32}$")
            self.assertRegex(data["credential"], r"^[0-9a-f]{64}$")
            cred_id = data["credentialId"]
            secret = data["credential"]
            set_cookie = headers.get("set-cookie")
            match = PERSISTENT_COOKIE.match(set_cookie or "")
            self.assertIsNotNone(match, set_cookie)
            cookie = self.session(set_cookie)

            _, device, _ = self.call("/api/device", tls=True, cookie=cookie)
            self.assertEqual(device["service"], "tailremote")
            self.assertIn("hostKey", device)
            self.call("/api/access", tls=True, cookie=cookie, status=404)

            listing = json.loads(self.cli(["access", "list", "--json"]).stdout)
            self.assertEqual(listing["pending"], [])
            self.assertEqual(len(listing["devices"]), 1)
            row = listing["devices"][0]
            self.assertEqual(row["id"], cred_id)
            self.assertEqual(row["name"], DEVICE["name"])
            self.assertEqual(row["platform"], DEVICE["platform"])
            self.assertEqual(row["transport"], "direct")
            self.assertTrue(row["secure"])
            self.assertEqual(row["activeSessions"], 0)

            stored = self.root / f"trusted-{cred_id}"
            self.assertTrue(stored.is_file())
            self.assertEqual(stored.stat().st_mode & 0o777, 0o600)
            text = stored.read_text()
            self.assertIn('"v":2', text)
            raw_cookie = cookie.split("=", 1)[1]
            self.assertNotIn(raw_cookie, text)
            self.assertNotIn(secret, text)
            self.assertIn(hashlib.sha256(raw_cookie.encode()).hexdigest(), text)
            self.assertIn(hashlib.sha256(secret.encode()).hexdigest(), text)

            # Native credential login: wrong secret fails, correct secret works.
            bad_auth = {"method": "credential", "id": cred_id, "credential": "0" * 64}
            _, data, _ = self.call("/api/auth", bad_auth, tls=True, status=401)
            self.assertTrue(data["authRequired"])
            _, data, h = self.call("/api/auth",
                                   {"method": "credential", "id": cred_id,
                                    "credential": secret}, tls=True)
            self.assertEqual(data, {"ok": True})
            self.assertIsNotNone(PERSISTENT_COOKIE.match(h.get("set-cookie") or ""))
            login_cookie = self.session(h.get("set-cookie"))
            self.call("/api/device", tls=True, cookie=login_cookie)

            rev = self.cli(["access", "revoke", cred_id])
            self.assertIn("Revoked device", rev.stdout)
            self.call("/api/device", tls=True, cookie=cookie, status=401)
            self.call("/api/device", tls=True, cookie=login_cookie, status=401)
            self.call("/api/auth", {"method": "credential", "id": cred_id,
                                    "credential": secret}, tls=True, status=401)
            self.assertFalse(stored.exists())
            self.assertEqual(json.loads(self.cli(["access", "devices", "--json"]).stdout),
                             {"devices": []})

    def test_direct_persistent_restart_and_restore(self):
        with self.host():
            handle = self.pair_request(tls=True)
            data, headers = self.prompt_decide(handle, "y", tls=True)
            self.assertIs(data.get("ok"), True)
            self.assertNotIn("scope", data)
            cred_id = data["credentialId"]
            secret = data["credential"]
            cookie = self.session(headers.get("set-cookie"))
            stored = self.root / f"trusted-{cred_id}"
            self.assertTrue(stored.is_file())
        with self.host():
            self.call("/api/device", tls=True, cookie=cookie)
            _, data, h = self.call("/api/auth", {"method": "credential", "id": cred_id,
                                                 "credential": secret}, tls=True)
            new_cookie = self.session(h.get("set-cookie"))
            self.assertNotEqual(cookie, new_cookie)
            self.call("/api/device", tls=True, cookie=new_cookie)
            rev = self.cli(["access", "revoke", cred_id])
            self.assertIn("Revoked device", rev.stdout)
            self.call("/api/device", tls=True, cookie=cookie, status=401)
            self.call("/api/device", tls=True, cookie=new_cookie, status=401)
            self.call("/api/auth", {"method": "credential", "id": cred_id,
                                    "credential": secret}, tls=True, status=401)
            self.assertFalse(stored.exists())

    def test_admin_approve_requires_empty_object(self):
        with self.host():
            handle = self.pair_request(tls=True)
            approve_path = f"/api/access/pending/{handle['request']}/approve"
            for body in (None, [], {"scope": "once"}, {"scope": "persistent"},
                         {"anything": True}):
                _, error, _ = self.admin_call("POST", approve_path, body, status=400)
                self.assertEqual(error, {"error": "Invalid approval request."})
                # Rejection is atomic: pending stays queued and no device exists.
                _, access, _ = self.admin_call("GET", "/api/access")
                self.assertEqual([row["id"] for row in access["pending"]],
                                 [handle["request"]])
                self.assertEqual(access["devices"], [])
                self.assertFalse(list(self.root.glob("trusted-*")))
                self.call("/api/pair-result", {"request": handle["request"]},
                          tls=True, status=202)

            _, approved, _ = self.admin_call("POST", approve_path, {})
            self.assertEqual(set(approved), {"ok", "deviceId"})
            self.assertIs(approved["ok"], True)
            self.assertRegex(approved["deviceId"], r"^[0-9a-f]{32}$")
            data, headers = self.wait_result(handle, tls=True)
            self.assertEqual(set(data), {"ok", "credentialId", "credential"})
            self.assertIs(data["ok"], True)
            self.assertNotIn("scope", data)
            self.assertEqual(data["credentialId"], approved["deviceId"])
            self.assertRegex(data["credential"], r"^[0-9a-f]{64}$")
            set_cookie = headers.get("set-cookie")
            self.assertIsNotNone(PERSISTENT_COOKIE.match(set_cookie or ""), set_cookie)
            cookie = self.session(set_cookie)
            self.call("/api/device", tls=True, cookie=cookie)
            self.call("/api/access", tls=True, cookie=cookie, status=404)
            # A token-shaped cookie never authenticates.
            self.call("/api/device", tls=True, cookie="tr_sess=A3K9M7", status=401)
        with self.host():
            self.call("/api/device", tls=True, cookie=cookie)

    def test_deny_flow(self):
        with self.host():
            handle = self.pair_request(tls=True, source="127.0.0.3")
            data, headers = self.prompt_decide(handle, "n", tls=True,
                                               source="127.0.0.3", expected=403)
            self.assertIn("denied", data)
            self.assertTrue(data["denied"])
            self.assertEqual(headers.get("set-cookie"), CLEAR_COOKIE)

            _, data, _ = self.call("/api/auth-info", tls=True, source="127.0.0.3",
                                   status=403)
            self.assertTrue(data.get("denied"))
            _, data, _ = self.call("/api/pair-request", DEVICE, tls=True,
                                   source="127.0.0.3", status=403)
            self.assertTrue(data.get("denied"))
            _, data, _ = self.call("/api/device", tls=True, source="127.0.0.3",
                                   cookie="tr_sess=" + "0" * 64, status=403)
            self.assertTrue(data.get("denied"))

            # Other source IPs and the Serve transport are unaffected.
            self.call("/api/auth-info", tls=True, source="127.0.0.4")
            self.pair_request(tls=True, source="127.0.0.4")
            self.call("/api/auth-info", tailnet=True)

    def test_denied_list_and_remove(self):
        with self.host():
            self.assertFalse(self.denied_store_file().exists())
            approved_cookie = self.approve_device(tls=True)
            self.call("/api/device", tls=True, cookie=approved_cookie)

            # Direct deny through the prompt; the pair-result consumes the
            # tombstone but leaves the persisted blocked-source entry.
            h3 = self.pair_request(tls=True, source="127.0.0.3")
            data, _ = self.prompt_decide(h3, "n", tls=True, source="127.0.0.3",
                                         expected=403)
            self.assertTrue(data.get("denied"))

            # Queue pending requests and deny via the admin API so their
            # Decision=Deny tombstones are still present.
            h4 = self.pair_request(tls=True, source="127.0.0.4")
            s13_headers = {"X-Forwarded-For": "100.64.0.13"}
            s12_headers = {"X-Forwarded-For": "100.64.0.12"}
            s13 = self.pair_request(tailnet=True, req_headers=s13_headers)
            s12 = self.pair_request(tailnet=True, req_headers=s12_headers)
            for handle in (h4, s13, s12):
                self.admin_call(
                    "POST", f"/api/access/pending/{handle['request']}/deny", {},
                    status=200)

            _, access, _ = self.admin_call("GET", "/api/access")
            self.assertEqual(access["denied"], [
                {"ip": "100.64.0.12", "transport": "serve"},
                {"ip": "100.64.0.13", "transport": "serve"},
                {"ip": "127.0.0.3", "transport": "direct"},
                {"ip": "127.0.0.4", "transport": "direct"},
            ])
            self.assert_denied_store({
                ("serve", "100.64.0.12"),
                ("serve", "100.64.0.13"),
                ("direct", "127.0.0.3"),
                ("direct", "127.0.0.4"),
            })
            for row in access["denied"]:
                self.assertEqual(set(row), {"ip", "transport"})
            for key in ("enabled", "limits", "pending", "devices"):
                self.assertIn(key, access)

            human = self.cli(["access", "list"]).stdout
            self.assertIn("Blocked sources: 4", human)
            self.assertIn("address: 127.0.0.4", human)
            listing = json.loads(self.cli(["access", "list", "--json"]).stdout)
            self.assertEqual(listing["denied"], access["denied"])

            for path, opts in (
                ("/api/auth-info", {"tls": True, "source": "127.0.0.3"}),
                ("/api/auth-info", {"tls": True, "source": "127.0.0.4"}),
                ("/api/auth-info", {"tailnet": True, "headers": s13_headers}),
                ("/api/auth-info", {"tailnet": True, "headers": s12_headers}),
            ):
                self.call(path, **opts, status=403)
            self.call("/api/device", tls=True, cookie=approved_cookie)

            # The queued admin deny remains visible on its old handle until
            # the blocked source is removed.
            self.call("/api/pair-result", {"request": h4["request"]}, tls=True,
                      source="127.0.0.4", status=403)

            remove_path = "/api/access/denied/remove"
            for body in (None, [], {}, {"ip": "127.0.0.4"},
                         {"transport": "direct"},
                         {"ip": "127.0.0.4", "transport": "direct", "extra": True},
                         {"ip": 127, "transport": "direct"},
                         {"ip": "127.0.0.4", "transport": "tcp"},
                         {"ip": "", "transport": "direct"},
                         {"ip": "127.0.0.4", "transport": 1}):
                _, error, _ = self.admin_call("POST", remove_path, body, status=400)
                self.assertEqual(error, {"error": "Invalid deny-list request."})
            for method in ("GET", "DELETE"):
                _, error, _ = self.admin_call(method, remove_path, None, status=405)
                self.assertEqual(error, {"error": "Method not allowed."})
            _, error, _ = self.admin_call(
                "POST", remove_path,
                {"ip": "127.0.0.99", "transport": "direct"}, status=404)
            self.assertEqual(error, {"error": "Unknown denied source."})
            _, error, _ = self.admin_call(
                "POST", remove_path,
                {"ip": "127.0.0.4", "transport": "serve"}, status=404)
            self.assertEqual(error, {"error": "Unknown denied source."})

            # Admin-only route: TCP listeners reject it with 404.
            self.call(remove_path, {"ip": "127.0.0.4", "transport": "direct"},
                      tls=True, status=404)
            self.call(remove_path, {"ip": "127.0.0.4", "transport": "direct"},
                      tailnet=True, status=404)

            _, removed, _ = self.admin_call(
                "POST", remove_path, {"ip": "127.0.0.4", "transport": "direct"},
                status=200)
            self.assertEqual(removed, {"ok": True})
            _, access, _ = self.admin_call("GET", "/api/access")
            self.assertEqual(access["denied"], [
                {"ip": "100.64.0.12", "transport": "serve"},
                {"ip": "100.64.0.13", "transport": "serve"},
                {"ip": "127.0.0.3", "transport": "direct"},
            ])
            self.assert_denied_store({
                ("serve", "100.64.0.12"),
                ("serve", "100.64.0.13"),
                ("direct", "127.0.0.3"),
            })

            # The stale tombstone is gone, so the old handle yields 410 and the
            # source can start a fresh request and receive a fresh prompt.
            self.call("/api/pair-result", {"request": h4["request"]}, tls=True,
                      source="127.0.0.4", status=410)
            fresh = self.pair_request(tls=True, source="127.0.0.4")
            self.assertNotEqual(fresh["request"], h4["request"])
            _, access, _ = self.admin_call("GET", "/api/access")
            pending_ids = [row["id"] for row in access["pending"]]
            self.assertIn(fresh["request"], pending_ids)
            self.assertNotIn(h4["request"], pending_ids)
            self.call("/api/auth-info", tls=True, source="127.0.0.4")
            # Removal alone did not approve the source.
            self.call("/api/device", tls=True, source="127.0.0.4", status=401)
            data, headers = self.prompt_decide(fresh, "y", tls=True, source="127.0.0.4")
            self.assertIs(data.get("ok"), True)
            fresh_cookie = self.session(headers.get("set-cookie"))
            self.call("/api/device", tls=True, source="127.0.0.4", cookie=fresh_cookie)
            self.call("/api/device", tls=True, cookie=approved_cookie)

            # Removing one direct entry leaves the same address blocked on
            # Serve, other blocked sources intact, and unrelated pending rows
            # untouched.
            other = self.pair_request(tls=True, source="127.0.0.5")
            _, removed, _ = self.admin_call(
                "POST", remove_path, {"ip": "127.0.0.3", "transport": "direct"},
                status=200)
            self.assertEqual(removed, {"ok": True})
            _, access, _ = self.admin_call("GET", "/api/access")
            self.assertEqual([row["id"] for row in access["pending"]],
                             [other["request"]])
            self.call("/api/auth-info", tls=True, source="127.0.0.3")
            self.call("/api/auth-info", tailnet=True, headers=s13_headers, status=403)
            self.call("/api/auth-info", tailnet=True, headers=s12_headers, status=403)

            self.admin_call(
                "POST", remove_path, {"ip": "100.64.0.13", "transport": "serve"},
                status=200)
            self.call("/api/auth-info", tailnet=True, headers=s13_headers)
            self.call("/api/auth-info", tailnet=True, headers=s12_headers, status=403)

            _, removed, _ = self.admin_call(
                "POST", remove_path, {"ip": "100.64.0.12", "transport": "serve"},
                status=200)
            self.assertEqual(removed, {"ok": True})
            _, access, _ = self.admin_call("GET", "/api/access")
            self.assertEqual(access["denied"], [])
            self.assert_denied_store(set())
            self.call("/api/auth-info", tailnet=True, headers=s12_headers)
            _, error, _ = self.admin_call(
                "POST", remove_path, {"ip": "127.0.0.4", "transport": "direct"},
                status=404)
            self.assertEqual(error, {"error": "Unknown denied source."})
            self.call("/api/device", tls=True, cookie=approved_cookie)

    def test_denied_sources_persist_across_restart(self):
        with self.host():
            self.assertEqual(
                self.cli(["access", "denied", "list"]).stdout,
                "Blocked sources: 0\nNo blocked sources.\n")
            self.assertEqual(
                self.cli(["access", "denied", "list", "--json"]).stdout,
                '{"denied":[]}\n')
            direct_cookie = self.approve_device(tls=True)
            serve_cookie = self.approve_device(tailnet=True)
            self.call("/api/device", tls=True, cookie=direct_cookie)
            self.call("/api/device", tailnet=True, cookie=serve_cookie)

            h_direct = self.pair_request(tls=True, source="127.0.0.7")
            data, _ = self.prompt_decide(h_direct, "n", tls=True,
                                         source="127.0.0.7", expected=403)
            self.assertTrue(data.get("denied"))
            serve_headers = {"X-Forwarded-For": "100.64.0.7"}
            h_serve = self.pair_request(tailnet=True, req_headers=serve_headers)
            self.admin_call("POST", f"/api/access/pending/{h_serve['request']}/deny",
                            {}, status=200)
            self.assert_denied_store({
                ("serve", "100.64.0.7"),
                ("direct", "127.0.0.7"),
            })

        # A new host process on the same config directory loads the entries.
        self.assert_denied_store({
            ("serve", "100.64.0.7"),
            ("direct", "127.0.0.7"),
        })
        with self.host():
            _, access, _ = self.admin_call("GET", "/api/access")
            expected = [
                {"ip": "100.64.0.7", "transport": "serve"},
                {"ip": "127.0.0.7", "transport": "direct"},
            ]
            self.assertEqual(access["denied"], expected)
            self.call("/api/auth-info", tls=True, source="127.0.0.7", status=403)
            self.call("/api/pair-request", DEVICE, tls=True, source="127.0.0.7",
                      status=403)
            self.call("/api/auth-info", tailnet=True, headers=serve_headers, status=403)
            self.call("/api/pair-request", DEVICE, tailnet=True, headers=serve_headers,
                      status=403)
            # Approved devices and cookies are independent of the deny store.
            self.call("/api/device", tls=True, cookie=direct_cookie)
            self.call("/api/device", tailnet=True, cookie=serve_cookie)

            self.assertEqual(
                self.cli(["access", "denied", "list"]).stdout,
                "Blocked sources: 2\n"
                "  - address: 100.64.0.7\n"
                "    transport: serve\n"
                "  - address: 127.0.0.7\n"
                "    transport: direct\n")
            self.assertEqual(
                self.cli(["access", "denied", "list", "--json"]).stdout,
                '{"denied":[{"ip":"100.64.0.7","transport":"serve"},'
                '{"ip":"127.0.0.7","transport":"direct"}]}\n')
            full_list = self.cli(["access", "list"]).stdout
            self.assertIn("Blocked sources: 2\n", full_list)
            self.assertIn("  - address: 100.64.0.7\n    transport: serve\n", full_list)
            self.assertIn("  - address: 127.0.0.7\n    transport: direct\n", full_list)
            self.assertEqual(
                json.loads(self.cli(["access", "list", "--json"]).stdout)["denied"],
                expected)

    def test_denied_cli_remove_and_restart(self):
        with self.host():
            handle = self.pair_request(tls=True, source="127.0.0.7")
            self.prompt_decide(handle, "n", tls=True, source="127.0.0.7",
                               expected=403)
            old_handle = handle["request"]
            self.assert_denied_store({("direct", "127.0.0.7")})
        with self.host():
            self.call("/api/auth-info", tls=True, source="127.0.0.7", status=403)
            for args, needle in (
                (["access", "denied", "remove", "127.0.0.7"],
                 "Invalid deny-list request."),
                (["access", "denied", "remove", "127.0.0.7", "--transport", "tcp"],
                 "Invalid deny-list request."),
                (["access", "denied", "remove", "--transport", "direct"],
                 "Invalid deny-list request."),
                (["access", "denied", "remove", "127.0.0.99",
                  "--transport", "direct"], "Unknown denied source."),
                (["access", "denied", "remove", "127.0.0.7",
                  "--transport", "serve"], "Unknown denied source."),
                (["access", "denied", "bogus"], "Unknown access denied subcommand."),
                (["access", "denied"], "Missing access denied subcommand."),
            ):
                res = self.cli(args, check=False)
                self.assertEqual(res.returncode, 1, (args, res.stdout, res.stderr))
                self.assertEqual(res.stdout, "")
                self.assertIn(needle, res.stderr)

            # Failed removals leave memory and disk untouched.
            self.assert_denied_store({("direct", "127.0.0.7")})
            self.call("/api/auth-info", tls=True, source="127.0.0.7", status=403)
            res = self.cli(["access", "denied", "remove", "127.0.0.7",
                            "--transport", "direct"])
            self.assertEqual(res.returncode, 0)
            self.assertEqual(
                res.stdout,
                "Removed blocked source 127.0.0.7 (transport: direct).\n")
            self.assert_denied_store(set())
            _, access, _ = self.admin_call("GET", "/api/access")
            self.assertEqual(access["denied"], [])
            self.call("/api/auth-info", tls=True, source="127.0.0.7")

            # Removal does not approve the source and leaves the old handle
            # expired. The source can ask again and gets a fresh prompt.
            self.call("/api/device", tls=True, source="127.0.0.7", status=401)
            self.call("/api/pair-result", {"request": old_handle}, tls=True,
                      source="127.0.0.7", status=410)
            fresh = self.pair_request(tls=True, source="127.0.0.7")
            self.assertNotEqual(fresh["request"], old_handle)
            _, access, _ = self.admin_call("GET", "/api/access")
            self.assertIn(fresh["request"], [row["id"] for row in access["pending"]])
            data, headers = self.prompt_decide(fresh, "y", tls=True,
                                               source="127.0.0.7")
            self.assertIs(data.get("ok"), True)
            self.call("/api/device", tls=True, source="127.0.0.7",
                      cookie=self.session(headers.get("set-cookie")))
            self.assert_denied_store(set())

            serve_headers = {"X-Forwarded-For": "100.64.0.7"}
            h_serve = self.pair_request(tailnet=True, req_headers=serve_headers)
            self.admin_call("POST", f"/api/access/pending/{h_serve['request']}/deny",
                            {}, status=200)
            self.assert_denied_store({("serve", "100.64.0.7")})
            res = self.cli(["access", "denied", "remove", "100.64.0.7",
                            "--transport", "serve", "--json"])
            self.assertEqual(res.returncode, 0)
            self.assertEqual(res.stdout, '{"ok":true}\n')
            self.assert_denied_store(set())

        # The removal is durable: a fresh host process sees no blocked entries.
        with self.host():
            _, access, _ = self.admin_call("GET", "/api/access")
            self.assertEqual(access["denied"], [])
            self.call("/api/auth-info", tailnet=True, headers=serve_headers)
            self.assertEqual(
                self.cli(["access", "denied", "list"]).stdout,
                "Blocked sources: 0\nNo blocked sources.\n")

    def test_denied_store_malformed_and_cap(self):
        store = self.denied_store_file()
        store.write_text("{not valid json")
        with self.host():
            _, access, _ = self.admin_call("GET", "/api/access")
            self.assertEqual(access["denied"], [])
            self.call("/api/auth-info", tls=True, source="127.0.0.30")
            # The next denial replaces the corrupt file with a valid store.
            handle = self.pair_request(tls=True, source="127.0.0.30")
            data, _ = self.prompt_decide(handle, "n", tls=True,
                                         source="127.0.0.30", expected=403)
            self.assertTrue(data.get("denied"))
            self.assert_denied_store({("direct", "127.0.0.30")})

        # Unknown versions and malformed roots are ignored as a whole.
        for doc in (
            {"v": 2, "denied": [{"ip": "127.0.0.31", "transport": "direct"}]},
            [],
            {"v": 1},
            {"v": "1", "denied": [{"ip": "127.0.0.31", "transport": "direct"}]},
            {"v": 1, "denied": {"ip": "127.0.0.31", "transport": "direct"}},
        ):
            store.write_text(json.dumps(doc))
            with self.host():
                _, access, _ = self.admin_call("GET", "/api/access")
                self.assertEqual(access["denied"], [])
                self.call("/api/auth-info", tls=True, source="127.0.0.31")

        # Symlinked or oversized stores are rejected and never followed.
        target = self.root / "denied-target.json"
        target.write_text(json.dumps({
            "v": 1,
            "denied": [{"ip": "127.0.0.33", "transport": "direct"}],
        }))
        store.unlink()
        store.symlink_to(target)
        with self.host():
            _, access, _ = self.admin_call("GET", "/api/access")
            self.assertEqual(access["denied"], [])
            self.call("/api/auth-info", tls=True, source="127.0.0.33")
        store.unlink()
        store.write_text(" " * 40000)
        with self.host():
            _, access, _ = self.admin_call("GET", "/api/access")
            self.assertEqual(access["denied"], [])

        # Mixed valid and invalid entries: only valid unique entries load,
        # capped at the 64-entry table size.
        valid_many = [{"ip": f"100.64.1.{i}", "transport": "serve"}
                      for i in range(65)]
        mixed = [
            {"ip": "127.0.0.32", "transport": "direct"},
            {"ip": "127.0.0.32", "transport": "direct"},
            "not-an-object",
            {"ip": "127.0.0.33", "transport": "tcp"},
            {"ip": "127.0.0.34"},
            {"transport": "direct"},
            {"ip": "", "transport": "direct"},
            {"ip": "1" * 64, "transport": "direct"},
            {"ip": 42, "transport": "direct"},
            {"ip": "127.0.0.32", "transport": "serve"},
            {"ip": "127.0.0.35\n", "transport": "direct"},
        ] + valid_many
        store.write_text(json.dumps({"v": 1, "denied": mixed}))
        with self.host():
            _, access, _ = self.admin_call("GET", "/api/access")
            rows = access["denied"]
            self.assertEqual(len(rows), 64)
            for row in (
                {"ip": "127.0.0.32", "transport": "direct"},
                {"ip": "127.0.0.32", "transport": "serve"},
                {"ip": "100.64.1.0", "transport": "serve"},
                {"ip": "100.64.1.61", "transport": "serve"},
            ):
                self.assertIn(row, rows)
            for row in (
                {"ip": "127.0.0.33", "transport": "direct"},
                {"ip": "127.0.0.34", "transport": "direct"},
                {"ip": "127.0.0.35\n", "transport": "direct"},
                {"ip": "100.64.1.62", "transport": "serve"},
            ):
                self.assertNotIn(row, rows)
            # A new denial overwrites the last slot and persists the cap.
            handle = self.pair_request(tls=True, source="127.0.0.40")
            data, _ = self.prompt_decide(handle, "n", tls=True,
                                         source="127.0.0.40", expected=403)
            self.assertTrue(data.get("denied"))
            _, access, _ = self.admin_call("GET", "/api/access")
            rows = access["denied"]
            self.assertEqual(len(rows), 64)
            self.assertIn({"ip": "127.0.0.40", "transport": "direct"}, rows)
            self.assertNotIn({"ip": "100.64.1.61", "transport": "serve"}, rows)
            self.assertIn({"ip": "100.64.1.60", "transport": "serve"}, rows)
            self.assertEqual(len(self.denied_store_rows()), 64)

    def test_serve_approval_persistent_restart(self):
        with self.host():
            _, sinfo, _ = self.call("/api/auth-info", tailnet=True)
            self.assertEqual(sinfo["methods"], ["approval", "credential"])
            self.assertNotIn("hostKey", sinfo)
            handle = self.pair_request(tailnet=True,
                                       device={"name": "Chrome", "platform": "web"})
            data, headers = self.prompt_decide(handle, "y", tailnet=True)
            self.assertEqual(data, {"ok": True})
            self.assertNotIn("credential", data)
            set_cookie = headers.get("set-cookie")
            match = PERSISTENT_COOKIE.match(set_cookie or "")
            self.assertIsNotNone(match, set_cookie)
            cookie = self.session(set_cookie)

            _, device, _ = self.call("/api/device", tailnet=True, cookie=cookie)
            self.assertEqual(device["deviceId"], sinfo["deviceId"])
            self.assertIn("hostKey", device)
            self.call("/api/access", tailnet=True, cookie=cookie, status=404)
            self.call("/api/peers", tailnet=True, status=401)

            listing = json.loads(self.cli(["access", "list", "--json"]).stdout)
            self.assertEqual(listing["pending"], [])
            self.assertEqual(len(listing["devices"]), 1)
            self.assertEqual(listing["devices"][0]["transport"], "serve")
            self.assertEqual(listing["devices"][0]["platform"], "web")
            self.assertTrue(listing["devices"][0]["secure"])
            self.assertNotIn(cookie.split("=", 1)[1], json.dumps(listing))
        with self.host():
            self.call("/api/device", tailnet=True, cookie=cookie)
            self.call("/api/device", tailnet=True, cookie="tr_sess=" + "0" * 64,
                      status=401)

    def test_pending_limits_and_cli_decisions(self):
        with self.host():
            requests = []
            for i in range(4):
                requests.append(self.pair_request(
                    tls=True, source="127.0.0.9",
                    device={"name": f"Device {i}", "platform": "linux"}))
            _, data, headers = self.call("/api/pair-request", DEVICE, tls=True,
                                         source="127.0.0.9", status=429)
            self.assertIn("Too many requests", data["error"])
            self.assertEqual(headers.get("retry-after"), "60")
            fifth = self.pair_request(tls=True, source="127.0.0.10")

            pending = self.pending_json()["pending"]
            self.assertEqual(len(pending), 5)
            self.assertEqual(len({row["code"] for row in pending}), 5)
            self.assertEqual(len({row["id"] for row in pending}), 5)
            for row in pending:
                self.assertRegex(row["id"], r"^[0-9a-f]{64}$")
                self.assertRegex(row["code"], r"^[A-Z]{6}$")
                self.assertIn("createdAt", row)
                self.assertIn("expiresAt", row)

            # Approve by lowercase code; approval is always persistent.
            first = pending[0]
            res = self.cli(["access", "approve", first["code"].lower(), "--json"])
            first_approval = json.loads(res.stdout)
            self.assertEqual(set(first_approval), {"ok", "deviceId"})
            self.assertIs(first_approval["ok"], True)
            self.assertRegex(first_approval["deviceId"], r"^[0-9a-f]{32}$")
            data, _ = self.wait_result(requests[0], tls=True, source="127.0.0.9")
            self.assertIs(data.get("ok"), True)
            self.assertNotIn("scope", data)
            self.assertEqual(data["credentialId"], first_approval["deviceId"])
            self.assertEqual(len(self.pending_json()["pending"]), 4)

            # A second pending stays pending until decided.
            _, data, _ = self.call("/api/pair-result",
                                   {"request": requests[1]["request"]}, tls=True,
                                   source="127.0.0.9", status=202)
            self.assertEqual(data, {"status": "pending"})

            # Deny by code.
            res = self.cli(["access", "deny", pending[1]["code"]])
            self.assertIn("Denied pending request", res.stdout)
            _, data, headers = self.call("/api/pair-result",
                                         {"request": requests[1]["request"]}, tls=True,
                                         source="127.0.0.9", status=403)
            self.assertTrue(data["denied"])
            self.assertEqual(headers.get("set-cookie"), CLEAR_COOKIE)
            self.assertEqual(len(self.pending_json()["pending"]), 3)

            # Approve by id (persistent).
            res = self.cli(["access", "approve", fifth["request"], "--json"])
            approved = json.loads(res.stdout)
            self.assertEqual(set(approved), {"ok", "deviceId"})
            self.assertIs(approved["ok"], True)
            self.assertRegex(approved["deviceId"], r"^[0-9a-f]{32}$")
            data, headers = self.wait_result(fifth, tls=True,
                                             source="127.0.0.10")
            self.assertIs(data.get("ok"), True)
            self.assertNotIn("scope", data)
            self.assertEqual(data["credentialId"], approved["deviceId"])
            self.assertRegex(data["credential"], r"^[0-9a-f]{64}$")
            self.assertIsNotNone(PERSISTENT_COOKIE.match(headers.get("set-cookie") or ""))
            self.assertEqual(len(self.pending_json()["pending"]), 2)

            # Existing pending rows from the denied source stay queued, but the
            # denied source can neither create new requests nor claim results.
            pending_now = self.pending_json()["pending"]
            codes = {row["code"] for row in pending_now}
            self.assertEqual(codes, {pending[2]["code"], pending[3]["code"]})
            _, data, _ = self.call("/api/pair-result",
                                   {"request": requests[2]["request"]}, tls=True,
                                   source="127.0.0.9", status=403)
            self.assertTrue(data["denied"])
            _, data, _ = self.call("/api/pair-request", DEVICE, tls=True,
                                   source="127.0.0.9", status=403)
            self.assertTrue(data["denied"])
            self.assertEqual(len(self.pending_json()["pending"]), 2)

            # Unknown code/id and malformed options fail without touching state.
            for bad in ("ZZZZZZ", "0" * 64):
                res = self.cli(["access", "approve", bad], check=False)
                self.assertNotEqual(res.returncode, 0)
                res = self.cli(["access", "deny", bad], check=False)
                self.assertNotEqual(res.returncode, 0)
            for opt in ("--once", "--bogus"):
                res = self.cli(["access", "approve", pending[0]["id"], opt], check=False)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("Unknown option", res.stderr)

    def test_validation_and_rate_limits(self):
        with self.host():
            bad_bodies = [
                {"name": "", "platform": "linux"},
                {"name": "a", "platform": ""},
                {"name": "a\nb", "platform": "linux"},
                {"name": "a" * 200, "platform": "linux"},
                {"name": "a", "platform": "b" * 40},
                {"platform": "linux"},
                {"name": "iPad"},
            ]
            for body in bad_bodies:
                self.call("/api/pair-request", body, tls=True,
                          source="127.0.0.20", status=400)
            self.call("/api/pair-request", raw_body=b"{", tls=True,
                      source="127.0.0.20", status=400)
            self.call("/api/auth-info", tls=True, source="127.0.0.20")

            handle = self.pair_request(tls=True, source="127.0.0.21")
            # Five mismatched pair-result attempts lock the source out.
            for _ in range(5):
                self.call("/api/pair-result", {"request": handle["request"]},
                          tls=True, source="127.0.0.20", status=410)
            self.call("/api/pair-result", {"request": handle["request"]}, tls=True,
                      source="127.0.0.20", status=429)
            self.call("/api/auth-info", tls=True, source="127.0.0.20", status=429)
            _, data, headers = self.call("/api/pair-request", DEVICE, tls=True,
                                         source="127.0.0.20", status=429)
            self.assertEqual(headers.get("retry-after"), "60")

            # Credential login: unsupported method is 400, failures lock out.
            self.call("/api/auth", {"method": "code", "code": "ABCDEF"}, tls=True,
                      source="127.0.0.22", status=400)
            bad_auth = {"method": "credential", "id": "0" * 32, "credential": "0" * 64}
            for _ in range(5):
                _, data, _ = self.call("/api/auth", bad_auth, tls=True,
                                       source="127.0.0.22", status=401)
                self.assertTrue(data["authRequired"])
            _, data, headers = self.call("/api/auth", bad_auth, tls=True,
                                         source="127.0.0.22", status=429)
            self.assertEqual(headers.get("retry-after"), "60")
            self.call("/api/auth-info", tls=True, source="127.0.0.22", status=429)

            # The locked-out client's pending request from .21 is still pending.
            _, data, _ = self.call("/api/pair-result", {"request": handle["request"]},
                                   tls=True, source="127.0.0.21", status=202)
            self.assertEqual(data, {"status": "pending"})

    def test_locked_and_inactive_pending_cli_approval(self):
        for mode in ("locked", "inactive"):
            with self.host(mode):
                _, info, _ = self.call("/api/auth-info", tls=True)
                self.assertEqual(info["methods"], ["approval", "credential"])
                handle = self.pair_request(tls=True)
                time.sleep(0.1)
                _, data, _ = self.call("/api/pair-result",
                                       {"request": handle["request"]}, tls=True,
                                       status=202)
                self.assertEqual(data, {"status": "pending"})
                pending = self.pending_json()["pending"]
                self.assertEqual(len(pending), 1)
                self.assertEqual(pending[0]["code"], handle["code"])
                res = self.cli(["access", "approve", handle["code"]])
                self.assertIn("Approved pending request", res.stdout)
                data, headers = self.wait_result(handle, tls=True)
                self.assertIs(data.get("ok"), True)
                self.assertNotIn("scope", data)
                self.assertRegex(data["credential"], r"^[0-9a-f]{64}$")
                cookie = self.session(headers.get("set-cookie"))
                self.call("/api/device", tls=True, cookie=cookie)

    def test_direct_mode_tls_local_admin_and_pairing(self):
        with self.host("direct"):
            self.assertEqual(self.main, self.direct)
            _, info, _ = self.call("/api/auth-info", tls=True)
            self.assertEqual(info["methods"], ["approval", "credential"])
            self.assertRegex(info["hostKey"], r"^[A-Za-z0-9_-]{43}$")

            self.plaintext_closed(
                self.direct,
                f"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{self.direct}\r\n"
                f"X-TailRemote-Local: {('0' * 64)}\r\n"
                f"Origin: http://127.0.0.1:{self.direct}\r\nConnection: close\r\n\r\n".encode("ascii"))

            _, status, _ = self.admin_call("GET", "/api/status")
            self.assertTrue(status["direct"]["enabled"])
            self.assertEqual(status["direct"]["port"], self.direct)
            self.assertNotIn("token", status["direct"])
            self.assertIsInstance(status["embeddedCursor"], bool)
            self.assertIn(status["scrollDirection"], ("natural", "traditional"))
            self.assertIsInstance(status["access"]["pendingCount"], int)
            self.assertIsInstance(status["access"]["deviceCount"], int)
            self.assertNotIn('"token"', json.dumps(status))

            _, access, _ = self.admin_call("GET", "/api/access")
            self.assertTrue(access["enabled"])
            self.assertEqual(access["pending"], [])
            self.assertEqual(access["devices"], [])
            self.assertEqual(access["limits"]["maxPending"], 16)
            self.assertEqual(access["limits"]["maxPendingPerIp"], 4)
            self.assertEqual(access["limits"]["maxDevices"], 64)
            self.assertEqual(access["limits"]["pendingTtlSec"], 600)

            # Admin mutations over AF_UNIX need no Origin or key; hostile
            # browser/proxy headers are ignored. TCP listeners never expose them.
            self.call("/api/access", tls=True, status=404)
            self.call("/api/direct", {"enabled": False}, tls=True, status=404)
            _, denied, _ = self.admin_call("POST", "/api/direct", {"enabled": False}, status=403)
            self.assertIn("Local access required", denied["error"])
            self.admin_call("GET", "/api/device", status=404)
            self.admin_call("POST", "/api/access/devices",
                            {"label": "x", "unattended": True, "secure": False},
                            status=400)
            _, added, _ = self.admin_call(
                "POST", "/api/access/devices",
                {"label": "Direct Automation", "unattended": True},
                headers={"Origin": "http://evil.example",
                         "X-TailRemote-Local": "0" * 64}, status=201)
            self.assertEqual(added["device"]["transport"] if "transport" in added["device"]
                             else "unattended", "unattended")
            token2 = added["cookie"]["value"]
            self.assertRegex(token2, r"^[0-9a-f]{64}$")
            self.assertEqual(added["cookie"]["name"], "tr_sess")
            cookie2 = f"tr_sess={token2}"
            self.call("/api/device", tls=True, cookie=cookie2)

            _, tog, _ = self.admin_call("POST", "/api/embedded-cursor",
                                        {"enabled": False})
            self.assertEqual(tog, {"ok": True, "enabled": False})
            _, scroll, _ = self.admin_call("POST", "/api/scroll-direction",
                                           {"direction": "traditional"})
            self.assertEqual(scroll, {"ok": True, "direction": "traditional"})
            self.admin_call("POST", "/api/scroll-direction",
                            {"direction": "sideways"}, status=400)
            _, status, _ = self.admin_call("GET", "/api/status")
            self.assertFalse(status["embeddedCursor"])
            self.assertEqual(status["scrollDirection"], "traditional")

            handle = self.pair_request(tls=True)
            approve_path = f"/api/access/pending/{handle['request']}/approve"
            # Legacy scope requests are rejected without changing pending state.
            _, rejected, _ = self.admin_call(
                "POST", approve_path, {"scope": "once"}, status=400)
            self.assertEqual(rejected, {"error": "Invalid approval request."})
            _, pending_rows, _ = self.admin_call("GET", "/api/access")
            self.assertEqual([row["id"] for row in pending_rows["pending"]],
                             [handle["request"]])
            _, approved, _ = self.admin_call("POST", approve_path, {})
            self.assertEqual(set(approved), {"ok", "deviceId"})
            self.assertIs(approved["ok"], True)
            self.assertRegex(approved["deviceId"], r"^[0-9a-f]{32}$")
            data, headers = self.wait_result(handle, tls=True)
            self.assertEqual(set(data), {"ok", "credentialId", "credential"})
            self.assertIs(data["ok"], True)
            self.assertNotIn("scope", data)
            self.assertEqual(data["credentialId"], approved["deviceId"])
            self.assertIsNotNone(PERSISTENT_COOKIE.match(headers.get("set-cookie") or ""))
            approved_cookie = self.session(headers.get("set-cookie"))
            self.call("/api/device", tls=True, cookie=approved_cookie)

            self.call("/T/ABCDEF", tls=True, status=404)
            self.admin_call("GET", "/T/ABCDEF", status=404)
            self.assertEqual((self.root / "direct.pem").stat().st_mode & 0o777, 0o600)
            self.assertTrue(self.admin_sock.is_socket())
            self.assertEqual(self.admin_sock.stat().st_mode & 0o777, 0o600)
            self.assertFalse((self.root / "local.key").exists())

        # Restart in Direct mode: identity and all approved cookies persist.
        with self.host("direct"):
            _, info2, _ = self.call("/api/auth-info", tls=True)
            self.assertEqual(info2["deviceId"], info["deviceId"])
            self.assertEqual(info2["hostKey"], info["hostKey"])
            self.call("/api/device", tls=True, cookie=cookie2)
            self.call("/api/device", tls=True, cookie=approved_cookie)

    def test_unattended_device_add_and_admin_aliases(self):
        with self.host():
            cookie_path = self.root / "device-cookie"
            res = self.cli(["access", "device", "add", "--label", "TV",
                            "--unattended", "--cookie-out", str(cookie_path), "--json"])
            added = json.loads(res.stdout)
            self.assertTrue(added["ok"])
            device = added["device"]
            self.assertEqual(device["name"], "TV")
            self.assertEqual(device["platform"], "automation")
            self.assertTrue(device["unattended"])
            self.assertTrue(device["secure"])
            self.assertRegex(device["id"], r"^[0-9a-f]{32}$")
            self.assertEqual(cookie_path.stat().st_mode & 0o777, 0o600)
            content = cookie_path.read_text()
            match = re.fullmatch(r"tr_sess=([0-9a-f]{64})\n", content)
            self.assertIsNotNone(match, content)
            token = match.group(1)
            self.assertNotIn(token, res.stdout)
            self.assertNotIn(token, res.stderr)
            self.assertNotIn("secret", res.stdout)
            cookie = f"tr_sess={token}"

            self.call("/api/device", tls=True, cookie=cookie)
            self.call("/api/access", tls=True, cookie=cookie, status=404)
            _, data, h = self.call("/api/auth",
                                   {"method": "credential", "id": device["id"],
                                    "credential": token}, tls=True)
            self.assertEqual(data, {"ok": True})
            self.call("/api/device", tls=True, cookie=self.session(h.get("set-cookie")))

            # Existing output file: refuse before creating a device; never clobber.
            res = self.cli(["access", "device", "add", "--label", "TV2",
                            "--unattended", "--cookie-out", str(cookie_path)],
                           check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertNotIn(token, res.stdout + res.stderr)
            self.assertEqual(cookie_path.read_text(), content)
            self.assertEqual(len(self.pending_json()["pending"]), 0)

            existing = self.root / "keep-cookie"
            existing.write_text("keep")
            res = self.cli(["access", "device", "add", "--label", "TV2",
                            "--unattended", "--cookie-out", str(existing)],
                           check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(existing.read_text(), "keep")

            res = self.cli(["access", "device", "add", "--label", "TV2",
                            "--unattended", "--cookie-out", str(self.root / "x"),
                            "--allow-http"], check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Unknown option", res.stderr)
            self.assertFalse((self.root / "x").exists())

            # Admin JSON is strict; secure=false is always refused.
            for body in ({"label": "x", "unattended": True, "secure": False},
                         {"label": "x", "unattended": True, "extra": 1},
                         {"label": "x", "unattended": False},
                         {"label": "", "unattended": True}):
                self.admin_call("POST", "/api/access/devices", body, status=400)

            # Legacy credential aliases expose metadata only.
            _, creds, _ = self.admin_call("GET", "/api/direct/credentials")
            self.assertEqual(len(creds), 1)
            self.assertEqual(set(creds[0].keys()), {"id", "name", "platform", "createdAt"})
            self.assertEqual(creds[0]["id"], device["id"])
            self.assertNotIn(token, json.dumps(creds))
            _, rev, _ = self.admin_call("DELETE", f"/api/direct/credentials/{device['id']}")
            self.assertEqual(rev, {"ok": True, "sessionsClosed": 0})
            self.call("/api/device", tls=True, cookie=cookie, status=401)

            # CLI aliases: direct trusted/revoke mirror access devices/revoke.
            cookie_path2 = self.root / "device-cookie-2"
            res = self.cli(["access", "device", "add", "--label", "TV3",
                            "--unattended", "--cookie-out", str(cookie_path2), "--json"])
            device2 = json.loads(res.stdout)["device"]
            res = self.cli(["direct", "trusted"])
            self.assertIn(device2["id"], res.stdout)
            res = self.cli(["direct", "revoke", device2["id"]])
            self.assertIn("Revoked device", res.stdout)
            _, creds, _ = self.admin_call("GET", "/api/direct/credentials")
            self.assertEqual(creds, [])
            _, access, _ = self.admin_call("GET", "/api/access")
            self.assertEqual(access["devices"], [])
            self.assertEqual(access["pending"], [])

    def assert_direct_offer_candidates(self, sdp):
        got = self.offer_candidate_ips(sdp)
        self.assertIn("100.64.0.1", got)
        self.assertEqual(got.count("100.64.0.1"), 1)
        self.assertIn("192.168.0.5", got)
        if "fd7a:115c:a1e0::1" in got:
            self.assertEqual(
                got, ["100.64.0.1", "fd7a:115c:a1e0::1", "192.168.0.5", "fd00::5"])
        else:
            # IPv4-only kernels make tailrtc filter IPv6 candidates.
            self.assertEqual(got, ["100.64.0.1", "192.168.0.5"])
        self.assertRegex(sdp, r"(?m)^c=IN IP4 100\.64\.0\.1\r$")
        self.assertRegex(sdp, r"(?m)^a=rtcp:\d+ IN IP4 100\.64\.0\.1\r$")

    def test_direct_and_serve_offer_advertise_tailnet_candidates_first(self):
        with self.host():
            direct_cookie = self.approve_device(tls=True)
            self.assert_direct_offer_candidates(
                self.make_offer(tls=True, cookie=direct_cookie))
            serve_cookie = self.approve_device(tailnet=True)
            self.assert_direct_offer_candidates(
                self.make_offer(tailnet=True, cookie=serve_cookie))
        with self.host("direct"):
            cookie = self.approve_device(tls=True)
            self.assert_direct_offer_candidates(
                self.make_offer(tls=True, cookie=cookie))

    def test_status_advertises_tailnet_first_direct_urls(self):
        with self.host():
            _, status, _ = self.admin_call("GET", "/api/status")
            direct = status["direct"]
            self.assertTrue(direct["enabled"])
            expected = f"https://100.64.0.1:{self.direct}/"
            self.assertEqual(direct["urls"][0], expected)
            _, changed, _ = self.admin_call("POST", "/api/direct", {"enabled": True})
            self.assertTrue(changed["enabled"])
            self.assertEqual(changed["urls"][0], expected)
            self.assertNotIn("token", changed)
        with self.host("direct"):
            _, status, _ = self.admin_call("GET", "/api/status")
            self.assertEqual(status["direct"]["urls"][0],
                             f"https://100.64.0.1:{self.direct}/")

    def test_direct_cert_sans_and_renewal_keep_host_key(self):
        with self.host():
            _, info, _ = self.call("/api/auth-info", tls=True)
            host_key = info["hostKey"]
            cert = self.peer_certificate()
            sans = self.cert_sans(cert)
            serial = cert["serialNumber"]
            for entry in (("DNS", "localhost"), ("DNS", "desk.tailnet.ts.net"),
                          ("DNS", "desk.ts.net"), ("IP Address", "127.0.0.1"),
                          ("IP Address", "100.64.0.1"),
                          ("IP Address", "fd7a:115c:a1e0::1")):
                self.assertIn(entry, sans)
        # Unchanged SAN set: no rewrite, same key, serial, and SANs.
        with self.host():
            _, info2, _ = self.call("/api/auth-info", tls=True)
            self.assertEqual(info2["hostKey"], host_key)
            cert2 = self.peer_certificate()
            self.assertEqual(cert2["serialNumber"], serial)
            self.assertEqual(self.cert_sans(cert2), sans)
        # Changed desired SAN set: leaf is rebuilt, old SAN removed, key kept.
        self.env["TAILREMOTE_TEST_TS_DNS"] = "desk-2.tailnet.ts.net"
        with self.host():
            _, info3, _ = self.call("/api/auth-info", tls=True)
            self.assertEqual(info3["hostKey"], host_key)
            cert3 = self.peer_certificate()
            sans3 = self.cert_sans(cert3)
            self.assertNotEqual(cert3["serialNumber"], serial)
            self.assertIn(("DNS", "desk-2.tailnet.ts.net"), sans3)
            self.assertNotIn(("DNS", "desk.tailnet.ts.net"), sans3)
            self.assertIn(("IP Address", "100.64.0.1"), sans3)
            self.assertIn(("IP Address", "fd7a:115c:a1e0::1"), sans3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
