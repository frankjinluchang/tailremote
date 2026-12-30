#!/usr/bin/env python3
"""End-to-end smoke test for Linux headless `tailremote up --direct`.

Starts the real binary in headless Direct mode, verifies the generated
self-signed certificate and its exported fingerprint, then exercises the
approval-only HTTPS listener, the loopback local-admin listener, the `access`
CLI commands, legacy shared-token rejection, unattended device provisioning,
and clean shutdown. It does not require a Wayland session or a real browser.
"""

import argparse
import hashlib
import http.client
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


CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
GREEN = "\033[32m"
RED = "\033[31m"
RESET = "\033[0m"

LEGACY_TOKEN = "0123456789abcdef0123456789abcdef"
SPA_MARKER = "window.__trInitialStatus="
LOCAL_KEY_HEADER = "X-TailRemote-Local"
COOKIE_ATTRS = "HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=31536000"


def fail(message: str) -> None:
    print(f"FAIL: {message}")
    raise SystemExit(1)


def check(condition: bool, message: str) -> None:
    if not condition:
        fail(message)


def short_code(digest: bytes) -> str:
    value = int.from_bytes(digest[:5], "big")
    chars = "".join(CROCKFORD[(value >> (5 * (7 - i))) & 31] for i in range(8))
    return chars[:4] + "-" + chars[4:]


def display_sha(sha_hex: str) -> str:
    pairs = [sha_hex[i : i + 2].upper() for i in range(0, len(sha_hex), 2)]
    return ":".join(pairs)


def free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def read_url_file(path: Path) -> str:
    return path.read_text(encoding="utf-8").strip()


def read_cookie_file(path: Path) -> str:
    raw = path.read_bytes()
    check(raw.endswith(b"\n"), "cookie file is not newline terminated")
    text = raw.decode("ascii")
    match = re.fullmatch(r"tr_device=([0-9a-f]{64})\n", text)
    check(match is not None, "cookie file must contain exactly `tr_device=<64hex>\\n`")
    return match.group(1)


def https_request(port: int, method: str, path: str,
                  headers: dict[str, str] | None = None,
                  body: bytes | None = None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    hdrs = {"Connection": "close"}
    if headers:
        hdrs.update(headers)
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=10, context=ctx)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        out_headers: dict[str, str] = {}
        for key, value in resp.getheaders():
            lkey = key.lower()
            if lkey in out_headers:
                out_headers[lkey] += ", " + value
            else:
                out_headers[lkey] = value
        return resp.status, out_headers, data
    finally:
        conn.close()


def plain_request(port: int, method: str, path: str,
                  host: str | None = None, key: str | None = None,
                  origin: str | None = None, xff: str | None = None,
                  content_type: str | None = None,
                  body: bytes | None = None):
    hdrs: dict[str, str] = {"Connection": "close"}
    if host is not None:
        hdrs["Host"] = host
    if key is not None:
        hdrs[LOCAL_KEY_HEADER] = key
    if origin is not None:
        hdrs["Origin"] = origin
    if xff is not None:
        hdrs["X-Forwarded-For"] = xff
    if content_type is not None:
        hdrs["Content-Type"] = content_type
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        out_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, out_headers, data
    finally:
        conn.close()


def run_cli(binary: Path, args: list[str], env: dict[str, str]):
    return subprocess.run(
        [str(binary), *args],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )


def run_ok(binary: Path, args: list[str], env: dict[str, str], label: str):
    result = run_cli(binary, args, env)
    check(result.returncode == 0,
          f"{label} failed ({result.returncode}): {result.stdout}{result.stderr}")
    return result


def extract_wait_page(body: bytes, headers: dict[str, str]):
    text = body.decode("utf-8", "replace")
    check("Device approval required" in text, "unapproved navigation is not the waiting page")
    check(SPA_MARKER not in text, "waiting page must not contain the SPA")
    code_match = re.search(r'<strong id="pairing-code">([A-Z0-9]{6})</strong>', text)
    check(code_match is not None, "waiting page lacks the pairing code")
    cookie_match = re.fullmatch(
        r"tr_device=([0-9a-f]{64}); " + re.escape(COOKIE_ATTRS),
        headers.get("set-cookie", ""),
    )
    check(cookie_match is not None, f"unexpected Set-Cookie: {headers.get('set-cookie', '')!r}")
    token = cookie_match.group(1)
    check("tr_auth=" not in headers.get("set-cookie", ""),
          "legacy tr_auth cookie must never be set")
    return token, code_match.group(1)


def main() -> int:
    parser = argparse.ArgumentParser(description="Linux Direct-mode HTTPS e2e smoke test.")
    parser.add_argument("--bin", default="/tmp/tailremote-build/tailremote",
                        help="Path to the tailremote binary")
    parser.add_argument("--web-dir", default=str(Path(__file__).resolve().parents[2] / "web"),
                        help="Path to the web/ static assets")
    parser.add_argument("--timeout", type=float, default=12.0)
    args = parser.parse_args()

    binary = Path(args.bin).resolve()
    web_dir = Path(args.web_dir).resolve()
    if not binary.is_file():
        fail(f"tailremote binary not found at {binary}")
    if not web_dir.is_dir():
        fail(f"web assets directory not found at {web_dir}")

    with tempfile.TemporaryDirectory(prefix="tailremote-direct-https-e2e-") as tmp:
        tmp_path = Path(tmp)
        os.chmod(tmp_path, 0o700)
        cfg_dir = tmp_path / "cfg"
        settings = cfg_dir / "settings.json"
        access_path = cfg_dir / "access.json"
        port_file = cfg_dir / "local-admin.port"
        key_file = cfg_dir / "local.key"
        cert_path = cfg_dir / "tls" / "cert.pem"
        port = free_port()

        env = os.environ.copy()
        env["TAILREMOTE_SETTINGS_PATH"] = str(settings)
        env["TAILREMOTE_ACCESS_PATH"] = str(access_path)
        env["XDG_CONFIG_HOME"] = str(tmp_path)
        env["XDG_RUNTIME_DIR"] = str(tmp_path)
        env.pop("TAILREMOTE_TLS_DIR", None)
        env.pop("TAILREMOTE_HOST_PORT", None)
        env.pop("WAYLAND_DISPLAY", None)

        # Retired shared-token options are rejected without echoing a secret.
        token_result = run_cli(
            binary,
            ["up", "--direct", "--token", LEGACY_TOKEN, "--no-serve",
             "--web-dir", str(web_dir), "--port", str(port)],
            env,
        )
        check(token_result.returncode != 0, "legacy --token must be rejected")
        check("shared Direct token option was removed" in token_result.stderr,
              f"unexpected legacy --token error: {token_result.stderr!r}")
        check(LEGACY_TOKEN not in token_result.stdout and LEGACY_TOKEN not in token_result.stderr,
              "legacy --token rejection echoed the supplied secret")
        token_export = tmp_path / "legacy-export"
        export_result = run_cli(
            binary,
            ["up", "--direct", "--token-export", str(token_export), "--no-serve",
             "--web-dir", str(web_dir), "--port", str(port)],
            env,
        )
        check(export_result.returncode != 0, "legacy --token-export must be rejected")
        check("Unknown option: --token-export" in export_result.stderr,
              f"unexpected --token-export error: {export_result.stderr!r}")
        check(not token_export.exists(), "--token-export created a file")

        proc = subprocess.Popen(
            [
                str(binary), "up", "--direct",
                "--port", str(port),
                "--no-serve",
                "--web-dir", str(web_dir),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )

        try:
            # Wait until the public HTTPS listener, admin listener, key, port
            # file, and certificate are all published.
            deadline = time.monotonic() + args.timeout
            while True:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    fail(f"tailremote exited early ({proc.returncode}): {out}{err}")
                ready = port_file.is_file() and key_file.is_file() and cert_path.is_file()
                if ready:
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        pass
                if time.monotonic() > deadline:
                    fail("timed out waiting for the Direct host listeners and files")
                time.sleep(0.05)

            admin_port_text = read_url_file(port_file)
            check(admin_port_text.isdigit(), f"invalid admin port file: {admin_port_text!r}")
            admin_port = int(admin_port_text)
            check(admin_port > 0 and admin_port != port, "admin port must differ from Direct port")
            check(oct(port_file.stat().st_mode & 0o777) == "0o600",
                  "local-admin.port must be owner-only 0600")
            check(oct(key_file.stat().st_mode & 0o777) == "0o600",
                  "local.key must be owner-only 0600")
            local_key = read_url_file(key_file)
            check(re.fullmatch(r"[0-9a-f]{64}", local_key) is not None,
                  "local.key is not 64 lowercase hex")

            check(oct(cert_path.stat().st_mode & 0o777) == "0o600",
                  "certificate must be owner-only 0600")
            check(oct(cert_path.parent.stat().st_mode & 0o777) == "0o700",
                  "certificate directory must be 0700")
            pem = cert_path.read_text(encoding="utf-8")
            der = ssl.PEM_cert_to_DER_cert(pem)
            cert_sha = hashlib.sha256(der).hexdigest()
            digest = hashlib.sha256(der).digest()
            code = short_code(digest)
            sha_display = display_sha(cert_sha)

            # The TLS peer certificate matches the persisted identity.
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls_sock:
                    peer_der = tls_sock.getpeercert(binary_form=True)
                    check(peer_der is not None, "TLS handshake presented no certificate")
                    check(hashlib.sha256(peer_der).hexdigest() == cert_sha,
                          "presented leaf certificate differs from persisted cert.pem")
                    check(short_code(hashlib.sha256(peer_der).digest()) == code,
                          "short-code algorithm mismatch")

            # Plaintext must never reach the HTTP parser on the Direct port.
            with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
                raw.settimeout(3)
                raw.sendall(
                    b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                )
                try:
                    received = raw.recv(4096)
                except OSError:
                    received = b""
                check(b"HTTP/1.1" not in received,
                      "plaintext HTTP was served on the Direct HTTPS port")

            # `status --json` resolves the admin port from disk and reports
            # the base HTTPS URL plus fingerprint, with no shared token.
            status_cli = run_ok(binary, ["status", "--json"], env, "status --json")
            check('"token"' not in status_cli.stdout and "?token=" not in status_cli.stdout,
                  "status JSON leaked a shared token")
            check(LEGACY_TOKEN not in status_cli.stdout, "status JSON leaked the legacy token")
            status_json = json.loads(status_cli.stdout)
            direct = status_json.get("direct")
            check(isinstance(direct, dict), "status JSON lacks the direct object")
            check(direct.get("enabled") is True, "direct.enabled must be true")
            check(direct.get("port") == port, "direct.port mismatch")
            check(direct.get("approvalRequired") is True,
                  "direct.approvalRequired must be true")
            check("token" not in direct, "direct status must not contain a token field")
            direct_tls = direct.get("tls")
            check(isinstance(direct_tls, dict), "direct.tls is missing")
            check(direct_tls.get("certSha256") == cert_sha,
                  "direct.tls.certSha256 differs from certificate")
            direct_url = direct.get("url", "")
            check(direct_url.startswith("https://"), "Direct URL is not HTTPS")
            url_suffix = f":{port}/#cert={cert_sha}"
            check(direct_url.endswith(url_suffix),
                  f"Direct URL does not end with {url_suffix}: {direct_url!r}")
            check("?token=" not in direct_url and "token=" not in direct_url,
                  "Direct URL still carries a token")
            check(status_json.get("url") == direct_url,
                  "top-level status URL differs from direct.url")
            root_tls = status_json.get("tls")
            check(isinstance(root_tls, dict), "status lacks the root tls object")
            check(root_tls.get("transport") == "https-direct",
                  f"unexpected tls.transport: {root_tls.get('transport')}")
            check(root_tls.get("certSha256") == cert_sha,
                  "status root tls.certSha256 differs from certificate")

            status_plain = run_ok(binary, ["status"], env, "status")
            check(f"Direct URL: {direct_url}" in status_plain.stdout,
                  "plain status lacks Direct URL")
            check(f"Direct:     enabled (port {port})" in status_plain.stdout,
                  "plain status lacks the enabled Direct line")
            check("Certificate: self-signed; SHA-256 " in status_plain.stdout,
                  "plain status lacks the certificate fingerprint")
            check("?token=" not in status_plain.stdout and "Token:" not in status_plain.stdout,
                  "plain status leaked a shared token")

            # Local admin listener: key + exact loopback Host + same-UID origin.
            admin_origin = f"http://127.0.0.1:{admin_port}"
            admin_host = f"127.0.0.1:{admin_port}"
            body = b'{"label":"Admin probe","unattended":true}'
            st, _, _ = plain_request(admin_port, "GET", "/api/access", host=admin_host)
            check(st == 403, f"admin request without local key returned {st}, expected 403")
            wrong_key = ("1" if local_key[0] == "0" else "0") + local_key[1:]
            st, _, _ = plain_request(admin_port, "GET", "/api/access",
                                     host=admin_host, key=wrong_key)
            check(st == 403, f"admin request with wrong key returned {st}, expected 403")
            st, _, _ = plain_request(admin_port, "GET", "/api/access",
                                     host=admin_host, key=local_key, xff="100.64.0.5")
            check(st == 403, f"admin request with X-Forwarded-For returned {st}, expected 403")
            wrong_host = f"127.0.0.1:{65534 if admin_port != 65534 else 65533}"
            st, _, _ = plain_request(admin_port, "GET", "/api/access",
                                     host=wrong_host, key=local_key)
            check(st == 403, f"admin request with wrong Host returned {st}, expected 403")

            st, _, data = plain_request(admin_port, "GET", "/api/access",
                                        host=admin_host, key=local_key)
            check(st == 200, f"admin /api/access returned {st}, expected 200")
            initial_access = json.loads(data)
            check(initial_access.get("pending") == [] and initial_access.get("devices") == [],
                  f"fresh access store not empty: {initial_access}")
            st, _, data = plain_request(admin_port, "GET", "/api/status",
                                        host=admin_host, key=local_key)
            check(st == 200, f"admin /api/status returned {st}, expected 200")
            admin_status_text = data.decode("utf-8", "replace")
            check('"https-direct"' in admin_status_text, "admin status lacks https-direct")
            check('"approvalRequired":true' in admin_status_text,
                  "admin status lacks approvalRequired:true")
            check('"token"' not in admin_status_text and "?token=" not in admin_status_text,
                  "admin status leaked a token")
            check(LEGACY_TOKEN not in admin_status_text,
                  "admin status leaked the legacy token")
            admin_status = json.loads(admin_status_text)
            admin_dtls = ((admin_status.get("direct") or {}).get("tls") or {})
            check(admin_dtls.get("certPath") == str(cert_path),
                  f"admin status certPath mismatch: {admin_dtls.get('certPath')!r}")
            check("certPem" not in admin_dtls,
                  "admin status direct.tls must not expose certPem")
            st, _, _ = plain_request(admin_port, "GET", "/api/tls",
                                     host=admin_host, key=local_key)
            check(st == 200, f"admin /api/tls returned {st}, expected 200")
            for path in ("/", "/api/device", "/enroll"):
                st, _, _ = plain_request(admin_port, "GET", path,
                                         host=admin_host, key=local_key)
                check(st == 404, f"admin GET {path} returned {st}, expected 404")
            st, _, _ = plain_request(admin_port, "PUT", "/api/access",
                                     host=admin_host, key=local_key)
            check(st == 405, f"admin PUT /api/access returned {st}, expected 405")

            # Device creation requires the admin Origin and JSON content type.
            st, _, _ = plain_request(admin_port, "POST", "/api/access/devices",
                                     host=admin_host, key=local_key,
                                     content_type="application/json", body=body)
            check(st == 403, f"admin POST without Origin returned {st}, expected 403")
            st, _, _ = plain_request(admin_port, "POST", "/api/access/devices",
                                     host=admin_host, key=local_key,
                                     origin="http://127.0.0.1:1",
                                     content_type="application/json", body=body)
            check(st == 403, f"admin POST with wrong Origin returned {st}, expected 403")
            st, _, _ = plain_request(admin_port, "POST", "/api/access/devices",
                                     host=admin_host, key=local_key, origin=admin_origin,
                                     content_type="text/plain", body=body)
            check(st == 400, f"admin POST with text/plain returned {st}, expected 400")
            st, _, data = plain_request(admin_port, "POST", "/api/access/devices",
                                        host=admin_host, key=local_key, origin=admin_origin,
                                        content_type="application/json",
                                        body=b'{"label":"No flag"}')
            check(st == 400, f"admin POST without unattended returned {st}, expected 400")
            check(b"Invalid request body." in data,
                  "missing unattended response lacks validation error")
            st, _, data = plain_request(admin_port, "GET", "/api/access",
                                        host=admin_host, key=local_key)
            check(st == 200 and json.loads(data).get("devices") == [],
                  "rejected device creation left a device behind")

            # Public Direct listener rejects local-key admin routes.
            st, _, data = https_request(port, "GET", "/api/access",
                                        headers={LOCAL_KEY_HEADER: local_key})
            check(st == 403, f"public local-key /api/access returned {st}, expected 403")
            check(b"Local access required." in data,
                  "public admin rejection lacks Local access required.")
            public_origin = f"https://127.0.0.1:{port}"
            st, _, data = https_request(
                port, "POST", "/api/access/devices",
                headers={LOCAL_KEY_HEADER: local_key, "Origin": public_origin,
                         "Content-Type": "application/json"},
                body=body,
            )
            check(st == 403, f"public local-key device add returned {st}, expected 403")
            check(b"Local access required." in data,
                  "public admin POST rejection lacks Local access required.")
            # Retired enrollment paths have no special handling on the public
            # Direct listener: unapproved API-shaped requests hit the normal gate.
            st, _, data = https_request(port, "GET", "/enroll")
            check(st == 401, f"public /enroll returned {st}, expected 401")
            check(b'"approvalRequired":true' in data,
                  "public /enroll did not use the normal approval gate")
            check(b"Enrollment is only available" not in data,
                  "public /enroll still advertises enrollment")
            st, _, data = https_request(
                port, "POST", "/api/enroll/arm",
                headers={"Origin": public_origin, "Content-Type": "application/json"},
                body=b"{}",
            )
            check(st == 401, f"public /api/enroll/arm returned {st}, expected 401")
            check(b'"approvalRequired":true' in data,
                  "public /api/enroll/arm did not use the normal approval gate")

            # Unapproved browser navigation gets the waiting page and a durable
            # Secure tr_device cookie; unapproved APIs get approvalRequired.
            st, headers, data = https_request(port, "GET", "/")
            check(st == 200, f"unapproved GET / returned {st}, expected 200")
            token1, code1 = extract_wait_page(data, headers)
            cookie1 = f"tr_device={token1}"
            st, headers, data = https_request(port, "GET", "/api/device")
            check(st == 401, f"unapproved /api/device returned {st}, expected 401")
            check(b'"approvalRequired":true' in data,
                  "unapproved API response lacks approvalRequired")
            check(b'"service":"tailremote"' not in data,
                  "unapproved API response exposed the device service")
            st, _, data = https_request(port, "GET", "/api/device",
                                        headers={"Cookie": cookie1})
            check(st == 401, f"pending-cookie /api/device returned {st}, expected 401")
            check(b'"service":"tailremote"' not in data,
                  "pending cookie exposed the device service")

            # Legacy shared-token URLs, routes and cookies never authenticate.
            st, headers, data = https_request(
                port, "GET", f"/?token={LEGACY_TOKEN}",
                headers={"Cookie": cookie1},
            )
            check(st == 200, f"legacy ?token page returned {st}, expected waiting 200")
            check(b"Device approval required" in data and SPA_MARKER.encode() not in data,
                  "legacy ?token authenticated the browser")
            check("tr_auth=" not in headers.get("set-cookie", ""),
                  "legacy ?token set tr_auth")
            for legacy_path in (f"/T/{LEGACY_TOKEN}", f"/t/{LEGACY_TOKEN}"):
                st, headers, data = https_request(
                    port, "GET", legacy_path,
                    headers={"Cookie": cookie1},
                )
                check(st in (401, 403, 404),
                      f"legacy route {legacy_path[:2]} returned {st}")
                check(SPA_MARKER.encode() not in data,
                      f"legacy route {legacy_path[:2]} served the SPA")
                check("tr_auth=" not in headers.get("set-cookie", ""),
                      f"legacy route {legacy_path[:2]} set tr_auth")
            st, headers, data = https_request(
                port, "POST", "/api/auth",
                headers={"Origin": public_origin, "Content-Type": "application/json"},
                body=json.dumps({"token": LEGACY_TOKEN}).encode(),
            )
            check(st in (401, 403, 404, 405),
                  f"legacy /api/auth returned {st}")
            check("tr_auth=" not in headers.get("set-cookie", ""),
                  "legacy /api/auth set tr_auth")
            check(b'"authRequired":true' in data or b"Not found" in data,
                  "legacy /api/auth returned an unexpected body")
            legacy_cookie = f"tr_auth={LEGACY_TOKEN}"
            st, _, data = https_request(port, "GET", "/api/device",
                                        headers={"Cookie": legacy_cookie})
            check(st == 401, f"legacy tr_auth cookie returned {st}, expected 401")
            check(b'"service":"tailremote"' not in data,
                  "legacy tr_auth cookie authenticated")
            st, _, data = https_request(
                port, "GET", f"/api/device?token={LEGACY_TOKEN}",
            )
            check(st == 401, f"legacy ?token API returned {st}, expected 401")
            check(b'"service":"tailremote"' not in data,
                  "legacy ?token API authenticated")

            # CLI resolves the pending request and approves by lowercase code.
            pending_cli = run_ok(binary, ["access", "pending", "--json"], env,
                                 "access pending")
            pending_json = json.loads(pending_cli.stdout)
            pending = pending_json.get("pending")
            check(isinstance(pending, list) and len(pending) == 1,
                  f"expected one pending request, got {pending}")
            check(pending[0].get("code") == code1,
                  "pending pairing code differs from the waiting page code")
            check(re.fullmatch(r"[0-9a-f]{32}", pending[0].get("id", "")) is not None,
                  "pending request id is not 32 lowercase hex")
            check(token1 not in pending_cli.stdout and token1 not in pending_cli.stderr,
                  "access pending leaked the raw device cookie")
            approve_cli = run_ok(binary, ["access", "approve", code1.lower()], env,
                                 "access approve")
            check("Approved pending request" in approve_cli.stdout,
                  f"unexpected approve output: {approve_cli.stdout!r}")
            check(pending[0]["id"] in approve_cli.stdout and code1 in approve_cli.stdout,
                  "approve output lacks the request id or code")

            pending_after = json.loads(
                run_ok(binary, ["access", "pending", "--json"], env,
                       "access pending after approve").stdout
            )
            check(pending_after.get("pending") == [],
                  f"pending request remained after approval: {pending_after}")

            st, _, data = https_request(port, "GET", "/api/device",
                                        headers={"Cookie": cookie1})
            check(st == 200, f"approved cookie /api/device returned {st}, expected 200")
            check(b'"service":"tailremote"' in data,
                  "approved cookie did not reach the device endpoint")
            check(f"tr_device={token1}".encode() not in data,
                  "approved response exposed the raw cookie")
            st, _, data = https_request(port, "GET", "/",
                                        headers={"Cookie": cookie1})
            check(st == 200, f"approved cookie GET / returned {st}, expected 200")
            check(SPA_MARKER.encode() in data, "approved browser did not receive the SPA")

            # Authenticated public /api/status exposes TLS metadata only.
            st, _, data = https_request(port, "GET", "/api/status",
                                        headers={"Cookie": cookie1})
            check(st == 200, f"approved /api/status returned {st}, expected 200")
            public_status_text = data.decode("utf-8", "replace")
            check(LEGACY_TOKEN not in public_status_text and token1 not in public_status_text,
                  "authenticated status leaked a credential")
            check('"token"' not in public_status_text and "?token=" not in public_status_text,
                  "authenticated status leaked a token")
            public_status = json.loads(public_status_text)
            tls = public_status.get("tls")
            check(isinstance(tls, dict), "public status is missing tls")
            check(tls.get("transport") == "https-direct",
                  f"unexpected public tls.transport: {tls.get('transport')}")
            check(tls.get("selfSigned") is True,
                  "public status tls.selfSigned must be true")
            check(tls.get("certSha256") == cert_sha,
                  "public status certSha256 differs from certificate")
            check(tls.get("sha256") == cert_sha, "public status sha256 alias differs")
            check(tls.get("sha256Display") == sha_display,
                  "public status sha256Display mismatch")
            check(tls.get("shortCode") == code,
                  f"public status shortCode mismatch: {tls.get('shortCode')} != {code}")
            check(bool(tls.get("notAfter")), "public status tls.notAfter missing")
            check("certPath" not in tls and "certPem" not in tls,
                  "public status must not expose certificate paths/PEM")
            direct_tls = (public_status.get("direct") or {}).get("tls") or {}
            check(isinstance(direct_tls, dict) and direct_tls.get("certSha256") == cert_sha,
                  f"public status direct.tls missing fingerprint: {direct_tls!r}")
            check("certPath" not in direct_tls and "certPem" not in direct_tls,
                  "public status direct.tls must not expose certificate paths/PEM")

            listed = json.loads(
                run_ok(binary, ["access", "list", "--json"], env, "access list").stdout
            )
            check(len(listed.get("devices", [])) == 1 and listed.get("pending") == [],
                  f"unexpected access list after approval: {listed}")
            check("tr_device" not in json.dumps(listed) and token1 not in json.dumps(listed),
                  "access list exposed a raw device cookie")

            # Unattended device provisioning: exclusive 0600 file, stored hash.
            cookie_path = tmp_path / "device-cookie"
            add_cli = run_ok(
                binary,
                ["access", "device", "add", "--label", "E2E TV", "--unattended",
                 "--cookie-out", str(cookie_path), "--json"],
                env, "access device add",
            )
            raw_main = read_cookie_file(cookie_path)
            check(oct(cookie_path.stat().st_mode & 0o777) == "0o600",
                  "cookie output file must be 0600")
            check(raw_main not in add_cli.stdout and raw_main not in add_cli.stderr,
                  "access device add printed the raw cookie")
            add_json = json.loads(add_cli.stdout)
            check(add_json.get("ok") is True, "device add JSON lacks ok:true")
            device = add_json.get("device")
            check(isinstance(device, dict), "device add JSON lacks device object")
            check(device.get("name") == "E2E TV", "device add label mismatch")
            check(device.get("unattended") is True, "device add unattended flag missing")
            check(re.fullmatch(r"[0-9a-f]{32}", device.get("id", "")) is not None,
                  "device add id is not 32 lowercase hex")
            check(device.get("lastSeen") == 0, "new unattended device lastSeen must be 0")
            check(add_json.get("cookieOut") == str(cookie_path),
                  "device add JSON cookieOut mismatch")
            check("cookie" not in add_json, "device add JSON exposed a cookie object")
            raw_access = access_path.read_text(encoding="utf-8")
            check(raw_main not in raw_access, "access.json stored the raw device token")
            check('"unattended":true' in raw_access,
                  "access.json lacks the unattended marker")
            access_json = json.loads(raw_access)
            stored = [d for d in access_json.get("devices", [])
                      if d.get("id") == device["id"]]
            check(len(stored) == 1 and stored[0].get("tokenHash") ==
                  hashlib.sha256(raw_main.encode()).hexdigest(),
                  "access.json must store only the SHA-256 token hash")

            devices_before = json.loads(
                run_ok(binary, ["access", "devices", "--json"], env,
                       "access devices before use").stdout
            )
            found_device = [d for d in devices_before.get("devices", [])
                            if d.get("id") == device["id"]]
            check(len(found_device) == 1 and found_device[0].get("lastSeen") == 0,
                  "new unattended device must report lastSeen:0 before use")
            check(raw_main not in json.dumps(devices_before),
                  "access devices leaked the raw token")

            cookie_main = f"tr_device={raw_main}"
            st, _, data = https_request(port, "GET", "/api/device",
                                        headers={"Cookie": cookie_main})
            check(st == 200, f"unattended cookie /api/device returned {st}, expected 200")
            check(b'"service":"tailremote"' in data,
                  "unattended cookie did not reach the device endpoint")
            st, _, data = https_request(port, "GET", "/",
                                        headers={"Cookie": cookie_main})
            check(st == 200, f"unattended cookie GET / returned {st}, expected 200")
            check(SPA_MARKER.encode() in data, "unattended browser did not receive the SPA")

            devices_after = json.loads(
                run_ok(binary, ["access", "devices", "--json"], env,
                       "access devices after use").stdout
            )
            used_device = [d for d in devices_after.get("devices", [])
                           if d.get("id") == device["id"]]
            check(len(used_device) == 1 and used_device[0].get("lastSeen", 0) > 0,
                  "unattended device lastSeen did not advance after use")

            # A second browser request can be denied by display code.
            st, headers, data = https_request(port, "GET", "/")
            check(st == 200, f"second unapproved GET / returned {st}, expected 200")
            token2, code2 = extract_wait_page(data, headers)
            check(token2 != token1 and token2 != raw_main,
                  "second waiting page reused an earlier cookie")
            pending2 = json.loads(
                run_ok(binary, ["access", "pending", "--json"], env,
                       "access pending second").stdout
            )
            check(len(pending2.get("pending", [])) == 1 and
                  pending2["pending"][0].get("code") == code2,
                  "second pending request not visible with matching code")
            deny_cli = run_ok(binary, ["access", "deny", code2.lower()], env,
                              "access deny")
            check("Denied pending request" in deny_cli.stdout,
                  f"unexpected deny output: {deny_cli.stdout!r}")
            cookie2 = f"tr_device={token2}"
            st, _, data = https_request(port, "GET", "/api/device",
                                        headers={"Cookie": cookie2})
            check(st == 401, f"denied cookie returned {st}, expected 401")
            check(b'"service":"tailremote"' not in data,
                  "denied cookie authenticated")
            pending3 = json.loads(
                run_ok(binary, ["access", "pending", "--json"], env,
                       "access pending after deny").stdout
            )
            check(pending3.get("pending") == [],
                  f"pending request remained after denial: {pending3}")

            # Revoking an unattended device immediately invalidates its cookie.
            revoke_cli = run_ok(binary, ["access", "revoke", device["id"]], env,
                                "access revoke")
            check("Revoked device " in revoke_cli.stdout and device["id"] in revoke_cli.stdout,
                  f"unexpected revoke output: {revoke_cli.stdout!r}")
            st, _, data = https_request(port, "GET", "/api/device",
                                        headers={"Cookie": cookie_main})
            check(st == 401, f"revoked unattended cookie returned {st}, expected 401")
            check(b'"service":"tailremote"' not in data,
                  "revoked unattended cookie authenticated")
            check(raw_main not in revoke_cli.stdout and raw_main not in revoke_cli.stderr,
                  "revoke output leaked the raw cookie")

            # The removed enroll subcommand is an unknown access subcommand.
            enroll = run_cli(binary, ["access", "enroll"], env)
            check(enroll.returncode != 0, "access enroll unexpectedly succeeded")
            check("Unknown access subcommand." in enroll.stderr,
                  f"unexpected access enroll error: {enroll.stderr!r}")

            # SIGTERM shuts down cleanly and removes the published secret files.
            proc.terminate()
            try:
                out, err = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate(timeout=5)
                fail("tailremote did not exit after SIGTERM")
            check(proc.returncode == 0,
                  f"tailremote exited with {proc.returncode} after SIGTERM")
            check(not port_file.exists(), "SIGTERM left local-admin.port behind")
            check(not key_file.exists(), "SIGTERM left local.key behind")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    fail("Direct HTTPS port stayed open after SIGTERM")
            except OSError:
                pass

            check(f"Local HTTPS: https://0.0.0.0:{port}" in out,
                  f"startup banner lacks Local HTTPS: {out!r}")
            check(f"Local admin: http://127.0.0.1:{admin_port}" in out,
                  "startup banner lacks the local admin listener")
            check(f"Admin port file: {port_file}" in out,
                  "startup banner lacks the admin port file path")
            check(f"Certificate: self-signed; SHA-256 {sha_display}; code {code}" in out,
                  f"startup banner lacks certificate fingerprint/short code: {out!r}")
            check(f"Certificate path: {cert_path}" in out,
                  "startup banner lacks the certificate path")
            check("Viewer URL: https://" in out,
                  "startup banner lacks the HTTPS viewer URL")
            check(f"#cert={cert_sha}" in out,
                  "startup banner viewer URL lacks #cert fragment")
            check("?token=" not in out and "Token" not in out and "Token" not in err,
                  "startup output mentioned a shared token")
            for secret in (LEGACY_TOKEN, token1, raw_main, token2):
                check(secret not in out and secret not in err,
                      "startup output leaked a credential")
            check("?token=" not in out and "?token=" not in err,
                  "startup output leaked a token URL")
            check(token1 not in out and token2 not in out and raw_main not in out,
                  "startup output leaked a device cookie")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    print(f"{GREEN}PASS{RESET}: Linux approval-only Direct HTTPS e2e "
          f"(cert {code}, port {port}, sha256 {cert_sha[:12]}...)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
