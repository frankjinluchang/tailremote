#!/usr/bin/env python3
"""Real-browser end-to-end tests for the Windows host's approval UI.

The test starts the production ``tv::serve(test=true)`` host
(``tailremote-http-test.exe``) with isolated per-test state, enables the
Direct HTTPS listener through the loopback admin API, and drives Microsoft
Edge (or a Chromium install) through Playwright. No HTTP-only stand-in is used
for the browser checks: the waiting page, cookie handling, approval reload,
and SPA boot all execute in a real browser engine.

The generated Direct certificate is self-signed. One browser context accepts
it with Playwright's ``ignore_https_errors`` test-only setting; a second
context keeps normal verification and must fail with a certificate error.

Prerequisites: Windows, a built ``tailremote-http-test.exe``, Python 3,
Playwright (``pip install -r tests/windows/requirements-browser.txt``), and
Microsoft Edge (preinstalled on ``windows-latest``) or a Playwright Chromium
install. Missing prerequisites fail the suite explicitly; nothing is skipped.

Usage:
    python tests/windows/test_browser_e2e.py --host C:\\path\\tailremote-http-test.exe
        [--browser msedge|chrome|chromium] [--web C:\\path\\Web] [--headed]
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import queue
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

try:
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import sync_playwright
except ImportError:  # reported in setUpClass with install instructions
    PlaywrightError = Exception
    sync_playwright = None

LOCAL_KEY_HEADER = "X-TailRemote-Local"
USER_AGENT = "TailRemote-Windows-Browser-E2E"
LEGACY_TOKEN = "A3K9M7"
TOKEN_RE = re.compile(r"^[0-9a-f]{64}$")
PAIRING_CODE_RE = re.compile(r"^[A-Z]{6}$")
DEFAULT_HOST_BUILD = "TailRemoteBuild-tailrtc/build-x64/Release/tailremote-http-test.exe"
BROWSER_NAMES = ("msedge", "chrome", "chromium")


def _take_option(name):
    if name not in sys.argv:
        return None
    index = sys.argv.index(name)
    if index + 1 >= len(sys.argv):
        raise SystemExit(f"{name} requires a value")
    value = sys.argv[index + 1]
    del sys.argv[index:index + 2]
    return value


def _take_flag(name):
    if name not in sys.argv:
        return False
    sys.argv.remove(name)
    return True


HOST_EXE = _take_option("--host")
BROWSER_NAME = (_take_option("--browser") or "msedge").strip().lower()
WEB_DIR = _take_option("--web")
HEADED = _take_flag("--headed")
if BROWSER_NAME not in BROWSER_NAMES:
    raise SystemExit("--browser must be one of: " + ", ".join(BROWSER_NAMES))


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class LocalAdmin:
    """Loopback admin client for the host's plaintext management listener."""

    def __init__(self, port, local_key):
        self.port = port
        self.local_key = local_key
        self.origin = f"http://127.0.0.1:{port}"

    def request(self, method, path, payload=None, headers=None):
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        request_headers = {LOCAL_KEY_HEADER: self.local_key}
        if method == "POST":
            request_headers["Origin"] = self.origin
        if body is not None:
            request_headers["Content-Type"] = "application/json"
        request_headers.update(headers or {})
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def get_json(self, path):
        status, body = self.request("GET", path)
        if status != 200:
            raise AssertionError(f"GET {path} returned {status}: {body[:500]!r}")
        return json.loads(body)


class WindowsBrowserE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sync_playwright is None:
            raise AssertionError(
                "Playwright is required for the browser E2E tests. Install it with: "
                "python -m pip install -r tests/windows/requirements-browser.txt"
            )
        host = Path(HOST_EXE) if HOST_EXE else None
        if host is None:
            local_app_data = os.environ.get("LOCALAPPDATA")
            if not local_app_data:
                raise AssertionError(
                    "LOCALAPPDATA is not set; pass --host <path to tailremote-http-test.exe>"
                )
            host = Path(local_app_data) / DEFAULT_HOST_BUILD
        host = host.resolve()
        if not host.is_file():
            raise AssertionError(
                f"Host executable not found at {host}. Build the Windows tests with "
                "windows/build.ps1 -UnitTests -HttpTests, or pass --host <tailremote-http-test.exe>."
            )
        cls.host_exe = host
        web = Path(WEB_DIR).resolve() if WEB_DIR else Path(__file__).resolve().parents[2] / "web"
        if not (web / "index.html").is_file():
            raise AssertionError(
                f"Web assets not found at {web}. Pass --web <directory containing index.html>."
            )
        cls.web_dir = web
        cls.playwright = sync_playwright().start()
        launch_options = {"headless": not HEADED}
        if BROWSER_NAME in ("msedge", "chrome"):
            launch_options["channel"] = BROWSER_NAME
        try:
            cls.browser = cls.playwright.chromium.launch(**launch_options)
        except Exception as exc:
            cls.playwright.stop()
            hint = (
                "Install Microsoft Edge (preinstalled on windows-latest), or install the "
                "Playwright Chromium build with `python -m playwright install chromium` "
                "and pass --browser chromium."
            )
            raise AssertionError(
                f"Could not launch browser {BROWSER_NAME!r}: {exc}. {hint}"
            ) from exc

    @classmethod
    def tearDownClass(cls):
        browser = getattr(cls, "browser", None)
        if browser is not None:
            try:
                browser.close()
            except Exception:
                pass
        playwright = getattr(cls, "playwright", None)
        if playwright is not None:
            try:
                playwright.stop()
            except Exception:
                pass

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="tailremote-browser-e2e-")
        self.root = Path(self.tmp.name)
        self.files = self.root / "files"
        self.files.mkdir()
        self.key_path = self.root / "local.key"
        self.access_path = self.root / "access.json"
        self.tls_dir = self.root / "tls"
        self.log_path = self.root / "host.log"
        self.log = self.log_path.open("w", encoding="utf-8")
        env = os.environ.copy()
        env["TAILREMOTE_HTTP_TEST_ACCESS_FILE"] = str(self.access_path)
        env["TAILREMOTE_HTTP_TEST_TLS_DIR"] = str(self.tls_dir)
        self.proc = None
        self.addCleanup(self._stop_host)
        self.proc = subprocess.Popen(
            [str(self.host_exe), str(self.web_dir), str(self.files), str(self.key_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.log,
            text=True,
            env=env,
        )
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put(self.proc.stdout.readline()), daemon=True).start()
        try:
            port_line = ready.get(timeout=20)
        except queue.Empty:
            self.fail("host did not report a listening port within 20 seconds")
        if not port_line.strip().isdigit():
            self._flush_host_log()
            detail = self.log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
            self.fail(
                f"host did not start (exit code {self.proc.poll()}): {detail!r}"
            )
        self.port = int(port_line.strip())
        self.origin = f"http://127.0.0.1:{self.port}"
        self.local_key = self.key_path.read_text(encoding="utf-8").strip()
        self.assertEqual(len(self.local_key), 64, "local management key must be 64 hex characters")
        self.admin = LocalAdmin(self.port, self.local_key)
        self._wait(lambda: self.admin.request("GET", "/api/status")[0] == 200,
                   "host main listener readiness")

    def _flush_host_log(self):
        try:
            self.log.flush()
        except (OSError, ValueError):
            pass

    def _stop_host(self):
        proc = getattr(self, "proc", None)
        timed_out = False
        try:
            if proc is not None:
                try:
                    if proc.stdin:
                        proc.stdin.write("stop\n")
                        proc.stdin.flush()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        pass
                    timed_out = True
                for handle in (proc.stdin, proc.stdout):
                    try:
                        if handle:
                            handle.close()
                    except OSError:
                        pass
        finally:
            log = getattr(self, "log", None)
            if log is not None:
                try:
                    log.close()
                except OSError:
                    pass
            self.tmp.cleanup()
        if timed_out:
            raise AssertionError("isolated host did not stop within 10 seconds")

    def _wait(self, predicate, label, timeout=20.0):
        deadline = time.monotonic() + timeout
        last_error = None
        while time.monotonic() < deadline:
            try:
                if predicate():
                    return
            except Exception as exc:  # readiness probes tolerate transient errors
                last_error = exc
            time.sleep(0.05)
        suffix = f": {last_error!r}" if last_error is not None else ""
        self.fail(f"timed out waiting for {label}{suffix}")

    def new_context(self):
        context = self.browser.new_context(ignore_https_errors=True, user_agent=USER_AGENT)
        self.addCleanup(self._close_context, context)
        return context

    @staticmethod
    def _close_context(context):
        try:
            context.close()
        except Exception:
            pass

    def enable_direct(self):
        direct_port = unused_port()
        status, body = self.admin.request(
            "POST", "/api/direct", {"enabled": True, "port": direct_port}
        )
        self.assertEqual(status, 200, body)
        config = json.loads(body)
        self.assertIs(config.get("enabled"), True)
        self.tls_dir.mkdir(exist_ok=True)
        self._wait(lambda: (self.tls_dir / "cert.der").is_file(), "Direct TLS certificate")
        cert_der = (self.tls_dir / "cert.der").read_bytes()
        sha = hashlib.sha256(cert_der).hexdigest()
        tls_info = self.admin.get_json("/api/tls")
        self.assertEqual(tls_info["tls"]["certSha256"], sha)
        share_urls = config.get("urls", [])
        self.assertTrue(
            all(str(url).endswith("#cert=" + sha) for url in share_urls),
            f"Direct share URLs must carry #cert={sha}: {share_urls}",
        )
        origin = f"https://127.0.0.1:{direct_port}"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(cert_der))
        context.minimum_version = ssl.TLSVersion.TLSv1_2

        def direct_ready():
            connection = http.client.HTTPSConnection(
                "127.0.0.1", direct_port, context=context, timeout=3
            )
            try:
                connection.request("GET", "/api/status",
                                   headers={"Host": f"127.0.0.1:{direct_port}"})
                response = connection.getresponse()
                response.read()
                return response.status == 401
            finally:
                connection.close()

        self._wait(direct_ready, "Direct TLS listener readiness", timeout=25.0)
        return origin, sha

    def browser_fetch(self, page, path, method="GET", body=None):
        return page.evaluate(
            """async ({path, method, body}) => {
                const options = {method, cache: 'no-store', credentials: 'same-origin'};
                if (body !== null && body !== undefined) {
                    options.headers = {'Content-Type': 'application/json'};
                    options.body = JSON.stringify(body);
                }
                const response = await fetch(path, options);
                return {status: response.status, text: await response.text()};
            }""",
            {"path": path, "method": method, "body": body},
        )

    def wait_for_spa(self, page, timeout=30.0):
        deadline = time.monotonic() + timeout
        last = "no evaluation"
        while time.monotonic() < deadline:
            try:
                ready = page.evaluate(
                    """() => {
                        const viewer = document.getElementById('viewer');
                        return Boolean(viewer && !viewer.hidden &&
                                       !viewer.classList.contains('booting'));
                    }"""
                )
                if ready:
                    return
                last = "viewer still booting or absent"
            except PlaywrightError as exc:
                last = str(exc).splitlines()[0]
            try:
                page.wait_for_timeout(100)
            except PlaywrightError:
                pass
        self.fail(f"SPA did not load in the browser within {timeout:g}s ({last})")

    def test_local_approval_loads_spa_after_waiting_page(self):
        direct_origin, sha = self.enable_direct()

        # A normal browser context rejects the generated self-signed certificate.
        strict = self.browser.new_context()
        try:
            strict_page = strict.new_page()
            with self.assertRaises(PlaywrightError) as caught:
                strict_page.goto(direct_origin + "/", wait_until="domcontentloaded", timeout=20000)
            self.assertIn("ERR_CERT", str(caught.exception),
                          "expected a certificate verification failure")
        finally:
            strict.close()
        self.assertEqual(self.admin.get_json("/api/access")["pending"], [],
                         "a rejected TLS handshake must not create a pending request")

        # The test-only context accepts the certificate and sees the waiting page.
        context = self.new_context()
        page = context.new_page()
        requests = []
        page.on("request", lambda request: requests.append(request.url))
        response = page.goto(f"{direct_origin}/#cert={sha}",
                             wait_until="domcontentloaded", timeout=30000)
        self.assertIsNotNone(response, "no response for the Direct waiting page")
        self.assertEqual(response.status, 200)
        self.assertEqual(page.title(), "TailRemote - Device approval")
        self.assertEqual(page.locator("h1").inner_text(), "Device approval required")
        self.assertIn("Waiting for this device to be approved",
                      page.locator("#msg").inner_text())
        self.assertEqual(page.locator("#viewer").count(), 0,
                         "an unapproved browser must not receive the SPA")
        code = page.locator("#pairing-code").inner_text().strip()
        self.assertRegex(code, PAIRING_CODE_RE)

        # The fragment stays in the browser and never appears in an HTTP request.
        self.assertEqual(page.evaluate("() => location.hash"), f"#cert={sha}")
        self.assertIn(direct_origin + "/", requests)
        for request_url in requests:
            self.assertNotIn("#", request_url)
            self.assertNotIn("cert=", request_url)

        cookies = {cookie["name"]: cookie for cookie in context.cookies(direct_origin)}
        self.assertIn("tr_device", cookies)
        self.assertNotIn("tr_direct", cookies)
        device_cookie = cookies["tr_device"]
        token = device_cookie["value"]
        self.assertRegex(token, TOKEN_RE)
        self.assertIs(device_cookie["httpOnly"], True)
        self.assertIs(device_cookie["secure"], True)
        self.assertEqual(device_cookie["sameSite"], "Lax")
        self.assertEqual(device_cookie["path"], "/")
        self.assertGreater(device_cookie["expires"], time.time() + 300 * 24 * 3600,
                           "tr_device must be a long-lived cookie")
        self.assertNotIn("tr_device", page.evaluate("() => document.cookie"),
                         "the host-only cookie must stay HttpOnly")
        self.assertEqual(
            len(self.admin.get_json("/api/access")["devices"]), 0,
            "the browser must not be approved before local approval",
        )

        # The pending request matches the browser page and local admin state.
        state = self.admin.get_json("/api/access")
        self.assertIs(state["enabled"], True)
        self.assertEqual(len(state["pending"]), 1)
        pending = state["pending"][0]
        self.assertEqual(pending["code"], code)
        self.assertEqual(pending["ip"], "127.0.0.1")
        self.assertEqual(pending["userAgent"], USER_AGENT)
        self.assertEqual(pending["login"], "")
        self.assertEqual(pending["name"], "")

        # Local admin approval activates the already-issued browser cookie.
        status, body = self.admin.request(
            "POST", f"/api/access/pending/{pending['id']}/approve", {}
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body), {"ok": True})
        self.wait_for_spa(page)

        self.assertEqual(page.locator("#pairing-code").count(), 0)
        self.assertEqual(page.locator("#viewer").count(), 1)
        self.assertIs(page.evaluate("() => document.getElementById('viewer').hidden"), False)
        self.assertIn("window.__trInitialStatus", page.content(),
                      "the approved SPA must be served with the inline status payload")
        self.assertEqual(page.evaluate("() => location.hash"), f"#cert={sha}")
        for request_url in requests:
            self.assertNotIn("#", request_url)
            self.assertNotIn("cert=", request_url)

        # The approved browser authenticates the Direct API but not host admin.
        fetch_status = self.browser_fetch(page, "/api/status")
        self.assertEqual(fetch_status["status"], 200, fetch_status["text"][:500])
        document = json.loads(fetch_status["text"])
        self.assertIs(document["localSettings"], False)
        self.assertIs(document["direct"]["approvalRequired"], True)
        self.assertEqual(self.browser_fetch(page, "/api/access")["status"], 403)
        self.assertEqual(self.browser_fetch(page, "/api/tls")["status"], 403)

        # Reload keeps the approved SPA and the same cookie.
        page.reload(wait_until="domcontentloaded", timeout=30000)
        self.wait_for_spa(page)
        self.assertEqual(page.locator("#pairing-code").count(), 0)
        cookies_after = {cookie["name"]: cookie for cookie in context.cookies(direct_origin)}
        self.assertEqual(cookies_after["tr_device"]["value"], token)
        self.assertNotIn("tr_direct", cookies_after)

    def test_preissued_device_cookie_loads_spa_without_waiting(self):
        direct_origin, sha = self.enable_direct()
        status, body = self.admin.request(
            "POST", "/api/access/devices",
            {"label": "Browser E2E unattended", "unattended": True},
        )
        self.assertEqual(status, 201, body)
        created = json.loads(body)
        raw = created["cookie"]["value"]
        self.assertRegex(raw, TOKEN_RE)
        self.assertEqual(created["cookie"]["name"], "tr_device")

        context = self.new_context()
        context.add_cookies([{
            "name": "tr_device",
            "value": raw,
            "url": direct_origin + "/",
            "httpOnly": True,
            "secure": True,
            "sameSite": "Lax",
            "expires": time.time() + 31536000,
        }])
        page = context.new_page()
        response = page.goto(f"{direct_origin}/#cert={sha}",
                             wait_until="domcontentloaded", timeout=30000)
        self.assertIsNotNone(response, "no response for the Direct SPA")
        self.assertEqual(response.status, 200)
        self.assertEqual(page.locator("#pairing-code").count(), 0,
                         "a pre-issued cookie must skip the waiting page")
        self.wait_for_spa(page)
        self.assertIn("window.__trInitialStatus", page.content())
        self.assertEqual(self.browser_fetch(page, "/api/status")["status"], 200)
        self.assertEqual(self.browser_fetch(page, "/api/access")["status"], 403)

        cookies = {cookie["name"]: cookie for cookie in context.cookies(direct_origin)}
        self.assertEqual(set(cookies), {"tr_device"})
        self.assertEqual(cookies["tr_device"]["value"], raw)
        state = self.admin.get_json("/api/access")
        self.assertEqual(state["pending"], [])
        self.assertEqual(len(state["devices"]), 1)
        self.assertIs(state["devices"][0]["unattended"], True)

    def test_legacy_token_surfaces_do_not_authenticate(self):
        direct_origin, sha = self.enable_direct()
        context = self.new_context()
        page = context.new_page()
        response = page.goto(
            f"{direct_origin}/?token={LEGACY_TOKEN}#cert={sha}",
            wait_until="domcontentloaded",
            timeout=30000,
        )
        self.assertEqual(response.status, 200)
        self.assertEqual(page.locator("h1").inner_text(), "Device approval required")
        self.assertEqual(page.locator("#viewer").count(), 0,
                         "a legacy query token must not authenticate the browser")
        cookies = {cookie["name"]: cookie for cookie in context.cookies(direct_origin)}
        self.assertIn("tr_device", cookies)
        self.assertNotIn("tr_direct", cookies)
        issued = cookies["tr_device"]["value"]

        for legacy_path in ("/T/" + LEGACY_TOKEN, "/t/" + LEGACY_TOKEN):
            response = page.goto(direct_origin + legacy_path,
                                 wait_until="domcontentloaded", timeout=30000)
            self.assertEqual(response.status, 200, legacy_path)
            self.assertIsNone(response.request.redirected_from,
                              f"{legacy_path} must not redirect")
            self.assertEqual(page.locator("h1").inner_text(),
                             "Device approval required", legacy_path)
            self.assertEqual(page.locator("#pairing-code").count(), 1, legacy_path)
            cookies = {cookie["name"]: cookie for cookie in context.cookies(direct_origin)}
            self.assertNotIn("tr_direct", cookies, legacy_path)
            self.assertEqual(cookies["tr_device"]["value"], issued, legacy_path)

        auth = self.browser_fetch(page, "/api/auth", method="POST",
                                  body={"token": LEGACY_TOKEN})
        self.assertIn(auth["status"], (401, 404), auth)
        self.assertNotIn("tr_direct",
                         {cookie["name"] for cookie in context.cookies(direct_origin)})
        self.assertEqual(self.admin.get_json("/api/access")["devices"], [],
                         "legacy token paths must not create approved devices")

        # A browser sending the retired tr_direct cookie still never authenticates.
        legacy = self.new_context()
        legacy.add_cookies([{
            "name": "tr_direct",
            "value": LEGACY_TOKEN,
            "url": direct_origin + "/",
        }])
        legacy_page = legacy.new_page()
        response = legacy_page.goto(
            f"{direct_origin}/?token={LEGACY_TOKEN}",
            wait_until="domcontentloaded",
            timeout=30000,
        )
        self.assertEqual(response.status, 200)
        self.assertEqual(legacy_page.locator("h1").inner_text(), "Device approval required")
        self.assertEqual(legacy_page.locator("#viewer").count(), 0)
        legacy_cookies = {cookie["name"]: cookie for cookie in legacy.cookies(direct_origin)}
        self.assertEqual(legacy_cookies["tr_direct"]["value"], LEGACY_TOKEN,
                         "the browser must actually send the legacy cookie")
        status = self.browser_fetch(legacy_page, "/api/status")
        self.assertEqual(status["status"], 401, status["text"][:500])
        self.assertIs(json.loads(status["text"]).get("approvalRequired"), True)

    def test_retired_enroll_paths_follow_normal_gate(self):
        direct_origin, _ = self.enable_direct()
        context = self.new_context()
        page = context.new_page()

        # `/enroll` is no longer a special page: an unapproved browser that
        # navigates to it gets the normal waiting page and pending request.
        response = page.goto(f"{direct_origin}/enroll",
                             wait_until="domcontentloaded", timeout=30000)
        self.assertIsNotNone(response, "no response for /enroll on Direct")
        self.assertEqual(response.status, 200)
        self.assertEqual(page.title(), "TailRemote - Device approval")
        self.assertEqual(page.locator("h1").inner_text(), "Device approval required")
        self.assertEqual(page.locator("#enroll-form").count(), 0)
        self.assertEqual(page.locator("#enroll-go").count(), 0)
        self.assertEqual(page.locator("#enroll-verifier").count(), 0)
        self.assertEqual(page.locator("#enroll-id").count(), 0)
        self.assertNotIn("Use this browser", page.locator("body").inner_text())
        code = page.locator("#pairing-code").inner_text().strip()
        self.assertRegex(code, PAIRING_CODE_RE)

        state = self.admin.get_json("/api/access")
        self.assertNotIn("selfEnroll", state)
        self.assertEqual(len(state["pending"]), 1)
        pending = state["pending"][0]
        self.assertEqual(pending["code"], code)

        # The retired self-enroll admin routes are ordinary unmatched paths.
        for path in ("/api/access/self-enroll/start", "/api/access/self-enroll/cancel"):
            status, body = self.admin.request("POST", path, {})
            self.assertEqual(status, 404, (path, body[:200]))

        # Local approval activates the cookie; the approved `/enroll` path then
        # falls through normal routing with no enrollment page or form.
        status, body = self.admin.request(
            "POST", f"/api/access/pending/{pending['id']}/approve", {}
        )
        self.assertEqual(status, 200, body)

        # Chromium reports an empty-body 404 through `page.goto` as
        # ERR_HTTP_RESPONSE_CODE_FAILURE instead of returning a Response, so
        # check the approved `/enroll` path with an authenticated in-page fetch
        # from another page in the same (cookie-sharing) context. A fresh page
        # also avoids the waiting page's approval poll reloading `/enroll`
        # while this page is being asserted on.
        approved_page = context.new_page()
        response = approved_page.goto(f"{direct_origin}/",
                                      wait_until="domcontentloaded", timeout=30000)
        self.assertIsNotNone(response, "no response for the approved Direct root")
        self.assertEqual(response.status, 200)
        self.wait_for_spa(approved_page)
        self.assertEqual(approved_page.locator("#enroll-form").count(), 0)
        self.assertEqual(approved_page.locator("#enroll-go").count(), 0)
        self.assertNotIn("Use this browser", approved_page.locator("body").inner_text())

        # The approved `/enroll` path falls through normal routing (404) with
        # no enrollment page or form.
        enroll = self.browser_fetch(approved_page, "/enroll")
        self.assertEqual(enroll["status"], 404, enroll["text"][:500])
        self.assertNotIn("enroll-form", enroll["text"])
        self.assertNotIn("enroll-go", enroll["text"])
        self.assertNotIn("Use this browser", enroll["text"])
        self.assertNotIn("Enrollment is only available on this host.", enroll["text"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
