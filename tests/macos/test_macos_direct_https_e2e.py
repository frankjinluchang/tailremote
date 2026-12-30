#!/usr/bin/env python3
"""Direct HTTPS + browser approval end-to-end test for the macOS host stack.

This runs the real macOS debug executable's headless host mode. It exercises
the native TLS listener, certificate pinning metadata, the approval-only
browser gate, the durable tr_device cookie, local-key admin isolation, and
retired shared-token rejection without requiring a WindowServer GUI session.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import stat
import sys
import unittest
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

from macos_headless_harness import (  # noqa: E402
    HeadlessHost,
    SPA_MARKER,
    set_cookie_token,
)

LEGACY_TOKEN = "0123456789abcdef" * 4


class MacOSDirectHTTPSAndApprovalE2ETests(unittest.TestCase):
    def test_waiting_page_local_approve_tr_device_cookie_and_spa(self) -> None:
        with HeadlessHost() as host:
            enabled = host.run_ok(
                ["direct", "on", "--port", str(host.direct_port)], "direct on"
            )
            host.check(
                f"Direct:   enabled (port {host.direct_port})" in enabled.stdout,
                "direct on did not report the configured port",
            )
            cert_der, cert_sha, cert_code, cert_display = host.cert_facts()
            host.check(f"SHA-256 {cert_display}" in enabled.stdout,
                       "direct on did not print the SHA-256 display")
            host.check(f"code {cert_code}" in enabled.stdout,
                       "direct on did not print the compare code")
            host.check(stat.S_IMODE(host.tls_dir.stat().st_mode) == 0o700,
                       "TLS directory must be 0700")
            for name in ("cert.der", "key.x963", "meta.json"):
                path = host.tls_dir / name
                host.check(path.is_file(), f"missing TLS file {name}")
                host.check(stat.S_IMODE(path.stat().st_mode) == 0o600,
                           f"TLS file {name} must be 0600")
            metadata = json.loads((host.tls_dir / "meta.json").read_text(encoding="utf-8"))
            host.check(metadata.get("device_id"), "TLS meta.json missing device_id")
            host.check(metadata.get("san_hash"), "TLS meta.json missing san_hash")
            host.check(set(metadata) == {"device_id", "san_hash", "not_after"},
                       f"unexpected TLS metadata fields: {sorted(metadata)}")

            peer_der = host.peer_cert_der(host.direct_port)
            host.check(peer_der == cert_der, "TLS listener presents a different certificate")
            host.check(hashlib.sha256(peer_der).hexdigest() == cert_sha,
                       "TLS peer fingerprint mismatch")
            host.plaintext_rejected(host.direct_port)

            local_status_code, local_status_headers, local_status_body = host.local_request(
                "GET", "/api/status"
            )
            host.check(local_status_code == 200,
                       f"local /api/status returned {local_status_code}")
            host.check(local_status_headers.get("cache-control") == "no-store",
                       "local status must be no-store")
            local_status = json.loads(local_status_body)
            direct = local_status.get("direct")
            host.check(isinstance(direct, dict), "local status lacks direct object")
            host.check(direct.get("enabled") is True, "direct.enabled must be true")
            host.check(direct.get("listening") is True, "direct.listening must be true")
            host.check(direct.get("port") == host.direct_port, "direct.port mismatch")
            host.check(direct.get("approvalRequired") is True,
                       "direct.approvalRequired must be true")
            host.check("token" not in direct, "direct status must not contain a token field")
            direct_tls = direct.get("tls")
            host.check(isinstance(direct_tls, dict), "direct status lacks tls object")
            host.check(direct_tls.get("transport") == "https-direct",
                       "direct tls transport mismatch")
            host.check(direct_tls.get("certSha256") == cert_sha,
                       "direct tls.certSha256 mismatch")
            host.check(direct_tls.get("sha256Display") == cert_display,
                       "direct tls.sha256Display mismatch")
            host.check(direct_tls.get("shortCode") == cert_code,
                       "direct tls.shortCode mismatch")
            host.check("certPem" not in direct_tls and "certPath" not in direct_tls,
                       "status tls metadata leaked PEM/path")

            direct_urls = direct.get("urls")
            host.check(isinstance(direct_urls, list) and direct_urls,
                       "local status must list Direct URLs")
            addresses = direct.get("addresses")
            host.check(isinstance(addresses, list) and addresses,
                       "local status must list Direct addresses")
            for url in list(direct_urls) + [item.get("url", "") for item in addresses]:
                parsed = urlsplit(url)
                host.check(parsed.scheme == "https", f"Direct URL is not HTTPS: {url}")
                host.check(parsed.fragment == f"cert={cert_sha}",
                           f"Direct URL fingerprint mismatch: {url}")
                host.check(parsed.query == "", f"Direct URL contains a query token: {url}")
                host.check(parsed.username is None and parsed.password is None,
                           f"Direct URL contains userinfo: {url}")
                host.check("token" not in url.lower(), f"Direct URL mentions a token: {url}")

            tls_code, tls_headers, tls_body = host.local_request("GET", "/api/tls")
            host.check(tls_code == 200, f"local /api/tls returned {tls_code}")
            host.check(tls_headers.get("cache-control") == "no-store", "/api/tls must be no-store")
            tls_payload = json.loads(tls_body)
            host.check(tls_payload.get("certPath") == str(host.cert_path),
                       "/api/tls certPath mismatch")
            cert_pem = tls_payload.get("certPem")
            host.check(isinstance(cert_pem, str) and cert_pem.startswith("-----BEGIN CERTIFICATE-----"),
                       "/api/tls certPem missing")
            host.check(tls_payload.get("tls", {}).get("certSha256") == cert_sha,
                       "/api/tls certSha256 mismatch")

            # Retired shared-token surfaces must not authenticate.
            for path in (f"/T/{LEGACY_TOKEN}", f"/t/{LEGACY_TOKEN}"):
                status, headers, body = host.https_request(
                    host.direct_port,
                    "GET",
                    path,
                    headers={"User-Agent": "Legacy Probe/1.0"},
                )
                host.check(status in (401, 403, 404),
                           f"legacy path {path} returned {status}")
                host.check(SPA_MARKER.encode() not in body,
                           f"legacy path {path} reached the SPA")
                set_cookie = headers.get("set-cookie", "")
                host.check("tr_auth=" not in set_cookie and "tr_direct=" not in set_cookie,
                           f"legacy path {path} issued a retired cookie")
                host.check(LEGACY_TOKEN not in body.decode("utf-8", errors="replace"),
                           f"legacy path {path} echoed the token")

            auth_status, auth_headers, auth_body = host.https_request(
                host.direct_port,
                "POST",
                "/api/auth",
                headers={
                    "Origin": f"https://127.0.0.1:{host.direct_port}",
                    "Content-Type": "application/json",
                },
                body=json.dumps({"token": LEGACY_TOKEN}),
            )
            host.check(auth_status in (401, 403, 404),
                       f"POST /api/auth returned {auth_status}")
            host.check(SPA_MARKER.encode() not in auth_body, "POST /api/auth returned the SPA")
            host.check("tr_auth=" not in auth_headers.get("set-cookie", ""),
                       "POST /api/auth issued tr_auth")
            host.check("tr_direct=" not in auth_headers.get("set-cookie", ""),
                       "POST /api/auth issued tr_direct")
            host.check(LEGACY_TOKEN not in auth_body.decode("utf-8", errors="replace"),
                       "POST /api/auth echoed the legacy token")

            # Old ?token= links are treated like any unapproved navigation.
            wait_status, wait_headers, wait_body = host.https_request(
                host.direct_port,
                "GET",
                f"/?token={LEGACY_TOKEN}",
                headers={"Accept": "text/html", "User-Agent": "Mac E2E Browser/1.0"},
            )
            host.check(wait_status == 200, f"waiting page returned {wait_status}")
            wait_html = wait_body.decode("utf-8", errors="replace")
            host.check("Device approval required" in wait_html, "waiting page heading missing")
            host.check('id="pairing-code"' in wait_html, "waiting page pairing code missing")
            host.check(SPA_MARKER not in wait_html, "unapproved navigation reached the SPA")
            host.check(LEGACY_TOKEN not in wait_html, "waiting page echoed the legacy token")
            host.check("tr_auth=" not in wait_headers.get("set-cookie", "")
                       and "tr_direct=" not in wait_headers.get("set-cookie", ""),
                       "waiting page issued a retired cookie")
            cookie_header = wait_headers.get("set-cookie", "")
            token = set_cookie_token(cookie_header)
            host.check(token != LEGACY_TOKEN, "waiting page reused the retired token")
            host.check(token not in wait_html, "waiting page leaked the tr_device token")
            code_match = re.search(r'id="pairing-code">([^<]+)<', wait_html)
            host.check(code_match is not None, "could not parse the pairing code")
            code = code_match.group(1)
            host.check(re.fullmatch(r"[A-Z]{6}", code) is not None,
                       f"unexpected pairing code format: {code!r}")

            cookie = f"tr_device={token}"
            pending_claim_status, pending_claim_headers, pending_claim_body = host.https_request(
                host.direct_port,
                "GET",
                "/api/access/claim",
                headers={"Cookie": cookie},
            )
            host.check(pending_claim_status == 200,
                       f"pending claim returned {pending_claim_status}")
            pending_claim = json.loads(pending_claim_body)
            host.check(pending_claim.get("state") == "pending", "claim state must be pending")
            host.check(pending_claim.get("code") == code, "claim code mismatch")
            host.check("set-cookie" not in pending_claim_headers,
                       "pending claim must not reissue the cookie")

            missing_claim_status, _, missing_claim_body = host.https_request(
                host.direct_port, "GET", "/api/access/claim"
            )
            host.check(missing_claim_status == 404,
                       f"cookie-less claim returned {missing_claim_status}")
            host.check(json.loads(missing_claim_body).get("state") == "missing",
                       "cookie-less claim state mismatch")

            for label, headers in (
                ("no cookie", {}),
                ("pending cookie", {"Cookie": cookie}),
            ):
                status, response_headers, body = host.https_request(
                    host.direct_port, "GET", "/api/status", headers=headers
                )
                host.check(status == 401, f"unapproved /api/status ({label}) returned {status}")
                payload = json.loads(body)
                host.check(payload.get("authRequired") is True,
                           f"unapproved /api/status ({label}) lacks authRequired")
                host.check(payload.get("approvalRequired") is True,
                           f"unapproved /api/status ({label}) lacks approvalRequired")
                host.check("set-cookie" not in response_headers,
                           f"unapproved /api/status ({label}) set a cookie")

            # Retired enrollment routes are ordinary paths: the normal Direct
            # gate applies and no enrollment state is created.
            for path in ("/enroll", "/api/enroll/arm", "/api/enroll/exchange"):
                status, response_headers, body = host.https_request(
                    host.direct_port, "GET", path, headers={"Cookie": cookie}
                )
                host.check(status == 401, f"retired route {path} on Direct returned {status}")
                payload = json.loads(body)
                host.check(payload.get("error") == "Device approval required.",
                           f"retired route {path} on Direct returned the wrong error")
                host.check(payload.get("approvalRequired") is True,
                           f"retired route {path} on Direct lacks approvalRequired")
                host.check(SPA_MARKER.encode() not in body,
                           f"retired route {path} returned the SPA")
                host.check("set-cookie" not in response_headers,
                           f"retired route {path} set a cookie")

            # Local-key approvals resolve the 6-letter display code case-insensitively.
            pending = json.loads(
                host.run_ok(["access", "pending", "--json"], "access pending").stdout
            )["pending"]
            host.check(len(pending) == 1, "access pending must show one request")
            host.check(pending[0].get("code") == code, "access pending code mismatch")
            host.check(pending[0].get("userAgent") == "Mac E2E Browser/1.0",
                       "access pending userAgent mismatch")
            host.check(token not in json.dumps(pending), "access pending leaked the raw token")

            approved = host.run_ok(
                ["access", "approve", code.lower()], "access approve by lowercase code"
            )
            host.check("Approved device." in approved.stdout, "approve output mismatch")
            host.check(token not in approved.stdout and token not in approved.stderr,
                       "access approve leaked the raw token")

            approved_claim_status, _, approved_claim_body = host.https_request(
                host.direct_port,
                "GET",
                "/api/access/claim",
                headers={"Cookie": cookie},
            )
            host.check(approved_claim_status == 200,
                       f"approved claim returned {approved_claim_status}")
            host.check(json.loads(approved_claim_body).get("state") == "approved",
                       "claim state after approval must be approved")

            spa_status, spa_headers, spa_body = host.https_request(
                host.direct_port,
                "GET",
                "/",
                headers={"Accept": "text/html", "Cookie": cookie},
            )
            host.check(spa_status == 200, f"approved root returned {spa_status}")
            spa_html = spa_body.decode("utf-8", errors="replace")
            host.check(SPA_MARKER in spa_html, "approved browser did not receive the SPA")
            host.check("Device approval required" not in spa_html,
                       "approved browser still saw the waiting page")
            host.check(token not in spa_html, "approved SPA leaked the raw tr_device token")
            host.check(LEGACY_TOKEN not in spa_html, "approved SPA leaked the legacy token")
            host.check(f"#cert={cert_sha}" in spa_html,
                       "approved SPA did not receive the #cert-pinned Direct URL")
            host.check("set-cookie" not in spa_headers, "approved root unexpectedly set a cookie")

            direct_status_code, _, direct_status_body = host.https_request(
                host.direct_port,
                "GET",
                "/api/status",
                headers={"Cookie": cookie},
            )
            host.check(direct_status_code == 200,
                       f"approved direct /api/status returned {direct_status_code}")
            direct_status = json.loads(direct_status_body)
            host.check(direct_status.get("sameDevice") is False,
                       "direct browser request must not be same-device")
            host.check(direct_status.get("tls", {}).get("certSha256") == cert_sha,
                       "approved direct status certSha256 mismatch")
            host.check(direct_status.get("tls", {}).get("transport") == "https-direct",
                       "approved direct status transport mismatch")
            host.check(direct_status.get("direct", {}).get("approvalRequired") is True,
                       "approved direct status approvalRequired mismatch")
            host.check("certPem" not in direct_status_body.decode("utf-8", errors="replace")
                       and "certPath" not in direct_status_body.decode("utf-8", errors="replace"),
                       "public direct status leaked certificate PEM/path")
            host.check("tr_device=" not in direct_status_body.decode("utf-8", errors="replace"),
                       "public direct status leaked a cookie")
            host.check(token not in direct_status_body.decode("utf-8", errors="replace"),
                       "public direct status leaked the raw token")
            host.check(LEGACY_TOKEN not in direct_status_body.decode("utf-8", errors="replace"),
                       "public direct status leaked the legacy token")

            devices = json.loads(
                host.run_ok(["access", "devices", "--json"], "access devices").stdout
            )["devices"]
            host.check(len(devices) == 1, "expected one approved device")
            device = devices[0]
            host.check(re.fullmatch(r"[0-9a-f]{32}", device.get("id", "")) is not None,
                       "approved device id must be 32 lowercase hex")
            host.check(device.get("unattended") is False, "browser device must not be unattended")
            host.check(device.get("ip") == "127.0.0.1", "approved device IP mismatch")
            host.check(device.get("userAgent") == "Mac E2E Browser/1.0",
                       "approved device userAgent mismatch")
            host.check(token not in json.dumps(devices), "access devices leaked the raw token")

            # Even an approved Direct browser cannot call local-only admin routes.
            for path in ("/api/access", "/api/tls"):
                status, _, body = host.https_request(
                    host.direct_port, "GET", path, headers={"Cookie": cookie}
                )
                host.check(status == 403,
                           f"admin route {path} on Direct returned {status}, expected 403")
                host.check(json.loads(body).get("error") == "Local access required.",
                           f"admin route {path} on Direct returned the wrong error")
            rotate_status, _, rotate_body = host.https_request(
                host.direct_port,
                "POST",
                "/api/tls/rotate",
                headers={"Cookie": cookie},
                origin=f"https://127.0.0.1:{host.direct_port}",
            )
            host.check(rotate_status == 403,
                       f"POST /api/tls/rotate on Direct returned {rotate_status}, expected 403")
            host.check(json.loads(rotate_body).get("error") == "Local access required.",
                       "POST /api/tls/rotate on Direct returned the wrong error")
            direct_post_status, _, direct_post_body = host.https_request(
                host.direct_port,
                "POST",
                "/api/direct",
                headers={"Cookie": cookie},
                origin=f"https://127.0.0.1:{host.direct_port}",
                content_type="application/json",
                body=json.dumps({"enabled": False}),
            )
            host.check(direct_post_status == 403,
                       f"POST /api/direct on Direct returned {direct_post_status}, expected 403")
            host.check(json.loads(direct_post_body).get("error") == "Local access required.",
                       "POST /api/direct on Direct returned the wrong error")

            # The approved device gets no special enrollment handling; retired
            # paths are ordinary 404s like any other unknown path.
            enroll_status, _, enroll_body = host.https_request(
                host.direct_port, "GET", "/enroll", headers={"Cookie": cookie}
            )
            host.check(enroll_status == 404,
                       f"approved /enroll on Direct returned {enroll_status}, expected 404")
            host.check("Device approval required" not in enroll_body.decode("utf-8", errors="replace"),
                       "approved /enroll on Direct returned approval JSON")
            for path in (f"/T/{LEGACY_TOKEN}", f"/t/{LEGACY_TOKEN}"):
                status, headers, body = host.https_request(
                    host.direct_port,
                    "GET",
                    path,
                    headers={"Accept": "text/html", "Cookie": cookie},
                )
                host.check(status == 404,
                           f"approved legacy path {path} returned {status}, expected 404")
                host.check(SPA_MARKER.encode() not in body,
                           f"approved legacy path {path} reached the SPA")
                host.check(LEGACY_TOKEN not in body.decode("utf-8", errors="replace"),
                           f"approved legacy path {path} echoed the legacy token")
                host.check("tr_auth=" not in headers.get("set-cookie", ""),
                           f"approved legacy path {path} issued tr_auth")
                host.check("tr_direct=" not in headers.get("set-cookie", ""),
                           f"approved legacy path {path} issued tr_direct")

            # Existing approved cookies survive a certificate rotation without
            # adding any new cookie/session state.
            rotated = host.run_ok(["tls", "rotate"], "tls rotate")
            host.check("Rotated Direct HTTPS certificate." in rotated.stdout,
                       "tls rotate output mismatch")
            new_der, new_sha, _, _ = host.cert_facts()
            host.check(new_sha != cert_sha, "rotation did not change the certificate")
            host.check(host.peer_cert_der(host.direct_port) == new_der,
                       "Direct listener did not adopt the rotated certificate")
            post_rotate_status, _, post_rotate_body = host.https_request(
                host.direct_port,
                "GET",
                "/api/status",
                headers={"Cookie": cookie},
            )
            host.check(post_rotate_status == 200,
                       f"post-rotation /api/status returned {post_rotate_status}")
            host.check(json.loads(post_rotate_body).get("tls", {}).get("certSha256") == new_sha,
                       "post-rotation status hash mismatch")
            host.check(token not in post_rotate_body.decode("utf-8", errors="replace"),
                       "post-rotation status leaked the raw token")
            post_rotate_root_status, _, post_rotate_root_body = host.https_request(
                host.direct_port,
                "GET",
                "/",
                headers={"Accept": "text/html", "Cookie": cookie},
            )
            host.check(post_rotate_root_status == 200,
                       f"post-rotation root returned {post_rotate_root_status}")
            post_rotate_root = post_rotate_root_body.decode("utf-8", errors="replace")
            host.check(SPA_MARKER in post_rotate_root,
                       "approved cookie did not survive certificate rotation")
            host.check(f"#cert={new_sha}" in post_rotate_root,
                       "post-rotation SPA did not receive the new #cert URL")


if __name__ == "__main__":
    unittest.main()
