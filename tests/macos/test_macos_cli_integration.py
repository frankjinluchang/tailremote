#!/usr/bin/env python3
"""Real-binary integration coverage for the macOS CLI, local admin API, and TLS."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from macos_headless_harness import (  # noqa: E402
    HeadlessHost,
    SPA_MARKER,
    read_cookie_file,
    set_cookie_token,
)


class MacOSCLIIntegrationTests(unittest.TestCase):
    def test_access_cli_approval_denial_revocation_and_unattended_device(self) -> None:
        with HeadlessHost() as host:
            listed = json.loads(host.run_ok(["access", "list", "--json"], "access list --json").stdout)
            host.check(listed.get("enabled") is True, "access list must report enabled:true")
            host.check(listed.get("pending") == [], "initial pending list must be empty")
            host.check(listed.get("devices") == [], "initial device list must be empty")
            selfEnroll = listed.get("selfEnroll")
            host.check(isinstance(selfEnroll, dict) and selfEnroll.get("active") is False,
                       "initial self-enroll state must be inactive")
            host.check(selfEnroll.get("expiresAt") == 0, "inactive self-enroll expiresAt must be 0")

            pending_empty = json.loads(
                host.run_ok(["access", "pending", "--json"], "access pending --json").stdout
            )
            host.check(pending_empty == {"pending": []}, "pending --json must wrap an empty list")
            devices_empty = json.loads(
                host.run_ok(["access", "devices", "--json"], "access devices --json").stdout
            )
            host.check(devices_empty == {"devices": []}, "devices --json must wrap an empty list")
            human_empty = host.run_ok(["access", "list"], "access list").stdout
            host.check("Pending requests: none" in human_empty, "human access list must show no pending requests")
            host.check("Approved devices: none" in human_empty, "human access list must show no approved devices")

            enabled = host.run_ok(
                ["direct", "on", "--port", str(host.direct_port)], "direct on"
            )
            host.check(
                f"Direct:   enabled (port {host.direct_port})" in enabled.stdout,
                "direct on did not report the configured port",
            )
            cert_der, cert_sha, cert_code, cert_display = host.cert_facts()
            host.check(
                f"SHA-256 {cert_display}" in enabled.stdout,
                "direct on did not print the certificate fingerprint",
            )
            host.check(cert_code in enabled.stdout, "direct on did not print the compare code")

            status_code, status_headers, status_body = host.local_request("GET", "/api/status")
            host.check(status_code == 200, f"local /api/status returned {status_code}")
            host.check(status_headers.get("cache-control") == "no-store", "status must be no-store")
            local_status = json.loads(status_body)
            direct = local_status.get("direct")
            host.check(isinstance(direct, dict), "local status lacks direct payload")
            host.check(direct.get("enabled") is True and direct.get("listening") is True,
                       "Direct must be enabled and listening")
            host.check(direct.get("port") == host.direct_port, "Direct port mismatch")
            host.check(direct.get("approvalRequired") is True, "Direct approvalRequired must be true")
            host.check("token" not in direct, "Direct status must not expose a token field")
            direct_tls = direct.get("tls")
            host.check(isinstance(direct_tls, dict), "Direct status lacks tls metadata")
            host.check(direct_tls.get("certSha256") == cert_sha, "Direct tls.certSha256 mismatch")
            host.check(direct_tls.get("shortCode") == cert_code, "Direct tls.shortCode mismatch")
            direct_urls = direct.get("urls")
            host.check(isinstance(direct_urls, list) and direct_urls,
                       "Direct status must expose at least one local HTTPS URL")
            for url in direct_urls:
                host.check(url.startswith("https://"), f"Direct URL is not HTTPS: {url}")
                host.check(url.endswith(f"#cert={cert_sha}"), f"Direct URL lacks #cert fingerprint: {url}")
                host.check("token=" not in url, f"Direct URL leaked a token: {url}")
            host.check(cert_der == host.cert_path.read_bytes(), "certificate changed between reads")

            peer_der = host.peer_cert_der(host.direct_port)
            host.check(hashlib.sha256(peer_der).hexdigest() == cert_sha,
                       "TLS handshake certificate differs from cert.der")
            host.check(hashlib.sha256(peer_der).digest() == hashlib.sha256(cert_der).digest(),
                       "TLS peer certificate mismatch")
            host.plaintext_rejected(host.direct_port)

            # First unapproved browser navigation creates a single pending
            # request and a durable tr_device cookie.
            wait_status, wait_headers, wait_body = host.https_request(
                host.direct_port,
                "GET",
                "/",
                headers={"Accept": "text/html", "User-Agent": "Mac E2E Browser/1.0"},
            )
            host.check(wait_status == 200, f"waiting page returned {wait_status}")
            wait_html = wait_body.decode("utf-8", errors="replace")
            host.check("Device approval required" in wait_html, "waiting page heading missing")
            host.check('id="pairing-code"' in wait_html, "waiting page pairing code missing")
            host.check(SPA_MARKER not in wait_html, "unapproved browser received the SPA")
            host.check(wait_headers.get("content-security-policy", "").find("frame-ancestors 'none'") >= 0,
                       "waiting page lacks frame-ancestors CSP")
            host.check(wait_headers.get("cache-control") == "no-store", "waiting page must be no-store")
            cookie_header = wait_headers.get("set-cookie", "")
            token = set_cookie_token(cookie_header)
            host.check(len(token) == 64 and re.fullmatch(r"[0-9a-f]{64}", token) is not None,
                       "tr_device token must be 64 lowercase hex")
            host.check(token not in wait_html, "waiting page leaked the raw tr_device token")
            code_match = re.search(r'id="pairing-code">([^<]+)<', wait_html)
            host.check(code_match is not None, "could not parse the pairing code")
            code = code_match.group(1)

            claim_pending_status, claim_pending_headers, claim_pending_body = host.https_request(
                host.direct_port,
                "GET",
                "/api/access/claim",
                headers={"Cookie": f"tr_device={token}"},
            )
            host.check(claim_pending_status == 200, f"pending claim returned {claim_pending_status}")
            claim_pending = json.loads(claim_pending_body)
            host.check(claim_pending.get("state") == "pending", "claim state must be pending")
            host.check(claim_pending.get("code") == code, "claim code mismatch")
            host.check(isinstance(claim_pending.get("expiresAt"), int) and claim_pending["expiresAt"] > 0,
                       "claim expiresAt missing")
            host.check("set-cookie" not in claim_pending_headers, "pending claim must not reset the cookie")

            claim_missing_status, _, claim_missing_body = host.https_request(
                host.direct_port, "GET", "/api/access/claim"
            )
            host.check(claim_missing_status == 404, f"cookie-less claim returned {claim_missing_status}")
            host.check(json.loads(claim_missing_body).get("state") == "missing", "cookie-less claim state mismatch")

            for label, headers in (
                ("no cookie", {}),
                ("pending cookie", {"Cookie": f"tr_device={token}"}),
            ):
                status, response_headers, body = host.https_request(
                    host.direct_port, "GET", "/api/status", headers=headers
                )
                host.check(status == 401, f"unapproved /api/status ({label}) returned {status}")
                payload = json.loads(body)
                host.check(payload.get("approvalRequired") is True,
                           f"unapproved /api/status ({label}) lacks approvalRequired")
                host.check(payload.get("authRequired") is True,
                           f"unapproved /api/status ({label}) lacks authRequired")
                host.check("set-cookie" not in response_headers,
                           f"unapproved /api/status ({label}) should not set a cookie")

            pending_json = json.loads(
                host.run_ok(["access", "pending", "--json"], "access pending").stdout
            )
            pending_items = pending_json.get("pending")
            host.check(isinstance(pending_items, list) and len(pending_items) == 1,
                       "access pending must show one request")
            pending_item = pending_items[0]
            host.check(re.fullmatch(r"[0-9a-f]{32}", pending_item.get("id", "")) is not None,
                       "pending id must be 32 lowercase hex")
            host.check(pending_item.get("code") == code, "pending code mismatch")
            host.check(pending_item.get("userAgent") == "Mac E2E Browser/1.0",
                       "pending userAgent mismatch")
            host.check(pending_item.get("ip") == "127.0.0.1", "pending IP mismatch")
            host.check(token not in json.dumps(pending_json), "access pending leaked the raw token")

            human_pending = host.run_ok(["access", "list"], "access list with pending").stdout
            host.check(code in human_pending, "human list must show the pairing code")
            host.check(pending_item["id"] in human_pending, "human list must show the pending id")
            host.check(token not in human_pending, "human access list leaked the raw token")

            approve_result = host.run_ok(
                ["access", "approve", code.lower()], "access approve by lowercase code"
            )
            host.check("Approved device." in approve_result.stdout, "approve output mismatch")
            host.check(token not in approve_result.stdout and token not in approve_result.stderr,
                       "access approve leaked the raw token")

            claim_approved_status, _, claim_approved_body = host.https_request(
                host.direct_port,
                "GET",
                "/api/access/claim",
                headers={"Cookie": f"tr_device={token}"},
            )
            host.check(claim_approved_status == 200, f"approved claim returned {claim_approved_status}")
            host.check(json.loads(claim_approved_body).get("state") == "approved",
                       "claim state after approval must be approved")

            root_status, root_headers, root_body = host.https_request(
                host.direct_port,
                "GET",
                "/",
                headers={"Accept": "text/html", "Cookie": f"tr_device={token}"},
            )
            host.check(root_status == 200, f"approved root returned {root_status}")
            root_html = root_body.decode("utf-8", errors="replace")
            host.check(SPA_MARKER in root_html, "approved browser did not receive the SPA")
            host.check("Device approval required" not in root_html, "approved browser still saw waiting page")
            host.check(token not in root_html, "approved SPA leaked the raw token")
            host.check("set-cookie" not in root_headers, "approved root unexpectedly set a cookie")

            devices_json = json.loads(
                host.run_ok(["access", "devices", "--json"], "access devices").stdout
            )
            device_items = devices_json.get("devices")
            host.check(isinstance(device_items, list) and len(device_items) == 1,
                       "access devices must show one approved device")
            browser_device = device_items[0]
            browser_device_id = browser_device.get("id", "")
            host.check(re.fullmatch(r"[0-9a-f]{32}", browser_device_id) is not None,
                       "approved device id must be 32 lowercase hex")
            host.check(browser_device.get("unattended") is False, "browser device must not be unattended")
            host.check(browser_device.get("ip") == "127.0.0.1", "approved device IP mismatch")
            host.check(browser_device.get("userAgent") == "Mac E2E Browser/1.0",
                       "approved device userAgent mismatch")
            host.check(browser_device.get("name") == "", "Direct browser device name must be empty")
            host.check(token not in json.dumps(devices_json), "access devices leaked the raw token")

            approved_status, _, approved_body = host.https_request(
                host.direct_port,
                "GET",
                "/api/status",
                headers={"Cookie": f"tr_device={token}"},
            )
            host.check(approved_status == 200, f"approved /api/status returned {approved_status}")
            approved_json = json.loads(approved_body)
            host.check(approved_json.get("sameDevice") is False, "direct browser must not be same-device")
            host.check(approved_json.get("tls", {}).get("certSha256") == cert_sha,
                       "approved direct status certSha256 mismatch")
            host.check("certPem" not in approved_json and "certPath" not in approved_json,
                       "public direct status leaked certificate PEM/path")
            host.check(token not in approved_body.decode("utf-8", errors="replace"),
                       "approved status leaked the raw token")

            # A second browser can be denied by pending id.
            deny_status, deny_headers, deny_body = host.https_request(
                host.direct_port,
                "GET",
                "/",
                headers={"Accept": "text/html", "User-Agent": "Mac Deny Browser/2.0"},
            )
            host.check(deny_status == 200, f"second waiting page returned {deny_status}")
            deny_html = deny_body.decode("utf-8", errors="replace")
            deny_set_cookie = deny_headers.get("set-cookie", "")
            token2 = set_cookie_token(deny_set_cookie)
            host.check(token2 != token, "second browser reused an existing device cookie")
            deny_code_match = re.search(r'id="pairing-code">([^<]+)<', deny_html)
            host.check(deny_code_match is not None, "second pairing code missing")
            deny_code = deny_code_match.group(1)
            pending_second = json.loads(
                host.run_ok(["access", "pending", "--json"], "access pending second").stdout
            )["pending"]
            host.check(len(pending_second) == 1, "second pending request missing")
            host.check(pending_second[0].get("code") == deny_code, "second pending code mismatch")
            deny_result = host.run_ok(
                ["access", "deny", pending_second[0]["id"]], "access deny by id"
            )
            host.check("Denied request." in deny_result.stdout, "deny output mismatch")

            denied_claim_status, denied_claim_headers, denied_claim_body = host.https_request(
                host.direct_port,
                "GET",
                "/api/access/claim",
                headers={"Cookie": f"tr_device={token2}"},
            )
            host.check(denied_claim_status == 200, f"denied claim returned {denied_claim_status}")
            host.check(json.loads(denied_claim_body).get("state") == "denied",
                       "claim state after deny must be denied")
            host.check("max-age=0" in denied_claim_headers.get("set-cookie", "").lower(),
                       "denied claim must clear the browser cookie")
            denied_status, _, _ = host.https_request(
                host.direct_port,
                "GET",
                "/api/status",
                headers={"Cookie": f"tr_device={token2}"},
            )
            host.check(denied_status == 401, f"denied browser /api/status returned {denied_status}")
            pending_after_deny = json.loads(
                host.run_ok(["access", "pending", "--json"], "access pending after deny").stdout
            )
            host.check(pending_after_deny.get("pending") == [], "denied request must leave the pending list")

            # Revocation removes the approved browser and invalidates its cookie.
            revoke_result = host.run_ok(
                ["access", "revoke", browser_device_id], "access revoke"
            )
            host.check("Revoked device. Closed 0 active session(s)." in revoke_result.stdout,
                       "revoke output mismatch")
            host.check(token not in revoke_result.stdout and token not in revoke_result.stderr,
                       "access revoke leaked the raw token")
            revoked_status, _, _ = host.https_request(
                host.direct_port,
                "GET",
                "/api/status",
                headers={"Cookie": f"tr_device={token}"},
            )
            host.check(revoked_status == 401, f"revoked browser /api/status returned {revoked_status}")
            devices_after_revoke = json.loads(
                host.run_ok(["access", "devices", "--json"], "access devices after revoke").stdout
            )
            host.check(devices_after_revoke.get("devices") == [],
                       "revoked browser must be removed from the device list")

            # Unattended add writes an exclusive 0600 cookie file and never
            # exposes the raw token in JSON or human output.
            cookie_path = host.root / "unattended.cookie"
            add_json_result = host.run_ok(
                [
                    "access",
                    "device",
                    "add",
                    "--label",
                    "  E2E TV  ",
                    "--unattended",
                    "--cookie-out",
                    str(cookie_path),
                    "--json",
                ],
                "access device add --json",
            )
            raw_unattended = read_cookie_file(cookie_path)
            host.check(len(raw_unattended) == 64 and re.fullmatch(r"[0-9a-f]{64}", raw_unattended) is not None,
                       "unattended token must be 64 lowercase hex")
            host.check(raw_unattended not in add_json_result.stdout
                       and raw_unattended not in add_json_result.stderr,
                       "access device add leaked the raw token")
            host.check("tr_device=" not in add_json_result.stdout
                       and "tr_device=" not in add_json_result.stderr,
                       "access device add printed a cookie line")
            add_json = json.loads(add_json_result.stdout)
            host.check(add_json.get("ok") is True, "device add JSON lacks ok:true")
            host.check(add_json.get("cookieOut") == str(cookie_path), "device add cookieOut mismatch")
            host.check("cookie" not in add_json, "device add JSON must not contain a cookie object")
            unattended_device = add_json.get("device")
            host.check(isinstance(unattended_device, dict), "device add JSON lacks device object")
            unattended_id = unattended_device.get("id", "")
            host.check(re.fullmatch(r"[0-9a-f]{32}", unattended_id) is not None,
                       "unattended device id must be 32 lowercase hex")
            host.check(unattended_device.get("name") == "E2E TV", "unattended label was not trimmed")
            host.check(unattended_device.get("unattended") is True, "unattended device flag missing")
            host.check(unattended_device.get("lastSeen") == 0, "new unattended device lastSeen must be 0")

            raw_access = host.access_path.read_text(encoding="utf-8")
            host.check(raw_unattended not in raw_access, "access.json stored the raw unattended token")
            access_object = json.loads(raw_access)
            stored_devices = [item for item in access_object.get("devices", [])
                              if item.get("id") == unattended_id]
            host.check(len(stored_devices) == 1, "unattended device missing from access.json")
            stored = stored_devices[0]
            host.check(
                stored.get("tokenHash") == hashlib.sha256(raw_unattended.encode("utf-8")).hexdigest(),
                "access.json must store the SHA-256 token hash",
            )
            host.check("token" not in stored, "access.json must not store a raw token field")
            host.check(stored.get("unattended") is True, "access.json unattended marker missing")

            unattended_cookie = f"tr_device={raw_unattended}"
            device_status, _, device_body = host.https_request(
                host.direct_port,
                "GET",
                "/api/device",
                headers={"Cookie": unattended_cookie},
            )
            host.check(device_status == 200, f"unattended /api/device returned {device_status}")
            host.check(json.loads(device_body).get("service") == "tailremote",
                       "unattended cookie did not reach /api/device")
            unattended_root_status, _, unattended_root_body = host.https_request(
                host.direct_port,
                "GET",
                "/",
                headers={"Accept": "text/html", "Cookie": unattended_cookie},
            )
            host.check(unattended_root_status == 200,
                       f"unattended GET / returned {unattended_root_status}")
            unattended_root = unattended_root_body.decode("utf-8", errors="replace")
            host.check(SPA_MARKER in unattended_root, "unattended browser did not receive the SPA")
            host.check(raw_unattended not in unattended_root, "unattended SPA leaked the raw token")

            devices_after_use = json.loads(
                host.run_ok(["access", "devices", "--json"], "access devices after unattended use").stdout
            )["devices"]
            used = [item for item in devices_after_use if item.get("id") == unattended_id]
            host.check(len(used) == 1, "unattended device missing after use")
            host.check(used[0].get("lastSeen", 0) > 0, "unattended lastSeen did not advance")
            host.check(raw_unattended not in json.dumps(devices_after_use),
                       "access devices leaked the raw unattended token")
            human_devices = host.run_ok(["access", "devices"], "access devices human").stdout
            host.check("[unattended]" in human_devices, "human devices output lacks [unattended]")
            host.check("E2E TV" in human_devices, "human devices output lacks the label")
            host.check(raw_unattended not in human_devices, "human devices leaked the raw token")

    def test_device_add_rejects_existing_symlink_dash_missing_flag_and_rolls_back(self) -> None:
        with HeadlessHost() as host:
            def device_count() -> int:
                status, _, body = host.local_request("GET", "/api/access")
                host.check(status == 200, f"GET /api/access returned {status}")
                return len(json.loads(body).get("devices", []))

            host.check(device_count() == 0, "host should start with no devices")

            existing = host.root / "existing.cookie"
            existing.write_text("preserve me\n", encoding="utf-8")
            os.chmod(existing, 0o600)
            before = (existing.read_bytes(), stat.S_IMODE(existing.stat().st_mode))
            refused_existing = host.run_fail(
                [
                    "access",
                    "device",
                    "add",
                    "--label",
                    "Refuse Existing",
                    "--unattended",
                    "--cookie-out",
                    str(existing),
                ],
                "device add with existing cookie path",
            )
            host.check("Could not create cookie file" in refused_existing.stderr,
                       "existing cookie path error missing")
            host.check("must not already exist or be a symlink" in refused_existing.stderr,
                       "existing cookie path guidance missing")
            host.check((existing.read_bytes(), stat.S_IMODE(existing.stat().st_mode)) == before,
                       "existing cookie path was modified by refusal")
            host.check(refused_existing.stdout == "", "failed existing-path add wrote to stdout")
            host.check(device_count() == 0, "refused existing-path add created a device")

            target = host.root / "symlink-target.txt"
            target.write_text("target stays\n", encoding="utf-8")
            os.chmod(target, 0o600)
            target_before = (target.read_bytes(), stat.S_IMODE(target.stat().st_mode))
            link = host.root / "cookie-link"
            os.symlink(target, link)
            refused_symlink = host.run_fail(
                [
                    "access",
                    "device",
                    "add",
                    "--label",
                    "Refuse Symlink",
                    "--unattended",
                    "--cookie-out",
                    str(link),
                ],
                "device add with symlink cookie path",
            )
            host.check("Could not create cookie file" in refused_symlink.stderr,
                       "symlink cookie path error missing")
            host.check("must not already exist or be a symlink" in refused_symlink.stderr,
                       "symlink cookie path guidance missing")
            host.check(link.is_symlink(), "refusal replaced or removed the symlink")
            host.check(os.readlink(link) == str(target), "symlink target changed")
            host.check((target.read_bytes(), stat.S_IMODE(target.stat().st_mode)) == target_before,
                       "symlink target was modified by refusal")
            host.check(device_count() == 0, "refused symlink add created a device")

            refused_dash = host.run_fail(
                [
                    "access",
                    "device",
                    "add",
                    "--label",
                    "Refuse Stdout",
                    "--unattended",
                    "--cookie-out",
                    "-",
                ],
                "device add with - cookie path",
            )
            host.check("stdout is not supported" in refused_dash.stderr,
                       "cookie-out - rejection message missing")
            host.check(not (host.root / "-").exists(), "cookie-out - created a file named -")
            host.check(device_count() == 0, "cookie-out - created a device")

            missing_flag_path = host.root / "missing-unattended.cookie"
            refused_missing = host.run_fail(
                [
                    "access",
                    "device",
                    "add",
                    "--label",
                    "Missing Flag",
                    "--cookie-out",
                    str(missing_flag_path),
                ],
                "device add without --unattended",
            )
            host.check("requires --unattended" in refused_missing.stderr,
                       "missing --unattended error missing")
            host.check(not missing_flag_path.exists(), "missing --unattended created a cookie file")
            host.check(device_count() == 0, "missing --unattended created a device")

            # With the host gone, the CLI creates the exclusive cookie file
            # before the request and must remove it again on failure.
            host.stop_host()
            rollback_path = host.root / "rollback.cookie"
            failed = host.run_fail(
                [
                    "access",
                    "device",
                    "add",
                    "--label",
                    "Rollback",
                    "--unattended",
                    "--cookie-out",
                    str(rollback_path),
                ],
                "device add while host is stopped",
            )
            host.check(
                "TailRemote is not running" in failed.stderr or "Could not reach" in failed.stderr,
                f"unexpected stopped-host error: {failed.stderr!r}",
            )
            host.check(not rollback_path.exists(), "failed device add left the cookie file behind")

    def test_access_enroll_requires_tailscale_and_cancel(self) -> None:
        with HeadlessHost() as host:
            start_failed = host.run_fail(["access", "enroll"], "access enroll without Serve")
            host.check("Tailscale Serve is not available." in start_failed.stderr,
                       f"unexpected enroll error: {start_failed.stderr!r}")
            host.check(start_failed.stdout == "", "failed access enroll wrote to stdout")

            canceled = host.run_ok(["access", "enroll", "--cancel"], "access enroll --cancel")
            host.check("Enrollment canceled." in canceled.stdout, "enroll cancel output mismatch")

            canceled_json = host.run_ok(
                ["access", "enroll", "--cancel", "--json"], "access enroll --cancel --json"
            )
            host.check(json.loads(canceled_json.stdout) == {"ok": True},
                       "enroll cancel JSON must be {ok:true}")

            both = host.run_fail(
                ["access", "enroll", "--cancel", "--open"],
                "access enroll --cancel --open",
            )
            host.check("Use --cancel or --open" in both.stderr, "conflicting enroll flags not rejected")

            state = json.loads(host.run_ok(["access", "list", "--json"], "access list after enroll").stdout)
            host.check(state.get("selfEnroll") == {"active": False, "expiresAt": 0},
                       "self-enrollment must remain inactive without Serve")

    def test_tls_show_export_rotate_and_status(self) -> None:
        with HeadlessHost() as host:
            status_disabled = host.run_ok(["status"], "status while Direct disabled", timeout=45)
            host.check("Direct:   disabled" in status_disabled.stdout,
                       "status must report Direct disabled")
            host.check("?token=" not in status_disabled.stdout
                       and "rotate-token" not in status_disabled.stdout,
                       "status leaked a retired token surface")

            rotate_inactive = host.run_fail(["tls", "rotate"], "tls rotate while Direct disabled")
            host.check("Direct HTTPS is not active." in rotate_inactive.stderr,
                       f"unexpected inactive rotate error: {rotate_inactive.stderr!r}")

            host.run_ok(["direct", "on", "--port", str(host.direct_port)], "direct on")
            _, old_sha, old_code, old_display = host.cert_facts()
            old_cert = host.cert_path.read_bytes()

            shown = host.run_ok(["tls", "show"], "tls show")
            host.check(f"SHA-256 {old_display}" in shown.stdout, "tls show lacks SHA-256 display")
            host.check(f"code {old_code}" in shown.stdout, "tls show lacks compare code")
            host.check(f"CertPath:    {host.cert_path}" in shown.stdout, "tls show lacks CertPath")
            host.check("Issuer:" in shown.stdout, "tls show lacks issuer")

            export_path = host.root / "exported-old.pem"
            exported = host.run_ok(["tls", "export", str(export_path)], "tls export")
            host.check(f"Saved certificate to {export_path}" in exported.stdout,
                       "tls export output missing saved path")
            host.check(stat.S_IMODE(export_path.stat().st_mode) == 0o600,
                       "tls export must create a 0600 file")
            exported_pem = export_path.read_text(encoding="utf-8")
            exported_der = ssl.PEM_cert_to_DER_cert(exported_pem)
            host.check(hashlib.sha256(exported_der).hexdigest() == old_sha,
                       "exported PEM fingerprint differs from cert.der")

            tls_status, tls_headers, tls_body = host.local_request("GET", "/api/tls")
            host.check(tls_status == 200, f"GET /api/tls returned {tls_status}")
            host.check(tls_headers.get("cache-control") == "no-store", "/api/tls must be no-store")
            tls_payload = json.loads(tls_body)
            host.check(tls_payload.get("certPath") == str(host.cert_path), "/api/tls certPath mismatch")
            host.check(tls_payload.get("certPem") == exported_pem, "/api/tls certPem differs from export")
            host.check(tls_payload.get("tls", {}).get("certSha256") == old_sha, "/api/tls hash mismatch")

            cookie_path = host.root / "tls-probe.cookie"
            add = host.run_ok(
                [
                    "access",
                    "device",
                    "add",
                    "--label",
                    "TLS Probe",
                    "--unattended",
                    "--cookie-out",
                    str(cookie_path),
                    "--json",
                ],
                "access device add for TLS probe",
            )
            probe_token = read_cookie_file(cookie_path)
            host.check(probe_token not in add.stdout and probe_token not in add.stderr,
                       "TLS probe device add leaked the raw token")
            before_status, _, before_body = host.https_request(
                host.direct_port,
                "GET",
                "/api/status",
                headers={"Cookie": f"tr_device={probe_token}"},
            )
            host.check(before_status == 200, f"pre-rotation /api/status returned {before_status}")
            host.check(json.loads(before_body).get("tls", {}).get("certSha256") == old_sha,
                       "pre-rotation status hash mismatch")

            rotated = host.run_ok(["tls", "rotate"], "tls rotate")
            host.check("Rotated Direct HTTPS certificate." in rotated.stdout,
                       "tls rotate output mismatch")
            new_der, new_sha, new_code, new_display = host.cert_facts()
            host.check(new_sha != old_sha, "tls rotate did not change the certificate")
            host.check(new_der != old_cert, "tls rotate did not replace cert.der")
            host.check(host.peer_cert_der(host.direct_port) == new_der,
                       "listener still serves the old certificate after rotation")
            host.check(new_display in rotated.stdout, "tls rotate did not print the new fingerprint")
            host.check(f"code {new_code}" in rotated.stdout, "tls rotate did not print the new code")

            after_status, _, after_body = host.https_request(
                host.direct_port,
                "GET",
                "/api/status",
                headers={"Cookie": f"tr_device={probe_token}"},
            )
            host.check(after_status == 200, f"post-rotation /api/status returned {after_status}")
            after_json = json.loads(after_body)
            host.check(after_json.get("tls", {}).get("certSha256") == new_sha,
                       "post-rotation status hash mismatch")
            host.check(probe_token not in after_body.decode("utf-8", errors="replace"),
                       "post-rotation status leaked the raw token")

            shown_new = host.run_ok(["tls", "show"], "tls show after rotate")
            host.check(f"SHA-256 {new_display}" in shown_new.stdout, "tls show did not report new SHA-256")
            host.check(f"code {new_code}" in shown_new.stdout, "tls show did not report new code")
            host.check(f"SHA-256 {old_display}" not in shown_new.stdout,
                       "tls show still reports the old SHA-256")

            new_export_path = host.root / "exported-new.pem"
            host.run_ok(["tls", "export", str(new_export_path)], "tls export after rotate")
            host.check(stat.S_IMODE(new_export_path.stat().st_mode) == 0o600,
                       "second tls export must be 0600")
            new_exported_pem = new_export_path.read_text(encoding="utf-8")
            host.check(new_exported_pem != exported_pem, "tls export still returns the old certificate")
            host.check(
                hashlib.sha256(ssl.PEM_cert_to_DER_cert(new_exported_pem)).hexdigest() == new_sha,
                "new exported PEM fingerprint mismatch",
            )

            local_after_code, _, local_after_body = host.local_request("GET", "/api/status")
            host.check(local_after_code == 200, f"local status after rotate returned {local_after_code}")
            local_after = json.loads(local_after_body)
            direct_after = local_after.get("direct", {})
            host.check(direct_after.get("tls", {}).get("certSha256") == new_sha,
                       "local status direct tls hash mismatch after rotate")
            for url in direct_after.get("urls", []):
                host.check(url.endswith(f"#cert={new_sha}"),
                           f"Direct URL still carries an old fingerprint: {url}")

            status_enabled = host.run_ok(["status"], "status after rotate", timeout=45)
            host.check(f"Direct:   enabled (port {host.direct_port})" in status_enabled.stdout,
                       "status did not report Direct enabled")
            host.check(f"SHA-256 {new_display}" in status_enabled.stdout,
                       "status did not report the rotated certificate")
            host.check("?token=" not in status_enabled.stdout, "status leaked a token surface")


if __name__ == "__main__":
    unittest.main()
