#!/usr/bin/env python3
"""Headless Chromium runtime smoke test for TailRemote's minified web UI.

Zero third-party Python dependencies. Stages and minifies web/ into a temp
directory using scripts/minify-web.py, serves it on 127.0.0.1:0 with mock
/api/status and /api/config endpoints, launches an isolated headless Chrome
instance via CDP, exercises page boot + UI/keyboard/pointer interactions, and
fails on any app console error, uncaught exception, or HTTP >= 400 response.
"""

from __future__ import annotations

import functools
import http.server
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

if __package__:
    from .e2e.smoke.web_auth_checks import AuthSmokeHTTPHandler, run_auth_checks
    from .e2e.smoke.cdp import CDPClient
    from .e2e.smoke.web_ime_checks import run_ime_checks
    from .e2e.smoke.web_checks import run_direct_touch_pan_and_drag_check, run_display_panel_scroll_check, run_folder_drop_error_check, run_touch_cursor_pulse_check
    from .e2e.smoke.web_desktop_checks import run_desktop_and_orientation_checks
    from .e2e.smoke.web_session_checks import run_data_saver_offer_check, run_missing_webrtc_check, run_unavailable_storage_check
    from .e2e.smoke.web_trackpad_checks import run_trackpad_bottom_check
    from .e2e.smoke.web_harness import MOCK_STATUS, Diagnostics, find_chrome, launch_chrome, run_presentation_watchdog_check, run_swap_ctrl_cmd_check
else:
    from e2e.smoke.web_auth_checks import AuthSmokeHTTPHandler, run_auth_checks
    from e2e.smoke.cdp import CDPClient
    from e2e.smoke.web_ime_checks import run_ime_checks
    from e2e.smoke.web_checks import run_direct_touch_pan_and_drag_check, run_display_panel_scroll_check, run_folder_drop_error_check, run_touch_cursor_pulse_check
    from e2e.smoke.web_desktop_checks import run_desktop_and_orientation_checks
    from e2e.smoke.web_session_checks import run_data_saver_offer_check, run_missing_webrtc_check, run_unavailable_storage_check
    from e2e.smoke.web_trackpad_checks import run_trackpad_bottom_check
    from e2e.smoke.web_harness import MOCK_STATUS, Diagnostics, find_chrome, launch_chrome, run_presentation_watchdog_check, run_swap_ctrl_cmd_check


REPO_ROOT = Path(__file__).resolve().parent.parent
WEB_SRC_DIR = REPO_ROOT / "web"
MINIFY_SCRIPT = REPO_ROOT / "scripts" / "minify-web.py"

_TLS_FIXTURE_SHA256 = "3f1fd4b34fbcead61565bd9c67fffc84da3476e9d7dcc9b6688ce100cd8e9b41"
_TLS_FIXTURE_DISPLAY = "3F:1F:D4:B3:4F:BC:EA:D6:15:65:BD:9C:67:FF:FC:84:DA:34:76:E9:D7:DC:C9:B6:68:8C:E1:00:CD:8E:9B:41"


def run_tls_ui_checks(cdp, base_url, status_state, wait_until):
    target_id = cdp.call("Target.createTarget", {"url": "about:blank"})["targetId"]
    session = cdp.call("Target.attachToTarget", {"targetId": target_id, "flatten": True})["sessionId"]
    cdp.call("Page.enable", session_id=session)
    cdp.call("Runtime.enable", session_id=session)
    payload = {
        "transport": "https-direct",
        "selfSigned": True,
        "certSha256": _TLS_FIXTURE_SHA256,
        "shortCode": "7WFX-9CTF",
        "notAfter": "2028-01-30T06:22:47Z",
        "issuer": "O=TailRemote, CN=TailRemote vector-host",
    }
    wrong = "f" * 64
    wrong_display = ":".join(wrong[i:i + 2].upper() for i in range(0, len(wrong), 2))
    saved_has_tls = "tls" in status_state
    saved_tls = status_state.get("tls")
    script_id = None

    def js(expression):
        return cdp.evaluate(expression, session)

    def badge_state():
        return js("""(() => {
          const button = document.getElementById('securityButton');
          const label = document.getElementById('securityBadgeLabel');
          const details = document.getElementById('securityDetails');
          return {
            hidden: button ? button.hidden : null,
            label: label ? label.textContent.trim() : null,
            kind: button ? (button.dataset.kind || null) : null,
            mismatch: button ? (button.dataset.mismatch || null) : null,
            expanded: button ? button.getAttribute('aria-expanded') : null,
            detailsHidden: details ? details.hidden : null,
            detailText: details ? details.textContent : '',
            hash: location.hash,
            search: location.search,
            forbiddenUrls: (window.__tlsFetchUrls || []).filter((url) =>
              String(url).includes('#') || /(?:cert|token)=/.test(String(url))),
          };
        })()""")

    try:
        # Record fetch/XHR URLs on every new document in this target so the
        # check can prove the client never puts the fragment in a request.
        script_result = cdp.call("Page.addScriptToEvaluateOnNewDocument", {
            "source": """(() => {
              window.__tlsFetchUrls = [];
              const record = (url) => { window.__tlsFetchUrls.push(String(url)); };
              const originalFetch = window.fetch.bind(window);
              window.fetch = (...args) => { record(args[0]); return originalFetch(...args); };
              const originalOpen = XMLHttpRequest.prototype.open;
              XMLHttpRequest.prototype.open = function(method, url, ...rest) {
                record(url);
                return originalOpen.call(this, method, url, ...rest);
              };
            })();""",
        }, session_id=session)
        script_id = script_result.get("identifier") if isinstance(script_result, dict) else None

        # 0) A link can carry #cert before the host reports tls in status.
        # The badge shows the expected fingerprint only and never claims
        # verification; the fragment stays client-side.
        status_state.pop("tls", None)
        cdp.call("Page.navigate", {"url": base_url + "#cert=" + _TLS_FIXTURE_SHA256}, session_id=session)
        wait_until(
            lambda: (lambda state: state and not state["hidden"]
                     and state["label"] == "Fingerprint from link"
                     and state["kind"] == "none" and state["mismatch"] == "false"
                     and state["detailsHidden"]
                     and state["hash"] == "#cert=" + _TLS_FIXTURE_SHA256
                     and not state["forbiddenUrls"])(badge_state()),
            "TLS expected-only fingerprint badge did not appear",
        )
        js("document.getElementById('securityButton').click()")
        wait_until(
            lambda: (lambda state: state and not state["detailsHidden"]
                     and "The host has not reported its certificate details yet." in state["detailText"])(badge_state()),
            "TLS expected-only fingerprint details did not expand",
        )
        expected_only_text = badge_state()["detailText"]
        for expected in (
            "Expected certificate fingerprint (from the host's link):" + _TLS_FIXTURE_DISPLAY,
            "The host has not reported its certificate details yet.",
            "This page cannot verify the certificate.",
            "is authoritative.",
        ):
            if expected not in expected_only_text:
                raise RuntimeError(f"TLS expected-only details missing {expected!r}: {expected_only_text!r}")
        if re.search(r"\btoken\b|access token", expected_only_text, re.I):
            raise RuntimeError(f"TLS expected-only details mention retired tokens: {expected_only_text!r}")

        # 1) Link fingerprint disagrees with the host-reported fingerprint:
        # the warning badge must show, details auto-open, and the full values
        # plus the honest limitation/authoritative checks must be visible.
        status_state["tls"] = payload
        cdp.call("Page.navigate", {"url": base_url + "#cert=" + wrong}, session_id=session)
        wait_until(
            lambda: (lambda state: state and not state["hidden"]
                     and state["label"] == "Certificate fingerprint mismatch"
                     and state["kind"] == "self-signed" and state["mismatch"] == "true"
                     and state["expanded"] == "true" and not state["detailsHidden"]
                     and state["hash"] == "#cert=" + wrong)(badge_state()),
            "TLS mismatch badge/details did not appear",
        )
        state = badge_state()
        if not state["detailText"] or state["forbiddenUrls"]:
            raise RuntimeError(f"TLS mismatch state invalid: forbidden={state['forbiddenUrls']!r}")
        for expected in (
            "Expected certificate fingerprint (from the host's link):" + wrong_display,
            "This connection reports:" + _TLS_FIXTURE_DISPLAY,
            "Compare code:7WFX-9CTF",
            "Valid until:2028-01-30T06:22:47Z",
            "Issuer:O=TailRemote, CN=TailRemote vector-host",
            "Certificate changed or the connection may be intercepted.",
            "A self-signed certificate only protects you from passive eavesdropping",
            "is authoritative.",
            "cannot verify the certificate.",
        ):
            if expected not in state["detailText"]:
                raise RuntimeError(f"TLS mismatch details missing {expected!r}: {state['detailText']!r}")
        if re.search(r"verified|trusted", state["label"], re.I):
            raise RuntimeError(f"TLS badge must not claim verification: {state['label']!r}")

        # 2) Matching link fingerprint: no mismatch warning, details stay
        # collapsed until requested, and the expander shows both values.
        cdp.call("Page.navigate", {"url": base_url + "#cert=" + _TLS_FIXTURE_SHA256}, session_id=session)
        wait_until(
            lambda: (lambda state: state and not state["hidden"]
                     and state["label"] == "Self-signed HTTPS"
                     and state["kind"] == "self-signed" and state["mismatch"] == "false"
                     and state["detailsHidden"] and state["hash"] == "#cert=" + _TLS_FIXTURE_SHA256)(badge_state()),
            "TLS matching-fingerprint badge did not appear",
        )
        js("document.getElementById('securityButton').click()")
        wait_until(
            lambda: (lambda state: state and not state["detailsHidden"] and state["expanded"] == "true"
                     and _TLS_FIXTURE_DISPLAY in state["detailText"])(badge_state()),
            "TLS details did not expand",
        )
        state = badge_state()
        if "Certificate changed" in state["detailText"]:
            raise RuntimeError("Matching fingerprint must not show a mismatch warning")
        for expected in (
            "Expected certificate fingerprint (from the host's link):" + _TLS_FIXTURE_DISPLAY,
            "This connection reports:" + _TLS_FIXTURE_DISPLAY,
            "Compare the SHA-256 in your browser's certificate details",
            "A self-signed certificate only protects you from passive eavesdropping",
            "is authoritative.",
        ):
            if expected not in state["detailText"]:
                raise RuntimeError(f"TLS match details missing {expected!r}: {state['detailText']!r}")
        if state["forbiddenUrls"]:
            raise RuntimeError(f"Client sent the cert fragment in a request: {state['forbiddenUrls']!r}")

        # 3) Tailscale Serve: HTTPS is terminated by Tailscale. No self-signed
        # warning or fingerprint is shown, and the badge still never claims
        # that the page verified the connection.
        status_state["tls"] = {"transport": "https-serve", "selfSigned": False}
        cdp.call("Page.navigate", {"url": base_url}, session_id=session)
        wait_until(
            lambda: (lambda state: state and not state["hidden"]
                     and state["label"] == "HTTPS via Tailscale Serve"
                     and state["kind"] == "serve" and state["mismatch"] == "false"
                     and state["detailsHidden"])(badge_state()),
            "TLS Tailscale Serve badge did not appear",
        )
        js("document.getElementById('securityButton').click()")
        wait_until(
            lambda: (lambda state: state and not state["detailsHidden"]
                     and "Encrypted via Tailscale Serve." in state["detailText"])(badge_state()),
            "TLS Tailscale Serve details did not expand",
        )
        serve_text = badge_state()["detailText"]
        for expected in (
            "Encrypted via Tailscale Serve. Tailscale terminates HTTPS",
            "Transport:HTTPS via Tailscale Serve",
            "Self-signed:No",
        ):
            if expected not in serve_text:
                raise RuntimeError(f"TLS Serve details missing {expected!r}: {serve_text!r}")
        if "A self-signed certificate only protects" in serve_text or "Certificate changed" in serve_text:
            raise RuntimeError(f"TLS Serve state must not show a self-signed warning: {serve_text!r}")

        # 4) Loopback state: local HTTP, no self-signed certificate warning.
        status_state["tls"] = {"transport": "http-loopback", "selfSigned": False}
        cdp.call("Page.navigate", {"url": base_url}, session_id=session)
        wait_until(
            lambda: (lambda state: state and not state["hidden"]
                     and state["label"] == "Local connection"
                     and state["kind"] == "local" and state["mismatch"] == "false"
                     and state["detailsHidden"])(badge_state()),
            "TLS loopback badge did not appear",
        )
        js("document.getElementById('securityButton').click()")
        wait_until(
            lambda: (lambda state: state and not state["detailsHidden"]
                     and "Local loopback connection. Traffic stays on this device." in state["detailText"])(badge_state()),
            "TLS loopback details did not expand",
        )
        local_text = badge_state()["detailText"]
        for expected in (
            "Local loopback connection. Traffic stays on this device.",
            "Transport:Local loopback (HTTP)",
            "Self-signed:No",
        ):
            if expected not in local_text:
                raise RuntimeError(f"TLS loopback details missing {expected!r}: {local_text!r}")
        if "A self-signed certificate only protects" in local_text or "Certificate changed" in local_text:
            raise RuntimeError(f"TLS loopback state must not show a self-signed warning: {local_text!r}")
        if badge_state()["forbiddenUrls"]:
            raise RuntimeError("Client sent a certificate fragment in a request during Serve/loopback checks")

        print("web_smoke.py: TLS certificate fingerprint UI (mismatch, match, Serve, loopback) PASS")
    finally:
        if saved_has_tls:
            status_state["tls"] = saved_tls
        else:
            status_state.pop("tls", None)
        if script_id is not None:
            try:
                cdp.call("Page.removeScriptToEvaluateOnNewDocument", {"identifier": script_id}, session_id=session)
            except Exception:
                pass
        try:
            cdp.call("Target.closeTarget", {"targetId": target_id})
        except Exception:
            pass


def main() -> int:
    start = time.monotonic()
    chrome_path = find_chrome()

    with tempfile.TemporaryDirectory(prefix="tailremote-web-smoke-") as td:
        tmp = Path(td)
        web_dir = tmp / "web"
        profile_dir = tmp / "chrome-profile"
        profile_dir.mkdir()

        shutil.copytree(WEB_SRC_DIR, web_dir)
        subprocess.run([sys.executable, str(MINIFY_SCRIPT), str(web_dir)], check=True)

        status_state = dict(MOCK_STATUS)
        mode_requests: list[tuple[str, dict[str, Any]]] = []
        offer_requests: list[dict[str, Any]] = []
        stream_requests: list[tuple[str, dict[str, Any]]] = []
        win_modes: list[dict[str, int]] = []
        race_hooks: dict[str, Any] = {"lock": threading.Lock(), "stale_held": 0, "stale_sent": 0}
        handler_cls = type(
            "BoundSmokeHTTPHandler",
            (AuthSmokeHTTPHandler,),
            {
                "status_state": status_state, "mode_requests": mode_requests,
                "offer_requests": offer_requests, "stream_requests": stream_requests,
                "win_modes": win_modes, "race_hooks": race_hooks,
            },
        )
        handler = functools.partial(handler_cls, directory=str(web_dir))
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()

        proc: subprocess.Popen[bytes] | None = None
        cdp: CDPClient | None = None
        try:
            proc, ws_url = launch_chrome(chrome_path, profile_dir)
            cdp = CDPClient(ws_url, timeout=15.0, handshake_timeout=15.0)
            diag = Diagnostics()
            cdp.on_event(diag.handle_event)

            target_id = cdp.call("Target.createTarget", {"url": "about:blank"})["targetId"]
            session_id = cdp.call("Target.attachToTarget", {"targetId": target_id, "flatten": True})["sessionId"]

            cdp.call("Page.enable", session_id=session_id)
            cdp.call("Runtime.enable", session_id=session_id)
            cdp.call("Network.enable", session_id=session_id)

            cdp.call("Page.navigate", {"url": f"http://127.0.0.1:{port}/"}, session_id=session_id)

            # Wait for app.js to boot, fetch /api/status, and render the no-display state
            deadline = time.monotonic() + 10.0
            booted = False
            while time.monotonic() < deadline:
                state = cdp.evaluate(
                    """(() => {
                      const viewer = document.getElementById('viewer');
                      const addBtn = document.getElementById('addVirtualButton');
                      const title = document.getElementById('connectionTitle');
                      return {
                        ready: document.readyState === 'complete',
                        viewerVisible: Boolean(viewer && !viewer.hidden),
                        addBtnVisible: Boolean(addBtn && !addBtn.hidden),
                        titleText: title ? title.textContent.trim() : '',
                      };
                    })()""",
                    session_id,
                )
                if state and state["ready"] and state["viewerVisible"] and state["addBtnVisible"] and state["titleText"]:
                    booted = True
                    break
                time.sleep(0.05)

            if not booted:
                raise RuntimeError("Timed out waiting for minified web app to boot and process /api/status")

            # Exercise toolbar pin toggle and reveal button, plus stage key/pointer/wheel events
            ui_ok = cdp.evaluate(
                """(() => {
                  const pin = document.getElementById('pinBarButton');
                  const beforePin = pin.getAttribute('aria-pressed');
                  pin.click();
                  const afterPin = pin.getAttribute('aria-pressed');
                  pin.click();

                  const reveal = document.getElementById('revealBar');
                  reveal.click();
                  const toolbarVisible = !document.getElementById('toolbar').classList.contains('collapsed');

                  return {
                    pinToggled: beforePin !== afterPin,
                    toolbarVisible,
                  };
                })()""",
                session_id,
            )
            if not ui_ok or not ui_ok.get("pinToggled") or not ui_ok.get("toolbarVisible"):
                raise RuntimeError(f"UI interaction check failed: {ui_ok!r}")

            # Focus stage and exercise keyboard + IME Process/229 key + pointer + wheel handlers
            cdp.evaluate("document.getElementById('stage').focus()", session_id)
            cdp.call("Input.dispatchKeyEvent", {"type": "keyDown", "key": "a", "code": "KeyA", "windowsVirtualKeyCode": 65}, session_id=session_id)
            cdp.call("Input.dispatchKeyEvent", {"type": "keyUp", "key": "a", "code": "KeyA", "windowsVirtualKeyCode": 65}, session_id=session_id)
            ime_prevented = cdp.evaluate(
                """(() => {
                  const stage = document.getElementById('stage');
                  const ev = new KeyboardEvent('keydown', { key: 'Process', code: 'KeyA', keyCode: 229, bubbles: true, cancelable: true });
                  stage.dispatchEvent(ev);
                  const up = new KeyboardEvent('keyup', { key: 'Process', code: 'KeyA', keyCode: 229, bubbles: true, cancelable: true });
                  stage.dispatchEvent(up);
                  return { downPrevented: ev.defaultPrevented, upPrevented: up.defaultPrevented };
                })()""",
                session_id,
            )
            if ime_prevented != {"downPrevented": True, "upPrevented": True}:
                raise RuntimeError(f"Stage IME Process/229 key forwarding check failed: {ime_prevented!r}")
            cdp.call("Input.dispatchKeyEvent", {"type": "keyDown", "key": "Escape", "code": "Escape", "windowsVirtualKeyCode": 27}, session_id=session_id)
            cdp.call("Input.dispatchKeyEvent", {"type": "keyUp", "key": "Escape", "code": "Escape", "windowsVirtualKeyCode": 27}, session_id=session_id)
            cdp.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": 400, "y": 300}, session_id=session_id)
            cdp.call("Input.dispatchMouseEvent", {"type": "mouseWheel", "x": 400, "y": 300, "deltaX": 0, "deltaY": -60}, session_id=session_id)

            # Corrupted localStorage prefs recovery, update-panel null refresh, and display-gone stale prefs
            cdp.evaluate("localStorage.setItem('tailremote.display.disp-1', '{bad-json')", session_id)
            status_state["displays"] = [
                {
                    "id": "disp-1",
                    "name": "Built-in Display",
                    "width": 1440,
                    "height": 900,
                    "pixelWidth": 2880,
                    "pixelHeight": 1800,
                    "refreshRate": 60,
                    "primary": True,
                    "isVirtual": False,
                    "canRestore": False,
                },
                {
                    "id": "disp-2",
                    "name": "External Display",
                    "width": 1920,
                    "height": 1080,
                    "pixelWidth": 1920,
                    "pixelHeight": 1080,
                    "refreshRate": 60,
                    "primary": False,
                    "isVirtual": False,
                    "canRestore": False,
                },
            ]
            status_state["codecs"] = ["H264"]
            status_state["update"] = {"current": "1.0.0", "available": "1.1.0", "state": "available"}
            cdp.evaluate("document.getElementById('reconnect').click()", session_id)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if cdp.evaluate("location.pathname === '/display/disp-1'", session_id):
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("Failed to recover from corrupted localStorage prefs and select display")

            # Switching displays pushes history, while mouse Back/Forward on #stage does not navigate
            cdp.evaluate(
                """(() => {
                  window.__popstateCount = 0;
                  window.addEventListener('popstate', () => { window.__popstateCount++; });
                  document.getElementById('displayButton').click();
                  const btn = [...document.querySelectorAll('#panel button')].find((b) => b.textContent.includes('External Display'));
                  if (!btn) throw new Error('External Display button not found');
                  btn.click();
                })()""",
                session_id,
            )
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if cdp.evaluate("location.pathname === '/display/disp-2'", session_id):
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("Failed to switch to disp-2 via Display panel")

            # Bypass the mock connecting overlay so #stage receives pointer events as in an active session
            cdp.evaluate("document.getElementById('connection').style.display = 'none'", session_id)
            cdp.call("Input.dispatchMouseEvent", {"type": "mousePressed", "x": 400, "y": 300, "button": "back", "clickCount": 1}, session_id=session_id)
            cdp.call("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": 400, "y": 300, "button": "back", "clickCount": 1}, session_id=session_id)
            time.sleep(0.1)
            back_check = cdp.evaluate("(() => { const e = document.elementFromPoint(400, 300); return { path: location.pathname, pops: window.__popstateCount, el: e ? e.id : null }; })()", session_id)
            if back_check["path"] != "/display/disp-2" or back_check["pops"] != 0 or back_check["el"] not in ("stage", "screen"):
                raise RuntimeError(f"Mouse Back button triggered unexpected browser navigation: {back_check!r}")

            # Step back programmatically so a real forward history entry exists, then test Forward button
            cdp.evaluate("history.back()", session_id)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if cdp.evaluate("location.pathname === '/display/disp-1'", session_id):
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("Failed to navigate back to /display/disp-1 before testing Forward button")
            cdp.evaluate("window.__popstateCount = 0", session_id)
            cdp.call("Input.dispatchMouseEvent", {"type": "mousePressed", "x": 400, "y": 300, "button": "forward", "clickCount": 1}, session_id=session_id)
            cdp.call("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": 400, "y": 300, "button": "forward", "clickCount": 1}, session_id=session_id)
            time.sleep(0.1)
            fwd_check = cdp.evaluate("(() => { const e = document.elementFromPoint(400, 300); const ok = { path: location.pathname, pops: window.__popstateCount, el: e ? e.id : null }; document.getElementById('connection').style.display = ''; return ok; })()", session_id)
            if fwd_check["path"] != "/display/disp-1" or fwd_check["pops"] != 0 or fwd_check["el"] not in ("stage", "screen"):
                raise RuntimeError(f"Mouse Forward button triggered unexpected browser navigation: {fwd_check!r}")

            panel_ok = cdp.evaluate(
                """(() => {
                  const panel = document.getElementById('panel');
                  document.getElementById('qualityButton').click();
                  const qualOpen = panel.open;
                  document.getElementById('updateButton').click();
                  const updOpen = panel.open;
                  // Leave Display panel open before display removal to verify reconnect closes it
                  document.getElementById('displayButton').click();
                  const dispOpen = panel.open;
                  return { dispOpen, qualOpen, updOpen };
                })()""",
                session_id,
            )
            if not panel_ok or not all(panel_ok.values()):
                raise RuntimeError(f"Panel open regression check failed: {panel_ok!r}")

            # Host drops update and displays while Display panel is open -> reload state via reconnect
            status_state["displays"] = []
            status_state["update"] = None
            cdp.evaluate("document.getElementById('reconnect').click()", session_id)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if cdp.evaluate(
                    "document.getElementById('connection').classList.contains('failed') && !document.getElementById('reconnect').hidden",
                    session_id,
                ):
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("Timed out waiting for display-gone state after display removal")

            # Existing Display panel must close on reload, and toolbar buttons must stay blocked with display === null
            stale_ok = cdp.evaluate(
                """(() => {
                  const panel = document.getElementById('panel');
                  const closedOnReload = !panel.open;
                  document.getElementById('displayButton').click();
                  const dispBlocked = !panel.open;
                  document.getElementById('qualityButton').click();
                  const qualBlocked = !panel.open;
                  document.getElementById('sound').click();
                  return { closedOnReload, dispBlocked, qualBlocked };
                })()""",
                session_id,
            )
            if not stale_ok or not all(stale_ok.values()):
                raise RuntimeError(f"Stale display/update regression check failed: {stale_ok!r}")

            # Notch-aware fullscreen Match Screen check (macOS host, Windows host, external 1080p)
            def wait_until(pred, err_msg: Any, timeout: float = 10.0) -> None:
                dl = time.monotonic() + timeout
                while time.monotonic() < dl:
                    if pred():
                        return
                    time.sleep(0.05)
                msg = err_msg() if callable(err_msg) else err_msg
                raise RuntimeError(msg)

            def read_match_state() -> dict[str, Any]:
                return cdp.evaluate(
                    """(() => {
                      const btn = document.querySelector('#panel [data-match]');
                      const dot = document.getElementById('displayMismatchDot');
                      return { label: btn?.textContent?.trim(), disabled: btn?.disabled, dotHidden: dot?.hidden };
                    })()""",
                    session_id,
                )

            def match_diag() -> dict[str, Any]:
                return {
                    "modeRequests": len(mode_requests),
                    "lastRequest": mode_requests[-1] if mode_requests else None,
                    "ui": cdp.evaluate(
                        """(() => {
                          const panel = document.getElementById('panel');
                          const btn = document.querySelector('#panel [data-match]');
                          const fieldset = document.querySelector('#panel fieldset');
                          const dot = document.getElementById('displayMismatchDot');
                          return {
                            path: location.pathname,
                            panelOpen: Boolean(panel?.open),
                            label: btn?.textContent?.trim() ?? null,
                            disabled: btn?.disabled ?? null,
                            hidden: btn?.hidden ?? null,
                            fieldsetDisabled: fieldset?.disabled ?? null,
                            dotHidden: dot?.hidden ?? null,
                          };
                        })()""",
                        session_id,
                    ),
                }

            def load_display_and_open_panel(disp_id: str) -> None:
                expected_name = next(
                    (d["name"] for d in status_state.get("displays") or [] if d.get("id") == disp_id),
                    "",
                )
                cdp.evaluate("document.getElementById('reconnect').click()", session_id)
                wait_until(
                    lambda: cdp.evaluate(
                        f"location.pathname === '/display/{disp_id}' && document.getElementById('displayButton')?.textContent?.trim() === {json.dumps(expected_name)}",
                        session_id,
                    ),
                    lambda: f"Timed out loading {disp_id} for notched fullscreen test: {match_diag()!r}",
                )
                cdp.evaluate("document.getElementById('displayButton').click()", session_id)
                wait_until(
                    lambda: cdp.evaluate(
                        "document.getElementById('panel')?.open === true && Boolean(document.querySelector('#panel [data-match]'))",
                        session_id,
                    ),
                    lambda: f"Timed out opening Display panel for {disp_id}: {match_diag()!r}",
                )

            cdp.evaluate(
                """(() => {
                  window.__trMock = { sw: 1280, sh: 832, dpr: 2, stageW: 1280, stageH: 800, fs: true };
                  Object.defineProperty(window, 'screen', {
                    configurable: true,
                    get: () => ({ width: window.__trMock.sw, height: window.__trMock.sh, availWidth: window.__trMock.sw, availHeight: window.__trMock.sh }),
                  });
                  Object.defineProperty(window, 'devicePixelRatio', {
                    configurable: true,
                    get: () => window.__trMock.dpr,
                  });
                  const viewer = document.getElementById('viewer');
                  const stage = document.getElementById('stage');
                  Object.defineProperty(document, 'fullscreenElement', {
                    configurable: true,
                    get: () => (window.__trMock.fs ? viewer : null),
                  });
                  stage.getBoundingClientRect = () => ({ left: 0, top: 0, width: window.__trMock.stageW, height: window.__trMock.stageH });
                })()""",
                session_id,
            )

            # 1) Notched MacBook fullscreen against macOS host
            status_state["platform"] = "macos"
            status_state["displays"] = [
                {
                    "id": "mac-1",
                    "name": "Mac Display",
                    "width": 1280,
                    "height": 832,
                    "pixelWidth": 2560,
                    "pixelHeight": 1664,
                    "primary": True,
                    "isVirtual": False,
                    "modes": [[1280, 832, 2], [1280, 800, 1], [1280, 800, 2], [1920, 1080, 1]],
                }
            ]
            mode_requests.clear()
            load_display_and_open_panel("mac-1")
            mac_before = read_match_state()
            if mac_before != {"label": "Match my screen (1280 × 800)", "disabled": False, "dotHidden": False}:
                raise RuntimeError(f"Notched macOS fullscreen pre-match mismatch: {mac_before!r}")

            cdp.evaluate("document.querySelector('#panel [data-match]').click()", session_id)
            wait_until(
                lambda: len(mode_requests) >= 1 and cdp.evaluate("document.querySelector('#panel [data-match]')?.disabled === true", session_id),
                lambda: f"Timed out waiting for notched macOS Match Screen POST: {match_diag()!r}",
            )
            # Even at DPR 2, Match my screen defaults to 1x instead of Retina 2x.
            if mode_requests[-1] != ("/api/displays/mac-1/mode", {"width": 1280, "height": 800, "hiDPI": False}):
                raise RuntimeError(f"Unexpected macOS mode POST payload: {mode_requests[-1]!r}")
            mac_after = read_match_state()
            if mac_after != {"label": "Matched (1280 × 800)", "disabled": True, "dotHidden": True}:
                raise RuntimeError(f"Notched macOS fullscreen post-match mismatch: {mac_after!r}")

            # The mode fieldset stays disabled until the Match Screen POST and
            # its follow-up reconnect settle. A click on a disabled control is
            # ignored, so wait for the Retina control to be actionable first.
            wait_until(
                lambda: cdp.evaluate(
                    """(() => {
                      const fieldset = document.querySelector('#panel fieldset');
                      const button = document.querySelector('#panel [data-scale="2"]');
                      return Boolean(fieldset && !fieldset.disabled && button &&
                                     !button.disabled && !button.matches(':disabled') &&
                                     button.getAttribute('aria-pressed') === 'false');
                    })()""",
                    session_id,
                ),
                lambda: f"Timed out waiting for the macOS Retina 2x control to become actionable: {match_diag()!r}",
            )

            # Manual 2x remains available as an explicit Retina choice.
            cdp.evaluate("document.querySelector('#panel [data-scale=\"2\"]').click()", session_id)
            wait_until(
                lambda: len(mode_requests) >= 2 and cdp.evaluate(
                    "document.querySelector('#panel [data-scale=\"2\"]')?.getAttribute('aria-pressed') === 'true'",
                    session_id,
                ),
                lambda: f"Timed out waiting for manual Retina 2x mode POST: {match_diag()!r}",
            )
            if mode_requests[-1] != ("/api/displays/mac-1/mode", {"width": 1280, "height": 800, "hiDPI": True}):
                raise RuntimeError(f"Unexpected manual Retina 2x mode POST payload: {mode_requests[-1]!r}")
            wait_until(
                lambda: cdp.evaluate(
                    "(() => { const fieldset = document.querySelector('#panel fieldset'); return Boolean(fieldset && !fieldset.disabled); })()",
                    session_id,
                ),
                lambda: f"Timed out waiting for manual Retina 2x mode POST to settle: {match_diag()!r}",
            )

            # 2) Notched MacBook fullscreen against Windows host
            status_state["platform"] = "windows"
            win_modes[:] = [{"width": 2560, "height": 1664}, {"width": 2560, "height": 1600}]
            status_state["displays"] = [
                {
                    "id": "win-1",
                    "name": "Win Display",
                    "width": 2560,
                    "height": 1664,
                    "pixelWidth": 2560,
                    "pixelHeight": 1664,
                    "primary": True,
                    "isVirtual": False,
                    "modes": list(win_modes),
                }
            ]
            mode_requests.clear()
            load_display_and_open_panel("win-1")
            win_before = read_match_state()
            if win_before != {"label": "Match my screen (2560 × 1600)", "disabled": False, "dotHidden": False}:
                raise RuntimeError(f"Notched Windows fullscreen pre-match mismatch: {win_before!r}")

            cdp.evaluate("document.querySelector('#panel [data-match]').click()", session_id)
            wait_until(
                lambda: len(mode_requests) >= 1 and cdp.evaluate("document.querySelector('#panel [data-match]')?.disabled === true", session_id),
                lambda: f"Timed out waiting for notched Windows Match Screen POST: {match_diag()!r}",
            )
            win_path, win_body = mode_requests[-1]
            if win_path != "/api/displays/win-1/mode" or win_body.get("width") != 2560 or win_body.get("height") != 1600:
                raise RuntimeError(f"Unexpected Windows mode POST payload: {mode_requests[-1]!r}")
            if not cdp.evaluate("document.getElementById('displayMismatchDot').hidden === true", session_id):
                raise RuntimeError("Windows #displayMismatchDot stayed visible after matching 2560x1600")
            wait_until(
                lambda: cdp.evaluate(
                    "(() => { const fieldset = document.querySelector('#panel fieldset'); return Boolean(fieldset && !fieldset.disabled); })()",
                    session_id,
                ),
                lambda: f"Timed out waiting for notched Windows Match Screen POST to settle: {match_diag()!r}",
            )

            # 3) External 1920x1080 display fullscreen (already matched)
            cdp.evaluate(
                """(() => {
                  window.__trMock = { sw: 1920, sh: 1080, dpr: 1, stageW: 1920, stageH: 1080, fs: true };
                  window.dispatchEvent(new Event('resize'));
                  document.dispatchEvent(new Event('fullscreenchange'));
                })()""",
                session_id,
            )
            status_state["platform"] = "macos"
            status_state["displays"] = [
                {
                    "id": "ext-1",
                    "name": "External 1080p",
                    "width": 1920,
                    "height": 1080,
                    "pixelWidth": 1920,
                    "pixelHeight": 1080,
                    "primary": True,
                    "isVirtual": False,
                    "modes": [[1920, 1080, 1]],
                }
            ]
            load_display_and_open_panel("ext-1")
            ext_state = read_match_state()
            if ext_state != {"label": "Matched (1920 × 1080)", "disabled": True, "dotHidden": True}:
                raise RuntimeError(f"External 1080p fullscreen match check failed: {ext_state!r}")

            # 4) Delayed stale /api/status across panel close + reopen while mode POST is in flight
            cdp.evaluate(
                """(() => {
                  window.__trMock = { sw: 1280, sh: 832, dpr: 2, stageW: 1280, stageH: 800, fs: true };
                  window.dispatchEvent(new Event('resize'));
                  document.dispatchEvent(new Event('fullscreenchange'));
                })()""",
                session_id,
            )
            status_state["platform"] = "macos"
            status_state["displays"] = [
                {
                    "id": "mac-race",
                    "name": "Mac Race Display",
                    "width": 1280,
                    "height": 832,
                    "pixelWidth": 2560,
                    "pixelHeight": 1664,
                    "primary": True,
                    "isVirtual": False,
                    "modes": [[1280, 832, 2], [1280, 800, 1], [1280, 800, 2]],
                }
            ]
            mode_requests.clear()
            load_display_and_open_panel("mac-race")
            post_gate = threading.Event()
            post_seen = threading.Event()
            stale_gate = threading.Event()
            race_hooks["mode_post_gate"] = post_gate
            race_hooks["mode_post_seen"] = post_seen
            cdp.evaluate("document.querySelector('#panel [data-match]').click()", session_id)
            if not post_seen.wait(timeout=5.0):
                raise RuntimeError("Timed out waiting for in-flight mode POST in panel-reopen race test")
            with race_hooks["lock"]:
                race_hooks["stale_held"] = 0
                race_hooks["stale_sent"] = 0
            race_hooks["stale_status_gate"] = stale_gate
            cdp.evaluate("document.getElementById('displayButton').click()", session_id)
            cdp.evaluate("document.getElementById('displayButton').click()", session_id)
            wait_until(
                lambda: race_hooks["stale_held"] >= 2,
                lambda: f"Timed out holding reopened panel stale /api/status responses: {race_hooks['stale_held']}",
            )
            post_gate.set()
            wait_until(
                lambda: len(mode_requests) >= 1 and cdp.evaluate("document.querySelector('#panel [data-match]')?.disabled === true && document.getElementById('displayMismatchDot')?.hidden === true", session_id),
                lambda: f"Reopened panel failed to reflect completed mode POST: {match_diag()!r}",
            )
            stale_gate.set()
            wait_until(
                lambda: race_hooks["stale_sent"] >= 2,
                "Timed out releasing held stale /api/status responses",
            )
            cdp.evaluate("fetch('/api/config', { cache: 'no-store' }).then(() => true)", session_id)
            race_hooks.pop("mode_post_gate", None)
            race_hooks.pop("mode_post_seen", None)
            race_hooks.pop("stale_status_gate", None)
            race_after = read_match_state()
            if race_after != {"label": "Matched (1280 × 800)", "disabled": True, "dotHidden": True}:
                raise RuntimeError(f"Stale /api/status overwrote applied mode after panel reopen: {race_after!r}")

            # 5) Connected Windows mode change stays on existing WebRTC session unless reconnectRequired
            cdp.evaluate(
                """(() => {
                  RTCPeerConnection.prototype.setRemoteDescription = () => Promise.resolve();
                  Object.defineProperty(RTCPeerConnection.prototype, 'connectionState', {
                    configurable: true,
                    get() { return 'connected'; },
                  });
                })()""",
                session_id,
            )
            status_state["platform"] = "windows"
            win_modes[:] = [{"width": 2560, "height": 1664}, {"width": 2560, "height": 1600}]
            status_state["displays"] = [
                {
                    "id": "win-seam",
                    "name": "Win Seamless",
                    "width": 2560,
                    "height": 1600,
                    "pixelWidth": 2560,
                    "pixelHeight": 1600,
                    "primary": True,
                    "isVirtual": True,
                    "modes": list(win_modes),
                }
            ]
            offers_before_load = len(offer_requests)
            load_display_and_open_panel("win-seam")
            wait_until(
                lambda: len(offer_requests) > offers_before_load,
                "Timed out waiting for initial connected Windows offer",
            )
            wait_until(
                lambda: cdp.evaluate("Boolean(document.querySelector('#panel select'))", session_id),
                "Timed out waiting for Windows resolution <select>",
            )
            cdp.evaluate("fetch('/api/config', { cache: 'no-store' }).then(() => true)", session_id)
            mode_requests.clear()
            offers_connected = len(offer_requests)
            cdp.evaluate(
                """(() => {
                  const sel = document.querySelector('#panel select');
                  if (!sel) throw new Error('Windows resolution <select> not found');
                  sel.value = '2560 × 1664';
                  sel.dispatchEvent(new Event('change'));
                })()""",
                session_id,
            )
            wait_until(
                lambda: len(mode_requests) >= 1,
                "Timed out waiting for seamless Windows mode POST",
            )
            seam_path, seam_body = mode_requests[-1]
            if seam_path != "/api/displays/win-seam/mode" or seam_body.get("sessionID") != "smoke-1" or seam_body.get("height") != 1664:
                raise RuntimeError(f"Unexpected seamless Windows mode POST: {mode_requests[-1]!r}")
            wait_until(
                lambda: cdp.evaluate(
                    "document.querySelector('#panel select')?.disabled === false && document.querySelector('#panel fieldset')?.disabled === false",
                    session_id,
                ),
                "Timed out waiting for seamless Windows mode POST to settle",
            )
            cdp.evaluate("fetch('/api/config', { cache: 'no-store' }).then(() => true)", session_id)
            if len(offer_requests) != offers_connected:
                raise RuntimeError(f"Seamless Windows mode change unexpectedly reconnected: {offers_connected} -> {len(offer_requests)}")

            race_hooks["mode_reconnect_required"] = True
            cdp.evaluate(
                """(() => {
                  const sel = document.querySelector('#panel select');
                  if (!sel) throw new Error('Windows resolution <select> not found');
                  sel.value = '2560 × 1600';
                  sel.dispatchEvent(new Event('change'));
                })()""",
                session_id,
            )
            wait_until(
                lambda: len(offer_requests) == offers_connected + 1,
                lambda: f"Expected fallback reconnect when reconnectRequired=true: offers={len(offer_requests)} expected={offers_connected + 1}",
            )
            race_hooks.pop("mode_reconnect_required", None)

            kb_check = cdp.evaluate(
                """(() => {
                  const lockCalls = [];
                  let unlockCalls = 0;
                  let fsEl = null;
                  const origFsDesc = Object.getOwnPropertyDescriptor(Document.prototype, 'fullscreenElement');
                  const origKbDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, 'keyboard');
                  try {
                    Object.defineProperty(document, 'fullscreenElement', {
                      configurable: true,
                      get: () => fsEl,
                    });
                    Object.defineProperty(navigator, 'keyboard', {
                      configurable: true,
                      value: {
                        lock(...args) {
                          lockCalls.push(args);
                          return Promise.reject(new DOMException('simulated', 'AbortError'));
                        },
                        unlock() {
                          unlockCalls += 1;
                        },
                      },
                    });
                    fsEl = document.getElementById('viewer');
                    document.dispatchEvent(new Event('fullscreenchange'));
                    const stage = document.getElementById('stage');
                    stage.focus();
                    const altDown = new KeyboardEvent('keydown', { code: 'AltLeft', key: 'Alt', altKey: true, cancelable: true, bubbles: true });
                    const tabDown = new KeyboardEvent('keydown', { code: 'Tab', key: 'Tab', altKey: true, cancelable: true, bubbles: true });
                    const tabUp = new KeyboardEvent('keyup', { code: 'Tab', key: 'Tab', altKey: true, cancelable: true, bubbles: true });
                    const altUp = new KeyboardEvent('keyup', { code: 'AltLeft', key: 'Alt', altKey: false, cancelable: true, bubbles: true });
                    stage.dispatchEvent(altDown);
                    stage.dispatchEvent(tabDown);
                    stage.dispatchEvent(tabUp);
                    stage.dispatchEvent(altUp);
                    fsEl = null;
                    document.dispatchEvent(new Event('fullscreenchange'));

                    Object.defineProperty(navigator, 'keyboard', { configurable: true, value: undefined });
                    fsEl = document.getElementById('viewer');
                    document.dispatchEvent(new Event('fullscreenchange'));
                    fsEl = null;
                    document.dispatchEvent(new Event('fullscreenchange'));

                    return {
                      lockCalls,
                      unlockCalls,
                      tabPrevented: tabDown.defaultPrevented,
                    };
                  } finally {
                    if (origFsDesc) Object.defineProperty(document, 'fullscreenElement', origFsDesc);
                    else delete document.fullscreenElement;
                    if (origKbDesc) Object.defineProperty(navigator, 'keyboard', origKbDesc);
                    else delete navigator.keyboard;
                  }
                })()""",
                session_id,
            )
            if kb_check != {"lockCalls": [[]], "unlockCalls": 1, "tabPrevented": True}:
                raise RuntimeError(f"Unexpected fullscreen Keyboard Lock check result: {kb_check!r}")

            # 6) Cross-OS Swap Ctrl / Cmd toggles and swaps ControlLeft <-> MetaLeft in binary DataChannel frames
            run_swap_ctrl_cmd_check(cdp, session_id, status_state, wait_until)
            run_ime_checks(cdp, session_id, status_state, wait_until)

            # 7) Real-browser rVFC + srcObject rebind recovery check
            run_presentation_watchdog_check(cdp, session_id)

            # 8-13) Display scroll, touch cursor pulse, direct touch pan/drag, folder-drop, orientation, desktop 1:1 scaling
            run_display_panel_scroll_check(cdp, session_id, status_state, wait_until)
            run_touch_cursor_pulse_check(cdp, f"http://127.0.0.1:{port}", status_state, wait_until)
            run_direct_touch_pan_and_drag_check(cdp, f"http://127.0.0.1:{port}", status_state, wait_until)
            run_folder_drop_error_check(cdp, f"http://127.0.0.1:{port}", status_state, wait_until)
            run_desktop_and_orientation_checks(cdp, f"http://127.0.0.1:{port}", status_state, mode_requests, wait_until, win_modes)
            run_trackpad_bottom_check(cdp, f"http://127.0.0.1:{port}", status_state, wait_until)

            status_state["codecs"] = ["H265", "H264"]
            status_state["displays"] = [{"id": "codec-ui", "name": "Codec UI", "width": 1280, "height": 800,
                                         "pixelWidth": 1280, "pixelHeight": 800, "primary": True, "isVirtual": False}]
            offers_before_codec = len(offer_requests)
            cdp.call("Page.addScriptToEvaluateOnNewDocument", {
                "source": "window.__codecNavigation = true;",
            }, session_id=session_id)
            codec_url = f"http://127.0.0.1:{port}/display/codec-ui?codec=h264"
            cdp.call("Page.navigate", {"url": codec_url}, session_id=session_id)
            wait_until(
                lambda: cdp.evaluate(
                    "window.__codecNavigation === true && document.readyState === 'complete' && "
                    "location.search === '?codec=h264' && Boolean(document.getElementById('qualityButton'))",
                    session_id,
                ) and any(offer.get("displayID") == "codec-ui" for offer in offer_requests[offers_before_codec:]),
                "Timed out waiting for H264 URL navigation and SDP offer",
            )
            codec_offer = next(offer for offer in offer_requests[offers_before_codec:] if offer.get("displayID") == "codec-ui")
            sdp = codec_offer.get("sdp", "")
            video_line = next((line for line in sdp.splitlines() if line.startswith("m=video ")), "")
            first_pt = video_line.split()[3] if video_line else ""
            if codec_offer.get("codec") != "H264" or not re.search(rf"^a=rtpmap:{first_pt} H264/90000", sdp, re.M):
                raise RuntimeError(f"H264 URL override did not prefer H264 in Chrome's SDP: {video_line!r}")
            cdp.evaluate("document.getElementById('qualityButton').click()", session_id)
            if cdp.evaluate(
                "[...document.querySelectorAll('#panel .field')].some(row => /Codec|Automatic/.test(row.textContent)) || "
                "Boolean(document.querySelector('#panel select'))", session_id,
            ):
                raise RuntimeError("Settings contains a codec picker")
            cdp.evaluate("document.getElementById('panel').close()", session_id)
            layout = cdp.evaluate(
                """(() => {
                  const overlay = document.getElementById('connection');
                  overlay.hidden = false;
                  const results = [];
                  for (const primary of ['reconnect', 'dataSaverButton', 'fallbackH264Button']) {
                    for (const button of overlay.querySelectorAll('.connectionActions button'))
                      button.hidden = ![primary, 'copyForAI'].includes(button.id);
                    const buttons = [...overlay.querySelectorAll('.connectionActions button:not([hidden])')];
                    const [a, b] = buttons.map(button => button.getBoundingClientRect());
                    results.push({ids: buttons.map(button => button.id), sameRow: Math.abs(a.y - b.y) < 1,
                      ordered: a.right < b.left, blue: getComputedStyle(buttons[0]).backgroundColor});
                  }
                  return results;
                })()""", session_id,
            )
            for primary, result in zip(['reconnect', 'dataSaverButton', 'fallbackH264Button'], layout):
                if result != {"ids": [primary, "copyForAI"], "sameRow": True, "ordered": True, "blue": "rgb(37, 99, 235)"}:
                    raise RuntimeError(f"Overlay recovery layout failed: {result!r}")

            cdp.evaluate("new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() => r(true))))", session_id)
            cdp.call("Page.navigate", {"url": "about:blank"}, session_id=session_id)

            run_tls_ui_checks(cdp, f"http://127.0.0.1:{port}/", status_state, wait_until)

            run_auth_checks(ws_url, f"http://127.0.0.1:{port}/", handler_cls)
            run_missing_webrtc_check(ws_url, f"http://127.0.0.1:{port}/", offer_requests)
            run_unavailable_storage_check(ws_url, f"http://127.0.0.1:{port}/", status_state, offer_requests)
            run_data_saver_offer_check(ws_url, f"http://127.0.0.1:{port}/", status_state, offer_requests, stream_requests)

            with diag.lock:
                errors = (
                    [f"console.error: {e}" for e in diag.console_errors]
                    + [f"pageerror: {e}" for e in diag.page_errors]
                    + [f"http: {e}" for e in diag.http_errors]
                )
            if errors:
                print("web_smoke.py: FAIL", file=sys.stderr)
                for err in errors:
                    print(f"  - {err}", file=sys.stderr)
                return 1

            elapsed = time.monotonic() - start
            print(f"web_smoke.py: PASS ({elapsed:.2f}s, 0 console/page/HTTP errors)")
            return 0
        finally:
            if cdp is not None:
                try:
                    cdp.call("Browser.close")
                except Exception:
                    pass
                cdp.close()
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    sys.exit(main())
