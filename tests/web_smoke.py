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
import urllib.request
from pathlib import Path
from typing import Any

if __package__:
    from .e2e.smoke.web_auth_checks import AuthSmokeHTTPHandler, run_auth_checks
    from .e2e.smoke.web_bar_checks import run_bar_checks
    from .e2e.smoke.clipboard import run_empty_clipboard_check
    from .e2e.smoke.cdp import CDPClient
    from .e2e.smoke.web_ime_checks import run_ime_checks
    from .e2e.smoke.web_checks import run_direct_touch_pan_and_drag_check, run_display_panel_scroll_check, run_folder_drop_error_check, run_touch_cursor_pulse_check
    from .e2e.smoke.web_desktop_checks import run_desktop_and_orientation_checks
    from .e2e.smoke.web_match_screen_checks import run_match_screen_checks
    from .e2e.smoke.web_session_checks import run_autoplay_resume_check, run_data_saver_offer_check, run_missing_webrtc_check, run_refresh_rate_checks, run_unavailable_storage_check
    from .e2e.smoke.web_trackpad_checks import run_trackpad_bottom_check
    from .e2e.smoke.web_harness import MOCK_STATUS, Diagnostics, find_chrome, launch_chrome, run_presentation_watchdog_check, run_swap_ctrl_cmd_check
else:
    from e2e.smoke.web_auth_checks import AuthSmokeHTTPHandler, run_auth_checks
    from e2e.smoke.web_bar_checks import run_bar_checks
    from e2e.smoke.clipboard import run_empty_clipboard_check
    from e2e.smoke.cdp import CDPClient
    from e2e.smoke.web_ime_checks import run_ime_checks
    from e2e.smoke.web_checks import run_direct_touch_pan_and_drag_check, run_display_panel_scroll_check, run_folder_drop_error_check, run_touch_cursor_pulse_check
    from e2e.smoke.web_desktop_checks import run_desktop_and_orientation_checks
    from e2e.smoke.web_match_screen_checks import run_match_screen_checks
    from e2e.smoke.web_session_checks import run_autoplay_resume_check, run_data_saver_offer_check, run_missing_webrtc_check, run_refresh_rate_checks, run_unavailable_storage_check
    from e2e.smoke.web_trackpad_checks import run_trackpad_bottom_check
    from e2e.smoke.web_harness import MOCK_STATUS, Diagnostics, find_chrome, launch_chrome, run_presentation_watchdog_check, run_swap_ctrl_cmd_check


REPO_ROOT = Path(__file__).resolve().parent.parent
WEB_SRC_DIR = REPO_ROOT / "web"
MINIFY_SCRIPT = REPO_ROOT / "scripts" / "minify-web.py"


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

        # Host-served locale packs must survive minification so the viewer can
        # fetch them same-origin without any external web resource.
        i18n_version = re.search(
            r"export\s+const\s+I18N_VERSION\s*=\s*['\"]([0-9a-f]+)['\"]",
            (WEB_SRC_DIR / "i18n.js").read_text(encoding="utf-8"),
        )
        if not i18n_version:
            raise RuntimeError("I18N_VERSION not found in web/i18n.js")
        for lang in ("zh-Hans", "zh-Hant", "ja", "ko", "de", "fr", "es", "pt"):
            if not (web_dir / "i18n" / f"{lang}.json").is_file():
                raise RuntimeError(f"Minified web bundle lost host-served i18n pack: i18n/{lang}.json")
        for staged in web_dir.rglob("*"):
            if staged.is_file() and staged.suffix.lower() in (".js", ".html", ".json"):
                if "dl.tailremote.com/i18n" in staged.read_text(encoding="utf-8", errors="ignore"):
                    raise RuntimeError(
                        "Minified web asset still references the retired external i18n CDN: "
                        + str(staged.relative_to(web_dir))
                    )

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

        # Exercise the real staged static handler with the loader's cache-busting
        # query. Query stripping and JSON MIME are part of the host contract.
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(
                f"http://127.0.0.1:{port}/i18n/zh-Hans.json?v={i18n_version.group(1)}", timeout=5
            ) as response:
                served_type = response.headers.get_content_type()
                served_pack = json.loads(response.read().decode("utf-8"))
        except Exception as exc:
            raise RuntimeError(f"Host-served locale pack request failed: {exc}") from exc
        source_pack = json.loads(
            (WEB_SRC_DIR / "i18n" / "zh-Hans.json").read_text(encoding="utf-8")
        )
        if served_type != "application/json":
            raise RuntimeError(f"Locale pack served with unexpected media type: {served_type!r}")
        if served_pack != source_pack:
            raise RuntimeError("Minified host-served locale pack differs from the source pack")

        proc: subprocess.Popen[bytes] | None = None
        cdp: CDPClient | None = None
        try:
            proc, ws_url = launch_chrome(chrome_path, profile_dir)
            cdp = CDPClient(ws_url, timeout=15.0, handshake_timeout=15.0)
            diag = Diagnostics()
            cdp.on_event(diag.handle_event)
            network_requests: list[str] = []

            def record_network_request(method: str, params: dict[str, Any]) -> None:
                if method == "Network.requestWillBeSent":
                    request_url = str((params.get("request") or {}).get("url") or "")
                    if request_url:
                        network_requests.append(request_url)

            cdp.on_event(record_network_request)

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

            # The viewer must need no web resource beyond the host origin.
            loaded = cdp.evaluate(
                "performance.getEntriesByType('navigation').map((entry) => entry.name)"
                " .concat(performance.getEntriesByType('resource').map((entry) => entry.name))",
                session_id,
            ) or []
            origin_prefix = f"http://127.0.0.1:{port}/"
            external = [
                request_url
                for request_url in loaded
                if not (
                    str(request_url).startswith(origin_prefix)
                    or str(request_url).startswith(("data:", "blob:"))
                )
            ]
            if external:
                raise RuntimeError(f"Viewer loaded resources outside the host origin: {external}")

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

            # Notify-only update policy (fork feed): View Release opens the fork
            # release page in a new tab and never POSTs /api/update/install.
            notify_release_url = "https://github.com/frankjinluchang/tailremote/releases/tag/v1.1.0"
            notify_requests_before = len(network_requests)
            status_state["update"] = {
                "current": "1.0.0",
                "available": "1.1.0",
                "state": "available",
                "autoInstall": False,
                "releaseUrl": notify_release_url,
            }
            offers_before_notify_load = len(offer_requests)
            cdp.evaluate(
                """(() => {
                  window.__notifyOpened = [];
                  window.__notifyInstallPosts = 0;
                  window.__notifySavedOpen = window.open;
                  window.__notifySavedFetch = window.fetch;
                  window.open = (...args) => { window.__notifyOpened.push(args); return null; };
                  window.fetch = (input, init) => {
                    if (String(input).includes('/api/update/install')) window.__notifyInstallPosts += 1;
                    return window.__notifySavedFetch(input, init);
                  };
                  document.getElementById('reconnect').click();
                })()""",
                session_id,
            )
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                pill_title = cdp.evaluate(
                    "(() => { const b = document.getElementById('updateButton');"
                    " return b && !b.hidden ? b.title : ''; })()",
                    session_id,
                )
                # The pill title can already match from the earlier update
                # check; wait for the reconnect to finish loading the display
                # and reach its offer before clicking the toolbar icon.
                if (
                    pill_title == "Update available: v1.1.0"
                    and len(offer_requests) > offers_before_notify_load
                ):
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("Timed out waiting for notify-only update pill")
            notify_check = cdp.evaluate(
                """(() => {
                  const updateButton = document.getElementById('updateButton');
                  const result = { aria: updateButton.getAttribute('aria-label') };
                  try {
                    updateButton.click();
                    const panel = document.getElementById('panel');
                    result.open = panel.open;
                    const action = [...panel.querySelectorAll('button')].find((b) => b.textContent.trim() === 'View Release');
                    result.installAction = Boolean(
                      [...panel.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Update Host'),
                    );
                    if (action) {
                      result.action = action.textContent.trim();
                      result.disabled = action.disabled;
                      result.openedBeforeClick = window.__notifyOpened.slice();
                      action.click();
                    }
                    result.opened = window.__notifyOpened.slice();
                    result.installPosts = window.__notifyInstallPosts;
                    return result;
                  } finally {
                    window.open = window.__notifySavedOpen;
                    window.fetch = window.__notifySavedFetch;
                    delete window.__notifyOpened;
                    delete window.__notifyInstallPosts;
                    delete window.__notifySavedOpen;
                    delete window.__notifySavedFetch;
                  }
                })()""",
                session_id,
            )
            expected_opened = [[notify_release_url, "_blank", "noopener,noreferrer"]]
            if (
                not notify_check
                or not notify_check.get("open")
                or notify_check.get("action") != "View Release"
                or notify_check.get("disabled")
                or notify_check.get("installAction")
                or notify_check.get("aria") != "Update available"
                or notify_check.get("openedBeforeClick") != []
                or notify_check.get("opened") != expected_opened
                or notify_check.get("installPosts") != 0
            ):
                raise RuntimeError(f"Notify-only update policy check failed: {notify_check!r}")
            notify_requests = network_requests[notify_requests_before:]
            notify_external = [
                request_url
                for request_url in notify_requests
                if not (
                    str(request_url).startswith(f"http://127.0.0.1:{port}/")
                    or str(request_url).startswith(("data:", "blob:"))
                )
            ]
            if notify_external:
                raise RuntimeError(
                    f"Available update state made non-host network requests: {notify_external!r}"
                )
            update_feed_requests = [
                request_url
                for request_url in notify_requests
                if any(marker in str(request_url) for marker in ("github.com", "github.io", "latest.json"))
            ]
            if update_feed_requests:
                raise RuntimeError(
                    f"Web viewer contacted the update feed/release URL: {update_feed_requests!r}"
                )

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

            def wait_until(pred, err_msg: Any, timeout: float = 10.0) -> None:
                dl = time.monotonic() + timeout
                while time.monotonic() < dl:
                    if pred():
                        return
                    time.sleep(0.05)
                msg = err_msg() if callable(err_msg) else err_msg
                raise RuntimeError(msg)

            run_match_screen_checks(
                cdp, session_id, status_state, mode_requests, offer_requests, win_modes, race_hooks, wait_until
            )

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

            run_empty_clipboard_check(ws_url, f"http://127.0.0.1:{port}", status_state, wait_until)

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
            run_bar_checks(cdp, session_id, wait_until)
            cdp.call("Page.navigate", {"url": "about:blank"}, session_id=session_id)

            run_auth_checks(ws_url, f"http://127.0.0.1:{port}/", handler_cls)
            run_missing_webrtc_check(ws_url, f"http://127.0.0.1:{port}/", offer_requests)
            run_unavailable_storage_check(ws_url, f"http://127.0.0.1:{port}/", status_state, offer_requests)
            run_data_saver_offer_check(ws_url, f"http://127.0.0.1:{port}/", status_state, offer_requests, stream_requests)
            run_refresh_rate_checks(ws_url, f"http://127.0.0.1:{port}/", status_state, offer_requests, stream_requests, race_hooks)
            run_autoplay_resume_check(ws_url, f"http://127.0.0.1:{port}/", status_state)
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
