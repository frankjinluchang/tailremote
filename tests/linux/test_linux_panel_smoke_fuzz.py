#!/usr/bin/env python3
"""Suite 3: Linux Wayland Hub UI L1 (Lifecycle), L2 (Fuzzer), L3 (Tray), L4 (Access/toggle previews)."""

from __future__ import annotations

import argparse
import http.server
import json
import math
import os
import re
import shutil
import signal
import socket
import socketserver
import stat
import struct
import zlib
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

DEFAULT_SEED = 0x5441494C52454D31
DEFAULT_L1_CYCLES = 20
DEFAULT_L2_STEPS = 240
DEFAULT_TIMEOUT_S = 60.0

FATAL_RE = re.compile(
    r"(Segmentation fault|Aborted|Assertion|SIGSEGV|SIGABRT|AddressSanitizer|"
    r"UndefinedBehaviorSanitizer|runtime error:|double free|corrupted size|"
    r"wl_display@\d+: error|protocol error|Wayland compositor missing|"
    r"Could not connect to Wayland)",
    re.IGNORECASE,
)

PASS_RE = re.compile(r"\[panel-fuzz\] PASS seed=(\d+) steps=(\d+) frames=(\d+)")

FIREWALL_TAILSCALE_LINES = (
    "Firewall: allow inbound TCP 7443",
    "and UDP 1024–65535 from your tailnet,",
    "or trust the Tailscale interface (tailscale0 on Linux).",
)
FIREWALL_DIRECT_LINES = (
    "Firewall: allow inbound TCP 7444",
    "(Direct port, or your custom port if changed)",
    "and UDP 1024–65535 (media) in the host firewall.",
)
DIRECT_PREVIEW_QR_RECT = (338, 163, 88, 88)
TAILSCALE_PREVIEW_H = 618
DIRECT_PREVIEW_H = 680
ACCESS_PREVIEW_H = 680
ACCESS_EMPTY_PREVIEW_H = 540
ACCESS_DENIED_PREVIEW_H = 596
ACCESS_PREVIEW_W = 460


class ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address) -> None:
        return

    def server_close(self) -> None:
        path = self.server_address
        super().server_close()
        try:
            os.unlink(path)
        except OSError:
            pass


def pick_free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class MockHostState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.direct_enabled = False
        self.direct_port = 7444
        self.status_hits = 0
        self.access_hits = 0
        self.direct_toggles = 0
        self.direct_rotate_attempts = 0
        self.embedded_cursor = True
        self.scroll_direction = "natural"
        self.embedded_cursor_posts = 0
        self.scroll_direction_posts = 0
        self.access_approve = 0
        self.access_deny = 0
        self.access_revoke = 0
        self.access_remove_denied = 0
        self.access_bad_requests = 0
        self.forbidden_headers = 0
        self.forbidden_header_names: set[str] = set()
        now = int(time.time())
        self.access_pending: list[dict[str, object]] = [
            {
                "id": "req-mock-pending-1",
                "code": "KQMWXA",
                "name": "Mock Pending Linux",
                "platform": "linux",
                "transport": "serve",
                "ip": "100.64.0.12",
                "login": "frank@example.com",
                "createdAt": now - 120,
                "expiresAt": now + 480,
            },
            {
                "id": "req-mock-pending-2",
                "code": "HFRDZU",
                "name": "Mock Pending iPhone",
                "platform": "ios",
                "transport": "direct",
                "ip": "100.64.0.23",
                "login": "",
                "createdAt": now - 35,
                "expiresAt": now + 565,
            },
        ]
        self.access_devices: list[dict[str, object]] = [
            {
                "id": "dev-mock-approved-1",
                "name": "Mock Approved Linux",
                "platform": "linux",
                "unattended": False,
                "transport": "serve",
                "ip": "100.64.0.12",
                "login": "frank@example.com",
                "createdAt": now - 3 * 86400,
                "lastSeen": now - 45,
                "activeSessions": 1,
                "secure": True,
            },
            {
                "id": "dev-mock-approved-2",
                "name": "Mock Approved Mac",
                "platform": "macos",
                "unattended": True,
                "transport": "unattended",
                "ip": "100.64.0.44",
                "login": "",
                "createdAt": now - 10 * 86400,
                "lastSeen": now - 7200,
                "activeSessions": 0,
                "secure": True,
            },
        ]
        self.access_denied: list[dict[str, object]] = [
            {"ip": "100.64.0.77", "transport": "serve"},
            {"ip": "100.64.0.88", "transport": "direct"},
        ]


def start_mock_host(
    state: MockHostState, cfg_home: Path
) -> tuple[ThreadingUnixHTTPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def _check_headers(self) -> None:
            for name in self.headers.keys():
                lname = name.lower()
                if lname in ("x-tailremote-local", "origin"):
                    with state.lock:
                        state.forbidden_headers += 1
                        state.forbidden_header_names.add(lname)

        def _send_json(self, code: int, payload: dict[str, object]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            self._check_headers()
            path = self.path.split("?", 1)[0]
            if path == "/api/status":
                with state.lock:
                    state.status_hits += 1
                    payload = {
                        "name": "omarchy-fuzz-host",
                        "url": "https://omarchy-fuzz-host.tail9a2f.ts.net:7443",
                        "connections": 0,
                        "embeddedCursor": state.embedded_cursor,
                        "scrollDirection": state.scroll_direction,
                        "direct": {
                            "enabled": state.direct_enabled,
                            "port": state.direct_port,
                        },
                        "update": {"current": "1.3.0-dev"},
                        "displays": [{"id": "eDP-1", "isVirtual": False, "headless": False}],
                    }
                self._send_json(200, payload)
                return
            if path == "/api/access":
                with state.lock:
                    state.access_hits += 1
                    payload = {
                        "enabled": True,
                        "limits": {
                            "maxPending": 32,
                            "maxPendingPerIp": 8,
                            "maxDevices": 64,
                            "pendingTtlSec": 600,
                        },
                        "pending": [dict(p) for p in state.access_pending],
                        "devices": [dict(d) for d in state.access_devices],
                        "denied": [dict(b) for b in state.access_denied],
                    }
                self._send_json(200, payload)
                return
            self._send_json(404, {"error": "not found"})

        def _pop_pending(self, rid: str) -> dict[str, object] | None:
            for idx, item in enumerate(state.access_pending):
                if item.get("id") == rid:
                    return state.access_pending.pop(idx)
            return None

        def _pop_device(self, did: str) -> dict[str, object] | None:
            for idx, item in enumerate(state.access_devices):
                if item.get("id") == did:
                    return state.access_devices.pop(idx)
            return None

        def do_POST(self) -> None:
            self._check_headers()
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(max(0, min(length, 65536)))
            path = self.path.split("?", 1)[0]
            try:
                data = json.loads(body.decode("utf-8") or "{}")
            except (json.JSONDecodeError, UnicodeDecodeError):
                data = None

            if path == "/api/direct":
                if not isinstance(data, dict):
                    self._send_json(400, {"error": "invalid json"})
                    return
                with state.lock:
                    if isinstance(data.get("enabled"), bool):
                        state.direct_enabled = data["enabled"]
                        state.direct_toggles += 1
                    if data.get("rotate") is True:
                        # Legacy token rotation must never be requested by the
                        # approval-only panel; count attempts so tests can assert it.
                        state.direct_rotate_attempts += 1
                    payload = {
                        "enabled": state.direct_enabled,
                        "port": state.direct_port,
                    }
                self._send_json(200, payload)
                return

            if path == "/api/embedded-cursor":
                if not isinstance(data, dict) or not isinstance(data.get("enabled"), bool):
                    with state.lock:
                        state.access_bad_requests += 1
                    self._send_json(400, {"ok": False, "error": "enabled must be a boolean"})
                    return
                with state.lock:
                    state.embedded_cursor = bool(data["enabled"])
                    state.embedded_cursor_posts += 1
                    enabled = state.embedded_cursor
                self._send_json(200, {"ok": True, "enabled": enabled})
                return

            if path == "/api/scroll-direction":
                direction = data.get("direction") if isinstance(data, dict) else None
                if direction not in ("natural", "traditional"):
                    with state.lock:
                        state.access_bad_requests += 1
                    self._send_json(400, {"ok": False, "error": "invalid scroll direction"})
                    return
                with state.lock:
                    state.scroll_direction = direction
                    state.scroll_direction_posts += 1
                    current = state.scroll_direction
                self._send_json(200, {"ok": True, "direction": current})
                return

            if path.startswith("/api/access/pending/"):
                rest = urllib.parse.unquote(path[len("/api/access/pending/"):])
                if rest.endswith("/approve"):
                    rid = rest[:-len("/approve")]
                    if not body.strip() or not isinstance(data, dict) or data:
                        with state.lock:
                            state.access_bad_requests += 1
                        self._send_json(400, {"error": "Invalid approval request."})
                        return
                    with state.lock:
                        req = self._pop_pending(rid)
                        if req is None:
                            payload = None
                        else:
                            dev_id = f"dev-{rid}-trusted"
                            now = int(time.time())
                            state.access_devices.append({
                                "id": dev_id,
                                "name": req.get("name", ""),
                                "platform": req.get("platform", ""),
                                "unattended": False,
                                "transport": req.get("transport", "serve"),
                                "ip": req.get("ip", ""),
                                "login": req.get("login", ""),
                                "createdAt": now,
                                "lastSeen": now,
                                "activeSessions": 0,
                                "secure": True,
                            })
                            state.access_approve += 1
                            payload = {"ok": True, "deviceId": dev_id}
                    if payload is None:
                        self._send_json(404, {"error": "Approval request not found", "code": "not-found"})
                    else:
                        self._send_json(200, payload)
                    return
                if rest.endswith("/deny"):
                    rid = rest[:-len("/deny")]
                    with state.lock:
                        req = self._pop_pending(rid)
                        if req is not None:
                            state.access_deny += 1
                    if req is None:
                        self._send_json(404, {"error": "Approval request not found", "code": "not-found"})
                    else:
                        self._send_json(200, {"ok": True})
                    return

            if path == "/api/access/denied/remove":
                valid = (
                    isinstance(data, dict)
                    and set(data) == {"ip", "transport"}
                    and isinstance(data.get("ip"), str)
                    and bool(data["ip"])
                    and data.get("transport") in ("serve", "direct")
                )
                if not valid:
                    with state.lock:
                        state.access_bad_requests += 1
                    self._send_json(400, {"error": "Invalid deny-list request."})
                    return
                with state.lock:
                    matches = [
                        idx
                        for idx, item in enumerate(state.access_denied)
                        if item.get("ip") == data["ip"]
                        and item.get("transport") == data["transport"]
                    ]
                    removed = state.access_denied.pop(matches[0]) if matches else None
                    if removed is not None:
                        state.access_remove_denied += 1
                if removed is None:
                    self._send_json(404, {"error": "Unknown denied source."})
                else:
                    self._send_json(200, {"ok": True})
                return

            if path.startswith("/api/access/devices/") and path.endswith("/revoke"):
                did = urllib.parse.unquote(path[len("/api/access/devices/"):-len("/revoke")])
                with state.lock:
                    dev = self._pop_device(did)
                    sessions = int(dev.get("activeSessions", 0)) if dev is not None else 0
                    if dev is not None:
                        state.access_revoke += 1
                if dev is None:
                    self._send_json(404, {"error": "Device not found", "code": "not-found"})
                else:
                    self._send_json(200, {"ok": True, "sessionsClosed": sessions})
                return

            self._send_json(404, {"error": "not found"})

    port = pick_free_port()
    admin_dir = Path(cfg_home) / "tailremote"
    admin_dir.mkdir(parents=True, exist_ok=True)
    admin_dir.chmod(0o700)
    sock_path = admin_dir / f"admin-{port}.sock"
    try:
        sock_path.unlink()
    except FileNotFoundError:
        pass
    server = ThreadingUnixHTTPServer(str(sock_path), Handler)
    server.server_name = "localhost"
    server.server_port = port
    os.chmod(sock_path, 0o600)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def read_proc_metrics(pid: int) -> tuple[int, int] | None:
    try:
        fd_count = len(os.listdir(f"/proc/{pid}/fd"))
        rss_kb = 0
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        rss_kb = int(parts[1])
                    break
        return fd_count, rss_kb
    except (FileNotFoundError, ProcessLookupError, PermissionError, ValueError):
        return None


def _hypr_sig_live(sig: str, env: dict[str, str]) -> bool:
    if not sig or not shutil.which("hyprctl"):
        return False
    probe_env = env.copy()
    probe_env["HYPRLAND_INSTANCE_SIGNATURE"] = sig
    try:
        r = subprocess.run(
            ["hyprctl", "clients", "-j"],
            env=probe_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=1.5,
            check=False,
        )
        return r.returncode == 0
    except Exception:
        return False


def detect_hyprland_sig(env: dict[str, str]) -> str | None:
    if env.get("HYPRLAND_INSTANCE_SIGNATURE"):
        sig = env["HYPRLAND_INSTANCE_SIGNATURE"]
        return sig if _hypr_sig_live(sig, env) else None
    xdg_rt = env.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    hypr_dir = Path(xdg_rt) / "hypr"
    if not hypr_dir.is_dir():
        return None
    for entry in sorted(hypr_dir.iterdir()):
        if entry.is_dir() and _hypr_sig_live(entry.name, env):
            return entry.name
    return None


def hypr_window_exists(pid: int, env: dict[str, str]) -> bool | None:
    if not shutil.which("hyprctl") or not env.get("HYPRLAND_INSTANCE_SIGNATURE"):
        return None
    try:
        out = subprocess.check_output(
            ["hyprctl", "clients", "-j"],
            env=env,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
            text=True,
        )
        clients = json.loads(out)
        if not isinstance(clients, list):
            return None
        return any(isinstance(c, dict) and int(c.get("pid", -1)) == pid for c in clients)
    except Exception:
        return None


def hypr_close_window(pid: int, env: dict[str, str]) -> bool:
    if not shutil.which("hyprctl") or not env.get("HYPRLAND_INSTANCE_SIGNATURE"):
        return False
    try:
        r = subprocess.run(
            ["hyprctl", "dispatch", "closewindow", f"pid:{pid}"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
            check=False,
        )
        if r.returncode == 0:
            return True
        lua = f"local w=hl.get_window('pid:{pid}'); if w then hl.dispatch(hl.dsp.window.close({{window=w}})) end"
        r2 = subprocess.run(
            ["hyprctl", "eval", lua],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
            check=False,
        )
        return r2.returncode == 0
    except Exception:
        return False


def kill_process_group(pid: int, sig: int) -> None:
    try:
        os.killpg(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def build_isolated_env(tmp_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    cfg_dir = tmp_dir / "config"
    bin_dir = tmp_dir / "bin"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)

    stub_tools = (
        "wl-copy",
        "xdg-open",
        "omarchy-launch-webapp",
        "google-chrome-stable",
        "google-chrome",
        "chromium",
        "brave",
        "notify-send",
        "xdg-terminal-exec",
        "ghostty",
        "alacritty",
        "kitty",
        "foot",
        "wezterm",
        "konsole",
        "gnome-terminal",
        "xterm",
        "claude",
        "codex",
        "opencode",
        "gemini",
        "copilot",
    )
    for tool in stub_tools:
        stub = bin_dir / tool
        if tool == "omarchy-launch-webapp":
            stub.write_text(
                f"#!/bin/sh\nprintf '%s\\n' \"$1\" >> '{tmp_dir / 'webapp_launches.log'}'\nexit 0\n",
                encoding="utf-8",
            )
        else:
            stub.write_text("#!/bin/sh\ncat >/dev/null 2>&1 || true\nexit 0\n", encoding="utf-8")
        script = stub.read_text(encoding="utf-8")
        script = script.replace("#!/bin/sh\n", f"#!/bin/sh\nif [ \"$TAILREMOTE_PANEL_INPUT_PHASE\" = clipped ]; then printf '%s\\n' '{tool}' >> '{tmp_dir / 'clipped_actions.log'}'; fi\n")
        stub.write_text(script, encoding="utf-8")
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    env["XDG_CONFIG_HOME"] = str(cfg_dir)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["TAILREMOTE_PANEL_TRACE_MAPPED"] = "1"
    env["TAILREMOTE_PANEL_NO_PEER_PROBE"] = "1"
    env.pop("TAILREMOTE_ADMIN_SOCKET", None)
    env.pop("TAILREMOTE_HOST_PORT", None)
    sig = detect_hyprland_sig(env)
    if sig:
        env["HYPRLAND_INSTANCE_SIGNATURE"] = sig
    return env


def run_l1_lifecycle(
    binary: Path,
    mock_port: int,
    cycles: int,
    env: dict[str, str],
    state: MockHostState,
    deadline: float,
) -> dict[str, object]:
    t0 = time.monotonic()
    has_hypr = bool(shutil.which("hyprctl") and env.get("HYPRLAND_INSTANCE_SIGNATURE"))
    fd_samples: list[int] = []
    rss_samples: list[int] = []
    status_before = state.status_hits
    access_before = state.access_hits

    for idx in range(cycles):
        if time.monotonic() >= deadline:
            raise RuntimeError(f"L1 timed out before cycle {idx + 1}/{cycles}")
        with tempfile.TemporaryFile(mode="w+b") as out_f, tempfile.TemporaryFile(mode="w+b") as err_f:
            proc = subprocess.Popen(
                [str(binary), "panel", "--no-tray", "--port", str(mock_port)],
                env=env,
                stdout=out_f,
                stderr=err_f,
                start_new_session=True,
            )
            try:
                mapped = False
                wait_deadline = min(time.monotonic() + 3.0, deadline)
                while time.monotonic() < wait_deadline:
                    if proc.poll() is not None:
                        break
                    if has_hypr:
                        if hypr_window_exists(proc.pid, env) is True:
                            mapped = True
                            break
                        time.sleep(0.025)
                    else:
                        out_f.seek(0)
                        if b"[panel] mapped\n" in out_f.read():
                            mapped = True
                            break
                        time.sleep(0.025)

                if proc.poll() is not None:
                    proc.wait(timeout=2.0)
                    out_f.seek(0)
                    err_f.seek(0)
                    out = out_f.read().decode("utf-8", errors="replace")
                    err = err_f.read().decode("utf-8", errors="replace")
                    raise RuntimeError(
                        f"L1 cycle {idx + 1}/{cycles} exited early (rc={proc.returncode}): {(err or out).strip()}"
                    )
                if not mapped:
                    raise RuntimeError(f"L1 cycle {idx + 1}/{cycles} Wayland window did not map before timeout")

                time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
                metrics = read_proc_metrics(proc.pid)
                if metrics is not None:
                    fd_samples.append(metrics[0])
                    rss_samples.append(metrics[1])

                if proc.poll() is not None:
                    raise RuntimeError(
                        f"L1 cycle {idx + 1}/{cycles} exited before close (rc={proc.returncode})"
                    )

                closed = False
                if has_hypr and (idx % 2 == 0):
                    closed = hypr_close_window(proc.pid, env)
                if not closed:
                    kill_process_group(proc.pid, signal.SIGTERM)

                rem = max(0.05, deadline - time.monotonic())
                try:
                    proc.wait(timeout=min(4.0, rem))
                except subprocess.TimeoutExpired:
                    method = "closewindow" if closed else "SIGTERM"
                    raise RuntimeError(f"L1 cycle {idx + 1}/{cycles} did not exit after {method}")
            finally:
                if proc.poll() is None:
                    kill_process_group(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=2.0)
                else:
                    kill_process_group(proc.pid, signal.SIGKILL)

            out_f.seek(0)
            err_f.seek(0)
            out = out_f.read().decode("utf-8", errors="replace")
            err = err_f.read().decode("utf-8", errors="replace")
            if proc.returncode != 0:
                raise RuntimeError(
                    f"L1 cycle {idx + 1}/{cycles} non-zero exit (rc={proc.returncode}): {(err or out).strip()}"
                )
            if FATAL_RE.search(err) or FATAL_RE.search(out):
                raise RuntimeError(f"L1 cycle {idx + 1}/{cycles} fatal output: {(err or out).strip()}")

    if not fd_samples:
        raise RuntimeError("L1 failed to collect /proc/<pid>/fd samples")

    fd_delta = max(fd_samples) - min(fd_samples)
    rss_delta_kb = max(rss_samples) - min(rss_samples)
    status_delta = state.status_hits - status_before
    access_delta = state.access_hits - access_before

    if fd_delta > 4:
        raise RuntimeError(f"L1 FD instability: min={min(fd_samples)} max={max(fd_samples)} delta={fd_delta}")
    if rss_delta_kb > 24576:
        raise RuntimeError(f"L1 RSS instability: min={min(rss_samples)}KiB max={max(rss_samples)}KiB")
    if status_delta < cycles:
        raise RuntimeError(f"L1 expected >= {cycles} /api/status hits, got {status_delta}")
    if access_delta < cycles:
        raise RuntimeError(f"L1 expected >= {cycles} /api/access hits, got {access_delta}")

    return {
        "cycles": cycles,
        "elapsed_s": time.monotonic() - t0,
        "fd_min": min(fd_samples),
        "fd_max": max(fd_samples),
        "fd_delta": fd_delta,
        "rss_min_kb": min(rss_samples),
        "rss_max_kb": max(rss_samples),
        "rss_delta_kb": rss_delta_kb,
        "status_hits": status_delta,
        "access_hits": access_delta,
    }


class TcpAcceptCounter:
    """Counts TCP accepts on an ephemeral loopback port during a panel run."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = int(self.sock.getsockname()[1])
        self.sock.listen(16)
        self.sock.settimeout(0.05)
        self._lock = threading.Lock()
        self._count = 0
        self._stop = False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while True:
            with self._lock:
                if self._stop:
                    return
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self._lock:
                self._count += 1
            try:
                conn.close()
            except OSError:
                pass

    @property
    def count(self) -> int:
        with self._lock:
            return self._count

    def close(self) -> None:
        with self._lock:
            self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def run_panel_no_tcp_case(
    label: str,
    binary: Path,
    env: dict[str, str],
    deadline: float,
) -> dict[str, object]:
    t0 = time.monotonic()
    probe = TcpAcceptCounter()
    out_f = tempfile.TemporaryFile(mode="w+b")
    err_f = tempfile.TemporaryFile(mode="w+b")
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            [str(binary), "panel", "--no-tray", "--port", str(probe.port)],
            env=env,
            stdout=out_f,
            stderr=err_f,
            start_new_session=True,
        )
        mapped = False
        wait_deadline = min(time.monotonic() + 3.0, deadline)
        while time.monotonic() < wait_deadline:
            if proc.poll() is not None:
                break
            out_f.seek(0)
            if b"[panel] mapped\n" in out_f.read():
                mapped = True
                break
            time.sleep(0.025)
        if proc.poll() is not None:
            out_f.seek(0)
            err_f.seek(0)
            out = out_f.read().decode("utf-8", errors="replace")
            err = err_f.read().decode("utf-8", errors="replace")
            raise RuntimeError(
                f"L1b {label}: panel exited early (rc={proc.returncode}): {(err or out).strip()}"
            )
        if not mapped:
            raise RuntimeError(f"L1b {label}: panel Wayland window did not map before timeout")

        # Give the panel time to attempt status/access requests while ensuring
        # it never falls back to the loopback TCP port.
        time.sleep(min(0.5, max(0.0, deadline - time.monotonic())))
        if proc.poll() is not None:
            raise RuntimeError(f"L1b {label}: panel exited during fallback check (rc={proc.returncode})")
        accepts = probe.count
        if accepts != 0:
            raise RuntimeError(f"L1b {label}: panel fell back to TCP ({accepts} connection(s))")

        kill_process_group(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=min(4.0, max(0.05, deadline - time.monotonic())))
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"L1b {label}: panel did not exit after SIGTERM")
        finally:
            if proc.poll() is None:
                kill_process_group(proc.pid, signal.SIGKILL)
                proc.wait(timeout=2.0)
        out_f.seek(0)
        err_f.seek(0)
        out = out_f.read().decode("utf-8", errors="replace")
        err = err_f.read().decode("utf-8", errors="replace")
        if proc.returncode != 0:
            raise RuntimeError(
                f"L1b {label}: panel non-zero exit (rc={proc.returncode}): {(err or out).strip()}"
            )
        if FATAL_RE.search(err) or FATAL_RE.search(out):
            raise RuntimeError(f"L1b {label}: panel fatal output: {(err or out).strip()}")
        if probe.count != 0:
            raise RuntimeError(f"L1b {label}: panel fell back to TCP after shutdown")
        return {"elapsed_s": time.monotonic() - t0, "port": probe.port}
    finally:
        if proc is not None and proc.poll() is None:
            kill_process_group(proc.pid, signal.SIGKILL)
            proc.wait(timeout=2.0)
        probe.close()
        out_f.close()
        err_f.close()


def run_l1_no_tcp_fallback(
    binary: Path,
    env: dict[str, str],
    tmp_dir: Path,
    deadline: float,
) -> dict[str, object]:
    """Missing/permission-denied admin sockets must never fall back to TCP."""
    t0 = time.monotonic()

    # Case A: no admin socket exists for this port (default config directory).
    env_a = env.copy()
    result_a = run_panel_no_tcp_case("missing admin socket", binary, env_a, deadline)
    sock_a = (Path(env_a["XDG_CONFIG_HOME"]) / "tailremote" /
              f"admin-{result_a['port']}.sock")
    if sock_a.exists():
        raise RuntimeError(f"L1b created a socket unexpectedly: {sock_a}")

    # Case B: the explicit admin socket path is under a non-searchable config
    # dir chmod'ed to 0000; client-side override validation refuses it before
    # connect() (the host would reject the same non-0700 parent).
    denied_root = tmp_dir / "denied-config"
    denied_dir = denied_root / "tailremote"
    denied_dir.mkdir(parents=True)
    denied_dir.chmod(0o000)
    env_b = env.copy()
    env_b["XDG_CONFIG_HOME"] = str(denied_root)
    env_b["TAILREMOTE_ADMIN_SOCKET"] = str(denied_dir / "admin.sock")
    try:
        result_b = run_panel_no_tcp_case("permission denied", binary, env_b, deadline)
    finally:
        denied_dir.chmod(0o700)

    # Case C: the explicit override lives in a group-writable parent that does
    # contain a live listening socket. The panel must refuse the override
    # before connect(), so the listener must never accept a connection.
    override_root = tmp_dir / "override-shared"
    override_dir = override_root / "shared"
    override_dir.mkdir(parents=True)
    override_dir.chmod(0o770)
    override_sock = override_dir / "admin.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(override_sock))
    listener.listen(4)
    listener.setblocking(False)
    env_c = env.copy()
    env_c["TAILREMOTE_ADMIN_SOCKET"] = str(override_sock)
    try:
        result_c = run_panel_no_tcp_case("insecure override", binary, env_c, deadline)
        try:
            accepted, _ = listener.accept()
        except BlockingIOError:
            accepted = None
        if accepted is not None:
            accepted.close()
            raise RuntimeError(
                "L1b: panel connected to a TAILREMOTE_ADMIN_SOCKET override in a "
                f"group-writable parent: {override_sock}"
            )
    finally:
        listener.close()
        try:
            override_sock.unlink()
        except FileNotFoundError:
            pass
        override_dir.chmod(0o700)

    return {
        "elapsed_s": time.monotonic() - t0,
        "cases": 3,
        "ports": (result_a["port"], result_b["port"], result_c["port"]),
        "tcp_accepts": 0,
    }


def run_l2_fuzz(
    binary: Path,
    mock_port: int,
    seed: int,
    total_steps: int,
    env: dict[str, str],
    state: MockHostState,
    deadline: float,
) -> dict[str, object]:
    t0 = time.monotonic()
    if total_steps >= 3:
        reopen_steps = max(1, total_steps // 10)
        primary_steps = total_steps - 2 * reopen_steps
        sessions = [
            (seed, primary_steps),
            (seed ^ 0x1111, reopen_steps),
            (seed ^ 0x2222, reopen_steps),
        ]
    else:
        sessions = [(seed, total_steps)]

    total_done = 0
    total_frames = 0
    primary_sampled = False
    start_fd = end_fd = peak_fd = 0
    start_rss = end_rss = peak_rss = 0
    toggles_before = state.direct_toggles
    rotate_attempts_before = state.direct_rotate_attempts

    for s_idx, (s_seed, s_steps) in enumerate(sessions):
        if time.monotonic() >= deadline:
            raise RuntimeError(f"L2 timed out before session {s_idx + 1}/{len(sessions)}")
        s_fds: list[int] = []
        s_rss: list[int] = []
        with tempfile.TemporaryFile(mode="w+b") as out_f, tempfile.TemporaryFile(mode="w+b") as err_f:
            proc = subprocess.Popen(
                [
                    str(binary),
                    "panel",
                    "--port",
                    str(mock_port),
                    "--fuzz-seed",
                    str(s_seed),
                    "--fuzz-steps",
                    str(s_steps),
                ],
                env=env,
                stdout=out_f,
                stderr=err_f,
                start_new_session=True,
            )
            try:
                while proc.poll() is None:
                    m = read_proc_metrics(proc.pid)
                    if m is not None:
                        s_fds.append(m[0])
                        s_rss.append(m[1])
                    if time.monotonic() >= deadline:
                        kill_process_group(proc.pid, signal.SIGKILL)
                        raise RuntimeError(f"L2 session {s_idx + 1} exceeded total timeout budget")
                    time.sleep(0.015)
                rem = max(0.05, deadline - time.monotonic())
                proc.wait(timeout=min(3.0, rem))
            finally:
                if proc.poll() is None:
                    kill_process_group(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=2.0)
                else:
                    kill_process_group(proc.pid, signal.SIGKILL)
            out_f.seek(0)
            err_f.seek(0)
            out = out_f.read().decode("utf-8", errors="replace")
            err = err_f.read().decode("utf-8", errors="replace")

        if proc.returncode != 0:
            raise RuntimeError(
                f"L2 session {s_idx + 1} failed (rc={proc.returncode}): {(err or out).strip()}"
            )
        if FATAL_RE.search(err or "") or FATAL_RE.search(out or ""):
            raise RuntimeError(f"L2 session {s_idx + 1} fatal output: {(err or out).strip()}")

        if "[panel-fuzz] body-scroll PASS" not in out:
            raise RuntimeError("L2 missing body scroll input checks")
        if "[panel-fuzz] resize-during-drag PASS" not in out:
            raise RuntimeError("L2 missing resize during scrollbar drag checks")
        match = PASS_RE.search(out or "")
        if not match:
            raise RuntimeError(f"L2 session {s_idx + 1} missing PASS marker in stdout: {(out or '').strip()}")
        done_seed = int(match.group(1))
        done_steps = int(match.group(2))
        done_frames = int(match.group(3))
        if done_seed != s_seed or done_steps != s_steps or done_frames <= 0:
            raise RuntimeError(
                f"L2 session {s_idx + 1} unexpected marker: "
                f"seed={done_seed}/{s_seed}, steps={done_steps}/{s_steps}, frames={done_frames}"
            )

        total_done += done_steps
        total_frames += done_frames
        if s_idx == 0:
            if len(s_fds) < 2 or len(s_rss) < 2:
                raise RuntimeError(
                    f"L2 collected insufficient /proc/<pid> samples: fd={len(s_fds)}, rss={len(s_rss)}"
                )
            steady = [(f, r) for f, r in zip(s_fds, s_rss) if f >= 5 and r >= 8192]
            samples = steady if len(steady) >= 2 else list(zip(s_fds, s_rss))
            start_fd, start_rss = samples[0]
            end_fd, end_rss = samples[-1]
            peak_fd = max(f for f, _ in samples)
            peak_rss = max(r for _, r in samples)
            primary_sampled = True

    if not primary_sampled:
        raise RuntimeError("L2 failed to record primary session resource samples")

    fd_delta = end_fd - start_fd
    rss_delta_kb = end_rss - start_rss
    direct_toggles = state.direct_toggles - toggles_before
    direct_rotate_attempts = state.direct_rotate_attempts - rotate_attempts_before

    if total_done < 200:
        raise RuntimeError(f"L2 executed only {total_done} steps (< 200)")
    if fd_delta > 4 or (peak_fd - start_fd) > 8:
        raise RuntimeError(f"L2 FD leak detected: start={start_fd} peak={peak_fd} end={end_fd}")
    if rss_delta_kb > 32768:
        raise RuntimeError(f"L2 RSS growth exceeded 32 MiB: start={start_rss}KiB end={end_rss}KiB")
    if direct_toggles <= 0:
        raise RuntimeError("L2 did not exercise Direct Network toggle endpoint")
    if direct_rotate_attempts != 0:
        raise RuntimeError("L2 issued legacy Direct Network token rotation requests")
    launch_log = Path(env["XDG_CONFIG_HOME"]).parent / "webapp_launches.log"
    webapp_launches = [
        line.strip() for line in launch_log.read_text(encoding="utf-8").splitlines() if line.strip()
    ] if launch_log.is_file() else []
    if not webapp_launches or not all(u.startswith("https://") for u in webapp_launches):
        raise RuntimeError(f"L2 expected valid https:// peer Connect launches, got {webapp_launches!r}")

    return {
        "sessions": len(sessions),
        "steps": total_done,
        "frames": total_frames,
        "elapsed_s": time.monotonic() - t0,
        "fd_start": start_fd,
        "fd_peak": peak_fd,
        "fd_end": end_fd,
        "fd_delta": fd_delta,
        "rss_start_kb": start_rss,
        "rss_peak_kb": peak_rss,
        "rss_end_kb": end_rss,
        "rss_delta_kb": rss_delta_kb,
        "direct_toggles": direct_toggles,
        "direct_rotate_attempts": direct_rotate_attempts,
        "webapp_launches": len(webapp_launches),
    }


def read_png_rows(path: Path) -> tuple[int, list[bytes]]:
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    pos, packed = 8, bytearray()
    width = height = channels = 0
    while pos < len(data):
        size = struct.unpack_from(">I", data, pos)[0]
        tag = data[pos + 4:pos + 8]
        chunk = data[pos + 8:pos + 8 + size]
        if tag == b"IHDR":
            width, height, depth, color, _, _, interlace = struct.unpack(">IIBBBBB", chunk)
            assert depth == 8 and color in (2, 6) and interlace == 0
            channels = 3 if color == 2 else 4
        elif tag == b"IDAT":
            packed.extend(chunk)
        pos += size + 12
    raw, rows = zlib.decompress(packed), []
    stride = width * channels
    previous = bytearray(stride)
    for y in range(height):
        offset = y * (stride + 1)
        kind = raw[offset]
        row = bytearray(raw[offset + 1:offset + 1 + stride])
        for x in range(stride):
            a = row[x - channels] if x >= channels else 0
            b = previous[x]
            c = previous[x - channels] if x >= channels else 0
            if kind == 1: value = a
            elif kind == 2: value = b
            elif kind == 3: value = (a + b) // 2
            elif kind == 4:
                estimate = a + b - c
                distances = (abs(estimate - a), abs(estimate - b), abs(estimate - c))
                value = (a, b, c)[distances.index(min(distances))]
            else:
                assert kind == 0
                value = 0
            row[x] = (row[x] + value) & 255
        rows.append(bytes(row))
        previous = row
    return channels, rows


def verify_body_scroll_images(directory: Path) -> None:
    # Mirrors tr_panel_view.h / fuzz_check_body_scroll(): 460x448 viewport,
    # 46px header, 42px footer, and the fixed 86px host-options strip directly
    # above the footer (34px embedded-cursor row + 44px mouse-scroll row +
    # 2*4px padding). The scrollable body viewport stops at host_options.y.
    height = 448
    body_top = 46
    footer_top = height - 42
    body_bottom = footer_top - 86
    for mode in range(3):
        images = [read_png_rows(directory / f"scroll-{mode}-{frame}.png") for frame in range(5)]
        channels, top = images[0]
        assert len(top) == height and len(top[0]) == 460 * channels
        for _, rows in images[1:]:
            assert rows[:body_top] == top[:body_top], "header moved with body"
            assert rows[body_bottom:] == top[body_bottom:], "host options/footer moved with body"
        assert images[3][1] != top, "share focus ring missing"
        assert images[4][1] != images[2][1], "peer focus ring missing"
        shifted = images[1][1]
        assert any(top[y] != shifted[y] for y in range(body_top, body_bottom)), "body did not move"
        for y in range(body_top, body_bottom - 64):
            assert shifted[y][18 * channels:440 * channels] == top[y + 64][18 * channels:440 * channels], (
                f"Share and My Devices must move together: mode={mode}, y={y}"
            )


def png_dimensions(path: Path) -> tuple[int, int]:
    data = path.read_bytes()[:24]
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise RuntimeError(f"Not a PNG preview: {path}")
    return struct.unpack(">II", data[16:24])


def luma_counts(
    rows: list[bytes],
    channels: int,
    rect: tuple[int, int, int, int],
    bright_threshold: float,
    dark_threshold: float,
) -> tuple[int, int, int]:
    x0, y0, w, h = rect
    bright = dark = 0
    for y in range(y0, y0 + h):
        row = rows[y]
        for x in range(x0, x0 + w):
            r, g, b = row[x * channels:x * channels + 3]
            lum = 0.2126 * r + 0.7152 * g + 0.0722 * b
            if lum > bright_threshold:
                bright += 1
            elif lum < dark_threshold:
                dark += 1
    return bright, dark, w * h


def render_panel_preview(
    binary: Path,
    env: dict[str, str],
    preview_home: Path,
    out_path: Path,
    extra_env: dict[str, str] | None = None,
) -> Path:
    preview_env = {k: v for k, v in env.items() if not k.startswith("TAILREMOTE_PREVIEW_")}
    preview_home.mkdir(parents=True, exist_ok=True)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    preview_env["HOME"] = str(preview_home)
    if extra_env:
        preview_env.update(extra_env)
    result = subprocess.run(
        [str(binary), "panel", "--render-preview", str(out_path), "--scale", "1"],
        env=preview_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=25.0,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"Preview render failed for {out_path.name} "
            f"(rc={result.returncode}): {result.stdout.strip()}"
        )
    if not out_path.is_file():
        raise RuntimeError(f"Preview render did not produce {out_path}")
    return out_path


def verify_panel_previews(
    binary: Path, env: dict[str, str], tmp_dir: Path
) -> dict[str, object]:
    previews = tmp_dir / "previews"
    home = tmp_dir / "preview-home"

    blob = binary.read_bytes()
    for line in FIREWALL_TAILSCALE_LINES + FIREWALL_DIRECT_LINES:
        if line.encode("utf-8") not in blob:
            raise RuntimeError(f"Firewall guidance missing from panel binary: {line!r}")
    for legacy in ("Rotate Token", "Direct Network token rotated", "Auth Token:",
                   "Approve once", "Always trust", "Always Trust", "Allow Once",
                   "Allow once", "Trusting",
                   "Remembered in memory only while TailRemote is running or sharing.",
                   "Denying blocks this IP until TailRemote restarts."):
        if legacy.encode("utf-8") in blob:
            raise RuntimeError(f"Legacy UI string still present in panel binary: {legacy!r}")
    if b"Approve\x00" not in blob:
        raise RuntimeError("Persistent approval label 'Approve' missing from panel binary")
    for required in (
        "Blocked Sources",
        "No blocked sources",
        "Blocked sources are stored on disk until removed.",
        "Remove only lets the source ask again. It does not approve.",
        "Denying stores this IP as a blocked source on disk until it is removed.",
        "Removing it only lets the source ask again. It does not approve.",
    ):
        if required.encode("utf-8") not in blob:
            raise RuntimeError(f"Required access UI string missing from panel binary: {required!r}")

    default_png = render_panel_preview(binary, env, home, previews / "default.png")
    default_again = render_panel_preview(binary, env, home, previews / "default-again.png")
    if default_png.read_bytes() != default_again.read_bytes():
        raise RuntimeError("Preview rendering is not deterministic for identical state")
    if png_dimensions(default_png) != (ACCESS_PREVIEW_W, TAILSCALE_PREVIEW_H):
        raise RuntimeError(f"Tailscale preview has unexpected dimensions: {png_dimensions(default_png)}")
    channels, rows = read_png_rows(default_png)
    note_bright, _, _ = luma_counts(rows, channels, (34, 210, 392, 48), 90.0, 40.0)
    if note_bright < 300:
        raise RuntimeError(f"Tailscale firewall note not visible (bright pixels={note_bright})")

    direct_png = render_panel_preview(
        binary, env, home, previews / "direct.png",
        {"TAILREMOTE_PREVIEW_TAB": "direct", "TAILREMOTE_PREVIEW_DIRECT": "1"},
    )
    if png_dimensions(direct_png) != (ACCESS_PREVIEW_W, DIRECT_PREVIEW_H):
        raise RuntimeError(f"Direct preview has unexpected dimensions: {png_dimensions(direct_png)}")
    channels, rows = read_png_rows(direct_png)
    direct_note_bright, _, _ = luma_counts(rows, channels, (34, 277, 392, 48), 90.0, 40.0)
    if direct_note_bright < 300:
        raise RuntimeError(f"Direct firewall note not visible (bright pixels={direct_note_bright})")
    x0, y0, qw, qh = DIRECT_PREVIEW_QR_RECT
    qr_bright, qr_dark, _ = luma_counts(rows, channels, (x0, y0, qw, qh), 200.0, 60.0)
    if qr_bright < 1500 or qr_dark < 1200:
        raise RuntimeError(
            f"Direct origin-only URL QR missing or too sparse in 88px badge: "
            f"bright={qr_bright} dark={qr_dark}"
        )

    access_png = render_panel_preview(
        binary, env, home, previews / "access.png",
        {"TAILREMOTE_PREVIEW_TAB": "access"},
    )
    if png_dimensions(access_png) != (ACCESS_PREVIEW_W, ACCESS_PREVIEW_H):
        raise RuntimeError(f"Access preview has unexpected dimensions: {png_dimensions(access_png)}")
    access_bytes = access_png.read_bytes()
    channels, rows = read_png_rows(access_png)
    # Approval rows put their two action buttons on the bottom line;
    # approved devices put Revoke at the top-right. Verify each control
    # actually renders inside the panel (no clipping / missing labels).
    approve_bright, _, _ = luma_counts(rows, channels, (272, 144, 92, 28), 90.0, 40.0)
    deny_bright, _, _ = luma_counts(rows, channels, (372, 144, 54, 28), 90.0, 40.0)
    revoke_bright, _, _ = luma_counts(rows, channels, (362, 330, 64, 28), 90.0, 40.0)
    if approve_bright < 80 or deny_bright < 40 or revoke_bright < 40:
        raise RuntimeError(
            "Access action controls missing/clipped in preview: "
            f"approve={approve_bright} deny={deny_bright} revoke={revoke_bright}"
        )

    def render_access_variant(name: str, extra: dict[str, str]) -> tuple[Path, bytes]:
        base = {"TAILREMOTE_PREVIEW_TAB": "access"}
        base.update(extra)
        path = render_panel_preview(binary, env, home, previews / name, base)
        return path, path.read_bytes()

    busy_approve_path, busy_approve_bytes = render_access_variant(
        "access-busy-approve.png", {"TAILREMOTE_PREVIEW_ACCESS_BUSY": "approve"}
    )
    if png_dimensions(busy_approve_path) != (ACCESS_PREVIEW_W, ACCESS_PREVIEW_H):
        raise RuntimeError("Busy Access preview changed panel dimensions")
    if busy_approve_bytes == access_bytes:
        raise RuntimeError("Access busy state did not change the pending-request controls")
    busy_revoke_path, busy_revoke_bytes = render_access_variant(
        "access-busy-revoke.png", {"TAILREMOTE_PREVIEW_ACCESS_BUSY": "revoke"}
    )
    if png_dimensions(busy_revoke_path) != (ACCESS_PREVIEW_W, ACCESS_PREVIEW_H):
        raise RuntimeError("Busy revoke Access preview changed panel dimensions")
    if busy_revoke_bytes in (access_bytes, busy_approve_bytes):
        raise RuntimeError("Access busy revoke state did not render distinctly")

    empty_path, empty_bytes = render_access_variant(
        "access-empty.png", {"TAILREMOTE_PREVIEW_ACCESS_EMPTY": "1"}
    )
    if png_dimensions(empty_path) != (ACCESS_PREVIEW_W, ACCESS_EMPTY_PREVIEW_H):
        raise RuntimeError(f"Empty Access preview has unexpected dimensions: {png_dimensions(empty_path)}")
    error_path, error_bytes = render_access_variant(
        "access-error.png",
        {
            "TAILREMOTE_PREVIEW_ACCESS_EMPTY": "1",
            "TAILREMOTE_PREVIEW_ACCESS_ERROR": "Could not load device approval",
        },
    )
    if png_dimensions(error_path) != (ACCESS_PREVIEW_W, ACCESS_EMPTY_PREVIEW_H):
        raise RuntimeError("Access error preview changed panel dimensions")
    if error_bytes == empty_bytes:
        raise RuntimeError("Access error state did not render distinctly from the empty state")
    denied_path, denied_bytes = render_access_variant(
        "access-denied.png", {"TAILREMOTE_PREVIEW_ACCESS_DENIED_ONLY": "1"}
    )
    if png_dimensions(denied_path) != (ACCESS_PREVIEW_W, ACCESS_DENIED_PREVIEW_H):
        raise RuntimeError(
            f"Denied-access preview has unexpected dimensions: {png_dimensions(denied_path)}"
        )
    if denied_bytes in (access_bytes, empty_bytes, error_bytes):
        raise RuntimeError("Denied-access preview did not render distinctly")
    denied_channels, denied_rows = read_png_rows(denied_path)
    remove_bright, _, _ = luma_counts(
        denied_rows, denied_channels, (362, 310, 64, 28), 90.0, 40.0
    )
    if remove_bright < 40:
        raise RuntimeError(
            f"Blocked-source Remove control missing/clipped in preview (bright pixels={remove_bright})"
        )

    no_access = render_panel_preview(
        binary, env, home, previews / "no-access.png",
        {"TAILREMOTE_PREVIEW_ACCESS": "0"},
    )
    no_access_bytes = no_access.read_bytes()
    if png_dimensions(no_access) != (ACCESS_PREVIEW_W, TAILSCALE_PREVIEW_H):
        raise RuntimeError("No-access preview has unexpected dimensions")
    if no_access_bytes == default_png.read_bytes():
        raise RuntimeError("Two-tab header did not differ from the three-tab Access header")
    access_disabled = render_panel_preview(
        binary, env, home, previews / "access-disabled.png",
        {"TAILREMOTE_PREVIEW_ACCESS": "0", "TAILREMOTE_PREVIEW_TAB": "access"},
    )
    if access_disabled.read_bytes() != no_access_bytes:
        raise RuntimeError("Access tab did not fall back to Tailscale when /api/access is disabled")

    update_sheet = render_panel_preview(
        binary, env, home, previews / "update-sheet.png",
        {"TAILREMOTE_PREVIEW_UPDATE": "2.4.0", "TAILREMOTE_PREVIEW_UPDATE_SHEET": "1"},
    )
    if png_dimensions(update_sheet) != (ACCESS_PREVIEW_W, TAILSCALE_PREVIEW_H):
        raise RuntimeError("Update sheet preview has unexpected dimensions")
    if update_sheet.read_bytes() == default_png.read_bytes():
        raise RuntimeError("Update sheet preview did not open the update sheet")
    upd_channels, upd_rows = read_png_rows(update_sheet)
    update_primary_bright, _, _ = luma_counts(
        upd_rows, upd_channels, (262, 381, 122, 32), 150.0, 50.0
    )
    if update_primary_bright < 100:
        raise RuntimeError(
            f"Update sheet primary button label not visible (bright pixels={update_primary_bright})"
        )

    toggle_default = default_png.read_bytes()
    toggle_variants = {
        "cursor-off.png": {"TAILREMOTE_PREVIEW_EMBEDDED_CURSOR": "0"},
        "scroll-traditional.png": {"TAILREMOTE_PREVIEW_SCROLL_DIRECTION": "traditional"},
        "cursor-busy.png": {"TAILREMOTE_PREVIEW_EMBEDDED_CURSOR_BUSY": "1"},
        "scroll-busy.png": {"TAILREMOTE_PREVIEW_SCROLL_DIRECTION_BUSY": "1"},
        "cursor-error.png": {"TAILREMOTE_PREVIEW_EMBEDDED_CURSOR_ERROR": "Could not save"},
        "scroll-error.png": {"TAILREMOTE_PREVIEW_SCROLL_DIRECTION_ERROR": "Could not save"},
    }
    for name, extra in toggle_variants.items():
        path = render_panel_preview(binary, env, home, previews / name, extra)
        if png_dimensions(path) != (ACCESS_PREVIEW_W, TAILSCALE_PREVIEW_H):
            raise RuntimeError(f"Host-options preview {name} changed panel dimensions")
        if path.read_bytes() == toggle_default:
            raise RuntimeError(f"Host-options preview {name} did not change the host-options strip")

    return {
        "previews": len(toggle_variants) + 12,
        "tailscale_note_bright": note_bright,
        "direct_note_bright": direct_note_bright,
        "direct_qr_bright": qr_bright,
        "direct_qr_dark": qr_dark,
        "access_approve_bright": approve_bright,
        "access_deny_bright": deny_bright,
        "access_revoke_bright": revoke_bright,
        "access_remove_bright": remove_bright,
        "update_primary_bright": update_primary_bright,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Linux Wayland Hub UI L1/L2/L3 Smoke, Fuzzer, Tray & L4 Preview checks."
    )
    parser.add_argument("--bin", default="/tmp/tailremote-build/tailremote", help="Path to tailremote binary")
    parser.add_argument("--l1-cycles", type=int, default=DEFAULT_L1_CYCLES, help="L1 open/close cycle count")
    parser.add_argument("--l2-steps", type=int, default=DEFAULT_L2_STEPS, help="L2 seeded fuzz action count")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Deterministic 64-bit PRNG seed")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="Total timeout budget in seconds")
    parser.add_argument(
        "--mode", choices=("all", "l1", "l2", "l3", "l4"), default="all",
        help="Layers to execute (l4 = approval/toggle preview checks; requires no Wayland display)",
    )
    ns = parser.parse_args()

    binary = Path(ns.bin).resolve()
    if not binary.is_file():
        sys.stderr.write(f"FAIL: tailremote binary not found at {binary}\n")
        return 1
    if ns.mode in ("all", "l1", "l2", "l3") and not os.environ.get("WAYLAND_DISPLAY"):
        sys.stderr.write("FAIL: WAYLAND_DISPLAY is not set\n")
        return 1
    if ns.mode in ("all", "l2") and ns.l2_steps < 200:
        sys.stderr.write(f"FAIL: --l2-steps must be >= 200 (got {ns.l2_steps})\n")
        return 1
    if not math.isfinite(ns.timeout) or ns.timeout <= 0:
        sys.stderr.write(f"FAIL: --timeout must be a finite number > 0 (got {ns.timeout})\n")
        return 1

    state = MockHostState()
    tmp_dir = Path(tempfile.mkdtemp(prefix="tailremote-linux-panel-test-"))
    env = build_isolated_env(tmp_dir)
    server, mock_port = start_mock_host(state, Path(env["XDG_CONFIG_HOME"]))
    capture_dir = Path(env.get("TAILREMOTE_PANEL_SCROLL_CAPTURE", str(tmp_dir / "scroll")))
    capture_dir.mkdir(parents=True, exist_ok=True)
    env["TAILREMOTE_PANEL_SCROLL_CAPTURE"] = str(capture_dir)
    t_total = time.monotonic()
    deadline = t_total + ns.timeout

    try:
        if ns.mode in ("all", "l1"):
            print(f"==> L1: Linux Wayland Panel Lifecycle Smoke ({ns.l1_cycles}x open/close)")
            l1 = run_l1_lifecycle(binary, mock_port, ns.l1_cycles, env, state, deadline)
            print(
                f"    L1 PASS: cycles={l1['cycles']}/{l1['cycles']} "
                f"fd={l1['fd_min']}..{l1['fd_max']} (delta={l1['fd_delta']}) "
                f"rss={l1['rss_min_kb']}..{l1['rss_max_kb']}KiB (delta={l1['rss_delta_kb']}KiB) "
                f"status_hits={l1['status_hits']} access_hits={l1['access_hits']} "
                f"({l1['elapsed_s']:.2f}s)"
            )
            print("==> L1b: Linux Wayland Panel no-TCP admin fallback")
            l1b = run_l1_no_tcp_fallback(binary, env, tmp_dir, deadline)
            print(
                f"    L1b PASS: cases={l1b['cases']} tcp_accepts={l1b['tcp_accepts']} "
                f"({l1b['elapsed_s']:.2f}s)"
            )

        if ns.mode in ("all", "l2"):
            print(f"==> L2: Linux Wayland Panel Seeded Fuzzer (seed={ns.seed}, steps={ns.l2_steps})")
            l2 = run_l2_fuzz(binary, mock_port, ns.seed, ns.l2_steps, env, state, deadline)
            clipped_log = tmp_dir / "clipped_actions.log"
            if clipped_log.exists() and clipped_log.read_text().strip():
                raise RuntimeError(f"Clipped controls triggered actions: {clipped_log.read_text()}")
            verify_body_scroll_images(capture_dir)
            print("    Whole body scroll: input, focus, clipping and rendered images PASS")
            print(
                f"    L2 PASS: sessions={l2['sessions']} steps={l2['steps']} frames={l2['frames']} "
                f"fd={l2['fd_start']}->{l2['fd_end']} (peak={l2['fd_peak']}, delta={l2['fd_delta']:+d}) "
                f"rss={l2['rss_start_kb']}->{l2['rss_end_kb']}KiB "
                f"(peak={l2['rss_peak_kb']}KiB, delta={l2['rss_delta_kb']:+d}KiB) "
                f"direct_toggles={l2['direct_toggles']} "
                f"({l2['elapsed_s']:.2f}s)"
            )

        if ns.mode in ("all", "l3"):
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            from panel_tray_e2e import run_l3_tray_lifecycle

            print("==> L3: Linux Wayland Panel Live-Compositor Tray Lifecycle (unmap/remap/fallback)")
            l3 = run_l3_tray_lifecycle(
                binary, mock_port, env, hypr_window_exists, hypr_close_window, deadline
            )
            print(
                f"    L3 PASS: wm_close={l3['closed_via_wm']} hypr_verified={l3['has_hypr']} "
                f"({l3['elapsed_s']:.2f}s)"
            )

        if ns.mode in ("all", "l4"):
            print("==> L4: Approval-only previews (firewall notes, Access tab, host options)")
            l4 = verify_panel_previews(binary, env, tmp_dir)
            print(
                f"    L4 PASS: previews={l4['previews']} "
                f"firewall_note_bright={l4['tailscale_note_bright']}/{l4['direct_note_bright']} "
                f"direct_qr={l4['direct_qr_bright']}/{l4['direct_qr_dark']} "
                f"access_buttons={l4['access_approve_bright']}/"
                f"{l4['access_deny_bright']}/{l4['access_revoke_bright']} "
                f"blocked_remove={l4['access_remove_bright']}"
            )
        if state.access_bad_requests:
            raise RuntimeError(
                "Panel sent invalid admin request(s): "
                f"{state.access_bad_requests}"
            )
        if state.forbidden_headers:
            raise RuntimeError(
                "Panel leaked legacy local-admin headers over UDS: "
                f"{sorted(state.forbidden_header_names)} ({state.forbidden_headers} times)"
            )
    except Exception as exc:
        sys.stderr.write(f"FAIL: {exc}\n")
        return 1
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    total_elapsed = time.monotonic() - t_total
    if total_elapsed > ns.timeout:
        sys.stderr.write(f"FAIL: total runtime {total_elapsed:.2f}s exceeded {ns.timeout:.1f}s budget\n")
        return 1
    print(f"Linux Wayland Panel checks PASS (total {total_elapsed:.2f}s, 0 crashes).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
