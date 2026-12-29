#!/usr/bin/env python3
"""Shared real-binary harness for macOS CLI and Direct HTTPS tests.

The macOS app binary has a debug-only `--test-host` mode (see
macos/Sources/TailRemote/TestHost.swift) that runs the real HostController,
HostAccessStore, local-admin loopback listener, and native Direct TLS stack
without AppKit. Python tests launch that process with an isolated HOME,
settings/access/TLS directory, local-admin port, and Direct port, then drive
the real CLI surface and the HTTPS listener.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import tempfile
import time
import uuid

REPO_ROOT = Path(__file__).resolve().parents[2]
LOCAL_KEY_HEADER = "X-TailRemote-Local"
DEVICE_COOKIE_ATTRIBUTES = "HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=31536000"
SPA_MARKER = "window.__trInitialStatus="
TEST_HOST_FLAG = "--test-host"
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def short_code(digest: bytes) -> str:
    value = int.from_bytes(digest[:5], "big")
    chars = "".join(CROCKFORD[(value >> (5 * (7 - index))) & 31] for index in range(8))
    return chars[:4] + "-" + chars[4:]


def display_sha(sha_hex: str) -> str:
    return ":".join(sha_hex[index : index + 2].upper() for index in range(0, len(sha_hex), 2))


def free_port(exclude: set[int] | None = None) -> int:
    excluded = exclude or set()
    while True:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        finally:
            sock.close()
        if port not in excluded and 1024 <= port <= 65535:
            return port


def resolve_binary(explicit: str | None = None) -> Path:
    raw = explicit or os.environ.get("TAILREMOTE_TEST_BIN")
    if raw:
        binary = Path(raw).expanduser().resolve()
        if not binary.is_file():
            raise FileNotFoundError(f"macOS test binary does not exist: {binary}")
        if not os.access(binary, os.X_OK):
            raise PermissionError(f"macOS test binary is not executable: {binary}")
        return binary
    candidates = [
        REPO_ROOT / "macos/.build/debug/TailRemote",
        REPO_ROOT / "macos/.build/arm64-apple-macosx/debug/TailRemote",
        REPO_ROOT / "macos/.build/x86_64-apple-macosx/debug/TailRemote",
        REPO_ROOT / "macos/.build/TailRemote.app/Contents/MacOS/TailRemote",
    ]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise FileNotFoundError(
        "No macOS test binary found. Build one with `swift build --package-path macos` "
        "or set TAILREMOTE_TEST_BIN to the debug TailRemote executable."
    )


def resolve_web_dir(explicit: str | None = None) -> Path:
    raw = explicit or os.environ.get("TAILREMOTE_TEST_WEB")
    candidate = Path(raw).expanduser().resolve() if raw else (REPO_ROOT / "web")
    if not (candidate / "index.html").is_file():
        raise FileNotFoundError(f"web root does not contain index.html: {candidate}")
    return candidate


def _make_private_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=False)
    os.chmod(path, 0o700)


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def read_cookie_file(path: Path) -> str:
    raw = path.read_bytes()
    if not raw.endswith(b"\n"):
        raise AssertionError("cookie file is not newline terminated")
    match = re.fullmatch(rb"tr_device=([0-9a-f]{64})\n", raw)
    if match is None:
        raise AssertionError("cookie file must contain exactly `tr_device=<64hex>\\n`")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode != 0o600:
        raise AssertionError(f"cookie file mode must be 0600, got {oct(mode)}")
    return match.group(1).decode("ascii")


def set_cookie_token(header: str) -> str:
    match = re.fullmatch(
        r"tr_device=([0-9a-f]{64}); " + re.escape(DEVICE_COOKIE_ATTRIBUTES),
        header,
    )
    if match is None:
        raise AssertionError(f"unexpected Set-Cookie header: {header!r}")
    return match.group(1)


class HeadlessHost:
    """Runs the debug-only macOS test-host process with isolated state."""

    def __init__(
        self,
        binary: str | None = None,
        web_dir: str | None = None,
        start_timeout: float = 30.0,
        cli_timeout: float = 25.0,
    ) -> None:
        self.binary = resolve_binary(binary)
        self.web_dir = resolve_web_dir(web_dir)
        self.start_timeout = start_timeout
        self.cli_timeout = cli_timeout

        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._log_handle = None
        self.proc: subprocess.Popen[str] | None = None
        self.root: Path | None = None
        self.home: Path | None = None
        self.tmp: Path | None = None
        self.config_dir: Path | None = None
        self.settings_path: Path | None = None
        self.access_path: Path | None = None
        self.tls_dir: Path | None = None
        self.local_key_path: Path | None = None
        self.log_path: Path | None = None
        self.local_port = 0
        self.direct_port = 0
        self.local_key = ""
        self.env: dict[str, str] = {}

    # MARK: - Process lifecycle

    def start(self) -> "HeadlessHost":
        try:
            self._start()
        except Exception as error:
            tail = self.log_tail()
            self.cleanup()
            message = f"failed to start macOS headless test host: {error}"
            if tail:
                message += f"\n--- host log ---\n{tail}"
            raise AssertionError(message) from error
        return self

    def _start(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="tailremote-macos-e2e-")
        self.root = Path(self._tmpdir.name).resolve()
        os.chmod(self.root, 0o700)
        self.home = self.root / "home"
        self.tmp = self.root / "tmp"
        self.config_dir = self.root / "config"
        self.tls_dir = self.config_dir / "tls"
        for directory in (self.home, self.tmp, self.config_dir):
            _make_private_dir(directory)

        self.settings_path = self.config_dir / "settings.json"
        self.access_path = self.config_dir / "access.json"
        self.local_key_path = self.config_dir / "local.key"
        self.log_path = self.root / "host.log"

        occupied = {7443, 17581}
        self.local_port = free_port(occupied)
        occupied.add(self.local_port)
        self.direct_port = free_port(occupied)
        if self.local_port == self.direct_port:
            raise AssertionError("local and Direct ports collided")

        settings = {
            "deviceId": str(uuid.uuid4()),
            "directNetwork": {"enabled": False, "port": self.direct_port},
        }
        _write_private(self.settings_path, json.dumps(settings).encode("utf-8"))

        self.env = os.environ.copy()
        for name in (
            "TAILREMOTE_BENCHMARK_RATE",
            "TAILREMOTE_TRACE_DIR",
            "TAILREMOTE_ALLOW_SW_ENCODER",
            "TAILREMOTE_UI_TEST",
        ):
            self.env.pop(name, None)
        self.env.update(
            {
                "HOME": str(self.home),
                "CFFIXED_USER_HOME": str(self.home),
                "TMPDIR": str(self.tmp),
                "TAILREMOTE_SETTINGS_PATH": str(self.settings_path),
                "TAILREMOTE_ACCESS_PATH": str(self.access_path),
                "TAILREMOTE_TLS_DIR": str(self.tls_dir),
                "TAILREMOTE_LOCAL_PORT": str(self.local_port),
                "TAILREMOTE_WEB_ROOT": str(self.web_dir),
            }
        )

        self._log_handle = open(self.log_path, "w", encoding="utf-8", errors="replace")
        self.proc = subprocess.Popen(
            [str(self.binary), TEST_HOST_FLAG],
            cwd=str(self.root),
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=self._log_handle,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        self._wait_ready()

    def _wait_ready(self) -> None:
        assert self.root is not None and self.log_path is not None
        deadline = time.monotonic() + self.start_timeout
        last = "host did not publish local.key"
        while time.monotonic() < deadline:
            assert self.proc is not None and self.local_key_path is not None
            returncode = self.proc.poll()
            if returncode is not None:
                raise AssertionError(
                    f"test host exited early with status {returncode}; "
                    "run with a debug build so --test-host is available"
                )
            if not self.local_key_path.is_file():
                time.sleep(0.05)
                continue
            try:
                mode = stat.S_IMODE(self.local_key_path.stat().st_mode)
                if mode != 0o600:
                    raise AssertionError(f"local.key mode must be 0600, got {oct(mode)}")
                key = self.local_key_path.read_text(encoding="utf-8").strip()
                if re.fullmatch(r"[0-9a-f]{64}", key) is None:
                    raise AssertionError("local.key is not 64 lowercase hex")
                self.local_key = key
                status, _, body = self.local_request("GET", "/api/access")
                if status == 200:
                    payload = json.loads(body)
                    if payload.get("enabled") is True:
                        return
                last = f"GET /api/access returned {status}: {body[:200]!r}"
            except (OSError, ValueError, AssertionError) as error:
                last = str(error)
                self.local_key = ""
            time.sleep(0.05)
        raise AssertionError(f"timed out waiting for local admin API: {last}")

    def stop_host(self) -> None:
        proc = self.proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if self._log_handle is not None:
            self._log_handle.flush()
            self._log_handle.close()
            self._log_handle = None

    def cleanup(self) -> None:
        self.stop_host()
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None

    def __enter__(self) -> "HeadlessHost":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None:
            self.dump_log()
        self.cleanup()
        return False

    # MARK: - Diagnostics and assertions

    def log_tail(self, limit: int = 8000) -> str:
        if self.log_path is None or not self.log_path.is_file():
            return ""
        if self._log_handle is not None:
            self._log_handle.flush()
        text = self.log_path.read_text(encoding="utf-8", errors="replace")
        return text[-limit:].strip()

    def dump_log(self) -> None:
        tail = self.log_tail()
        if tail:
            print(f"--- macOS test-host log ---\n{tail}\n--- end host log ---", flush=True)

    def check(self, condition: bool, message: str) -> None:
        if not condition:
            tail = self.log_tail()
            if tail:
                raise AssertionError(f"{message}\n--- host log ---\n{tail}")
            raise AssertionError(message)

    # MARK: - CLI and HTTP helpers

    def run_cli(self, args: list[str], timeout: float | None = None) -> subprocess.CompletedProcess[str]:
        assert self.root is not None
        command = [str(self.binary), *args]
        try:
            return subprocess.run(
                command,
                cwd=str(self.root),
                env=self.env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout if timeout is not None else self.cli_timeout,
            )
        except subprocess.TimeoutExpired as error:
            raise AssertionError(f"CLI timed out: {' '.join(args)}\n{self.log_tail()}") from error

    def run_ok(self, args: list[str], label: str, timeout: float | None = None) -> subprocess.CompletedProcess[str]:
        result = self.run_cli(args, timeout=timeout)
        self.check(
            result.returncode == 0,
            f"{label} failed with exit {result.returncode}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}",
        )
        return result

    def run_fail(self, args: list[str], label: str, timeout: float | None = None) -> subprocess.CompletedProcess[str]:
        result = self.run_cli(args, timeout=timeout)
        self.check(
            result.returncode != 0,
            f"{label} unexpectedly succeeded\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}",
        )
        return result

    @property
    def local_origin(self) -> str:
        return f"http://127.0.0.1:{self.local_port}"

    def local_request(
        self,
        method: str,
        path: str,
        *,
        key: bool | str = True,
        headers: dict[str, str] | None = None,
        body: bytes | str | None = None,
        host_header: str | None = None,
        origin: str | None = None,
        content_type: str | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, dict[str, str], bytes]:
        request_headers: dict[str, str] = {}
        request_headers["Host"] = host_header if host_header is not None else f"127.0.0.1:{self.local_port}"
        if key is True:
            request_headers[LOCAL_KEY_HEADER] = self.local_key
        elif isinstance(key, str):
            request_headers[LOCAL_KEY_HEADER] = key
        if origin is not None:
            request_headers["Origin"] = origin
        if content_type is not None:
            request_headers["Content-Type"] = content_type
        if headers:
            request_headers.update(headers)
        payload = body.encode("utf-8") if isinstance(body, str) else body
        conn = http.client.HTTPConnection("127.0.0.1", self.local_port, timeout=timeout)
        try:
            conn.request(method, path, body=payload, headers=request_headers)
            response = conn.getresponse()
            data = response.read()
            response_headers = {key.lower(): value for key, value in response.getheaders()}
            return response.status, response_headers, data
        finally:
            conn.close()

    def https_request(
        self,
        port: int,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | str | None = None,
        host_header: str | None = None,
        origin: str | None = None,
        content_type: str | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, dict[str, str], bytes]:
        request_headers: dict[str, str] = {
            "Host": host_header if host_header is not None else f"127.0.0.1:{port}",
            "Connection": "close",
        }
        if origin is not None:
            request_headers["Origin"] = origin
        if content_type is not None:
            request_headers["Content-Type"] = content_type
        if headers:
            request_headers.update(headers)
        payload = body.encode("utf-8") if isinstance(body, str) else body
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=context)
        try:
            conn.request(method, path, body=payload, headers=request_headers)
            response = conn.getresponse()
            data = response.read()
            response_headers: dict[str, str] = {}
            for key, value in response.getheaders():
                lowered = key.lower()
                response_headers[lowered] = (
                    response_headers[lowered] + ", " + value if lowered in response_headers else value
                )
            return response.status, response_headers, data
        finally:
            conn.close()

    def local_json(self, path: str, **kwargs) -> tuple[int, dict, bytes]:
        status, headers, body = self.local_request("GET", path, **kwargs)
        return status, json.loads(body) if body else {}, body

    # MARK: - Certificate and listener helpers

    @property
    def cert_path(self) -> Path:
        assert self.tls_dir is not None
        return self.tls_dir / "cert.der"

    def cert_facts(self) -> tuple[bytes, str, str, str]:
        der = self.cert_path.read_bytes()
        digest = hashlib.sha256(der).digest()
        sha = digest.hex()
        return der, sha, short_code(digest), display_sha(sha)

    def peer_cert_der(self, port: int, timeout: float = 8.0) -> bytes:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                der = tls.getpeercert(binary_form=True)
        if not der:
            raise AssertionError("TLS handshake presented no certificate")
        return der

    def plaintext_rejected(self, port: int) -> None:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
            raw.settimeout(3)
            raw.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            try:
                received = raw.recv(4096)
            except OSError:
                received = b""
        self.check(
            b"HTTP/1.1" not in received and b"HTTP/1.0" not in received,
            "plaintext HTTP was served on the Direct HTTPS port",
        )
