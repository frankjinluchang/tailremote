#!/usr/bin/env python3
"""Cross-UID negative tests for the Linux AF_UNIX admin socket.

Starts a real host as the current user, verifies the default 0700 config
directory / 0600 socket path, then runs a client as a temporary second UID to
check:

1. Normal 0700/0600 path: the second UID cannot reach the socket (EACCES), so
   no admin data is returned.
2. 0755 config directory + 0600 socket: the second UID can traverse to the
   socket path but connect is still denied by the socket's 0600 mode.
3. 0755 directory + 0666 socket: the second UID can connect, but the host's
   SO_PEERCRED check rejects the foreign UID before reading any request and
   closes the connection with no admin data returned.

The permission changes in (2) and (3) are test-only runtime relaxations after
the host has started; production startup still requires 0700/0600 and the
product is not weakened.

Requires passwordless sudo (the ubuntu .deb CI jobs). Local runs without that
privilege print a clear SKIP and exit 0. CI sets
TAILREMOTE_REQUIRE_CROSS_UID=1 so missing prerequisites fail loudly instead.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid


REPO_ROOT = Path(__file__).resolve().parents[2]
REQUIRE_ENV = "TAILREMOTE_REQUIRE_CROSS_UID"

CLIENT = r'''
import json, os, socket, sys

path = sys.argv[1]
res = {
    "stat": False,
    "stat_errno": None,
    "connect": False,
    "errno": None,
    "send_errno": None,
    "recv_errno": None,
    "timed_out": False,
    "data": "",
}
try:
    os.stat(path)
    res["stat"] = True
except OSError as exc:
    res["stat_errno"] = exc.errno

sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(4.0)
try:
    sock.connect(path)
    res["connect"] = True
except OSError as exc:
    res["errno"] = exc.errno
    print(json.dumps(res))
    sys.exit(0)

try:
    sock.sendall(
        b"GET /api/access HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Connection: close\r\n\r\n"
    )
except OSError as exc:
    res["send_errno"] = exc.errno

chunks = []
try:
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        chunks.append(chunk)
except socket.timeout:
    res["timed_out"] = True
except OSError as exc:
    res["recv_errno"] = exc.errno
finally:
    try:
        sock.close()
    except OSError:
        pass

res["data"] = b"".join(chunks).decode("latin-1")
print(json.dumps(res))
'''


def fail(message: str) -> None:
    raise AssertionError(message)


def pick_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def can_use_sudo() -> bool:
    if shutil.which("sudo") is None:
        return False
    probe = subprocess.run(
        ["sudo", "-n", "true"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )
    return probe.returncode == 0


def run_sudo(args: list[str], *, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["sudo", "-n", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def build_env(root: Path) -> tuple[dict[str, str], Path, Path]:
    home = root / "home"
    xdg = root / "xdg"
    run = root / "run"
    home.mkdir(mode=0o755)
    xdg.mkdir(mode=0o755)
    run.mkdir(mode=0o700)
    os.chmod(home, 0o755)
    os.chmod(xdg, 0o755)
    os.chmod(run, 0o700)

    env = dict(
        os.environ,
        HOME=str(home),
        XDG_CONFIG_HOME=str(xdg),
        XDG_RUNTIME_DIR=str(run),
        TAILREMOTE_WOL_CACHE_PATH=str(root / "wol-cache.json"),
    )
    for name in (
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "HYPRLAND_INSTANCE_SIGNATURE",
        "TAILREMOTE_HOST_PORT",
        "TAILREMOTE_ADMIN_SOCKET",
        "TAILREMOTE_SETTINGS_PATH",
    ):
        env.pop(name, None)
    return env, xdg, home


def wait_for_host(
    proc: subprocess.Popen[str],
    port_file: Path,
    sock_path: Path,
    port: int,
    timeout: float = 10.0,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            fail(f"host exited early rc={proc.returncode}: {err.strip()}")
        if (
            sock_path.is_socket()
            and port_file.is_file()
            and port_file.read_text().strip() == str(port)
        ):
            return
        time.sleep(0.02)
    fail("timed out waiting for host startup")


def stop_host(proc: subprocess.Popen[str], sock_path: Path, port_file: Path) -> None:
    if proc.poll() is None:
        proc.terminate()
    try:
        rc = proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
        fail("host did not exit on SIGTERM")
    err = proc.stderr.read() if proc.stderr else ""
    if proc.stderr:
        proc.stderr.close()
    if rc != 0:
        fail(f"host exit code {rc}: {err.strip()}")
    if sock_path.exists():
        fail(f"admin socket left behind after clean stop: {sock_path}")
    if port_file.exists():
        fail(f"port file left behind after clean stop: {port_file}")


def run_client(user: str, sock_path: Path) -> dict[str, object]:
    python = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
    proc = subprocess.run(
        ["sudo", "-n", "-u", user, "--", python, "-c", CLIENT, str(sock_path)],
        capture_output=True,
        text=True,
        timeout=15,
        cwd="/",
    )
    if proc.returncode != 0:
        fail(f"cross-UID client failed rc={proc.returncode}: {proc.stderr.strip()}")
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        fail(f"cross-UID client produced no result: stderr={proc.stderr.strip()}")
    return json.loads(lines[-1])


def assert_connect_denied(result: dict[str, object], label: str) -> None:
    if result.get("connect"):
        fail(f"{label}: second UID unexpectedly connected: {result}")
    if result.get("errno") not in (errno.EACCES, errno.EPERM):
        fail(f"{label}: expected EACCES/EPERM on connect, got {result}")
    if result.get("data"):
        fail(f"{label}: denied client received data: {result}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path, help="tailremote host binary")
    args = parser.parse_args()

    binary = args.bin.resolve()
    if not binary.is_file():
        print(f"FAIL: host binary not found: {binary}", file=sys.stderr)
        return 1

    require = os.environ.get(REQUIRE_ENV) == "1"
    if not can_use_sudo():
        message = (
            "SKIP: cross-UID admin socket test requires passwordless sudo "
            f"(set {REQUIRE_ENV}=1 to fail instead of skipping)"
        )
        if require:
            print(f"FAIL: {message}", file=sys.stderr)
            return 1
        print(message)
        return 0

    root = Path(tempfile.mkdtemp(prefix="tr-cross-uid-"))
    os.chmod(root, 0o755)
    user = f"trxu{uuid.uuid4().hex[:10]}"
    user_created = False
    host: subprocess.Popen[str] | None = None
    cleanup_errors: list[str] = []

    port = pick_port()
    port_file = root / "xdg" / "tailremote" / "local-admin.port"
    sock_path = root / "xdg" / "tailremote" / f"admin-{port}.sock"

    try:
        env, xdg, _home = build_env(root)
        cfg_dir = xdg / "tailremote"
        host = subprocess.Popen(
            [
                str(binary),
                "up",
                "--no-serve",
                "--port",
                str(port),
                "--web-dir",
                str(REPO_ROOT / "web"),
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        wait_for_host(host, port_file, sock_path, port)

        cfg_mode = stat.S_IMODE(cfg_dir.stat().st_mode)
        sock_mode = stat.S_IMODE(sock_path.stat().st_mode)
        if cfg_mode != 0o700:
            fail(f"config dir mode is {oct(cfg_mode)}, expected 0o700")
        if not stat.S_ISSOCK(sock_path.stat().st_mode) or sock_mode != 0o600:
            fail(f"admin socket mode is {oct(sock_mode)}, expected 0600 socket")

        created = run_sudo(
            [
                "useradd",
                "-M",
                "-N",
                "-g",
                "nogroup",
                "-s",
                "/bin/false",
                "-d",
                "/nonexistent",
                "-l",
                user,
            ]
        )
        if created.returncode != 0:
            fail(f"useradd {user} failed: {created.stderr.strip()}")
        user_created = True

        # 1. Normal 0700 directory / 0600 socket.
        result = run_client(user, sock_path)
        if result.get("stat") or result.get("stat_errno") not in (errno.EACCES, errno.EPERM):
            fail(f"normal perms: second UID should not even stat the socket: {result}")
        assert_connect_denied(result, "normal 0700/0600")

        # 2. Expose the socket entry, but keep the socket 0600.
        os.chmod(cfg_dir, 0o755)
        try:
            result = run_client(user, sock_path)
        finally:
            os.chmod(cfg_dir, 0o700)
        if not result.get("stat"):
            fail(f"0755 dir/0600 socket: second UID should be able to stat the socket: {result}")
        assert_connect_denied(result, "0755 dir/0600 socket")

        # 3. Let the second UID connect so the host's SO_PEERCRED check runs.
        os.chmod(cfg_dir, 0o755)
        os.chmod(sock_path, 0o666)
        try:
            result = run_client(user, sock_path)
        finally:
            os.chmod(sock_path, 0o600)
            os.chmod(cfg_dir, 0o700)
        if not result.get("connect"):
            fail(f"SO_PEERCRED test: foreign UID could not connect after chmod: {result}")
        if result.get("timed_out"):
            fail(f"SO_PEERCRED test: host did not close the foreign connection: {result}")
        if result.get("data"):
            fail(f"SO_PEERCRED test: host returned data to a foreign UID: {result}")
        if result.get("recv_errno") not in (None, errno.ECONNRESET):
            fail(f"SO_PEERCRED test: unexpected receive error: {result}")

        if stat.S_IMODE(cfg_dir.stat().st_mode) != 0o700:
            fail("config dir mode was not restored to 0700")
        if stat.S_IMODE(sock_path.stat().st_mode) != 0o600:
            fail("socket mode was not restored to 0600")

        # Same-UID admin remains functional after the test-only permission
        # relaxation and restore.
        status = subprocess.run(
            [str(binary), "status", "--port", str(port)],
            env=env,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if status.returncode != 0 or "Status:     Running" not in status.stdout:
            fail(
                f"same-UID CLI status failed after restore: rc={status.returncode} "
                f"stdout={status.stdout!r} stderr={status.stderr!r}"
            )

        stop_host(host, sock_path, port_file)
        host = None
    finally:
        if sock_path.exists():
            try:
                os.chmod(sock_path, 0o600)
            except OSError as exc:
                cleanup_errors.append(f"restore socket mode: {exc}")
        cfg_dir = root / "xdg" / "tailremote"
        if cfg_dir.exists():
            try:
                os.chmod(cfg_dir, 0o700)
            except OSError as exc:
                cleanup_errors.append(f"restore config dir mode: {exc}")
        if host is not None:
            if host.poll() is None:
                host.terminate()
            try:
                host.wait(timeout=5)
            except subprocess.TimeoutExpired:
                host.kill()
                host.wait(timeout=5)
                cleanup_errors.append("host did not exit during cleanup")
            if host.stderr:
                host.stderr.close()
        if user_created:
            removed = run_sudo(["userdel", user])
            if removed.returncode != 0:
                cleanup_errors.append(f"userdel {user}: {removed.stderr.strip()}")
        shutil.rmtree(root, ignore_errors=True)

    if cleanup_errors:
        print("FAIL: cross-UID cleanup errors: " + "; ".join(cleanup_errors), file=sys.stderr)
        return 1
    print("test_cross_uid_admin: PASS")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
