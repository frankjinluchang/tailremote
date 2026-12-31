import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time


def pick_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def base_env(root, *, settings=None, admin_socket=None, xdg=None):
    env = dict(
        os.environ,
        HOME=str(root / "home"),
        XDG_CONFIG_HOME=str(xdg if xdg is not None else root / "xdg"),
        XDG_RUNTIME_DIR=str(root / "run"),
        TAILREMOTE_WOL_CACHE_PATH=str(root / "wol-cache.json"),
    )
    for name in ("DISPLAY", "WAYLAND_DISPLAY", "HYPRLAND_INSTANCE_SIGNATURE",
                 "TAILREMOTE_HOST_PORT", "TAILREMOTE_ADMIN_SOCKET",
                 "TAILREMOTE_SETTINGS_PATH"):
        env.pop(name, None)
    if settings is not None:
        env["TAILREMOTE_SETTINGS_PATH"] = str(settings)
    if admin_socket is not None:
        env["TAILREMOTE_ADMIN_SOCKET"] = str(admin_socket)
    return env


def start_host_process(binary, env, port, extra=()):
    return subprocess.Popen(
        [binary, "up", "--no-serve", "--port", str(port), *extra],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)


def wait_started(proc, port_file=None, port=None, sock_path=None, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            if proc.stderr:
                proc.stderr.close()
            raise AssertionError(f"host exited early rc={proc.returncode}: {err}")
        ready = sock_path is None or sock_path.is_socket()
        if port_file is not None and port is not None:
            ready = (ready and port_file.is_file() and
                     port_file.read_text().strip() == str(port))
        if ready:
            return
        time.sleep(0.02)
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    raise AssertionError("timed out waiting for host startup")


def stop_host(proc, expect_rc=0):
    if proc.poll() is None:
        proc.terminate()
    try:
        rc = proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = proc.wait(timeout=5)
        raise
    err = ""
    if proc.stderr:
        err = proc.stderr.read() or ""
        proc.stderr.close()
    if expect_rc is not None:
        assert rc == expect_rc, f"host exit code {rc}, stderr={err}"
    return rc, err


def run_failing_host(binary, env, port, timeout=10):
    return subprocess.run(
        [binary, "up", "--no-serve", "--port", str(port)],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        timeout=timeout)


def tcp_http_status(port, request):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.settimeout(5)
        sock.sendall(request.encode("ascii"))
        data = b""
        while True:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
    line = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = line.split()
    return int(parts[1]) if len(parts) >= 2 and parts[0].startswith("HTTP/") else None


def tcp_closed(port):
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1", port)) != 0


def assert_status_cli(binary, env, port):
    res = subprocess.run([binary, "status", "--port", str(port)], env=env,
                         capture_output=True, text=True, timeout=5)
    assert res.returncode == 0 and "Status:     Running" in res.stdout, (
        res.returncode, res.stdout, res.stderr)


def main(binary):
    with tempfile.TemporaryDirectory(prefix="tr-local-admin-") as tmp:
        root = Path(tmp)
        (root / "home").mkdir()
        (root / "run").mkdir(mode=0o700)
        xdg = root / "xdg"
        cfg_dir = xdg / "tailremote"
        cfg_dir.mkdir(parents=True)
        # Deliberately looser than required; the host must tighten our own leaf.
        cfg_dir.chmod(0o755)
        env = base_env(root, xdg=xdg)

        legacy_key = "0123456789abcdef" * 4
        legacy_path = cfg_dir / "local.key"
        legacy_path.write_text(legacy_key)
        legacy_path.chmod(0o600)

        port = pick_port()
        sock_path = cfg_dir / f"admin-{port}.sock"
        port_file = cfg_dir / "local-admin.port"
        host = start_host_process(binary, env, port)
        try:
            wait_started(host, port_file, port, sock_path)
            assert stat.S_IMODE(cfg_dir.stat().st_mode) == 0o700
            assert stat.S_ISSOCK(sock_path.stat().st_mode)
            assert stat.S_IMODE(sock_path.stat().st_mode) == 0o600
            assert not legacy_path.exists(), "legacy local.key was not removed"
            assert port_file.is_file() and stat.S_IMODE(port_file.stat().st_mode) == 0o600
            assert port_file.read_text().strip() == str(port)
            assert_status_cli(binary, env, port)

            # Legacy loopback+key TCP no longer grants local admin.
            access_status = tcp_http_status(
                port,
                f"GET /api/access HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"X-TailRemote-Local: {legacy_key}\r\nConnection: close\r\n\r\n")
            assert access_status == 404, access_status
            status_code = tcp_http_status(
                port,
                f"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"X-TailRemote-Local: {legacy_key}\r\nConnection: close\r\n\r\n")
            assert status_code == 403, status_code

            before = sock_path.stat()
            second = run_failing_host(binary, env, port)
            assert second.returncode == 1 and str(port) in second.stderr, second.stderr
            after = sock_path.stat()
            assert stat.S_ISSOCK(after.st_mode)
            assert (after.st_ino, after.st_ctime_ns) == (before.st_ino, before.st_ctime_ns)
            assert host.poll() is None
            assert_status_cli(binary, env, port)
        finally:
            stop_host(host)
        assert not sock_path.exists(), "admin socket was not removed on clean stop"
        assert not port_file.exists(), "local-admin.port was not removed on clean stop"
        assert not legacy_path.exists()
        assert stat.S_IMODE(cfg_dir.stat().st_mode) == 0o700

        # A stale socket (no listener) is replaced by a fresh host.
        stale_port = pick_port()
        stale_path = cfg_dir / f"admin-{stale_port}.sock"
        stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            stale.bind(str(stale_path))
        finally:
            stale.close()
        assert stale_path.is_socket()
        host = start_host_process(binary, env, stale_port)
        try:
            wait_started(host, cfg_dir / "local-admin.port", stale_port, stale_path)
            assert_status_cli(binary, env, stale_port)
        finally:
            stop_host(host)
        assert not stale_path.exists()
        assert not (cfg_dir / "local-admin.port").exists()

        # A live socket without a host lock must never be unlinked/replaced.
        live_port = pick_port()
        live_path = cfg_dir / f"admin-{live_port}.sock"
        live = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        live.bind(str(live_path))
        live.listen(1)
        try:
            live_before = live_path.stat()
            failed = run_failing_host(binary, env, live_port)
            assert failed.returncode == 1, failed.stderr
            assert f"already running on port {live_port}" in failed.stderr, failed.stderr
            live_after = live_path.stat()
            assert stat.S_ISSOCK(live_after.st_mode)
            assert (live_after.st_ino, live_after.st_ctime_ns) == (
                live_before.st_ino, live_before.st_ctime_ns)
            assert tcp_closed(live_port), "failed host left its TCP listener running"
            assert not (cfg_dir / "local-admin.port").exists()
        finally:
            live.close()
            live_path.unlink(missing_ok=True)

        # Override scenarios use isolated settings and a private parent.
        state = root / "state"
        state.mkdir(mode=0o700)
        settings = state / "settings.json"

        priv = root / "priv"
        priv.mkdir(mode=0o700)

        # A regular file at the socket path is preserved and fails closed.
        non_socket = priv / "nonsock.sock"
        non_socket.write_text("keep-me")
        non_socket.chmod(0o600)
        p = pick_port()
        failed = run_failing_host(
            binary, base_env(root, settings=settings, admin_socket=non_socket,
                             xdg=root / "xdg-override"), p)
        assert failed.returncode == 1 and "refusing to replace non-socket" in failed.stderr, failed.stderr
        assert non_socket.read_text() == "keep-me"
        assert tcp_closed(p)
        assert not (state / "local-admin.port").exists()

        # A symlink at the socket path is likewise preserved.
        target = priv / "target"
        target.write_text("target-body")
        link = priv / "link.sock"
        link.symlink_to(target)
        p = pick_port()
        failed = run_failing_host(
            binary, base_env(root, settings=settings, admin_socket=link,
                             xdg=root / "xdg-override"), p)
        assert failed.returncode == 1 and "refusing to replace non-socket" in failed.stderr, failed.stderr
        assert link.is_symlink() and target.read_text() == "target-body"
        assert tcp_closed(p)

        # Override parent must be a private 0700 directory; missing parents are
        # not created and no TCP admin fallback exists.
        open_dir = root / "open"
        open_dir.mkdir(mode=0o755)
        open_sock = open_dir / "admin.sock"
        p = pick_port()
        failed = run_failing_host(
            binary, base_env(root, settings=settings, admin_socket=open_sock,
                             xdg=root / "xdg-override"), p)
        assert failed.returncode == 1 and "private 0700 parent" in failed.stderr, failed.stderr
        assert not open_sock.exists()
        assert stat.S_IMODE(open_dir.stat().st_mode) == 0o755
        assert tcp_closed(p)

        missing_parent = root / "missing" / "admin.sock"
        p = pick_port()
        failed = run_failing_host(
            binary, base_env(root, settings=settings, admin_socket=missing_parent,
                             xdg=root / "xdg-override"), p)
        assert failed.returncode == 1 and "private 0700 parent" in failed.stderr, failed.stderr
        assert not (root / "missing").exists()
        assert tcp_closed(p)

        # A valid override lives under the private parent and has no TCP admin.
        ok_sock = priv / "ok.sock"
        override_env = base_env(root, settings=settings, admin_socket=ok_sock,
                                xdg=root / "xdg-override")
        p = pick_port()
        port_file = state / "local-admin.port"
        host = start_host_process(binary, override_env, p)
        try:
            wait_started(host, port_file, p, ok_sock)
            assert stat.S_ISSOCK(ok_sock.stat().st_mode)
            assert stat.S_IMODE(ok_sock.stat().st_mode) == 0o600
            lock = priv / "ok.sock.lock"
            assert lock.is_file() and stat.S_IMODE(lock.stat().st_mode) == 0o600
            assert not (root / "xdg-override").exists()
            assert_status_cli(binary, override_env, p)
        finally:
            stop_host(host)
        assert not ok_sock.exists()
        assert not port_file.exists()

    print("test_local_key_bind: PASS")


if __name__ == "__main__":
    main(sys.argv[1])
