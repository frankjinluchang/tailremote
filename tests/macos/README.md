# macOS tests

- `test_release_contract.py` and `test_package_compression.py` are static release/packaging checks.
- `test_macos_cli_integration.py` and `test_macos_direct_https_e2e.py` exercise the real
  macOS debug `TailRemote` executable's CLI and Direct HTTPS stack.

## Headless host harness

The integration suites do not launch the AppKit UI or require an Aqua/WindowServer
session. A debug-only `--test-host` mode in the executable
(`macos/Sources/TailRemote/TestHost.swift`) runs the same `HostController`,
`HostAccessStore`, local key admin listener, and Direct TLS server as the app,
without creating windows or a status item. Release builds compile out that mode.

`macos_headless_harness.py` starts `--test-host` in an isolated temporary
directory with its own `HOME`, settings/access/TLS paths, and ephemeral local
admin + Direct ports, then drives the real CLI executable and HTTPS listener
against it. Tests fail if the binary is missing, not a debug build, the host
exits early, or any expectation fails; they never skip silently.

Run them on a Mac after building the debug executable:

```sh
swift build --package-path macos
BIN="$(swift build --package-path macos --show-bin-path)/TailRemote"
TAILREMOTE_TEST_BIN="$BIN" python3 -m unittest -v \
  tests/macos/test_macos_cli_integration.py \
  tests/macos/test_macos_direct_https_e2e.py
```

CI runs the same commands in the `macos-tests` job (see
`.github/workflows/ci-checks.yml`).

Direct URLs, `#cert` pinning, certificate files/modes, and `tls show/export/rotate`
are checked in the same suites. `tailremote status` is tested in its human
output form; the macOS CLI does not currently implement `status --json`.
