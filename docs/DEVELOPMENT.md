# Development, Packaging & Testing

This document covers building TailRemote from source, signing/notarizing macOS releases, and running end-to-end tests.

---

## Build from Source

### macOS
Requires Xcode Command Line Tools (Swift 5.10+) on Apple Silicon (macOS 13.0+):

```sh
./macos/install.sh
open ~/Applications/TailRemote.app
```

This builds `TailRemote.app`, installs it to `~/Applications/TailRemote.app`, and symlinks the CLI to `/opt/homebrew/bin/tailremote`.

Settings are persisted in `~/Library/Application Support/TailRemote/settings.json`.

### Windows
Requires CMake 3.24+ and Visual Studio 2022 Build Tools. See [windows/README.md](../windows/README.md) for full Windows setup and build instructions:

```powershell
.\windows\build.ps1 -Architecture x64
```

### Omarchy / Arch Linux
Requires CMake 3.20+, Ninja, pkg-config, GCC, `wayland`, `wayland-protocols`, `libdrm`, OpenSSL 3 (`libssl-dev` / `openssl`), PAM headers (`libpam0g-dev` / `pam`), `libpipewire`, `wl-clipboard`, and `curl`:

```sh
./tailrtc/scripts/build_mbedtls_min.sh
cmake -S linux -B linux/build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build linux/build
ctest --test-dir linux/build --output-on-failure
```

### Slim WebRTC Source Build (macOS Benchmark / Receiver Harness Only)
Production macOS, Windows, and Linux builds use the in-tree C `tailrtc/` engine. If you want to run the macOS head-to-head `MediaTransport` benchmark against libwebrtc M158 as a reference receiver:

```sh
# macOS: build slim WebRTC.xcframework for the reference receiver / benchmark harness
./scripts/webrtc/build-macos.sh
TAILREMOTE_WEBRTC_LOCAL_PATH=/path/to/WebRTC.xcframework swift test --package-path macos
```

---

## Verification Status & Native Test Commands

Current component-level CI verification status of the approval-only browser auth, native Direct Network TLS, and Linux headless `--direct` changes:

- **Linux and TailRTC**: CI is green (Arch build/CTest, TailRTC C tests with Mbed TLS and OpenSSL 3 under ASan/UBSan, Linux Debug + ASan/UBSan C tests, Direct HTTPS end-to-end test, `.deb` builds/tests on amd64/arm64). Local environment-only CTest gaps remain (`test_proc` expects `/usr/bin/mv`; `test_encoder_sw` requires a local x264/OpenH264 library; `test_encoder_color` is skipped without the hardware path); the Wayland panel smoke/fuzz checks were run locally, not in CI.
- **Shared web viewer**: CI is green (`scripts/minify-web.py --check`, `node --test tests/*.test.mjs`, `python3 tests/web_smoke.py` including the presentation watchdog, and `node --test tests/e2e/datachannel-recovery.test.mjs`).
- **Windows**: CI is green (27/27 CTest entries including `test_cli_commands` and `test_host_access`, both raw-TCP HTTP suites, 4/4 Playwright Edge browser E2E tests, GUI smoke/fuzzer, packaging/uploads); see the CI limits below.
- **macOS**: CI is green on an Intel x64 runner (269 Swift tests with 0 failures, 0 skipped; CLI/Direct HTTPS integration 5/5; release contract tests 5/5); see the CI limits below.

Known CI limits: macOS CI currently runs on an Intel x64 hosted runner because standard macOS labels were not being allocated to this repository; arm64-specific behavior, the packaged GUI app, and the macOS UI smoke/fuzz checks remain unverified by CI Checks. The macOS CLI/Direct HTTPS integration suites use the debug-only `--test-host` headless harness. Other GUI/theme/panel/release-smoke suites (Linux Wayland panel/theme checks, macOS UI smoke, Windows panel render, and the manual `tests/e2e/release_smoke.py` gate) are not run by CI Checks; macOS UI smoke, Windows panel render, and the Release workflow's macOS release smoke gate are manual Release-workflow steps. Windows browser E2E cannot complete the Serve `/enroll` exchange (covered in-process by `test_host_access`), and the Windows raw-TCP fixture does not exercise the production SYSTEM tailscaled peer check. Windows GUI smoke requires an interactive desktop/window station and assumes an en-US UI.

```sh
# Linux
cmake -S linux -B linux/build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build linux/build
ctest --test-dir linux/build --output-on-failure
python3 tests/linux/test_linux_direct_https_e2e.py --bin linux/build/tailremote
python3 tests/linux/test_linux_panel_smoke_fuzz.py --bin linux/build/tailremote

# Shared web viewer
python3 scripts/minify-web.py --check
node --test tests/*.test.mjs
python3 tests/web_smoke.py

# macOS (native)
swift build --package-path macos
swift test --package-path macos
swift test --package-path macos --filter HostHTTPServerTests

# macOS headless CLI + Direct HTTPS integration (debug --test-host)
BIN="$(swift build --package-path macos --show-bin-path)/TailRemote"
TAILREMOTE_TEST_BIN="$BIN" python3 -m unittest -v \
  tests/macos/test_macos_cli_integration.py \
  tests/macos/test_macos_direct_https_e2e.py

TAILREMOTE_UI_TEST=1 ./macos/build.sh --release
python3 tests/macos/ui_smoke_fuzz.py --app macos/.build/TailRemote.app
python3 -m unittest -v tests/macos/test_release_contract.py

# Windows (native, PowerShell)
.\windows\build.ps1 -Architecture x64 -UnitTests -HttpTests
ctest --test-dir "$env:LOCALAPPDATA\TailRemoteBuild\build-x64" -C Release --output-on-failure
python tests/windows/test_http_contract.py --host "$env:LOCALAPPDATA\TailRemoteBuild\build-x64\Release\tailremote-http-test.exe"
python tests/windows/test_http_approval_contract.py --host "$env:LOCALAPPDATA\TailRemoteBuild\build-x64\Release\tailremote-http-test.exe"
python -m pip install -r tests/windows/requirements-browser.txt
python tests/windows/test_browser_e2e.py `
  --host "$env:LOCALAPPDATA\TailRemoteBuild\build-x64\Release\tailremote-http-test.exe" `
  --web "$env:LOCALAPPDATA\TailRemoteBuild\build-x64\Release\Web" `
  --browser msedge
pwsh -File tests/gui/windows_ui_smoke.ps1 -ExePath "$env:LOCALAPPDATA\TailRemoteBuild\build-x64\Release\TailRemote.exe"
```

Workspace-relative paths in the Linux commands assume the repository root. The Windows Python suites default to the `TailRemoteBuild-tailrtc` CMake build path for `tailremote-http-test.exe`, so the commands above pass an explicit `--host` for the `build.ps1` output; the browser command also passes `--web` for the built `Web` assets, and `--host` can be omitted when using that CMake build path. See [tests/windows/README.md](../tests/windows/README.md) for the alternate CMake invocation. See [SECURITY.md](../SECURITY.md) for the security model and trust limits, and the platform READMEs for setup details.

### macOS headless CLI and Direct HTTPS tests

`tests/macos/test_macos_cli_integration.py` and `tests/macos/test_macos_direct_https_e2e.py` exercise the real debug `TailRemote` executable through the debug-only `--test-host` mode in `macos/Sources/TailRemote/TestHost.swift`. That mode runs the same `HostController`, `HostAccessStore`, local-key admin listener, and Direct TLS server as the app without creating windows or a status item; release builds compile it out. `macos_headless_harness.py` starts it in an isolated temporary directory with its own `HOME`, settings/access/TLS paths, and ephemeral local-admin and Direct ports, then drives the real CLI and HTTPS listener. The suites require macOS and Python 3 (`python3`, standard library only; no pip packages), and do not launch AppKit or require an Aqua/WindowServer session. They fail if the binary is missing, is not a debug build, exits early, or any expectation fails; they never skip silently. `tailremote status` is covered in its human-output form; the macOS CLI does not implement `status --json`. See [tests/macos/README.md](../tests/macos/README.md).

### Windows browser E2E tests

`tests/windows/test_browser_e2e.py` drives the production test host (`tailremote-http-test.exe`, built `Web` assets, and Microsoft Edge or another Chromium build via Playwright). It starts the host with per-test temporary Web/Transfer, `local.key`, `access.json`, and Direct TLS directories, accepts the test-only self-signed certificate in one browser context (a second context with normal verification must fail with a certificate error), and approves through the loopback local-key admin API. The checks cover the Direct waiting page and pairing code; the `HttpOnly; Secure; SameSite=Lax` long-lived `tr_device` cookie; `#cert` staying in `location.hash` and never appearing in HTTP requests; local approval reloading the SPA; `/api/access` and `/api/tls` remaining 403 on Direct; a pre-issued unattended cookie loading the SPA directly; rejected legacy token paths; and the fail-closed `/enroll` page (also rejected with 403 on Direct).

Requirements are Windows, a built `tailremote-http-test.exe` and Web assets, Python 3, and the Playwright pin in `tests/windows/requirements-browser.txt` (`playwright==1.66.1`). Microsoft Edge is preinstalled on `windows-latest`; `--browser` defaults to `msedge`, accepts `chrome` for a local Chrome install, or `chromium` after `python -m playwright install chromium`. `--web` defaults to the repository `web/` directory; `--host` defaults to `%LOCALAPPDATA%\TailRemoteBuild-tailrtc\build-x64\Release\tailremote-http-test.exe`; `--headed` shows the browser for debugging. Missing prerequisites fail explicitly; there is no skip path. Network access is needed only for the `pip install`. The Windows CI workflow (`.github/workflows/build-windows.yml`) builds the host and tests with `windows/build.ps1 -UnitTests -HttpTests`, runs `ctest` and both raw-TCP suites, installs `tests/windows/requirements-browser.txt`, then runs `python tests/windows/test_browser_e2e.py --host <Release\tailremote-http-test.exe> --web <Release\Web> --browser msedge` against the built host and Web assets.

Known limitation: the full Serve enrollment exchange (`/api/access/self-enroll/start` -> `/api/enroll/arm` -> `/api/enroll/exchange`) cannot run against `tailremote-http-test.exe`, because the production launcher has no Tailscale Serve origin or injection hook: enrollment start returns 409 and the page stays in its fail-closed state. That exchange is covered in-process by `test_host_access` with an injected Serve authority; browser automation of it would need a test-only Serve origin hook in the host build. See [tests/windows/README.md](../tests/windows/README.md).

### Windows GUI smoke and fuzzer

`tests/gui/windows_ui_smoke.ps1` opens the real Win32 panel, the Access dialog and its message boxes, the TLS security card, and the certificate save dialog, driving them through UI Automation and window messages, then runs the deterministic UI fuzzer and GDI/USER handle-leak checks. It requires an interactive Windows desktop/window station; if the runner session lacks one, the script fails rather than silently passing. Text assertions assume an English (en-US) UI; control IDs, states, and request checks are locale-independent. `-ExePath` defaults to `%LOCALAPPDATA%\TailRemoteBuild\build-x64\Release\TailRemote.exe` and the script throws if that file is missing. Optional parameters are `-Seed` (default 133742), `-FuzzActions` (220), `-LeakCycles` (20), and `-MaxSeconds` (15 s total runtime budget). No extra environment variables are required. The Windows CI workflow invokes the script with the built `Release\TailRemote.exe` after the HTTP and browser suites.

### Windows CTest coverage

`windows/build.ps1 -Architecture x64 -UnitTests -HttpTests` configures `TAILREMOTE_BUILD_TESTS=ON` and builds all test targets, so the `ctest` command above runs the full C++ suite including `test_cli_commands` (the CLI `access` subcommands, `status`/`url`, and `direct rotate-cert` against an isolated loopback admin endpoint). `ctest` also includes `test_host_access`, `test_cli_access`, `test_peers_auth`, `test_direct_network`, `test_tls_identity`, and `test_tls_transport`, plus the existing unit suites.

---

## Packaging & Notarization (macOS Release)

To build a signed `.dmg` and `.zip` for distribution (requires a `Developer ID Application` certificate):

```sh
# One-time setup for Apple notarization credentials
xcrun notarytool store-credentials tailremote \
  --apple-id <your-apple-id> \
  --team-id <YOUR_TEAM_ID> \
  --password <app-specific-password>

# Build, sign with hardened runtime, notarize, and staple
NOTARY_PROFILE=tailremote ./macos/release.sh
```

Output artifacts are written to `macos/dist/`.

---

## End-to-End Tests

With a host running, run the manual pre-release E2E smoke gate (Chrome over CDP, headless by default; no third-party Python packages):

```sh
python3 tests/e2e/release_smoke.py --url http://127.0.0.1:17581
python3 tests/e2e/release_smoke.py --url https://<host>.ts.net:7443 --skip-audio-tone
```

For an approved remote viewer, pass `--cookie-file <path>`; use `--tone-cmd` when the host's 440 Hz tone must be triggered over SSH, `--clipboard` for the optional clipboard checks, `--headed` to show Chrome, and `--help` for all options. The script verifies page/assets, device ID, video, audio, binary input, video cadence, CLI output, virtual display `/mode`, and optional clipboard behavior.
