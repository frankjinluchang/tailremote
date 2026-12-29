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

Current status of the approval-only browser auth, native Direct Network TLS, and Linux headless `--direct` changes:

- **Linux**: native Debug build, CTest unit/contract suites, the Direct HTTPS end-to-end test, the Wayland panel smoke/fuzz checks, and independent verification completed. Remaining CTest failures in this environment are test-only dependency gaps unrelated to these changes (`test_proc` expects `/usr/bin/mv`; `test_encoder_sw` requires a local x264/OpenH264 library; `test_encoder_color` is skipped without the hardware path).
- **Shared web viewer**: `python3 scripts/minify-web.py --check`, `node --test tests/*.test.mjs`, and the Chromium smoke test (`python3 tests/web_smoke.py`) passed.
- **macOS and Windows**: implementations are source-complete and were statically reviewed, but native builds and native tests have **not** been run in this environment. Run the commands below on native CI/hosts before treating their runtime behavior as verified.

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
TAILREMOTE_UI_TEST=1 ./macos/build.sh --release
python3 tests/macos/ui_smoke_fuzz.py --app macos/.build/TailRemote.app
python3 -m unittest -v tests/macos/test_release_contract.py

# Windows (native, PowerShell)
.\windows\build.ps1 -Architecture x64 -UnitTests -HttpTests
ctest --test-dir "$env:LOCALAPPDATA\TailRemoteBuild\build-x64" -C Release --output-on-failure
python tests/windows/test_http_contract.py --host "$env:LOCALAPPDATA\TailRemoteBuild\build-x64\Release\tailremote-http-test.exe"
python tests/windows/test_http_approval_contract.py --host "$env:LOCALAPPDATA\TailRemoteBuild\build-x64\Release\tailremote-http-test.exe"
.\tests\gui\windows_ui_smoke.ps1
```

Workspace-relative paths in the Linux commands assume the repository root. The Windows Python suites default to the `TailRemoteBuild-tailrtc` CMake build path, so the commands above pass an explicit `--host` for the `build.ps1` output; see [tests/windows/README.md](../tests/windows/README.md) for the alternate CMake invocation. See [SECURITY.md](../SECURITY.md) for the security model and trust limits, and the platform READMEs for setup details.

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

With a virtual display active on macOS, run the visual input fixture on the host:

```sh
swift tests/e2e/input-fixture.swift
```

On the viewer machine (Chrome + Node.js 22+):

```sh
HEADED=1 node tests/e2e/viewer.mjs "$HOST_URL/display/virtual" --fixture
```
