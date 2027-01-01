# Development, Packaging & Testing

This document covers building TailRemote from source, signing/notarizing macOS releases, and running end-to-end tests.

For the fork's feature set, approval and HTTPS security model, and release notes, see [README.md](../README.md), [SECURITY.md](../SECURITY.md), and [CHANGELOG.md](../CHANGELOG.md).

---

## Build from Source

### macOS
Requires Xcode Command Line Tools (Swift 5.10+) and CMake on Apple Silicon (macOS 13.0+):

```sh
./tailrtc/scripts/build_mbedtls_min.sh
./macos/install.sh
open ~/Applications/TailRemote.app
```

This builds `TailRemote.app`, installs it to `~/Applications/TailRemote.app`, and symlinks the CLI to `/opt/homebrew/bin/tailremote` (or `~/.local/bin/tailremote` when `/opt/homebrew/bin` is unavailable or not writable).

Settings are persisted in `~/Library/Application Support/TailRemote/settings.json`.

### Windows
Requires CMake 3.24+ and Visual Studio 2022 Build Tools. See [windows/README.md](../windows/README.md) for full Windows setup and build instructions:

```powershell
.\windows\build.ps1 -Architecture x64
```

### Omarchy / Arch Linux
Requires CMake 3.20+, Ninja, pkg-config, GCC, `wayland`, `wayland-protocols`, `libdrm`, OpenSSL 3 (`libssl-dev` / `openssl`), PAM headers (`libpam0g-dev` / `pam`), `libpipewire`, `libei`, `libsystemd`, `wl-clipboard`, `python3`, and `curl`:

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

### Push-triggered unsigned packages and releases

Every push to `main` runs [`.github/workflows/release-packages.yml`](../.github/workflows/release-packages.yml), which builds optimized, unsigned release packages for every supported architecture and uploads them as per-architecture Actions artifacts (retained 14 days, each with a `SHA256SUMS.txt`):

- macOS arm64 and x86_64: `release-macos-<arch>-unsigned` (`.dmg`, `.zip`, `.tar.xz`)
- Windows x64: `release-windows-x64-unsigned` (`-setup.exe`, `.zip`)
- Linux Arch x86_64: `release-linux-arch-x86_64-unsigned` (`.pkg.tar.zst`)
- Linux `.deb` amd64 and arm64: `release-linux-deb-<arch>-unsigned` (`.deb`)

The package version is derived from the fork tag at the pushed commit (`2.6.1-fork.N`), falling back to `<upstream>-g<sha7>` if the tag is not visible yet. Both macOS variants are built on the Intel macOS runner (GitHub's arm64 hosted runners can queue indefinitely under capacity constraints); the arm64 app is cross-compiled, and `macos/release.sh` verifies the built Mach-O architecture with `lipo` before packaging so an x86_64 build can never be uploaded as arm64. These macOS packages are ad-hoc signed and not notarized; use `./macos/release.sh --unsigned` for a local unsigned build. Ad-hoc apps may need a Gatekeeper override (right-click → Open, or `xattr -dr com.apple.quarantine TailRemote.app`).

When the pushed commit has a fork tag (`v<version>-fork.<n>`) and **every** job in the run succeeds (`meta` plus all six build jobs), the workflow also publishes a **published** (not draft, not prerelease) GitHub Release for that tag, titled `TailRemote v<version>-fork.<n> (unsigned)`. Untagged commits (fallback `<upstream>-g<sha7>` version) produce only Actions artifacts, and any failed or skipped build job prevents publishing. The release assets are the flattened package files plus one combined `SHA256SUMS.txt`; each downloaded artifact's checksums are verified before publishing. If a release for the tag already exists, the workflow replaces its assets with `gh release upload --clobber` instead of failing, leaving the existing title and notes untouched. The generated notes mark the packages as unsigned and not notarized, include the version, tag, commit, workflow run URL, and asset list, and document macOS Gatekeeper and Windows SmartScreen warnings; Android debug APKs are not included. The signed and notarized path (manual `release.yml`) remains separate and unchanged.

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

---

## Fork Remote-Access Tests

The fork's approval, HTTPS, local-admin, and host-preference changes add focused coverage on top of the upstream suites. The GitHub workflows ([.github/workflows/ci-checks.yml](../.github/workflows/ci-checks.yml) and [.github/workflows/build-windows.yml](../.github/workflows/build-windows.yml)) are the source of truth for the CI commands.

### Shared web viewer

- `node --test tests/*.test.mjs` includes `tests/approval-flow.test.mjs` (waiting, approve/deny, expiry, and rate-limit flow), `tests/display-mode.test.mjs` (Match-my-screen 1x default), the extended `tests/input-sender.test.mjs` (`0x04` touch-wheel flag), and `tests/i18n.test.mjs` (all nine locale tables, including the new approval keys and removed code-login keys).
- `python3 scripts/minify-web.py --check` validates the web bundle. `python3 tests/web_smoke.py` runs headless Chromium smoke coverage, including the rewritten `tests/e2e/smoke/web_auth_checks.py` approval checks and the updated match-screen, touch, and desktop checks. `tests/e2e/release_smoke.py` is the manual release gate. It approves its own browser through the host's AF_UNIX admin socket (resolved from the local host port using the platform default path, or `TAILREMOTE_ADMIN_SOCKET`), or uses `TAILREMOTE_SESSION_COOKIE` for remote/unattended runs. Linux and macOS use the stdlib `socket.AF_UNIX` client. Standard Windows CPython lacks `socket.AF_UNIX`, so on Windows 10 1803+, Windows 11, or Windows Server 2019+ the runner tries `curl.exe --unix-socket` when the installed curl supports it; if curl is unavailable or fails, automatic approval is disabled and the run needs `TAILREMOTE_SESSION_COOKIE`, a host-side approval, or a Linux/macOS host. A direct-only host needs `TAILREMOTE_ADMIN_SOCKET` (for example `admin-7444.sock`) because a local HTTPS Direct URL resolves the default host-port socket. The admin socket must be locally reachable for automatic approval.

### Linux

`ctest --test-dir linux/build --output-on-failure` runs the Linux contract suite. The fork additions include `test_local_auth` (AF_UNIX admin socket lifecycle, override, and legacy key cleanup), `test_local_http_transport` (CLI AF_UNIX client path, request, and error handling), `test_local_key_bind` (host socket bind, stale/live/symlink/override safety, and no TCP fallback), `test_direct_device_persistence`, `test_direct_protocol` (Direct/Serve TLS approval, persistent/once/deny, pending limits, local-admin aliases over the socket), `test_cli_subcommands` (`access` commands, `--cookie-out`, removed token surfaces), `test_tailhttp_contract` (its `DirectTransportTest` covers TLS 1.2/1.3, host-key identity, the AF_UNIX admin channel, approval, and restart persistence), `test_tailscale_proxy_peer`, `test_embedded_cursor_settings`, `test_scroll_direction_settings`, embedded portal cursor checks inside `test_portal_pipewire`, and `test_waybar_local_key`.

```sh
# Everything through CTest
cmake -S linux -B linux/build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build linux/build
ctest --test-dir linux/build --output-on-failure

# Standalone Direct protocol suite (for a targeted run)
python3 linux/tests/contracts/test_direct_protocol.py \
  linux/build/test_direct_host linux/build/tailremote

# Packaging and Waybar contracts
python3 tests/linux/test_deb_packaging_contract.py
bash linux/tests/test_waybar_local_key.sh linux/packaging/waybar-tailremote.sh
```

### Linux panel

`python3 tests/linux/test_linux_panel_smoke_fuzz.py --bin linux/build/tailremote --timeout 180` runs the headless-Weston panel smoke/fuzz suite (L1 through L4): the no-TCP-fallback admin socket cases (L1b: missing and permission-denied AF_UNIX admin sockets must not fall back to loopback TCP), firewall notes, the Access tab, host-options toggles, tray behavior, and preview renders. `--mode l4 --timeout 120` runs the preview renders without a compositor. `tests/linux/test_linux_panel_theme_watch.py` needs a live Hyprland session, and `tests/linux/panel_tray_e2e.py` covers the tray path. These compositor-dependent panel suites are run locally, not in CI Checks.

### macOS

`swift test --package-path macos --filter HostHTTPServerTests` runs the only Swift test target, so it covers the rewritten `UnifiedAuthTests` and new `ApprovalTests` and `DirectTLSIdentityTests`, the renamed `DirectNetworkTests`, and the updated `HostHTTPServerTests`, `DirectSameDeviceTests`, `DirectBonjourTests`, `PeersAuthTests`, `SessionOwnershipTests`, `HostHTTPServerServeAvailabilityTests`, and `TSAccessTUNTests`. It also covers the AF_UNIX admin channel in `AdminSocketTests` (path and override validation, allowlist, peer UID, client, and response sanitizing), `LocalManagementAuthTests` (legacy `local.key` retired and cleanup), and `LocalKeyBindCollisionTests` (a second host cannot replace a live socket). A plain `swift test --package-path macos` runs the same target and builds the app. The fork does not add `tests/macos` CLI or Direct integration scripts; `tests/macos/` contains the upstream `test_package_compression.py`, `test_release_contract.py`, and `ui_smoke_fuzz.py`, with the release contract test run in CI.

### Windows

Build and run the CTest unit suite:

```powershell
.\windows\build.ps1 -Architecture x64 -UnitTests
ctest --test-dir "$env:LOCALAPPDATA\TailRemoteBuild\build-x64" -C Release --output-on-failure
```

The approval, access, and local-admin coverage lives in `test_host_access`, `test_cli_access`, `test_admin_socket`, and `test_afunix_http`, plus the updated `test_direct_auth`, `test_peers_auth`, and `test_direct_network`. For the raw TCP HTTP contract suite:

```powershell
.\windows\build.ps1 -Architecture x64 -HttpTests
python tests\windows\test_http_contract.py --host "$env:LOCALAPPDATA\TailRemoteBuild\build-x64\Release\tailremote-http-test.exe"
```

That suite covers HTTPS-only Direct, TLS pinning, approval, credential login, unattended provisioning, rate limits, and the local-admin-only API (driven over the test-only loopback TCP-to-AF_UNIX admin proxy). There is no separate `test_http_approval_contract.py`, Playwright `test_browser_e2e.py`, or `requirements-browser.txt` in this tree. The native panel smoke and render scripts are:

```powershell
.\tests\gui\windows_ui_smoke.ps1 -ExePath "$env:LOCALAPPDATA\TailRemoteBuild\build-x64\Release\TailRemote.exe"
.\tests\gui\windows_panel_render.ps1 -ExePath "$env:LOCALAPPDATA\TailRemoteBuild\build-x64\Release\TailRemote.exe" -CaptureDirectory "$env:RUNNER_TEMP\panel-render"
```

`windows_panel_render.ps1` runs the smoke first and then captures screenshots. The `Build Windows (Unsigned)` workflow runs CTest, `test_http_contract.py`, and `windows_ui_smoke.ps1`; the release workflow runs `windows_panel_render.ps1` for the smoke and screenshots. The GUI smoke requires an interactive Windows desktop session.

The dedicated [Windows AF_UNIX ACL proof workflow](../.github/workflows/afunix-acl.yml) runs the two-account AF_UNIX ACL proof on `windows-latest` on `workflow_dispatch` or pushes touching `tests/windows/afunix-spike/**`. It requires an elevated runner and runs:

```powershell
.\tests\windows\afunix-spike\run-spike.ps1 -Build -AutoUsers -RequireMultiUser -Keep
```

To run the proof locally, use an elevated PowerShell in a throwaway Windows VM (the temporary users and profiles are test-only). `-AutoUsers` creates and removes two temporary standard users; for an existing account pair, pass `-AuthorizedUser`/`-AuthorizedPassword` and `-SecondUser`/`-SecondPassword` instead. The script writes `spike-<timestamp>.log` plus an `artifacts/` directory (logs, `summary.txt`, and `inspect-acl.txt`) beside itself, and `-Keep` preserves the inspected work directory under `%ProgramData%\TailRemoteAfunixSpike-*`. Never use `-AutoUsers` on a production machine.
