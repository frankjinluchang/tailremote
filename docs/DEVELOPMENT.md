# Development, Packaging & Testing

This document covers building TailRemote from source, signing/notarizing macOS releases, and running end-to-end tests.

For the fork's feature set, approval and HTTPS security model, release notes, and multi-client control protocol, see [README.md](../README.md), [SECURITY.md](../SECURITY.md), [CHANGELOG.md](../CHANGELOG.md), and [MULTI-CLIENT.md](MULTI-CLIENT.md).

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

### Push-triggered unsigned desktop packages and CI-signed Android releases

Every push to `main` runs [`.github/workflows/release-packages.yml`](../.github/workflows/release-packages.yml), which builds optimized, unsigned desktop release packages for every supported architecture and uploads them as per-architecture Actions artifacts (retained 14 days, each with a `SHA256SUMS.txt`). Fork-tagged pushes also build and CI-sign the Android release APK so it can be published; untagged pushes skip the Android job:

- macOS arm64 and x86_64: `release-macos-<arch>-unsigned` (`.dmg`, `.zip`, `.tar.xz`)
- Windows x64: `release-windows-x64-unsigned` (`-setup.exe`, `.zip`)
- Linux Arch x86_64: `release-linux-arch-x86_64-unsigned` (`.pkg.tar.zst`)
- Linux `.deb` amd64 and arm64: `release-linux-deb-<arch>-unsigned` (`.deb`)
- Android (fork-tagged pushes only): `release-android-ci-signed` (`TailRemote-<version>-android-ci-signed.apk`)

The package version is derived from the fork tag at the pushed commit (`2.6.1-fork.N`), falling back to `<upstream>-g<sha7>` if the tag is not visible yet. Both macOS variants are built on the Intel macOS runner (GitHub's arm64 hosted runners can queue indefinitely under capacity constraints); the arm64 app is cross-compiled, and `macos/release.sh` verifies the built Mach-O architecture with `lipo` before packaging so an x86_64 build can never be uploaded as arm64. These macOS packages are ad-hoc signed and not notarized; use `./macos/release.sh --unsigned` for a local unsigned build. Ad-hoc apps may need a Gatekeeper override (right-click → Open, or `xattr -dr com.apple.quarantine TailRemote.app`).

The Android release APK is built with the release variant (`./gradlew --no-daemon :app:assembleRelease`, not the debug APK) on Ubuntu with JDK 17, using the same Gradle/Mbed TLS cache as the Android CI lanes. The release job passes the full fork version as the optional `tailremoteVersionName` Gradle property and a deterministic `tailremoteVersionCode` computed as `major*1000000 + minor*10000 + patch*100 + forkN` (`2.6.1-fork.3` becomes `2060103`; the minor, patch, and fork components must stay below 100). Local and debug Android builds keep the default `versionName = 0.1.0-p1` and `versionCode = 2` when those properties are not supplied. The APK packages the `web/` viewer assets verbatim, including all eight locale packs and the updated update UI. To build and verify the release APK locally:

```sh
(cd android && ./gradlew --no-daemon :app:assembleRelease \
  -PtailremoteVersionName=2.6.1-fork.3 -PtailremoteVersionCode=2060103)
EXPECT_VERSION_NAME=2.6.1-fork.3 EXPECT_VERSION_CODE=2060103 EXPECT_UNSIGNED=true \
  bash tests/android/verify-build.sh artifacts/release-android release

# Sign the verified copy with the committed public, non-secret CI key
CI_ANDROID_STORE_PASSWORD=tailremote-ci-public \
CI_ANDROID_KEY_PASSWORD=tailremote-ci-public \
  bash tests/android/sign-release-apk.sh \
    --input artifacts/release-android/app-release-unsigned.apk \
    --output artifacts/release-android/TailRemote-2.6.1-fork.3-android-ci-signed.apk \
    --keystore android/ci-signing/tailremote-ci-public.p12 \
    --alias tailremote-ci \
    --expected-cert-sha256-file android/ci-signing/cert-sha256.txt
```

The verifier checks the manifest and classes, both ABIs, the web viewer assets (including every locale pack), 16 KB page alignment, the expected package/version metadata, and that `apksigner verify` reports the raw Gradle output as unsigned. The release job then signs the verified base with the fixed public, non-secret keystore in `android/ci-signing/tailremote-ci-public.p12` using `tests/android/sign-release-apk.sh`: it runs `zipalign -P 16 -f 4`, signs with `apksigner` using v1 disabled, v2 and v3 enabled, and v4 disabled (so no `.idsig` sidecar is produced), then verifies the signed APK both with default SDK selection and explicitly with `--min-sdk-version 24` so both v2 and v3 are asserted, compares the signer certificate SHA-256 with `android/ci-signing/cert-sha256.txt`, and checks `zipalign -c -P 16 4`. Because the key and passwords are public, the signature is **install/update compatibility only, not publisher authenticity**: anyone can sign an APK with it. It makes the APK installable and keeps in-place updates signed with the same key working; rotating to a different key would require uninstalling (losing app data) before installing a build signed with the new key. The signed asset is `TailRemote-<version>-android-ci-signed.apk`. The debug Android APKs from the Android CI lanes remain separate, debug-signed CI artifacts and are not release assets.

When the pushed commit has a fork tag (`v<version>-fork.<n>`) and **every** job in the run succeeds (`meta` plus all seven build jobs, including the gated `build-android` job), the workflow also publishes a **published** (not draft, not prerelease) GitHub Release for that tag, titled `TailRemote v<version>-fork.<n> (unsigned desktop; CI-signed Android APK)`. Untagged commits (fallback `<upstream>-g<sha7>` version) produce only Actions artifacts, and any failed or skipped build job prevents publishing. The release assets are the flattened package files (`11` desktop files plus the CI-signed Android APK, `12` files total) plus one combined `SHA256SUMS.txt` (`13` assets); each downloaded artifact's checksums are verified before publishing. If a release for the tag already exists, the workflow replaces its assets with `gh release upload --clobber` instead of failing, leaving the existing title and notes untouched. The generated notes mark the desktop packages as unsigned and not notarized and explain that the Android APK is signed with the public, non-secret CI key for install/update only and **not** as a publisher identity; they include the version, tag, commit, workflow run URL, and asset list, and document macOS Gatekeeper and Windows SmartScreen warnings. Debug Android APKs are not included. The signed and notarized path (manual `release.yml`) remains separate and unchanged.

### Fork update feed (GitHub Pages)

The fork's update manifest is served by GitHub Pages from the `gh-pages` branch at `https://frankjinluchang.github.io/tailremote/latest.json`. Only the `publish` job in [`.github/workflows/release-packages.yml`](../.github/workflows/release-packages.yml) writes it, and only for a fork-tagged commit whose run fully succeeds: after the release assets are verified, `node scripts/generate-latest-json.mjs` is called with `--version "$VERSION"`, `--tag "$TAG"`, `--repo "$GITHUB_REPOSITORY"`, `--artifacts-dir assets`, `--output update-feed/latest.json`, `--release-url "https://github.com/$GITHUB_REPOSITORY/releases/tag/$TAG"`, `--auto-install false`, and explicit unsigned notes. The generator emits all seven desktop platform entries with SHA-256 values from the verified assets, `releaseUrl`, and `"autoInstall": false`; it ignores the additional Android APK release asset, so the feed remains desktop-only. After the GitHub Release is published, the `Publish fork update feed to gh-pages` step commits `latest.json` and `.nojekyll` to `gh-pages`. It skips publication when `gh-pages` already holds a newer fork version (`--check-existing-feed` with fork-aware ordering), refuses to overwrite a malformed existing feed, and retries a non-fast-forward push up to three times. Untagged commits and failed or skipped runs never publish a feed. GitHub Pages must have its source set to the `gh-pages` branch at `/`; that is a one-time repository setting and no workflow changes it. `.github/workflows/release.yml` is the separate manually triggered, signed and notarized lane and is not modified by the fork feed work.

Hosts read this URL over HTTPS, compare versions fork-aware (numeric base, then numeric `fork.<N>`; a fork build is never offered an upstream version), and treat `"autoInstall": false` as notify-only: for fork releases, the native UIs and web viewer show **View Release**, the CLI prints the release page, and none of them auto-install. The web viewer's update panel is notify-only for every manifest, offers **View Release** only, and never POSTs `/api/update/install`; remote viewers cannot install. `POST /api/update/install` is local/admin-only on Linux, macOS, and Windows (remote Linux and macOS return 404; remote Windows returns 401 before authentication and 404 after; the admin channel returns 409 when `autoInstall=false`, no update is available, or, on Linux, automatic installation is unavailable on the system). Host-local UI and CLI installs keep automatic behavior only when a manifest omits `autoInstall` or sets it to `true`. The web viewer never contacts the feed; it reads update state from `/api/status`. Locally, `node --test tests/generate-latest-json.test.mjs` exercises the generator CLI, seven-platform schema, version ordering, and existing-feed guard; `node --test tests/update-notify.test.mjs` covers notify-mode web behavior and the release URL allowlist; and `python3 tests/macos/test_release_contract.py` asserts the workflow steps and that `release.yml` stays manual.

#### Update-check error icons

- **macOS:** The Hub footer in its error state keeps the `v<appVersion>` text and shows the cached-release upgrade icon (`arrow.up.circle.fill`) when a newer release is already known; otherwise it shows the neutral `arrow.clockwise` icon. Idle, checking, and available states are unchanged, and the failure message remains the tooltip.
- **Windows:** The footer keeps the version text on error. An accent upgrade icon appears only when a newer release is known or cached (including an error with a cached newer release); an error without a newer release uses a neutral refresh/check icon, never the warning-orange up-arrow. The existing check-failed tooltip strings are reused and the tray/menu behavior is unchanged.
- **Web:** The update control stays hidden when idle or when no update is known. A visible error without a newer release uses the neutral icon, styling, and accessible label, and never says "Update available"; a cached newer release keeps the up-arrow and "Update available" wording.
- **Linux and Android:** No change. Linux keeps its existing panel states; Android shows only its version text and has no update check or icon. No feed fields, endpoints, or check behavior changed.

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

### Multi-client and control protocol

The fork.13 behavior, wire protocol, token headers, route matrix, Linux pre-session unlock rules, status shape, and old-viewer compatibility are specified in [MULTI-CLIENT.md](MULTI-CLIENT.md). In brief: viewer control text uses exact 32-byte ASCII frames on the reliable `input` data channel; host state and denial messages are JSON text with a host-global epoch; a viewer that receives no state within 1.5 s after `input` opens stays in legacy mode with no control UI; `POST /api/offer` issues a per-session `sessionToken`; every gated HTTP action and every `/api/sessions/{id}` route requires `X-TailRemote-Session` and `X-TailRemote-Session-Token`; local/admin channels are exempt; remote `/api/status` adds `inputControl` and omits session IDs; `/api/control-state` is retired. Simultaneous viewing no longer uses the web viewer's same-profile BroadcastChannel claim or desktop `clientId` session displacement, and session caps are unchanged.

### Shared web viewer

- `node --test tests/*.test.mjs` includes `tests/approval-flow.test.mjs` (waiting, approve/deny, expiry, and rate-limit flow), `tests/display-mode.test.mjs` (Match-my-screen 1x default), the extended `tests/input-sender.test.mjs` (`0x04` touch-wheel flag), `tests/i18n.test.mjs` (the eight host-served locale packs plus the embedded English table, approval keys, removed code-login keys, `/i18n` host-serving MIME checks, stale-cache migration, and no external CDN reference), `tests/update-notify.test.mjs` (web UI notify mode for every manifest: **View Release** opens an allowlisted release URL, never POSTs `/api/update/install`, unsafe URLs are rejected, and failed checks use the neutral icon unless a newer release is cached), `tests/generate-latest-json.test.mjs` (seven-platform feed generation, fork-aware version ordering, existing-feed guard, workflow options), `tests/control.test.mjs` (exact 32-byte control frames, state and denied parsing, epochs, legacy timer, label sanitizer, and viewer state), `tests/web-api-auth.test.mjs` (session-token headers, gated and own-session route matrix, watch-only 403s), and `tests/web-unlock.test.mjs` (Linux pre-session unlock form and locked state).
- A targeted fork.13 web control run is `node --test tests/control.test.mjs tests/web-api-auth.test.mjs tests/web-unlock.test.mjs tests/update-notify.test.mjs`.
- Fork.13 local web validation: `node --test tests/*.test.mjs` passed 119 tests with 0 failures, `python3 scripts/minify-web.py --check` passed for the 24-file bundle, and the headless Chromium `python3 tests/web_smoke.py` smoke passed. `tests/e2e/release_smoke.py` against a real host was not run in the web lane; its updated helper scripts were syntax-checked only, so the release smoke remains the real-host gate.
- Fork.13 adds `web/control.js` (exact 32-byte control frames, state and denial parsing, label re-validation, legacy timeout, and viewer control state) and removes the same-profile tab claim. Its control labels, Take/Release states, unlock form, and denied/error messages add thirteen `control.*` keys to English and all eight locale packs and remove `conn.activeOtherTab`; `I18N_VERSION` is updated to the pack hash, and the minify check and `tests/i18n.test.mjs` enforce pack parity.
- `python3 scripts/minify-web.py --check` validates the web bundle. `python3 tests/web_smoke.py` runs headless Chromium smoke coverage, including the rewritten `tests/e2e/smoke/web_auth_checks.py` approval checks and the updated match-screen, touch, and desktop checks. `tests/e2e/release_smoke.py` is the manual release gate. It approves its own browser through the host's AF_UNIX admin socket (resolved from the local host port using the platform default path, or `TAILREMOTE_ADMIN_SOCKET`), or uses `TAILREMOTE_SESSION_COOKIE` for remote/unattended runs. Linux and macOS use the stdlib `socket.AF_UNIX` client. Standard Windows CPython lacks `socket.AF_UNIX`, so on Windows 10 1803+, Windows 11, or Windows Server 2019+ the runner tries `curl.exe --unix-socket` when the installed curl supports it; if curl is unavailable or fails, automatic approval is disabled and the run needs `TAILREMOTE_SESSION_COOKIE`, a host-side approval, or a Linux/macOS host. A direct-only host needs `TAILREMOTE_ADMIN_SOCKET` (for example `admin-7444.sock`) because a local HTTPS Direct URL resolves the default host-port socket. The admin socket must be locally reachable for automatic approval.

### Locale packs served by the host

English is embedded in `web/i18n.js`; the other eight locales (`de`, `es`, `fr`, `ja`, `ko`, `pt`, `zh-Hans`, `zh-Hant`) are JSON packs in `web/i18n/` that every host ships in its web assets and serves same-origin at `/i18n/<lang>.json`. `web/i18n.js` defaults to the host-relative `/i18n` base and keeps `__TAILREMOTE_I18N_BASE__` as an override for tests and path-prefix deployments. macOS serves only the whitelisted locale names from `i18nLocales` in `macos/Sources/TailRemote/Server.swift` with `application/json` and `Cache-Control: no-cache`; Windows maps `.json` to `application/json`; Linux and Android already serve nested JSON. The viewer drops legacy `tailremote.i18n.` cache entries and stores host packs under `tailremote.i18n.host.`.

To add or update a locale:

1. Add or edit `web/i18n/<lang>.json` with the same key set as `EN_DICT` in `web/i18n.js` (non-empty string values; no retired auth-token keys).
2. Add the locale to `SUPPORTED_LOCALES` in `web/i18n.js`, `I18N_LOCALES` in `scripts/minify-web.py`, the macOS `i18nLocales` allowlist, and the locale assertions in `tests/i18n.test.mjs`.
3. Update `I18N_VERSION` in `web/i18n.js` to the hash of the canonical pack JSON. `python3 scripts/minify-web.py --check` prints the expected value on mismatch, and `python3 scripts/minify-web.py --export-i18n <out-dir>` prints `v=<hash>`.
4. Run `python3 scripts/minify-web.py --check` and `node --test tests/*.test.mjs`. The check retains `i18n/` in the staged bundle, verifies every staged pack against its source key set and `I18N_VERSION`, and fails if a pack is missing or a staged asset still references the retired locale CDN.

`--export-i18n <out-dir>` remains an operator-only export; it no longer removes packs from the staged bundle.

### Linux

`ctest --test-dir linux/build --output-on-failure` runs the Linux contract suite. The fork additions include `test_local_auth` (AF_UNIX admin socket lifecycle, override, and legacy key cleanup), `test_local_http_transport` (CLI AF_UNIX client path, request, and error handling), `test_local_key_bind` (host socket bind, stale/live/symlink/override safety, and no TCP fallback), `test_direct_device_persistence`, `test_direct_protocol` (Direct/Serve TLS approval, persistent approve/deny, legacy-scope rejection, pending limits, local-admin aliases over the socket, and blocked-source disk persistence, listing, removal, malformed-store and cap handling), `test_cli_subcommands` (`access` commands including `denied list`/`remove`, `--cookie-out`, removed token surfaces), `test_tailhttp_contract` (its `DirectTransportTest` covers TLS 1.2/1.3, host-key identity, the AF_UNIX admin channel, approval, and restart persistence), `test_tailscale_proxy_peer`, `test_embedded_cursor_settings`, `test_scroll_direction_settings`, embedded portal cursor checks inside `test_portal_pipewire`, and `test_waybar_local_key`.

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

Fork.12 local validation passed `test_direct_protocol.py` 18/18 and the headless panel smoke; CTest ran 40 tests with 35 passes, four baseline environment failures, and one skip.

Fork.13 adds `linux/tests/test_host_control.c` (CTest target `test_host_control`: label-sanitizer edge cases, token format/uniqueness/independence, epoch and lease transitions, Take/Release/no-op/denial, rate limits, non-holder `sas`, HTTP token/holder gate matrix, wake 429, display body binding, and pre-session unlock predicate/audit/outcome handling) and extends `test_host_media_wire` (a holder binary frame passes; a non-holder frame is dropped without touching the input backend and increments `inputDroppedNotController`) and `test_direct_protocol.py` (now 23 tests, five new: offer tokens and remote/local status shapes, token/owner binding and own-session routes, holder/watch-only/old-viewer gates, locked pre-session unlock outcomes, and unlock rate limits). The test harness in `linux/tests/contracts/direct_host.c` can simulate RTC connect/auto-grant and install a fake PAM/logind seam for tests; production hosts do not install it. `test_peers_auth`, `test_update_check`, `test_direct_device_persistence`, and `test_stylus_wire` were adapted to the host-control state.

Fork.13 local validation on this headless Nix environment: build clean; targeted CTest 8/8 (`test_update_check`, `test_local_http_transport`, `test_direct_protocol`, `test_peers_auth`, `test_host_media_wire`, `test_host_control`, `test_stylus_wire`, `test_tailhttp_contract`); full CTest 41 tests with 37 passed, 3 failed, and 1 skipped, where the failures are environment-specific in untouched tests (`test_proc` detached `/tmp` spawn, `test_encoder_sw` missing libx264/libopenh264 probe, `test_tailscale` sandbox root-dir trust) and `test_encoder_color` is the pre-existing skip; `test_direct_protocol.py` 23/23 OK; headless-Weston panel smoke/fuzz passed in 11.18 s with 0 crashes (L1 20/20 lifecycle cycles, L2 240 steps/222 frames, L3 tray lifecycle, L4 18 previews). Real PAM/logind unlock was not exercised here (tests use the internal fake-backend seam); the Linux host also returns 409 from local update install when automatic installation is unavailable on the system. No automated two-browser E2E runs on Linux.

### Linux panel

`python3 tests/linux/test_linux_panel_smoke_fuzz.py --bin linux/build/tailremote --timeout 180` runs the headless-Weston panel smoke/fuzz suite (L1 through L4): the no-TCP-fallback admin socket cases (L1b: missing and permission-denied AF_UNIX admin sockets must not fall back to loopback TCP), firewall notes, the Access tab (including the blocked-source list, **Remove**, disk wording and preview pixels), host-options toggles, tray behavior, and preview renders. `--mode l4 --timeout 120` runs the preview renders without a compositor. `tests/linux/test_linux_panel_theme_watch.py` needs a live Hyprland session, and `tests/linux/panel_tray_e2e.py` covers the tray path. These compositor-dependent panel suites are run locally, not in CI Checks.

### macOS

`swift test --package-path macos --filter HostHTTPServerTests` runs the only Swift test target, so it covers the rewritten `UnifiedAuthTests` and new `ApprovalTests` and `DirectTLSIdentityTests`, the renamed `DirectNetworkTests`, and the updated `HostHTTPServerTests`, `DirectSameDeviceTests`, `DirectBonjourTests`, `PeersAuthTests`, `SessionOwnershipTests`, `HostHTTPServerServeAvailabilityTests`, and `TSAccessTUNTests`. It also covers the AF_UNIX admin channel in `AdminSocketTests` (path and override validation, allowlist, peer UID, client, and response sanitizing), `LocalManagementAuthTests` (legacy `local.key` retired and cleanup), and `LocalKeyBindCollisionTests` (a second host cannot replace a live socket). A plain `swift test --package-path macos` runs the same target and builds the app. Blocked-source coverage adds `CLIAccessDeniedTests` for the `access denied list`/`remove` CLI through the admin socket, plus persistence, malformed-store, restart/removal and nine-locale prompt/UI checks in `ApprovalTests`, `UnifiedAuthTests` and `TSAccessTUNTests`. The fork does not add `tests/macos` CLI or Direct integration scripts; `tests/macos/` contains the upstream `test_package_compression.py`, `test_release_contract.py`, and `ui_smoke_fuzz.py`, with the release contract test run in CI. Local fork.12 validation of the Swift tests was not possible because no Swift toolchain is available here; macOS CI is the compile/test oracle.

Fork.13 adds `macos/Tests/HostHTTPServerTests/MultiClient/ControlArbiterTests.swift` (13 tests) and `MultiClientHTTPTests.swift` (6 tests), and updates `SessionOwnershipTests`, `DirectSameDeviceTests`, `WakeOnLANTests`, `LocalManagementAuthTests`, `AdminSocketTests`, `HostHTTPServerTests`, `UpdaterMenuTests`, and `UpdaterFreshnessTests`. Local fork.13 validation of the Swift tests was static only because no Swift toolchain is available here; macOS CI is the compile/test oracle.

### Windows

Build and run the CTest unit suite:

```powershell
.\windows\build.ps1 -Architecture x64 -UnitTests
ctest --test-dir "$env:LOCALAPPDATA\TailRemoteBuild\build-x64" -C Release --output-on-failure
```

The approval, access, and local-admin coverage lives in `test_host_access`, `test_cli_access`, `test_admin_socket`, and `test_afunix_http`, plus the updated `test_direct_auth`, `test_peers_auth`, and `test_direct_network`. Blocked-source coverage adds persisted `denied.json` storage, malformed-store tolerance, the 64-entry cap, tray deny and admin API deny/removal, and `access denied list`/`remove` CLI cases in `test_host_access`, `test_cli_access`, `test_direct_auth`, and `tests/windows/test_http_contract.py`; the panel smoke fixture serves blocked-source rows and asserts the **Remove** action. Local fork.12 validation of the Windows changes was static only: Python compilation, importing the HTTP contract module (45 tests loaded), I18n compilation and checks, and lexical checks. No MSVC or Windows build, CTest, HTTP contract run, or PowerShell/GUI smoke was run; the Build Windows CI workflow is the compile/test oracle.

Fork.13 adds `test_control_arbiter` (exact control frames, label sanitizer, lease/epoch/auto-grant, Take/Release/disconnect, rate limits, SAS and host-action gates; 219 checks) and `test_session_token` (64-hex token generation, validation, constant-time equality, zeroization; 25 checks), bringing CTest to 35 registrations, and updates `test_direct_auth` (offer tokens and no-store, reload-required and own-session binding, stale-token deletion, retired control-state), `test_session_bitrate` (control-bound input and held-input release on disconnect), `test_peers_auth` (default 5 s TTL with 100 ms only before the stale-refresh check), and `test_updater_version` (error state with and without a cached available version). `tests/windows/test_http_contract.py` grows to 46 test methods: the new `test_session_token_and_control_gates` covers token/header binding, controller-only versus own-session routes, display-mode binding, Serve and Direct wake, retired control-state, local-only install, exact counter deltas, and stale-token deletion; admin-route separation asserts the four added transfer routes and still-denied paths, and positive uploads run on the admin channel. `tests/gui/windows_ui_smoke.ps1` adds footer state fixtures and pixel/tooltip assertions for idle, available, error with cached update, error without cache, and restore-to-idle. Option A registers `POST /api/clipboard`, `GET`/`POST /api/drop-target`, and `POST /api/files/upload` on the admin route set and adds them to the exact allowlist; remote listeners keep token and holder gates. Windows has no independent Stop-sharing or allow-switch route; revocation closes sessions, and holder release, session end, or stopping the host clears the memory-only lease.

Local fork.13 Windows validation: `test_control_arbiter` passed under g++ with no warnings; `test_session_token` passed with a portable RNG/Winsock shim; `py_compile` for `test_http_contract.py` passed; `git diff --check` exited 0. No MSVC, Windows runtime, `pwsh`, or interactive GUI was available locally, so CTest (35 targets), the 46-method HTTP contract suite, real BCrypt compilation, and the GUI/pixel smoke did not run here; Build Windows CI and an interactive Windows desktop remain the oracles. The Python fixture cannot establish an RTC-connected holder, so positive remote controller actions are covered by the portable arbiter and bitrate tests rather than the HTTP suite; a positive Serve watch-only wake case remains CI coverage.

For the raw TCP HTTP contract suite:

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

### Android

The Android host toolchain and build commands are in [android/README.md](../android/README.md). Local build and unit checks:

```sh
(cd android && ./gradlew --no-daemon :app:testDebugUnitTest :app:assembleDebug)
(cd android && bash scripts/build-native-tests.sh x86_64)
node --test tests/android/viewer-result.test.mjs tests/android/viewer-result-p1.test.mjs
```

The fork's Android audio path is covered by JVM tests for `PcmFrameAssembler`/RTP timestamps, `OpusEncoder`, `HostStats` audio fields, the `RECORD_AUDIO` manifest declaration with no microphone service, router audio validation and status, and `SessionManager` audio gating, late renegotiation, relay/profile rewriting, fan-out, and handle-lock serialization. The native suite adds `test_tailopus` (960-frame 48 kHz stereo, TOC `0xFC`, 1 to 1200 bytes).

The [P0 runner](../tests/android/run-emulator-tests.sh) clears app data, grants `RECORD_AUDIO`, and passes the debug-only `p0AudioTone=440` source; the synthetic tone feeds the same frame assembler, Opus encoder, and `SessionManager` send path instead of `AudioRecord`. P0 asserts host audio counters, engine `audio_enabled=1`/`audio_pkts>0`, and viewer inbound audio RTP in both rounds. The [P1 runner](../tests/android/run-emulator-tests-p1.sh) grants `RECORD_AUDIO` up front and keeps its existing video, approval, and rotation proof. The synthetic tone is gated by `BuildConfig.DEBUG` and is never enabled in release builds.

The CI emulators in [android-p0.yml](../.github/workflows/android-p0.yml) and [android-p1.yml](../.github/workflows/android-p1.yml) run with `-noaudio`, so the audio proof uses the P0 synthetic tone rather than real `AudioPlaybackCapture`. Real capture and format negotiation, the microphone permission prompt and privacy/recording indicator, background/locked-screen capture, opt-out apps, DRM/protected content, calls, and headset/Bluetooth routing remain physical-device checks.

The Android remote-control path (fork.11) reuses the existing viewer input and RTC data channel with no web, shared wire-format or JNI change; it adds pure-JVM `InputProtocol` (strict decoder for viewer opcodes `0x01` to `0x09`), `InputMapper` (normalized pointer, wheel and US-layout key mapping), `TextEditing` (Unicode-safe edits plus empty-field hint normalization), and `RemoteInputPolicy` (gate precedence), together with `RemoteInputAccessibilityService` and a single-worker `RemoteInputController`. The controller serializes one active pointer gesture at a time, never blocks the RTC callback, gates every injection and edit, and skips password nodes when selecting a field to edit. Text edits use `ACTION_SET_TEXT`, `ACTION_SET_SELECTION` and, on API 30+, `ACTION_IME_ENTER` when available; WebView HTML inputs are unreachable and Compose fields are untested. `SessionManager` routes input opcodes only from live, unclosed sessions and never logs input or control-message payloads; `HostService` exposes sharing-gated `accessibility` in `/api/status` and debug-only `remoteInput`/`inputProbe` in `/p0/debug`; `AdminActivity` resume cancels input. The allow switch is stored in the app-private `remote_input` preferences, defaults to off and is cleared when the service unbinds.

Fork.13 adds the process-global in-memory `ControlArbiter`, `ControlLabels`, `ControlProtocol`, and `SessionTokens` under `android/app/src/main/java/dev/tailremote/host/control/`. `SessionManager` and `Router` issue and check per-session tokens, bind every `/api/sessions/{id}` route, classify control text on the `input` data channel, and gate all binary viewer input on the current holder; control-text delivery snapshots recipients under the session-map lock and sends under a separate handle-lifetime guard so native sends never overlap handle destruction. The P1 harness waits 1 s after `input_control_ready` before its first gesture, allows one bounded retry only when the probe is ready and resumed with `tapCount=0` and the host is ready with no active gesture, and keeps the 20 s final tap wait. Its P1 proof uses two isolated Chrome contexts to cover watch-only status and **Take**, in-flight gesture cancellation, dropped raw replay, Release/Retake, and controller close with no auto-handover, while retaining rotation, revoke, and deny flows.

Fork.13 local validation: Android JVM 234 tests across 33 classes with 0 failures, 0 errors, and 0 skipped; Node viewer-result helper tests 19/19 (`viewer-result-p1.test.mjs` alone 13/13); API 35 and API 37 P1 runs both passed with 170 top-level PASS and 0 FAIL (180 PASS-bearing lines including indented native details), native 9 pass/0 fail/0 retry, device 74/74, viewer 49/49, 12 screenshots, and runner exit 0. Debug and CI-signed release APKs report `versionName=2.6.1-fork.13`, `versionCode=2060113`, 16 KB alignment, and v2+v3 signature verification. No physical-device/OEM or other-browser testing was done; old-viewer/new-host behavior is covered by JVM and web tests rather than an Android E2E. The Android JNI callback carries no channel label, so control classification is payload-based and unknown oversized text on any channel can increment `invalidControlFrames`.

Blocked sources on Android (fork.12) are keyed by source address only. Denied IPs share the app-private `files/auth/devices.json` store with trusted devices, written together through a temporary file and rename with `version`, `devices`, and a `denied` array of address strings; invalid or duplicate entries are ignored and the list keeps the newest 64 addresses with FIFO eviction. `AuthState` reloads the list at initialization, persists deny, removal, and FIFO eviction, and removal clears only that address and any stale pending deny tombstone; the idle `DeviceAdmin` path lists and removes blocked sources without starting the service. The **Devices** screen shows **Blocked sources** with **Remove**, an empty state, disk and removal wording, and save-failure status; the approval screen states that Deny stores the source on disk. Android has no CLI or network admin route for this list.

The [P1 runner](../tests/android/run-emulator-tests-p1.sh) clears app data, enables `dev.tailremote.host/dev.tailremote.host.input.RemoteInputAccessibilityService` over adb after the instrumentation process enters its flow (preserving other enabled services) and waits for the bound service in `dumpsys accessibility`; `P1Instrumentation` acquires UiAutomation with `FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES` so the user-enabled service stays bound. It verifies the bound service, the default-off allow switch and its turn-on action, and availability while sharing. Between multi-session and rotation, the viewer drives real pointer, wheel and keyboard events against the debug-only, non-exported `InputProbeActivity` fixture and the host asserts tap, long press, drag, scroll, text editing and Back; evidence includes `remoteInputSetup`, `inputProbe`, viewer phase `inputControl`, `viewer-input-probe.png`, device/viewer assertions and logcat markers. The fixture now fits the 320x640 CI display with a 96 dp tap target, a weighted scroll list, and extra bottom padding; it recomputes targets after layout and window-focus changes and clears `ready` and the target map if any target is missing. It remains debug-only and absent from release builds, and these layout and readiness changes do not alter product behavior. The P1 runner waits for the boot animation to stop plus an 8 s settle before running the native tests, and sets the test-only `TAILRTC_TEST_EMULATOR` opt-in for those binaries; under that opt-in `test_session` allows 4x timing for startup IDR (35 ms to 140 ms) and its 2 s drain (to 8 s). Host runs, emulator runs without the opt-in, and P0 keep the strict limits, and the retry policy is unchanged. The P1 flow also denies a source, verifies it in the active **Blocked sources** list, stops sharing, confirms it persisted in the idle Devices screen and `files/auth/devices.json`, removes it to the empty state, and restarts sharing with a fresh `AuthState` that no longer blocks it. Blocked-source JVM coverage adds `AuthStoreTest` (shared device and denied JSON store, legacy device-only files, IPv4/IPv6 validation, malformed entries, dedup and newest-64 FIFO), `AuthStateTest`/`RouterTest` (persistence across recreation, remove-only-one, untouched trusted access and other pending requests, fresh 202 and pending, and save failure), and `DeviceAdminTest` (idle list and remove with trusted devices preserved, idempotent missing ids, and write failure). JVM tests total 198 across 28 suites (67 in the new remote-input package); viewer-result Node tests total 17; root web Node tests remain 91. The P0 runner/scripts are unchanged. Local API 37 P1 runs passed at both 320x640 and a normal display after the fixture change, and a cold-boot P1 passed after the timing change. A fresh local API 37 emulator P1 run of the expanded blocked-source flow passed with 163 PASS/0 FAIL and 12 viewer screenshots; its native tests passed 9/0 with one permitted retry of `test_session` (exit 134 on the first attempt), and its blocked-source checks cover active listing, idle persistence, idle removal, and remaining removed after Start. API 35 CI, physical-device/OEM behavior and the CI-signed published-APK proof remain pending, with keyguard/screen-off and admin-screen blocking still needing verification.
