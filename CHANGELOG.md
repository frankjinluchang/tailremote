# Changelog

All notable changes to TailRemote are documented in this file.
Each release section is the single source of truth for GitHub Release notes (extracted via `python3 scripts/extract-changelog.py <version>`).

## v2.6.1 (2026-12-31)

> **Fork note:** The upstream v2.6.1 notes below describe upstream behavior. This fork release merges upstream v2.6.1 and keeps the remote-access model documented in **Fork release (v2.6.0-fork.1)** in the v2.6.0 section below: Direct is HTTPS-only, browser access requires host approval on Serve and Direct, the local admin channel is an AF_UNIX socket, and there is no 6-character code login or legacy-device migration.

A focused macOS update that fixes Apple M1 TailVision video startup, sharpens static text on Apple Silicon, and adds connected stream diagnostics.

### Highlights
- **Apple M1 TailVision fix**: Worked around an Apple M1 hardware encoder bug so M1 Macs keep the full TailVision experience without disabling it (#455, #459).
- **Automatic standard HEVC fallback**: Automatically falls back to standard HEVC encoding if VideoToolbox quality probing or setup ever stalls (#455).
- **Sharper static text and keyframes**: Fixed blurry text on static screens after scrolling stops or keyframe refreshes on macOS HEVC (#464, #465).
- **Higher default macOS bitrate cap**: Raised the default macOS stream bitrate cap from 25 Mbps to 50 Mbps to match Windows and Linux (#457).
- **Connected Copy for AI diagnostics**: Added one-click Copy for AI under Stream Settings > Advanced while connected, including resolution, codec, bitrate, and TailVision telemetry.

### Fixes
- **Display resolution codec-level reconnect**: Automatically reconnects viewers when raising Host Resolution exceeds the negotiated codec level (#461).

### Fork release (v2.6.1-fork.1)

This fork release merges upstream v2.6.1 (tag `v2.6.1` at `e2adb37`, plus the post-release `322f71e` commit that updates the macOS installer size in upstream's README) and keeps the fork's remote-access guarantees and host/UI extras from the v2.6.0 line. HTTPS-only Direct, approval for every browser on Serve and Direct (including the host's own browser), the local AF_UNIX admin channel, approved unattended provisioning, and the removal of 6-character code login, `/T/` links, and the shared Direct token are unchanged. There is no legacy device migration.

- **Upstream diagnostics on fork terms**: Connected stream diagnostics (`tailremote status`, `status --json`, and Copy for AI in Stream Settings > Advanced) are included. Session diagnostics in `/api/status` remain behind the fork's approval/session gate, and the status `clientIp` reports the fork's approved client address.
- **Host Resolution codec-level reconnect**: Raising Host Resolution beyond the negotiated codec level reconnects the affected owner's session on that display, guarded by the same owner check; the virtual-display routes remain on the fork's local-admin or approved-session paths.
- **Fork documentation and packaging**: The fork README, fork docs, and deleted upstream translation files remain; the unsigned release-packages lane and its tag-derived versioning are unchanged, and the next fork tag is `v2.6.1-fork.1` (the previous line ended at `v2.6.0-fork.33`).

### Fork release (v2.6.1-fork.10)

- **Android system-playback audio**: The Android host now shares the phone's system playback (media, games and unknown-usage audio) with an approved viewer. It uses `AudioPlaybackCapture` with the existing `MediaProjection` token and never captures the microphone. `RECORD_AUDIO` is requested at Start; denial leaves video sharing working and the screen reports that audio is off. A shared 48 kHz stereo PCM16 capture encodes 20 ms TailOpus packets at 128 kbps and fans them out to connected sessions that requested and negotiated audio. The existing viewer receives the audio track over the same DTLS-SRTP pair without viewer changes.
- **Audio lifecycle, late enable and status**: Capture starts only after permission, projection consent, an approved connected session and audio negotiation, and stops on the last audio session's disconnect/delete/reap/revoke, Stop sharing or projection stop. `POST /api/sessions/<id>/audio` validates the body and owner, renegotiates the existing session, applies relay and H.264 profile rewrites, and returns `{"sdp": answer}` (400 for invalid, failed or unavailable audio, 404 for unknown/not-owned sessions, 405 for other methods). `/api/status` adds an `audio` object (`supported`, `available`, `capturing`, `permissionGranted`, `mode`, `codec`, sample format, counters and `lastError`), and the sharing notification says when audio is active.
- **Tests, CI hook and docs**: JVM tests cover frame assembly and RTP timestamps, the Opus wrapper, permission/manifest and stats fields, router audio contracts, and session audio gating, renegotiation, relay/profile rewrites and handle-lock serialization. The Android native suite adds `test_tailopus` (960-frame stereo, TOC `0xFC`, 1..1200 bytes). The P0 runner grants `RECORD_AUDIO` and uses a debug-only 48 kHz tone through the same encoder and session path to assert negotiated audio, sent packets and viewer-side inbound audio RTP in both rounds; P1 grants the permission and keeps its video and approval proof. The Android README documents the system-playback-only privacy boundary and physical-device limits.

### Fork release (v2.6.1-fork.9)

- **Android rotation crop fix**: `CaptureController.resize()` now installs the new encoder surface before resizing the virtual display. WindowManager's content recorder recomputes its mirror transform during the resize notification and reads the current output surface size; resizing first could leave a transform for the old surface, so the shared stream stayed mostly black with only a narrow strip until another rotation. The error path restores the old surface before releasing the new one, and the encoder, keyframe, SDP alignment, and viewer behavior are unchanged. The AOSP content-recorder path is used on Android 14 and later; the fix was validated on the API 37 emulator.
- **P1 rotation content coverage**: The P1 viewer rotation phase now covers Settings in the foreground (bright screen), the TailRemote host app in the foreground (dark UI), and a rapid back-to-back double rotation. Each scenario asserts frame content coverage and playback continuity in addition to geometry, because the previous coarse 64x64 luma mean/variance gate accepted the cropped frame. The runner and debug instrumentation use a test-only global-setting handshake so the trusted-devices screen opens only after all rotation scenarios finish; the phase now requires at least six capture resizes and saves eleven viewer screenshots.

### Fork release (v2.6.1-fork.8)

- **Approve-only approval on every host**: Approval is always persistent and the one-time option is removed. The Linux, macOS, and Windows host UIs, native prompts, and `tailremote access` now offer only **Approve** and **Deny** for pending requests. The CLI `--once` flag is removed and rejected, and the local admin approval body is `{}`. The Android approval screen also offers only **Approve** and **Deny**; the former Allow once action and its `HostService` entry point are removed.
- **Android device auth and no-lock policy**: On a device with a secure lock screen, Approve and Revoke still require device auth (PIN, biometric, or device credential). With no secure lock screen the prompt cannot be shown, so Approve and Revoke proceed without device auth and the UI displays an inline "No screen lock set..." note; an unqueryable keyguard fails closed. The debug-only harness bypass remains test-only, and the debug P0 `autoApprove` hook now uses the normal persistent device/cookie path (P0 clears app data so repeated runs do not accumulate devices).
- **Backend and wire contract**: The one-time approval path (`once` scope/decision/grant/cookie and its session-binding checks) is removed end-to-end on all hosts. `POST /api/access/pending/{id}/approve` accepts only an empty JSON object `{}`; any field, including a legacy `scope`, returns 400 `Invalid approval request.` without creating a device, and success is `{"ok":true,"deviceId":...}` with no scope. Approved `POST /api/pair-result` returns `200 {"ok":true}` (plus native-only `credentialId`/`credential`), has no `scope`, and always sets a one-year `tr_sess` cookie with `Path=/`, `HttpOnly`, `SameSite=Strict`, and `Secure`. The Windows local pair-prompt field is renamed from `allowTrust` to `allowApprove` and accepts only `persistent`, `deny`, or `unavailable` (`once` returns 400 `Invalid decision.`). The `/api/offer` once-only used and bound checks are removed. Pending limits, the 64-device cap, revoke/deny, unattended provisioning, and local-admin boundaries are unchanged.
- **Desktop prompts at the device limit**: At 64 approved devices, the Linux GTK prompt is not opened and the request stays pending for the Hub or CLI. macOS keeps its prompt with Approve disabled, and Windows hides Approve in the tray prompt; both keep Deny, and every host still enforces the cap server-side.
- **Tests and docs**: Host tests cover persistent-only approval, rejection of legacy `scope` bodies and `once` prompt decisions, and Android no-lock/device-auth behavior. Shared e2e stubs expect `{"ok":true}` and send `{}`. The web viewer product code is unchanged because it reads pair-result status only. Shared docs and the platform READMEs describe the Approve-only flow.

### Fork release (v2.6.1-fork.7)

This fork release fixes two Android host issues reported against the CI-signed `v2.6.1-fork.6` APK (video not connecting after approval in a LAN Direct browser, and `Always trust` failing without a screen lock) and lets trusted browsers be managed while sharing is stopped.

- **Firefox/LAN Direct video after approval (H.264 profile)**: `H264Sdp.alignAnswerProfile` now aligns the SDP answer's H.264 `profile-level-id` to the encoder SPS only when the negotiated profile id matches the SPS profile id. The tailrtc Main answer (`4d001f`) still aligns to the encoder SPS (`4d4032`) for Chrome/tailrtc, but a browser that negotiated a different profile (for example Firefox constrained baseline `42e020`) keeps that profile instead of being sent Main. Firefox accepts the answer in `setRemoteDescription`, so ICE/DTLS comes up and decoded video plays over LAN Direct after Allow once.
- **Always trust without a screen lock**: the Android manifest now declares `USE_BIOMETRIC`, so the release `BiometricPrompt` path no longer throws `SecurityException`; `AdminActivity` checks `KeyguardManager.isDeviceSecure` and, with no secure lock screen, shows an inline `Set a screen lock to use this action.` message, keeps the pending approval request, and never stores a trusted grant. With a secure lock the strong-biometric/device-credential prompt still works (the unsupported custom negative button was removed). The device-auth gate and debug/harness-only bypass are unchanged.
- **Trusted devices while sharing is stopped**: the main screen always enables **Manage trusted devices** and shows the persisted count from the app-private store when idle, while **Review approvals** stays gated on sharing or pending requests. `DevicesActivity` uses the `HostService` auth path when initialized and otherwise reads/revokes the store directly through the new `DeviceAdmin`, with no service, capture or HTTP listener started; during service startup/teardown it is read-only, and an idle store write failure reports that the browser is still trusted. `HostService.hasAuthState()` and the explicit null result from `revokeDeviceFromUi` prevent a revoke from being claimed without auth state.
- **Tests and docs**: JVM tests cover the Firefox/Main profile preservation, the High-vs-Main case, store-only device management, and the `USE_BIOMETRIC` manifest declaration (93 total). P1 seeds an idle trusted-device fixture before starting sharing and verifies idle count/Manage/Review gating, idle secure devices UI, device-auth-gated revoke, emptied store, main count return, and no service/listener; `android/README.md` documents both idle and sharing device management and the corrected profile rule.

### Fork release (v2.6.1-fork.6)

- **Android release APK is CI-signed with a public, non-secret key**: the push-triggered release lane now verifies the unsigned release build, zipaligns it, and signs it with the committed public, non-secret key in `android/ci-signing/` (v2+v3; v1 and v4 disabled, no `.idsig`), then checks the signer certificate SHA-256 pin and re-verifies alignment and v2+v3. The published asset is now `TailRemote-<version>-android-ci-signed.apk` and the Actions artifact is `release-android-ci-signed`; release titles and notes state `(unsigned desktop; CI-signed Android APK)`. The signature makes the APK installable and keeps in-place updates signed with the same key working, but it is **not a publisher-authenticity guarantee**: the key and password are public, so anyone can sign with it. Desktop packages remain unsigned and not notarized, the update feed remains desktop-only with `autoInstall: false`, and the manual signed/notarized `release.yml` lane is unchanged.

### Fork release (v2.6.1-fork.5)

- **Web smoke match-screen expectation/state stabilization (test-only)**: After the update-notify smoke added extra reconnect/state transitions, the headless Chromium match-screen checks could observe a display-mode POST before `/api/offer` had assigned a session id (`sessionID: null`) and fail a stale exact-dict expectation. The checks now assert the exact `/api/displays/*/mode` endpoint and width/height/hiDPI while rejecting unknown fields and tolerating the optional `sessionID` field (`null` while a connection attempt is in flight, or the established session id), and the macOS/Retina expectations share one helper. This is test-only; no host, viewer, or workflow behavior changes.

### Fork release (v2.6.1-fork.4)

This fork release fixes a Linux OpenSSL 4.1 build break, a Windows updater fallback release-link bug, and the client external-resource guard under CI's pinned esbuild, and hardens the Android emulator proof's Chrome DevTools wait.

- **Linux OpenSSL 4.1 direct-certificate policy build**: The direct-certificate SAN matching code now uses OpenSSL 4.1's non-deprecated `ASN1_STRING_get_length()` accessor on OpenSSL 4.1 and later, with the existing `ASN1_STRING_length()` path kept for the OpenSSL 3.x baseline. This fixes the Linux host build under OpenSSL 4.1 without changing SAN matching behavior.
- **Windows updater fallback release URL**: When a manifest's `releaseUrl` is absent or unsafe, the Windows updater now passes the final resolved version (`res.info.version`) to `forkReleaseUrl()` instead of the moved-from `remoteVer` string. The fallback now opens the correct fork tag page for the available version.
- **Client external-resource guard with esbuild-folded release URLs**: CI's pinned esbuild 0.28.2 bundles `web/panels.js` and folds `FORK_RELEASE_TAG_BASE + 'v' + version` into the literal prefix `https://github.com/frankjinluchang/tailremote/releases/tag/v`. The guard's click-only allowlist now accepts exactly that folded prefix, so the staged minified output passes without weakening the host-only guarantee. The exact folded literal is the only new entry; other URL literals, the single click-only `window.open(releaseUrl, ...)`, and the no-prefetch/no-fetch/no-href-sink release URL checks are unchanged.
- **Android emulator proof Chrome DevTools startup wait**: The P0 and P1 emulator proof scripts now wait up to 60 seconds (overridable with `CHROME_CDP_WAIT_SECONDS`, still 0.5-second polls) for headless Chrome's DevTools endpoint instead of 20 seconds, and on failure report the elapsed wait and the Chrome log path. A loaded API 35 P1 runner reached the endpoint just after the old 20-second cutoff, failing the emulator job and cascading into the viewer, approval, and streaming steps; the prior successful P1 run's DevTools wait had taken about 7.3 seconds, and an earlier run's wait about 19.3 seconds. This is test-only hardening; no host, viewer, or workflow behavior changes.

### Fork release (v2.6.1-fork.3)

This fork release changes how the web client gets its resources and how hosts check for updates. `v2.6.1-fork.2` was a tests-only guard release for macOS hardware-only tests; the fork line continues with `v2.6.1-fork.3`.

- **Host-served web client and locale packs**: Every host artifact (Linux `.deb` and Arch package, macOS app, Windows ZIP and `setup.exe`, and the Android host APK) ships the viewer's eight non-English locale packs and serves them same-origin at `/i18n/<lang>.json`. `web/i18n.js` defaults to the host-relative `/i18n` base and keeps `__TAILREMOTE_I18N_BASE__` as an override for tests and path-prefix deployments; English stays embedded in `i18n.js`, so a browser needs no locale fetch for English. No CDN or other external web resource is required by the viewer. Clients that cached an upstream CDN pack under the old `tailremote.i18n.` namespace ignore and purge those stale entries and store host-served packs under `tailremote.i18n.host.`; `I18N_VERSION` is updated to match the current packs. Hosts serve the packs from their installed web assets: macOS adds a scoped `/i18n/<lang>.json` route limited to the shipped locale names with `application/json` and `Cache-Control: no-cache`, and Windows maps `.json` to `application/json`; Linux and Android already served nested JSON with `application/json`. The web minifier retains `i18n/` in the staged bundle and fails closed when a pack is missing or a staged asset still references the retired CDN.
- **Fork update feed, fork-aware versions, and notify-only releases**: Linux, macOS, and Windows update checks now use the fork's GitHub Pages manifest at `https://frankjinluchang.github.io/tailremote/latest.json` over HTTPS and no longer contact the upstream update service. Version comparison is fork-aware: the numeric base is compared first, then the numeric `fork.<N>` counter (`fork.10` is newer than `fork.9`), and a fork-tagged build is never offered an upstream (non-fork) version. The manifest parser reads top-level `autoInstall` (absent means the legacy auto-install behavior) and `releaseUrl`; an absent or unsafe release link falls back to the fork tag page, never upstream. The fork feed sets `"autoInstall": false`: the Linux update sheet, macOS alert, and Windows update prompt (also opened from the tray) offer **View Release** with **Later**, the web viewer update panel offers **View Release**, and `tailremote update` prints the version and release page; **View Release** opens the HTTPS fork release page and nothing is downloaded or installed automatically. `POST /api/update/install` returns HTTP `409` with an explanatory message and performs no download, checksum work, terminal or package-manager call, helper launch, or state transition. The web viewer opens a release link only when it is an allowlisted `https://github.com/...` URL and never calls the install endpoint in notify mode; it reads update state from `/api/status` and never contacts the feed itself.
- **Release workflow publishes the feed**: The `publish` job in `.github/workflows/release-packages.yml` now generates `latest.json` from the verified release assets with `scripts/generate-latest-json.mjs` (all seven platform entries with SHA-256 values, a fork `releaseUrl`, and `autoInstall: false`), and after publishing the GitHub Release it commits `latest.json` and `.nojekyll` to the `gh-pages` branch that GitHub Pages serves. The feed step skips publication when the existing `gh-pages` feed already has a newer fork version, fails closed on an invalid existing feed, and retries push races. Only fork-tagged, fully successful runs publish a feed; the manually triggered, signed and notarized `release.yml` lane is unchanged.
- **Unsigned Android release APK in fork releases**: Fork-tagged `release-packages.yml` runs now build the Android release variant (`:app:assembleRelease`, not the debug CI APK) on Ubuntu with JDK 17 and the Android CI Gradle/Mbed TLS cache, and publish it as `TailRemote-<version>-android-unsigned.apk` alongside the desktop assets and in the combined `SHA256SUMS.txt`. The job passes the full fork version as Android `versionName` and a deterministic `versionCode` (`major*1000000 + minor*10000 + patch*100 + forkN`; local and debug builds keep the `0.1.0-p1`/`2` defaults), verifies the manifest/classes, both ABIs, web assets including all eight locale packs, 16 KB alignment, expected version metadata, and unsigned status, and labels the APK as needing signing before installation. The APK is a release asset only: the update-feed manifest remains the seven desktop platform entries, and the manual `release.yml` lane is unchanged.
- **GNOME/Mutter virtual-output identity filter restored**: The host's own GNOME virtual monitor (the `MetaVendor` `Meta-*` output) is again matched to its portal virtual-display session (`VIRTUAL-1`) instead of appearing as a duplicate display. Restoring the identity filter lost in the v2.6.0 merge fixes the display list reported by `tailremote status` and `/api/status`, the web display switcher, Host Resolution offers, and session display handling so the phantom duplicate no longer appears.
- **NixOS Tailscale detection fixed**: On NixOS (and other wrapper/multicall installs), the Linux host now executes the trusted `tailscale` symlink (keeping the `tailscale` argv0/basename) instead of the resolved `tailscaled` wrapper, so a healthy `tailscaled` is no longer reported as "tailscale is not running"; a regression test covers the symlink-to-wrapper/multicall layout.
- **Direct media over Tailscale VPN and LAN (`/api/offer` SDP candidates)**: On Linux, Direct requests now answer with the host's tailnet IPv4 and tailnet IPv6 host candidates first, followed by LAN IPv4 and LAN IPv6 candidates, deduplicated and still capped at eight; Tailscale Serve keeps the same tailnet-first order and loopback fallback. Previously only Serve prepended `ts.ipv4`/`ts.ipv6`, while Direct was answered with only the LAN-first `getifaddrs()` IPv4 list and never an IPv6 candidate, so a browser (notably Android Chrome) that reached Direct over the VPN could load the page and signaling while media ICE failed. The primary `c=`/`a=rtcp` candidate is now the tailnet IPv4 when available, and dual-stack Linux hosts also advertise eligible LAN IPv6 addresses (IPv6 link-local is excluded). Unit tests cover Direct/Serve ordering, deduplication, fallbacks, and caps; the Direct protocol contract test checks the real `/api/offer` answer for Direct, Serve, and headless `--direct`.
- **Direct URL advertisement includes the tailnet address**: Linux `GET /api/status` and `POST /api/direct` now return `direct.urls` with the tailnet IPv4 first and then LAN IPv4 addresses (deduplicated, matching the macOS/Windows status shape), and headless `--direct` prefers the tailnet IPv4 for its status URL when Tailscale is running. The Direct HTTPS listener remains IPv4-only, so IPv6 addresses are advertised only as media candidates. The Direct protocol contract test covers the tailnet-first URL order.
- **Direct certificate SAN maintenance and SAN-change renewal**: On Linux, the Direct leaf's SANs now include the host's explicit tailnet IPv4, tailnet IPv6, MagicDNS name, loopback, host names, and active LAN IPv4 and IPv6 addresses (LAN IPv6 and explicit tailnet IPs were previously missing). The Linux leaf is rebuilt when its desired SAN set changes (entries added or removed), when it has no SAN, or within 30 days 12 hours of expiry; rebuilding retains the private key so `hostKey` and native-client pairings stay stable. IPv6 link-local addresses are excluded. The prior code only renewed on an empty SAN or expiry, so a stale `direct.pem` kept missing the tailnet IP/name for up to 397 days; `SECURITY.md` now describes the implemented renewal rule. Unit tests cover SAN building and renewal decisions, and the Direct protocol contract test checks the TLS SAN set, a no-rewrite restart, and a SAN-change renewal that keeps `hostKey`.
- **Direct firewall requirements documented for LAN and VPN**: The firewall notes in the README and troubleshooting guidance now state that the Direct HTTPS port (`tcp:7444` or configured) and ephemeral WebRTC UDP must be allowed on the interface the viewer uses. A Linux firewall that trusts only `tailscale0` (for example NixOS `networking.firewall.trustedInterfaces`) admits Tailscale Serve and VPN traffic but blocks Direct Network over the LAN; on NixOS add the Direct port to `networking.firewall.allowedTCPPorts` and the ephemeral UDP range to `networking.firewall.allowedUDPPortRanges`, and allow `tcp:7444` + `udp:*` (or `tcp:7443` + `udp:*` for Serve) in Tailscale ACLs.

## v2.6.0 (2026-12-31)

> **Fork note:** The upstream v2.6.0 notes below describe upstream behavior. This fork release adopts upstream's auth/TLS stack but changes remote access as described in the **Fork release (v2.6.0-fork.1)** subsection at the end of this section: Direct is HTTPS-only (no plaintext HTTP on the LAN port), the 6-character code login and `/T/` links are removed, approval covers Serve as well as Direct, and no legacy devices are migrated.

In 2.6, the sharpest image gets sharper. I introduce **TailVision**, a built-from-scratch image quality engine that keeps image crisp and scrolling smooth with less bandwidth and even lower latency on NVIDIA GPUs, even on weak connections. [Behind the scenes: how TailVision works](https://lewiso.com/writing/tailvision-for-human-eyes)

### Highlights
- **TailVision image quality engine**: Closed-loop content-aware quality control across macOS (VideoToolbox), Windows (NVENC / AMF / QuickSync), and Linux (VA-API / NVENC) that adapts every frame to screen activity, live bandwidth, and GPU load (#445). For debugging only (not recommended for normal use), set `TAILREMOTE_TAILVISION=0` before launching the host to fall back to legacy rate control; `tailremote status` reports `TailVision: on` or `off`, and the web HUD marks when it is disabled.
- **One-tap Direct Network approval & single-port TLS**: Direct Network on port `7444` now serves pinned TLS 1.2 alongside plaintext HTTP on the same port, replaces legacy access-code cookies with random session cookies, and pops up native 3-choice approval prompts (`Allow Once`, `Always Trust`, `Deny`) in parallel with the 6-character code.
- **Lower-latency direct LAN media path for Tailscale sessions**: Tailscale sessions automatically advertise and prefer direct LAN UDP paths when both devices share a local network and Direct Network is enabled.
- **Draggable top control bar & touch gestures**: Drag the web viewer top bar horizontally with center snap; touch long-press splits cleanly into right-click on release or left-click drag on move, with tap-to-resume when a browser blocks autoplay (#374).
- **Linux Wayland tray & portal clipboard**: Added native StatusNotifierItem / DBusMenu system tray support to the Linux Wayland panel (#395) and Desktop Portal bidirectional clipboard sync for RemoteDesktop sessions (#382).
- **Windows 10 WGC fallback & NixOS support**: Added post-DXGI Windows Graphics Capture fallback on Windows 10 (#392), automatic rotated-display DXGI frame rotation (#411, #437), and NixOS Tailscale CLI / `/nix/store` support (#399).

### Fixes
- **HDR color & mobile rendering**: Aligned macOS HDR10 desktop white levels in Chromium, fixed Android Chrome HDR washout and zoom/keyboard overlay flicker, and injected missing Windows HEVC colour metadata (#416).
- **Video & transport stability**: Fixed macOS high-resolution/high-fps H.264 output, stabilized live Windows HEVC resolution/fps changes, fixed WebKit `jitterBufferTarget` freezes (#307), viewer refresh-rate re-probing (#389), OpenSSL 3.0.2 SRTP HMAC-SHA1 tags (#378), OpenSSL 4.1.1 builds, NACK frame boundaries, Linux idle frame delivery, and updater SHA-256 verification (#418).
- **Input, IME & cursors**: Aligned 21 system cursor shapes across macOS, Windows, Linux, and web (#428); fixed Android pinch-zoom falsely pausing muted autoplay video, zoomed soft-keyboard viewport shifts (#404), SwiftKey/Android composition and latched modifier shortcuts (#397, #400, #401), Japanese JIS IME mode switching (#415), macOS paired mouse event numbers (#434), GNOME Wayland portal restore retries (#409), and Wayland scroll axis events.
- **Hub, files & Windows setup**: Fixed Windows active Explorer tab file drop targets (#435), user-session clipboard fallback (#426), Windows Setup warning and disabling Remote Unlock for unprotected install folders (#433), `.webmanifest` MIME type (#450), custom firewall scope preservation (#444), interactive relaunch after SYSTEM updates (#398), Direct Network port error reporting (#384), Linux standalone Direct `/api/status` auth (#385), macOS download FD cleanup (#402), and macOS Hub hover bounds plus Direct-tab peer recovery.

### Fork release (v2.6.0-fork.1)

This fork release merges upstream v2.6.0 and re-applies the fork's remote-access guarantees and extras on top of upstream's auth/TLS stack.

- **Local admin moved to an AF_UNIX socket**: On Linux, macOS, and Windows, the local admin API moved from loopback TCP and `local.key` to an admin-only AF_UNIX socket. Linux uses `<config>/admin-<bound-port>.sock` (`<config>` is `$XDG_CONFIG_HOME/tailremote` or `~/.config/tailremote`; `0700` directory, `0600` socket, `SO_PEERCRED` same-UID check, flock, stale/live/symlink safety); macOS uses `~/Library/Application Support/TailRemote/admin-<bound-port>.sock` (`0700`/`0600`, `getpeereid`, flock, inode-guarded unlink, 32-connection limit, fails closed above the 103-byte `sun_path` limit); Windows uses `%ProgramData%\TailRemote\admin-<port>.sock` with a protected DACL for SYSTEM, Administrators, and the authorized active-console user, per-path lock, AF_UNIX reparse-tag checks, and identity-checked unlink. Admin-only routes return `404` on both TCP listeners (Serve and Direct); the Serve backend remains loopback TCP `http://127.0.0.1:<port>` and Direct remains TLS-only. Socket requests ignore `Host`, `Origin`, proxy headers, and the retired `X-TailRemote-Local` header, and admin responses strip `Set-Cookie` and use `Cache-Control: no-store`. `TAILREMOTE_ADMIN_SOCKET` overrides the path under a pre-existing private parent (Linux/macOS `0700` user-owned; Windows validated parent/ancestor ACLs). The CLI on all platforms, the Linux panel, status/Waybar, Windows panel/tray, and local pairing prompt use the socket; the macOS Hub stays in-process. No `local.key` is generated or read, and a legacy `local.key` is removed after the socket is live.
- **HTTPS-only remote access**: Every non-loopback Direct Network and Linux headless `--direct` listener is TLS-only and fails closed. Plaintext is allowed only on the loopback Tailscale Serve backend leg (`127.0.0.1:<port>`); the local admin/CLI channel is an AF_UNIX socket and the Serve remote leg remains HTTPS terminated by Tailscale. Non-loopback plaintext is rejected before HTTP parsing, and `/api/auth-info`, `/api/pair-request`, `/api/pair-result`, and `/api/auth` are never served over plaintext. `tr_sess` cookies are always `Secure` and TLS-bound; legacy plaintext-created browser trust is ignored. Direct URLs, QR codes, and mDNS use `https://` and are origin-only.
- **Per-host Direct certificate policy**: Upstream's per-platform ECDSA P-256 certificate generators now add SANs (localhost, hostname, tailnet names, loopback, and active non-loopback IPs), 397-day validity with a 30-day renewal window, a random positive serial, critical `CA:FALSE`, critical `digitalSignature` key usage, and `serverAuth` EKU. Renewal and SAN updates retain the private key so `hostKey` stays stable; a corrupt or missing key changes `hostKey` and requires native clients to re-pair. Browsers show the expected self-signed certificate warning, and no HSTS or `#cert` fingerprint UX is added. Clicking through the warning protects against passive observers only, not an active man-in-the-middle.
- **Approval for Serve and Direct, including the host's own browser**: The approval engine is transport-neutral. Every browser request over Tailscale Serve or Direct Network passes transport validation and then the approval/session gate until the device is approved, including a browser on the host opening the host's own Serve URL. A first visit waits on a page showing a display-only six-letter code; the pending row appears in the local Access UI and `tailremote access` CLI, and the native host prompt is retained for the oldest pending request where available. The operator chooses `Allow Once`, `Always Trust`, or `Deny`; a headless or locked host keeps pending requests queued for the Access UI/CLI. The pairing code never authenticates. Pending requests are capped at 16 (4 per source IP) with a 600 s TTL, pending creation and failed-auth rate limits apply, and up to 64 devices and 64 in-memory grants are tracked. Deny rejects the pending request and blocks that source IP/transport in memory without closing existing devices; expiry does not close existing devices; revoke closes all sessions for the device.
- **Local-only approval and management**: Approval decisions, pending/device lists, revocation, and unattended provisioning are available only through the host-local admin socket/UI and `tailremote access`; admin routes return `404` on Serve and Direct even for approved devices, and no approval decision is accepted over the network. Admin access is bounded by the socket's OS ownership and peer checks: same-UID peer verification on Linux and macOS, and the protected ProgramData DACL for SYSTEM, Administrators, and the authorized active-console user on Windows. `tr_sess` is `HttpOnly; SameSite=Strict; Path=/`, always `Secure`, with a one-year `Max-Age` for persistent and unattended devices and no `Max-Age` for Allow Once. Only hashes/digests of persistent tokens and credentials are stored; raw values are emitted once where required and never logged or listed.
- **Approved unattended device provisioning**: `tailremote access device add --label <text> --unattended --cookie-out <path>` mints a TLS-only approved device through the local admin socket and writes `tr_sess=<64 hex>` once to an exclusive `0600` file (owner-only ACL on Windows), rejecting `--cookie-out -`. The raw token is never printed, passed in argv, logged, or included in `--json`. The same token and device id work with the native credential exchange (`POST /api/auth` with method `credential`); browsers use the `tr_sess` cookie. Rotation is revoke plus a new add. There is no plaintext provisioning flag (`--allow-http`/`secure:false` are not exposed).
- **Removed 6-character code login and `/T/` links**: Upstream's 6-character Direct code login and `/T/<code>`/`/t/<code>` links are removed. `/T/*` and `/t/*` return 404 and never redirect or set a cookie; `/api/auth-info` lists only `approval` and `credential`; `/api/auth` accepts `credential` only and rejects `code`. The waiting-page six-letter code is display-only. Direct share URLs and QR codes are origin-only `https://` addresses, and old links/QRs stop working. External native clients must use approval or pre-provisioned credentials. The shared Direct token and its `direct token`/`direct rotate-token` CLI, `--token` flags, token URLs/QRs, and persisted token setting are retired; no token or rotate UI/CLI remains.
- **No legacy device migration**: Devices and trust state from earlier versions are not imported. Existing upstream trusted devices/credentials and old fork `tr_device`/`access.json` records are ignored, and old `tr_device` cookies do not authenticate. Browsers must be re-approved, and unattended automation must be re-provisioned with the new `tr_sess` cookie or native credential. This is a breaking change for upgrades from fork v2.5.1-fork.5 and from machines with upstream trusted devices.
- **Fork extras retained**: firewall/port guidance in the Linux panel, macOS Hub, and Windows panel; Linux panel cursor stopgap with `libwayland-cursor0` removed from `.deb` dependencies; `embeddedCursor` preference/API/portal/capture and Linux panel toggle; `scrollDirection` preference, host wheel inversion, and panel toggle with touch-gesture/inertia `0x04` events excluded; Match-my-screen 1x default; custom touch-wheel `0x04` flag; strict same-origin checks that reject missing/empty Origin on state-changing authenticated browser requests (admin-socket/CLI exempt) and settings-path override validation; Linux same-UID AF_UNIX admin transport, `tailremote status --json`, and the Waybar custom-module script; Linux panel removal of the 7443 loopback fallback. Fork release tags are annotated `v<upstream-version>-fork.<n>`, reset to `1` for upstream v2.6.0, so this line starts at `v2.6.0-fork.1` (the previous line ended at `v2.5.1-fork.5`).

## v2.5.1 (2026-12-27)

> Native apps for iPad, Android, Desktop & Steam Deck: [tailremote.com/apps](https://tailremote.com/apps/) (feedback: [#179](https://github.com/LewisOrton/tailremote/issues/179)).

### Highlights
- **Automatic HDR10 in Maxxing mode**: HDR10 is now negotiated automatically when both host display and viewer browser support HEVC Main10, with a live `H.265 HDR` indicator in the Stats HUD (removing the manual HDR toggle).
- **Smoother LAN audio and lower input latency**: Bounded LAN video keyframe bursts so Opus audio stays uninterrupted alongside 4K video, improved SCTP latency, and improved Windows timer precision.
- **Cleaner controls**: Removed the Wake-on-LAN device list from the web stream settings panel, simplified desktop panel wake status to `Waking up...`, allowed dragging the Linux panel window from any empty background area, and kept the Diagnostics panel open when clicking the remote screen.

### Fixes
- **Windows Intel QSV hardware encoding**: Fixed async Media Foundation stream-change handling so Intel QSV hardware H.264 encoders no longer fail startup negotiation and fall back to software encoding (#377).
- **iPhone paste reliability**: Read plain text directly from clipboard items before falling back so dismissing the iOS paste prompt reliably syncs text to the remote host (#376).
- **Linux Wayland focus stealing**: Only poll the Wayland clipboard when shared data-control is available so active sessions no longer steal window focus on GNOME and KDE (#365).
- **Linux GNOME lock screen and first frame**: Automatically wake the idle GNOME shield before starting capture, guide viewers when no desktop session is active, and replay the last cached frame on RTCP PLI/FIR requests (#354, #359).
- **Linux VA-API compatibility**: Check `DRM_PRIME_2` support before DMA-BUF import to prevent hardware capture failures on unsupported GPU drivers (#353).
- **macOS Korean input**: Toggle Korean and ASCII input sources properly on `HangulMode` key presses (#251).
- **Host identity and macOS performance**: Added stable `deviceId` advertising over mDNS/LAN and cached macOS Tailscale executable signature checks.

## v2.5.0 (2026-12-25)

Merry Christmas! Here is v2.5.0, my Christmas gift release 🎄

> Native apps for iPad, Android, Desktop & Steam Deck: [tailremote.com/apps](https://tailremote.com/apps/) (feedback: [#179](https://github.com/LewisOrton/tailremote/issues/179)).

### Highlights
- **3-OS 10-bit HDR10 & wide-gamut streaming**: Added 10-bit HEVC HDR10 streaming on macOS and Linux (PipeWire / VA-API / NVENC / Wayland) alongside Windows, with accurate CICP / VUI colorimetry and SDR/HDR capability negotiation (#255, #308).
- **Linux GPU scaling & lower host CPU**: Offloaded Linux capture scaling and format conversion to GPU pipelines (VA-API / Vulkan / CUDA), significantly reducing host CPU usage during high-resolution sessions.
- **Redesigned access code card, QR reveal & unified Tailscale install prompt**: Updated the Direct Network QR card with interactive tap/hover reveal, streamlined the 3-OS Hub panels with a unified inline Tailscale install link, and polished typography, hover bars, and light/dark mode contrast (#273, #277).
- **Smoother mobile mouse, scroll & keyboard feel**: Refined iOS Safari mouse-dock drag precision, softened Android touch haptics, calibrated Linux Wayland/portal scroll sensitivity, and fixed Android Bluetooth keyboard input and Korean/CJK IME handling (#320).

### Fixes
- **Audio smoothness & RTP clock stability**: Fixed Windows WASAPI loopback and Linux PipeWire audio RTP timestamp jitter that caused muddy or doubled playback, and hardened macOS ScreenCaptureKit audio fallback and multi-channel audio mixing (#252, #253, #254, #288).
- **macOS host, virtual display & input reliability**: Fixed virtual display lifecycle and resolution persistence across reconnects, prevented display sleep loops, hardened Screen Recording and privileged input daemon checks, and fixed modifier/keyboard edge cases (#223, #243, #246, #248, #249, #262, #264, #266, #284, #285, #303, #304, #306).
- **Windows Remote Unlock, file transfer & installer fixes**: Fixed mapped network drive (`\\?\UNC\`) folder uploads (#343), hardened Session 0 tray bridge, virtual display recovery, and Wake-on-LAN subnet broadcast (#108, #235, #292, #296, #312).
- **Linux Wayland, portal & packaging fixes**: Fixed portal/EIS duplicate key press suppression, PipeWire 1.0 header compatibility, GNOME/KDE portal reconnects, cursor theme sizing, and updated Arch `PKGBUILD` version metadata (#330).
- **Web viewer, TailRTC & security polish**: Added safe `localStorage`/`sessionStorage` fallbacks for restricted browsers (#324), enforced RFC 9260 `SCTP_CHUNK_ABORT` verification-tag checks (#329), lowered idle top reveal-bar opacity, and fixed stale overlay/reconnect edge cases (#327).

## v2.4.0 (2026-12-21)

> Native apps for iPad, Android, Desktop & Steam Deck: [tailremote.com/apps](https://tailremote.com/apps/) (feedback: [#179](https://github.com/LewisOrton/tailremote/issues/179)).

### Highlights
- **Ubuntu & Debian Linux support (`.deb`, amd64 / arm64) and broader Wayland desktop support**: Added `.deb` packages with in-app update support, `xdg-desktop-portal` + PipeWire capture and RemoteDesktop/EIS input for GNOME and KDE Plasma 6, Sway headless virtual displays, native portal virtual displays with dynamic resolution resizing, and runtime software H.264 fallback.
- **Map-like mobile touch gestures**: Added momentum pan and scroll inertia, rubber-band edge bounce, one-handed tap-and-drag thumb zoom with deferred single-tap clicks, velocity-based touch mouse-mode pointer acceleration, crisper click feedback, and faster PWA shell startup.
- **On-demand 120 Hz macOS virtual displays**: Enabled native 120 Hz virtual display mode on macOS hosts with capped HEVC PTS stepping.
- **Direct Network default when Tailscale is absent & persistent auth**: Automatically enables Direct Network on macOS, Windows, and Linux when Tailscale is not installed, persists Direct Network session cookies across restarts, and advertises `_tailremote._tcp` over mDNS for native apps.
- **Binary WebRTC DataChannel protocol**: Migrated all uplink and downlink DataChannel control and input frames across macOS, Windows, Linux, and Web to compact binary opcodes with zero JSON parsing on the DataChannel.
- **Leaner OTA & Linux packages**: Switched macOS OTA archives to ARM64 BCJ `.tar.xz` (macOS 14+) and enabled `-Oz` / `DT_RELR` / extreme xz compression for Linux packages.
- **Signed installer sizes**: macOS `595 KB` `.dmg` (`499 KB` ARM64 `.tar.xz` OTA), Windows `558 KB` EV-signed `setup.exe` (`695 KB` `.zip`), Linux `312 KB` amd64 `.deb` / `300 KB` arm64 `.deb` / `324 KB` Arch `.pkg.tar.zst`.

### Fixes
- **Windows Remote Unlock & panel reliability**: Guarded Windows Graphics Capture initialization with an SEH fallback to DXGI Desktop Duplication to prevent `0xc0000409` crashes under the SYSTEM service on Windows 10 (#233, #236), added Direct2D software render target fallback for blank white panels (#171), added cooldown expiry to tray bridge PID suppression (#216), and hardened updater drain, installer COM launch, and software NV12 buffer reuse.
- **Linux GPU, VA-API & panel fixes**: Aligned linear DMA-BUF strides for Intel `iHD` VA-VPP to eliminate diagonal skew on non-64-byte-aligned virtual display resolutions, honored required VA-API HEVC AMP flags on Intel Iris Xe (#187), selected the compositor's DRM render node on multi-GPU hosts (#221), fixed idle panel CPU spin (#230), enabled Linux text input injection for mobile keyboards (#185), added fractional scale rendering and CSD to the Wayland panel, and fixed portal reconnects and DMA-BUF-to-SHM PipeWire renegotiation.
- **macOS daemon, input & status fixes**: Auto-refreshed the privileged input daemon after app updates (#234), added ASCII hardware key mapping so mobile keyboards work on the macOS lock screen (#184), cached Screen Recording and Login Items status off the HTTP request path (#205), preferred renamed Tailscale machine names in My Devices (#173), and stabilized CoreGraphics display enumeration.
- **iOS, iPadOS & Web viewer fixes**: Enabled automatic H.265 selection with explicit `fmtp` level-id on iOS/iPadOS WebKit (#192, #198), added a two-stage stalled video presentation watchdog for iPad Safari PWAs (#193), preserved 1:1 scroll position on display panel refresh (#201), restored touch cursor scale after tapping (#202), and failed folder drops cleanly on read error instead of reporting partial uploads as success (#200).
- **Transport, audio & LAN pacing**: Unified the desktop Opus audio packet ceiling at 1200 bytes to eliminate stereo peak dropouts, expanded the TailRTC TX slab to 2048 slots, raised LAN path impairment thresholds and pacer burst headroom, paced hover settle retransmits past 60 Hz, and hardened SDP, SCTP, and session teardown paths.

## v2.3.2 (2026-12-19)

> Windows hotfix release (macOS remains on v2.3.1, Linux remains on v2.3.0). Native apps for iOS, Android & Steam: [tailremote.com/apps](https://tailremote.com/apps/).

### Fixes
- **Windows remote cursor visibility (#199)**: Kept the remote cursor visible when Windows reports touch-suppressed cursor state, runs without a physical mouse attached, or runs in Remote Unlock SYSTEM service mode.

## v2.3.1 (2026-12-19)

> macOS hotfix release (Windows and Linux remain on v2.3.0). Native apps for iOS, Android & Steam: [tailremote.com/apps](https://tailremote.com/apps/).

### Fixes
- **macOS Tailscale Serve 403 regression (#188)**: Accepted Mac App Store Tailscale code signatures alongside Developer ID builds in loopback proxy verification, and handled restricted kernel socket table lookups on macOS 27 so both Mac App Store and standalone Tailscale Serve connections work reliably.

## v2.3.0 (2026-12-19)

> Native apps for iOS, Android & Steam: [tailremote.com/apps](https://tailremote.com/apps/) (feedback: [#179](https://github.com/LewisOrton/tailremote/issues/179)).

### Highlights
- **Color-accurate wide-gamut & HDR10 streaming (ITU-T H.273 / CICP)**: Added native Display P3 wide-gamut streaming on macOS, opt-in 10-bit HDR10 (BT.2020 / PQ) streaming on Windows (#12), and accurate sRGB BT.709 VUI colorimetry signaling on Linux NVENC and VA-API encoders.
- **Cross-OS Swap Ctrl / Cmd & fullscreen system key lock**: Added an optional Swap Ctrl / Cmd toggle in Advanced & diagnostics for macOS <-> Windows/Linux workflows (#15), plus full system shortcut locking in fullscreen mode with automatic key release on exit.
- **Per-device multi-window coexistence & automatic takeover**: Multiple viewer windows on the same device now coexist cleanly, while connecting from a different device smoothly takes over the active session (#81).
- **In-app release notes & 8-language native copy polish**: macOS and Windows update prompts now show concise release notes before installing, alongside a full localization polish across all 8 non-English languages and updated READMEs.
- **Opus stereo audio & cross-platform trackpad magnify**: Negotiated stereo Opus audio end-to-end, followed Windows default playback device changes automatically, and added pinch-to-zoom magnify gesture handling on Windows and Linux hosts.
- **Signed installer sizes**: macOS `.dmg` `567 KB` (`550 KB` `.tar.xz` OTA), Windows `setup.exe` `542 KB`, Arch Linux `.pkg.tar.zst` `272 KB`.

### Fixes
- **Windows encoding, capture & Remote Unlock reliability**: Switched Windows MFT encoding to async callbacks with bounded teardown (#157), fixed 120 Hz WGC capture cadence and encoder shutdown crashes (#46, #60), added AMD AMF zero-frame hardware fallback and BT.709 SDR transfer, ran clipboard file reads and downloads in the active session user context under Remote Unlock (#65), and improved locked-session and virtual display driver diagnostics (#147, #148).
- **macOS Tailscale, appearance & app polish**: Preserved active Tailscale Serve routes across transient reconnects (#145), added a main menu so Command+Q quits from the Hub window (#168), aligned the macOS app icon padding to standard squircle bounds (#165), fixed light-mode status badge contrast (#143), restored virtual display modes cleanly after all viewers disconnect, and surfaced non-modal feedback for Launch at Login and Remote Unlock failures.
- **Linux VA-API & Tailscale reliability**: Selected 32x32 default HEVC CTU geometry for Intel Gen9 `EncSlice` VA-API (#117), isolated `tailscale status --json` stderr and logged `tailscale serve` errors (#163, #164), and preserved startup headless display ownership across mode changes.
- **Web & mobile viewer fixes**: Added manual Display Match/Restore controls on phone viewers (#128, #129), auto-resumed unexpectedly paused video on iPadOS/iOS (#149), probed H.264 Main levels in viewer offers (#139), fixed dual-stack ICE/DTLS handshakes for Firefox (#146), resolved `169.254.x.x` link-local Direct Network ICE candidates, and fixed Ctrl+Wheel routing, fractional wheel deltas, and disconnect input release.
- **Security hardening across hosts and transport**: Enforced per-boot loopback management capability keys, verified loopback Tailscale proxy peers on macOS and Linux, enforced macOS session route ownership and console-user validation in the privileged input daemon, hardened Windows service install paths, named pipes, WinHTTP redirects, and uninstaller env passing, stripped bidi control characters from uploaded filenames, and hardened TailRTC SDP, DTLS, SRTCP, and SCTP parsing.

## v2.2.0 (2026-12-17)

### Highlights
- **Phone-matched macOS virtual displays**: Create a dedicated macOS virtual display matched to your iPhone or Android screen aspect ratio straight from your phone browser, giving you a macOS desktop monitor fit to your phone.
- **1-click inline display switcher and iPad/mobile Match Screen polish**: Added a flat inline display switcher in the viewer toolbar for 2 to 4 displays (#28), streamlined the Display popover with aligned action controls, and added orientation-aware and standalone PWA stage matching for iPad and mobile viewers (#91, #92).
- **Default Chromium browser support**: Launch the frameless viewer in your default Chromium-based browser (such as Brave, Edge, Vivaldi, Arc, or Helium) across macOS, Windows, and Linux instead of forcing Chrome (#32).
- **Linux update notifications and 1-click terminal upgrade**: Added automatic update checks, a footer update pill, and a 1-click terminal upgrade launcher to the Linux Wayland panel.
- **Weak-network pacing, on-demand viewer locales, and leaner builds**: Improved low-RTT weak-network congestion pacing and playout delay, switched non-English viewer language packs to load on demand with local caching, simplified user-facing error copy across web, macOS, Windows, and Linux, rendered the app icon in the Windows installer header, and trimmed binary overhead across platforms.
- **Signed installer sizes**: macOS `.dmg` `541 KB` (`524 KB` `.tar.xz` OTA), Windows `setup.exe` `512 KB`, Arch Linux `.pkg.tar.zst` `262 KB`.

### Fixes
- **macOS auto-hide Dock reveal**: Preserve exact screen-edge pointer coordinates and deltas so the macOS auto-hide Dock reveals reliably from remote browsers (#39).
- **macOS display wake after unlock**: Keep the macOS user-activity power assertion alive across display wake and active remote sessions so unlocked displays do not immediately turn off again (#107).
- **macOS Tailscale detection and readiness**: Detect the Tailscale binary inside localized macOS application bundles (#82) and report a clear readiness error when Tailscale is running in userspace networking mode (#84).
- **iPad hardware keyboard shortcuts**: Release modifier-chord keys omitted by Apple browsers and restore stage focus so hardware keyboard shortcuts keep working (#88).
- **International keyboards and IME keys**: Sync the Wayland virtual keyboard keymap and active layout group with the Linux host (#73), map Korean Han/Eng (`Lang1` / `HangulMode`) to `VK_HANGUL` on Windows (#93), and map remaining IME, media, context menu, and `IntlHash` key codes across hosts.
- **Web viewer clipboard and foreground watchdog**: Restore the missing decoded-frame helper in the foreground watchdog (#65) and add HTTP and Safari clipboard sync fallbacks in the web viewer.
- **Windows virtual display and Remote Unlock diagnostics**: Detect when the virtual display driver is disabled in status and display creation (#67), report structured Remote Unlock setup failures including unconfigured stopped services (#69), and refresh secure desktop state cleanly after blocking capture reads.
- **Direct Network custom port visibility**: Keep the Direct Network port editor visible while Direct Network is disabled on macOS and Windows so you can configure a custom port before enabling it (#105).
- **Release, packaging, and security hardening**: Remove Arch package UFW hook mutations and pin `esbuild` across release builds (#56), document plain HTTP transport for LAN and VPN Direct Network mode in `SECURITY.md` (#61), and enforce fail-closed macOS Developer ID signing and notarization in release workflows (#62).

## v2.1.0 (2026-12-15)

### Highlights
- **Faster trans-Pacific WAN and Wi-Fi frame pacing**: Aligned Windows and macOS capture cadence with RTT-adaptive playout delay, PeakConstrainedVBR, and congestion pacing for smoother 60 fps browser streaming with zero freezes.
- **Windows Ctrl+Alt+Del (SAS) support**: Added a Ctrl+Alt+Del button in the viewer toolbar backed by the Windows Remote Unlock service (#24, #51).
- **Native file drag-and-drop and Linux Direct Network persistence**: Improved macOS/Windows drop-target handling and native drag injection, plus Linux Direct Network persistence, Wake-on-LAN relay, and XDG Omarchy theme support.
- **Linux system OpenSSL 3 and leaner binaries**: Switched Linux `tailrtc` builds to system OpenSSL 3 with leaner macOS, Windows, and Arch Linux packages.
- **Signed installer sizes**: macOS `.dmg` `540 KB` (`522 KB` `.tar.xz` OTA), Windows `setup.exe` `512 KB`, Arch Linux `.pkg.tar.zst` `258 KB`.

### Fixes
- **macOS self-updater bundle validation**: Resolve symlinks via `realpath` and verify bundle ID and app structure before replacing the installed app (#27), and fix menu bar update click handling (#19).
- **Linux Xwayland startup crash**: Added XKB lock indicator definitions to the Linux virtual keyboard keymap so `fcitx5` and Xwayland no longer crash on host startup (#30).
- **Windows lock screen and display switching**: Respawn the Windows capture thread on secure desktop switches (#33), preserve virtual display refresh rate across mode changes, and keep WebRTC sessions connected during display mode switches (#42).
- **Direct Network adapter ranking**: Prioritize physical LAN interfaces over virtual/host-only adapters on Windows and exclude `198.18.0.0/15` on macOS (#38).
- **Notch-aware Match Screen and display mode sync**: Use usable fullscreen viewport dimensions on notched MacBooks (#40) and prevent stale status refreshes from overwriting applied display modes.
- **Input and wake reliability**: Forward mouse Back/Forward side buttons instead of triggering browser navigation (#25), preserve physical key forwarding with active CJK IMEs (#26), and recover macOS capture cleanly after sleep/wake.
- **Release pipeline hardening**: Pin build tool and action versions and restrict release asset overwrites to drafts (#56).

## v2.0.0 (2026-12-12)

### Highlights
- **Native Linux / Omarchy (Arch Linux & Hyprland) host**: Pure-C11 host packaged as a `~293 KB` Arch `.pkg.tar.zst` with a native Wayland control panel, hardware VA-API (AMD & Intel) and NVENC H.264/HEVC encoding, PipeWire Opus stereo audio, virtual displays, Wayland drag-and-drop and clipboard sync, automatic DPMS display wake and sleep inhibit, Wake-on-LAN (`/api/wake`), and automatic `ufw` `tailscale0` rule setup on package install.
- **Cross-platform file drag-and-drop & clipboard polish**: Seamless file drag-and-drop, file-manager drop targeting, and clipboard sync across macOS, Windows, and Linux.
- **Streaming, TailHTTP & visual polish**: Streaming and latency improvements, TailHTTP static file and bundled web asset optimizations, automatic system and browser language detection across all 9 locales, updated 3D app icons, and mobile touch viewer refinements (one-handed mouse dock hold-and-slide drag, responsive dock scaling, grouped arrow keys, **Maxxing** and **Data Saver** stream modes, and compact WebRTC stats in **Copy for AI** diagnostics).
- **Reliability & updates**: Windows GPU-less VM software capture and H.264 fallback, more reliable automatic Windows Firewall setup across all network profiles, independent per-platform update version tracking, and improved Hub window stability across platforms.

## v1.2.2 (2026-12-10)

### Fixes
- **macOS launch crash fix**: Fixed an Objective-C runtime crash (`SIGABRT`) that could occur when opening or resizing the TailRemote Hub window in `v1.2.1`. Windows binaries are unchanged from the signed `v1.2.1` release.

## v1.2.1 (2026-12-10)

### Highlights
- **Both installers back under 500 KB**: Trimmed binary and packaging overhead across both platforms and added a strict `< 500 KB` CI size gate on every release.
- **Windows hardware encoder sharpness & bitrate control**: Improved NVIDIA NVENC, Intel Quick Sync, and AMD AMF rate control and post-scroll text refinement across 1080p, 1440p, and 4K.
- **High-RTT weak-network recovery**: Improved TailRTC congestion recovery, NACK/RTX pacing, and static-frame refinement on 150-240 ms links.

### Fixes
- **macOS Spaces & Mission Control shortcuts (#14)**: Preserved native CoreGraphics arrow and function key classification flags so `Ctrl+Arrow` switches Spaces and triggers Mission Control reliably from remote browsers.
- **Windows hybrid-GPU Remote Unlock Lock Screen (#16)**: Hardened secure desktop capture with cross-adapter DXGI output fallback and a safe secure-desktop fallback path on hybrid-GPU laptops running in SYSTEM service mode.

## v1.2.0 (2026-12-10)

### Highlights
- **Razor-sharp 1440p60 / 4K60 text clarity & weak-network recovery**: Overhauled TailRTC pacing, congestion recovery, and post-scroll refinement across macOS and Windows. Cuts 1440p60 HEVC full p99 latency by 85% (17.2 ms vs. 113.0 ms), cuts 4K60 HEVC CPU usage by 50%, snaps dense text sharp within half a second of stopping, and keeps high-RTT / lossy links crisp and responsive.
- **Wake-on-LAN & Tailnet relay wake**: Wake sleeping machines on your LAN directly from the macOS/Windows panel, browser viewer, or `tailremote wake` CLI, automatically relaying magic packets through any online peer on the same network.
- **Self-contained Windows `TailOpus` (128 kbps) & `MiniQr`**: Replaced third-party `libopus` and `qrcodegen` with zero-dependency in-tree encoders for cleaner 128 kbps stereo audio and a leaner Windows host.
- **Folder drag-and-drop & instant clipboard transfer**: Drop full folders recursively with independent transfer jobs, live progress queue, and immediate remote clipboard upload.
- **Windows HDR-to-SDR tone-mapping**: Automatically captures Windows HDR desktops in FP16 and tone-maps to BT.709 SDR so colors stay accurate instead of washed out.
- **Chrome-first frameless Connect**: Clicking Connect on macOS or Windows now prioritizes Chrome (`--app` frameless window) for the best WebRTC hardware HEVC experience, falling back cleanly to Edge, Brave, or the system browser.

### Fixes
- **Non-US keyboards & dead keys**: Inject Windows Set-1 hardware scan codes and forward dead keys accurately across international layouts.
- **Windows reliability**: Skip background Tailscale peer discovery in LAN-only mode (#8), fix WGC `FrameArrivedHandler` COM marshaling (#10), accept Tailscale `/subproc` in non-elevated Serve checks (#11), and fix Win10 WGC stalls and cross-GPU readback.
- **Web & mobile viewer**: Click-to-expand top bar, 120s auto-reconnect across host reboots, iPad Safari pinch-zoom and Magic Keyboard cursor fixes, Android Chrome tab-switcher zoom preservation, English-only diagnostic telemetry, and hardened viewer state transitions.
- **macOS virtual displays & viewport scaling**: Retry virtual display activation cleanly and cap ScreenCaptureKit capture size to the viewer's physical display resolution.
- **Release integrity**: Added SLSA build-provenance attestations and pinned all release workflow actions to immutable commit SHAs.

## v1.1.0 (2026-12-08)

### Highlights
- **Both installers under 500 KB**: Offloaded DTLS/SRTP crypto to native OS libraries (`CommonCrypto`/`Security.framework` on macOS, Windows CNG on Windows), trimmed DTLS client code and unused dependencies, bringing both signed installers below 500 KB (macOS notarized `.dmg` 474 KB, Windows EV-signed `setup.exe` 484 KB, `TailRemote.exe` under 1 MB).
- **10-byte binary input protocol**: Replaced JSON on the high-frequency mouse, wheel, and keyboard DataChannel hot path with fixed-size binary frames (-92% payload size).
- **Streamlined zero-JSON CLI**: Removed `--json`, `devices`, and `open` (run `tailremote` with no arguments to open the window). `tailremote status` now expands version, displays, active sessions, and Tailnet peers in one plain-text view, and `tailremote update` upgrades in place.

### Fixes
- **Android Chrome + Retina macOS**: Probe and upgrade HEVC `level-id` so Android Chrome no longer clamps Retina Mac capture down to 922x598.
- **Windows audio**: Auto-reopen WASAPI loopback on `AUDCLNT_E_DEVICE_INVALIDATED` (display wake / resolution switch) and keep web Sound button state in sync.
- **macOS**: Fixed background Tailscale peer refresh flicker in LAN-only Direct Network mode (#8).
- **Windows**: Fixed physical display adapter resolution via CCD on hybrid-GPU laptops (#7).
- **Windows**: Direct-launch the user's default browser via `AssocQueryStringW(ASSOCF_IS_PROTOCOL)` to avoid the Windows 11 "Select an app to open this 'https' link" prompt with Firefox and other non-Chromium browsers.
- **macOS & Windows**: Added a brief grace window on wake / network switch so transient Tailscale blips do not flash disconnect errors.
- **Web**: Stripped dangling `<link rel="modulepreload">` tags from release bundles (eliminating console 404s on load).

## v1.0.2 (2026-12-07)

### Highlights
- **Instant sharp Frame 0 & overhauled congestion control**: 12 Mbps LAN startup with crisp idle keyframes on macOS, 72% lower P95 queue delay, and eliminated 4K semi-idle bitrate starvation.
- **Native image & rich HTML clipboard**: Preserved images and rich HTML across macOS, Windows, and web viewer paste without breaking remote clipboard ownership.
- **One-click "Copy for AI" troubleshooting**: Concise plain-language error cards across macOS, Windows, and web with a sanitized diagnostic bundle referencing `SKILL.md`.

### Fixes
- **macOS & Web**: Fixed >4K Retina codec negotiation so high-DPI displays no longer fall back to 720p.
- **Windows**: Fixed Tailscale Serve 403 errors for non-admin users via Win32 SCM status checks and `net.selfIps`.
- **Windows**: Restored the fullscreen button in Chromium `--app=` standalone windows and replaced raster badges with crisp Direct2D vectors.
- **macOS**: Handled stale `/usr/local/bin/tailscale` wrapper scripts cleanly.

## v1.0.1 (2026-12-07)

### Highlights
- **Lower end-to-end latency**: Decoupled A/V sync, 1 ms Windows capture/pacing, and split hover mouse movement onto an unreliable unordered DataChannel (`PR-SCTP`) to eliminate head-of-line blocking on lossy Wi-Fi.
- **Smarter large-file transfer pacing**: Dynamically throttles HTTP file uploads (`HTTPTransferPacer`) when TailRTC GCC detects congestion during an active desktop session, restoring full speed once clear.
- **Native image & file paste**: Browser `paste` event now handles images (including TIFF) and Finder/Explorer file paste cleanly.

### Fixes
- **Web**: Instant sharp recovery when returning to a backgrounded browser tab or macOS fullscreen Space.
- **macOS**: Fixed bottom-bar updater layout bounce and refreshed `latest.json` before retrying failed updates.

## v1.0.0 (2026-12-06)

### Highlights
- **Custom pure-C WebRTC engine (`TailRTC`)**: Hardware-accelerated HEVC/H.264 video (`VideoToolbox`, NVENC, AMF, QuickSync), Opus audio, congestion control, and data channels with zero `libwebrtc` dependency.
- **Zero-framework native hosts**: Pure AppKit + `Network.framework` (`TailHTTP`) on macOS (signed & notarized `.dmg`), and pure Win32/Direct2D + Winsock2 (`TailHTTP`) on Windows (GlobalSign EV-signed installer).
- **In-session hot display switching & virtual displays**: Native HiDPI virtual displays on headless Macs, 1-click signed virtual display driver on Windows, and seamless display switching without reconnecting.
- **Desktop & touch viewer**: Frameless desktop app window, GPU local cursor and touch dock on phones/tablets, 3-zone drag-and-drop file transfer, and optional Lock Screen / UAC unlock helper.
- **CLI & AI agent ready**: `tailremote` CLI and `SKILL.md`.
