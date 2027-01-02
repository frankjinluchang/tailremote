# TailRemote Android host — P0 spike + P1 product flow

This directory builds two debug-only Android host lanes, both validated in CI on an
Android emulator:

- **P0 spike** (`.github/workflows/android-p0.yml`, `P0Instrumentation`): stop/go proof
  that `tailrtc` + Mbed TLS cross-compile for Android and that
  `MediaProjection` → `VirtualDisplay` → `MediaCodec` H.264 → JNI → `tailrtc` → browser
  `RTCPeerConnection` delivers the phone screen to the existing `web/` viewer over a
  Direct HTTPS server. It uses an explicit debug `autoApprove` hook (the normal persistent
  device/cookie approval path) and the blue test pattern.
- **P1 product flow** (`.github/workflows/android-p1.yml`, `P1Instrumentation`): the
  product shell — Start/Stop sharing, the real approval state machine with the in-app
  approval screen (6-letter pairing code), trusted devices (persistent browsers) and
  revoke, settings, notification, `FLAG_SECURE`/obscured-touch protection, device-auth
  gating (secure-lock prompt, direct no-lock path, and a debug-only harness bypass),
  trusted-device management while sharing is stopped, multi-session (up to 4 concurrent
  viewer sessions, 409 when full),
  rotation/resize while streaming with frame-content coverage checks (Settings
  foreground, host-app foreground, and a rapid double rotation), H.264 SPS/SDP
  profile-level alignment when the negotiated profile matches the encoder SPS, and a
  persistent Keystore-wrapped TLS identity (stable `hostKey`). No auto-approve, no test
  pattern.

The debug CI APK is still not a release build: it has no publisher release signing and
no remote input yet (remote input remains P2/P3); Android host system-playback audio is
implemented in fork.10 (see below). The push-triggered release lane publishes
a separate release-variant APK signed with the public, non-secret CI key for
install/update compatibility only (see `docs/DEVELOPMENT.md`). The phased design is in
`tmp/android-host-design.md` (task-114) and the P1 status/evidence report is in
`tmp/android-p1-report.md`.

## What P0 proves

1. The existing `tailrtc` C engine + Mbed TLS 3.6.4 minimal config cross-compile for
   Android (`arm64-v8a` + `x86_64`, NDK 27, 16 KB page alignment) and the existing
   portable C tests pass on the emulator.
2. `MediaProjection` consent → `VirtualDisplay` → `MediaCodec` H.264 (Annex-B) → thin JNI
   → `tailrtc` → browser `RTCPeerConnection` delivers the phone screen to the **existing**
   `web/` viewer (served from APK assets) over a minimal Direct HTTPS server.
3. A second viewer session (page reload) reconnects without a second consent prompt.
4. H.264 profile/level negotiation and CSD/SPS/PPS behavior are recorded as evidence.
5. With `RECORD_AUDIO` granted and the debug-only `p0AudioTone=440` source, the P0 host
   negotiates audio through tailrtc and sends encoded Opus packets after a viewer
   connects (the P0 runner asserts the capture, negotiation and send counters). The
   same run still proves video, consent and reload behavior.

## What P1 adds

1. **Real approval UI** (`ApprovalActivity`, non-exported): pending browser requests with
   viewer name, platform, IP, expiry and the 6-letter display-only pairing code;
   **Approve** / **Deny**. Approve grants persistent trust, so the browser can reconnect
   without asking again; there is no one-time approval action. The approval screen is `FLAG_SECURE` (no
   screenshots/recents/MediaProjection capture) and rejects touches flagged as coming
   from an overlay (`filterTouchesWhenObscured` + `AdminUi` flag check). Approve requires
   device auth on a device with a secure lock screen (`BiometricPrompt` with strong
   biometric or device credential on API 30+, keyguard confirm-credential on API 29),
   with a bypass that is only honoured in debug builds with the harness flag
   (`DeviceAuthPolicy`). The `USE_BIOMETRIC` permission is declared. On a device with no
   secure lock screen there is no prompt, so Approve proceeds directly and stores the
   trusted device; the screen shows an inline "No screen lock set: approving without
   device authentication." note. Revoke follows the same no-lock policy.

   Approval is always persistent: `AuthState` has no single-use decision or session-bound
   grant, the pair-result API returns `{"ok":true}` with the persistent cookie, and the
   debug-only `autoApprove` hook used by P0 goes through the same persistent device/cookie
   path. There is no `once` scope in the backend.
2. **Trusted devices UI** (`DevicesActivity`): lists trusted browsers (name, platform, IP,
   trusted/last-seen times); Revoke requires device auth on a secure-lock device, or
   proceeds directly with an inline "No screen lock set: revoking without device
   authentication." note when no secure lock is set. Revoke confirms, persists the
   removal, ends every session owned by that device's grants, and surfaces a persistence
   failure.
   While sharing is running with initialized auth it uses the service path; while sharing
   is stopped (no `HostService` or HTTP listener) it reads and revokes the app-private
   device store directly, and during service startup/teardown it is read-only. Main
   **Manage trusted devices** is always enabled with its count from the persistent store
   when idle; **Review approvals** stays gated on sharing or pending requests.
3. **Settings UI** (`SettingsActivity`): port, capture long edge, fps, max bitrate,
   tailnet-only, validated/clamped (`HostSettings.sanitized()`), saved to
   app-private SharedPreferences and applied on the next Start (read-only while the debug
   harness owns the config).
4. **Generic approval notification** (`host_approvals` channel): title "Approval
   requested", generic text, `VISIBILITY_PRIVATE` with a generic `publicVersion`; it never
   contains the pairing code or viewer name. The pairing code is only shown on the
   approval screen and in debug-build logcat; release AuthState logs redact
   request/code/name/device material (`AuthLog`).
5. **Multi-session `SessionManager`**: up to `HostConfig.maxSessions` (hard cap 4)
   concurrent tailrtc sessions, one `RtcListener` per session; capacity full → 409
   (`SessionBusyException`); per-grant ownership; relay slots allocated with port stride
   100 (`10656/10657`-style: `relayGuestPort + slot*100`, `relayBrowserPort + slot*100`);
   disconnected sessions are reaped off the tailrtc callback thread (~10 s); the frame
   fan-out is one lock-guarded send per connected session.
6. **Rotation/resize while streaming**: `MediaProjection.Callback.onCapturedContentResize`
   (API 34+) and a `DisplayManager` fallback (API 29-33) recreate the encoder at the new
   even dimensions (`CaptureGeometry`, long edge capped), resize/retarget the
   `VirtualDisplay`, wait for a keyframe carrying the new SPS/PPS, and keep all viewer
   sessions connected — no new consent, no reconnect. Rotation is detected by the viewer
   from the WebRTC track resolution itself (the host deliberately does not send
   `display-configuration-changed`, which the touch viewer would treat as a display
   re-selection and a full re-offer).
7. **H.264 SPS/SDP alignment** (`H264Sdp`): the offer answer's `a=fmtp`
   `profile-level-id` is rewritten to the encoder's in-band SPS profile/constraint/level
   only when the answer's negotiated profile id matches the SPS profile id (`4d001f`
   engine value → `4d4032` from SPS 77/64/50 on the emulator), logged as
   `profile_aligned engine=... answer=... sps=... aligned=...`. A different negotiated
   profile is preserved: Firefox's constrained baseline `42e020` is not rewritten to the
   encoder's Main `4d4032`, which Firefox rejects in `setRemoteDescription`.
8. **Persistent TLS identity** (`TlsIdentityStore` + `AndroidKeyProtector`): app-private
   `files/tls/identity.json` with a Keystore-wrapped PKCS#8 EC key (AES-256-GCM,
   `AndroidKeyStore` alias `tailremote_tls_identity_v1`) and the certificate chain; the
   key is reused when it matches the cert (stable `hostKey`) and the cert is renewed in
   place when missing SAN/expiring within 30.5 days/SAN IP or DNS set changed (desktop
   `cert_needs_renewal` parity). Corrupt/unwrappable stores or a key/cert mismatch
   produce a new key pair; a failed protector/write still yields a usable in-memory
   identity for that sharing period.
9. **Hardening** from the P1a security review: HTTP parser rejects obs-fold and control
   characters in header values (HTAB allowed), enforces a total per-request deadline
   (15 s → 408); TLS protocol/cipher restriction fails closed (`start()` returns false,
   binds nothing); `revokeDevice` reports persistence failure; denied pending entries do
   not occupy the approval queue; a failed offer negotiation returns 409/400 and can be
   retried; a post-create grant-liveness check tears down a session whose device was
   revoked while the offer was negotiated; `DirectServer.start()` after `stop()` is
   rejected; debug extras
   (`p0_autostart`/`p0_test_pattern`) are gated on `BuildConfig.DEBUG`.
10. **P1 CI proof**: `P1Instrumentation` drives the real phone UI; `viewer-e2e-p1.mjs`
    drives the real web viewer; `run-emulator-tests-p1.sh` coordinates rotation and
    combines device + viewer evidence; `android-p1.yml` mirrors the P0 JDK 17 pins and
    runner setup. Before starting sharing, P1 seeds one trusted-device fixture and proves
    idle count/Manage/Review gating, idle DevicesActivity listing and device-auth-gated
    revoke (debug bypass), an emptied store, and no service or HTTP listener. `android-p0.yml` is
    unchanged and stays green.

## System playback audio (fork.10)

The Android host can share the phone's **system playback** (media, games and
unknown-usage audio) with the existing viewer. It never captures the microphone.

- **Permission and consent**: `MainActivity` requests `RECORD_AUDIO` with the
  notification permission on Start and proceeds to screen-capture consent regardless of
  the result. Denial or a previously denied permission never blocks video sharing; the
  main screen reports `Audio: off (microphone permission denied - video still shares)`.
  `AndroidManifest.xml` declares `RECORD_AUDIO`; there is no
  `FOREGROUND_SERVICE_MICROPHONE` permission and the service keeps the
  `mediaProjection` foreground type. Playback capture reuses the same
  `MediaProjection` token as the VirtualDisplay and requires the normal screen-capture
  consent.
- **Capture and encoding**: `PlaybackAudioCapture` builds an
  `AudioPlaybackCaptureConfiguration` for `USAGE_MEDIA`, `USAGE_GAME` and
  `USAGE_UNKNOWN`, opens an `AudioRecord` at 48 kHz stereo PCM16 and accumulates
  exactly 960 stereo frames (20 ms) per packet (`PcmFrameAssembler`). Packets are
  encoded by the shared C11 `shared/TailOpus.c` encoder at 128 kbps (`OpusEncoder` and
  JNI) with a monotonic 48 kHz RTP timestamp reset at each capture start
  (`AudioRtpClock`). One capture/encoder is shared for the whole sharing period; frames
  are fanned out with the session-manager handle lock held so a concurrent session
  destroy cannot race a native send.
- **Gating and lifecycle**: A connected session receives audio only when it wanted
  audio (the initial offer's `audio` flag, or a successful late enable) and the engine
  reported `audio_enabled=1`. Capture starts only after permission, projection consent,
  an approved connected session and audio negotiation. It stops on the last audio
  session's disconnect/delete/reap/revoke, on `endAll`/Stop sharing, and on projection
  `onStop`; a read/format failure fails closed to video-only and updates status/logs.
- **API**: `POST /api/offer` passes the validated `audio` boolean through to
  `SessionManager.createSession`. `POST /api/sessions/<id>/audio` parses `{"sdp": ...}`
  with the offer body and SDP limits, keeps the owner and same-origin checks, rechecks
  the session/grant, renegotiates an existing session, applies relay candidate/port
  rewriting and H.264 profile alignment, and returns `{"sdp": answer}` (400 for invalid
  body, engine failure or unavailable capture; 404 for unknown/not-owned sessions; 405
  for non-POST). `/api/status` adds a backward-compatible `audio` object (supported,
  available, buildSupported, capturing, permissionGranted, mode `system-playback`,
  codec `opus`, sample rate/channels, source, session counters, packetsSent/Dropped and
  lastError). The ongoing notification shows `+ audio` while capture is active.
- **Privacy**: Capture exists only while sharing with an approved, connected session
  that requested and negotiated audio, and uses the same DTLS-SRTP path as video. Apps
  that opt out, DRM/protected content, alarms/notifications/system sounds, voice calls
  and other user profiles are not captured and appear silent. Android may still show
  the system microphone permission prompt and a privacy/recording indicator because
  playback capture is gated by `RECORD_AUDIO`; the microphone is never opened. The host
  does not play captured audio locally, so there is no feedback loop.
- **Tests and emulator proof**: JVM tests cover `PcmFrameAssembler`/RTP clock,
  `OpusEncoder`, the `RECORD_AUDIO` manifest declaration and no microphone service,
  `HostStats` audio fields, Router audio validation/status contracts, and
  SessionManager audio gating, late renegotiation, relay/profile rewriting, fan-out and
  handle-lock serialization. `android/tests-native/test_tailopus.c` checks 960-frame
  48 kHz stereo encoding to 1..1200 bytes with TOC `0xFC`. The P0 runner grants
  `RECORD_AUDIO` after clearing app data and passes the debug-only `p0AudioTone=440`
  source; that source generates a deterministic 48 kHz stereo sine and feeds the same
  assembler, Opus encoder and `SessionManager.onAudioPacket` path instead of
  `AudioRecord` (gated on `BuildConfig.DEBUG`). P0 asserts capture active, audio
  negotiated, packets encoded/sent and `rtcStats` `audio_enabled=1`/`audio_pkts>0`, and
  the headless viewer asserts `RTCPeerConnection.getStats()` inbound audio reports with
  packets/bytes in both rounds, in addition to its video/reload proof. P1 grants
  `RECORD_AUDIO` up front and keeps its existing video, approval and rotation assertions.
- **Limits**: The CI emulator runs with `-noaudio`, so the required CI path uses the
  synthetic tone rather than real `AudioPlaybackCapture`. Real device/capture behavior,
  format negotiation, the microphone/privacy indicator, background/locked-screen
  capture and headset/Bluetooth routing still need a physical-device check. The web
  viewer is unchanged and does not read `status.audio`; with permission denied, an
  initial `audio:true` offer negotiates a silent track but the host starts no capture.
  `RECORD_AUDIO` is requested again on later Start attempts until granted; a grant made
  while sharing is already active does not retroactively start capture.

## Layout

| Path | Purpose |
| --- | --- |
| `gradlew`, `gradle/wrapper/` | Gradle 8.14.3 wrapper (jar sha256 verified; distribution SHA pinned) |
| `settings.gradle.kts`, `build.gradle.kts`, `gradle.properties` | Root build: AGP 8.13.2, Kotlin 2.2.21, JDK 17 |
| `app/build.gradle.kts` | minSdk 29, compile/target 36, NDK 27.3.13750724, CMake 3.31.5, `web/` as assets |
| `app/src/main/AndroidManifest.xml` | Permissions, launcher + admin Activities, `mediaProjection` foreground service |
| `app/src/debug/AndroidManifest.xml` | Debug-only `P0Instrumentation` and `P1Instrumentation` components |
| `app/src/main/java/dev/tailremote/host/` | Kotlin host: product UI (`MainActivity`, `AdminActivity`, `ApprovalActivity`, `DevicesActivity`, `SettingsActivity`), service, capture, RTC sessions, TLS/HTTPS/API, auth |
| `app/src/main/java/dev/tailremote/host/auth/` | Approval state machine, device store, log redaction |
| `app/src/main/java/dev/tailremote/host/net/` | HTTP parser, TLS listener, router, static assets, TLS identity + Keystore-wrapped store |
| `app/src/main/java/dev/tailremote/host/rtc/` | JNI wrapper, multi-session manager, H.264 SDP alignment, relay slots |
| `app/src/main/java/dev/tailremote/host/capture/` | MediaProjection → MediaCodec capture, geometry helpers, rotation/resize, system-playback audio capture, PCM frame assembly and the Opus wrapper |
| `app/src/main/cpp/jni/tailremote_jni.c` | JNI bridge over the unchanged `tailrtc` C API plus the shared `TailOpus` encoder |
| `app/src/main/cpp/CMakeLists.txt` | Builds `tailrtc` sources, the shared `TailOpus` library and `libtailremote_host.so` |
| `app/src/debug/java/dev/tailremote/host/P0Instrumentation.kt` | P0 CI driver: test pattern, auto-approve, waits, evidence JSON |
| `app/src/debug/java/dev/tailremote/host/P1Instrumentation.kt` | P1 CI driver: real Start/approval/trust/revoke/deny/rotation/restart/settings flow |
| `scripts/build-mbedtls-android.sh` | Mbed TLS 3.6.4 cross-build (existing tailrtc config, SHA pinned) |
| `scripts/build-native-tests.sh` | Builds the 8 upstream `tailrtc` C tests plus `test_tailopus` for Android |
| `tests-native/CMakeLists.txt` | `add_subdirectory(tailrtc)` for tests with `-Wno-error`, plus `test_tailopus` |
| `../tests/android/` | UDP relay, P0/P1 CDP viewer E2E, P0/P1 emulator runners, build verifier |
| `../.github/workflows/android-p0.yml`, `android-p1.yml` | Two-job CI workflows (APK/native build job + emulator job) |

## Toolchain (pinned)

AGP 8.13.2, Gradle 8.14.3, Kotlin 2.2.21, JDK 17, compileSdk/targetSdk 36, minSdk 29,
NDK 27.3.13750724, SDK CMake 3.31.5, BouncyCastle `bcpkix-jdk18on:1.86` (self-signed TLS
certificate + KeyStore), Mbed TLS 3.6.4 (existing
`tailrtc/third_party/mbedtls_tailrtc_config.h`).

## Build and test locally

```sh
cd android
./gradlew --no-daemon :app:assembleDebug :app:testDebugUnitTest
bash ../tests/android/verify-build.sh ../artifacts/build
bash scripts/build-native-tests.sh x86_64
cd ..
node --test tests/android/viewer-result.test.mjs tests/android/viewer-result-p1.test.mjs
bash -n tests/android/run-emulator-tests.sh tests/android/run-emulator-tests-p1.sh
```

The JVM unit tests (112) cover the approval/auth state machine, HTTP parser
(hardening + deadline), router/auth routes, TLS identity + persistent store, capture
geometry, H.264 SDP alignment, relay slots, settings clamping, log redaction and the
device-auth policy (debug-only bypass, no-lock direct path, secure-lock requirement, and
fail-closed unknown keyguard), shared store-only device management
(`DeviceAdminTest`: validation/dedup/ordering, targeted revoke, idempotent missing id,
write failure), and the Android audio path: PCM frame assembly/RTP clock, the Opus
wrapper, `HostStats` audio fields, the `RECORD_AUDIO` declaration with no microphone
service, router audio body/owner/method/unavailable contracts, and SessionManager audio
gating, late renegotiation, relay/profile rewriting, fan-out and handle-lock
serialization. `ManifestPermissionsTest` also pins `USE_BIOMETRIC` and the absence of a
microphone foreground service.
No private release signing material is committed:
debug builds use the local auto-generated debug keystore. The only intentionally
committed signing material is the public, non-secret CI keystore under
`android/ci-signing/`, used for the release APK's install/update compatibility and not
as a publisher identity. `android/.gitignore` excludes `build/`, `.gradle/`, `.cxx/`,
`local.properties` and `*.keystore`/`*.jks`.

## How the emulator proof works

**P0** (`tests/android/run-emulator-tests.sh`, `android-p0.yml`): pushes/runs the 9 C
tests (8 upstream `tailrtc` tests + `test_tailopus`), installs the APK, grants
`RECORD_AUDIO`, starts two UDP relay pairs (slot 0 + slot 1), starts
`P0Instrumentation` (`autoApprove=true`, test pattern, `p0AudioTone=440`), forwards
`tcp:17444 -> tcp:7444`, starts headless Chrome and `viewer-e2e.mjs` (blue test pattern
render, reload/reconnect without re-consent), then collects `p0-results.json`,
`viewer-result.json`, screenshots, logcat, `dumpsys` and computes `summary.txt`. The P0
summary checks the audio permission, capture active, negotiation, PCM frames, encoded
and sent packets, plus `rtcStats` `audio_enabled=1` and `audio_pkts>0` (the debug-only
tone feeds the same encoder and session path). It also checks the viewer's inbound RTP
audio reports (`round1AudioReceived`/`round2AudioReceived`) in both rounds. The required
CI path therefore does not exercise a real `AudioPlaybackCapture`; that remains a
physical-device check.

**P1** (`tests/android/run-emulator-tests-p1.sh`, `android-p1.yml`): same device setup
(native tests, install, wake, notifications and `RECORD_AUDIO` grants, two UDP relay
pairs, logcat capture) then:

1. starts `P1Instrumentation` (`autoApprove=false`, `deviceAuthBypass=true` debug harness);
   it seeds one trusted-device fixture, checks the idle main screen (count from the store,
   **Manage trusted devices** enabled, **Review approvals** disabled), opens the idle
   **Trusted devices** screen, revokes and confirms, sees an emptied store and no
   `HostService`/HTTP listener, and verifies the main count returns to 0; then it taps the
   product **Start sharing** button, accepts the system consent dialog, waits for capture
   + `httpReady`;
2. the runner starts headless Chrome and `viewer-e2e-p1.mjs` (in the background) and a
   rotation coordinator that watches the viewer log (`P1_PHASE rotation_ready`) and
   `/p0/debug`; the coordinator switches the foreground app and toggles
   `settings put system user_rotation 1/0` for each viewer rotation marker;
3. viewer: fresh browser → approval overlay/code → host taps **Approve** → video and a
   persisted trusted device; reload with the persistent cookie → auto-connect, no overlay;
   second isolated-context client → two concurrent sessions; both videos then run three
   rotation scenarios: Settings in the foreground (bright content, landscape then
   portrait, frame coverage at least 0.8), the TailRemote host app in the foreground
   (dark UI, landscape then portrait, coverage 0.10 to 0.75), and a rapid back-to-back
   double rotation with Settings foreground (two resize events and covered portrait
   frames); playback continuity and geometry are checked in every scenario; close second
   client → host revokes via the trusted-devices UI → reload → approval overlay → host
   taps **Deny** → denied message and `/api/auth-info` 403 `denied:true`;
4. instrument then verifies the TLS identity across a product **Stop** → **Start sharing**
   restart (same `hostKey`, log `keyReused=true`, one new consent) and opens the Settings
   screen (`FLAG_SECURE`);
5. collects `p1-results.json` (including `idleAccess`/`idleDevices`/`idleRevoke`),
   `viewer/viewer-result.json`, 11 viewer screenshots (including the host-app and rapid
   rotation frames),
   logcat, `dumpsys notification/media_projection/services`, app files listing, and
   computes `summary.txt` (exit 1 on any failed assertion, native test, missing artifact,
   or missing log marker).

`P1Instrumentation` writes evidence and assertions to `files/p1-results.json`; the
runner/`summary.txt` cross-checks them against `viewer-result.json` and device logcat
markers (`profile_aligned ... aligned=true`, `capture_resized` ×6,
`device_auth_bypass` ×2 plus `device_auth_bypass reason=Revoke "Idle Firefox"` for the
idle phase, `tls_identity ... keyReused=true` on the second start,
`ui_approve`/`ui_deny`/`ui_revoke_device` (idle revoke logs `idle=true`),
`P1_RESULT_READY ok=true`). The approval evidence must show only Approve and Deny (no
legacy action labels), and the request must still be pending with `autoApprove=false`
before the host taps Approve.

## Security model (P1)

- The only authority to approve, trust, deny or revoke is the phone UI. The admin
  Activities are `android:exported="false"`, and the HTTP router exposes no admin routes.
  `/p0/debug` is registered only in debug builds.
- Approval/devices/settings screens set `FLAG_SECURE` and set
  `filterTouchesWhenObscured` on the root view; `AdminActivity.dispatchTouchEvent` also
  drops touch events with `FLAG_WINDOW_IS_OBSCURED`/`FLAG_WINDOW_IS_PARTIALLY_OBSCURED`.
- Reusing a pairing code is not possible: the code is display-only; the browser only
  submits the opaque request handle and receives a host-issued cookie. Codes, request
  handles, viewer names and device/grant ids are redacted from logs in release builds.
- The approval notification never contains the code or viewer name, and sets a generic
  lockscreen `publicVersion` with `VISIBILITY_PRIVATE`.
- System-playback audio reuses the same `MediaProjection` consent and DTLS-SRTP session
  as video; it starts only for an approved, connected session that requested and
  negotiated audio, and raw PCM/Opus leaves the app only to those sessions. The
  microphone is never opened (`AudioPlaybackCapture` only), and `AndroidManifest.xml`
  has no microphone foreground-service permission or type. Status exposes capability
  and counters, not captured content. The CI path uses the debug-only synthetic tone
  (gated on `BuildConfig.DEBUG`), not the microphone or a bypass of consent.
- Approve and revoke require device auth on a secure-lock device (strong biometric or
  device credential). The bypass (`DeviceAuthPolicy`) requires `BuildConfig.DEBUG &&
  harnessActive && deviceAuthBypass` and is only set by `P1Instrumentation`. Without a
  secure lock screen there is no prompt, so Approve and Revoke proceed directly without
  device auth and the UI shows an inline no-screen-lock note; an unqueryable keyguard
  fails closed. `AndroidManifest.xml` declares `USE_BIOMETRIC` so the release
  `BiometricPrompt` path does not throw. The debug-only P0 `autoApprove` hook remains for
  the test harness, but it uses the same persistent device/cookie path as the release
  Android approval UI and `HostService`; there is no `once` scope.
- Trusted-device management while sharing is stopped reads and revokes the same
  app-private `files/auth/devices.json` store directly, with the same validation, dedup,
  ordering and device-auth rules as the live auth state. It starts no `HostService`, HTTP
  listener, capture or new endpoint; Review approvals remains gated, and the service path
  is authoritative whenever its auth state is initialized.
- HTTPS: TLS 1.2+ only, ECDSA/ECDHE-GCM suite intersection, restrictions fail closed,
  COOP/CSP/X-Frame-Options on the viewer shell, same-origin + `Sec-Fetch-Site` CSRF
  checks, 16-connection cap, per-request deadline, strict bounded HTTP parser, one
  request per connection, `Content-Length` only, no transfer codings.
- TLS identity key is wrapped by an AndroidKeyStore AES-256-GCM key (non-exportable) and
  stored only in app-private storage; device cookies are stored only as SHA-256 hashes;
  the identity JSON is never copied into CI artifacts (only its listing is).
- Known limits: `tailnetOnly` is implemented at the engine level (`nativeSetTailscaleOnly`)
  while the HTTPS listener still binds `0.0.0.0` (desktop parity); deny is an in-memory
  per-IP block for the sharing period; rotation on API 29-33 uses the display-listener
  fallback, which is not exercised by the API 35 CI (API 34+ uses
  `onCapturedContentResize`); the debug harness does not test the biometric prompt
  itself (P1 uses the debug bypass); the no-lock direct path and the locked prompt are
  checked manually on the emulator.

## Not shipped yet (P2/P3)

- Remote input / DataChannel control, microphone audio (only system playback is shared;
  the microphone is never captured), multiple displays, clipboard/file transfer, release
  signing and update checks.
- A UI test for editing/saving settings (form validation is unit-tested and the screen
  is opened under `FLAG_SECURE` in CI; the harness keeps the form read-only).
- Release packaging, VPN/tailnet discovery helpers, and desktop-parity admin routes
  (intentionally absent).
