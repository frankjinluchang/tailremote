# TailRemote Android host — P0 spike

This directory is the **debug-only P0 spike** for making Android a TailRemote *host*
(remote-control the phone), validated entirely in CI on an Android emulator
(`.github/workflows/android-p0.yml`). It is not a product build: no release signing, no
settings UI, no input/audio, and a single capture session.

The full design and phased plan are in `tmp/android-host-design.md` (task-114); this
README documents how the P0 tree is built and tested.

## What P0 proves

1. The existing `tailrtc` C engine + Mbed TLS 3.6.4 minimal config cross-compile for
   Android (`arm64-v8a` + `x86_64`, NDK 27, 16 KB page alignment) and the existing
   portable C tests pass on the emulator.
2. `MediaProjection` consent → `VirtualDisplay` → `MediaCodec` H.264 (Annex-B) → thin JNI
   → `tailrtc` → browser `RTCPeerConnection` delivers the phone screen to the **existing**
   `web/` viewer (served from APK assets) over a minimal Direct HTTPS server.
3. A second viewer session (page reload) reconnects without a second consent prompt.
4. H.264 profile/level negotiation and CSD/SPS/PPS behavior are recorded as evidence.

## Layout

| Path | Purpose |
| --- | --- |
| `gradlew`, `gradle/wrapper/` | Gradle 8.14.3 wrapper (jar sha256 verified; distribution SHA pinned) |
| `settings.gradle.kts`, `build.gradle.kts`, `gradle.properties` | Root build: AGP 8.13.2, Kotlin 2.2.21, JDK 17 |
| `app/build.gradle.kts` | minSdk 29, compile/target 36, NDK 27.3.13750724, CMake 3.31.5, `web/` as assets |
| `app/src/main/AndroidManifest.xml` | Permissions, launcher Activity, `mediaProjection` foreground service |
| `app/src/debug/AndroidManifest.xml` | Debug-only `P0Instrumentation` component |
| `app/src/main/java/dev/tailremote/host/` | Kotlin host: UI, service, capture, RTC session, TLS/HTTPS/API |
| `app/src/main/cpp/jni/tailremote_jni.c` | JNI bridge over the unchanged `tailrtc` C API |
| `app/src/main/cpp/CMakeLists.txt` | Builds `tailrtc` sources + `libtailremote_host.so` |
| `app/src/debug/java/dev/tailremote/host/P0Instrumentation.kt` | CI driver: consent click, waits, evidence JSON |
| `scripts/build-mbedtls-android.sh` | Mbed TLS 3.6.4 cross-build (existing tailrtc config, SHA pinned) |
| `scripts/build-native-tests.sh` | Builds the 8 upstream `tailrtc` C tests for Android |
| `tests-native/CMakeLists.txt` | `add_subdirectory(tailrtc)` for tests with `-Wno-error` |
| `../tests/android/` | UDP relay harness, CDP viewer E2E, build verifier, emulator runner |
| `../.github/workflows/android-p0.yml` | Two-job CI workflow |

## Toolchain (pinned)

AGP 8.13.2, Gradle 8.14.3, Kotlin 2.2.21, JDK 17, compileSdk/targetSdk 36, minSdk 29,
NDK 27.3.13750724, SDK CMake 3.31.5, BouncyCastle `bcpkix-jdk18on:1.86` (P0 TLS identity
only), Mbed TLS 3.6.4 (existing `tailrtc/third_party/mbedtls_tailrtc_config.h`).

## Build locally (or on a runner with the Android SDK)

```sh
cd android
./gradlew --no-daemon :app:assembleDebug
bash ../tests/android/verify-build.sh ../artifacts/build
bash scripts/build-native-tests.sh x86_64
```

No signing material is committed: debug builds use the local auto-generated debug
keystore. `android/.gitignore` excludes `build/`, `.gradle/`, `.cxx/`, `local.properties`
and `*.keystore`/`*.jks`.

## How the emulator proof works

The workflow's second job runs `tests/android/run-emulator-tests.sh` inside
`ReactiveCircus/android-emulator-runner` (API 35, `google_apis`, `x86_64`). That script:

1. pushes and runs the 8 compiled C tests in `/data/local/tmp/trtests`;
2. installs the debug APK and starts `P0Instrumentation` via `am instrument`;
3. runs a Node UDP relay (`tests/android/udp-relay.mjs`) because the emulator is behind
   slirp NAT — see `SessionManager.kt` relay mode and the relay's header comment;
4. starts headless Google Chrome on the runner, forwards `tcp:17444 -> tcp:7444`, and
   drives the viewer with `tests/android/viewer-e2e.mjs` over CDP: check H.264 receive
   capability, wait for the blue test pattern to render in `<video>`, screenshot, reload,
   wait for the second session, screenshot;
5. collects `p0-results.json`, `viewer-result.json`, screenshots, logcat, `dumpsys`, and
   computes `summary.txt` (exit 1 on any failure).

## P0-only shortcuts (do not ship)

- Self-signed TLS identity generated in-app with BouncyCastle (design called for native
  Mbed TLS x509write / Keystore in P1).
- Approval is a stub: the CI instrumentation sets `autoApprove=true`, so `POST
  /api/pair-request` is approved immediately; `/p0/debug` is an unauthenticated debug
  endpoint (release builds do not register it).
- Emulator UDP relay SDP rewriting (`SessionManager.kt`).
- No audio (`/api/sessions/<id>/audio` returns 400), no input/DataChannel handling, no
  multiple displays, no persistence, no release signing.
- `tests-native/CMakeLists.txt` adds `-Wno-error` for newer NDK clang warnings.
