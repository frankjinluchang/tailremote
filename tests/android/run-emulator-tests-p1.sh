#!/usr/bin/env bash
# Runs inside the GitHub Actions emulator step (after the emulator has booted) for Android P1.
#
#   1. pushes and runs the portable tailrtc C tests (built for x86_64) on the emulator
#   2. installs the debug host APK (debug build only: P1Instrumentation is debug-only),
#      clears app data, enables the remote-control accessibility service over adb
#   3. starts two UDP relay pairs (slots 0 and 1) and P1Instrumentation, which drives the
#      PRODUCT flow on the phone (no auto-approve, no test pattern): idle trusted-device
#      management from the app-private store (no service/listener), Start sharing, system
#      consent once, in-app ApprovalActivity (FLAG_SECURE + obscured-touch filter + pairing
#      code), Approve (persistent trust), trusted devices revoke, Deny, TLS identity restart,
#      Settings
#   4. starts headless Chrome on the runner and drives the real web viewer through CDP:
#      pairing-code overlay -> video (Approve), persistent reload auto-connect, second
#      isolated-context client multi-session, remote-control input proof against a debug
#      fixture, three rotation/foreground scenarios with frame-content coverage,
#      revoke -> overlay -> denied message + /api/auth-info 403
#   5. collects results, screenshots, logcat, dumpsys notification and computes a pass/fail
#      summary
#
# Optional: ANDROID_P1_LOCAL_PORT (default 17444) selects the host port forwarded to the
# emulator's HTTPS 7444. Use a free port when another local emulator/test owns 17444.
# Optional: ANDROID_P1_CDP_PORT (default 9222) selects the Chrome DevTools port.
#
# Artifacts: artifacts/android-p1/. Exit code 1 if any native test or E2E assertion fails.
set -u -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
if [ -n "${GITHUB_WORKSPACE:-}" ] && [ -d "$GITHUB_WORKSPACE" ]; then
  cd "$GITHUB_WORKSPACE"
fi

ART="${ANDROID_P1_ARTIFACTS:-$REPO_ROOT/artifacts/android-p1}"
BUILD_DIR="${ANDROID_P1_BUILD_DIR:-$REPO_ROOT/artifacts/build}"
mkdir -p "$ART/native" "$ART/viewer"

ADB=(adb)
if [ -n "${ANDROID_SERIAL:-}" ]; then
  ADB=(adb -s "$ANDROID_SERIAL")
fi
P1_SERIAL="${ANDROID_SERIAL:-}"
if [ -z "$P1_SERIAL" ]; then
  P1_SERIAL="$("${ADB[@]}" get-serialno 2>/dev/null | tr -d '\r' || true)"
fi
LOCAL_HTTP_PORT="${ANDROID_P1_LOCAL_PORT:-17444}"
LOCAL_CDP_PORT="${ANDROID_P1_CDP_PORT:-9222}"
# Test-only cross-process handshake: the rotation coordinator sets this global setting
# after the viewer has captured every rotation scenario; the debug instrumentation waits
# for it before opening the trusted-devices screen.
ROTATION_SYNC_KEY="dev.tailremote.p1_rotation_scenarios_done"

FAIL=0
INSTR_PID=""
VIEWER_PID=""
ROTATE_PID=""
CHROME_PID=""
RELAY_PID=""
RELAY_PID2=""
LOG_PID=""
FORWARD_SET=0
DEVICE_TESTS="/data/local/tmp/trtests"

say() { echo "[run-emulator-tests-p1 $(date -u +%H:%M:%S)] $*"; }
fail_step() { echo "STEP FAILED: $*" >&2; FAIL=1; }

cleanup() {
  set +e
  if [ "$FORWARD_SET" = "1" ]; then "${ADB[@]}" forward --remove tcp:"$LOCAL_HTTP_PORT" >/dev/null 2>&1; fi
  "${ADB[@]}" shell settings delete global "$ROTATION_SYNC_KEY" >/dev/null 2>&1 || true
  "${ADB[@]}" shell settings put system user_rotation 0 >/dev/null 2>&1 || true
  for pid in "$VIEWER_PID" "$ROTATE_PID" "$CHROME_PID" "$RELAY_PID" "$RELAY_PID2" "$LOG_PID" "$INSTR_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null
      sleep 1
      kill -9 "$pid" 2>/dev/null
    fi
  done
}
trap cleanup EXIT

APK="${ANDROID_P1_APK:-}"
if [ -z "$APK" ]; then
  APK="$(find "$BUILD_DIR" -name 'app-debug.apk' 2>/dev/null | head -1)"
fi
NATIVE_DIR="${ANDROID_P1_NATIVE_DIR:-}"
if [ -z "$NATIVE_DIR" ]; then
  NATIVE_DIR="$(find "$BUILD_DIR" -type d -name bin -path '*native-tests*' 2>/dev/null | head -1)"
fi
say "workspace=$REPO_ROOT artifacts=$ART"
say "apk=${APK:-MISSING}"
say "native tests dir=${NATIVE_DIR:-MISSING}"

# ---------------------------------------------------------------- device sanity
say "device state:"
"${ADB[@]}" wait-for-device || true
"${ADB[@]}" shell getprop ro.build.version.sdk > "$ART/device-info.txt" 2>&1 || true
"${ADB[@]}" shell getprop ro.product.cpu.abi >> "$ART/device-info.txt" 2>&1 || true
"${ADB[@]}" shell getprop ro.build.fingerprint >> "$ART/device-info.txt" 2>&1 || true
"${ADB[@]}" shell wm size >> "$ART/device-info.txt" 2>&1 || true
"${ADB[@]}" shell wm density >> "$ART/device-info.txt" 2>&1 || true
say "device: $(tr '\n' ' ' < "$ART/device-info.txt")"

# Deterministic portrait start for the rotation test.
"${ADB[@]}" shell settings put system accelerometer_rotation 0 >/dev/null 2>&1 || true
"${ADB[@]}" shell settings put system user_rotation 0 >/dev/null 2>&1 || true
"${ADB[@]}" shell settings delete global "$ROTATION_SYNC_KEY" >/dev/null 2>&1 || true

# ---------------------------------------------------------------- native tests on device
NATIVE_PASS=0
NATIVE_FAIL=0
NATIVE_RETRIED=0
# Maximum number of retries after the first failed attempt (2 retries = 3 attempts total).
MAX_NATIVE_RETRIES=2
# Same retry policy as the P0 runner: each test gets at most TWO retries (three attempts)
# and only when the failed attempt aborted with exit 134 (known tailrtc timing assertions
# under emulator load). Timeouts and every other exit remain final; NATIVE_RETRIED counts
# tests that passed on retry, not attempts.
# P1 can reach the native tests about 2 s after sys.boot_completed, while P0 starts them
# about 9 s after boot. Wait out the post-boot storm so the checks run after the window
# that passed in P0, and opt the emulator run into the bounded timing allowances in
# tailrtc/tests/test_common.h. Host runs keep the strict limits, and every assertion
# still checks the same behavior.
NATIVE_TEST_ENV="TAILRTC_TEST_EMULATOR=1"
say "waiting for emulator boot load to settle before native tests"
for _ in $(seq 1 30); do
  bootanim="$("${ADB[@]}" shell getprop init.svc.bootanim 2>/dev/null | tr -d '\r' || true)"
  if [ "$bootanim" != "running" ]; then
    break
  fi
  sleep 1
done
sleep 8
if [ -z "$NATIVE_DIR" ] || [ ! -d "$NATIVE_DIR" ]; then
  fail_step "native test binaries not found under $BUILD_DIR"
  echo "native-summary: MISSING" > "$ART/native-summary.txt"
else
  say "pushing native tests from $NATIVE_DIR"
  say "native tests: bounded emulator timing allowances enabled"
  "${ADB[@]}" shell "rm -rf $DEVICE_TESTS && mkdir -p $DEVICE_TESTS"
  "${ADB[@]}" push "$NATIVE_DIR/." "$DEVICE_TESTS/" > "$ART/native-push.log" 2>&1 || fail_step "adb push native tests failed"
  "${ADB[@]}" shell "chmod 755 $DEVICE_TESTS/test_*" >> "$ART/native-push.log" 2>&1 || true
  : > "$ART/native-summary.txt"
  for f in "$NATIVE_DIR"/test_*; do
    [ -f "$f" ] || continue
    t="$(basename "$f")"
    attempt=1
    last_fail=""
    while :; do
      case "$attempt" in
        1)
          log="$ART/native/$t.log"
          say "running $t"
          ;;
        2)
          log="$ART/native/$t.retry.log"
          say "retrying $t (attempt 1: $last_fail)"
          ;;
        *)
          log="$ART/native/$t.retry$((attempt - 1)).log"
          say "retrying $t again (attempt $((attempt - 1)): $last_fail)"
          ;;
      esac
      timeout 240 "${ADB[@]}" shell "$NATIVE_TEST_ENV $DEVICE_TESTS/$t; echo TR_EXIT:\$?" > "$log" 2>&1
      host_rc=$?
      tr_exit="$(grep -o 'TR_EXIT:[0-9]\{1,3\}' "$log" | tail -1 | cut -d: -f2)"
      if [ "$host_rc" -eq 124 ]; then
        outcome="TIMEOUT"
        detail="TIMEOUT"
      elif [ -z "$tr_exit" ]; then
        outcome="FAIL"
        detail="FAIL(no TR_EXIT marker, host_rc=$host_rc)"
      elif [ "$tr_exit" = "0" ]; then
        outcome="PASS"
        detail="PASS"
      else
        outcome="FAIL"
        detail="FAIL(exit=$tr_exit)"
      fi
      if [ "$attempt" -le "$MAX_NATIVE_RETRIES" ] && [ "$outcome" = "FAIL" ] && [ "$tr_exit" = "134" ]; then
        echo "$t $detail RETRY" >> "$ART/native-summary.txt"
        last_fail="$detail"
        attempt=$((attempt + 1))
        continue
      fi
      if [ "$attempt" -gt 1 ]; then
        if [ "$outcome" = "PASS" ]; then
          echo "$t RETRY PASS" >> "$ART/native-summary.txt"
          NATIVE_RETRIED=$((NATIVE_RETRIED + 1))
          NATIVE_PASS=$((NATIVE_PASS + 1))
          say "$t passed on retry (attempt $attempt)"
        else
          echo "$t RETRY $detail" >> "$ART/native-summary.txt"
          NATIVE_FAIL=$((NATIVE_FAIL + 1))
          say "$t still failed after $((attempt - 1)) retry attempt(s) ($detail)"
        fi
      elif [ "$outcome" = "PASS" ]; then
        echo "$t PASS" >> "$ART/native-summary.txt"
        NATIVE_PASS=$((NATIVE_PASS + 1))
      else
        echo "$t $detail" >> "$ART/native-summary.txt"
        NATIVE_FAIL=$((NATIVE_FAIL + 1))
      fi
      break
    done
  done
  echo "native tests: pass=$NATIVE_PASS fail=$NATIVE_FAIL retried=$NATIVE_RETRIED (retry policy: up to $MAX_NATIVE_RETRIES retries per test only on exit 134)" | tee -a "$ART/native-summary.txt"
  if [ "$NATIVE_FAIL" -ne 0 ]; then fail_step "native tests failed ($NATIVE_FAIL)"; fi
fi

# ---------------------------------------------------------------- install + wake + instrument
"${ADB[@]}" install -r "$APK" > "$ART/adb-install.log" 2>&1
INSTALL_RC=$?
if [ "$INSTALL_RC" -ne 0 ] || ! grep -q 'Success' "$ART/adb-install.log"; then
  fail_step "adb install failed (rc=$INSTALL_RC)"; cat "$ART/adb-install.log" >&2
fi
# Start every P1 run from clean app data, matching the fresh CI emulator. This makes the
# remote-control default-off assertion meaningful on local reruns after an earlier run
# persisted the opt-in. Grants and the accessibility enable happen below, after the clear.
"${ADB[@]}" shell pm clear dev.tailremote.host > "$ART/pm-clear.log" 2>&1 || fail_step "pm clear dev.tailremote.host failed"
"${ADB[@]}" shell svc power stayon true >/dev/null 2>&1 || true
"${ADB[@]}" shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
"${ADB[@]}" shell wm dismiss-keyguard >/dev/null 2>&1 || true
# Notifications permission: the product path requests it on first Start; grant it up front
# so the test does not depend on the OEM permission dialog. Instrumentation still handles
# the dialog if it appears.
"${ADB[@]}" shell pm grant dev.tailremote.host android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
# System-playback capture permission (microphone never captured). Granting it avoids a
# runtime dialog between Start sharing and the MediaProjection consent screen; denial is
# still handled by the product path without blocking video.
"${ADB[@]}" shell pm grant dev.tailremote.host android.permission.RECORD_AUDIO >/dev/null 2>&1 || true
"${ADB[@]}" logcat -c >/dev/null 2>&1 || true

# Background logcat capture so STAGE lines survive a buffer wrap.
"${ADB[@]}" logcat -v threadtime -s TailRemote:* > "$ART/p1-logcat.txt" 2>&1 &
LOG_PID=$!

say "starting UDP relays (slot 0: 19556/19557, slot 1: 19656/19657)"
node "$REPO_ROOT/tests/android/udp-relay.mjs" 19556 19557 5000 > "$ART/relay.log" 2>&1 &
RELAY_PID=$!
node "$REPO_ROOT/tests/android/udp-relay.mjs" 19656 19657 5000 > "$ART/relay2.log" 2>&1 &
RELAY_PID2=$!
sleep 1

say "starting P1 instrumentation (real approval/trust UI flow)"
timeout 900 "${ADB[@]}" shell am instrument -w -r \
  -e p1AutoApprove false \
  -e p1RelayGuest 19556 \
  -e p1RelayBrowser 19557 \
  -e p1RelaySlots 2 \
  -e p1Port 7444 \
  -e p1ExpectSessions 2 \
  -e p1TimeoutSec 300 \
  -e p1MaxEdge 1280 \
  -e p1Fps 30 \
  -e p1Bitrate 4000000 \
  -e p1DeviceAuthBypass true \
  dev.tailremote.host/dev.tailremote.host.P1Instrumentation > "$ART/instrument.log" 2>&1 &
INSTR_PID=$!

# Let instrumentation create its process and enter the flow, then enable the service in
# that live process (see the remote-control accessibility block below).
INSTR_FLOW_STARTED=0
for i in $(seq 1 40); do
  if grep -q 'STAGE p1_flow_start' "$ART/p1-logcat.txt" 2>/dev/null; then INSTR_FLOW_STARTED=1; break; fi
  if ! kill -0 "$INSTR_PID" 2>/dev/null; then say "instrumentation exited before its flow started"; break; fi
  sleep 0.5
done
if [ "$INSTR_FLOW_STARTED" != "1" ]; then
  fail_step "P1 instrumentation flow did not start before accessibility enable"
fi

# ---------------------------------------------------------------- remote-control accessibility
# The product accessibility service is user-enabled in Settings; the harness enables it
# over adb so the P1 proof can exercise the real AccessibilityService injection path. The
# bound service is the truthful gate; the app never calls enable APIs. Enable it only after
# am instrument has created the target process: binding before instrumentation starts lets
# the instrumentation force-stop replace that process and drop the service. Toggle the list
# so a rebind is requested even after an earlier local run.
ACCESS_COMPONENT="dev.tailremote.host/dev.tailremote.host.input.RemoteInputAccessibilityService"
ACCESS_LABEL="TailRemote remote control"
EXISTING_ACCESS="$("${ADB[@]}" shell settings get secure enabled_accessibility_services 2>/dev/null | tr -d '\r' || true)"
case "$EXISTING_ACCESS" in
  null) EXISTING_ACCESS="" ;;
esac
CLEAN_ACCESS=""
OLD_IFS="$IFS"
IFS=':'
for comp in $EXISTING_ACCESS; do
  [ -n "$comp" ] || continue
  [ "$comp" = "$ACCESS_COMPONENT" ] && continue
  if [ -n "$CLEAN_ACCESS" ]; then CLEAN_ACCESS="$CLEAN_ACCESS:$comp"; else CLEAN_ACCESS="$comp"; fi
done
IFS="$OLD_IFS"
if [ -n "$CLEAN_ACCESS" ]; then
  "${ADB[@]}" shell settings put secure enabled_accessibility_services "$CLEAN_ACCESS" >/dev/null 2>&1 || true
else
  "${ADB[@]}" shell settings delete secure enabled_accessibility_services >/dev/null 2>&1 || true
fi
if [ -n "$CLEAN_ACCESS" ]; then
  NEW_ACCESS="$CLEAN_ACCESS:$ACCESS_COMPONENT"
else
  NEW_ACCESS="$ACCESS_COMPONENT"
fi
"${ADB[@]}" shell settings put secure enabled_accessibility_services "$NEW_ACCESS" > "$ART/accessibility-enable.log" 2>&1 || fail_step "could not enable accessibility service"
"${ADB[@]}" shell settings put secure accessibility_enabled 1 >> "$ART/accessibility-enable.log" 2>&1 || fail_step "could not set accessibility_enabled"
"${ADB[@]}" shell settings get secure enabled_accessibility_services >> "$ART/accessibility-enable.log" 2>&1 || true
"${ADB[@]}" shell settings get secure accessibility_enabled >> "$ART/accessibility-enable.log" 2>&1 || true
ACCESS_BOUND=0
for i in $(seq 1 45); do
  "${ADB[@]}" shell dumpsys accessibility > "$ART/dumpsys-accessibility.txt" 2>&1 || true
  if grep -q "Service\[label=${ACCESS_LABEL}" "$ART/dumpsys-accessibility.txt" 2>/dev/null; then
    ACCESS_BOUND=1
    break
  fi
  sleep 1
done
if [ "$ACCESS_BOUND" = "1" ]; then
  say "remote-control accessibility service is bound"
else
  fail_step "remote-control accessibility service did not bind (component=${ACCESS_COMPONENT}; see $ART/dumpsys-accessibility.txt and $ART/p1-logcat.txt)"
fi


"${ADB[@]}" forward tcp:"$LOCAL_HTTP_PORT" tcp:7444 > "$ART/adb-forward.log" 2>&1
FORWARD_LINE="$("${ADB[@]}" forward --list 2>/dev/null | tr -d '\r' | grep -E "tcp:${LOCAL_HTTP_PORT} tcp:7444" || true)"
if [ "$FORWARD_LINE" != "${P1_SERIAL} tcp:${LOCAL_HTTP_PORT} tcp:7444" ]; then
  fail_step "host port ${LOCAL_HTTP_PORT} is not forwarded to ${P1_SERIAL:-the test device} (adb forward --list: ${FORWARD_LINE:-none}); set ANDROID_P1_LOCAL_PORT to a free port"
  exit 1
fi
FORWARD_SET=1

# Wait for the HTTPS server to answer 401 on /api/status (unauthenticated).
HTTP_CODE=""
for i in $(seq 1 150); do
  HTTP_CODE="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 3 "https://127.0.0.1:${LOCAL_HTTP_PORT}/api/status" 2>/dev/null || true)"
  if [ "$HTTP_CODE" = "401" ]; then break; fi
  if [ $((i % 10)) -eq 0 ]; then say "waiting for HTTPS (status=${HTTP_CODE:-none})"; fi
  if ! kill -0 "$INSTR_PID" 2>/dev/null; then say "instrumentation exited before HTTPS was ready"; break; fi
  sleep 1
done
if [ "$HTTP_CODE" != "401" ]; then
  fail_step "HTTPS server did not return 401 on /api/status (last=${HTTP_CODE:-none})"
  "${ADB[@]}" logcat -d > "$ART/logcat-https-failure.txt" 2>&1 || true
  cp "$ART/p1-logcat.txt" "$ART/p1-logcat-https-failure.txt" 2>/dev/null || true
  "${ADB[@]}" exec-out uiautomator dump /dev/tty > "$ART/ui-failure.xml" 2>/dev/null || true
else
  say "HTTPS server is up (401 before approval)"

  CHROME_BIN="${CHROME_BIN:-}"
  if [ -z "$CHROME_BIN" ]; then
    for c in google-chrome google-chrome-stable chromium chromium-browser; do
      p="$(command -v "$c" 2>/dev/null || true)"
      if [ -n "$p" ]; then CHROME_BIN="$p"; break; fi
    done
  fi
  if [ -z "$CHROME_BIN" ]; then
    fail_step "no Chrome/Chromium binary found on the runner"
  else
    say "starting headless Chrome: $CHROME_BIN"
    "$CHROME_BIN" \
      --headless --no-sandbox --disable-gpu --disable-dev-shm-usage \
      --remote-debugging-port="$LOCAL_CDP_PORT" --remote-allow-origins='*' \
      --user-data-dir="$ART/chrome-profile" \
      --ignore-certificate-errors \
      --disable-features=WebRtcHideLocalIpsWithMdns \
      --autoplay-policy=no-user-gesture-required \
      --disable-background-timer-throttling \
      --disable-renderer-backgrounding \
      --disable-backgrounding-occluded-windows \
      --window-size=1280,800 --no-first-run --no-default-browser-check \
      about:blank > "$ART/chrome.log" 2>&1 &
    CHROME_PID=$!
    # The DevTools endpoint can come up slowly on a loaded runner (this run reached it
    # just after the old 20s cutoff); wait up to CHROME_CDP_WAIT_SECONDS (default 60)
    # in 0.5s polls and report the actual wait on failure.
    CDP_WAIT_SECONDS="${CHROME_CDP_WAIT_SECONDS:-60}"
    case "$CDP_WAIT_SECONDS" in ''|*[!0-9]*) CDP_WAIT_SECONDS=60 ;; esac
    CDP_WAIT_SECONDS=$((10#$CDP_WAIT_SECONDS))
    CDP_WAIT_STARTED=$SECONDS
    CDP_WAIT_DEADLINE=$((SECONDS + CDP_WAIT_SECONDS))
    say "waiting for Chrome DevTools endpoint (up to ${CDP_WAIT_SECONDS}s; see $ART/chrome.log)"
    while [ "$SECONDS" -lt "$CDP_WAIT_DEADLINE" ]; do
      if curl -s --max-time 2 "http://127.0.0.1:${LOCAL_CDP_PORT}/json/version" >/dev/null 2>&1; then break; fi
      sleep 0.5
    done
    if ! curl -s --max-time 2 "http://127.0.0.1:${LOCAL_CDP_PORT}/json/version" > "$ART/chrome-version.json" 2>&1; then
      fail_step "Chrome DevTools endpoint did not come up after $((SECONDS - CDP_WAIT_STARTED))s (wait budget ${CDP_WAIT_SECONDS}s; Chrome log: $ART/chrome.log)"
    else
      say "Chrome CDP up: $(head -c 200 "$ART/chrome-version.json")"
      say "starting viewer P1 E2E in the background"
      timeout 780 node "$REPO_ROOT/tests/android/viewer-e2e-p1.mjs" \
        --cdp "$LOCAL_CDP_PORT" \
        --url "https://127.0.0.1:${LOCAL_HTTP_PORT}/" \
        --out "$ART/viewer" \
        --debug-url "https://127.0.0.1:${LOCAL_HTTP_PORT}/p0/debug" > "$ART/viewer-e2e.log" 2>&1 &
      VIEWER_PID=$!

      # Rotation coordinator: once the viewer has both pages streaming and is waiting
      # (P1_PHASE rotation_ready in its log), drive three rotation scenarios and pause on
      # the viewer's completion markers: Settings foreground landscape/portrait, host-app
      # foreground landscape/portrait, then a rapid back-to-back double rotation with
      # Settings foreground. The final marker releases the instrumentation wait.
      (
        say "rotation: waiting for viewer rotation_ready"
        ready=0
        deadline=$((SECONDS + 360))
        while [ "$SECONDS" -lt "$deadline" ]; do
          if grep -q 'P1_PHASE rotation_ready' "$ART/viewer-e2e.log" 2>/dev/null && kill -0 "$VIEWER_PID" 2>/dev/null; then
            ready=1
            break
          fi
          kill -0 "$VIEWER_PID" 2>/dev/null || break
          sleep 1
        done

        viewer_alive() { kill -0 "$VIEWER_PID" 2>/dev/null; }
        wait_viewer_marker() {
          local marker="$1" budget="$2" label="$3"
          local end=$((SECONDS + budget))
          while [ "$SECONDS" -lt "$end" ]; do
            if grep -q "$marker" "$ART/viewer-e2e.log" 2>/dev/null; then return 0; fi
            if ! viewer_alive; then say "rotation: viewer exited while waiting for $label"; return 1; fi
            sleep 0.5
          done
          say "rotation: timeout waiting for $label ($marker)"
          return 1
        }
        read_resizes() {
          curl -sk --max-time 3 "https://127.0.0.1:${LOCAL_HTTP_PORT}/p0/debug" 2>/dev/null | python3 -c 'import sys,json; print(json.load(sys.stdin).get("captureResizes", 0))' 2>/dev/null || echo 0
        }
        wait_resizes_at_least() {
          local want="$1" budget="$2" label="$3" current=0
          local end=$((SECONDS + budget))
          while [ "$SECONDS" -lt "$end" ]; do
            current="$(read_resizes)"
            case "$current" in ''|*[!0-9]*) current=0 ;; esac
            if [ "$current" -ge "$want" ]; then say "rotation: $label captureResizes=${current}"; return 0; fi
            if ! viewer_alive; then say "rotation: viewer exited while waiting for $label"; return 1; fi
            sleep 0.25
          done
          say "rotation: timeout waiting for $label (want>=$want current=${current:-0})"
          return 1
        }
        rotate_to() {
          "${ADB[@]}" shell settings put system accelerometer_rotation 0 >/dev/null 2>&1 || true
          "${ADB[@]}" shell settings put system user_rotation "$1" >/dev/null 2>&1 || true
        }
        top_activity() {
          "${ADB[@]}" shell dumpsys activity activities 2>/dev/null | grep -m1 'topResumedActivity' | sed -E 's/.*topResumedActivity=//' | cut -c1-120 || true
        }
        run_rotation_scenarios() {
          say "rotation: Settings foreground, to landscape"
          "${ADB[@]}" shell am start -W -n com.android.settings/.Settings >/dev/null 2>&1 || true
          sleep 2
          say "rotation: foreground=$(top_activity)"
          rotate_to 1
          wait_viewer_marker 'P1_PHASE rotation_settings_landscape_done' 120 "Settings landscape" || return 1
          say "rotation: Settings foreground, to portrait"
          rotate_to 0
          wait_viewer_marker 'P1_PHASE rotation_settings_portrait_done' 120 "Settings portrait" || return 1
          say "rotation: host-app foreground, to landscape"
          "${ADB[@]}" shell am start -W -n dev.tailremote.host/.MainActivity >/dev/null 2>&1 || true
          sleep 2
          say "rotation: foreground=$(top_activity)"
          rotate_to 1
          wait_viewer_marker 'P1_PHASE rotation_hostapp_landscape_done' 120 "host-app landscape" || return 1
          say "rotation: host-app foreground, to portrait"
          rotate_to 0
          wait_viewer_marker 'P1_PHASE rotation_hostapp_portrait_done' 120 "host-app portrait" || return 1
          say "rotation: rapid double rotation (Settings foreground)"
          "${ADB[@]}" shell am start -W -n com.android.settings/.Settings >/dev/null 2>&1 || true
          sleep 2
          say "rotation: foreground=$(top_activity)"
          local base=0
          base="$(read_resizes)"
          case "$base" in ''|*[!0-9]*) base=0 ;; esac
          say "rotation: rapid baseline captureResizes=${base}"
          rotate_to 1
          wait_resizes_at_least "$((base + 1))" 45 "rapid landscape" || return 1
          rotate_to 0
          wait_resizes_at_least "$((base + 2))" 45 "rapid portrait" || return 1
          wait_viewer_marker 'P1_PHASE rotation_done' 120 "rotation done" || return 1
          # The rapid scenario leaves Settings in the foreground. Restore the host app
          # before releasing the instrumentation, so it can open the trusted-devices
          # screen and the viewer is not left on the Settings activity.
          "${ADB[@]}" shell am start -W -n dev.tailremote.host/.MainActivity >/dev/null 2>&1 || true
          sleep 2
          say "rotation: restored host-app foreground=$(top_activity)"
          # The viewer closes the controller page immediately after rotation_done and then
          # asserts host lease clear + no-auto-handover while page1 is still connected. Keep
          # the host instrumentation behind the rotation gate until that evidence is logged,
          # otherwise opening Devices UI and revoking could race the connected-session check.
          wait_viewer_marker 'P1_PHASE multi_control_disconnect' 90 "controller disconnect evidence" || true
          say "rotation: all scenarios complete"
          return 0
        }

        if [ "$ready" = "1" ]; then
          run_rotation_scenarios || say "rotation: scenario driver stopped early"
          # Always release the instrumentation wait once the driver stops (even after
          # a viewer failure/timeout) so the P1 device flow can finish or report.
          "${ADB[@]}" shell settings put global "$ROTATION_SYNC_KEY" 1 >/dev/null 2>&1 || true
        else
          say "rotation: viewer never reached rotation_ready; skipping"
        fi
      ) > "$ART/rotation.log" 2>&1 &
      ROTATE_PID=$!

      wait "$VIEWER_PID" 2>/dev/null
      VIEWER_RC=$?
      tail -60 "$ART/viewer-e2e.log" | sed 's/^/[viewer-e2e] /'
      say "viewer-e2e exit=$VIEWER_RC"
      if [ "$VIEWER_RC" -ne 0 ]; then fail_step "viewer P1 E2E failed (exit $VIEWER_RC)"; fi
      if [ -n "$ROTATE_PID" ] && kill -0 "$ROTATE_PID" 2>/dev/null; then
        for i in $(seq 1 120); do
          kill -0 "$ROTATE_PID" 2>/dev/null || break
          sleep 1
        done
        kill "$ROTATE_PID" 2>/dev/null || true
      fi
      wait "$ROTATE_PID" 2>/dev/null || true
      cat "$ART/rotation.log" 2>/dev/null | sed 's/^/[rotation] /' || true
    fi
  fi
fi

# ---------------------------------------------------------------- collect device-side results
say "waiting for p1-results.json from instrumentation"
GOT_RESULTS=0
for i in $(seq 1 600); do
  TMP_RES="$ART/p1-results.json.tmp"
  if "${ADB[@]}" exec-out run-as dev.tailremote.host cat files/p1-results.json > "$TMP_RES" 2>/dev/null; then
    if grep -q '"resultsWritten":true' "$TMP_RES" 2>/dev/null; then
      mv "$TMP_RES" "$ART/p1-results.json"
      GOT_RESULTS=1
      break
    fi
  fi
  rm -f "$TMP_RES"
  if ! kill -0 "$INSTR_PID" 2>/dev/null; then
    if "${ADB[@]}" exec-out run-as dev.tailremote.host cat files/p1-results.json > "$ART/p1-results.json" 2>/dev/null && [ -s "$ART/p1-results.json" ]; then
      GOT_RESULTS=1
    fi
    break
  fi
  sleep 1
done

"${ADB[@]}" exec-out screencap -p > "$ART/emulator-screen.png" 2>/dev/null || true
say "screencap bytes=$(wc -c < "$ART/emulator-screen.png" 2>/dev/null || echo 0)"

if kill -0 "$INSTR_PID" 2>/dev/null; then
  for i in $(seq 1 90); do
    kill -0 "$INSTR_PID" 2>/dev/null || break
    sleep 1
  done
fi
if kill -0 "$INSTR_PID" 2>/dev/null; then
  say "instrumentation still running; terminating adb shell process"
  kill "$INSTR_PID" 2>/dev/null || true
fi
wait "$INSTR_PID" 2>/dev/null
INSTR_RC=$?
say "instrumentation finished (adb rc=$INSTR_RC)"
tail -20 "$ART/instrument.log" 2>/dev/null | sed 's/^/[instrument] /' || true

if [ "$GOT_RESULTS" != "1" ]; then
  if "${ADB[@]}" exec-out run-as dev.tailremote.host cat files/p1-results.json > "$ART/p1-results.json" 2>/dev/null && [ -s "$ART/p1-results.json" ]; then
    GOT_RESULTS=1
  fi
fi
if [ "$GOT_RESULTS" != "1" ]; then
  "${ADB[@]}" exec-out cat /sdcard/Android/data/dev.tailremote.host/files/p1-results.json > "$ART/p1-results.json" 2>/dev/null || true
  if [ -s "$ART/p1-results.json" ]; then GOT_RESULTS=1; fi
fi
if [ "$GOT_RESULTS" != "1" ]; then
  fail_step "p1-results.json was not produced"
fi

say "collecting logcat and service state"
"${ADB[@]}" logcat -d -v threadtime > "$ART/logcat.txt" 2>&1 || true
"${ADB[@]}" shell dumpsys activity services dev.tailremote.host > "$ART/dumpsys-services.txt" 2>&1 || true
"${ADB[@]}" shell dumpsys media_projection > "$ART/dumpsys-media-projection.txt" 2>&1 || true
"${ADB[@]}" shell dumpsys notification --noredact > "$ART/dumpsys-notification.txt" 2>&1 || true
"${ADB[@]}" shell run-as dev.tailremote.host ls -lR files > "$ART/app-files.txt" 2>&1 || true
"${ADB[@]}" shell settings get system user_rotation > "$ART/final-user-rotation.txt" 2>&1 || true

# ---------------------------------------------------------------- summary / assertions
python3 - "$ART" "$NATIVE_PASS" "$NATIVE_FAIL" "$NATIVE_RETRIED" <<'PY'
import json, os, re, sys
art, npass, nfail, nretried = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
def load(name):
    p = os.path.join(art, name)
    try:
        return json.load(open(p, encoding='utf-8'))
    except Exception as e:
        return {"_load_error": f"{name}: {e}"}
res = load('p1-results.json')
view = load('viewer/viewer-result.json')
lines = []
ok = True
def check(name, cond, detail=""):
    global ok
    lines.append(f"{'PASS' if cond else 'FAIL'} {name}{(' :: ' + str(detail)) if detail else ''}")
    if not cond:
        ok = False

logcat = ""
lc = os.path.join(art, 'logcat.txt')
if os.path.isfile(lc):
    logcat = open(lc, encoding='utf-8', errors='replace').read()
p1log = ""
plc = os.path.join(art, 'p1-logcat.txt')
if os.path.isfile(plc):
    p1log = open(plc, encoding='utf-8', errors='replace').read()
stage_log = p1log if p1log.strip() else logcat

# Native tests
check('native.tests_all_passed', nfail == 0 and npass > 0, f"pass={npass} fail={nfail} retried={nretried}")
try:
    for line in open(os.path.join(art, 'native-summary.txt'), encoding='utf-8'):
        line = line.strip()
        if line.startswith('test_'):
            lines.append('  native ' + line)
except Exception:
    pass

# Device-side result
res_obj = res if isinstance(res, dict) else {}
stats_before = res_obj.get('statsBeforeRestart') if isinstance(res_obj.get('statsBeforeRestart'), dict) else {}
final_stats = res_obj.get('stats') if isinstance(res_obj.get('stats'), dict) else {}
stats_source = 'statsBeforeRestart'
if stats_before:
    stats = stats_before
else:
    # statsBeforeRestart is only populated at the TLS-restart phase. If the flow aborted
    # earlier, use the final stats so the checks below reflect what actually happened
    # instead of cascading empty-field failures. The flow completeness checks still fail.
    stats = final_stats
    stats_source = 'stats (final fallback)'
    lines.append('  NOTE device stats fallback: statsBeforeRestart empty (main/TLS phases incomplete); using final stats')
lines.append(f'  device.stats_source={stats_source}')
check('device.results_present', isinstance(res, dict) and '_load_error' not in res, res.get('_load_error', '') if isinstance(res, dict) else 'missing')
check('device.instrument_ok', res_obj.get('ok') is True, res_obj.get('failure', ''))
for k, v in (res_obj.get('assertions') or {}).items():
    check(f'device.{k}', v is True)
device_evidence = res_obj.get('evidence') if isinstance(res_obj.get('evidence'), dict) else {}
expected_device_evidence = [
    'idleAccess', 'idleDevices', 'idleRevoke', 'launch', 'startViaUi', 'sharingReady',
    'approvalUiApprove', 'notificationApprove', 'approve',
    'persistentReload', 'multiSession', 'rotationLandscape', 'rotation', 'devicesUi',
    'revoke', 'approvalUiDeny', 'deny', 'blockedActive', 'blockedIdle', 'blockedIdleStore',
    'blockedIdleAfterRemove', 'blockedIdleRemove', 'tlsRestart', 'settingsUi', 'h264', 'assertions',
    'remoteInputSetup', 'inputProbe',
]
completed_device = [k for k in expected_device_evidence if k in device_evidence]
missing_device = [k for k in expected_device_evidence if k not in device_evidence]
check('device.flow_phases_complete', len(missing_device) == 0,
      ('missing=' + ','.join(missing_device)) if missing_device else '')
lines.append(f'  device.completed_phases={",".join(completed_device)}')
if missing_device or res_obj.get('failure'):
    lines.append(f'  device.aborted: phase={res_obj.get("phase")} failure={res_obj.get("failure")} missing={",".join(missing_device)}')
check('device.consent_requests_once', stats.get('consentRequests') == 1, stats.get('consentRequests'))
check('device.projection_starts', (stats.get('projectionStarts') or 0) >= 1, stats.get('projectionStarts'))
check('device.no_unexpected_projection_stop', stats.get('projectionStops') == 0, stats.get('projectionStops'))
check('device.offers_main_flow', (stats.get('offerCount') or 0) >= 3, stats.get('offerCount'))
check('device.streaming_sessions', len(stats.get('streamingSessionIds') or []) >= 3, len(stats.get('streamingSessionIds') or []))
check('device.rotation_resizes', (stats.get('captureResizes') or 0) >= 6, stats.get('captureResizes'))
check('device.capture_still_active', stats.get('captureActive') is True)
check('device.keyframes_sent', (stats.get('keyframesSent') or 0) > 0, stats.get('keyframesSent'))
check('device.sdp_profile_recorded', bool(stats.get('answerProfileLevelId') or stats.get('sdpProfileLevelId')), stats.get('answerProfileLevelId') or stats.get('sdpProfileLevelId'))
# H.264 SPS -> aligned answer profile-level-id.
sps_parts = [stats.get('spsProfileIdc'), stats.get('spsConstraint'), stats.get('spsLevelIdc')]
sps_hex = None
if all(isinstance(v, int) and 0 <= v <= 255 for v in sps_parts):
    sps_hex = ''.join(f'{v:02x}' for v in sps_parts)
check('device.h264_sps_recorded', sps_hex is not None, sps_parts)
check('device.h264_answer_aligned_to_sps', sps_hex is not None and stats.get('answerProfileLevelId') == sps_hex and sps_hex != stats.get('sdpProfileLevelId'), f"sps={sps_hex} engine={stats.get('sdpProfileLevelId')} answer={stats.get('answerProfileLevelId')}")

# Device logcat markers (STAGE lines are TailRemote-tagged; debug build only).
check('logcat.profile_aligned', len(re.findall(r'STAGE profile_aligned', stage_log)) >= 1 and 'aligned=true' in stage_log)
check('logcat.capture_resized', len(re.findall(r'STAGE capture_resized', stage_log)) >= 6, len(re.findall(r'STAGE capture_resized', stage_log)))
check('logcat.device_auth_bypass', len(re.findall(r'STAGE device_auth_bypass', stage_log)) >= 2, len(re.findall(r'STAGE device_auth_bypass', stage_log)))
check('logcat.idle_device_auth_bypass', len(re.findall(r'STAGE device_auth_bypass reason=Revoke "Idle Firefox"', stage_log)) >= 1, len(re.findall(r'STAGE device_auth_bypass reason=Revoke "Idle Firefox"', stage_log)))
tls_lines = re.findall(r'STAGE tls_identity [^\n]*', stage_log)
check('logcat.tls_identity_two_starts', len(tls_lines) >= 2 and any('keyReused=true' in l for l in tls_lines[1:]), f"starts={len(tls_lines)}")
check('logcat.ui_actions', all(re.search(p, stage_log) for p in [r'STAGE ui_approve code=', r'STAGE ui_deny', r'STAGE ui_revoke_device', r'STAGE ui_clear_denied[^\n]*idle=true']))
check('logcat.blocked_source_ui', all(p in stage_log for p in ['STAGE p1_blocked_active', 'STAGE p1_blocked_idle', 'STAGE p1_blocked_idle_remove']))
check('logcat.p1_result_ready_ok', 'P1_RESULT_READY ok=true' in stage_log or 'P1_RESULT_READY ok=true' in logcat)
check('logcat.no_flow_failed', 'STAGE p1_flow_failed' not in stage_log and 'STAGE flow_failed' not in stage_log)
check('logcat.remote_input_service_connected', len(re.findall(r'STAGE remote_input_service_connected', stage_log)) >= 1, len(re.findall(r'STAGE remote_input_service_connected', stage_log)))
check('logcat.remote_input_setup', all(p in stage_log for p in ['STAGE p1_remote_input_service_bound', 'STAGE p1_remote_input_setup']))
check('logcat.input_probe_done', all(p in stage_log for p in ['STAGE p1_input_probe_start', 'STAGE p1_input_probe_ready', 'STAGE p1_input_probe_actions', 'STAGE p1_input_probe_done']))

# Viewer-side result
view_obj = view if isinstance(view, dict) else {}
vphases = view_obj.get('phases') if isinstance(view_obj.get('phases'), dict) else {}
vassert = view_obj.get('assertions') if isinstance(view_obj.get('assertions'), dict) else {}
viewer_errors = view_obj.get('errors') or []
check('viewer.result_present', isinstance(view, dict) and '_load_error' not in view and bool(vassert), view.get('_load_error', '') if isinstance(view, dict) else 'missing')
check('viewer.ok', view_obj.get('ok') is True, ('errors=' + json.dumps(viewer_errors)[:500]) if viewer_errors else '')
check('viewer.no_errors', not viewer_errors, json.dumps(viewer_errors)[:700] if viewer_errors else '')
for k, v in vassert.items():
    check(f'viewer.{k}', v is True)
expected_viewer_phases = [
    'approve', 'persistentReload', 'multiSession', 'multiControl', 'inputControl', 'rotationLandscape', 'rotationPortrait',
    'rotationHostAppLandscape', 'rotationHostAppPortrait', 'rotationRapid',
    'revokeApproval', 'denied',
]
completed_viewer = [p for p in expected_viewer_phases if p in vphases]
missing_viewer = [p for p in expected_viewer_phases if p not in vphases]
check('viewer.flow_phases_complete', len(missing_viewer) == 0,
      ('missing=' + ','.join(missing_viewer)) if missing_viewer else '')
lines.append(f'  viewer.completed_phases={",".join(completed_viewer)}')
mc = vphases.get('multiControl') if isinstance(vphases.get('multiControl'), dict) else {}
if mc:
    bb = mc.get('baseline') if isinstance(mc.get('baseline'), dict) else {}
    tt = mc.get('take') if isinstance(mc.get('take'), dict) else {}
    rr = tt.get('replay') if isinstance(tt.get('replay'), dict) else {}
    rel = mc.get('release') if isinstance(mc.get('release'), dict) else {}
    rt = mc.get('retake') if isinstance(mc.get('retake'), dict) else {}
    dc = mc.get('disconnect') if isinstance(mc.get('disconnect'), dict) else {}
    lines.append('  viewer.multiControl=' + json.dumps({
        'baselineEpoch': (bb.get('host') or {}).get('epoch'),
        'label': bb.get('label'),
        'takeEpoch': tt.get('epochAfter'),
        'takeGestureBeforeAfter': [tt.get('gestureActiveBefore'), tt.get('gestureActiveAfter')],
        'replayFrames': len(rr.get('frames') or []),
        'droppedBeforeAfter': [rr.get('droppedBefore'), rr.get('droppedAfter')],
        'replayTapBeforeAfter': [rr.get('probeTapBefore'), rr.get('probeTapAfter')],
        'replayDragBeforeAfter': [rr.get('probeDragBefore'), rr.get('probeDragAfter')],
        'newHolderTaps': [((mc.get('newHolderTap') if isinstance(mc.get('newHolderTap'), dict) else {}) or {}).get('beforeTapCount'),
                          ((mc.get('newHolderTap') if isinstance(mc.get('newHolderTap'), dict) else {}) or {}).get('afterTapCount')],
        'releaseEpoch': rel.get('epochAfter'),
        'retakeEpoch': rt.get('epochAfter'),
        'disconnectEpoch': dc.get('epochAfter'),
        'connectSessionsAfterClose': dc.get('connectedSessions'),
    }, separators=(',', ':')))
if missing_viewer or viewer_errors:
    lines.append(f'  viewer.aborted: missing={",".join(missing_viewer)} errors={json.dumps(viewer_errors)[:700]}')
for name in ['viewer-approval-approve.png', 'viewer-approved.png', 'viewer-persistent.png',
             'viewer-multisession.png', 'viewer-input-probe.png', 'viewer-rotation-landscape.png',
             'viewer-rotation-portrait.png', 'viewer-rotation-hostapp-landscape.png',
             'viewer-rotation-hostapp-portrait.png', 'viewer-rotation-rapid.png',
             'viewer-approval-denied.png', 'viewer-denied.png']:
    shot = os.path.join(art, 'viewer', name)
    check(f'viewer.screenshot_{name}', os.path.isfile(shot) and os.path.getsize(shot) > 5000,
          f"{os.path.getsize(shot) if os.path.isfile(shot) else 0} bytes")
check('artifacts.emulator_screenshot', os.path.isfile(os.path.join(art, 'emulator-screen.png')) and os.path.getsize(os.path.join(art, 'emulator-screen.png')) > 5000)
check('artifacts.logcat', os.path.isfile(os.path.join(art, 'logcat.txt')) and os.path.getsize(os.path.join(art, 'logcat.txt')) > 1000)
check('artifacts.dumpsys_notification', os.path.isfile(os.path.join(art, 'dumpsys-notification.txt')) and os.path.getsize(os.path.join(art, 'dumpsys-notification.txt')) > 200)
check('artifacts.tls_store_exists', 'identity.json' in open(os.path.join(art, 'app-files.txt'), encoding='utf-8', errors='replace').read() if os.path.isfile(os.path.join(art, 'app-files.txt')) else False)

lines.append('')
lines.append('P1 evidence:')
for section in ['approvalUiApprove', 'approvalUiDeny', 'notificationApprove', 'approve',
                'persistentReload', 'multiSession', 'remoteInputSetup', 'inputProbe',
                'rotation', 'devicesUi', 'revoke', 'deny', 'tlsRestart', 'settingsUi', 'h264']:
    ev = (res.get('evidence') or {}).get(section) if isinstance(res, dict) else None
    if ev is not None:
        lines.append(f'  {section}={json.dumps(ev)}')
lines.append(f"  hostKey(first)={((res.get('evidence') or {}).get('tlsRestart') or {}).get('firstHostKey')}")
lines.append(f"  hostKey(second)={((res.get('evidence') or {}).get('tlsRestart') or {}).get('secondHostKey')}")
lines.append(f'  final.consentRequests={final_stats.get("consentRequests")} projectionStops={final_stats.get("projectionStops")} captureActive={final_stats.get("captureActive")}')
lines.append('')
lines.append(f'OVERALL: {"PASS" if ok else "FAIL"}')
text = '\n'.join(lines) + '\n'
open(os.path.join(art, 'summary.txt'), 'w', encoding='utf-8').write(text)
print(text)
sys.exit(0 if ok else 1)
PY
SUMMARY_RC=$?
if [ "$SUMMARY_RC" -ne 0 ]; then FAIL=1; fi

say "artifacts:"
find "$ART" -maxdepth 2 -type f -printf '%10s  %p\n' 2>/dev/null | sort -k2 || ls -lR "$ART"
if [ "$FAIL" -ne 0 ]; then
  echo "RUN_EMULATOR_TESTS_P1 result=FAIL"
  exit 1
fi
echo "RUN_EMULATOR_TESTS_P1 result=OK"
