#!/usr/bin/env bash
# Runs inside the GitHub Actions emulator step (after the emulator has booted).
#
#   1. pushes and runs the portable tailrtc C tests (built for x86_64) on the emulator
#   2. installs the debug host APK
#   3. starts the UDP relay harness + the P0 instrumentation (consent, capture, HTTPS, tailrtc)
#   4. starts headless Chrome on the runner and drives the real web viewer through CDP
#      (round 1: approve + stream; round 2: reload/reconnect without re-consent)
#   5. collects results, screenshots, logcat and computes a pass/fail summary
#
# Artifacts: artifacts/android-p0/. Exit code 1 if any native test or E2E assertion fails.
set -u -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
if [ -n "${GITHUB_WORKSPACE:-}" ] && [ -d "$GITHUB_WORKSPACE" ]; then
  cd "$GITHUB_WORKSPACE"
fi

ART="${ANDROID_P0_ARTIFACTS:-$REPO_ROOT/artifacts/android-p0}"
BUILD_DIR="${ANDROID_P0_BUILD_DIR:-$REPO_ROOT/artifacts/build}"
mkdir -p "$ART/native" "$ART/viewer"

ADB=(adb)
if [ -n "${ANDROID_SERIAL:-}" ]; then
  ADB=(adb -s "$ANDROID_SERIAL")
fi

FAIL=0
INSTR_PID=""
CHROME_PID=""
RELAY_PID=""
RELAY_PID2=""
LOG_PID=""
FORWARD_SET=0
DEVICE_TESTS="/data/local/tmp/trtests"

say() { echo "[run-emulator-tests $(date -u +%H:%M:%S)] $*"; }
fail_step() { echo "STEP FAILED: $*" >&2; FAIL=1; }

cleanup() {
  set +e
  if [ "$FORWARD_SET" = "1" ]; then "${ADB[@]}" forward --remove tcp:17444 >/dev/null 2>&1; fi
  for pid in "$CHROME_PID" "$RELAY_PID" "$RELAY_PID2" "$LOG_PID" "$INSTR_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null
      sleep 1
      kill -9 "$pid" 2>/dev/null
    fi
  done
}
trap cleanup EXIT

APK="${ANDROID_P0_APK:-}"
if [ -z "$APK" ]; then
  APK="$(find "$BUILD_DIR" -name 'app-debug.apk' 2>/dev/null | head -1)"
fi
NATIVE_DIR="${ANDROID_P0_NATIVE_DIR:-}"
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

# ---------------------------------------------------------------- native tests on device
NATIVE_PASS=0
NATIVE_FAIL=0
NATIVE_RETRIED=0
# Maximum number of retries after the first failed attempt (2 retries = 3 attempts total).
MAX_NATIVE_RETRIES=2
# Retry policy: under emulator load a tailrtc timing assertion can abort a binary (SIGABRT,
# exit 134). Each test gets at most TWO retries (three attempts), and only when the failed
# attempt has a TR_EXIT marker of 134; timeouts (host_rc 124) and every other exit are final.
# A pass after one or two retries counts as a pass but is recorded in native-summary.txt and
# the summary artifacts (NATIVE_RETRIED counts tests that passed on retry, not attempts).
if [ -z "$NATIVE_DIR" ] || [ ! -d "$NATIVE_DIR" ]; then
  fail_step "native test binaries not found under $BUILD_DIR"
  echo "native-summary: MISSING" > "$ART/native-summary.txt"
else
  say "pushing native tests from $NATIVE_DIR"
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
      timeout 240 "${ADB[@]}" shell "$DEVICE_TESTS/$t; echo TR_EXIT:\$?" > "$log" 2>&1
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
# P0 autoApprove now persists a trusted device; clear app data so repeated local runs
# start from a fresh store and do not accumulate toward the 64-device cap.
"${ADB[@]}" shell pm clear dev.tailremote.host >/dev/null 2>&1 || true
# System-playback capture needs RECORD_AUDIO (microphone is never captured). Grant it
# after pm clear, which resets runtime grants. The P0 harness bypasses the product
# permission dialog by calling beginSharing() directly.
"${ADB[@]}" shell pm grant dev.tailremote.host android.permission.RECORD_AUDIO >/dev/null 2>&1 || true
"${ADB[@]}" shell svc power stayon true >/dev/null 2>&1 || true
"${ADB[@]}" shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
"${ADB[@]}" shell wm dismiss-keyguard >/dev/null 2>&1 || true
"${ADB[@]}" logcat -c >/dev/null 2>&1 || true

# Background logcat capture so STAGE lines survive a buffer wrap.
"${ADB[@]}" logcat -v threadtime -s TailRemote:* > "$ART/p0-logcat.txt" 2>&1 &
LOG_PID=$!

say "starting UDP relays (slot 0: 19556/19557, slot 1: 19656/19657)"
node "$REPO_ROOT/tests/android/udp-relay.mjs" 19556 19557 5000 > "$ART/relay.log" 2>&1 &
RELAY_PID=$!
# P1b multi-session support: a second relay pair for relay slot 1 (ports +100) so a
# lingering old session plus a new session never point the browser at an unbound port.
node "$REPO_ROOT/tests/android/udp-relay.mjs" 19656 19657 5000 > "$ART/relay2.log" 2>&1 &
RELAY_PID2=$!
sleep 1

say "starting instrumentation"
timeout 480 "${ADB[@]}" shell am instrument -w -r \
  -e p0AutoApprove true \
  -e p0RelayGuest 19556 \
  -e p0RelayBrowser 19557 \
  -e p0RelaySlots 2 \
  -e p0Port 7444 \
  -e p0ExpectSessions 2 \
  -e p0TimeoutSec 240 \
  -e p0MaxEdge 1280 \
  -e p0Fps 30 \
  -e p0Bitrate 4000000 \
  -e p0AudioTone 440 \
  dev.tailremote.host/dev.tailremote.host.P0Instrumentation > "$ART/instrument.log" 2>&1 &
INSTR_PID=$!

"${ADB[@]}" forward tcp:17444 tcp:7444 > "$ART/adb-forward.log" 2>&1
FORWARD_SET=1

# Wait for the HTTPS server to answer 401 on /api/status (unauthenticated).
HTTP_CODE=""
for i in $(seq 1 150); do
  HTTP_CODE="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 3 https://127.0.0.1:17444/api/status 2>/dev/null || true)"
  if [ "$HTTP_CODE" = "401" ]; then break; fi
  if [ $((i % 10)) -eq 0 ]; then say "waiting for HTTPS (status=${HTTP_CODE:-none})"; fi
  if ! kill -0 "$INSTR_PID" 2>/dev/null; then say "instrumentation exited before HTTPS was ready"; break; fi
  sleep 1
done
if [ "$HTTP_CODE" != "401" ]; then
  fail_step "HTTPS server did not return 401 on /api/status (last=${HTTP_CODE:-none})"
  "${ADB[@]}" logcat -d > "$ART/logcat-https-failure.txt" 2>&1 || true
  cp "$ART/p0-logcat.txt" "$ART/p0-logcat-https-failure.txt" 2>/dev/null || true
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
      --remote-debugging-port=9222 --remote-allow-origins='*' \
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
    # The DevTools endpoint can come up slowly on a loaded runner (a P1 run reached it
    # just after the old 20s cutoff); wait up to CHROME_CDP_WAIT_SECONDS (default 60)
    # in 0.5s polls and report the actual wait on failure.
    CDP_WAIT_SECONDS="${CHROME_CDP_WAIT_SECONDS:-60}"
    case "$CDP_WAIT_SECONDS" in ''|*[!0-9]*) CDP_WAIT_SECONDS=60 ;; esac
    CDP_WAIT_SECONDS=$((10#$CDP_WAIT_SECONDS))
    CDP_WAIT_STARTED=$SECONDS
    CDP_WAIT_DEADLINE=$((SECONDS + CDP_WAIT_SECONDS))
    say "waiting for Chrome DevTools endpoint (up to ${CDP_WAIT_SECONDS}s; see $ART/chrome.log)"
    while [ "$SECONDS" -lt "$CDP_WAIT_DEADLINE" ]; do
      if curl -s --max-time 2 http://127.0.0.1:9222/json/version >/dev/null 2>&1; then break; fi
      sleep 0.5
    done
    if ! curl -s --max-time 2 http://127.0.0.1:9222/json/version > "$ART/chrome-version.json" 2>&1; then
      fail_step "Chrome DevTools endpoint did not come up after $((SECONDS - CDP_WAIT_STARTED))s (wait budget ${CDP_WAIT_SECONDS}s; Chrome log: $ART/chrome.log)"
    else
      say "Chrome CDP up: $(head -c 200 "$ART/chrome-version.json")"
      say "running viewer E2E"
      node "$REPO_ROOT/tests/android/viewer-e2e.mjs" \
        --cdp 9222 \
        --url https://127.0.0.1:17444/ \
        --out "$ART/viewer" \
        --debug-url https://127.0.0.1:17444/p0/debug > "$ART/viewer-e2e.log" 2>&1
      VIEWER_RC=$?
      tail -40 "$ART/viewer-e2e.log" | sed 's/^/[viewer-e2e] /'
      say "viewer-e2e exit=$VIEWER_RC"
      if [ "$VIEWER_RC" -ne 0 ]; then fail_step "viewer E2E failed (exit $VIEWER_RC)"; fi
    fi
  fi
fi

# ---------------------------------------------------------------- collect device-side results
say "waiting for p0-results.json from instrumentation"
GOT_RESULTS=0
# The flow writes results on success, or when its p0TimeoutSec budget (240 s) expires
# after the HTTPS server is ready; wait past that deadline so failure-path results
# (with lastError/failure) are collected even if the viewer exited early.
for i in $(seq 1 270); do
  TMP_RES="$ART/p0-results.json.tmp"
  if "${ADB[@]}" exec-out run-as dev.tailremote.host cat files/p0-results.json > "$TMP_RES" 2>/dev/null; then
    if grep -q '"resultsWritten":true' "$TMP_RES" 2>/dev/null; then
      mv "$TMP_RES" "$ART/p0-results.json"
      GOT_RESULTS=1
      break
    fi
  fi
  rm -f "$TMP_RES"
  if ! kill -0 "$INSTR_PID" 2>/dev/null; then
    # One last try after exit (file should be complete).
    if "${ADB[@]}" exec-out run-as dev.tailremote.host cat files/p0-results.json > "$ART/p0-results.json" 2>/dev/null; then
      GOT_RESULTS=1
    fi
    break
  fi
  sleep 1
done

# The instrumentation lingers ~45 s after writing results, so capture now.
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

# The poll can expire just before a failure-path result is written; retry run-as now that
# the instrumentation has finished, then fall back to the app's external files dir.
if [ "$GOT_RESULTS" != "1" ]; then
  if "${ADB[@]}" exec-out run-as dev.tailremote.host cat files/p0-results.json > "$ART/p0-results.json" 2>/dev/null && [ -s "$ART/p0-results.json" ]; then
    GOT_RESULTS=1
  fi
fi
if [ "$GOT_RESULTS" != "1" ]; then
  "${ADB[@]}" exec-out cat /sdcard/Android/data/dev.tailremote.host/files/p0-results.json > "$ART/p0-results.json" 2>/dev/null || true
  if [ -s "$ART/p0-results.json" ]; then GOT_RESULTS=1; fi
fi
if [ "$GOT_RESULTS" != "1" ]; then
  fail_step "p0-results.json was not produced"
fi

say "collecting logcat and service state"
"${ADB[@]}" logcat -d -v threadtime > "$ART/logcat.txt" 2>&1 || true
"${ADB[@]}" shell dumpsys activity services dev.tailremote.host > "$ART/dumpsys-services.txt" 2>&1 || true
"${ADB[@]}" shell dumpsys media_projection > "$ART/dumpsys-media-projection.txt" 2>&1 || true
"${ADB[@]}" shell run-as dev.tailremote.host ls -l files > "$ART/app-files.txt" 2>&1 || true
if "${ADB[@]}" exec-out run-as dev.tailremote.host cat files/p0-consent-failure.txt > "$ART/p0-consent-failure.txt" 2>/dev/null; then
  say "consent UI dump captured ($(wc -c < "$ART/p0-consent-failure.txt") bytes)"
else
  rm -f "$ART/p0-consent-failure.txt"
fi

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
res = load('p0-results.json')
view = load('viewer/viewer-result.json')
lines = []
ok = True
def check(name, cond, detail=""):
    global ok
    lines.append(f"{'PASS' if cond else 'FAIL'} {name}{(' :: ' + str(detail)) if detail else ''}")
    if not cond:
        ok = False

# Native tests
check('native.tests_all_passed', nfail == 0 and npass > 0, f"pass={npass} fail={nfail} retried={nretried}")
try:
    for line in open(os.path.join(art, 'native-summary.txt'), encoding='utf-8'):
        line = line.strip()
        if line.startswith('test_'):
            lines.append('  native ' + line)
except Exception:
    pass
if nretried:
    lines.append(f'  native retries: {nretried} test(s) passed on retry (exit 134 timing abort; see native-summary.txt)')

# Device-side result
stats = res.get('stats', {}) if isinstance(res, dict) else {}
check('device.results_present', isinstance(res, dict) and '_load_error' not in res, res.get('_load_error', '') if isinstance(res, dict) else 'missing')
check('device.instrument_ok', res.get('ok') is True, res.get('failure', ''))
for k, v in (res.get('assertions') or {}).items():
    check(f'device.{k}', v is True)
check('device.consent_requests_once', stats.get('consentRequests') == 1, stats.get('consentRequests'))
check('device.projection_starts', (stats.get('projectionStarts') or 0) >= 1, stats.get('projectionStarts'))
check('device.no_unexpected_projection_stop', stats.get('projectionStops') == 0, stats.get('projectionStops'))
check('device.offers', (stats.get('offerCount') or 0) >= 2, stats.get('offerCount'))
check('device.streaming_sessions', (stats.get('streamingSessionIds') or []) and len(stats.get('streamingSessionIds') or []) >= 2, stats.get('streamingSessionIds'))
check('device.distinct_session_ids', len(set(stats.get('streamingSessionIds') or [])) >= 2)
check('device.capture_still_active', stats.get('captureActive') is True)
check('device.keyframes_sent', (stats.get('keyframesSent') or 0) > 0, stats.get('keyframesSent'))
check('device.first_keyframe_recorded', stats.get('firstKeyframeNalTypes') not in (None, ''), stats.get('firstKeyframeNalTypes'))
check('device.sdp_profile_recorded', bool(stats.get('answerProfileLevelId') or stats.get('sdpProfileLevelId')), stats.get('answerProfileLevelId') or stats.get('sdpProfileLevelId'))
check('device.sps_recorded', stats.get('spsLevelIdc', -1) != -1 or stats.get('firstKeyframeInBandSpsPps') is True, f"inband={stats.get('firstKeyframeInBandSpsPps')} sps={stats.get('spsProfileIdc')}/{stats.get('spsConstraint')}/{stats.get('spsLevelIdc')}")
rtc_stats = res.get('rtcStats', '') if isinstance(res, dict) else ''
check('device.audio_permission', stats.get('audioPermissionGranted') is True, stats.get('audioPermissionGranted'))
check('device.audio_capture_active', stats.get('audioCaptureActive') is True, stats.get('audioCaptureActive'))
check('device.audio_negotiated', (stats.get('audioNegotiatedSessions') or 0) >= 1, stats.get('audioNegotiatedSessions'))
check('device.audio_pcm_frames', (stats.get('audioPcmFrames') or 0) > 0, stats.get('audioPcmFrames'))
check('device.audio_packets_encoded', (stats.get('audioPacketsEncoded') or 0) > 0, stats.get('audioPacketsEncoded'))
check('device.audio_packets_sent', (stats.get('audioSessionPacketsSent') or 0) > 0, stats.get('audioSessionPacketsSent'))
check('device.rtc_audio_enabled', re.search(r'(?:^|;)audio_enabled=1(?:;|$)', rtc_stats) is not None, rtc_stats)
check('device.rtc_audio_packets', re.search(r'(?:^|;)audio_pkts=[1-9][0-9]*(?:;|$)', rtc_stats) is not None, rtc_stats)

# Viewer-side result
vassert = view.get('assertions', {}) if isinstance(view, dict) else {}
check('viewer.result_present', isinstance(view, dict) and '_load_error' not in view and bool(vassert), view.get('_load_error', '') if isinstance(view, dict) else 'missing')
for k, v in vassert.items():
    check(f'viewer.{k}', v is True)
for i, name in [('round1', 'viewer-round1.png'), ('round2', 'viewer-round2.png')]:
    shot = os.path.join(art, 'viewer', name)
    check(f'viewer.screenshot_{i}', os.path.isfile(shot) and os.path.getsize(shot) > 5000, f"{os.path.getsize(shot) if os.path.isfile(shot) else 0} bytes")
check('artifacts.emulator_screenshot', os.path.isfile(os.path.join(art, 'emulator-screen.png')) and os.path.getsize(os.path.join(art, 'emulator-screen.png')) > 5000)
check('artifacts.logcat', os.path.isfile(os.path.join(art, 'logcat.txt')) and os.path.getsize(os.path.join(art, 'logcat.txt')) > 1000)

lines.append('')
lines.append('H.264/CSD findings:')
for k in ['encoderName', 'encoderProfiles', 'chosenProfile', 'chosenLevel', 'csdSummary', 'firstKeyframeNalTypes', 'firstKeyframeInBandSpsPps', 'spsProfileIdc', 'spsConstraint', 'spsLevelIdc', 'answerProfileLevelId', 'sdpProfileLevelId', 'framesSent', 'keyframesSent']:
    lines.append(f'  {k}={stats.get(k)}')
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
  echo "RUN_EMULATOR_TESTS result=FAIL"
  exit 1
fi
echo "RUN_EMULATOR_TESTS result=OK"
