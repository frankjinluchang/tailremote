#!/usr/bin/env bash
# Verify an APK produced by android/ and collect build evidence.
#
# Usage: bash tests/android/verify-build.sh [artifact-dir] [debug|release] [apk-path]
#   `debug` is the default; `release` selects the unsigned release APK.
# Optional environment for release verification:
#   EXPECT_VERSION_NAME, EXPECT_VERSION_CODE, EXPECT_UNSIGNED=true
#
# Checks:
#   - the manifest and classes are packaged
#   - both ABIs (arm64-v8a, x86_64) ship libtailremote_host.so
#   - the existing web viewer is packaged as assets (including all locale packs)
#   - every PT_LOAD segment and the GNU_RELRO end are 16 KB page compatible
#     (NDK r27 with -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384)
#   - optional expected package/version metadata and unsigned status
# Writes <artifact-dir>/{<apk basename>,apk-list.txt,readelf-<abi>.txt,build-info.txt};
# version and signature checks also write badging.txt and apksigner.txt.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=../../android/scripts/lib-android.sh
. "$REPO_ROOT/android/scripts/lib-android.sh"

find_android_build_tool() {
  local tool="$1" sdk d
  if command -v "$tool" >/dev/null 2>&1; then
    command -v "$tool"
    return 0
  fi
  for sdk in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "/usr/local/lib/android/sdk"; do
    [ -n "$sdk" ] || continue
    [ -d "$sdk/build-tools" ] || continue
    while IFS= read -r d; do
      if [ -x "$d/$tool" ]; then
        printf '%s\n' "$d/$tool"
        return 0
      fi
    done < <(find "$sdk/build-tools" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -Vr)
  done
  return 1
}

ART="${1:-$REPO_ROOT/artifacts/build}"
BUILD_TYPE="${2:-debug}"
APK="${3:-}"
case "$BUILD_TYPE" in
  debug)
    [ -n "$APK" ] || APK="$REPO_ROOT/android/app/build/outputs/apk/debug/app-debug.apk"
    ;;
  release)
    [ -n "$APK" ] || APK="$REPO_ROOT/android/app/build/outputs/apk/release/app-release-unsigned.apk"
    ;;
  *)
    echo "ERROR: unknown build type '$BUILD_TYPE' (expected debug or release)" >&2
    exit 1
    ;;
esac
if [ ! -f "$APK" ]; then
  echo "ERROR: ${BUILD_TYPE} APK not found at $APK" >&2
  exit 1
fi
APK_NAME="$(basename "$APK")"
mkdir -p "$ART"
cp "$APK" "$ART/$APK_NAME"
unzip -l "$APK" > "$ART/apk-list.txt"

FAIL=0
for required in \
  "AndroidManifest.xml" \
  "classes.dex" \
  "lib/arm64-v8a/libtailremote_host.so" \
  "lib/x86_64/libtailremote_host.so" \
  "assets/index.html" \
  "assets/app.js" \
  "assets/style.css" \
  "assets/i18n.js" \
  "assets/panels.js" \
  "assets/panel-stream.js" \
  "assets/i18n/de.json" \
  "assets/i18n/es.json" \
  "assets/i18n/fr.json" \
  "assets/i18n/ja.json" \
  "assets/i18n/ko.json" \
  "assets/i18n/pt.json" \
  "assets/i18n/zh-Hans.json" \
  "assets/i18n/zh-Hant.json"; do
  if grep -qE "[[:space:]]${required}\$" "$ART/apk-list.txt"; then
    echo "apk ok: $required"
  else
    echo "apk MISSING: $required" >&2
    FAIL=1
  fi
done

EXPECT_VERSION_NAME="${EXPECT_VERSION_NAME:-}"
EXPECT_VERSION_CODE="${EXPECT_VERSION_CODE:-}"
EXPECT_UNSIGNED="${EXPECT_UNSIGNED:-false}"

if [ -n "$EXPECT_VERSION_NAME" ] || [ -n "$EXPECT_VERSION_CODE" ]; then
  AAPT="$(find_android_build_tool aapt || true)"
  if [ -z "$AAPT" ]; then
    AAPT="$(find_android_build_tool aapt2 || true)"
  fi
  if [ -z "$AAPT" ]; then
    echo "ERROR: no Android SDK aapt/aapt2 available for version verification" >&2
    exit 1
  fi
  echo "using aapt: $AAPT"
  "$AAPT" dump badging "$APK" > "$ART/badging.txt" 2> "$ART/badging.stderr"
  if python3 - "$ART/badging.txt" "$EXPECT_VERSION_NAME" "$EXPECT_VERSION_CODE" <<'PY'
import re
import sys

path, expected_name, expected_code = sys.argv[1:4]
lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
package_line = next((line for line in lines if line.startswith("package: ")), "")
match = re.match(
    r"package: name='([^']+)' versionCode='([^']+)' versionName='([^']+)'",
    package_line,
)
if not match:
    print(f"apk FAIL: could not parse package/version from badging: {package_line!r}")
    sys.exit(1)
name, version_code, version_name = match.groups()
print(f"apk package={name} versionCode={version_code} versionName={version_name}")
if name != "dev.tailremote.host":
    print("apk FAIL: expected package dev.tailremote.host")
    sys.exit(1)
if expected_name and version_name != expected_name:
    print(f"apk FAIL: expected versionName {expected_name!r}, got {version_name!r}")
    sys.exit(1)
if expected_code and version_code != expected_code:
    print(f"apk FAIL: expected versionCode {expected_code!r}, got {version_code!r}")
    sys.exit(1)
PY
  then
    echo "apk ok: expected package and version metadata"
  else
    echo "apk FAIL: package/version metadata mismatch" >&2
    FAIL=1
  fi
  if [ -s "$ART/badging.stderr" ]; then
    cat "$ART/badging.stderr" >&2
  fi
fi

if [ "$EXPECT_UNSIGNED" = "true" ]; then
  APKSIGNER="$(find_android_build_tool apksigner || true)"
  if [ -z "$APKSIGNER" ]; then
    echo "ERROR: no Android SDK apksigner available for unsigned verification" >&2
    exit 1
  fi
  echo "using apksigner: $APKSIGNER"
  if "$APKSIGNER" verify --verbose "$APK" > "$ART/apksigner.txt" 2>&1; then
    echo "apk FAIL: expected an unsigned release APK but apksigner verified a signature" >&2
    FAIL=1
  elif grep -q 'DOES NOT VERIFY' "$ART/apksigner.txt"; then
    echo "apk ok: unsigned (apksigner reports DOES NOT VERIFY)"
  else
    echo "apk FAIL: apksigner could not determine the APK signature status" >&2
    cat "$ART/apksigner.txt" >&2 || true
    FAIL=1
  fi
fi

READELF="$(command -v readelf || true)"
if [ -z "$READELF" ]; then
  NDK="$(find_android_ndk || true)"
  if [ -n "$NDK" ] && [ -x "$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf" ]; then
    READELF="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
  fi
fi
if [ -z "$READELF" ]; then
  echo "ERROR: no readelf or llvm-readelf available for 16 KB alignment check" >&2
  exit 1
fi
echo "using readelf: $READELF"
"$READELF" --version | head -1

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

for ABI in arm64-v8a x86_64; do
  unzip -o -q "$APK" "lib/$ABI/libtailremote_host.so" -d "$TMP"
  SO="$TMP/lib/$ABI/libtailremote_host.so"
  OUT="$ART/readelf-$ABI.txt"
  "$READELF" -lW "$SO" > "$OUT"
  echo "--- $ABI ($(wc -c < "$SO") bytes) ---"
  python3 - "$OUT" "$ABI" <<'PY' || FAIL=1
import re, sys
path, abi = sys.argv[1], sys.argv[2]
lines = open(path, encoding='utf-8', errors='replace').read().splitlines()
loads = []
relro = None
in_phdr = False
for line in lines:
    if line.strip().startswith('Type') and 'Offset' in line:
        in_phdr = True
        continue
    if in_phdr:
        if not line.strip():
            in_phdr = False
            continue
        parts = line.split()
        if len(parts) >= 7 and parts[0] == 'LOAD':
            # Type Offset VirtAddr PhysAddr FileSiz MemSiz Flg Align
            align = int(parts[-1], 16)
            vaddr = int(parts[2], 16)
            memsz = int(parts[5], 16)
            loads.append((align, vaddr, memsz))
        elif len(parts) >= 7 and parts[0] == 'GNU_RELRO':
            # Off VirtAddr PhysAddr FileSiz MemSiz Flg Align
            relro = (int(parts[1], 16), int(parts[2], 16), int(parts[4], 16), int(parts[5], 16))
if not loads:
    print(f"{abi}: FAIL no PT_LOAD segments parsed")
    sys.exit(1)
ok = True
for i, (align, vaddr, memsz) in enumerate(loads):
    good = align >= 0x4000
    print(f"{abi}: LOAD[{i}] vaddr=0x{vaddr:x} memsz=0x{memsz:x} align=0x{align:x} -> {'OK' if good else 'FAIL (< 0x4000)'}")
    if not good:
        ok = False
if relro is not None:
    off, vaddr, filesz, memsz = relro
    end = vaddr + memsz
    good = (end % 0x4000) == 0
    print(f"{abi}: GNU_RELRO vaddr=0x{vaddr:x} memsz=0x{memsz:x} end=0x{end:x} end%0x4000=0x{end % 0x4000:x} -> {'OK' if good else 'FAIL (end not 16 KB aligned)'}")
    if not good:
        ok = False
else:
    print(f"{abi}: GNU_RELRO not present")
sys.exit(0 if ok else 1)
PY
done

{
  echo "repo_head=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "built_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "uname=$(uname -a)"
  echo "java=$(java -version 2>&1 | head -1)"
  echo "ANDROID_HOME=${ANDROID_HOME:-}"
  echo "ANDROID_NDK_HOME=${ANDROID_NDK_HOME:-}"
  echo "apk_sha256=$(sha256_of "$APK")"
  echo "apk_bytes=$(wc -c < "$APK")"
  echo "--- pinned toolchain ---"
  echo "agp=8.13.2 gradle=8.14.3 kotlin=2.2.21 compileSdk=36 targetSdk=36 minSdk=29 ndk=27.3.13750724 cmake=3.31.5"
  echo "--- native libraries ---"
  for ABI in arm64-v8a x86_64; do
    unzip -o -q "$APK" "lib/$ABI/libtailremote_host.so" -d "$TMP"
    echo "$ABI: bytes=$(wc -c < "$TMP/lib/$ABI/libtailremote_host.so") sha256=$(sha256_of "$TMP/lib/$ABI/libtailremote_host.so")"
  done
  echo "--- mbedtls cache ---"
  for ABI in arm64-v8a x86_64; do
    for lib in libmbedtls.a libmbedx509.a libmbedcrypto.a; do
      f="$REPO_ROOT/android/.cxx/mbedtls/install/$ABI/lib/$lib"
      if [ -f "$f" ]; then
        echo "$ABI/$lib: bytes=$(wc -c < "$f") sha256=$(sha256_of "$f")"
      else
        echo "$ABI/$lib: MISSING"
      fi
    done
  done
} > "$ART/build-info.txt"

if [ "$FAIL" -ne 0 ]; then
  echo "VERIFY_BUILD result=FAIL" >&2
  exit 1
fi
echo "VERIFY_BUILD result=OK"
