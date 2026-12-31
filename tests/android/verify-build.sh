#!/usr/bin/env bash
# Verify the debug APK produced by android/ and collect build evidence.
#
# Checks:
#   - both ABIs (arm64-v8a, x86_64) ship libtailremote_host.so
#   - the existing web viewer is packaged as assets (index.html, app.js, i18n)
#   - every PT_LOAD segment and the GNU_RELRO end are 16 KB page compatible
#     (NDK r27 with -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384)
# Writes artifacts/build/{app-debug.apk,apk-list.txt,readelf-<abi>.txt,build-info.txt}.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=../../android/scripts/lib-android.sh
. "$REPO_ROOT/android/scripts/lib-android.sh"

ART="${1:-$REPO_ROOT/artifacts/build}"
APK="$REPO_ROOT/android/app/build/outputs/apk/debug/app-debug.apk"
if [ ! -f "$APK" ]; then
  echo "ERROR: debug APK not found at $APK" >&2
  exit 1
fi
mkdir -p "$ART"
cp "$APK" "$ART/app-debug.apk"
unzip -l "$APK" > "$ART/apk-list.txt"

FAIL=0
for required in \
  "lib/arm64-v8a/libtailremote_host.so" \
  "lib/x86_64/libtailremote_host.so" \
  "assets/index.html" \
  "assets/app.js" \
  "assets/style.css" \
  "assets/i18n/de.json" \
  "assets/panel-stream.js"; do
  if grep -qE "[[:space:]]${required}\$" "$ART/apk-list.txt"; then
    echo "apk ok: $required"
  else
    echo "apk MISSING: $required" >&2
    FAIL=1
  fi
done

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
