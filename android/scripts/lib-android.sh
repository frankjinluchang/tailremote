# shellcheck shell=bash
# Shared helpers for the Android P0 build scripts. Source this file; do not execute it.

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    echo "ERROR: no sha256 tool (sha256sum/shasum/openssl) found" >&2
    return 1
  fi
}

# Resolve an Android SDK build-tool (for example apksigner, zipalign, aapt2):
# PATH first, then the newest build-tools version under ANDROID_HOME,
# ANDROID_SDK_ROOT, or the runner's default SDK path.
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
    done < <(find "$sdk/build-tools" -mindepth 1 -maxdepth 1 -xtype d 2>/dev/null | sort -Vr)
  done
  return 1
}

# Resolve the Android NDK (honors ANDROID_NDK_HOME/ROOT/NDK, else the runner's default SDK path).
find_android_ndk() {
  local cand d sdk ndk=""
  for cand in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" "${ANDROID_NDK:-}"; do
    if [ -n "$cand" ] && [ -f "$cand/build/cmake/android.toolchain.cmake" ]; then
      ndk="$cand"
      break
    fi
  done
  if [ -z "$ndk" ]; then
    sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
    if [ -n "$sdk" ]; then
      if [ -f "$sdk/ndk/27.3.13750724/build/cmake/android.toolchain.cmake" ]; then
        ndk="$sdk/ndk/27.3.13750724"
      else
        for d in "$sdk"/ndk/*; do
          if [ -f "$d/build/cmake/android.toolchain.cmake" ]; then
            ndk="$d"
          fi
        done
      fi
    fi
  fi
  if [ -z "$ndk" ]; then
    echo "ERROR: Android NDK not found (set ANDROID_NDK_HOME or ANDROID_HOME/ndk/27.3.13750724)" >&2
    return 1
  fi
  printf '%s\n' "$ndk"
}

# Resolve cmake: the Android SDK's pinned 3.31.5 first (same version Gradle uses),
# then any SDK cmake, then PATH.
find_android_cmake() {
  local sdk d
  sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  if [ -n "$sdk" ]; then
    if [ -x "$sdk/cmake/3.31.5/bin/cmake" ]; then
      printf '%s\n' "$sdk/cmake/3.31.5/bin/cmake"
      return 0
    fi
    for d in "$sdk"/cmake/*/bin/cmake; do
      if [ -x "$d" ]; then
        printf '%s\n' "$d"
        return 0
      fi
    done
  fi
  if command -v cmake >/dev/null 2>&1; then
    command -v cmake
    return 0
  fi
  echo "ERROR: cmake not found (install cmake or the Android SDK CMake package)" >&2
  return 1
}
