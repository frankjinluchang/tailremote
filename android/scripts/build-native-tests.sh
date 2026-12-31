#!/usr/bin/env bash
# Cross-compile the existing portable tailrtc C tests for Android and stage the binaries.
#
# Usage: android/scripts/build-native-tests.sh [abi ...]     (default: x86_64)
# Output: android/.cxx/native-tests/<abi>/bin/test_*
#
# The tests are the unmodified upstream tailrtc tests, built through tailrtc's own
# CMakeLists.txt with TAILRTC_BUILD_TESTS=ON. -Wno-error is appended to the targets so
# a newer NDK clang warning cannot fail the build (the upstream build uses -Werror).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$ANDROID_DIR/.." && pwd)"
# shellcheck source=lib-android.sh
. "$SCRIPT_DIR/lib-android.sh"

ABIS=("$@")
if [ "${#ABIS[@]}" -eq 0 ]; then
  ABIS=("x86_64")
fi

NDK="$(find_android_ndk)"
CMAKE="$(find_android_cmake)"
TOOLCHAIN="$NDK/build/cmake/android.toolchain.cmake"
JOBS="$(nproc 2>/dev/null || echo 4)"
PLATFORM="${ANDROID_PLATFORM_LEVEL:-29}"

for ABI in "${ABIS[@]}"; do
  echo "[native-tests] mbedtls for $ABI"
  bash "$SCRIPT_DIR/build-mbedtls-android.sh" "$ABI"
  PREFIX="$ANDROID_DIR/.cxx/mbedtls/install/$ABI"
  BUILD_DIR="$ANDROID_DIR/.cxx/native-tests/$ABI"
  echo "[native-tests] configuring tailrtc tests for $ABI (android-$PLATFORM)"
  rm -rf "$BUILD_DIR"
  "$CMAKE" -S "$ANDROID_DIR/tests-native" -B "$BUILD_DIR" \
    -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
    -DANDROID_ABI="$ABI" \
    -DANDROID_PLATFORM="android-${PLATFORM}" \
    -DCMAKE_BUILD_TYPE=Release \
    -DTAILREMOTE_MBEDTLS_PREFIX="$PREFIX"
  "$CMAKE" --build "$BUILD_DIR" --parallel "$JOBS"
  echo "[native-tests] built for $ABI:"
  ls -l "$BUILD_DIR/bin"
done
