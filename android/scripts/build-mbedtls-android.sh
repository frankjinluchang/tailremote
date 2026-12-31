#!/usr/bin/env bash
# Cross-compile Mbed TLS 3.6.4 with the existing tailrtc minimal config for Android ABIs.
#
# Usage: android/scripts/build-mbedtls-android.sh <abi> [<abi> ...]
# Output: android/.cxx/mbedtls/install/<abi>/{include,lib}
#
# The script is idempotent (stamp files under android/.cxx/mbedtls) and serialized with
# flock so parallel NDK CMake invocations for different ABIs can both call it safely.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$ANDROID_DIR/.." && pwd)"
# shellcheck source=lib-android.sh
. "$SCRIPT_DIR/lib-android.sh"

MBEDTLS_VERSION="3.6.4"
TARBALL="mbedtls-${MBEDTLS_VERSION}.tar.bz2"
URL="https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VERSION}/${TARBALL}"
SHA256="ec35b18a6c593cf98c3e30db8b98ff93e8940a8c4e690e66b41dfc011d678110"
CONFIG_SRC="$REPO_ROOT/tailrtc/third_party/mbedtls_tailrtc_config.h"
PLATFORM="${ANDROID_PLATFORM_LEVEL:-29}"
CACHE_DIR="${TAILREMOTE_MBEDTLS_CACHE:-$ANDROID_DIR/.cxx/mbedtls}"
DL_DIR="$CACHE_DIR/download"
SRC_PARENT="$CACHE_DIR/src"
SRC_DIR="$SRC_PARENT/mbedtls-${MBEDTLS_VERSION}"
BUILD_ROOT="$CACHE_DIR/build"

if [ "$#" -lt 1 ]; then
  echo "usage: $(basename "$0") <abi> [<abi> ...]" >&2
  exit 2
fi
if [ ! -f "$CONFIG_SRC" ]; then
  echo "ERROR: missing tailrtc Mbed TLS config: $CONFIG_SRC" >&2
  exit 1
fi

NDK="$(find_android_ndk)"
CMAKE="$(find_android_cmake)"
TOOLCHAIN="$NDK/build/cmake/android.toolchain.cmake"
JOBS="$(nproc 2>/dev/null || echo 4)"

mkdir -p "$CACHE_DIR"
exec 9>"$CACHE_DIR/.lock"
if command -v flock >/dev/null 2>&1; then
  flock 9
fi

CONFIG_SHA="$(sha256_of "$CONFIG_SRC")"
SRC_MARKER="$SRC_PARENT/.extracted"
EXPECT_SRC_STAMP="${MBEDTLS_VERSION}:${SHA256}:${CONFIG_SHA}"
SRC_STAMP=""
if [ -f "$SRC_MARKER" ]; then
  SRC_STAMP="$(cat "$SRC_MARKER" 2>/dev/null || true)"
fi

if [ "$SRC_STAMP" != "$EXPECT_SRC_STAMP" ] || [ ! -f "$SRC_DIR/include/mbedtls/build_info.h" ]; then
  rm -rf "$SRC_PARENT" "$BUILD_ROOT"
  mkdir -p "$SRC_PARENT" "$DL_DIR"
  if [ ! -f "$DL_DIR/$TARBALL" ] || [ "$(sha256_of "$DL_DIR/$TARBALL")" != "$SHA256" ]; then
    echo "[mbedtls] downloading $URL"
    curl -fL --retry 3 --retry-delay 2 -o "$DL_DIR/$TARBALL.part" "$URL"
    if [ "$(sha256_of "$DL_DIR/$TARBALL.part")" != "$SHA256" ]; then
      echo "ERROR: Mbed TLS tarball sha256 mismatch" >&2
      exit 1
    fi
    mv "$DL_DIR/$TARBALL.part" "$DL_DIR/$TARBALL"
  fi
  echo "[mbedtls] extracting $TARBALL"
  tar -xjf "$DL_DIR/$TARBALL" -C "$SRC_PARENT"
  cp "$CONFIG_SRC" "$SRC_DIR/include/mbedtls/mbedtls_config.h"
  printf '%s' "$EXPECT_SRC_STAMP" > "$SRC_MARKER"
fi

for ABI in "$@"; do
  INSTALL_DIR="$CACHE_DIR/install/$ABI"
  BUILD_DIR="$BUILD_ROOT/$ABI"
  STAMP="$INSTALL_DIR/.stamp"
  EXPECT_STAMP="${EXPECT_SRC_STAMP}:${ABI}:android-${PLATFORM}:${CONFIG_SHA}"
  STAMP_OK="no"
  if [ -f "$STAMP" ] && [ "$(cat "$STAMP" 2>/dev/null || true)" = "$EXPECT_STAMP" ]; then
    STAMP_OK="yes"
  fi
  if [ "$STAMP_OK" = "yes" ] \
     && [ -f "$INSTALL_DIR/include/mbedtls/build_info.h" ] \
     && [ -f "$INSTALL_DIR/lib/libmbedtls.a" ] \
     && [ -f "$INSTALL_DIR/lib/libmbedx509.a" ] \
     && [ -f "$INSTALL_DIR/lib/libmbedcrypto.a" ]; then
    echo "[mbedtls] $ABI up to date at $INSTALL_DIR"
    continue
  fi

  echo "[mbedtls] building for $ABI (android-$PLATFORM) with NDK $NDK"
  rm -rf "$BUILD_DIR" "$INSTALL_DIR"
  mkdir -p "$BUILD_DIR"
  "$CMAKE" -S "$SRC_DIR" -B "$BUILD_DIR" \
    -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
    -DANDROID_ABI="$ABI" \
    -DANDROID_PLATFORM="android-${PLATFORM}" \
    -DCMAKE_BUILD_TYPE=MinSizeRel \
    -DCMAKE_INSTALL_PREFIX="$INSTALL_DIR" \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_INCLUDEDIR=include \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DCMAKE_C_FLAGS="-Oz -ffunction-sections -fdata-sections -fno-unwind-tables -fno-asynchronous-unwind-tables -fvisibility=hidden -DNDEBUG" \
    -DMBEDTLS_CONFIG_FILE="$SRC_DIR/include/mbedtls/mbedtls_config.h" \
    -DENABLE_TESTING=OFF \
    -DENABLE_PROGRAMS=OFF \
    -DUSE_STATIC_MBEDTLS_LIBRARY=ON \
    -DUSE_SHARED_MBEDTLS_LIBRARY=OFF \
    -DMBEDTLS_FATAL_WARNINGS=OFF
  "$CMAKE" --build "$BUILD_DIR" --parallel "$JOBS"
  "$CMAKE" --install "$BUILD_DIR" >/dev/null
  # The installed config header must match the compiled configuration.
  cp "$CONFIG_SRC" "$INSTALL_DIR/include/mbedtls/mbedtls_config.h"
  rm -rf "$BUILD_DIR"
  printf '%s' "$EXPECT_STAMP" > "$STAMP"
  echo "[mbedtls] installed $ABI -> $INSTALL_DIR"
  ls -l "$INSTALL_DIR/lib"
done
