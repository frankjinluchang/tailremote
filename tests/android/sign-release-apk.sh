#!/usr/bin/env bash
# Sign the unsigned Android release APK with the committed public, non-secret CI key.
#
# The signature is for Android installation and same-key in-place updates only.
# It is not publisher authenticity: the keystore and passwords are public.
#
# Usage:
#   CI_ANDROID_STORE_PASSWORD=tailremote-ci-public \
#   CI_ANDROID_KEY_PASSWORD=tailremote-ci-public \
#   bash tests/android/sign-release-apk.sh \
#     --input android/app/build/outputs/apk/release/app-release-unsigned.apk \
#     --output artifacts/release-android/TailRemote-<version>-android-ci-signed.apk \
#     --keystore android/ci-signing/tailremote-ci-public.p12 \
#     --alias tailremote-ci \
#     --expected-cert-sha256-file android/ci-signing/cert-sha256.txt \
#     [--evidence-dir <dir>]
#
# Steps: zipalign -P 16 -f 4, apksigner sign (v1=false, v2=true, v3=true,
# v4=false so no .idsig), verify (default and --min-sdk-version 24 to assert
# v2+v3), pin the signer certificate SHA-256, and verify zipalign -c -P 16 4.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=../../android/scripts/lib-android.sh
. "$REPO_ROOT/android/scripts/lib-android.sh"

die() {
  echo "sign-release-apk: ERROR: $*" >&2
  exit 1
}

INPUT=""
OUTPUT=""
KEYSTORE=""
ALIAS=""
EXPECTED_CERT_FILE=""
EVIDENCE_DIR=""

while [ $# -gt 0 ]; do
  case "$1" in
    --input)
      [ $# -ge 2 ] || die "--input requires a path"
      INPUT="$2"
      shift 2
      ;;
    --output)
      [ $# -ge 2 ] || die "--output requires a path"
      OUTPUT="$2"
      shift 2
      ;;
    --keystore)
      [ $# -ge 2 ] || die "--keystore requires a path"
      KEYSTORE="$2"
      shift 2
      ;;
    --alias)
      [ $# -ge 2 ] || die "--alias requires a value"
      ALIAS="$2"
      shift 2
      ;;
    --expected-cert-sha256-file)
      [ $# -ge 2 ] || die "--expected-cert-sha256-file requires a path"
      EXPECTED_CERT_FILE="$2"
      shift 2
      ;;
    --evidence-dir)
      [ $# -ge 2 ] || die "--evidence-dir requires a path"
      EVIDENCE_DIR="$2"
      shift 2
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

[ -n "$INPUT" ] || die "--input is required"
[ -n "$OUTPUT" ] || die "--output is required"
[ -n "$KEYSTORE" ] || die "--keystore is required"
[ -n "$ALIAS" ] || die "--alias is required"
[ -n "$EXPECTED_CERT_FILE" ] || die "--expected-cert-sha256-file is required"

[ -f "$INPUT" ] || die "input APK not found: $INPUT"
[ -f "$KEYSTORE" ] || die "keystore not found: $KEYSTORE"
[ -f "$EXPECTED_CERT_FILE" ] || die "certificate pin file not found: $EXPECTED_CERT_FILE"

STORE_PASSWORD="${CI_ANDROID_STORE_PASSWORD:-}"
KEY_PASSWORD="${CI_ANDROID_KEY_PASSWORD:-}"
[ -n "$STORE_PASSWORD" ] || die "CI_ANDROID_STORE_PASSWORD is required (the public CI key password)"
[ -n "$KEY_PASSWORD" ] || die "CI_ANDROID_KEY_PASSWORD is required (the public CI key password)"

APKSIGNER="$(find_android_build_tool apksigner || true)"
[ -n "$APKSIGNER" ] || die "apksigner not found (install Android SDK Build-Tools or set ANDROID_HOME)"
ZIPALIGN="$(find_android_build_tool zipalign || true)"
[ -n "$ZIPALIGN" ] || die "zipalign not found (install Android SDK Build-Tools or set ANDROID_HOME)"
echo "sign-release-apk: using apksigner $APKSIGNER"
echo "sign-release-apk: using zipalign $ZIPALIGN"

EXPECTED_CERT_SHA256="$(tr -d '[:space:]' < "$EXPECTED_CERT_FILE" | tr 'A-F' 'a-f')"
if ! [[ "$EXPECTED_CERT_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
  die "expected certificate pin is not 64 hex characters: $EXPECTED_CERT_FILE"
fi

mkdir -p "$(dirname "$OUTPUT")"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
ALIGNED="$TMP/aligned.apk"
VERIFY_DEFAULT="$TMP/signed-verify.txt"
VERIFY_MIN24="$TMP/signed-verify-minsdk24.txt"
ZIPALIGN_CHECK="$TMP/zipalign-check.txt"

echo "sign-release-apk: aligning with zipalign -P 16 -f 4"
"$ZIPALIGN" -P 16 -f 4 "$INPUT" "$ALIGNED"

echo "sign-release-apk: signing with the public CI key (v2+v3; v1 and v4 disabled)"
"$APKSIGNER" sign \
  --ks "$KEYSTORE" \
  --ks-type PKCS12 \
  --ks-key-alias "$ALIAS" \
  --ks-pass "pass:$STORE_PASSWORD" \
  --key-pass "pass:$KEY_PASSWORD" \
  --v1-signing-enabled false \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --v4-signing-enabled false \
  --out "$OUTPUT" \
  "$ALIGNED"

[ -s "$OUTPUT" ] || die "signed APK was not written: $OUTPUT"
[ ! -e "$OUTPUT.idsig" ] || die "unexpected v4 .idsig sidecar: $OUTPUT.idsig"

if ! "$APKSIGNER" verify --verbose --print-certs "$OUTPUT" > "$VERIFY_DEFAULT" 2>&1; then
  cat "$VERIFY_DEFAULT" >&2
  die "apksigner verify failed (default)"
fi
if ! "$APKSIGNER" verify --verbose --print-certs --min-sdk-version 24 "$OUTPUT" > "$VERIFY_MIN24" 2>&1; then
  cat "$VERIFY_MIN24" >&2
  die "apksigner verify failed (--min-sdk-version 24)"
fi

if ! grep -qx 'Verifies' "$VERIFY_DEFAULT"; then
  cat "$VERIFY_DEFAULT" >&2
  die "default apksigner verify did not report Verifies"
fi
if ! grep -qx 'Verifies' "$VERIFY_MIN24"; then
  cat "$VERIFY_MIN24" >&2
  die "--min-sdk-version 24 apksigner verify did not report Verifies"
fi
# With minSdk 29, default verification selects v3 and reports v2 as false. The
# forced API 24 range verifies both the v2 and v3 blocks that apksigner wrote.
if ! grep -qx 'Verified using v1 scheme (JAR signing): false' "$VERIFY_MIN24"; then
  die "expected v1 signing to be absent (v1=false)"
fi
if ! grep -qx 'Verified using v2 scheme (APK Signature Scheme v2): true' "$VERIFY_MIN24"; then
  cat "$VERIFY_MIN24" >&2
  die "v2 signature was not verified with --min-sdk-version 24"
fi
if ! grep -qx 'Verified using v3 scheme (APK Signature Scheme v3): true' "$VERIFY_MIN24"; then
  cat "$VERIFY_MIN24" >&2
  die "v3 signature was not verified with --min-sdk-version 24"
fi
if ! grep -qx 'Number of signers: 1' "$VERIFY_DEFAULT"; then
  cat "$VERIFY_DEFAULT" >&2
  die "expected exactly one signer"
fi

CERT_DIGESTS="$(grep -E 'Signer.*certificate SHA-256 digest:' "$VERIFY_DEFAULT" \
  | sed -E 's/.*certificate SHA-256 digest: *([0-9a-fA-F]{64}).*/\1/' \
  | tr 'A-F' 'a-f' | sort -u || true)"
if [ -z "$CERT_DIGESTS" ] || [ "$(printf '%s\n' "$CERT_DIGESTS" | wc -l | tr -d ' ')" -ne 1 ]; then
  cat "$VERIFY_DEFAULT" >&2
  die "could not extract exactly one signer certificate SHA-256"
fi
if [ "$CERT_DIGESTS" != "$EXPECTED_CERT_SHA256" ]; then
  die "signer certificate SHA-256 mismatch: got $CERT_DIGESTS, expected $EXPECTED_CERT_SHA256"
fi

if ! "$ZIPALIGN" -c -P 16 4 "$OUTPUT" > "$ZIPALIGN_CHECK" 2>&1; then
  cat "$ZIPALIGN_CHECK" >&2
  die "signed APK failed zipalign -c -P 16 4"
fi

if [ -n "$EVIDENCE_DIR" ]; then
  mkdir -p "$EVIDENCE_DIR"
  cp "$VERIFY_DEFAULT" "$EVIDENCE_DIR/signed-verify.txt"
  cp "$VERIFY_MIN24" "$EVIDENCE_DIR/signed-verify-minsdk24.txt"
  cp "$ZIPALIGN_CHECK" "$EVIDENCE_DIR/zipalign-check.txt"
  printf '%s\n' "$CERT_DIGESTS" > "$EVIDENCE_DIR/signer-cert-sha256.txt"
  echo "sign-release-apk: evidence saved under $EVIDENCE_DIR"
fi

echo "sign-release-apk: signer certificate SHA-256: $CERT_DIGESTS (matches pin)"
echo "sign-release-apk: verified v2+v3 with --min-sdk-version 24, v4 disabled, zipalign OK"
echo "sign-release-apk: wrote $OUTPUT"
