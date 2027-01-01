# TailRemote public CI Android signing key

This directory contains the **fixed, public, non-secret** keystore that the
push-triggered release lane uses to sign the published Android release APK.
It is intentionally committed. It is **not a secret** and it is **not a
publisher identity**.

## Contents

| File | Purpose |
| --- | --- |
| `tailremote-ci-public.p12` | PKCS12 keystore, RSA 3072, alias `tailremote-ci`, store and key password `tailremote-ci-public` |
| `cert-sha256.txt` | Lowercase SHA-256 fingerprint of the signing certificate (64 hex characters), pinned by CI |

Certificate facts:

- Subject: `CN=TailRemote CI APK signing key (public, non-secret), OU=CI, O=frankjinluchang/tailremote, C=US`
- Key: RSA 3072, self-signed certificate, `SHA256withRSA`
- Validity: 10,000 days (2027-01-01 to 2054-05-19)
- Certificate SHA-256: `5c9d2865641deff6b2a51d69135e17798917c0b738e94aca97fa4a662308c4eb`

## What the signature means

- It exists so Android accepts the APK at install time and so in-place updates
  signed with the same key continue to work. Android requires an APK signature
  and rejects updates signed by a different certificate with
  `INSTALL_FAILED_UPDATE_INCOMPATIBLE`.
- It is **install/update compatibility only**. Because the private key and
  password are in this repository, **anyone can sign an APK with this
  certificate**. The signature is **not a publisher-authenticity guarantee**
  and must not be described or treated as proof that a build came from the
  TailRemote maintainer. The public key only prevents an APK signed by a
  *different* key from silently replacing a build signed with this one.
- Desktop artifacts remain unsigned and are covered only by the release's
  `SHA256SUMS.txt`. The manual `.github/workflows/release.yml` path remains the
  separate signed and notarized release path; do not use this public key there.
- The password is public by design. The release lane passes it as a plain
  environment value; no GitHub Actions `secrets.*` entry is used.

## Keep the same key for updates

Every future Android release that should update an existing install must be
signed with this same key. Do not rotate it casually: a build signed with a new
key cannot update an installed package, so users would have to uninstall
(losing app data, since the app sets `allowBackup=false`) before installing the
newly signed build. If the key must be rotated, announce the break and update
`cert-sha256.txt` together with the keystore.

CI verifies the signer certificate SHA-256 against `cert-sha256.txt` after
signing, so swapping the keystore without updating the pin fails the build.

## Generation and verification

Generated once with JDK 17 `keytool` (the comma in the CN is escaped for
`keytool`'s DN parser):

```sh
keytool -genkeypair -v -storetype PKCS12 \
  -keystore android/ci-signing/tailremote-ci-public.p12 \
  -storepass tailremote-ci-public -keypass tailremote-ci-public \
  -alias tailremote-ci -keyalg RSA -keysize 3072 -validity 10000 \
  -dname "CN=TailRemote CI APK signing key (public\, non-secret), OU=CI, O=frankjinluchang/tailremote, C=US"
```

Compute or check the pin with:

```sh
keytool -exportcert -storetype PKCS12 \
  -keystore android/ci-signing/tailremote-ci-public.p12 \
  -storepass tailremote-ci-public -alias tailremote-ci 2>/dev/null \
  | openssl x509 -inform DER -noout -fingerprint -sha256 \
  | sed 's/.*=//' | tr -d ':' | tr 'A-F' 'a-f' \
  > android/ci-signing/cert-sha256.txt
```

The release lane runs `tests/android/sign-release-apk.sh`, which zipaligns the
unsigned release APK, signs it with this key using v1 disabled, v2 and v3
enabled, and v4 disabled (no `.idsig` sidecar), verifies both v2 and v3, checks
the certificate pin, and re-checks alignment. See `docs/DEVELOPMENT.md` for the
release-lane contract.

This keystore is a binary PKCS12 file. No real signing key belongs in this
repository; `android/.gitignore` excludes real `*.keystore` and `*.jks` files,
and only this intentionally public `.p12` is tracked.
