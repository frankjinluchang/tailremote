# macOS host

Native AppKit host and `tailremote` CLI. Install Tailscale, connect the host to the tailnet, and enable HTTPS in the [Tailscale Admin Console](https://login.tailscale.com/admin/dns) (or switch to **LAN / VPN** mode). Open the Hub UI or run `tailremote status` to connect.

## Browser access is approval-only

Browser authentication is always approval-based on both Tailscale Serve and the Direct Network (LAN / VPN) listener. There is no approval-off build flag or fallback credential.

- The first browser visit from a remote peer waits for approval and shows a pairing code. The host sees the same pending request in the Hub's **Access** tab or with `tailremote access pending`.
- Approving a request issues a private `tr_device` cookie (HttpOnly, Secure, SameSite=Lax, Path=/, one year). Only its SHA-256 hash is stored in `~/Library/Application Support/TailRemote/access.json`; the raw cookie is never listed, logged, or returned by `/api/access`.
- `tailremote access approve <id|code>` and `deny` resolve a unique six-letter pairing code locally. Revoking an approved device invalidates its cookie immediately and closes its active Direct and Serve sessions.
- Browser requests authenticated by a device cookie must pass the normal same-origin check for state-changing API calls. Admin routes (`/api/access*`, `/api/tls*`, `/api/direct`, and local-only settings) are rejected on Serve and Direct even for an approved device; they require the loopback local key.

### Tailscale Serve and the host's own browser

A browser on the host itself reaches Tailscale Serve as a **self-source** request (the caller IP is one of this Mac's Tailscale addresses). Self-source requests never create pending approvals, issue a cookie, claim a request, or reach admin routes. Until this browser is approved, normal Serve requests return 403.

To approve the host browser, open the Hub's **Access** tab and choose **Use this browser**, or run:

```sh
tailremote access enroll --open
```

This starts a single-use, 120-second enrollment and opens `http://127.0.0.1:<port>/enroll`. That page and its `/api/enroll/arm` endpoint are served only on the loopback listener to a browser running on this host as the same OS user, with the exact loopback Host and no forwarding headers. The page generates a random verifier in the browser; only the verifier's SHA-256 challenge is armed, and the verifier is submitted directly to the Tailscale Serve exchange endpoint. It never appears in a URL, log, or the access registry. On success the browser becomes a normal approved device (revocable like any other). `tailremote access enroll --cancel` cancels a pending enrollment.

## Direct Network and certificate pinning

Direct Network is a separate TLS listener for LAN or VPN browsers (`tailremote direct on [--port N]`). It is HTTPS-only and fails closed: it will not open a plaintext non-loopback listener. The self-signed host certificate and private key live in `~/Library/Application Support/TailRemote/tls/`; a missing, invalid, expiring, or mismatched certificate is regenerated and the listener is swapped. The certificate is not installed into the system trust store automatically.

Direct URLs have the form `https://<advertised-ip>:<port>/#cert=<64 lowercase hex>` and carry **no access token**. The `#cert` fragment is public certificate metadata for out-of-band fingerprint comparison; it is never sent in HTTP requests. `/api/status` reports the `tls` metadata, and the Hub's Direct Network card includes a **Self-signed certificate (not issued by a public CA)** section showing the SHA-256 fingerprint, compare code, validity date, and certificate path, with buttons to copy the SHA-256 or code, save the certificate, open trust guidance, and rotate it. Use `tailremote tls show`, `tailremote tls export <path>`, and `tailremote tls rotate` for local inspection, export, and rotation. Compare the SHA-256 fingerprint or the compare code out of band before trusting a certificate.

Certificate rotation writes the newly generated `cert.der`, `key.x963`, and `meta.json` before swapping the listener. If the swap fails, the old listener keeps serving its already-loaded identity and `/api/status` reports the old `certSha256`, but the prepared files remain on disk for the next retry. Until a retry succeeds, `/api/tls` and the Hub still describe the old in-memory certificate while `certPath` points at `cert.der`, which now holds the prepared certificate. Clients should verify the fingerprint actually served by the listener or reported in `tls.certSha256`, not compare a pinned value against the file on disk during an active rotation error. The periodic reaper retries and adopts the prepared identity; a successful retry clears the discrepancy. This is a reporting/retry-window issue only and does not change TLS authentication or expose the private key.

## Unattended devices

For automation, create a normal approved device without a pending request. The host generates the device id and bearer token, persists only the token hash with `unattended: true`, and returns the raw token once. The CLI writes it to a new exclusive `0600` file as `tr_device=<64hex>` and never prints the cookie or overwrites an existing path:

```sh
tailremote access device add --label "Living room TV" --unattended --cookie-out ./tv.cookie
```

Provision that cookie into the target browser context for each host HTTPS origin the device will use (for example with your browser's cookie store or profile tooling); `tailremote access` does not modify browsers. The label is trimmed, must be 1–128 UTF-8 bytes without control characters, and the device cap is 64. Unattended devices are otherwise ordinary approved devices: they can be listed, revoked, and their sessions are closed on revoke.

The local admin endpoint behind this command accepts only `POST /api/access/devices` with `Content-Type: application/json`, a body of at most 2 KiB, and exactly the `label` and `unattended` fields (`unattended` must be JSON `true`). It requires the loopback local key and same-origin request; other paths, fields, content types, or oversized bodies are rejected.

## `access` CLI

Run access commands as the user running TailRemote, not as plain root or another account. The loopback admin listener requires the local key from a private same-user file, and access/config files are private to that user. For example:

```sh
sudo -u <host-user> tailremote access pending
sudo -u <host-user> tailremote access approve <id|code>
sudo -u <host-user> tailremote access deny <id|code>
sudo -u <host-user> tailremote access devices
sudo -u <host-user> tailremote access revoke <device-id>
```

`tailremote access list --json` emits the host's state payload, while `pending --json` and `devices --json` emit just those arrays. `--json` is also accepted by `approve`, `deny`, `revoke`, `device add`, and `enroll`. `access device add` requires `--unattended` and `--cookie-out`; stdout is not a cookie destination.

## Migration from shared-token Direct access

The shared Direct token is removed from the app, status JSON, generated URLs, QR payloads, and CLI. The following no longer authenticate: `?token=...`, `/T/<token>`, `/t/<token>`, `POST /api/auth`, old `tr_auth`/`tr_direct` cookies, and `tailremote direct rotate-token`. They are handled like any other unauthenticated request (normal pending/waiting or 401), so existing bookmarks and QR codes should be replaced with the base `https://<host>:<port>/#cert=<sha256>` URL for the host. A legacy `directNetwork.token` value in `settings.json` is ignored and omitted on the next save; it is not converted into a device. Users of previous token-based Direct links must approve their browser once (or create an unattended device cookie) before connecting.

## Build and test

Requires Xcode Command Line Tools with Swift 5.10+ on macOS:

```sh
cd macos
swift build
swift test
./build.sh
```

Build the UI-test variant and run the GUI smoke test with:

```sh
TAILREMOTE_UI_TEST=1 ./build.sh --release
python3 ../tests/macos/ui_smoke_fuzz.py --app .build/TailRemote.app
```

The host is built and tested natively on macOS CI (Intel x64 runner: Swift tests, headless CLI/Direct HTTPS integration, and release contract tests). The CLI/Direct HTTPS integration suites use the debug-only headless test host; the Swift tests are in-process and the release-contract tests are static Python. The packaged GUI app, the UI smoke test above, and arm64-specific behavior are not covered by CI Checks. Cross-compiling or running the Swift tests on Linux is not supported.
