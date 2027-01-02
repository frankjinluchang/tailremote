# macOS host

Native AppKit host and `tailremote` CLI. Install Tailscale and connect the host to your tailnet, or use Direct Network (LAN / VPN). Open the Hub UI or run `tailremote status` to connect.

## Browser access is approval-only

Browser authentication is always approval-based on both Tailscale Serve and the Direct Network listener. There is no approval-off build flag, no one-time approval option, and no fallback credential.

- The first browser visit from a remote peer (or from the host's own Serve URL) waits on the pairing page and shows a display-only pairing code. The same pending request appears in the Hub's **Access** tab and in `tailremote access pending`.
- The operator chooses **Approve** or **Deny** in the Hub, in the native host prompt where available, or with `tailremote access approve <id|code>` / `deny <id|code>`.
- **Approve** creates a persistent trusted device and issues a one-year `tr_sess` session cookie (`Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000; Secure`). Only hashes and metadata are stored in the host settings; the raw cookie is never listed, logged, or returned by `/api/access`. Approval is always persistent: the one-time approval path, the `once` auth decision/grant, and the CLI `--once` flag are gone. The local admin approve endpoint accepts only an empty JSON object `{}`; legacy bodies with a `scope` field (or any other field) are rejected with `400 Invalid approval request`. Pair-result responses no longer carry a `scope` field.
- **Deny** rejects that pending request and stores the source IP for that transport in the host settings until it is removed, so the block survives app and host restarts. It does not revoke an existing approved device, cookie, or session from that source. The Hub's **Access** tab lists blocked sources with a **Remove** button. Removing an entry deletes it from memory and settings and clears any stale denied result for that source so it can request access again with a fresh prompt; it does not approve the source or create a device.
- At the 64-device limit, **Approve** is disabled and the UI shows the device-limit reason; revoke an existing device first. Pending requests stay pending until decided or expired. Pending requests are capped at 16 (4 per source IP) with a 600-second TTL.

Approval and device administration are local-only. They are served through the admin AF_UNIX socket at `~/Library/Application Support/TailRemote/admin-<bound-port>.sock` (`0700` directory, `0600` socket, same-UID `getpeereid` check) or the in-process Hub/native prompt, never over Serve or Direct. Admin routes return `404` on the network listeners. Run access commands as the user running TailRemote.

### Denied source API

`GET /api/access` always includes a `denied` array of `{"ip":"...","transport":"serve"|"direct"}` entries, sorted by transport (`serve` before `direct`) and then IP, alongside the existing `pending` and `devices` arrays. Denied entries are source addresses, not devices. They are stored in the same host settings JSON as approved devices (`~/Library/Application Support/TailRemote/settings.json`, or `TAILREMOTE_SETTINGS_PATH`) under `directDeniedSources`, as an array of objects containing only `ip` and `transport`, with the same `0600` file, `0700` directory, file lock, and atomic rename. Malformed or duplicate rows are ignored when the settings are loaded.

`POST /api/access/denied/remove` on the admin socket removes one blocked source from memory and settings. The body must be exactly `{"ip":"...","transport":"serve"|"direct"}`:

- `200 {"ok":true}` when the matching denied entry was removed. Any stale denied result for that source is cleared too, so the next request can obtain a fresh prompt with a new pairing code.
- `404 {"error":"Unknown denied source."}` when no matching entry exists.
- `400 {"error":"Invalid deny-list request."}` for a malformed body, missing or extra keys, an empty or overlong IP, or an unknown transport.
- `405` for any method other than `POST`.

The route is admin-only and returns `404` on the Serve and Direct listeners. Removing a blocked source deletes only that deny entry from memory and the host settings and clears stale denied results: approved devices, grants, cookies, sessions, other pending requests, and failure or rate counters are left unchanged, and no approval or revocation is performed.

## `access` CLI

```sh
tailremote access pending
tailremote access approve <id|code>
tailremote access deny <id|code>
tailremote access denied list
tailremote access denied remove 192.168.1.20 --transport direct
tailremote access devices
tailremote access revoke <device-id>
```

`tailremote access list` prints pending requests, approved devices, and blocked sources. `tailremote access list --json` emits the host's state payload, including the always-present `denied` array, while `pending --json`, `devices --json`, and `denied list --json` emit just those arrays. `--json` is also accepted by `approve`, `deny`, `revoke`, and `denied remove`. The pairing code is resolved locally and is never sent to an auth endpoint.

`tailremote access denied list` prints the persisted blocked sources, sorted by transport (`serve` before `direct`) and then IP, or `Blocked sources: none`. Each entry is printed as `  - ip=<ip>  transport=<serve|direct>` after a `Blocked sources:` heading. With `--json` it emits `{"denied":[{"ip":"...","transport":"..."}]}`. `tailremote access denied remove <ip> --transport <serve|direct>` removes one entry, prints `Removed blocked source: <ip> (<transport>).` on success, and with `--json` emits `{"ok":true}`. An unknown entry prints `Error: Unknown denied source.`; a malformed request prints `Error: Invalid deny-list request.`; both exit nonzero, as do missing or malformed command arguments.

### Unattended devices

For automation, create an approved device without a pending request:

```sh
tailremote access device add --label "Living room TV" --unattended --cookie-out ./tv.cookie
```

The CLI writes `tr_sess=<token>` once to an exclusive `0600` file and never prints the raw token. The device is persistent and counts against the 64-device cap. Provision the cookie into the target browser context for each host HTTPS origin, or use the token for the native credential exchange; rotate by revoking the device and adding a new one. Treat the cookie file as a password.

## Build and test

Requires Xcode Command Line Tools with Swift 5.10+ on macOS:

```sh
swift test --package-path macos --filter HostHTTPServerTests
python3 -m unittest -v tests/macos/test_release_contract.py
./macos/build.sh
```

The release-contract test is static Python. The GUI smoke/fuzzer can be built and run manually:

```sh
TAILREMOTE_UI_TEST=1 ./macos/build.sh --release
python3 tests/macos/ui_smoke_fuzz.py --app macos/.build/TailRemote.app
```

CI Checks runs the macOS Swift tests and release-contract test on `macos-26-intel`; the packaged app and GUI smoke test are not part of CI Checks.
