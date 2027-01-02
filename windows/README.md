# Windows host

Install via the single-file `TailRemote-windows-x64-setup.exe` installer (or extract the portable `.zip` and run `TailRemote.exe` in the signed-in desktop session). Install Tailscale, connect it to the tailnet and enable HTTPS (or switch to LAN / VPN mode). The native Win32 panel uses the Windows system libraries. The tray menu opens the panel or quits the host. Use the HTTPS address shown in the panel on another tailnet device.

## Browser approval and device access

Tailscale Serve and Direct Network both use browser approval. The first time a browser opens the host URL it sees a waiting page with a six-letter pairing code and polls until the host decides. The code is **display-only**: it is shown in the browser, in the tray prompt and in the Access dialog so a person can compare it, but it cannot be typed in to log in.

Approve or deny the request from any of:

- the **Access** dialog in the panel: the **Access** button is on the Direct Network card when Direct is enabled and in the **My Devices** header when Direct is disabled. Pending rows show the display-only code, device name, platform, transport and IP; approved rows show the device identity, platform, transport, IP, an unattended marker when applicable and the active-session count; blocked-source rows show the source IP and transport. Actions are **Approve**, **Deny**, **Remove** (only for a selected blocked source), **Revoke**, **Refresh** and **Close**. Removing a blocked source only clears its deny entry and stale deny tombstones so the source can request approval again; it does not approve the device. Blocked sources are stored on disk and stay blocked until you remove them. **Approve** is disabled at the 64-device limit and the dialog shows the limit message; **Deny** remains available. The dialog polls every two seconds.
- the tray prompt: **Approve** (hidden when the 64-device limit is reached) and **Deny**.
- the CLI: `tailremote access ...` (see below).

Every browser must be approved, including a browser running on the host PC that reaches the host through Tailscale Serve; only the local management API (the AF_UNIX admin channel) and the panel are exempt. Approval persists the trusted device and sets an HttpOnly, `SameSite=Strict`, `Secure`, `Path=/` `tr_sess` cookie (Max-Age 31536000). Native clients receive a one-time device credential and exchange it with `POST /api/auth` using `{"method":"credential","id":...,"credential":...}`; the web viewer uses the cookie. A denied browser is remembered per transport and peer IP in `denied.json` until the blocked source is removed from the Access dialog, CLI or admin API. The deny list survives host and service restarts, and removing an entry deletes it from disk.

The local management API is served only on the AF_UNIX admin channel at `%ProgramData%\TailRemote\admin-<port>.sock` (overridable with `TAILREMOTE_ADMIN_SOCKET`); the socket's parent directory carries a protected DACL for SYSTEM, Administrators and the authorized active-console user, and TCP listeners never expose these routes. An explicit `TAILREMOTE_ADMIN_SOCKET` override must already sit in an existing private directory owned by the current user, SYSTEM or Administrators (no ancestor replaceable by another untrusted user); the host and clients refuse a non-private override parent rather than creating or repairing it. The admin channel ignores `Host`, `Origin`, proxy headers and the retired local key, and exposes `GET /api/access`, `POST /api/access/pending/{id}/approve` (`{}`), `POST /api/access/pending/{id}/deny`, `POST /api/access/devices` (`{"label":...,"unattended":true}`), `POST /api/access/devices/{id}/revoke`, `POST /api/access/denied/remove` (`{"ip":"...","transport":"serve"|"direct"}`), `GET /api/direct/credentials` and `DELETE /api/direct/credentials/{id}`. `GET /api/access` always includes a `denied` array of currently blocked sources ordered by transport rank then IP ascending (all `serve` rows before `direct` rows), with exactly the `ip` and `transport` fields. Removing an existing source returns `{"ok":true}`; malformed remove bodies (including an empty or 64-byte-or-longer IP) return 400, an absent source returns 404 and a non-POST method on that path returns 405. The Serve TCP listener and the enabled Direct TLS listener both return `404` for `/api/access/denied/remove` on every method, including malformed and valid POST bodies; the Direct TLS listener keeps its legacy `403 Local access required.` response for other admin-prefix paths. Removing only clears that deny entry and its stale deny tombstones; it does not approve, grant, revoke or alter devices, sessions or other pending rows. The deny list is stored in `%ProgramData%\TailRemote\denied.json` next to `trusted.json`, using the same protected DACL and atomic writes as the device store; only `ip` and `transport` are stored. A missing or malformed deny store is tolerated and does not prevent approved devices from loading. Approval requires an empty JSON object (`{}`); any field, including a legacy `scope`, is rejected. Limits are 64 approved devices, 64 blocked sources (later denials are dropped), 16 pending requests, 4 pending per IP and transport, a 600-second pending TTL, 10 pairing requests per 60 seconds per peer and 5 failed authentication attempts per 60 seconds per peer; 429 responses carry `Retry-After`.

Unattended devices are provisioned only through the local API or CLI (`tailremote access device add --label <text> --unattended --cookie-out <file>`). The local API returns the raw `tr_sess` token once in its JSON response; the CLI writes it to a new private owner-only file as `tr_sess=<token>` and never prints it to stdout or includes it in its own JSON output. The panel deliberately has no add-unattended or one-time-secret UI.

The Access dialog and firewall notes use English technical strings; in the other UI languages those strings fall back to English.

## Direct Network: HTTPS only

Direct Network always serves HTTPS with a self-signed certificate and exposes its SPKI SHA-256 pin as `hostKey` in `GET /api/auth-info` (Serve's auth-info has `deviceId` and `methods` but no `hostKey`). There is no plaintext mode and no `--allow-http` or `secure:false` option. On the Direct listener, non-loopback plaintext connections are closed before any HTTP is parsed and loopback plaintext gets `403 HTTPS required.`; the listener also refuses to bind a non-loopback address without TLS.

Share URLs and QR codes are origin-only `https://<address>:<port>/`. The former shared Direct token, `direct rotate-token`, `--token`, six-character code login, and `/T/` / `/t/` links are removed; those paths return 404. Old `http://.../?token=...` or `/T/...` links no longer work. Legacy v1 `trusted.json` rows and old-fork device/cookie stores are ignored rather than migrated, so previously approved browsers and unattended devices must be approved or provisioned again.

The TLS identity lives next to the device store (`direct.key`) and carries SANs for `localhost`, the computer name, the tailnet authority host, self IPs, active Direct interfaces and `127.0.0.1`. It is valid for 397 days (with a one-hour backdate) and is reissued with the same private key when a SAN is missing or the certificate has less than 30 days left. The identity is loaded at host startup and on a Direct off-to-on transition; changing the Direct port or network interfaces while Direct stays enabled does not reload it, and there is no periodic timer. A long-running host therefore picks up SAN or expiry renewals at its next restart or Direct toggle; until then it may keep serving the existing certificate even when it has less than 30 days left. The SPKI pin stays stable across restarts and reissues.

## Device access CLI

```text
tailremote access list
tailremote access pending
tailremote access devices
tailremote access approve <id|code>
tailremote access deny <id|code>
tailremote access revoke <device-id>
tailremote access denied list
tailremote access denied remove <ip> --transport <serve|direct>
tailremote access device add --label <text> --unattended --cookie-out <path>
```

All subcommands accept `--json`; `--port <N>` overrides the local admin port (default 17581) and selects the corresponding admin socket. `access list` prints pending requests, approved devices and blocked sources; `access pending` and `access devices` print only those sections. `access denied list` prints only blocked sources and prints `No blocked sources.` when there are none. `access denied list --json` prints `{"denied":[{"ip":"<ip>","transport":"<serve|direct>"},...]}` and `access list --json` keeps printing the complete `GET /api/access` object, including `denied`. `access denied remove <ip> --transport <serve|direct>` posts to `/api/access/denied/remove`; it exits 0 and prints `Removed blocked source <ip> (transport: <transport>).`, or `{"ok":true}` with `--json`. An unknown entry exits nonzero with `Unknown denied source.` from the API; invalid arguments fail before any request, and other API failures exit nonzero with the API error text. Removing a blocked source only deletes its deny entry and stale deny tombstones so it can request pairing again; it does not approve the device. `approve` persistently trusts the pending device. `approve`/`deny` accept a pending request id or the display-only pairing code; the CLI resolves the code locally against `GET /api/access` before acting. `revoke` also closes that device's active sessions. `device add` requires `--unattended` and a real `--cookie-out` path (not `-`), pre-creates the file exclusively with a private ACL, writes the cookie, and rolls the device back if writing fails. `tailremote direct trusted` / `credentials` and `tailremote direct revoke <id>` list and revoke approved devices through the admin channel.

The Share tabs show firewall guidance: the Tailscale note lists TCP 7443 and UDP 1024–65535 (or trusting the Tailscale interface) and notes that Windows Firewall rules are added automatically while third-party firewalls may still need those ports; the Direct note lists the Direct TCP port and UDP 1024–65535 for media.

## Command-line build

Use PowerShell, CMake 3.24+, Visual Studio 2022 C++ Build Tools with the target architecture and a recent Windows 10/11 SDK. The IDE is optional. The build script verifies downloaded SDKs and headers and writes intermediate files under LocalAppData/TailRemoteBuild.

```powershell
.\windows\build.ps1 -Architecture x64
```

No MSYS2, MinGW, or FFmpeg toolchain is required - hardware encoding uses native Windows Media Foundation directly with zero third-party DLLs, and media transport uses the in-tree C TailRTC core.

The host advertises hardware H.265 (HEVC Main Level 5.2) alongside H.264 when a low-latency hardware HEVC encoder is verified at startup, and selects the requested or preferred codec at session startup. It samples encoders available on the capture adapter, tests other adapters when the local choices miss the frame deadline, and falls back to H.264 (with software Media Foundation as last resort) when hardware HEVC is unavailable. The browser can receive WASAPI loopback audio via TailOpus (in-tree RFC 6716 CELT encoder). Encoder availability depends on the GPU driver and installed media components. Windows N editions require the appropriate media components. Desktop Duplication provides the main capture path. The optional monitor/window capture fallback uses Windows Graphics Capture interop available from Windows 10 version 1903. In Display, choose a supported physical resolution or match the viewer's pixel dimensions. Windows keeps the current DPI scaling. Restore returns to the original mode, and closing the last viewer restores temporary changes after a three-second grace period. Virtual displays are supported via 1-click guided installation of the open-source Windows Virtual Display Driver (with Cloudflare R2 mirror and SHA-256 verification).

## Tests

Pass `-UnitTests` (or `-Tests`) when building to compile the Windows CTest unit test suite, then run `ctest` from the build directory:

```powershell
.\windows\build.ps1 -Architecture x64 -UnitTests
ctest --test-dir "$env:LOCALAPPDATA\TailRemoteBuild\build-x64" -C Release --output-on-failure
```

This includes the approval/access coverage in `test_host_access` and `test_cli_access`, the AF_UNIX admin socket and client coverage in `test_admin_socket` and `test_afunix_http`, plus `test_direct_auth`, `test_peers_auth` and `test_direct_network`. Pass `-HttpTests` to build `tailremote-http-test.exe` for the raw TCP HTTP contract suite in `tests/windows/test_http_contract.py`:

```powershell
.\windows\build.ps1 -Architecture x64 -HttpTests
python tests\windows\test_http_contract.py --host "$env:LOCALAPPDATA\TailRemoteBuild\build-x64\Release\tailremote-http-test.exe"
```

That suite drives the real host over loopback with TLS for Direct and through a test-only loopback TCP-to-AF_UNIX proxy for the admin channel, covering TLS identity/pin, approval, deny, blocked-source listing/removal, credential login, cookie attributes, unattended provisioning, rate limits, hot swap/rollback, admin route separation and the admin-only API.

To run the native Win32 panel UI smoke test in an interactive Windows session, run `tests/gui/windows_ui_smoke.ps1`. The smoke fixture serves origin-only `https://` Direct URLs and an `/api/access` response with pending, approved and blocked sources over a mock AF_UNIX admin socket, opens and closes the Access dialog, asserts its **Approve**, **Deny** and **Remove** buttons, and asserts the Access button instead of the removed rotate control. `tests/gui/windows_panel_render.ps1` runs the same smoke script first and then captures panel screenshots at 96/144/192 DPI.
