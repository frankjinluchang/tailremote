# Windows host

Install via the single-file `TailRemote-windows-x64-setup.exe` installer (or extract the portable `.zip` and run `TailRemote.exe` in the signed-in desktop session). Install Tailscale, connect it to the tailnet and enable HTTPS (or switch to LAN / VPN mode). The native Win32 panel uses the Windows system libraries. The tray menu opens the panel or quits the host. Use the HTTPS address shown in the panel on another tailnet device.

## LAN / VPN and device approval

Tailscale Serve and Direct Network (LAN / VPN) browser access both require per-device approval.
There is no shared token and no token-bearing URL or QR code. The first browser visit waits on a
pairing page; approve or deny it from the panel's Access window or with
`tailremote access approve|deny <id|code>`. An approved browser receives a `tr_device` cookie
(`HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=31536000`); only its SHA-256 hash is stored in
`access.json`, which is created with a private ACL. Revoking a device closes its host sessions
immediately. Direct URLs and QR codes are base URLs only (plus `#cert=<sha256>` for the
certificate fingerprint).

The Access window is available in every configuration. When LAN / VPN is off (the default
Serve-only setup), the Access button sits in the My Devices header on either tab; when Direct
is on, it remains in the Direct card.

The easiest way to approve a browser running on this host is the Access window's "Use this
browser" card (or `tailremote access enroll --open` from an elevated/owner command prompt).
The host opens a short-lived, single-use Tailscale Serve enrollment window (120 seconds). Only
the loopback owner — the authorized interactive user or an elevated administrator, never the
SYSTEM service account — can load `/enroll` or arm it, and the exchange must come from this
node's own trusted Serve source. `tailremote access enroll --cancel` cancels it. Ensure HTTPS
Serve is available before starting enrollment.

For unattended clients, create an approved device once with
`tailremote access device add --label <text> --unattended --cookie-out <path>`. It creates a
private file exclusively and writes the complete cookie line (`tr_device=<64 hex>\n`) only to
that file; the raw token is never printed to stdout/stderr or included in `--json`. Treat the
file as a password. Add a new device and revoke the old one with
`tailremote access devices` / `tailremote access revoke <device-id>` to rotate it. The `access`
command family (`list`, `pending`, `devices`, `approve`, `deny`, `revoke`, `device add`, `enroll`)
talks only to the loopback local-key admin endpoint and requires the host user or an elevated
administrator. Admin routes are never exposed on Serve or Direct. `list|pending|devices` and
mutation commands support `--json`.

The LAN / VPN Direct listener is HTTPS-only and fail-closed. It runs an in-process SChannel
TLS server with a host-bound P-256 self-signed leaf (397 days, positive minimal DER serial,
CA:FALSE, serverAuth EKU, digitalSignature KU, SANs for the advertised Direct IPv4 addresses,
`127.0.0.1`, local DNS names (`localhost`, the computer hostname, and its `.local` name), and
the tailnet MagicDNS authority when available). The certificate DER, PKCS#8 key, and metadata
live in a protected `tls/` directory
sibling to the settings file. A missing, invalid, expired, or SAN-mismatched identity is
regenerated and the listener is swapped; rotation is also checked periodically and when
Tailscale state changes. A non-loopback listener cannot bind without a TLS identity, and no
plaintext LAN/VPN listener is opened. Loopback admin and Tailscale Serve remain plain HTTP on
`127.0.0.1`.

Generated Direct URLs and QR codes carry `#cert=<64 lowercase hex>`, and `/api/status`
includes a `tls` object with the transport, self-signed flag, SHA-256, short code, and
validity; certificate PEM/path export is available only from the local-key-only `/api/tls`.
The panel's Connection security card shows the SHA-256, 8-character Crockford short code,
validity, certificate path, and save/trust guidance. Cookies set on Direct HTTPS are Secure.
TailRemote never installs or trusts the certificate automatically; compare the fingerprint
out-of-band before saving/trusting it.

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

Pass `-HttpTests` to build `tailremote-http-test.exe` for the raw TCP HTTP contract suites in
`tests/windows/test_http_contract.py` and `tests/windows/test_http_approval_contract.py`. Device
approval is always on; both suites start the host with a per-test
`TAILREMOTE_HTTP_TEST_ACCESS_FILE` and direct the host's `tls/` directory through
`TAILREMOTE_HTTP_TEST_TLS_DIR`. They verify the real SChannel HTTPS listener with Python `ssl`
(pinned certificate, plaintext rejection, `#cert` fragments, and Secure cookies), and the
contract suite also covers certificate rotation, keep-alive/pipelining, and the absence of HSTS.
The CTest targets `test_host_access` cover the in-process approval gate, self-source and
same-host enrollment, unattended device administration, registry persistence, session
binding/revocation, owner-SID decisions, self-enroll TTL expiry, and deny/expiry/rate/device caps;
`test_cli_access` covers `access device add` exclusive pre-create, exact cookie-file content,
no raw-token output, and API/write-failure rollback;
`test_cli_commands` covers the remaining CLI commands: `access` list/pending/devices/approve/deny/revoke/enroll,
`status`/`url`, and `direct rotate-cert` against an isolated loopback admin endpoint;
`test_tls_identity` covers the certificate profile, fingerprint vectors, protected storage,
host-ID binding, serial minimality vectors, private-key resolution, SAN/expiry rotation
triggers, and key cleanup; `test_tls_transport` covers the SChannel handshake/read/write path,
a multi-record body, plaintext rejection, and the
non-loopback bind invariant.
Build it with `-UnitTests` (`-DTAILREMOTE_BUILD_TESTS=ON`).

To run the native Win32 panel UI smoke test in an interactive Windows session, run `tests/gui/windows_ui_smoke.ps1`.
The smoke test opens and closes the Access window before its leak and fuzz checks, and verifies
the retired token reset control is absent.
