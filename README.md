<div align="center">

<br />

<img src="docs/assets/logo.png" width="88" height="88" alt="TailRemote" />

# TailRemote

**The fastest remote desktop. 0.5 MB native host (macOS · Windows · Linux) over Tailscale & LAN.**

**[Native Apps: iPad, Android, Desktop & Steam Deck (via Steam) · Join TestFlight →](https://tailremote.com/apps)**

**[Website](https://tailremote.com)** &nbsp;·&nbsp; **[Docs](https://tailremote.com/docs)** &nbsp;·&nbsp; **[#1 Benchmark](https://tailremote.com/blog/fastest-remote-desktop-benchmark)** &nbsp;·&nbsp; **[Mac Benchmark](https://tailremote.com/blog/best-remote-desktop-for-mac-benchmark)** &nbsp;·&nbsp; **[Support](https://buymeacoffee.com/lewisorton)**

<sub>
<b>English</b> ·
<a href="docs/i18n/README.zh-CN.md">简体中文</a> ·
<a href="docs/i18n/README.zh-TW.md">繁體中文</a> ·
<a href="docs/i18n/README.ja.md">日本語</a> ·
<a href="docs/i18n/README.ko.md">한국어</a> ·
<a href="docs/i18n/README.de.md">Deutsch</a> ·
<a href="docs/i18n/README.fr.md">Français</a> ·
<a href="docs/i18n/README.es.md">Español</a> ·
<a href="docs/i18n/README.pt.md">Português</a>
</sub>

<br /><br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg" />
  <img src="docs/assets/hero-dark.svg" width="900" alt="TailRemote: under-0.5 MB native macOS, Windows, and Linux (Wayland) remote desktop host streaming 120fps hardware HEVC via P2P WebRTC to any browser over Tailscale or LAN" />
</picture>

</div>

<br />

> Every modern browser already decodes hardware HEVC over WebRTC. Your devices already share an encrypted WireGuard tunnel. Yet remote desktop software still demands 100 MB Electron clients, cloud accounts, and third-party relays.
>
> **TailRemote is the missing 0.5 MB native host.** Install it on macOS, Windows, or Linux (Wayland), open a link or scan a QR code on any desktop, iPad, or phone, and your screen is right there - at up to 120fps, peer-to-peer.

<br />

## Real-World Benchmark

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/bench-apps-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/bench-apps-light.svg" />
  <img src="docs/assets/bench-apps-dark.svg" width="900" alt="TailRemote 9-App Benchmark (240 ms RTT)" />
</picture>

<sub>**[▶ 4K60 Video](https://www.youtube.com/watch?v=Bq3B-bukrRM)** · **[Full Report](https://tailremote.com/blog/fastest-remote-desktop-benchmark)** · **[Mac Benchmark](https://tailremote.com/blog/best-remote-desktop-for-mac-benchmark)** · **[Benchmark Repo](https://github.com/LewisOrton/remote-desktop-benchmark)**</sub>
</div>

<br />

## Quick Start

Ask your agent to install it:

```text
Read https://tailremote.com/SKILL.md and install TailRemote on this machine
```

Or, if you prefer the traditional way:

| Platform | Download |
| :--- | :--- |
| **macOS** · 14.0+ (Apple Silicon) | [TailRemote-arm64.dmg](https://github.com/LewisOrton/tailremote/releases/latest/download/TailRemote-arm64.dmg) (0.51 MB) · [R2 Mirror](https://dl.tailremote.com/releases/latest/TailRemote-arm64.dmg) |
| **Windows** · 10 / 11 (x64) | [TailRemote-windows-x64-setup.exe](https://github.com/LewisOrton/tailremote/releases/latest/download/TailRemote-windows-x64-setup.exe) (0.53 MB) · [Portable .zip](https://github.com/LewisOrton/tailremote/releases/latest/download/TailRemote-windows-x64.zip) · [R2 Mirror](https://dl.tailremote.com/releases/latest/TailRemote-windows-x64-setup.exe) |
| **Linux** · Wayland ([Support Matrix](linux/README.md)) | [Arch `.pkg.tar.zst` & Ubuntu/Debian `.deb`](https://github.com/LewisOrton/tailremote/releases/latest) (~0.33 MB) |

1. **Install the host** on the machine you want to control - on macOS, drag **TailRemote.app** to `/Applications` and grant **Screen Recording** & **Accessibility**; on Windows, run the single-file installer (see [windows/README.md](windows/README.md)); on Linux (Wayland), install the `.pkg.tar.zst` or `.deb` package and enable `tailremote-host.service` (see [linux/README.md](linux/README.md) for the full support matrix).
2. **Enable HTTPS Certificates** in your [Tailscale Admin Console](https://login.tailscale.com/admin/dns) - or switch TailRemote to **LAN / VPN** mode for local networks, Headscale, NetBird, ZeroTier, or custom WireGuard. LAN / VPN Direct Network serves its own self-signed HTTPS certificate (no plain HTTP listener).
3. **Connect and approve** by opening `https://<your-machine>.ts.net:7443` in any browser or scanning the QR code in TailRemote - no TailRemote viewer app needed (in Tailscale mode, your viewing device needs tailnet access; in LAN / VPN mode, open directly). The first browser visit waits for device approval: approve it from the TailRemote Hub/panel **Access** view or `tailremote access pending` / `approve <id|code>`.

> **Restrictive Tailscale grants / firewalls:** the web UI uses `tcp:7443`, while WebRTC media uses ephemeral peer-to-peer UDP (`udp:*`). Allow both from viewer to host so ICE does not stall at `checking`.

<br />

## Browser Access, HTTPS & Headless

**Browser access is approval-only on Linux, macOS, and Windows** - for Tailscale Serve, LAN / VPN (Direct Network), and Linux headless `--direct`. There is no shared Direct token, token URL or QR secret, invite system, or approval-off build.

- **First visit:** a new browser waits on a pairing page showing a six-letter pairing code (APIs return `401` with `approvalRequired: true`). Approve or deny it from the Hub/panel **Access** view or `tailremote access pending` / `approve <id|code>` / `deny <id|code>`. The CLI resolves a pairing code to the pending request locally; the code is display-only and never authenticates.
- **Approved browsers** hold an opaque `tr_device` cookie (`HttpOnly; Secure; SameSite=Lax; Path=/`; one year). Only its SHA-256 hash is stored in `access.json` - the raw value never appears in status, logs, or `access` output. Up to 64 devices are kept; `tailremote access devices` lists them, and `tailremote access revoke <device-id>` revokes one and closes its active sessions immediately.
- **This host's own browser** reaches its own Serve URL as a self-source request and is refused (`403`) until enrolled. Use the Hub/panel **Access > Use this browser** card or `tailremote access enroll [--open]`. Enrollment is single-use, lasts 120 seconds, and is served only to the local owner on loopback (the same OS user; on Windows the authorized interactive user or an elevated Administrator); the verifier stays in browser memory and only its SHA-256 challenge is armed. It creates a normal revocable device, not a pending request or pairing code. Headless `--direct` has no Serve listener, so self-enroll is unavailable there.
- **Management is local-only:** the admin API and `tailremote access` live on a loopback listener guarded by the per-user local key (`0600` file, private ACL on Windows), an exact loopback `Host`, and no `X-Forwarded-For`. Linux verifies the loopback socket belongs to the host user (normal and headless admin); macOS relies on the `0600` `local.key` for admin and applies a same-owner loopback check to the `/enroll` page; Windows relies on the private `local.key` ACL and applies a same-owner SID check to `/enroll` and `/api/enroll/arm`. There is no network admin endpoint; admin routes are rejected on Serve and Direct even for approved devices. On Linux run access commands as the exact host user (`sudo -u <host-user> tailremote access ...`); on macOS run as the user owning `local.key`; on Windows run as the authorized interactive user or an elevated Administrator.

### LAN / VPN (Direct Network) HTTPS

Direct Network and headless `--direct` are **HTTPS-only and fail closed**: there is no plaintext LAN listener, no HTTP-to-HTTPS redirect, and no plaintext fallback. Each host generates one self-signed ECDSA P-256 certificate (397-day leaf, `CA:FALSE`, `serverAuth`, SANs for the advertised Direct IPv4 addresses, `127.0.0.1`, and local hostnames), bound to the host's device ID and stored privately in `tls/` next to the host config: `<config>/tls/` (`cert.pem`, `key.pem`, `meta.json`) on Linux, `~/Library/Application Support/TailRemote/tls/` (`cert.der`, `key.x963`, `meta.json`) on macOS, and `%ProgramData%\TailRemote\tls\` (`cert.der`, `key.pkcs8`, `meta.json`) on Windows, with `0700`/`0600` permissions or a private ACL. It rotates when the SAN set changes, when it is near expiry, or on demand where exposed (`tailremote tls rotate` on macOS, `tailremote direct rotate-cert` on Windows).

Direct URLs and QR codes are `https://<advertised-ip>:<port>/#cert=<64 lowercase hex>` and carry no secret. The `#cert` fragment is the SHA-256 of the certificate DER: it is public, is never sent to the server, and is an out-of-band expectation for you to compare. `/api/status` reports `tls.certSha256`; certificate PEM and paths are local-only metadata (PEM comes from the local-key `/api/tls` endpoint or `tailremote tls export <path>` on macOS; local `/api/status` on Linux or `/api/tls` may include the certificate path, while Serve/Direct status omits PEM and path). The Hub/panel certificate card (titled **Connection security** on Linux and Windows, **Self-signed certificate** on macOS) shows the full SHA-256, the 8-symbol Crockford short code (`XXXX-XXXX`), validity, certificate path, and save/trust guidance; `tailremote status` (plus `tailremote tls show` on macOS) prints the full SHA-256, short code, validity, and certificate path. TailRemote never installs or trusts the certificate automatically. See [SECURITY.md](SECURITY.md) and the platform READMEs ([Linux](linux/README.md), [macOS](macos/README.md), [Windows](windows/README.md)) for trust-store steps.

> **Fingerprint limits:** a self-signed certificate plus a browser warning click-through only encrypts you against passive observers. It does not authenticate the host against an active man-in-the-middle, who can also relay traffic and tamper with the page or its displayed fingerprint. The page cannot verify TLS. Authoritative checks are installing/trusting the certificate, or comparing the browser's own certificate viewer with the host's Hub/CLI out of band. A `#cert` fragment from a QR/link is an expectation to compare, not a secret. Certificate rotation changes the fingerprint; re-trust and re-scan afterward.

### Headless Linux (`--direct`) and unattended devices

`tailremote up --direct --web-dir /usr/share/tailremote/web` runs headless with the public HTTPS Direct listener on `0.0.0.0` (approval-gated, no Hub) plus a separate loopback-only plain-HTTP admin listener on an ephemeral port. Linux publishes the admin/host port `0600` at `<config>/local-admin.port` and the local key at `<config>/local.key`: in normal mode the port file holds the bound loopback host port (default 7442), and in `--direct` it holds the ephemeral loopback admin port. Linux `<config>` is `$XDG_CONFIG_HOME/tailremote` or `~/.config/tailremote`; the CLI discovers the port (after the `--port`/`TAILREMOTE_HOST_PORT` override) and verifies that the loopback server socket belongs to the current user before sending the key. No Serve listener runs in `--direct`, so Serve self-enroll is unavailable; Linux Serve self-enroll remains in normal mode.

```sh
tailremote up --direct --web-dir /usr/share/tailremote/web

# In another shell, as the same user that runs the host:
tailremote access pending                 # pending requests show a pairing code
tailremote access approve <id|code>       # codes resolve locally
tailremote access deny <id|code>
tailremote access devices
tailremote access revoke <device-id>
tailremote access enroll                  # reports Serve unavailable under --direct
```

For automation, create an **unattended** approved device instead of a token. The host generates the device id and bearer cookie, stores only the SHA-256 hash, and returns the raw value once; the CLI pre-creates an exclusive `0600` (owner-only ACL on Windows) file and writes exactly `tr_device=<64 lowercase hex>\n`. The raw cookie is never printed to stdout/stderr, placed in argv, logged, or included in `--json`; the file is removed or rolled back if the command fails.

```sh
tailremote access device add --label "Living room TV" --unattended --cookie-out ./tv.cookie
# file mode 0600, content: tr_device=<64hex>
```

Provision that cookie into the target browser context for each host HTTPS origin the device will use (for example with a browser profile or cookie-store tool); `tailremote access` does not modify browsers. Treat the file as a long-lived bearer password. Unattended devices are ordinary approved devices (`unattended: true` is registry metadata only, with the same gate); per-device `revoke` plus a new `device add` is the rotation unit. There is no invite link or QR credential.

### Migration from shared-token Direct access

Shared Direct token authentication is fully retired on all platforms: `tr_auth`/`tr_direct` cookies, `?token=`, `/T/`, `/t/`, `POST /api/auth`, token URLs/QRs/status/settings, `--token-export`, `direct rotate-token`, and approval-off builds or flags are gone. Paths that still carry `?token=` or `/T/` are ignored and get the normal approval gate (or `404` after approval); they never authenticate.

- **Existing devices survive:** approved `tr_device` cookies keep working across the upgrade. There is no `tr_auth` to `tr_device` conversion and no automatic device-registry reset. A legacy Direct token setting is ignored and omitted on the next save.
- **Regenerate links:** old `http://` Direct links and QR codes fail closed. Get the current `https://...#cert=<sha256>` link/QR from the Hub; `tailremote status` prints the current Direct URL and certificate details.
- **Rotate where exposure is possible:** pre-TLS Direct tokens and token cookies (`tr_auth`/`tr_direct`) may have been exposed on untrusted LANs; they no longer authenticate. Review/revoke approved devices you no longer trust (`tailremote access devices`, then `revoke <device-id>`), and re-approve browsers or re-provision unattended devices as appropriate.
- **Move automation:** replace token URLs/QRs with `tailremote access device add --label <text> --unattended --cookie-out <path>` and provision the `tr_device` cookie into the target browser context for each host HTTPS origin.

### Access troubleshooting

| Symptom | Resolution |
| :--- | :--- |
| Browser waits on the pairing page or APIs return `401 approvalRequired` | Approve the pending request: `tailremote access pending`, then `approve <id|code>` (or Hub/panel **Access** view). |
| `tailremote access` reports the local host is not owned or returns `403` | Run as the exact host user: `sudo -u <host-user> tailremote access ...` on Linux/macOS; on Windows as the authorized interactive user or elevated Administrator. |
| `access device add` fails | `--unattended` and `--cookie-out <path>` are required; the target must not already exist and `--cookie-out -` is rejected. On interrupt, run `access devices` and revoke the newest device if needed. |
| Browser shows a certificate warning | Compare the full SHA-256 and short code with the Hub / `tailremote status` / `tailremote tls show`; install/trust the certificate or accept the warning only on a trusted network. |
| `#cert` mismatch or "site changed" | The certificate rotated (SAN/interface change or expiry) or the connection is being intercepted. Verify with the host's Hub/CLI, then re-scan the current link. |
| Old `http://` or `?token=` link fails | Retired; open the current `https://...#cert=<sha256>` link from the Hub. |
| Host's own browser gets `403` on Serve ("Self Tailscale Serve requests are not allowed") | Use Hub/panel **Access > Use this browser** or `tailremote access enroll`, or connect from another tailnet device. |
| Linux `--direct` CLI cannot find the host | Confirm `<config>/local-admin.port` and `local.key` exist, run as the host user, and retry (the CLI verifies the loopback server owner). |

<br />

## How It Compares

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/compare-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/compare-light.svg" />
  <img src="docs/assets/compare-dark.svg" width="800" alt="TailRemote feature comparison matrix against TeamViewer, RustDesk, Parsec, and Moonlight + Sunshine: 0.5 MB native host, any browser viewer without an app, no vendor account or paywall, 120fps hardware HEVC, built-in virtual display and screen match, remote unlock, agent-friendly CLI and SKILL.md, Linux Wayland host, and 3-OS HDR10" />
</picture>
</div>

<details>
<summary>View full text comparison table</summary>

| | **TailRemote** | TeamViewer | RustDesk | Parsec | Moonlight + Sunshine |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Browser viewer (no viewer app)** | **Any browser** | Paid / account | Pro / preview | Chromium (Windows hosts) | No |
| **Host size** | **~0.5 MB** (macOS / Win / Linux) | 65–200 MB | 26–89 MB | 50–120 MB installed (3–5 MB downloader) | 10–43 MB (Sunshine) |
| **No account / paywall** | **Yes** (AGPL-3.0, P2P) | Paid / popups | **Yes** (self-host) | Account / Warp paid | **Yes** |
| **120fps hardware HEVC** | **Yes** | No (60fps max) | **Yes** | **Yes** | **Yes** |
| **Virtual display + Match** | **Yes** (macOS / Win / Linux) | Paid / limited | Windows only | Windows (extras paid) | External VDD |
| **Remote unlock (Lock / UAC)** | **Yes** | **Yes** | **Yes** | **Yes** | **Yes** |
| **Agent-friendly** | **Yes** (CLI + `SKILL.md`) | No | No | No | No |
| **Linux host** | **Yes** (Wayland · [matrix](linux/README.md)) | **Yes** | **Yes** | Client only | **Yes** |
| **HDR10 streaming** | **Yes** | No | No | No | **Yes** |
| **Ad-hoc support (no VPN)** | No | **Yes** | **Yes** | Account | No |
| **4:4:4 chroma** | Planned | No | **Yes** | Paid (Warp) | **Yes** |
| **Gamepad** | Planned | No | No | **Yes** | **Yes** |

</details>

<br />

## Under the Hood

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/arch-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/arch-light.svg" />
  <img src="docs/assets/arch-dark.svg" width="900" alt="TailRemote zero-relay P2P architecture: any browser connects directly to the macOS, Windows, or Linux host via WebRTC DTLS/SRTP over Tailscale WireGuard or LAN with no cloud server" />
</picture>
<br /><br />
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/stack-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/stack-light.svg" />
  <img src="docs/assets/stack-dark.svg" width="900" alt="TailRemote zero-framework native stack: ScreenCaptureKit, DXGI, and Wayland/PipeWire capture; VideoToolbox, NVENC/AMF/QSV, and VA-API HEVC encoding; and custom TailRTC without Electron or Qt" />
</picture>
<br /><br />
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://tailremote.com/api/size-history.svg?theme=dark" />
  <source media="(prefers-color-scheme: light)" srcset="https://tailremote.com/api/size-history.svg?theme=light" />
  <img src="https://tailremote.com/api/size-history.svg?theme=dark" width="900" alt="TailRemote release binary size history chart: signed macOS .dmg, Windows setup.exe, and Linux packages tracked against the 500 KB ceiling across releases" />
</picture>
</div>

<br />

- **Custom pure-C WebRTC engine (`TailRTC`)** - Replaces Google's multi-megabyte `libwebrtc` with a small C11 stack ([`tailrtc/`](tailrtc/README.md)) supporting hardware HEVC/H.264 video (`VideoToolbox`, NVENC, AMF, QuickSync, VA-API), Opus audio (Apple `AudioToolbox` on macOS, in-tree `TailOpus` on Windows & Linux), congestion control, and data channels. Brings the signed macOS `.dmg` down to **`0.51 MB`**.
- **Zero-framework native hosts** - Written directly against OS APIs: pure AppKit and `Network.framework` on macOS, pure Win32/Direct2D and Winsock2 on Windows (`0.53 MB` installer), and pure C11 Wayland Hub UI, PipeWire audio, Wayland/portal capture & input, clipboard, automatic display wake & sleep inhibit, and Wake-on-LAN on Linux ([linux/README.md](linux/README.md)). No WebView, no FFmpeg, and no bundled runtime DLLs.
- **Native HTTPS for LAN / VPN** - All three hosts terminate their own Direct Network TLS in-process (OpenSSL 3 on Linux, Network.framework/Security on macOS, SChannel/CNG/Crypt32 on Windows) with a per-host self-signed P-256 leaf, fingerprint display, and a fail-closed HTTPS-only listener; no reverse proxy or plaintext LAN fallback.
- **Built for desktop and touch** - Opens as a frameless desktop app window on macOS and Windows, or a native Wayland Hub UI on Linux; on phones and tablets, adds a smooth local cursor, floating touch controls with one-handed hold-and-slide drag, OS-aware modifier keys (`⌘ ⌃ ⌥ ⇧` / `Ctrl Win Alt`), **`Maxxing`** / **`Data Saver`** stream modes, and drag-and-drop file transfer (**Downloads**, **Desktop**, **Clipboard**).
- **Virtual displays & remote unlock** - Creates native HiDPI virtual displays on headless Macs, offers a 1-click signed virtual display driver on Windows, supports native virtual displays on Linux (Hyprland, Sway, GNOME, and KDE Plasma 6), and includes an optional local background helper so you can unlock the Lock Screen (Ctrl+Alt+Del), answer UAC prompts, and control elevated apps like Task Manager remotely.
- **Built for real-world edge cases** - Bidirectional clipboard and streaming drag-and-drop file transfer directly over P2P with no cloud relay, mixed-DPI multi-monitor coordinate mapping, full CJK IME and cross-OS modifier/keymap support, automatic software H.264 fallback on legacy or GPU-less hosts, and TWCC congestion adaptation with automatic reconnection on lossy Wi-Fi and cellular networks.

### `TailRTC` vs. Google `libwebrtc` Benchmark

Measured on Apple M3 Pro (`macOS 27.2`, `swift test -c release`, commit `55cca6c`) on a high-entropy modern desktop workload (`1440p120 HEVC`, `4K60 HEVC`, and impaired `1440p60`), driving both Google `libwebrtc` and `TailRTC` into the same black-box `libwebrtc` receiver through a seeded UDP network-impairment proxy (full details in [tailrtc/README.md](tailrtc/README.md)):

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/bench-tailrtc-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/bench-tailrtc-light.svg" />
  <img src="docs/assets/bench-tailrtc-dark.svg" width="900" alt="TailRTC vs. Google libwebrtc Release benchmark on Apple M3 Pro: -87% 1440p120 HEVC steady p99 latency (11.7 vs 87.3 ms, 120.3 fps, 0 drops), -84% 4K60 HEVC full p99 (23.9 vs 151.2 ms, 60.0 fps, 0 drops), -92% congestion step p95 latency (126 vs 1,723 ms), 8.2x FPS under 3% loss + 80 ms RTT, and -96% binary footprint (0.49 MB vs 12.1 MiB)" />
</picture>
</div>

<details>
<summary>View exact TailRTC vs. libwebrtc benchmark numbers</summary>

| Workload (Apple M3 Pro, Release) | TailRTC | Google libwebrtc M158 | Delta |
| --- | ---: | ---: | ---: |
| 1440p120 HEVC · Steady p99 (120.3 fps, 0 vs 20 drops) | **11.7 ms** | 87.3 ms | **-87%** |
| 1440p120 HEVC · Full p99 (351/351 vs 341/361 decoded) | **33.4 ms** | 159.8 ms | **-79%** |
| 4K60 HEVC · Full p99 (60.0 fps, 0 vs 11 drops) | **23.9 ms** | 151.2 ms | **-84%** |
| 1440p60 Step 20→4→15 Mbps · p95 (139 vs 2,930 drops) | **126 ms** | 1,723 ms | **-92%** |
| 1440p60 · 3% Loss + 80 ms RTT (0 queue drops) | **39.6 fps** | 4.8 fps | **8.2×** |
| 79.8 KiB DataChannel Ordered Delivery (SCTP) | **24.9 ms** | 27.0 ms | **-8%** |
| Binary Footprint (compressed signed `.dmg` vs uncompressed arm64 `WebRTC.framework`) | **0.49 MB** | 12.1 MiB | **-96%** |

</details>

### `TailHTTP` Benchmark (macOS, Windows & Linux)

All three hosts replace third-party HTTP libraries (`FlyingFox 0.27.1` on macOS, `cpp-httplib 0.20.1` on Windows, and `GNU libmicrohttpd 1.0.11` on Linux) with purpose-built RFC 9112 HTTP/1.1 servers (`TailHTTP`, zero external HTTP dependencies) verified against black-box contract tests:

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/bench-tailhttp-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/bench-tailhttp-light.svg" />
  <img src="docs/assets/bench-tailhttp-dark.svg" width="900" alt="TailHTTP 3-OS loopback benchmark: macOS vs FlyingFox 0.27.1 (1,901 MiB/s download, 4.25x faster chunked upload, -97% peak RAM), Windows vs cpp-httplib 0.20.1 (715 MiB/s download, 6.46x faster concurrent API, -89% peak RAM), and Linux vs GNU libmicrohttpd 1.0.11 (3,750 MiB/s download, 325.6k req/s 32-client keep-alive, -57% peak RAM, -90% binary size)" />
</picture>
</div>

<details>
<summary>View exact TailHTTP loopback benchmark numbers (macOS · Windows · Linux)</summary>

| Platform & Baseline | Metric | TailHTTP | Baseline | Delta |
| --- | --- | ---: | ---: | ---: |
| **macOS** (M3 Pro, vs. FlyingFox 0.27.1) | 256 MiB Download | **1,901 MiB/s** | 1,163 MiB/s | **1.63×** |
| **macOS** | 256 MiB Upload | **1,025 MiB/s** | 528 MiB/s | **1.94×** |
| **macOS** | 64 MiB Chunked Upload | **513 MiB/s** | 121 MiB/s | **4.25×** |
| **macOS** | 256 MiB Peak RAM | **8.3 MiB** | 267.8 MiB | **-97%** |
| **macOS** | Stripped Binary | **1.47 MiB** | 2.28 MiB | **-35%** |
| **Windows** (i9-14900K, vs. cpp-httplib 0.20.1) | 256 MiB Download | **715 MiB/s** | 388 MiB/s | **1.84×** |
| **Windows** | 256 MiB Upload | **697 MiB/s** | 568 MiB/s | **1.23×** |
| **Windows** | Concurrent API + 256 MiB | **10.2k req/s** | 1.57k req/s | **6.46×** |
| **Windows** | 256 MiB Peak RAM | **30.8 MiB** | 283.4 MiB | **-89%** |
| **Windows** | 32-Client Keep-Alive | **16.8k req/s** | 14.7k req/s | **+15%** |
| **Linux** (Ryzen 5 4600H, vs. libmicrohttpd 1.0.11) | 256 MiB Download | **3,750 MiB/s** | 3,281 MiB/s | **+14%** |
| **Linux** | 256 MiB Upload | **2,929 MiB/s** | 2,561 MiB/s | **+14%** |
| **Linux** | 64 MiB Chunked Upload | **2,189 MiB/s** | 1,791 MiB/s | **+22%** |
| **Linux** | Concurrent API + 256 MiB | **216.9k req/s** | 181.7k req/s | **+19%** |
| **Linux** | 32-Client Keep-Alive (p99 0.35 vs 0.43 ms) | **325.6k req/s** | 277.7k req/s | **+17%** |
| **Linux** | 256 MiB Peak RAM | **2.62 MiB** | 6.14 MiB | **-57%** |
| **Linux** | Stripped Binary | **26.4 KiB** | 260.2 KiB | **-90%** |

</details>

<br />

## CLI & AI Agents

macOS, Windows, and Linux ship a clean `tailremote` CLI with plain-text output for humans and AI agents (see [SKILL.md](SKILL.md)):

```sh
tailremote start                                           # Start host silently & print URL (Linux: tailremote up)
tailremote status                                          # URL, displays, permissions, active sessions & peers
tailremote access pending                                  # Pending browser approval requests & pairing codes
tailremote access approve <id|code>                        # Approve a browser (codes resolve locally)
tailremote access devices                                  # Approved devices (and unattended metadata)
tailremote access revoke <device-id>                       # Revoke a device and close its sessions
tailremote access device add --label "Living room TV" --unattended --cookie-out ./tv.cookie
tailremote access enroll [--open]                          # Approve this host's own browser via Serve
tailremote wake <peer|mac>                                 # Wake a sleeping peer over LAN or Tailnet relay (macOS / Windows)
tailremote display add --width 1920 --height 1080 --hidpi  # Create a 2x HiDPI virtual display (macOS)
tailremote stop                                            # Stop host (Linux: systemctl --user stop tailremote-host.service)
```

Run `tailremote access` as the host user (see [Browser Access, HTTPS & Headless](#browser-access-https--headless)). macOS additionally exposes `tailremote tls show`, `tailremote tls export <path>`, and `tailremote tls rotate`; Windows exposes `tailremote direct rotate-cert`.

<details>
<summary><b>Build from source &amp; development</b></summary>

<br />

```sh
# macOS (Swift 5.10+ / Xcode Command Line Tools)
./macos/install.sh
open ~/Applications/TailRemote.app

# Windows (CMake 3.24+ / Visual Studio 2022 Build Tools)
.\windows\build.ps1 -Architecture x64

# Linux (CMake + Ninja + Wayland + PipeWire + OpenSSL)
cmake -S linux -B linux/build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build linux/build
```

See **[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)** for Apple notarization (`macos/release.sh`), benchmark harness, and E2E test instructions.

**Verification status:** CI is green for Linux and TailRTC (Arch build/CTest, TailRTC C tests with Mbed TLS and OpenSSL 3 under ASan/UBSan, Linux Debug + ASan/UBSan C tests, Direct HTTPS end-to-end test, `.deb` builds/tests on amd64/arm64), the shared web viewer (minifier check, Node unit tests, headless Chromium smoke including the presentation watchdog, DataChannel recovery E2E), Windows (CTest, both raw-TCP HTTP suites, Playwright Edge browser E2E, GUI smoke/fuzzer, packaging/uploads), and macOS on an Intel x64 runner (Swift tests, headless CLI/Direct HTTPS integration, release contract tests). macOS CI runs the CLI/Direct HTTPS integration suites against the debug-only headless test host (the Swift tests are in-process and the release-contract tests are static Python), and does not cover arm64-specific behavior or the packaged GUI app; Windows browser E2E cannot complete the Serve `/enroll` exchange (covered in-process by `test_host_access`), and the Windows raw-TCP fixture does not exercise the production SYSTEM tailscaled peer check. Windows GUI smoke requires an interactive desktop and assumes an en-US UI. See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for commands and remaining limits.

</details>

<br />

## Philosophy

TailRemote is an **opinionated, open-source** (not open-contribution) project maintained clean-room, so external pull requests and suggested code patches or implementations are not needed or accepted (PRs are closed automatically). What genuinely helps is opening an [Issue](https://github.com/LewisOrton/tailremote/issues) with clear bug reports and reproduction steps, test cases, real-world diagnostics (including `tailremote status`), or feature and design directions.

<br />

## Star History

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://tailremote.com/api/stars.svg?theme=dark" />
  <source media="(prefers-color-scheme: light)" srcset="https://tailremote.com/api/stars.svg?theme=light" />
  <img src="https://tailremote.com/api/stars.svg?theme=dark" width="900" alt="TailRemote GitHub Star History chart" />
</picture>
</div>

<br />

## Support

If TailRemote replaced a paid remote desktop subscription or saved you a headache, consider supporting ongoing development:

[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Support%20TailRemote-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=000000)](https://buymeacoffee.com/lewisorton)

---

<div align="center">

<sub>
Licensed under <a href="LICENSE">AGPL-3.0</a> · <a href="SECURITY.md">Security</a> · <a href="THIRD_PARTY_LICENSES.md">Third-Party Licenses</a> · Not affiliated with Tailscale Inc.<br />
Built by <a href="https://lewiso.com/about">Lewis Orton</a> · <a href="https://x.com/mumblinglewis">X (@mumblinglewis)</a> · <a href="https://buymeacoffee.com/lewisorton">Support</a>
</sub>

</div>
