# Linux host

Native C11 Wayland host with PipeWire audio, Wayland/portal capture and input, hardware HEVC/H.264 encoding (NVENC, VA-API, and x264/OpenH264 software fallback), native Wayland Hub UI, clipboard sync (`wl-clipboard`), sleep inhibit, Wake-on-LAN, and in-app updates.

## Install

- **Arch Linux / Omarchy (x86_64):**
  ```sh
  sudo pacman -U tailremote-*.pkg.tar.zst
  systemctl --user enable --now tailremote-host.service
  ```
- **Ubuntu 24.04+ / Debian (amd64 / arm64):**
  ```sh
  sudo apt install ./tailremote*amd64.deb   # or tailremote*arm64.deb
  systemctl --user enable --now tailremote-host.service
  ```

Enable HTTPS Certificates in your [Tailscale Admin Console](https://login.tailscale.com/admin/dns) (or switch TailRemote to **LAN / VPN** mode), then run `tailremote status` or open the Hub UI (`tailremote`) to connect.

Browser access over Tailscale Serve, in **LAN / VPN** mode, and on headless Direct mode is **approval-only**. Each browser must be approved from the Hub's **Access** tab, the desktop prompt, or `tailremote access`; approval is always persistent: the only approval action is **Approve**, which trusts the device until it is revoked. There is no one-time approval option. Opening a Serve or Direct Network URL shows a waiting page with a display-only six-letter pairing code; the host shows the same pending request and code, and approving it grants access. Denying a request remembers only its source address (transport and IP). The blocked list is stored on disk in `denied-sources.json` (mode `0600`) in the same configuration directory as approved devices and settings, and persists across host restarts until the source is removed; the Hub's **Access** tab and `tailremote access denied list` show these blocked sources, and **Remove** (or `tailremote access denied remove`) deletes the entry from disk and only lets that source ask again, which does not approve it. Approved devices keep working. The Direct share URL and QR code contain only the HTTPS origin (`https://<ip>:<port>/`), never an access token. The retired shared token and its surfaces (`?token=`, `/T/` and `/t/` links, `tr_auth`, token export/rotation) are rejected and do not authenticate. Legacy `access.json` state, `tr_device` cookies, and previously trusted devices are not migrated: re-approve browsers and re-provision unattended devices. Use LAN / VPN mode only on a trusted private network or inside an encrypted VPN.

On the Linux host, a browser running on the host itself can open this node's own Tailscale Serve URL. It follows the same flow as any other tailnet browser: it gets the waiting page and pairing code, has no access to data routes until approved, and appears as a pending request in the Hub's **Access** tab. Approve it there (matching the pairing code) or with `tailremote access approve <id|code>` to turn it into an approved device; it can be revoked at any time.

### Headless Direct mode and the `access` CLI

`tailremote up --direct` runs the public Direct listener as HTTPS-only on `0.0.0.0` with the same approved-device gate. Remote requests must use TLS. The local admin and CLI channel is an admin-only AF_UNIX socket at `<config>/admin-<bound-port>.sock`, where `<config>` is `$XDG_CONFIG_HOME/tailremote` or `~/.config/tailremote`; the directory is `0700`, the socket is `0600`, and the host accepts only same-UID peers via `SO_PEERCRED`. Admin-only routes return `404` on the Direct and Serve TCP listeners. The host still publishes its bound port in `<config>/local-admin.port` (mode `0600`) so the CLI can find the socket; no `local.key` is generated or read, and the CLI and panel connect to the socket instead of loopback HTTP. `TAILREMOTE_ADMIN_SOCKET` overrides the socket path, but its parent must already exist as a private `0700` directory owned by the user; every ancestor must be a real directory (not a symlink), owned by the user or root, and not group- or world-writable (a root-owned sticky directory such as `/tmp` is allowed). The host validates the immediate parent before binding; the CLI and panel clients validate the parent plus every ancestor before connecting, so an override pointing into a shared directory is refused with a clear error instead of being used; the default per-user socket discovery is unchanged.

```sh
tailremote up --direct --web-dir /usr/share/tailremote/web

# In another shell, as the same user that runs the host:
tailremote status
tailremote access pending                 # requests show a pairing code
tailremote access approve <id|code>       # resolves codes client-side
tailremote access deny <id|code>
tailremote access devices
tailremote access revoke <device-id>
tailremote access denied list
tailremote access denied remove <ip> --transport <serve|direct>
```

`tailremote access list` also shows the current blocked sources. `tailremote access denied list` lists only blocked sources, including entries loaded from disk after a restart. `tailremote access denied remove <ip> --transport <serve|direct>` removes one entry from memory and from `denied-sources.json`; removing it only lets the source request pairing again and does not approve it. Both `denied` commands accept `--json`. You can also remove blocked sources from the Hub's **Access** tab.

For automation, create an **unattended** approved device. The host generates the device id and bearer token, stores only its SHA-256 hashes, and returns the raw token once. The CLI writes it to a new exclusive `0600` file as `tr_sess=<64hex>`; it never prints the token and refuses to overwrite an existing path. Provision that cookie into the target browser context for each host origin the device will use (for example with a browser profile/cookie-store tool); `tailremote access` does not modify browsers.

```sh
tailremote access device add --label "Living room TV" --unattended --cookie-out ./tv.cookie
# file mode 0600, content: tr_sess=<64hex>
```

Run `access` commands as the exact host user, for example `sudo -u <host-user> tailremote access pending`; do not run them as plain root or another account. The admin socket only accepts same-UID clients and its config directory is `0700`, so other accounts cannot connect; a plain root process is rejected when the host runs as another user. Revoking a device immediately invalidates its cookie and closes its sessions.

## Multiple viewers and input control

The Linux host supports up to eight concurrent sessions. Offers no longer replace or displace another session by `clientId`; the host no longer emits `session-replaced` (the viewer keeps handling it for peer and reverse-control compatibility). Every `POST /api/offer` success returns `sessionID`, `sdp`, and a new `sessionToken` (64 lowercase hex characters derived from 32 CSPRNG bytes) with `Cache-Control: no-store`; the token exists only in host memory and is cleared when the session closes. The token is never shown in `/api/status` or any other endpoint.

Control arbitration uses the `input` WebRTC data channel:

- Viewer-to-host control frames are exactly 32 ASCII bytes, space-padded: `input-control-hello`, `input-control-take`, and `input-control-release`. Each is sent once per message; unpadded or malformed control text is ignored and counted. Legacy binary input (including pen/stylus frames), `request-keyframe`, and `video-ready` keep their existing meanings. `sas` remains a no-op on Linux because there is no Ctrl+Alt+Del action; a non-holder `sas` is only counted.
- Host-to-viewer control messages are single JSON text messages: `input-control-state` (`type`, `protocol`, `epoch`, `youControl`, `controller`) and `input-control-denied` (`type`, `protocol`, `action`, `epoch`). Linux only emits a release denial; a non-holder cannot take or inject input.
- Input lease `epoch` starts at 0 on host start and increments once for every accepted lease change (auto-grant, a new holder's Take, holder Release, holder disconnect, or session detach/revoke). The first connected session is auto-granted only when no other live connected session exists and no holder is set; there is no automatic handover. A viewer becomes controller with Take and gives up control with Release.
- Rate limits (per session, monotonic clock): hello at most once per 500 ms; Take+Release share one 250 ms limit; denied output at most once per 1000 ms; remote `POST /api/wake` at most once per 1000 ms. Excess frames are ignored and counted.

Session binding is required on gated actions and `/api/sessions/{id}` routes. Send both `X-TailRemote-Session: <sessionID>` and `X-TailRemote-Session-Token: <sessionToken>`. Missing, partial, malformed, wrong-owner, wrong-token, or closed-session headers return `403` with code `viewer-reload-required`; a valid watch-only session calling a holder-only action returns `403` with code `control-required`. Path ids on `/api/sessions/{id}` must equal the session header. All old-viewer calls to these routes get `viewer-reload-required` before any side effect, so video and read-only GETs continue while stale control UI is forced to reload.

All viewer binary input, including pen/stylus frames, is accepted only from the current holder. The following HTTP actions require the current holder on remote transports: `POST /api/unlock` (except the locked pre-session case below), clipboard writes (every non-GET method), file upload, `GET` and `POST /api/drop-target`, display creation/removal/mode/virtual mutations, and `POST /api/wake` (Serve only; Direct keeps `403 Tailnet access required`, and remote wake is limited to one request per session per second, returning `429` when exceeded). Own-session routes (`/api/sessions/{id}/stats`, `/stream`, `/audio`, `/display`, and `DELETE /api/sessions/{id}`) require a valid bound session but allow watch-only callers. Read-only `GET`s (`/api/status`, `/api/device`, `/api/peers`, `/api/displays`, `/api/displays/{id}/modes`, `/api/clipboard`, `/api/files/download`) stay tokenless, as does `POST /api/offer`. Local AF_UNIX admin/CLI requests bypass tokens and leases. `GET /api/drop-target` is same-origin-gated before any probe.

`/api/status` includes a top-level `inputControl` object on every response: `epoch`, `controller` (`null` or `{label, sinceMs}`), and a nested `counters` object (`inputDroppedNotController`, `controlTakeovers`, `controlReleases`, `gatedDenials` for `unlock`/`wake`/`clipboard`/`upload`/`dropTarget`/`display`, `reloadRequiredDenials`, `invalidControlFrames`, and `rateLimited`). `inputDroppedNotController` counts non-holder binary input frames (0x01-0x09) and non-holder legacy `sas` text. Remote status omits `sessions[].id`; local/admin status retains it and additionally includes top-level `unlockAudit` (`preSessionAttempts`, `preSessionSuccesses`, `preSessionDenials`, `preSessionLimited`). See [docs/MULTI-CLIENT.md](../docs/MULTI-CLIENT.md) for the full protocol and compatibility matrix.

### Locked-screen unlock

When the desktop is locked and `canUnlock` is true with no live RTC-connected session, `POST /api/unlock` is the one pre-session exception to token+holder gating. A cached or new viewer that has an approved `tr_sess` cookie can send `{"password":"..."}` with a matching `Origin` or `Sec-Fetch-Site: same-origin`; local/admin is exempt. The request creates no session, token, lease, or epoch change. On `200 {}` the viewer performs the normal offer and control auto-grant flow. Unlock keeps its 400/401/409/429/503 outcomes, never logs passwords, allows at most five failures per grant within 60 seconds with a global ceiling of 20 failures per 60 seconds, and keeps `unlock_busy` serialization. If a live session exists or the host is unlocked, `/api/unlock` uses the normal token+holder gate. Linux `/api/offer` still returns `409 session-locked` while locked.

### Updates and retired routes

`POST /api/update/install` is local/admin-only and never token-gated: remote Linux listeners return `404`, and the local admin channel returns `409` when `autoInstall` is false, no update is available, or automatic updates are unavailable on the platform. Fork releases are notify-only: when a fork update is available, the Hub UI offers **View Release** and `tailremote update` prints the version and release page; nothing is downloaded or installed automatically, and the web viewer update panel never calls `/api/update/install` for any manifest. Host-local UI/CLI installs keep the legacy automatic behavior only when a manifest omits `autoInstall` or sets it to `true`; to upgrade manually, download the platform asset from the release page, verify it against `SHA256SUMS.txt`, and install it.

`GET`/`POST /api/control-state` is retired on every channel: remote and local/admin listeners all return `404`, and there is no admin replacement. The legacy peer reverse-control probe treats a non-`200` response as "not reverse-controlling" (fail-open) and is tracked as a follow-up.

## Support Matrix

### Tested & Supported

These environments are actively tested on real x86_64 and ARM64 (`.deb`) setups and receive full bugfix support:

| Environment | Packaging | Capture & Input | Audio | Virtual Display | Hardware Video |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **Hyprland** (Omarchy / Arch) | `.pkg.tar.zst` | Native Wayland / wlroots | **Yes** | **Yes** | NVENC / VA-API / SW |
| **Sway** (Arch / Ubuntu / Debian) | `.pkg.tar.zst` / `.deb` | Native Wayland / wlroots | **Yes** | **Yes** | NVENC / VA-API / SW |
| **GNOME Wayland** (Ubuntu 24.04+ / Arch) | `.deb` / `.pkg.tar.zst` | `xdg-desktop-portal` + PipeWire | **Yes** | **Yes**¹ | NVENC / VA-API / SW |
| **KDE Plasma 6 Wayland** (Arch / Ubuntu / Debian) | `.pkg.tar.zst` / `.deb` | `xdg-desktop-portal` + PipeWire | **Yes** | **Yes**² | NVENC / VA-API / SW |

<sub>¹ GNOME virtual displays use `xdg-desktop-portal` with live Match Screen resize; requires a one-time local approval (remembered automatically) and an active unlocked session.</sub><br />
<sub>² KDE virtual displays require Plasma 6.5+ (live Match Screen resize requires Plasma 6.8+) and a one-time local approval (remembered automatically).</sub><br />
<sub>System audio uses PipeWire across all supported sessions. Display wake (DPMS) works on Hyprland and Sway; sleep inhibit works everywhere.</sub>

### Best-Effort

May work via standard Wayland protocols, without per-compositor guarantees:

- Other Wayland compositors implementing `xdg-desktop-portal` (`ScreenCast` + `RemoteDesktop`) + PipeWire, or standard `wlroots` screencopy / virtual-pointer / virtual-keyboard protocols (e.g. Niri, River, COSMIC).
- Other Linux distributions (e.g. Fedora, NixOS, openSUSE) built from source with CMake + Ninja.

### Not Supported

- **X11 sessions** (Wayland only; if you need X11, there is an unofficial community fork at [iamcheyan/tailremotex11](https://github.com/iamcheyan/tailremotex11), which is third-party and not maintained or endorsed by TailRemote).
- Legacy distributions without PipeWire and `xdg-desktop-portal`.

## Requesting New Distros or Compositors

To keep issues organized, please upvote or comment on the pinned **[Linux Support Tracking Issue (#1)](https://github.com/LewisOrton/tailremote/issues/1)** for additional distributions, package formats (`.rpm`, Nix, Flatpak), Wayland compositors, or architectures. Open a separate issue only for concrete bugs on **Tested & Supported** setups above.

## Build from source

Requires CMake 3.20+, Ninja, pkg-config, a C11 compiler, Wayland development headers (`wayland-protocols`), DRM headers (`libdrm-dev` / `libdrm`), OpenSSL (`libssl-dev` / `openssl`), and PAM headers (`libpam0g-dev` / `pam`). Install PipeWire (`libpipewire-0.3-dev`) for audio/portal capture and `libsystemd` (`libsystemd-dev`) for `xdg-desktop-portal` support, plus `libei` (`libei-dev`) for virtual display input (`libxkbcommon` and `wl-clipboard` are runtime dependencies):

```sh
cmake -S linux -B linux/build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build linux/build
```

Run the C contract test suite with:

```sh
ctest --test-dir linux/build --output-on-failure
```
