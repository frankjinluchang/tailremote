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

Browser access is **approval-only**. In **LAN / VPN** mode and on headless Direct mode, each browser is approved once from the Hub's **Access** tab or with `tailremote access`. Opening the Direct Network URL shows a pairing code on the viewer and the same pending request on the host; approve it to grant that browser access. The Direct URL is the base HTTPS origin plus the non-secret certificate fingerprint fragment (`#cert=<sha256>`); it carries no access token. The retired shared token and all of its surfaces (`?token=`, `/T/`, `/t/`, `tr_auth`, `/api/auth`, token export/rotation) are rejected and do not authenticate. Use LAN / VPN mode only on a trusted private network or inside an encrypted VPN.

On the Linux host, a browser running on the host itself is treated as a self-source Tailscale Serve request and is refused until enrolled. Open the Hub's **Access** tab and choose **Use this browser** under **This Browser**. The Hub starts a single-use, 120-second enrollment and opens `http://127.0.0.1:<port>/enroll`, which is served only to a browser on this host running as the same user. Click **Approve this browser** to add that browser as a normal approved device; it can be revoked from **Approved Devices** at any time. Only a browser-generated verifier's SHA-256 challenge is armed on the loopback page, and the verifier never appears in a URL, log, or the access registry. Other tailnet browsers continue to pair and wait for approval from the Access tab. Self-enrollment is unavailable in headless `--direct` mode.

### Headless Direct mode and the `access` CLI

`tailremote up --direct` runs the public Direct listener as HTTPS-only on `0.0.0.0`, with the same approved-device gate and no Hub UI. It also starts a plain-HTTP loopback admin listener on an ephemeral port. The admin port and local key are published with mode `0600` as `<config>/local-admin.port` and `<config>/local.key`; the CLI discovers them automatically and verifies that the loopback server socket belongs to the same user before sending the key. The public Direct listener rejects local-key admin routes.

```sh
tailremote up --direct --web-dir /usr/share/tailremote/web

# In another shell, as the same user that runs the host:
tailremote status
tailremote access pending                 # requests show a pairing code
tailremote access approve <id|code>       # resolves codes client-side
tailremote access deny <id|code>
tailremote access devices
tailremote access revoke <device-id>
```

For automation, create an **unattended** approved device. The host generates the device id and bearer cookie, stores only its SHA-256 hash, and returns the raw value once. The CLI writes it to a new exclusive `0600` file as `tr_device=<64hex>`; it never prints the cookie and refuses to overwrite an existing path. Provision that cookie into the target browser context for each host origin the device will use (for example with a browser profile/cookie-store tool); `tailremote access` does not modify browsers.

```sh
tailremote access device add --label "Living room TV" --unattended --cookie-out ./tv.cookie
# file mode 0600, content: tr_device=<64hex>
```

Run `access` commands as the exact host user, for example `sudo -u <host-user> tailremote access pending`; do not run them as plain root or another account, because the admin listener only accepts same-UID loopback clients and its files are not readable by other users. Revoking a device immediately invalidates its cookie.

For an existing Serve deployment, `tailremote access enroll` starts the same single-use, 120-second same-host enrollment URL and `tailremote access enroll --cancel` cancels it. Headless `--direct` has no Serve listener, so `access enroll` reports that Tailscale Serve is unavailable.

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
