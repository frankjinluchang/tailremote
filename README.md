<div align="center">

<img src="docs/assets/logo.png" width="88" height="88" alt="TailRemote" />

# TailRemote (fork)

**A fork of [LewisOrton/tailremote](https://github.com/LewisOrton/tailremote) with stricter remote-access defaults and additional host and UI preferences, based on upstream v2.6.1.**

</div>

> **Fork notice:** This repository is [frankjinluchang/tailremote](https://github.com/frankjinluchang/tailremote), a fork of [LewisOrton/tailremote](https://github.com/LewisOrton/tailremote). Upstream is the original project; see the [upstream repository](https://github.com/LewisOrton/tailremote) for general product information, native apps, and upstream support and community links. This README covers only what the fork changes and how to build, use, and verify it. The fork is currently based on upstream **v2.6.1**.

TailRemote is a native remote desktop host for macOS, Windows, and Linux (Wayland). It streams the host desktop to a browser over WebRTC (peer-to-peer) through Tailscale Serve or a Direct LAN/VPN connection, using the shared C11 WebRTC engine in [`tailrtc/`](tailrtc/README.md) and the embedded web viewer in `web/`. Upstream features remain part of the fork except where the changes below adjust them.

## Fork features on top of upstream v2.6.1

### Remote access security

- **HTTPS-only remote access.** Every non-loopback remote connection must use TLS. Direct Network and headless `--direct` are TLS-only (TLS 1.2 minimum) and fail closed for non-loopback peers; plaintext HTTP is limited to the loopback Tailscale Serve backend leg (`http://127.0.0.1:<port>`), while the Serve remote leg remains HTTPS terminated by Tailscale. The local admin/CLI channel is an admin-only AF_UNIX socket, not loopback TCP. Direct share URLs and QR codes are origin-only `https://` addresses. Direct uses a per-host self-signed ECDSA P-256 certificate with SANs, 397-day validity, and key-stable renewal, so browsers show the usual self-signed warning while native `hostKey` pinning stays stable. (Upstream v2.6.1 serves TLS and plaintext HTTP on the same Direct port; the fork closes plaintext.)
- **Approval required for every browser, on Serve and Direct.** A browser must be approved on the host before it can use the host, whether it connects through Tailscale Serve or Direct Network. That includes a browser on the host itself opening the host's own Tailscale Serve URL: it follows the same pending and approval path as any other device and is not special-cased. On first visit the browser waits on a pairing page with a display-only six-letter code; the host operator matches it to the pending row and chooses **Allow Once**, **Always Trust**, or **Deny**. The pairing code never authenticates. Pending requests are capped at 16 (4 per source IP) with a 600 s TTL, up to 64 devices are tracked, and revoking a device closes its active sessions. Until approved, a browser cannot access data routes or media. Decisions are made locally on the host through the Access view, the native host prompt where available, or the CLI; a headless or locked host leaves pending requests queued for the Access view/CLI. (Upstream v2.6.1 gates Direct only; Serve is left to Tailscale ACLs.)
- **Approved device provisioning and management.** Pending requests and approved/trusted devices can be listed, approved, denied, and revoked from the local host UI/panel and the `tailremote access` CLI (`list`, `pending`, `devices`, `approve`, `deny`, `revoke`). The host can also provision TLS-only approved devices locally for unattended or headless use, such as automation that must reconnect without someone at the host: `tailremote access device add --label <text> --unattended --cookie-out <path>` writes `tr_sess=<token>` once to an exclusive private file (`0600` or owner-only ACL), rejects `--cookie-out -`, and never prints the raw token; the same token and device id work with the native credential exchange. Device administration is local-only through the admin AF_UNIX socket and is not reachable on Serve or Direct; run access commands as the host user (on Windows, the authorized interactive user or an elevated Administrator). Other local users can enqueue pending requests within the caps, but cannot approve them.
- **6-character code login and `/T/` links removed.** The upstream 6-character Direct code login and `/T/<code>`/`/t/<code>` links are gone: those paths return 404 without setting a session cookie, and `/api/auth-info` advertises only `approval` and `credential` (native `/api/auth` accepts `credential` only). The shared Direct token and its rotate CLI/UI are also retired. Share URLs and QR codes are origin-only; old `http://` or `/T/` links fail and require normal approval. External native clients must use approval or pre-provisioned credentials. The six-letter code shown on the waiting page is display-only and never authenticates.
- **No legacy device migration.** Approved devices from previous versions are not imported: existing upstream trusted devices/credentials and the old fork `tr_device`/`access.json` state are ignored, and old cookies stop authenticating. Browsers must be re-approved and unattended automation re-provisioned with a new `tr_sess` cookie or native credential.

### Host, UI, and input preferences

- **Firewall and port guidance in the UI.** The Linux panel, macOS Hub, and Windows panel show inline firewall guidance for the active mode: allow inbound TCP 7443 and UDP 1024-65535 for Tailscale, or TCP 7444 (or the configured Direct port) and UDP 1024-65535 for Direct.
- **Linux panel cursor stopgap.** The Linux panel no longer loads or renders its own Xcursor theme through private `libwayland-cursor` code; the compositor draws the default system cursor. The panel's hand-pointer hover cue is dropped. Host-side cursor capture and overlay code is unchanged.
- **Embedded-cursor preference.** A host `embeddedCursor` preference (enabled by default) is exposed in `GET /api/status` and can be changed through the local-only `POST /api/embedded-cursor` admin-socket endpoint or a Host options toggle in the Linux panel. When enabled, Linux portal capture prefers the embedded cursor; metadata-first behavior remains when it is disabled or unavailable.
- **Scroll-direction preference and wheel inversion.** A host `scrollDirection` preference (`natural` by default, or `traditional`) is exposed in `GET /api/status` and can be changed through the local-only `POST /api/scroll-direction` admin-socket endpoint or a Host options toggle in the Linux panel. `natural` inverts mouse and trackpad wheel input live; touch-gesture and inertia events carrying the `0x04` flag are not inverted.
- **Match-my-screen defaults to 1x.** Match and auto-match no longer choose Retina mode from the viewer's `devicePixelRatio`; Match sends 1x by default while the explicit 1x/2x Retina choice remains available.
- **Touch-gesture wheel flag.** Custom two-finger scroll and its inertia sends set the `0x04` touch-gesture marker bit in the binary wheel frame; ordinary DOM and virtual wheel events leave it clear.

### Local-admin hardening and tooling

- **Stricter browser-origin and settings-override checks.** Same-origin matching is strict: a missing or empty `Origin` no longer counts as a match. State-changing authenticated browser requests must carry a matching `Origin` or `Sec-Fetch-Site: same-origin` (local admin-socket and CLI requests are exempt), and settings-path overrides are validated before use.
- **Local AF_UNIX admin channel, `status --json`, and Waybar.** On Linux, macOS, and Windows, the local admin API (approval, device management, host-control/settings routes, and update/pairing actions) is served only on an admin-only AF_UNIX socket. Linux uses `<config>/admin-<bound-port>.sock` (`<config>` is `$XDG_CONFIG_HOME/tailremote` or `~/.config/tailremote`; `0700` directory, `0600` socket, same-UID `SO_PEERCRED` check, lock and stale/symlink safety); macOS uses `~/Library/Application Support/TailRemote/admin-<bound-port>.sock` (`0700`/`0600`, `getpeereid` UID check, lock, inode-guarded unlink, 32-connection limit, fails closed when the path exceeds the 103-byte `sun_path` limit); Windows uses `%ProgramData%\TailRemote\admin-<port>.sock` with a protected DACL for SYSTEM, Administrators, and the authorized active-console user (per-path lock, AF_UNIX reparse checks, identity-checked unlink). Admin-only routes return `404` on Serve and Direct, socket requests ignore `Host`, `Origin`, proxy headers, and the retired `X-TailRemote-Local` header, and admin responses strip `Set-Cookie` and use `Cache-Control: no-store`. No `local.key` is generated or read; legacy files are removed after the socket is live. `TAILREMOTE_ADMIN_SOCKET` overrides the path under a pre-existing private parent (Linux/macOS `0700` user-owned; Windows validated parent/ancestor ACLs), and clients on Windows, macOS, and Linux validate the override parent and ancestors before connecting and fail closed with a clear error; default socket discovery is unchanged. The CLI on all platforms, the Linux panel and Waybar script, the Windows panel/tray and pairing prompt, and local status paths use the socket; the macOS Hub remains in-process. The Linux panel and CLI do not fall back to loopback TCP port 7443, and Linux `tailremote status --json` returns machine-readable host status for the bundled Waybar custom-module script at `linux/packaging/waybar-tailremote.sh`.

### Packaging and releases

- **Debian packaging dependency cleanup.** The `.deb` runtime dependencies drop the now-unused `libwayland-cursor0` (follow-up to the Linux panel cursor stopgap).
- **Fork release tags.** Fork release tags are annotated and named `v<upstream-version>-fork.<n>`, numbered from `1` per upstream version. The previous line ended at `v2.6.0-fork.33`; after moving to upstream v2.6.1 the next pushed commit gets `v2.6.1-fork.1`, and subsequent commits on the same upstream version increment `<n>`. `<n>` resets to `1` on a new upstream version. Only the fork remote (`origin`) receives fork tags; never push fork tags to upstream.

## Quick start

1. **Build or install from this repository.** Follow [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for build, test, and packaging commands, and the platform setup in [linux/README.md](linux/README.md) and [windows/README.md](windows/README.md) (macOS build and install instructions are in `docs/DEVELOPMENT.md`). Upstream-published binaries and native apps are not built from this repository and do not include the fork changes.
2. **Start the host and open its URL or QR code in a browser.** Use the Tailscale Serve URL in Tailscale mode or the Direct Network `https://` link/QR in LAN/VPN mode. For Tailscale mode, enable HTTPS certificates in the Tailscale admin console as usual.
3. **Approve the browser on the host.** The first request waits for local approval; approve it from the host UI/panel or the CLI (`tailremote access pending`, then `approve <id|code>`). The approved device can be listed and revoked later from the same place.

## Documentation

- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) - build, test, packaging, and release details.
- [SECURITY.md](SECURITY.md) - security model, approval and local-admin boundaries, TLS requirements, and trust limits.
- [CHANGELOG.md](CHANGELOG.md) - upstream release notes plus the fork's changes.
- [linux/README.md](linux/README.md) and [windows/README.md](windows/README.md) - platform setup and requirements.
- [`tailrtc/README.md`](tailrtc/README.md) - the shared WebRTC engine.

## License and credits

This fork is licensed under **AGPL-3.0**; see [LICENSE](LICENSE). Third-party components are listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

TailRemote was created by Lewis Orton and is maintained upstream at [LewisOrton/tailremote](https://github.com/LewisOrton/tailremote). This fork is maintained at [frankjinluchang/tailremote](https://github.com/frankjinluchang/tailremote), based on upstream v2.6.1, and retains the upstream license and notices. TailRemote is not affiliated with Tailscale Inc.
