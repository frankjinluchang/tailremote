# AGENTS.md

Instructions for coding agents working in this repository.

TailRemote is a native remote desktop host with a shared WebRTC engine (`tailrtc/`) and web viewer (`web/`). This checkout is the `frankjinluchang/tailremote` fork; the upstream project is `LewisOrton/tailremote` (not configured as a git remote here). Build, test, and release commands are documented in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Fork release tags (required)

Every commit pushed to the GitHub fork must have a fork tag based on the current upstream release version:

1. **Determine the upstream version.** Use the latest released upstream version, currently **v2.6.1** (matches the upstream `v2.6.1` tag; the fork's merge also includes upstream's post-release commit `322f71e`, which updates README installer sizes). `CHANGELOG.md` has one `## v2.6.1` section containing the upstream release notes plus the fork subsections (`### Fork release (v2.6.1-fork.1)` through the current fork release); do not add another `## v2.6.1` heading for fork changes.
2. **Name the tag** `v<upstream-version>-fork.<n>`. The previous fork line ended at `v2.6.0-fork.33`; the current upstream `v2.6.1` line has already published `v2.6.1-fork.1` and `v2.6.1-fork.2`, so the next pushed commit gets `v2.6.1-fork.3`.
3. **Increment `<n>` by 1 for each commit pushed** within the same upstream version (`-fork.2`, `-fork.3`, ...). When the fork moves to a new upstream version, reset `<n>` to `1` (for example, `v2.6.2-fork.1`).
4. **Create an annotated tag**, matching the existing fork tags:
   ```sh
   git tag -a v2.6.1-fork.3 -m "TailRemote fork release v2.6.1-fork.3"
   ```
5. **Push the commit and its tag together** to the GitHub fork remote, `origin` (`https://github.com/frankjinluchang/tailremote`):
   ```sh
   git push origin main
   git push origin v2.6.1-fork.3
   ```
   Only the fork remote (`origin`) receives fork tags; never push fork tags to upstream. Never force-push the branch or tags; every pushed commit gets the next fork tag.

## Fork facts (current)

- **Host-only web client.** The viewer loads every resource from the host: its HTML, scripts, styles, icons, manifest, and the eight non-English locale packs at `/i18n/<lang>.json`; English is embedded in `web/i18n.js`. There is no CDN or other client-side external web resource, the viewer fetches only same-origin host assets and `/api/*` endpoints, and it opens the fork release page only from a user-clicked **View Release** link. Host locale packs use the `tailremote.i18n.host.` cache namespace and stale `tailremote.i18n.` entries are purged. `I18N_VERSION` must match the packs (`python3 scripts/minify-web.py --check`).
- **Fork update feed.** Linux, macOS, and Windows hosts check `https://frankjinluchang.github.io/tailremote/latest.json` over HTTPS, never the upstream feed. Comparison is fork-aware (`2.6.1-fork.N`: numeric base, then numeric `N`); a fork-tagged build is never offered an upstream (non-fork) version; manifests without `autoInstall` keep the legacy auto-install behavior.
- **Unsigned releases are notify-only.** The fork feed sets `"autoInstall": false`, so the native UIs, web viewer, and CLI show **View Release** and **Later** and never download or install; `POST /api/update/install` returns `409`. Users upgrade manually after verifying the release's `SHA256SUMS.txt`.
- **Feed publication.** `.github/workflows/release-packages.yml` (the push-triggered unsigned lane) generates the feed with `scripts/generate-latest-json.mjs` and, for fork-tagged fully successful runs only, commits `latest.json` and `.nojekyll` to `gh-pages` for GitHub Pages. `.github/workflows/release.yml` is the separate manual signed/notarized lane; do not modify it for feed work.
- **Docs.** Build, test, locale-pack, and feed instructions are in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md); the security trust model is in [SECURITY.md](SECURITY.md). Locale packs ship in every host artifact; update them via the process in docs/DEVELOPMENT.md.
