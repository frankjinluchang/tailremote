# AGENTS.md

Instructions for coding agents working in this repository.

TailRemote is a native remote desktop host with a shared WebRTC engine (`tailrtc/`) and web viewer (`web/`). This checkout is the `frankjinluchang/tailremote` fork; the upstream project is `LewisOrton/tailremote` (not configured as a git remote here). Build, test, and release commands are documented in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Fork release tags (required)

Every commit pushed to the GitHub fork must have a fork tag based on the current upstream release version:

1. **Determine the upstream version.** Use the latest released upstream version, currently **v2.5.1** (matches the upstream `v2.5.1` tag in this repo). `CHANGELOG.md` currently has a `v2.6.0` section marked "proposed - unreleased"; do not use it until upstream actually releases that version and this fork moves onto it.
2. **Name the tag** `v<upstream-version>-fork.<n>`. The existing anchor is `v2.5.1-fork.1` (commit `2ed3f4a`, based on upstream `v2.5.1`), so the next pushed commit gets `v2.5.1-fork.2`.
3. **Increment `<n>` by 1 for each commit pushed** within the same upstream version (`-fork.2`, `-fork.3`, ...). When the fork moves to a new upstream version, reset `<n>` to `1` (for example, `v2.6.0-fork.1`).
4. **Create an annotated tag**, matching the existing fork tag:
   ```sh
   git tag -a v2.5.1-fork.2 -m "TailRemote fork release v2.5.1-fork.2"
   ```
5. **Push the commit and its tag together** to the GitHub fork remote, `origin` (`https://github.com/frankjinluchang/tailremote`):
   ```sh
   git push origin main
   git push origin v2.5.1-fork.2
   ```
   Only the fork remote (`origin`) receives fork tags; never push fork tags to upstream.
