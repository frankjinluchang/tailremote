# AGENTS.md

Instructions for coding agents working in this repository.

TailRemote is a native remote desktop host with a shared WebRTC engine (`tailrtc/`) and web viewer (`web/`). This checkout is the `frankjinluchang/tailremote` fork; the upstream project is `LewisOrton/tailremote` (not configured as a git remote here). Build, test, and release commands are documented in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Fork release tags (required)

Every commit pushed to the GitHub fork must have a fork tag based on the current upstream release version:

1. **Determine the upstream version.** Use the latest released upstream version, currently **v2.6.1** (matches the upstream `v2.6.1` tag; the fork's merge also includes upstream's post-release commit `322f71e`, which updates README installer sizes). `CHANGELOG.md` has one `## v2.6.1` section containing the upstream release notes plus a `### Fork release (v2.6.1-fork.1)` subsection; do not add another `## v2.6.1` heading for fork changes.
2. **Name the tag** `v<upstream-version>-fork.<n>`. The previous fork line ended at `v2.6.0-fork.33`. Moving onto upstream `v2.6.1` resets `<n>` to `1`, so the next pushed commit gets `v2.6.1-fork.1`.
3. **Increment `<n>` by 1 for each commit pushed** within the same upstream version (`-fork.2`, `-fork.3`, ...). When the fork moves to a new upstream version, reset `<n>` to `1` (for example, `v2.6.2-fork.1`).
4. **Create an annotated tag**, matching the existing fork tags:
   ```sh
   git tag -a v2.6.1-fork.1 -m "TailRemote fork release v2.6.1-fork.1"
   ```
5. **Push the commit and its tag together** to the GitHub fork remote, `origin` (`https://github.com/frankjinluchang/tailremote`):
   ```sh
   git push origin main
   git push origin v2.6.1-fork.1
   ```
   Only the fork remote (`origin`) receives fork tags; never push fork tags to upstream. Never force-push the branch or tags; every pushed commit gets the next fork tag.
