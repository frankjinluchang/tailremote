import re
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_SH = REPO_ROOT / "macos" / "release.sh"
RELEASE_YML = REPO_ROOT / ".github" / "workflows" / "release.yml"
RELEASE_PACKAGES_YML = REPO_ROOT / ".github" / "workflows" / "release-packages.yml"
TEAM_ID = "ABCDE12345"
DEV_ID = f"Developer ID Application: TailRemote Test ({TEAM_ID})"


def _write_exe(path: Path, content: str) -> None:
    path.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _extract_step_block(yml: str, step_name: str) -> str:
    marker = f"      - name: {step_name}\n"
    start = yml.index(marker)
    rest = yml[start + len(marker) :]
    end = len(rest)
    for idx, line in enumerate(rest.splitlines(keepends=True)):
        if line.startswith("      - ") or (line.startswith("  ") and not line.startswith("    ")):
            end = sum(len(l) for l in rest.splitlines(keepends=True)[:idx])
            break
    return rest[:end]


def _extract_step_run(yml: str, step_name: str) -> str:
    block = _extract_step_block(yml, step_name)
    lines = block.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == "run: |":
            body = []
            for sub in lines[i + 1 :]:
                if sub and not sub.startswith("          "):
                    break
                body.append(sub[10:] if sub.startswith("          ") else "")
            return "\n".join(body)
    raise AssertionError(f"Could not find 'run: |' in step {step_name!r}")


def _extract_job_block(yml: str, job: str) -> str:
    lines = yml.splitlines()
    start = next(i for i, line in enumerate(lines) if line == f"  {job}:")
    end = len(lines)
    for i in range(start + 1, len(lines)):
        if re.match(r"^  [A-Za-z0-9_-]+:\s*$", lines[i]):
            end = i
            break
    return "\n".join(lines[start:end])


class MacOSReleaseContractTest(unittest.TestCase):
    def _run_release(
        self,
        env_overrides: dict[str, str | None],
        stub_env: dict[str, str] | None = None,
        args: tuple[str, ...] = (),
    ):
        with tempfile.TemporaryDirectory(prefix="tailremote-release-test-") as tmp:
            root = Path(tmp)
            macos_dir = root / "macos"
            pkg_dir = macos_dir / "Packaging"
            scripts_dir = root / "tailrtc" / "scripts"
            stub_bin = root / "stub-bin"
            for d in (pkg_dir, scripts_dir, stub_bin):
                d.mkdir(parents=True, exist_ok=True)

            shutil.copy2(RELEASE_SH, macos_dir / "release.sh")
            (macos_dir / "release.sh").chmod(0o755)
            shutil.copy2(REPO_ROOT / "macos" / "Packaging" / "Info.plist", pkg_dir / "Info.plist")

            log_file = root / "calls.log"
            for helper in ("repack-dmg.py", "repack-zip.py"):
                (macos_dir / helper).write_text(
                    textwrap.dedent(
                        f"""
                        import sys
                        with open({str(log_file)!r}, "a", encoding="utf-8") as log:
                            log.write({helper!r} + " " + " ".join(sys.argv[1:]) + "\\n")
                        """
                    ).lstrip("\n"),
                    encoding="utf-8",
                )
            _write_exe(stub_bin / "unzip", "#!/bin/bash\nexit 0\n")
            _write_exe(
                scripts_dir / "build_mbedtls_min.sh",
                f"""
                #!/bin/bash
                echo "build_mbedtls_min" >> "{log_file}"
                """,
            )
            _write_exe(
                macos_dir / "build.sh",
                f"""
                #!/bin/bash
                set -euo pipefail
                echo "build.sh SIGN_IDENTITY=${{SIGN_IDENTITY:-}} HARDENED_RUNTIME=${{HARDENED_RUNTIME:-}}" >> "{log_file}"
                app="$PWD/.build/TailRemote.app"
                mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources/Web"
                printf 'binary' > "$app/Contents/MacOS/TailRemote"
                printf '<html></html>' > "$app/Contents/Resources/Web/index.html"
                """,
            )
            _write_exe(
                stub_bin / "security",
                """
                #!/bin/bash
                [[ "${STUB_SECURITY_FAIL:-0}" == "1" ]] && exit 1
                printf '%s\n' "${STUB_IDENTITIES:-}"
                """,
            )
            _write_exe(
                stub_bin / "hdiutil",
                """
                #!/bin/bash
                printf 'dmg' > "${@: -1}"
                """,
            )
            _write_exe(
                stub_bin / "ditto",
                """
                #!/bin/bash
                printf 'zip' > "${@: -1}"
                """,
            )
            _write_exe(
                stub_bin / "xz",
                """
                #!/bin/bash
                cat >/dev/null
                printf 'xz'
                """,
            )
            _write_exe(
                stub_bin / "lipo",
                f"""
                #!/bin/bash
                echo "lipo $*" >> "{log_file}"
                if [[ "$1" == "-archs" ]]; then
                    printf '%s\\n' "${{STUB_LIPO_ARCHS:-$ARCH}}"
                fi
                """,
            )
            _write_exe(
                stub_bin / "codesign",
                f"""
                #!/bin/bash
                echo "codesign $*" >> "{log_file}"
                target="${{@: -1}}"
                is_dmg=0
                [[ "$target" == *.dmg ]] && is_dmg=1
                if [[ "$1" == "--verify" ]]; then
                    [[ "$is_dmg" == "0" && "${{STUB_CODESIGN_VERIFY_APP_FAIL:-0}}" == "1" ]] && exit 1
                    [[ "$is_dmg" == "1" && "${{STUB_CODESIGN_VERIFY_DMG_FAIL:-0}}" == "1" ]] && exit 1
                    exit 0
                fi
                if [[ "$1" == "-dv" ]]; then
                    if [[ "$is_dmg" == "1" && -n "${{STUB_CODESIGN_DMG_META:-}}" ]]; then
                        printf '%s\n' "${{STUB_CODESIGN_DMG_META}}" >&2
                    else
                        printf '%s\n' "${{STUB_CODESIGN_META:-}}" >&2
                    fi
                    exit 0
                fi
                exit 0
                """,
            )
            _write_exe(
                stub_bin / "xcrun",
                f"""
                #!/bin/bash
                echo "xcrun $*" >> "{log_file}"
                target="${{@: -1}}"
                is_dmg=0
                [[ "$target" == *.dmg ]] && is_dmg=1
                if [[ "$1" == "notarytool" && "${{STUB_NOTARY_FAIL:-0}}" == "1" ]]; then
                    exit 1
                fi
                if [[ "$1" == "notarytool" && "$2" == "submit" ]]; then
                    echo '{{"status":"Accepted","id":"stub-notary-id"}}'
                fi
                if [[ "$1" == "stapler" && "$2" == "staple" ]]; then
                    [[ "$is_dmg" == "0" && "${{STUB_STAPLE_APP_FAIL:-0}}" == "1" ]] && exit 1
                    [[ "$is_dmg" == "1" && "${{STUB_STAPLE_DMG_FAIL:-0}}" == "1" ]] && exit 1
                fi
                if [[ "$1" == "stapler" && "$2" == "validate" ]]; then
                    [[ "$is_dmg" == "0" && "${{STUB_VALIDATE_APP_FAIL:-0}}" == "1" ]] && exit 1
                    [[ "$is_dmg" == "1" && "${{STUB_VALIDATE_DMG_FAIL:-0}}" == "1" ]] && exit 1
                fi
                exit 0
                """,
            )
            _write_exe(
                stub_bin / "spctl",
                f"""
                #!/bin/bash
                echo "spctl $*" >> "{log_file}"
                if [[ "${{@: -1}}" == *.dmg ]]; then
                    [[ "${{STUB_SPCTL_DMG_FAIL:-0}}" == "1" ]] && exit 1
                else
                    [[ "${{STUB_SPCTL_APP_FAIL:-0}}" == "1" ]] && exit 1
                fi
                exit 0
                """,
            )

            default_meta = "\n".join(
                [
                    "CodeDirectory v=20500 size=100 flags=0x10000(runtime) hashes=1+2",
                    f"Authority={DEV_ID}",
                    "Timestamp=Dec 15, 2026 at 00:00:00",
                    f"TeamIdentifier={TEAM_ID}",
                ]
            )
            env = {
                "PATH": f"{stub_bin}:/usr/bin:/bin:/usr/sbin:/sbin",
                "ARCH": "arm64",
                "NOTARY_PROFILE": "tailremote-ci",
                "APPLE_TEAM_ID": TEAM_ID,
                "STUB_IDENTITIES": f'  1) 0123456789ABCDEF "{DEV_ID}"\n     1 valid identities found',
                "STUB_CODESIGN_META": default_meta,
            }
            if stub_env:
                env.update(stub_env)
            for k, v in env_overrides.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = v

            proc = subprocess.run(
                ["bash", str(macos_dir / "release.sh"), *args],
                cwd=macos_dir,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            calls = log_file.read_text(encoding="utf-8") if log_file.exists() else ""
            dist_files = sorted(p.name for p in (macos_dir / "dist").glob("*")) if (macos_dir / "dist").exists() else []
            return proc, calls, dist_files

    def test_succeeds_when_signed_notarized_and_verified(self):
        proc, calls, dist_files = self._run_release({})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(f"SIGN_IDENTITY={DEV_ID} HARDENED_RUNTIME=1", calls)
        self.assertIn("xcrun notarytool submit", calls)
        self.assertIn("xcrun stapler validate", calls)
        self.assertIn("spctl -a -t exec -vvv", calls)
        self.assertIn("spctl -a -t open --context context:primary-signature -vvv", calls)
        self.assertTrue(any(f.endswith(".dmg") for f in dist_files))
        self.assertTrue(any(f.endswith(".zip") for f in dist_files))
        self.assertTrue(any(f.endswith(".tar.xz") for f in dist_files))

    def test_unsigned_mode_builds_adhoc_packages_without_signing_credentials(self):
        # --unsigned must not require NOTARY_PROFILE, a keychain identity, or
        # APPLE_TEAM_ID; it forces ad-hoc signing even when stray credentials
        # are present and never invokes notarytool/stapler/spctl/metadata checks.
        for arch in ("arm64", "x86_64"):
            with self.subTest(arch=arch):
                proc, calls, dist_files = self._run_release(
                    {
                        "ARCH": arch,
                        "NOTARY_PROFILE": None,
                        "APPLE_TEAM_ID": "WRONG99999",
                        "SIGN_IDENTITY": DEV_ID,
                    },
                    {"STUB_SECURITY_FAIL": "1", "STUB_IDENTITIES": ""},
                    ("--unsigned",),
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("SIGN_IDENTITY=- HARDENED_RUNTIME=0", calls)
                self.assertIn("codesign --force --sign - --timestamp=none", calls)
                self.assertIn("codesign --verify --deep --strict", calls)
                self.assertIn("codesign --verify --strict", calls)
                self.assertNotIn("codesign -dv", calls)
                self.assertNotIn("Developer ID Application", calls)
                self.assertNotIn("xcrun", calls)
                self.assertIn("lipo -archs", calls)
                self.assertNotIn("spctl", calls)
                self.assertIn("Built unsigned", proc.stdout)
                self.assertNotIn("Notarized and verified", proc.stdout)
                self.assertIn("repack-zip.py", calls)
                if arch == "arm64":
                    self.assertIn("repack-dmg.py", calls)
                else:
                    self.assertNotIn("repack-dmg.py", calls)
                self.assertIn(f"TailRemote-2.0.0-{arch}.dmg", dist_files)
                self.assertIn(f"TailRemote-2.0.0-{arch}.zip", dist_files)
                self.assertIn(f"TailRemote-2.0.0-{arch}.tar.xz", dist_files)

    def test_release_rejects_wrong_arch_binary_before_packaging(self):
        for arch, wrong_arch in (("arm64", "x86_64"), ("x86_64", "arm64")):
            with self.subTest(arch=arch):
                proc, calls, dist_files = self._run_release(
                    {
                        "ARCH": arch,
                        "NOTARY_PROFILE": None,
                    },
                    {
                        "STUB_LIPO_ARCHS": wrong_arch,
                        "STUB_SECURITY_FAIL": "1",
                    },
                    ("--unsigned",),
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("lipo -archs", calls)
                self.assertIn(
                    f"has architecture '{wrong_arch}', expected '{arch}'",
                    proc.stderr,
                )
                self.assertIn("refusing to package", proc.stderr)
                self.assertNotIn("codesign", calls)
                self.assertNotIn("repack-", calls)
                self.assertEqual(dist_files, [])

    def test_rejects_unknown_argument_before_build(self):
        proc, calls, dist_files = self._run_release({}, args=("--notarize",))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Unknown argument: --notarize", proc.stderr)
        self.assertEqual(calls, "")
        self.assertEqual(dist_files, [])

    def test_fails_before_build_on_missing_or_invalid_credentials(self):
        cases = [
            ({"NOTARY_PROFILE": None}, {}),
            ({}, {"STUB_IDENTITIES": "     0 valid identities found"}),
            ({"SIGN_IDENTITY": "-"}, {}),
            ({"APPLE_TEAM_ID": "WRONG99999"}, {}),
        ]
        for env_overrides, stub_env in cases:
            with self.subTest(env_overrides=env_overrides, stub_env=stub_env):
                proc, calls, _ = self._run_release(env_overrides, stub_env)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(calls, "")

    def test_fails_on_every_artifact_trust_gate(self):
        gate_flags = [
            "STUB_NOTARY_FAIL",
            "STUB_STAPLE_APP_FAIL",
            "STUB_STAPLE_DMG_FAIL",
            "STUB_CODESIGN_VERIFY_APP_FAIL",
            "STUB_CODESIGN_VERIFY_DMG_FAIL",
            "STUB_VALIDATE_APP_FAIL",
            "STUB_VALIDATE_DMG_FAIL",
            "STUB_SPCTL_APP_FAIL",
            "STUB_SPCTL_DMG_FAIL",
        ]
        for flag in gate_flags:
            with self.subTest(flag=flag):
                proc, _, _ = self._run_release({}, {flag: "1"})
                self.assertNotEqual(proc.returncode, 0)

    def test_fails_when_app_or_dmg_codesign_metadata_invalid(self):
        no_runtime = "\n".join(
            [
                "CodeDirectory v=20500 size=100 flags=0x0(none) hashes=1+2",
                f"Authority={DEV_ID}",
                "Timestamp=Dec 15, 2026 at 00:00:00",
                f"TeamIdentifier={TEAM_ID}",
            ]
        )
        proc_rt, _, _ = self._run_release({}, {"STUB_CODESIGN_META": no_runtime})
        self.assertNotEqual(proc_rt.returncode, 0)

        wrong_team = no_runtime.replace("flags=0x0(none)", "flags=0x10000(runtime)").replace(TEAM_ID, "OTHER99999")
        proc_team, _, _ = self._run_release({}, {"STUB_CODESIGN_META": wrong_team})
        self.assertNotEqual(proc_team.returncode, 0)

        dmg_no_ts = "\n".join(
            [
                "CodeDirectory v=20500 size=100 flags=0x0(none) hashes=1+2",
                f"Authority={DEV_ID}",
                f"TeamIdentifier={TEAM_ID}",
            ]
        )
        proc_dmg_ts, _, _ = self._run_release({}, {"STUB_CODESIGN_DMG_META": dmg_no_ts})
        self.assertNotEqual(proc_dmg_ts.returncode, 0)

        dmg_wrong_team = f"{dmg_no_ts}\nTimestamp=Dec 15, 2026 at 00:00:00".replace(TEAM_ID, "OTHER99999")
        proc_dmg_team, _, _ = self._run_release({}, {"STUB_CODESIGN_DMG_META": dmg_wrong_team})
        self.assertNotEqual(proc_dmg_team.returncode, 0)

    def test_release_workflow_enforces_fail_closed_macos_signing(self):
        yml = RELEASE_YML.read_text(encoding="utf-8")

        cert_run = _extract_step_run(yml, "Import Apple Developer ID certificate")
        cert_proc = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", cert_run],
            env={"PATH": "/usr/bin:/bin", "MACOS_CERT_P12": "", "MACOS_CERT_PASSWORD": ""},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(cert_proc.returncode, 0)

        notary_run = _extract_step_run(yml, "Store Apple notarytool profile")
        notary_proc = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", notary_run],
            env={"PATH": "/usr/bin:/bin", "APPLE_ID": "", "APPLE_TEAM_ID": "", "APPLE_APP_PASSWORD": ""},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(notary_proc.returncode, 0)

        build_step = _extract_step_block(yml, "Build and package macOS app")
        self.assertIn("APPLE_TEAM_ID: ${{ secrets.APPLE_TEAM_ID }}", build_step)
        self.assertIn("run: ./macos/release.sh", build_step)
        self.assertNotIn("--unsigned", build_step)
        self.assertNotIn("--unsigned", yml)
        self.assertIn("name: macos-arm64\n          if-no-files-found: error", yml)

    def test_release_packages_publish_requires_full_success_and_fork_tag(self):
        yml = RELEASE_PACKAGES_YML.read_text(encoding="utf-8")
        meta = _extract_job_block(yml, "meta")
        publish = _extract_job_block(yml, "publish")

        self.assertIn("fork_tag: ${{ steps.v.outputs.fork_tag }}", meta)
        self.assertIn('fork_tag="true"', meta)
        self.assertIn('echo "fork_tag=${fork_tag}"', meta)
        self.assertIn(
            "needs: [meta, build-macos, build-windows, build-linux-arch, build-linux-deb, build-android]",
            publish,
        )
        self.assertIn("if: success() && needs.meta.outputs.fork_tag == 'true'", publish)
        self.assertIn("runs-on: ubuntu-latest", publish)
        self.assertIn("timeout-minutes: 10", publish)

    def test_release_packages_publish_write_scope_and_no_secrets(self):
        yml = RELEASE_PACKAGES_YML.read_text(encoding="utf-8")
        publish = _extract_job_block(yml, "publish")

        self.assertEqual(yml.count("contents: write"), 1)
        self.assertIn("permissions:\n      contents: write", publish)
        self.assertRegex(yml, r"(?m)^permissions:\n  contents: read$")
        self.assertNotIn("contents: write", yml.replace(publish, ""))
        self.assertNotIn("secrets.", yml)
        self.assertIn("GH_TOKEN: ${{ github.token }}", publish)
        self.assertIn("GH_REPO: ${{ github.repository }}", publish)

    def test_release_packages_publish_downloads_artifacts_and_creates_release(self):
        yml = RELEASE_PACKAGES_YML.read_text(encoding="utf-8")
        publish = _extract_job_block(yml, "publish")

        self.assertIn(
            "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093",
            publish,
        )
        self.assertNotIn("merge-multiple", publish)
        for name in (
            "release-macos-arm64-unsigned",
            "release-macos-x86_64-unsigned",
            "release-windows-x64-unsigned",
            "release-linux-arch-x86_64-unsigned",
            "release-linux-deb-amd64-unsigned",
            "release-linux-deb-arm64-unsigned",
            "release-android-ci-signed",
        ):
            self.assertIn(f"name: {name}", publish)
        self.assertIn("sha256sum -c SHA256SUMS.txt", publish)
        self.assertIn('gh release create "$TAG" assets/*', publish)
        self.assertIn("--verify-tag", publish)
        self.assertIn(
            '--title "TailRemote ${TAG} (unsigned desktop; CI-signed Android APK)"',
            publish,
        )
        self.assertIn("--notes-file release-notes.md", publish)
        self.assertIn('gh release upload "$TAG" assets/* --clobber', publish)
        self.assertNotIn("--draft", publish)
        self.assertNotIn("--prerelease", publish)
        for phrase in ("UNSIGNED", "NOT NOTARIZED", "Gatekeeper", "SmartScreen", "Android", "release.yml"):
            self.assertIn(phrase, publish)
        for phrase in (
            "public, non-secret",
            "not a publisher-authenticity guarantee",
            "Anyone can sign an APK with that public key",
            "in-place updates signed with the same key",
            "not a debug APK",
            "android-ci-signed.apk",
        ):
            self.assertIn(phrase, publish)
        for stale in (
            "TailRemote-${VERSION}-android-unsigned.apk",
            "release-android-unsigned",
            "Android will reject it until it is signed",
            "The Android APK is an unsigned release build",
            "the APK is an unsigned release build",
        ):
            self.assertNotIn(stale, publish)

    def test_release_packages_builds_and_signs_android_release_apk(self):
        yml = RELEASE_PACKAGES_YML.read_text(encoding="utf-8")
        job = _extract_job_block(yml, "build-android")
        publish = _extract_job_block(yml, "publish")
        compute = _extract_step_block(yml, "Validate Android release version and compute versionCode")
        build = _extract_step_block(yml, "Build unsigned Android release APK")
        verify = _extract_step_block(yml, "Verify unsigned Android release APK")
        sign = _extract_step_block(yml, "Sign and stage Android CI-signed release APK")
        upload = _extract_step_block(yml, "Upload Android CI-signed release package")

        self.assertIn("needs: meta", job)
        self.assertIn("if: success() && needs.meta.outputs.fork_tag == 'true'", job)
        self.assertIn("runs-on: ubuntu-latest", job)
        self.assertIn("timeout-minutes: 30", job)
        self.assertIn("persist-credentials: false", job)
        self.assertIn(
            "actions/setup-java@cf277c60eb25467037889841efdb72551f06f6c3",
            job,
        )
        self.assertIn("java-version: '17'", job)
        self.assertIn(
            "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830",
            job,
        )
        self.assertIn("android/.cxx/mbedtls", job)

        self.assertIn(
            "major * 1000000 + minor * 10000 + patch * 100 + fork",
            compute,
        )
        self.assertIn("fork >= 100", compute)
        self.assertIn(":app:assembleRelease", build)
        self.assertNotIn("assembleDebug", job)
        self.assertIn("working-directory: android", build)
        self.assertIn('-PtailremoteVersionName="$VERSION"', build)
        self.assertIn('-PtailremoteVersionCode="$ANDROID_VERSION_CODE"', build)

        self.assertIn(
            'bash tests/android/verify-build.sh "$RUNNER_TEMP/android-release-evidence" release',
            verify,
        )
        self.assertIn("EXPECT_VERSION_NAME: ${{ needs.meta.outputs.version }}", verify)
        self.assertIn(
            "EXPECT_VERSION_CODE: ${{ steps.android_version.outputs.version_code }}",
            verify,
        )
        self.assertIn("EXPECT_UNSIGNED: 'true'", verify)
        # The raw Gradle output stays unsigned and is verified as such before
        # the separate post-build signing step runs.
        self.assertNotIn("sign-release-apk.sh", verify)
        self.assertNotIn("asset=", verify)
        self.assertNotIn("ci-signed", verify)

        self.assertLess(
            job.index("name: Verify unsigned Android release APK"),
            job.index("name: Sign and stage Android CI-signed release APK"),
        )
        self.assertLess(
            job.index("name: Sign and stage Android CI-signed release APK"),
            job.index("name: Upload Android CI-signed release package"),
        )
        self.assertIn('stage="artifacts/release-android"', sign)
        self.assertIn('asset="TailRemote-${VERSION}-android-ci-signed.apk"', sign)
        for fragment in (
            "bash tests/android/sign-release-apk.sh",
            "--input android/app/build/outputs/apk/release/app-release-unsigned.apk",
            '--output "$stage/$asset"',
            '--keystore "$CI_ANDROID_KEYSTORE"',
            '--alias "$CI_ANDROID_KEY_ALIAS"',
            '--expected-cert-sha256-file "$CI_ANDROID_SIGNER_SHA256_FILE"',
            '--evidence-dir "$RUNNER_TEMP/android-sign-evidence"',
            "CI_ANDROID_KEYSTORE: android/ci-signing/tailremote-ci-public.p12",
            "CI_ANDROID_KEY_ALIAS: tailremote-ci",
            "CI_ANDROID_STORE_PASSWORD: tailremote-ci-public",
            "CI_ANDROID_KEY_PASSWORD: tailremote-ci-public",
            "CI_ANDROID_SIGNER_SHA256_FILE: android/ci-signing/cert-sha256.txt",
            'sha256sum "$asset" > SHA256SUMS.txt',
            "sha256sum -c SHA256SUMS.txt",
            'ls -lh "$stage"',
        ):
            self.assertIn(fragment, sign)
        self.assertNotIn("secrets.", sign)

        self.assertIn(
            "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
            upload,
        )
        self.assertIn("name: release-android-ci-signed", upload)
        self.assertIn(
            "TailRemote-${{ needs.meta.outputs.version }}-android-ci-signed.apk",
            upload,
        )
        self.assertIn("SHA256SUMS.txt", upload)
        self.assertIn("if-no-files-found: error", upload)
        self.assertIn("retention-days: 14", upload)

        self.assertIn("build-android", publish)
        self.assertIn("name: release-android-ci-signed", publish)
        self.assertIn("path: release-artifacts/android", publish)
        self.assertIn(
            "for name in macos-arm64 macos-x86_64 windows-x64 linux-arch-x86_64 linux-deb-amd64 linux-deb-arm64 android; do",
            publish,
        )
        self.assertIn('"TailRemote-${VERSION}-android-ci-signed.apk"', publish)
        self.assertNotIn("android-unsigned.apk", publish)
        self.assertNotIn("release-android-unsigned", publish)
        self.assertIn("not a publisher-authenticity guarantee", publish)
        self.assertIn("public, non-secret", publish)
        self.assertIn("same key", publish)
        self.assertNotIn("Android debug APKs are not included", publish)

        # Exercise the real versionCode shell step, not only its text.
        bash = shutil.which("bash") or "bash"
        with tempfile.TemporaryDirectory(prefix="tailremote-android-version-") as tmp:
            output = Path(tmp) / "github_output"
            for version, expected in (
                ("2.6.1-fork.3", "2060103"),
                ("2.6.1-fork.4", "2060104"),
                ("2.6.1-fork.33", "2060133"),
                ("2.6.2-fork.1", "2060201"),
            ):
                output.write_text("", encoding="utf-8")
                proc = subprocess.run(
                    [
                        bash,
                        "-euo",
                        "pipefail",
                        "-c",
                        _extract_step_run(yml, "Validate Android release version and compute versionCode"),
                    ],
                    env={
                        "PATH": "/usr/bin:/bin",
                        "VERSION": version,
                        "GITHUB_OUTPUT": str(output),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn(
                    f"version_code={expected}",
                    output.read_text(encoding="utf-8"),
                )
                self.assertIn(f"Android versionName={version}", proc.stdout)

            output.write_text("", encoding="utf-8")
            proc = subprocess.run(
                [
                    bash,
                    "-euo",
                    "pipefail",
                    "-c",
                    _extract_step_run(yml, "Validate Android release version and compute versionCode"),
                ],
                env={
                    "PATH": "/usr/bin:/bin",
                    "VERSION": "2.6.1-fork.100",
                    "GITHUB_OUTPUT": str(output),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("below 100", proc.stdout + proc.stderr)

    def test_release_packages_ci_signing_key_pin_and_script(self):
        yml = RELEASE_PACKAGES_YML.read_text(encoding="utf-8")
        signing_dir = REPO_ROOT / "android" / "ci-signing"
        keystore = signing_dir / "tailremote-ci-public.p12"
        pin_file = signing_dir / "cert-sha256.txt"
        readme = signing_dir / "README.md"
        script = REPO_ROOT / "tests" / "android" / "sign-release-apk.sh"
        gitignore = (REPO_ROOT / "android" / ".gitignore").read_text(encoding="utf-8")
        release_yml = RELEASE_YML.read_text(encoding="utf-8")

        self.assertTrue(keystore.is_file())
        self.assertTrue(pin_file.is_file())
        self.assertTrue(readme.is_file())
        self.assertTrue(script.is_file())
        self.assertTrue(script.stat().st_mode & stat.S_IXUSR)

        # The committed keystore is a binary PKCS12 file, not a PEM text blob.
        keystore_bytes = keystore.read_bytes()
        self.assertGreater(len(keystore_bytes), 1000)
        self.assertTrue(keystore_bytes.startswith(b"\x30"))
        self.assertNotIn(b"-----BEGIN", keystore_bytes)

        pin = pin_file.read_text(encoding="utf-8").strip()
        self.assertRegex(pin, r"^[0-9a-f]{64}$")
        readme_text = readme.read_text(encoding="utf-8")
        for fragment in (
            "public, non-secret",
            pin,
            "not a secret",
            "not a publisher-authenticity guarantee",
            "install/update compatibility only",
            "anyone can sign an APK",
            "same key",
            "uninstall",
            "no GitHub Actions `secrets.*` entry",
            "tailremote-ci-public.p12",
            "cert-sha256.txt",
        ):
            self.assertIn(fragment, readme_text)

        script_text = script.read_text(encoding="utf-8")
        for fragment in (
            "--ks-type PKCS12",
            "--ks-pass \"pass:$STORE_PASSWORD\"",
            "--key-pass \"pass:$KEY_PASSWORD\"",
            "--v1-signing-enabled false",
            "--v2-signing-enabled true",
            "--v3-signing-enabled true",
            "--v4-signing-enabled false",
            "--min-sdk-version 24",
            "-P 16 -f 4",
            "-c -P 16 4",
            "CI_ANDROID_STORE_PASSWORD",
            "CI_ANDROID_KEY_PASSWORD",
            "find_android_build_tool apksigner",
            "find_android_build_tool zipalign",
            "Signer.*certificate SHA-256 digest:",
            "certificate SHA-256 mismatch",
            "unexpected v4 .idsig sidecar",
            "Verified using v2 scheme (APK Signature Scheme v2): true",
            "Verified using v3 scheme (APK Signature Scheme v3): true",
            "Verified using v1 scheme (JAR signing): false",
        ):
            self.assertIn(fragment, script_text)
        self.assertNotIn("--v4-signing-enabled true", script_text)

        for fragment in (
            "CI_ANDROID_KEYSTORE: android/ci-signing/tailremote-ci-public.p12",
            "CI_ANDROID_KEY_ALIAS: tailremote-ci",
            "CI_ANDROID_STORE_PASSWORD: tailremote-ci-public",
            "CI_ANDROID_KEY_PASSWORD: tailremote-ci-public",
            "CI_ANDROID_SIGNER_SHA256_FILE: android/ci-signing/cert-sha256.txt",
        ):
            self.assertIn(fragment, yml)
        self.assertNotIn("secrets.", yml)

        # Real signing/notarization stays in the separate manual release lane.
        self.assertNotIn("sign-release-apk", release_yml)
        self.assertNotIn("android-ci-signed", release_yml)
        self.assertNotIn("tailremote-ci-public", release_yml)

        # Real private keys stay ignored; only the public CI key is tracked.
        self.assertIn("*.keystore", gitignore)
        self.assertIn("*.jks", gitignore)
        self.assertIn("ci-signing", gitignore)

    def test_release_packages_publish_generates_and_publishes_fork_update_feed(self):
        yml = RELEASE_PACKAGES_YML.read_text(encoding="utf-8")
        publish = _extract_job_block(yml, "publish")
        generate = _extract_step_block(yml, "Generate fork update feed")
        feed = _extract_step_block(yml, "Publish fork update feed to gh-pages")

        self.assertIn(
            "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
            publish,
        )
        self.assertIn("persist-credentials: false", publish)
        self.assertLess(
            publish.index("name: Checkout repository"),
            publish.index("name: Download macOS arm64 unsigned package"),
        )

        markers = [
            "name: Assemble release assets and combined checksums",
            "name: Generate fork update feed",
            "name: Write release notes",
            "name: Publish GitHub Release",
            "name: Publish fork update feed to gh-pages",
        ]
        positions = [publish.index(marker) for marker in markers]
        self.assertEqual(positions, sorted(positions))

        self.assertIn("VERSION: ${{ needs.meta.outputs.version }}", generate)
        self.assertIn("TAG: ${{ needs.meta.outputs.tag }}", generate)
        for fragment in (
            "node scripts/generate-latest-json.mjs",
            "--version \"$VERSION\"",
            "--tag \"$TAG\"",
            "--repo \"$GITHUB_REPOSITORY\"",
            "--artifacts-dir assets",
            "--output update-feed/latest.json",
            "--release-url \"https://github.com/$GITHUB_REPOSITORY/releases/tag/$TAG\"",
            "--auto-install false",
            "--notes \"TailRemote fork release v$VERSION (unsigned). See the release page and verify the SHA-256 checksums before installing.\"",
        ):
            self.assertIn(fragment, generate)
        for forbidden in ("--r2-base", "dl.tailremote.com", "--auto-install true"):
            self.assertNotIn(forbidden, generate)

        self.assertIn("GH_TOKEN: ${{ github.token }}", feed)
        self.assertIn("VERSION: ${{ needs.meta.outputs.version }}", feed)
        for fragment in (
            "GIT_TERMINAL_PROMPT=0",
            "git init -q \"$pages_dir\"",
            "git -C \"$pages_dir\" remote add origin \"$origin_url\"",
            "ls-remote --exit-code --heads origin gh-pages",
            "fetch --depth=1 -q origin gh-pages",
            "symbolic-ref HEAD refs/heads/gh-pages",
            'if [[ -f "$pages_dir/latest.json" ]]; then',
            '--check-existing-feed "$existing_feed"',
            '--version "$VERSION"',
            "guard_status -eq 3",
            "skipping feed publication",
            "guard_status -ne 0",
            "refusing to overwrite",
            "cp update-feed/latest.json \"$pages_dir/latest.json\"",
            ": > \"$pages_dir/.nojekyll\"",
            "git -C \"$pages_dir\" add -- latest.json .nojekyll",
            "git -C \"$pages_dir\" diff --cached --quiet",
            "nothing to push",
            "user.name='TailRemote Release Bot'",
            "user.email='41898282+github-actions[bot]@users.noreply.github.com'",
            "for attempt in 1 2 3",
            "attempt ${attempt}/3",
            "push -q origin HEAD:refs/heads/gh-pages",
            "Failed to publish fork update feed to gh-pages after 3 attempts",
        ):
            self.assertIn(fragment, feed)
        self.assertIn(
            "auth_header=\"http.https://github.com/.extraheader=AUTHORIZATION: basic ${auth}\"",
            feed,
        )
        self.assertNotIn("credential.helper", feed)
        self.assertNotIn("remote set-url", feed)
        self.assertNotIn("x-access-token@", feed)
        self.assertNotIn("refs/heads/main", feed)
        self.assertNotIn("git merge", feed)
        self.assertNotIn("--force", feed)
        self.assertNotIn("index.html", feed)
        self.assertNotIn("updates.tailremote.com", yml)
        self.assertNotIn("dl.tailremote.com", yml)

    def test_release_packages_action_pins_are_known_full_commit_shas(self):
        yml = RELEASE_PACKAGES_YML.read_text(encoding="utf-8")
        pins = re.findall(r"uses:\s+([^\s@]+)@([^\s#]+)\s*(?:#.*)?$", yml, re.M)
        self.assertTrue(pins, "expected action pins in release-packages.yml")

        # Every external action must be a full lowercase 40-hex commit SHA.
        for action, ref in pins:
            self.assertRegex(
                ref,
                r"^[0-9a-f]{40}$",
                f"{action}@{ref} is not a 40-character lowercase commit SHA",
            )
        expected_actions = {
            "actions/cache",
            "actions/checkout",
            "actions/download-artifact",
            "actions/setup-java",
            "actions/upload-artifact",
        }
        self.assertEqual({action for action, _ in pins}, expected_actions)

        # This workflow must use the same reviewed pins as the other workflows.
        known_good_pins = set()
        for path in sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml")):
            if path == RELEASE_PACKAGES_YML:
                continue
            known_good_pins.update(
                re.findall(
                    r"uses:\s+([^\s@]+)@([0-9a-f]{40})\s*(?:#.*)?$",
                    path.read_text(encoding="utf-8"),
                    re.M,
                )
            )
        for action, ref in pins:
            self.assertIn(
                (action, ref),
                known_good_pins,
                f"{action}@{ref} is not a known pin used by another workflow",
            )

    def test_signed_release_workflow_remains_manual_and_fail_closed(self):
        yml = RELEASE_YML.read_text(encoding="utf-8")
        trigger = yml.split("jobs:", 1)[0]
        self.assertIn("on:\n  workflow_dispatch:", trigger)
        self.assertNotIn("\n  push:", trigger)
        self.assertNotIn("\n  pull_request:", trigger)
        self.assertIn("if: needs.meta.outputs.signing_policy == 'release-signing'", yml)
        self.assertIn("Refusing to overwrite assets on published release", yml)

    def test_release_packages_cross_builds_both_macos_arches_on_intel_runner(self):
        yml = RELEASE_PACKAGES_YML.read_text(encoding="utf-8")
        job = _extract_job_block(yml, "build-macos")

        self.assertNotIn("runner: macos-26\n", job)
        self.assertNotIn("esbuild_pkg: darwin-arm64", job)
        self.assertRegex(
            job,
            r"- arch: arm64\n\s+runner: macos-26-intel\n\s+esbuild_pkg: darwin-x64\n",
        )
        self.assertRegex(
            job,
            r"- arch: x86_64\n\s+runner: macos-26-intel\n\s+esbuild_pkg: darwin-x64\n",
        )
        # The arm64 variant must remain in the matrix and be built explicitly.
        self.assertIn("arch: arm64", job)
        self.assertIn("arch: x86_64", job)
        self.assertIn("capacity constraints", job)
        self.assertIn("run: ./macos/release.sh --unsigned", job)
        assertion = _extract_step_block(
            yml,
            "Assert macOS ${{ matrix.arch }} Mach-O architecture",
        )
        self.assertIn("ARCH: ${{ matrix.arch }}", assertion)
        self.assertIn('archs="$(lipo -archs "$binary")"', assertion)
        self.assertIn('[[ "$archs" != "$ARCH" ]]', assertion)
        self.assertIn("exit 1", assertion)
        # ARCH selects the target Mach-O (and names packages); each build and
        # checksum step must pass it explicitly.
        self.assertEqual(job.count("ARCH: ${{ matrix.arch }}"), 3)
        # Cache Mbed TLS by target arch, not host runner arch, since both
        # variants now run on the Intel runner.
        self.assertIn("mbedtls-macos-${{ matrix.arch }}-", job)
        self.assertNotIn("mbedtls-macos-${{ runner.arch }}", job)
        self.assertIn("name: release-macos-${{ matrix.arch }}-unsigned", job)


if __name__ == "__main__":
    unittest.main()
