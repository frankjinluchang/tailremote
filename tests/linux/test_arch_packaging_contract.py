import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PKGBUILD = REPO_ROOT / "linux" / "packaging" / "arch" / "PKGBUILD"

# https://semver.org — note that underscores are never valid in SemVer
# prerelease or build identifiers.
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)
# Arch pkgver may only contain letters, digits, dots, and underscores.
ARCH_PKGVER_RE = re.compile(r"^[0-9A-Za-z._]+$")


def _write_exe(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


class ArchPackagingContractTest(unittest.TestCase):
    def _build_with_pkgver(self, pkgver: str) -> tuple[list[str], str]:
        with tempfile.TemporaryDirectory(prefix="tailremote-arch-contract-") as tmp:
            root = Path(tmp)
            stub_bin = root / "stub-bin"
            stub_bin.mkdir()
            cmake_log = root / "cmake.log"

            pkgbuild_text = PKGBUILD.read_text(encoding="utf-8")
            # Mirror the release workflows: sed -i "s/^pkgver=.*/pkgver=${PKGVER}/"
            rewritten, count = re.subn(
                r"^pkgver=.*$", f"pkgver={pkgver}", pkgbuild_text, count=1, flags=re.M
            )
            self.assertEqual(count, 1, "PKGBUILD must define pkgver=")
            pkgbuild = root / "PKGBUILD"
            pkgbuild.write_text(rewritten, encoding="utf-8")

            _write_exe(
                stub_bin / "cmake",
                """
                #!/usr/bin/env bash
                printf '%s\\n' "$*" >> "$CMAKE_LOG"
                exit 0
                """.lstrip("\n"),
            )

            env = os.environ.copy()
            env["PATH"] = f"{stub_bin}:{env.get('PATH', '')}"
            env["PKGBUILD_FILE"] = str(pkgbuild)
            env["WORK_ROOT"] = str(root)
            env["TAILREMOTE_SRC_DIR"] = str(REPO_ROOT)
            env["CMAKE_LOG"] = str(cmake_log)
            env["PKGVER_OUT"] = str(root / "pkgver.out")
            env["CFLAGS"] = ""
            env["CXXFLAGS"] = ""

            proc = subprocess.run(
                [
                    "bash",
                    "-c",
                    'set -e\n'
                    'source "$PKGBUILD_FILE"\n'
                    'srcdir="$WORK_ROOT/srcdir"\n'
                    'startdir="$WORK_ROOT/pkgdir"\n'
                    "build\n"
                    'printf "%s" "$pkgver" > "$PKGVER_OUT"\n',
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"build() failed:\n{proc.stderr}")
            log = cmake_log.read_text(encoding="utf-8")
            versions = re.findall(r"-DTAILREMOTE_VERSION=(\S+)", log)
            pkgver_out = (root / "pkgver.out").read_text(encoding="utf-8")
            return versions, pkgver_out

    def test_pkgbuild_passes_strict_semver_to_cmake_while_pkgver_stays_arch_valid(self):
        cases = (
            ("2.6.0-fork.29", "2.6.0_fork.29"),
            ("2.6.0-g08d5ea8", "2.6.0_g08d5ea8"),
            ("2.6.0", "2.6.0"),
            ("2.6.0-rc.1", "2.6.0_rc.1"),
            ("2.6.0-alpha-1", "2.6.0_alpha_1"),
        )
        for raw_version, pkgver in cases:
            with self.subTest(raw_version=raw_version):
                self.assertRegex(pkgver, ARCH_PKGVER_RE)
                self.assertNotIn("-", pkgver)
                self.assertRegex(raw_version, SEMVER_RE)

                # The same transform the release workflows apply before sed.
                self.assertEqual(pkgver, raw_version.replace("-", "_"))
                versions, pkgver_after_build = self._build_with_pkgver(pkgver)
                self.assertEqual(
                    versions,
                    [raw_version],
                    f"CMake must receive the raw SemVer {raw_version!r}, got {versions!r}",
                )
                self.assertEqual(pkgver_after_build, pkgver)
                self.assertRegex(pkgver_after_build, ARCH_PKGVER_RE)

    def test_sanitized_pkgver_is_not_strict_semver(self):
        # Regression guard for the failure mode: the old code passed pkgver
        # directly to CMake, and an underscore breaks the strict SemVer parser.
        self.assertIsNone(SEMVER_RE.fullmatch("2.6.0_fork.29"))
        self.assertIsNotNone(SEMVER_RE.fullmatch("2.6.0-fork.29"))


if __name__ == "__main__":
    unittest.main()
