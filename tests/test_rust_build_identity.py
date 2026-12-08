"""Guest build identity and optimized backtraces without the proxy package."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("rustc"), "Rust compiler is required for build identity checks")
class RustBuildIdentityTests(unittest.TestCase):
    def test_guest_build_script_stamps_identity_without_proxy_dependencies(self):
        guest = REPO / "guest/command"
        with tempfile.TemporaryDirectory(prefix="safeyolo-build-identity-") as temporary:
            executable = Path(temporary) / "guest-build-script"
            compiled = subprocess.run(
                ["rustc", "--edition=2024", "build.rs", "-o", str(executable)],
                cwd=guest, capture_output=True, text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            revision = "0123456789abcdef0123456789abcdef01234567"
            for profile, expected in [("debug", "debug"), ("release", "production")]:
                with self.subTest(profile=profile):
                    result = subprocess.run(
                        [str(executable)], cwd=guest, capture_output=True, text=True,
                        env=dict(os.environ, SAFEYOLO_BUILD_REVISION=revision, PROFILE=profile),
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"cargo:rustc-env=SAFEYOLO_BUILD_REVISION={revision}", result.stdout)
                    self.assertIn(f"cargo:rustc-env=SAFEYOLO_BUILD_PROFILE={expected}", result.stdout)
                    self.assertNotIn("SAFEYOLO_DEFINITION_VERSION", result.stdout)
            invalid = subprocess.run(
                [str(executable)], cwd=guest, capture_output=True, text=True,
                env=dict(os.environ, SAFEYOLO_BUILD_REVISION="short-id", PROFILE="debug"),
            )
            self.assertNotEqual(invalid.returncode, 0)
            self.assertIn("must be a full Git object ID", invalid.stderr)

    def test_panic_backtrace_has_function_file_and_line(self):
        source = REPO / "tests/fixtures/build_identity_panic.rs"
        with tempfile.TemporaryDirectory(prefix="safeyolo-panic-backtrace-") as temporary:
            executable = Path(temporary) / "panic-backtrace"
            compiled = subprocess.run(
                ["rustc", "--edition=2024", "--crate-name", "version", "-C", "opt-level=3",
                 "-C", "debuginfo=line-tables-only", str(source), "-o", str(executable)],
                capture_output=True, text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run(
                [str(executable)], capture_output=True, text=True,
                env=dict(os.environ, RUST_BACKTRACE="1"),
            )
            self.assertEqual(result.returncode, 101)
            self.assertRegex(
                result.stderr,
                r"(?m)version::controlled_panic\n\s+at .*tests/fixtures/build_identity_panic\.rs:[1-9][0-9]*",
            )


if __name__ == "__main__":
    if not shutil.which("rustc"):
        raise SystemExit("Rust compiler is required for build identity checks")
    unittest.main()
