"""Binary source identity, library profiles and optimized backtraces."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PANIC_FRAME = re.compile(
    r"(?m)^[ \t]*[0-9]+: (?:version::)?controlled_panic\n"
    r"[ \t]+at .*tests/fixtures/build_identity_panic\.rs:[1-9][0-9]*(?::[1-9][0-9]*)?[ \t]*$"
)


@pytest.mark.parametrize("working_directory", [".", "proxy"])
@pytest.mark.parametrize("driver_status", [0, 37])
@pytest.mark.parametrize("supplied_directory", [False, True])
def test_arm64_linker_uses_active_toolchain_and_preserves_arguments(tmp_path, working_directory, driver_status, supplied_directory):
    commands = tmp_path / "commands"
    commands.mkdir()
    libdir = tmp_path / "Rust toolchain/rustlib/aarch64-unknown-linux-gnu/lib"
    libdir.mkdir(parents=True)
    linkers = tmp_path / "Selected Rust LLD" if supplied_directory else libdir.parent / "bin/gcc-ld"
    linkers.mkdir(parents=True)
    (linkers / "ld.lld").touch(mode=0o755)
    rustc = commands / "selected-rustc"
    rustc.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$RUSTC_CALLS"\nprintf "%s\\n" "$TARGET_LIBDIR"\n')
    rustc.chmod(0o755)
    driver = commands / "gcc"
    driver.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$DRIVER_CALLS"\nexit "$DRIVER_STATUS"\n')
    driver.chmod(0o755)
    root_config = tomllib.loads((REPO / ".cargo/config.toml").read_text())
    assert set(root_config) == {"include"}
    canonical = (REPO / ".cargo" / root_config["include"][0]).resolve()
    assert canonical == REPO / "proxy/.cargo/config.toml"
    config = tomllib.loads(canonical.read_text())
    linker = canonical.parent.parent / config["target"]["aarch64-unknown-linux-gnu"]["linker"]
    arguments = ["object with spaces.o", "@linker arguments", "-o", "output file"]
    result = subprocess.run([str(linker), *arguments], cwd=REPO / working_directory,
                            capture_output=True, text=True,
                            env=dict(os.environ, PATH=str(commands) + os.pathsep + os.defpath, RUSTC=str(rustc), TARGET_LIBDIR=str(libdir),
                                     SAFEYOLO_RUST_LLD_DIR=str(linkers) if supplied_directory else "",
                                     RUSTC_CALLS=str(tmp_path / "rustc-calls"), DRIVER_CALLS=str(tmp_path / "driver-calls"),
                                     DRIVER_STATUS=str(driver_status)))
    assert result.returncode == driver_status, result.stderr
    if supplied_directory:
        assert not (tmp_path / "rustc-calls").exists()
    else:
        assert (tmp_path / "rustc-calls").read_text().splitlines() == [
            "--target=aarch64-unknown-linux-gnu", "--print", "target-libdir",
        ]
    expected_linkers = str(linkers) if supplied_directory else f"{libdir}/../bin/gcc-ld"
    assert (tmp_path / "driver-calls").read_text().splitlines() == [
        "-fuse-ld=lld", f"-B{expected_linkers}", *arguments,
    ]


@pytest.mark.parametrize("rustc_status", [0, 41])
@pytest.mark.parametrize("supplied_directory", [False, True])
def test_arm64_linker_reports_missing_toolchain_without_system_linker_fallback(tmp_path, rustc_status, supplied_directory):
    rustc = tmp_path / "rustc"
    rustc.write_text('#!/bin/sh\nprintf "invoked\\n" > "$RUSTC_CALLS"\nprintf "%s\\n" "$TARGET_LIBDIR"\nexit "$RUSTC_STATUS"\n')
    rustc.chmod(0o755)
    driver = tmp_path / "gcc"
    driver.write_text('#!/bin/sh\nprintf "unexpected compiler invocation\\n" > "$DRIVER_CALLS"\n')
    driver.chmod(0o755)
    result = subprocess.run([str(REPO / "proxy/tools/link-aarch64-linux-gnu.sh")], capture_output=True, text=True,
                            env=dict(os.environ, PATH=str(tmp_path) + os.pathsep + os.defpath, RUSTC=str(rustc), RUSTC_STATUS=str(rustc_status),
                                     SAFEYOLO_RUST_LLD_DIR=str(tmp_path / "missing-driver") if supplied_directory else "",
                                     RUSTC_CALLS=str(tmp_path / "rustc-calls"),
                                     TARGET_LIBDIR=str(tmp_path / "missing/lib"), DRIVER_CALLS=str(tmp_path / "driver-calls")))
    assert result.returncode == (1 if supplied_directory else rustc_status or 1)
    if supplied_directory or rustc_status == 0:
        assert "Rust LLD driver is unavailable:" in result.stderr
    if supplied_directory:
        assert not (tmp_path / "rustc-calls").exists()
    assert not (tmp_path / "driver-calls").exists()


class PanicBacktraceFrameTests(unittest.TestCase):
    def test_accepts_qualified_and_unqualified_fixture_frames(self):
        for function in ("version::controlled_panic", "controlled_panic"):
            with self.subTest(function=function):
                self.assertRegex(
                    f"   2: {function}\n             at ./tests/fixtures/build_identity_panic.rs:3:5\n",
                    PANIC_FRAME,
                )

    def test_rejects_missing_or_unrelated_fixture_frames(self):
        frame = "   2: controlled_panic\n             at ./tests/fixtures/build_identity_panic.rs:3:5\n"
        for stderr in (
            "panicked at ./tests/fixtures/build_identity_panic.rs:3:5\n",
            frame.replace("controlled_panic", "main"),
            frame.replace("controlled_panic", "unrelated::controlled_panic"),
            frame.replace("controlled_panic", "uncontrolled_panic"),
            frame.replace("build_identity_panic.rs", "unrelated.rs"),
            frame.replace(":3:5", ":0:5"),
            frame.replace(":3:5", ":3unrelated"),
            frame.replace("   2: ", ""),
            frame.replace("\n             at", "\n   3: main\n             at"),
        ):
            with self.subTest(stderr=stderr):
                self.assertNotRegex(stderr, PANIC_FRAME)


@pytest.mark.parametrize("coord_only", [False, True])
@pytest.mark.parametrize("failure", [False, True])
def test_guest_builder_selects_coord_without_building_guest_command(tmp_path, coord_only, failure):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    shutil.copy2(REPO / "scripts/build_guest_command.sh", scripts)
    compiler = scripts / "cargo_with_space.sh"
    compiler.write_text(
        '#!/bin/bash\nset -eu\nprintf "%s\\n" "$*" >> "$BUILD_CALLS"\n'
        'if [[ "$BUILD_FAILURE" == true ]]; then exit 31; fi\n'
        'case "$*" in\n'
        '  *guest/command/Cargo.toml*) name=safeyolo-guest ;;\n'
        '  *"--bin safeyolo-coord"*) name=safeyolo-coord ;;\n'
        '  *) exit 32 ;;\nesac\n'
        'mkdir -p "$CARGO_TARGET_DIR/fixture-linux/release"\n'
        'printf "%s\\n" "$name bytes" > "$CARGO_TARGET_DIR/fixture-linux/release/$name"\n'
    )
    compiler.chmod(0o755)
    calls = tmp_path / "calls"
    revision = "0123456789abcdef0123456789abcdef01234567"
    environment = dict(os.environ, SAFEYOLO_BUILD_REVISION=revision,
                       SAFEYOLO_GUEST_TARGET="fixture-linux", SAFEYOLO_BUILD_PROFILE="production",
                       CARGO_TARGET_DIR=str(tmp_path / "host"),
                       SAFEYOLO_GUEST_TARGET_DIR=str(tmp_path / "guest"),
                       BUILD_CALLS=str(calls), BUILD_FAILURE=str(failure).lower())
    result = subprocess.run(["bash", str(scripts / "build_guest_command.sh"),
                             *(["--coord-only"] if coord_only else [])],
                            capture_output=True, text=True, env=environment)
    commands = calls.read_text().splitlines()
    assert result.returncode == (31 if failure else 0), result.stderr
    assert ("guest/command/Cargo.toml" in commands[0]) is not coord_only
    if failure:
        assert not list((tmp_path / "guest").rglob("*.version"))
        return
    assert len(commands) == (1 if coord_only else 2)
    assert "--bin safeyolo-coord" in commands[-1]
    assert ("--message-format=json" in commands[-1]) is coord_only
    names = ["safeyolo-coord"] if coord_only else ["safeyolo-guest", "safeyolo-coord"]
    for name in names:
        binary = tmp_path / "guest/fixture-linux/release" / name
        assert binary.read_text() == f"{name} bytes\n"
        assert binary.with_suffix(".version").read_text() == f"{name} 0.1.0 commit={revision} profile=production\n"
        assert binary.with_suffix(".sha256").read_text().strip() == hashlib.sha256(binary.read_bytes()).hexdigest()
    if coord_only:
        assert not (tmp_path / "guest/fixture-linux/release/safeyolo-guest").exists()


@unittest.skipUnless(shutil.which("rustc"), "Rust compiler is required for build identity checks")
class RustBuildIdentityTests(unittest.TestCase):
    def test_runtime_sources_do_not_embed_binary_revision(self):
        revision = re.compile(r'(?:option_)?env!\s*\(\s*"SAFEYOLO_(?:BUILD_REVISION|DEFINITION_VERSION)"')
        sources = [
            *(REPO / "proxy/src").rglob("*.rs"),
            *(REPO / "proxy/src/http_proxy").rglob("*.rs"),
            *(REPO / "proxy/component-tests/runtime").rglob("*.rs"),
        ]
        for source in sources:
            relative = source.relative_to(REPO / "proxy")
            if relative == Path("src/main.rs") or Path("src/bin") in relative.parents:
                continue
            assert not revision.search(source.read_text()), relative

    def test_build_scripts_keep_binary_revisions_out_of_library_inputs(self):
        for crate, include_revision in ((REPO / "guest/command", True),
                                        (REPO / "proxy/coord", True),
                                        (REPO / "host-executor", False),
                                        (REPO / "proxy/runtime", False)):
            with self.subTest(crate=crate):
                self.check_build_script(crate, include_revision)

    def check_build_script(self, crate, include_revision):
        with tempfile.TemporaryDirectory(prefix="safeyolo-build-identity-") as temporary:
            executable = Path(temporary) / "guest-build-script"
            compiled = subprocess.run(
                ["rustc", "--edition=2024", "build.rs", "-o", str(executable)],
                cwd=crate, capture_output=True, text=True,
                env=dict(os.environ, CARGO_MANIFEST_DIR=str(crate)),
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            revision = "0123456789abcdef0123456789abcdef01234567"
            for profile, expected in [("debug", "debug"), ("release", "production")]:
                with self.subTest(profile=profile):
                    result = subprocess.run(
                        [str(executable)], cwd=crate, capture_output=True, text=True,
                        env=dict(os.environ, SAFEYOLO_BUILD_REVISION=revision, PROFILE=profile, TARGET="fixture-target"),
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if include_revision:
                        self.assertIn(f"cargo:rustc-env=SAFEYOLO_BUILD_REVISION={revision}", result.stdout)
                    else:
                        self.assertNotIn("SAFEYOLO_BUILD_REVISION", result.stdout)
                        if crate == REPO / "host-executor":
                            self.assertIn("cargo:rustc-env=SAFEYOLO_HOST_EXECUTOR_TARGET=fixture-target", result.stdout)
                    self.assertIn(f"cargo:rustc-env=SAFEYOLO_BUILD_PROFILE={expected}", result.stdout)
                    self.assertNotIn("SAFEYOLO_DEFINITION_VERSION", result.stdout)
                    tracked = [line.removeprefix("cargo:rerun-if-changed=")
                               for line in result.stdout.splitlines() if line.startswith("cargo:rerun-if-changed=")]
                    self.assertTrue(tracked)
                    self.assertTrue(all((crate / path).is_file() for path in tracked), tracked)
                    if crate == REPO / "proxy/runtime":
                        self.assertEqual(
                            [(crate / path).resolve() for path in tracked],
                            [(REPO / "scripts/rust_build_identity.rs").resolve()],
                        )
            invalid = subprocess.run(
                [str(executable)], cwd=crate, capture_output=True, text=True,
                env=dict(os.environ, SAFEYOLO_BUILD_REVISION="short-id", PROFILE="debug", TARGET="fixture-target"),
            )
            if include_revision:
                self.assertNotEqual(invalid.returncode, 0)
                self.assertIn("must be a full Git object ID", invalid.stderr)
            else:
                self.assertEqual(invalid.returncode, 0, invalid.stderr)
                self.assertNotIn("SAFEYOLO_BUILD_REVISION", invalid.stdout)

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
                PANIC_FRAME,
            )


if __name__ == "__main__":
    if not shutil.which("rustc"):
        raise SystemExit("Rust compiler is required for build identity checks")
    unittest.main()
