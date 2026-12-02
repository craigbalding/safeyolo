"""Fixed controls for the real Semgrep extraction and trusted comparison path."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from check import AnalysisError, analyze, input_paths, source_paths

ROOT = Path(__file__).resolve().parents[2]
SEMGREP = ROOT / "tools/acceptance/.venv/bin/semgrep"
BASE_RUST = """fn authorize(allowed: bool) -> bool {
    if allowed { true } else { false }
}

fn dial() {
    TcpStream::connect("example.test:443");
}
"""
MAP = """[[decisions]]
id = "request"
inputs = "Agent request"
authority = "Operator policy"
checks = "Authorize before dial"
effects = "Origin connection"
failure = "Deny locally"
tests = ["tools/assurance/test_check.py"]
symbols = ["proxy/src/lib.rs::authorize", "cli/src/safeyolo/launcher.py::launch"]
"""


class ComponentScopeTests(unittest.TestCase):
    def test_component_production_and_inputs_stay_in_analysis_scope(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sources = ["proxy/src/lib.rs", "cli/src/safeyolo/launcher.py",
                       "proxy/inspection/src/inspection.rs", "proxy/operator-cli/src/lib.rs",
                       "proxy/operator-cli/src/cli_spec.rs", "proxy/operator-cli/src/terminal_input.rs"]
            tests = ["proxy/inspection/tests/unit/inspection_tests.rs", "proxy/operator-cli/tests/terminal_input.rs",
                     "proxy/operator-cli/src/terminal_input_tests.rs"]
            inputs = ["proxy/inspection/Cargo.toml", "proxy/inspection/data/inspection/unicode.json",
                      "proxy/operator-cli/Cargo.toml", "proxy/operator-cli/build.rs",
                      "proxy/operator-cli.json", "proxy/operator_cli_codegen.rs"]
            paths = sources + tests + inputs
            for name in paths:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("")
            self.assertEqual(source_paths(root), set(sources))
            self.assertEqual(input_paths(root), set(inputs))


class DriftControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="assurance-baseline-", dir=Path.home() / ".cache")
        cls.addClassCleanup(temporary.cleanup)
        cls.baseline_root = Path(temporary.name)
        cls.write(cls.baseline_root, "proxy/src/lib.rs", BASE_RUST)
        cls.write(cls.baseline_root, "cli/src/safeyolo/launcher.py", "def launch():\n    return True\n")
        cls.write(cls.baseline_root, "proxy/Cargo.toml", "[package]\nname = 'example'\n")
        cls.write(cls.baseline_root, "docs/assurance-map.toml", MAP)
        checker = cls.baseline_root / "tools/assurance/check.py"
        checker.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "tools/assurance/check.py", checker)
        cls.write(cls.baseline_root, ".github/workflows/proxy-assurance.yml", "trusted workflow\n")
        cls.write(cls.baseline_root, ".github/CODEOWNERS", "trusted owners\n")
        cls.write(cls.baseline_root, "tools/acceptance/uv.lock", "trusted tool lock\n")
        destination = cls.baseline_root / "tools/assurance/rules.yml"
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "tools/assurance/rules.yml", destination)
        with patch.dict(os.environ, {"SAFEYOLO_ASSURANCE_SEMGREP": str(SEMGREP)}):
            accepted = analyze(cls.baseline_root, cls.baseline_root)
        cls.write(cls.baseline_root, "tools/assurance/accepted.json", json.dumps(accepted))

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="assurance-test-", dir=Path.home() / ".cache")
        self.addCleanup(self.temp.cleanup)
        directory = Path(self.temp.name)
        self.trusted = directory / "trusted"
        self.candidate = directory / "candidate"
        # Extract the identical baseline once; every mutation gets independent files and JSON.
        shutil.copytree(self.baseline_root, self.trusted)
        shutil.copytree(self.baseline_root, self.candidate)
        self.accepted = json.loads((self.trusted / "tools/assurance/accepted.json").read_text(encoding="utf-8"))
        self.environment = patch.dict(os.environ, {"SAFEYOLO_ASSURANCE_SEMGREP": str(SEMGREP)})
        self.environment.start()
        self.addCleanup(self.environment.stop)

    @staticmethod
    def write(root: Path, name: str, value: str) -> None:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")

    def run_check(self) -> tuple[subprocess.CompletedProcess[str], dict]:
        result = Path(self.temp.name) / "report.json"
        command = [sys.executable, "-I", str(self.trusted / "tools/assurance/check.py"), "check",
                   "--trusted-root", str(self.trusted), "--candidate", str(self.candidate),
                   "--json", str(result)]
        run = subprocess.run(command, capture_output=True, text=True, check=False)
        return run, json.loads(result.read_text(encoding="utf-8"))

    def report(self) -> dict:
        run, report = self.run_check()
        self.assertIn(run.returncode, (0, 1), run.stderr)
        return report

    def test_clean_and_benign_code(self) -> None:
        self.assertEqual(self.report()["status"], "clean")
        self.write(self.candidate, "proxy/src/lib.rs", BASE_RUST + "\nfn harmless() { let value = 1; }\n")
        self.assertEqual(self.report()["status"], "clean")

    def test_new_sink_in_helper_and_nosem_suppression(self) -> None:
        self.write(self.candidate, "proxy/src/lib.rs", BASE_RUST + "\nfn helper() { TcpStream::connect(\"other.test:443\"); // nosemgrep\n}\n")
        report = self.report()
        self.assertEqual(report["status"], "drift")
        self.assertTrue(any(item["rule"] == "rust-network" and item["symbol"] == "helper" for item in report["operations_added"]))

    def test_component_operations_and_active_secret_boundary_are_parsed(self) -> None:
        # Use the product's actual moved secret source and map entry. A stale
        # facade pointer must fail even when source-path discovery still works.
        document = tomllib.loads((ROOT / "docs/assurance-map.toml").read_text())
        credential = next(item for item in document["decisions"] if item["id"] == "credentials")
        symbol = next(item for item in credential["symbols"] if item.endswith("::expose_secret"))
        source = "proxy/inspection/src/secret.rs"
        self.write(self.candidate, source, (ROOT / source).read_text())
        terminal = "proxy/operator-cli/src/terminal_input.rs"
        self.write(self.candidate, terminal, (ROOT / terminal).read_text())
        self.write(self.trusted, "docs/assurance-map.toml", MAP.replace("symbols = [", f"symbols = [{json.dumps(symbol)}, "))
        self.write(self.candidate, "proxy/inspection/src/new_helper.rs", 'fn dial() { TcpStream::connect("other.test:443"); }')
        current = analyze(self.trusted, self.candidate)
        self.assertIn(symbol, current["mapped_functions"])
        self.assertEqual(current["stale_symbols"], [])
        self.assertTrue(any(item["rule"] == "rust-network" and item["path"] == "proxy/inspection/src/new_helper.rs"
                            for item in current["operations"]))
        self.assertTrue(any(item["rule"] == "rust-process-ffi" and item["path"] == terminal
                            for item in current["operations"]))

    def test_qualified_rust_operations_in_new_helpers(self) -> None:
        calls = {
            "plain_tcp": ("rust-network", 'TcpStream::connect("example.test:443")'),
            "std_tcp": ("rust-network", 'std::net::TcpStream::connect("example.test:443")'),
            "tokio_tcp": ("rust-network", 'tokio::net::TcpStream::connect("example.test:443")'),
            "std_unix": ("rust-network", 'std::os::unix::net::UnixStream::connect("/tmp/example.sock")'),
            "tokio_unix": ("rust-network", 'tokio::net::UnixStream::connect("/tmp/example.sock")'),
            "std_tcp_listener": ("rust-network", 'std::net::TcpListener::bind("127.0.0.1:0")'),
            "tokio_tcp_listener": ("rust-network", 'tokio::net::TcpListener::bind("127.0.0.1:0")'),
            "std_unix_listener": ("rust-network", 'std::os::unix::net::UnixListener::bind("/tmp/example.sock")'),
            "tokio_unix_listener": ("rust-network", 'tokio::net::UnixListener::bind("/tmp/example.sock")'),
            "tokio_dns": ("rust-network", 'tokio::net::lookup_host("example.test:443")'),
            "std_create": ("rust-file", 'std::fs::File::create("/tmp/example")'),
            "tokio_create": ("rust-file", 'tokio::fs::File::create("/tmp/example")'),
            "std_open": ("rust-file", 'std::fs::File::open("/tmp/example")'),
            "tokio_open": ("rust-file", 'tokio::fs::File::open("/tmp/example")'),
            "std_options": ("rust-file", "std::fs::OpenOptions::new()"),
            "tokio_options": ("rust-file", "tokio::fs::OpenOptions::new()"),
            "tokio_read": ("rust-file", 'tokio::fs::read("/tmp/example")'),
            "std_command": ("rust-process-ffi", 'std::process::Command::new("example")'),
            "tokio_command": ("rust-process-ffi", 'tokio::process::Command::new("example")'),
        }
        helpers = "\n".join(f"fn {name}() {{ {call}; }}" for name, (_, call) in calls.items())
        self.write(self.candidate, "proxy/src/lib.rs", BASE_RUST + "\n" + helpers + "\n")
        result = Path(self.temp.name) / "qualified.json"
        command = [sys.executable, "-I", str(self.trusted / "tools/assurance/check.py"), "check",
                   "--trusted-root", str(self.trusted), "--candidate", str(self.candidate),
                   "--json", str(result)]
        run = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(run.returncode, 1, run.stderr)
        report = json.loads(result.read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "drift")
        self.assertEqual(
            {(rule, name) for name, (rule, _) in calls.items()},
            {(item["rule"], item["symbol"]) for item in report["operations_added"]},
        )

    def test_module_shorthand_under_simple_and_grouped_imports(self) -> None:
        calls = {
            "read": ("rust-file", 'fs::read("/tmp/example")'),
            "write": ("rust-file", 'fs::write("/tmp/example", b"example")'),
            "open": ("rust-file", 'fs::File::open("/tmp/example")'),
            "create": ("rust-file", 'fs::File::create("/tmp/example")'),
            "options": ("rust-file", "fs::OpenOptions::new()"),
            "tcp_connect": ("rust-network", 'net::TcpStream::connect("example.test:443")'),
            "tcp_bind": ("rust-network", 'net::TcpListener::bind("127.0.0.1:0")'),
            "command": ("rust-process-ffi", 'process::Command::new("example")'),
        }
        tokio_calls = {
            **calls,
            "unix_connect": ("rust-network", 'net::UnixStream::connect("/tmp/example.sock")'),
            "unix_bind": ("rust-network", 'net::UnixListener::bind("/tmp/example.sock")'),
            "lookup": ("rust-network", 'net::lookup_host("example.test:443")'),
        }
        cases = {
            "simple_std": ("use std::fs;\nuse std::net;\nuse std::process;\n", calls),
            "grouped_std": ("use std::{fs::{self, File, OpenOptions}, net, process};\n", calls),
            "grouped_tokio": ("use tokio::{fs, net, process};\n", tokio_calls),
        }
        expected = set()
        for name, (imports, operations) in cases.items():
            path = f"proxy/src/{name}.rs"
            helpers = "\n".join(f"fn {symbol}() {{ {call}; }}" for symbol, (_, call) in operations.items())
            self.write(self.candidate, path, imports + "\n" + helpers + "\n")
            expected.update((rule, path, symbol) for symbol, (rule, _) in operations.items())
        result = Path(self.temp.name) / "shorthand.json"
        command = [sys.executable, "-I", str(self.trusted / "tools/assurance/check.py"), "check",
                   "--trusted-root", str(self.trusted), "--candidate", str(self.candidate),
                   "--json", str(result)]
        run = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(run.returncode, 1, run.stderr)
        report = json.loads(result.read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "drift")
        self.assertEqual(
            expected,
            {(item["rule"], item["path"], item["symbol"]) for item in report["operations_added"]},
        )

    def test_changed_authorization_with_existing_sink(self) -> None:
        self.write(self.candidate, "proxy/src/lib.rs", BASE_RUST.replace("if allowed", "if !allowed"))
        report = self.report()
        self.assertEqual(report["status"], "drift")
        self.assertIn("proxy/src/lib.rs::authorize", report["mapped_decisions_changed"])
        self.assertEqual(report["operations_added"], [])

    def test_same_named_rust_methods_have_distinct_mapped_bodies(self) -> None:
        source = """struct Storage;
impl Storage {
    fn with_bytes(&self) -> u8 { 1 }
}
struct View;
impl View {
    fn with_bytes(&self) -> u8 { 1 }
}
"""
        mapped = MAP.replace(
            '"proxy/src/lib.rs::authorize"',
            '"proxy/src/lib.rs::Storage::with_bytes", "proxy/src/lib.rs::View::with_bytes"',
        )
        for root in (self.trusted, self.candidate):
            self.write(root, "proxy/src/lib.rs", source)
            self.write(root, "docs/assurance-map.toml", mapped)
        self.accepted = analyze(self.trusted, self.trusted)
        self.write(self.trusted, "tools/assurance/accepted.json", json.dumps(self.accepted))
        self.write(self.candidate, "tools/assurance/accepted.json", json.dumps(self.accepted))
        self.assertEqual(self.report()["status"], "clean")

        self.write(
            self.candidate, "proxy/src/lib.rs",
            source.replace("impl Storage {\n    fn with_bytes(&self) -> u8 { 1 }",
                           "impl Storage {\n    fn with_bytes(&self) -> u8 { 2 }"),
        )
        report = self.report()
        self.assertEqual(report["mapped_decisions_changed"], ["proxy/src/lib.rs::Storage::with_bytes"])
        self.assertEqual(report["operations_added"], [])

        self.write(
            self.candidate, "proxy/src/lib.rs",
            source.replace("impl View {\n    fn with_bytes(&self) -> u8 { 1 }",
                           "impl View {\n    fn with_bytes(&self) -> u8 { 2 }"),
        )
        report = self.report()
        self.assertEqual(report["mapped_decisions_changed"], ["proxy/src/lib.rs::View::with_bytes"])
        self.assertEqual(report["operations_added"], [])

    def test_moved_and_deleted_mapped_code(self) -> None:
        self.write(self.candidate, "proxy/src/lib.rs", BASE_RUST.replace("fn authorize(allowed: bool) -> bool {\n    if allowed { true } else { false }\n}\n\n", ""))
        self.write(self.candidate, "proxy/src/new_policy.rs", "fn authorize(allowed: bool) -> bool { allowed }\n")
        report = self.report()
        self.assertEqual(report["status"], "drift")
        self.assertIn("proxy/src/lib.rs::authorize", report["stale_symbols"])
        self.assertIn("proxy/src/new_policy.rs", report["source_files_added"])

    def test_moved_sensitive_operation(self) -> None:
        self.write(self.candidate, "proxy/src/lib.rs", BASE_RUST.replace(
            "fn dial() {\n    TcpStream::connect(\"example.test:443\");\n}\n", ""))
        self.write(self.candidate, "proxy/src/new_dial.rs", "fn new_dial() { TcpStream::connect(\"example.test:443\"); }\n")
        report = self.report()
        self.assertEqual(report["status"], "drift")
        self.assertTrue(any(item["from"]["symbol"] == "dial" and item["to"]["symbol"] == "new_dial"
                            for item in report["operations_moved"]))

    def test_relevant_feature_change(self) -> None:
        self.write(self.candidate, "proxy/Cargo.toml", "[package]\nname = 'example'\n[features]\nbypass = []\n")
        report = self.report()
        self.assertEqual(report["status"], "drift")
        self.assertIn("proxy/Cargo.toml", report["input_changes"])

    def test_new_build_script_is_input_change(self) -> None:
        self.write(self.candidate, "proxy/build.rs", "fn main() { println!(\"cargo:rerun-if-changed=build.rs\"); }\n")
        report = self.report()
        self.assertEqual(report["status"], "drift")
        self.assertIn("proxy/build.rs", report["input_changes"])

    def test_candidate_control_edit_cannot_accept_its_sink(self) -> None:
        self.write(self.candidate, "proxy/src/lib.rs", BASE_RUST + "\nfn helper() { TcpStream::connect(\"other.test:443\"); }\n")
        self.write(self.candidate, "tools/assurance/rules.yml", "rules: []\n")
        self.write(self.candidate, "tools/assurance/check.py", "def check(): return 'clean'\n")
        self.write(self.candidate, "tools/assurance/accepted.json", "{}\n")
        self.write(self.candidate, "docs/assurance-map.toml", MAP + "\n# proposed map\n")
        self.write(self.candidate, ".github/workflows/proxy-assurance.yml", "name: suppressed\n")
        self.write(self.candidate, "tools/acceptance/uv.lock", "unapproved tool lock\n")
        self.write(self.candidate, ".semgrepignore", "proxy/src/**\n")
        report = self.report()
        self.assertEqual(report["status"], "drift")
        self.assertIn("tools/assurance/rules.yml", report["control_changes"])
        self.assertIn("tools/assurance/check.py", report["control_changes"])
        self.assertIn("tools/assurance/accepted.json", report["control_changes"])
        self.assertIn("docs/assurance-map.toml", report["control_changes"])
        self.assertIn(".github/workflows/proxy-assurance.yml", report["control_changes"])
        self.assertIn("tools/acceptance/uv.lock", report["control_changes"])
        self.assertIn(".semgrepignore", report["control_changes"])
        self.assertTrue(report["operations_added"])

    def test_control_pin_correction_preserves_product_baseline(self) -> None:
        self.write(self.candidate, "proxy/src/lib.rs", BASE_RUST.replace("if allowed", "if !allowed"))
        original = self.report()
        controls = {
            "map_sha256": ("docs/assurance-map.toml", MAP + "\n# accepted map update\n"),
            "workflow_sha256": (".github/workflows/proxy-assurance.yml", "accepted workflow\n"),
            "tool_lock_sha256": ("tools/acceptance/uv.lock", "accepted tool lock\n"),
        }
        for name, content in controls.values():
            for root in (self.trusted, self.candidate):
                self.write(root, name, content)
        run, stale = self.run_check()
        self.assertEqual(run.returncode, 1)
        self.assertEqual(stale["status"], "error")
        self.assertEqual(set(stale["errors"]), {
            f"accepted {key} does not match the trusted checker" for key in controls
        })

        current = analyze(self.trusted, self.candidate)
        # Only independently accepted control pins change; retain product extraction.
        corrected = {**self.accepted, **{key: current[key] for key in controls}}
        for root in (self.trusted, self.candidate):
            self.write(root, "tools/assurance/accepted.json", json.dumps(corrected))
        run, report = self.run_check()
        self.assertEqual(run.returncode, 1)
        self.assertEqual(report, original)
        self.assertTrue(report["mapped_decisions_changed"])

        self.write(self.candidate, "proxy/src/lib.rs", BASE_RUST)
        run, report = self.run_check()
        self.assertEqual(run.returncode, 0)
        self.assertEqual(report["status"], "clean")
        for name, content in controls.values():
            with self.subTest(unaccepted_control=name):
                self.write(self.candidate, name, content + "# unaccepted change\n")
                run, report = self.run_check()
                self.assertEqual(run.returncode, 1)
                self.assertEqual(report["status"], "drift")
                self.assertEqual(report["errors"], [])
                self.assertEqual(report["control_changes"], [name])
                self.write(self.candidate, name, content)

    def test_legitimate_trusted_snapshot_evolution(self) -> None:
        self.write(self.candidate, "proxy/src/lib.rs", BASE_RUST.replace("if allowed", "if !allowed"))
        self.assertEqual(self.report()["status"], "drift")
        approved = analyze(self.trusted, self.candidate)
        self.write(self.trusted, "tools/assurance/accepted.json", json.dumps(approved))
        # The candidate incorporates the operator-controlled baseline update.
        self.write(self.candidate, "tools/assurance/accepted.json", json.dumps(approved))
        self.accepted = approved
        self.assertEqual(self.report()["status"], "clean")

    def test_wrong_tool_version_fails_before_scan(self) -> None:
        executable = Path(self.temp.name) / "wrong-semgrep"
        executable.write_text(
            f"#!{sys.executable}\nimport sys\n"
            "assert sys.argv[1:] == ['--version'], 'unapproved scan started'\n"
            "print('1.176.0')\n", encoding="utf-8",
        )
        executable.chmod(0o755)
        with patch.dict(os.environ, {"SAFEYOLO_ASSURANCE_SEMGREP": str(executable)}):
            run, report = self.run_check()
        self.assertEqual(run.returncode, 2)
        self.assertEqual(report["status"], "error")
        self.assertIn("Semgrep 1.179.0 required; got '1.176.0'", report["errors"][0])

    def test_unapproved_control_binding_fails_comparison(self) -> None:
        for key in ("semgrep_version", "checker_sha256", "map_sha256", "workflow_sha256", "tool_lock_sha256"):
            with self.subTest(binding=key):
                accepted = {**self.accepted, key: "unapproved"}
                for root in (self.trusted, self.candidate):
                    self.write(root, "tools/assurance/accepted.json", json.dumps(accepted))
                run, report = self.run_check()
                self.assertEqual(run.returncode, 1)
                self.assertEqual(report["status"], "error")
                self.assertEqual(report["errors"], [f"accepted {key} does not match the trusted checker"])
                self.assertEqual(report["control_changes"], [])

    def test_missing_analysis_fails_visibly(self) -> None:
        with patch.dict(os.environ, {"SAFEYOLO_ASSURANCE_SEMGREP": "/absent/semgrep"}):
            with self.assertRaisesRegex(AnalysisError, "missing Semgrep executable"):
                analyze(self.trusted, self.candidate)
            result = Path(self.temp.name) / "missing.json"
            command = [sys.executable, "-I", str(self.trusted / "tools/assurance/check.py"), "check",
                       "--trusted-root", str(self.trusted), "--candidate", str(self.candidate),
                       "--json", str(result)]
            run = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 2)
            self.assertEqual(json.loads(result.read_text(encoding="utf-8"))["status"], "error")


if __name__ == "__main__":
    unittest.main()
