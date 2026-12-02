"""Native policy commands use owned origins and captured evidence.

The #816 cases use installed commands and two trusted listeners. Those commands
execute outside the checkout with a PATH containing only installed native
binaries. Candidate evaluation uses the selected native CLI without starting an
instance. Only the test driver uses Python. Existing fixture deadlines are 15
seconds for readiness, 5 for HTTP and 4 for watcher publication.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import http.client
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import pytest
import tomlkit
import yaml

from tests.proxy_contracts.harness import ReadinessError, child_process, launch_proxy, read_events, request, wait_ready
from tests.proxy_contracts.scenarios import origin_server

REPO = Path(__file__).resolve().parents[2]
DENY = 'budget = 12000\n[hosts]\n"*" = {egress="deny", unknown_creds="prompt"}\n'
AGENT_TOKEN = "synthetic-native-policy-fixture-agent-token"
HOST_BINARIES = ("safeyolo", "safeyolo-coord", "safeyolo-proxy")
GUEST_BINARIES = ("safeyolo-guest", "safeyolo-coord")
pytestmark = pytest.mark.skipif(
    os.uname().sysname != "Linux", reason="#816 selects Ubuntu; host/platform suites have separate owners",
)


def native_inputs():
    profile = os.environ.get("SAFEYOLO_BUILD_PROFILE", "production")
    directory = "release" if profile == "production" else "debug"
    host = Path(os.environ.get("SAFEYOLO_NATIVE_ARTIFACTS", REPO / "proxy/target" / directory))
    guest = Path(os.environ.get("SAFEYOLO_GUEST_ARTIFACTS", REPO / "guest/command/target" / directory))
    return host, guest, profile


def discovery_command(instance, *args):
    host, _, _ = native_inputs()
    return subprocess.run(
        [str(host / "safeyolo"), "--instance-dir", str(instance), *args],
        env={
            **os.environ,
            "SAFEYOLO_CONFIG_DIR": str(instance / "conflicting selection"),
            "SAFEYOLO_DANGEROUSLY_ALLOW_ROOT": "1",
        },
        text=True,
        capture_output=True,
        timeout=10,
    )


def discovery_cli(instance, *args):
    result = discovery_command(instance, *args)
    assert result.returncode == 0, (args, result.stderr)
    return result.stdout


def configured_discovery_instance(tmp_path, project):
    project.mkdir()
    root = tmp_path / "selected instance"
    discovery_cli(root, "init")
    discovery_cli(root, "agent", "create", "demo", "--workspace", str(project))
    return root


class TestCliDiscovery:
    """Run Linux discovery and stopped-status journeys with the selected CLI only."""

    def test_long_project_cells_wrap_under_their_column_without_losing_the_path(self, tmp_path):
        project = tmp_path / ("project-" + "x" * 150)
        root = configured_discovery_instance(tmp_path, project)
        header, *rows = discovery_cli(root, "agent", "list").splitlines()
        start = header.index("PROJECT")
        end = header.index("HARNESS") - 2
        assert len(rows) > 1
        assert all(len(row) <= 100 for row in rows)
        displayed = "".join(row[start:end].strip() for row in rows)
        assert Path(displayed).expanduser() == project

    def test_first_use_diagnostics_show_shell_evidence_and_preserve_uncertain_state(self, tmp_path):
        root = configured_discovery_instance(tmp_path, tmp_path / "project")
        assert "Shell evidence:" not in discovery_cli(root, "agent", "status", "demo")
        human = discovery_cli(root, "agent", "diagnostics", "demo")
        assert "  Sandbox       stopped       Current runtime observation\n" in human
        assert "  Shell         unavailable   Derived from Linux exec/control evidence;\n" in human
        assert "Derived from Linux exec/control evidence;" in human
        assert "no separate shell probe" in human
        assert human.index("  Sandbox") < human.index("  Shell")
        observed = json.loads(discovery_cli(root, "agent", "diagnostics", "demo", "--json"))
        assert observed["runtime_state"] == "stopped"
        assert observed["shell"]["state"] == "unavailable"
        assert "Derived" in observed["shell"]["evidence"]
        assert "no separate shell probe" in observed["shell"]["evidence"]

        runtime = root / "agents/demo/runtime.json"
        runtime.write_bytes(b"corrupt")
        human = discovery_cli(root, "agent", "diagnostics", "demo")
        assert "  Sandbox       unknown       Cannot read its retained runtime record\n" in human
        assert runtime.read_bytes() == b"corrupt"
        assert not (root / "data/proxy-process.json").exists()

    def test_discovery_precedes_instance_access_and_does_not_create_state(self, tmp_path):
        absent = tmp_path / "absent parent" / "instance"
        for arguments in (
            (), ("--help",), ("agent",), ("agent", "list", "--help"),
            ("agent", "launch", "--help"), ("agent", "publish", "--help"),
            ("policy",), ("coord",), ("tls", "--help"),
        ):
            output = discovery_cli(absent, *arguments)
            assert output.strip(), arguments
            assert not absent.exists(), arguments
            assert len(output.splitlines()) < 90, arguments
        overview = discovery_cli(absent)
        for action in ("agent list", "agent add", "status", "watch"):
            assert action in overview, action
        full = discovery_cli(absent, "--help")
        assert "--instance-dir" in full and "--json" in full
        assert discovery_command(absent, "--root", "/unselected", "status").returncode != 0
        assert not absent.exists()

    def test_scoped_help_keeps_required_syntax_and_reaches_its_owners_without_configuration(self, tmp_path):
        absent = tmp_path / "missing instance"
        for arguments, required in (
            (("agent", "lifecycle", "--help"), "lifecycle NAME configure FILE.json"),
            (("instance", "run", "--help"), "instance run --ephemeral"),
            (("coord", "start", "--help"), "--client-port PORT"),
            (("coord", "stop", "--help"), "coord stop"),
            (("coord", "room", "--help"), "coord room create NAME"),
            (("coord", "status", "--help"), "ROOM"),
            (("signals", "--help"), "signals status"),
            (("codex", "--help"), "codex prefetch DIRECTORY"),
        ):
            output = discovery_cli(absent, *arguments)
            assert required in output, (arguments, output)
            assert not absent.exists(), arguments
        for group, required in (
            ("approvals", "show|explain|approve|reject ID"),
            ("traffic", "traffic export ID FORMAT FILE"),
            ("support", "support verify GRANT TARGET"),
        ):
            output = discovery_cli(absent, group, "--help")
            assert required in output, (group, output)
            assert "safeyolo inspect" not in output, (group, output)
            assert any(line.startswith("safeyolo ") and f" {group} " in line for line in output.splitlines())
        run = discovery_cli(absent, "instance", "run", "--help")
        assert "-- COMMAND [ARGUMENTS...]" in run
        assert "Example: safeyolo instance run --ephemeral -- safeyolo status" in run
        approvals = " ".join(discovery_cli(absent, "approvals", "approve", "--help").split())
        assert "--option ID" in approvals and "Persistent credential approval" in approvals
        assert "Logs connection/request" not in approvals

    def test_forwarded_program_help_reaches_agent_lookup_instead_of_cli_help(self, tmp_path):
        discovery_cli(tmp_path, "init")
        for flag in ("--help", "-h", "--version"):
            result = discovery_command(tmp_path, "agent", "start", "missing-agent", "--", flag)
            assert result.returncode != 0, flag
            assert "No agent named missing-agent" in result.stderr, (flag, result.stderr)

    def test_incomplete_configuration_and_policy_commands_show_scoped_help_without_state(self, tmp_path):
        absent = tmp_path / "absent instance"
        for arguments, syntax in (
            (("config", "check"), "safeyolo config check FILE"),
            (("config", "misspelled"), "config --help"),
            (("policy", "check"), "check FILE"),
            (("policy", "evaluate"), "evaluate FILE REQUEST"),
            (("policy", "apply"), "apply FILE"),
            (("policy", "misspelled"), "policy --help"),
        ):
            for mode in ((), ("--json",)):
                result = discovery_command(absent, *mode, *arguments)
                assert result.returncode == 2, (mode, arguments)
                assert result.stdout == ""
                error = result.stderr
                assert ("Incomplete" in error or "Unknown" in error) and syntax in error, error
                assert len(error.splitlines()) < 20, error
                assert not absent.exists()

    def test_empty_inventory_and_redirected_status_are_human_and_json_is_explicit(self, tmp_path):
        root = tmp_path / "selected instance"
        discovery_cli(root, "init")
        inventory = discovery_cli(root, "agent", "list")
        assert "No agents configured" in inventory
        assert "agent launch" in inventory
        assert not inventory.lstrip().startswith("{")
        report = json.loads(discovery_cli(root, "agent", "list", "--json"))
        assert report["root"] == str(root)
        assert report["agents"] == []
        status = discovery_cli(root, "status")
        assert str(root) in status
        assert "not verified running" in status
        assert "diagnostic_commands" not in status
        assert json.loads(discovery_cli(root, "--json", "status"))["proxy_state"] == "unavailable"

    def test_stopped_status_keeps_custom_config_with_conflicting_environment(self, tmp_path):
        old = tmp_path / "old instance"
        selected = tmp_path / "selected 'instance"
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        for root in (old, selected):
            discovery_cli(root, "init")
            discovery_cli(root, "agent", "create", "work", "--workspace", str(workspace))
        config = selected / "selected config.toml"
        (selected / "config.toml").rename(config)
        old_policy = (old / "policy.toml").read_bytes()
        executable = native_inputs()[0] / "safeyolo"
        env = {
            **os.environ,
            "SAFEYOLO_NATIVE_CONFIG_PATH": str(old / "config.toml"),
            "SAFEYOLO_CONFIG_DIR": str(old),
            "SAFEYOLO_HOME": str(old),
        }
        command = [str(executable), "--config", str(config), "agent", "status", "work"]
        human = subprocess.run(command, env=env, text=True, capture_output=True, timeout=10)
        assert human.returncode == 0, human.stderr
        assert "work - sandbox stopped;" in human.stdout and "Resume:" not in human.stdout
        structured = subprocess.run([*command, "--json"], env=env, text=True, capture_output=True, timeout=10)
        assert structured.returncode == 0, structured.stderr
        report = json.loads(structured.stdout)
        old_status = json.loads(discovery_cli(old, "agent", "status", "work", "--json"))
        assert report["agent_id"] != old_status["agent_id"]
        assert report["runtime_state"] == "stopped"
        assert (old / "policy.toml").read_bytes() == old_policy
        assert not (old / "data/proxy-process.json").exists()
        assert not (selected / "data/proxy-process.json").exists()


def test_candidate_evaluation_reports_actions_without_destination_contact(tmp_path):
    """Use the native CLI and fresh captured evidence against an owned listener."""
    executable = native_inputs()[0] / "safeyolo"
    root = tmp_path / "selected-instance"
    root.mkdir()
    policy = tmp_path / "candidate.toml"
    request_file = tmp_path / "request.json"
    evidence_file = tmp_path / "evidence.json"
    with socket.socket() as destination:
        destination.bind(("127.0.0.2", 0))
        destination.listen()
        destination.setblocking(False)
        host, port = destination.getsockname()
        subject = {"kind": "ip", "address": host}
        # Match Check::input_digest's field order with serde_json preserve_order.
        input_digest = hashlib.sha256(json.dumps(
            {"subject": subject, "inputs": {}}, separators=(",", ":"),
        ).encode()).hexdigest()
        request_file.write_text(json.dumps({
            "agent": "alice", "host": host, "port": port, "scheme": "http",
            "method": "GET", "path": "/report", "ip": host,
        }))
        for finding, fallback, expected in [
            ({"kind": "finding", "positive": True}, "unresolved", "deny"),
            ({"kind": "finding", "positive": False}, "unresolved", "allow"),
            ({"kind": "unknown", "reason": "fixture coverage unavailable"}, "unresolved", "unresolved"),
            ({"kind": "failure", "reason": "fixture provider failed"}, "approval", "approval"),
        ]:
            source = {
                "hosts": {"*": {"egress": "allow"}},
                "controls": {"network": {"homoglyph": False}},
                "checks": {"threat": {
                    "source_id": "cli-fixture", "meaning": "controlled IP threat membership",
                    "subject": "ip", "result_type": "finding", "influences": ["hard_exclusion"],
                    "implementation_version": "fixture-1", "configuration_version": "selected-1",
                    "max_age_seconds": 60, "source": {"kind": "recorded", "path": evidence_file.name},
                }},
                "check_rules": [{
                    "name": "never-visit", "host": "*", "stage": "connect", "required": True,
                    "influence": "hard_exclusion", "priority": 0,
                    "when": {"op": "finding", "check": "threat"},
                    "on_match": "deny", "on_unavailable": fallback,
                }],
            }
            policy.write_text(tomlkit.dumps(source))
            evidence_file.write_text(json.dumps([{
                "subject": subject, "input_digest": input_digest,
                "implementation_version": "fixture-1", "configuration_version": "selected-1",
                "collected_at_ms": time.time_ns() // 1_000_000, "valid_until_ms": None,
                "source": {"source_id": "cli-fixture", "source_revision": None,
                           "content_digest": None, "source_observed_at_ms": None},
                "finding": finding,
            }]))
            checked = subprocess.run(
                [str(executable), "--instance-dir", str(root), "--json", "policy", "check", str(policy)],
                capture_output=True, text=True, timeout=15,
            )
            assert checked.returncode == 0, checked.stderr
            evaluated = subprocess.run(
                [str(executable), "--instance-dir", str(root), "--json", "policy", "evaluate", str(policy), str(request_file)],
                capture_output=True, text=True, timeout=15,
            )
            assert evaluated.returncode == 0, evaluated.stderr
            result = json.loads(evaluated.stdout)["result"]
            assert result["action"] == expected, result
            assert result["stages"][0]["rules"][0]["rule"] == "never-visit"
            assert result["stages"][0]["evidence"]["threat"]["result"]["finding"] == finding
            assert result["evidence_mode"] == "recorded_offline"
            assert result["destination_contact"] is False
            assert result["dependency_calls"] == []
            assert result["live_budgets_consumed"] is False
            with pytest.raises(BlockingIOError):
                destination.accept()


def test_candidate_evaluation_preserves_captured_scores(tmp_path):
    """Read decimal scores and confidence through the native captured-file path."""
    executable = native_inputs()[0] / "safeyolo"
    root = tmp_path / "selected-instance"
    root.mkdir()
    policy = tmp_path / "candidate.toml"
    request_file = tmp_path / "request.json"
    evidence_file = tmp_path / "scores.json"
    with socket.socket() as destination:
        destination.bind(("127.0.0.2", 0))
        destination.listen()
        destination.setblocking(False)
        host, port = destination.getsockname()
        subject = {"kind": "ip", "address": host}
        input_digest = hashlib.sha256(json.dumps(
            {"subject": subject, "inputs": {}}, separators=(",", ":"),
        ).encode()).hexdigest()
        request_file.write_text(json.dumps({
            "agent": "alice", "host": host, "port": port, "scheme": "http",
            "method": "GET", "path": "/report", "ip": host,
        }))
        checks = {name: {
            "source_id": name, "meaning": "controlled provider score",
            "subject": "ip", "result_type": "score", "influences": ["hard_exclusion"],
            "implementation_version": "fixture-1", "configuration_version": "selected-1",
            "max_age_seconds": 60, "source": {"kind": "recorded", "path": evidence_file.name},
            "scale": {"name": "fixture-score", "minimum": 0, "maximum": 100,
                      "direction": "higher", "confidence_meaning": "provider-defined confidence"},
        } for name in ["a", "b"]}
        for values, confidence, aggregate, threshold, expected, unavailable in [
            ([51, 1], None, False, 50, "deny", None),
            ([51.0, 1], None, False, 50, "deny", None),
            ([51.5, 1], 0.8, False, 50, "deny", None),
            ([0.1, 1], 0.8, False, 50, "allow", None),
            ([49.9, 1], 0.8, False, 49.9, "deny", None),
            ([49.89999999999999, 1], 0.8, False, 49.9, "allow", None),
            ([40.25, 59.75], 0.8, True, 49.9, "deny", None),
            ([40.25, 59.5], 0.8, True, 49.9, "allow", None),
            ([0.0, 100.0], 0.8, True, 50, "deny", None),
            ([100.1, 50], 0.8, True, 50, "unresolved", "score outside its declared scale"),
            ([-0.1, 50], 0.8, False, 50, "unresolved", "score outside its declared scale"),
            (["51.0", 1], 0.8, False, 50, "unresolved", "malformed evidence file"),
            ([True, 1], 0.8, False, 50, "unresolved", "malformed evidence file"),
            ([None, 1], 0.8, False, 50, "unresolved", "malformed evidence file"),
            ([float("inf"), 1], 0.8, False, 50, "unresolved", "malformed evidence file"),
            ([float("nan"), 1], 0.8, False, 50, "unresolved", "malformed evidence file"),
            ([51, 1], "0.8", False, 50, "unresolved", "malformed evidence file"),
            ([51, 1], float("inf"), False, 50, "unresolved", "malformed evidence file"),
        ]:
            condition = {"op": "score", "check": "a", "comparison": "ge", "threshold": threshold}
            if aggregate:
                condition = {"op": "aggregate", "checks": ["a", "b"], "method": "mean",
                             "comparison": "ge", "threshold": threshold}
            source = {
                "hosts": {"*": {"egress": "allow"}},
                "agents": {"alice": {"hosts": {host: {"egress": "allow"}}}},
                "controls": {"network": {"homoglyph": False}}, "checks": checks,
                "check_rules": [{"name": "score-threshold", "host": "*", "stage": "connect",
                                 "required": True, "influence": "hard_exclusion", "priority": 0,
                                 "when": condition, "on_match": "deny", "on_unavailable": "unresolved"}],
            }
            policy.write_text(tomlkit.dumps(source))
            records = [{
                "subject": subject, "input_digest": input_digest,
                "implementation_version": "fixture-1", "configuration_version": "selected-1",
                "collected_at_ms": time.time_ns() // 1_000_000, "valid_until_ms": None,
                "source": {"source_id": name, "source_revision": None,
                           "content_digest": None, "source_observed_at_ms": None},
                "finding": {"kind": "score", "value": value, "confidence": confidence},
            } for name, value in zip(checks, values, strict=True)]
            # 1e400 is valid JSON syntax but cannot represent a finite f64.
            evidence_file.write_text(json.dumps(records).replace("Infinity", "1e400"))
            evaluated = subprocess.run(
                [str(executable), "--instance-dir", str(root), "--json", "policy", "evaluate", str(policy), str(request_file)],
                capture_output=True, text=True, timeout=15,
            )
            assert evaluated.returncode == 0, evaluated.stderr
            result = json.loads(evaluated.stdout)["result"]
            assert result["action"] == expected, result
            evidence = result["stages"][0]["evidence"]["a"]
            if unavailable:
                assert evidence["unavailable"] == unavailable, result
            else:
                assert evidence["result"]["finding"] == records[0]["finding"]
                assert result["stages"][0]["rules"][0]["condition"] == condition
            assert result["evidence_mode"] == "recorded_offline"
            assert result["destination_contact"] is False
            assert result["dependency_calls"] == []
            assert result["live_budgets_consumed"] is False
            with pytest.raises(BlockingIOError):
                destination.accept()


@pytest.mark.parametrize("case", ["connect_expiry", "request_expiry", "registration_age", "host_expiry"])
def test_candidate_evaluation_uses_time_after_all_evidence_reads(tmp_path, case):
    """Hold the real request-stage reader across an expiry or age transition."""
    executable = native_inputs()[0] / "safeyolo"
    root = tmp_path / "selected-instance"
    root.mkdir()
    policy = tmp_path / "candidate.toml"
    request_file = tmp_path / "request.json"
    held_file = tmp_path / "request-evidence.json"
    with socket.socket() as destination:
        destination.bind(("127.0.0.2", 0))
        destination.listen()
        destination.setblocking(False)
        host, port = destination.getsockname()
        subject = {"kind": "ip", "address": host}
        input_digest = hashlib.sha256(json.dumps(
            {"subject": subject, "inputs": {}}, separators=(",", ":"),
        ).encode()).hexdigest()
        request_file.write_text(json.dumps({
            "agent": "alice", "host": host, "port": port, "scheme": "http",
            "method": "GET", "path": "/report", "ip": host,
        }))
        collected_at = time.time_ns() // 1_000_000
        boundary = collected_at + 2000
        checks, rules, records = {}, [], {}
        for stage in ["connect", "request"]:
            registration = case == "registration_age" and stage == "connect"
            path = tmp_path / f"{stage}-evidence.json"
            checks[stage] = {
                "source_id": stage, "meaning": "controlled timestamp or negative IP finding",
                "subject": "ip", "result_type": "timestamp" if registration else "finding",
                "influences": ["hard_exclusion"], "implementation_version": "fixture-1",
                "configuration_version": "selected-1",
                "max_age_seconds": 2 if case == f"{stage}_expiry" else 60,
                "source": {"kind": "recorded", "path": path.name},
            }
            condition = {"op": "age", "check": stage, "comparison": "lt", "seconds": 30} if registration else {
                "op": "finding", "check": stage,
            }
            rules.append({
                "name": stage, "host": "*", "stage": stage, "required": True,
                "influence": "hard_exclusion", "priority": 0, "when": condition,
                "on_match": "deny", "on_unavailable": "unresolved",
            })
            records[stage] = [{
                "subject": subject, "input_digest": input_digest,
                "implementation_version": "fixture-1", "configuration_version": "selected-1",
                "collected_at_ms": collected_at, "valid_until_ms": None,
                "source": {"source_id": stage, "source_revision": None,
                           "content_digest": None, "source_observed_at_ms": None},
                "finding": {"kind": "timestamp", "unix_ms": boundary - 30_000} if registration else {
                    "kind": "finding", "positive": False,
                },
            }]
            path.write_text(json.dumps(records[stage]))
        hosts = {"*": {"egress": "allow"}}
        if case == "host_expiry":
            hosts = {"*": {"egress": "deny"}, host: {
                "egress": "allow", "expires": datetime.fromtimestamp(boundary / 1000, UTC).isoformat(),
            }}
        policy.write_text(tomlkit.dumps({
            "hosts": hosts, "controls": {"network": {"homoglyph": False}},
            "checks": checks, "check_rules": rules,
        }))
        command = [str(executable), "--instance-dir", str(root), "--json", "policy", "evaluate", str(policy), str(request_file)]
        control = subprocess.run(command, capture_output=True, text=True, timeout=15)
        assert control.returncode == 0, control.stderr
        initial = json.loads(control.stdout)["result"]
        assert initial["action"] == ("deny" if case == "registration_age" else "allow"), initial
        assert initial["stages"][0]["decision_time_ms"] < boundary, initial
        held_file.unlink()
        os.mkfifo(held_file)
        held_metadata = held_file.stat()
        with child_process(command, tmp_path, os.environ.copy()) as process:
            deadline = time.monotonic() + 5
            while True:
                try:
                    descriptor = os.open(held_file, os.O_WRONLY | os.O_NONBLOCK)
                except OSError as error:
                    if error.errno != errno.ENXIO:
                        raise
                    # ENXIO means the CLI has not opened its evidence reader yet.
                    assert process.poll() is None, (tmp_path / "process.log").read_text()
                    assert time.monotonic() < deadline, "CLI did not reach the held evidence read"
                    time.sleep(0.01)
                else:
                    break
            with os.fdopen(descriptor, "w") as writer:
                assert time.time_ns() // 1_000_000 < boundary, "fixture missed the pre-transition read"
                time.sleep(max(0, (boundary + 100) / 1000 - time.time()))
                json.dump(records["request"], writer)
                writer.flush()
                # Native FIFO writes can change mtime. These captured bytes are
                # fixed: keep their selected version stable before EOF, as an
                # immutable evidence file would be. Preserve the real reader's
                # before/after metadata guard and all post-read clock checks.
                os.utime(held_file, ns=(held_metadata.st_atime_ns, held_metadata.st_mtime_ns))
            assert process.wait(timeout=10) == 0, (tmp_path / "process.log").read_text()
        result = json.loads((tmp_path / "process.log").read_text())["result"]
        expected = "allow" if case == "registration_age" else "deny" if case == "host_expiry" else "unresolved"
        assert result["action"] == expected, result
        times = {stage["decision_time_ms"] for stage in result["stages"]}
        assert len(times) == 1 and times.pop() >= boundary + 100, result
        if case.endswith("_expiry") and case != "host_expiry":
            stage = result["stages"][0 if case == "connect_expiry" else 1]
            assert stage["evidence"][stage["stage"]]["unavailable"] == "stale evidence", result
        if case == "registration_age":
            assert result["stages"][0]["rules"][0]["truth"] == "false", result
        if case == "host_expiry":
            assert result["network_policy"]["effect"] == "deny", result
        assert result["evidence_mode"] == "recorded_offline"
        assert result["destination_contact"] is False
        assert result["dependency_calls"] == []
        assert result["live_budgets_consumed"] is False
        with pytest.raises(BlockingIOError):
            destination.accept()


class NativeInstance:
    def __init__(self, root, process, paths, environment):
        self.root = root
        self.process = process
        self.paths = paths
        self.environment = environment
        self.policy = root / "policy.toml"
        settings = tomllib.loads((root / "config.toml").read_text())
        marker = json.loads((root / settings.get("readiness_file", "data/ready.json")).read_text())
        self.port = marker["admin_port"]
        self.token = (root / settings.get("admin_api_token_file", "data/admin_token")).read_text().strip()

    def cli(self, *arguments, timeout=15):
        return subprocess.run(
            [str(self.root / "bin/safeyolo"), "--instance-dir", str(self.root), "--json", *arguments],
            cwd=self.root.parent, env=self.environment, capture_output=True, text=True, timeout=timeout,
        )

    def show(self):
        result = self.cli("policy", "show")
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    def admin(self, method, path, body=None, *, expected_status=200):
        client = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            client.request(method, path, body=json.dumps(body) if body is not None else None,
                           headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
            response = client.getresponse()
            content = response.read()
            assert response.status == expected_status, (response.status, content)
            return json.loads(content)
        finally:
            client.close()

    def apply(self, source, *, valid=True):
        candidate = self.root.parent / "candidate"
        candidate.write_text(source)
        result = self.cli("policy", "apply", str(candidate))
        assert (result.returncode == 0) == valid, (result.stdout, result.stderr)
        if valid:
            assert json.loads(result.stdout)["status"] == "active"
        return result

    def agent_api(self, agent, path, *, method="GET", body=None, status=200):
        result, _, raw = request(self.paths[agent], "http://_safeyolo.proxy.internal" + path,
                                method=method, body=json.dumps(body).encode() if body else b"",
                                headers={"Authorization": f"Bearer {AGENT_TOKEN}"})
        assert result == status, (result, raw)
        return json.loads(raw)

    def context(self, operation, agent="alice", *arguments):
        result = self.cli("test-context", operation, "--socket", self.paths[agent],
                          "--token-file", str(self.root / "data/agent_token"), *arguments)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)


@contextmanager
def native_instance(directory, source=DENY, *, services=False, parent_proxy=None, agent_api=False,
                    capture=False, extra_config="", platform_assets=None, agent_addresses=None, service_sources=None,
                    source_fixture=False):
    artifacts, guest_artifacts, profile = native_inputs()
    root = directory / "installed"
    installation_started = time.monotonic()
    installation_seconds = readiness_seconds = teardown_started = None
    try:
        bundle = os.environ.get("SAFEYOLO_NATIVE_BUNDLE")
        inputs = ["--bundle", bundle] if bundle else [
            "--artifacts", str(artifacts),
            "--guest-artifacts", str(guest_artifacts),
            "--runtime-artifacts", str(Path(shutil.which("tmux")).parent), "--profile", profile,
        ]
        if not bundle:
            vm_artifacts = os.environ.get("SAFEYOLO_NATIVE_VM_ARTIFACTS")
            if vm_artifacts:
                inputs += ["--vm-artifacts", vm_artifacts]
        if platform_assets is not None:
            inputs += ["--platform-assets", str(platform_assets)]
        else:
            inputs += ["--no-guest-download"]
        if source_fixture:
            # A controlled guest transport needs native commands and source
            # assets, but consumes neither an installed package nor runsc.
            subprocess.run([str(artifacts / "safeyolo"), "--dangerously-allow-root", "--instance-dir", str(root), "init"],
                           check=True, capture_output=True, timeout=15)
            (root / "bin").mkdir()
            for binary in HOST_BINARIES:
                shutil.copy2(artifacts / binary, root / "bin" / binary)
            assets = root / "assets"
            shutil.copytree(REPO / "contrib", assets / "contrib")
            shutil.copytree(REPO / "cli/src/safeyolo/agent_context/skills", assets / "skills")
            shutil.copytree(REPO / "cli/src/safeyolo/launchers", assets / "launchers")
            (assets / "docs").mkdir()
            shutil.copy2(REPO / "docs/AGENTS.md", assets / "docs/AGENTS.md")
            shutil.copy2(REPO / "repo-map.toml", assets / "repo-map.toml")
            (assets / "guest").mkdir()
            for binary in GUEST_BINARIES:
                for suffix in ("", ".version", ".sha256"):
                    shutil.copy2(guest_artifacts / (binary + suffix), assets / "guest" / (binary + suffix))
            for asset in ("guest-init", "guest-init-static", "guest-init-per-run",
                          "guest-proxy-forwarder", "guest-shell-bridge", "guest-desktop"):
                shutil.copy2(REPO / "cli/src/safeyolo" / (asset + ".sh"), assets / "guest" / asset)
            shutil.copy2(REPO / "guest/rootfs/safeyolo-sudo", assets / "guest/guest-sudo")
        else:
            installation = subprocess.run(
                [str(REPO / "scripts/install_native.sh"), "--instance-dir", str(root), "--command-dir", str(root / "commands"), "--yes", *inputs],
                capture_output=True, text=True, timeout=15,
            )
            assert installation.returncode == 0, installation.stderr
            # Bundle verification has its own human receipt. Read identity
            # from the installed executable for both source and bundle inputs.
            identity = subprocess.run(
                [str(root / "bin/safeyolo"), "--version"],
                check=True, capture_output=True, text=True, timeout=10,
            )
            assert "commit=" in identity.stdout and f"profile={profile}" in identity.stdout
            assert (root / "bin/tmux").is_file() and not (root / ".venv").exists()
            assert (root / "bin/watch-backlog-factory").stat().st_mode & 0o111
        installation_seconds = time.monotonic() - installation_started
        assert set(HOST_BINARIES).issubset(path.name for path in (root / "bin").iterdir())
        assert (root / "data/admin_token").stat().st_mode & 0o777 == 0o600
        assert (root / "data/agent_token").stat().st_mode & 0o777 == 0o600
        if source is not None:
            (root / "policy.toml").write_text(source)
        socket_parent = os.environ.get("SAFEYOLO_TEST_SOCKET_DIR")
        with tempfile.TemporaryDirectory(prefix="sy-native-", dir=socket_parent) as sockets:
            paths = {name: str(Path(sockets) / f"{name}.sock") for name in ("alice", "bob")}
            if agent_addresses is not None:
                paths = {name: str(Path(sockets) / f"{name}.sock") for name in agent_addresses}
            configuration = (f'admin_port = 0\nflow_store_enabled = {str(capture).lower()}\n'
                             f'agent_api_enabled = {str(services or agent_api).lower()}\n')
            if parent_proxy:
                configuration += f'parent_proxy = {json.dumps(parent_proxy)}\n'
            if services:
                (root / "builtin-services").mkdir(exist_ok=True)
                (root / "services").mkdir(exist_ok=True)
                configuration += 'gateway_builtin_services_dir = "builtin-services"\ngateway_services_dir = "services"\n'
            for name, content in (service_sources or {}).items():
                (root / "services" / name).write_text(content)
            if services or agent_api:
                agent_token = root / "data/agent_token"
                agent_token.touch(mode=0o600)
                agent_token.write_text(AGENT_TOKEN)
            configuration += extra_config
            for index, (name, path) in enumerate(paths.items(), 2):
                configuration += (f'[[listeners]]\nagent_id = "{name}"\nsocket_path = {json.dumps(path)}\n'
                                  f'source_id = {json.dumps(agent_addresses[name] if agent_addresses is not None else f"10.0.0.{index}")}\n')
            (root / "config.toml").write_text(configuration)
            environment = dict(os.environ, PATH=str(root / "bin"), SAFEYOLO_HOME=str(root),
                               SAFEYOLO_CONFIG_DIR=str(root),
                               SAFEYOLO_NATIVE_CONFIG_PATH=str(root / "config.toml"),
                               SAFEYOLO_NATIVE_WORKING_DIRECTORY=str(root),
                               SAFEYOLO_DATA_DIR=str(root / "unused-legacy-data"))
            # Retain proxy and CA variables. This fixture needs no installed host
            # identity, extra events listener, Python launcher or external parent.
            for key in ("PYTHONPATH", "SAFEYOLO_CLI_PYTHON", "SAFEYOLO_OPERATOR_INSTANCE_ID_FILE",
                        "SAFEYOLO_COMMAND_CENTRE_EVENTS_PORT", "SAFEYOLO_COMMAND_CENTRE_TAILNET_ADMIN_PORT",
                        "SAFEYOLO_COMMAND_CENTRE_TAILNET_EVENTS_PORT", "SAFEYOLO_UPSTREAM_PROXY"):
                environment.pop(key, None)
            readiness_started = time.monotonic()
            with child_process(
                [str(root / "bin/safeyolo-proxy"), "--config", str(root / "config.toml")], root, environment,
            ) as process:
                try:
                    settings = tomllib.loads(configuration)
                except tomllib.TOMLDecodeError:
                    # Malformed fixtures must reach the proxy's startup diagnosis.
                    settings = {}
                readiness = root / settings.get("readiness_file", "data/ready.json")
                wait_ready(process, [readiness, *map(Path, paths.values())], root / "process.log",
                           readiness_file=readiness, expected_backend="rust-m2")
                # Native readiness precedes the CLI's process-birth receipt.
                # A consumer using native stop or inspection needs both.
                receipt = root / "data/proxy-process.json"
                deadline = time.monotonic() + 15
                while not receipt.is_file():
                    assert process.poll() is None, "proxy exited before its process receipt"
                    assert time.monotonic() < deadline, "native process receipt was not published"
                    time.sleep(0.02)
                instance = NativeInstance(root, process, paths, environment)
                readiness_seconds = time.monotonic() - readiness_started
                try:
                    yield instance
                finally:
                    teardown_started = time.monotonic()
    finally:
        # The process fixture stops the proxy before these owned copies are
        # removed. Cover installation/startup failures too; retain diagnostics
        # and artifact identity sidecars, not repeated executable copies.
        for binary in (*HOST_BINARIES, "tmux", "watch-backlog-factory"):
            (root / "bin" / binary).unlink(missing_ok=True)
        (root / "libexec/tmux").unlink(missing_ok=True)
        # Proxy-only fixtures have no guest that could still use these bytes.
        # Retain runtime payloads for guest-bearing fixtures and their cleanup.
        if not (root / "agents").exists():
            for binary in ("runsc", "containerd-shim-runsc-v1"):
                (root / "libexec" / binary).unlink(missing_ok=True)
            shutil.rmtree(root / "libexec/gvisor-bin", ignore_errors=True)
            shutil.rmtree(root / "lib", ignore_errors=True)
        for binary in GUEST_BINARIES:
            (root / "assets/guest" / binary).unlink(missing_ok=True)
        # Pytest retains these phase observations in the existing JUnit output.
        # A failed startup has no measured normal teardown boundary.
        print("native-instance-timing " + json.dumps({
            "root": str(root), "input": "source_fixture" if source_fixture else "bundle" if bundle else "source",
            "installation_seconds": installation_seconds, "readiness_seconds": readiness_seconds,
            "teardown_seconds": time.monotonic() - teardown_started if teardown_started is not None else None,
        }))


def scoped_policy(port):
    return DENY + f'\n[agents.alice.hosts]\n"127.0.0.1:{port}" = {{egress="allow"}}\n'


@pytest.mark.parametrize("readiness_file", [None, "data/custom-ready.json"])
def test_installed_stop_cleanup_accepts_inactive_native_process_record(tmp_path, readiness_file):
    from tests.blackbox.installed_sections import cleanup_instance

    extra_config = f'readiness_file = "{readiness_file}"\n' if readiness_file else ""
    with native_instance(tmp_path, extra_config=extra_config) as instance:
        marker = instance.root / (readiness_file or "data/ready.json")
        assert json.loads(marker.read_text())["pid"] == instance.process.pid
        record = instance.root / "data/proxy-process.json"
        # Proxy readiness precedes the host identity receipt. Reuse the
        # fixture's fifteen-second readiness deadline for that publication.
        deadline = time.monotonic() + 15
        while not record.is_file():
            assert instance.process.poll() is None
            assert time.monotonic() < deadline
            time.sleep(0.02)
        assert json.loads(record.read_text())["pid"] == instance.process.pid
        failures = cleanup_instance(instance.root / "bin/safeyolo", instance.root)
        assert instance.process.wait(timeout=10) == 0
        assert failures == []
        assert record.is_file()


@contextmanager
def restarted_proxy(instance):
    original_pid = instance.process.pid
    stopped = instance.cli("stop")
    assert stopped.returncode == 0, stopped.stderr
    instance.process.wait(timeout=10)
    try:
        started = instance.cli("start")
        assert started.returncode == 0, started.stderr
        ready = json.loads((instance.root / "data/ready.json").read_text())
        assert ready["ready"] and ready["pid"] != original_pid
        instance.port = ready["admin_port"]
        yield instance
    finally:
        stopped = instance.cli("stop")
        assert stopped.returncode == 0, stopped.stderr


def controls(instance, origin, other):
    before = origin.accepts
    target = f"http://127.0.0.1:{origin.server_address[1]}/native-policy-control"
    status, _, body = request(instance.paths["alice"], target)
    assert (status, body) == (200, b"hello")
    status, _, body = request(instance.paths["bob"], target)
    assert status == 403, body
    status, _, body = request(instance.paths["alice"], f"http://127.0.0.1:{other.server_address[1]}/denied-port")
    assert status == 403, body
    assert origin.accepts == before + 1
    assert other.accepts == 0


def test_installed_check_show_apply_and_scoped_enforcement(tmp_path):
    with origin_server() as origin, origin_server() as other, native_instance(tmp_path, source=None) as instance:
        source = scoped_policy(origin.server_address[1])
        candidate = tmp_path / "candidate"
        candidate.write_text(source)
        saved = instance.policy.read_bytes()
        quotas = instance.admin("GET", "/admin/budgets")
        checked = instance.cli("policy", "check", str(candidate))
        assert checked.returncode == 0, checked.stderr
        assert instance.cli("policy", "check", str(instance.policy)).returncode == 0
        before = instance.show()
        assert before["status"] == "active"
        assert before["effective"]["hosts"]["*"]["egress"] == "allow"
        assert before["effective"]["hosts"]["*"]["unknown_creds"] == "prompt"
        assert before["sources"]["controls.network.action"] == "default"
        assert instance.policy.read_bytes() == saved
        assert instance.admin("GET", "/admin/budgets") == quotas
        instance.apply(source)
        shown = instance.show()
        assert shown["status"] == "active" and shown["saved_matches_active"]
        assert shown["effective"]["agents"]["alice"]["hosts"][f"127.0.0.1:{origin.server_address[1]}"]["egress"] == "allow"
        # Replaced mode APIs cannot become a second owner or disable the
        # active denied control behind the new policy show response.
        for path in ("/modes", "/plugins/network-guard/mode"):
            instance.admin("PUT", path, {"mode": "warn"}, expected_status=404)
        assert instance.show()["effective"] == shown["effective"]
        controls(instance, origin, other)
        # Reads after real requests also preserve the spent counters and file.
        quotas = instance.admin("GET", "/admin/budgets")
        engine = instance.admin("GET", "/stats")["policy"]["engine_stats"]
        saved = instance.policy.read_bytes()
        assert instance.cli("policy", "check", str(instance.policy)).returncode == 0
        instance.show()
        assert instance.policy.read_bytes() == saved
        assert instance.admin("GET", "/stats")["policy"]["engine_stats"] == engine
        after = instance.admin("GET", "/admin/budgets")
        assert after["tracked_keys"] == quotas["tracked_keys"]
        assert after["budgets"].keys() == quotas["budgets"].keys()
        for key, before in quotas["budgets"].items():
            assert after["budgets"][key]["budget_per_minute"] == before["budget_per_minute"]
            # Availability can refill with the real clock; reads must not
            # charge another evaluation or reduce the available quota.
            assert after["budgets"][key]["remaining"] >= before["remaining"]

    assert instance.process.poll() is not None
    assert not list((instance.root / "bin").iterdir())
    for binary in GUEST_BINARIES:
        assert not (instance.root / "assets/guest" / binary).exists()


def test_installed_lab_stages_skills_without_the_optional_python_checker(tmp_path):
    artifacts, guest_artifacts, _ = native_inputs()
    with native_instance(tmp_path) as instance:
        skill = instance.root / "assets/skills/safeyolo"
        instructions = (skill / "SKILL.md").read_bytes()
        assert b"github-checks.md" not in instructions
        assert not (skill / "references/github-checks.md").exists()
        assert (skill / "references/coord.md").is_file()
        assert (skill / "references/guest-tools.md").is_file()

    # The fixture has stopped the proxy and removed its binary copies. Supply
    # explicit nested inputs so Lab can reach skill staging. Only the matching
    # ELF headers are needed for this staging-only fixture: the missing host
    # proxy stops startup before any guest or nested executable can run.
    nested = tmp_path / "nested-inputs/bin"
    nested.mkdir(parents=True)
    for binary in ("safeyolo", "safeyolo-proxy"):
        with (artifacts / binary).open("rb") as source:
            (nested / binary).write_bytes(source.read(20))
        (nested / binary).chmod(0o755)
    coord = instance.root / "assets/guest/safeyolo-coord"
    home = instance.root / "agents/lab-staging/home"
    shutil.copy2(guest_artifacts / "safeyolo-coord", coord)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    try:
        result = subprocess.run(
            [str(artifacts / "safeyolo"), "--instance-dir", str(instance.root), "lab", "--agent", "lab-staging",
             "--workspace", str(workspace), "--nested-assets", str(nested.parent),
             "--objective", "inspect installed Lab assets", "--yes"],
            cwd=tmp_path, env=instance.environment, capture_output=True, text=True, timeout=15,
        )
        (tmp_path / "lab.stdout").write_text(result.stdout)
        (tmp_path / "lab.stderr").write_text(result.stderr)
        assert result.returncode != 0, (result.stdout, result.stderr)
        assert result.stderr.endswith("No such file or directory (os error 2)\n"), (result.stdout, result.stderr)
        staged = instance.root / "agents/lab-staging/config-share/skills"
        assert (staged / "safeyolo/SKILL.md").is_file(), (result.stdout, result.stderr)
        assert (staged / "safeyolo/SKILL.md").read_bytes() == instructions
        host_client = Path("safeyolo/scripts/host-operation.py")
        assert {path.relative_to(staged) for path in staged.rglob("*.py")} == {host_client}
        assert (staged / host_client).read_bytes() == (skill / "scripts/host-operation.py").read_bytes()
        assert not (staged / "safeyolo/references/github-checks.md").exists()
        assert (staged / "safeyolo-lab-controller/scripts/safeyolo-lab").is_file()
        assert (home / ".agents/skills/safeyolo").readlink() == Path("/safeyolo/skills/safeyolo")
    finally:
        coord.unlink()
        (home / ".safeyolo/safeyolo-coord").unlink(missing_ok=True)


def test_installed_fixture_removes_executables_after_startup_failure(tmp_path):
    with pytest.raises(ReadinessError, match="Proxy process exited"):
        with native_instance(tmp_path, extra_config="\n[invalid\n"):
            pytest.fail("Invalid configuration must not start a proxy")
    root = tmp_path / "installed"
    assert not list((root / "bin").iterdir())
    for binary in GUEST_BINARIES:
        assert not (root / "assets/guest" / binary).exists()
        assert (root / "assets/guest" / f"{binary}.version").is_file()
    assert (root / "process.log").is_file()
    assert (root / "data/admin_token").stat().st_mode & 0o777 == 0o600
    assert (root / "data/agent_token").stat().st_mode & 0o777 == 0o600


CUSTOM_CREDENTIAL_POLICY = r'''budget = 12000
[hosts]
"*" = {egress="allow", unknown_creds="prompt"}
[credential.synthetic-fixture]
match = ['\Afixture-[A-Za-z0-9_-]{20,}\Z']
headers = ["authorization"]
allowed_hosts = ["allowed.invalid"]
'''
CUSTOM_CREDENTIAL_GRANT = '''
[hosts."allowed.invalid"]
egress = "allow"
allow = ["synthetic-fixture:*"]
'''
CUSTOM_TOKEN = "fixture-AbCdEf0123456789_-AbCdEf0123456789"


def custom_credential_request(instance, origins, destination, *, token=None, status=200, rule=None):
    before = [len(origin.requests) for origin in origins]
    result, response_headers, body = request(
        instance.paths["alice"], f"http://{destination}/native-credential",
        headers={"Authorization": f"Bearer {token}"} if token else {},
    )
    assert result == status, (result, body)
    expected = before.copy()
    if status == 200:
        index = 0 if destination == "allowed.invalid" else 1
        expected[index] += 1
        assert body == origins[index].name.encode()
        if token:
            assert f"Authorization: Bearer {token}\r\n".encode() in origins[index].requests[-1]["head"]
    assert [len(origin.requests) for origin in origins] == expected
    if token is None:
        return None
    request_id = next(value for name, value in response_headers.items() if name.lower() == "x-safeyolo-request-id")
    deadline = time.monotonic() + 4
    while True:
        events = read_events(instance.root / "logs/audit.jsonl")
        detected = [row for row in events if row["event"] == "security.credential_guard"
                    and row.get("request_id") == request_id]
        if detected:
            break
        assert time.monotonic() < deadline, events
        time.sleep(0.02)
    assert len(detected) == 1, detected
    event = detected[0]
    assert event["agent"] == "alice" and event["host"] == destination
    assert event["decision"] == {200: "allow", 403: "deny", 428: "require_approval"}[status]
    assert event["details"]["rule"] == rule
    assert event["details"]["fingerprint"].startswith("hmac:")
    if rule != "unknown_secret":
        assert event["details"]["confidence"] == "high" and event["details"]["tier"] == 1
    assert token not in json.dumps(events)
    assert token.encode() not in body
    return event


def test_installed_credential_approval_keeps_destination_scope(tmp_path):
    from tests.proxy_contracts.test_authority_consistency import _peers

    # Route each logical destination to a separate maintained local origin.
    # This avoids making a positive control depend on localhost DNS/address order.
    with _peers(tmp_path / "peers") as (parent, origins, _), native_instance(
        tmp_path, source=CUSTOM_CREDENTIAL_POLICY,
        parent_proxy=f"http://127.0.0.1:{parent.server_address[1]}",
    ) as instance:
        candidate = tmp_path / "candidate"
        candidate.write_text(CUSTOM_CREDENTIAL_POLICY)
        checked = instance.cli("policy", "check", str(candidate))
        assert checked.returncode == 0, checked.stderr
        instance.apply(CUSTOM_CREDENTIAL_POLICY)
        shown = instance.show()
        assert shown["saved_matches_active"]
        assert shown["effective"]["credential"]["synthetic-fixture"]["match"] == [r"\Afixture-[A-Za-z0-9_-]{20,}\Z"]
        pid = instance.process.pid
        for destination in ("allowed.invalid", "forbidden.invalid"):
            custom_credential_request(instance, origins, destination)
        # Identification alone grants nothing. The pending request contains
        # the fingerprint and rule, with no token bytes.
        event = custom_credential_request(instance, origins, "allowed.invalid", token=CUSTOM_TOKEN,
                                          status=428, rule="synthetic-fixture")
        logs = instance.cli("logs", "--agent", "alice", "--lines", "20", "--json")
        assert logs.returncode == 0, logs.stderr
        log_view = json.loads(logs.stdout)
        assert Path(log_view["file"]) == instance.root / "logs/audit.jsonl"
        assert any(row["event"] == "security.credential_guard"
                   and row["request_id"] == event["request_id"] for row in log_view["events"])
        assert CUSTOM_TOKEN not in logs.stdout
        pending = instance.admin("GET", "/admin/approvals")
        fingerprint = event["details"]["fingerprint"]
        # This listener has no durable agent ID. Its 428 and explicit
        # fingerprint controls remain usable without assisted authority.
        assert pending["approvals"] == []
        assert CUSTOM_TOKEN not in json.dumps(pending)
        approved = instance.cli("credentials", "approve", fingerprint, "--destination", "allowed.invalid")
        assert approved.returncode == 0, approved.stderr
        assert CUSTOM_TOKEN not in approved.stdout + approved.stderr
        custom_credential_request(instance, origins, "allowed.invalid", token=CUSTOM_TOKEN, rule="synthetic-fixture")
        shown = instance.show()
        assert shown["saved_matches_active"]
        assert shown["effective"]["hosts"]["allowed.invalid"]["allow"] == [fingerprint]
        custom_credential_request(instance, origins, "forbidden.invalid", token=CUSTOM_TOKEN,
                                  status=428, rule="synthetic-fixture")
        another = CUSTOM_TOKEN + "-next"
        custom_credential_request(instance, origins, "allowed.invalid", token=another,
                                  status=428, rule="synthetic-fixture")
        granted = CUSTOM_CREDENTIAL_POLICY + CUSTOM_CREDENTIAL_GRANT
        instance.apply(granted)
        custom_credential_request(instance, origins, "allowed.invalid", token=another, rule="synthetic-fixture")
        # Reload the detector, not just a destination grant, in the same PID.
        instance.apply(granted.replace(r"\Afixture-", r"\Areplacement-"))
        custom_credential_request(instance, origins, "allowed.invalid", token=CUSTOM_TOKEN,
                                  status=428, rule="unknown_secret")
        replacement = CUSTOM_TOKEN.replace("fixture-", "replacement-")
        custom_credential_request(instance, origins, "allowed.invalid", token=replacement, rule="synthetic-fixture")
        assert instance.process.pid == pid and instance.process.poll() is None
        denied = granted + '\nrules = [{action="credential:use", resource="allowed.invalid/*", effect="deny"}]\n'
        instance.apply(denied)
        custom_credential_request(instance, origins, "allowed.invalid", token=CUSTOM_TOKEN,
                                  status=403, rule="synthetic-fixture")
        for destination in ("allowed.invalid", "forbidden.invalid"):
            custom_credential_request(instance, origins, destination)


@pytest.mark.parametrize("case", ["unmatched", "malformed", "literal-escaping", "conflict"])
def test_installed_custom_credential_negative_controls(tmp_path, case):
    from tests.proxy_contracts.test_authority_consistency import _peers

    policy = CUSTOM_CREDENTIAL_POLICY + CUSTOM_CREDENTIAL_GRANT
    token = CUSTOM_TOKEN
    rule = "unknown_secret"
    if case == "unmatched":
        token = CUSTOM_TOKEN.replace("fixture-", "unmatched-")
    elif case == "malformed":
        policy = policy.replace(r"\Afixture-[A-Za-z0-9_-]{20,}\Z", "[")
    elif case == "literal-escaping":
        policy = policy.replace(r"\A", r"\\A").replace(r"\Z", r"\\Z")
    else:
        earlier = CUSTOM_CREDENTIAL_POLICY.split("[credential.synthetic-fixture]", 1)[1]
        policy = policy.replace("[credential.synthetic-fixture]",
                                "[credential.first-match]" + earlier + "\n[credential.synthetic-fixture]")
        rule = "first-match"
    with _peers(tmp_path / "peers") as (parent, origins, _), native_instance(
        tmp_path, parent_proxy=f"http://127.0.0.1:{parent.server_address[1]}",
    ) as instance:
        candidate = tmp_path / "candidate"
        candidate.write_text(policy)
        # Invalid regexes are currently skipped, not rejected by check/apply.
        checked = instance.cli("policy", "check", str(candidate))
        assert checked.returncode == 0, checked.stderr
        instance.apply(policy)
        assert instance.show()["saved_matches_active"]
        for destination in ("allowed.invalid", "forbidden.invalid"):
            custom_credential_request(instance, origins, destination)
            custom_credential_request(instance, origins, destination, token=token, status=428, rule=rule)


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_installed_unknown_bearers_keep_policy_approval_reload_and_audit(tmp_path, scheme):
    from hypothesis import given, settings
    from hypothesis import strategies as st

    from tests.proxy_contracts.test_authority_consistency import _connect, _peers

    def encoded(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    # Forged claims test ordinary credential handling. They grant no authority.
    tokens = [".".join((encoded({"alg": "RS256", "typ": "JWT"}), encoded({
        "iss": "https://auth.openai.com", "aud": "https://api.openai.com/v1",
        "sub": "synthetic-worker", "jti": str(index),
    }), "AbCdEf0123456789_-GhIjKl9876543210")) for index in (1, 2)]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    short = "dev-placeholder"
    api_key = "sk-proj-AbCdEf0123456789_-GhIjKl9876543210"
    source = '''budget = 12000
[hosts]
"*" = {egress="allow", unknown_creds="prompt"}
[hosts."forbidden.invalid"]
egress = "allow"
rules = [{action="credential:use", resource="forbidden.invalid/*", effect="deny"}]
'''
    with _peers(tmp_path / "peers") as (parent, origins, trust), native_instance(
        tmp_path, source=source,
        parent_proxy=f"http://127.0.0.1:{parent.server_address[1]}",
        extra_config=f'upstream_ca_file={json.dumps(str(trust))}\ntls_ca_file="certs/mitmproxy-ca.pem"\n',
    ) as instance:
        pid = instance.process.pid

        def send(token=None, *, destination="allowed.invalid", expected=200,
                 rule="unknown_secret", prefix="Bearer ", extra=None, decision=None):
            before = [len(origin.requests) for origin in origins]
            headers = {"Authorization": prefix + token} if token is not None else {}
            headers.update(extra or {})
            if scheme == "http":
                status, response_headers, body = request(
                    instance.paths["alice"], f"http://{destination}/v1/responses",
                    method="POST", headers=headers, body=b"{}",
                )
            else:
                status, stream = _connect(
                    instance.paths["alice"], f"{destination}:443".encode(), destination,
                    instance.root / "certs/mitmproxy-ca-cert.pem",
                )
                if status != 200:
                    assert status == expected == 403 and rule is None and stream is None
                    assert [len(origin.requests) for origin in origins] == before
                    return None
                assert status == 200
                with stream:
                    fields = "".join(f"{name}: {value}\r\n" for name, value in headers.items())
                    stream.sendall((f"POST /v1/responses HTTP/1.1\r\nHost: {destination}\r\n"
                                    f"{fields}Content-Length: 2\r\nConnection: close\r\n\r\n{{}}").encode())
                    response = http.client.HTTPResponse(stream)
                    response.begin()
                    status, response_headers, body = response.status, dict(response.getheaders()), response.read()
            assert status == expected, (status, body)
            counts = before.copy()
            if status == 200:
                index = (0 if destination == "allowed.invalid" else 1) + (2 if scheme == "https" else 0)
                counts[index] += 1
                if token is not None:
                    assert f"Authorization: {prefix}{token}\r\n".encode() in origins[index].requests[-1]["head"]
            assert [len(origin.requests) for origin in origins] == counts
            if token is None or rule is None:
                return None
            request_id = next(value for name, value in response_headers.items()
                              if name.lower() == "x-safeyolo-request-id")
            if status != 200:
                assert json.loads(body)["event_id"] == f"evt_{request_id}"
            deadline = time.monotonic() + 4
            while True:
                events = read_events(instance.root / "logs/audit.jsonl")
                rows = [row for row in events if row["event"] == "security.credential_guard"
                        and row.get("request_id") == request_id]
                if rows:
                    break
                assert time.monotonic() < deadline
                time.sleep(0.02)
            expected_decision = decision or {200: "allow", 428: "require_approval", 403: "deny"}[expected]
            event = next(row for row in rows if row["details"]["rule"] == rule
                         and row["decision"] == expected_decision)
            assert event["agent"] == "alice" and event["host"] == destination
            assert event["details"]["fingerprint"].startswith("hmac:")
            # Single-character values can occur in unrelated JSON text.
            for secret in [*tokens, short, api_key, *([token] if len(token) >= 8 else [])]:
                assert secret not in json.dumps(events) and secret.encode() not in body
            return event

        send()
        send(destination="forbidden.invalid")
        for token in [(alphabet * 3)[:128], (alphabet * 3)[:129], *tokens,
                      alphabet * 32, "a" * 256, short, "x"]:
            send(token, expected=428)
            send(token, destination="forbidden.invalid", expected=403)
        for prefix in ["bEaReR ", "BEARER  ", "Bearer \t"]:
            send(short, prefix=prefix, expected=428)
        send(api_key, expected=428, rule="openai")

        @settings(max_examples=16, deadline=None)
        @given(length=st.integers(1, 2048), rotation=st.integers(0, 63))
        def generated_bearer(length, rotation):
            token = ((alphabet[rotation:] + alphabet[:rotation]) * 32)[:length]
            send(token, expected=428)
            send(token, destination="forbidden.invalid", expected=403)

        generated_bearer()
        fingerprints = []
        for token in tokens:
            event = send(token, expected=428)
            pending = instance.admin("GET", "/admin/approvals")
            assert pending["approvals"] == []  # No durable agent IDs in this fixture.
            assert all(secret not in json.dumps(pending) for secret in tokens)
            fingerprint = event["details"]["fingerprint"]
            fingerprints.append(fingerprint)
            approved = instance.cli("credentials", "approve", fingerprint, "--destination", "allowed.invalid")
            assert approved.returncode == 0, approved.stderr
            assert all(secret not in approved.stdout + approved.stderr for secret in tokens)
            deadline = time.monotonic() + 4
            while True:
                shown = instance.show()
                if shown["saved_matches_active"] and fingerprint in shown["effective"]["hosts"]["allowed.invalid"]["allow"]:
                    break
                assert time.monotonic() < deadline
                time.sleep(0.02)
            send(token)
            send(token, destination="forbidden.invalid", expected=403)
        assert fingerprints[0] != fingerprints[1]
        send(tokens[0])
        other_secret = send(tokens[1], expected=428, extra={"X-Api-Key": api_key})
        assert other_secret["details"]["location"] == "header:X-Api-Key"

        granted = instance.policy.read_text()
        other_prompt = tomlkit.parse(granted)
        other_prompt["hosts"]["forbidden.invalid"]["rules"] = []
        instance.apply(tomlkit.dumps(other_prompt))
        send(tokens[0], destination="forbidden.invalid", expected=428)
        instance.apply(granted)
        send(tokens[0])
        send(short, expected=428)

        for controls in [
            'enabled = false',
            'standard_auth_headers = ["x-api-key"]',
            'safe_headers = {safe_patterns = ["authorization"]}',
        ]:
            instance.apply(granted + f"\n[controls.credentials]\n{controls}\n")
            send(short, rule=None)
        instance.apply(granted + '\n[controls.credentials]\naction = "warn"\n')
        send(short, decision="warn")
        instance.apply(granted)
        send(short, expected=428)

        network_deny = tomlkit.parse(granted)
        network_deny["hosts"]["allowed.invalid"]["egress"] = "deny"
        instance.apply(tomlkit.dumps(network_deny))
        send(tokens[0], expected=403, rule=None)
        assert instance.process.pid == pid and instance.process.poll() is None


def test_installed_unknown_bearer_websocket_requires_exact_approval(tmp_path):
    from tests.proxy_contracts.test_http2_contract import origin_certificate
    from tests.proxy_contracts.test_websocket_contract import origin_server as websocket_origin
    from tests.proxy_contracts.test_websocket_contract import websocket_handshake
    from tests.proxy_contracts.websocket_peer import Peer

    def echo(peer, results):
        assert peer.receive() == (1, b"hello")
        peer.send(1, b"hello")
        assert peer.receive()[0] == 8
        peer.close()
        results.put("closed")

    token = ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" * 3)[:129]
    replacement = "unapproved-placeholder"
    source = 'budget = 12000\n[hosts]\n"*" = {egress="allow", unknown_creds="prompt"}\n'
    pem, public = origin_certificate(tmp_path)
    with websocket_origin(echo, pem=pem) as origin, native_instance(
        tmp_path, source=source,
        extra_config=f'upstream_ca_file={json.dumps(str(public))}\ntls_ca_file="certs/mitmproxy-ca.pem"\n',
    ) as instance:
        def upgrade(value, expected):
            with websocket_handshake(
                origin, path=instance.paths["alice"], ca=instance.root / "certs/mitmproxy-ca-cert.pem",
                extra_headers=[("Authorization", f"Bearer {value}")],
                target_path="/backend-api/codex/responses",
            ) as (stream, response, headers):
                assert int(response.split()[1]) == expected, response
                request_id = headers["x-safeyolo-request-id"][0]
                if expected == 101:
                    peer = Peer(stream, client=True, compressed=False)
                    peer.send(1, b"hello")
                    assert peer.receive() == (1, b"hello")
                    peer.close()
                    assert peer.receive()[0] == 8
                    assert origin.results.get(timeout=5) == "closed"
                    line, forwarded = origin.handshakes.get(timeout=5)
                    assert line == "GET /backend-api/codex/responses HTTP/1.1"
                    assert forwarded["authorization"] == [f"Bearer {value}"]
                # CONNECT can open an empty TCP connection before the inner
                # headers arrive. Refusal must prevent the HTTP upgrade.
                assert origin.handshakes.empty()
            deadline = time.monotonic() + 4
            while True:
                events = read_events(instance.root / "logs/audit.jsonl")
                rows = [row for row in events if row["event"] == "security.credential_guard"
                        and row.get("request_id") == request_id]
                if rows:
                    break
                assert time.monotonic() < deadline
                time.sleep(0.02)
            event = rows[0]
            assert event["details"]["rule"] == "unknown_secret"
            assert event["details"]["method"] == "GET"
            assert event["decision"] == {101: "allow", 428: "require_approval", 403: "deny"}[expected]
            assert all(secret not in json.dumps(events) for secret in (token, replacement))
            return event["details"]["fingerprint"]

        fingerprint = upgrade(token, 428)
        approved = instance.cli("credentials", "approve", fingerprint, "--destination", "127.0.0.1")
        assert approved.returncode == 0, approved.stderr
        upgrade(token, 101)
        upgrade(replacement, 428)
        denied = tomlkit.parse(instance.policy.read_text())
        denied["hosts"]["127.0.0.1"]["rules"] = [{
            "action": "credential:use", "resource": "127.0.0.1/*", "effect": "deny",
        }]
        instance.apply(tomlkit.dumps(denied))
        upgrade(token, 403)


def test_rejected_apply_preserves_allowed_denied_saved_live_and_recovers(tmp_path):
    with origin_server() as origin, origin_server() as other, native_instance(tmp_path) as instance:
        source = scoped_policy(origin.server_address[1])
        instance.apply(source)
        active = instance.show()["effective"]
        saved = instance.policy.read_bytes()
        pid = instance.process.pid
        for rejected in ('[hosts\n', source.replace('egress="allow"', 'egress="invalid"'),
                         'credential_rules=[]\n', '[credentials.synthetic]\npatterns=["legacy"]\n'):
            failed = instance.apply(rejected, valid=False)
            if rejected.startswith(("credential_rules", "[credentials")):
                assert "use [credential.<name>] with match = ['...']" in failed.stderr
                checked = instance.cli("policy", "check", str(tmp_path / "candidate"))
                assert checked.returncode != 0
                assert "use [credential.<name>] with match = ['...']" in checked.stderr
            controls(instance, origin, other)
            assert instance.policy.read_bytes() == saved
            shown = instance.show()
            assert shown["effective"] == active and shown["saved_matches_active"]
        instance.root.chmod(0o500)
        try:
            failed = instance.apply(DENY, valid=False)
            assert "Permission denied" in failed.stderr
            controls(instance, origin, other)
            assert instance.policy.read_bytes() == saved
            assert instance.show()["effective"] == active
        finally:
            instance.root.chmod(0o700)
        # The policy compiler accepts the string model. The reached native
        # detector cannot compile a surrogate regex, selecting real activation
        # failure after the durable write, without a production fault switch.
        failed = instance.apply(DENY + "\n[credential.activation_failure]\nmatch = ['\\uD800']\n", valid=False)
        assert "activation failed" in failed.stderr
        controls(instance, origin, other)
        assert instance.policy.read_bytes() == saved
        shown = instance.show()
        assert shown["effective"] == active and shown["saved_matches_active"]
        instance.policy.write_text('[hosts\n')
        shown = instance.show()
        assert shown["status"] == "saved_differs" and not shown["saved_matches_active"]
        assert shown["effective"] == active and "policy apply" in shown["repair"]
        controls(instance, origin, other)
        # Whole replacement repairs the invalid saved candidate in the same
        # process; it does not depend on parsing that rejected document.
        instance.apply(source + '\n[controls.network]\naction = "block"\n')
        shown = instance.show()
        assert shown["status"] == "active"
        assert shown["sources"]["controls.network.action"] == str(instance.policy)
        assert instance.process.pid == pid and instance.process.poll() is None
        controls(instance, origin, other)


@pytest.mark.parametrize("services", [False, True])
@pytest.mark.parametrize("saved_egress", ["allow", "deny"])
def test_failed_activation_retains_live_generation_when_saved_policy_differs(tmp_path, services, saved_egress):
    with origin_server() as origin, origin_server() as other, native_instance(tmp_path, services=services) as instance:
        source = scoped_policy(origin.server_address[1])
        instance.apply(source)
        active = instance.show()["effective"]
        pid = instance.process.pid
        # Select a saved/live mismatch without asking the existing mtime
        # watcher to activate the external candidate before the failed apply.
        saved_list = tmp_path / "saved-targets.txt"
        saved_list.write_text("saved.example\n")
        saved = (
            DENY.replace('egress="deny"', f'egress="{saved_egress}"')
            + f'\n[lists]\nsaved = {json.dumps(str(saved_list))}\n'
            + '[hosts."$saved"]\negress = "allow"\n'
        )
        metadata = instance.policy.stat()
        instance.policy.write_text(saved)
        os.utime(instance.policy, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
        assert instance.show()["status"] == "saved_differs"
        checked = instance.cli("policy", "check", str(instance.policy))
        assert checked.returncode == 0, checked.stderr
        controls(instance, origin, other)
        failed = instance.apply(DENY + "\n[credential.activation_failure]\nmatch = ['\\uD800']\n", valid=False)
        assert "activation failed" in failed.stderr
        assert instance.policy.read_text() == saved
        controls(instance, origin, other)
        # The maintained watcher checks every two seconds. Observe through
        # the existing four-second publication deadline so its next check
        # cannot silently activate the restored, previously inactive bytes.
        deadline = time.monotonic() + 4
        while True:
            shown = instance.show()
            assert shown["status"] == "saved_differs" and not shown["saved_matches_active"]
            assert shown["effective"] == active and "policy apply" in shown["repair"]
            if time.monotonic() >= deadline:
                break
            time.sleep(0.1)
        controls(instance, origin, other)
        instance.apply(source)
        assert instance.show()["status"] == "active"
        assert instance.process.pid == pid and instance.process.poll() is None
        controls(instance, origin, other)


def test_apply_with_service_store_uses_existing_transaction_without_deadlock(tmp_path):
    with origin_server() as origin, origin_server() as other, native_instance(tmp_path, services=True) as instance:
        instance.apply(scoped_policy(origin.server_address[1]))
        controls(instance, origin, other)
        assert instance.show()["saved_matches_active"]
        (instance.root / "services/extra.yaml").write_text(json.dumps({
            "schema_version": 1, "name": "extra", "description": "Owned catalogue update",
            "capabilities": {"inspect": {"description": "Metadata only", "routes": []}},
        }))
        deadline = time.monotonic() + 4
        while True:
            # Observe the maintained catalogue check, then verify its policy
            # publication retains the fresh authoring and installed commands.
            status, _, body = request(
                instance.paths["alice"], "http://_safeyolo.proxy.internal/gateway/services?agent=alice",
                headers={"Authorization": f"Bearer {AGENT_TOKEN}"},
            )
            assert status == 200, body
            catalogue = json.loads(body)
            if any(service["name"] == "extra" for service in catalogue["available"]):
                break
            assert time.monotonic() < deadline, catalogue
            time.sleep(0.02)
        instance.apply(scoped_policy(origin.server_address[1]))
        controls(instance, origin, other)
        assert instance.show()["saved_matches_active"]


def test_new_service_capability_is_loaded_before_its_policy_is_applied(tmp_path):
    """Exercise the installed walkthrough's catalogue and effective-route readbacks."""
    builtin = tmp_path / "builtin-services"
    user = tmp_path / "services"
    builtin.mkdir()
    user.mkdir()
    service = yaml.safe_load((REPO / "cli/src/safeyolo/services/github.yaml").read_text())
    (builtin / "github.yaml").write_text(json.dumps(service))
    token = tmp_path / "admin-token"
    token.write_text("synthetic-catalogue-order-admin")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/safeyolo").symlink_to(native_inputs()[0] / "safeyolo")
    with launch_proxy(
        "rust", tmp_path, DENY, native_product=True, admin_port=0, admin_api_token_file=token,
        gateway_builtin_services_dir=str(builtin), gateway_services_dir=str(user), agent_api=True,
    ) as proxy:
        instance = NativeInstance(tmp_path, proxy.process, proxy.paths, os.environ.copy())
        candidate = DENY + '''
[hosts."api.github.com"]
egress="allow"
service="github"
allow=["github:*"]
[agents."gate:hyperlight-service-check".services.github]
capability="read_example_issues"
token="synthetic-vault-reference"
'''
        # An unloaded capability can name a binding without granting a route.
        instance.apply(candidate)
        authorization = instance.cli("services", "authorized", "gate:hyperlight-service-check")
        assert authorization.returncode == 0, authorization.stderr
        assert json.loads(authorization.stdout)["services"]["github"]["routes"] == []

        routes = [{"methods": ["GET"], "path": "/repos/owner/repository/issues/*"}]
        service["capabilities"]["read_example_issues"] = {"routes": routes}
        (user / "github.yaml").write_text(json.dumps(service))
        deadline = time.monotonic() + 4
        while True:
            catalogue = instance.cli("services", "show", "github")
            assert catalogue.returncode == 0, catalogue.stderr
            capabilities = json.loads(catalogue.stdout)["definition"]["capabilities"]
            if capabilities.get("read_example_issues", {}).get("routes") == routes:
                break
            assert time.monotonic() < deadline, "the service watcher did not load the selected capability"
            time.sleep(0.02)

        instance.apply(candidate)
        assert instance.show()["saved_matches_active"]
        authorization = instance.cli("services", "authorized", "gate:hyperlight-service-check")
        assert authorization.returncode == 0, authorization.stderr
        github = json.loads(authorization.stdout)["services"]["github"]
        assert {key: github[key] for key in ("host", "capability", "credential", "routes")} == {
            "host": "api.github.com", "capability": "read_example_issues",
            "credential": "synthetic-vault-reference", "routes": routes,
        }


def test_apply_keeps_checked_list_file_scope_when_saved_under_another_root(tmp_path):
    with origin_server() as origin, native_instance(
        tmp_path, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
    ) as instance:
        (tmp_path / "targets.txt").write_text("chosen.example\n")
        # A shadowed list at the saved policy's directory must not change the
        # scope of FILE that the operator checked and applied.
        (instance.root / "targets.txt").write_text("shadowed.example\n")
        source = DENY + '\n[lists]\nselected="targets.txt"\n[hosts."$selected"]\negress="allow"\n'
        instance.apply(source)
        shown = instance.show()
        assert shown["effective"]["lists"]["selected"] == ["chosen.example"]
        assert shown["sources"]["lists.selected"] == str(tmp_path / "targets.txt")
        # The owned parent answers allowed requests; no external DNS or origin
        # is needed to observe the distinct authored host scopes.
        assert request(instance.paths["alice"], "http://chosen.example/chosen")[0] == 200
        assert request(instance.paths["alice"], "http://shadowed.example/shadowed")[0] == 403
        assert origin.accepts == 1


def test_show_distinguishes_saved_list_inputs_from_active_compiled_scope(tmp_path):
    with origin_server() as origin, native_instance(
        tmp_path, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
    ) as instance:
        targets = tmp_path / "targets.txt"
        targets.write_text("chosen.example\n")
        source = DENY + '\n[lists]\nselected="targets.txt"\n[hosts."$selected"]\negress="allow"\n'
        instance.apply(source)
        saved_policy = instance.policy.read_bytes()
        pid = instance.process.pid
        assert request(instance.paths["alice"], "http://chosen.example/chosen")[0] == 200
        assert request(instance.paths["alice"], "http://replacement.example/denied")[0] == 403
        metadata = targets.stat()
        for content, expected_status in (("replacement.example\n", "saved_differs"),
                                         ("replacement.example:70000\n", "saved_differs"),
                                         (None, "saved_unreadable")):
            if content is None:
                targets.unlink()
            else:
                targets.write_text(content)
                os.utime(targets, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
            checked = instance.cli("policy", "check", str(instance.policy))
            assert (checked.returncode == 0) == (content == "replacement.example\n"), checked.stderr
            shown = instance.show()
            assert shown["status"] == expected_status and not shown["saved_matches_active"]
            assert shown["effective"]["lists"]["selected"] == ["chosen.example"]
            assert shown["sources"]["lists.selected"] == str(targets)
            assert shown["list_files"]["selected"]["status"] == expected_status
            assert "policy apply" in shown["repair"]
            assert instance.policy.read_bytes() == saved_policy
            accepted = origin.accepts
            assert request(instance.paths["alice"], "http://chosen.example/still-active")[0] == 200
            assert request(instance.paths["alice"], "http://replacement.example/still-denied")[0] == 403
            assert origin.accepts == accepted + 1
        targets.write_text("replacement.example\n")
        instance.apply(source)
        shown = instance.show()
        assert shown["status"] == "active" and shown["saved_matches_active"]
        assert shown["effective"]["lists"]["selected"] == ["replacement.example"]
        assert request(instance.paths["alice"], "http://chosen.example/now-denied")[0] == 403
        assert request(instance.paths["alice"], "http://replacement.example/now-active")[0] == 200
        assert instance.process.pid == pid and instance.process.poll() is None


@pytest.mark.parametrize("old_field", ['[addons.network_guard]\nenabled = false', 'required = ["network_guard"]'])
def test_native_check_rejects_replaced_policy_fields(tmp_path, old_field):
    bundle = os.environ.get("SAFEYOLO_NATIVE_BUNDLE")
    executable = Path(bundle) / "bin/safeyolo" if bundle else native_inputs()[0] / "safeyolo"
    root = tmp_path / "selected-instance"
    root.mkdir()
    candidate = tmp_path / "old.toml"
    candidate.write_text(old_field)
    result = subprocess.run(
        [str(executable), "--instance-dir", str(root), "--json", "policy", "check", str(candidate)],
        cwd=tmp_path, capture_output=True, text=True, timeout=15,
    )
    assert result.returncode != 0
    assert "unsupported field" in result.stderr


def test_installed_config_help_and_named_diagnostics(tmp_path):
    with native_instance(tmp_path, agent_api=True) as instance:
        contract = json.loads((REPO / "proxy/operator-cli.json").read_text())
        overview = instance.cli("--help")
        assert overview.returncode == 0, overview.stderr
        assert overview.stdout == contract["outputs"]["help"]["--help"]
        for arguments, discovery in (
            (("helpers", "--help"), "test-context --help"),
            (("test-context", "--help"), "trusted listener"),
        ):
            result = instance.cli(*arguments)
            assert result.returncode == 0 and discovery in result.stdout
            assert "addon" not in result.stdout.lower()
        checked = instance.cli("config", "check", str(instance.root / "config.toml"))
        assert checked.returncode == 0, checked.stderr
        assert json.loads(checked.stdout) == {"valid": True, "config": str(instance.root / "config.toml")}
        candidate = tmp_path / "invalid-config.toml"
        candidate.write_text("[addons.network_guard]\nenabled=false\n")
        rejected = instance.cli("config", "check", str(candidate))
        assert rejected.returncode != 0 and "unsupported field 'addons'" in rejected.stderr
        # Broken old inputs cannot become native policy/configuration sources.
        (instance.root / "addons.yaml").mkdir()
        (instance.root / "config.yaml").write_text("broken: [")
        instance.apply(DENY + '\n[agents.bob]\nfolder="private-operator-path"\n')
        assert instance.show()["saved_matches_active"]
        stats = instance.admin("GET", "/stats")
        assert {"network", "credentials", "circuits", "test_context", "capture", "audit", "policy"} <= stats.keys()
        assert "network-guard" not in stats and "credential-guard" not in stats
        sensor = instance.agent_api("alice", "/config")
        assert set(sensor) == {"credential_rules", "scan_patterns", "policy_hash", "controls", "logging"}
        assert "private-operator-path" not in json.dumps(sensor)
        assert instance.show()["effective"]["agents"]["bob"]["folder"] == "private-operator-path"


@pytest.mark.parametrize("stale_listener", [False, True])
def test_native_listener_update_preserves_other_toml_settings(stale_listener):
    # Exercise the changed writer through its real Admin/reload call path. The
    # fake runsc only reports/stops fixture state; this is no guest lifecycle proof.
    with socket.socket() as port:
        port.bind(("127.0.0.1", 0))
        events_port = port.getsockname()[1]
    source = DENY + '\n[agents.alice]\nagent_id="ag-11111111111111111111111111111111"\n'
    extra = (f'\n[command_centre]\nenabled=true\nevents_port={events_port}\n'
             '[capture]\nmax_request_body_bytes=9\nqueue_max=7\n[trace]\nttl_s=12\n')
    with tempfile.TemporaryDirectory(prefix="sy-listeners-", dir=Path.home()) as directory, native_instance(
        Path(directory), source, extra_config=extra,
    ) as instance:
        config = instance.root / "config.toml"
        original = config.read_bytes()
        before = json.loads((instance.root / "data/ready.json").read_text())
        if stale_listener:
            # A stale managed listener changes the saved projection. Custom
            # ingress alone requires neither a write nor a reload.
            document = tomlkit.parse(config.read_text())
            document["listeners"].append({
                "agent_id": "bob", "source_id": "10.0.0.3",
                "socket_path": str(instance.root / "data/sockets/10.0.0.3_bob/proxy.sock"),
            })
            config.write_text(tomlkit.dumps(document))
        runner = instance.root / "bin/runsc"
        runner.write_text('''#!/bin/sh
case "$3" in
state) [ ! -e "$SAFEYOLO_CONFIG_DIR/stopped" ] || exit 1
       printf '{"status":"running"}\\n' ;;
kill) : > "$SAFEYOLO_CONFIG_DIR/stopped" ;;
delete) ;;
*) exit 2 ;;
esac
''')
        runner.chmod(0o755)
        (instance.root / "data/agent_map.json").write_text(json.dumps({
            "alice": {"ip": "10.0.0.2"}, "bob": {"ip": "10.0.0.3"},
        }))
        (instance.root / "data/sockets/10.0.0.3_bob").mkdir(parents=True)
        stopped = instance.admin("POST", "/admin/agents/ag-11111111111111111111111111111111/stop")
        assert stopped["sandbox_state"] == "stopped"
        saved = tomllib.loads(config.read_text())
        assert saved["capture"] == {"max_request_body_bytes": 9, "queue_max": 7}
        assert saved["trace"] == {"ttl_s": 12}
        assert saved["command_centre"]["events_port"] == events_port
        ready = json.loads((instance.root / "data/ready.json").read_text())
        assert ready["pid"] == instance.process.pid
        if stale_listener:
            assert saved["reload_id"] != before.get("reload_id")
            assert ready["reload_id"] == saved["reload_id"]
        else:
            assert config.read_bytes() == original
            assert ready == before
        # Custom ingress remains intact. The retired map cannot add another listener.
        assert {entry["socket_path"] for entry in saved["listeners"]} == {
            *instance.paths.values(),
        }
        assert instance.cli("config", "check", str(instance.root / "config.toml")).returncode == 0


def delivered(instance, origin, host, *, status=200, agent="alice", path="/native-table", method="GET", headers=None,
              pending=False):
    before = origin.accepts
    result, reply_headers, body = request(instance.paths[agent], f"http://{host}{path}", method=method,
                                          headers=headers)
    assert result == status, (host, result, body)
    if status == 200:
        assert body == b"hello"
    assert origin.accepts == before + int(status == 200)
    if pending:
        identifier = next(value for name, value in reply_headers.items()
                          if name.lower() == "x-safeyolo-request-id")
        pending = instance.admin("GET", "/admin/approvals")["approvals"]
        assert any(row.get("request_id") == identifier and row["agent"] == agent for row in pending), pending
    return reply_headers


@pytest.mark.parametrize("effect,status", [("allow", 200), ("prompt", 428), ("deny", 403)])
def test_installed_unlisted_destination_effects(tmp_path, effect, status):
    with origin_server() as origin, native_instance(
        tmp_path, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
    ) as instance:
        source = f'[hosts]\n"*" = {{egress="{effect}"}}\n'
        instance.apply(source)
        delivered(instance, origin, "unlisted.invalid:8123", status=status)
        if effect == "prompt":
            assert instance.admin("GET", "/admin/approvals")["approvals"] == []
            instance.apply(source + '\n[agents.alice]\nagent_id="ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n')
            delivered(instance, origin, "unlisted.invalid:8123", status=428, pending=True)


@pytest.mark.parametrize("global_effect,agent_effect,status", [("deny", "allow", 200), ("allow", "deny", 403)])
def test_installed_agent_override_precedence(tmp_path, global_effect, agent_effect, status):
    source = f'[hosts]\n"*" = {{egress="{global_effect}"}}\n[agents.alice]\negress="{agent_effect}"\n'
    with origin_server() as origin, native_instance(
        tmp_path, source, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
    ) as instance:
        saved = instance.policy.read_bytes()
        checked = instance.cli("policy", "check", str(instance.policy))
        assert checked.returncode == 0, checked.stderr
        assert instance.policy.read_bytes() == saved
        instance.apply(source)
        saved = instance.policy.read_bytes()
        assert tomllib.loads(saved.decode())["agents"]["alice"] == {"egress": agent_effect}
        delivered(instance, origin, "override.invalid:8123", status=status)
        delivered(instance, origin, "override.invalid:8123", agent="bob", status=403 if status == 200 else 200)
        with restarted_proxy(instance):
            assert instance.policy.read_bytes() == saved
            assert instance.show()["saved_matches_active"]
            inventory = instance.cli("agent", "list")
            assert inventory.returncode == 0, inventory.stderr
            assert json.loads(inventory.stdout)["agents"] == []
            delivered(instance, origin, "override.invalid:8123", status=status)
            delivered(instance, origin, "override.invalid:8123", agent="bob", status=403 if status == 200 else 200)
            assert instance.policy.read_bytes() == saved
        assert not any(Path(path).exists() for path in instance.paths.values())


def test_installed_policy_overrides_coexist_with_degraded_host_identity_and_attachment():
    with tempfile.TemporaryDirectory(prefix="sy-host-", dir=Path.home()) as directory, origin_server() as origin, native_instance(
        Path(directory), parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
    ) as instance:
        created = instance.cli("agent", "create", "marker", "--workspace", directory)
        assert created.returncode == 0, created.stderr
        agent_id = json.loads(created.stdout)["configuration"]["id"]
        policy = tomlkit.parse(instance.policy.read_text())
        policy["agents"]["alice"] = {"egress": "allow"}
        source = tomlkit.dumps(policy)
        candidate = Path(directory) / "coexisting-policy.toml"
        candidate.write_text(source)
        checked = instance.cli("policy", "check", str(candidate))
        assert checked.returncode == 0, checked.stderr
        instance.apply(source)
        saved = instance.policy.read_bytes()
        assert tomllib.loads(saved.decode())["agents"]["alice"] == {"egress": "allow"}
        run_id = "0123456789abcdef0123456789abcdef"
        # Reuse the sentry-shaped host-process control. Birth/run/argv identify
        # the retained record; host namespaces must still deny stop authority.
        backend = subprocess.Popen(
            ["runsc-sandbox", "-c", "read line", f"--root={instance.root / 'run'}", "boot", f"safeyolo-{run_id}"],
            executable="/bin/sh", stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            birth = Path(f"/proc/{backend.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            agent = instance.root / "agents/marker"
            (agent / "config-share").mkdir(parents=True, exist_ok=True)
            runtime = json.dumps({"agent_id": agent_id, "run_id": run_id, "state": "running", "ip": "10.200.0.8",
                                  "backend_pid": backend.pid, "backend_token": f"linux:{boot}:{backend.pid}:{birth}"}).encode()
            context = json.dumps({"agent_id": agent_id, "generation": run_id, "ip": "10.200.0.8"}).encode()
            (agent / "runtime.json").write_bytes(runtime)
            (agent / "config-share/host-launch-context.json").write_bytes(context)
            # Startup must ignore a corrupt retired map and use the same host
            # enumeration, while keeping Alice/Bob's explicit listeners.
            (instance.root / "data/agent_map.json").write_text("corrupt")
            explicit = tomllib.loads((instance.root / "config.toml").read_text())["listeners"]
            delivered(instance, origin, "override.invalid:8123", status=200)
            delivered(instance, origin, "override.invalid:8123", agent="bob", status=403)
            with restarted_proxy(instance):
                status = instance.cli("agent", "status", "marker")
                assert status.returncode == 0, status.stderr
                observed = json.loads(status.stdout)
                assert (observed["agent_id"], observed["run_id"], observed["runtime_state"]) == (agent_id, run_id, "degraded")
                assert observed["proxy_attachment"]["state"] == "ready"
                socket_path = instance.root / "agents/marker/proxy/proxy.sock"
                assert socket_path.is_socket()
                instance.paths["marker"] = str(socket_path)
                listeners = tomllib.loads((instance.root / "config.toml").read_text())["listeners"]
                assert all(entry in listeners for entry in explicit)
                assert {"agent_id": "marker", "source_id": "10.200.0.8", "socket_path": str(socket_path)} in listeners
                assert (instance.root / "data/agent_map.json").read_text() == "corrupt"
                delivered(instance, origin, "override.invalid:8123", status=200)
                delivered(instance, origin, "override.invalid:8123", agent="bob", status=403)
                delivered(instance, origin, "override.invalid:8123", agent="marker", status=403)
                refused = instance.cli("agent", "stop", "marker")
                assert refused.returncode != 0
                assert backend.poll() is None
                assert (agent / "runtime.json").read_bytes() == runtime
                assert (agent / "config-share/host-launch-context.json").read_bytes() == context
                assert instance.policy.read_bytes() == saved
            assert not socket_path.exists()
        finally:
            backend.terminate()
            backend.communicate(timeout=5)


@pytest.mark.parametrize("broad,narrow,status", [("deny", "allow", 200), ("allow", "deny", 403)])
def test_installed_exact_host_precedes_wildcard(tmp_path, broad, narrow, status):
    source = f'[hosts]\n"*.invalid"={{egress="{broad}"}}\n"exact.invalid"={{egress="{narrow}"}}\n'
    with origin_server() as origin, native_instance(
        tmp_path, source, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
    ) as instance:
        delivered(instance, origin, "exact.invalid:8123", status=status)
        delivered(instance, origin, "neighbor.invalid:8123", status=403 if status == 200 else 200)


@pytest.mark.parametrize("bare,port_effect,status", [("deny", "allow", 200), ("allow", "deny", 403)])
def test_installed_port_precedence_and_other_port_fallthrough(tmp_path, bare, port_effect, status):
    source = f'[hosts]\n"ports.invalid"={{egress="{bare}"}}\n"ports.invalid:8123"={{egress="{port_effect}"}}\n'
    with origin_server() as origin, native_instance(
        tmp_path, source, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
    ) as instance:
        delivered(instance, origin, "ports.invalid:8123", status=status)
        delivered(instance, origin, "ports.invalid:8124", status=403 if status == 200 else 200)


def test_installed_named_list_and_advanced_method_path(tmp_path):
    with origin_server() as origin, native_instance(
        tmp_path, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
    ) as instance:
        (tmp_path / "named-hosts.txt").write_text("one.invalid\ntwo.invalid\n")
        instance.apply(DENY + '\n[lists]\nowned="named-hosts.txt"\n'
                       '[hosts."$owned"]\negress="allow"\n')
        for host, status in (("one.invalid", 200), ("two.invalid", 200), ("unlisted.invalid", 403)):
            delivered(instance, origin, f"{host}:8123", status=status)
        instance.apply('''[[permissions]]
action="network:request"
resource="advanced.invalid/*"
effect="allow"
condition={method="GET", path_prefix="/allowed/"}
[[permissions]]
action="network:request"
resource="*"
effect="deny"
''')
        delivered(instance, origin, "advanced.invalid:8123", path="/allowed/marker")
        delivered(instance, origin, "advanced.invalid:8123", method="POST", path="/allowed/marker", status=403)
        delivered(instance, origin, "advanced.invalid:8123", path="/wrong/marker", status=403)


@pytest.mark.parametrize("scope", ["host", "global"])
def test_installed_small_request_budget_scope(tmp_path, scope):
    source = ('budget=1\n[hosts]\n"*"={egress="allow"}\n' if scope == "global"
              else 'budget=12000\n[hosts]\n"*"={egress="allow"}\n"limited.invalid"={rate=1}\n')
    with origin_server() as origin, native_instance(
        tmp_path, source, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
    ) as instance:
        started = time.monotonic()
        # The existing rate-one GCRA fixture admits exactly two initial hits.
        delivered(instance, origin, "limited.invalid:8123")
        delivered(instance, origin, "limited.invalid:8123", agent="bob")
        delivered(instance, origin, "limited.invalid:8123", status=429)
        delivered(instance, origin, "neighbor.invalid:8123", status=429 if scope == "global" else 200)
        assert time.monotonic() - started < 30, "rate-one fixture crossed its no-refill bound"


def test_installed_connect_budget_leaves_inner_request_budget_unspent(tmp_path):
    source = 'budget=1\n[hosts]\n"*"={egress="allow"}\n'
    with origin_server() as origin, native_instance(tmp_path, source) as instance:
        started = time.monotonic()
        # Use the maintained CONNECT fixture's exact two-admission rate-one burst.
        # An HTTP inner request uses the existing transport-owned tunnel path.
        authority = f"127.0.0.1:{origin.server_address[1]}"
        for index, expected in enumerate((200, 200, 429)):
            with socket.socket(socket.AF_UNIX) as stream:
                stream.settimeout(5)
                stream.connect(instance.paths["alice"])
                stream.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                reply = http.client.HTTPResponse(stream)
                reply.begin()
                assert reply.status == expected
                reply.close()
                if index == 0:
                    quotas = instance.admin("GET", "/admin/budgets")["budgets"]
                    assert "network:connect:__global__" in quotas
                    assert "network:request:__global__" not in quotas
                    stream.sendall(f"GET /inner-accounting HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n".encode())
                    inner = http.client.HTTPResponse(stream)
                    inner.begin()
                    assert inner.status == 200 and inner.read() == b"hello"
                    inner.close()
        quotas = instance.admin("GET", "/admin/budgets")["budgets"]
        assert {"network:connect:__global__", "network:request:__global__"} <= quotas.keys()
        assert origin.requests == [{"method": "GET", "target": "/inner-accounting"}]
        # CONNECT exhaustion does not spend the remaining ordinary HTTP admission.
        delivered(instance, origin, authority)
        delivered(instance, origin, authority, agent="bob", status=429)
        quotas = instance.admin("GET", "/admin/budgets")["budgets"]
        assert {"network:connect:__global__", "network:request:__global__"} <= quotas.keys()
        assert time.monotonic() - started < 30


def test_installed_scanner_block_warn_and_host_exception(tmp_path):
    source = '''[hosts]
"*"={egress="allow"}
[[scan_patterns]]
name="native-canary"
pattern="native-canary"
target="request"
scope=["url"]
action="block"
[controls.patterns]
request="block"
'''
    with origin_server() as origin, native_instance(
        tmp_path, source, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
    ) as instance:
        delivered(instance, origin, "scanner.invalid:8123", path="/native-canary", status=403)
        instance.apply(source.replace('request="block"', 'request="warn"'))
        delivered(instance, origin, "scanner.invalid:8123", path="/native-canary")
        instance.apply(source + '\n[hosts."exempt.invalid"]\nexceptions=["patterns"]\n')
        delivered(instance, origin, "exempt.invalid:8123", path="/native-canary")
        delivered(instance, origin, "neighbor.invalid:8123", path="/native-canary", status=403)
        audits = read_events(instance.root / "logs/audit.jsonl")
        scanner = [row for row in audits if row["event"] == "security.pattern_scanner"]
        assert {row["decision"] for row in scanner} >= {"deny", "log"}
        assert all(row["control"] == "patterns" and "addon" not in row for row in scanner)


def test_installed_expiring_host_entry_observes_reload_boundary(tmp_path):
    from datetime import UTC, datetime, timedelta

    with origin_server() as origin, native_instance(
        tmp_path, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
    ) as instance:
        expires = (datetime.now(UTC) + timedelta(seconds=2)).isoformat()
        source = DENY + f'\n[hosts."expiry.invalid"]\negress="allow"\nexpires="{expires}"\n'
        instance.apply(source)
        delivered(instance, origin, "expiry.invalid:8123")
        time.sleep(2.1)
        # Expiry is compiled at reload. A successful apply selects that boundary.
        instance.apply(source)
        delivered(instance, origin, "expiry.invalid:8123", status=403)
        assert "expiry.invalid" not in instance.show()["effective"]["hosts"]


def test_installed_configured_circuit_threshold_reset_recovery(tmp_path):
    source = '''[hosts]
"*"={egress="allow"}
[controls.circuits]
failure_threshold=2
success_threshold=1
timeout_seconds=60
use_exponential_backoff=false
jitter_factor=0.0
'''
    with origin_server() as origin, native_instance(
        tmp_path, source, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
    ) as instance:
        for _ in range(2):
            result = request(instance.paths["alice"], "http://circuit.invalid:8123/fail", method="POST")
            assert result[0] == 501, result
        before = origin.accepts
        assert request(instance.paths["bob"], "http://circuit.invalid:8123/marker")[0] == 503
        assert origin.accepts == before
        instance.admin("POST", "/admin/circuit-breaker/reset", {"host": "circuit.invalid"})
        delivered(instance, origin, "circuit.invalid:8123")
        assert instance.show()["effective"]["controls"]["circuits"]["failure_threshold"] == 2


def test_installed_context_formatter_atomic_watched_file(tmp_path):
    with native_instance(tmp_path) as instance:
        destination = tmp_path / "watched/context"
        fields = ["--run", "native", "--agent", "alice", "--role", "tester", "--suite", "policy",
                  "--subject", "context", "--step", "one", "--test", "atomic", "--intent", "observe",
                  "--expect", "complete", "--field", "zeta=last", "--field", "alpha=first"]
        initial = instance.cli("test-context", *fields, "--write", str(destination))
        assert initial.returncode == 0, initial.stderr
        old = initial.stdout.strip()
        assert old == "run=native;agent=alice;role=tester;suite=policy;subject=context;step=one;test=atomic;intent=observe;expect=complete;alpha=first;zeta=last"
        seen = set()
        new_fields = ["two" if value == "one" else value for value in fields]
        new = old.replace("step=one", "step=two")
        with ThreadPoolExecutor(max_workers=1) as executor:
            updating = executor.submit(instance.cli, "test-context", *new_fields, "--write", str(destination))
            while not updating.done():
                seen.add(destination.read_text())
            result = updating.result()
        assert result.returncode == 0, result.stderr
        seen.add(destination.read_text())
        assert seen <= {old, new} and destination.read_text() == new
        # The formatter round-trip and header form preserve every supported pair.
        header = instance.cli("test-context", *new_fields, "--header")
        assert header.returncode == 0 and header.stdout.strip() == "X-SafeYolo-Test-Context: " + new
        destination.parent.chmod(0o500)
        try:
            rejected = instance.cli("test-context", *fields, "--write", str(destination))
            assert rejected.returncode != 0 and "Permission denied" in rejected.stderr
            assert destination.read_text() == new
        finally:
            destination.parent.chmod(0o700)
        rejected = instance.cli("test-context", *fields, "--run", "duplicate", "--write", str(destination))
        assert rejected.returncode != 0 and "duplicate" in rejected.stderr and destination.read_text() == new


@pytest.mark.parametrize("fields,message", [
    (["--run", "native"], "missing required context field(s): agent"),
    (["--run", "native", "--agent", "alice", "--intent", "two words"], "outside [A-Za-z0-9_.:-]"),
    (["--run", "one", "--run", "two", "--agent", "alice"], "duplicate context key: run"),
    (["--run", "native", "--agent", "alice", "--field", "extra=one", "--field", "extra=two"], "duplicate context key: extra"),
    (["--run", "native", "--agent", "alice", "--field", "role=reader"], "use --role"),
])
def test_installed_context_invalid_input_keeps_previous_file(tmp_path, fields, message):
    bundle = os.environ.get("SAFEYOLO_NATIVE_BUNDLE")
    executable = Path(bundle) / "bin/safeyolo" if bundle else native_inputs()[0] / "safeyolo"
    root = tmp_path / "selected-instance"
    root.mkdir()
    destination = tmp_path / "watched-context"
    destination.write_text("run=previous;agent=alice")
    result = subprocess.run(
        [str(executable), "--instance-dir", str(root), "--json", "test-context", *fields,
         "--write", str(destination)],
        cwd=tmp_path, capture_output=True, text=True, timeout=15,
    )
    assert result.returncode != 0 and message in result.stderr
    assert destination.read_text() == "run=previous;agent=alice"


def test_installed_context_declare_injection_expiry_clear_and_evidence(tmp_path):
    source = '''[hosts]
"*"={egress="allow"}
[controls.test_context]
target_hosts=["context.invalid"]
inject_declared=false
declared_ttl=2
'''
    with origin_server() as origin, native_instance(
        tmp_path, source, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}", agent_api=True,
        capture=True, extra_config='\n[capture]\nmax_response_body_bytes=3\ncompress_bodies=false\n',
    ) as instance:
        url = "context.invalid:8123"
        delivered(instance, origin, url, status=428)
        delivered(instance, origin, "unrelated.invalid:8123")
        delivered(instance, origin, url, headers={"X-SafeYolo-Test-Context": "run=explicit;agent=alice"})
        declared = instance.context("declare", "alice", "--run", "native-context", "--agent", "bob", "--ttl", "2")
        assert declared["agent"] == "alice" and declared["context"]["agent"] == "bob"
        assert instance.context("current")["context"] == declared["context"]
        delivered(instance, origin, url, status=428)  # Declaration alone does not enable injection.
        instance.apply(source.replace("inject_declared=false", "inject_declared=true"))
        headers = delivered(instance, origin, url, headers={"X-SafeYolo-Agent": "bob", "X-Agent-Id": "bob",
                                                           "X-SafeYolo-Trace": "true"})
        identifier = next(value for name, value in headers.items() if name.lower() == "x-safeyolo-request-id")
        delivered(instance, origin, url, agent="bob", status=428)
        trace = instance.agent_api("alice", f"/trace?request_id={identifier}")
        assert trace["agent_id"] == "alice" and trace["steps"]
        assert all("control" in step and "addon" not in step for step in trace["steps"])
        instance.agent_api("bob", f"/trace?request_id={identifier}", status=404)
        evidence = instance.agent_api("alice", f"/explain?request_id={identifier}")
        context_events = [row for row in evidence["events"] if row["event"] == "security.test_context"]
        assert {row["details"]["phase"] for row in context_events} == {"request", "response"}, evidence
        assert all(row["agent"] == "alice" and row["details"]["trusted_agent"] == "alice"
                   and row["details"]["test_agent_match"] is False for row in context_events)
        assert instance.agent_api("bob", f"/explain?request_id={identifier}")["events"] == []
        deadline = time.monotonic() + 4
        while True:
            flows = instance.agent_api("alice", "/api/flows/search?run=native-context")["flows"]
            if flows:
                break
            assert time.monotonic() < deadline
            time.sleep(0.02)
        flow = next(row for row in flows if row["request_id"] == identifier)
        assert flow["agent_id"] == flow["evidence_owner"] == "alice"
        assert flow["response_body_truncated"] == 1
        body = instance.agent_api("alice", f"/api/flows/{flow['id']}/response-body")
        assert base64.b64decode(body["body_base64"]) == b"hel"
        instance.agent_api("bob", f"/api/flows/{flow['id']}/response-body", status=404)
        assert instance.agent_api("bob", "/api/flows/search?run=native-context")["flows"] == []
        time.sleep(2.1)
        delivered(instance, origin, url, status=428)
        assert instance.context("current")["context"] is None
        instance.context("declare", "alice", "--run", "clear-control", "--agent", "alice")
        delivered(instance, origin, url)
        instance.context("clear")
        delivered(instance, origin, url, status=428)
        sensor = instance.agent_api("alice", "/config")
        assert "addons" not in sensor and sensor["controls"]["test_context"]["target_hosts"] == ["context.invalid"]
