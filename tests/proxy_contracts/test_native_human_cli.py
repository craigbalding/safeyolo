"""Human CLI contracts consume matching executables without invoking Cargo.

Private vault and runtime assertions retain their Rust owners. Discovery and
rendering use the same commands on Linux and macOS.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.blackbox.native_credentials import native_cli

REPO = Path(__file__).resolve().parents[2]


def selected_cli():
    profile = os.environ.get("SAFEYOLO_BUILD_PROFILE", "production")
    default = REPO / "proxy/target" / ("release" if profile == "production" else "debug")
    return Path(os.environ.get("SAFEYOLO_NATIVE_CLI", Path(os.environ.get("SAFEYOLO_NATIVE_ARTIFACTS", default)) / "safeyolo"))


@pytest.fixture(scope="module", autouse=True)
def matching_cli():
    native_cli(selected_cli(), revision=os.environ.get("SAFEYOLO_BUILD_REVISION"))


def discovery_command(instance, *args):
    return subprocess.run(
        [str(selected_cli()), "--instance-dir", str(instance), *args],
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


def test_factory_preview_has_human_results_and_explicit_full_contracts(tmp_path):
    discovery_cli(tmp_path, "init")
    contract = REPO / "docs/factories/backlog-native/backlog.toml"
    human = discovery_cli(tmp_path, "factory", "setup", str(contract), "--preview")
    assert "backlog - proposed setup" in human and "Owner: forge" in human
    assert "Reviewer: lens" in human and "No changes made." in human
    assert "selected_contract" not in human and "contract_text" not in human
    assert len(human.splitlines()) < 90
    full = json.loads(discovery_cli(tmp_path, "factory", "setup", str(contract), "--preview", "--json"))
    assert len(full["selected_contract"]["roles"]["owner"]["contract_text"]) > 1000
    assert full["status"] == "preview"
    assert not (tmp_path / "factories/backlog/approved").exists()


def test_saved_mount_and_lifecycle_results_keep_the_agent_effect_and_activation(tmp_path):
    root = tmp_path / "selected instance"
    shared = tmp_path / "shared files"
    shared.mkdir()
    discovery_cli(root, "init")
    discovery_cli(root, "agent", "create", "work", "--workspace", str(shared))
    mount = f"{shared}:/mnt/shared:ro"
    human = discovery_cli(root, "agent", "mounts", "add", "work", mount)
    for fact in ("Agent: work", "Mount operation: add", "Guest path: /mnt/shared",
                 "Saved configuration changed: yes", "current sandbox is unchanged"):
        assert fact in human
    unchanged = json.loads(discovery_cli(root, "agent", "mounts", "update", "work", mount, "--json"))
    assert unchanged["saved_configuration_changed"] is False
    assert unchanged["saved_mounts"] == [mount]
    empty = discovery_cli(root, "agent", "lifecycle", "status", "work")
    assert "Agent: work" in empty and "No lifecycle configuration" in empty
    configuration = tmp_path / "lifecycle.json"
    configuration.write_text('{"mode":"on_demand","paused":false}')
    configured = discovery_cli(root, "agent", "lifecycle", "configure", "work", str(configuration))
    assert "Mode: on_demand" in configured and "No sandbox was started or stopped" in configured
    assert "Paused: yes" in discovery_cli(root, "agent", "lifecycle", "pause", "work")
    observed = json.loads(discovery_cli(root, "agent", "lifecycle", "status", "work", "--json"))
    assert observed["name"] == "work"
    assert observed["saved_configuration"]["paused"] is True
    assert not (root / "data/proxy-process.json").exists()


def test_doctor_recovery_keeps_the_selected_config_with_conflicting_environment(tmp_path):
    old, selected = tmp_path / "old instance", tmp_path / "selected 'instance"
    for root in (old, selected):
        discovery_cli(root, "init")
    config = selected / "selected config.toml"
    (selected / "config.toml").rename(config)
    environment = dict(os.environ, SAFEYOLO_NATIVE_CONFIG_PATH=str(old / "config.toml"),
                       SAFEYOLO_CONFIG_DIR=str(old), SAFEYOLO_HOME=str(old),
                       PATH=str(tmp_path / "absent tools"), SAFEYOLO_DANGEROUSLY_ALLOW_ROOT="1")

    def run(*arguments):
        return subprocess.run([str(selected_cli()), "--config", str(config), *arguments],
                              env=environment, capture_output=True, text=True, timeout=10)

    output = run("doctor", "--json")
    assert output.returncode == 1, output.stderr
    report = json.loads(output.stdout)
    assert report["root"] == str(selected)
    checks = {check["name"]: check for check in report["checks"]}
    assert "--config" in checks["Proxy process"]["next_action"]
    if sys.platform == "linux":
        runtime = checks["Linux runtime and namespaces"]
        next_action = runtime["next_action"]
        assert runtime["details"]["next_action"] == next_action
        retry = next_action.split("then retry ")[1].removesuffix(".")
        assert "--config" in retry
        retried = subprocess.run(["/bin/sh", "-c", f"{retry} --json"], env=environment,
                                 capture_output=True, text=True, timeout=10)
        assert retried.returncode == 1, retried.stderr
        assert json.loads(retried.stdout)["root"] == report["root"]
        assert next_action in run("doctor").stdout
    for root in (old, selected):
        assert not (root / "data/proxy-process.json").exists()


def test_doctor_explains_failed_prerequisites_and_counts_skips_without_starting(tmp_path):
    root = tmp_path / "uninstalled instance"
    result = discovery_command(root, "doctor", "--json")
    assert result.returncode == 1
    value = json.loads(result.stdout)
    assert value["checks"][0]["name"] == "Configuration"
    assert value["checks"][0]["status"] == "fail"
    for status in ("pass", "warn", "fail", "skip", "unknown"):
        assert value["counts"][status] == sum(check["status"] == status for check in value["checks"])
    assert all(check["status"] == "skip" for check in value["checks"] if check["name"] != "Configuration")
    assert not root.exists()
    human = discovery_command(root, "doctor").stdout
    assert "FAIL" in human and "SKIP" in human and "failed" in human
    assert '"checks"' not in human


def test_cooperative_umask_cannot_make_new_host_state_unsafe_and_existing_unsafe_state_is_refused(tmp_path):
    root = tmp_path / "state"
    discovery_cli(root, "init")

    def command(name):
        return subprocess.run(
            ["bash", "-c", 'umask 002; exec "$1" --instance-dir "$2" agent configure "$3" --memory 8192',
             "probe", str(selected_cli()), str(root), name],
            capture_output=True, text=True, timeout=10,
        )

    for _ in range(2):
        result = command("new-agent")
        assert "agent not found" in result.stderr
        assert (root / "agents/new-agent").stat().st_mode & 0o022 == 0
    unsafe = root / "agents/unsafe-agent"
    unsafe.mkdir()
    unsafe.chmod(0o775)
    refused = command("unsafe-agent")
    assert refused.returncode != 0
    assert "unsafe host state directory" in refused.stderr and "0775" in refused.stderr
    assert unsafe.stat().st_mode & 0o777 == 0o775
    (root / "agents/linked-agent").symlink_to(unsafe)
    assert command("linked-agent").returncode != 0


def test_tls_settings_preserve_other_configuration_and_report_activation(tmp_path):
    root = tmp_path / "state"
    discovery_cli(root, "init")
    config = root / "config.toml"
    before = config.read_text()
    assert "next proxy start" in discovery_cli(root, "tls", "passthrough", "add", "EXAMPLE.COM:443")
    assert "example.com:443" in discovery_cli(root, "tls", "passthrough", "list")
    assert config.read_text().startswith(before)
    discovery_cli(root, "tls", "passthrough", "remove", "example.com:443")
    assert "No saved" in discovery_cli(root, "tls", "passthrough", "list")
    assert discovery_command(root, "tls", "upstream", "/missing-certificate").returncode != 0
    assert not (root / "data/proxy-process.json").exists()
    public = discovery_cli(root, "tls", "ca", "--pem")
    assert public.startswith("-----BEGIN CERTIFICATE-----") and "PRIVATE KEY" not in public
    original = config.read_text()
    (root / "certs/mitmproxy-ca.pem").rename(root / "certs/selected-ca.pem")
    config.write_text(original.replace("certs/mitmproxy-ca.pem", "certs/selected-ca.pem"))
    assert discovery_cli(root, "tls", "ca", "--pem") == public


def test_saved_policy_remains_useful_when_proxy_is_down_and_storage_listing_creates_nothing(tmp_path):
    root = tmp_path / "selected instance"
    discovery_cli(root, "init")
    policy = discovery_cli(root, "policy", "show")
    assert "Active: unavailable" in policy and "Network: destinations allowed" in policy
    record = json.loads(discovery_cli(root, "policy", "show", "--json"))
    assert "effective" not in record and isinstance(record["saved"], dict)
    assert "egress" not in record["saved"]["hosts"]["api.openai.com"]
    assert "api.openai.com" not in policy
    assert discovery_cli(root, "credentials", "list").startswith("No vault configured.\n")
    assert not (root / "data/credentials.enc").exists()


def test_explicit_authentication_json_reads_state_without_entering_setup(tmp_path):
    root = tmp_path / "selected instance"
    discovery_cli(root, "init")
    scripts = root / "assets/contrib"
    scripts.mkdir(parents=True)
    setup = scripts / "codex-host-setup.sh"
    setup.write_text("#!/bin/sh\nexit 99\n")
    setup.chmod(0o755)
    policy = root / "policy.toml"
    with policy.open("a") as output:
        output.write(f"\n[agents.work]\nagent_id='ag-11111111111111111111111111111111'\nfolder='{root}'\nhost_script='{setup}'\n")
    for arguments in (("agent", "auth", "work", "--json"), ("--json", "agent", "auth", "work")):
        value = json.loads(discovery_cli(root, *arguments))
        assert value["agent"] == "work" and value["provider_validity"] == "unknown"
        assert value["local_login"]["state"] == "missing"
        assert "--instance-dir" in value["next_action"] and str(root) in value["next_action"]
        assert value["next_action"].endswith("agent launch --name work")
        assert "inspect prior task effects" in value["recovery"]
    assert not (root / "data/credentials.enc").exists()
    assert not (root / "agents/work/home/.codex/auth.json").exists()


def test_retained_log_filters_preserve_human_json_and_raw_views(tmp_path):
    root = tmp_path / "absent instance"
    file = tmp_path / "audit.jsonl"
    records = [
        {"schema_version": 2, "ts": "2026-11-30T00:00:00Z", "event": event,
         "kind": event.split(".")[0], "severity": severity, "summary": "Retained filter example",
         "agent": "codey", "request_id": request, "details": {"status": 200}}
        for event, severity, request in (
            ("traffic.request_outcome", "high", "selected"),
            ("traffic.request_outcome", "low", "selected"),
            ("traffic.request_outcome", "critical", "other"),
            ("ops.fixture", "high", "selected"),
        )
    ]
    file.write_text("".join(json.dumps(record) + "\n" for record in records))
    arguments = ("logs", "--file", str(file), "-a", "codey", "-n", "10", "-e", "traffic.",
                 "-r", "selected", "--severity", "high")
    assert "Retained filter example" in discovery_cli(root, *arguments)
    result = json.loads(discovery_cli(root, *arguments, "--json"))
    selected = result["inputs"][0]["events"]
    assert len(selected) == 1 and selected[0]["record"]["severity"] == "high"
    assert json.loads(discovery_cli(root, *arguments, "--raw")) == selected[0]["record"]
    assert "No retained events in this selection." in discovery_cli(root, "logs", "--file", str(file), "--event", "missing.")
    invalid = discovery_command(root, "logs", "--file", str(file), "--severity", "invented")
    assert invalid.returncode != 0 and "Choose low, medium, high or critical" in invalid.stderr
    assert not root.exists(), "offline logs created an instance"


def test_factory_contract_modes_keep_validation_approval_and_cancellation_distinct(tmp_path):
    root = tmp_path / "selected factory instance"
    root.mkdir()
    (tmp_path / "role\x1b[2J.md").write_text("Follow the assigned work.\n")
    contract = tmp_path / "factory.toml"
    contract.write_text('''schema = "safeyolo.factory/v1"
name = "human-audit"
room = "human-audit"
[operator_input]
to = "worker"
types = ["DIRECTION"]
[roles.worker]
agent = "audit-worker"
contract = "role\\u001b[2J.md"
[work]
authorities = ["worker"]
deciders = ["worker"]
independent = true
''')
    file = str(contract)
    checked = json.loads(discovery_cli(root, "factory", "check", file, "--json"))
    assert checked["valid"] is True and checked["contract"]["name"] == "human-audit"
    assert checked["contract"]["roles"]["worker"]["contract_text"] == "Follow the assigned work.\n"
    assert not (root / "factories").exists()
    human = discovery_cli(root, "factory", "check", file)
    assert "factory=human-audit" in human and "agent=audit-worker" in human
    assert 'contract="role\\u001b[2J.md"' in human and "\x1b" not in human
    declined = subprocess.run(
        [str(selected_cli()), "--instance-dir", str(root), "factory", "approve", file, "--json"],
        input="n\n", capture_output=True, text=True, timeout=10,
    )
    assert declined.returncode != 0 and declined.stdout == ""
    diagnostic = declined.stderr
    assert "factory=human-audit" in diagnostic and "\x1b" not in diagnostic
    assert "Approve this exact Factory contract?" in diagnostic and "cancelled" in diagnostic
    assert not (root / "factories").exists()
    approved = json.loads(discovery_cli(root, "factory", "approve", file, "--yes", "--json"))
    assert approved["approved"] is True and approved["snapshot_id"] == checked["snapshot_id"]
    assert approved["roles_started"] is False and Path(approved["path"]).is_file()
    assert not (root / "agents").exists()


def test_federation_receipts_show_saved_trust_and_routing_without_exposing_credentials(tmp_path):
    root = tmp_path / "selected federation instance"
    discovery_cli(root, "init")
    assert "No federation peers configured" in discovery_cli(root, "coord", "federation", "peers")
    token = tmp_path / "peer-token"
    created = discovery_cli(root, "coord", "federation", "credential", str(token))
    assert "Created: yes" in created and token.stat().st_mode & 0o777 == 0o600
    secret = token.read_text()
    trusted = discovery_cli(root, "coord", "federation", "trust", "peer-instance", str(token))
    assert "Instance: peer-instance" in trusted and "Trusted: yes" in trusted
    assert "Trust epoch: 1" in trusted and "restart" in trusted
    peers = discovery_cli(root, "coord", "federation", "peers")
    assert "peer-instance" in peers and "TRUSTED" in peers
    assert json.loads(discovery_cli(root, "coord", "federation", "peers", "--json"))["peers"][0]["trusted"] is True
    saved = discovery_cli(root, "coord", "federation", "home", "remote", "peer-instance", "loopback",
                          "nats://127.0.0.1:4222", str(token))
    assert "Home: remote" in saved and "Instance: peer-instance" in saved
    assert "Activation: next_request" in saved and "grants no room" in saved
    removed = discovery_cli(root, "coord", "federation", "unhome", "remote")
    assert "Home: remote" in removed and "Removed: yes" in removed
    revoked = discovery_cli(root, "coord", "federation", "revoke", "peer-instance")
    assert "Trusted: no" in revoked and "Revoked memberships: 0" in revoked
    assert json.loads(discovery_cli(root, "coord", "federation", "peers", "--json"))["peers"][0]["trusted"] is False
    assert all(secret not in output for output in (created, trusted, peers, saved, removed, revoked))
    assert not (root / "data/coord/nats/process.json").exists()
    assert not (root / "agents").exists()


def configured_discovery_instance(tmp_path, project):
    project.mkdir()
    root = tmp_path / "selected instance"
    discovery_cli(root, "init")
    discovery_cli(root, "agent", "create", "demo", "--workspace", str(project))
    return root


class TestCliDiscovery:
    """Run discovery and stopped-status journeys with matching built CLI bytes."""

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
        assert "  Shell         unavailable   " in human
        if sys.platform == "linux":
            assert "Derived from Linux exec/control evidence;\n" in human
            assert "no separate shell probe" in human
        else:
            assert "Private-control/shell transport observation unavailable" in human
        assert human.index("  Sandbox") < human.index("  Shell")
        observed = json.loads(discovery_cli(root, "agent", "diagnostics", "demo", "--json"))
        assert observed["runtime_state"] == "stopped"
        assert observed["shell"]["state"] == "unavailable"
        if sys.platform == "linux":
            assert "Derived" in observed["shell"]["evidence"]
            assert "no separate shell probe" in observed["shell"]["evidence"]
        else:
            assert observed["shell"]["error"]
            assert "inspect the helper" in observed["shell"]["next_action"]

        runtime = root / "agents/demo/runtime.json"
        runtime.write_bytes(b"corrupt")
        human = discovery_cli(root, "agent", "diagnostics", "demo")
        assert "  Sandbox       unknown       Cannot read its retained runtime record\n" in human
        assert runtime.read_bytes() == b"corrupt"
        assert not (root / "data/proxy-process.json").exists()

    @pytest.mark.skipif(sys.platform != "linux", reason="Linux guest relay status share")
    def test_offline_guest_relay_diagnostics_preserve_scope_times_and_recording_loss(self, tmp_path):
        root = configured_discovery_instance(tmp_path, tmp_path / "project")
        agent = root / "agents/demo"
        run = "0123456789abcdef0123456789abcdef"
        status = agent / "status"
        status.mkdir(exist_ok=True)
        (agent / "config-share").mkdir(exist_ok=True)
        (agent / "config-share/host-launch-context.json").write_text(json.dumps({"generation": run}))
        (agent / "runtime.json").write_text(json.dumps({"run_id": run, "state": "stopped"}))
        failure = {"generation": run, "stage": "connect", "outcome": "exhausted", "pid": 42,
                   "euid": 1000, "port": 8080, "observed_at": 1.25, "first_errno": 13,
                   "errno": 13, "retries": 20, "elapsed_ms": 5001, "extra": "private-canary"}
        (status / "guest-proxy-failure.json").write_text(json.dumps(failure))
        (status / "boot.log").write_text(f"guest-proxy-recording {run} impaired\n")
        connection = {"id": 4, "client_port": 21000, "phase": "closed", "opened_at": 1.0,
                      "closed_at": 2.0, "to_guest_bytes": 14, "to_proxy_bytes": 4,
                      "to_guest_final": True, "to_proxy_final": True, "extra": "private-canary"}
        (status / "guest-proxy-transfers.json").write_text(json.dumps({
            "generation": run, "pid": 42, "connections": [connection], "evicted": 1,
            "unobserved": 2, "statistics_supported": True}))
        observed = json.loads(discovery_cli(root, "agent", "diagnostics", "demo", "--json"))
        relay = observed["guest_proxy_relay"]
        assert observed["proxy_attachment"]["probe_origin"] == "host to configured agent Unix socket"
        assert relay["last_failure"]["errno"] == 13 and relay["recording"] == "impaired"
        assert relay["last_failure"]["observed_at"] == 1.25
        assert relay["transfers"]["scope"] == "relay_connection"
        assert relay["transfers"]["request_join"] == "unavailable"
        assert relay["transfers"]["client_receipt"] == "unknown"
        human = discovery_cli(root, "agent", "diagnostics", "demo")
        for fact in ("Host to configured agent Unix socket", "Recording     impaired",
                     "1970-01-01T00:00:01.25Z", "20 retries, 5001 ms", "evicted=1 unobserved=2",
                     "including all HTTP/2 streams", "client receipt are unknown"):
            assert fact in human
        assert "private-canary" not in human + json.dumps(observed)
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
            (("agent", "lifecycle", "--help"), "configure NAME FILE.json"),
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
            ("traffic", "traffic export ID FORMAT FILE"),
            ("support", "support verify GRANT TARGET"),
        ):
            output = discovery_cli(absent, group, "--help")
            assert required in output, (group, output)
            assert "safeyolo inspect" not in output, (group, output)
            assert any(line.startswith("safeyolo ") and f" {group} " in line for line in output.splitlines())
        assert discovery_cli(absent, "approvals", "--help") == (
            REPO / "proxy/tests/fixtures/approvals-overview.txt"
        ).read_text()
        run = discovery_cli(absent, "instance", "run", "--help")
        assert "-- COMMAND [ARGUMENTS...]" in run
        assert "Example\n  safeyolo instance run --ephemeral -- safeyolo status" in run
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
        executable = selected_cli()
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
