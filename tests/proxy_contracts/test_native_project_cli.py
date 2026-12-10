"""Read-only project journeys against an explicitly supplied native CLI.

No proxy, deployment, Git metadata, credential store or Rust compilation is
needed. Component-private graph and file-opening controls live in their crate.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from tests.blackbox.native_credentials import native_cli
from tests.proxy_contracts.test_native_coord_operator import terminal

POLICY = 'version="2.0"\n[hosts]\n"example.test"={egress="deny"}\n'
SERVICE = '''schema_version: 1
name: reports
default_host: reports.example.test
capabilities:
  read:
    routes:
      - methods: [GET]
        path: /reports
'''
FACTORY = '''schema="safeyolo.factory/v1"
name="reports"
room="reports-work"
[operator_input]
to="owner"
types=["DIRECTION"]
[roles.owner]
agent="worker"
contract="role.md"
[roles.coordinator]
agent="reports-coordinator"
contract="role.md"
[roles.reviewer]
agent="reports-reviewer"
contract="role.md"
[work]
creators=["coordinator"]
authorities=["coordinator"]
deciders=["reviewer"]
independent=true
'''


@pytest.fixture
def project_cli(tmp_path):
    executable = native_cli()
    environment = os.environ | {
        "HOME": str(tmp_path / "empty-home"),
        "SAFEYOLO_CONFIG_DIR": str(tmp_path / "absent-instance"),
    }

    def run(*arguments, code=0, json_output=True, cwd=tmp_path):
        command = [str(executable), "project", *arguments]
        if json_output:
            command.append("--json")
        result = subprocess.run(command, cwd=cwd, env=environment, input="",
                                text=True, capture_output=True, timeout=15, check=False)
        assert result.returncode == code, (result.stdout, result.stderr)
        assert not (tmp_path / "absent-instance").exists()
        assert not (tmp_path / "empty-home").exists()
        return json.loads(result.stdout) if json_output else result.stdout

    return SimpleNamespace(run=run, executable=executable, environment=environment)


@pytest.mark.parametrize("arguments,code,message", [
    (("status", "project", "--unknown-example", "value"), 2, "Unknown option for project status"),
    (("rollback", "project"), 2, "safeyolo project rollback NAME PRIOR_APPROVAL_ID"),
    (("status", "project"), 1, "No such file or directory"),
])
@pytest.mark.parametrize("json_output", [False, True])
def test_public_arguments_are_checked_before_instance_or_guest_setup(project_cli, tmp_path, arguments, code, message, json_output):
    words = [str(project_cli.executable), "project", *arguments]
    if json_output:
        words.append("--json")
    result = subprocess.run(words, cwd=tmp_path, env=project_cli.environment, input="",
                            capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == code, (result.stdout, result.stderr)
    assert message in result.stdout + result.stderr
    assert not (tmp_path / "absent-instance").exists()
    assert not (tmp_path / "empty-home").exists()


def manifest(directory, definitions="", requirements=""):
    folder = directory / ".safeyolo"
    folder.mkdir(exist_ok=True)
    path = folder / "project.toml"
    path.write_text('schema="safeyolo.project/v1"\n' + definitions + requirements)
    return path


def definition(name, kind, path, *, source=None, pin=None):
    entry = f'[[definitions]]\nname={json.dumps(name)}\nkind={json.dumps(kind)}\npath={json.dumps(path)}\n'
    if source:
        entry += f'source={json.dumps(source)}\n'
    if pin:
        entry += f'sha256={json.dumps(pin)}\n'
    return entry


def test_minimal_no_deployment_uncommitted_source_and_declared_diff(project_cli, tmp_path):
    policy = tmp_path / "policy.toml"
    policy.write_text(POLICY)
    manifest(tmp_path, definition("policy", "policy", "policy.toml"))
    first = project_cli.run("check")
    assert first["status"] == "resolved"
    assert len(first["candidate"]["files"]) == 2
    assert "were not checked" in first["candidate"]["target_checks"][0]
    # Neither ordinary source nor provenance is fixed control content.
    (tmp_path / "application.py").write_text("print('uncommitted source')")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git/HEAD").write_text("ref: refs/heads/different")
    second = project_cli.run("check")
    assert first["candidate"]["definition_id"] == second["candidate"]["definition_id"]
    saved = tmp_path / "previous.json"
    saved.write_text(json.dumps(first))
    policy.write_text(POLICY.replace('egress="deny"', 'egress="allow"'))
    changed = project_cli.run("check", "--against", str(saved))
    assert changed["changes"]["definition_changed"] is True
    assert changed["changes"]["changed_files"] == ["fixed:project:policy.toml"]


def test_full_native_composition_and_local_values(project_cli, tmp_path):
    (tmp_path / "policy.toml").write_text(POLICY)
    (tmp_path / "agents.toml").write_text('[agents.worker]\nlauncher="codex"\n')
    (tmp_path / "requests.toml").write_text('[agents.worker.hosts."api.example.test"]\negress="allow"\n')
    (tmp_path / "service.yaml").write_text(SERVICE)
    (tmp_path / "factory.toml").write_text(FACTORY)
    (tmp_path / "role.md").write_text("Follow the selected assignment.\n")
    (tmp_path / "brief.md").write_text("Current project intent.\n")
    (tmp_path / "config.toml").write_text('[agent_launcher]\ndefault="codex"\n')
    entries = "".join(definition(name, kind, path) for name, kind, path in [
        ("policy", "policy", "policy.toml"), ("agents", "agents", "agents.toml"),
        ("requests", "grants", "requests.toml"), ("reports", "service", "service.yaml"),
        ("factory", "factory", "factory.toml"), ("brief", "brief", "brief.md"),
        ("config", "configuration", "config.toml"),
    ])
    requirements = '''[requirements.checkout]
kind="workspace"
subject="worker"
[requirements.mount]
kind="mount"
subject="worker"
destination="/data"
[requirements.credential]
kind="credential"
[requirements.machine]
kind="resource"
[requirements.memory]
kind="memory_mb"
subject="worker"
choice="default"
value_type="integer"
value=512
[requirements.repository]
kind="parameter"
choice="fixed"
value="selected/repository"
'''
    manifest(tmp_path, entries, requirements)
    missing = project_cli.run("check", code=2)
    assert missing["status"] == "unresolved"
    assert {d["state"] for d in missing["candidate"]["diagnostics"]} == {"unresolved"}
    bindings = tmp_path / "private-bindings.toml"
    bindings.write_text('schema="safeyolo.project-bindings/v1"\n[values]\ncheckout="/operator/checkout"\nmount="/operator/data"\ncredential="synthetic-store-reference"\nmachine="selected-resource-reference"\nmemory=1024\n')
    selected = project_cli.run("check", "--bindings", str(bindings))
    assert selected["candidate"]["definition_id"] == missing["candidate"]["definition_id"]
    assert selected["candidate"]["candidate_id"] != missing["candidate"]["candidate_id"]
    assert selected["candidate"]["selections"]["memory"]["origin"] == "local_binding"
    assert selected["candidate"]["selections"]["repository"]["origin"] == "fixed"
    assert selected["candidate"]["files"]["fixed:project:role.md"]["bytes"] == list(b"Follow the selected assignment.\n")
    # The existing Factory file path uses the same retained-content validator.
    check_root = tmp_path / "factory-check-root"
    check_root.mkdir()
    checked = subprocess.run([str(project_cli.executable), "--instance-dir", str(check_root),
                              "factory", "check", str(tmp_path / "factory.toml"), "--json"],
                             env=project_cli.environment, capture_output=True, text=True, timeout=15, check=False)
    assert checked.returncode == 0, checked.stderr
    assert json.loads(checked.stdout)["valid"] is True
    assert list(check_root.iterdir()) == []
    bindings.write_text(bindings.read_text() + 'repository="substituted/repository"\n')
    refused = project_cli.run("check", "--bindings", str(bindings), code=1)
    assert any("cannot change a fixed" in d["message"] for d in refused["candidate"]["diagnostics"])


def test_shared_factory_pins_include_nested_content_and_refuse_retargeting(project_cli, tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "factory.toml").write_text(FACTORY)
    (shared / "role.md").write_text("Reviewed shared instructions\n")
    bindings = tmp_path / "private.toml"
    bindings.write_text(f'schema="safeyolo.project-bindings/v1"\n[sources]\ncentral={json.dumps(str(shared))}\n')
    entry = definition("factory", "factory", "factory.toml", source="central", pin=hashlib.sha256(FACTORY.encode()).hexdigest())
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    path = manifest(first, entry)
    unpinned = project_cli.run("check", str(path), "--bindings", str(bindings), code=2)
    assert any("central:role.md" == d["source"] for d in unpinned["candidate"]["diagnostics"])
    pins = f'[pins]\n"central:role.md"="{hashlib.sha256((shared / "role.md").read_bytes()).hexdigest()}"\n'
    path = manifest(first, entry + pins)
    other = manifest(second, entry + pins)
    a = project_cli.run("check", str(path), "--bindings", str(bindings))
    b = project_cli.run("check", str(other), "--bindings", str(bindings))
    assert a["candidate"]["definition_id"] == b["candidate"]["definition_id"]
    replacement = shared / "replacement.md"
    replacement.write_text("Unreviewed replacement")
    (shared / "role.md").unlink()
    (shared / "role.md").symlink_to(replacement)
    refused = project_cli.run("check", str(path), "--bindings", str(bindings), code=1)
    assert any("identity mismatch" in d["message"] for d in refused["candidate"]["diagnostics"])


def test_local_service_choices_bind_actual_definitions_and_required_capabilities(project_cli, tmp_path):
    manifest(tmp_path, requirements='[requirements.reports]\nkind="service"\ncapabilities=["read"]\n')
    missing = project_cli.run("check", code=2)
    shared = tmp_path / "services"
    shared.mkdir()
    service = shared / "reports.yaml"
    service.write_text(SERVICE)
    bindings = tmp_path / "private.toml"
    bindings.write_text(f'schema="safeyolo.project-bindings/v1"\n[sources]\nlocal={json.dumps(str(shared))}\n[services.reports]\nsource="local"\npath="reports.yaml"\n')
    first = project_cli.run("check", "--bindings", str(bindings))
    assert first["candidate"]["selections"]["reports"]["origin"] == "local_binding"
    service.write_text(SERVICE.replace("reports.example.test", "staging.example.test"))
    second = project_cli.run("check", "--bindings", str(bindings))
    assert first["candidate"]["definition_id"] == second["candidate"]["definition_id"] == missing["candidate"]["definition_id"]
    assert first["candidate"]["candidate_id"] != second["candidate"]["candidate_id"]
    service.write_text(SERVICE.replace("  read:", "  write:"))
    assert project_cli.run("check", "--bindings", str(bindings), code=1)["status"] == "invalid"


def test_native_invalid_inputs_conflicts_and_unresolved_references_stay_distinct(project_cli, tmp_path):
    path = manifest(tmp_path, definition("policy", "policy", "missing.toml"))
    assert project_cli.run("check", code=2)["status"] == "unresolved"

    (tmp_path / "missing.toml").write_text('version="999"\n')
    assert project_cli.run("check", code=1)["status"] == "invalid"
    (tmp_path / "missing.toml").write_text(POLICY)
    (tmp_path / "conflict.toml").write_text(POLICY)
    path.write_text(path.read_text() + definition("conflict", "policy", "conflict.toml"))
    conflict = project_cli.run("check", code=1)
    assert "conflict.toml" in conflict["candidate"]["diagnostics"][-1]["message"]
    path.write_text('schema="safeyolo.project/v1"\n' + definition("escape", "contract", "../../outside.md"))
    assert project_cli.run("check", code=2)["status"] == "unresolved"

    (tmp_path / "private-config.toml").write_text('data_dir="/operator/private/state"\n')
    manifest(tmp_path, definition("configuration", "configuration", "private-config.toml"))
    invalid = project_cli.run("check", code=1)
    assert any("machine-specific absolute path" in d["message"] for d in invalid["candidate"]["diagnostics"])


def test_live_list_and_recorded_evidence_never_enter_fixed_identity(project_cli, tmp_path):
    (tmp_path / "policy.toml").write_text('version="2.0"\n[lists]\ndynamic="hosts.txt"\n[hosts."$dynamic"]\negress="deny"\n')
    live = tmp_path / "hosts.txt"
    live.write_text("first.example.test\n")
    manifest(tmp_path, definition("policy", "policy", "policy.toml"))
    first = project_cli.run("check")
    live.write_text("second.example.test\n")
    second = project_cli.run("check")
    assert first["candidate"]["definition_id"] == second["candidate"]["definition_id"]
    assert "fixed:project:hosts.txt" not in second["candidate"]["files"]
    assert first["candidate"]["candidate_id"] == second["candidate"]["candidate_id"]
    live.unlink()
    assert project_cli.run("check", code=2)["status"] == "unresolved"


def test_human_terminal_help_schema_and_source_hooks_do_not_create_authority(project_cli, tmp_path):
    (tmp_path / "policy.toml").write_text(POLICY)
    manifest(tmp_path, definition("policy", "policy", "policy.toml"))
    command = [str(project_cli.executable), "project", "check"]
    with terminal(project_cli, cwd=tmp_path, command=command) as (process, _, until):
        output = until(b"Target check:")
        assert b"Project check: resolved" in output
        assert process.wait(timeout=5) == 0
    human = project_cli.run("check", json_output=False)
    assert "Project check: resolved" in human
    assert "Definition:" in human
    assert "readiness" in human
    assert "check" in project_cli.run("--help", json_output=False)
    help_text = project_cli.run("check", "--help", json_output=False)
    assert "--bindings" in help_text
    schema = project_cli.run("schema")
    assert schema["additionalProperties"] is False
    manifest(tmp_path, requirements='hooks=["touch should-not-exist"]\n')
    assert project_cli.run("check", code=1)["status"] == "invalid"
    assert not (tmp_path / "should-not-exist").exists()


def test_native_helpers_and_job_definitions_are_retained_without_execution(project_cli, tmp_path):
    (tmp_path / "agents.toml").write_text('[agents.worker]\nlauncher="codex"\nhost_script="host.sh"\n')
    helper = b"#!/bin/sh\ntouch host-hook-ran\n"
    (tmp_path / "host.sh").write_bytes(helper)
    (tmp_path / "host.sh").chmod(0o755)
    (tmp_path / "job.json").write_text(json.dumps({
        "gate_id": "project-check", "argv": ["sh", "-c", "touch job-ran"],
        "timeout_seconds": 1, "max_input_bytes": 1024,
        "max_input_entries": 4, "retain_bytes": 1024,
    }))
    manifest(tmp_path, definition("agents", "agents", "agents.toml") + definition("job", "job", "job.json"))
    result = project_cli.run("check")
    assert result["candidate"]["files"]["fixed:project:host.sh"]["bytes"] == list(helper)
    assert "fixed:project:job.json" in result["candidate"]["files"]
    assert not (tmp_path / "host-hook-ran").exists()
    assert not (tmp_path / "job-ran").exists()


def test_existing_agent_requirements_need_target_validation_without_invalidating_source(project_cli, tmp_path):
    manifest(tmp_path, requirements='[requirements.checkout]\nkind="workspace"\nsubject="existing-worker"\n')
    bindings = tmp_path / "bindings.toml"
    bindings.write_text('schema="safeyolo.project-bindings/v1"\n[values]\ncheckout="/operator/checkout"\n')
    result = project_cli.run("check", "--bindings", str(bindings))
    assert result["candidate"]["selections"]["checkout"]["requirement"]["subject"] == "existing-worker"
    assert any("selected deployment" in check for check in result["candidate"]["target_checks"])


def test_human_output_sanitizes_project_control_characters_and_json_retains_source(project_cli, tmp_path):
    name = "project-\x1b]52;c;untrusted\x07"
    manifest(tmp_path, requirements=f'[requirements.{json.dumps(name)}]\nkind="parameter"\nchoice="fixed"\nvalue="declared"\n')
    structured = project_cli.run("check")
    assert list(structured["candidate"]["selections"]) == [name]
    human = project_cli.run("check", json_output=False)
    assert "Project check: resolved" in human
    assert "\x1b" not in human
    assert "\x07" not in human
