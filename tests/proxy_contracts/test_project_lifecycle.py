"""Adopted project lifecycle through matching native CLI/proxy binaries.

These source journeys compile no Rust. Real platform runs use the separately
selected installed Linux/gVisor or macOS/VZ lifecycle fixture.
"""
from __future__ import annotations

import fcntl
import json
import os
import subprocess
import tomllib

import pytest

from tests.proxy_contracts import test_project_adoption as adoption
from tests.proxy_contracts.test_native_coord_operator import terminal
from tests.proxy_contracts.test_project_adoption import project, review

instance = adoption.instance


def result(instance, *words, code=0):
    response = instance.cli("project", *words)
    assert response.returncode == code, (response.stdout, response.stderr)
    return json.loads(response.stdout)


def adopt(instance, path, *options):
    prepared = review(instance, path, "req-11111111111111111111111111111111", *options)
    result(instance, "adopt", prepared["approval_id"])


def setup_existing(instance, tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    script = tmp_path / "host-setup.sh"
    script.write_text('''#!/bin/sh
set -eu
printf setup\\n >> "$SAFEYOLO_CONFIG_DIR/setup-count"
mkdir -p "$SAFEYOLO_AGENT_HOME"
printf '#!/bin/sh\\nsleep 30\\n' > "$SAFEYOLO_AGENT_HOME/.safeyolo-command"
chmod 700 "$SAFEYOLO_AGENT_HOME/.safeyolo-command"
''')
    script.chmod(0o700)
    configured = instance.cli("agent", "configure", "alice", "--workspace", str(workspace),
                              "--launcher", "tmux-window", "--host-script", str(script))
    assert configured.returncode == 0, configured.stderr
    instance.apply(instance.policy.read_text())
    return workspace, script


def test_prepare_uses_adopted_bytes_and_reuses_identity_setup_and_authentication(instance, tmp_path):
    workspace, script = setup_existing(instance, tmp_path)
    source = '[agents.worker]\nuser_default_args=["--model","required-review-model"]\n'
    path = project(tmp_path / "project", source,
                   '[requirements.memory]\nkind="memory_mb"\nsubject="worker"\nchoice="default"\nvalue=1024\n')
    bindings = tmp_path / "bindings.toml"
    bindings.write_text('schema="safeyolo.project-bindings/v1"\n[values]\nmemory=2048\n')
    adopt(instance, path, "--bindings", str(bindings))
    command = instance.root / "agents/alice/home/.safeyolo-command"
    command.unlink()
    auth = command.parent / "chosen-authentication"
    auth.write_text("retained fixture authentication choice")
    prepared = result(instance, "prepare", "project")
    assert prepared["status"] == "prepared"
    agent = prepared["agents"][0]
    assert agent["agent_id"] == "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    assert agent["preparation"]["reused"] is False
    assert agent["configuration"]["user_default_args"] == ["--model", "required-review-model"]
    assert prepared["selections"]["memory"]["value"] == 2048
    assert prepared["selections"]["memory"]["origin"] == "local_binding"
    count = (instance.root / "setup-count").read_bytes()
    staged = command.stat().st_mtime_ns
    # Neither ordinary source edits nor unadopted control edits authorize setup.
    (workspace / "application.py").write_text("print('new application code')\n")
    (path.parent.parent / "access.toml").write_text(source.replace("required-review-model", "unadopted"))
    repeated = result(instance, "prepare", "project")
    assert repeated["candidate_id"] == prepared["candidate_id"]
    assert repeated["agents"][0]["preparation"]["reused"] is True
    assert command.stat().st_mtime_ns == staged
    assert (instance.root / "setup-count").read_bytes() == count
    assert auth.read_text() == "retained fixture authentication choice"
    assert tomllib.loads(instance.policy.read_text())["agents"]["alice"]["host_script"] == str(script)


def test_preparation_failure_reports_reached_state_and_resumes_same_owner(instance, tmp_path):
    _, script = setup_existing(instance, tmp_path)
    path = project(tmp_path / "project", '[agents.worker]\nmemory_mb=2048\n')
    adopt(instance, path)
    script.write_text("#!/bin/sh\nexit 23\n")
    failed = result(instance, "prepare", "project", code=2)
    assert failed["status"] == "incomplete" and failed["failed_stage"] == "agent preparation"
    assert failed["approved_configuration"] is True
    assert "23" in failed["error"] and "alice" in failed["next_action"]
    assert failed["instance_dir"] == str(instance.root)
    script.write_text('#!/bin/sh\nprintf "#!/bin/sh\\nexit 0\\n" > "$SAFEYOLO_AGENT_HOME/.safeyolo-command"\nchmod 700 "$SAFEYOLO_AGENT_HOME/.safeyolo-command"\n')
    resumed = result(instance, "prepare", "project")
    assert resumed["agents"][0]["agent_id"] == "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


def test_changed_identity_or_fixed_model_requires_reconciliation(instance, tmp_path):
    setup_existing(instance, tmp_path)
    path = project(tmp_path / "project", '[agents.worker]\nuser_default_args=["--model","fixed"]\n')
    adopt(instance, path)
    source = instance.policy.read_text()
    instance.apply(source.replace('"fixed"', '"replacement"'))
    refused = instance.cli("project", "prepare", "project")
    assert refused.returncode != 0 and "user_default_args" in refused.stderr
    instance.apply(source.replace("ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ag-cccccccccccccccccccccccccccccccc"))
    refused = instance.cli("project", "prepare", "project")
    assert refused.returncode != 0 and "adopted identity" in refused.stderr


def test_identity_reconciliation_waits_for_coord_bootstrap_owner(instance, tmp_path):
    setup_existing(instance, tmp_path)
    adopt(instance, project(tmp_path / "project"))
    initialized = instance.cli("coord", "room", "list")
    assert initialized.returncode == 0, initialized.stderr
    candidate = tmp_path / "changed-identity.toml"
    candidate.write_text(instance.policy.read_text().replace(
        "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ag-cccccccccccccccccccccccccccccccc"))
    with (instance.root / "data/coord/bootstrap.lock").open("r+") as owner:
        fcntl.flock(owner, fcntl.LOCK_EX)
        with subprocess.Popen(
            [str(instance.root / "bin/safeyolo"), "--instance-dir", str(instance.root), "--json",
             "policy", "apply", str(candidate)],
            cwd=tmp_path, env=instance.environment, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        ) as process:
            try:
                with pytest.raises(subprocess.TimeoutExpired):
                    process.communicate(timeout=1)
            finally:
                fcntl.flock(owner, fcntl.LOCK_UN)
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == 0, (stdout, stderr)
    refused = instance.cli("project", "prepare", "project")
    assert refused.returncode != 0 and "adopted identity" in refused.stderr


def test_run_failure_does_not_report_configuration_as_readiness(instance, tmp_path):
    setup_existing(instance, tmp_path)
    adopt(instance, project(tmp_path / "project"))
    ran = result(instance, "run", "project", code=2)
    assert ran["status"] in {"incomplete", "running-unverified"}
    assert ran["agents"][0]["preparation"]["state"] == "prepared"
    assert ran["agents"][0].get("readiness", {}).get("ready") is not True
    assert "alice" in ran["next_action"]


def test_human_prepare_output_preserves_instance_and_agent_context(instance, tmp_path):
    setup_existing(instance, tmp_path)
    adopt(instance, project(tmp_path / "project"))
    with terminal(instance, ["project", "prepare", "project"]) as (process, _, until):
        output = until(b"alice")
        assert b"Project project: prepared" in output
        assert str(instance.root).encode() in output
        assert process.wait(timeout=5) == 0


def test_permitted_memory_default_can_follow_local_agent_configuration(instance, tmp_path):
    setup_existing(instance, tmp_path)
    path = project(tmp_path / "project", requirements='[requirements.memory]\nkind="memory_mb"\nsubject="worker"\nchoice="default"\nvalue=1024\n')
    adopt(instance, path)
    changed = instance.cli("agent", "configure", "alice", "--memory", "3072")
    assert changed.returncode == 0, changed.stderr
    instance.apply(instance.policy.read_text())
    prepared = result(instance, "prepare", "project")
    assert prepared["effective_selections"]["memory"] == {
        "value": 3072, "adopted_value": 1024, "origin": "current agent configuration", "fixed": False,
    }


def test_brief_seed_preserves_live_edits_and_explicit_replacement_checks_revision(tmp_path, _binary_cache):
    from tests.proxy_contracts.test_native_factory_cli import prepared
    from tests.proxy_contracts.test_native_project_cli import definition, manifest

    with prepared(tmp_path, _binary_cache, source_fixture=True, link_binaries=True,
                  guest_binaries=("safeyolo-coord",)) as (instance, _):
        instance.apply(instance.policy.read_text())
        directory = tmp_path / "project"
        directory.mkdir()
        (directory / "brief.md").write_text("Committed standing context.\n")
        path = manifest(directory, definition("context", "brief", "brief.md"))
        prepared_review = instance.cli("project", "review", str(path), "--agent", "worker=fixture-forge",
                                       "--room", "context=fixture-work")
        assert prepared_review.returncode == 0, prepared_review.stderr
        result(instance, "adopt", json.loads(prepared_review.stdout)["approval_id"])
        first = result(instance, "prepare", "project")
        assert first["briefs"][0]["revision"] == 1
        changed = instance.cli("coord", "brief", "set", "fixture-work", "Later live operator direction.", "--expected-revision", "1")
        assert changed.returncode == 0, changed.stderr
        repeated = result(instance, "prepare", "project")
        assert repeated["briefs"][0]["revision"] == 2
        live = instance.cli("coord", "brief", "show", "fixture-work")
        assert json.loads(live.stdout)["markdown"] == "Later live operator direction."
        stale = instance.cli("project", "brief", "project", "context", "--expected-revision", "1")
        assert stale.returncode != 0 and "current revision is 2" in stale.stderr
        replaced = result(instance, "brief", "project", "context", "--expected-revision", "2")
        assert replaced["result"]["revision"] == 3
        repeated = result(instance, "brief", "project", "context", "--expected-revision", "2")
        assert repeated == replaced


def test_optional_factory_uses_retained_contracts_local_rooms_and_existing_roles(tmp_path, _binary_cache):
    from tests.proxy_contracts.test_native_factory_cli import prepared, roles
    from tests.proxy_contracts.test_native_project_cli import definition, manifest

    with prepared(tmp_path, _binary_cache, source_fixture=True, link_binaries=True,
                  guest_binaries=("safeyolo-coord",)) as (instance, _):
        instance.apply(instance.policy.read_text())
        directory = tmp_path / "project"
        directory.mkdir()
        original = tmp_path / "contract"
        for name in ("factory.toml", "role.md"):
            (directory / name).write_bytes((original / name).read_bytes())
        path = manifest(directory, definition("workers", "factory", "factory.toml"))
        options = ["--room", "fixture-work=deployment-work"]
        for agent in ("fixture-relay", "fixture-forge", "fixture-lens"):
            options += ["--agent", f"{agent}={agent}"]
        reviewed = instance.cli("project", "review", str(path), *options)
        assert reviewed.returncode == 0, reviewed.stderr
        result(instance, "adopt", json.loads(reviewed.stdout)["approval_id"])
        before = roles(instance)
        prepared_project = result(instance, "prepare", "project")
        factory = prepared_project["factories"][0]
        assert factory["approved"] is True and factory["prepared"] is True
        assert factory["room"] == "deployment-work"
        assert factory["readiness"]["status"] != "ready"
        assert roles(instance) == before
        snapshot = instance.root / "factories/fixture/snapshots" / (factory["snapshot"] + ".json")
        contract = json.loads(snapshot.read_text())
        assert contract["roles"]["coordinator"]["args"] == ["--model", "selected-model"]
        assert contract["roles"]["owner"]["contract_text"] == (original / "role.md").read_text()
        (directory / "role.md").write_text("Unadopted changed role input.\n")
        repeated = result(instance, "prepare", "project")
        assert repeated["factories"][0]["snapshot"] == factory["snapshot"]
        # A separate adoption is required before changed role bytes reach staging.
        changed = instance.cli("project", "review", str(path), *options,
                               "--operation-id", "req-22222222222222222222222222222222")
        assert changed.returncode == 0, changed.stderr
        result(instance, "adopt", json.loads(changed.stdout)["approval_id"])
        updated = result(instance, "prepare", "project")
        assert updated["factories"][0]["snapshot"] != factory["snapshot"]
        assert roles(instance) == before
        assert not list(instance.root.glob("agents/*/current-launch.json"))


def test_factory_readiness_failure_is_one_project_json_result(tmp_path, _binary_cache):
    from tests.proxy_contracts.test_native_factory_cli import prepared
    from tests.proxy_contracts.test_native_project_cli import definition, manifest

    with prepared(tmp_path, _binary_cache, source_fixture=True, link_binaries=True,
                  guest_binaries=("safeyolo-coord",)) as (instance, _):
        lifecycle = tmp_path / "paused.json"
        lifecycle.write_text('{"mode":"on_demand","paused":true}')
        names = ("fixture-relay", "fixture-forge", "fixture-lens")
        for name in names:
            configured = instance.cli("agent", "lifecycle", "configure", name, str(lifecycle))
            assert configured.returncode == 0, configured.stderr
        instance.apply(instance.policy.read_text())
        # A dormant role with retained attention needs its checkpoint recovered.
        # This reaches real Factory readiness failure without launching a guest.
        sent = instance.cli("factory", "send", "fixture", "Retain this pending direction.")
        assert sent.returncode == 0, sent.stderr
        directory = tmp_path / "project"
        directory.mkdir()
        for name in ("factory.toml", "role.md"):
            (directory / name).write_bytes((tmp_path / "contract" / name).read_bytes())
        path = manifest(directory, definition("workers", "factory", "factory.toml"))
        options = ["--room", "fixture-work=fixture-work"]
        for name in names:
            options += ["--agent", f"{name}={name}"]
        reviewed = instance.cli("project", "review", str(path), *options)
        assert reviewed.returncode == 0, reviewed.stderr
        result(instance, "adopt", json.loads(reviewed.stdout)["approval_id"])
        failed = instance.cli("project", "run", "project", "--confirm-fresh-identity", timeout=60)
        assert failed.returncode == 2, (failed.stdout, failed.stderr)
        observed = json.loads(failed.stdout)
        assert observed["status"] == "incomplete" and observed["failed_stage"] == "factory start"
        readiness = observed["factories"][0]["readiness"]
        assert readiness["status"] == "not-ready"
        assert any("prior targeted attention" in check.get("error", "") for check in readiness["checks"])
        assert "factory doctor fixture" in observed["next_action"]
        assert not list(instance.root.glob("agents/*/current-launch.json"))


@pytest.mark.parametrize("conflict", [None, "launcher", "host_script", "user_default_args"])
def test_factory_preparation_checks_fixed_settings_before_effects(tmp_path, _binary_cache, conflict):
    from tests.proxy_contracts.test_gateway_risk_approval import _wait_for
    from tests.proxy_contracts.test_native_factory_cli import prepared, roles
    from tests.proxy_contracts.test_native_project_cli import definition, manifest

    with prepared(tmp_path, _binary_cache, source_fixture=True, link_binaries=True,
                  guest_binaries=("safeyolo-coord",)) as (instance, _):
        instance.apply(instance.policy.read_text())
        # The fixed host script must belong to this explicitly selected source.
        directory = tmp_path
        for name in ("factory.toml", "role.md"):
            (directory / name).write_bytes((tmp_path / "contract" / name).read_bytes())
        (directory / "role.md").write_text("Adopt this changed role contract.\n")
        settings = {
            "launcher": "supervisor",
            "host_script": str(instance.root / "assets/contrib/codex-coord-host-setup.sh"),
            "user_default_args": ["--model", "selected-model"],
        }
        if conflict == "launcher":
            settings[conflict] = "tmux-window"
        elif conflict == "host_script":
            script = tmp_path / "different-setup.sh"
            script.write_text("#!/bin/sh\nexit 0\n")
            script.chmod(0o700)
            settings[conflict] = str(script)
        elif conflict == "user_default_args":
            settings[conflict] = ["--model", "required-other-model"]
        (directory / "settings.toml").write_text(
            "[agents.fixture-relay]\n" + "".join(
                f"{key}={json.dumps(value)}\n" for key, value in settings.items()
            )
        )
        path = manifest(directory, definition("workers", "factory", "factory.toml")
                        + definition("fixed", "agents", "settings.toml"))
        options = ["--name", "project"]
        for agent in ("fixture-relay", "fixture-forge", "fixture-lens"):
            options += ["--agent", f"{agent}={agent}"]
        reviewed = instance.cli("project", "review", str(path), *options)
        assert reviewed.returncode == 0, (reviewed.stdout, reviewed.stderr)
        result(instance, "adopt", json.loads(reviewed.stdout)["approval_id"])
        before = roles(instance)
        approved = instance.root / "factories/fixture/approved"
        before_snapshot = approved.read_bytes()
        for _ in range(2):
            response = instance.cli("project", "prepare", "project")
            if conflict:
                assert response.returncode != 0, response.stdout
                assert conflict in response.stderr and "readopt" in response.stderr
                assert approved.read_bytes() == before_snapshot
            else:
                assert response.returncode == 0, (response.stdout, response.stderr)
                assert json.loads(response.stdout)["status"] == "prepared"
                # Factory setup saves agent settings. Let the existing policy
                # watcher activate them before the next idempotence check.
                _wait_for(lambda: json.loads(instance.cli("policy", "show").stdout)["saved_matches_active"],
                          "Factory setup policy activation")
                assert approved.read_bytes() != before_snapshot
            assert roles(instance) == before
        assert not list(instance.root.glob("agents/*/current-launch.json"))


def test_factory_approval_creates_private_paths_without_repairing_unsafe_existing_paths(tmp_path):
    from tests.proxy_contracts.test_native_factory_cli import contract
    from tests.proxy_contracts.test_native_policy_cli import native_instance

    with native_instance(tmp_path, source_fixture=True, link_binaries=True, guest_assets=False) as instance:
        source = contract(tmp_path / "contract")
        response = subprocess.run(
            ["/bin/bash", "-c", 'umask 002; exec "$@"', "factory-test",
             str(instance.root / "bin/safeyolo"), "--instance-dir", str(instance.root),
             "factory", "approve", str(source), "--yes"],
            env=instance.environment, capture_output=True, text=True,
        )
        assert response.returncode == 0, (response.stdout, response.stderr)
        directory = instance.root / "factories/fixture"
        for path in [directory.parent, directory, directory / "snapshots"]:
            assert path.stat().st_mode & 0o777 == 0o700
        repeated = instance.cli("factory", "approve", str(source), "--yes")
        assert repeated.returncode == 0, (repeated.stdout, repeated.stderr)
        pointer = (directory / "approved").read_bytes()
        directory.chmod(0o775)
        try:
            refused = instance.cli("factory", "approve", str(source), "--yes")
            assert refused.returncode != 0 and "unsafe agent-local path" in refused.stderr
            assert directory.stat().st_mode & 0o777 == 0o775
            assert (directory / "approved").read_bytes() == pointer
        finally:
            directory.chmod(0o700)


def test_prepared_adopted_agent_performs_its_permitted_gateway_action(tmp_path):
    from tests.blackbox.installed_provider import POLICY, SERVICE
    from tests.proxy_contracts.harness import request
    from tests.proxy_contracts.test_gateway_redirect import _origin
    from tests.proxy_contracts.test_native_policy_cli import native_instance

    source = adoption.BASE + POLICY.replace('[hosts."*"]\negress = "deny"\n', '')
    with _origin("127.0.0.1") as origin, native_instance(
        tmp_path, source=source, source_fixture=True, link_binaries=True, guest_assets=False, services=True, agent_api=True,
        parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
        service_sources={"proofspot.yaml": SERVICE},
    ) as instance:
        instance.environment["PATH"] += os.pathsep + os.defpath
        setup_existing(instance, tmp_path)
        path = project(tmp_path / "project", '[agents.worker.services.proofspot]\ncapability="reader"\n')
        adopt(instance, path)
        assert result(instance, "prepare", "project")["status"] == "prepared"
        service = instance.agent_api("alice", "/gateway/services")["authorized"]["proofspot"]
        status, _, _ = request(instance.paths["alice"], "http://proofspot.safeyolo.internal:8088/api/v1/value",
                                headers={"Authorization": f"Bearer {service['token']}"})
        assert status == 200 and origin.accepts == 1
        denied, _, _ = request(instance.paths["alice"], "http://proofspot.safeyolo.internal:8088/outside",
                                headers={"Authorization": f"Bearer {service['token']}"})
        assert denied == 403 and origin.accepts == 1
