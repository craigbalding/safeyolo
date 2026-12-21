"""Project launch through the real native CLI, approval owner and terminal.

Uses isolated proxy fixtures and an explicitly selected installed-host journey.
Rust binaries are supplied once; changing these journeys invokes no Cargo.
Live coding-provider witnesses remain with their existing owners.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import tomllib
from pathlib import Path

import pytest
import tomlkit

from tests.proxy_contracts.test_native_coord_operator import terminal
from tests.proxy_contracts.test_native_project_cli import SERVICE, definition
from tests.proxy_contracts.test_native_project_cli import project_cli as source_check_cli
from tests.proxy_contracts.test_project_adoption import (
    BASE,
    approval_count,
    project,
)
from tests.proxy_contracts.test_project_adoption import (
    instance as adoption_instance,
)

instance = adoption_instance
project_cli = source_check_cli

REQUIREMENTS = '''[requirements.checkout]
kind="workspace"
subject="worker"
[requirements.memory]
kind="memory_mb"
subject="worker"
choice="default"
value=512
[requirements.repository]
kind="parameter"
choice="fixed"
value="selected/repository"
'''


def launch(instance, path, *args, code=0):
    completed = instance.cli("agent", "launch", "--project", str(path), *args)
    assert completed.returncode == code, (completed.stdout, completed.stderr)
    return json.loads(completed.stdout)


def selections(tmp_path, path):
    bindings = tmp_path / "private.toml"
    bindings.write_text('schema="safeyolo.project-bindings/v1"\n[values]\n'
                        f'checkout={json.dumps(str(path.parent.parent))}\nmemory=1024\n')
    return ["--agent", "worker=alice", "--bindings", str(bindings)]


def test_first_review_has_fixed_default_local_values_and_selected_instance(instance, tmp_path):
    path = project(tmp_path / "project", requirements=REQUIREMENTS)
    # Repository configuration cannot select an installation.
    (path.parent / "config.toml").write_text('instance_dir="/unrelated/private"\n')
    view = launch(instance, path, *selections(tmp_path, path), "--review-only")
    assert view["workflow_status"] == "reviewed"
    assert view["instance"] == str(instance.root / "config.toml")
    assert view["adopted"] is False and view["runtime"] == "unchecked"
    selected = view["candidate"]["selections"]
    assert selected["repository"]["origin"] == "fixed"
    assert selected["memory"]["origin"] == "local_binding"
    assert selected["memory"]["value"] == 1024
    assert selected["checkout"]["value"] == str(path.parent.parent)
    assert "inherited.test" in json.dumps(view["review"]["assessment"]["effective"])
    assert instance.policy.read_text() == BASE
    assert not (tmp_path / "unrelated").exists()
    refused = instance.cli("agent", "launch", "--project", str(path), "--set", "repository=other")
    assert refused.returncode == 1 and "fixed requirement" in refused.stderr
    assert approval_count(instance) == 1
    identical = launch(instance, path, *selections(tmp_path, path), "--set", "repository=selected/repository", "--review-only")
    assert identical["candidate"]["candidate_id"] == view["candidate"]["candidate_id"]
    assert identical["approval_id"] == view["approval_id"]
    assert approval_count(instance) == 1
    conflicting = instance.cli("agent", "launch", "--project", str(path), *selections(tmp_path, path), "--name", "bob", "--review-only")
    assert conflicting.returncode == 1 and "conflicting agent selections" in conflicting.stderr
    assert approval_count(instance) == 1


def test_noninteractive_missing_choices_never_prompt_or_submit_review(instance, tmp_path):
    path = project(tmp_path / "project", requirements=REQUIREMENTS)
    result = launch(instance, path, code=2)
    assert result["workflow_status"] == "unresolved"
    assert result["candidate"]["selections"]["checkout"]["origin"] == "unresolved"
    assert result["candidate"]["selections"]["memory"]["origin"] == "default"
    assert approval_count(instance) == 0
    assert instance.policy.read_text() == BASE
    resolved = launch(instance, path, "--set", f"checkout={path.parent.parent}", code=2)
    assert resolved["workflow_status"] == "agent_selection_required"
    assert {a["name"] for a in resolved["available_agents"]} == {"alice", "bob"}
    assert approval_count(instance) == 0


def test_recovery_reuses_pending_choices_without_retyping_and_rejects_retarget(instance, tmp_path):
    path = project(tmp_path / "project", requirements=REQUIREMENTS)
    first = launch(instance, path, *selections(tmp_path, path), "--review-only")
    operation = first["operation_id"]
    resumed = instance.cli("agent", "launch", "--operation-id", operation, "--review-only")
    assert resumed.returncode == 0, resumed.stderr
    resumed = json.loads(resumed.stdout)
    assert resumed["candidate"] == first["candidate"]
    assert resumed["deployment"] == first["deployment"]
    assert resumed["approval_id"] == first["approval_id"]
    assert approval_count(instance) == 1
    changed = launch(instance, path, "--operation-id", operation, "--agent", "worker=bob", "--review-only", code=2)
    assert changed["workflow_status"] == "selection_changed"
    assert "different source or selections" in changed["next_action"]
    assert instance.policy.read_text() == BASE
    assert approval_count(instance) == 1


def test_unchanged_review_reuses_adopted_choices_and_code_edits(instance, tmp_path):
    path = project(tmp_path / "project", requirements=REQUIREMENTS)
    first = launch(instance, path, *selections(tmp_path, path), "--review-only")
    adopted = instance.cli("project", "adopt", first["approval_id"])
    assert adopted.returncode == 0, adopted.stderr
    count = approval_count(instance)
    (path.parent.parent / "app.py").write_text("print('ordinary edit')\n")
    repeated = launch(instance, path, "--review-only")
    assert repeated["workflow_status"] == "unchanged"
    assert repeated["candidate"]["candidate_id"] == first["candidate"]["candidate_id"]
    assert repeated["adopted"] is True and repeated["effective"] == "active"
    assert repeated["runtime"] == "unchecked"
    assert approval_count(instance) == count
    resumed = instance.cli("agent", "launch", "--operation-id", repeated["operation_id"], "--review-only")
    assert resumed.returncode == 0, (resumed.stdout, resumed.stderr)
    assert json.loads(resumed.stdout)["approval_id"] == first["approval_id"]
    # Reconcile a lost unchanged-review reply through the caller's original ID.
    operation = "req-77777777777777777777777777777777"
    original = instance.cli("project", "review", str(path), "--agent", "worker=alice",
                            "--bindings", str(tmp_path / "private.toml"), "--operation-id", operation)
    assert original.returncode == 0, (original.stdout, original.stderr)
    recovered = instance.cli("approvals", "show", operation)
    assert recovered.returncode == 0, (recovered.stdout, recovered.stderr)
    assert json.loads(recovered.stdout)["approval_id"] == first["approval_id"]
    assert approval_count(instance) == count
    (path.parent.parent / "access.toml").write_text('[hosts]\n"changed.test"={egress="allow"}\n')
    changed = launch(instance, path, "--review-only")
    assert changed["workflow_status"] == "reviewed"
    assert changed["approval_id"] != first["approval_id"]
    changes = changed["source_changes"]
    assert len(changes) == 1
    assert "project.test" in changes[0]["before"]["text"]
    assert "changed.test" in changes[0]["after"]["text"]
    assert "changed.test" not in instance.policy.read_text()


@pytest.mark.parametrize("replace_identity", [False, True])
def test_unchanged_launch_revalidates_current_policy_after_network_slot_allocation(instance, tmp_path, replace_identity):
    path = project(tmp_path / "project")
    reviewed = launch(instance, path, "--agent", "worker=alice", "--review-only")
    adopted = instance.cli("project", "adopt", reviewed["approval_id"])
    assert adopted.returncode == 0, (adopted.stdout, adopted.stderr)
    count = approval_count(instance)
    # First native startup assigns this host-owned field after project adoption.
    current = tomlkit.parse(instance.policy.read_text())
    current["agents"]["alice"]["network_slot"] = 0
    if replace_identity:
        current["agents"]["alice"]["agent_id"] = "ag-cccccccccccccccccccccccccccccccc"
    instance.apply(tomlkit.dumps(current))
    saved = instance.policy.read_bytes()
    recovered = launch(instance, path, "--operation-id", reviewed["operation_id"],
                       "--review-only", code=2)
    assert recovered["workflow_status"] == "current_review_required"
    if replace_identity:
        refused = instance.cli("agent", "launch", "--project", str(path), "--review-only")
        assert refused.returncode == 1
        assert "no longer binds to adopted identity" in refused.stdout + refused.stderr
        assert instance.policy.read_bytes() == saved and approval_count(instance) == count
        return
    repeated = launch(instance, path, "--review-only")
    assert repeated["workflow_status"] == "unchanged"
    assert repeated["effective"] == "active" and repeated["runtime"] == "unchecked"
    assert repeated["approval_id"] == reviewed["approval_id"]
    assert repeated["review"]["observed_policy_state"]["saved_matches_active"] is True
    assert repeated["review"]["observed_policy_state"]["recorded_result_is_current"] is False
    assert instance.policy.read_bytes() == saved and approval_count(instance) == count


@pytest.mark.parametrize("saved_directory_changed", [False, True])
def test_terminal_service_handoff_shows_assessment_source_and_selected_instance(instance, tmp_path, saved_directory_changed):
    directory = tmp_path / "project"
    path = project(directory, '[agents.worker.services]\nreports="read"\n')
    service = directory / "reports.yaml"
    service.write_text(SERVICE)
    path.write_text(path.read_text() + definition("reports", "service", "reports.yaml"))
    if saved_directory_changed:
        config = instance.root / "config.toml"
        saved = tomlkit.parse(config.read_text())
        saved["gateway_services_dir"] = str(tmp_path / "not-active-services")
        config.write_text(tomlkit.dumps(saved))
    view = launch(instance, path, "--agent", "worker=alice", "--review-only", code=2)
    assert view["workflow_status"] == "dependency_adoption_required"
    assessment = view["review"]["assessment"]
    assert assessment["service_changes"][0]["after"]["default_host"] == "reports.example.test"
    active_directory = assessment["deployment"]["active"]["operator_services"]
    assert f"definitions in {active_directory}." in view["next_action"]
    with terminal(instance, ["agent", "launch", "--project", str(path), "--agent", "worker=alice"]) as (process, _, until):
        output = until(b"No dependent policy was activated")
        assert b"reports.example.test" in output and b"shared consumers" in output
        assert b"Complete available control source" in output and b"reports.yaml" in output
        assert str(instance.root / "config.toml").encode() in output
        assert str(service).encode() in output
        assert b"services check" in output and b"services show reports" in output
        assert process.wait(timeout=5) == 2
    assert instance.policy.read_text() == BASE and approval_count(instance) == 0


def test_another_worktree_does_not_silently_reuse_same_named_deployment(instance, tmp_path):
    path = project(tmp_path / "project")
    first = launch(instance, path, "--agent", "worker=alice", "--review-only")
    assert instance.cli("project", "adopt", first["approval_id"]).returncode == 0
    other = tmp_path / "other"
    other.mkdir()
    copied = project(other / "project")
    result = launch(instance, copied, "--review-only", code=2)
    assert result["workflow_status"] == "deployment_selection_required"
    assert approval_count(instance) == 1
    deliberate = launch(instance, copied, "--project-name", "project", "--review-only")
    assert deliberate["workflow_status"] == "unchanged"
    assert deliberate["approval_id"] == first["approval_id"]
    assert deliberate["manifest"] == str(copied)
    assert approval_count(instance) == 1


def test_actual_terminal_choices_defer_and_resume_decline(instance, tmp_path):
    path = project(tmp_path / "project", requirements=REQUIREMENTS)
    with terminal(instance, ["agent", "launch"], cwd=path.parent.parent) as (process, fd, until):
        output = until(b"local value")
        assert b"checkout" in output and b"Enter selects" in output
        os.write(fd, b"\n")
        selected = until(b"Agent number")
        assert b"alice" in selected and b"bob" in selected
        os.write(fd, b"1\n")
        review = until(b"Project decision")
        assert b"fixed" in review and b"selected/repository" in review
        assert b"memory" in review and b"default" in review
        assert b"inherited.test" in review and b"Trusted policy consequences" in review
        assert b"source diff" in review or b"exact diff" in review
        operation = re.search(rb"Project review operation: (req-[a-f0-9]{32})", review).group(1).decode()
        os.write(fd, b"d\n")
        until(b"deferred")
        assert process.wait(timeout=5) == 0
    assert instance.policy.read_text() == BASE
    with terminal(instance, ["agent", "launch", "--operation-id", operation]) as (process, fd, until):
        output = until(b"Project decision")
        assert b"Agent number" not in output and b"q cancels" not in output
        os.write(fd, b"r\n")
        until(b"rejected")
        assert process.wait(timeout=5) == 0
    assert instance.policy.read_text() == BASE
    assert approval_count(instance) == 1


def test_cancel_and_source_change_during_decision_do_not_apply(instance, tmp_path):
    path = project(tmp_path / "project")
    args = ["agent", "launch", "--project", str(path), "--agent", "worker=alice"]
    with terminal(instance, args) as (process, fd, until):
        until(b"Project decision")
        os.write(fd, b"q\n")
        until(b"cancelled")
        assert process.wait(timeout=5) == 0
    assert instance.policy.read_text() == BASE
    with terminal(instance, args) as (process, fd, until):
        until(b"Project decision")
        (path.parent.parent / "access.toml").write_text('[hosts]\n"arrived.test"={egress="allow"}\n')
        os.write(fd, b"a\n")
        until(b"stale")
        assert process.wait(timeout=5) == 2
    assert instance.policy.read_text() == BASE


def test_interrupted_terminal_resumes_original_review(instance, tmp_path):
    path = project(tmp_path / "project", requirements=REQUIREMENTS)
    with terminal(instance, ["agent", "launch", "--project", str(path), *selections(tmp_path, path)]) as (_, _, until):
        output = until(b"Project decision")
        operation = re.search(rb"Project review operation: (req-[a-f0-9]{32})", output).group(1).decode()
        # Context-manager teardown interrupts the foreground CLI, leaving the
        # canonical pending review, its operation and private choices retained.
    resumed = instance.cli("agent", "launch", "--operation-id", operation, "--decision", "reject")
    assert resumed.returncode == 0, resumed.stderr
    result = json.loads(resumed.stdout)
    assert result["workflow_status"] == "rejected"
    assert approval_count(instance) == 1 and instance.policy.read_text() == BASE


def test_approval_owner_revalidates_current_policy_during_terminal_decision(instance, tmp_path):
    path = project(tmp_path / "project")
    with terminal(instance, ["agent", "launch", "--project", str(path), "--agent", "worker=alice"]) as (process, fd, until):
        until(b"Project decision")
        instance.apply(BASE.replace('budget=12000', 'budget=11000'))
        os.write(fd, b"a\n")
        until(b"stale")
        assert process.wait(timeout=5) == 2
    assert tomllib.loads(instance.policy.read_text())["budget"] == 11000
    assert "project.test" not in instance.policy.read_text()


def test_approve_reports_retained_adoption_and_real_startup_failure(instance, tmp_path):
    path = project(tmp_path / "project", requirements=REQUIREMENTS)
    # This isolated process fixture has no guest/runtime assets. The existing
    # lifecycle owner must report that actual failure after policy adoption.
    outcome = launch(instance, path, *selections(tmp_path, path), "--decision", "approve", code=2)
    assert outcome["workflow_status"] == "startup_failed"
    assert outcome["adopted"] is True and outcome["effective"] == "active"
    assert outcome["runtime"]["error"]
    assert "alice" in outcome["next_action"]
    assert "project_bindings" in tomllib.loads(instance.policy.read_text())


def test_no_deployment_source_check_and_launch_findings_are_separate(project_cli, tmp_path):
    path = project(tmp_path / "project", requirements=REQUIREMENTS)
    checked = project_cli.run("check", str(path), code=2)
    assert checked["status"] == "unresolved"
    assert "target_checks" in checked["candidate"]
    completed = subprocess.run([str(project_cli.executable), "agent", "launch", "--project", str(path), "--json"],
                               env=project_cli.environment, input="", text=True, capture_output=True, timeout=10, check=False)
    assert completed.returncode == 2, completed.stderr
    assert json.loads(completed.stdout)["effective"] == "unchecked"
    assert not (tmp_path / "absent-instance").exists()
    assert not (tmp_path / "empty-home").exists()


def test_new_pending_arrival_cannot_retarget_the_terminal_decision(instance, tmp_path):
    path = project(tmp_path / "project")
    with terminal(instance, ["agent", "launch", "--project", str(path), "--agent", "worker=alice"]) as (process, fd, until):
        output = until(b"Project decision")
        original = re.search(rb"Project review operation: (req-[a-f0-9]{32})", output).group(1).decode()
        other = project(tmp_path / "arriving-project")
        arrived = instance.cli("project", "review", str(other), "--agent", "worker=bob",
                               "--operation-id", "req-33333333333333333333333333333333")
        assert arrived.returncode == 0, arrived.stderr
        new_id = json.loads(arrived.stdout)["approval_id"]
        os.write(fd, b"r\n")
        until(b"rejected")
        assert process.wait(timeout=5) == 0
    original_view = json.loads(instance.cli("approvals", "show", original).stdout)
    arrived_view = json.loads(instance.cli("approvals", "show", new_id).stdout)
    assert original_view["status"] == "rejected"
    assert arrived_view["status"] == "pending"
    assert approval_count(instance) == 2 and instance.policy.read_text() == BASE


def test_terminal_launch_carries_reviewed_workspace_into_existing_owner(instance, tmp_path):
    path = project(tmp_path / "project", requirements=REQUIREMENTS)
    workspace = tmp_path / "deliberately-selected-workspace"
    workspace.mkdir()
    bindings = tmp_path / "private.toml"
    bindings.write_text('schema="safeyolo.project-bindings/v1"\n[values]\n'
                        f'checkout={json.dumps(str(workspace))}\n')
    with terminal(instance, ["agent", "launch", str(path.parent.parent), "--agent", "worker=alice",
                             "--bindings", str(bindings)]) as (process, fd, until):
        until(b"Project decision")
        os.write(fd, b"a\n")
        output = until(b"agent has no harness setup")
        # The real launch owner has no installed harness assets in this fixture.
        # It must reach that owner using the reviewed binding, rather than fail
        # its workspace comparison against the source/discovery directory.
        assert b"different workspace" not in output
        assert b"agent has no harness setup" in output
        assert process.wait(timeout=5) == 1
    assert tomllib.loads(instance.policy.read_text())["agents"]["alice"]["folder"] == str(workspace)


def test_scripted_launch_validates_explicit_authentication_in_existing_owner(instance, tmp_path):
    path = project(tmp_path / "project", requirements=REQUIREMENTS)
    outcome = launch(instance, path, *selections(tmp_path, path), "--auth", "host-vault",
                     "--decision", "approve", code=2)
    assert outcome["adopted"] is True and outcome["effective"] == "active"
    assert outcome["workflow_status"] == "startup_failed"
    assert "authentication differs" in outcome["runtime"]["error"]
    assert tomllib.loads(instance.policy.read_text())["agents"]["alice"].get("authentication") is None


@pytest.mark.parametrize("fault", ["coord_start", "room", "brief"])
def test_coord_failure_retains_completed_effects_and_recovers_in_same_instance(instance, tmp_path, _binary_cache, fault):
    from tests.proxy_contracts.test_native_project_cli import manifest
    from tests.proxy_contracts.test_project_lifecycle import setup_existing

    setup_existing(instance, tmp_path)
    directory = tmp_path / "project"
    directory.mkdir()
    (directory / "access.toml").write_text('[agents.worker]\nmemory_mb=2048\n')
    (directory / "first.md").write_text("First context.")
    (directory / "second.md").write_text("Second context.")
    path = manifest(directory, definition("access", "policy", "access.toml")
                    + definition("first", "brief", "first.md")
                    + definition("second", "brief", "second.md"))
    reviewed = launch(instance, path, "--agent", "worker=alice", "--room", "first=first-room",
                      "--room", "second=second-room", "--review-only")
    adopted = instance.cli("project", "adopt", reviewed["approval_id"])
    assert adopted.returncode == 0, (adopted.stdout, adopted.stderr)
    staged = instance.root / "agents/alice/home/.safeyolo-command"
    staged.unlink()
    initialized = instance.cli("coord", "room", "list")
    assert initialized.returncode == 0, initialized.stderr
    instance.environment["SAFEYOLO_NATS_TEST_INSTANCE"] = "1"
    database = instance.root / "data/coord/v0.db"
    blocked = instance.root / "data/coord/nats"
    if fault == "coord_start":
        blocked.write_text("Owned fixture fault: NATS directory cannot be created.\n")
    else:
        # Fail at the real Coord storage boundary, after an earlier room/brief
        # has completed. No production implementation is replaced by the test.
        table, condition = (("rooms", "NEW.name='second-room'") if fault == "room"
                            else ("coord_briefs", "NEW.markdown='Second context.'"))
        with sqlite3.connect(database) as connection:
            connection.execute(f"CREATE TRIGGER owned_fault BEFORE INSERT ON {table} "
                               f"WHEN {condition} BEGIN SELECT RAISE(FAIL, 'owned Coord fault'); END")
    try:
        if fault != "coord_start":
            started = instance.cli("coord", "start", "--binary", str(_binary_cache))
            assert started.returncode == 0, started.stderr
        failed = instance.cli("agent", "launch", "--operation-id", reviewed["operation_id"])
        assert failed.returncode == 2, (failed.stdout, failed.stderr)
        outcome = json.loads(failed.stdout)
        runtime = outcome["runtime"]
        assert outcome["adopted"] is True and outcome["workflow_status"] == "incomplete"
        assert staged.is_file(), "Agent setup must complete before the Coord failure"
        assert runtime["agents"][0]["preparation"]["state"] == "prepared"
        assert runtime["agents"][0]["agent_id"] == "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        assert runtime["failed_stage"] == "brief" and runtime["error"]
        assert runtime["instance_dir"] == str(instance.root)
        assert str(instance.root) in runtime["next_action"]
        assert "prepare" in runtime["next_action"] and "project" in runtime["next_action"]
        assert len(runtime["rooms"]) == {"coord_start": 0, "room": 1, "brief": 2}[fault]
        assert len(runtime["briefs"]) == (1 if fault == "brief" else 0)
        if fault == "brief":
            assert runtime["briefs"][0]["definition"] == "first"
            assert runtime["briefs"][0]["revision"] == 1
        setup_count = (instance.root / "setup-count").read_bytes()
        staged_time = staged.stat().st_mtime_ns
        approvals = approval_count(instance)
        with terminal(instance, ["agent", "launch", "--operation-id", reviewed["operation_id"]]) as (process, _, until):
            output = until(b"Next:")
            assert b"preparation=prepared" in output and b"Failed stage: brief" in output
            assert str(instance.root).encode() in output
            if fault == "room":
                assert b"Room first-room: created=no" in output
            if fault == "brief":
                assert b"Brief first:" in output and b"revision=1" in output
            assert process.wait(timeout=5) == 2
        if fault == "coord_start":
            blocked.unlink()
            started = instance.cli("coord", "start", "--binary", str(_binary_cache))
            assert started.returncode == 0, started.stderr
        else:
            with sqlite3.connect(database) as connection:
                connection.execute("DROP TRIGGER owned_fault")
        if fault == "brief":
            changed = instance.cli("coord", "brief", "set", "first-room", "Live operator context.",
                                   "--expected-revision", "1")
            assert changed.returncode == 0, changed.stderr
        # Resume the same adopted deployment through the preparation owner.
        # This recovery check starts neither a guest nor a coding model.
        prepared = instance.cli("project", "prepare", "project")
        assert prepared.returncode == 0, (prepared.stdout, prepared.stderr)
        prepared = json.loads(prepared.stdout)
        assert prepared["status"] == "prepared"
        assert prepared["agents"][0]["preparation"]["reused"] is True
        assert prepared["agents"][0]["agent_id"] == runtime["agents"][0]["agent_id"]
        assert [brief["revision"] for brief in prepared["briefs"]] == ([2, 1] if fault == "brief" else [1, 1])
        assert (instance.root / "setup-count").read_bytes() == setup_count
        assert staged.stat().st_mtime_ns == staged_time and approval_count(instance) == approvals
    finally:
        stopped = instance.cli("coord", "stop")
        assert stopped.returncode == 0, stopped.stderr


def test_multiple_roles_resume_preparation_through_launch_without_repeating_setup(instance, tmp_path):
    from tests.proxy_contracts.test_project_lifecycle import setup_existing

    workspace, script = setup_existing(instance, tmp_path)
    other = tmp_path / "other-setup.sh"
    other.write_bytes(script.read_bytes())
    other.chmod(0o700)
    configured = instance.cli("agent", "configure", "bob", "--workspace", str(workspace),
                              "--launcher", "tmux-window", "--host-script", str(other))
    assert configured.returncode == 0, configured.stderr
    instance.apply(instance.policy.read_text())
    path = project(tmp_path / "project", '[agents.worker]\nmemory_mb=2048\n[agents.writer]\nmemory_mb=2048\n')
    options = ["--agent", "worker=alice", "--agent", "writer=bob"]
    for name in ("alice", "bob"):
        (instance.root / f"agents/{name}/home/.safeyolo-command").unlink()
    other.write_text("#!/bin/sh\nexit 23\n")
    failed = launch(instance, path, *options, "--decision", "approve", code=2)
    assert failed["adopted"] is True and failed["effective"] == "active"
    assert failed["workflow_status"] == "incomplete"
    runtime = failed["runtime"]
    assert runtime["failed_stage"] == "agent preparation" and "23" in runtime["error"]
    assert [entry["name"] for entry in runtime["agents"]] == ["alice", "bob"]
    assert runtime["agents"][0]["preparation"]["state"] == "prepared"
    assert "bob" in failed["next_action"]
    count = approval_count(instance)
    staged = instance.root / "agents/alice/home/.safeyolo-command"
    before = staged.stat().st_mtime_ns
    other.write_bytes(script.read_bytes())
    with terminal(instance, ["agent", "launch", "--operation-id", failed["operation_id"]]) as (process, _, until):
        output = until(b"Next:")
        assert b"Project project: incomplete" in output
        assert b"alice: preparation=prepared" in output and b"bob: preparation=prepared" in output
        assert str(instance.root).encode() in output
        assert b"Project decision" not in output
        assert process.wait(timeout=5) == 2
    assert staged.stat().st_mtime_ns == before
    assert (instance.root / "agents/bob/home/.safeyolo-command").is_file()
    assert approval_count(instance) == count
    assert not list(instance.root.glob("agents/*/current-launch.json"))


def test_factory_launch_retains_room_brief_review_and_explicit_start_boundary(tmp_path, _binary_cache):
    from tests.proxy_contracts.test_native_factory_cli import prepared, roles
    from tests.proxy_contracts.test_native_project_cli import manifest

    with prepared(tmp_path, _binary_cache, source_fixture=True, link_binaries=True,
                  guest_binaries=("safeyolo-coord",)) as (instance, _):
        assert not (instance.root / "assets/guest/safeyolo-guest").exists()
        paused = tmp_path / "paused.json"
        paused.write_text('{"mode":"on_demand","paused":true}')
        names = ("fixture-relay", "fixture-forge", "fixture-lens")
        for name in names:
            configured = instance.cli("agent", "lifecycle", "configure", name, str(paused))
            assert configured.returncode == 0, configured.stderr
        instance.apply(instance.policy.read_text())
        sent = instance.cli("factory", "send", "fixture", "Retain pending direction.")
        assert sent.returncode == 0, sent.stderr
        directory = tmp_path / "project"
        directory.mkdir()
        for name in ("factory.toml", "role.md"):
            (directory / name).write_bytes((tmp_path / "contract" / name).read_bytes())
        (directory / "brief.md").write_text("Committed standing context.\n")
        path = manifest(directory, definition("workers", "factory", "factory.toml")
                        + definition("context", "brief", "brief.md"))
        options = ["--room", "fixture-work=deployment-work", "--room", "context=deployment-work"]
        for name in names:
            options += ["--agent", f"{name}={name}"]
        before = roles(instance)
        reviewed = launch(instance, path, *options, "--review-only")
        assert reviewed["runtime"] == "unchecked" and roles(instance) == before
        assert reviewed["deployment"]["rooms"]["context"] == "deployment-work"
        operation = reviewed["operation_id"]
        retarget = instance.cli("agent", "launch", "--operation-id", operation,
                                "--room", "context=other-room", "--review-only")
        assert retarget.returncode == 2, (retarget.stdout, retarget.stderr)
        assert json.loads(retarget.stdout)["workflow_status"] == "selection_changed"
        activated = instance.cli("agent", "launch", "--operation-id", operation, "--decision", "approve", timeout=60)
        assert activated.returncode == 2, (activated.stdout, activated.stderr)
        activated = json.loads(activated.stdout)
        assert activated["adopted"] is True and activated["workflow_status"] == "incomplete"
        runtime = activated["runtime"]
        assert runtime["failed_stage"] == "factory start"
        assert "confirm-fresh-identity" in runtime["error"]
        assert runtime["factories"][0]["prepared"] is True
        assert runtime["factories"][0]["room"] == "deployment-work"
        assert runtime["briefs"][0]["revision"] == 1
        count = approval_count(instance)
        changed = instance.cli("coord", "brief", "set", "deployment-work", "Later live operator direction.",
                               "--expected-revision", "1")
        assert changed.returncode == 0, changed.stderr
        resumed = instance.cli("agent", "launch", "--operation-id", operation,
                               "--confirm-fresh-identity", timeout=60)
        assert resumed.returncode == 2, (resumed.stdout, resumed.stderr)
        resumed = json.loads(resumed.stdout)
        assert resumed["runtime"]["briefs"][0]["revision"] == 2
        assert resumed["runtime"]["failed_stage"] == "factory start"
        assert "confirm-fresh-identity" not in resumed["runtime"]["error"]
        assert resumed["deployment"] == activated["deployment"]
        live = instance.cli("coord", "brief", "show", "deployment-work")
        assert json.loads(live.stdout)["markdown"] == "Later live operator direction."
        assert roles(instance) == before and approval_count(instance) == count
        assert not list(instance.root.glob("agents/*/current-launch.json"))


def test_installed_launch(tmp_path):
    """Choose, approve and repeat two agents on installed Linux/gVisor or macOS/VZ."""
    assets = os.environ.get("SAFEYOLO_PROJECT_LAUNCH_PLATFORM_ASSETS")
    if not assets:
        pytest.skip("requires a disposable installed host and prepared guest inputs")
    from tests.blackbox.execution_receipt import save
    from tests.proxy_contracts.test_native_policy_cli import native_instance

    report = {"steps": []}
    observation = tmp_path / "installed-launch.json"
    with native_instance(tmp_path, source=BASE, agent_api=True,
                         platform_assets=Path(assets)) as installed:
        workspace = tmp_path / "project"
        workspace.mkdir()
        script = installed.root / "assets/contrib/mise-shell-host-setup.sh"
        for name in ("alice", "bob"):
            configured = installed.cli("agent", "configure", name, "--workspace", str(workspace),
                                       "--launcher", "tmux-window", "--host-script", str(script))
            assert configured.returncode == 0, (configured.stdout, configured.stderr)
        installed.apply(installed.policy.read_text())
        path = project(workspace, '[agents.worker]\n[agents.writer]\nmemory_mb=512\n',
                       requirements=REQUIREMENTS)
        # A local value overrides the permitted memory default. Fixed source
        # requirements, existing authority and both selected identities remain.
        options = ["--agent", "writer=bob", "--set", "memory=768"]
        report["instance_dir"] = str(installed.root)
        report["manifest"] = str(path)
        report["cli_version"] = subprocess.check_output(
            [str(installed.root / "bin/safeyolo"), "--version"], text=True).strip()
        save(observation, report)
        try:
            with terminal(installed, ["agent", "launch", *options], cwd=workspace) as (process, fd, until):
                until(b"local value")
                os.write(fd, b"\n")
                until(b"Agent number")
                os.write(fd, b"1\n")
                review = until(b"Project decision")
                report["review"] = review.decode(errors="replace")
                save(observation, report)
                assert b"inherited.test" in review and b"selected/repository" in review
                assert b"768" in review and b"local" in review
                os.write(fd, b"a\n")
                output = until(b"Project project: ready", timeout=120)
                report["terminal_result"] = output.decode(errors="replace")
                save(observation, report)
                assert process.wait(timeout=10) == 0
            count = approval_count(installed)
            ready = installed.cli("agent", "launch", "--project", str(path), timeout=120)
            report["steps"].append({"command": "repeat launch after first startup", "exit": ready.returncode,
                                    "stdout": ready.stdout, "stderr": ready.stderr})
            save(observation, report)
            assert ready.returncode == 0, (ready.stdout, ready.stderr)
            first = json.loads(ready.stdout)
            assert first["workflow_status"] == "ready" and first["adopted"] is True
            agents = first["runtime"]["agents"]
            assert {agent["name"] for agent in agents} == {"alice", "bob"}
            assert all(agent["readiness"]["ready"] for agent in agents)
            identities = {agent["name"]: (agent["agent_id"], agent["runtime"]["run_id"],
                                           agent["runtime"]["launch_id"]) for agent in agents}
            assert approval_count(installed) == count
            (workspace / "application.py").write_text("print('ordinary source edit')\n")
            repeated = launch(installed, path)
            report["repeat"] = repeated
            save(observation, report)
            assert repeated["workflow_status"] == "ready"
            assert repeated["candidate"]["candidate_id"] == first["candidate"]["candidate_id"]
            assert identities == {agent["name"]: (agent["agent_id"], agent["runtime"]["run_id"],
                                                  agent["runtime"]["launch_id"])
                                  for agent in repeated["runtime"]["agents"]}
            assert all(agent["readiness"]["ready"] for agent in repeated["runtime"]["agents"])
            assert approval_count(installed) == count
            report["passed"] = True
        finally:
            report["cleanup"] = []
            for name in ("alice", "bob"):
                stopped = installed.cli("agent", "stop", name, timeout=60)
                report["cleanup"].append({"agent": name, "exit": stopped.returncode,
                                           "stdout": stopped.stdout, "stderr": stopped.stderr})
                save(observation, report)
            assert all(item["exit"] == 0 for item in report["cleanup"]), report["cleanup"]


def test_installed_factory_launch(tmp_path):
    """Activate a stopped, prepared disposable Factory through project launch."""
    supplied = os.environ.get("SAFEYOLO_FACTORY_ACCEPTANCE_ROOT")
    source = os.environ.get("SAFEYOLO_FACTORY_ACCEPTANCE_SOURCE")
    if not supplied or not source:
        pytest.skip("requires the existing prepared installed Factory root and source")
    import hashlib
    import time
    from types import SimpleNamespace

    from tests.blackbox.execution_receipt import save
    from tests.proxy_contracts.test_native_project_cli import manifest

    root = Path(supplied).resolve()
    source = Path(source).resolve()
    factory = tomllib.loads(source.read_text())
    name = factory["name"]
    agents = {role["agent"] for role in factory["roles"].values()}
    environment = os.environ | {"SAFEYOLO_HOME": str(root), "SAFEYOLO_CONFIG_DIR": str(root),
                                "SAFEYOLO_NATIVE_CONFIG_PATH": str(root / "config.toml"),
                                "PATH": os.pathsep.join((str(root / "bin"), os.defpath))}
    installed = SimpleNamespace(root=root, environment=environment)
    report = {"instance_dir": str(root), "factory_source": str(source), "steps": []}
    observation = tmp_path / "installed-factory-launch.json"
    save(observation, report)

    def command(*words):
        started = time.monotonic()
        result = subprocess.run([str(root / "bin/safeyolo"), "--instance-dir", str(root),
                                 "--json", *words], env=environment, capture_output=True,
                                text=True, timeout=180)
        report["steps"].append({"command": list(words), "exit": result.returncode,
                                "seconds": time.monotonic() - started,
                                "stdout": result.stdout, "stderr": result.stderr})
        save(observation, report)
        return result

    def role_runtimes(diagnosis):
        return {entry["agent"]: entry.get("observation", {}).get("runtime", entry.get("runtime"))
                for entry in diagnosis["checks"] if entry["component"] == "role"}

    # This explicit fixture is owned by the caller. Refuse an active or unknown
    # role before exercising startup or the test's normal stop control.
    before = json.loads(command("factory", "doctor", name).stdout)
    runtimes = role_runtimes(before)
    assert set(runtimes) == agents
    assert all(runtime["runtime_state"] in ("stopped", "missing") for runtime in runtimes.values()), before
    policy = tomllib.loads((root / "policy.toml").read_text())
    identities = {agent: policy["agents"][agent]["agent_id"] for agent in agents}
    workspace = tmp_path / "integrated-factory"
    workspace.mkdir()
    assert workspace.name not in policy.get("project_bindings", {}), "inspect the original deployment before retrying"
    bindings = tmp_path / "private.toml"
    bindings.write_text('schema="safeyolo.project-bindings/v1"\n[sources]\n'
                        + f'fixture={json.dumps(str(source.parent))}\n')
    pins = "[pins]\n" + "".join(
        json.dumps("fixture:" + contract) + "="
        + json.dumps(hashlib.sha256((source.parent / contract).read_bytes()).hexdigest()) + "\n"
        for contract in sorted({role["contract"] for role in factory["roles"].values()}))
    path = manifest(workspace, definition("workers", "factory", source.name, source="fixture",
                                        pin=hashlib.sha256(source.read_bytes()).hexdigest()) + pins)
    options = ["--project", str(path), "--bindings", str(bindings)]
    for agent in sorted(agents):
        options += ["--agent", f"{agent}={agent}"]
    source_check = command("project", "check", str(path), "--bindings", str(bindings))
    assert source_check.returncode == 0, (source_check.stdout, source_check.stderr)
    assert json.loads(source_check.stdout)["status"] == "resolved"
    try:
        started = time.monotonic()
        with terminal(installed, ["agent", "launch", *options, "--confirm-fresh-identity"],
                      cwd=workspace) as (process, fd, until):
            review = until(b"Project decision")
            report["terminal_review"] = review.decode(errors="replace")
            save(observation, report)
            assert str(root).encode() in review
            assert all(agent.encode() in review for agent in agents)
            os.write(fd, b"a\n")
            output = until(b"Project integrated-factory: ready", timeout=180)
            report["terminal_result"] = output.decode(errors="replace")
            report["terminal_seconds"] = time.monotonic() - started
            save(observation, report)
            assert process.wait(timeout=10) == 0
        doctor = command("factory", "doctor", name)
        assert doctor.returncode == 0, (doctor.stdout, doctor.stderr)
        observed = json.loads(doctor.stdout)
        assert observed["status"] == "ready"
        running = role_runtimes(observed)
        assert set(running) == agents
        assert all(runtime["agent_state"] == "running" for runtime in running.values())
        assert all(runtime["runtime_state"] == "running" for runtime in running.values())
        selected = command("project", "show", workspace.name)
        assert selected.returncode == 0, (selected.stdout, selected.stderr)
        selected = json.loads(selected.stdout)
        assert selected["status"] == "approved" and selected["control_status"] == "retained"
        assert selected["observed_policy_state"]["saved_matches_active"] is True
        assert selected["observed_policy_state"]["recorded_result_is_current"] is True
        assert {entry["name"]: entry["agent_id"] for entry in selected["agent_bindings"].values()} == identities
    finally:
        stopped = command("factory", "stop", name)
        after = json.loads(command("factory", "doctor", name).stdout)
        report["cleanup"] = role_runtimes(after)
        save(observation, report)
        assert stopped.returncode == 0, (stopped.stdout, stopped.stderr)
        assert set(report["cleanup"]) == agents
        assert all(runtime["runtime_state"] == "stopped" for runtime in report["cleanup"].values()), after
    report["passed"] = True
    save(observation, report)
