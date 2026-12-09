"""Deployment updates and retirement through real native policy/lifecycle owners.

These matching-binary CLI and terminal checks do not compile Rust or substitute
for the separately selected installed guest witness.
"""
from __future__ import annotations

import json
import os
import re
import tomllib
import uuid

from tests.proxy_contracts import test_project_adoption as adoption
from tests.proxy_contracts.test_native_coord_operator import terminal
from tests.proxy_contracts.test_project_adoption import project
from tests.proxy_contracts.test_project_lifecycle import setup_existing

instance = adoption.instance


def command(instance, *words, code=0):
    result = instance.cli("project", *words)
    assert result.returncode == code, (result.stdout, result.stderr)
    return json.loads(result.stdout)


def review(instance, path, name, agent="alice"):
    return command(instance, "review", str(path), "--name", name, "--agent", f"worker={agent}",
                   "--operation-id", f"req-{uuid.uuid4().hex}")


def adopt(instance, view):
    return command(instance, "adopt", view["approval_id"])


def test_status_distinguishes_two_worktrees_code_control_and_unavailable_source(instance, tmp_path):
    setup_existing(instance, tmp_path)
    first = project(tmp_path / "first", '[agents.worker]\nmemory_mb=1024\n')
    second = project(tmp_path / "second", '[agents.worker]\nmemory_mb=2048\n')
    adopt(instance, review(instance, first, "first"))
    adopt(instance, review(instance, second, "second", "bob"))
    observed = command(instance, "status", "first")
    identity = observed["adopted"]["definition_id"]
    assert observed["declared"]["definition_drift"] is False
    assert observed["agents"][0]["agent_id"] == "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    assert observed["agents"][0]["binding_state"] == "current"
    (first.parent.parent / "application.py").write_text("print('an ordinary code edit')\n")
    assert command(instance, "status", "first")["adopted"]["definition_id"] == identity
    assert command(instance, "status", "first")["declared"]["definition_drift"] is False
    (first.parent.parent / "access.toml").write_text('[agents.worker]\nmemory_mb=3072\n')
    assert command(instance, "status", "first")["declared"]["definition_drift"] is True
    assert command(instance, "status", "second")["declared"]["definition_drift"] is False
    assert tomllib.loads(instance.policy.read_text())["agents"]["alice"]["memory_mb"] == 1024
    first.unlink()
    unavailable = command(instance, "status", "first")["declared"]
    assert unavailable["state"] == "unavailable" and unavailable["definition_drift"] is None
    assert unavailable["findings"]


def test_review_does_not_infer_an_existing_binding_from_a_copied_directory_name(instance, tmp_path):
    first = project(tmp_path / "first")
    adopt(instance, review(instance, first, "copied"))
    copy = project(tmp_path / "copied", '[hosts]\n"changed.test"={egress="allow"}\n')
    before = instance.policy.read_bytes()
    refused = instance.cli("project", "review", str(copy), "--agent", "worker=alice")
    assert refused.returncode != 0 and "another source" in refused.stderr
    assert instance.policy.read_bytes() == before
    adopt(instance, review(instance, copy, "separate", "bob"))
    assert set(tomllib.loads(instance.policy.read_text())["project_bindings"]) == {"copied", "separate"}


def test_deliberate_update_removes_only_its_contributions_and_preserves_manual_changes(instance, tmp_path):
    path = project(tmp_path / "project", '[agents.worker]\nmemory_mb=1024\n[hosts]\n"old.test"={egress="allow"}\n')
    first = review(instance, path, "selected")
    adopt(instance, first)
    current = instance.policy.read_text() + '\n[agents.bob.hosts]\n"manual.test"={egress="allow"}\n'
    instance.apply(current)
    (path.parent.parent / "access.toml").write_text('[agents.worker]\nmemory_mb=2048\n[hosts]\n"new.test"={egress="allow"}\n')
    assert "old.test" in instance.policy.read_text() and "new.test" not in instance.policy.read_text()
    proposed = review(instance, path, "selected")
    assert proposed["status"] == "pending"
    assert instance.policy.read_text() == current
    adopt(instance, proposed)
    actual = tomllib.loads(instance.policy.read_text())
    assert actual["agents"]["alice"]["memory_mb"] == 2048
    assert "old.test" not in actual["agents"]["alice"]["hosts"]
    assert actual["agents"]["alice"]["hosts"]["new.test"]["egress"] == "allow"
    assert actual["agents"]["alice"]["hosts"]["inherited.test"]["egress"] == "allow"
    assert actual["agents"]["bob"]["hosts"]["manual.test"]["egress"] == "allow"
    # A prior definition is only a fresh proposal under current authority.
    rollback = command(instance, "rollback", "selected", first["approval_id"])
    assert rollback["status"] == "pending"
    assert tomllib.loads(instance.policy.read_text())["agents"]["alice"]["memory_mb"] == 2048
    adopt(instance, rollback)
    restored = tomllib.loads(instance.policy.read_text())
    assert restored["agents"]["alice"]["memory_mb"] == 1024
    assert "new.test" not in restored["agents"]["alice"]["hosts"]
    assert restored["agents"]["bob"]["hosts"]["manual.test"]["egress"] == "allow"


def test_concurrent_owner_change_is_visible_and_cannot_be_silently_overwritten(instance, tmp_path):
    path = project(tmp_path / "project", '[agents.worker]\nmemory_mb=1024\n')
    adopt(instance, review(instance, path, "selected"))
    instance.apply(instance.policy.read_text().replace("memory_mb=1024", "memory_mb=2048").replace("memory_mb = 1024", "memory_mb = 2048"))
    status = command(instance, "status", "selected")
    assert status["binding_drift"]["paths"] == [["agents", "alice", "memory_mb"]]
    assert status["agents"][0]["binding_state"] == "drift"
    (path.parent.parent / "access.toml").write_text('[agents.worker]\nmemory_mb=3072\n')
    before = instance.policy.read_bytes()
    refused = instance.cli("project", "review", str(path), "--name", "selected", "--agent", "worker=alice")
    assert refused.returncode != 0 and "another owner" in refused.stderr
    assert instance.policy.read_bytes() == before


def test_retirement_keeps_shared_and_referenced_state_and_recovers_original_operation(instance, tmp_path):
    first = project(tmp_path / "first", '[hosts]\n"shared.test"={egress="allow"}\n"first.test"={egress="allow"}\n')
    second = project(tmp_path / "second", '[hosts]\n"shared.test"={egress="allow"}\n')
    adopt(instance, review(instance, first, "first"))
    adopt(instance, review(instance, second, "second"))
    current = instance.policy.read_text()
    proposed = instance.cli("project", "retire", "first")
    assert proposed.returncode == 0, (proposed.stdout, proposed.stderr)
    original = re.search(r"req-[a-f0-9]{32}", proposed.stderr).group()
    proposed = json.loads(proposed.stdout)
    assert proposed["assessment"]["project_action"] == "retire"
    assert proposed["assessment"]["shared_consumers"][0]["deployment"] == "second"
    assert proposed["assessment"]["retention"]["workspace_data"] == "retained"
    assert instance.policy.read_text() == current
    reached = adopt(instance, proposed)
    assert reached["result"]["status"] == "active"
    actual = tomllib.loads(instance.policy.read_text())
    assert set(actual["project_bindings"]) == {"second"}
    assert "first.test" not in actual["agents"]["alice"]["hosts"]
    assert actual["agents"]["alice"]["hosts"]["shared.test"]["egress"] == "allow"
    assert actual["agents"]["alice"]["agent_id"] == "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    count = adoption.approval_count(instance)
    recovered = command(instance, "retire", "first", "--operation-id", original)
    assert recovered["approval_id"] == proposed["approval_id"]
    assert recovered["status"] == "approved" and adoption.approval_count(instance) == count
    assert command(instance, "status", "second")["declared"]["definition_drift"] is False


def test_retirement_decision_rejects_a_stale_base(instance, tmp_path):
    path = project(tmp_path / "project")
    adopt(instance, review(instance, path, "selected"))
    proposed = command(instance, "retire", "selected")
    current = instance.policy.read_text() + "\n# intervening owner change\n"
    instance.apply(current)
    outcome = command(instance, "adopt", proposed["approval_id"], code=2)
    assert outcome["status"] == "stale"
    assert instance.policy.read_text() == current
    assert "selected" in tomllib.loads(current)["project_bindings"]


def test_terminal_retirement_carries_context_and_can_defer_then_decline(instance, tmp_path):
    path = project(tmp_path / "project")
    adopt(instance, review(instance, path, "selected"))
    before = instance.policy.read_bytes()
    with terminal(instance, ["project", "retire", "selected"]) as (process, fd, until):
        output = until(b"Project decision")
        assert b"Deployment: selected" in output and str(instance.root).encode() in output
        assert b"retained" in output and b"workspace" in output
        original = re.search(rb"req-[a-f0-9]{32}", output).group().decode()
        os.write(fd, b"d\n")
        until(b"Status: pending")
        assert process.wait(timeout=5) == 0
    assert instance.policy.read_bytes() == before
    with terminal(instance, ["project", "retire", "selected", "--operation-id", original]) as (process, fd, until):
        until(b"Project decision")
        os.write(fd, b"r\n")
        until(b"Status: rejected")
        assert process.wait(timeout=5) == 0
    assert instance.policy.read_bytes() == before


def test_live_list_refresh_stays_distinct_from_a_definition_or_authority_change(instance, tmp_path):
    host_list = instance.root / "domains.txt"
    host_list.write_text("old-list.test\n")
    instance.apply(adoption.BASE + '\n[lists]\nselected=' + json.dumps(str(host_list))
                   + '\n[agents.alice.hosts."$selected"]\negress="deny"\n')
    path = project(tmp_path / "project")
    adopt(instance, review(instance, path, "selected"))
    definition = command(instance, "status", "selected")["adopted"]["definition_id"]
    host_list.write_text("new-list.test\n")
    observed = command(instance, "status", "selected")
    assert observed["live_policy"]["effective_lists"]["selected"] == ["old-list.test"]
    assert observed["live_policy"]["list_files"]["selected"]["status"] == "saved_differs"
    instance.apply(instance.policy.read_text())
    observed = command(instance, "status", "selected")
    assert observed["live_policy"]["effective_lists"]["selected"] == ["new-list.test"]
    assert observed["declared"]["definition_drift"] is False
    assert observed["adopted"]["definition_id"] == definition
