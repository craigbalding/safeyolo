"""Deployment updates and retirement through real native policy/lifecycle owners.

These matching-binary CLI and terminal checks do not compile Rust or substitute
for the separately selected installed guest witness.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import tomllib
import uuid
from pathlib import Path

import pytest
import tomlkit

from tests.proxy_contracts import test_native_policy_feeds as feeds
from tests.proxy_contracts import test_project_adoption as adoption
from tests.proxy_contracts.test_native_coord_operator import terminal, wait_terminal_exit
from tests.proxy_contracts.test_project_adoption import project
from tests.proxy_contracts.test_project_lifecycle import setup_existing

instance = adoption.instance
feed_origin = feeds.feed_origin
feed_instance = feeds.feed_instance
feed_binaries = feeds.feed_binaries


@pytest.fixture
def git_metadata():
    # Keep both worktrees on disk. Only this empty fixture's small Git object
    # directory needs native filesystem semantics on shared-filesystem hosts.
    with tempfile.TemporaryDirectory(prefix="sy-project-git-") as directory:
        yield Path(directory) / "repository.git"


def command(instance, *words, code=0):
    result = instance.cli("project", *words)
    assert result.returncode == code, (result.stdout, result.stderr)
    return json.loads(result.stdout)


def review(instance, path, name, agent="alice"):
    return command(instance, "review", str(path), "--name", name, "--agent", f"worker={agent}",
                   "--operation-id", f"req-{uuid.uuid4().hex}")


def adopt(instance, view):
    return command(instance, "adopt", view["approval_id"])


@pytest.mark.parametrize("preexisting", [False, True])
def test_room_origin_survives_updates_and_retirement_keeps_live_context(tmp_path, _binary_cache, preexisting):
    from tests.proxy_contracts.test_native_factory_cli import prepared
    from tests.proxy_contracts.test_native_project_cli import definition, manifest

    with prepared(tmp_path, _binary_cache, source_fixture=True, link_binaries=True,
                  guest_binaries=("safeyolo-coord",)) as (instance, _):
        assert not (instance.root / "assets/guest/safeyolo-guest").exists()
        instance.apply(instance.policy.read_text())
        directory = tmp_path / "project"
        directory.mkdir()
        (directory / "brief.md").write_text("Committed standing context.\n")
        path = manifest(directory, definition("context", "brief", "brief.md"))
        room = "fixture-work" if preexisting else "project-created"

        def adopt_current():
            proposed = instance.cli("project", "review", str(path), "--name", "selected",
                                    "--agent", "worker=fixture-forge", "--room", f"context={room}",
                                    "--operation-id", f"req-{uuid.uuid4().hex}")
            assert proposed.returncode == 0, proposed.stderr
            adopt(instance, json.loads(proposed.stdout))

        adopt_current()
        assert command(instance, "prepare", "selected")["status"] == "prepared"
        first = command(instance, "status", "selected")
        deployment = first["adopted"]["deployment_id"]
        origin = first["briefs"][0]["provenance"]["origin"]
        assert origin["ownership"] == ("referenced" if preexisting else "created")
        changed = instance.cli("coord", "brief", "set", room, "Current live direction.", "--expected-revision", "1")
        assert changed.returncode == 0, changed.stderr
        live = command(instance, "status", "selected")
        assert live["declared"]["definition_drift"] is False
        assert live["briefs"][0]["brief"]["revision"] == 2
        (directory / "brief.md").write_text("A deliberate new definition.\n")
        adopt_current()
        command(instance, "prepare", "selected")
        updated = command(instance, "status", "selected")
        assert updated["adopted"]["deployment_id"] == deployment
        assert updated["briefs"][0]["provenance"]["origin"] == origin
        assert updated["briefs"][0]["brief"]["revision"] == 2
        adopt(instance, command(instance, "retire", "selected"))
        retained = instance.cli("coord", "brief", "show", room)
        assert retained.returncode == 0, retained.stderr
        assert json.loads(retained.stdout)["markdown"] == "Current live direction."
        adopt_current()
        command(instance, "prepare", "selected")
        replacement = command(instance, "status", "selected")
        assert replacement["adopted"]["deployment_id"] != deployment
        assert replacement["briefs"][0]["provenance"]["origin"]["ownership"] == "referenced"


def test_status_distinguishes_two_worktrees_code_control_and_unavailable_source(instance, tmp_path, git_metadata):
    setup_existing(instance, tmp_path)
    repository = tmp_path / "repository"
    for words in [
        ["init", "--initial-branch=main", "--separate-git-dir", str(git_metadata), str(repository)],
        ["-C", str(repository), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "--allow-empty", "-m", "Fixture"],
        ["-C", str(repository), "worktree", "add", "-b", "first", str(tmp_path / "first")],
        ["-C", str(repository), "worktree", "add", "-b", "second", str(tmp_path / "second")],
    ]:
        subprocess.run(["git", *words], capture_output=True, check=True)
    first = project(tmp_path / "first", '[agents.worker]\nmemory_mb=1024\n')
    second = project(tmp_path / "second", '[agents.worker]\nmemory_mb=2048\n')
    adopt(instance, review(instance, first, "first"))
    adopt(instance, review(instance, second, "second", "bob"))
    observed = command(instance, "status", "first")
    identity = observed["adopted"]["definition_id"]
    assert observed["declared"]["definition_drift"] is False
    assert observed["agents"][0]["agent_id"] == "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    assert observed["agents"][0]["binding_state"] == "current"
    assert observed["agents"][0]["pending_restart"] is None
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
    source = tomlkit.parse(instance.policy.read_text())
    source["agents"]["alice"]["memory_mb"] = 2048
    instance.apply(tomlkit.dumps(source))
    status = command(instance, "status", "selected")
    assert status["binding_drift"]["paths"] == [["agents", "alice", "memory_mb"]]
    assert status["agents"][0]["binding_state"] == "drift"
    (path.parent.parent / "access.toml").write_text('[agents.worker]\nmemory_mb=3072\n')
    before = instance.policy.read_bytes()
    refused = instance.cli("project", "review", str(path), "--name", "selected", "--agent", "worker=alice")
    assert refused.returncode != 0 and "another owner" in refused.stderr
    assert instance.policy.read_bytes() == before


@pytest.mark.parametrize("peer_change", ["missing", "replaced"])
def test_stale_peer_does_not_block_status_update_or_scoped_retirement(instance, tmp_path, peer_change):
    first = project(tmp_path / "first", '[hosts]\n"shared.test"={egress="allow"}\n"first.test"={egress="allow"}\n')
    second = project(tmp_path / "second", '[hosts]\n"shared.test"={egress="allow"}\n')

    def instance_review(path, name, agent):
        return command(instance, "review", str(path), "--name", name, "--agent", f"worker={agent}",
                       "--scope", "instance", "--operation-id", f"req-{uuid.uuid4().hex}")

    adopt(instance, instance_review(first, "first", "alice"))
    adopt(instance, instance_review(second, "second", "bob"))
    source = tomlkit.parse(instance.policy.read_text())
    if peer_change == "missing":
        del source["agents"]["bob"]
    else:
        source["agents"]["bob"]["agent_id"] = "ag-cccccccccccccccccccccccccccccccc"
    instance.apply(tomlkit.dumps(source))
    observed = command(instance, "status", "first")
    consumer = next(item for item in observed["shared_consumers"] if item["deployment"] == "second")
    assert consumer["binding_state"] == "stale"
    assert consumer["stale_agents"] == [{"name": "bob", "adopted_agent_id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                                         "current_agent_id": None if peer_change == "missing" else "ag-cccccccccccccccccccccccccccccccc"}]
    assert ["hosts", "shared.test", "egress"] in consumer["paths"]
    (first.parent.parent / "access.toml").write_text(
        '[hosts]\n"shared.test"={egress="allow"}\n"updated.test"={egress="allow"}\n')
    adopt(instance, instance_review(first, "first", "alice"))
    assert command(instance, "status", "first")["declared"]["definition_drift"] is False
    adopt(instance, command(instance, "retire", "first"))
    actual = tomllib.loads(instance.policy.read_text())
    assert set(actual["project_bindings"]) == {"second"}
    assert actual["hosts"]["shared.test"]["egress"] == "allow"
    assert "first.test" not in actual["hosts"] and "updated.test" not in actual["hosts"]
    assert ("bob" in actual["agents"]) == (peer_change != "missing")
    if peer_change == "replaced":
        assert actual["agents"]["bob"]["agent_id"] == "ag-cccccccccccccccccccccccccccccccc"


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


@pytest.mark.parametrize("host_count", [1, 120], ids=["small-review", "large-review"])
def test_terminal_retirement_carries_context_and_can_defer_then_decline(instance, tmp_path, host_count):
    # A large assessment leaves unread output after the status marker.
    source = '[hosts]\n' + ''.join(f'"host-{index}.test"={{egress="allow"}}\n' for index in range(host_count))
    path = project(tmp_path / "project", source)
    adopt(instance, review(instance, path, "selected"))
    before = instance.policy.read_bytes()
    with terminal(instance, ["project", "retire", "selected"]) as (process, fd, until):
        output = until(b"Project decision")
        assert b"Deployment: selected" in output and str(instance.root).encode() in output
        assert b"retained" in output and b"workspace" in output
        original = re.search(rb"req-[a-f0-9]{32}", output).group().decode()
        os.write(fd, b"d\n")
        until(b"Status: pending")
        assert wait_terminal_exit(process, fd, bytearray(), timeout=5) == 0
    assert instance.policy.read_bytes() == before
    with terminal(instance, ["project", "retire", "selected", "--operation-id", original]) as (process, fd, until):
        until(b"Project decision")
        os.write(fd, b"r\n")
        until(b"Status: rejected")
        assert wait_terminal_exit(process, fd, bytearray(), timeout=5) == 0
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


def test_retiring_one_project_preserves_the_peer_and_shared_service_operations(tmp_path):
    from tests.blackbox.installed_provider import POLICY, SERVICE
    from tests.proxy_contracts.harness import request
    from tests.proxy_contracts.test_gateway_redirect import _origin
    from tests.proxy_contracts.test_native_policy_cli import native_instance

    source = adoption.BASE + POLICY.replace('[hosts."*"]\negress = "deny"\n', '')
    with _origin("127.0.0.1") as origin, native_instance(
        tmp_path, source=source, source_fixture=True, link_binaries=True, guest_assets=False,
        services=True, agent_api=True,
        parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
        service_sources={"proofspot.yaml": SERVICE},
    ) as instance:
        first = project(tmp_path / "first", '[agents.worker.services.proofspot]\ncapability="reader"\n')
        second = project(tmp_path / "second", '[agents.worker.services.proofspot]\ncapability="reader"\n')
        adopt(instance, review(instance, first, "first"))
        adopt(instance, review(instance, second, "second", "bob"))
        current = tomlkit.parse(instance.policy.read_text())
        current["agents"]["bob"]["hosts"] = {"manual.test": {"egress": "allow"}}
        instance.apply(tomlkit.dumps(current))

        def permitted(agent):
            service = instance.agent_api(agent, "/gateway/services")["authorized"]["proofspot"]
            status, _, _ = request(instance.paths[agent], "http://proofspot.safeyolo.internal:8088/api/v1/value",
                                   headers={"Authorization": f"Bearer {service['token']}"})
            assert status == 200
            denied, _, _ = request(instance.paths[agent], "http://proofspot.safeyolo.internal:8088/outside",
                                   headers={"Authorization": f"Bearer {service['token']}"})
            assert denied == 403

        permitted("alice")
        permitted("bob")
        assert request(instance.paths["alice"], "http://inherited.test/")[0] == 200
        observed = command(instance, "status", "first")
        assert observed["services"]["services"][0]["state"] == "observed"
        assert observed["grants"]["state"] == "observed"
        adopt(instance, command(instance, "retire", "first"))
        permitted("bob")
        assert request(instance.paths["bob"], "http://manual.test/")[0] == 200
        actual = tomllib.loads(instance.policy.read_text())
        assert actual["agents"]["alice"]["agent_id"] == "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        assert set(actual["project_bindings"]) == {"second"}
        assert command(instance, "status", "second")["declared"]["definition_drift"] is False


def test_accepted_maintained_feed_changes_decisions_without_readopting_project(feed_origin, feed_instance, tmp_path):
    feed_origin.feed(feeds.FIRST, '"one"')
    with feed_instance() as instance:
        feeds.successful(instance.configure({"cadence_seconds": 86400}))
        instance.json("start")
        instance.apply(adoption.BASE + '\n[lists]\nbad={feed="test"}\n[agents.alice.hosts."$bad"]\negress="deny"\n')
        path = project(tmp_path / "project", '[hosts]\n"*"={egress="allow",unknown_creds="allow"}\n"$bad"={egress="deny"}\n')
        adopt(instance, review(instance, path, "selected"))
        before = command(instance, "status", "selected")
        approvals = adoption.approval_count(instance)
        assert instance.request("a.test") == 403
        assert instance.request("e.test") == 200
        feed_origin.feed(feeds.SECOND, '"two"')
        instance.json("policy", "feeds", "refresh", "test")
        instance.wait_for("accepted feed changes current decisions", lambda: instance.request("a.test") == 200 and instance.request("e.test") == 403)
        after = command(instance, "status", "selected")
        assert after["declared"]["definition_drift"] is False
        assert after["adopted"]["candidate_id"] == before["adopted"]["candidate_id"]
        assert after["live_policy"]["list_files"]["bad"]["active_snapshot"] != before["live_policy"]["list_files"]["bad"]["active_snapshot"]
        assert adoption.approval_count(instance) == approvals
