"""One reconciliation journey through current owners and optional real guests.

The owners case checks the driver without a runtime or Rust compilation. Select
the installed case explicitly with matching package and prepared platform inputs;
its HTTP observations come from two live sandboxes, not the host listeners.
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import time
import tomllib
import uuid
from pathlib import Path

import pytest
import tomlkit

from tests.blackbox.execution_receipt import save
from tests.blackbox.guest_exec import guest_http_request
from tests.blackbox.installed_lifecycle import running_guest
from tests.blackbox.installed_provider import POLICY, SERVICE
from tests.proxy_contracts import test_native_policy_feeds as feeds
from tests.proxy_contracts import test_project_reconciliation as reconciliation
from tests.proxy_contracts.harness import request
from tests.proxy_contracts.test_native_policy_cli import native_instance
from tests.proxy_contracts.test_native_project_cli import definition
from tests.proxy_contracts.test_project_adoption import BASE, project

feed_origin = feeds.feed_origin
git_metadata = reconciliation.git_metadata


def project_approval_ids(instance):
    # Denied service routes retain gateway challenges in this same database.
    # Compare project approval identities to detect readoption or replacement.
    with sqlite3.connect(instance.root / "data/approvals.sqlite3") as connection:
        return [row[0] for row in connection.execute(
            "SELECT approval_id FROM approvals "
            "WHERE json_extract(record, '$.authority.action.kind')='policy_change' "
            "AND json_extract(record, '$.authority.action.project_action') IN ('adopt', 'retire') "
            "ORDER BY approval_id")]


@pytest.mark.parametrize("with_guests", [False, True], ids=["owners", "installed"])
def test_two_projects_and_worktrees(tmp_path, git_metadata, feed_origin, _binary_cache, with_guests):
    assets = os.environ.get("SAFEYOLO_PROJECT_LAUNCH_PLATFORM_ASSETS")
    if with_guests and not assets:
        pytest.skip("requires a disposable installed host and matching guest/platform inputs")
    report = {"mode": "installed" if with_guests else "owners", "steps": []}
    observation = tmp_path / "reconciliation.json"

    def retain(step, value):
        report["steps"].append({"step": step, "result": value})
        save(observation, report)
        return value

    repository = tmp_path / "repository"
    for words in [
        ["init", "--initial-branch=main", "--separate-git-dir", str(git_metadata), str(repository)],
        ["-C", str(repository), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
         "commit", "--allow-empty", "-m", "Fixture"],
        ["-C", str(repository), "worktree", "add", "-b", "first", str(tmp_path / "first")],
        ["-C", str(repository), "worktree", "add", "-b", "second", str(tmp_path / "second")],
    ]:
        subprocess.run(["git", *words], capture_output=True, check=True)
    control = ('[agents.worker.services.proofspot]\ncapability="reader"\n[hosts]\n'
               '"shared.test"={egress="allow"}\n"first.test"={egress="allow"}\n'
               '"*"={egress="allow",unknown_creds="allow"}\n')
    first = project(tmp_path / "first", control,
                    '[requirements.checkout]\nkind="workspace"\nsubject="worker"\n')
    second = project(tmp_path / "second", control)
    other = project(tmp_path / "other", '[agents.worker.services.proofspot]\ncapability="reader"\n')
    bindings = tmp_path / "local-bindings.toml"
    bindings.write_text('schema="safeyolo.project-bindings/v1"\n[values]\ncheckout='
                        + json.dumps(str(first.parent.parent)) + '\n')
    for path in (first, second, other):
        directory = path.parent.parent
        (directory / "service.yaml").write_text(SERVICE)
        path.write_text(path.read_text() + definition("shared", "service", "service.yaml"))
    for name in ("first", "second"):
        (first.parent.parent / f"{name}.md").write_text(f"{name.capitalize()} context.")
        first.write_text(first.read_text() + definition(name, "brief", f"{name}.md"))

    source = (BASE.replace('launcher="codex"', 'launcher="codex"\nmemory_mb=512')
              .replace('memory_mb=2048', 'memory_mb=512')
              + POLICY.replace('[hosts."*"]\negress = "deny"\n', ''))
    with native_instance(tmp_path, source=source, services=True, agent_api=True,
                         source_fixture=not with_guests, link_binaries=True, guest_assets=with_guests,
                         parent_proxy=feed_origin.address, service_sources={"proofspot.yaml": SERVICE},
                         platform_assets=Path(assets) if with_guests else None) as instance:
        report["instance_dir"] = str(instance.root)
        # Host setup uses ordinary host tools, while guest traffic stays behind
        # the selected product proxy. Only this fixture's feed acquisition uses
        # the owned local parent; no external endpoint is contacted.
        instance.environment["PATH"] += os.pathsep + os.defpath
        instance.environment.update(dict.fromkeys(
            ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"), feed_origin.address))
        instance.environment["SAFEYOLO_NATS_TEST_INSTANCE"] = "project-" + uuid.uuid4().hex
        script = instance.root / "assets/contrib/mise-shell-host-setup.sh"
        for name, workspace in (("alice", first.parent.parent), ("bob", second.parent.parent)):
            configured = instance.cli("agent", "configure", name, "--workspace", str(workspace),
                                      "--launcher", "tmux-window", "--host-script", str(script))
            assert configured.returncode == 0, (configured.stdout, configured.stderr)
        instance.apply(instance.policy.read_text())
        feed_origin.feed(feeds.FIRST, '"one"')
        feeds.successful(feeds.FeedInstance.configure(instance, {"cadence_seconds": 86400,
                                                               "max_age_seconds": 3600}))
        policy = tomlkit.parse(instance.policy.read_text())
        # Exercise the ordinary TOML table produced by the maintained writer;
        # the existing maintained-feed contract covers the inline-table form.
        policy["lists"] = {"bad": {"feed": "test"}}
        policy["agents"]["alice"]["hosts"]["$bad"] = {"egress": "deny"}
        instance.apply(tomlkit.dumps(policy))

        def cli(*words, code=0, timeout=30):
            result = instance.cli(*words, timeout=timeout)
            assert result.returncode == code, (result.stdout, result.stderr)
            return json.loads(result.stdout)

        def project_command(*words, code=0):
            return cli("project", *words, code=code)

        review_operations = {}

        def review(path, name, agent, *options):
            operation = "req-" + uuid.uuid4().hex
            review_operations[name] = operation
            if path == first:
                options = ("--bindings", str(bindings), *options)
            return project_command("review", str(path), "--name", name, "--agent", f"worker={agent}",
                                   "--operation-id", operation, *options)

        def status(name):
            current = project_command("status", name)
            retain("status " + name, {key: current[key] for key in
                                      ("adopted", "declared", "binding_drift", "agents", "briefs")})
            return current

        def http(agent, url, headers=None):
            if with_guests:
                return guest_http_request(str(instance.root / "bin/safeyolo"), agent, "GET", url,
                                          headers=headers, env=instance.environment)["status"]
            return request(instance.paths[agent], url, headers=headers)[0]

        def permitted(agent):
            if with_guests:
                response = guest_http_request(str(instance.root / "bin/safeyolo"), agent, "GET",
                                             "http://_safeyolo.proxy.internal/gateway/services",
                                             env=instance.environment)
                assert response["status"] == 200
                services = json.loads(response["body"])
            else:
                services = instance.agent_api(agent, "/gateway/services")
            token = services["authorized"]["proofspot"]["token"]
            # Keep scoped tokens in memory; retain only observed status codes.
            allowed = http(agent, "http://proofspot.safeyolo.internal:8088/api/v1/value",
                           {"Authorization": f"Bearer {token}"})
            denied = http(agent, "http://proofspot.safeyolo.internal:8088/outside",
                          {"Authorization": f"Bearer {token}"})
            retain("service " + agent, {"allowed": allowed, "outside": denied})
            assert (allowed, denied) == (200, 403)

        try:
            selected = review(first, "first", "alice", "--room", "first=first-room", "--room", "second=second-room")
            selected_operation = review_operations["first"]
            project_command("adopt", selected["approval_id"])
            peer = review(second, "second", "bob")
            project_command("adopt", peer["approval_id"])
            independent = review(other, "other", "bob")
            project_command("adopt", independent["approval_id"])
            assert set(tomllib.loads(instance.policy.read_text())["project_bindings"]) == {"first", "second", "other"}
            cli("coord", "start", "--binary", str(_binary_cache))
            database = instance.root / "data/coord/v0.db"
            with sqlite3.connect(database) as connection:
                connection.execute("CREATE TRIGGER owned_fault BEFORE INSERT ON coord_briefs "
                                   "WHEN NEW.markdown='Second context.' "
                                   "BEGIN SELECT RAISE(FAIL, 'owned reconciliation fault'); END")
            failed = retain("partial preparation", project_command("prepare", "first", code=2))
            assert failed["status"] == "incomplete" and failed["failed_stage"] == "brief"
            assert len(failed["briefs"]) == 1 and len(failed["rooms"]) == 2
            prepared_command = instance.root / "agents/alice/home/.safeyolo-command"
            staged_time = prepared_command.stat().st_mtime_ns
            approvals = retain("initial project approvals", project_approval_ids(instance))
            assert approvals == sorted(item["approval_id"] for item in (selected, peer, independent))
            # Inspect the original adopted review before repairing its owner and
            # resuming the same deployment. Completed setup and rooms are reused.
            assert cli("approvals", "show", selected_operation)["status"] == "approved"
            with sqlite3.connect(database) as connection:
                connection.execute("DROP TRIGGER owned_fault")
            resumed = retain("recovered preparation", project_command("prepare", "first"))
            assert resumed["candidate_id"] == failed["candidate_id"]
            assert resumed["agents"][0]["preparation"]["reused"] is True
            assert prepared_command.stat().st_mtime_ns == staged_time
            assert len(resumed["briefs"]) == 2
            assert retain("project approvals after recovery", project_approval_ids(instance)) == approvals
            project_command("prepare", "second")
            project_command("prepare", "other")

            runtimes = {}
            if with_guests:
                for name in ("alice", "bob"):
                    cli("agent", "start", name, "--sandbox-only", timeout=120)
                    runtimes[name] = running_guest(instance.root, name, cli("agent", "status", name))
                retain("live guest identities", runtimes)
            permitted("alice")
            permitted("bob")
            assert http("alice", "http://inherited.test/") == 200
            baseline = status("first")
            assert baseline["agents"][0]["binding_state"] == "current"
            assert baseline["adopted"]["deployment_id"] != status("second")["adopted"]["deployment_id"]
            candidate = baseline["adopted"]["candidate_id"]
            original_approval = selected["approval_id"]
            marker = first.parent.parent / "application.py"
            marker.write_text("print('ordinary source edit stays usable')\n")
            retained_home = instance.root / "agents/alice/home/retained-context"
            retained_home.write_text("Retain this unrelated home data.\n")
            project_command("prepare", "first")
            unchanged = status("first")
            assert unchanged["declared"]["definition_drift"] is False
            assert unchanged["adopted"]["candidate_id"] == candidate
            assert retain("project approvals after source edit", project_approval_ids(instance)) == approvals
            assert http("alice", "http://inherited.test/") == 200

            original_bindings = bindings.read_text()
            bindings.write_text(original_bindings.replace(str(first.parent.parent), str(other.parent.parent)))
            rebound = project_command("status", "first", "--bindings", str(bindings))
            retain("changed local binding", rebound["declared"])
            assert rebound["declared"]["definition_drift"] is False
            assert rebound["declared"]["binding_drift"] is True
            assert tomllib.loads(instance.policy.read_text())["agents"]["alice"]["folder"] == str(first.parent.parent)
            bindings.write_text(original_bindings)

            manual = tomlkit.parse(instance.policy.read_text())
            manual["agents"]["bob"]["hosts"] = {**manual["agents"]["bob"].get("hosts", {}),
                                                  "manual.test": {"egress": "allow"}}
            instance.apply(tomlkit.dumps(manual))
            (first.parent.parent / "access.toml").write_text(control.replace("first.test", "updated.test"))
            assert status("first")["declared"]["definition_drift"] is True
            assert status("second")["declared"]["definition_drift"] is False
            assert "first.test" in tomllib.loads(instance.policy.read_text())["agents"]["alice"]["hosts"]
            changed = review(first, "first", "alice", "--room", "first=first-room", "--room", "second=second-room")
            assert changed["status"] == "pending"
            assert "updated.test" not in tomllib.loads(instance.policy.read_text())["agents"]["alice"]["hosts"]
            project_command("adopt", changed["approval_id"])
            project_command("prepare", "first")
            updated = status("first")
            assert updated["adopted"]["deployment_id"] == baseline["adopted"]["deployment_id"]
            assert updated["declared"]["definition_drift"] is False
            assert "first.test" not in tomllib.loads(instance.policy.read_text())["agents"]["alice"]["hosts"]
            assert http("alice", "http://updated.test/") == 200
            assert http("bob", "http://manual.test/") == 200

            approvals = project_approval_ids(instance)
            assert http("alice", "http://a.test/") == 403 and http("alice", "http://e.test/") == 200
            snapshot = updated["live_policy"]["list_files"]["bad"]["active_snapshot"]
            feed_origin.feed(feeds.SECOND, '"two"')
            cli("policy", "feeds", "refresh", "test")
            deadline = time.monotonic() + 15
            while http("alice", "http://a.test/") != 200 or http("alice", "http://e.test/") != 403:
                assert time.monotonic() < deadline, "accepted feed did not change live guest decisions"
                time.sleep(0.1)
            refreshed = status("first")
            assert refreshed["adopted"]["candidate_id"] == updated["adopted"]["candidate_id"]
            assert refreshed["declared"]["definition_drift"] is False
            assert refreshed["live_policy"]["list_files"]["bad"]["active_snapshot"] != snapshot
            assert retain("project approvals after feed refresh", project_approval_ids(instance)) == approvals
            retain("maintained feed decisions", {"a.test": 200, "e.test": 403})

            retirement = project_command("retire", "first")
            assert retirement["assessment"]["retention"]["workspace_data"] == "retained"
            project_command("adopt", retirement["approval_id"])
            actual = tomllib.loads(instance.policy.read_text())
            assert set(actual["project_bindings"]) == {"second", "other"}
            assert "updated.test" not in actual["agents"]["alice"]["hosts"]
            assert actual["agents"]["alice"]["hosts"]["inherited.test"]["egress"] == "allow"
            assert actual["agents"]["alice"]["agent_id"] == "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            assert marker.is_file() and retained_home.read_text() == "Retain this unrelated home data.\n"
            assert cli("approvals", "show", original_approval)["status"] == "approved"
            assert cli("coord", "brief", "show", "first-room")["markdown"] == "First context."
            assert (instance.root / "services/proofspot.yaml").read_text() == SERVICE
            permitted("bob")
            assert http("bob", "http://manual.test/") == 200
            assert http("bob", "http://shared.test/") == 200
            assert http("alice", "http://inherited.test/") == 200
            assert status("second")["declared"]["definition_drift"] is False
            assert status("other")["declared"]["definition_drift"] is False
            if with_guests:
                after = {name: running_guest(instance.root, name, cli("agent", "status", name))
                         for name in ("alice", "bob")}
                retain("runtime identities after retirement", after)
                assert after == runtimes, "reconciliation duplicated or replaced a live guest"
            report["passed"] = True
            save(observation, report)
        finally:
            report["cleanup"] = []
            if with_guests:
                for name in ("alice", "bob"):
                    stopped = instance.cli("agent", "stop", name, timeout=60)
                    report["cleanup"].append({"agent": name, "exit": stopped.returncode})
            stopped = instance.cli("coord", "stop")
            report["cleanup"].append({"owner": "coord", "exit": stopped.returncode})
            save(observation, report)
            assert all(item["exit"] == 0 for item in report["cleanup"]), report["cleanup"]
