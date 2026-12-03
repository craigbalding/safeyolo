"""Work timelines through matching binaries; test edits require no Rust build."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlencode

import pytest
import tomlkit

from tests.proxy_contracts.harness import child_process, request, wait_ready
from tests.proxy_contracts.test_native_coord_operator import terminal
from tests.proxy_contracts.test_native_policy_cli import AGENT_TOKEN, NativeInstance, native_inputs

ROOM = "timeline"
ALICE = {"kind": "agent", "id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
BOB = {"kind": "agent", "id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
OPERATOR = {"kind": "operator", "id": "operator"}
POLICY = f"""[controls.network]
enabled=false
[agents.alice]
agent_id='{ALICE['id']}'
[agents.bob]
agent_id='{BOB['id']}'
[agents.outsider]
agent_id='ag-cccccccccccccccccccccccccccccccc'
"""


def cli(instance, *args):
    result = instance.cli("coord", *args)
    assert result.returncode == 0, (result.stdout, result.stderr)
    return json.loads(result.stdout)


def import_retained(root, retained, room_name):
    records = retained["records"]
    room_id = records[0]["room_id"]
    with sqlite3.connect(root / "data/coord/v0.db") as conn:
        conn.execute("INSERT INTO rooms VALUES(?,?,0)", (room_id, room_name))
        for work in records:
            document = json.dumps(work)
            conn.execute("INSERT INTO coord_work_revisions VALUES(?,?,?,?,?,'unknown','unknown',?,?)",
                         (work["work_id"], room_id, work["version"], document, "fixture-source",
                          f"retained-{work['work_id']}-{work['version']}", work["updated_at"]))
            conn.execute("INSERT INTO coord_work VALUES(?,?,?,?,?) ON CONFLICT(work_id) DO UPDATE SET "
                         "version=excluded.version,state=excluded.state,document_json=excluded.document_json",
                         (work["work_id"], room_id, work["version"], work["state"], document))


@pytest.fixture
def instance(tmp_path):
    # This boundary uses three host binaries and existing native state helpers.
    # It needs neither a guest package nor duplicate installed executable bytes.
    artifacts = native_inputs()[0]
    root = tmp_path / "instance"
    environment = dict(os.environ, SAFEYOLO_NATIVE_CONFIG_DIR=str(root),
                       SAFEYOLO_NATS_TEST_INSTANCE=f"timeline-{tmp_path.name}")
    initialized = subprocess.run([str(artifacts / "safeyolo"), "--instance-dir", str(root), "--json", "init"],
                                 capture_output=True, text=True, timeout=15, env=environment)
    assert initialized.returncode == 0, initialized.stderr
    (root / "bin").mkdir()
    for binary in ("safeyolo", "safeyolo-proxy", "safeyolo-coord"):
        (root / "bin" / binary).symlink_to(artifacts / binary)
    (root / "policy.toml").write_text(POLICY)
    (root / "data/agent_token").write_text(AGENT_TOKEN)
    with tempfile.TemporaryDirectory(prefix="timeline-", dir=os.environ.get("SAFEYOLO_TEST_SOCKET_DIR")) as sockets:
        paths = {name: str(Path(sockets) / f"{name}.sock") for name in ("alice", "bob", "outsider")}
        configuration = "admin_port=0\nflow_store_enabled=false\nagent_api_enabled=true\n"
        for name, path in paths.items():
            configuration += f"[[listeners]]\nagent_id='{name}'\nsocket_path='{path}'\n"
        (root / "config.toml").write_text(configuration)
        with child_process([str(root / "bin/safeyolo-proxy"), "--config", str(root / "config.toml")],
                           root, environment) as process:
            wait_ready(process, [root / "data/ready.json", *map(Path, paths.values())], root / "process.log",
                       readiness_file=root / "data/ready.json", expected_backend="rust-m2")
            instance = NativeInstance(root, process, paths, environment)
            start = ["start"]
            if binary := os.environ.get("SAFEYOLO_COORD_NATS_BINARY"):
                start += ["--binary", binary]
            cli(instance, *start)
            try:
                cli(instance, "room", "create", ROOM)
                for name in ("alice", "bob"):
                    cli(instance, "grant", ROOM, name)
                yield instance
            finally:
                cli(instance, "stop")


def api(instance, agent, work, *, room=ROOM, **query):
    return instance.agent_api(agent, f"/api/coord/rooms/{room}/work?" + urlencode({"work_id": work, **query}))


def mutation(instance, agent, action, work, **extra):
    body = {"action": action, "work_id": work["work_id"],
            "expected_version": work["version"], "expected_generation": work["claim_generation"],
            "operation_id": f"{action}-{work['work_id']}-{work['version']}", **extra}
    return instance.agent_api(agent, f"/api/coord/rooms/{ROOM}/work", method="POST", body=body)["work"]


def create(instance):
    return cli(instance, "work", "create", ROOM, "private-prompt-marker",
               "--assignee", json.dumps(ALICE), "--operation-id", "create-timeline")["work"]


def stored_counts(instance):
    with sqlite3.connect(instance.root / "data/coord/v0.db") as conn:
        return tuple(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                     for table in ("coord_work_revisions", "coord_attention_edges", "coord_work_access"))


def mcp(instance, name, arguments):
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": name, "arguments": arguments}}
    result = subprocess.run([str(instance.root / "bin/safeyolo-coord"), "mcp"],
                            input=json.dumps(message) + "\n", capture_output=True, text=True, timeout=15,
                            env=dict(instance.environment, SAFEYOLO_COORD_SOCKET=instance.paths["alice"],
                                     SAFEYOLO_COORD_TOKEN_PATH=str(instance.root / "data/agent_token")))
    assert result.returncode == 0, result.stderr
    response = json.loads(result.stdout)["result"]
    assert not response["isError"], response
    return response["structuredContent"]


@contextmanager
def restarted(instance):
    instance.process.terminate()
    assert instance.process.wait(timeout=15) == 0
    with child_process([str(instance.root / "bin/safeyolo-proxy"), "--config", str(instance.root / "config.toml")],
                       instance.root, instance.environment) as process:
        wait_ready(process, [instance.root / "data/ready.json", *map(Path, instance.paths.values())],
                   instance.root / "process.log", readiness_file=instance.root / "data/ready.json", expected_backend="rust-m2")
        yield NativeInstance(instance.root, process, instance.paths, instance.environment)


def test_real_handoff_review_restart_and_interface_agreement(instance):
    work = mutation(instance, "alice", "claim", create(instance))
    work = mutation(instance, "alice", "publish_output", work, expected_target_generation=0,
                    target_ref="opaque:private-artifact-marker", execution_outcome="succeeded", summary="first")
    work = mutation(instance, "alice", "complete", work)
    work = cli(instance, "work", "continue", ROOM, work["work_id"],
               "--expected-version", str(work["version"]), "--expected-generation", str(work["claim_generation"]),
               "--reason", "changed input", "--evidence-refs", '["proof:changed-input"]',
               "--operation-id", "continued-handoff")["work"]
    identifier = work["work_id"]
    before = stored_counts(instance)
    # These are genuine reads while the continued action is ready, not fixture
    # records labelled as reads. None can count as Alice's participant pickup.
    api(instance, "bob", identifier)
    api(instance, "alice", identifier, version=work["version"])
    cli(instance, "work", "show", ROOM, identifier)
    api(instance, "alice", identifier, actions="true")
    initial = api(instance, "alice", identifier, timeline="true")
    repeated = mcp(instance, "read_work_timeline", {"room_name": ROOM, "work_id": identifier})
    assert [e["event_id"] for e in repeated["events"]] == [e["event_id"] for e in initial["events"]]
    assert initial["pending"][0]["first_participant_access"] is None
    assert initial["pending"][0]["ready_at"] == work["continuation"]["selected_at"]
    assert stored_counts(instance) == before
    action = initial["pending"][0]["action"]
    instance.agent_api("alice", f"/api/coord/rooms/{ROOM}/work", method="POST",
                       body={"action": "receive_action", "work_id": identifier, "action_key": action["key"]})
    assert api(instance, "alice", identifier, timeline="true")["pending"][0]["first_participant_access"] is None
    # Optional telemetry can report an unavailable writer while Work reads
    # succeed. Retry that explicit result, never a silently missing observation.
    for _ in range(10):
        access = api(instance, "alice", identifier)
        assert access["version"] == work["version"]
        if "participant_observation" not in access:
            break
        assert access["participant_observation"]["status"] == "unavailable", access["participant_observation"]
        time.sleep(0.02)
    else:
        pytest.fail(f"Participant observation stayed unavailable: {access['participant_observation']}")
    api(instance, "alice", identifier)
    observed = api(instance, "alice", identifier, timeline="true")
    assert observed["pending"][0]["first_participant_access"]["operation"] == "read_work"
    assert observed["pending"][0]["ready_to_access_ms"] >= 0
    assert observed["pending"][0]["observed_execution"] is None
    assert stored_counts(instance)[2] == before[2] + 1
    with restarted(instance) as live:
        after_restart = api(live, "alice", identifier, timeline="true")
        assert after_restart["pending"][0]["first_participant_access"] == observed["pending"][0]["first_participant_access"]
        api(live, "alice", identifier)
        assert stored_counts(live)[2] == before[2] + 1
        work = mutation(live, "alice", "publish_output", work, expected_target_generation=1,
                        target_ref="opaque:private-artifact-marker", execution_outcome="succeeded", summary="second")
        work = mutation(live, "alice", "complete", work)
        check = live.agent_api("alice", f"/api/coord/rooms/{ROOM}/work", method="POST", body={
            "action": "request_check", "subject": {"kind": "output", "work_id": identifier, "target_generation": 2},
            "criterion": "private-review-marker", "reviewer": BOB, "independent": True, "operation_id": "check-output2"})["work"]
        work = cli(live, "work", "set-requirements", ROOM, identifier,
                   "--expected-version", str(work["version"]), "--expected-generation", str(work["claim_generation"]),
                   "--expected-requirements-version", "0", "--authorities", json.dumps([OPERATOR]),
                   "--deciders", json.dumps([BOB]), "--independent", "true",
                   "--checks", json.dumps([{"work_id": check["work_id"], "version": 1}]),
                   "--reason", "select exact output check", "--operation-id", "requirements")["work"]
        check = mutation(live, "bob", "claim", check)
        check = mutation(live, "bob", "answer_check", check, verdict="approve", summary="independent controlled review")
        pending = api(live, "alice", identifier, timeline="true")["pending"]
        decision = next(wait for wait in pending if wait["action"]["kind"] == "decide_acceptance")
        assert decision["ready_at"] == check["check"]["answer"]["answered_at"]
        assert decision["open_age_ms"] >= 0
        work = mutation(live, "bob", "decide_acceptance", work, expected_requirements_version=1,
                        expected_target_generation=2, verdict="approve", summary="accepted output2")
        challenge = live.agent_api("alice", f"/api/coord/rooms/{ROOM}/work", method="POST", body={
            "action": "raise_challenge", "subject": {"kind": "output", "work_id": identifier, "target_generation": 2},
            "assertion": "private-challenge-marker", "grounds": "controlled projection boundary",
            "responder": BOB, "deciders": [OPERATOR], "independent": True, "operation_id": "challenge-output2"})["work"]
        challenge = mutation(live, "bob", "claim", challenge)
        challenge = mutation(live, "bob", "respond_challenge", challenge, summary="controlled response")
        pending = api(live, "alice", identifier, timeline="true")["pending"]
        disposition = next(wait for wait in pending if wait["action"]["kind"] == "resolve_challenge")
        assert disposition["ready_at"] == challenge["challenge"]["response"]["responded_at"]
        assert disposition["open_age_ms"] >= 0
        cli(live, "work", "resolve-challenge", ROOM, challenge["work_id"],
            "--expected-version", str(challenge["version"]), "--expected-generation", str(challenge["claim_generation"]),
            "--expected-response-version", str(challenge["challenge"]["response"]["work_version"]),
            "--decision", "dismissed", "--reason", "controlled disposition", "--operation-id", "dispose-output2")
        agent = api(live, "alice", identifier, timeline="true")
        operator = cli(live, "work", "timeline", ROOM, identifier)
        assert agent["current"]["acceptance_status"]["state"] == "accepted"
        assert [e["event_id"] for e in agent["events"]] == [e["event_id"] for e in operator["events"]]
        operations = {e["operation"] for e in agent["events"]}
        assert {"coord.work.publish_output", "coord.work.complete", "coord.work.continue",
                "coord.work.answer_check", "coord.work.decide_acceptance", "coord.work.respond_challenge",
                "coord.work.resolve_challenge", "read_work"} <= operations
        encoded = json.dumps(agent)
        assert not any(marker in encoded for marker in ("private-prompt-marker", "private-review-marker",
                                                        "private-artifact-marker", "private-challenge-marker"))
        assert any(e.get("facts", {}).get("subject", {}).get("reference", {}).get("target_generation") == 2 for e in agent["events"])
        counts = stored_counts(live)
        with terminal(live, ["coord", "work", "timeline", ROOM, identifier], columns=80) as (process, _, until):
            captured = until(b"Coverage: partial")
            assert b"Work timeline" in captured and identifier.encode() in captured
            assert b"accepted" in captured
            assert process.wait(timeout=10) == 0
        redirected = subprocess.run([str(live.root / "bin/safeyolo"), "--instance-dir", str(live.root),
                                     "coord", "work", "timeline", ROOM, identifier], input="", text=True,
                                    capture_output=True, timeout=15, env=live.environment)
        assert redirected.returncode == 0 and "Work timeline" in redirected.stdout
        help_result = live.cli("coord", "work", "timeline", "--help")
        assert help_result.returncode == 0 and "--after" in help_result.stdout and "unknown" in help_result.stdout
        assert stored_counts(live) == counts


def test_paging_rechecks_access_and_failed_telemetry_preserves_work(instance):
    work = create(instance)
    identifier = work["work_id"]
    before = stored_counts(instance)
    # Fail only optional telemetry, after the normal current read has succeeded.
    with sqlite3.connect(instance.root / "data/coord/v0.db") as conn:
        conn.execute("CREATE TRIGGER test_access_failure BEFORE INSERT ON coord_work_access BEGIN SELECT RAISE(FAIL,'controlled observation failure'); END")
    result = api(instance, "alice", identifier)
    assert result["participant_observation"]["status"] == "unavailable"
    assert result["version"] == work["version"]
    assert stored_counts(instance) == before
    with sqlite3.connect(instance.root / "data/coord/v0.db") as conn:
        conn.execute("DROP TRIGGER test_access_failure")
    mutation(instance, "alice", "claim", work)
    first = api(instance, "bob", identifier, timeline="true", limit=1)
    assert first["next_after"] and len(first["events"]) == 1
    cli(instance, "revoke", ROOM, "bob", "--operation-id", "revoke-page-reader")
    for agent in ("bob", "outsider"):
        status, _, body = request(instance.paths[agent], "http://_safeyolo.proxy.internal/api/coord/rooms/"
                                  + ROOM + "/work?" + urlencode({"work_id": identifier, "timeline": "true", "after": first["next_after"]}),
                                  headers={"Authorization": f"Bearer {AGENT_TOKEN}"})
        assert status in (403, 404) and identifier.encode() not in body, body
    cli(instance, "grant", ROOM, "bob", "--operation-id", "restore-page-reader")
    second = api(instance, "bob", identifier, timeline="true", after=first["next_after"], limit=1)
    assert second["events"][0]["event_id"] != first["events"][0]["event_id"]
    assert second["observed_at"] == first["observed_at"]
    assert second["source"]["freshness"] == "cutoff"
    assert len(json.dumps(second).encode()) < 65536


@pytest.mark.skipif(not os.environ.get("SAFEYOLO_TIMELINE_HISTORICAL_INPUTS"),
                    reason="requires the assigned readable canonical PR1818 inputs")
@pytest.mark.parametrize("recorded_approval", [True, False])
def test_timeline_uses_current_verification_authority(instance, tmp_path, recorded_approval):
    retained = json.loads(Path(os.environ["SAFEYOLO_TIMELINE_HISTORICAL_INPUTS"]).read_text())
    # The second fixture variant has no approval, so stored review satisfaction
    # would incorrectly advertise a decision despite the new verification rule.
    if not recorded_approval:
        for work in retained["records"]:
            if work["work_id"] == retained["root_work_id"]:
                work["acceptance_decisions"] = []
    room = "retained"
    identifier = retained["root_work_id"]
    import_retained(instance.root, retained, room)
    cli(instance, "grant", room, "alice")
    before = api(instance, "alice", identifier, room=room)
    assert before["acceptance_status"]["state"] == ("accepted" if recorded_approval else "pending")
    initial = api(instance, "alice", identifier, room=room, timeline="true")
    assert any(p["action"]["kind"] == "decide_acceptance" for p in initial["pending"]) is not recorded_approval
    policy_path = instance.root / "policy.toml"
    policy = tomlkit.parse(policy_path.read_text())
    # The adopted service-shaped check is passive. Reading does not invoke it.
    policy["checks"] = {"verify": {
        "source_id": "owned-fixture", "meaning": "current verification requirement",
        "subject": "value", "result_type": "finding", "influences": ["hard_exclusion"],
        "implementation_version": "fixture-1", "configuration_version": "adopted-1", "max_age_seconds": 60,
        "source": {"kind": "service", "operation": {
            "gate_id": "bound", "service": "fixture", "capability": "invoke",
            "endpoint": "http://127.0.0.1:49123", "method": "POST", "path": "/verify",
            "effects": "passive", "mapping": "typed"},
            "limits": {"timeout_ms": 5000, "max_input_bytes": 32768, "max_output_bytes": 32768,
                       "max_concurrent": 1, "max_pending": 1, "max_cached": 0}}}}
    policy["work_bindings"] = [{
        "name": "verify", "room": room, "factory": "backlog", "boundary": "verify_output",
        "job": "verify", "input": "published_artifact", "on_failure": "hold",
        "require": {"op": "finding", "check": "verify"}}]
    policy_path.write_text(tomlkit.dumps(policy))
    with restarted(instance) as live:
        ordinary = api(live, "alice", identifier, room=room)
        assert ordinary["version"] == before["version"]
        status = ordinary["acceptance_status"]
        assert status["state"] == "pending" and status["reason"] == "required_review_unmet"
        agent = api(live, "alice", identifier, room=room, timeline="true")
        operator = cli(live, "work", "timeline", room, identifier)
        tool = mcp(live, "read_work_timeline", {"room_name": room, "work_id": identifier})
        (tmp_path / "policy-observation.json").write_text(json.dumps({
            "ordinary": status, "api": agent, "operator": operator, "mcp": tool}, indent=2))
        for timeline in (agent, operator, tool):
            assert timeline["current"]["acceptance_status"]["state"] == status["state"]
            assert timeline["current"]["acceptance_status"]["reason"] == status["reason"]
            assert not any(p["action"]["kind"] == "decide_acceptance" for p in timeline["pending"])
        with terminal(live, ["coord", "work", "timeline", room, identifier], columns=80) as (process, _, until):
            output = until(b"Coverage: partial")
            assert b"Current output acceptance: pending" in output
            assert b"required_review_unmet" in output
            assert process.wait(timeout=10) == 0
    # The stopped proxy cannot supply current policy. Preserve the recorded
    # acceptance and explain why it does not establish current authority.
    offline = cli(instance, "work", "timeline", room, identifier)
    shown = cli(instance, "work", "show", room, identifier)
    summary = offline["current"]["acceptance_status"]
    assert summary["state"] == "pending"
    assert summary["recorded_state"] == shown["acceptance_status"]["recorded_state"]
    assert summary["reason"] == shown["acceptance_status"]["reason"]
    assert not any(p["action"]["kind"] == "decide_acceptance" for p in offline["pending"])
    human = subprocess.run([str(instance.root / "bin/safeyolo"), "--instance-dir", str(instance.root),
                            "coord", "work", "timeline", room, identifier], input="", text=True,
                           capture_output=True, timeout=15, env=instance.environment)
    (tmp_path / "policy-human.txt").write_text(human.stdout)
    assert human.returncode == 0, human.stderr
    assert "Recorded output acceptance:" in human.stdout
    assert "current automatic authority has not been read" in human.stdout


@pytest.mark.skipif(not os.environ.get("SAFEYOLO_TIMELINE_HISTORICAL_INPUTS"),
                    reason="requires the assigned readable canonical PR1818 inputs")
def test_retained_pr1818_has_original_boundaries_and_honest_gaps(tmp_path):
    """An offline snapshot retains source identity without inventing receipts."""
    retained = json.loads(Path(os.environ["SAFEYOLO_TIMELINE_HISTORICAL_INPUTS"]).read_text())
    executable = native_inputs()[0] / "safeyolo"
    root = tmp_path / "historical"
    environment = dict(os.environ, SAFEYOLO_NATIVE_CONFIG_DIR=str(root))

    def command(*args):
        result = subprocess.run([str(executable), "--instance-dir", str(root), "--json", *args],
                                text=True, capture_output=True, timeout=15, env=environment)
        assert result.returncode == 0, (result.stdout, result.stderr)
        return json.loads(result.stdout)

    command("init")
    (root / "config.toml").write_text("admin_port=0\nflow_store_enabled=false\n")
    # This is an offline source snapshot, never a federated/running instance.
    (root / "data/instance_id").write_text(retained["origin_instance_id"])
    command("coord", "room", "list")
    import_retained(root, retained, retained["room_name"])
    result = command("coord", "work", "timeline", retained["room_name"], retained["root_work_id"])
    assert result["origin_instance_id"] == retained["origin_instance_id"]
    assert result["source"]["freshness"] == "stale"
    assert result["current"]["version"] == 87
    assert result["current"]["acceptance_status"]["state"] == "pending"
    assert result["current"]["acceptance_status"]["recorded_state"] == "accepted"
    assert result["coverage"]["root_revisions"]["complete"] is False
    assert all(event["source"] == "revision" for event in result["events"])
    publication = next(event for event in result["events"] if event["work_id"] == retained["root_work_id"]
                       and event["work_version"] == 85)
    continuation = next(event for event in result["events"] if event["work_id"] == retained["root_work_id"]
                        and event["work_version"] == 84)
    assert publication["facts"]["publication"]["reference"]["target_generation"] == 21
    assert continuation["facts"]["continuation"]["claim_generation"] == 21
    assert publication["at"] - continuation["at"] == 560449
    assert any(event.get("facts", {}).get("check_answer", {}).get("verdict") == "approve"
               for event in result["events"])
    assert not any(event.get("facts", {}).get("observed_execution") for event in result["events"])
