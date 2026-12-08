"""Selected Work context through the native CLI, MCP, Agent API and owned NATS."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess

from tests.proxy_contracts.test_native_coord_operator import ROOM, cli, coord_room_instance

ALICE = {"kind": "agent", "id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
BOB = {"kind": "agent", "id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
OPERATOR = {"kind": "operator", "id": "operator"}


def mcp(instance, actor, name, arguments, *, error=None):
    environment = {**instance.environment, "SAFEYOLO_COORD_SOCKET": str(instance.paths[actor]),
                   "SAFEYOLO_COORD_TOKEN_PATH": str(instance.root / "data/agent_token")}
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": name, "arguments": {"room_name": ROOM, **arguments}}}
    result = subprocess.run([str(instance.root / "bin/safeyolo-coord"), "mcp"],
                            input=json.dumps(request) + "\n", text=True, capture_output=True,
                            env=environment, timeout=15)
    assert result.returncode == 0, result.stderr
    response = json.loads(result.stdout)["result"]
    if error is not None:
        assert response["isError"], response
        assert error in str(response), response
        return response
    assert not response.get("isError", False), response
    return response["structuredContent"]


def expectations(work):
    return {"work_id": work["work_id"], "expected_version": work["version"],
            "expected_generation": work["claim_generation"]}


def owner_command(instance, command, work, *arguments):
    result = cli(instance, "work", command, ROOM, work["work_id"],
                 "--expected-version", str(work["version"]),
                 "--expected-generation", str(work["claim_generation"]), *arguments, "--json")
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)["work"]


def select(instance, work, path, operation):
    return owner_command(instance, "select-context", work,
                         "--expected-context-generation", str(work["context_generation"]),
                         "--record-set", str(path), "--owner", "planning", "--record-id", "intent",
                         "--reason", "Select the agreed booking request", "--operation-id", operation)


def context_file(path, outcome):
    path.write_text(json.dumps({"schema": "safeyolo.record-set/v1", "records": [{
        "id": "intent", "type": "safeyolo.work-context/v1", "data": {
            "outcome": outcome, "criteria": [{"id": "available", "requirement": "Assess the selected room and date"}],
            "constraints": ["Use the selected room"], "profile": {"local": "review"}, "inputs": []}},
        {"id": "review", "type": "planning.review-profile/v1", "data": {"depth": "Review selected criteria"}}]}) + "\n")
    return path


def publication(work, operation):
    return {**expectations(work), "expected_target_generation": work["target_generation"],
            "expected_context_generation": work["context_generation"], "target_ref": f"artifact:{operation}",
            "execution_outcome": "succeeded", "summary": "The booking assessment is retained", "operation_id": operation}


def review(instance, work, operation):
    check = mcp(instance, "alice", "request_check", {
        "subject": {"kind": "output", "work_id": work["work_id"], "target_generation": work["target_generation"]},
        "criterion": "Assess every criterion in the exact selected booking context", "reviewer": BOB,
        "independent": True, "operation_id": operation})["work"]
    assert check["check"]["subject"]["context"] == work["output"]["context"]
    check = mcp(instance, "bob", "claim_work", {**expectations(check), "operation_id": operation + "-claim"})["work"]
    mcp(instance, "bob", "answer_check", {**expectations(check), "verdict": "approve",
                                         "summary": "All selected criteria were independently assessed",
                                         "operation_id": operation + "-answer"})
    return mcp(instance, "bob", "read_work", {"work_id": check["work_id"]})


def acceptance(work, operation):
    return {**expectations(work), "expected_requirements_version": work["acceptance_requirements"]["version"],
            "expected_target_generation": work["target_generation"], "expected_context_generation": work["context_generation"],
            "verdict": "approve", "summary": "Selected criteria and required review are satisfied", "operation_id": operation}


def test_context_amendment_preserves_history_and_requires_explicit_continuation(tmp_path):
    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        work = mcp(instance, "alice", "create_work", {"title": "Assess a booking", "assignee": ALICE,
                                                     "external_ref": "case:booking-42", "operation_id": "create"})["work"]
        original = work
        first = context_file(tmp_path / "first.json", "Assess availability for Tuesday")
        work = select(instance, work, first, "select-first")
        selected = work
        visible = mcp(instance, "bob", "read_work", {"work_id": work["work_id"]})
        assert visible["selected_context"]["data"]["outcome"] == "Assess availability for Tuesday"
        decoded = base64.b64decode(work["selected_context"]["record"]["record_set_base64"])
        assert decoded == first.read_bytes()
        assert work["selected_context"]["record"]["reference"]["set"] == "sha256:" + hashlib.sha256(decoded).hexdigest()
        work = mcp(instance, "alice", "claim_work", {**expectations(work), "operation_id": "claim"})["work"]
        work = mcp(instance, "alice", "publish_work_output", publication(work, "first-output"))["work"]
        check = review(instance, work, "first-review")
        work = owner_command(instance, "set-requirements", work, "--expected-requirements-version", "0",
                             "--authorities", json.dumps([OPERATOR]), "--deciders", json.dumps([BOB]),
                             "--independent", "true", "--checks", json.dumps([{"work_id": check["work_id"], "version": check["version"]}]),
                             "--reason", "Require independent review of all selected criteria", "--operation-id", "requirements")
        work = mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "accept-first"))["work"]
        work = mcp(instance, "alice", "complete_work", {**expectations(work), "expected_context_generation": 1,
                                                        "operation_id": "complete-first"})["work"]
        historical_version = work["version"]
        second = context_file(tmp_path / "second.json", "Assess availability for Wednesday")
        work = select(instance, work, second, "select-second")
        assert work["state"] == "done" and work["claim_generation"] == 1
        current = mcp(instance, "bob", "read_work", {"work_id": work["work_id"]})
        assert current["external_ref"] == "case:booking-42"
        assert current["acceptance_status"]["state"] == "pending"
        assert current["acceptance_status"]["reason"] == "context_changed"
        assert current["acceptance_status"]["decisions"][0]["context"]["generation"] == 1
        assert current["acceptance_status"]["decisions"][0]["stale_reason"] == "context_changed"
        history = mcp(instance, "bob", "read_work", {"work_id": work["work_id"], "version": historical_version})
        assert history["acceptance_decisions"][0]["context"]["generation"] == 1
        assert history["selected_context"]["data"]["outcome"] == "Assess availability for Tuesday"
        assert select(instance, original, first, "select-first") == selected
        mcp(instance, "alice", "select_work_context", {**expectations(work), "expected_context_generation": 2,
                                                       "context": None, "reason": "Omit old criteria", "operation_id": "weaken"}, error="recorded authority")
        stale = {**publication(work, "stale-output"), "expected_context_generation": 1}
        mcp(instance, "alice", "publish_work_output", stale, error="stale selected context")
        mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "stale-acceptance"), error="earlier context")
        for actor in ("alice", "bob"):
            actions = mcp(instance, actor, "read_work_actions", {"work_id": work["work_id"], "include_received": True})["actions"]
            assert not any(a["kind"] in {"execute_work", "decide_acceptance"} for a in actions)
        work = owner_command(instance, "continue", work, "--reason", "Assess the selected new date",
                             "--evidence-refs", json.dumps(["case:booking-42/amendment"]), "--operation-id", "continue")
        assert work["state"] == "claimed" and work["claim_generation"] == 2
        work = mcp(instance, "alice", "publish_work_output", publication(work, "second-output"))["work"]
        mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "omit-review"), error="obligations are unmet")
        replacement = review(instance, work, "second-review")
        work = owner_command(instance, "select-review", work,
                             "--expected-requirements-version", str(work["acceptance_requirements"]["version"]),
                             "--review-kind", "check", "--review", json.dumps({"work_id": replacement["work_id"], "version": replacement["version"]}),
                             "--replace-work-id", check["work_id"], "--reason", "Review the current selected request", "--operation-id", "replace-review")
        work = mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "accept-second"))["work"]
        current = mcp(instance, "bob", "read_work", {"work_id": work["work_id"]})
        assert current["acceptance_status"]["state"] == "accepted"
        assert current["acceptance_status"]["context"]["generation"] == 2
