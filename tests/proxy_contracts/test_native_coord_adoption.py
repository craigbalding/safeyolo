"""Runnable domain examples use native custody, Work and independent principals."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.proxy_contracts.test_native_coord_operator import ROOM, cli, coord_room_instance
from tests.proxy_contracts.test_native_records import lose_retention_reply, record_bytes, ref
from tests.proxy_contracts.test_native_work_context import (
    ALICE,
    BOB,
    acceptance,
    applicability,
    assessed_publication,
    expectations,
    finding_codes,
    mcp,
    owner_command,
    review,
)

EXAMPLES = Path(__file__).resolve().parents[2] / "examples/coord"


def run_example(instance, directory, scenario, *, input_file=None, succeeds=True, generated_run_id=False):
    arguments = [
        sys.executable, str(EXAMPLES / "assess.py"), str(input_file or EXAMPLES / f"{scenario}.json"),
        "--room", ROOM, "--producer-agent-id", ALICE["id"], "--reviewer-agent-id", BOB["id"],
        "--output", str(directory / "result"),
        "--coord-binary", str(instance.root / "bin/safeyolo-coord"),
    ]
    if not generated_run_id:
        arguments += ["--run-id", scenario]
    result = subprocess.run(arguments, capture_output=True, text=True, timeout=60, env={
        **instance.environment, "SAFEYOLO_COORD_SOCKET": str(instance.paths["alice"]),
        "SAFEYOLO_COORD_TOKEN_PATH": str(instance.root / "data/agent_token"),
    })
    if not succeeds:
        assert result.returncode != 0, result.stdout
        return result
    assert result.returncode == 0, (result.stdout, result.stderr)
    value = json.loads(result.stdout)
    assert json.loads((directory / "result/result.json").read_text()) == value
    assert not (directory / "result/pending-request.json").exists()
    return value


def accept_example(instance, result, operation):
    work = mcp(instance, "bob", "read_work", {"work_id": result["work_id"]})
    assert work["state"] == "done" and work["acceptance_status"]["state"] == "pending"
    mcp(instance, "alice", "decide_work_acceptance", acceptance(work, operation + "-self"), error="decider")
    mcp(instance, "bob", "decide_work_acceptance", acceptance(work, operation + "-early"), error="obligations are unmet")
    check = mcp(instance, "bob", "read_work", {"work_id": result["check_id"]})
    assert check["check"]["subject"]["context"] == work["output"]["context"]
    check = mcp(instance, "bob", "claim_work", {**expectations(check), "operation_id": operation + "-claim"})["work"]
    mcp(instance, "bob", "answer_check", {**expectations(check), "verdict": "approve",
        "summary": "The exact domain inputs support the declared bounded assessment",
        "operation_id": operation + "-answer"})
    work = mcp(instance, "bob", "decide_work_acceptance", acceptance(work, operation + "-accept"))["work"]
    current = mcp(instance, "bob", "read_work", {"work_id": work["work_id"]})
    assert current["acceptance_status"]["state"] == "accepted"
    return current


@pytest.mark.parametrize("scenario", ["venue", "research", "operations", "monitoring"])
def test_domain_example_through_native_client_and_independent_review(tmp_path, scenario):
    with coord_room_instance(tmp_path, source_fixture=not bool(os.environ.get("SAFEYOLO_NATIVE_BUNDLE"))) as instance:
        result = run_example(instance, tmp_path, scenario, generated_run_id=scenario == "research")
        if scenario == "research":
            assert len(result["run_id"]) == 32 and int(result["run_id"], 16) >= 0
        report = result["evaluation"]
        assert report["accounted"] and report["eligible"], report
        assert report["source_update_coverage"] == "unknown"
        assert report["submitter"] == ALICE
        receipt = mcp(instance, "bob", "read_record_receipt", {"receipt_id": result["input_receipt_id"]})["receipt"]
        assert receipt["submitter"] == ALICE
        # Inspect the assessment's actual retained sources before answering.
        closure = mcp(instance, "bob", "export_records", {"roots": [result["assessment"]]})
        assert closure["complete"] and len(closure["sets"]) == 2, closure
        if scenario == "research":
            assert report["criteria"][0]["disposition"] == "unverified"
            assert any(p["reference"]["id"] == "sampling" and p["material"] and p["basis_kind"] is None
                       for p in report["premises"])
        if scenario == "venue":
            assert {c["id"] for c in result["contributions"]} == {"availability", "cost"}
            assert any(p["basis_kind"] == "assumed" and p["material"] for p in report["premises"])
        accepted = accept_example(instance, result, scenario + "-review")
        shown = cli(instance, "work", "show", ROOM, accepted["work_id"], "--applicability", "true", "--json")
        assert shown.returncode == 0, shown.stderr
        assert json.loads(shown.stdout)["evaluation"]["criteria"] == report["criteria"]


@pytest.mark.parametrize("changed", [{"room": "Birch"}, {"date": "2026-12-11"}])
def test_venue_example_cannot_relabel_an_unrelated_child(tmp_path, changed):
    data = json.loads((EXAMPLES / "venue.json").read_text())
    child = next(record for record in data["record_set"]["records"] if record["id"] == "cost-context")
    child["data"]["dimensions"].update(changed)
    path = tmp_path / "different-booking.json"
    path.write_text(json.dumps(data))
    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        result = run_example(instance, tmp_path, "venue", input_file=path)
        work = mcp(instance, "bob", "read_work", {"work_id": result["work_id"]})
        assert "child_output_unavailable" in finding_codes(applicability(instance, work))
        mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "wrong-booking"), error="criterion evaluation")


def test_operations_reconcile_an_unread_effect_reply_without_repeating_it(tmp_path):
    state = tmp_path / "owned-setting.json"
    # Apply once in an owned process and discard its unread response. The
    # separate state read, rather than a second write, resolves the effect.
    process = subprocess.Popen([sys.executable, "-c",
        "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text('{\"enabled\":true,\"applications\":1}'); print('applied')",
        str(state)], stdout=subprocess.PIPE)
    assert process.wait(timeout=5) == 0
    process.stdout.close()
    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        captured = record_bytes({"id": "attempt", "type": "safeyolo.observation/v1", "data": {
            "text": "The owned process attempted the setting change once; its response was discarded.",
            "basis_kind": "observed"}})
        retained = lose_retention_reply(instance, captured, "attempt-with-unread-reply")
        recovered = mcp(instance, "alice", "read_record_operation", {"operation_id": "attempt-with-unread-reply"})
        assert recovered == retained
        observed = json.loads(state.read_text())
        assert observed == {"enabled": True, "applications": 1}
        example = json.loads((EXAMPLES / "operations.json").read_text())
        attempt = next(r for r in example["record_set"]["records"] if r["id"] == "attempt")
        attempt["references"] = [{"relation": "basis", "target": ref(retained["receipt"], "attempt")}]
        effect = next(r for r in example["record_set"]["records"] if r["id"] == "effect")
        effect["data"].update(text=f"Separate state read: {json.dumps(observed)}", basis_kind="observed")
        path = tmp_path / "observed-operations.json"
        path.write_text(json.dumps(example))
        result = run_example(instance, tmp_path, "operations", input_file=path)
        assert result["evaluation"]["eligible"]
        accept_example(instance, result, "reconciliation")
        assert json.loads(state.read_text()) == observed
        assert mcp(instance, "alice", "read_record_operation", {"operation_id": "attempt-with-unread-reply"}) == retained


def test_example_keeps_the_exact_failed_request_without_bypassing_revocation(tmp_path):
    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        narrowed = cli(instance, "grant", ROOM, "alice", "receive", "--operation-id", "receive-only")
        assert narrowed.returncode == 0, narrowed.stderr
        result = run_example(instance, tmp_path, "research", succeeds=False)
        assert "send" in result.stderr and "Exact request retained" in result.stderr
        pending = json.loads((tmp_path / "result/pending-request.json").read_text())
        assert pending == {"tool": "create_work", "arguments": {
            "room_name": ROOM, "title": "Assess the evidence for a research question",
            "assignee": ALICE, "operation_id": "research-create"}}
        assert not (tmp_path / "result/result.json").exists()
        works = cli(instance, "work", "list", ROOM, "--json")
        assert works.returncode == 0 and json.loads(works.stdout)["items"] == [], works


def test_monitoring_amendment_needs_explicit_future_continuation_and_review(tmp_path):
    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        result = run_example(instance, tmp_path, "monitoring")
        work = accept_example(instance, result, "first-window")
        historical_version = work["version"]
        work = owner_command(instance, "select-context", work, "--expected-context-generation", "1",
            "--set-digest", result["context"]["set"], "--owner", result["context"]["owner"],
            "--record-id", "next-window", "--reason", "Select a distinct future observation window",
            "--operation-id", "next-window-context")
        current = mcp(instance, "alice", "read_work", {"work_id": work["work_id"]})
        assert current["state"] == "done" and current["claim_generation"] == 1
        assert current["acceptance_status"]["reason"] == "context_changed"
        actions = mcp(instance, "alice", "read_work_actions", {"work_id": work["work_id"], "include_received": True})["actions"]
        assert not any(action["kind"] == "execute_work" for action in actions)
        history = mcp(instance, "bob", "read_work", {"work_id": work["work_id"], "version": historical_version})
        assert history["acceptance_decisions"][-1]["verdict"] == "approve"
        assert history["acceptance_decisions"][-1]["context"]["generation"] == 1
        assert history["selected_context"]["data"]["dimensions"]["window_end"] == "2026-12-09T09:00:00Z"
        work = owner_command(instance, "continue", work, "--reason", "Observe the newly selected bounded window",
            "--evidence-refs", json.dumps(["case:monitoring/next-window"]), "--operation-id", "continue-next-window")
        assert work["state"] == "claimed" and work["claim_generation"] == 2
        payload = assessed_publication(work, "next-window-output", rows=[{
            "id": "window", "rule": "Bounded window", "disposition": "met",
            "rationale": "The new report covers only the newly selected window",
            "support": [{"local": "current-window"}]}], extra=[{
                "id": "current-window", "type": "safeyolo.observation/v1", "data": {
                    "text": "Synthetic observations cover 09:00 through 10:00 on 2026-12-09", "basis_kind": "reported"}}])
        work = mcp(instance, "alice", "publish_work_output", payload)["work"]
        mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "old-window-review"), error="obligations are unmet")
        check = review(instance, work, "next-window-review")
        work = owner_command(instance, "select-review", work,
            "--expected-requirements-version", str(work["acceptance_requirements"]["version"]),
            "--review-kind", "check", "--review", json.dumps({"work_id": check["work_id"], "version": check["version"]}),
            "--replace-work-id", result["check_id"], "--reason", "Require the current exact-window review",
            "--operation-id", "select-next-window-review")
        work = mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "accept-next-window"))["work"]
        mcp(instance, "alice", "complete_work", {**expectations(work), "expected_context_generation": 2,
            "short_result": "Second bounded window retained", "operation_id": "complete-next-window"})
        assert applicability(instance, work)["acceptance_status"]["state"] == "accepted"
