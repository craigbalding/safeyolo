"""Exercise quarantine, trusted staging and exact installed gate selection."""
import copy
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from scripts import guest_release as release

NOW = datetime(2026, 10, 17, 2, 47, tzinfo=UTC)
INDEX = {"digest": "sha256:" + "a" * 64, "size": 123, "mediaType": "application/vnd.oci.image.index.v1+json"}


def candidate(age=172800, digit="a"):
    return {"index": {**INDEX, "digest": "sha256:" + digit * 64}, "staged_at": (NOW - timedelta(seconds=age)).isoformat(),
            "source_revision": "b" * 40, "compatibility": "v1", "producer": {"run_id": 123, "run_attempt": 2, "job_id": 456}}


@pytest.fixture
def producer(monkeypatch):
    calls = []
    def verify(identity, source, workflow, branch):
        calls.append(identity)
        assert branch == "master" and source == "b" * 40
        assert identity["run_attempt"] == 2
        return {"started_at": "2026-10-10T23:50:00Z", "completed_at": "2026-10-17T03:00:00Z"}
    monkeypatch.setattr(release.selection, "verify_producer", verify)
    return calls


@pytest.mark.parametrize("seconds,eligible", [(172799, False), (172800, True), (172801, True), (4 * 86400, True)])
def test_exact_elapsed_quarantine(seconds, eligible, producer):
    value = candidate(seconds)
    assert (release.selection.newest_eligible([(value, {})], "master", NOW) == value) == eligible


def test_a_b_c_nights_and_failed_c_build_do_not_reset_a(producer):
    a, b, c = candidate(172800, "a"), candidate(86400, "b"), candidate(0, "c")
    assert release.selection.newest_eligible([(c, {}), (a, {}), (b, {})], "master", NOW) == a
    assert release.selection.newest_eligible([(a, {}), (b, {})], "master", NOW) == a
    assert len(producer) == 2


def test_long_build_midnight_and_missed_cron_use_complete_staging(producer):
    value = candidate(172800)
    # Neither upstream/commit/run start nor version date enters the calculation.
    value.update(version="guest-1999-01-01.1", run_started_at="2025-01-01T00:00:00Z")
    assert release.selection.newest_eligible([(value, {})], "master", NOW) == value
    assert release.selection.newest_eligible([(value, {})], "master", NOW - timedelta(seconds=1)) is None
    assert release.selection.newest_eligible([(value, {})], "master", NOW + timedelta(days=3)) == value


@pytest.mark.parametrize("time", [None, "", "not-a-date", "2026-10-17T02:47:01Z", "2026-10-15T02:47:00"])
def test_missing_malformed_future_and_non_utc_staging_cannot_age(time, producer):
    value = candidate()
    value["staged_at"] = time
    with pytest.raises((ValueError, TypeError)):
        release.selection.newest_eligible([(value, {})], "master", NOW)


def test_failed_or_mismatched_staging_job_is_not_trusted(monkeypatch):
    value = candidate()
    monkeypatch.setattr(release.selection, "verify_producer", lambda *args: {"started_at": "2026-10-15T03:00:00Z", "completed_at": "2026-10-15T04:00:00Z"})
    with pytest.raises(ValueError, match="outside"):
        release.selection.validate_stage(value, "master", NOW)
    def failed(*args):
        raise ValueError("selected producer job did not complete successfully")
    monkeypatch.setattr(release.selection, "verify_producer", failed)
    with pytest.raises(ValueError, match="successfully"):
        release.selection.newest_eligible([(value, {})], "master", NOW)


def evidence(value):
    return [{"schema": "safeyolo.guest-smoke/v1", "index_digest": value["index"]["digest"], "platform": platform,
             "result": "passed", "operator": "trusted-operator", "finished_at": (NOW - timedelta(hours=1)).isoformat(),
             "host_id": "controlled-host", "gate_url": "https://example.invalid/retained-result",
             "host": {"profile": "production", "platform": platform, "compatibility": "v1", "source_revision": "b" * 40,
                      "archive": {"sha256": "c" * 64}},
             "lane": "vz" if platform == "darwin-arm64" else "systrap", "guest": {"index": value["index"], "compatibility": "v1"}}
            for platform in release.selection.PLATFORMS]


def test_exact_three_platform_proof_reused_without_running_it_twice(monkeypatch, producer):
    monkeypatch.setattr(release, "verify_operator", lambda actor: None)
    value = candidate()
    proof = evidence(value)
    assert release.gates(value, proof, "master") == proof
    assert release.gates(value, proof, "master") == proof
    for defect in ("missing-arm", "failed", "hosted-mac", "wrong-bytes", "before-staging", "newer-failure"):
        changed = copy.deepcopy(proof)
        if defect == "missing-arm":
            changed.pop(1)
        if defect == "failed":
            changed[0]["result"] = "failed"
        if defect == "hosted-mac":
            changed[2]["lane"] = "package"
        if defect == "wrong-bytes":
            changed[0]["guest"]["index"]["digest"] = "sha256:" + "f" * 64
        if defect == "before-staging":
            changed[0]["finished_at"] = "2020-01-01T00:00:00Z"
        if defect == "newer-failure":
            changed.append({**changed[0], "result": "failed", "finished_at": NOW.isoformat()})
        with pytest.raises(ValueError):
            release.gates(value, changed, "master")


def test_same_digest_retry_preserves_original_trusted_receipt(tmp_path, monkeypatch, producer):
    value = candidate()
    monkeypatch.setenv("GITHUB_SHA", value["source_revision"])
    monkeypatch.setattr(release, "branch", lambda: "master")
    monkeypatch.setattr(release.selection, "manifest", lambda ref: (value["index"], {"annotations": {"org.opencontainers.image.revision": value["source_revision"]}}))
    monkeypatch.setattr(release.selection, "staging_receipt", lambda *args: {"staged_at": value["staged_at"], "producer": value["producer"]})
    monkeypatch.setattr(release, "attach", lambda *args: pytest.fail("retry rewrote original receipt"))
    result = release.stage(SimpleNamespace(index=value["index"]["digest"], staged_at=NOW.isoformat(), provenance=tmp_path))
    assert result["staged_at"] == value["staged_at"]
    assert result["producer"]["run_attempt"] == 2
    # A new digest does not have this receipt and cannot borrow its age.
    rebuilt = candidate(0, "f")
    assert release.selection.newest_eligible([(rebuilt, {})], "master", NOW) is None


def promotion_fixture(tmp_path, monkeypatch):
    value = candidate()
    monkeypatch.setattr(release, "branch", lambda: "master")
    monkeypatch.setattr(release, "promotion_context", lambda: {"source_revision": "b" * 40, "publisher_version": "controlled"})
    monkeypatch.setattr(release, "paused", lambda: False)
    monkeypatch.setattr(release.selection, "staged_guest_candidates", lambda *args: ([(value, {})], ["legacy-index"]))
    monkeypatch.setattr(release, "datetime", SimpleNamespace(now=lambda *args: NOW))
    monkeypatch.setattr(release.selection, "verify_producer", lambda *args: {
        "started_at": (NOW - timedelta(days=5)).isoformat(), "completed_at": NOW.isoformat()})
    monkeypatch.setattr(release.selection, "records", lambda *args: evidence(value))
    monkeypatch.setattr(release, "verify_operator", lambda *args: None)
    monkeypatch.setattr(release, "differences", lambda *args: {"packages": "fixture"})
    state = {"index": "sha256:" + "e" * 64, "writes": [], "verified": False, "receipts": []}
    monkeypatch.setattr(release, "channel", lambda *args: state["index"])
    def verify(selected, verifier, path):
        state["verified"] = True
        assert selected["index"] == value["index"]
    monkeypatch.setattr(release, "verify_content", verify)
    monkeypatch.setattr(release, "attach", lambda *args: state["receipts"].append(copy.deepcopy(args[2])))
    def tag(*args):
        assert state["verified"]
        state["writes"].append(args)
        assert args == ("oras", "tag", f"{release.selection.GUEST_REPOSITORY}@{value['index']['digest']}", "compat-v1")
        state["index"] = value["index"]["digest"]
        return ""
    monkeypatch.setattr(release, "command", tag)
    args = SimpleNamespace(compatibility="v1", work_directory=tmp_path, verifier=tmp_path / "verifier",
                           override_index=None, override_reason=None)
    return value, state, args


def test_promotion_only_moves_tag_after_gates_and_content(tmp_path, monkeypatch):
    _, state, args = promotion_fixture(tmp_path, monkeypatch)
    assert release.promote(args)["decision"] == "promoted"
    assert len(state["writes"]) == 1
    assert [row["decision"] for row in state["receipts"]] == ["qualified", "promoted"]
    assert release.promote(args)["decision"] == "unchanged"
    assert len(state["writes"]) == 1


@pytest.mark.parametrize("case,decision", [
    ("paused", "held"), ("under-age", "held"), ("already-selected", "unchanged"),
    ("missing-smoke", "held"), ("failed-smoke", "held"), ("newer-channel", "held"),
    ("eligible", "eligible"),
])
def test_promotion_check_needs_a_verifier_only_for_a_live_eligible_candidate(tmp_path, monkeypatch, capsys, case, decision):
    value, state, args = promotion_fixture(tmp_path, monkeypatch)
    if case == "paused":
        monkeypatch.setattr(release, "paused", lambda: True)
    elif case == "under-age":
        value["staged_at"] = (NOW - timedelta(seconds=172799)).isoformat()
    elif case == "already-selected":
        state["index"] = value["index"]["digest"]
    elif case == "missing-smoke":
        monkeypatch.setattr(release.selection, "records", lambda *args: [])
    elif case == "failed-smoke":
        proof = evidence(value)
        proof.append({**proof[0], "result": "failed", "finished_at": NOW.isoformat()})
        monkeypatch.setattr(release.selection, "records", lambda *args: proof)
    elif case == "newer-channel":
        current = candidate(0, "e")
        monkeypatch.setattr(release.selection, "staged_guest_candidates", lambda *args: ([(value, {}), (current, {})], []))
    monkeypatch.setattr(sys, "argv", ["guest_release.py", "promote", "--check-only", "--verifier", str(args.verifier),
                                     "--work-directory", str(tmp_path)])
    release.main()
    result = json.loads(capsys.readouterr().out)
    assert result["decision"] == decision and result["check_only"] is True
    assert not state["verified"] and not state["writes"] and not state["receipts"]


def test_promotion_rechecks_smoke_after_an_eligible_preparation(tmp_path, monkeypatch):
    _, state, args = promotion_fixture(tmp_path, monkeypatch)
    assert release.promote(args, check_only=True)["decision"] == "eligible"
    monkeypatch.setattr(release.selection, "records", lambda *args: [])
    with pytest.raises(release.PromotionFailure, match="missing successful installed guest smoke"):
        release.promote(args)
    assert not state["verified"] and not state["writes"]
    assert [row["decision"] for row in state["receipts"]] == ["held"]


def test_promotion_before_verifier_preparation_holds_without_transferring_archives(tmp_path, monkeypatch):
    verify_content = release.verify_content
    value, state, args = promotion_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(release, "verify_content", verify_content)
    def refuse_transfer(*args, **kwargs):
        pytest.fail("a transfer was attempted before preparing a verifier")
    monkeypatch.setattr(release.subprocess, "run", refuse_transfer)
    monkeypatch.setattr(release.selection, "records", lambda *args: [])
    assert release.promote(args, check_only=True)["decision"] == "held"
    monkeypatch.setattr(release.selection, "records", lambda *args: evidence(value))
    with pytest.raises(release.PromotionFailure, match="guest OCI verifier is unavailable before archive transfer"):
        release.promote(args)
    assert not state["writes"]
    assert [row["decision"] for row in state["receipts"]] == ["held"]


@pytest.mark.parametrize("failure", ["missing-smoke", "bad-content", "concurrent", "paused", "late-older"])
def test_holds_preserve_existing_channel(tmp_path, monkeypatch, failure):
    value, state, args = promotion_fixture(tmp_path, monkeypatch)
    if failure == "missing-smoke":
        monkeypatch.setattr(release.selection, "records", lambda *args: [])
    if failure == "bad-content":
        def bad(*args):
            raise ValueError("corrupt staged archive")
        monkeypatch.setattr(release, "verify_content", bad)
    if failure == "paused":
        monkeypatch.setattr(release, "paused", lambda: True)
    if failure == "concurrent":
        responses = iter([state["index"], "sha256:" + "f" * 64])
        monkeypatch.setattr(release, "channel", lambda *args: next(responses))
    if failure == "late-older":
        current = candidate(0, "e")
        monkeypatch.setattr(release.selection, "staged_guest_candidates", lambda *args: ([(value, {}), (current, {})], []))
        monkeypatch.setattr(release.selection, "validate_stage", lambda *args: NOW)
    if failure == "paused":
        assert release.promote(args)["decision"] == "held"
    else:
        with pytest.raises(ValueError):
            release.promote(args)
    assert not state["writes"]
    assert state["index"] == "sha256:" + "e" * 64


@pytest.mark.parametrize("failure", ["newest-smoke", "held-retention", "qualified-retention", "tag", "readback", "uncertain-retention", "promoted-retention"])
def test_promotion_failure_keeps_decision_in_stdout_and_actions_summary(tmp_path, monkeypatch, capsys, failure):
    value, state, args = promotion_fixture(tmp_path, monkeypatch)
    origin = {"source_revision": "b" * 40, "publisher_version": "controlled",
              "producer": {"run_id": 1234, "run_attempt": 2, "job_id": 5678},
              "job_url": "https://example.invalid/promotion-job"}
    monkeypatch.setattr(release, "promotion_context", lambda: origin)
    old = state["index"]
    refused = {"schema": "safeyolo.guest-smoke/v1", "index_digest": value["index"]["digest"],
               "platform": "linux-amd64", "result": "failed", "finished_at": NOW.isoformat(),
               "reason": "original installed run failed", "gate_url": "https://example.invalid/failed-run",
               "controller_revision": "d" * 40, "producer": {"run_id": 789, "run_attempt": 1, "job_id": 987}}
    if failure in {"newest-smoke", "held-retention"}:
        # Receipt discovery order does not determine which result is newest.
        proof = [refused, *evidence(value), {**refused, "finished_at": (NOW - timedelta(minutes=1)).isoformat()}]
        monkeypatch.setattr(release.selection, "records", lambda *args: proof)
    if failure.endswith("retention"):
        def retain(index, kind, result):
            refused_decision = "publication-uncertain" if failure == "uncertain-retention" else failure.removesuffix("-retention")
            if result["decision"] == refused_decision:
                raise ValueError("decision attachment readback failed")
            state["receipts"].append(copy.deepcopy(result))
        monkeypatch.setattr(release, "attach", retain)
    if failure in {"tag", "uncertain-retention"}:
        def tag(*arguments):
            state["writes"].append(arguments)
            raise subprocess.CalledProcessError(1, arguments)
        monkeypatch.setattr(release, "command", tag)
    if failure == "readback":
        responses = iter([old, old, "sha256:" + "f" * 64])
        monkeypatch.setattr(release, "channel", lambda *args: next(responses))
    summary = tmp_path / "summary.md"
    summary.write_text("Earlier step\n")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setattr(sys, "argv", ["guest_release.py", "promote", "--verifier", str(args.verifier),
                                     "--work-directory", str(tmp_path)])
    with pytest.raises(SystemExit) as stopped:
        release.main()
    assert stopped.value.code == 2
    output = capsys.readouterr().out
    result = json.loads(output)
    assert summary.read_text() == "Earlier step\n```json\n" + output + "```\n"
    assert result["index_digest"] == result["new_index"] == value["index"]["digest"]
    assert result["old_index"] == old and result["compatibility"] == "v1"
    assert result["source_revision"] == "b" * 40 and result["at"] == NOW.isoformat()
    assert all(result[key] == expected for key, expected in origin.items())
    if failure in {"newest-smoke", "held-retention"}:
        assert result["decision"] == "held"
        assert result["failed_smoke"] == refused
        assert result["reason"] == "latest installed smoke failed: linux-amd64"
        assert not state["verified"]
    elif failure in {"tag", "readback", "uncertain-retention"}:
        assert result["decision"] == "publication-uncertain"
        assert result["gates"] == evidence(value)
    elif failure == "promoted-retention":
        assert result["decision"] == "promoted" and result["promoted_at"]
        assert state["index"] == value["index"]["digest"]
    else:
        assert result["decision"] == "held"
    if failure == "qualified-retention":
        assert result["reason"] == "decision attachment readback failed"
        assert state["receipts"][-1] == result
    elif failure.endswith("retention"):
        assert result["retention_error"] == "decision attachment readback failed"
    else:
        assert state["receipts"][-1] == result
    if result["decision"] == "held":
        assert not state["writes"] and state["index"] == old
    else:
        assert len(state["writes"]) == 1


def test_workflow_has_independent_utc_activities_and_no_normal_bypass():
    root = Path(__file__).resolve().parents[1]
    workflow = yaml.safe_load((root / ".github/workflows/guest-oci.yml").read_text())
    events = workflow.get("on", workflow.get(True))
    assert {row["cron"] for row in events["schedule"]} == {"17 20 * * *"}
    assert "workflow_dispatch" in workflow["jobs"]["promote"]["if"]
    assert "needs" not in workflow["jobs"]["promote"]
    assert workflow["jobs"]["receipt"]["needs"] == "stage"
    assert workflow["concurrency"] == {"group": "default-guest-publication", "cancel-in-progress": False}
    assert not any(name.startswith("publish_") for name in events["workflow_dispatch"]["inputs"])
    source = (root / "scripts/publish_guest_oci.sh").read_text()
    assert '"compat-$compatibility"' not in source
    assert "T00:00:00Z" not in source
    assert "sleep" not in (root / ".github/workflows/guest-oci.yml").read_text()
    steps = workflow["jobs"]["promote"]["steps"]
    check = next(step for step in steps if step.get("id") == "eligibility")
    build = next(step for step in steps if step.get("name") == "Build the shared native OCI verifier")
    publish = next(step for step in steps if step.get("name") == "Verify and promote a staged guest")
    assert steps.index(check) < steps.index(build) < steps.index(publish)
    assert "--check-only" in check["run"] and "--check-only" not in publish["run"]
    assert "if" not in publish
    assert build["if"] == "steps.eligibility.outputs.prepare_verifier == 'true'"
    assert not {"GH_TOKEN", "GITHUB_TOKEN"} & workflow["jobs"]["promote"].get("env", {}).keys()
    assert not {"GH_TOKEN", "GITHUB_TOKEN"} & build["env"].keys()
    assert steps[0]["with"]["persist-credentials"] is False
    assert all("oras login" not in step.get("run", "") for step in steps[:steps.index(build)])


def test_complete_promotion_rejects_172799_without_a_tag_write(tmp_path, monkeypatch):
    value, state, args = promotion_fixture(tmp_path, monkeypatch)
    value["staged_at"] = (NOW - timedelta(seconds=172799)).isoformat()
    assert release.promote(args)["decision"] == "held"
    assert not state["writes"] and not state["verified"]


@pytest.fixture
def override_fixture(tmp_path, monkeypatch):
    verify_operator = release.verify_operator
    value, state, args = promotion_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(release, "verify_operator", verify_operator)
    value["staged_at"] = (NOW - timedelta(seconds=172799)).isoformat()
    newer = candidate(0, "f")
    monkeypatch.setattr(release.selection, "staged_guest_candidates", lambda *args: ([(newer, {}), (value, {})], []))
    origin = {"run_id": 123, "run_attempt": 2, "job_id": 456}
    monkeypatch.setattr(release, "promotion_context", lambda: {"producer": origin})
    for key, setting in {
        "GITHUB_ACTIONS": "true", "GITHUB_JOB": "promote", "GITHUB_REPOSITORY": release.selection.REPOSITORY,
        "GITHUB_WORKFLOW_REF": f"{release.selection.REPOSITORY}/{release.selection.GUEST_WORKFLOW}@refs/heads/master",
        "GITHUB_REF": "refs/heads/master", "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_SHA": "b" * 40,
        "GITHUB_ACTOR": "operator", "GITHUB_TRIGGERING_ACTOR": "operator",
    }.items():
        monkeypatch.setenv(key, setting)
    run = {"head_sha": "b" * 40, "head_branch": "master", "path": release.selection.GUEST_WORKFLOW,
           "event": "workflow_dispatch", "run_attempt": 2, "actor": {"login": "operator"}}
    permissions = {"operator": "write", "trusted-operator": "write"}
    monkeypatch.setattr(release.selection, "gh", lambda endpoint: run if endpoint == "actions/runs/123/attempts/2"
                        else {"permission": permissions[endpoint.split("/")[1]]})
    args.override_index = value["index"]["digest"]
    args.override_reason = "Release an urgent fix"
    return value, state, args, permissions


def test_override_promotes_exact_digest_and_retains_approval(override_fixture, monkeypatch, capsys):
    value, state, args, _ = override_fixture
    old = state["index"]
    monkeypatch.setattr(sys, "argv", ["guest_release.py", "promote", "--verifier", str(args.verifier),
                                    "--work-directory", str(args.work_directory),
                                    f"--override-index={args.override_index}", f"--override-reason={args.override_reason}"])
    release.main()
    result = json.loads(capsys.readouterr().out)
    assert result["decision"] == "promoted"
    assert result["override"]["approved_by"] == "operator"
    assert result["override"]["reason"] == args.override_reason
    assert result["old_index"] == old
    assert result["new_index"] == result["registry_readback"] == value["index"]["digest"]
    qualified, promoted = state["receipts"]
    assert qualified["decision"] == "qualified" and qualified["override"] == result["override"]
    assert promoted == result
    assert release.promote(args)["decision"] == "unchanged"
    assert len(state["writes"]) == 1


def test_override_check_keeps_operator_authority_without_writing_a_noop_receipt(override_fixture, monkeypatch):
    value, state, args, permissions = override_fixture
    state["index"] = value["index"]["digest"]
    assert release.promote(args, check_only=True)["decision"] == "unchanged"
    assert not state["receipts"] and not state["writes"] and not state["verified"]
    permissions["operator"] = "read"
    with pytest.raises(ValueError, match="requires repository write"):
        release.promote(args, check_only=True)


@pytest.mark.parametrize(("failure", "message"), [
    ("wrong-digest", "no completed staging receipt"),
    ("blank-reason", "requires a reason"),
    ("scheduled", "requires the default-branch guest workflow dispatch"),
    ("unauthorized", "requires repository write"),
    ("unauthorized-rerun", "requires repository write"),
    ("missing-smoke", "missing successful installed guest smoke"),
    ("bad-content", "corrupt staged archive"),
    ("newer-channel", "current channel is a newer accepted selection"),
])
def test_override_requires_operator_and_preserves_promotion_guards(override_fixture, monkeypatch, failure, message):
    _, state, args, permissions = override_fixture
    if failure == "wrong-digest":
        args.override_index = "sha256:" + "1" * 64
    if failure == "blank-reason":
        args.override_reason = " "
    if failure == "scheduled":
        monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    if failure == "unauthorized":
        permissions["operator"] = "read"
    if failure == "unauthorized-rerun":
        monkeypatch.setenv("GITHUB_TRIGGERING_ACTOR", "reader")
        permissions["reader"] = "read"
    if failure == "missing-smoke":
        monkeypatch.setattr(release.selection, "records", lambda *args: [])
    if failure == "bad-content":
        def verify(*args):
            raise ValueError("corrupt staged archive")
        monkeypatch.setattr(release, "verify_content", verify)
    if failure == "newer-channel":
        state["index"] = "sha256:" + "f" * 64
    with pytest.raises(ValueError, match=message):
        release.promote(args)
    assert not state["writes"]


@pytest.fixture
def rollback_fixture(override_fixture, monkeypatch):
    value, state, args, _ = override_fixture
    target = value["index"]["digest"]
    monkeypatch.setenv("GITHUB_JOB", "rollback")
    context = release.promotion_context()
    monkeypatch.setattr(release, "promotion_context", lambda job: context)
    monkeypatch.setattr(release.selection, "manifest", lambda reference: (value["index"], {}))
    monkeypatch.setattr(release.selection, "verify_producer", lambda *args: {"name": "promote"})
    attachment = {"digest": "sha256:" + "d" * 64}
    acceptance = {"schema": "safeyolo.guest-promotion/v1", "decision": "promoted", "index_digest": target,
                  "new_index": target, "compatibility": "v1", "producer": context["producer"], "source_revision": "a" * 40}
    monkeypatch.setattr(release.selection, "records", lambda *args, **kwargs: [{"attachment": attachment, "receipt": acceptance}])

    state["workflow"] = "active"
    github = release.selection.gh
    monkeypatch.setattr(release.selection, "gh", lambda endpoint: {"state": state["workflow"]}
                        if endpoint == release.WORKFLOW_ENDPOINT else github(endpoint))
    monkeypatch.setattr(release, "paused", lambda: state["workflow"] != "active")

    def command(*args):
        state["writes"].append(args)
        if args[:4] == ("gh", "api", "--method", "PUT"):
            assert args[4] == f"repos/{release.selection.REPOSITORY}/{release.WORKFLOW_ENDPOINT}/disable"
            assert state["receipts"][-1]["decision"] == "rollback-authorized"
            state["workflow"] = "disabled_manually"
        else:
            assert state["workflow"] == "disabled_manually"
            assert args == ("oras", "tag", f"{release.selection.GUEST_REPOSITORY}@{target}", "compat-v1")
            state["index"] = target
        return ""

    monkeypatch.setattr(release, "command", command)
    return SimpleNamespace(index=target, reason="Incident recovery", compatibility=args.compatibility), state, acceptance


def test_rollback_pauses_promotion_and_retains_readback(rollback_fixture, monkeypatch, capsys):
    args, state, _ = rollback_fixture
    old = state["index"]
    monkeypatch.setattr(sys, "argv", ["guest_release.py", "rollback", "--index", args.index, "--reason", args.reason])
    release.main()
    result = json.loads(capsys.readouterr().out)
    assert result["decision"] == "rolled-back"
    assert result["approval"]["approved_by"] == "operator"
    assert result["approval"]["reason"] == args.reason
    assert result["old_index"] == old
    assert result["new_index"] == result["registry_readback"] == args.index
    assert result["publication_pause"] == state["workflow"] == "disabled_manually"
    assert state["receipts"][-1] == result
    automatic = SimpleNamespace(compatibility="v1", override_index=None, override_reason=None)
    assert release.promote(automatic)["decision"] == "held"
    assert release.rollback(args)["decision"] == "unchanged"
    assert sum(write[:2] == ("oras", "tag") for write in state["writes"]) == 1


@pytest.mark.parametrize("already_selected", [False, True], ids=["completed", "unchanged"])
@pytest.mark.parametrize("receipt_fails", [False, True], ids=["retained", "retention-failed"])
def test_rollback_final_receipt_preserves_result(
        rollback_fixture, monkeypatch, capsys, tmp_path, already_selected, receipt_fails):
    args, state, _ = rollback_fixture
    if already_selected:
        state["index"] = args.index
    old = state["index"]
    attach = release.attach

    def retain(index, kind, result):
        if receipt_fails and result["decision"] in {"rolled-back", "unchanged"}:
            raise ValueError("final rollback receipt readback failed")
        attach(index, kind, result)

    monkeypatch.setattr(release, "attach", retain)
    summary = tmp_path / "summary.md"
    summary.write_text("Earlier step\n")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setattr(sys, "argv", ["guest_release.py", "rollback", "--index", args.index, "--reason", args.reason])
    if receipt_fails:
        with pytest.raises(SystemExit) as stopped:
            release.main()
        assert stopped.value.code == 2
    else:
        release.main()

    output = capsys.readouterr().out
    result = json.loads(output)
    assert summary.read_text() == "Earlier step\n```json\n" + output + "```\n"
    assert state["index"] == args.index
    assert state["workflow"] == "disabled_manually"
    assert sum(write[:2] == ("oras", "tag") for write in state["writes"]) == (0 if already_selected else 1)
    assert result["decision"] == ("unchanged" if already_selected else "rolled-back")
    assert result["old_index"] == old
    assert result["index_digest"] == result["new_index"] == result["registry_readback"] == args.index
    assert result["publication_pause"] == "disabled_manually"
    authorized = state["receipts"][0]
    assert authorized["decision"] == "rollback-authorized"
    assert result["approval"]["approved_by"] == "operator"
    assert result["approval"]["reason"] == args.reason
    for key in ("approval", "prior_acceptance", "producer"):
        assert result[key] == authorized[key]
    if receipt_fails:
        assert result["retention_error"] == "final rollback receipt readback failed"
        assert state["receipts"] == [authorized]
    else:
        assert "retention_error" not in result
        assert state["receipts"][-1] == result


def test_rollback_waits_for_disable_to_be_visible(rollback_fixture, monkeypatch):
    args, state, _ = rollback_fixture
    states = iter(["active", "disabled_manually"])
    github = release.selection.gh
    monkeypatch.setattr(release.selection, "gh", lambda endpoint: {"state": next(states)}
                        if endpoint == release.WORKFLOW_ENDPOINT else github(endpoint))
    waits = []
    monkeypatch.setattr(release, "sleep", waits.append)
    assert release.rollback(args)["decision"] == "rolled-back"
    assert waits == [2]
    assert state["index"] == args.index


@pytest.mark.parametrize(("field", "value"), [("decision", "qualified"), ("compatibility", "v2"),
                                               ("registry_readback", "sha256:" + "f" * 64)])
def test_rollback_requires_prior_acceptance_for_channel(rollback_fixture, field, value):
    args, state, acceptance = rollback_fixture
    acceptance[field] = value
    with pytest.raises(ValueError, match="no retained successful promotion"):
        release.rollback(args)
    assert not state["writes"]


def test_rollback_holds_when_pause_cannot_be_confirmed(rollback_fixture, monkeypatch):
    args, state, _ = rollback_fixture
    github = release.selection.gh
    monkeypatch.setattr(release.selection, "gh", lambda endpoint: {"state": "active"}
                        if endpoint == release.WORKFLOW_ENDPOINT else github(endpoint))
    monkeypatch.setattr(release, "sleep", lambda seconds: None)
    with pytest.raises(release.PromotionFailure, match="disable could not be verified"):
        release.rollback(args)
    assert state["receipts"][-1]["decision"] == "held"
    assert len(state["writes"]) == 1 and state["writes"][0][0] == "gh"


def test_rollback_keeps_pause_and_records_a_readback_mismatch(rollback_fixture, monkeypatch):
    args, state, _ = rollback_fixture
    old = state["index"]
    observed = iter([old, old, "sha256:" + "f" * 64])
    monkeypatch.setattr(release, "channel", lambda *args: next(observed))
    with pytest.raises(release.PromotionFailure, match="readback differs"):
        release.rollback(args)
    result = state["receipts"][-1]
    assert result["decision"] == "publication-uncertain"
    assert result["registry_readback"] == "sha256:" + "f" * 64
    assert state["workflow"] == "disabled_manually"


def report_files(directory, platform="darwin-arm64"):
    directory.mkdir()
    (directory / "guest").mkdir()
    descriptor = {"digest": "sha256:" + "c" * 64, "size": 10, "mediaType": "fixture"}
    frozen = {"status": "selected", "platform": platform, "host": {"source_revision": "b" * 40, "compatibility": "v1",
               "executables_sha256": {"safeyolo": "d" * 64}}, "guest": {"index": INDEX, "child": descriptor,
               "archive": descriptor, "compatibility": "v1"}}
    installed = {"guest": {name: {key: source[key] for key in ("digest", "size")} for name, source in
                          (("index", INDEX), ("manifest", descriptor), ("archive", descriptor))}, "platform": platform,
                 "installed_files_sha256": frozen["host"]["executables_sha256"], "host_source_revision": "b" * 40,
                 "profile": "production"}
    run = {"exit": 0, "lane": "vz", "controller_dirty": False, "controller_revision": "e" * 40,
           "host_id": "physical-test-mac", "host_system": "Darwin", "host_architecture": "arm64",
           "finished_at": NOW.isoformat()}
    sections = {"source_revision": "b" * 40, "lane": "vz", "sections": [{"section": "isolation", "exit": 0, "result": "passed"}]}
    for name, value in (("selection.json", frozen), ("installed-inputs.json", installed), ("retained-run.json", run),
                        ("guest/installed-sections.json", sections)):
        (directory / name).write_text(json.dumps(value))
    return frozen, installed, run, sections


@pytest.mark.parametrize("fault", [None, "package-only", "wrong-archive", "wrong-host", "failed-cleanup", "dirty-controller"])
def test_smoke_receipt_uses_existing_installed_reports(tmp_path, fault):
    reports = tmp_path / "physical"
    frozen, installed, run, sections = report_files(reports)
    if fault == "package-only":
        run["lane"] = "package"
    if fault == "wrong-archive":
        installed["guest"]["archive"]["size"] += 1
    if fault == "wrong-host":
        installed["host_source_revision"] = "f" * 40
    if fault == "failed-cleanup":
        sections["sections"][0]["result"] = "cleanup_failure"
    if fault == "dirty-controller":
        run["controller_dirty"] = True
    for name, value in (("installed-inputs.json", installed), ("retained-run.json", run), ("guest/installed-sections.json", sections)):
        (reports / name).write_text(json.dumps(value))
    gate_url = "https://github.com/craigbalding/safeyolo/issues/1104#issuecomment-123"
    if fault:
        with pytest.raises(ValueError):
            release.smoke_result(reports, gate_url)
    else:
        result = release.smoke_result(reports, gate_url)
        assert result["index_digest"] == frozen["guest"]["index"]["digest"]
        assert result["host_id"] == "physical-test-mac" and result["lane"] == "vz"


def test_failed_install_reports_its_run_before_requiring_installed_reports(tmp_path):
    reports = tmp_path / "failed-install"
    _, _, run, _ = report_files(reports)
    run["exit"] = 2
    (reports / "retained-run.json").write_text(json.dumps(run))
    (reports / "installed-inputs.json").unlink()
    (reports / "guest/installed-sections.json").unlink()
    with pytest.raises(ValueError, match="successful retained installed guest run"):
        release.smoke_result(reports, "https://example.test/failed-run")


def test_receipt_retry_looks_up_the_original_stage_attempt(monkeypatch):
    monkeypatch.setenv("GITHUB_RUN_ID", "123")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "3")
    def jobs(endpoint, field):
        assert endpoint == "actions/runs/123/attempts/1/jobs?per_page=100" and field == "jobs"
        return [{"name": "stage", "id": 456}]
    monkeypatch.setattr(release.selection, "pages", jobs)
    identity = release.producer("stage", 1)
    assert identity["run_attempt"] == 1 and identity["job_id"] == 456


@pytest.mark.parametrize("mismatch", [None, "run_id", "run_attempt", "job_id", "repository", "workflow"])
def test_inspection_locates_historical_subject_by_exact_job_attempt(tmp_path, monkeypatch, capsys, mismatch):
    historical, current = candidate(digit="b"), candidate(digit="c")
    origin = {"repository": release.selection.REPOSITORY, "workflow": release.selection.GUEST_WORKFLOW,
              "run_id": 123, "run_attempt": 2, "job_id": 456}
    recorded = {**origin, **({mismatch: "different"} if mismatch else {})}
    decision = {"decision": "held", "index_digest": historical["index"]["digest"], "producer": recorded}
    monkeypatch.setattr(release.selection, "gh", lambda endpoint: {
        "name": "promote", "id": 456, "run_id": 123, "run_attempt": 2, "html_url": "https://example.invalid/promotion"})
    monkeypatch.setattr(release, "command", lambda *args: json.dumps({"tags": ["compat-v1", "guest-2026-10-26.1", "guest-2026-10-15.1"]}))
    def manifest(reference):
        assert not reference.endswith(":compat-v1")
        selected = historical if reference.endswith(":guest-2026-10-15.1") else current
        return selected["index"], {"annotations": {"source": selected["source_revision"]}}
    monkeypatch.setattr(release.selection, "manifest", manifest)
    def records(index, kind, *, include_attachment):
        assert include_attachment
        if kind == release.DECISION and index == historical["index"]:
            return [{"receipt": decision}]
        return []
    monkeypatch.setattr(release.selection, "records", records)
    monkeypatch.setattr(release, "channel", lambda *args: pytest.fail("historical inspection read the current channel"))
    monkeypatch.setattr(release, "attach", lambda *args: pytest.fail("inspection wrote an attachment"))
    monkeypatch.setattr(release, "verify_content", lambda *args: pytest.fail("inspection invoked the native verifier"))
    summary = tmp_path / "summary"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setattr(sys, "argv", ["guest_release.py", "inspect", "--promotion-job", "456"])
    if mismatch:
        with pytest.raises(SystemExit) as stopped:
            release.main()
        assert stopped.value.code == 2
    else:
        release.main()
    output = capsys.readouterr().out
    result = json.loads(output)
    assert result["requested_promotion"] == origin
    assert summary.read_text() == "```json\n" + output + "```\n"
    if mismatch:
        assert result["matches"] == [] and "unknown" in result["reason"]
    else:
        assert len(result["matches"]) == 1
        assert result["matches"][0]["index"] == historical["index"]
        assert result["matches"][0]["promotion"] == [decision]


@pytest.mark.parametrize("state,controller,host,expected", [
    ("missing", "c" * 40, "d" * 40, True),
    ("failed", "c" * 40, "d" * 40, True),
    ("failed", "b" * 40, "b" * 40, False),
    ("failed", "b" * 40, "d" * 40, True),
    ("passed", "c" * 40, "d" * 40, False),
])
def test_daily_slot_retries_eligible_smoke_once_per_repaired_inputs(monkeypatch, producer, state, controller, host, expected):
    value, newer = candidate(), candidate(86400, "d")
    proof = evidence(value)
    proof[0].update(result=state, controller_revision="b" * 40)
    monkeypatch.setattr(release.selection, "datetime", SimpleNamespace(now=lambda zone: NOW, fromisoformat=datetime.fromisoformat))
    monkeypatch.setattr(release.selection, "records", lambda *args: [] if state == "missing" else proof)
    selected = release.selection.smoke_retry([(newer, {}), (value, {})], "linux-amd64", "master", controller, host)
    assert (selected == value) == expected
    # Scheduling cannot promote a missing, failed, or mismatched exact record.
    monkeypatch.setattr(release, "verify_operator", lambda actor: None)
    if state == "passed":
        assert release.gates(value, proof, "master") == proof
    else:
        with pytest.raises(ValueError):
            release.gates(value, [] if state == "missing" else proof, "master")
        proof[0].update(result="passed", finished_at=NOW.isoformat())
        assert release.gates(value, proof, "master") == proof


def test_retry_keeps_quarantine_and_does_not_fall_back_to_older_green(monkeypatch, producer):
    old, eligible, young = candidate(3 * 86400, "a"), candidate(172800, "b"), candidate(172799, "c")
    monkeypatch.setattr(release.selection, "datetime", SimpleNamespace(now=lambda zone: NOW, fromisoformat=datetime.fromisoformat))
    reads = []
    def records(index, kind):
        reads.append(index)
        return []
    monkeypatch.setattr(release.selection, "records", records)
    assert release.selection.smoke_retry([(young, {})], "linux-amd64", "master", "c" * 40, "d" * 40) is None
    assert not reads
    assert release.selection.smoke_retry([(old, {}), (young, {}), (eligible, {})], "linux-amd64", "master", "c" * 40, "d" * 40) == eligible
    assert reads == [eligible["index"]]


def test_retry_rejects_receipt_identity_failure(monkeypatch, producer):
    value = candidate()
    proof = evidence(candidate(digit="f"))
    monkeypatch.setattr(release.selection, "datetime", SimpleNamespace(now=lambda zone: NOW, fromisoformat=datetime.fromisoformat))
    monkeypatch.setattr(release.selection, "records", lambda *args: proof)
    with pytest.raises(ValueError, match="identity differs"):
        release.selection.smoke_retry([(value, {})], "linux-amd64", "master", "c" * 40, "d" * 40)


def test_failed_exact_candidate_retries_then_reaches_normal_promotion(tmp_path, monkeypatch):
    value, state, args = promotion_fixture(tmp_path, monkeypatch)
    newer = candidate(86400, "d")
    platforms = [{"platform": {"os": p.split("-")[0], "architecture": p.split("-")[1]}}
                 for p in release.selection.PLATFORMS]
    content = {"manifests": platforms, "annotations": {}}
    monkeypatch.setattr(release.selection, "staged_guest_candidates", lambda *args: ([(newer, content), (value, content)], []))
    monkeypatch.setattr(release.selection, "datetime", SimpleNamespace(now=lambda zone: NOW, fromisoformat=datetime.fromisoformat))
    monkeypatch.setattr(release.selection, "verify_producer", lambda *args, **kwargs: {
        "started_at": (NOW - timedelta(days=5)).isoformat(), "completed_at": NOW.isoformat()})
    monkeypatch.setattr(release.selection, "guest_child", lambda *args: {})
    proof = evidence(value)
    proof[0].update(result="failed", controller_revision="b" * 40)
    monkeypatch.setattr(release.selection, "records", lambda *args: proof)
    with pytest.raises(release.PromotionFailure, match="failed"):
        release.promote(args)
    assert state["writes"] == []
    selected = release.selection.select_guest("v1", "linux-amd64", "master", None,
                                             retry_inputs=("c" * 40, "d" * 40))
    assert selected["index"] == value["index"] and selected["selection_reason"] == "eligible-retry"
    # The next attempt with these exact inputs is bounded, even if it fails.
    proof.append({**proof[0], "controller_revision": "c" * 40,
                  "host": {**proof[0]["host"], "source_revision": "d" * 40, "archive": {"sha256": "d" * 64}},
                  "finished_at": NOW.isoformat()})
    selected = release.selection.select_guest("v1", "linux-amd64", "master", None,
                                             retry_inputs=("c" * 40, "d" * 40))
    assert selected["index"] == newer["index"] and selected["selection_reason"] == "newest-staged"
    # An explicit dispatch still selects its exact requested digest.
    monkeypatch.setattr(release.selection, "staged_guest_candidates", lambda *args: ([(value, content)], []))
    assert release.selection.select_guest("v1", "linux-amd64", "master", value["index"]["digest"],
                                         retry_inputs=("c" * 40, "d" * 40))["selection_reason"] == "explicit"
    proof[-1].update(result="passed")
    assert release.promote(args)["decision"] == "promoted"
    assert len(state["writes"]) == 1
