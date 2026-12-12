"""Exercise the actual push reuse command with Git and exact-attempt API records."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tools import reuse_native_validation as reuse

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/proxy-rust.yml").read_text())
RECHECK_WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/native-validation-recheck.yml").read_text())
FLAGS = dict.fromkeys(
    (
        "rust",
        "guest",
        "guest_command_tests",
        "linux",
        "macos",
        "policy_unit_tests",
        "policy_tests",
        "policy_matching_tests",
        "coord_tests",
        "project_tests",
        "project_launch_tests",
        "circuit_tests",
    ),
    "true",
)


@pytest.fixture
def push(tmp_path):
    source = tmp_path / "source"
    (source / "scripts").mkdir(parents=True)
    (source / "tools").mkdir()
    shutil.copyfile(ROOT / "tools/reuse_native_validation.py", source / "tools/reuse_native_validation.py")
    shutil.copyfile(ROOT / "scripts/select_blackbox_artifacts.py", source / "scripts/select_blackbox_artifacts.py")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=source, text=True).strip()

    git("init", "-q")
    git("config", "user.name", "CI fixture")
    git("config", "user.email", "fixture@example.invalid")
    git("add", ".")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    (source / "control.rs").write_text("candidate\n")
    git("add", ".")
    git("commit", "-qm", "PR head")
    pr_head, tree = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
    head = git("commit-tree", tree, "-p", base, "-m", "squash merge")
    git("update-ref", "HEAD", head)
    repository = {"full_name": reuse.REPOSITORY}
    prior = {
        "id": 20,
        "run_attempt": 2,
        "path": reuse.HOST_WORKFLOW,
        "event": "pull_request",
        "head_sha": pr_head,
        "head_repository": repository,
        "workflow_id": 30,
        "status": "completed",
        "conclusion": "success",
        "updated_at": "2026-12-11T00:02:00Z",
        "pull_requests": [],
    }
    current = dict(
        prior,
        id=10,
        run_attempt=1,
        event="push",
        head_sha=head,
        head_branch="master",
        status="in_progress",
        conclusion=None,
    )
    pr = {
        "number": 1975,
        "merge_commit_sha": head,
        "merged_at": "2026-12-11T00:03:00Z",
        "base": {"ref": "master", "sha": base, "repo": repository},
        "head": {"sha": pr_head, "repo": repository},
    }
    jobs = []
    for key in ("native-changes", "focused-pr", "macos-pr"):
        steps = [
            {"name": step["name"], "conclusion": "success", "completed_at": "2026-12-11T00:01:00Z"}
            for step in WORKFLOW["jobs"][key]["steps"]
            if "name" in step
        ]
        jobs.append(
            {
                "id": 40 if key == "native-changes" else 41 if key == "focused-pr" else 42,
                "name": WORKFLOW["jobs"][key]["name"],
                "steps": steps,
                "status": "completed",
                "conclusion": "success",
                "completed_at": "2026-12-11T00:02:00Z",
            }
        )
    routes = {
        "actions/runs/10/attempts/1": current,
        "actions/jobs/40/logs": f"2026-12-11T00:00:00Z ##[group]Run bash scripts/select_native_checks.sh\n2026-12-11T00:00:00Z   BASE: {base}\n2026-12-11T00:00:00Z   EVENT: pull_request\n2026-12-11T00:00:00Z ##[endgroup]\n",
        f"commits/{head}/pulls?per_page=100": [pr],
        f"actions/workflows/proxy-rust.yml/runs?event=pull_request&head_sha={pr_head}&per_page=10": {
            "workflow_runs": [prior]
        },
        "actions/runs/20/attempts/2": prior,
        "actions/runs/20/attempts/2/jobs?per_page=100": [{"jobs": jobs}],
    }
    commands = tmp_path / "commands"
    commands.mkdir()
    gh = commands / "gh"
    gh.write_text(
        f"#!{sys.executable}\n"
        + """import json, os, sys
from pathlib import Path
endpoint = sys.argv[-1].removeprefix("repos/craigbalding/safeyolo/")
with open(os.environ["API_CALLS"], "a") as calls: calls.write(endpoint + "\\n")
if os.environ.get("API_FAILURE"): raise SystemExit(37)
supports_escapes = os.environ.get("GH_LOG_ESCAPES") == "true"
if endpoint == "--help":
    print("--allow-escape-sequences" if supports_escapes else "GitHub API options")
    raise SystemExit(0)
if endpoint.endswith("/logs") and ("--allow-escape-sequences" in sys.argv) != supports_escapes:
    raise SystemExit(2)
value = json.loads(Path(os.environ["API_ROUTES"]).read_text())[endpoint]
print(value if isinstance(value, str) else json.dumps(value))
"""
    )
    gh.chmod(0o755)
    environment = os.environ | {
        "PATH": f"{commands}:{os.environ['PATH']}",
        "API_ROUTES": str(tmp_path / "api.json"),
        "API_CALLS": str(tmp_path / "calls"),
        "GITHUB_REPOSITORY": reuse.REPOSITORY,
        "GITHUB_SHA": head,
        "BASE": base,
        "DEFAULT_BRANCH": "master",
        "GITHUB_RUN_ID": "10",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_OUTPUT": str(tmp_path / "outputs"),
        "NATIVE_SELECTION": json.dumps(FLAGS),
    }

    def run():
        Path(environment["API_ROUTES"]).write_text(json.dumps(routes))
        Path(environment["GITHUB_OUTPUT"]).unlink(missing_ok=True)
        result = subprocess.run(
            [sys.executable, "tools/reuse_native_validation.py"],
            cwd=source,
            env=environment,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0, result.stderr
        outputs = dict(line.split("=", 1) for line in Path(environment["GITHUB_OUTPUT"]).read_text().splitlines())
        return outputs, result

    def replace_pr_head(revision):
        old = pr["head"]["sha"]
        pr["head"]["sha"] = prior["head_sha"] = revision
        routes[f"actions/workflows/proxy-rust.yml/runs?event=pull_request&head_sha={revision}&per_page=10"] = routes.pop(
            f"actions/workflows/proxy-rust.yml/runs?event=pull_request&head_sha={old}&per_page=10")

    return {
        "routes": routes,
        "pr": pr,
        "prior": prior,
        "current": current,
        "jobs": jobs,
        "run": run,
        "environment": environment,
        "git": git,
        "head": head,
        "pr_head": pr_head,
        "base": base,
        "tree": tree,
        "replace_pr_head": replace_pr_head,
    }


@pytest.mark.parametrize("supports_escapes", ["false", "true"])
def test_same_parent_tree_reuses_exact_completed_attempt_without_actions_pr_field(push, supports_escapes):
    push["environment"]["GH_LOG_ESCAPES"] = supports_escapes
    selected, result = push["run"]()
    assert selected == {"reuse_linux": "true", "reuse_macos": "true"}
    assert "/actions/runs/20/attempts/2" in result.stdout
    calls = Path(push["environment"]["API_CALLS"]).read_text()
    assert f"commits/{push['head']}/pulls" in calls
    assert "actions/runs/20/attempts/2/jobs?per_page=100" in calls
    assert "/artifacts" not in calls


@pytest.mark.parametrize(
    "case",
    [
        "tree",
        "push-parent",
        "fork",
        "workflow",
        "workflow-id",
        "event",
        "run-head",
        "run-repository",
        "attempt",
        "push-workflow",
        "missing-pr",
        "api-failure",
        "comparison",
        "missing-logs",
        "unrelated-log-group",
        "selector",
    ],
)
def test_unproved_validation_keeps_normal_jobs(push, case):
    prior, pr = push["prior"], push["pr"]
    if case == "tree":
        tree = push["git"]("rev-parse", f"{push['base']}^{{tree}}")
        revision = push["git"]("commit-tree", tree, "-p", push["base"], "-m", "different tree")
        push["replace_pr_head"](revision)
    elif case == "push-parent":
        push["environment"]["BASE"] = "c" * 40
    elif case == "fork":
        pr["head"]["repo"] = {"full_name": "other/safeyolo"}
    elif case == "workflow":
        prior["path"] = ".github/workflows/other.yml"
    elif case == "workflow-id":
        prior["workflow_id"] = 31
    elif case == "event":
        prior["event"] = "workflow_dispatch"
    elif case == "run-head":
        prior["head_sha"] = "e" * 40
    elif case == "run-repository":
        prior["head_repository"] = {"full_name": "other/safeyolo"}
    elif case == "attempt":
        push["routes"]["actions/runs/20/attempts/2"] = dict(prior, run_attempt=3)
    elif case == "push-workflow":
        push["current"]["path"] = ".github/workflows/other.yml"
    elif case == "missing-pr":
        push["routes"][f"commits/{push['head']}/pulls?per_page=100"] = []
    elif case == "api-failure":
        push["environment"]["API_FAILURE"] = "true"
    elif case == "comparison":
        push["routes"]["actions/jobs/40/logs"] = push["routes"]["actions/jobs/40/logs"].replace(push["base"], push["pr_head"])
    elif case == "missing-logs":
        push["routes"]["actions/jobs/40/logs"] = "BASE: " + push["base"]
    elif case == "unrelated-log-group":
        push["routes"]["actions/jobs/40/logs"] = push["routes"]["actions/jobs/40/logs"].replace(
            "Run bash scripts/select_native_checks.sh", "Run an unrelated command")
    elif case == "selector":
        push["jobs"][0]["conclusion"] = "failure"
    assert push["run"]()[0] == {"reuse_linux": "false", "reuse_macos": "false"}


@pytest.mark.parametrize(("platform", "witness_name"), [
    ("linux", "Test workflow, fixture, deletion, and blackbox runner boundaries"),
    ("linux", "Test the affected policy implementation after a shared build"),
    ("linux", "Test guest command staging and bounded native recovery"),
    ("linux", "Check native guest command operations"),
    ("macos", "Verify the native socket relay"),
])
@pytest.mark.parametrize(
    "case", ["missing-step", "skipped-step", "failed-step", "late-step", "failed-job", "duplicate-job", "duplicate-step"]
)
def test_each_platform_requires_its_selected_witnesses(push, platform, witness_name, case):
    job = next(job for job in push["jobs"] if job["name"] == reuse.JOB_NAMES[platform])
    witness = next(step for step in job["steps"] if step["name"] == witness_name)
    if case == "missing-step":
        job["steps"].remove(witness)
    elif case == "skipped-step":
        witness["conclusion"] = "skipped"
    elif case == "failed-step":
        witness["conclusion"] = "failure"
    elif case == "late-step":
        witness["completed_at"] = "2026-12-11T00:04:00Z"
    elif case == "failed-job":
        job["conclusion"] = "failure"
    elif case == "duplicate-job":
        push["jobs"].append(job)
    elif case == "duplicate-step":
        job["steps"].append(witness)
    other = "macos" if platform == "linux" else "linux"
    assert push["run"]()[0] == {f"reuse_{platform}": "false", f"reuse_{other}": "true"}


@pytest.mark.parametrize("flag", ["rust", "policy_unit_tests"])
def test_unselected_policy_witness_keeps_unrelated_validation_reuse(push, flag):
    push["environment"]["NATIVE_SELECTION"] = json.dumps(FLAGS | {flag: "false"})
    job = next(job for job in push["jobs"] if job["name"] == reuse.JOB_NAMES["linux"])
    job["steps"] = [step for step in job["steps"]
                    if step["name"] != "Test the affected policy implementation after a shared build"]
    assert push["run"]()[0] == {"reuse_linux": "true", "reuse_macos": "true"}


@pytest.mark.parametrize(("flag", "witness"), [
    ("guest", "Test guest command staging and bounded native recovery"),
    ("guest_command_tests", "Check native guest command operations"),
])
def test_unselected_guest_witness_keeps_the_other_guest_requirement(push, flag, witness):
    push["environment"]["NATIVE_SELECTION"] = json.dumps(FLAGS | {flag: "false"})
    job = next(job for job in push["jobs"] if job["name"] == reuse.JOB_NAMES["linux"])
    job["steps"] = [step for step in job["steps"] if step["name"] != witness]
    assert push["run"]()[0] == {"reuse_linux": "true", "reuse_macos": "true"}


@pytest.mark.parametrize("defect", [
    None, "missing-platform", "pending", "late", "wrong-attempt", "failed-job", "duplicate-job",
    "missing-witness", "skipped-witness", "failed-witness", "late-witness", "duplicate-witness",
])
def test_hyperlight_reuses_both_completed_pr_witnesses(push, defect):
    push["environment"]["NATIVE_SELECTION"] = json.dumps({"hyperlight": "true"})
    for job_id, name in enumerate(reuse.HYPERLIGHT_JOBS, start=80):
        push["jobs"].append({
            "id": job_id, "name": name, "run_attempt": 2,
            "status": "completed", "conclusion": "success", "completed_at": "2026-12-11T00:02:00Z",
            "steps": [{"name": reuse.HYPERLIGHT_WITNESS, "conclusion": "success",
                       "completed_at": "2026-12-11T00:01:00Z"}],
        })
    job = push["jobs"][-1]
    if defect == "missing-platform":
        push["jobs"].pop()
    elif defect == "pending":
        job.update(status="in_progress", conclusion=None)
    elif defect == "late":
        job["completed_at"] = "2026-12-11T00:04:00Z"
    elif defect == "wrong-attempt":
        job["run_attempt"] = 1
    elif defect == "failed-job":
        job["conclusion"] = "failure"
    elif defect == "duplicate-job":
        push["jobs"].append(dict(job))
    elif defect == "missing-witness":
        job["steps"].clear()
    elif defect == "skipped-witness":
        job["steps"][0]["conclusion"] = "skipped"
    elif defect == "failed-witness":
        job["steps"][0]["conclusion"] = "failure"
    elif defect == "late-witness":
        job["steps"][0]["completed_at"] = "2026-12-11T00:04:00Z"
    elif defect == "duplicate-witness":
        job["steps"].append(dict(job["steps"][0]))
    selected, result = push["run"]()
    assert (selected.get("reuse_hyperlight") == "true") == (defect is None)
    assert selected["reuse_linux"] == selected["reuse_macos"] == "false"
    assert not any(key.startswith("pending_") for key in selected)
    assert not result.stderr


def test_reuse_wiring_keeps_producers_and_unknown_diff_refusal():
    jobs = WORKFLOW["jobs"]
    selector = jobs["native-changes"]
    steps = selector["steps"]
    reuse_step = next(step for step in steps if step.get("id") == "pr-validation")
    comparison = next(step for step in steps if step.get("id") == "changes")
    assert steps.index(comparison) < steps.index(reuse_step)
    assert reuse_step["if"] == (
        "github.event_name == 'push' && "
        "(steps.changes.outputs.rust == 'true' || steps.changes.outputs.guest == 'true' || "
        "steps.changes.outputs.linux == 'true' || steps.changes.outputs.macos == 'true' || "
        "steps.changes.outputs.hyperlight == 'true')"
    )
    assert not reuse_step.get("continue-on-error")
    assert reuse_step["env"]["NATIVE_SELECTION"] == "${{ toJSON(steps.changes.outputs) }}"
    assert "reuse_linux != 'true'" in jobs["focused-pr"]["if"]
    assert "reuse_macos != 'true'" in jobs["macos-pr"]["if"]
    assert "reuse_hyperlight != 'true'" in jobs["hyperlight-adapter"]["if"]
    adapter = jobs["hyperlight-adapter"]
    called = yaml.safe_load((ROOT / adapter["uses"]).read_text())["jobs"]["check"]
    assert not any("upload-artifact" in step.get("uses", "") for step in called["steps"])
    assert reuse.HYPERLIGHT_JOBS == tuple(
        f"{adapter['name']} / {called['name'].replace('${{ matrix.os }}', platform)}"
        for platform in called["strategy"]["matrix"]["os"]
    )
    for key in (
        "host-executor",
        "policy-control",
        "coord-client",
        "project-contracts",
        "guest-inputs",
        "package-inputs",
    ):
        assert "reuse_" not in jobs[key]["if"]
    for platform, key in (("linux", "focused-pr"), ("macos", "macos-pr")):
        actual = {
            step["name"]
            for step in jobs[key]["steps"]
            if step.get("name", "").startswith(("Test ", "Check ", "Verify ", "Compile ", "Qualify "))
        }
        actual -= {"Check space for patched runtime", "Verify stock installed Linux guest proxy relay"}
        assert reuse.required_witnesses(FLAGS, platform) == actual


@pytest.mark.parametrize("lookup_exit", [0, 124, 17])
@pytest.mark.parametrize("job", ["native-changes", "recheck"])
def test_lookup_time_or_tool_failure_keeps_normal_validation(tmp_path, lookup_exit, job):
    workflow = WORKFLOW if job == "native-changes" else RECHECK_WORKFLOW
    step = next(step for step in workflow["jobs"][job]["steps"] if step.get("id") == "pr-validation")
    timeout = tmp_path / "timeout"
    timeout.write_text('#!/bin/sh\ntest "$1" = 60s || exit 99\nexit "$LOOKUP_EXIT"\n')
    timeout.chmod(0o755)
    output = tmp_path / "outputs"
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path,
                            env=os.environ | {"PATH": f"{tmp_path}:{os.environ['PATH']}",
                                              "GITHUB_OUTPUT": str(output), "LOOKUP_EXIT": str(lookup_exit)},
                            capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stderr
    if lookup_exit:
        expected = "reuse_linux=false\nreuse_macos=false\n"
        if job == "native-changes":
            expected += "reuse_hyperlight=false\n"
        assert output.read_text() == expected
    else:
        assert not output.exists()


@pytest.mark.parametrize("overall", ["pending", "failure", "late"])
def test_completed_platform_does_not_wait_for_whole_workflow(push, overall):
    push["prior"].update(status="in_progress", conclusion=None, updated_at="2026-12-11T00:04:00Z")
    linux = next(job for job in push["jobs"] if job["name"] == reuse.JOB_NAMES["linux"])
    if overall == "pending":
        linux.update(status="in_progress", conclusion=None, completed_at=None)
    elif overall == "failure":
        linux["conclusion"] = "failure"
        push["prior"].update(status="completed", conclusion="failure")
    else:
        linux["completed_at"] = "2026-12-11T00:04:00Z"
        push["prior"].update(status="completed", conclusion="success")
    assert push["run"]()[0] == {"reuse_linux": "false", "reuse_macos": "true"}


@pytest.mark.parametrize("platform,queue_lane", [("linux", "ubuntu"), ("macos", "macos")])
@pytest.mark.parametrize("final", ["passed", "failed", "cancelled", "missing-witness", "missing-job", "pending", "api-failure", "wrong-job", "new-start", "wrong-attempt"])
def test_queued_recheck_accepts_only_the_original_passed_platform_job(push, platform, queue_lane, final):
    target = next(job for job in push["jobs"] if job["name"] == reuse.JOB_NAMES[platform])
    other = "macos" if platform == "linux" else "linux"
    target.update(status="in_progress", conclusion=None, completed_at=None, run_attempt=2,
                  started_at="2026-12-11T00:01:00Z")
    values, _ = push["run"]()
    assert values.pop(f"reuse_{other}") == "true"
    assert values.pop(f"reuse_{platform}") == "false"
    deferred = values.pop(f"pending_{queue_lane}")
    assert not values
    assert json.loads(deferred) == {
        "head": push["pr_head"], "id": 20, "run_attempt": 2, "job": target["id"], "started_at": target["started_at"],
    }

    push["environment"].update(DEFERRED_VALIDATION=deferred, DEFERRED_PLATFORM=platform)
    target.update(status="completed", conclusion="success", completed_at="2026-12-11T00:08:00Z")
    for step in target["steps"]:
        step["completed_at"] = "2026-12-11T00:07:00Z"
    if final in ("failed", "cancelled"):
        target["conclusion"] = "failure" if final == "failed" else final
    elif final == "missing-witness":
        required = next(step for step in target["steps"] if step["name"] in reuse.required_witnesses(FLAGS, platform))
        required["conclusion"] = "skipped"
    elif final == "missing-job":
        push["jobs"].remove(target)
    elif final == "pending":
        target.update(status="in_progress", conclusion=None, completed_at=None)
    elif final == "api-failure":
        push["environment"]["API_FAILURE"] = "true"
    elif final == "wrong-job":
        target["id"] += 1
    elif final == "new-start":
        target["started_at"] = "2026-12-11T00:04:00Z"
    elif final == "wrong-attempt":
        push["prior"]["run_attempt"] += 1
    result, _ = push["run"]()
    assert result == {f"reuse_{platform}": "true" if final == "passed" else "false", f"reuse_{other}": "false"}


@pytest.mark.parametrize("platform", ["linux", "macos"])
@pytest.mark.parametrize("started_at,attempt,expected", [
    ("2026-12-11T00:01:00Z", 2, "true"),
    ("2026-12-11T00:04:00Z", 2, "false"),
    ("2026-12-11T00:01:00Z", 3, "false"),
])
def test_available_post_merge_result_requires_an_original_started_job(push, platform, started_at, attempt, expected):
    target = next(job for job in push["jobs"] if job["name"] == reuse.JOB_NAMES[platform])
    other = "macos" if platform == "linux" else "linux"
    target.update(started_at=started_at, run_attempt=attempt, completed_at="2026-12-11T00:07:00Z")
    assert push["run"]()[0] == {f"reuse_{platform}": expected, f"reuse_{other}": "true"}


def test_pending_platforms_record_original_attempts_independently(push):
    ids = {}
    for platform, queue_lane in (("linux", "ubuntu"), ("macos", "macos")):
        target = next(job for job in push["jobs"] if job["name"] == reuse.JOB_NAMES[platform])
        target.update(status="in_progress", conclusion=None, completed_at=None, run_attempt=2,
                      started_at="2026-12-11T00:01:00Z")
        ids[f"pending_{queue_lane}"] = target["id"]
    result, _ = push["run"]()
    assert {key: json.loads(result[key])["job"] for key in ids} == ids
    assert result["reuse_linux"] == result["reuse_macos"] == "false"


@pytest.mark.parametrize("platform,queue_lane,other_queue", [("macos", "macos", "ubuntu"), ("linux", "ubuntu", "macos")])
def test_platform_finishes_and_rechecks_while_its_sibling_is_still_running(push, platform, queue_lane, other_queue):
    push["prior"].update(status="in_progress", conclusion=None)
    for job in push["jobs"][1:]:
        job.update(status="in_progress", conclusion=None, completed_at=None, run_attempt=2,
                   started_at="2026-12-11T00:01:00Z")
    queued, _ = push["run"]()
    target = next(job for job in push["jobs"] if job["name"] == reuse.JOB_NAMES[platform])
    target.update(status="completed", conclusion="success", completed_at="2026-12-11T00:08:00Z")
    for step in target["steps"]:
        step["completed_at"] = "2026-12-11T00:07:00Z"
    ready, _ = push["run"]()
    assert ready[f"reuse_{platform}"] == "true"
    assert f"pending_{queue_lane}" not in ready
    assert ready[f"pending_{other_queue}"] == queued[f"pending_{other_queue}"]

    push["environment"].update(DEFERRED_PLATFORM=platform, DEFERRED_VALIDATION=queued[f"pending_{queue_lane}"])
    Path(push["environment"]["API_CALLS"]).unlink()
    confirmed, _ = push["run"]()
    assert confirmed == {f"reuse_{key}": str(key == platform).lower() for key in reuse.JOB_NAMES}
    calls = Path(push["environment"]["API_CALLS"]).read_text()
    assert "actions/runs/20/attempts/2/jobs?per_page=100" in calls
    assert "actions/workflows/" not in calls


@pytest.mark.parametrize("job_key,platform,queue_lane", [("focused-pr", "linux", "ubuntu"), ("macos-pr", "macos", "macos")])
def test_platform_recheck_only_waits_behind_the_original_platform_job(job_key, platform, queue_lane):
    jobs = WORKFLOW["jobs"]
    target = jobs[job_key]
    check = f"recheck-{queue_lane}"
    pending = f"pending_{queue_lane}"
    recheck = jobs[check]
    assert target["concurrency"] == {
        "group": "safeyolo-native-" + queue_lane + "-${{ github.event.pull_request.head.sha || github.sha }}", "queue": "max",
    }
    assert recheck["uses"] == "./.github/workflows/native-validation-recheck.yml"
    assert recheck["with"] == {
        "platform": platform,
        "pending": "${{ needs.native-changes.outputs." + pending + " }}",
        "selection": "${{ toJSON(needs.native-changes.outputs) }}",
    }
    called = RECHECK_WORKFLOW["jobs"]["recheck"]
    assert called["concurrency"] == {
        "group": ("safeyolo-native-${{ inputs.platform == 'linux' && 'ubuntu' || 'macos' }}-"
                  "${{ fromJSON(inputs.pending || '{}').head }}"),
        "queue": "max",
    }
    output = f"reuse_{platform}"
    assert RECHECK_WORKFLOW[True]["workflow_call"]["outputs"][output]["value"] == "${{ jobs.recheck.outputs." + output + " }}"
    assert called["outputs"][output] == "${{ steps.pr-validation.outputs." + output + " }}"
    assert recheck["if"] == f"github.event_name == 'push' && needs.native-changes.outputs.{pending} != ''"
    assert target["needs"] == ["native-changes", check]
    assert "needs.native-changes.result == 'success'" in target["if"]
    assert f"needs.{check}.outputs.reuse_{platform} != 'true'" in target["if"]
    assert recheck["permissions"] == called["permissions"] == {
        "actions": "read", "contents": "read", "pull-requests": "read",
    }
    assert called["env"] == {
        "DEFERRED_PLATFORM": "${{ inputs.platform }}",
        "DEFERRED_VALIDATION": "${{ inputs.pending }}",
    }


def test_original_selector_base_and_effective_merge_base_establish_scope(push):
    git = push["git"]
    git("read-tree", push["base"])
    (Path(git("rev-parse", "--show-toplevel")) / "transient-input").write_text("intermediate only\n")
    git("add", "transient-input")
    intermediate_tree = git("write-tree")
    middle = git("commit-tree", intermediate_tree, "-p", push["base"], "-m", "earlier PR commit")
    revision = git("commit-tree", push["tree"], "-p", middle, "-m", "multi-commit PR")
    push["replace_pr_head"](revision)
    # The current PR payload is not the event base used by this exact run.
    push["pr"]["base"]["sha"] = push["head"]
    # An event base on another descendant branch still compares from the actual
    # merge base. The immediate PR parent and event base both differ from push.
    side = git("commit-tree", intermediate_tree, "-p", push["base"], "-m", "base advanced")
    push["routes"]["actions/jobs/40/logs"] = push["routes"]["actions/jobs/40/logs"].replace(push["base"], side)
    assert push["run"]()[0] == {"reuse_linux": "true", "reuse_macos": "true"}


def test_command_output_cannot_replace_the_actions_selector_header(push):
    push["routes"]["actions/jobs/40/logs"] += "\n  BASE: " + push["pr_head"] + "\n  EVENT: push\n"
    assert push["run"]()[0] == {"reuse_linux": "true", "reuse_macos": "true"}
