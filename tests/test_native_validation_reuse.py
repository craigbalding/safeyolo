"""Exercise the actual push reuse command with Git and exact-attempt API records."""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import select_ci_checks
from tools import reuse_native_validation as reuse

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/proxy-rust.yml").read_text())
RECHECK_WORKFLOW = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/native-validation-recheck.yml").read_text())
FLAGS = dict.fromkeys(
    (
        "rust",
        "delegated_expiry_tests",
        "runtime_private_tests",
        "runtime_integration_tests",
        "scheduler_accounting",
        "component_tests",
        "inspection_tests",
        "audit_tests",
        "archive_tests",
        "boot_tests",
        "flow_tests",
        "trace_tests",
        "client_tests",
        "dispatch_component_tests",
        "cli_commands_tests",
        "host_component_tests",
        "observations_tests",
        "traffic_view_tests",
        "credentials_tests",
        "tls_identity_tests",
        "host_platform_tests",
        "admin_api_tests",
        "http_proxy_tests",
        "coord_runtime_tests",
        "host_lifecycle_tests",
        "jobs_signals_tests",
        "proxy_app_tests",
        "operator_cli_component_tests",
        "guest",
        "guest_command_tests",
        "linux",
        "macos",
        "proxy_dependency_tests",
        "policy_unit_tests",
        "policy_tests",
        "policy_matching_tests",
        "coord",
        "coord_tests",
        "coord_policy_tests",
        "project_tests",
        "project_launch_tests",
        "circuit_tests",
        "circuit_unit_tests",
    ),
    "true",
)
FLAGS["runtime_test_targets"] = '["peer_support"]'


@pytest.mark.parametrize("targets", [None, "", "[]", '["nats_tls"]', '["peer_support"]'])
def test_support_proof_reuse_requires_the_selected_target(targets):
    witnesses = reuse.required_witnesses({"rust": "true", "runtime_test_targets": targets}, "linux")
    for name in ("Test support authority across four owners", "Count support authorization reads and compilations"):
        assert (name in witnesses) == (targets == '["peer_support"]')


@pytest.mark.parametrize("platform,expected", [("linux", True), ("macos", True), ("general", False)])
@pytest.mark.parametrize("native_input", ["tests/proxy_contracts/test_work_timeline.py", "scripts/select_blackbox_artifacts.py"])
@pytest.mark.parametrize("control", ["tests/test_ci_selection.py", "tests/test_proxy_rust_ci_events.py"])
def test_selector_test_correction_keeps_only_equivalent_native_evidence(monkeypatch, platform, expected, native_input, control):
    context = {"event": "pull_request", "head": "b" * 40}
    previous = {"head_sha": "a" * 40}
    controls = (control + "\0tools/reuse_native_validation.py\0tests/test_native_validation_reuse.py\0").encode()
    monkeypatch.setattr(reuse, "capture", lambda *_: controls)
    assert reuse.same_proof_inputs(context, previous, platform) is expected
    monkeypatch.setattr(reuse, "capture", lambda *_: controls + native_input.encode() + b"\0")
    assert not reuse.same_proof_inputs(context, previous, platform)


@pytest.fixture
def push(tmp_path):
    source = tmp_path / "source"
    (source / "scripts").mkdir(parents=True)
    (source / "tools").mkdir()
    shutil.copyfile(ROOT / "tools/reuse_native_validation.py", source / "tools/reuse_native_validation.py")
    shutil.copyfile(ROOT / "scripts/select_blackbox_artifacts.py", source / "scripts/select_blackbox_artifacts.py")
    shutil.copyfile(ROOT / "scripts/select_ci_checks.py", source / "scripts/select_ci_checks.py")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=source, text=True).strip()

    git("init", "-q", "--template=")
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
        "head_branch": "feature/proof",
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
        "head": {"sha": pr_head, "ref": "feature/proof", "repo": repository},
    }
    jobs = []
    for index, key in enumerate(("native-changes", "focused-pr", "macos-pr", *select_ci_checks.LINUX_VALIDATION_LANE_JOBS, *select_ci_checks.MACOS_VALIDATION_LANE_JOBS), start=40):
        steps = [
            {"name": step["name"], "conclusion": "success", "completed_at": "2026-12-11T00:01:00Z"}
            for step in WORKFLOW["jobs"][key]["steps"]
            if "name" in step
        ]
        jobs.append(
            {
                "id": index,
                "name": WORKFLOW["jobs"][key]["name"],
                "steps": steps,
                "run_attempt": 2,
                "status": "completed",
                "conclusion": "success",
                "completed_at": "2026-12-11T00:02:00Z",
            }
        )
    routes = {
        "actions/runs/10/attempts/1": current,
        "actions/jobs/40/logs": f"2026-12-11T00:00:00Z ##[group]Run bash scripts/select_native_checks.sh\n2026-12-11T00:00:00Z   BASE: {base}\n2026-12-11T00:00:00Z   EVENT: pull_request\n2026-12-11T00:00:00Z ##[endgroup]\n",
        f"commits/{head}/pulls?per_page=100": [pr],
        "actions/workflows/proxy-rust.yml/runs?event=pull_request&branch=feature%2Fproof&per_page=10": {
            "workflow_runs": [prior]
        },
        "actions/workflows/proxy-rust.yml/runs?event=workflow_dispatch&branch=feature%2Fproof&per_page=10": {"workflow_runs": []},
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
        pr["head"]["sha"] = prior["head_sha"] = revision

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


@pytest.mark.parametrize("changed", [None, "bootstrap", "marker", "fallback", "run"])
@pytest.mark.parametrize("deferred", [False, True])
def test_shared_macos_reuse_needs_completed_bootstrap_proof(push, changed, deferred):
    job = next(job for job in push["jobs"] if job["name"] == reuse.JOB_NAMES["macos"])
    build_lane = next(job for job in push["jobs"] if job["name"] == "Native macOS host and Coord contracts")
    push["jobs"].append({
        "name": "Coord client contracts (macos-latest)", "run_attempt": push["prior"]["run_attempt"],
        "status": "completed", "conclusion": "cancelled" if changed == "fallback" else "skipped",
    })
    if changed in {"bootstrap", "marker"}:
        name = ("Test current native Coord bootstrap and refusal boundaries on macOS" if changed == "bootstrap"
                else "Record the shared macOS Coord proof")
        next(step for step in build_lane["steps"] if step["name"] == name)["conclusion"] = "skipped"
    if changed == "run":
        push["prior"]["conclusion"] = "cancelled"
    if deferred:
        job["started_at"] = "2026-12-11T00:01:00Z"
        push["environment"].update(DEFERRED_PLATFORM="macos", DEFERRED_VALIDATION=json.dumps({
            "id": push["prior"]["id"], "head": push["pr_head"], "run_attempt": push["prior"]["run_attempt"],
            "job": job["id"], "started_at": job["started_at"],
        }))
    result, _ = push["run"]()
    if changed is None:
        assert result["reuse_macos"] == result["reuse_macos_coord"] == "true"
    else:
        assert "reuse_macos_coord" not in result
        assert result["reuse_macos"] == ("false" if changed == "bootstrap" else "true")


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
        prior["event"] = "schedule"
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


def platform_jobs(jobs: list[dict], platform: str) -> list[dict]:
    names = {reuse.JOB_NAMES[platform], *reuse.PLATFORM_LANE_JOBS.get(platform, ())}
    return [job for job in jobs if job["name"] in names]


@pytest.mark.parametrize(("platform", "witness_name"), [
    ("linux", "Test workflow, fixture, deletion, and blackbox runner boundaries"),
    ("linux", "Test native desktop and approval process contracts"),
    ("linux", "Test the retained-flow process contract after a shared build"),
    ("linux", "Test native OAuth refresh process contracts"),
    ("linux", "Test gateway grant activation and lifecycle"),
    ("linux", "Count gateway authorization reads and compilations"),
    ("linux", "Count Coord authorization reads and compilations"),
    ("linux", "Test focused runtime logic"),
    ("linux", "Test delegated credential expiry without application binaries"),
    ("linux", "Test retained delegated approval cases"),
    ("linux", "Test federated approval activation"),
    ("linux", "Count approval authorization reads and compilations"),
    ("linux", "Count scheduler policy reads and compilations"),
    ("linux", "Test the affected inspection component"),
    ("linux", "Test the affected audit component"),
    ("linux", "Test the affected guest archive component"),
    ("linux", "Test the affected boot component"),
    ("linux", "Test the affected Dispatch component"),
    ("linux", "Test the affected CLI commands component after a shared build"),
    ("linux", "Test the affected host component after a shared build"),
    ("linux", "Test the affected flow store component"),
    ("linux", "Test the affected request trace component"),
    ("linux", "Test the affected operator CLI component after a shared build"),
    ("linux", "Test the affected policy implementation after a shared build"),
    ("linux", "Test affected Coord implementation and direct MCP contracts"),
    ("linux", "Test real MCP, work authority and host supervision without Rust test compilation"),
    ("linux", "Test the affected circuit implementation alongside Coord"),
    ("linux", "Test guest command staging and bounded native recovery"),
    ("linux", "Check native guest command operations"),
    ("macos", "Verify the native socket relay"),
    ("macos", "Test current native Coord bootstrap and refusal boundaries on macOS"),
    ("macos", "Test the affected policy implementation alongside Coord on macOS"),
])
@pytest.mark.parametrize(
    "case", ["missing-step", "skipped-step", "failed-step", "late-step", "failed-job", "duplicate-job", "duplicate-step"]
)
def test_each_platform_requires_its_selected_witnesses(push, platform, witness_name, case):
    owner_jobs = platform_jobs(push["jobs"], platform)
    job, witness = next(
        (candidate, step)
        for candidate in owner_jobs
        for step in candidate["steps"]
        if step["name"] == witness_name
    )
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


@pytest.mark.parametrize("flag,witness", [
    ("cli_commands_tests", "Test the affected CLI commands component after a shared build"),
    ("host_component_tests", "Test the affected host component after a shared build"),
    ("admin_api_tests", "Test the affected admin API component"),
    ("http_proxy_tests", "Test the affected HTTP proxy component"),
])
@pytest.mark.parametrize("selected", [False, True])
def test_component_reuse_requires_only_selected_proof(push, selected, flag, witness):
    push["environment"]["NATIVE_SELECTION"] = json.dumps(FLAGS | {flag: str(selected).lower()})
    for job in platform_jobs(push["jobs"], "linux"):
        job["steps"] = [step for step in job["steps"]
                        if step["name"] != witness]
    assert push["run"]()[0] == {"reuse_linux": str(not selected).lower(), "reuse_macos": "true"}


@pytest.mark.parametrize("flag", ["rust", "policy_unit_tests"])
def test_unselected_policy_witness_keeps_unrelated_validation_reuse(push, flag):
    push["environment"]["NATIVE_SELECTION"] = json.dumps(FLAGS | {flag: "false"})
    for job in platform_jobs(push["jobs"], "linux"):
        job["steps"] = [step for step in job["steps"]
                        if step["name"] != "Test the affected policy implementation after a shared build"]
    assert push["run"]()[0] == {"reuse_linux": "true", "reuse_macos": "true"}


@pytest.mark.parametrize("flag", ["rust", "policy_tests"])
def test_unselected_gateway_witnesses_keep_unrelated_validation_reuse(push, flag):
    push["environment"]["NATIVE_SELECTION"] = json.dumps(FLAGS | {flag: "false"})
    for job in platform_jobs(push["jobs"], "linux"):
        job["steps"] = [step for step in job["steps"] if step["name"] not in {
            "Test gateway grant activation and lifecycle",
            "Count gateway authorization reads and compilations",
        }]
    assert push["run"]()[0] == {"reuse_linux": "true", "reuse_macos": "true"}


@pytest.mark.parametrize("selection", [None, "", "false"])
def test_unselected_scheduler_accounting_keeps_unrelated_validation_reuse(push, selection):
    flags = FLAGS | {"scheduler_accounting": selection}
    if selection is None:
        flags.pop("scheduler_accounting")
    push["environment"]["NATIVE_SELECTION"] = json.dumps(flags)
    for job in platform_jobs(push["jobs"], "linux"):
        job["steps"] = [step for step in job["steps"]
                        if step["name"] != "Count scheduler policy reads and compilations"]
    assert push["run"]()[0] == {"reuse_linux": "true", "reuse_macos": "true"}


@pytest.mark.parametrize("rust,coord,circuit,direct,expected", [
    ("false", "false", "true", "false", set()),
    ("false", "true", "true", "true", set()),
    ("true", "false", "true", "false", set()),
    ("true", "false", "true", "true", {"direct"}),
    ("true", "true", "false", "false", {"direct", "timeline"}),
    ("true", "true", "true", "false", {"direct", "timeline", "circuit"}),
    ("true", "true", "true", "true", {"direct", "timeline", "circuit"}),
])
def test_shared_linux_coord_reuse_requires_only_selected_checks(push, rust, coord, circuit, direct, expected):
    selection = FLAGS | {"rust": rust, "coord": coord, "circuit_unit_tests": circuit, "coord_tests": direct}
    witnesses = {
        "direct": "Test affected Coord implementation and direct MCP contracts",
        "timeline": "Test real MCP, work authority and host supervision without Rust test compilation",
        "circuit": "Test the affected circuit implementation alongside Coord",
    }
    required = {witnesses[key] for key in expected}
    assert reuse.required_witnesses(selection, "linux") & set(witnesses.values()) == required
    push["environment"]["NATIVE_SELECTION"] = json.dumps(selection)
    for job in platform_jobs(push["jobs"], "linux"):
        job["steps"] = [step for step in job["steps"]
                        if step["name"] not in set(witnesses.values()) - required]
    assert push["run"]()[0] == {"reuse_linux": "true", "reuse_macos": "true"}


@pytest.mark.parametrize(("flag", "witness"), [
    ("guest", "Test guest command staging and bounded native recovery"),
    ("guest_command_tests", "Check native guest command operations"),
])
def test_unselected_guest_witness_keeps_the_other_guest_requirement(push, flag, witness):
    push["environment"]["NATIVE_SELECTION"] = json.dumps(FLAGS | {flag: "false"})
    for job in platform_jobs(push["jobs"], "linux"):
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
    assert reuse_step["if"] == "github.event_name != 'workflow_dispatch' || inputs.pull_request != ''"
    assert reuse_step["env"]["EVENT"] == "${{ github.event_name }}"
    assert reuse_step["env"]["EXPECTED_HEAD"] == "${{ github.event.pull_request.head.sha || github.sha }}"
    assert not reuse_step.get("continue-on-error")
    assert reuse_step["env"]["NATIVE_SELECTION"] == "${{ toJSON(steps.changes.outputs) }}"
    for key in ("policy", "project", "process_linux", "process_macos"):
        for prefix in ("reuse_", "pending_"):
            output = prefix + key
            assert selector["outputs"][output] == "${{ steps.pr-validation.outputs." + output + " }}"
    assert "reuse_linux != 'true'" in jobs["focused-pr"]["if"]
    assert "reuse_macos != 'true'" in jobs["macos-pr"]["if"]
    assert "reuse_hyperlight != 'true'" in jobs["hyperlight-adapter"]["if"]
    adapter = jobs["hyperlight-adapter"]
    called = select_ci_checks.parse_workflow_yaml((ROOT / adapter["uses"]).read_text())["jobs"]["check"]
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
    for platform, keys in (("linux", select_ci_checks.LINUX_VALIDATION_LANE_JOBS), ("macos", select_ci_checks.MACOS_VALIDATION_LANE_JOBS)):
        actual = {
            step["name"]
            for key in keys
            for step in jobs[key]["steps"]
            if step.get("name", "").startswith(("Test ", "Check ", "Verify ", "Compile ", "Qualify ", "Count "))
        }
        actual -= {"Check space for patched runtime", "Verify stock installed Linux guest proxy relay"}
        # Full selections use the existing shared Coord steps. Other component
        # selections reach the standalone client and circuit steps instead.
        expected = reuse.required_witnesses(FLAGS, platform)
        expected |= reuse.required_witnesses(FLAGS | {"coord_tests": "false", "coord": "false"}, platform)
        assert expected == actual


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


@pytest.mark.parametrize("mode,expected", [("reuse", "true"), ("negative", "false"), ("missing", "false"),
                                          ("deferred", "true"), ("guard-failed", "false")])
def test_process_proof_wrapper_works_without_gnu_timeout(tmp_path, mode, expected):
    commands = tmp_path / "commands"
    commands.mkdir()
    (commands / "python3").symlink_to(sys.executable)
    assert shutil.which("timeout", path=str(commands)) is None
    tools = tmp_path / "tools"
    tools.mkdir()
    shutil.copyfile(ROOT / "tools/reuse_native_validation.py", tools / "reuse_native_validation.py")
    if mode in {"deferred", "guard-failed"}:
        (tools / "reuse_native_validation.py").write_text(
            "import os,sys\n"
            + ("sys.exit(17)\n" if mode == "guard-failed" else
               "with open(os.environ['GITHUB_OUTPUT'], 'a') as output: output.write('reused=true\\n')\n")
        )
    else:
        (tmp_path / "scripts").symlink_to(ROOT / "scripts", target_is_directory=True)
    output = tmp_path / "outputs"
    environment = os.environ | {"PATH": str(commands), "GITHUB_OUTPUT": str(output),
                               "VALIDATION_JOB": "process_macos", "DEFERRED_VALIDATION": ""}
    environment.pop("REUSE", None)
    if mode in {"reuse", "negative"}:
        environment["REUSE"] = str(mode == "reuse").lower()
    elif mode in {"deferred", "guard-failed"}:
        environment["DEFERRED_VALIDATION"] = "retained-attempt"
    step = next(step for step in WORKFLOW["jobs"]["native-process-contracts"]["steps"] if step.get("id") == "proof")
    result = subprocess.run([shutil.which("bash"), "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
                            cwd=tmp_path, env=environment, capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stderr
    assert output.read_text() == f"reused={expected}\n"


@pytest.mark.parametrize("job", ["native-process-contracts", "policy-control", "project-contracts"])
def test_portable_proof_command_changes_keep_runtime_builds_out(job):
    from scripts.select_ci_checks import GNU_PROOF_LOOKUP_COMMAND, PROOF_LOOKUP_COMMAND, native_consumer_checks

    candidate = WORKFLOW["jobs"][job]
    previous = copy.deepcopy(candidate)
    step = next(step for step in previous["steps"] if step.get("id") == "proof")
    assert step["run"] == PROOF_LOOKUP_COMMAND
    step["run"] = GNU_PROOF_LOOKUP_COMMAND
    assert native_consumer_checks(job, previous, candidate, True) == {}
    changed = copy.deepcopy(candidate)
    changed["env"]["RUSTFLAGS"] = "--cfg=changed"
    assert native_consumer_checks(job, previous, changed, True) != {}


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
        required = next(step for owner in platform_jobs(push["jobs"], platform)
                        for step in owner["steps"] if step["name"] in reuse.required_witnesses(FLAGS, platform))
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
    for job in platform_jobs(push["jobs"], platform):
        job.update(status="completed", conclusion="success", completed_at="2026-12-11T00:08:00Z")
        for step in job["steps"]:
            step["completed_at"] = "2026-12-11T00:07:00Z"
    ready, _ = push["run"]()
    assert ready[f"reuse_{platform}"] == "true"
    assert f"pending_{queue_lane}" not in ready
    assert ready[f"pending_{other_queue}"] == queued[f"pending_{other_queue}"]

    push["environment"].update(DEFERRED_PLATFORM=platform, DEFERRED_VALIDATION=queued[f"pending_{queue_lane}"])
    Path(push["environment"]["API_CALLS"]).unlink()
    confirmed, _ = push["run"]()
    assert confirmed == {f"reuse_{key}": str(key == platform).lower() for key in ("linux", "macos")}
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
    assert target["needs"][:2] == ["native-changes", check]
    if platform == "linux":
        for lane in select_ci_checks.LINUX_VALIDATION_LANE_JOBS:
            assert check in jobs[lane]["needs"]
            assert f"needs.{check}.outputs.reuse_linux != 'true'" in jobs[lane]["if"]
    assert "needs.native-changes.result == 'success'" in target["if"]
    assert f"needs.{check}.outputs.reuse_{platform} != 'true'" in target["if"]
    assert recheck["permissions"] == called["permissions"] == {
        "actions": "read", "contents": "read", "pull-requests": "read",
    }
    assert RECHECK_WORKFLOW["permissions"] == {}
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


@pytest.mark.parametrize("event", ["pull_request", "push"])
@pytest.mark.parametrize("defect", [None, "test", "fixture", "production", "recipe", "base", "failed", "wrong-pr", "attempt", "broad"])
def test_same_pr_correction_uses_executed_head_and_unchanged_native_inputs(push, event, defect):
    git = push["git"]
    git("checkout", "-q", push["pr_head"])
    source = Path(git("rev-parse", "--show-toplevel"))
    (source / ".github/workflows").mkdir(parents=True)
    (source / ".github/workflows/ci.yml").write_text("selector repair\n")
    policy = add_focused_job(push, "policy", {"policy": "true", "policy_tests": "true"})
    if defect in {"test", "fixture", "production", "recipe"}:
        path = {"test": "tests/proxy_contracts/test_gateway_scope.py", "fixture": "tests/fixtures/gateway.json",
                "production": "control.rs", "recipe": ".github/workflows/proxy-rust.yml"}[defect]
        (source / path).parent.mkdir(parents=True, exist_ok=True)
        (source / path).write_text("changed input\n")
    git("add", ".")
    git("commit", "-qm", "same PR correction")
    corrected = git("rev-parse", "HEAD")
    push["environment"].update(GITHUB_SHA=corrected, EVENT="pull_request", PR_NUMBER="1975")
    push["current"].update(event="pull_request", head_sha=corrected, head_branch="feature/proof", created_at="2026-12-11T00:03:00Z")
    push["pr"]["head"].update(sha=corrected, ref="feature/proof")
    # GitHub mutates this association after a correction. The actual prior
    # run still executed pr_head and its selector still compared from base.
    push["prior"].update(head_branch="feature/proof", pull_requests=[{"number": 1975, "head": {"sha": corrected}}])
    push["routes"]["pulls/1975"] = push["pr"]
    push["routes"]["actions/workflows/proxy-rust.yml/runs?event=pull_request&branch=feature%2Fproof&per_page=10"] = {"workflow_runs": [push["prior"]]}
    if event == "push":
        merge = git("commit-tree", git("rev-parse", "HEAD^{tree}"), "-p", push["base"], "-m", "corrected merge")
        git("update-ref", "HEAD", merge)
        push["environment"].update(GITHUB_SHA=merge, EVENT="push")
        push["current"].update(event="push", head_sha=merge, head_branch="master")
        push["pr"]["merge_commit_sha"] = merge
        push["prior"]["pull_requests"] = []
        push["routes"][f"commits/{merge}/pulls?per_page=100"] = [push["pr"]]
        push["routes"][f"commits/{push['pr_head']}/pulls?per_page=100"] = [copy.deepcopy(push["pr"])]
    if defect == "base":
        push["environment"]["BASE"] = push["pr_head"]
    elif defect == "failed":
        policy["conclusion"] = "failure"
    elif defect == "wrong-pr":
        if event == "push":
            push["routes"][f"commits/{push['pr_head']}/pulls?per_page=100"][0]["number"] = 9999
        else:
            push["prior"]["pull_requests"][0]["number"] = 9999
    elif defect == "attempt":
        push["routes"]["actions/runs/20/attempts/2"] = dict(push["prior"], run_attempt=3)
    elif defect == "broad":
        push["environment"]["NATIVE_SELECTION"] = json.dumps(FLAGS)
    actual, result = push["run"]()
    assert actual.get("reuse_policy", "false") == str(defect is None).lower(), result.stderr
    assert actual["reuse_linux"] == actual["reuse_macos"] == "false"
    assert push["prior"]["head_sha"] == push["pr_head"]
    if defect is None:
        assert "/actions/runs/20/attempts/2" in result.stdout


@pytest.mark.parametrize("defect", [
    None, "native-test", "recipe", "production", "branch", "association", "other-merge",
    "merge-tree", "failed-linux", "missing-linux-witness", "running-linux",
])
def test_merge_finds_direct_platform_proof_before_a_selector_correction(push, defect):
    git = push["git"]
    git("checkout", "-q", push["pr_head"])
    source = Path(git("rev-parse", "--show-toplevel"))
    for path in ("tools/reuse_native_validation.py", "tests/test_native_validation_reuse.py"):
        (source / path).parent.mkdir(parents=True, exist_ok=True)
        with (source / path).open("a") as output:
            output.write("\n# selector correction\n")
    if defect in {"native-test", "recipe", "production"}:
        path = {"native-test": "tests/proxy_contracts/test_work_timeline.py",
                "recipe": ".github/workflows/proxy-rust.yml", "production": "control.rs"}[defect]
        (source / path).parent.mkdir(parents=True, exist_ok=True)
        (source / path).write_text("changed native input\n")
    git("add", ".")
    git("commit", "-qm", "selector correction")
    corrected = git("rev-parse", "HEAD")
    merged_tree = push["tree"] if defect == "merge-tree" else git("rev-parse", "HEAD^{tree}")
    merge = git("commit-tree", merged_tree, "-p", push["base"], "-m", "corrected merge")
    git("update-ref", "HEAD", merge)
    push["environment"]["GITHUB_SHA"] = merge
    push["current"]["head_sha"] = merge
    push["pr"]["head"]["sha"] = corrected
    push["pr"]["merge_commit_sha"] = merge
    push["routes"][f"actions/workflows/proxy-rust.yml/runs?event=pull_request&head_sha={corrected}&per_page=10"] = {"workflow_runs": []}
    push["routes"][f"commits/{merge}/pulls?per_page=100"] = [push["pr"]]
    associated = copy.deepcopy(push["pr"])
    push["routes"][f"commits/{push['pr_head']}/pulls?per_page=100"] = [] if defect == "association" else [associated]
    if defect == "branch":
        push["prior"]["head_branch"] = "other-branch"
    elif defect == "other-merge":
        associated["merge_commit_sha"] = "e" * 40
    linux = next(job for job in push["jobs"] if job["name"] == reuse.JOB_NAMES["linux"])
    if defect == "failed-linux":
        linux["conclusion"] = "failure"
    elif defect == "missing-linux-witness":
        next(step for owner in platform_jobs(push["jobs"], "linux")
             for step in owner["steps"] if step["name"] == "Test focused runtime logic")["conclusion"] = "skipped"
    elif defect == "running-linux":
        linux.update(status="in_progress", conclusion=None, completed_at=None, started_at="2026-12-11T00:01:00Z")
    values, result = push["run"]()
    expected = defect is None or defect in {"failed-linux", "missing-linux-witness", "running-linux"}
    assert values == {"reuse_linux": str(defect is None).lower(), "reuse_macos": str(expected).lower()}, result.stderr
    if expected:
        assert push["pr_head"] in result.stdout
        assert "/actions/runs/20/attempts/2" in result.stdout


def add_focused_job(push, platform, selection):
    key = {"policy": "policy-control", "project": "project-contracts",
           "process_linux": "native-process-contracts", "process_macos": "native-process-contracts"}[platform]
    job = {"id": 80, "name": reuse.JOB_NAMES[platform], "run_attempt": 2,
           "status": "completed", "conclusion": "success", "completed_at": "2026-12-11T00:02:00Z",
           "steps": [{"name": step["name"], "conclusion": "success", "completed_at": "2026-12-11T00:01:00Z"}
                     for step in WORKFLOW["jobs"][key]["steps"] if "name" in step]}
    possible = {name for names in reuse.WITNESSES[platform].values() for name in names}
    for step in job["steps"]:
        if step["name"] in possible and step["name"] not in reuse.required_witnesses(selection, platform):
            step["conclusion"] = "skipped"
    push["jobs"].append(job)
    push["environment"]["NATIVE_SELECTION"] = json.dumps(selection)
    flags = "\n".join(f"  {name.upper()}: {selection.get(name, '')}" for name in ("cli_tests", "host_tests", "host_journey_tests", "desktop_tests", "gateway_refresh_tests"))
    push["routes"]["actions/jobs/80/logs"] = (
        '##[group]Run tests=()\n  time uv run --frozen pytest -v "${tests[@]}" --basetemp "$RUNNER_TEMP/native-process"\n'
        + flags + '\n##[endgroup]\n')
    return job


@pytest.mark.parametrize("platform", ["policy", "project", "process_linux", "process_macos"])
@pytest.mark.parametrize("defect", [None, "failed", "attempt", "missing-witness", "extra-witness", "duplicate", "process-flags", "pending"])
def test_focused_jobs_reuse_only_the_selected_successful_attempt(push, platform, defect):
    selection = {"policy": {"policy": "true", "policy_tests": "true", "policy_matching_tests": "true"},
                 "project": {"project": "true", "project_tests": "true", "project_launch_tests": "true"},
                 "process_linux": {"desktop_tests": "true"},
                 "process_macos": {"cli_tests": "true"}}[platform]
    job = add_focused_job(push, platform, selection)
    if defect == "failed":
        job["conclusion"] = "failure"
    elif defect == "attempt":
        job["run_attempt"] = 3
    elif defect == "missing-witness":
        required = reuse.required_witnesses(selection, platform)
        next(step for step in job["steps"] if step["name"] in required)["conclusion"] = "skipped"
    elif defect == "extra-witness":
        job["steps"].append({"name": "Test the affected policy implementation", "conclusion": "success",
                             "completed_at": "2026-12-11T00:01:00Z"})
    elif defect == "duplicate":
        push["jobs"].append(dict(job))
    elif defect == "process-flags":
        push["routes"]["actions/jobs/80/logs"] = push["routes"]["actions/jobs/80/logs"].replace("HOST_TESTS: ", "HOST_TESTS: true")
    elif defect == "pending":
        job.update(status="in_progress", conclusion=None, completed_at=None, started_at="2026-12-11T00:01:00Z")
        # GitHub withholds job logs while the original execution is running.
        logs = push["routes"].pop("actions/jobs/80/logs")
    actual, result = push["run"]()
    expected = (defect is None or (defect == "process-flags" and platform in {"policy", "project"})
                or (defect == "extra-witness" and platform != "policy"))
    assert actual[f"reuse_{platform}"] == str(expected).lower(), result.stderr
    if defect == "pending":
        pending = actual[f"pending_{platform}"]
        push["routes"]["actions/jobs/80/logs"] = logs
        push["environment"].update(DEFERRED_VALIDATION=pending, DEFERRED_PLATFORM=platform, VALIDATION_JOB=platform)
        job.update(status="completed", conclusion="success", completed_at="2026-12-11T00:05:00Z")
        assert push["run"]()[0]["reused"] == "true"


@pytest.mark.parametrize("defect", [
    None, "quick-only", "selectors-only", "failed-cli", "missing-quick", "skipped-quick", "failed-quick",
    "ambiguous", "missing", "head", "base", "skipped", "late", "workflow", "attempt",
    "unmatched-push", "api-failure", "missing-lint", "failed-lint", "duplicate-lint",
    "lint-attempt", "late-lint", "missing-native-witness", "duplicate-native-witness",
])
def test_general_selector_and_evidence_proof_uses_its_unique_actual_header(push, defect):
    selection = {"general": "true", "quick_addons": str(defect != "selectors-only").lower()}
    if defect != "quick-only":
        selection.update(native_input_tests="true", selector_controls="true")
    push["environment"].update(VALIDATION_WORKFLOW=reuse.GENERAL_WORKFLOW,
                               NATIVE_SELECTION=json.dumps(selection))
    push["prior"]["path"] = push["current"]["path"] = reuse.GENERAL_WORKFLOW
    push["routes"]["actions/workflows/ci.yml/runs?event=pull_request&branch=feature%2Fproof&per_page=10"] = {"workflow_runs": [push["prior"]]}
    push["jobs"][0]["steps"] = [{"name": "Select affected checks", "conclusion": "success", "completed_at": "2026-12-11T00:01:00Z"}]
    push["jobs"][:] = push["jobs"][:1]
    job = {"id": 80, "name": reuse.JOB_NAMES["general"], "run_attempt": 2,
           "status": "completed", "conclusion": "success", "completed_at": "2026-12-11T00:02:00Z",
           "steps": [{"name": name, "conclusion": "success", "completed_at": "2026-12-11T00:01:00Z"}
                     for flag, names in reuse.WITNESSES["general"].items()
                     if selection.get(flag) == "true" and flag != "native_input_tests"
                     for name in names]}
    push["jobs"].append(job)
    lint = {"id": 81, "name": "Lint", "run_attempt": 2,
            "status": "completed", "conclusion": "success", "completed_at": "2026-12-11T00:02:00Z",
            "steps": [{"name": "Test native input selection and evidence", "conclusion": "success",
                       "completed_at": "2026-12-11T00:01:00Z"}]}
    if selection.get("native_input_tests") == "true":
        push["jobs"].append(lint)
    header = ('##[group]Run test -n "$EXPECTED_HEAD"\n'
              'python3 scripts/select_ci_checks.py --event "$EVENT" --base "$BASE" --head "$EXPECTED_HEAD" --output "$GITHUB_OUTPUT"\n'
              f'  EVENT: pull_request\n  BASE: {push["base"]}\n  EXPECTED_HEAD: {push["pr_head"]}\n##[endgroup]\n')
    push["routes"]["actions/jobs/40/logs"] = '##[group]Run test -n "$EXPECTED_HEAD"\nother command\n##[endgroup]\n' + header
    if defect == "failed-cli":
        push["git"]("checkout", "-q", push["pr_head"])
        push["environment"].update(GITHUB_SHA=push["pr_head"], EVENT="pull_request", PR_NUMBER="1975")
        push["current"].update(event="pull_request", head_sha=push["pr_head"], head_branch="feature/proof",
                               created_at="2026-12-11T00:03:00Z")
        push["pr"]["head"]["ref"] = "feature/proof"
        push["prior"].update(head_branch="feature/proof", pull_requests=[{"number": 1975}], conclusion="failure")
        push["routes"]["pulls/1975"] = push["pr"]
        push["routes"]["actions/workflows/ci.yml/runs?event=pull_request&branch=feature%2Fproof&per_page=10"] = {"workflow_runs": [push["prior"]]}
        push["jobs"].append({"id": 82, "name": "Test CLI", "run_attempt": 2,
                            "status": "completed", "conclusion": "failure", "completed_at": "2026-12-11T00:02:00Z",
                            "steps": [{"name": "Quick CLI checks", "conclusion": "failure",
                                       "completed_at": "2026-12-11T00:01:00Z"}]})
    elif defect == "ambiguous":
        push["routes"]["actions/jobs/40/logs"] += header
    elif defect == "missing":
        push["routes"]["actions/jobs/40/logs"] = "no selector group"
    elif defect in {"head", "base"}:
        push["routes"]["actions/jobs/40/logs"] = header.replace(
            push["pr_head"] if defect == "head" else push["base"],
            push["head"] if defect == "head" else push["pr_head"],
        )
    elif defect == "missing-quick":
        job["steps"] = [step for step in job["steps"] if step["name"] != "Quick workflow and artifact checks"]
    elif defect in {"skipped", "skipped-quick", "failed-quick"}:
        witness = "Test native input selection and evidence" if defect == "skipped" else "Quick workflow and artifact checks"
        owner = lint if defect == "skipped" else job
        next(step for step in owner["steps"] if step["name"] == witness)["conclusion"] = (
            "failure" if defect == "failed-quick" else "skipped")
    elif defect == "late":
        job.update(started_at="2026-12-11T00:01:00Z", completed_at="2026-12-11T00:04:00Z")
    elif defect == "workflow":
        push["prior"]["workflow_id"] = 31
    elif defect == "attempt":
        job["run_attempt"] = 3
    elif defect == "missing-lint":
        push["jobs"].remove(lint)
    elif defect == "failed-lint":
        lint["conclusion"] = "failure"
    elif defect == "duplicate-lint":
        push["jobs"].append(dict(lint))
    elif defect == "lint-attempt":
        lint["run_attempt"] = 3
    elif defect == "late-lint":
        lint["completed_at"] = "2026-12-11T00:04:00Z"
    elif defect == "missing-native-witness":
        lint["steps"] = []
    elif defect == "duplicate-native-witness":
        lint["steps"].append(dict(lint["steps"][0]))
    elif defect == "unmatched-push":
        push["routes"][f"commits/{push['head']}/pulls?per_page=100"] = []
    elif defect == "api-failure":
        push["environment"]["API_FAILURE"] = "true"
    actual, result = push["run"]()
    assert actual["reuse_general"] == str(defect in {None, "quick-only", "selectors-only", "failed-cli"}).lower(), result.stderr
    assert not any(name.startswith("pending_") for name in actual)
    if defect == "failed-cli":
        selected = select_ci_checks.select(["cli/tests/test_guest_proxy_environment.py", "cli/tests/test_config.py"])
        workflow = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/ci.yml").read_text())
        values = {f"steps.select.outputs.{key}": str(value).lower() for key, value in selected.items()}
        for flag in ("focused_addons", "package_tests", "harness_tests", "workflow_tests", "dispatch_tests"):
            values.setdefault(f"steps.select.outputs.{flag}", "false")
        values.update({"github.event_name": "pull_request", "steps.selector-controls.outputs.changed": "false",
                       "steps.pr-validation.outputs.reuse_general": actual["reuse_general"]})

        def resolve(expression):
            expression = expression.removeprefix("${{").removesuffix("}}")
            for key, value in values.items():
                expression = expression.replace(key, repr(value))
            return str(eval(expression.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {})).lower()

        outputs = {key: resolve(value) for key, value in workflow["jobs"]["ci-changes"]["outputs"].items()}
        assert outputs["addons"] == "false"
        assert outputs["cli"] == outputs["shell_contract_tests"] == "true"
        values.update({f"needs.ci-changes.outputs.{key}": value for key, value in outputs.items()})
        steps = {step["name"]: step for step in workflow["jobs"]["test-cli"]["steps"] if "name" in step}
        assert resolve(steps["Quick CLI checks"]["if"]) == "true"
        assert resolve(steps["Test guest environment and real tmux contracts"]["if"]) == "true"


@pytest.mark.parametrize("group", ["package_tests", "harness_tests", "workflow_tests"])
def test_general_reuse_cannot_substitute_an_unrelated_successful_suite(group):
    selected = {group: "true"}
    witnesses = reuse.required_witnesses(selected, "general")
    job = {"name": reuse.JOB_NAMES["general"], "steps": [
        {"name": name, "conclusion": "success"} for name in witnesses]}
    assert reuse.matching_witness_selection([job], selected, "general")
    assert not reuse.matching_witness_selection([job], {"quick_addons": "true"}, "general")
    for other in {"package_tests", "harness_tests", "workflow_tests"} - {group}:
        assert not reuse.matching_witness_selection([job], {other: "true"}, "general")


@pytest.mark.parametrize("event", ["push", "workflow_dispatch"])
@pytest.mark.parametrize("defect", [None, "wrong-pr", "missing-selector"])
def test_selected_dispatch_proof_reuses_only_equivalent_commit_inputs(push, event, defect):
    prior, pr, current = push["prior"], push["pr"], push["current"]
    prior["event"] = "workflow_dispatch"
    push["routes"]["actions/workflows/proxy-rust.yml/runs?event=pull_request&branch=feature%2Fproof&per_page=10"]["workflow_runs"] = []
    push["routes"]["actions/workflows/proxy-rust.yml/runs?event=workflow_dispatch&branch=feature%2Fproof&per_page=10"]["workflow_runs"] = [prior]
    association = copy.deepcopy(pr)
    if defect == "wrong-pr":
        association["number"] += 1
    push["routes"][f"commits/{prior['head_sha']}/pulls?per_page=100"] = [association]
    if defect == "missing-selector":
        push["routes"]["actions/jobs/40/logs"] = push["routes"]["actions/jobs/40/logs"].replace("EVENT: pull_request", "EVENT: workflow_dispatch")
    if event == "workflow_dispatch":
        current.update(event=event, head_sha=pr["head"]["sha"], head_branch="feature/proof", created_at="2026-12-11T00:03:00Z")
        push["environment"].update(EVENT=event, PR_NUMBER=str(pr["number"]), GITHUB_SHA=current["head_sha"])
        push["git"]("update-ref", "HEAD", current["head_sha"])
        push["routes"][f"pulls/{pr['number']}"] = pr
    selected, result = push["run"]()
    assert (selected["reuse_linux"] == "true") == (defect is None), result.stdout
    assert not any(key.startswith("pending_") for key in selected)


@pytest.mark.parametrize("changed", ["tests/test_ci_selection.py", "control.rs"])
def test_later_selected_head_reuses_only_unchanged_native_inputs(push, changed):
    prior, pr, current = push["prior"], push["pr"], push["current"]
    push["git"]("update-ref", "HEAD", prior["head_sha"])
    source = Path(push["git"]("rev-parse", "--show-toplevel"))
    path = source / changed
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("changed comparison input\n")
    push["git"]("add", ".")
    push["git"]("commit", "-qm", "later PR head")
    pr["head"]["sha"] = push["git"]("rev-parse", "HEAD")
    current.update(event="workflow_dispatch", head_sha=pr["head"]["sha"], head_branch="feature/proof", created_at="2026-12-11T00:03:00Z")
    prior["pull_requests"] = [{"number": pr["number"]}]
    push["routes"][f"pulls/{pr['number']}"] = pr
    push["environment"].update(EVENT="workflow_dispatch", PR_NUMBER=str(pr["number"]), GITHUB_SHA=current["head_sha"])
    selected, result = push["run"]()
    assert (selected["reuse_linux"] == "true") == changed.startswith("tests/"), result.stdout
    assert not any(key.startswith("pending_") for key in selected)
