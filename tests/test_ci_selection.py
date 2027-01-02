"""Exercise the published CI selection with real Git history and required gates."""

import copy
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
from functools import lru_cache
from pathlib import Path

import pytest
import yaml

from scripts import select_ci_checks

# Use the safe C emitter for large workflow fixtures when available.
WORKFLOW_DUMPER = getattr(yaml, "CSafeDumper", yaml.SafeDumper)

ROOT = Path(__file__).resolve().parents[1]

WORK_POLICY_WITNESSES = (
    "coord_rooms::work::tests::factory_tests::online_factory_selection_keeps_active_identities_until_activation",
    "coord_rooms::work::tests::automatic_tests::prerequisite_pending_revocation_retains_uncertainty_and_prevents_commit",
    "coord_rooms::work::tests::automatic_tests::prerequisite_completed_effect_does_not_restore_revoked_requester_membership",
    "coord_rooms::work::tests::automatic_tests::prerequisite_never_retries_without_adoption_and_revoked_recovery_cannot_progress",
    "coord_rooms::work::tests::automatic_tests::prerequisite_lost_reply_requires_distinct_recovery_and_bounded_idempotent_retry",
    "coord_rooms::work::tests::automatic_tests::automatic_adopted_job_change_while_pending_prevents_work_commit",
    "coord_rooms::work::tests::automatic_tests::automatic_cli_reads_new_verifiers_and_identifies_recorded_offline_status",
    "coord_rooms::work::tests::automatic_tests::automatic_current_authority_read_invalidates_a_previously_accepted_finding",
)


@lru_cache(maxsize=16)
def _parsed_workflow(source: bytes):
    return select_ci_checks.parse_workflow_yaml(source)


def load_workflow(path: Path):
    # Read current bytes each time; callers may freely mutate their private copy.
    return copy.deepcopy(_parsed_workflow(path.read_bytes()))


@pytest.mark.parametrize("filename", ["ci.yml", "proxy-rust.yml", "pages.yml", "dispatch-publication.yml"])
def test_workflow_copies_preserve_published_values_and_private_mutations(filename):
    path = ROOT / ".github/workflows" / filename
    expected = select_ci_checks.parse_workflow_yaml(path.read_bytes())
    first = load_workflow(path)
    assert first == expected
    job = next(job for job in first["jobs"].values() if "steps" in job)
    job["steps"][0]["run"] = "private case"
    assert load_workflow(path) == expected


def test_workflow_copies_read_changed_bytes_and_propagate_input_failures(tmp_path):
    path = tmp_path / "workflow.yml"
    path.write_bytes(b"jobs: {first: {steps: [{run: first}]}}")
    assert load_workflow(path)["jobs"]["first"]["steps"][0]["run"] == "first"
    path.write_bytes(b"jobs: {first: {steps: [{run: other}]}}")
    assert load_workflow(path)["jobs"]["first"]["steps"][0]["run"] == "other"
    path.write_bytes(b"jobs: [unclosed")
    with pytest.raises(yaml.YAMLError):
        load_workflow(path)
    path.unlink()
    with pytest.raises(FileNotFoundError):
        load_workflow(path)


def shared_lock():
    return '''version = 4
[[package]]
name = "safeyolo-proxy"
version = "0.1.0"
dependencies = ["shared"]
[[package]]
name = "safeyolo-coord"
version = "0.1.0"
dependencies = ["shared"]
[[package]]
name = "shared"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "''' + "a" * 64 + '''"
'''


def write_candidate(path):
    path.write_text(shared_lock().replace("a" * 64, "b" * 64)
                    if path.name == "Cargo.lock" and path.parent.name == "proxy" else "candidate\n")


@pytest.mark.parametrize("filename", ["ci.yml", "proxy-rust.yml", "pages.yml", "dispatch-publication.yml"])
@pytest.mark.parametrize("python_fallback", [False, True])
@pytest.mark.parametrize("dumper", [yaml.SafeDumper, WORKFLOW_DUMPER])
def test_workflow_yaml_loader_preserves_standard_safe_values(monkeypatch, filename, python_fallback, dumper):
    source = (ROOT / ".github/workflows" / filename).read_bytes()
    expected = yaml.safe_load(source)
    dumped = yaml.dump(expected, Dumper=dumper)
    assert yaml.safe_load(dumped) == expected
    if python_fallback:
        monkeypatch.delattr(yaml, "CSafeLoader", raising=False)
    assert select_ci_checks.parse_workflow_yaml(source) == expected
    assert select_ci_checks.parse_workflow_yaml(dumped) == expected


@pytest.mark.parametrize("source", [b"jobs: [unclosed", b"!!python/tuple [1, 2]"])
@pytest.mark.parametrize("python_fallback", [False, True])
def test_workflow_yaml_loader_rejects_malformed_and_unsafe_tags(monkeypatch, source, python_fallback):
    if python_fallback:
        monkeypatch.delattr(yaml, "CSafeLoader", raising=False)
    with pytest.raises(yaml.YAMLError):
        select_ci_checks.parse_workflow_yaml(source)


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


@pytest.fixture(scope="module")
def selection_history_base(tmp_path_factory):
    root = tmp_path_factory.mktemp("ci-selection-base")
    git(root, "init", "-q", "--template=")
    git(root, "config", "user.name", "CI selection test")
    git(root, "config", "user.email", "ci-test@example.invalid")
    (root / "website").mkdir()
    (root / "website/index.html").write_text("base\n")
    (root / "proxy").mkdir()
    (root / "proxy/Cargo.lock").write_text(shared_lock())
    git(root, "add", ".")
    git(root, "commit", "-qm", "base")
    return root, git(root, "rev-parse", "HEAD")


@pytest.fixture
def history(tmp_path, selection_history_base):
    root, base = selection_history_base
    # Copy Git objects too, so each case keeps private writable history.
    shutil.copytree(root, tmp_path, dirs_exist_ok=True)
    return tmp_path, base


def test_history_cases_have_private_files_and_git_state(history, selection_history_base):
    root, base = history
    base_root, original = selection_history_base
    assert base == original
    assert git(root, "status", "--porcelain") == ""
    blob = git(root, "rev-parse", "HEAD:website/index.html")
    object_path = Path(".git/objects") / blob[:2] / blob[2:]
    assert not (root / object_path).samefile(base_root / object_path)

    (root / "website/index.html").write_text("private case\n")
    git(root, "config", "user.name", "Private case")
    git(root, "add", ".")
    git(root, "commit", "-qm", "private case")
    assert git(root, "rev-parse", "HEAD") != base
    assert (base_root / "website/index.html").read_text() == "base\n"
    assert git(base_root, "config", "user.name") == "CI selection test"
    assert git(base_root, "rev-parse", "HEAD") == original
    assert git(base_root, "status", "--porcelain") == ""


def run_general(root, base, event="pull_request"):
    output = root / ".git/selection"
    output.unlink(missing_ok=True)
    for name in ("select_ci_checks.py", "select_native_checks.sh"):
        script = root / "scripts" / name
        script.parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT / "scripts" / name, script)
    steps = load_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]["ci-changes"]["steps"]
    step = next(step for step in steps if step.get("id") == "select")
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=root,
                            capture_output=True, text=True, check=True,
                            env=dict(os.environ, BASE=base, EVENT=event, GITHUB_OUTPUT=str(output),
                                     EXPECTED_HEAD=git(root, "rev-parse", "HEAD"), RUNNER_TEMP=str(root),
                                     BASH_ENV=os.devnull))
    return dict(line.split("=", 1) for line in output.read_text().splitlines()), result.stdout


def run_native(root, base, event="pull_request"):
    output = root / ".git/native-selection"
    output.unlink(missing_ok=True)
    for name in ("select_native_checks.sh", "select_ci_checks.py"):
        script = root / "scripts" / name
        script.parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT / "scripts" / name, script)
    jobs = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]
    step = next(step for step in jobs["native-changes"]["steps"] if step.get("id") == "changes")
    subprocess.run(["bash", "-e", "-c", step["run"]], cwd=root, check=True,
                   capture_output=True, text=True,
                   env=dict(os.environ, BASE=base, EVENT=event, RUNNER_TEMP=str(root),
                            GITHUB_OUTPUT=str(output), BASH_ENV=os.devnull))
    return dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}


def admitted_addon_steps(selected, event):
    jobs = load_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]
    steps = jobs["test-addons"]["steps"]
    selected = dict(selected)
    for flag in select_ci_checks.GENERAL_ADDON_TESTS:
        selected.setdefault(flag, str(selected.get("addons") == "true" and selected.get("focused_addons") != "true").lower())
    admitted = []
    for step in steps[1:]:
        condition = step["if"]
        for key in jobs["ci-changes"]["outputs"]:
            condition = condition.replace(f"needs.ci-changes.outputs.{key}", repr(selected.get(key, "")))
        condition = condition.replace("github.event_name", repr(event)).replace("runner.os", "'Linux'")
        if eval(condition.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {}):
            admitted.append(step.get("name", "checkout"))
            assert "cargo" not in step.get("run", "")
    return admitted


def general_consumer_admitted(job, event, selection="success", guest_inputs="skipped", cancelled=False):
    condition = job["if"].removeprefix("${{ ").removesuffix(" }}")
    # Actions adds success() when there is no explicit status function.
    if not any(status in condition for status in ("success()", "failure()", "cancelled()", "always()")):
        if cancelled or selection != "success" or guest_inputs != "success":
            return False
    condition = condition.replace("!cancelled()", repr(not cancelled))
    condition = condition.replace("needs.ci-changes.result", repr(selection))
    condition = condition.replace("needs.guest-inputs.result", repr(guest_inputs))
    condition = condition.replace("github.event_name", repr(event))
    return eval("(" + condition.replace("&&", "and").replace("||", "or") + ")", {"__builtins__": {}}, {})


@pytest.mark.parametrize("event", ["push", "pull_request", "schedule", "workflow_dispatch"])
@pytest.mark.parametrize("selection", ["success", "failure", "cancelled", "skipped"])
@pytest.mark.parametrize("guest_inputs", ["success", "failure", "cancelled", "skipped"])
@pytest.mark.parametrize("cancelled", [False, True])
def test_general_consumers_preserve_platform_coverage_and_selection_refusal(event, selection, guest_inputs, cancelled):
    jobs = load_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]
    for name in ("test-cli", "test-addons"):
        job = jobs[name]
        assert job["needs"] == ["ci-changes", "guest-inputs"]
        admitted = general_consumer_admitted(job, event, selection, guest_inputs, cancelled)
        # An aggregate failure does not say which platform inputs are available.
        assert admitted == (not cancelled)
        if admitted:
            for selected in ("true", "false"):
                result = subprocess.run(
                    ["bash", "-e", "-c", job["steps"][0]["run"]], capture_output=True, text=True,
                    env=dict(os.environ, BASH_ENV=os.devnull, SELECTION=selection, SELECTED=selected,
                             CODEQL_TESTS_SELECTED=selected, SELECTOR_CONTROLS_SELECTED=selected),
                    timeout=10,
                )
                assert (result.returncode == 0) == (selection == "success"), (name, result.stderr)
    producer = jobs["guest-inputs"]
    assert producer["strategy"]["fail-fast"] is False
    assert "continue-on-error" not in producer


@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch"])
@pytest.mark.parametrize("lane", ["test-cli", "test-addons"])
@pytest.mark.parametrize("test_exit", [0, 23])
def test_general_consumers_keep_available_arm64_inputs_after_amd64_failure(tmp_path, event, lane, test_exit):
    jobs = load_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]
    job = jobs[lane]
    assert general_consumer_admitted(job, event, guest_inputs="failure")
    assert "continue-on-error" not in job
    flag = "cli" if lane == "test-cli" else "addons"
    context = {
        "github.event_name": repr(event), "runner.os": "'macOS'", "runner.arch": "'ARM64'",
        f"needs.ci-changes.outputs.{flag}": "'true'",
    }

    def evaluate(expression):
        for key, value in context.items():
            expression = expression.replace(key, value)
        return eval(expression.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {})

    # The retained AMD64 failure left both of these ARM64 inputs usable on macOS.
    available = {"darwin-host-arm64-production", "linux-guest-arm64-production"}
    downloads = [step for step in job["steps"] if step.get("name", "").startswith("Download production")]
    assert len(downloads) == 2
    selected_inputs = set()
    for step in downloads:
        assert evaluate(step["if"])
        assert step["uses"].startswith("actions/download-artifact@")
        assert "continue-on-error" not in step
        selected_inputs.add(re.sub(r"\$\{\{ (.*?) \}\}", lambda match: evaluate(match[1]), step["with"]["name"]))
    assert selected_inputs == available

    suite = next(step for step in job["steps"] if step.get("name", "").startswith("All retained"))
    assert evaluate(suite["if"])
    assert "continue-on-error" not in suite
    uv = tmp_path / "uv"
    uv.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\nexit "$CONSUMER_TEST_EXIT"\n')
    uv.chmod(0o755)
    result = subprocess.run(
        ["bash", "-e", "-c", suite["run"]], cwd=tmp_path, capture_output=True, text=True,
        env=dict(os.environ, BASH_ENV=os.devnull, PATH=f"{tmp_path}:{os.environ['PATH']}",
                 CONSUMER_TEST_EXIT=str(test_exit)), timeout=10,
    )
    assert result.returncode == test_exit, result.stderr
    assert ("cli/tests/" if lane == "test-cli" else "tests/") in result.stdout.splitlines()


def platform_input_expression(expression, event, platform, selected="true"):
    values = {
        "github.event_name": event, "runner.os": platform,
        "runner.arch": "ARM64" if platform == "macOS" else "X64",
        "needs.ci-changes.outputs.cli": selected, "needs.ci-changes.outputs.addons": selected,
    }
    for key, value in values.items():
        expression = expression.replace(key, repr(value))
    return eval(expression.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {})


def platform_input_value(value, event, platform):
    return re.sub(r"\$\{\{ (.*?) \}\}",
                  lambda match: str(platform_input_expression(match[1], event, platform)), value)


@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch"])
@pytest.mark.parametrize("lane", ["test-cli", "test-addons"])
@pytest.mark.parametrize("platform", ["Linux", "macOS"])
@pytest.mark.parametrize("inputs", ["both", "amd64", "arm64", "missing-host", "missing-guest",
                                   "missing-verifier", "expired", "duplicate", "api-error", "invalid-json"])
def test_general_platform_input_admission_before_native_preparation(tmp_path, event, lane, platform, inputs):
    jobs = load_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]
    job = jobs[lane]
    step = next(s for s in job["steps"] if s.get("name") == "Check required platform inputs")
    index = job["steps"].index(step)
    assert platform_input_expression(step["if"], event, platform)
    assert step["shell"] == "bash" and "continue-on-error" not in step
    assert job["permissions"]["actions"] == "read"
    # The producer's aggregate result never suppresses a usable platform.
    assert general_consumer_admitted(job, event, guest_inputs="failure")
    required = {key: platform_input_value(step["env"][key], event, platform)
                for key in ("HOST_INPUT", "GUEST_INPUT", "VERIFIER_INPUT")}
    names = ["linux-host-amd64-production", "linux-guest-amd64-production",
             "linux-guest-oci-verifier-amd64-production", "darwin-host-arm64-production",
             "linux-guest-arm64-production"]
    if inputs in ("amd64", "arm64"):
        names = [name for name in names if inputs in name]
    missing = {"missing-host": "HOST_INPUT", "missing-guest": "GUEST_INPUT",
               "missing-verifier": "VERIFIER_INPUT"}.get(inputs)
    if missing:
        names = [name for name in names if name != required[missing]]
    artifacts = [{"name": name, "expired": inputs == "expired" and name == required["GUEST_INPUT"]}
                 for name in names]
    if inputs == "duplicate":
        artifacts.append({"name": required["HOST_INPUT"], "expired": False})
    # gh --paginate --slurp keeps all pages. A required input is on the second page.
    response = json.dumps([{"artifacts": artifacts[:1]}, {"artifacts": artifacts[1:]}])
    if inputs == "invalid-json":
        response = "incomplete response"
    gh = tmp_path / "gh"
    gh.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$GH_ARGUMENTS"\n'
                  'printf "%s" "$ARTIFACT_RESPONSE"\nexit "$GH_EXIT"\n')
    gh.chmod(0o755)
    arguments = tmp_path / "arguments"
    prepared = tmp_path / "prepared"
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c",
         step["run"] + '\nprintf prepared > "$PREPARED"\n'],
        capture_output=True, text=True, timeout=10,
        env=dict(os.environ, **required, BASH_ENV=os.devnull, PATH=f"{tmp_path}:{os.environ['PATH']}",
                 GITHUB_REPOSITORY="owner/repo", GITHUB_RUN_ID="12345", RUNNER_TEMP=str(tmp_path),
                 GH_ARGUMENTS=str(arguments), ARTIFACT_RESPONSE=response,
                 GH_EXIT="42" if inputs == "api-error" else "0", PREPARED=str(prepared)),
    )
    ready = all(sum(a["name"] == name and not a["expired"] for a in artifacts) == 1
                for name in required.values() if name) and inputs not in ("api-error", "invalid-json")
    assert (result.returncode == 0) == ready, result.stderr
    assert prepared.exists() == ready
    assert arguments.read_text().splitlines() == [
        "api", "--paginate", "--slurp", "repos/owner/repo/actions/runs/12345/artifacts?per_page=100",
    ]
    if inputs == "api-error":
        assert result.returncode == 42
    if not ready and inputs not in ("api-error", "invalid-json"):
        assert "::error::Required platform input" in result.stdout
    downloads = [s for s in job["steps"] if s.get("name", "").startswith("Download ")]
    wanted = {platform_input_value(s["with"]["name"], event, platform) for s in downloads
              if platform_input_expression(s["if"], event, platform)}
    assert wanted == {name for name in required.values() if name}
    for later in job["steps"][index + 1:]:
        name = later.get("name", "")
        if (name.startswith(("Download ", "Restore native", "All retained", "Install ", "Set up Python"))
                or name == "Prepare Linux publisher tools" or later.get("uses", "").startswith("actions/checkout@")):
            # Native preparation and tests retain Actions' implicit success() guard.
            assert not any(status in later.get("if", "") for status in ("always()", "failure()", "cancelled()"))
            assert "continue-on-error" not in later
    if lane == "test-addons":
        assert index < next(i for i, s in enumerate(job["steps"]) if s.get("uses", "").startswith("actions/checkout@"))
        assert index < next(i for i, s in enumerate(job["steps"]) if s.get("name") == "Install uv")
    else:
        earlier = [s.get("name") for s in job["steps"][:index]]
        assert "Stage-0 two-revision coord upgrade acceptance" in earlier
        assert "Check acceptance tool source bindings" in earlier
        assert "Upload Stage-0 coord acceptance evidence" in earlier
        assert all("Install CLI test system dependencies" != name and "Install Mac CLI test dependencies" != name
                   for name in earlier)
    assert jobs["lint"]["needs"] == "ci-changes"


@pytest.mark.parametrize("event", ["push", "pull_request", "schedule", "workflow_dispatch"])
@pytest.mark.parametrize("selected", ["true", "false", ""])
def test_general_platform_input_lookup_keeps_routine_and_unselected_paths(event, selected):
    jobs = load_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]
    for lane in ("test-cli", "test-addons"):
        step = next(s for s in jobs[lane]["steps"] if s.get("name") == "Check required platform inputs")
        assert bool(platform_input_expression(step["if"], event, "Linux", selected)) == (
            event in {"schedule", "workflow_dispatch"} and selected == "true"
        )


@pytest.mark.parametrize("event", ["push", "pull_request", "schedule", "workflow_dispatch"])
@pytest.mark.parametrize("reused", ["true", "false", ""])
@pytest.mark.parametrize("codeql", ["true", "false"])
def test_general_quick_reuse_skips_preparation_and_preserves_other_checks(event, reused, codeql):
    jobs = load_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]
    selection = {"addons": "true", "codeql_tests": codeql}
    substitutions = {
        "github.event_name": event,
        "steps.pr-validation.outputs.reuse_general": reused,
        "steps.selector-controls.outputs.changed": "false",
    }
    substitutions.update({f"steps.select.outputs.{key}": selection.get(key, "false")
                          for key in (*jobs["ci-changes"]["outputs"], "focused_addons")})

    def resolve(expression):
        if not expression.startswith("${{"):
            return expression
        expression = expression.removeprefix("${{").removesuffix("}}")
        for key, value in substitutions.items():
            expression = expression.replace(key, repr(value))
        return str(eval(expression.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {})).lower()

    proof = next(step for step in jobs["ci-changes"]["steps"] if step.get("id") == "pr-validation")
    proof_selection = {key: resolve(value) for key, value in json.loads(proof["env"]["NATIVE_SELECTION"]).items()}
    routine = event in {"push", "pull_request"}
    assert proof_selection["quick_addons"] == str(routine).lower()
    selected = {key: resolve(value) for key, value in jobs["ci-changes"]["outputs"].items()}
    assert selected["codeql_tests"] == codeql
    if not routine:
        assert selected["addons"] == "true"
        return
    steps = admitted_addon_steps(selected, event)
    assert ("Quick runner and workflow checks" in steps) == (reused != "true")
    assert ("Install dependencies" in steps) == (reused != "true" or codeql == "true")
    assert ("Test CodeQL selection and tooling" in steps) == (codeql == "true")
    if reused == "true" and codeql == "false":
        assert steps == []


def native_producers(native, event, selector_failed=False, *, recheck_result="skipped", recheck_reuse="",
                     cancelled=False, action="synchronize", rechecks=None,
                     macos_result="skipped", macos_coord_proof="", recheck_macos_coord="", head="candidate-head",
                     policy_proxy=False, include_linux_lanes=False, include_macos_lanes=False, build_result="success",
                     accounting_build_result=None):
    # PR comparisons reach native jobs only after explicit head selection.
    selected_pr = event == "pull_request" and action != "ready_for_review"
    if selected_pr:
        event = "workflow_dispatch"
    admitted = []
    jobs = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]
    native = native_schedule_outputs(native)
    rechecks = dict.fromkeys(("recheck-ubuntu", "recheck-macos"), (recheck_result, recheck_reuse)) | (rechecks or {})
    for name, job in jobs.items():
        if name in {"native-changes", "await-selection"}:
            continue
        if not include_linux_lanes and name in select_ci_checks.LINUX_VALIDATION_LANE_JOBS:
            continue
        if not include_macos_lanes and name in select_ci_checks.MACOS_VALIDATION_LANE_JOBS:
            continue
        condition = job["if"]
        dependencies = job.get("needs", [])
        if isinstance(dependencies, str):
            dependencies = [dependencies]
        # Actions applies success() unless the condition contains a status
        # function. A skipped/failed optional recheck must not skip fallback.
        if not any(status in condition for status in ("cancelled()", "failure()")):
            if cancelled or selector_failed or any(
                check in dependencies and result != "success" for check, (result, _) in rechecks.items()
            ):
                continue
        for key in sorted(jobs["native-changes"]["outputs"], key=len, reverse=True):
            condition = condition.replace(f"needs.native-changes.outputs.{key}", repr(native.get(key, "")))
        condition = condition.replace("needs.native-changes.result", repr("failure" if selector_failed else "success"))
        condition = condition.replace("needs.focused-pr-build.result", repr(build_result))
        condition = condition.replace(
            "needs.focused-pr-accounting-build.result",
            repr(build_result if accounting_build_result is None else accounting_build_result),
        )
        condition = condition.replace("needs.macos-pr.result", repr(macos_result))
        condition = condition.replace("needs.macos-pr.outputs.coord_proof", repr(macos_coord_proof))
        condition = condition.replace("needs.recheck-macos.outputs.reuse_macos_coord", repr(recheck_macos_coord))
        condition = condition.replace("(github.event.pull_request.head.sha || github.sha)", repr(head))
        for check, platform in (("recheck-ubuntu", "linux"), ("recheck-macos", "macos")):
            condition = condition.replace(f"needs.{check}.outputs.reuse_{platform}", repr(rechecks[check][1]))
        condition = condition.replace("!cancelled()", repr(not cancelled)).replace("!failure()", repr(not selector_failed))
        condition = condition.replace("github.event_name", repr(event)).replace("github.event.action", repr(action))
        condition = condition.replace("!inputs.packages_only", "True")
        condition = condition.replace("!inputs.policy_proxy_only", repr(not policy_proxy))
        condition = condition.replace("!inputs.pull_request", repr(not selected_pr))
        condition = condition.replace("inputs.pull_request", repr("123" if selected_pr else ""))
        if eval("(" + condition.replace("&&", "and").replace("||", "or") + ")", {"__builtins__": {}}, {}):
            admitted.append(name)
    return admitted


@pytest.mark.parametrize("policy,packages,source,ref,allowed", [
    ("true", "false", "a" * 40, "refs/heads/master", True),
    ("true", "true", "a" * 40, "refs/heads/master", False),
    ("false", "false", "a" * 40, "refs/heads/master", False),
    ("true", "false", "", "refs/heads/master", False),
    ("true", "false", "master", "refs/heads/master", False),
    ("true", "false", "b" * 40, "refs/heads/master", False),
    ("true", "false", "a" * 40, "refs/heads/feature", False),
    ("true", "false", "a" * 40, "refs/tags/master", False),
    ("true", "false", "$(exit 0)", "refs/heads/master", False),
])
def test_policy_proxy_dispatch_selects_only_the_existing_verified_producer(
    tmp_path, policy, packages, source, ref, allowed,
):
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    selector = workflow["jobs"]["native-changes"]
    step = next(step for step in selector["steps"] if step.get("id") == "changes")
    assert step["env"]["POLICY_PROXY_ONLY"] == "${{ inputs.policy_proxy_only }}"
    assert step["env"]["PACKAGES_ONLY"] == "${{ inputs.packages_only }}"
    assert step["env"]["SOURCE_REVISION"] == "${{ inputs.source_revision }}"
    assert step["env"]["DEFAULT_BRANCH"] == "${{ github.event.repository.default_branch }}"
    output = tmp_path / "selection"
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=ROOT, capture_output=True, text=True,
                            env=os.environ | {"EVENT": "workflow_dispatch", "POLICY_PROXY_ONLY": policy,
                                              "PACKAGES_ONLY": packages, "SOURCE_REVISION": source,
                                              "DEFAULT_BRANCH": "master", "GITHUB_REF": ref, "GITHUB_SHA": "a" * 40,
                                              "GITHUB_OUTPUT": str(output), "BASH_ENV": os.devnull}, timeout=10)
    if not allowed:
        assert result.returncode != 0 and "Cannot select native checks" in result.stderr
        assert not output.exists()
        return
    assert result.returncode == 0, result.stderr
    selected = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert selected == {"policy": "true", "policy_tests": "true"}
    assert native_producers(selected, "workflow_dispatch", policy_proxy=True) == ["policy-control"]
    for skipped in ("workflow-parser", "pr-validation"):
        assert next(step for step in selector["steps"] if step.get("id") == skipped)["if"] == "github.event_name != 'workflow_dispatch' || inputs.pull_request != ''"


def coord_runners(native, event, **primary):
    jobs = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]
    admitted = native_producers(native, event, **primary)
    return [runner for key in ("coord-client", "coord-client-macos") if key in admitted
            for runner in jobs[key]["strategy"]["matrix"]["os"]]


def native_schedule_outputs(native):
    """Resolve the workflow's sharing decision from the real selector outputs."""
    native = dict(native)
    outputs = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["native-changes"]["outputs"]
    for shared in ("shared_linux_process", "shared_linux_coord"):
        condition = outputs[shared].strip().removeprefix("${{").removesuffix("}}")
        for key in sorted(outputs, key=len, reverse=True):
            for step in ("changes", "pr-validation"):
                condition = condition.replace(f"steps.{step}.outputs.{key}", repr(native.get(key, "")))
        native[shared] = str(eval("(" + condition.replace("&&", "and").replace("||", "or") + ")",
                                  {"__builtins__": {}}, {})).lower()
    return native


@pytest.mark.parametrize("event,native,shared", [
    ("pull_request", {"rust": "true", "coord": "true"}, True),
    ("push", {"rust": "true", "coord": "true"}, True),
    ("push", {"rust": "true", "coord": "true", "reuse_linux": "true"}, False),
    ("push", {"rust": "true", "coord": "true", "pending_ubuntu": "retained run"}, False),
    ("pull_request", {"coord": "true", "guest": "true"}, False),
    ("pull_request", {"coord": "true"}, False),
    ("pull_request", {"coord": "true", "coord_timeline_only": "true"}, False),
])
def test_linux_coord_shares_only_a_fresh_full_build(event, native, shared):
    jobs = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]
    outputs = native_schedule_outputs(native)
    value = outputs["shared_linux_coord"]
    assert (value == "true") is shared
    for key in ("focused-pr-build", "focused-pr-component-tests", "focused-pr-feature-contracts"):
        runner = jobs[key]["runs-on"]
        condition = runner.removeprefix("${{").removesuffix("}}").strip()
        condition = condition.replace("needs.native-changes.outputs.shared_linux_coord", repr(value))
        resolved = eval(condition.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {})
        assert resolved == ("ubuntu-24.04" if shared else "ubuntu-latest")
    expected_coord = ["macos-latest"] if shared else ["ubuntu-24.04"]
    if not shared and native.get("coord_timeline_only") != "true":
        expected_coord.append("macos-latest")
    assert coord_runners(native, event) == expected_coord
    if shared:
        assert "focused-pr" in native_producers(native, event)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("shared_linux", [False, True])
@pytest.mark.parametrize("result,proof", [
    ("success", "candidate-head"), ("success", "other-head"), ("success", ""),
    ("skipped", "candidate-head"), ("failure", "candidate-head"),
    ("cancelled", "candidate-head"), ("in_progress", "candidate-head"),
])
def test_macos_coord_fallback_requires_successful_matching_primary(event, shared_linux, result, proof):
    native = dict.fromkeys(("rust", "coord", "coord_tests", "macos", "proxy_dependency_tests"), "true")
    if not shared_linux:
        native["reuse_linux"] = "true"
    covered = result == "success" and proof == "candidate-head"
    expected = ([] if shared_linux else ["ubuntu-24.04"]) + ([] if covered else ["macos-latest"])
    assert coord_runners(native, event, macos_result=result, macos_coord_proof=proof) == expected
    jobs = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]
    assert jobs["coord-client"]["needs"] == "native-changes"
    assert jobs["coord-client-macos"]["needs"] == ["native-changes", "macos-pr", "recheck-macos"]
    assert jobs["coord-client"]["steps"] is jobs["coord-client-macos"]["steps"]


@pytest.mark.parametrize(("qualified", "completed", "queued", "fallback"), [
    (True, True, False, False),
    (True, False, True, False),
    (True, False, False, True),
    (False, True, False, True),
    (False, False, True, True),
])
def test_macos_coord_fallback_reuses_only_qualified_mac_proof(qualified, completed, queued, fallback):
    native = dict.fromkeys(("rust", "coord", "coord_tests", "macos", "proxy_dependency_tests"), "true")
    native.update(reuse_macos_coord=str(qualified and completed).lower(), reuse_macos=str(completed).lower())
    rechecks = {"recheck-macos": ("success", "true")} if queued else {}
    jobs = native_producers(native, "push", rechecks=rechecks,
                            recheck_macos_coord=str(qualified and queued).lower())
    assert ("coord-client-macos" in jobs) is fallback


@pytest.mark.parametrize("change", [None, "absent", "runner", "source", "compiler", "environment", "python",
                                   "features", "profile", "unit", "bootstrap", "policy", "missing library",
                                   "skipped library", "ignored library failure", "proof before bootstrap"])
def test_macos_coord_shared_inputs_keep_the_fallback_on_mismatch(change):
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    primary = workflow["jobs"]["macos-pr-build"]
    runtime_job = workflow["jobs"]["macos-pr-runtime-tests"]
    steps = {step.get("name"): step for step in primary["steps"]}
    runtime_steps = {step.get("name"): step for step in runtime_job["steps"]}
    library = runtime_steps["Test the changed macOS proxy dependency closure"]
    if change == "absent":
        del workflow["jobs"]["macos-pr"]
    elif change == "runner":
        primary["runs-on"] = "macos-13"
    elif change == "source":
        primary["steps"][0]["with"]["ref"] = "different-source"
    elif change == "compiler":
        steps["Install the pinned Rust toolchain"]["run"] += "rustup override set stable\n"
    elif change == "environment":
        primary["env"]["RUSTFLAGS"] = "-C opt-level=0"
    elif change == "python":
        steps["Prepare platform test dependencies"]["run"] = "uv sync --frozen --group dev --python 3.13"
    elif change == "features":
        build = steps["Build the shared macOS Coord and host callers"]
        build["run"] = build["run"].replace("--locked", "--locked --features vz", 1)
    elif change == "profile":
        library["run"] = library["run"].replace("--release", "--profile dev")
    elif change == "unit":
        direct = steps["Test affected Coord and direct MCP contracts on macOS"]
        direct["run"] = direct["run"].replace("--lib", "--tests")
    elif change == "bootstrap":
        steps["Test current native Coord bootstrap and refusal boundaries on macOS"]["env"]["SAFEYOLO_NATIVE_CLI"] = "/different/cli"
    elif change == "policy":
        steps["Test the affected policy implementation alongside Coord on macOS"]["if"] = "false"
    elif change == "missing library":
        runtime_job["steps"].remove(library)
    elif change == "skipped library":
        library["if"] = "false"
    elif change == "ignored library failure":
        library["continue-on-error"] = True
    elif change == "proof before bootstrap":
        proof = steps["Record the shared macOS Coord proof"]
        primary["steps"].remove(proof)
        before = primary["steps"].index(steps["Test current native Coord bootstrap and refusal boundaries on macOS"])
        primary["steps"].insert(before, proof)
    assert select_ci_checks.macos_coord_inputs_match(workflow) is (change is None)


@pytest.mark.parametrize("matching", [False, True])
def test_macos_coord_proof_command_records_only_its_matching_git_source(history, matching):
    root, _ = history
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    if not matching:
        workflow["jobs"]["macos-pr-build"]["env"]["RUSTFLAGS"] = "different flags"
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    script = root / "scripts/select_ci_checks.py"
    script.parent.mkdir()
    shutil.copyfile(ROOT / "scripts/select_ci_checks.py", script)
    git(root, "add", ".")
    git(root, "commit", "-qm", "actual primary proof source")
    commands = root / "commands"
    commands.mkdir()
    uv = commands / "uv"
    uv.write_text('#!/bin/sh\nset -e\nshift 3\nexec "$PROOF_PYTHON" "$@"\n')
    uv.chmod(0o755)
    output = root / ".git/proof"
    proof = next(step for step in workflow["jobs"]["macos-pr-build"]["steps"] if step.get("id") == "coord-proof")
    subprocess.run(["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", proof["run"]], cwd=root, check=True,
                   capture_output=True, text=True,
                   env=dict(os.environ, PATH=str(commands) + os.pathsep + os.environ["PATH"],
                            PROOF_PYTHON=sys.executable, GITHUB_OUTPUT=str(output), BASH_ENV=os.devnull))
    assert (output.read_text() if output.exists() else "") == (f"head={git(root, 'rev-parse', 'HEAD')}\n" if matching else "")


@pytest.mark.parametrize("event", ["pull_request", "push"])
@pytest.mark.parametrize("base_library", [False, True])
@pytest.mark.parametrize("base_combined", [False, True])
@pytest.mark.parametrize("with_unknown", [None, "step", "output"])
def test_shared_macos_workflow_selects_the_transferred_library_and_platform_proof(history, event, base_library, base_combined, with_unknown):
    root, _ = history
    current = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    before = copy.deepcopy(current)
    transferred = {step["name"] for step in select_ci_checks.macos_coord_steps(before["jobs"]["coord-client"])}
    primary = before["jobs"]["macos-pr-build"]
    primary["steps"] = [step for step in primary["steps"] if step.get("name") not in transferred]
    primary.pop("outputs")
    if not base_library:
        runtime_job = before["jobs"]["macos-pr-runtime-tests"]
        runtime_job["steps"] = [step for step in runtime_job["steps"] if step.get("name") != "Test the changed macOS proxy dependency closure"]
        for step in runtime_job["steps"]:
            if step.get("name") in {"Install the pinned Rust toolchain", "Restore Rust dependency cache",
                                    "Restore macOS workspace outputs", "Enable macOS incremental compilation"}:
                step["if"] = "needs.native-changes.outputs.rust == 'true'"
    del before["jobs"]["coord-client-macos"]
    separate = before["jobs"]["coord-client"]
    separate["if"] = "needs.native-changes.outputs.coord == 'true'"
    separate["strategy"]["matrix"]["os"] = (
        "${{ fromJSON(needs.native-changes.outputs.coord_timeline_only == 'true' && '[\"ubuntu-24.04\"]' || "
        "needs.native-changes.outputs.shared_linux_coord == 'true' && '[\"macos-latest\"]' || '[\"ubuntu-24.04\",\"macos-latest\"]') }}"
    )
    if base_combined:
        build = next(step for step in separate["steps"] if step.get("name") == "Build Coord and its affected host API callers")
        prefix = "scripts/cargo_with_space.sh build --release --locked --manifest-path proxy/Cargo.toml"
        lines = build["run"].splitlines()
        build["run"] = f'{prefix} --bin safeyolo-coord --bin safeyolo --bin safeyolo-proxy --message-format=json > "$RUNNER_TEMP/coord-build.json"\n' + "\n".join(lines[2:]) + "\n"
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    path.write_text(yaml.dump(before, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "separate Mac producer base")
    base = git(root, "rev-parse", "HEAD")
    if with_unknown == "step":
        current["jobs"]["macos-pr-build"]["steps"].append({"name": "Unclassified Mac probe", "run": "false"})
    elif with_unknown == "output":
        current["jobs"]["macos-pr-build"]["outputs"]["unclassified"] = "${{ steps.unclassified.outputs.value }}"
    path.write_text(yaml.dump(current, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "shared Mac producer and fallback")
    if with_unknown:
        with pytest.raises(subprocess.CalledProcessError) as failed:
            run_native(root, base, event)
        assert "unclassified native" in failed.value.stderr
        output = root / ".git/native-selection"
        assert not output.exists() or not output.read_text().strip()
        return
    native = run_native(root, base, event)
    assert {"rust", "macos", "proxy_dependency_tests", "coord", "coord_tests"} <= native.keys()
    assert {"macos-pr", "coord-client-macos"} <= set(native_producers(native, event))
    general, _ = run_general(root, base, event)
    assert general["native_input_tests"] == general["lint"] == "true"


def test_macos_transfer_validation_preserves_its_input_recipe():
    jobs = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]
    steps = select_ci_checks.macos_coord_steps(jobs["coord-client-macos"])
    retained = copy.deepcopy(steps)
    primary = jobs["macos-pr-build"]
    before = primary | {"steps": [step for step in primary["steps"] if step not in steps]}
    for _ in range(2):
        select_ci_checks.validate_added_native_steps("macos-pr-build", before, primary, steps)
        assert steps == retained


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("altered", [None, "host supervision", "Coord inputs", "scoped host supervision", "pair command"])
@pytest.mark.parametrize("add_library_and_pair", [False, True])
def test_shared_linux_coord_workflow_preserves_transferred_proof(history, event, altered, add_library_and_pair):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    current = (ROOT / ".github/workflows/proxy-rust.yml").read_text()
    workflow = select_ci_checks.parse_workflow_yaml(current)
    jobs = workflow["jobs"]
    jobs["native-changes"]["outputs"].pop("shared_linux_coord")
    jobs["coord-client"]["strategy"]["matrix"]["os"] = ["ubuntu-24.04", "macos-latest"]
    moved = {"Test the affected circuit implementation alongside Coord",
             "Test real MCP, work authority and host supervision without Rust test compilation",
             "Record the required host and guest Coord inputs", "Retain the required host and guest Coord inputs"}
    for key in ("focused-pr-build", "focused-pr-component-tests", "focused-pr-feature-contracts"):
        linux = jobs[key]
        linux["runs-on"] = "ubuntu-latest"
        linux["steps"] = [step for step in linux["steps"] if step.get("name") not in moved]
    direct = next(step for step in jobs["focused-pr-component-tests"]["steps"]
                  if step.get("name") == "Test affected Coord implementation and direct MCP contracts")
    direct["if"] = "needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.coord_tests == 'true'"
    if add_library_and_pair:
        jobs["focused-pr-runtime-tests"]["steps"] = [step for step in jobs["focused-pr-runtime-tests"]["steps"]
                                                     if step.get("name") != "Test the affected proxy library after a shared build"]
        jobs["coord-client"]["steps"] = [step for step in jobs["coord-client"]["steps"]
                                        if step.get("name") not in {
                                            "Record the required host and guest Coord inputs",
                                            "Retain the required host and guest Coord inputs"}]
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "separate Linux producers")
    base = git(root, "rev-parse", "HEAD")
    candidate = select_ci_checks.parse_workflow_yaml(current)
    if altered:
        if altered == "pair command":
            for job in ("coord-client", "focused-pr-build"):
                step = next(step for step in candidate["jobs"][job]["steps"]
                            if step.get("name") == "Record the required host and guest Coord inputs")
                step["run"] += "\nunclassified-pair-command\n"
        else:
            job = ("coord-client" if altered.startswith("scoped ") else
                   "focused-pr-feature-contracts" if "host supervision" in altered else "focused-pr-build")
            name = ("Test real MCP, work authority and host supervision without Rust test compilation"
                    if "host supervision" in altered else "Record the required host and guest Coord inputs")
            step = next(step for step in candidate["jobs"][job]["steps"]
                        if step.get("name") == name)
            step["if"] = "false"
    path.write_text(yaml.dump(candidate, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "share the required Linux proof")
    if altered:
        with pytest.raises(subprocess.CalledProcessError):
            run_native(root, base, event)
        assert not (root / ".git/native-selection").exists()
    else:
        selected = run_native(root, base, event)
        assert {"rust", "linux", "coord", "coord_source", "coord_tests", "circuit_unit_tests"} <= selected.keys()
        assert native_producers(selected, event) == ["coord-client-macos", "focused-pr"]


def assert_no_native_producers(native, event, selector_failed=False):
    assert native_producers(native, event, selector_failed) == []


def native_process_platforms(selected, event):
    selected = native_schedule_outputs(selected)
    if "native-process-contracts" not in native_producers(selected, event):
        return []
    job = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["native-process-contracts"]
    expression = job["strategy"]["matrix"]["os"].removeprefix("${{").removesuffix("}}")
    for key in sorted(selected, key=len, reverse=True):
        expression = expression.replace(f"needs.native-changes.outputs.{key}", repr(selected[key]))
    # Empty outputs are empty strings in Actions.
    for key in ("cli_tests", "host_tests", "host_journey_tests", "desktop_tests", "gateway_refresh_tests"):
        expression = expression.replace(f"needs.native-changes.outputs.{key}", "''")
    return eval(expression.replace("&&", "and").replace("||", "or"),
                {"__builtins__": {}, "fromJSON": json.loads}, {})


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("paths,required,absent", [
    (["tests/proxy_contracts/test_native_oauth_refresh.py"], {"gateway_refresh_tests"},
     {"rust", "runtime_private_tests", "component_tests", "guest", "coord"}),
    (["proxy/component-tests/runtime/agent_api/agent_api.rs"], {"runtime_private_tests"},
     {"rust", "component_tests", "guest", "coord"}),
    (["proxy/component-tests/runtime/agent_api/agent_api_flows.rs", "proxy/src/project/reconciliation.rs"],
     {"runtime_private_tests", "project", "project_tests"}, {"rust", "guest", "coord"}),
    (["proxy/component-tests/runtime/agent_api_audit.rs"], {"runtime_private_tests"},
     {"rust", "component_tests", "guest", "coord"}),
    (["proxy/component-tests/runtime/tls.rs"], {"runtime_private_tests"},
     {"rust", "component_tests", "guest", "coord"}),
    (["proxy/component-tests/runtime/service_process.rs"], {"runtime_private_tests"},
     {"rust", "component_tests", "guest", "coord"}),
    (["proxy/component-tests/runtime/tls.rs", "proxy/src/project/reconciliation.rs"],
     {"runtime_private_tests", "project", "project_tests"},
     {"rust", "component_tests", "guest", "coord"}),
    (["proxy/src/inspection/src/lib.rs"], {"rust", "component_tests", "inspection_tests", "flow_tests", "client_tests"},
     {"runtime_private_tests", "audit_tests", "archive_tests", "boot_tests", "guest"}),
    (["proxy/src/host_boot/lib.rs"], {"rust", "component_tests", "boot_tests"},
     {"runtime_private_tests", "inspection_tests", "audit_tests", "archive_tests", "guest"}),
    (["proxy/src/host_boot/lib.rs", "proxy/src/trace/lib.rs", "tests/proxy_contracts/test_native_oauth_refresh.py"],
     {"rust", "component_tests", "boot_tests", "trace_tests", "gateway_refresh_tests"},
     {"runtime_private_tests", "inspection_tests", "audit_tests", "archive_tests", "guest"}),
])
def test_remaining_focused_boundaries_select_their_real_consumers(history, event, paths, required, absent):
    root, _ = history
    (root / "proxy/Cargo.lock").write_bytes((ROOT / "proxy/Cargo.lock").read_bytes())
    git(root, "add", ".")
    git(root, "commit", "-qm", "current component dependencies")
    base = git(root, "rev-parse", "HEAD")
    for path in paths:
        candidate = root / path
        candidate.parent.mkdir(parents=True, exist_ok=True)
        candidate.write_text("// changed selection input\n" if path.endswith(".rs") else "# changed assertion\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "changed focused proof")
    general, _ = run_general(root, base, event)
    assert general["lint"] == "true"
    selected = run_native(root, base, event)
    assert all(selected.get(flag) == "true" for flag in required)
    assert not any(selected.get(flag) == "true" for flag in absent)
    producers = native_producers(selected, event)
    assert ("focused-pr" in producers) == bool(required & {"rust", "runtime_private_tests", "component_tests"})
    if required == {"gateway_refresh_tests"}:
        assert producers == ["native-process-contracts"]
        assert native_process_platforms(selected, event) == ["ubuntu-latest"]


@pytest.mark.parametrize("flag,package", [
    ("runtime_private_tests", "safeyolo-proxy-runtime"),
    ("boot_tests", "safeyolo-boot"),
    ("inspection_tests", "safeyolo-inspection"),
    ("dispatch_component_tests", "safeyolo-dispatch"),
])
@pytest.mark.parametrize("failure", [False, True])
def test_remaining_focused_commands_run_only_selected_crates_and_propagate_failure(tmp_path, flag, package, failure):
    selected = {flag: "true", "component_tests": "true"}
    commands = tmp_path / "scripts"
    commands.mkdir()
    cargo = commands / "cargo_with_space.sh"
    work_results = "".join(f"test {witness} ... ok\n" for witness in WORK_POLICY_WITNESSES[2:])
    cargo.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALLS"\nprintf \'test agent_api::audit_tests::case ... ok\ntest agent_api::read_tests::case ... ok\ntest agent_api::agents_tests::case ... ok\ntest agent_api::declarations_tests::case ... ok\ntest agent_api::explain_tests::case ... ok\ntest agent_api::flow_details_tests::case ... ok\ntest agent_api::flows_tests::case ... ok\ntest agent_api::memory_tests::case ... ok\ntest agent_api::trace_tests::case ... ok\ntest tls::tests::case ... ok\ntest native_configuration_tests::case ... ok\ntest host_commands::boot_tests::case ... ok\ntest host_lifecycle::service_process::tests::case ... ok\ntest network_guard::trace_tests::case ... ok\ntest policy::watch::case ... ok\ntest service_catalog_tests::policy_watch::case ... ok\ntest policy_adoption_tests::case ... ok\ntest coord_rooms::work::tests::factory_tests::online_factory_selection_keeps_active_identities_until_activation ... ok\ntest coord_rooms::work::tests::automatic_tests::prerequisite_pending_revocation_retains_uncertainty_and_prevents_commit ... ok\n{work_results}scheduled broker assertions reached: pending, rejected, active jobs and lifecycle\ntest result: ok. 35 passed; 0 failed;\n\'\nexit "$RESULT"\n')
    cargo.chmod(0o755)
    calls = tmp_path / "calls"
    command_names = {step["name"] for step in select_ci_checks.focused_runtime_steps() if "run" in step}
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    for step in [s for key in ("focused-pr-rust-tests", "focused-pr-runtime-tests", "focused-pr-component-tests")
                 for s in workflow["jobs"][key]["steps"]]:
        if step.get("name") not in command_names:
            continue
        if "-p safeyolo-" not in step.get("run", ""):
            continue
        expression = re.sub(r"needs\.native-changes\.outputs\.([a-z_]+)",
                            lambda match: repr(selected.get(match[1], "")), step["if"])
        if not eval(expression.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {}):
            continue
        result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path,
                                env=dict(os.environ, BASH_ENV=os.devnull, RUNNER_TEMP=str(tmp_path), CALLS=str(calls), SAFEYOLO_COORD_NATS_BINARY=str(cargo),
                                         RUST_SOURCE="true", COMPONENT_TESTS="false",
                                         RUNTIME_PRIVATE_TESTS=selected.get("runtime_private_tests", "false"),
                                         RUNTIME_INTEGRATION_TESTS="false", RESULT="23" if failure else "0"),
                                capture_output=True, text=True, timeout=10)
        assert result.returncode == (23 if failure else 0), result.stderr
    assert calls.exists()
    allowed = ({"safeyolo-proxy-runtime", "safeyolo-jobs-signals", "safeyolo-host-lifecycle", "safeyolo-coord-runtime", "safeyolo-http-proxy"}
               if flag == "runtime_private_tests" else {package})
    assert all(any(f"-p {pkg}" in line for pkg in allowed) for line in calls.read_text().splitlines())
    assert "--bin" not in calls.read_text() and "--test " not in calls.read_text()


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("process_path,other,shared,platforms", [
    ("test_native_human_cli.py", "proxy/src/policy/budgets.rs", False, ["ubuntu-latest", "macos-latest"]),
    ("test_native_human_cli.py", "tests/proxy_contracts/test_connect_budgets.py", False, ["ubuntu-latest", "macos-latest"]),
    ("test_native_host_cli.py", "tests/proxy_contracts/test_connect_budgets.py", True, ["macos-latest"]),
    ("test_native_host_journeys.py", "proxy/src/policy/matching.rs", True, ["macos-latest"]),
    ("test_native_desktop_approvals.py", "tests/proxy_contracts/test_circuit_reload.py", True, []),
    ("test_native_help.py", "proxy/component-tests/circuits/config.rs", False, ["ubuntu-latest", "macos-latest"]),
    ("test_native_human_cli.py", "proxy/coord/Cargo.toml", False, ["ubuntu-latest", "macos-latest"]),
    ("test_native_host_cli.py", None, False, ["ubuntu-latest", "macos-latest"]),
    ("test_native_desktop_approvals.py", None, False, ["ubuntu-latest"]),
])
def test_ubuntu_process_assertions_share_only_an_active_policy_runtime(history, event, process_path, other, shared, platforms):
    root, base = history
    paths = ["tests/proxy_contracts/" + process_path] + ([other] if other else [])
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "selected process and policy inputs")
    selected = native_schedule_outputs(run_native(root, base, event))
    assert selected["shared_linux_process"] == str(shared).lower()
    admitted = native_producers(selected, event)
    actual_platforms = native_process_platforms(selected, event)
    assert actual_platforms == platforms
    if shared:
        assert "policy-control" in admitted
        assert "ubuntu-latest" not in actual_platforms
    assert_no_native_producers(selected, event, selector_failed=True)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("filename,coord,platforms", [
    (None, False, []),
    ("test_native_human_cli.py", False, ["macos-latest"]),
    ("test_native_host_cli.py", False, ["macos-latest"]),
    ("test_native_host_journeys.py", False, ["macos-latest"]),
    ("test_native_desktop_approvals.py", False, []),
    (None, True, ["ubuntu-latest"]),
])
def test_ubuntu_coalescing_does_not_select_unchanged_macos_assertions(history, event, filename, coord, platforms):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    candidate = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    before = copy.deepcopy(candidate)
    job = before["jobs"]["native-process-contracts"]
    job["if"] = (
        "needs.native-changes.outputs.rust != 'true' && "
        "(needs.native-changes.outputs.cli_tests == 'true' || needs.native-changes.outputs.host_tests == 'true' || "
        "needs.native-changes.outputs.host_journey_tests == 'true' || needs.native-changes.outputs.desktop_tests == 'true' || needs.native-changes.outputs.gateway_refresh_tests == 'true')"
    )
    job["strategy"]["matrix"]["os"] = (
        "${{ (needs.native-changes.outputs.desktop_tests == 'true' || needs.native-changes.outputs.gateway_refresh_tests == 'true') && needs.native-changes.outputs.cli_tests != 'true' && "
        "needs.native-changes.outputs.host_tests != 'true' && needs.native-changes.outputs.host_journey_tests != 'true' && "
        "fromJSON('[\"ubuntu-latest\"]') || fromJSON('[\"ubuntu-latest\", \"macos-latest\"]') }}"
    )
    # A changed policy consumer supplies the compatible shared Ubuntu runner.
    # Keep its source and build recipe fixed while exercising the scheduling.
    budget = next(step for step in before["jobs"]["policy-control"]["steps"]
                  if step.get("name") == "Test budget enforcement and Agent API boundaries")
    budget["run"] += " --maxfail=1"
    path.write_text(yaml.dump(before, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "separate Ubuntu process runner")
    base = git(root, "rev-parse", "HEAD")
    path.write_text(yaml.dump(candidate, Dumper=WORKFLOW_DUMPER))
    if filename:
        fixture = root / "tests/proxy_contracts" / filename
        fixture.parent.mkdir(parents=True)
        fixture.write_text("changed assertion\n")
    if coord:
        source = root / "proxy/coord/src/lib.rs"
        source.parent.mkdir(parents=True)
        source.write_text("changed Coord\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "share Ubuntu process runner")
    selected = native_schedule_outputs(run_native(root, base, event))
    assert selected["desktop_tests"] == "true"
    assert selected["shared_linux_process"] == str(not coord).lower()
    assert native_producers(selected, event) == (["native-process-contracts"] if platforms else []) + (
        ["coord-client", "coord-client-macos"] if coord else ["policy-control"])
    assert native_process_platforms(selected, event) == platforms
    assert not {"rust", "guest", "macos", "guest_command_tests"} & selected.keys()
    if filename is None:
        assert not {"cli_tests", "host_tests", "host_journey_tests"} & selected.keys()
    assert_no_native_producers(selected, event, selector_failed=True)


@pytest.mark.parametrize("event,recheck_result,recheck_reuse,expected", [
    ("pull_request", "skipped", "", True),
    ("push", "skipped", "", True),
    ("push", "failure", "", True),
    ("push", "cancelled", "", True),
    ("push", "success", "false", True),
    ("push", "success", "true", False),
])
@pytest.mark.parametrize("scope,job,queue", [("linux", "focused-pr", "ubuntu"), ("macos", "macos-pr", "macos")])
def test_platform_validation_falls_back_after_a_missing_or_unsuccessful_recheck(
    event, recheck_result, recheck_reuse, expected, scope, job, queue,
):
    selected = {scope: "true", f"pending_{queue}": "original-job"}
    admitted = native_producers(selected, event, recheck_result=recheck_result, recheck_reuse=recheck_reuse)
    assert (job in admitted) == expected
    assert (f"recheck-{queue}" in admitted) == (event == "push")
    assert_no_native_producers(selected, event, selector_failed=True)


@pytest.mark.parametrize("proved,other", [("macos", "ubuntu"), ("ubuntu", "macos")])
@pytest.mark.parametrize("other_result", ["success", "failure", "cancelled", "skipped"])
def test_platform_reuse_does_not_suppress_the_other_platform_fallback(proved, other, other_result):
    selected = {"linux": "true", "macos": "true", "pending_ubuntu": "original-linux", "pending_macos": "original-mac"}
    rechecks = {f"recheck-{proved}": ("success", "true"), f"recheck-{other}": (other_result, "")}
    admitted = native_producers(selected, "push", rechecks=rechecks)
    assert ("macos-pr" in admitted) == (proved != "macos")
    assert ("focused-pr" in admitted) == (proved != "ubuntu")
    assert {"recheck-ubuntu", "recheck-macos"} <= set(admitted)


def test_ubuntu_validation_preserves_immediate_reuse_and_event_boundaries():
    assert "focused-pr" in native_producers({"linux": "true"}, "push")
    assert "recheck-ubuntu" not in native_producers({"linux": "true"}, "push")
    assert "focused-pr" not in native_producers({"linux": "true", "reuse_linux": "true"}, "push")
    assert "focused-pr" not in native_producers({"linux": "true"}, "push", cancelled=True)
    assert "focused-pr" not in native_producers({"linux": "true"}, "pull_request", action="ready_for_review")
    assert_no_native_producers({}, "push")


@pytest.mark.parametrize("workflow_name,job_name,event,path,consumer", [
    ("dispatch-publication.yml", "validate", "pull_request", "website/index.html",
     "Install the pinned Rust toolchain"),
    ("pages.yml", "build", "push", "website/index.html", "Install the pinned Rust toolchain"),
    ("cflite_pr.yml", "PR", "pull_request", "fuzz/sample_fuzzer.py", "Build Fuzzers (${{ matrix.sanitizer }})"),
    ("gvisor-pin.yml", "verify", "pull_request", "scripts/check_gvisor_pin.py", "Print advisory and age findings"),
])
@pytest.mark.parametrize("case", [
    "known", "mixed-unknown", "missing-base", "known-native-workflow",
    "mixed-native-unknown", "missing-native-base", "mixed-native-lock",
])
def test_independent_path_conditions_require_complete_change(history, workflow_name, job_name, event,
                                                             path, consumer, case):
    root, base = history
    script = root / "scripts/select_ci_checks.py"
    script.parent.mkdir()
    shutil.copyfile(ROOT / "scripts/select_ci_checks.py", script)
    native = root / ".github/workflows/proxy-rust.yml"
    native.parent.mkdir(parents=True)
    native_source = (ROOT / ".github/workflows/proxy-rust.yml").read_text()
    if case in {"known-native-workflow", "mixed-native-unknown"}:
        native.write_text(native_source)
    git(root, "add", ".")
    git(root, "commit", "-qm", "trusted classifier and native inputs")
    base = git(root, "rev-parse", "HEAD")
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    if case == "mixed-unknown":
        (root / "unexpected-build-input").write_text("unclassified\n")
    elif case in {"known-native-workflow", "mixed-native-unknown", "missing-native-base"}:
        candidate = select_ci_checks.parse_workflow_yaml(native_source)
        if case == "known-native-workflow":
            step = next(step for step in candidate["jobs"]["policy-control"]["steps"]
                        if step.get("name") == "Test native policy matching and gateway boundaries")
            step["run"] += " --strict-markers"
        elif case == "mixed-native-unknown":
            candidate["jobs"]["macos-pr"]["steps"].append({"name": "Unmapped preparation", "run": "true"})
        native.write_text(yaml.dump(candidate, Dumper=WORKFLOW_DUMPER))
    elif case == "mixed-native-lock":
        lock = root / "proxy/Cargo.lock"
        lock.write_text(lock.read_text() + '\n[[package]]\nname = "unclassified-local-root"\nversion = "0.1.0"\n')
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow inputs")

    workflow = load_workflow(ROOT / ".github/workflows" / workflow_name)
    steps = workflow["jobs"][job_name]["steps"]
    gate = next(step for step in steps if step.get("id") == "classify-change")
    native_gate = next(step for step in steps if step.get("name") == "Classify changed native workflow inputs")
    parser_condition = "steps.classify-change.outputs.native_workflow_changed == 'true'"
    assert steps[1] == gate
    assert steps.index(gate) < next(i for i, step in enumerate(steps) if step.get("name") == consumer)
    assert not gate.get("continue-on-error")
    assert steps.index(native_gate) < next(i for i, step in enumerate(steps) if step.get("name") == consumer)
    assert native_gate["if"] == parser_condition
    assert not native_gate.get("continue-on-error")
    parser_setup = next(step for step in steps if step.get("uses", "").startswith("astral-sh/setup-uv@"))
    assert steps.index(gate) < steps.index(parser_setup) < steps.index(native_gate)
    if workflow_name != "dispatch-publication.yml":
        assert parser_setup["if"] == parser_condition
    if event == "push":
        assert gate["if"] == "github.event_name == 'push'"
    else:
        assert "if" not in gate
    output = root / ".git/classification"
    environment = dict(os.environ, BASE="" if case == "missing-base" else base,
                       HEAD=git(root, "rev-parse", "HEAD"), GITHUB_OUTPUT=str(output), BASH_ENV=os.devnull)
    result = subprocess.run(["bash", "-e", "-c", gate["run"]], cwd=root, capture_output=True, text=True,
                            env=environment)
    parser_selected = output.exists() and "native_workflow_changed=true" in output.read_text()
    assert parser_selected == (case in {"known-native-workflow", "mixed-native-unknown", "missing-native-base"})
    if result.returncode == 0 and parser_selected:
        commands = root / ".git/commands"
        commands.mkdir()
        uv = commands / "uv"
        uv.write_text(f'#!{sys.executable}\nimport os,sys\n'
                      'assert sys.argv[1:8] == ["run", "--frozen", "--python", "3.12", "--only-group", "ci-selection", "python"]\n'
                      'os.execv(sys.executable, [sys.executable, *sys.argv[8:]])\n')
        uv.chmod(0o755)
        result = subprocess.run(["bash", "-e", "-c", native_gate["run"]], cwd=root, capture_output=True, text=True,
                                env=environment | {"PATH": str(commands) + os.pathsep + os.environ["PATH"]})
    if case in {"known", "known-native-workflow"}:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0
        expected = {
            "mixed-unknown": "unclassified CI input", "missing-base": "missing comparison base",
            "mixed-native-unknown": "unclassified native workflow step addition",
            "missing-native-base": "cannot read native workflow",
            "mixed-native-lock": "changed local Cargo root needs an explicit owner",
        }[case]
        assert expected in result.stderr


@pytest.mark.parametrize("workflow_name,job_name,step_id,next_step", [
    ("ci.yml", "ci-changes", "classify-trusted", "Select affected checks"),
    ("proxy-rust.yml", "native-changes", "classify-trusted", "Select relevant native and platform checks"),
    ("dispatch-publication.yml", "validate", "classify-change", "Install the pinned Rust toolchain"),
    ("cflite_pr.yml", "PR", "classify-change", "Build Fuzzers (${{ matrix.sanitizer }})"),
    ("gvisor-pin.yml", "verify", "classify-change", "Print advisory and age findings"),
])
def test_pr_candidate_cannot_classify_own_unknown_input(history, workflow_name, job_name, step_id, next_step):
    root, _ = history
    script = root / "scripts/select_ci_checks.py"
    script.parent.mkdir()
    original = (ROOT / "scripts/select_ci_checks.py").read_text()
    script.write_text(original)
    git(root, "add", ".")
    git(root, "commit", "-qm", "trusted classifier")
    base = git(root, "rev-parse", "HEAD")
    workflow = load_workflow(ROOT / ".github/workflows" / workflow_name)
    steps = workflow["jobs"][job_name]["steps"]
    gate = next(step for step in steps if step.get("id") == step_id)
    assert steps.index(gate) < next(index for index, step in enumerate(steps) if step.get("name") == next_step)
    assert not gate.get("continue-on-error")
    unknown = ".github/workflows/unclassified-ci-input.yml"
    (root / "website/index.html").write_text("ordinary selected change\n")
    git(root, "commit", "-qam", "known website change")

    def check_gate(run):
        return subprocess.run(["bash", "-e", "-c", run], cwd=root, capture_output=True, text=True,
                              env=dict(os.environ, BASE=base, HEAD=git(root, "rev-parse", "HEAD"),
                                       GITHUB_OUTPUT=os.devnull, BASH_ENV=os.devnull))

    passed = check_gate(gate["run"])
    assert passed.returncode == 0, passed.stderr
    script.write_text(original.replace("NATIVE_INPUT_TESTS = {", f"NATIVE_INPUT_TESTS = {{\n    {unknown!r},", 1))
    added = root / unknown
    added.parent.mkdir(parents=True)
    added.write_text("unclassified by the base\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate classifier accepts its own input")
    head_admission = check_gate(
        'python3 scripts/select_ci_checks.py --event pull_request --base "$BASE" --head "$HEAD" --output /dev/null'
    )
    assert head_admission.returncode == 0, head_admission.stderr
    failed = check_gate(gate["run"])
    assert failed.returncode != 0
    assert f"unclassified CI input {unknown!r}" in failed.stderr


def test_pages_recovers_exact_base_for_a_multi_commit_push(history):
    root, base = history
    scripts = root / "scripts"
    scripts.mkdir()
    shutil.copyfile(ROOT / "scripts/select_ci_checks.py", scripts / "select_ci_checks.py")
    for number in range(3):
        (root / "website/index.html").write_text(f"edit {number}\n")
        git(root, "add", ".")
        git(root, "commit", "-qm", "published edit")
    runner = root / ".git/runner"
    git(root, "clone", "--quiet", "--depth", "2", root.as_uri(), str(runner))
    with pytest.raises(subprocess.CalledProcessError):
        git(runner, "cat-file", "-e", f"{base}^{{commit}}")

    workflow = load_workflow(ROOT / ".github/workflows/pages.yml")
    steps = workflow["jobs"]["build"]["steps"]
    gate = next(step for step in steps if step.get("id") == "classify-change")
    result = subprocess.run(["bash", "-e", "-c", gate["run"]], cwd=runner, capture_output=True, text=True,
                            env=dict(os.environ, BASE=base, HEAD=git(runner, "rev-parse", "HEAD"),
                                     GITHUB_OUTPUT=os.devnull, BASH_ENV=os.devnull))
    assert result.returncode == 0, result.stderr
    assert git(runner, "rev-parse", "--is-shallow-repository") == "true"


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("paths, expected", [
    (["jobs/hyperlight-host/src/main.rs"], ["hyperlight-adapter"]),
    (["jobs/hyperlight-host/Cargo.lock"], ["hyperlight-adapter"]),
    (["jobs/hyperlight-host/Cargo.toml"], ["hyperlight-adapter"]),
    (["jobs/hyperlight-host/src/text.rs"], ["hyperlight-adapter"]),
    ([".github/workflows/hyperlight-adapter.yml"], ["hyperlight-adapter"]),
    (["jobs/hyperlight-host/vendor/hyperlight-host/src/lib.rs", "site/index.md"], ["hyperlight-adapter"]),
    (["proxy/src/jobs/hyperlight.rs"], ["hyperlight-adapter", "focused-pr", "macos-pr"]),
    (["proxy/src/http_support.rs"], ["focused-pr"]),
    (["jobs/hyperlight-host/src/main.rs", "proxy/src/http_support.rs"], ["hyperlight-adapter", "focused-pr"]),
    (["jobs/hyperlight-host/src/main.rs", "proxy/src/policy/budgets.rs"], ["policy-control", "hyperlight-adapter"]),
])
def test_hyperlight_uses_its_own_adapter_proof(history, paths, expected, event):
    root, base = history
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "change inputs")
    native = run_native(root, base, event)
    assert native_producers(native, event) == expected
    assert "policy_only_merge" not in native
    if expected == ["hyperlight-adapter"]:
        general, _ = run_general(root, base, event)
        assert general["lint"] == "true"
        assert general["cli"] == general["addons"] == "false"


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize(("path", "change", "expect_adapter"), [
    (".github/workflows/proxy-rust.yml", "flags", False),
    (".github/workflows/guest-test-inputs.yml", "flags", True),
    *[(".github/workflows/guest-test-inputs.yml", step, True) for step in (
        "Install Linux guest build tools", "Build Linux guest terminal input",
        "Install patched runtime build dependencies", "all-source-blocks",
    )],
])
def test_shared_workflow_changes_only_select_hyperlight_for_a_producer(history, path, change, expect_adapter, event):
    root, base = history
    changed = root / path
    changed.parent.mkdir(parents=True)
    workflow = load_workflow(ROOT / path)
    changed.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "classified native workflow base")
    base = git(root, "rev-parse", "HEAD")
    if path == ".github/workflows/proxy-rust.yml":
        workflow["env"]["RUSTFLAGS"] = "--cfg fixture_build"
    elif change == "flags":
        workflow["jobs"]["build"]["env"]["RUSTFLAGS"] = "--cfg fixture_build"
    else:
        for step in workflow["jobs"]["build"]["steps"]:
            if (change == "all-source-blocks" or step.get("name") == change) and "apt_sources=" in step.get("run", ""):
                step["run"] = "\n".join(line for line in step["run"].splitlines()
                                        if not line.startswith(("ubuntu_sources=", "test -s ", "apt_sources="))) + "\n"
                step["run"] = step["run"].replace(' "${apt_sources[@]}"', "").replace(" -o APT::Update::Error-Mode=any", "")
    changed.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow changed")
    native = run_native(root, base, event)
    assert native["rust"] == "true"
    assert (native.get("hyperlight") == "true") is expect_adapter
    assert "focused-pr" in native_producers(native, event)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("paths, expected", [
    (["proxy/examples/verify_guest_oci.rs"], ["guest-archive-verifier"]),
    (["proxy/examples/verify_guest_oci.rs", "proxy/src/policy/budgets.rs"],
     ["guest-archive-verifier", "policy-control"]),
    (["proxy/src/host_execution/gateway/tests.rs"], ["gateway-tests"]),
    (["proxy/src/host_execution/gateway/tests.rs", "proxy/src/host_execution/gateway/task_action_tests.rs"],
     ["gateway-tests"]),
    (["proxy/src/host_execution/gateway/tests.rs", "proxy/src/host_execution/gateway.rs"], ["gateway-tests", "focused-pr"]),
    (["proxy/examples/verify_guest_oci.rs", "proxy/src/host_execution/gateway/tests.rs"],
     ["guest-archive-verifier", "gateway-tests", "focused-pr"]),
])
def test_verifier_and_gateway_fixtures_select_their_required_jobs(history, paths, expected, event):
    root, base = history
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "change focused inputs")
    native = run_native(root, base, event)
    assert native_producers(native, event) == expected
    assert_no_native_producers(native, event, selector_failed=True)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("paths,expected,producers", [
    (["proxy/src/circuits/config.rs"], {"circuit_tests", "circuit_unit_tests", "policy", "policy_source"}, ["policy-control"]),
    (["proxy/src/policy/circuit_settings.rs"], {"circuit_tests", "policy", "policy_source"}, ["policy-control"]),
    (["tests/proxy_contracts/test_circuit_reload.py"], {"circuit_tests", "policy"}, ["policy-control"]),
    (["proxy/component-tests/circuits/config.rs"], {"circuit_unit_tests", "policy"}, ["policy-control"]),
    (["proxy/tests/circuit_nonfinite_source.json"], {"circuit_unit_tests", "policy"}, ["policy-control"]),
    (["proxy/src/circuits/config.rs", "proxy/src/policy/budgets.rs"],
     {"circuit_tests", "circuit_unit_tests", "policy_tests", "policy_unit_tests", "policy", "policy_source"}, ["policy-control"]),
    (["proxy/src/policy/circuit_settings.rs", "proxy/src/http_support.rs"],
     {"circuit_tests", "rust", "runtime_private_tests"}, ["focused-pr"]),
    (["tests/proxy_contracts/test_operator_circuits.py", "proxy/Cargo.lock"],
     {"circuit_tests", "rust", "guest", "macos", "linux", "policy_tests", "policy_unit_tests", "coord_tests", "coord_policy_tests",
      "project_tests", "project_launch_tests", "project_coord_tests", "delegated_expiry_tests", "runtime_private_tests", "component_tests",
      "gateway_refresh_tests", "circuit_unit_tests", "inspection_tests", "audit_tests", "archive_tests", "boot_tests",
      "flow_tests", "trace_tests", "client_tests", "dispatch_component_tests", "operator_cli_component_tests", "cli_commands_tests", "host_component_tests", "observations_tests", "traffic_view_tests", "credentials_tests", "tls_identity_tests", "host_platform_tests", "admin_api_tests", "http_proxy_tests", "coord_runtime_tests", "host_lifecycle_tests", "jobs_signals_tests", "proxy_app_tests"}, ["focused-pr", "macos-pr"]),
    (["proxy/src/circuits/config.rs", "unclassified-input"], None, []),
])
def test_circuit_inputs_use_affected_proxy_checks(history, paths, expected, producers, event):
    root, base = history
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "circuit inputs")
    if expected is None:
        with pytest.raises(subprocess.CalledProcessError):
            run_general(root, base, event)
        with pytest.raises(subprocess.CalledProcessError):
            run_native(root, base, event)
        assert not (root / ".git/native-selection").exists()
        return
    native = run_native(root, base, event)
    if "proxy/tests/circuit_nonfinite_source.json" in paths:
        assert json.loads(native.pop("runtime_test_targets")) == ["runtime_controls"]
        expected = expected | {"runtime_integration_tests"}
        producers = [*producers, "focused-pr"]
    if event == "push" and producers == ["policy-control"]:
        expected = expected | {"policy_only_merge"}
    assert native == dict.fromkeys(expected, "true")
    assert native_producers(native, event) == producers
    if producers == ["policy-control"]:
        general, _ = run_general(root, base, event)
        assert {name for name, enabled in general.items() if enabled == "true"} == {"lint"}
        steps = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["policy-control"]["steps"]
        build = next(step for step in steps if step.get("name") == "Build only the required proxy and CLI")
        condition = build["if"].replace("steps.policy_runtime.outputs.reused", "'false'")
        condition = condition.replace("steps.proof.outputs.reused", "'false'").replace("github.event_name", repr(event))
        for flag in ("policy_tests", "circuit_tests", "policy_matching_tests"):
            condition = condition.replace(f"needs.native-changes.outputs.{flag}", repr(native.get(flag, "")))
        condition = condition.replace("&&", "and").replace("||", "or")
        assert eval(condition, {"__builtins__": {}}, {}) == bool(
            {"policy_tests", "circuit_tests"} & expected
        )
        for step in (step for step in steps if step.get("name") in (
            "Restore Rust dependency cache", "Use the runner CPUs and warm incremental outputs",
        )):
            for reused in ("true", "false"):
                condition = step["if"].replace("steps.policy_runtime.outputs.reused", repr(reused))
                condition = condition.replace("steps.proof.outputs.reused", "'false'").replace("github.event_name", repr(event))
                for flag in ("circuit_unit_tests", "policy_unit_tests"):
                    condition = condition.replace(f"needs.native-changes.outputs.{flag}", repr(native.get(flag, "")))
                assert eval(condition.replace("||", "or").replace("&&", "and"), {"__builtins__": {}}, {}) == (
                    reused != "true" or bool({"circuit_unit_tests", "policy_unit_tests"} & expected)
                )


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("paths", [
    [".github/workflows/codeql.yml"],
    [".github/codeql/codeql-config.yml"],
    [".github/codeql/local-bundle.json"],
    ["scripts/select_codeql_checks.py"],
    ["scripts/check_codeql.py"],
    ["tests/test_codeql_selection.py"],
    ["tests/test_check_codeql.py"],
    [".github/workflows/codeql.yml", "scripts/select_codeql_checks.py", "tests/test_codeql_selection.py"],
])
def test_codeql_inputs_select_focused_checks_without_native_producers(history, paths, event):
    root, base = history
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "CodeQL controls")
    native = run_native(root, base, event)
    assert native == {}
    assert_no_native_producers(native, event)
    selected, _ = run_general(root, base, event)
    assert selected == {"cli": "false", "addons": "false", "lint": "true", "site": "false", "codeql_tests": "true", "native_input_tests": "false"}
    workflow = load_workflow(ROOT / ".github/workflows/ci.yml")
    steps = workflow["jobs"]["test-addons"]["steps"]
    assert admitted_addon_steps(selected, event) == ["checkout", "Install uv", "Set up Python ${{ matrix.python-version }}",
                        "Install dependencies", "Test CodeQL selection and tooling"]
    focus = next(step for step in steps if step.get("name") == "Test CodeQL selection and tooling")
    assert "tests/test_codeql_selection.py tests/test_check_codeql.py" in focus["run"]


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("paths,expected", [
    (["proxy/src/policy/budgets.rs"], {"policy_tests": "true", "policy_unit_tests": "true", "policy": "true", "policy_source": "true"}),
    (["proxy/src/policy/evaluation.rs"], {"policy_tests": "true", "policy_unit_tests": "true", "policy": "true", "policy_source": "true"}),
    (["proxy/src/policy/tests.rs"], {"policy_unit_tests": "true", "policy": "true"}),
    (["proxy/src/policy/matching.rs"], {"policy_tests": "true", "policy_unit_tests": "true", "policy": "true", "policy_source": "true", "policy_matching_tests": "true"}),
    (["proxy/src/policy/matching.rs", "proxy/src/http_support.rs"], {"policy_tests": "true", "policy_unit_tests": "true", "policy_matching_tests": "true", "runtime_private_tests": "true", "rust": "true"}),
    (["tests/proxy_contracts/test_native_network_policy.py"], {"policy_matching_tests": "true", "policy": "true"}),
    (["tests/proxy_contracts/test_gateway_scope.py"], {"policy_matching_tests": "true", "policy": "true"}),
    (["proxy/src/policy/matching.rs", "unclassified-input"], None),
    (["proxy/src/policy/values.rs"], {"policy_tests": "true", "policy_unit_tests": "true", "rust": "true"}),
    (["proxy/src/policy/error.rs"], {"policy_tests": "true", "policy_unit_tests": "true", "rust": "true"}),
    (["tests/proxy_contracts/test_agent_api_budgets.py"], {"policy_tests": "true", "policy": "true"}),
    (["tests/proxy_contracts/test_connect_budgets.py"], {"policy_tests": "true", "policy": "true"}),
    (["tests/proxy_contracts/test_operator_budgets.py"], {"policy_tests": "true", "policy": "true"}),
    (["proxy/coord-client/src/coord_tools.rs"], {"coord_tests": "true", "coord": "true", "coord_source": "true"}),
    (["cli/tests/test_coord_mcp_adapter.py"], {"coord_tests": "true", "coord": "true"}),
    (["tests/proxy_contracts/test_work_timeline.py"], {"coord_tests": "true", "coord": "true", "coord_timeline_only": "true"}),
    (["tests/proxy_contracts/test_work_timeline.py", "unclassified-input"], None),
    (["proxy/operator-output/src/lib.rs", "proxy/operator-output/tests/coord_output.rs", "unclassified-input"], None),
    (["proxy/operator-output/src/help.rs", "proxy/operator-output/src/detail.rs", "unclassified-input"], None),
    (["proxy/coord/src/main.rs", "proxy/coord-client/src/coord_tools.rs"], {"coord_tests": "true", "coord": "true", "coord_source": "true"}),
    (["proxy/src/flow_store/query.rs"], {"storage_components_only": "true", "storage_callers": "true"}),
    (["proxy/src/trace/lib.rs"], {"storage_components_only": "true", "storage_callers": "true"}),
    (["tests/proxy_contracts/test_native_flow_lookup.py"], {"storage_components_only": "true", "storage_callers": "true"}),
    (["proxy/component-tests/flow-store/flow_store.rs"], {"storage_components_only": "true", "storage_callers": "false"}),
    (["website/index.html"], {}),
    (["proxy/src/policy/budgets.rs", "proxy/src/http_support.rs"], {"runtime_private_tests": "true", "rust": "true", "policy_tests": "true", "policy_unit_tests": "true"}),
    (["proxy/coord-client/src/coord_tools.rs", "proxy/src/http_support.rs"], {"runtime_private_tests": "true", "rust": "true", "coord_tests": "true", "macos": "true"}),
    (["proxy/src/flow_store/Cargo.toml"], dict.fromkeys((*select_ci_checks.FULL_NATIVE_CHECKS,), "true")),
    (["proxy/coord/Cargo.toml"], {"coord_tests": "true", "coord": "true", "coord_source": "true"}),
    (["proxy/coord/Cargo.toml", "proxy/coord/src/main.rs"], {"coord_tests": "true", "coord": "true", "coord_source": "true"}),
    (["proxy/coord/Cargo.toml", "proxy/Cargo.lock"], dict.fromkeys((*select_ci_checks.FULL_NATIVE_CHECKS,), "true")),
    (["site/index.md"], {}),
    (["proxy/Cargo.lock"], dict.fromkeys((*select_ci_checks.FULL_NATIVE_CHECKS,), "true")),
    (["unclassified-build-input"], None),
    (["tools/site/Cargo.lock", "tools/site/unclassified.rs"], None),
    (["tools/site/Cargo.lock", "proxy/src/policy/budgets.rs"],
     {"policy_tests": "true", "policy_unit_tests": "true", "policy": "true", "policy_source": "true"}),
    (["scripts/select_ci_checks.py"], {}),
    (["scripts/select_native_checks.sh", "proxy/src/policy/budgets.rs"],
     {"policy_tests": "true", "policy_unit_tests": "true", "policy": "true", "policy_source": "true"}),
    ([".github/workflows/unknown.yml"], None),
    (["scripts/unknown_checker.py"], None),
    (["tests/codeql/unknown.py"], None),
    (["scripts/select_codeql_checks.py", "proxy/src/policy/budgets.rs"],
     {"policy_tests": "true", "policy_unit_tests": "true", "policy": "true", "policy_source": "true"}),
    ([".github/workflows/codeql.yml", "proxy/src/http_support.rs"], {"runtime_private_tests": "true", "rust": "true"}),
    (["tests/test_codeql_selection.py", "host-executor/src/main.rs"], {"rust": "true", "macos": "true", "executor": "true"}),
    (["host-executor/Cargo.lock"], dict.fromkeys((*select_ci_checks.FULL_NATIVE_CHECKS, 'executor',), "true")),
    ([".github/codeql/codeql-config.yml", "unclassified-build-input"], None),
])
@pytest.mark.parametrize("with_website", [False, True])
def test_native_routing_keeps_component_and_shared_consumers(history, paths, expected, with_website, event):
    root, base = history
    if with_website:
        paths = [*paths, "website/index.html"]
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate")
    # Pushes reuse the existing policy-only merge proof for these source and
    # budget controls. A website change still needs its separate merge smoke.
    policy_merge_paths = {
        *(f"proxy/src/policy/{name}.rs" for name in ("budgets", "evaluation", "tests", "matching")),
        *(f"tests/proxy_contracts/test_{name}.py" for name in ("agent_api_budgets", "connect_budgets", "operator_budgets")),
    }
    if event == "push" and len(paths) == 1 and paths[0] in policy_merge_paths:
        expected = expected | {"policy_only_merge": "true"}
    if expected is None:
        with pytest.raises(subprocess.CalledProcessError) as failed:
            run_native(root, base, event)
        assert "unclassified CI input" in failed.value.stderr
        with pytest.raises(subprocess.CalledProcessError):
            run_general(root, base, event)
        return
    assert run_native(root, base, event) == expected
    if with_website:
        assert run_general(root, base, event)[0]["site"] == "true"


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("job_name", ["native-process-contracts", "policy-control", "project-contracts"])
@pytest.mark.parametrize("defect", [None, "guard", "command", "path", "action", "key", "preparation-guard", "preparation-command"])
def test_focused_workspace_cache_additions_select_consumers_and_refuse_unknown_inputs(history, event, job_name, defect):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    candidate = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    previous = copy.deepcopy(candidate)
    names = {"Restore focused workspace outputs", "Restore matching source times and enable incremental compilation",
             "Prune superseded focused incremental sessions", "Save focused workspace outputs"}
    for key, job in previous["jobs"].items():
        if key == "policy-control":
            prepare = next(step for step in job["steps"] if step.get("name") == "Restore matching source times and enable incremental compilation")
            prepare["name"] = "Use the runner CPUs and warm incremental outputs"
            prepare["run"] = prepare["run"].removeprefix("python3 scripts/cargo_cache_source_times.py restore proxy/target\n")
        job["steps"] = [step for step in job.get("steps", []) if step.get("name") not in names]
    path.write_text(yaml.dump(previous, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow before focused workspace caching")
    base = git(root, "rev-parse", "HEAD")
    changed = previous | {"jobs": previous["jobs"] | {job_name: candidate["jobs"][job_name]}}
    steps = changed["jobs"][job_name]["steps"]
    if defect == "guard":
        next(step for step in steps if step.get("id") == "workspace_cache")["if"] = "true"
    elif defect == "command":
        next(step for step in steps if step.get("name") == "Prune superseded focused incremental sessions")["run"] += "unknown-command\n"
    elif defect == "path":
        next(step for step in steps if step.get("id") == "workspace_cache")["with"]["path"] = "unclassified-output"
    elif defect == "action":
        next(step for step in steps if step.get("id") == "workspace_cache")["uses"] = "actions/cache/restore@" + "0" * 40
    elif defect == "key":
        next(step for step in steps if step.get("id") == "workspace_cache")["with"]["key"] += "-unclassified"
    elif defect == "preparation-guard":
        next(step for step in steps if step.get("name") == "Restore matching source times and enable incremental compilation")["if"] = "true"
    elif defect == "preparation-command":
        next(step for step in steps if step.get("name") == "Restore matching source times and enable incremental compilation")["run"] += "printf '%s\\n' unclassified-cache-command > \"$RUNNER_TEMP/extra-command\"\n"
    path.write_text(yaml.dump(changed, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "focused workspace cache change")
    if defect:
        for selector, output in ((run_native, "native-selection"), (run_general, "selection")):
            with pytest.raises(subprocess.CalledProcessError) as failed:
                selector(root, base, event)
            assert "unclassified" in failed.value.stderr
            assert not (root / ".git" / output).exists()
    else:
        selected = run_native(root, base, event)
        assert native_producers(selected, event) == [job_name]
        assert run_general(root, base, event)[0]


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("change,producers", [
    ("policy-consumer", ["policy-control"]),
    ("policy-and-project-consumers", ["policy-control", "project-contracts"]),
    ("project-consumer", ["project-contracts"]),
    ("project-interpreter", ["project-contracts"]),
    ("process-setup", ["native-process-contracts"]),
    ("process-recovery", ["native-process-contracts"]),
    ("process-recovery-unknown", None),
    ("process-scheduling", None),
    ("process-condition", None),
    ("process-dimension", None),
    ("process-fail-fast", None),
    ("process-new-step", None),
    ("process-new-action", None),
    ("process-job-setting", None),
    ("selector", []),
    ("storage-consumer", ["storage-components"]),
    ("unknown-storage-step", None),
    ("removed-duplicate", []),
    ("linux-build", ["focused-pr", "macos-pr"]),
    ("unknown-linux-step", None),
    ("unknown-macos-step", None),
    ("unknown-coord-step", None),
    ("unknown-project-step", None),
    ("unknown-policy-step", None),
    ("unknown-selector-step", None),
    ("duplicate-linux-step", None),
    ("linux-action-pin", ["focused-pr", "macos-pr"]),
    ("unknown-linux-action", None),
    ("shared-environment", ["focused-pr", "macos-pr"]),
    ("shared-policy-consumer", ["focused-pr", "macos-pr"]),
    ("policy-dispatch", []),
    ("policy-dispatch-unknown", None),
    ("policy-dispatch-default", None),
    ("policy-dispatch-concurrency", None),
    ("mixed-project-fixtures", ["project-contracts"]),
    ("mixed-runtime", ["focused-pr"]),
    ("mixed-fixture-runtime", ["focused-pr"]),
    ("unknown", None),
    ("malformed", None),
    ("new-job", None),
    ("unreadable", None),
])
def test_workflow_changes_exercise_consumers_and_preserve_build_boundaries(history, event, change, producers):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    if change.startswith("process-recovery"):
        step = next(step for step in workflow["jobs"]["native-process-contracts"]["steps"]
                    if step.get("name") == "Run changed public CLI and host assertions")
        step["run"] = step["run"].replace(" tests/proxy_contracts/test_offline_recovery.py", "", 1)
    if change.startswith("policy-dispatch"):
        inputs = workflow[True]["workflow_dispatch"]["inputs"]
        inputs.pop("policy_proxy_only")
        inputs["source_revision"]["description"] = "Required full source SHA for PR selection or packages_only"
        workflow["concurrency"]["group"] = workflow["concurrency"]["group"].replace(
            "${{ inputs.pull_request && github.sha || (inputs.policy_proxy_only && 'policy-proxy' || (inputs.packages_only && inputs.package_architecture || '')) }}",
            "${{ inputs.pull_request && github.sha || (inputs.packages_only && inputs.package_architecture || '') }}",
        )
        job = workflow["jobs"]["host-executor"]
        job["if"] = job["if"].replace(" && !inputs.policy_proxy_only", "")
    if change == "removed-duplicate":
        workflow["jobs"]["focused-pr-feature-contracts"]["steps"].append({
            "name": "Validate native workflow contracts before build preparation",
            "run": "uv run --frozen pytest -q tests/test_proxy_rust_ci_events.py",
        })
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow comparison base")
    base = git(root, "rev-parse", "HEAD")
    if change.startswith("policy-dispatch"):
        workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
        if change == "policy-dispatch-unknown":
            workflow[True]["workflow_dispatch"]["inputs"]["unknown"] = {"type": "boolean", "default": False}
        elif change == "policy-dispatch-default":
            workflow[True]["workflow_dispatch"]["inputs"]["policy_proxy_only"]["default"] = True
        elif change == "policy-dispatch-concurrency":
            workflow["concurrency"]["cancel-in-progress"] = False
    elif change in {"policy-consumer", "mixed-runtime", "shared-policy-consumer", "policy-and-project-consumers"}:
        step = next(step for step in workflow["jobs"]["policy-control"]["steps"]
                    if step.get("name") == "Test native policy matching and gateway boundaries")
        step["run"] += " --strict-markers"
        if change == "shared-policy-consumer":
            workflow["env"]["RUSTFLAGS"] = "--cfg fixture_build"
        elif change == "policy-and-project-consumers":
            workflow["jobs"]["project-contracts"]["timeout-minutes"] = 25
    elif change == "storage-consumer":
        step = next(step for step in workflow["jobs"]["storage-components"]["steps"]
                    if step.get("name") == "Test affected flow and trace API callers")
        step["run"] += "\n# Changed storage caller recipe\n"
    elif change == "project-consumer":
        workflow["jobs"]["project-contracts"]["timeout-minutes"] = 25
    elif change == "project-interpreter":
        step = next(step for step in workflow["jobs"]["project-contracts"]["steps"]
                    if step.get("name") == "Install the candidate contract tests")
        step["run"] = step["run"].replace('echo "$GITHUB_WORKSPACE/.venv/bin" >> "$GITHUB_PATH"\n', '')
    elif change.startswith("process-"):
        job = workflow["jobs"]["native-process-contracts"]
        if change == "process-setup":
            step = next(step for step in job["steps"] if step.get("name") == "Install the candidate process tests")
            step["run"] = step["run"].replace('echo "$GITHUB_WORKSPACE/.venv/bin" >> "$GITHUB_PATH"\n', '')
        elif change.startswith("process-recovery"):
            step = next(step for step in job["steps"]
                        if step.get("name") == "Run changed public CLI and host assertions")
            step["run"] = step["run"].replace("test_native_host_cli.py)",
                                            "test_native_host_cli.py tests/proxy_contracts/test_offline_recovery.py)", 1)
            if change == "process-recovery-unknown":
                step["run"] += "\nunclassified-command\n"
        elif change == "process-scheduling":
            job["strategy"]["matrix"]["os"] = '${{ fromJSON(\'["ubuntu-latest", "macos-latest"]\') }}'
        elif change == "process-condition":
            job["if"] = "false"
        elif change == "process-dimension":
            job["strategy"]["matrix"]["unclassified"] = ["value"]
        elif change == "process-fail-fast":
            job["strategy"]["fail-fast"] = True
        elif change == "process-new-step":
            job["steps"].append({"name": "Unmapped preparation", "run": "true"})
        elif change == "process-new-action":
            step = next(step for step in job["steps"] if step.get("name") == "Install the candidate process tests")
            step.pop("run")
            step["uses"] = "./.github/actions/unclassified-fixture"
        else:
            job["runs-on"] = "windows-latest"
    elif change == "selector":
        workflow["jobs"]["native-changes"]["outputs"]["fixture_output"] = "fixture"
    elif change == "removed-duplicate":
        workflow["jobs"]["focused-pr-feature-contracts"]["steps"].pop()
    elif change == "linux-build":
        step = next(step for step in workflow["jobs"]["focused-pr-build"]["steps"]
                    if step.get("name") == "Build Linux production inputs")
        step["run"] += "\nprintf 'changed producer recipe'\n"
    elif change in {"unknown-linux-step", "unknown-macos-step", "duplicate-linux-step",
                    "unknown-coord-step", "unknown-project-step", "unknown-policy-step", "unknown-selector-step", "unknown-storage-step"}:
        job = {"unknown-macos-step": "macos-pr", "unknown-coord-step": "coord-client",
               "unknown-project-step": "project-contracts", "unknown-policy-step": "policy-control",
               "unknown-selector-step": "native-changes", "unknown-storage-step": "storage-components"}.get(change, "focused-pr-build")
        steps = workflow["jobs"][job]["steps"]
        if change == "duplicate-linux-step":
            steps.append(next(step for step in steps if step.get("name") == "Build Linux production inputs").copy())
        else:
            steps.append({"name": "Unmapped preparation", "run": "true"})
    elif change in {"linux-action-pin", "unknown-linux-action"}:
        step = workflow["jobs"]["focused-pr-build"]["steps"][0]
        action = step["uses"].partition("@")[0] if change == "linux-action-pin" else "unclassified/action"
        step["uses"] = action + "@" + "0" * 40
    elif change == "shared-environment":
        workflow["env"]["RUSTFLAGS"] = "--cfg fixture_build"
    if change == "new-job":
        workflow["jobs"]["unclassified-consumer"] = {"runs-on": "ubuntu-latest", "steps": [{"run": "true"}]}
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    if change == "malformed":
        path.write_text("jobs: [\n")
    elif change == "unreadable":
        path.unlink()
    changed = {
        "mixed-project-fixtures": ["tests/proxy_contracts/test_gateway_scope.py",
                                   "tests/proxy_contracts/test_native_network_policy.py",
                                   "tests/proxy_contracts/test_project_lifecycle.py"],
        "mixed-runtime": ["proxy/src/http_support.rs"],
        "mixed-fixture-runtime": ["proxy/src/http_support.rs", "tests/proxy_contracts/test_gateway_scope.py"],
        "unknown": ["unclassified-build-input"],
        "unknown-macos-step": ["website/index.html"],
    }.get(change, [])
    for name in changed:
        fixture = root / name
        fixture.parent.mkdir(parents=True, exist_ok=True)
        fixture.write_text("changed contract\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "affected workflow and fixtures")
    if producers is None:
        with pytest.raises(subprocess.CalledProcessError) as failed:
            run_native(root, base, event)
        if change in {"unknown-linux-step", "unknown-macos-step", "duplicate-linux-step"}:
            assert "unclassified native workflow step addition" in failed.value.stderr
        assert not (root / ".git/native-selection").exists()
        return
    selected = run_native(root, base, event)
    assert native_producers(selected, event) == producers
    assert_no_native_producers(selected, event, selector_failed=True)
    if producers in (["policy-control"], ["project-contracts"]):
        assert not {"rust", "guest", "macos", "guest_command_tests", "coord"} & selected.keys()
    if change == "policy-consumer":
        assert "policy_unit_tests" not in selected and "circuit_unit_tests" not in selected
    if change == "project-interpreter":
        assert selected["project_source"] == "false"
    if change == "process-recovery":
        assert not {"rust", "guest", "macos", "guest_command_tests", "coord"} & selected.keys()
    if change in {"policy-and-project-consumers", "mixed-project-fixtures"}:
        tests = []
        for job in producers:
            for step in workflow["jobs"][job]["steps"]:
                if not step.get("name", "").startswith("Test "):
                    continue
                condition = step.get("if", "True")
                condition = condition.replace("steps.proof.outputs.reused", "'false'")
                for flag in sorted(workflow["jobs"]["native-changes"]["outputs"], key=len, reverse=True):
                    condition = condition.replace(f"needs.native-changes.outputs.{flag}", repr(selected.get(flag, "")))
                if eval(condition.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {}):
                    tests.append(step)
        assert sum("tests/proxy_contracts/test_gateway_scope.py" in step["run"] for step in tests) == 1
        if selected.get("policy_tests") == "true":
            assert sum("tests/proxy_contracts/test_agent_api_budgets.py" in step["run"] for step in tests) == 1
        if selected.get("circuit_tests") == "true":
            assert sum("tests/proxy_contracts/test_circuit_reload.py" in step["run"] for step in tests) == 1
    if change in {"policy-consumer", "mixed-project-fixtures", "mixed-runtime", "mixed-fixture-runtime", "shared-policy-consumer"}:
        assert selected["policy_matching_tests"] == "true"
        job = "focused-pr-feature-contracts" if change in {"mixed-runtime", "mixed-fixture-runtime", "shared-policy-consumer"} else producers[0]
        step = next(step for step in workflow["jobs"][job]["steps"]
                    if step.get("name", "").startswith("Test native policy matching and gateway boundaries"))
        assert "tests/proxy_contracts/test_gateway_scope.py" in step["run"].split()
        assert "tests/proxy_contracts/test_native_network_policy.py" in step["run"].split()
        assert step["env"]["SAFEYOLO_NATIVE_CLI"].endswith("/safeyolo")
        assert step["env"]["SAFEYOLO_RUST_PROXY"].endswith("/safeyolo-proxy")


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("change", [
    "desktop-assertions", "linux-prerequisites", "both", "unknown-desktop-command",
    "unknown-prerequisite-command", "unknown-guard", "unknown-job-setting", "unknown-step",
])
def test_desktop_workflow_move_selects_shared_process_consumers(history, event, change):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    current = load_workflow(ROOT / path.relative_to(root))
    previous = copy.deepcopy(current)
    desktop_arguments = ("tests/proxy_contracts/test_native_desktop.py tests/proxy_contracts/test_native_desktop_approvals.py\n"
                         "          tests/proxy_contracts/test_native_desktop_delegation.py tests/proxy_contracts/test_native_desktop_optional.py\n"
                         "          tests/proxy_contracts/test_native_web_publication.py tests/proxy_contracts/test_native_agent_lifecycle.py")
    for key in ("native-process-contracts", "policy-control"):
        steps = previous["jobs"][key]["steps"]
        if change != "desktop-assertions":
            setup = next(step for step in steps if step.get("name") == "Install Linux process test prerequisites")
            setup["run"] = setup["run"].replace("socat tmux uidmap", "tmux uidmap")
        if change != "linux-prerequisites":
            assertions = next(step for step in steps if step.get("name") == "Run changed public CLI and host assertions")
            assert desktop_arguments in assertions["run"]
            assertions["run"] = assertions["run"].replace(desktop_arguments, "tests/proxy_contracts/test_native_desktop_approvals.py")
    if change != "linux-prerequisites":
        steps = previous["jobs"]["focused-pr-feature-contracts"]["steps"]
        index = next(index for index, step in enumerate(steps)
                     if step.get("name") == "Test native desktop and approval process contracts")
        steps[index:index + 1] = [
            {"name": "Test native approval process contracts", "if": "needs.native-changes.outputs.rust == 'true'",
             "env": {"SAFEYOLO_BUILD_PROFILE": "production"},
             "run": 'uv run --frozen pytest -q tests/proxy_contracts/test_native_desktop_approvals.py --basetemp "$RUNNER_TEMP/native-approvals"'},
            {"name": "Test native desktop presentation and host entry", "if": "needs.native-changes.outputs.rust == 'true'",
             "working-directory": "proxy", "run": "../scripts/cargo_with_space.sh test --release --locked --test desktop_native"},
        ]
    path.write_text(yaml.dump(previous, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "desktop Rust and approval process consumers")
    base = git(root, "rev-parse", "HEAD")

    process = current["jobs"]["native-process-contracts"]
    focused = next(step for step in current["jobs"]["focused-pr-feature-contracts"]["steps"]
                   if step.get("name") == "Test native desktop and approval process contracts")
    if change == "unknown-desktop-command":
        focused["run"] += "\nunclassified-command\n"
    elif change == "unknown-prerequisite-command":
        for key in ("native-process-contracts", "policy-control"):
            setup = next(step for step in current["jobs"][key]["steps"]
                         if step.get("name") == "Install Linux process test prerequisites")
            setup["run"] += "unclassified-command\n"
    elif change == "unknown-guard":
        focused["if"] = "false"
    elif change == "unknown-job-setting":
        process["if"] = "false"
    elif change == "unknown-step":
        process["steps"].append({"name": "Unmapped preparation", "run": "true"})
    path.write_text(yaml.dump(current, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "desktop executable consumers and shared prerequisites")
    if change.startswith("unknown-"):
        for runner, output in ((run_native, "native-selection"), (run_general, "selection")):
            with pytest.raises(subprocess.CalledProcessError):
                runner(root, base, event)
            assert not (root / ".git" / output).exists()
        return

    selected = run_native(root, base, event)
    assert selected["desktop_tests"] == selected["policy"] == selected["policy_tests"] == "true"
    assert not {"rust", "guest", "macos", "linux", "coord", "guest_command_tests", "policy_source"} & selected.keys()
    if change == "desktop-assertions":
        assert not {"cli_tests", "host_tests", "host_journey_tests"} & selected.keys()
        assert native_producers(selected, event) == ["policy-control"]
    else:
        assert all(selected[flag] == "true" for flag in ("cli_tests", "host_tests", "host_journey_tests"))
        assert native_producers(selected, event) == ["native-process-contracts", "policy-control"]
    # The existing sharing expression runs every selected Linux process group
    # through policy-control; the process job retains its macOS assertions.
    assert native_schedule_outputs(selected)["shared_linux_process"] == "true"
    _, general_output = run_general(root, base, event)
    assert json.loads(general_output.splitlines()[-1])["native_workflow_changed"] is True


@pytest.mark.parametrize("event", ["pull_request", "push"])
@pytest.mark.parametrize("unknown", [False, True])
def test_agent_lifecycle_workflow_move_selects_process_consumers(history, event, unknown):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    current = load_workflow(ROOT / path.relative_to(root))
    previous = copy.deepcopy(current)
    for workflow in (previous, current):
        workflow["jobs"]["focused-pr-feature-contracts"]["steps"].append({
            "name": "Test focused native boundaries", "if": "needs.native-changes.outputs.rust == 'true'", "run": ""})
    lifecycle = " tests/proxy_contracts/test_native_agent_lifecycle.py"
    for key in ("focused-pr-feature-contracts", "native-process-contracts", "policy-control"):
        for step in previous["jobs"][key]["steps"]:
            if lifecycle in step.get("run", ""):
                step["run"] = step["run"].replace(lifecycle, "")
            if step.get("name") == "Test focused native boundaries":
                step["run"] += "../scripts/cargo_with_space.sh test --release --locked --test command_centre_lifecycle\n"
    path.write_text(yaml.dump(previous, sort_keys=False, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "compiled Admin lifecycle journey")
    base = git(root, "rev-parse", "HEAD")
    if unknown:
        step = next(step for step in current["jobs"]["focused-pr-feature-contracts"]["steps"]
                    if step.get("name") == "Test focused native boundaries")
        step["run"] += "echo unknown-command\n"
    path.write_text(yaml.dump(current, sort_keys=False, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "process Admin lifecycle journey")
    general, _ = run_general(root, base, event)
    assert general["lint"] == general["native_input_tests"] == "true"
    selected = run_native(root, base, event)
    assert selected["desktop_tests"] == "true"
    assert (selected.get("rust") == "true") == unknown
    assert ("focused-pr" in native_producers(selected, event)) == unknown
    if not unknown:
        assert native_producers(selected, event) == ["policy-control"]


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("replacement", ["new-action", "new-pin", "renamed-action", "duplicate"])
@pytest.mark.parametrize("reuse", [False, True])
def test_native_checkout_keeps_action_identity(history, event, replacement, reuse):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    workflow = load_workflow(ROOT / path.relative_to(root))
    if not reuse:
        fallback = workflow["jobs"]["coord-client-macos"]
        fallback["needs"].remove("recheck-macos")
        fallback["if"] = select_ci_checks.MACOS_COORD_PRIMARY_FALLBACK_IF
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "before checkout change")
    base = git(root, "rev-parse", "HEAD")
    steps = workflow["jobs"]["coord-client"]["steps"]
    checkout = next(step for step in steps if step.get("uses", "").startswith("actions/checkout@"))
    if replacement == "duplicate":
        steps.append(dict(checkout))
    else:
        checkout["uses"] = ("actions/checkout@" + "1" * 40 if replacement == "new-pin"
                            else "./.github/actions/unclassified-fixture")
        if replacement == "renamed-action":
            checkout["name"] = "Unclassified checkout"
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "change checkout")
    if replacement != "new-pin":
        for selector, output in ((run_native, "native-selection"), (run_general, "selection")):
            with pytest.raises(subprocess.CalledProcessError) as failed:
                selector(root, base, event)
            assert "unclassified native workflow" in failed.value.stderr
            assert not (root / f".git/{output}").exists()
    else:
        assert "coord-client" in native_producers(run_native(root, base, event), event)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("workflow_name,job_name", [("ci.yml", "ci-changes"), ("proxy-rust.yml", "native-changes")])
@pytest.mark.parametrize("change", ["website", "budget", "unknown", "workflow", "general-workflow"])
def test_actual_selection_installs_yaml_only_for_workflow_changes(history, event, workflow_name, job_name, change):
    root, _ = history
    native = root / ".github/workflows/proxy-rust.yml"
    native.parent.mkdir(parents=True)
    definition = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    native.write_text(yaml.dump(definition, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow parser base")
    base = git(root, "rev-parse", "HEAD")
    if change == "workflow":
        definition["env"]["RUSTFLAGS"] = "--cfg fixture_build"
        native.write_text(yaml.dump(definition, Dumper=WORKFLOW_DUMPER))
    elif change == "general-workflow":
        (native.parent / "ci.yml").write_text("candidate\n")
    else:
        path = root / ("website/index.html" if change == "website" else "proxy/src/policy/budgets.rs")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("candidate\n")
        if change == "unknown":
            (root / "unclassified-input").touch()
    git(root, "add", ".")
    git(root, "commit", "-qm", "selection without unrelated setup")
    for name in ("select_ci_checks.py", "select_native_checks.sh"):
        target = root / "scripts" / name
        target.parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT / "scripts" / name, target)
    steps = load_workflow(ROOT / ".github/workflows" / workflow_name)["jobs"][job_name]["steps"]
    parser = next(step for step in steps if step.get("id") == "workflow-parser")
    select = next(step for step in steps if step.get("id") == ("select" if job_name == "ci-changes" else "changes"))
    setup = [step for step in steps if step.get("name") in {"Install uv for workflow selection", "Install the workflow parser"}]
    assert len(setup) == 2
    assert all(step["if"] == "steps.workflow-parser.outputs.changed == 'true'" for step in setup)
    trusted = next(step for step in steps if step.get("id") == "classify-trusted")
    assert steps.index(trusted) < steps.index(parser) < min(map(steps.index, setup)) < steps.index(select)
    commands = root / ".git/stdlib-commands"
    commands.mkdir()
    python = commands / "python3"
    python.write_text('#!/bin/sh\nexec ' + shlex.quote(sys.executable) + ' -S "$@"\n')
    python.chmod(0o755)
    output = root / ".git/parser-output"
    environment = dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}", BASE=base, EVENT=event,
                       EXPECTED_HEAD=git(root, "rev-parse", "HEAD"), RUNNER_TEMP=str(root),
                       GITHUB_OUTPUT=str(output), BASH_ENV=os.devnull)
    result = subprocess.run(["bash", "-e", "-c", parser["run"]], cwd=root, env=environment,
                            capture_output=True, text=True)
    if change == "unknown":
        assert result.returncode != 0 and not output.exists()
        return
    assert result.returncode == 0, result.stderr
    needs_yaml = change == "workflow" or (change == "general-workflow" and job_name == "ci-changes")
    assert output.read_text() == f"changed={str(needs_yaml).lower()}\n"
    output.unlink()
    result = subprocess.run(["bash", "-e", "-c", select["run"]], cwd=root, env=environment,
                            capture_output=True, text=True)
    if change == "workflow":
        assert result.returncode != 0 and "No module named 'yaml'" in result.stderr
        assert not output.exists()
        python.write_text('#!/bin/sh\nexec ' + shlex.quote(sys.executable) + ' "$@"\n')
        result = subprocess.run(["bash", "-e", "-c", select["run"]], cwd=root, env=environment,
                                capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("source", ["budgets", "matching"])
def test_policy_source_and_gateway_fixture_share_the_policy_producer(history, source, event):
    root, base = history
    for name in (f"proxy/src/policy/{source}.rs", "tests/proxy_contracts/test_gateway_scope.py"):
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "mixed policy implementation and fixture")
    selected = run_native(root, base, event)
    assert native_producers(selected, event) == ["policy-control"]
    assert selected["policy_source"] == selected["policy_unit_tests"] == selected["policy_tests"] == "true"
    assert selected["policy_matching_tests"] == "true"
    assert not {"rust", "guest", "macos", "coord"} & selected.keys()


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("with_website", [False, True])
def test_standalone_coord_manifest_selects_lint_and_focused_coord(history, event, with_website):
    root, base = history
    manifest = root / "proxy/coord/Cargo.toml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text("candidate\n")
    if with_website:
        (root / "website/index.html").write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "standalone Coord manifest")
    assert run_general(root, base, event)[0] == {
        "cli": "false", "addons": "false", "lint": "true", "site": str(with_website).lower(),
        "codeql_tests": "false", "native_input_tests": "false",
    }
    assert run_native(root, base, event) == {"coord_tests": "true", "coord": "true", "coord_source": "true"}


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize(("paths", "guest_source_changed"), [
    (["cli/tests/test_coord_mcp_adapter.py"], False),
    (["tests/proxy_contracts/test_work_timeline.py"], False),
    (["tests/proxy_contracts/test_work_timeline.py", "cli/tests/test_coord_mcp_adapter.py"], False),
    (["tests/proxy_contracts/test_work_timeline.py", "proxy/coord-client/src/coord_tools.rs"], True),
    (["tests/proxy_contracts/test_work_timeline.py", "proxy/src/policy/budgets.rs"], False),
    (["proxy/coord/src/main.rs"], True),
    (["proxy/coord-client/src/coord_tools.rs"], True),
])
def test_focused_coord_compiles_guest_only_for_source_inputs(history, paths, guest_source_changed, event):
    root, base = history
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "Coord input")
    selected = run_native(root, base, event)
    job = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["coord-client"]
    timeline_only = paths == ["tests/proxy_contracts/test_work_timeline.py"]
    assert native_producers(selected, event) == (["coord-client"] if timeline_only else ["coord-client", "coord-client-macos"])
    assert coord_runners(selected, event) == (["ubuntu-24.04"] if timeline_only else ["ubuntu-24.04", "macos-latest"])
    steps = {step.get("name"): step for step in job["steps"]}
    host_setup = steps["Prepare Linux host supervision prerequisites"]
    assert host_setup["if"] == "runner.os == 'Linux'"
    assert "uidmap" in host_setup["run"] and "musl" not in host_setup["run"]
    assert steps["Test real MCP, work authority and host supervision without Rust test compilation"]["if"] == "runner.os == 'Linux'"
    assert (selected.get("coord_timeline_only") == "true") == timeline_only
    for name in ("Test Coord implementation without root integration targets",
                 "Test native MCP input, output and refusal contracts",
                 "Test current native Coord bootstrap and refusal boundaries"):
        assert steps[name]["if"] == "needs.native-changes.outputs.coord_timeline_only != 'true'"
        condition = steps[name]["if"].replace("needs.native-changes.outputs.coord_timeline_only",
                                               repr(selected.get("coord_timeline_only", "")))
        assert eval(condition, {"__builtins__": {}}, {}) == (not timeline_only)
    guest = steps["Build the changed guest Coord without a guest command"]
    expected_guard = "needs.native-changes.outputs.coord_source == 'true'"
    assert guest["if"] == f"runner.os == 'Linux' && {expected_guard}"
    assert (selected.get("coord_source") == "true") == guest_source_changed
    guest_setup = steps["Prepare the Linux guest Coord toolchain"]
    assert guest_setup["if"] == guest["if"]
    assert "musl-tools" in guest_setup["run"] and "build_guest_command.sh --coord-only" in guest["run"]


def test_shared_general_selector_remains_a_native_pr_input():
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    assert "scripts/select_ci_checks.py" in workflow[True]["pull_request"]["paths"]


def test_native_pr_diff_excludes_upstream_and_rename_keeps_both_consumers(history):
    root, base = history
    git(root, "checkout", "-qb", "website-pr")
    (root / "website/index.html").write_text("candidate\n")
    git(root, "commit", "-qam", "site")
    candidate = git(root, "rev-parse", "HEAD")
    git(root, "checkout", "-q", "--detach", base)
    (root / "proxy").mkdir(exist_ok=True)
    (root / "proxy/Cargo.lock").write_text(shared_lock().replace("a" * 64, "b" * 64))
    git(root, "add", ".")
    git(root, "commit", "-qm", "upstream")
    upstream = git(root, "rev-parse", "HEAD")
    git(root, "checkout", "-q", "--detach", candidate)
    assert run_native(root, upstream) == {}
    assert set(run_native(root, upstream, "push").values()) == {"true"}
    (root / "proxy/coord-client/src").mkdir(parents=True)
    git(root, "mv", "website/index.html", "proxy/coord-client/src/moved.rs")
    git(root, "commit", "-qm", "rename across boundaries")
    # Both sides of the move retain their real consumers: site and Coord.
    assert run_native(root, candidate) == {"coord_tests": "true", "coord": "true", "coord_source": "true"}
    assert run_general(root, candidate)[0]["site"] == "true"


@pytest.mark.parametrize("base", ["", "0" * 40, "missing"])
def test_native_incomplete_change_data_fails_without_producers(history, base):
    root, _ = history
    with pytest.raises(subprocess.CalledProcessError) as failed:
        run_native(root, base)
    assert failed.value.returncode == 1
    assert "Cannot select native checks" in failed.value.stderr
    assert not (root / ".git/native-selection").exists()
    assert_no_native_producers({}, "pull_request", selector_failed=True)


@pytest.mark.parametrize("path,check", [
    ("proxy/src/policy/budgets.rs", "policy_tests"),
    ("proxy/src/policy/matching.rs", "policy_matching_tests"),
    ("proxy/coord-client/src/coord_tools.rs", "coord_tests"),
])
def test_shared_native_build_keeps_direct_affected_checks(history, path, check):
    root, base = history
    for changed in (path, "proxy/src/http_support.rs"):
        target = root / changed
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "mixed native source")
    selected = run_native(root, base)
    assert selected["rust"] == selected[check] == "true"
    jobs = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]
    build_steps = jobs["focused-pr-build"]["steps"]
    assert any(step.get("id") == "linux_host_inputs" for step in build_steps)
    owner_job = "focused-pr-component-tests" if check == "coord_tests" else "focused-pr-feature-contracts"
    steps = jobs[owner_job]["steps"]
    if owner_job == "focused-pr-feature-contracts":
        assert "focused-pr-build" in jobs[owner_job]["needs"]
    name = {"policy_tests": "Test affected budget API and CONNECT contracts with the built proxy",
            "policy_matching_tests": "Test native policy matching and gateway boundaries after a shared build",
            "coord_tests": "Test affected Coord implementation and direct MCP contracts"}[check]
    affected = next(step for step in steps if step.get("name") == name)
    condition = f"needs.native-changes.outputs.{check} == 'true'"
    if check == "coord_tests":
        condition = f"({condition} || needs.native-changes.outputs.shared_linux_coord == 'true')"
    assert affected["if"] == f"needs.native-changes.outputs.rust == 'true' && {condition}"
    assert " build " not in affected["run"]
    if check == "policy_tests":
        assert "test_agent_api_budgets.py" in affected["run"]
        assert "test_connect_budgets.py" in affected["run"]
        assert "test_operator_budgets.py" in affected["run"]
        assert affected["env"]["SAFEYOLO_RUST_PROXY"].endswith("/proxy/target/release/safeyolo-proxy")
    elif check == "policy_matching_tests":
        assert "test_native_network_policy.py" in affected["run"]
        assert "tests/proxy_contracts/test_gateway_scope.py" in affected["run"].split()
        assert "test_native_policy_cli.py::test_candidate_evaluation_reports_actions_without_destination_contact" in affected["run"]
        assert affected["env"]["SAFEYOLO_RUST_PROXY"].endswith("/proxy/target/release/safeyolo-proxy")
        assert affected["env"]["SAFEYOLO_NATIVE_CLI"].endswith("/proxy/target/release/safeyolo")
        assert "macos" not in selected
    else:
        assert selected["macos"] == "true"
        assert "cli/tests/test_coord_mcp_adapter.py" in affected["run"]
        macos = next(step for step in jobs["macos-pr-build"]["steps"]
                     if step.get("name") == "Test affected Coord and direct MCP contracts on macOS")
        assert macos["if"] == "needs.native-changes.outputs.coord_tests == 'true'"
        assert "cli/tests/test_coord_mcp_adapter.py" in macos["run"]


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path", [
    "website/index.html", "tools/site/.gitignore", "tools/site/Cargo.toml", "tools/site/Cargo.lock",
    ".github/workflows/dispatch-publication.yml", ".github/workflows/pages.yml", "tests/test_check_dispatch_site.py",
])
def test_site_only_keeps_required_contexts_without_product_setup(history, event, path):
    root, base = history
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", path)
    git(root, "commit", "-qm", "site")
    assert_no_native_producers(run_native(root, base, event), event)
    selected, _ = run_general(root, base, event)
    assert selected == {"cli": "false", "addons": "false", "lint": "false", "site": "true", "codeql_tests": "false", "native_input_tests": "false"}
    workflow = load_workflow(ROOT / ".github/workflows/ci.yml")
    assert all(step.get("name") != "Test site publication contracts"
               for step in workflow["jobs"]["lint"]["steps"])
    for key in ("test-cli", "test-addons", "lint"):
        job = workflow["jobs"][key]
        if key in ("test-cli", "test-addons"):
            assert general_consumer_admitted(job, event)
        steps = job["steps"]
        assert steps[0]["name"] == "Check affected-work selection"
        assert all("needs.ci-changes.outputs." in step["if"] for step in steps[1:])


@pytest.mark.parametrize("event", ["pull_request", "push"])
@pytest.mark.parametrize(("filename", "job"), [
    ("test_agent_api_budgets.py", "policy-control"),
    ("test_connect_budgets.py", "policy-control"),
    ("test_operator_budgets.py", "policy-control"),
    ("test_work_timeline.py", "coord-client"),
    ("test_native_help.py", "native-process-contracts"),
    ("test_native_host_cli.py", "native-process-contracts"),
    ("test_offline_recovery.py", "native-process-contracts"),
    ("test_native_human_cli.py", "native-process-contracts"),
    ("test_native_host_journeys.py", "native-process-contracts"),
    ("test_native_desktop_approvals.py", "native-process-contracts"),
    ("test_native_desktop.py", "native-process-contracts"),
    ("test_native_desktop_delegation.py", "native-process-contracts"),
    ("test_native_desktop_optional.py", "native-process-contracts"),
    ("test_native_web_publication.py", "native-process-contracts"),
    ("test_native_agent_lifecycle.py", "native-process-contracts"),
    ("../fixtures/agent-lifecycle-runsc.sh", "native-process-contracts"),
    ("desktop_transport.py", "native-process-contracts"),
    ("desktop.py", "native-process-contracts"),
    ("../fixtures/desktop-runsc.sh", "native-process-contracts"),
])
def test_focused_native_contract_does_not_run_general_product_suites(history, event, filename, job):
    root, base = history
    changed = root / "tests" / "proxy_contracts" / filename
    changed.parent.mkdir(parents=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "test-only change")

    selected, _ = run_general(root, base, event)
    assert {name for name, enabled in selected.items() if enabled == "true"} == {"lint"}
    assert admitted_addon_steps(selected, event) == []
    assert native_producers(run_native(root, base, event), event) == [job]


@pytest.mark.parametrize("event", ["pull_request", "push"])
@pytest.mark.parametrize("process_path,other,producer", [
    ("test_native_human_cli.py", "proxy/src/policy/budgets.rs", "policy-control"),
    ("test_native_help.py", "proxy/coord-client/src/coord_tools.rs", "coord-client"),
    ("test_native_host_cli.py", "proxy/project/src/adoption.rs", "project-contracts"),
    ("test_offline_recovery.py", "proxy/project/src/adoption.rs", "project-contracts"),
    ("test_native_host_journeys.py", "proxy/component-tests/flow-store/store.rs", "storage-components"),
    ("test_native_desktop_approvals.py", "proxy/src/main.rs", "focused-pr"),
    ("test_native_desktop.py", "proxy/src/desktop_present.rs", "focused-pr"),
    ("test_native_web_publication.py", "proxy/src/policy/budgets.rs", "policy-control"),
    ("test_native_agent_lifecycle.py", "proxy/src/command_centre.rs", "focused-pr"),
    ("test_native_agent_lifecycle.py", "proxy/src/policy/budgets.rs", "policy-control"),
    ("test_native_host_cli.py", "proxy/src/host_execution/gateway/tests.rs", "gateway-tests"),
])
def test_process_assertions_keep_the_union_without_broadening_other_components(history, event, process_path, other, producer):
    root, base = history
    for path in ("tests/proxy_contracts/" + process_path, other):
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "mixed process and component inputs")
    selected = run_native(root, base, event)
    expected = {"focused-pr"} if producer == "focused-pr" else {"native-process-contracts", producer}
    if other == "proxy/src/desktop_present.rs":
        expected.add("macos-pr")
    if process_path in {"test_native_web_publication.py", "test_native_agent_lifecycle.py"} and producer == "policy-control":
        expected = {"policy-control"}  # The existing shared Linux runner owns both consumers.
    if producer == "coord-client":
        expected.add("coord-client-macos")
    assert set(native_producers(selected, event)) == expected
    assert "policy_only_merge" not in selected
    assert_no_native_producers(selected, event, selector_failed=True)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("fixture", ["proxy/component-tests/operator_cli_contract.rs",
                                     "proxy/operator-output/tests/coord_output.rs"])
@pytest.mark.parametrize("other,extra_job", [
    (None, None),
    ("proxy/src/policy/budgets.rs", "policy-control"),
    ("proxy/src/main.rs", "focused-pr"),
])
def test_operator_cli_fixtures_use_the_owning_component_without_unrelated_producers(history, event, fixture, other, extra_job):
    root, base = history
    paths = [fixture]
    if other:
        paths.append(other)
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "operator CLI component fixture")
    native = run_native(root, base, event)
    jobs = native_producers(native, event)
    assert native["operator_cli_no_default_tests"] == "true"
    if extra_job == "focused-pr":
        assert "focused-pr" in jobs
        assert "operator-cli-component-tests" not in jobs
    else:
        assert set(jobs) == {job for job in ("operator-cli-component-tests", extra_job) if job}
    assert (native.get("operator_cli_fixture_only_merge") == "true") == (event == "push" and not other)
    assert "policy_only_merge" not in native
    assert_no_native_producers(native, event, selector_failed=True)


@pytest.mark.parametrize("event", ["pull_request", "push"])
@pytest.mark.parametrize("other,direct_test", [
    (None, False),
    ("proxy/src/policy/budgets.rs", False),
    ("proxy/coord-client/src/coord_tools.rs", False),
    ("proxy/src/http_support.rs", False),
    ("proxy/Cargo.lock", False),
    ("proxy/component-tests/operator_cli_terminal.rs", False),
    ("proxy/operator-output/tests/coord_output.rs", False),
    ("website/index.html", False),
    ("proxy/src/operator_cli/Cargo.toml", False),
    ("website/index.html", True),
    ("proxy/src/operator_cli/Cargo.toml", True),
])
@pytest.mark.parametrize("renderer", ["lib.rs", "help.rs"])
def test_human_renderer_keeps_component_and_cli_process_proof(history, event, other, direct_test, renderer):
    root, base = history
    paths = [f"proxy/operator-output/src/{renderer}"]
    if other:
        paths.append(other)
    if direct_test:
        paths.append("proxy/operator-output/tests/coord_output.rs")
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "renderer and affected inputs")
    general, _ = run_general(root, base, event)
    assert general["lint"] == "true"
    native = run_native(root, base, event)
    assert native["cli_tests"] == native["operator_cli_component_tests"] == "true"
    assert (native.get("operator_cli_no_default_tests") == "true") == (
        direct_test or other in ("proxy/component-tests/operator_cli_terminal.rs", "proxy/operator-output/tests/coord_output.rs")
    )
    if other == "proxy/operator-output/tests/coord_output.rs":
        assert set(native) == {"cli_tests", "operator_cli_component_tests", "operator_cli_no_default_tests"}
        assert general == {"cli": "false", "addons": "false", "lint": "true", "site": "false",
                           "codeql_tests": "false", "native_input_tests": "false"}
    if other == "website/index.html":
        assert general["site"] == "true"
    jobs = set(native_producers(native, event))
    if other in ("proxy/src/http_support.rs", "proxy/Cargo.lock", "proxy/src/operator_cli/Cargo.toml"):
        assert "focused-pr" in jobs
        assert "native-process-contracts" not in jobs
    else:
        expected = {"operator-cli-component-tests", "native-process-contracts"}
        if other == "proxy/src/policy/budgets.rs":
            expected.add("policy-control")
            assert native["policy_tests"] == native["policy_unit_tests"] == "true"
        if other == "proxy/coord-client/src/coord_tools.rs":
            expected.add("coord-client")
            expected.add("coord-client-macos")
            assert native["coord_tests"] == "true"
        assert jobs == expected
        assert not {"rust", "guest", "executor", "macos", "linux"} & native.keys()
    assert_no_native_producers(native, event, selector_failed=True)


@pytest.mark.parametrize("event", ["pull_request", "push"])
@pytest.mark.parametrize("command", ["safeyolo.rs", "safeyolo/handlers.rs", "safeyolo/credential_commands.rs",
                                     "safeyolo/credential_guidance.rs", "safeyolo/share_launcher.rs"])
@pytest.mark.parametrize("other", [None, "proxy/src/policy/budgets.rs", "proxy/src/http_support.rs"])
def test_mixed_operator_commands_retain_credential_and_host_contracts(history, event, command, other):
    root, base = history
    for path in [f"proxy/src/bin/{command}", *([other] if other else [])]:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "operator command and affected inputs")
    general, _ = run_general(root, base, event)
    assert general["lint"] == "true"
    native = run_native(root, base, event)
    credential = command in ("safeyolo/credential_commands.rs", "safeyolo/credential_guidance.rs")
    if credential:
        assert native["cli_tests"] == native["host_tests"] == "true"
    if not credential or other == "proxy/src/http_support.rs":
        assert native["rust"] == "true"
        assert native_producers(native, event) == ["focused-pr"]
    else:
        assert not {"rust", "guest", "coord", "macos", "linux"} & native.keys()
        expected = {"native-process-contracts"}
        if other == "proxy/src/policy/budgets.rs":
            expected.add("policy-control")
        assert set(native_producers(native, event)) == expected
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    step = next(step for step in workflow["jobs"]["focused-pr-cli-contracts"]["steps"]
                if step.get("name") == "Test native human CLI contracts")
    assert step["if"] == "needs.native-changes.outputs.rust == 'true'"
    assert "test_native_human_cli.py" in step["run"] and "test_native_host_cli.py" in step["run"]
    process = workflow["jobs"]["native-process-contracts"]
    run = next(step["run"] for step in process["steps"] if step.get("name") == "Run changed public CLI and host assertions")
    assert "test_native_human_cli.py" in run and "test_native_host_cli.py" in run
    assert not re.search(r"cargo_with_space.sh test|cargo test", "\n".join(step.get("run", "") for step in process["steps"]))
    assert_no_native_producers(native, event, selector_failed=True)


@pytest.mark.parametrize("event", ["pull_request", "push"])
def test_component_recipe_selects_both_operator_cli_feature_modes(history, event):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / ".github/workflows/proxy-rust.yml", path)
    git(root, "add", ".")
    git(root, "commit", "-qm", "component recipe base")
    base = git(root, "rev-parse", "HEAD")
    path.write_text(path.read_text().replace("test --locked --manifest-path src/operator_cli/Cargo.toml\n",
                                           "test --locked --manifest-path src/operator_cli/Cargo.toml -- --nocapture\n", 1))
    git(root, "add", ".")
    git(root, "commit", "-qm", "component assertion command")
    native = run_native(root, base, event)
    assert native == {"operator_cli_component_tests": "true", "operator_cli_no_default_tests": "true"}
    assert native_producers(native, event) == ["operator-cli-component-tests"]


@pytest.mark.parametrize("event", ["pull_request", "push"])
def test_guest_command_recipe_selects_native_witness_without_general_suites(history, event):
    root, base = history
    changed = root / "guest/command/check-ci.sh"
    changed.parent.mkdir(parents=True)
    changed.write_text("# guest recipe change\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "guest unit test recipe")
    selected, _ = run_general(root, base, event)
    assert {name for name, enabled in selected.items() if enabled == "true"} == {"lint"}
    assert run_native(root, base, event) == {"guest": "true", "guest_command_tests": "true"}


def test_pr_diff_excludes_upstream_only_executor_edit_but_push_retains_it(history):
    root, base = history
    git(root, "checkout", "-qb", "website-pr")
    (root / "website/index.html").write_text("candidate\n")
    git(root, "commit", "-qam", "site")
    candidate = git(root, "rev-parse", "HEAD")
    git(root, "checkout", "-q", "--detach", base)
    (root / "host-executor/src").mkdir(parents=True)
    (root / "host-executor/src/lib.rs").write_text("upstream-only\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "upstream")
    upstream = git(root, "rev-parse", "HEAD")
    git(root, "checkout", "-q", "--detach", candidate)
    assert run_general(root, upstream)[0] == {"cli":"false","addons":"false","lint":"false","site":"true","codeql_tests":"false","native_input_tests":"false"}
    assert_complete_general_selection(run_general(root, upstream, "push")[0])


def test_rename_retains_both_old_and_new_consumers(history):
    root, base = history
    (root / "host-executor/src").mkdir(parents=True)
    git(root, "mv", "website/index.html", "host-executor/src/main.rs")
    git(root, "commit", "-qm", "move across components")
    assert_complete_general_selection(run_general(root, base)[0])


@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch"])
def test_explicit_integration_triggers_keep_full_coverage(history, event):
    root, _ = history
    assert set(run_general(root, "", event)[0].values()) == {"true"}


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("case", ["missing-base", "zero-base", "unreadable-diff", "unclassified", "unclassified-script",
                                  "shared-before-unknown", "unknown-before-shared", "unclassified-manifest",
                                  "general-ci-unknown", "executor-workflow-unknown", "native-contract-unknown", "fuzz-helper", "fuzz-config",
                                  "command-centre-input", "agent-skill", "nested-input", "diagnostic-input"] + [
    f"{owner}{suffix}" for owner in ("proxy-package", "proxy-root-rust", "proxy-runtime-unowned", "proxy-runtime-test-unowned",
                                    "proxy-renderer-unclassified", "proxy-runtime-manifest-suffix",
                                    "executor-package", "jobs-package", "vm-package", "guest-command-package",
                                    "android-client-input", "windows-client-input")
    for suffix in ("", "-mixed")
])
def test_unknown_comparison_or_scope_fails_selectors_and_required_checks(history, event, case):
    root, base = history
    with_budget = case.endswith("-mixed")
    case = case.removesuffix("-mixed")
    paths = ["website/index.html"]
    if case in ("unclassified", "shared-before-unknown", "unknown-before-shared"):
        paths.append("0-unclassified-input" if case == "unknown-before-shared" else "zz-unclassified-input")
    if case in ("shared-before-unknown", "unknown-before-shared"):
        paths.append("proxy/Cargo.lock")
    if case == "unclassified-manifest":
        paths.append("unknown-component/Cargo.toml")
    if case == "unclassified-script":
        paths.append("scripts/unknown_checker.py")
    if case == "general-ci-unknown":
        paths.extend([".github/workflows/ci.yml", "unclassified-build-input"])
    if case == "executor-workflow-unknown":
        paths.extend([".github/workflows/host-executor.yml", "proxy/src/policy/budgets.rs",
                      ".github/workflows/unclassified-ci-fixture.yml"])
    if case == "native-contract-unknown":
        paths.extend(["tests/proxy_contracts/test_native_host_cli.py", "unclassified-build-input"])
    unknown_owned_directory = {
        "fuzz-helper": "fuzz/unclassified.py",
        "fuzz-config": ".clusterfuzzlite/local-secret-override.yaml",
        "command-centre-input": "command-centre/macos/Sources/Unclassified.swift",
        "agent-skill": ".agents/skills/unclassified",
        "nested-input": "tests/nested-linux/unclassified.py",
        "diagnostic-input": "tests/nested-linux/diagnostics/unclassified.sh",
        "proxy-package": "proxy/unclassified-package/src/lib.rs",
        "proxy-root-rust": "proxy/unclassified.rs",
        "proxy-runtime-unowned": "proxy/runtime/unowned.rs",
        "proxy-runtime-test-unowned": "proxy/runtime/tests/unclassified.rs",
        "proxy-renderer-unclassified": "proxy/operator-output/src/unclassified.rs",
        "proxy-runtime-manifest-suffix": "proxy/runtime/Cargo.toml.extra",
        "executor-package": "host-executor/unclassified/src/lib.rs",
        "jobs-package": "jobs/unclassified-job/src/main.rs",
        "vm-package": "vm/unclassified/Sources/main.swift",
        "guest-command-package": "guest/command/unclassified/src/main.rs",
        "android-client-input": "command-centre/android/app/src/main/res/Unclassified.java",
        "windows-client-input": "command-centre/windows/unclassified.props",
    }
    if case in unknown_owned_directory:
        paths.extend(["fuzz/utils_fuzzer.py", unknown_owned_directory[case]])
    if with_budget:
        paths.append("proxy/src/policy/budgets.rs")
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate")
    base = {"missing-base": "", "zero-base": "0" * 40, "unreadable-diff": "missing"}.get(case, base)
    with pytest.raises(subprocess.CalledProcessError) as failed:
        run_general(root, base, event)
    assert failed.value.returncode == 1
    reason = ("missing comparison base" if case in ("missing-base", "zero-base") else
              "complete candidate diff" if case == "unreadable-diff" else "unclassified")
    assert reason in failed.value.stderr
    assert not (root / ".git/selection").exists()
    with pytest.raises(subprocess.CalledProcessError) as native_failed:
        run_native(root, base, event)
    assert native_failed.value.returncode == 1
    assert not (root / ".git/native-selection").exists()
    assert_no_native_producers({}, event, selector_failed=True)
    workflow = load_workflow(ROOT / ".github/workflows/ci.yml")
    for lane in ("lint", "test-cli", "test-addons"):
        job = workflow["jobs"][lane]
        condition = job["if"].removeprefix("${{ ").removesuffix(" }}")
        condition = condition.replace("!cancelled()", "True").replace("needs.ci-changes.result", "'failure'")
        condition = condition.replace("needs.guest-inputs.result", "'skipped'").replace("github.event_name", repr(event))
        for key in workflow["jobs"]["ci-changes"]["outputs"]:
            condition = condition.replace(f"needs.ci-changes.outputs.{key}", "''")
        assert eval(condition.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {}), lane
        step = job["steps"][0]
        assert step["env"]["SELECTION"] == "${{ needs.ci-changes.result }}"
        for selected in ("", "true"):
            result = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True, text=True,
                                    env=dict(os.environ, SELECTION="failure", SELECTED=selected,
                                             CODEQL_TESTS_SELECTED=selected, NATIVE_INPUT_TESTS_SELECTED="false", SELECTOR_CONTROLS_SELECTED="false", BASH_ENV=os.devnull))
            assert result.returncode == 1, (lane, result.stderr)


@pytest.mark.parametrize("path", [
    "guest/command/Cargo.toml", "proxy/tests/fixtures/host_execution/package.json",
    "pyproject.toml", "uv.lock",
])
def test_known_shared_and_component_inputs_keep_their_general_consumers(history, path):
    root, base = history
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "known component input")
    selected, _ = run_general(root, base)
    assert_complete_general_selection(selected)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path", [
    ".github/workflows/host-executor.yml",
    ".github/workflows/hyperlight-adapter.yml",
    ".github/workflows/blackbox.yml",
    "tests/test_claude_blackbox_events.py",
    "tests/blackbox/controls.toml",
    "proxy/Cargo.lock",
    "proxy/Cargo.toml",
    "proxy/src/policy/Cargo.toml",
])
def test_native_workflow_inputs_select_only_their_native_input_controls(history, event, path):
    root, base = history
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "executor workflow input")
    selected, _ = run_general(root, base, event)
    assert selected == {
        "cli": "false", "addons": "false", "lint": "true", "site": "false",
        "codeql_tests": "false", "native_input_tests": "true",
    }


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path", [
    "scripts/check_doc_constants.py", "config/policy.yaml",
    "cli/src/safeyolo/config.py", "scripts/check_doc_links.py",
    "tests/conftest.py", ".github/workflows/blackbox-changes.yml", ".github/workflows/ci.yml",
    "contrib/HOST_SCRIPT_GUIDE.md", "examples/coord/assess.py", "guest/resolve_inputs.py",
])
def test_general_only_inputs_pass_both_callers_and_required_guards(history, path, event):
    root, base = history
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "general consumer")
    native = run_native(root, base, event)
    assert native == {}
    assert_no_native_producers(native, event)
    selected, _ = run_general(root, base, event)
    if path == ".github/workflows/blackbox-changes.yml":
        assert selected == {
            "cli": "false", "addons": "true", "lint": "true", "site": "false",
            "codeql_tests": "false", "native_input_tests": "false", "focused_addons": "true",
            "package_tests": "false", "harness_tests": "false", "workflow_tests": "true",
        }
    else:
        assert_complete_general_selection(selected)
    assert "Test native input selection and evidence" not in admitted_addon_steps(selected, event)
    jobs = load_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]
    for lane in ("lint", "test-cli", "test-addons"):
        guard = jobs[lane]["steps"][0]
        subprocess.run(["bash", "-e", "-c", guard["run"]], check=True,
                       capture_output=True, text=True,
                       env=dict(os.environ, SELECTION="success", SELECTED="true",
                                CODEQL_TESTS_SELECTED="true", NATIVE_INPUT_TESTS_SELECTED="false", SELECTOR_CONTROLS_SELECTED="false", BASH_ENV=os.devnull))


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("general_path,native_path,expected", [
    # The installer is embedded in the proxy, so mixed changes use the shared native build.
    ("install.sh", "proxy/src/policy/budgets.rs",
     {"rust": "true", "policy_tests": "true", "policy_unit_tests": "true"}),
    ("config/policy.yaml", "tests/proxy_contracts/test_native_human_cli.py", {"cli_tests": "true"}),
    (".github/workflows/ci.yml", "proxy/src/policy/budgets.rs",
     {"policy_tests": "true", "policy_unit_tests": "true", "policy": "true", "policy_source": "true"}),
    ("scripts/check_doc_constants.py", "proxy/coord-client/src/coord_tools.rs",
     {"coord_tests": "true", "coord": "true", "coord_source": "true"}),
    ("config/policy.yaml", "proxy/src/http_support.rs", {"runtime_private_tests": "true", "rust": "true"}),
    ("config/policy.yaml", "scripts/gvisor/host-uds-paths.patch", {"rust": "true"}),
    ("scripts/check_doc_constants.py", "scripts/build_runsc.sh", {"rust": "true"}),
    ("config/policy.yaml", "scripts/build_host_packages.sh", {}),
    ("scripts/check_doc_constants.py", "scripts/native_package.sh",
     dict.fromkeys((*select_ci_checks.FULL_NATIVE_CHECKS, 'hyperlight', 'executor',), "true")),
    ("scripts/check_doc_constants.py", "proxy/Cargo.lock",
     dict.fromkeys((*select_ci_checks.FULL_NATIVE_CHECKS,), "true")),
    ("config/policy.yaml", "tools/review_evidence.py", {}),
    ("config/policy.yaml", "scripts/select_blackbox_artifacts.py", {}),
])
def test_general_and_native_inputs_keep_the_union_of_their_consumers(history, general_path, native_path, expected, event):
    root, base = history
    for path in (general_path, native_path):
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "mixed consumers")
    assert run_native(root, base, event) == expected
    assert_complete_general_selection(
        run_general(root, base, event)[0],
        native_input_tests="true" if native_path in (*NATIVE_INPUT_TEST_PATHS, "proxy/Cargo.lock") else "false",
    )


NATIVE_INPUT_TEST_PATHS = (
    "scripts/select_blackbox_artifacts.py",
    "tools/review_evidence.py",
    "tests/test_ci_input_reuse.py",
    "tests/test_review_evidence.py",
)


def ci_before_input_move():
    """Retain the former serial consumer from the current real workflow."""
    workflow = load_workflow(ROOT / ".github/workflows/ci.yml")
    addons, lint = (workflow["jobs"][name] for name in ("test-addons", "lint"))
    proof = next(step for step in lint["steps"] if step.get("name") == "Test native input selection and evidence")
    lint["steps"].remove(proof)
    proof.pop("timeout-minutes")
    index = next(i for i, step in enumerate(addons["steps"])
                 if step.get("name") == "Test changed CI selectors without a product build")
    addons["steps"].insert(index, proof)
    gate = addons["steps"][0]
    gate["env"]["NATIVE_INPUT_TESTS_SELECTED"] = gate["env"].pop("SELECTOR_CONTROLS_SELECTED").replace(
        "selector_controls", "native_input_tests")
    gate["run"] = gate["run"].replace("SELECTOR_CONTROLS_SELECTED", "NATIVE_INPUT_TESTS_SELECTED")
    for step in addons["steps"]:
        if step.get("name") != "Test changed CI selectors without a product build" and "if" in step:
            step["if"] = step["if"].replace("outputs.selector_controls", "outputs.native_input_tests")
    lint["if"] = lint["if"].replace(" || needs.ci-changes.outputs.native_input_tests != 'false'", "")
    lint["steps"][0]["env"].pop("NATIVE_INPUT_TESTS_SELECTED")
    lines = lint["steps"][0]["run"].splitlines(keepends=True)
    lint["steps"][0]["run"] = (lines[0] + "".join(line.removeprefix("  ") for line in lines[2:-1])).replace(
        'case "$selected" in', 'case "$SELECTED" in')
    for step in lint["steps"][1:]:
        if "if" in step:
            step["if"] = step["if"].replace(" || needs.ci-changes.outputs.native_input_tests == 'true'", "")
    selector = next(step for step in workflow["jobs"]["ci-changes"]["steps"] if step.get("id") == "selector-controls")
    selector["run"] = selector["run"].replace(".github/workflows/ci.yml ", "")
    parser = next(step for step in workflow["jobs"]["ci-changes"]["steps"] if step.get("id") == "workflow-parser")
    parser["run"] = parser["run"].replace("import json, sys; selected = json.load(sys.stdin); print(", "import json, sys; print(")
    parser["run"] = parser["run"].replace('selected["native_workflow_changed"] or selected["ci_workflow_changed"]',
                                        'json.load(sys.stdin)["native_workflow_changed"]')
    return workflow


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("change", [None, "evidence-command", "deadline", "gate", "required-context", "cli-command"])
def test_ci_input_move_selects_its_controls_and_keeps_other_workflow_changes_broad(history, event, change):
    root, _ = history
    target = root / ".github/workflows/ci.yml"
    target.parent.mkdir(parents=True)
    target.write_text(yaml.dump(ci_before_input_move(), Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "serial proof consumer")
    base = git(root, "rev-parse", "HEAD")
    after = load_workflow(ROOT / ".github/workflows/ci.yml")
    lint = after["jobs"]["lint"]
    proof = next(step for step in lint["steps"] if step.get("name") == "Test native input selection and evidence")
    if change == "evidence-command":
        proof["run"] = "true"
    elif change == "deadline":
        proof["timeout-minutes"] = 16
    elif change == "gate":
        lint["steps"][0]["run"] = "true"
    elif change == "required-context":
        lint["name"] = "Other checks"
    elif change == "cli-command":
        after["jobs"]["test-cli"]["steps"][-1]["run"] = "true"
    target.write_text(yaml.dump(after, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "independent proof budgets")
    selected, _ = run_general(root, base, event)
    if change is None:
        assert selected == dict.fromkeys(select_ci_checks.CHECKS, "false") | {"lint": "true", "native_input_tests": "true"}
    else:
        assert_complete_general_selection(selected)
    assert run_native(root, base, event) == {}


def assert_complete_general_selection(selected, *, native_input_tests="false"):
    assert selected == {
        "cli": "true", "addons": "true", "lint": "true", "site": "true",
        "codeql_tests": "true", "native_input_tests": native_input_tests,
    }


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path", ["tools/reuse_native_validation.py", "tests/test_native_validation_reuse.py"])
def test_validation_reuse_inputs_select_their_consumers(history, event, path):
    root, base = history
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "validation reuse input")
    assert run_native(root, base, event) == {}
    assert run_general(root, base, event)[0] == {
        "cli": "false", "addons": "false", "lint": "true", "site": "false",
        "codeql_tests": "false", "native_input_tests": "true",
    }


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_reuse_tool_edit_keeps_a_mixed_budget_change_focused(history, event):
    root, base = history
    for path in ("tools/reuse_native_validation.py", "proxy/src/policy/budgets.rs"):
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "validation reuse tool and budget input")
    assert run_native(root, base, event) == {"policy": "true", "policy_tests": "true", "policy_unit_tests": "true", "policy_source": "true"}
    assert run_general(root, base, event)[0]["native_input_tests"] == "true"


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path", NATIVE_INPUT_TEST_PATHS)
@pytest.mark.parametrize("with_project", [False, True])
def test_native_input_helpers_keep_their_focused_assurance(history, path, event, with_project):
    root, base = history
    paths = (path, "proxy/src/project/reconciliation.rs") if with_project else (path,)
    for changed_path in paths:
        changed = root / changed_path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "native input helper")
    native = run_native(root, base, event)
    if with_project:
        assert native == {"project": "true", "project_source": "true",
                          "project_tests": "true", "project_launch_tests": "true", "project_coord_tests": "true"}
        assert native_producers(native, event) == ["project-contracts"]
    else:
        assert native == {}
        assert_no_native_producers(native, event)
    selected, _ = run_general(root, base, event)
    assert selected == {
        "cli": "false", "addons": "false", "lint": "true", "site": "false",
        "codeql_tests": "false", "native_input_tests": "true",
    }
    assert admitted_addon_steps(selected, event) == []
    jobs = load_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]
    focus = next(step for step in jobs["lint"]["steps"] if step.get("name") == "Test native input selection and evidence")
    assert "tests/test_ci_input_reuse.py tests/test_review_evidence.py tests/test_native_validation_reuse.py" in focus["run"]
    assert focus["timeout-minutes"] == 15
    assert "native_input_tests == 'true'" in focus["if"]
    assert "schedule" in focus["if"] and "workflow_dispatch" in focus["if"]
    for step in jobs["lint"]["steps"][1:5]:
        assert "needs.ci-changes.outputs.native_input_tests == 'true'" in step["if"]


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path,selected", [
    (".github/workflows/ci.yml", "true"),
    (".github/workflows/host-executor.yml", "true"),
    (".github/workflows/proxy-rust.yml", "true"),
    (".github/workflows/native-validation-recheck.yml", "true"),
    (".github/workflows/blackbox.yml", "true"),
    ("tests/test_claude_blackbox_events.py", "true"),
    ("tests/blackbox/controls.toml", "true"),
    ("scripts/select_ci_checks.py", "true"),
    ("scripts/select_native_checks.sh", "true"),
    ("tests/test_ci_selection.py", "true"),
    ("website/index.html", "false"),
])
def test_required_selector_tests_follow_the_git_diff(history, event, path, selected):
    root, base = history
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    if path == ".github/workflows/proxy-rust.yml":
        shutil.copyfile(ROOT / path, changed)
        git(root, "add", ".")
        git(root, "commit", "-qm", "native workflow comparison base")
        base = git(root, "rev-parse", "HEAD")
        workflow = select_ci_checks.parse_workflow_yaml(changed.read_text())
        budget = next(step for step in workflow["jobs"]["policy-control"]["steps"]
                      if step.get("name") == "Test budget enforcement and Agent API boundaries")
        budget["run"] += " --maxfail=1"
        changed.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    else:
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "selector control comparison")
    jobs = load_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]
    steps = jobs["ci-changes"]["steps"]
    step = next(step for step in steps if step.get("id") == "selector-controls")
    output = root / ".git/selector-controls"
    env = dict(os.environ, BASE=base, EXPECTED_HEAD=git(root, "rev-parse", "HEAD"), EVENT=event,
               GITHUB_OUTPUT=str(output), BASH_ENV=os.devnull)
    subprocess.run(["bash", "-e", "-c", step["run"]], cwd=root, env=env, check=True)
    assert output.read_text() == f"changed={selected}\n"
    assert "steps.selector-controls.outputs.changed == 'true'" in jobs["ci-changes"]["outputs"]["native_input_tests"]
    native = run_native(root, base, event)
    if path == ".github/workflows/host-executor.yml":
        assert native == {"executor": "true"}
    elif path == ".github/workflows/proxy-rust.yml":
        assert native == {
            "policy": "true", "policy_tests": "true", "circuit_tests": "true",
            "policy_matching_tests": "true", "policy_source": "false",
        }
    elif path == ".github/workflows/native-validation-recheck.yml":
        assert native == ({"recheck_only_merge": "true"} if event == "push" else {})
        assert_no_native_producers(native, event)
    else:
        assert native == {}
    if selected == "true":
        selected_checks, _ = run_general(root, base, event)
        if path == ".github/workflows/ci.yml":
            # This fixture is an arbitrary workflow edit, not the exact move.
            assert_complete_general_selection(selected_checks)
            return
        assert {name for name, enabled in selected_checks.items() if enabled == "true"} == {"lint", "native_input_tests"}
        controls = next(step for step in jobs["test-addons"]["steps"]
                        if step.get("name") == "Test changed CI selectors without a product build")
        assert "needs.ci-changes.outputs.addons != 'true'" in controls["if"]
        assert "tests/test_ci_selection.py" in controls["run"]
        assert "tests/test_proxy_rust_ci_events.py" in controls["run"]
        assert "tests/test_workflow_action_pins.py" in controls["run"]
        assert "tests/test_claude_blackbox_events.py" in controls["run"].split()
        assert "tests/test_blackbox_catalogue.py" in controls["run"].split()
        assert "tests/test_blackbox_execution_receipt.py" in controls["run"].split()
        assert "test_workflow_consumers_validate_prepared_native_inputs" in controls["run"]
        selected_checks["selector_controls"] = selected
        assert controls["name"] in admitted_addon_steps(selected_checks, event)
        mixed_steps = admitted_addon_steps(dict(selected_checks, addons="true"), event)
        assert controls["name"] not in mixed_steps
        assert "Quick runner and workflow checks" in mixed_steps


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("suffix", ["yaml", "mmd"])
def test_acceptance_graph_inputs_keep_lint_and_binding_checks(history, event, suffix):
    root, base = history
    path = root / f"cli/src/safeyolo/agent_context/skills/safeyolo/references/graph/accept-safeyolo.{suffix}"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("updated graph\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "update acceptance graph")
    selected, _ = run_general(root, base, event)
    assert {name for name, enabled in selected.items() if enabled == "true"} == {"lint"}
    lint = load_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]["lint"]
    steps = {step.get("name"): step for step in lint["steps"]}
    assert "test_safeyolo_acceptance_graph_tool_hashes_match_sources" in steps[
        "Check acceptance tool source bindings when CLI checks are unrelated"]["run"]
    assert "render_skill_graph.py --check" in steps["Skill triage graph render check"]["run"]


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_removing_recheck_workflow_cannot_attest_no_installed_smoke(history, event):
    root, _ = history
    workflow = root / ".github/workflows/native-validation-recheck.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text("queued validation\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "existing queued validation")
    base = git(root, "rev-parse", "HEAD")
    workflow.unlink()
    git(root, "commit", "-qam", "remove queued validation")
    assert run_native(root, base, event) == {}


def test_classified_mixed_changes_use_both_focused_consumers(history):
    root, base = history
    for path in ("proxy/src/policy/budgets.rs", "scripts/select_codeql_checks.py", "website/index.html"):
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "classified mixed input")
    assert run_general(root, base)[0] == {
        "cli": "false", "addons": "false", "lint": "true", "site": "true", "codeql_tests": "true", "native_input_tests": "false"}
    assert run_native(root, base) == {"policy_tests": "true", "policy_unit_tests": "true", "policy": "true", "policy_source": "true"}


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("policy_input,policy_checks", [
    ("proxy/src/policy/budgets.rs", {"policy_tests", "policy_unit_tests"}),
    ("proxy/src/policy/matching.rs", {"policy_tests", "policy_unit_tests", "policy_matching_tests"}),
    ("proxy/src/circuits/config.rs", {"circuit_tests", "circuit_unit_tests"}),
    ("proxy/component-tests/circuits/config.rs", {"circuit_unit_tests"}),
])
def test_mixed_policy_and_coord_share_the_proxy_build(history, event, policy_input, policy_checks):
    root, base = history
    for path in (policy_input, "proxy/coord/Cargo.toml"):
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "mixed policy control and Coord change")
    native = run_native(root, base, event)
    assert native == dict.fromkeys({"policy", "coord", "coord_source", "coord_tests"} | policy_checks, "true")
    assert native_producers(native, event) == ["coord-client", "coord-client-macos"]
    general, _ = run_general(root, base, event)
    assert {name for name, enabled in general.items() if enabled == "true"} == {"lint"}

    jobs = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]
    steps = jobs["coord-client"]["steps"]
    producer = next(i for i, step in enumerate(steps) if "--bin safeyolo-proxy" in step.get("run", ""))
    test_names = {
        "policy_tests": "Test mixed budget changes against the shared proxy",
        "policy_unit_tests": "Test the affected policy implementation alongside Coord",
        "policy_matching_tests": "Test mixed policy matching and gateway boundaries",
        "circuit_tests": "Test mixed circuit changes against the shared proxy",
        "circuit_unit_tests": "Test the affected circuit implementation alongside Coord",
    }
    assert steps[producer]["run"].count("--bin safeyolo-proxy") == 1
    assert any("build_guest_command.sh --coord-only" in step.get("run", "") for step in steps)
    for flag, name in test_names.items():
        position, step = next((i, step) for i, step in enumerate(steps) if step.get("name") == name)
        if flag.endswith("_unit_tests"):
            assert position < producer
        else:
            assert position > producer
        platform = "" if flag == "policy_unit_tests" else "runner.os == 'Linux' && "
        assert step["if"] == f"{platform}needs.native-changes.outputs.{flag} == 'true'"
        if flag not in {"circuit_unit_tests", "policy_unit_tests"}:
            assert step["env"]["SAFEYOLO_RUST_PROXY"] == "${{ github.workspace }}/proxy/target/release/safeyolo-proxy"


def test_complete_empty_comparison_is_not_an_unknown_change(history):
    root, base = history
    selected, output = run_general(root, base)
    assert set(selected.values()) == {"false"}
    assert json.loads(output)["reason"] == "complete candidate diff"
    assert run_native(root, base) == {}


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path", [
    ".clusterfuzzlite/Dockerfile", ".clusterfuzzlite/build.sh", ".clusterfuzzlite/project.yaml",
    ".clusterfuzzlite/pyproject.toml", ".clusterfuzzlite/uv.lock",
    "fuzz/credential_guard_fuzzer.py", "fuzz/pattern_scanner_fuzzer.py", "fuzz/utils_fuzzer.py",
    "fuzz/new_fixture_fuzzer.py", "command-centre/macos/Sources/UI.swift",
    "command-centre/macos/Tests/ConnectionTests.swift", "command-centre/macos/Resources/AppIcon.svg",
    "command-centre/macos/test.sh", "CLAUDE.md", "tests/README.md",
    ".github/workflows/commander.yml", "command-centre/android/.gitignore",
    "command-centre/android/settings.gradle", "command-centre/android/gradle.properties",
    "command-centre/android/app/build.gradle", "command-centre/android/README.md",
    "command-centre/android/app/src/main/AndroidManifest.xml",
    "command-centre/android/app/src/main/java/com/safeyolo/commander/CommanderActivity.java",
    "command-centre/android/app/src/main/res/mipmap-mdpi/commander_icon.png",
    "command-centre/android/app/src/main/res/values/styles.xml",
    "command-centre/windows/Commander.csproj", "command-centre/windows/.gitignore",
    "command-centre/windows/CommanderWindow.cs", "command-centre/windows/README.md",
    "command-centre/windows/Resources/AppIcon.ico", "command-centre/windows/Resources/TrayIcon.ico",
    ".agents/skills/operator-ux", ".claude/skills/human-acceptance",
    "tests/nested-linux/acceptance.sh", "tests/nested-linux/operator_coord_acceptance.py",
    "tests/nested-linux/diagnostics/README.md", "tests/nested-linux/diagnostics/budget.sh",
    "tests/nested-linux/diagnostics/connectivity.sh", "tests/nested-linux/diagnostics/docker-probe.c",
    "tests/nested-linux/diagnostics/docker-workload.sh", "tests/nested-linux/diagnostics/fixture.sh",
    "tests/nested-linux/diagnostics/qemu-workload.sh", "tests/nested-linux/diagnostics/sandbox-workload.sh",
])
@pytest.mark.parametrize("with_budget", [False, True])
def test_separate_check_inputs_preserve_focused_native_consumers(history, event, path, with_budget):
    root, base = history
    paths = [path, "proxy/src/policy/budgets.rs"] if with_budget else [path]
    for changed_path in paths:
        changed = root / changed_path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "owned separate check input")
    selected, _ = run_general(root, base, event)
    assert selected == {"cli": "false", "addons": "false", "lint": "true", "site": "false", "codeql_tests": "false", "native_input_tests": "false"}
    native = run_native(root, base, event)
    if with_budget:
        assert native == {"policy": "true", "policy_tests": "true", "policy_unit_tests": "true", "policy_source": "true"}
        assert native_producers(native, event) == ["policy-control"]
    else:
        assert native == {}
        assert_no_native_producers(native, event)


@pytest.mark.parametrize("path", [
    "command-centre/android/local.properties", "command-centre/android/private.key",
    "command-centre/windows/private.key", "command-centre/windows/unclassified.props",
    "command-centre/android/app/src/main/java/private.png",
    "command-centre/android/app/src/main/res/Unclassified.java",
])
def test_unowned_commander_inputs_remain_unclassified(path):
    with pytest.raises(ValueError, match="unclassified CI input"):
        select_ci_checks.select([".github/workflows/commander.yml", path, "proxy/src/policy/budgets.rs"])


@pytest.mark.parametrize("workflow_name,job_name", [("ci.yml", "ci-changes"), ("proxy-rust.yml", "native-changes")])
@pytest.mark.parametrize("paths", [
    pytest.param(select_ci_checks.NESTED_LINUX_INPUTS, id="nested-linux"),
    pytest.param(["proxy/runtime/tests/delegated_credential_expiry.rs"], id="delegated-credential-expiry"),
    pytest.param(["proxy/runtime/tests/unclassified.rs"], id="unclassified-runtime-test"),
    pytest.param(["proxy/runtime/tests/delegated_credential_expiry.rs", "proxy/runtime/tests/unclassified.rs"],
                 id="expiry-and-unclassified-runtime-test"),
    pytest.param([
        ".github/workflows/commander.yml",
        "command-centre/android/app/build.gradle",
        "command-centre/android/app/src/main/java/com/safeyolo/commander/CommanderActivity.java",
        "command-centre/windows/Commander.csproj", "command-centre/windows/CommanderWindow.cs",
    ], id="commander-clients"),
])
def test_separate_inputs_use_the_trusted_pr_guard(history, workflow_name, job_name, paths):
    root, _ = history
    script = root / "scripts/select_ci_checks.py"
    script.parent.mkdir()
    shutil.copyfile(ROOT / "scripts/select_ci_checks.py", script)
    git(root, "add", ".")
    git(root, "commit", "-qm", "trusted separate input classification")
    base = git(root, "rev-parse", "HEAD")
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "separate workflow inputs")
    workflow = load_workflow(ROOT / ".github/workflows" / workflow_name)
    gate = next(step for step in workflow["jobs"][job_name]["steps"] if step.get("id") == "classify-trusted")
    result = subprocess.run(["bash", "-e", "-c", gate["run"]], cwd=root, capture_output=True, text=True,
                            env=dict(os.environ, BASE=base, HEAD=git(root, "rev-parse", "HEAD"),
                                     BASH_ENV=os.devnull))
    if "proxy/runtime/tests/unclassified.rs" in paths:
        assert result.returncode != 0
        assert "unclassified CI input 'proxy/runtime/tests/unclassified.rs'" in result.stderr
    else:
        assert result.returncode == 0, result.stderr


# The complete research inventory from #2075, independent of the classifier.
HOST_TEXT_RESEARCH_PATHS = [
    f"experiments/host_text/{path}" for path in """
    Cargo.lock Cargo.toml README.md build.sh hardware.py measure.py payload.py probe.rs
    results/emulation.txt results/example.diff results/glibc-preview.txt results/musl-preview.txt
    results/musl-stream.txt results/nommu.txt results/snapshot.csv results/snapshot.jsonl
    results/stock-shell.txt results/text.csv results/text.jsonl results/upstream-compare.txt
    results/upstream-preview.txt results/upstream-snapshot.md results/upstream-snapshot.txt results/upstream.md
    smoke/Cargo.lock smoke/Cargo.toml smoke/build-busybox.sh smoke/build-driver.sh smoke/build-text.sh
    smoke/core/Cargo.lock smoke/core/Cargo.toml smoke/core/src/main.rs smoke/emulate.sh
    smoke/make-image.sh smoke/preview.sh smoke/reports.sh smoke/snapshot-summary.py
    smoke/src/main.rs smoke/src/preview.rs smoke/src/snapshot.rs smoke/src/stage.rs
    smoke/toolkit.sh smoke/upstream.sh summary.py test_installed.py test_reports.py
    """.split()
]


@pytest.mark.parametrize("workflow_name,job_name,step_id", [
    ("ci.yml", "ci-changes", "classify-trusted"),
    ("proxy-rust.yml", "native-changes", "classify-trusted"),
    ("proxy-assurance.yml", "source-drift", "scope"),
])
@pytest.mark.parametrize("case", ["research", "complete", "unknown", "unlisted-research"])
def test_host_text_inputs_use_trusted_classification_and_real_consumers(history, workflow_name, job_name, step_id, case):
    root, _ = history
    scripts = root / "scripts"
    scripts.mkdir()
    for name in ("select_ci_checks.py", "select_codeql_checks.py"):
        shutil.copyfile(ROOT / "scripts" / name, scripts / name)
    git(root, "add", ".")
    git(root, "commit", "-qm", "trusted host text classification")
    base = git(root, "rev-parse", "HEAD")
    paths = list(HOST_TEXT_RESEARCH_PATHS)
    with_native = case != "research"
    if with_native:
        paths += ["jobs/hyperlight-host/Cargo.lock", "jobs/hyperlight-host/Cargo.toml",
                  "jobs/hyperlight-host/src/main.rs", "jobs/hyperlight-host/src/text.rs"]
    unknown = {"unknown": "unclassified-build-input", "unlisted-research": "experiments/host_text/unlisted.py"}.get(case)
    if unknown:
        paths.append(unknown)
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "host text inputs")
    head = git(root, "rev-parse", "HEAD")
    steps = load_workflow(ROOT / ".github/workflows" / workflow_name)["jobs"][job_name]["steps"]
    gate = next(step for step in steps if step.get("id") == step_id)
    environment = dict(os.environ, BASE=base, HEAD=head, EXPECTED_BASE=base, EXPECTED_HEAD=head,
                       GITHUB_OUTPUT=str(root / ".git/scope"), BASH_ENV=os.devnull)
    workspace = root
    if workflow_name == "proxy-assurance.yml":
        workspace = root / ".git/assurance-workspace"
        workspace.mkdir()
        git(workspace, "clone", "--quiet", "--shared", str(root), "trusted")
        git(workspace / "trusted", "checkout", "--quiet", "--detach", base)
        environment["GITHUB_WORKSPACE"] = str(workspace)
    result = subprocess.run(["bash", "-e", "-c", gate["run"]], cwd=workspace,
                            capture_output=True, text=True, env=environment)
    if unknown:
        assert result.returncode != 0
        assert f"unclassified CI input {unknown!r}" in result.stderr
        assert not Path(environment["GITHUB_OUTPUT"]).exists()
        return
    assert result.returncode == 0, result.stderr
    general, _ = run_general(root, base)
    assert general == dict.fromkeys(select_ci_checks.CHECKS, "false") | {"lint": str(with_native).lower()}
    assert admitted_addon_steps(general, "pull_request") == []
    native = run_native(root, base)
    assert native_producers(native, "pull_request") == (["hyperlight-adapter"] if with_native else [])
    if workflow_name == "proxy-assurance.yml":
        assert Path(environment["GITHUB_OUTPUT"]).read_text() == "static_only=false\nskip_analysis=false\n"


def test_truncated_diff_records_fail_the_actual_general_selector_step(history, monkeypatch):
    root, base = history
    commands = root / "commands"
    commands.mkdir()
    wrapper = commands / "git"
    executable = shutil.which("git")
    wrapper.write_text(f'#!/bin/sh\nif [ "$1" = diff ]; then printf "proxy/Cargo.lock"; else exec {executable} "$@"; fi\n')
    wrapper.chmod(0o755)
    monkeypatch.setenv("PATH", f"{commands}:{os.environ['PATH']}")
    with pytest.raises(subprocess.CalledProcessError) as failed:
        run_general(root, base)
    assert "incomplete changed-path records" in failed.value.stderr
    assert not (root / ".git/selection").exists()
    with pytest.raises(subprocess.CalledProcessError) as native_failed:
        run_native(root, base)
    assert "incomplete changed-path records" in native_failed.value.stderr
    assert_no_native_producers({}, "pull_request", selector_failed=True)


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_native_matcher_failure_fails_the_general_selector_and_required_guards(history, monkeypatch, event):
    root, base = history
    changed = root / "proxy/src/http_support.rs"
    changed.parent.mkdir(parents=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "native input")
    commands = root / "commands"
    commands.mkdir()
    matcher = commands / "grep"
    matcher.write_text("#!/bin/sh\nexit 2\n")
    matcher.chmod(0o755)
    monkeypatch.setenv("PATH", f"{commands}:{os.environ['PATH']}")
    with pytest.raises(subprocess.CalledProcessError) as failed:
        run_general(root, base, event)
    assert failed.value.returncode == 2
    assert "changed-path matcher failed" in failed.value.stderr
    assert not (root / ".git/selection").exists()
    jobs = load_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]
    for lane in ("lint", "test-cli", "test-addons"):
        result = subprocess.run(["bash", "-e", "-c", jobs[lane]["steps"][0]["run"]],
                                capture_output=True, text=True,
                                env=dict(os.environ, SELECTION="failure", SELECTED="",
                                         CODEQL_TESTS_SELECTED="", NATIVE_INPUT_TESTS_SELECTED="false", SELECTOR_CONTROLS_SELECTED="false", BASH_ENV=os.devnull))
        assert result.returncode == 1, lane


@pytest.mark.parametrize("lane", ["test-cli", "test-addons", "lint"])
@pytest.mark.parametrize("selection,selected,exit_code", [("failure", "false", 1),
                                                        ("success", "", 1),
                                                        ("success", "false", 0),
                                                        ("success", "true", 0)])
def test_required_gate_reports_selection_failure(lane, selection, selected, exit_code):
    workflow = load_workflow(ROOT / ".github/workflows/ci.yml")
    step = workflow["jobs"][lane]["steps"][0]
    result = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", step["run"]],
                            env=dict(os.environ, SELECTION=selection, SELECTED=selected, CODEQL_TESTS_SELECTED=selected,
                                     NATIVE_INPUT_TESTS_SELECTED="false", SELECTOR_CONTROLS_SELECTED="false"),
                            capture_output=True, text=True)
    assert result.returncode == exit_code, result.stderr


@pytest.mark.parametrize("addons,codeql,selector_controls,exit_code", [
    ("false", "true", "false", 0), ("false", "false", "true", 0),
    ("false", "", "false", 1), ("true", "invalid", "false", 1),
    ("", "true", "true", 1), ("false", "false", "", 1),
])
def test_required_addons_gate_checks_all_selection_outputs(addons, codeql, selector_controls, exit_code):
    workflow = load_workflow(ROOT / ".github/workflows/ci.yml")
    step = workflow["jobs"]["test-addons"]["steps"][0]
    result = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True, text=True,
                            env=dict(os.environ, SELECTION="success", SELECTED=addons, CODEQL_TESTS_SELECTED=codeql,
                                     SELECTOR_CONTROLS_SELECTED=selector_controls,
                                     BASH_ENV=os.devnull))
    assert result.returncode == exit_code, result.stderr


@pytest.mark.parametrize("selected,native_inputs,exit_code", [
    ("false", "true", 0), ("false", "false", 0), ("true", "false", 0),
    ("true", "invalid", 1), ("true", "", 1), ("", "true", 1),
])
def test_required_lint_gate_checks_native_input_selection(selected, native_inputs, exit_code):
    workflow = load_workflow(ROOT / ".github/workflows/ci.yml")
    gate = workflow["jobs"]["lint"]["steps"][0]
    result = subprocess.run(["bash", "-e", "-c", gate["run"]], capture_output=True, text=True,
                            env=dict(os.environ, SELECTION="success", SELECTED=selected,
                                     NATIVE_INPUT_TESTS_SELECTED=native_inputs, BASH_ENV=os.devnull))
    assert result.returncode == exit_code, result.stderr


@pytest.mark.parametrize("path,check_graph", [
    ("proxy/coord-client/src/coord_supervisor.rs", True),
    ("proxy/src/policy/budgets.rs", True),
    ("website/index.html", False),
])
def test_source_bindings_follow_lint_without_cli_or_site_setup(history, path, check_graph):
    root, base = history
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate")
    selected, _ = run_general(root, base)
    workflow = load_workflow(ROOT / ".github/workflows/ci.yml")
    steps = workflow["jobs"]["lint"]["steps"]
    graph = next(step for step in steps if step.get("name") == "Check acceptance tool source bindings when CLI checks are unrelated")
    condition = graph["if"]
    for key, value in selected.items():
        condition = condition.replace(f"needs.ci-changes.outputs.{key}", repr(value))
    assert eval(condition.replace("&&", "and"), {"__builtins__": {}}, {}) == check_graph
    assert selected["cli"] == selected["addons"] == "false"
    assert "outputs.site" not in graph["if"]


@pytest.mark.parametrize("change", ["component", "source", "process"])
@pytest.mark.parametrize("failure", ["", "component", "caller", "process"])
def test_storage_route_runs_components_and_only_affected_callers(tmp_path, change, failure):
    jobs = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]
    job = jobs["storage-components"]
    assert job["if"] == "needs.native-changes.outputs.storage_components_only == 'true' && needs.native-changes.outputs.rust != 'true'"
    storage_selection = {"storage_components_only": "true", "component_tests": "true"}
    assert "focused-pr" not in native_producers(storage_selection, "pull_request")
    assert "focused-pr" in native_producers(storage_selection | {"rust": "true"}, "pull_request")
    assert "storage-components" not in native_producers(storage_selection | {"rust": "true"}, "pull_request")
    assert job["env"]["CARGO_PROFILE_DEV_DEBUG"] == "0"
    wrapper = tmp_path / "scripts/cargo_with_space.sh"
    wrapper.parent.mkdir()
    wrapper.write_text(f"#!{sys.executable}\n" + '''import json, os, sys
with open(os.environ["CALLS"], "a") as calls:
    calls.write(json.dumps(sys.argv[1:]) + "\\n")
if sys.argv[1] == "test":
    kind = "caller" if any(pkg in sys.argv for pkg in ("safeyolo-proxy-runtime", "safeyolo-coord-runtime")) else "component"
    if kind == os.environ["FAILURE"]:
        raise SystemExit(29)
''')
    wrapper.chmod(0o755)
    uv = tmp_path / "uv"
    uv.write_text(f"#!{sys.executable}\n" + '''import json, os, sys
with open(os.environ["CALLS"], "a") as calls:
    calls.write(json.dumps(["uv", *sys.argv[1:]]) + "\\n")
raise SystemExit(29 if os.environ["FAILURE"] == "process" else 0)
''')
    uv.chmod(0o755)
    (tmp_path / "proxy").mkdir()
    calls = tmp_path / "calls.jsonl"
    selection = {"storage_callers": str(change != "component").lower(),
                 "component_tests": str(change != "process").lower()}
    result = None
    for step in job["steps"]:
        if step.get("name") not in {
            "Test the flow store and request trace components",
            "Test affected flow and trace API callers", "Test the retained-flow process contract",
        }:
            continue
        condition = step["if"]
        for name, value in selection.items():
            condition = condition.replace(f"needs.native-changes.outputs.{name}", repr(value))
        if not eval(condition.replace("&&", "and"), {"__builtins__": {}}, {}):
            continue
        result = subprocess.run(["bash", "-e", "-c", step["run"]],
                                cwd=tmp_path / step.get("working-directory", "."),
                                capture_output=True, text=True,
                                env=dict(os.environ, CALLS=str(calls), FAILURE=failure, BASH_ENV=os.devnull,
                                         PATH=f"{tmp_path}:{os.environ['PATH']}"))
        if result.returncode:
            assert result.returncode == 29, result.stderr
            break
    observed = [json.loads(line) for line in calls.read_text().splitlines()]
    if change == "process":
        assert len(observed) == 1 and observed[0][:5] == ["uv", "run", "--frozen", "pytest", "-q"]
    else:
        assert [arguments[0] for arguments in observed[:3]] == ["fmt", "clippy", "test"]
        assert len(observed) == (3 if failure == "component" else
                                 (5 if failure == "caller" else 7) if change == "source" else 4)
        if change == "source" and failure != "component":
            assert observed[4][-5:] == ["--lib", "--", "agent_api::flows_tests", "agent_api::flow_details_tests",
                                        "agent_api::trace_tests"]
            assert "safeyolo-coord-runtime" in observed[4]
            assert "--test" not in observed[4]
            if failure != "caller":
                assert observed[5][-3:] == ["--lib", "--", "network_guard::trace_tests"]
                assert "safeyolo-proxy-runtime" in observed[5]
                assert "--test" not in observed[5]
    expected_failure = failure == "process" and change != "component" or (
        failure == "component" and change != "process" or failure == "caller" and change == "source")
    assert result.returncode == (29 if expected_failure else 0)
    assert not any("build_guest_command" in step.get("run", "") or "build_host_packages" in step.get("run", "")
                   for step in job["steps"])


@pytest.mark.parametrize("reused", [False, True])
@pytest.mark.parametrize("failure", [False, True])
def test_storage_process_test_reuses_the_proxy_or_builds_only_the_proxy(tmp_path, reused, failure):
    job = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["storage-components"]
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    cargo = scripts / "cargo_with_space.sh"
    cargo.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALLS"\n'
                     'if [ "$FAILURE" = true ]; then exit 31; fi\n'
                     'mkdir -p proxy/target/release\nprintf "proxy bytes" > proxy/target/release/safeyolo-proxy\n')
    cargo.chmod(0o755)
    uv = tmp_path / "uv"
    uv.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALLS"\n'
                  'test -f proxy/target/release/safeyolo-proxy || exit 32\n'
                  'if [ "$FAILURE" = true ]; then exit 31; fi\n')
    uv.chmod(0o755)
    inputs = tmp_path / "storage-input"
    inputs.mkdir()
    (inputs / "safeyolo-proxy").write_text("verified proxy bytes")
    calls = tmp_path / "calls"
    for step in job["steps"]:
        if step.get("name") not in {
            "Stage the matching storage proxy", "Build the unmatched storage proxy", "Test the retained-flow process contract",
        }:
            continue
        condition = step["if"].replace("needs.native-changes.outputs.storage_callers", repr("true"))
        condition = condition.replace("steps.storage_runtime.outputs.reused", repr(str(reused).lower()))
        if not eval(condition.replace("&&", "and"), {"__builtins__": {}}, {}):
            continue
        result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path,
                                env=dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}", BASH_ENV=os.devnull,
                                         CALLS=str(calls), RUNNER_TEMP=str(tmp_path), FAILURE=str(failure).lower()),
                                capture_output=True, text=True)
        if result.returncode:
            break
    observed = calls.read_text().splitlines()
    if reused:
        assert len(observed) == 1 and observed[0].startswith("run --frozen pytest -q ")
        assert (tmp_path / "proxy/target/release/safeyolo-proxy").read_text() == "verified proxy bytes"
    else:
        assert observed[0] == "build --release --locked --manifest-path proxy/Cargo.toml --no-default-features --bin safeyolo-proxy"
        assert len(observed) == (1 if failure else 2)
    assert result.returncode == (31 if failure else 0), result.stderr


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("fixture", [
    "proxy/src/coord_rooms/federation/tests.rs", "proxy/src/http_proxy/http/circuit_audit_tests.rs",
    "proxy/src/host_platform/tests.rs", "proxy/src/http_proxy/vz_stop_tests.rs",
    "proxy/src/http_proxy/http/traffic/local_tests.rs", "proxy/src/http_proxy/http/traffic/tests.rs",
    "proxy/src/http_proxy/http/traffic/upgrade_stats_tests.rs",
])
@pytest.mark.parametrize("production", ["", "proxy/src/host_platform.rs", "proxy/src/http_support.rs"])
def test_private_library_fixtures_keep_mixed_production_proof(history, event, fixture, production):
    root, base = history
    for path in (fixture, *([production] if production else [])):
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "private fixture and its production boundary")
    selected = run_native(root, base, event)
    if fixture.startswith("proxy/src/http_proxy/") and fixture != "proxy/src/http_proxy/vz_stop_tests.rs":
        assert selected["http_proxy_tests"] == selected["component_tests"] == "true"
        if not production:
            assert selected == {"http_proxy_tests": "true", "component_tests": "true"}
            assert native_producers(selected, event) == ["focused-pr"]
    elif fixture == "proxy/src/coord_rooms/federation/tests.rs":
        assert selected["coord_runtime_tests"] == selected["component_tests"] == "true"
        if not production:
            assert selected == {"coord_runtime_tests": "true", "component_tests": "true"}
            assert native_producers(selected, event) == ["focused-pr"]
    else:
        assert selected["proxy_dependency_tests"] == selected["macos"] == "true"
        if not production:
            assert selected == {"policy": "true", "proxy_dependency_tests": "true", "macos": "true"}
            assert native_producers(selected, event) == ["policy-control", "macos-pr"]
    if production:
        assert selected["rust"] == "true"
        assert "focused-pr" in native_producers(selected, event)
        if production.endswith("host_platform.rs"):
            assert selected["linux"] == "true"
    assert_no_native_producers({}, event, selector_failed=True)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path,tests,source", [
    ("proxy/src/project/reconciliation.rs", {"project_tests", "project_launch_tests"}, True),
    ("proxy/src/project/contributions.rs", {"project_tests", "project_launch_tests"}, True),
    ("proxy/project/src/lib.rs", {"project_tests", "project_launch_tests"}, True),
    ("proxy/project/src/adoption.rs", {"project_tests", "project_launch_tests"}, True),
    ("proxy/project/src/lifecycle.rs", {"project_tests", "project_launch_tests"}, True),
    ("proxy/project/src/choices.rs", {"project_tests", "project_launch_tests"}, True),
    ("tests/proxy_contracts/test_project_reconciliation.py", {"project_tests"}, False),
    ("tests/proxy_contracts/test_native_project_cli.py", {"project_tests"}, False),
    ("tests/proxy_contracts/test_project_adoption.py", {"project_tests"}, False),
    ("tests/proxy_contracts/test_project_lifecycle.py", {"project_tests"}, False),
    ("tests/proxy_contracts/test_project_launch.py", {"project_launch_tests"}, False),
])
def test_project_changes_select_only_the_required_project_producer(history, event, path, tests, source):
    root, base = history
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "project contract change")
    selected = run_native(root, base, event)
    assert selected == {"project": "true", "project_source": str(source).lower(),
                        **({"project_coord_tests": "true"} if source or "reconciliation" in path else {}),
                        **dict.fromkeys(tests, "true")}
    assert native_producers(selected, event) == ["project-contracts"]
    assert run_general(root, base, event)[0] == {
        "cli": "false", "addons": "false", "lint": "true", "site": "false", "codeql_tests": "false", "native_input_tests": "false"}
    steps = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["project-contracts"]["steps"]
    commands = "\n".join(step.get("run", "") for step in steps)
    assert "--bin safeyolo --bin safeyolo-proxy" in commands
    assert "build_guest_command.sh --coord-only" in commands
    assert "--native-input coord-pair --matching-runtime" in commands
    assert "acquire_runsc" not in commands and "build_host_packages" not in commands
    assert "build_host_executor" not in commands
    # The grouped project_tests command includes the lifecycle Coord consumer.
    needs_pair = bool(tests)
    for step in steps:
        if step.get("name") not in {
            "Reuse the unchanged host and guest Coord pair", "Build only the missing host Coord",
            "Prepare the missing Linux guest Coord target", "Build only the missing guest Coord",
        }:
            continue
        condition = step["if"]
        for flag in ("project_source", "project_tests", "project_coord_tests", "project_launch_tests"):
            condition = condition.replace(f"needs.native-changes.outputs.{flag}", repr(selected.get(flag, "false")))
        condition = condition.replace("steps.proof.outputs.reused", "'false'").replace("steps.reuse_coord.outputs.reused", "'false'")
        condition = condition.replace("github.event_name", repr(event))
        assert bool(eval(condition.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {})) == needs_pair


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("other", ["proxy/Cargo.lock", "proxy/src/http_support.rs"])
def test_project_launch_witness_remains_after_shared_or_mixed_builds(history, event, other):
    root, base = history
    for path in (other, "tests/proxy_contracts/test_project_launch.py"):
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "shared project launch change")
    selected = run_native(root, base, event)
    assert selected["rust"] == selected["project_launch_tests"] == "true"
    admitted = native_producers(selected, event)
    assert "focused-pr" in admitted and "project-contracts" not in admitted
    if other.endswith("Cargo.lock"):
        assert "macos-pr" in admitted
    assert "host-executor" not in admitted
    jobs = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]
    assert any(step.get("id") == "linux_host_inputs" for step in jobs["focused-pr-build"]["steps"])
    assert "focused-pr-build" in jobs["focused-pr-feature-contracts"]["needs"]
    launch = next(step for step in jobs["focused-pr-feature-contracts"]["steps"]
                  if step.get("name") == "Test affected project launch contracts after a shared build")
    assert "tests/proxy_contracts/test_project_launch.py" in launch["run"]
    assert " build " not in launch["run"]


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("script", ["scripts/build_host_packages.sh", "scripts/build_host_packages.py"])
def test_package_assembly_selects_package_controls_without_native_builds(history, event, script):
    root, base = history
    changed = root / script
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "assembly only")
    selected, _ = run_general(root, base, event)
    assert selected == {"cli": "false", "addons": "true", "lint": "true", "site": "false",
                        "codeql_tests": "false", "native_input_tests": "false", "focused_addons": "true",
                        "package_tests": "true", "workflow_tests": "true", "harness_tests": "false"}
    assert run_native(root, base, event) == {}
    assert native_producers({}, event) == []


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("dependency", ["ecdsa", "serde"])
def test_resolved_lock_changes_keep_only_affected_component_consumers(history, event, dependency):
    from scripts.select_ci_checks import locked_dependency_closures

    root, _ = history
    lock = (ROOT / "proxy/Cargo.lock").read_text()
    target = root / "proxy/Cargo.lock"
    target.write_text(lock)
    git(root, "add", ".")
    git(root, "commit", "-qm", "real lock baseline")
    base = git(root, "rev-parse", "HEAD")
    changed = re.sub(r'(name = "' + dependency + r'"\nversion = "[^\n]+\nsource = "[^\n]+\nchecksum = ")[0-9a-f]+',
                     r'\g<1>' + "0" * 64, lock, count=1)
    assert changed != lock
    target.write_text(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "dependency record")
    before, after = map(locked_dependency_closures, (lock, changed))
    affected = {name for name in before if before[name] != after[name]}
    selected = run_native(root, base, event)
    if dependency == "ecdsa":
        assert affected == {"safeyolo-proxy", "safeyolo-proxy-runtime", "safeyolo-coord-runtime", "safeyolo-host-lifecycle", "safeyolo-jobs-signals", "safeyolo-cli-commands", "safeyolo-host", "safeyolo-admin-api", "safeyolo-http-proxy", "safeyolo-proxy-app"}
        assert selected == dict.fromkeys(("policy", "policy_tests", "policy_matching_tests",
                                          "circuit_tests", "proxy_dependency_tests", "macos",
                                          "cli_commands_tests", "host_component_tests", "admin_api_tests", "http_proxy_tests", "coord_runtime_tests", "host_lifecycle_tests", "jobs_signals_tests", "proxy_app_tests", "component_tests"), "true")
        assert native_producers(selected, event) == ["policy-control", "focused-pr", "macos-pr"]
        assert not {"guest", "coord", "rust", "executor", "hyperlight"} & selected.keys()
    else:
        assert {"safeyolo-coord", "safeyolo-proxy"} <= affected
        assert selected["rust"] == selected["guest"] == selected["coord_tests"] == "true"


@pytest.mark.parametrize("damage", ["toml", "missing", "ambiguous", "unreachable", "scalar-dependencies", "source-type"])
def test_invalid_lock_comparison_emits_no_build_selection(history, damage):
    root, base = history
    lock = shared_lock()
    changed = {
        "toml": "not a Cargo lock",
        "missing": lock.replace('["shared"]', '["missing"]'),
        "ambiguous": lock + '\n[[package]]\nname="shared"\nversion="2.0.0"\nsource="registry+fixture"\n',
        "unreachable": lock + '\n[[package]]\nname="unused"\nversion="1.0.0"\nsource="registry+fixture"\n',
        "scalar-dependencies": lock.replace('["shared"]', '"shared"'),
        "source-type": lock.replace('source = "registry+https://github.com/rust-lang/crates.io-index"', 'source = false'),
    }[damage]
    (root / "proxy/Cargo.lock").write_text(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "invalid lock")
    with pytest.raises(subprocess.CalledProcessError) as failed:
        run_native(root, base)
    assert "invalid Cargo dependency comparison" in failed.value.stderr
    assert not (root / ".git/native-selection").exists()


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("package,manifest_path", [
    ("safeyolo-policy", "proxy/src/policy/Cargo.toml"),
    ("safeyolo-proxy-runtime", "proxy/runtime/Cargo.toml"),
    ("safeyolo-coord-runtime", "proxy/src/coord_runtime/Cargo.toml"),
    ("safeyolo-operator-output", "proxy/operator-output/Cargo.toml"),
    ("safeyolo-host", "proxy/src/host/Cargo.toml"),
    ("safeyolo-observations", "proxy/src/observations/Cargo.toml"),
    ("safeyolo-traffic-view", "proxy/src/traffic_view/Cargo.toml"),
    ("safeyolo-credentials", "proxy/src/credentials/Cargo.toml"),
    ("safeyolo-tls-identity", "proxy/src/tls_identity/Cargo.toml"),
    ("safeyolo-host-platform", "proxy/src/host_platform/Cargo.toml"),
    ("safeyolo-admin-api", "proxy/src/admin_api/Cargo.toml"),
    ("safeyolo-http-proxy", "proxy/src/http_proxy/Cargo.toml"),
    ("safeyolo-cli-commands", "proxy/src/cli_commands/Cargo.toml"),
])
@pytest.mark.parametrize("change", ["add-root", "remove-root", "unknown-root", "wrong-owner", "lock-only"])
def test_changed_lock_roots_require_the_recorded_manifest_owner(history, event, package, manifest_path, change):
    root, _ = history
    name = "unexplained" if change == "unknown-root" else package
    manifest = root / manifest_path
    plain = shared_lock()
    split = plain.replace('dependencies = ["shared"]',
                          f'dependencies = ["shared", "{name}"]', 1)
    split += f'\n[[package]]\nname="{name}"\nversion="0.1.0"\ndependencies=["shared"]\n'

    def write_split(present):
        (root / "proxy/Cargo.lock").write_text(split if present else plain)
        member = f'["{manifest.parent.relative_to(root / "proxy")}"]' if present else '[]'
        (root / "proxy/Cargo.toml").write_text(f'[workspace]\nmembers={member}\n')
        if present:
            manifest.parent.mkdir(parents=True, exist_ok=True)
            owner_name = "different-package" if change == "wrong-owner" else name
            manifest.write_text(f'[package]\nname="{owner_name}"\nversion="0.1.0"\n')
        else:
            manifest.unlink(missing_ok=True)

    write_split(change == "remove-root")
    git(root, "add", ".")
    git(root, "commit", "-qm", "owned root comparison base")
    base = git(root, "rev-parse", "HEAD")
    if change == "lock-only":
        (root / "proxy/Cargo.lock").write_text(split)
    else:
        write_split(change != "remove-root")
    git(root, "add", ".")
    git(root, "commit", "-qm", "changed local root")
    if change in {"add-root", "remove-root"}:
        selected = run_native(root, base, event)
        assert selected["rust"] == selected["policy_unit_tests"] == "true"
        assert native_producers(selected, event) == ["focused-pr", "macos-pr"]
    else:
        with pytest.raises(subprocess.CalledProcessError) as failed:
            run_native(root, base, event)
        assert "invalid Cargo dependency comparison" in failed.value.stderr
        assert not (root / ".git/native-selection").exists()


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("job_key", ["coord-client", "gateway-tests"])
@pytest.mark.parametrize("change", ["runtime-target", "unknown-command", "unknown-guard", "unknown-position"])
def test_existing_library_steps_allow_only_the_runtime_package_move(history, event, job_key, change):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    candidate = load_workflow(ROOT / path.relative_to(root))
    before = copy.deepcopy(candidate)
    name = ("Test the affected proxy library after a shared build" if job_key == "coord-client"
            else "Test the Linux host gateway")
    previous_step = next(step for step in before["jobs"][job_key]["steps"] if step.get("name") == name)
    current_pkg = "-p safeyolo-proxy-runtime --lib" if job_key == "coord-client" else "-p safeyolo-http-proxy --lib"
    previous_step["run"] = previous_step["run"].replace(current_pkg, "-p safeyolo-proxy --lib")
    path.write_text(yaml.dump(before, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "existing library consumer")
    base = git(root, "rev-parse", "HEAD")
    steps = candidate["jobs"][job_key]["steps"]
    step = next(step for step in steps if step.get("name") == name)
    if change == "unknown-command":
        step["run"] += " --all-targets"
    elif change == "unknown-guard":
        step["if"] = "false"
    elif change == "unknown-position":
        steps.remove(step)
        steps.insert(0, step)
    path.write_text(yaml.dump(candidate, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "move library command to runtime package")
    if change != "runtime-target":
        with pytest.raises(subprocess.CalledProcessError) as failed:
            run_native(root, base, event)
        assert "unclassified native workflow job" in failed.value.stderr
        assert not (root / ".git/native-selection").exists()
        return
    selected = run_native(root, base, event)
    expected = ({"coord", "coord_tests", "proxy_dependency_tests"} if job_key == "coord-client"
                else {"gateway_tests"})
    assert {key for key, value in selected.items() if value == "true"} == expected


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path", ["install.sh", "contrib/codex-command.sh",
                                  "contrib/safeyolo-coord-mcp-launcher.sh", "scripts/native_package.sh"])
def test_embedded_shell_inputs_admit_their_compiled_contracts(history, event, path):
    import fnmatch

    root, base = history
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(target)
    git(root, "add", ".")
    git(root, "commit", "-qm", "embedded shell input")
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    triggers = workflow.get("on", workflow.get(True))
    assert any(fnmatch.fnmatch(path, pattern) for pattern in triggers["pull_request"]["paths"])
    selected = run_native(root, base, event)
    assert selected["rust"] == "true"
    assert "focused-pr" in native_producers(selected, event)
    host = next(step for step in workflow["jobs"]["focused-pr-installed-contracts"]["steps"]
                if step.get("name") == "Test installed native host commands")
    assert "tests/test_component_upgrade.py" in host["run"].split()
    assert "steps.linux_host_inputs.outcome == 'success'" in host["if"]
    journey = next(step for step in workflow["jobs"]["focused-pr-cli-contracts"]["steps"]
                   if step.get("name") == "Test native human CLI contracts")
    assert "tests/proxy_contracts/test_native_host_journeys.py" in journey["run"].split()
    if path != "scripts/native_package.sh":
        assert_complete_general_selection(run_general(root, base, event)[0])


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("change", ["owned-paths", "unknown-path", "wildcard", "removed-path", "duplicate",
                                    "event-types", "schedule", "dispatch"])
def test_native_admission_additions_preserve_other_triggers(history, event, change):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    workflow = load_workflow(ROOT / path.relative_to(root))
    triggers = workflow.get("on", workflow.get(True))
    embedded = {"install.sh", "contrib/codex-command.sh", "contrib/safeyolo-coord-mcp-launcher.sh", "scripts/native_package.sh"}
    triggers["pull_request"]["paths"] = [item for item in triggers["pull_request"]["paths"] if item not in embedded]
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "native admission base")
    base = git(root, "rev-parse", "HEAD")
    if change == "owned-paths":
        triggers["pull_request"]["paths"].extend(sorted(embedded))
    elif change == "unknown-path":
        triggers["pull_request"]["paths"].append("proxy/Cargo.toml")
    elif change == "wildcard":
        triggers["pull_request"]["paths"].append("scripts/**")
    elif change == "removed-path":
        triggers["pull_request"]["paths"].pop()
    elif change == "duplicate":
        triggers["pull_request"]["paths"].extend(sorted(embedded) + ["install.sh"])
    elif change == "event-types":
        triggers["pull_request"]["types"] = ["opened"]
    elif change == "schedule":
        triggers["schedule"] = [{"cron": "0 12 * * *"}]
    else:
        triggers["workflow_dispatch"] = {"inputs": {"extra": {"type": "boolean"}}}
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "native admission change")
    if change == "owned-paths":
        selected = run_native(root, base, event)
        assert selected == {}
        assert native_producers(selected, event) == []
    else:
        with pytest.raises(subprocess.CalledProcessError) as failed:
            run_native(root, base, event)
        assert "unclassified native workflow header" in failed.value.stderr
        assert not (root / ".git/native-selection").exists()


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("job_key", ["focused-pr-runtime-tests", "macos-pr-runtime-tests"])
@pytest.mark.parametrize("change", ["checks", "native-source", "unknown-command", "unknown-guard", "unknown-topology"])
def test_proxy_dependency_workflow_checks_select_their_actual_consumers(history, event, job_key, change):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    candidate = load_workflow(ROOT / path.relative_to(root))
    before = copy.deepcopy(candidate)
    name = ("Test the affected proxy library after a shared build" if job_key == "focused-pr-runtime-tests"
            else "Test the changed macOS proxy dependency closure")
    job = before["jobs"][job_key]
    job["steps"] = [step for step in job["steps"] if step.get("name") != name]
    setup = {"Install the pinned Rust toolchain", "Restore Rust dependency cache",
             "Restore macOS workspace outputs", "Enable macOS incremental compilation"}
    if job_key == "macos-pr-runtime-tests":
        for step in job["steps"]:
            if step.get("name") in setup:
                step["if"] = "needs.native-changes.outputs.rust == 'true'"
    path.write_text(yaml.dump(before, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow before scoped proxy checks")
    base = git(root, "rev-parse", "HEAD")
    step = next(step for step in candidate["jobs"][job_key]["steps"] if step.get("name") == name)
    if change == "unknown-command":
        step["run"] += "\ncargo build --all-targets\n"
    elif change == "unknown-guard":
        step["if"] = "false"
    elif change == "unknown-topology":
        candidate["jobs"][job_key]["runs-on"] = "windows-latest"
    elif change == "native-source":
        source = root / "proxy/src/http_support.rs"
        source.parent.mkdir(parents=True)
        source.write_text("changed native source\n")
    path.write_text(yaml.dump(candidate, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "scoped proxy checks")
    if change.startswith("unknown-"):
        with pytest.raises(subprocess.CalledProcessError) as failed:
            run_native(root, base, event)
        assert "unclassified native proxy dependency" in failed.value.stderr
        assert not (root / ".git/native-selection").exists()
        return
    selected = run_native(root, base, event)
    assert selected["proxy_dependency_tests"] == "true"
    if change == "checks":
        assert not {"rust", "guest", "linux"} & selected.keys()
        assert native_producers(selected, event) == ["policy-control" if job_key == "focused-pr-runtime-tests" else "macos-pr"]
    else:
        assert selected["rust"] == "true"
        assert "focused-pr" in native_producers(selected, event)


@pytest.mark.parametrize("event,policy_proxy", [("push", False), ("pull_request", False), ("workflow_dispatch", True)])
@pytest.mark.parametrize("proof_reused", [False, True])
@pytest.mark.parametrize("runtime_reused", [False, True])
def test_policy_builds_for_changed_inputs_or_an_explicit_production_request(event, proof_reused, runtime_reused, policy_proxy):
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    job = workflow["jobs"]["policy-control"]
    assert "PUBLISH_RUNTIME" not in job["env"]
    # An explicit production request skips completed-proof and artifact lookups.
    proof_reused = proof_reused and not policy_proxy
    runtime_reused = runtime_reused and not policy_proxy
    selected = dict.fromkeys(workflow["jobs"]["native-changes"]["outputs"], "false")
    selected.update(policy="true", policy_tests="true")
    outcomes = {"proof": {"outputs": {"reused": str(proof_reused).lower()}},
                "policy_runtime": {"outputs": {"reused": str(runtime_reused).lower()}},
                "policy_build": {"outcome": "success" if not proof_reused and not runtime_reused else "skipped"},
                "workspace_cache": {"outcome": "success" if not proof_reused and not runtime_reused else "skipped",
                                    "outputs": {"cache-hit": "false"}},
                "policy_receipt": {"outcome": "skipped"}}
    admitted = []
    for step in job["steps"]:
        condition = step.get("if", "true").removeprefix("${{").removesuffix("}}").strip()
        condition = condition.replace("!cancelled()", "True")
        for key in sorted(selected, key=len, reverse=True):
            condition = condition.replace(f"needs.native-changes.outputs.{key}", repr(selected[key]))
        for key, settings in outcomes.items():
            for name, value in settings.get("outputs", {}).items():
                condition = condition.replace(f"steps.{key}.outputs.{name}", repr(value))
            if "outcome" in settings:
                condition = condition.replace(f"steps.{key}.outcome", repr(settings["outcome"]))
        condition = condition.replace("github.event_name", repr("workflow_dispatch" if event == "pull_request" else event))
        condition = condition.replace("inputs.pull_request", repr("123" if event == "pull_request" else ""))
        condition = condition.replace("!inputs.policy_proxy_only", repr(not policy_proxy)).replace("inputs.policy_proxy_only", repr(policy_proxy))
        condition = condition.replace("github.ref_name", "'master'").replace("github.event.repository.default_branch", "'master'")
        for key in ("PROCESS_TESTS", "HOST_TESTS", "HOST_JOURNEY_TESTS", "DESKTOP_TESTS"):
            condition = condition.replace(f"env.{key}", "'false'")
        if eval(condition.replace("&&", "and").replace("||", "or").replace("true", "True"), {"__builtins__": {}}, {}):
            admitted.append(step.get("name"))
            if step.get("id") == "policy_receipt":
                outcomes["policy_receipt"]["outcome"] = "success"
    assert ("Build only the required proxy and CLI" in admitted) == (not proof_reused and not runtime_reused)
    assert ("Record the new policy test proxy" in admitted) == (event in {"push", "workflow_dispatch"} and not proof_reused and not runtime_reused)
    assert ("Test budget enforcement and Agent API boundaries" in admitted) == (not proof_reused)
    assert ("Save focused workspace outputs" in admitted) == (not proof_reused and not runtime_reused)
    if policy_proxy:
        assert "Check equivalent successful proof" not in admitted
        assert "Locate verified host executables for policy test-only changes" not in admitted
        assert "Retain the verified policy test proxy" in admitted
        assert "Retain the verified policy CLI and proxy" not in admitted


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("name", ["facts.json", "graph.md", "generate.py"])
def test_diagnostic_references_only_select_lint(history, name, event):
    root, base = history
    changed = root / "docs/diagnostics" / name
    changed.parent.mkdir(parents=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "Update diagnostic reference")
    native = run_native(root, base, event)
    assert native == {}
    assert_no_native_producers(native, event)
    selected, _ = run_general(root, base, event)
    assert {key for key, value in selected.items() if value == "true"} == {"lint"}
    workflow = load_workflow(ROOT / ".github/workflows/ci.yml")
    steps = workflow["jobs"]["lint"]["steps"]
    step = next(s for s in steps if s.get("name") == "Check generated diagnostic references")
    assert step["if"] == "needs.ci-changes.outputs.lint == 'true'"
    assert step["run"] == "python3 docs/diagnostics/generate.py --check"


def test_diagnostic_generation_rejects_stale_or_ambiguous_offers(tmp_path):
    generator = "docs/diagnostics/generate.py"
    recovery = "proxy/src/host_doctor/recovery.rs"
    for relative in (generator, recovery, "proxy/src/host_doctor.rs", "proxy/src/audit/diagnostic.rs",
                     "proxy/src/audit/diagnostic/access.json",
                     "proxy/src/audit/diagnostic/server.json",
                     "proxy/src/audit/diagnostic/progress.json",
                     "proxy/src/audit/diagnostic/http429.json", "proxy/src/request_trace/triage.rs"):
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)

    def generate(*args):
        return subprocess.run([sys.executable, generator, *args], cwd=tmp_path, capture_output=True, text=True)

    assert generate().returncode == 0
    assert generate("--check").returncode == 0
    for name in ("facts.json", "graph.md"):
        target = tmp_path / "docs/diagnostics" / name
        assert target.read_bytes() == (ROOT / "docs/diagnostics" / name).read_bytes()
        target.write_text("stale")
        check = generate("--check")
        assert check.returncode and name in check.stderr and target.read_text() == "stale"
        assert generate().returncode == 0
    path = tmp_path / recovery
    rule = next(line for line in path.read_text().splitlines() if "=> Offer::Restart," in line)
    path.write_text(path.read_text().replace(rule, rule + "\n" + rule.replace("Restart", "Start")))
    result = generate()
    assert result.returncode and "ambiguous recovery rule" in result.stderr



@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("other", [None, "website/index.html", "proxy/src/policy/budgets.rs",
                                   "cli/src/safeyolo/config.py", "cli/tests/test_config.py"])
def test_cli_shell_fixtures_run_in_required_cli_context_without_unrelated_addons(history, event, other):
    root, base = history
    for path in (*select_ci_checks.CLI_SHELL_CONTRACTS, *([other] if other else [])):
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        changed.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "CLI shell assertions and affected consumers")
    selected, _ = run_general(root, base, event)
    assert selected["cli"] == selected["lint"] == selected["shell_contract_tests"] == "true"
    broad = other in {"cli/src/safeyolo/config.py", "cli/tests/test_config.py"}
    assert selected["addons"] == selected["codeql_tests"] == str(broad).lower()
    assert selected["site"] == str(broad or other == "website/index.html").lower()
    native = run_native(root, base, event)
    if other == "proxy/src/policy/budgets.rs":
        assert native["policy_tests"] == "true"
    else:
        assert native == {}
    if not broad:
        assert not admitted_addon_steps(selected, event)
    workflow = load_workflow(ROOT / ".github/workflows/ci.yml")
    job = workflow["jobs"]["test-cli"]
    assert job["name"].startswith("Test CLI")
    assert job["permissions"]["actions"] == "read"
    steps = {step["name"]: step for step in job["steps"] if "name" in step}
    for name in ("Install CLI test system dependencies", "Install dependencies"):
        assert "outputs.cli" in steps[name]["if"]
    condition = steps["Quick CLI checks"]["if"]
    selected["general_cli_tests"] = selected["addons"]
    for key, value in selected.items():
        condition = condition.replace(f"needs.ci-changes.outputs.{key}", repr(value))
    condition = condition.replace("github.event_name", repr(event))
    assert eval(condition.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {}) == broad
    for name in ("Reuse the qualified standalone CLI", "Reuse the matching production CLI",
                 "Test guest environment and real tmux contracts"):
        assert "outputs.shell_contract_tests" in steps[name]["if"]
        assert "cargo_with_space" not in steps[name]["run"]


DISPATCH_2053_PATHS = (
    "cli/src/safeyolo/agent_context/skills/safeyolo/references/dispatch-generation.md",
    "docs/dispatch-generation.md",
    "proxy/src/dispatch/content_tests.rs", "proxy/src/dispatch/lib.rs",
    "tests/legacy_dispatch/dispatch.py",
    "tests/proxy_contracts/fixtures/dispatch-inert.json",
    "site/_sources/dispatch/2026-08-29.json", "site/_sources/dispatch/2026-12-14.json",
    "site/dispatch/2026-08-29.md", "site/dispatch/2026-12-14.md",
    "site/snapshots/2026-W50.md", "site/topics/coord.md",
    "website/_layouts/default.html", "website/assets/css/site.css",
)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path", sorted(set(DISPATCH_2053_PATHS) | {
    "tests/legacy_dispatch/__init__.py", "tests/legacy_dispatch/check_site.py",
    "tests/legacy_dispatch/commands.py", "tests/legacy_dispatch/dispatch_schedule.py",
    "cli/tests/test_coord_dispatch.py", "cli/tests/test_coord_dispatch_schedule.py",
}))
def test_dispatch_inputs_keep_their_contracts_without_general_addons(history, event, path):
    root, base = history
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", path)
    git(root, "commit", "-qm", "Dispatch input")
    selected, _ = run_general(root, base, event)
    assert selected["addons"] == selected["cli"] == selected["codeql_tests"] == "false"
    assert admitted_addon_steps(selected, event) == []
    direct_oracle = path.startswith(("tests/legacy_dispatch/", "cli/tests/test_coord_dispatch"))
    assert selected.get("dispatch_tests", "false") == str(direct_oracle).lower()
    if path.startswith(("docs/", "cli/", "tests/", "proxy/")):
        assert selected["lint"] == "true"
    if path.startswith("website/"):
        assert selected["site"] == "true"
    if path == "proxy/src/dispatch/content_tests.rs":
        assert run_native(root, base, event) == {"component_tests": "true", "dispatch_component_tests": "true"}
    elif path.startswith(("proxy/", "tests/proxy_contracts/")):
        # Preserve the existing native consumer; this correction removes the
        # unrelated general suite, not the native source/fixture qualification.
        assert run_native(root, base, event)["rust"] == "true"
    else:
        assert_no_native_producers(run_native(root, base, event), event)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("other", [None, "install.sh", "tests/test_public_installer.py", "tests/blackbox/run-tests.sh", "unclassified-dispatch-input"])
def test_real_dispatch_change_preserves_mixed_consumers_and_unknown_refusal(history, event, other):
    root, base = history
    paths = (*DISPATCH_2053_PATHS, *((other,) if other else ()))
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "real Dispatch input family")
    if other == "unclassified-dispatch-input":
        with pytest.raises(subprocess.CalledProcessError, match="returned non-zero"):
            run_general(root, base, event)
        assert not (root / ".git/selection").exists()
        with pytest.raises(subprocess.CalledProcessError, match="returned non-zero"):
            run_native(root, base, event)
        assert not (root / ".git/native-selection").exists()
        return
    selected, _ = run_general(root, base, event)
    assert selected["dispatch_tests"] == selected["lint"] == selected["site"] == "true"
    assert selected["addons"] == str(other is not None).lower()
    assert selected["cli"] == str(other == "install.sh").lower()
    assert ("Quick runner and workflow checks" in admitted_addon_steps(selected, event)) == (other is not None)
    assert run_native(root, base, event)["rust"] == "true"


def test_dispatch_contract_step_runs_the_direct_oracles_and_propagates_failure(tmp_path):
    workflow = load_workflow(ROOT / ".github/workflows/ci.yml")
    assert workflow["jobs"]["ci-changes"]["outputs"]["dispatch_tests"] == "${{ steps.select.outputs.dispatch_tests == 'true' }}"
    step = next(step for step in workflow["jobs"]["lint"]["steps"]
                if step.get("name") == "Test Dispatch generation and command contracts")
    assert "needs.ci-changes.outputs.dispatch_tests == 'true'" in step["if"]
    arguments = shlex.split(step["run"])
    assert [argument for argument in arguments if argument.endswith(".py")] == [
        "cli/tests/test_coord_dispatch.py", "cli/tests/test_coord_dispatch_schedule.py", "tests/test_check_dispatch_site.py",
    ]
    uv = tmp_path / "uv"
    uv.write_text('#!/bin/sh\nexit 23\n')
    uv.chmod(0o755)
    result = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", step["run"]],
                            capture_output=True, text=True, cwd=tmp_path,
                            env=dict(os.environ, PATH=f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
                                     RUNNER_TEMP=str(tmp_path), BASH_ENV=os.devnull))
    assert result.returncode == 23
    assert not step.get("continue-on-error")


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("paths,expected", [
    (["tests/test_public_installer.py"], {"package_tests"}),
    pytest.param(["tests/test_host_packages.py"], {"package_tests", "workflow_tests"}, id="shared_package_helper"),
    pytest.param(["tests/blackbox/run-installed-package.sh"], {"package_tests", "harness_tests", "workflow_tests"},
                 id="installed_package_wrapper"),
    (["scripts/build_host_packages.py"], {"package_tests", "workflow_tests"}),
    (["tests/test_blackbox_harness.py"], {"harness_tests"}),
    (["tests/blackbox/run-tests.sh"], {"harness_tests", "workflow_tests"}),
    (["tests/blackbox/run-lane.sh"], {"package_tests", "harness_tests", "workflow_tests"}),
    (["tests/test_blackbox_catalogue.py"], {"workflow_tests"}),
    ([".github/workflows/blackbox-changes.yml"], {"workflow_tests"}),
    ([".github/workflows/scorecard.yml"], {"workflow_tests"}),
    (["tests/test_public_installer.py", "tests/test_blackbox_harness.py", ".github/workflows/scorecard.yml"],
     {"package_tests", "harness_tests", "workflow_tests"}),
])
def test_shared_classification_family_selects_only_actual_quick_consumers(history, event, paths, expected):
    root, base = history
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "consumer-family change")
    selected, _ = run_general(root, base, event)
    assert selected["addons"] == selected["lint"] == selected["focused_addons"] == "true"
    assert selected["cli"] == "false"
    assert {name for name in ("package_tests", "harness_tests", "workflow_tests") if selected[name] == "true"} == expected
    names = {"package_tests": "Quick package and installer checks", "harness_tests": "Quick blackbox harness checks",
             "workflow_tests": "Quick workflow and artifact checks"}
    admitted = admitted_addon_steps(selected, event)
    assert {name for name in names.values() if name in admitted} == {names[flag] for flag in expected}


def test_quick_suites_keep_all_retained_tests_and_distinct_reuse_witnesses():
    from tools import reuse_native_validation as reuse

    workflow = load_workflow(ROOT / ".github/workflows/ci.yml")
    step = next(step for step in workflow["jobs"]["test-addons"]["steps"] if step.get("name") == "Quick runner and workflow checks")
    paths = re.findall(r"tests/test_\w+[.]py", step["run"])
    assert len(paths) == len(set(paths))
    assert set(paths) == set().union(*select_ci_checks.GENERAL_ADDON_TESTS.values())
    all_witnesses = reuse.required_witnesses({"quick_addons": "true"}, "general")
    assert len(all_witnesses) == 3
    for flag in ("package_tests", "harness_tests", "workflow_tests"):
        witnesses = reuse.required_witnesses({flag: "true"}, "general")
        assert len(witnesses) == 1 and witnesses < all_witnesses
        witness = next(step for step in workflow["jobs"]["test-addons"]["steps"] if step.get("name") in witnesses)
        assert witness["run"] == f'test -f "$RUNNER_TEMP/{flag}-passed"'
        assert not witness.get("continue-on-error")


@pytest.mark.parametrize("path", [
    "cli/src/safeyolo/agent_context/skills/safeyolo/references/bad\nreference.md",
    "tests/proxy_contracts/fixtures/bad\rfixture.json",
])
def test_general_consumer_families_still_refuse_multiline_path_records(path):
    with pytest.raises(ValueError, match="one line per path"):
        select_ci_checks.select([path])


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path,flag", [
    ("proxy/src/dispatch/content_tests.rs", "dispatch_component_tests"),
    ("proxy/src/http_proxy/http/traffic/tests.rs", "http_proxy_tests"),
    ("proxy/src/http_proxy/ignored_host_logger/tests.rs", "http_proxy_tests"),
    ("proxy/component-tests/http-proxy.rs", ("http_proxy_tests", "coord_runtime_tests", "jobs_signals_tests")),
    ("proxy/src/traffic_view/tests.rs", "traffic_view_tests"),
    ("proxy/src/traffic_view/export/har_tests.rs", "traffic_view_tests"),
    ("proxy/src/traffic_view/filter/tests.rs", "traffic_view_tests"),
    ("proxy/src/traffic_view/filter/tests/source_replay.rs", "traffic_view_tests"),
    ("proxy/src/observations/observations/tests.rs", "observations_tests"),
    ("proxy/src/observations/packet_capture/tests.rs", "observations_tests"),
    ("proxy/src/observations/packet_capture/pcapng/tests.rs", "observations_tests"),
    ("proxy/component-tests/audit/durability.rs", "audit_tests"),
    ("proxy/component-tests/boot.rs", "boot_tests"),
    ("proxy/component-tests/guest_archive/oci.rs", "archive_tests"),
    ("proxy/component-tests/inspection/unit/inspection_private.rs", "inspection_tests"),
])
@pytest.mark.parametrize("other", [None, "proxy/src/dispatch/lib.rs", "unclassified-input"])
def test_private_component_tests_keep_ownership_and_mixed_production_proof(history, event, path, flag, other):
    root, base = history
    # Use the real dependency graph: a private inspection or audit test must
    # not select the Coord/flow-store consumers of production library changes.
    (root / "proxy/Cargo.lock").write_text((ROOT / "proxy/Cargo.lock").read_text())
    git(root, "add", "proxy/Cargo.lock")
    git(root, "commit", "-qm", "actual component graph")
    base = git(root, "rev-parse", "HEAD")
    for changed_path in [path, *([other] if other else [])]:
        changed = root / changed_path
        changed.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "private component assertions")
    if other == "unclassified-input":
        with pytest.raises(subprocess.CalledProcessError):
            run_native(root, base, event)
        assert not (root / ".git/native-selection").exists()
        return
    flags = (flag,) if isinstance(flag, str) else flag
    selected = run_native(root, base, event)
    assert all(selected[name] == "true" for name in flags) and selected["component_tests"] == "true"
    if other is None:
        expected = dict.fromkeys((*flags, "component_tests"), "true")
        if path == "proxy/component-tests/http-proxy.rs":
            expected.update(
                runtime_integration_tests="true",
                runtime_test_targets=json.dumps(["runtime_proxy"]),
            )
        assert selected == expected
        assert native_producers(selected, event) == ["focused-pr"]
        assert "focused-pr-build" not in native_producers(selected, event, include_linux_lanes=True)
        steps = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["focused-pr-build"]["steps"]
        for name in ("Install Linux guest build tools", "Build the native guest command artifact", "Build Linux production inputs"):
            step = next(step for step in steps if step.get("name") == name)
            condition = re.sub(r"needs[.]native-changes[.]outputs[.](\w+)",
                               lambda match: repr(selected.get(match[1], "")), step["if"])
            assert not eval(condition.replace("||", "or").replace("&&", "and"), {"__builtins__": {}}, {})
    else:
        assert selected["rust"] == selected["dispatch_component_tests"] == "true"


def test_private_component_proof_is_required_for_native_reuse():
    from tools import reuse_native_validation as reuse

    for flag in {name for flags in select_ci_checks.COMPONENT_PRIVATE_TESTS.values() for name in flags}:
        witnesses = reuse.required_witnesses({flag: "true", "component_tests": "true"}, "linux")
        assert len(witnesses) == 2
        assert "Check Rust formatting and lint" in witnesses
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    step = next(step for step in workflow["jobs"]["focused-pr-component-tests"]["steps"]
                if step.get("name") == "Test the affected Dispatch component")
    assert step in select_ci_checks.focused_runtime_steps()
    assert "-p safeyolo-dispatch" in step["run"]
    assert not step.get("continue-on-error")


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("defect", [None, "command", "guard"])
def test_codex_provider_step_addition_preserves_scope_and_refusals(history, event, defect):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    steps = workflow["jobs"]["focused-pr-rust-tests"]["steps"]
    step = next(step for step in steps
                if step.get("name") == "Test imported Codex credentials and scoped provider operations")
    steps.remove(step)
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow before Codex provider tests")
    base = git(root, "rev-parse", "HEAD")
    if defect == "command":
        step["run"] += " --workspace"
    elif defect == "guard":
        step["if"] = "true"
    steps.append(step)
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "select Codex provider tests")
    if defect:
        with pytest.raises(subprocess.CalledProcessError):
            run_native(root, base, event)
        assert not (root / ".git/native-selection").exists()
    else:
        assert run_native(root, base, event) == {"rust": "true"}


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("other_change", [None, "prior_gateway_command", "job_environment"])
def test_shared_authorization_accounting_recipe_keeps_focused_scope(history, event, other_change):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    previous = copy.deepcopy(workflow)
    additions = {
        "Test federated approval activation",
        "Build proxy for gateway and approval accounting",
        "Count approval authorization reads and compilations",
        "Retain approval authorization accounting",
    }
    for key in ("focused-pr-rust-tests", "focused-pr-accounting-build", "focused-pr-accounting"):
        previous["jobs"][key]["steps"] = [step for step in previous["jobs"][key]["steps"]
                                          if step.get("name") not in additions]
    job = previous["jobs"]["focused-pr-accounting"]
    gateway = next(step for step in job["steps"] if step.get("name") == "Count gateway authorization reads and compilations")
    # Actual gateway command before sharing its instrumented executable.
    gateway["run"] = r'''accounting_source="$RUNNER_TEMP/gateway-accounting-source"
accounting_results="$RUNNER_TEMP/gateway-accounting-results"
git worktree add --detach "$accounting_source" HEAD
python3 tests/proxy_contracts/fixtures/policy_accounting/policy_accounting.py "$accounting_source"
mkdir -p "$accounting_results"
git -C "$accounting_source" diff > "$accounting_results/accounting-hooks.patch"
CARGO_TARGET_DIR="$GITHUB_WORKSPACE/proxy/target" \
  scripts/cargo_with_space.sh build --release --locked --manifest-path "$accounting_source/proxy/Cargo.toml" \
  -p safeyolo-proxy --bin safeyolo-proxy
cp proxy/target/release/safeyolo-proxy "$accounting_results/safeyolo-proxy"
export SAFEYOLO_RUST_PROXY="$accounting_results/safeyolo-proxy"
uv run --frozen pytest -q -s \
  tests/proxy_contracts/fixtures/policy_accounting/test_policy_accounting.py::test_gateway_grant_hits_and_misses_use_active_state \
  --basetemp "$accounting_results/tests"
'''
    if other_change == "prior_gateway_command":
        gateway["run"] += "printf 'other command'\n"
    path.write_text(yaml.dump(previous, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow before shared authorization accounting")
    base = git(root, "rev-parse", "HEAD")
    if other_change == "job_environment":
        workflow["jobs"]["focused-pr-accounting"]["env"]["OTHER_SETTING"] = "changed"
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "share the gateway and approval accounting executable")
    selected = run_native(root, base, event)
    if other_change:
        assert all(selected.get(flag) == "true" for flag in select_ci_checks.FULL_NATIVE_CHECKS)
        return
    assert selected == {"rust": "true", "policy_tests": "true", "macos": "true"}
    assert set(native_producers(selected, event)) == {"focused-pr", "macos-pr"}
    for step in [s for key in ("focused-pr-accounting-build", "focused-pr-accounting")
                 for s in workflow["jobs"][key]["steps"]]:
        if step.get("name") not in {
            "Build proxy for gateway and approval accounting",
            "Count gateway authorization reads and compilations",
            "Count approval authorization reads and compilations",
        }:
            continue
        condition = re.sub(r"needs\.native-changes\.outputs\.(\w+)",
                           lambda match: repr(selected.get(match[1], "")), step["if"])
        assert eval(condition.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {})


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("work_witnesses", [False, True])
@pytest.mark.parametrize("defect", [None, "command", "inputs", "upload", "job_environment", "missing_work_witness"])
def test_coord_accounting_reuses_the_existing_producer(history, event, work_witnesses, defect):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    candidate = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    previous = copy.deepcopy(candidate)
    additions = {"Count Coord authorization reads and compilations", "Retain Coord authorization accounting"}
    job = previous["jobs"]["focused-pr-accounting"]
    if work_witnesses:
        runtime = next(step for step in previous["jobs"]["focused-pr-runtime-tests"]["steps"]
                       if step.get("name") == "Test focused runtime logic")
        run = runtime["run"]
        for witness in WORK_POLICY_WITNESSES:
            run = run.replace(' \\\n    ' + witness, '')
        start = run.index("  for witness in ")
        end = run.index("  done\n", start) + len("  done\n")
        runtime["run"] = run[:start] + run[end:]
    job["steps"] = [step for step in job["steps"] if step.get("name") not in additions]
    build_job = previous["jobs"]["focused-pr-accounting-build"]
    build = next(step for step in build_job["steps"] if step.get("name") == "Build proxy for gateway and approval accounting")
    build["run"] = build["run"].replace(
        "uv run --frozen pytest -q tests/proxy_contracts/fixtures/policy_accounting/test_accounting_guards.py\n", "",
    )
    for step in job["steps"]:
        if step.get("name") in {"Count gateway authorization reads and compilations", "Count approval authorization reads and compilations"}:
            step["env"]["SAFEYOLO_NATIVE_ARTIFACTS"] = "${{ runner.temp }}/authorization-accounting-build"
            step["env"]["SAFEYOLO_NATIVE_CLI"] = "${{ runner.temp }}/authorization-accounting-build/safeyolo"
    path.write_text(yaml.dump(previous, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "existing shared accounting producer")
    base = git(root, "rev-parse", "HEAD")
    current = candidate["jobs"]["focused-pr-accounting"]
    coord = next(step for step in current["steps"] if step.get("name") == "Count Coord authorization reads and compilations")
    if defect == "command":
        coord["run"] += "other-command\n"
    elif defect == "inputs":
        coord["env"]["SAFEYOLO_NATIVE_ARTIFACTS"] = "other-input"
    elif defect == "upload":
        upload = next(step for step in current["steps"] if step.get("name") == "Retain Coord authorization accounting")
        upload["with"]["path"] += "${{ runner.temp }}/unrelated.json\n"
    elif defect == "missing_work_witness":
        runtime = next(step for step in candidate["jobs"]["focused-pr-runtime-tests"]["steps"]
                       if step.get("name") == "Test focused runtime logic")
        runtime["run"] = runtime["run"].replace('grep -Fxq "test ${witness} ... ok"', 'echo "test ${witness} ... ok"')
    elif defect == "job_environment":
        current["env"]["OTHER_SETTING"] = "changed"
    path.write_text(yaml.dump(candidate, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "reuse shared proxy for Coord accounting")
    if defect in {"command", "inputs", "upload"}:
        with pytest.raises(subprocess.CalledProcessError) as failed:
            run_native(root, base, event)
        assert "unclassified native workflow step addition" in failed.value.stderr
        return
    selected = run_native(root, base, event)
    if defect:
        assert all(selected.get(flag) == "true" for flag in select_ci_checks.FULL_NATIVE_CHECKS)
        return
    assert selected == ({"rust": "true", "coord_policy_tests": "true"}
                        | ({"runtime_private_tests": "true"} if work_witnesses else {}))
    assert native_producers(selected, event) == ["focused-pr"]
    for step in current["steps"]:
        if step.get("name") in {"Count gateway authorization reads and compilations", "Count approval authorization reads and compilations"}:
            assert step["env"]["SAFEYOLO_NATIVE_ARTIFACTS"] == "${{ runner.temp }}/authorization-accounting-build"
            assert step["env"]["SAFEYOLO_NATIVE_CLI"] == "${{ runner.temp }}/authorization-accounting-build/safeyolo"
    assert coord["env"]["SAFEYOLO_NATIVE_ARTIFACTS"] == "${{ runner.temp }}/authorization-accounting-build"
    assert coord["env"]["SAFEYOLO_NATIVE_CLI"] == "${{ runner.temp }}/authorization-accounting-build/safeyolo"
    assert "cargo" not in coord["run"]


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("paths,wanted", [
    (["proxy/src/agent_api/coord.rs"], True),
    (["proxy/src/agent_api/coord/work.rs"], True),
    (["proxy/src/agent_api/coord/signals.rs"], True),
    (["proxy/src/agent_api/coord/inventory.rs"], True),
    (["proxy/src/agent_api/coord/outbox.rs"], True),
    (["proxy/src/agent_api/coord/diagnostics.rs"], True),
    (["proxy/src/peer_support/diagnostics.rs"], True),
    (["proxy/src/agent_watch.rs"], True),
    (["proxy/src/coord_rooms/work/automatic.rs"], True),
    (["proxy/src/coord_rooms/signals.rs"], True),
    (["proxy/src/factory/work.rs"], True),
    (["tests/proxy_contracts/fixtures/policy_accounting/test_work_page.py"], True),
    (["tests/proxy_contracts/fixtures/policy_accounting/test_coord_policy.py"], True),
    (["tests/proxy_contracts/fixtures/policy_accounting/policy_accounting.py"], True),
    (["tests/proxy_contracts/fixtures/policy_accounting/policy_accounting.rs"], True),
    (["tests/proxy_contracts/fixtures/policy_accounting/policy_file_observer.c"], True),
    (["tests/proxy_contracts/fixtures/policy_accounting/policy_file_observer_darwin.c"], True),
    pytest.param(["tests/proxy_contracts/fixtures/policy_accounting/test_approval_policy.py"], False, id="approval-only"),
    (["tests/proxy_contracts/fixtures/policy_accounting/policy_accounting.md"], False),
    (["proxy/src/policy/evaluation.rs"], False),
    (["proxy/src/http_support.rs"], False),
    (["proxy/coord/src/main.rs"], False),
    (["proxy/src/desktop_present.rs"], False),
    (["proxy/src/host_lifecycle/service_process.rs"], False),
    (["docs/operator-guide.md"], False),
    (["proxy/src/http_support.rs", "docs/operator-guide.md"], False),
    (["proxy/src/agent_api/coord/work.rs", "proxy/src/http_support.rs"], True),
])
def test_coord_accounting_selects_authorization_inputs_without_unrelated_rust(history, event, paths, wanted):
    root, base = history
    for path in paths:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        write_candidate(target)
    git(root, "add", ".")
    git(root, "commit", "-qm", "complete authorization accounting input change")
    selected = run_native(root, base, event)
    assert (selected.get("coord_policy_tests") == "true") == wanted
    if paths == ["tests/proxy_contracts/fixtures/policy_accounting/test_approval_policy.py"]:
        assert selected == {"rust": "true"}
        assert native_producers(selected, event) == ["focused-pr"]
    steps = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["focused-pr-accounting"]["steps"]
    for name in ("Count Coord authorization reads and compilations", "Retain Coord authorization accounting"):
        step = next(step for step in steps if step.get("name") == name)
        condition = re.sub(r"needs\.native-changes\.outputs\.(\w+)",
                           lambda match: repr(selected.get(match[1], "")), step["if"])
        condition = condition.removeprefix("${{ ").removesuffix(" }}").replace("always()", "True")
        assert bool(eval(condition.replace("&&", "and"), {"__builtins__": {}}, {})) == wanted


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("flag,name", [
    ("inspection_tests", "inspection"), ("audit_tests", "audit"),
    ("archive_tests", "guest archive"), ("boot_tests", "boot"),
    ("flow_tests", "flow store"), ("trace_tests", "request trace"),
    ("client_tests", "Coord client"), ("dispatch_component_tests", "Dispatch"),
    ("host_component_tests", "host"), ("observations_tests", "observations"),
    ("traffic_view_tests", "traffic view"),
    ("credentials_tests", "credentials"),
    ("tls_identity_tests", "TLS identity"),
    ("host_platform_tests", "host platform"),
    ("admin_api_tests", "admin API"),
    ("http_proxy_tests", "HTTP proxy"),
    ("coord_runtime_tests", "Coord runtime"),
    ("host_lifecycle_tests", "host lifecycle"),
    ("jobs_signals_tests", "jobs and signals"),
    ("proxy_app_tests", "proxy app"),
])
def test_added_component_test_step_selects_its_own_crate(history, event, flag, name):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    steps = workflow["jobs"]["focused-pr-component-tests"]["steps"]
    step_name = f"Test the affected {name} component"
    if flag == "host_component_tests":
        step_name += " after a shared build"
    step = next(step for step in steps if step.get("name") == step_name)
    steps.remove(step)
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow before component proof")
    base = git(root, "rev-parse", "HEAD")
    steps.append(step)
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "qualify component proof")
    selected = run_native(root, base, event)
    assert selected == {"component_tests": "true", flag: "true"}
    assert native_producers(selected, event) == ["focused-pr"]
    assert "focused-pr-build" not in native_producers(selected, event, include_linux_lanes=True)
    for name in ("Install Linux guest build tools", "Build the native guest command artifact", "Build Linux production inputs"):
        build = next(step for step in workflow["jobs"]["focused-pr-build"]["steps"] if step.get("name") == name)
        condition = re.sub(r"needs[.]native-changes[.]outputs[.](\w+)",
                           lambda match: repr(selected.get(match[1], "")), build["if"])
        assert not eval(condition.replace("||", "or").replace("&&", "and"), {"__builtins__": {}}, {})


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("other", ["component", "production", "setup", "command", "guard", "unknown"])
def test_component_step_addition_preserves_mixed_scope_and_refusals(history, event, other):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    job = workflow["jobs"]["focused-pr-component-tests"]
    added = [step for step in job["steps"] if step.get("name") in {
        "Test the affected Dispatch component", "Test the affected audit component",
    }]
    job["steps"] = [step for step in job["steps"] if step not in added]
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow before component proofs")
    base = git(root, "rev-parse", "HEAD")
    dispatch = next(step for step in added if "Dispatch" in step["name"])
    job["steps"].extend(added if other == "component" else [dispatch])
    if other == "production":
        (root / "proxy/src").mkdir()
        (root / "proxy/src/http_support.rs").write_text("changed runtime\n")
    elif other == "setup":
        job["env"]["RUSTFLAGS"] = "--cfg changed_setup"
    elif other == "command":
        dispatch["run"] += "unclassified-command\n"
    elif other == "guard":
        dispatch["if"] = "true"
    elif other == "unknown":
        (root / "unclassified-input").write_text("unknown\n")
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "component proofs and changed inputs")
    if other in {"command", "guard", "unknown"}:
        with pytest.raises(subprocess.CalledProcessError):
            run_native(root, base, event)
        assert not (root / ".git/native-selection").exists()
    else:
        selected = run_native(root, base, event)
        if other == "component":
            assert selected == {"component_tests": "true", "dispatch_component_tests": "true", "audit_tests": "true"}
        elif other == "production":
            assert selected["rust"] == selected["dispatch_component_tests"] == "true"
        else:
            assert selected["rust"] == selected["guest"] == selected["macos"] == "true"


@pytest.fixture
def assurance_history(history):
    root, _ = history
    snapshot = json.loads((ROOT / select_ci_checks.ASSURANCE_SNAPSHOT).read_text())
    path = root / select_ci_checks.ASSURANCE_SNAPSHOT
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(snapshot))
    git(root, "add", ".")
    git(root, "commit", "-qm", "trusted assurance snapshot")
    return root, git(root, "rev-parse", "HEAD"), snapshot


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("field,value", [
    ("checker_sha256", "0" * 64),
    ("source_revision", "0" * 40),
    ("source_files", ["proxy/src/new.rs"]),
    ("mapped_functions", {"proxy/src/new.rs::authorize": "0" * 64}),
    ("operations", [{"rule": "rust-network", "path": "proxy/src/new.rs", "symbol": "dial",
                     "digest": "0" * 64, "text": "TcpStream::connect(address)"}]),
    ("inputs", {"proxy/Cargo.toml": "0" * 64}),
    ("map_sha256", "0" * 64),
])
def test_assurance_snapshot_fields_keep_independent_checks_without_general_work(assurance_history, event, field, value):
    root, base, snapshot = assurance_history
    snapshot[field] = value
    (root / select_ci_checks.ASSURANCE_SNAPSHOT).write_text(json.dumps(snapshot))
    git(root, "add", ".")
    git(root, "commit", "-qm", f"change assurance {field}")
    selected, stdout = run_general(root, base, event)
    assert selected == dict.fromkeys(select_ci_checks.CHECKS, "false")
    assert json.loads(stdout.splitlines()[-1])["assurance_snapshot_fields"] == [field]
    assert admitted_addon_steps(selected, event) == []
    assert run_native(root, base, event) == {}
    # These separate workflows still run. General selection does not approve
    # the proposed snapshot or replace the checksum and trusted drift checks.
    checksum = yaml.safe_load((ROOT / ".github/workflows/assurance-map-checksum.yml").read_text())
    drift = yaml.safe_load((ROOT / ".github/workflows/proxy-assurance.yml").read_text())
    assert "pull_request_target" in checksum[True]
    assert "pull_request_target" in drift[True]
    assert not checksum["jobs"]["checksum"].get("if")
    assert not drift["jobs"]["source-drift"].get("if")
    assert select_ci_checks.ASSURANCE_SNAPSHOT in (ROOT / "tools/assurance/check_map_checksum.py").read_text()


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("other", ["website/index.html", "proxy/src/policy/budgets.rs",
                                  "tests/test_public_installer.py", "tools/assurance/check.py",
                                  ".github/workflows/proxy-assurance.yml"])
def test_assurance_snapshot_mixed_changes_keep_the_union(assurance_history, event, other):
    root, base, snapshot = assurance_history
    snapshot["checker_sha256"] = "0" * 64
    (root / select_ci_checks.ASSURANCE_SNAPSHOT).write_text(json.dumps(snapshot))
    changed = root / other
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "assurance and another consumer")
    selected, _ = run_general(root, base, event)
    assert selected == {key: str(value).lower() for key, value in select_ci_checks.select([other]).items()}
    native = run_native(root, base, event)
    if other == "proxy/src/policy/budgets.rs":
        assert native["policy"] == native["policy_tests"] == native["policy_source"] == "true"
        assert not native.get("coord") and not native.get("guest_command")
    else:
        assert native == {}


@pytest.mark.parametrize("damage", ["unknown_field", "missing_field", "not_object", "malformed",
                                    "symlink", "missing_file", "unknown_path"])
@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_unclassified_assurance_input_blocks_before_general_or_native_outputs(assurance_history, damage, event):
    root, base, snapshot = assurance_history
    path = root / select_ci_checks.ASSURANCE_SNAPSHOT
    if damage == "unknown_field":
        snapshot["unclassified_authority"] = True
        path.write_text(json.dumps(snapshot))
    elif damage == "missing_field":
        del snapshot["checker_sha256"]
        path.write_text(json.dumps(snapshot))
    elif damage == "not_object":
        path.write_text("[]")
    elif damage == "malformed":
        path.write_text("{")
    elif damage == "symlink":
        path.unlink()
        path.symlink_to("../../website/index.html")
    elif damage == "missing_file":
        path.unlink()
    else:
        (path.parent / "unknown.py").write_text("raise RuntimeError('never execute candidate')")
    # Known mixed work cannot clear an unknown input.
    (root / "website/index.html").write_text("site also changed\n")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "unclassified assurance input")
    for runner, output in ((run_general, "selection"), (run_native, "native-selection")):
        with pytest.raises(subprocess.CalledProcessError):
            runner(root, base, event)
        assert not (root / ".git" / output).exists()


def test_assurance_snapshot_comparison_uses_merge_base_and_never_working_files(assurance_history):
    root, base, snapshot = assurance_history
    git(root, "checkout", "-qb", "candidate")
    snapshot["checker_sha256"] = "0" * 64
    (root / select_ci_checks.ASSURANCE_SNAPSHOT).write_text(json.dumps(snapshot))
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate pin")
    head = git(root, "rev-parse", "HEAD")
    git(root, "checkout", "-qb", "advanced-base", base)
    snapshot["source_revision"] = "1" * 40
    (root / select_ci_checks.ASSURANCE_SNAPSHOT).write_text(json.dumps(snapshot))
    git(root, "add", ".")
    git(root, "commit", "-qm", "unrelated base baseline change")
    advanced = git(root, "rev-parse", "HEAD")
    git(root, "checkout", "--detach", head)
    (root / select_ci_checks.ASSURANCE_SNAPSHOT).write_text("uncommitted and invalid")
    selected, stdout = run_general(root, advanced)
    assert selected == dict.fromkeys(select_ci_checks.CHECKS, "false")
    assert json.loads(stdout.splitlines()[-1])["assurance_snapshot_fields"] == ["checker_sha256"]


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_delegated_expiry_workflow_change_keeps_shared_qualification(history, event):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    current = (ROOT / ".github/workflows/proxy-rust.yml").read_text()
    before = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    path.parent.mkdir(parents=True)
    names = {step["name"] for step in select_ci_checks.delegated_expiry_steps()}
    for key in ("focused-pr-rust-tests", "focused-pr-runtime-tests", "focused-pr-component-tests"):
        job = before["jobs"][key]
        job["steps"] = [step for step in job["steps"] if step.get("name") not in names]
        for step in job["steps"]:
            if "if" in step:
                step["if"] = step["if"].replace(" || needs.native-changes.outputs.delegated_expiry_tests == 'true'", "")
    path.write_text(yaml.dump(before, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow before the isolated expiry target")
    base = git(root, "rev-parse", "HEAD")
    path.write_text(current)
    git(root, "add", ".")
    git(root, "commit", "-qm", "admit isolated expiry target in existing workflow")
    selected = run_native(root, base, event)
    assert all(selected[flag] == "true" for flag in select_ci_checks.FULL_NATIVE_CHECKS)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("other", [
    None, "proxy/src/policy/matching.rs", "proxy/src/bin/safeyolo.rs",
    "proxy/tests/support/shared_approvals.rs", "proxy/tests/support/delegated_approvals.rs",
])
def test_delegated_expiry_keeps_its_target_and_affected_production_checks(history, event, other):
    root, base = history
    for path in [select_ci_checks.DELEGATED_EXPIRY_TEST, *([other] if other else [])]:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "expiry regression assertions")
    selected = run_native(root, base, event)
    assert selected["delegated_expiry_tests"] == "true"
    producers = set(native_producers(selected, event))
    assert "focused-pr" in producers
    if other is None:
        assert selected == {"delegated_expiry_tests": "true"}
        assert producers == {"focused-pr"}
        general, _ = run_general(root, base, event)
        assert general["lint"] == "true"
        assert all(general[key] == "false" for key in ("cli", "addons", "site", "native_input_tests"))
    elif other == "proxy/src/policy/matching.rs":
        assert selected["policy"] == selected["policy_tests"] == selected["policy_unit_tests"] == "true"
        assert "policy-control" in producers
    else:
        assert selected["rust"] == "true"
    if other is None:
        workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
        assert "focused-pr-build" not in native_producers(selected, event, include_linux_lanes=True)
        for step in [s for key in ("focused-pr-runtime-tests", "focused-pr-component-tests")
                     for s in workflow["jobs"][key]["steps"]]:
            condition = step.get("if", "")
            if not condition or "${{" in condition or "steps." in condition or "github." in condition or "always()" in condition:
                continue
            condition = re.sub(r"needs[.]native-changes[.]outputs[.](\w+)",
                               lambda match: repr(selected.get(match[1], "")), condition)
            if eval(condition.replace("||", "or").replace("&&", "and"), {"__builtins__": {}}, {}):
                if step.get("name") == "Check Rust formatting and lint":
                    cargo = root / "scripts/cargo_with_space.sh"
                    commands = root / "format-commands"
                    cargo.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$FORMAT_COMMANDS"\n')
                    cargo.chmod(0o755)
                    subprocess.run(["bash", "-e", "-c", step["run"]], cwd=root / "proxy", check=True,
                                   capture_output=True, env=dict(os.environ, RUST_SOURCE="false", COMPONENT_TESTS="false",
                                                               RUNTIME_PRIVATE_TESTS="false", FORMAT_COMMANDS=str(commands)))
                    assert commands.read_text().splitlines() == ["fmt --all -- --check"]
                    continue
                assert not any(command in step.get("run", "") for command in (
                    "--bin safeyolo", "--all-targets", "--test delegated_approvals", "--lib",
                    "scripts/build_host_packages", "scripts/build_guest_command", "tests/proxy_contracts/",
                )), step.get("name")


def test_delegated_expiry_reuse_requires_the_current_focused_test():
    from tools import reuse_native_validation as reuse

    selected = {"delegated_expiry_tests": "true"}
    assert reuse.selected_checks(selected) == {"linux"}
    assert reuse.required_witnesses(selected, "linux") == {
        "Check Rust formatting and lint", "Test delegated credential expiry without application binaries",
    }
    assert {"Test delegated credential expiry without application binaries", "Test retained delegated approval cases"} <= reuse.required_witnesses({"rust": "true"}, "linux")


@pytest.mark.parametrize("passed,application", [(1, False), (0, False), (1, True)])
def test_delegated_expiry_step_checks_real_build_records_and_rejects_empty_matches(tmp_path, passed, application):
    root = tmp_path / "source"
    root.mkdir()
    git(root, "init", "-q", "--template=")
    git(root, "config", "user.name", "CI selection test")
    git(root, "config", "user.email", "ci-test@example.invalid")
    for path in ("tools/review_evidence.py", "scripts/cargo_with_space.sh"):
        (root / path).parent.mkdir(exist_ok=True)
    shutil.copyfile(ROOT / "tools/review_evidence.py", root / "tools/review_evidence.py")
    binary = tmp_path / "compiled-test"
    binary.write_text(f"#!/bin/sh\nprintf 'running {passed} tests\\ntest result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\\n'\n")
    binary.chmod(0o755)
    artifact = {"reason": "compiler-artifact", "package_id": "path+safeyolo-proxy-runtime", "target": {
        "name": "delegated_credential_expiry", "kind": ["test"]}, "executable": str(binary)}
    rows = [artifact]
    if application:
        rows.append(artifact | {"target": {"name": "safeyolo", "kind": ["bin"]}})
    cargo = root / "scripts/cargo_with_space.sh"
    cargo.write_text("#!/usr/bin/env python3\nimport sys\n"
                     "assert sys.argv[1:] == ['test', '--release', '--locked', "
                     "'--config', 'profile.release.package.safeyolo-proxy-runtime.opt-level=0', "
                     "'--manifest-path', 'proxy/Cargo.toml', "
                     "'-p', 'safeyolo-proxy-runtime', '--test', 'delegated_credential_expiry', '--no-run', '--message-format=json']\n"
                     + f"print({chr(10).join(json.dumps(row) for row in rows)!r})\n")
    cargo.chmod(0o755)
    git(root, "add", ".")
    git(root, "commit", "-qm", "controlled compiler and review recorder")
    step = next(step for step in load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["focused-pr-runtime-tests"]["steps"]
                if step.get("name") == "Test delegated credential expiry without application binaries")
    assert step in select_ci_checks.delegated_expiry_steps()
    result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", step["run"]], cwd=root,
                            env=dict(os.environ, RUNNER_TEMP=str(tmp_path)), capture_output=True, text=True)
    assert (result.returncode == 0) == (passed == 1 and not application), result.stdout + result.stderr
    record = tmp_path / "delegated-expiry/review-evidence.json"
    if not application:
        evidence = json.loads(record.read_text())
        assert evidence["command"][1:] == ["delegation_expiry_bounds_a_credential_grant_without_policy_reload", "--exact", "--nocapture"]
        assert f"{passed} passed" in record.with_suffix(".log").read_text()


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("paths,targets", [
    (["proxy/tests/request_completion_h1.rs"], ["runtime_http"]),
    (["proxy/tests/transport.rs", "proxy/tests/credentials.rs"], ["runtime_credentials", "runtime_http"]),
    (["proxy/tests/admin_shield_oracle.py"], ["runtime_controls"]),
    (["proxy/tests/credential_http/boundary.rs", "proxy/tests/credential_http/ghcr.rs"], ["credential_http_runtime"]),
    (["proxy/component-tests/runtime/runtime_host.rs"], ["runtime_host"]),
    (["proxy/tests/nats_tls.rs"], ["nats_tls"]),
])
def test_runtime_integration_inputs_select_their_owners_without_applications(history, event, paths, targets):
    root, base = history
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        changed.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "change runtime test inputs")
    selected = run_native(root, base, event)
    assert selected == {"runtime_integration_tests": "true", "runtime_test_targets": json.dumps(targets)}
    assert native_producers(selected, event) == ["focused-pr"]
    general, _ = run_general(root, base, event)
    assert general["lint"] == "true"
    assert not any(general[key] == "true" for key in ("cli", "addons", "site", "native_input_tests"))


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("other", ["proxy/src/http_support.rs", "proxy/Cargo.toml", "proxy/tests/unknown_owner.rs",
                                   "proxy/tests/support/shared_approvals.rs"])
def test_runtime_integration_mixed_and_shared_changes_keep_broad_consumers(history, event, other):
    root, base = history
    for path in ["proxy/tests/credentials.rs", other]:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        changed.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "runtime test with shared or production input")
    selected = run_native(root, base, event)
    assert selected["runtime_integration_tests"] == selected["rust"] == "true"
    if "/support/" in other:
        assert set(json.loads(selected["runtime_test_targets"])) == set(select_ci_checks.RUNTIME_INTEGRATION_TARGETS)
    assert "focused-pr" in native_producers(selected, event)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("change", ["delete", "rename"])
def test_runtime_integration_renames_and_deletions_keep_the_old_owner(history, event, change):
    root, _ = history
    old = root / "proxy/tests/request_completion_h1.rs"
    old.parent.mkdir(parents=True)
    old.write_text("original\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "original runtime test")
    base = git(root, "rev-parse", "HEAD")
    old.unlink()
    if change == "rename":
        old.with_name("unknown_owner.rs").write_text("original\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "remove or rename runtime test")
    selected = run_native(root, base, event)
    assert selected["runtime_integration_tests"] == "true"
    assert json.loads(selected["runtime_test_targets"]) == ["runtime_http"]
    assert (selected.get("rust") == "true") == (change == "rename")


def test_runtime_test_registration_covers_every_source_and_keeps_executable_journeys():
    import tomllib

    proxy = ROOT / "proxy"
    root = tomllib.loads((proxy / "Cargo.toml").read_text())
    runtime = tomllib.loads((proxy / "runtime/Cargo.toml").read_text())
    assert root["package"]["autotests"] is False
    entries = {row["name"]: row["path"] for row in runtime["test"]}
    assert set(entries) == set(select_ci_checks.RUNTIME_INTEGRATION_TARGETS)
    covered = {(proxy / row["path"]).resolve() for row in root["test"]}
    for target, path in entries.items():
        source = (proxy / "runtime" / path).resolve()
        if source.parent == proxy / "tests":
            covered.add(source)
        else:
            for relative in re.findall(r'#\[path = "([^"]+)"\]', source.read_text()):
                included = (source.parent / relative).resolve()
                if included.is_dir():
                    continue
                if included.parent == proxy / "tests":
                    covered.add(included)
                assert target in select_ci_checks.RUNTIME_INTEGRATION_INPUTS[str(included.relative_to(ROOT))]
    assert covered == set((proxy / "tests").glob("*.rs"))
    retained = {row["name"] for row in root["test"]}
    assert {"coord_wait_shutdown", "native_coord", "delegated_approvals", "credential_http", "policy_snapshots"} <= retained
    assert not any("CARGO_BIN_EXE_" in (proxy / "runtime" / path).read_text() for path in entries.values())
    from tools import reuse_native_validation as reuse

    assert reuse.selected_checks({"runtime_integration_tests": "true"}) == {"linux"}
    assert reuse.required_witnesses({"runtime_integration_tests": "true"}, "linux") == {
        "Check Rust formatting and lint", "Test focused runtime logic",
    }


@pytest.mark.parametrize("defect", [None, "clippy_failure", "build_failure", "application", "no_tests", "test_failure"])
def test_runtime_integration_step_builds_only_selected_targets_and_checks_discovery(tmp_path, defect):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "proxy/runtime").mkdir(parents=True)
    shutil.copyfile(ROOT / "scripts/select_ci_checks.py", tmp_path / "scripts/select_ci_checks.py")
    binary = tmp_path / "runtime_http"
    binary.write_text(f"#!{sys.executable}\nimport sys\nprint({'case: test' if defect != 'no_tests' else '0 tests'!r})\n")
    binary.chmod(0o755)
    artifact = {"reason": "compiler-artifact", "target": {"name": "runtime_http", "kind": ["test"]},
                "executable": str(binary)}
    rows = [artifact]
    if defect == "application":
        rows.append(artifact | {"target": {"name": "safeyolo", "kind": ["bin"]}})
    cargo = tmp_path / "scripts/cargo_with_space.sh"
    cargo.write_text(f"#!{sys.executable}\nimport json, os, sys\nfrom pathlib import Path\n"
                     "with Path(os.environ['CALLS']).open('a') as calls: calls.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                     f"if sys.argv[1] == 'clippy': sys.exit({22 if defect == 'clippy_failure' else 0})\n"
                     f"if '--no-run' in sys.argv:\n print({chr(10).join(json.dumps(row) for row in rows)!r})\n"
                     f" sys.exit({23 if defect == 'build_failure' else 0})\n"
                     f"sys.exit({24 if defect == 'test_failure' else 0})\n")
    cargo.chmod(0o755)
    commands = tmp_path / 'commands'
    commands.mkdir()
    compiler = commands / 'rustc'
    compiler.write_text('#!/bin/sh\nprintf "rustc fixture\\nhost: x86_64-unknown-linux-gnu\\n"\n')
    compiler.chmod(0o755)
    step = next(step for step in load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["focused-pr-runtime-tests"]["steps"]
                if step.get("name") == "Test focused runtime logic")
    calls = tmp_path / "calls.jsonl"
    result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", step["run"]], cwd=tmp_path,
                            env=dict(os.environ, RUST_SOURCE="false", RUNTIME_PRIVATE_TESTS="false",
                                     RUNTIME_INTEGRATION_TESTS="true", RUNTIME_TEST_TARGETS='["runtime_http"]',
                                     SAFEYOLO_BUILD_REVISION='a' * 40, GITHUB_ENV=str(tmp_path / 'github-env'),
                                     PATH=f"{commands}:{os.environ['PATH']}",
                                     CALLS=str(calls), RUNNER_TEMP=str(tmp_path), BASH_ENV=os.devnull),
                            capture_output=True, text=True)
    assert (result.returncode == 0) == (defect is None), result.stdout + result.stderr
    observed = [json.loads(line) for line in calls.read_text().splitlines()]
    assert len(observed) == (1 if defect == "clippy_failure" else 3 if defect in (None, "test_failure") else 2)
    for args in observed:
        assert args[args.index("-p") + 1] == "safeyolo-proxy-runtime"
        assert args[args.index("--test") + 1] == "runtime_http"
        assert not {"--bins", "--all-targets", "--workspace", "--lib"}.intersection(args)
    retained = defect in (None, 'no_tests', 'test_failure')
    archive_path = tmp_path / 'runtime-integration-inputs.tar.gz'
    assert archive_path.exists() == retained
    if retained:
        with tarfile.open(archive_path) as archive:
            assert archive.extractfile('bin/runtime_http').read() == binary.read_bytes()
            assert archive.getmember('bin/runtime_http').mode & 0o111
            assert archive.extractfile('runtime-integration-build.jsonl').read() == (tmp_path / 'runtime-integration-build.jsonl').read_bytes()
            assert archive.extractfile('SHA256SUMS').read().decode() == hashlib.sha256(binary.read_bytes()).hexdigest() + '  bin/runtime_http\n'
            details = archive.extractfile('build.txt').read().decode()
            assert 'Source: ' + 'a' * 40 in details
            assert 'Profile: release' in details and 'host: x86_64-unknown-linux-gnu' in details
            assert '--test runtime_http --no-run --message-format=json' in details
        assert (tmp_path / 'github-env').read_text() == 'SAFEYOLO_RUNTIME_INTEGRATION_INPUTS_READY=true\n'
    upload = next(step for step in load_workflow(ROOT / '.github/workflows/proxy-rust.yml')['jobs']['focused-pr-runtime-tests']['steps']
                  if step.get('name') == 'Retain the selected runtime test executables')
    assert upload['if'] == "always() && env.SAFEYOLO_RUNTIME_INTEGRATION_INPUTS_READY == 'true'"
    assert '${{ runner.temp }}/runtime-integration-inputs.tar.gz' in upload['with']['path']
    assert '${{ runner.temp }}/runtime-integration-tests.txt' in upload['with']['path']


@pytest.mark.parametrize("missing", [None, "policy::watch", "service_catalog_tests::policy_watch", "policy_adoption_tests"])
def test_private_runtime_step_selects_and_requires_policy_module_results(tmp_path, missing):
    step = next(step for step in load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["focused-pr-runtime-tests"]["steps"]
                if step.get("name") == "Test focused runtime logic")
    modules = [
        "agent_api::audit_tests", "agent_api::read_tests", "agent_api::agents_tests", "agent_api::declarations_tests",
        "agent_api::explain_tests", "agent_api::flow_details_tests", "agent_api::flows_tests", "agent_api::memory_tests",
        "agent_api::trace_tests", "tls::tests", "native_configuration_tests", "host_commands::boot_tests",
        "host_lifecycle::service_process::tests", "network_guard::trace_tests", "policy::watch",
        "service_catalog_tests::policy_watch", "policy_adoption_tests",
    ]
    witnesses = WORK_POLICY_WITNESSES
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    cargo = scripts / "cargo_with_space.sh"
    cargo.write_text(f"#!{sys.executable}\nimport json, sys\nfrom pathlib import Path\n"
                     "args = sys.argv[1:]\n"
                     "with Path('calls.jsonl').open('a') as f: f.write(json.dumps(args) + '\\n')\n"
                     "filters = args[args.index('--') + 1:]\n"
                     f"for module in {modules!r}:\n"
                     f" if module != {missing!r} and any(f in module + '::case' for f in filters):\n"
                     "  print(f'test {module}::case ... ok')\n"
                     f"for witness in {witnesses!r}:\n"
                     " if witness in filters: print(f'test {witness} ... ok')\n"
                     "print('test result: ok. 1 passed; 0 failed;')\n")
    cargo.chmod(0o755)
    result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", step["run"]], cwd=tmp_path,
                            env=dict(os.environ, RUST_SOURCE="false", COMPONENT_TESTS="false",
                                     RUNTIME_PRIVATE_TESTS="true", RUNTIME_INTEGRATION_TESTS="false",
                                     RUNNER_TEMP=str(tmp_path), BASH_ENV=os.devnull),
                            capture_output=True, text=True, timeout=10)
    assert (result.returncode == 0) == (missing is None), result.stdout + result.stderr
    calls = [json.loads(line) for line in (tmp_path / "calls.jsonl").read_text().splitlines()]
    packages = [args[args.index("-p") + 1] for args in calls]
    assert packages == ["safeyolo-proxy-runtime", "safeyolo-jobs-signals", "safeyolo-host-lifecycle", "safeyolo-coord-runtime", "safeyolo-http-proxy"]
    assert all("--lib" in args and "--test" not in args for args in calls)
    all_filters = {item for args in calls for item in args[args.index("--") + 1:]}
    assert {"policy::watch::", "service_catalog_tests::policy_watch::", "policy_adoption_tests::"} <= all_filters


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("select_checks", [run_native, run_general], ids=["native", "general"])
@pytest.mark.parametrize("defect", [None, "missing_witness", "extra_command", "job_condition"])
def test_policy_runtime_module_workflow_change_keeps_its_selected_consumer(history, event, select_checks, defect):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    current = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    before = copy.deepcopy(current)
    runtime = next(step for step in before["jobs"]["focused-pr-runtime-tests"]["steps"]
                   if step.get("name") == "Test focused runtime logic")
    http_policy_watch = (
        '  scripts/cargo_with_space.sh test --release --locked --config profile.release.package.safeyolo-proxy-runtime.opt-level=0 --config profile.release.package.safeyolo-jobs-signals.opt-level=0 --config profile.release.package.safeyolo-host-lifecycle.opt-level=0 --config profile.release.package.safeyolo-coord-runtime.opt-level=0 --manifest-path proxy/Cargo.toml \\\n'
        '    -p safeyolo-http-proxy --lib -- service_catalog_tests::policy_watch:: \\\n'
        '    --nocapture | tee -a "$RUNNER_TEMP/runtime-unit-tests.txt"\n'
    )
    assert runtime["run"].count(http_policy_watch) == 1
    runtime["run"] = (runtime["run"]
                      .replace(" policy::watch::", "")
                      .replace(" policy_adoption_tests::", "")
                      .replace(http_policy_watch, "")
                      .replace(" policy::watch service_catalog_tests::policy_watch policy_adoption_tests; do", "; do"))
    path.parent.mkdir(parents=True)
    path.write_text(yaml.dump(before, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow before policy module selection")
    base = git(root, "rev-parse", "HEAD")
    job = current["jobs"]["focused-pr-runtime-tests"]
    runtime = next(step for step in job["steps"] if step.get("name") == runtime["name"])
    if defect == "missing_witness":
        runtime["run"] = runtime["run"].replace(" service_catalog_tests::policy_watch policy_adoption_tests; do", " policy_adoption_tests; do")
    elif defect == "extra_command":
        runtime["run"] += "cargo build --workspace\n"
    elif defect == "job_condition":
        job["if"] += " || true"
    path.write_text(yaml.dump(current, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "select policy modules and require their results")
    selected = select_checks(root, base, event)
    if select_checks is run_native:
        if defect:
            assert all(selected[flag] == "true" for flag in select_ci_checks.FULL_NATIVE_CHECKS)
        else:
            assert selected == {"runtime_private_tests": "true"}
            changed = root / "proxy/src/http_support.rs"
            changed.parent.mkdir(parents=True)
            write_candidate(changed)
            git(root, "add", "proxy/src/http_support.rs")
            git(root, "commit", "-qm", "retain the source-selected runtime build")
            assert run_native(root, base, event) == {"runtime_private_tests": "true", "rust": "true"}
    else:
        assert selected[0] == dict.fromkeys(select_ci_checks.CHECKS, "false") | {
            "lint": "true", "native_input_tests": "true",
        }


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("select_checks", [run_native, run_general], ids=["native", "general"])
@pytest.mark.parametrize("defect", [None, "step_id", "upload_scope", "unknown_step"])
def test_runtime_artifact_workflow_change_is_classified_before_outputs(history, event, select_checks, defect):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    current = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    before = copy.deepcopy(current)
    job = before["jobs"]["focused-pr-runtime-tests"]
    upload_name = "Retain the selected runtime test executables"
    job["steps"] = [step for step in job["steps"] if step.get("name") != upload_name]
    runtime = next(step for step in job["steps"] if step.get("name") == "Test focused runtime logic")
    runtime.pop("id", None)
    path.parent.mkdir(parents=True)
    path.write_text(yaml.dump(before, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow before runtime artifact retention")
    base = git(root, "rev-parse", "HEAD")
    steps = current["jobs"]["focused-pr-runtime-tests"]["steps"]
    if defect == "step_id":
        next(step for step in steps if step.get("name") == runtime["name"])["id"] = "runtime_logic"
    elif defect == "upload_scope":
        next(step for step in steps if step.get("name") == upload_name)["with"]["path"] += "proxy/target\n"
    elif defect == "unknown_step":
        steps.append({"name": "Unclassified runtime build", "run": "cargo build --workspace"})
    path.write_text(yaml.dump(current, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "retain the selected runtime executables")
    if defect:
        with pytest.raises(subprocess.CalledProcessError) as failed:
            select_checks(root, base, event)
        assert "unclassified native workflow step addition" in failed.value.stderr
        output = root / ".git" / ("native-selection" if select_checks is run_native else "selection")
        assert not output.exists() or output.read_text() == ""
    else:
        selected = select_checks(root, base, event)
        if select_checks is run_native:
            assert all(selected[flag] == "true" for flag in select_ci_checks.FULL_NATIVE_CHECKS)
        else:
            assert selected[0] == dict.fromkeys(select_ci_checks.CHECKS, "false") | {
                "lint": "true", "native_input_tests": "true",
            }


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path", [
    "proxy/src/http_proxy/http/circuit_completion.rs",
    "proxy/src/http_proxy/http/response_progress.rs",
])
def test_http_response_progress_changes_select_proxy_library(history, event, path):
    root, base = history
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", path)
    git(root, "commit", "-qm", "change response progress source")
    selected = run_native(root, base, event)
    assert selected["rust"] == selected["proxy_dependency_tests"] == "true"
    assert "focused-pr" in native_producers(selected, event)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path,target,flag", [
    ("proxy/tests/admin_shield_source.json", "runtime_controls", "proxy_dependency_tests"),
    ("proxy/tests/circuit_nonfinite_source.json", "runtime_controls", "circuit_unit_tests"),
    ("proxy/tests/engine_stats_source.json", "runtime_controls", "proxy_dependency_tests"),
    ("proxy/tests/fixtures/docker/create-defaults.json", "runtime_services", "proxy_dependency_tests"),
])
def test_runtime_shared_data_selects_integration_and_library_consumers(history, event, path, target, flag):
    root, base = history
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    changed.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "shared integration and library test data")
    selected = run_native(root, base, event)
    assert selected == {"runtime_integration_tests": "true", "runtime_test_targets": json.dumps([target]),
                        "policy": "true", flag: "true"}
    assert native_producers(selected, event) == ["policy-control", "focused-pr"]


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("defect", [None, "command", "guard"])
def test_support_policy_proof_additions_keep_scope_and_refusals(history, event, defect):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    rust_job = workflow["jobs"]["focused-pr-rust-tests"]
    acct_job = workflow["jobs"]["focused-pr-accounting-build"]
    proofs = select_ci_checks.support_policy_proof_steps()
    assert all(step in rust_job["steps"] or step in acct_job["steps"] for step in proofs)
    rust_job["steps"] = [step for step in rust_job["steps"] if step not in proofs]
    acct_job["steps"] = [step for step in acct_job["steps"] if step not in proofs]
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow before support policy proof")
    base = git(root, "rev-parse", "HEAD")
    if defect == "command":
        proofs[0]["run"] += "\ncargo build --workspace\n"
    elif defect == "guard":
        proofs[0]["if"] = "true"
    rust_job["steps"].extend(proofs[:2])
    acct_job["steps"].extend(proofs[2:])
    path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    git(root, "add", ".")
    git(root, "commit", "-qm", "select support policy proof")
    if defect:
        with pytest.raises(subprocess.CalledProcessError):
            run_native(root, base, event)
        assert not (root / ".git/native-selection").exists()
    else:
        assert run_native(root, base, event) == {"rust": "true"}


def remove_scheduled_runtime_recipe(job):
    runtime = next(step for step in job["steps"]
                   if step.get("name") == "Test focused runtime logic")
    run = runtime["run"]
    additions = (
        '  if [ "$RUST_SOURCE" = true ] || [ "$RUNTIME_INTEGRATION_TESTS" = true ]; then\n'
        '    test -x "$SAFEYOLO_COORD_NATS_BINARY"\n  fi\n',
        '  # Private-only changes do not select the existing NATS producer.\n'
        '  if [ "$RUST_SOURCE" = true ] || [ "$RUNTIME_INTEGRATION_TESTS" = true ]; then\n'
        '    grep -Fq \'scheduled broker assertions reached: pending, rejected, active jobs and lifecycle\' "$RUNNER_TEMP/runtime-unit-tests.txt"\n'
        '  fi\n',
        ' \\\n    signals::responses::tests::startup_ \\\n    --nocapture',
        ' \\\n    host_lifecycle::scheduled:: \\\n    --nocapture',
        ' jobs::scheduled::tests',
    )
    for addition in additions:
        assert run.count(addition) == 1
        run = run.replace(addition, "")
    runtime["run"] = run
    return runtime


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("select_checks", [run_native, run_general], ids=["native", "general"])
@pytest.mark.parametrize("defect", [None, "missing_witness", "extra_command", "job_condition"])
def test_scheduled_runtime_recipe_keeps_its_consumer_and_unknown_fallback(history, event, select_checks, defect):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    current = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    before = copy.deepcopy(current)
    runtime = remove_scheduled_runtime_recipe(before["jobs"]["focused-pr-runtime-tests"])
    path.parent.mkdir(parents=True)
    path.write_text(yaml.dump(before, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow before scheduler selection")
    base = git(root, "rev-parse", "HEAD")
    job = current["jobs"]["focused-pr-runtime-tests"]
    runtime = next(step for step in job["steps"] if step.get("name") == runtime["name"])
    if defect == "missing_witness":
        runtime["run"] = runtime["run"].replace('    grep -Fq \'scheduled broker assertions reached: pending, rejected, active jobs and lifecycle\' "$RUNNER_TEMP/runtime-unit-tests.txt"\n', "")
    elif defect == "extra_command":
        runtime["run"] += "cargo build --workspace\n"
    elif defect == "job_condition":
        job["if"] += " || true"
    path.write_text(yaml.dump(current, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "select scheduler tests and scoped broker witness")
    selected = select_checks(root, base, event)
    if select_checks is run_native:
        if defect:
            assert all(selected[flag] == "true" for flag in select_ci_checks.FULL_NATIVE_CHECKS)
        else:
            assert selected == {"runtime_private_tests": "true"}
            changed = root / "proxy/src/http_support.rs"
            changed.parent.mkdir(parents=True)
            write_candidate(changed)
            git(root, "add", "proxy/src/http_support.rs")
            git(root, "commit", "-qm", "retain the source-selected runtime build")
            assert run_native(root, base, event) == {"runtime_private_tests": "true", "rust": "true"}
    else:
        assert selected[0] == dict.fromkeys(select_ci_checks.CHECKS, "false") | {
            "lint": "true", "native_input_tests": "true",
        }


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("select_checks", [run_native, run_general], ids=["native", "general"])
@pytest.mark.parametrize("combined", [False, True])
@pytest.mark.parametrize("defect", [None, "command", "guard", "job_environment"])
def test_scheduler_accounting_recipe_keeps_scoped_build_and_refusals(history, event, select_checks, defect, combined):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    current = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    before = copy.deepcopy(current)
    names = {"Count scheduler policy reads and compilations", "Retain scheduler policy accounting and executable"}
    job = before["jobs"]["focused-pr-accounting-build"]
    if combined:
        remove_scheduled_runtime_recipe(before["jobs"]["focused-pr-runtime-tests"])
    job["steps"] = [step for step in job["steps"] if step.get("name") not in names]
    builder = next(step for step in job["steps"] if step.get("name") == "Build proxy for gateway and approval accounting")
    hooks = ('accounting_hooks=()\n'
             'if [ "$SCHEDULER_ACCOUNTING" = true ]; then accounting_hooks+=(--scheduler); fi\n'
             'python3 tests/proxy_contracts/fixtures/policy_accounting/policy_accounting.py "$accounting_source" "${accounting_hooks[@]}"\n')
    assert builder["run"].count(hooks) == 1
    builder["run"] = builder["run"].replace(hooks,
        'python3 tests/proxy_contracts/fixtures/policy_accounting/policy_accounting.py "$accounting_source"\n')
    builder.pop("env")
    path.parent.mkdir(parents=True)
    path.write_text(yaml.dump(before, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "workflow before scheduler accounting")
    base = git(root, "rev-parse", "HEAD")
    job = current["jobs"]["focused-pr-accounting-build"]
    counter = next(step for step in job["steps"] if step.get("name") == "Count scheduler policy reads and compilations")
    if defect == "command":
        counter["run"] += "cargo build --workspace\n"
    elif defect == "guard":
        counter["if"] = "true"
    elif defect == "job_environment":
        job["env"]["OTHER_SETTING"] = "changed"
    path.write_text(yaml.dump(current, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "select scoped scheduler accounting")
    if defect in {"command", "guard"}:
        with pytest.raises(subprocess.CalledProcessError):
            select_checks(root, base, event)
    elif select_checks is run_native:
        selected = select_checks(root, base, event)
        if defect:
            assert all(selected[flag] == "true" for flag in select_ci_checks.FULL_NATIVE_CHECKS)
        else:
            assert selected == {"rust": "true", "runtime_private_tests": "true", "scheduler_accounting": "true"}
    else:
        assert select_checks(root, base, event)[0] == dict.fromkeys(select_ci_checks.CHECKS, "false") | {
            "lint": "true", "native_input_tests": "true",
        }


@pytest.mark.parametrize("path,accounting", [
    ("proxy/src/jobs/scheduled.rs", True),
    ("proxy/src/http_support.rs", False),
    ("proxy/component-tests/runtime/agent_api/agent_api_trace.rs", False),
])
def test_scheduler_accounting_selects_hooks_and_build_only_for_its_paths(history, path, accounting):
    root, _ = history
    base = git(root, "rev-parse", "HEAD")
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "change one native consumer")
    selected = run_native(root, base)
    assert (selected.get("scheduler_accounting") == "true") is accounting
    commands = root / "commands"
    commands.mkdir()
    calls = root / "calls.jsonl"
    stub = f"#!{sys.executable}\n" + '''import json, os, sys
from pathlib import Path
name = Path(sys.argv[0]).name
args = sys.argv[1:]
if name == "python3" and args == ["-"]:
    os.execv(sys.executable, [sys.executable, "-"])
with Path(os.environ["FIXTURE_CALLS"]).open("a") as output:
    output.write(json.dumps({"command": name, "args": args}) + "\\n")
if name == "git":
    if args[0] == "worktree":
        (Path(args[3]) / "proxy/src").mkdir(parents=True)
    else:
        print("fixture hook delta")
elif name == "python3":
    (Path(args[1]) / "proxy/src/policy_accounting.rs").write_text("fixture hooks")
elif name == "cargo_with_space.sh":
    target = Path(os.environ["GITHUB_WORKSPACE"]) / "proxy/target/release"
    target.mkdir(parents=True, exist_ok=True)
    binary = target / ("scheduler-tests" if args[0] == "test" else "safeyolo-proxy")
    binary.write_text("fixture executable")
    if args[0] == "test":
        coord_binary = target / "coord-scheduler-tests"
        coord_binary.write_text("fixture coord executable")
        for target_name, path in (("safeyolo_host_lifecycle", binary), ("safeyolo_coord_runtime", coord_binary)):
            print(json.dumps({"reason": "compiler-artifact", "target": {"name": target_name, "kind": ["lib"]},
                              "profile": {"test": True}, "executable": str(path)}))
elif name == "rustc":
    print("fixture compiler")
'''
    for name in ("git", "python3", "rustc", "uv"):
        command = commands / name
        command.write_text(stub)
        command.chmod(0o755)
    compiler = root / "scripts/cargo_with_space.sh"
    compiler.write_text(stub)
    compiler.chmod(0o755)
    temporary = root / "runner"
    temporary.mkdir()
    environment = dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}", BASH_ENV=os.devnull,
                       FIXTURE_CALLS=str(calls), GITHUB_WORKSPACE=str(root), RUNNER_TEMP=str(temporary),
                       SAFEYOLO_BUILD_REVISION="0" * 40,
                       SCHEDULER_ACCOUNTING=selected.get("scheduler_accounting", ""))
    steps = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["focused-pr-accounting-build"]["steps"]
    for name in ("Build proxy for gateway and approval accounting", "Count scheduler policy reads and compilations"):
        step = next(step for step in steps if step.get("name") == name)
        condition = re.sub(r"needs\.native-changes\.outputs\.(\w+)",
                           lambda match: repr(selected.get(match[1], "")), step["if"])
        if eval(condition.replace("&&", "and"), {"__builtins__": {}}, {}):
            subprocess.run(["bash", "-e", "-c", step["run"]], cwd=root, env=environment,
                           check=True, capture_output=True, text=True, timeout=30)
    observed = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    hooks = [row["args"] for row in observed if row["command"] == "python3"]
    builds = [row["args"] for row in observed if row["command"] == "cargo_with_space.sh"]
    if selected.get("rust") == "true":
        assert len(hooks) == 1
        assert ("--scheduler" in hooks[0]) is accounting
        assert [args[0] for args in builds] == (["build", "test"] if accounting else ["build"])
    else:
        assert not hooks and not builds
    if accounting:
        assert "--lib" in builds[1] and "--no-run" in builds[1]
        assert "profile.release.package.safeyolo-proxy-runtime.opt-level=0" in builds[1]
    print(json.dumps({"changed_path": path, "scheduler_accounting": accounting, "hooks": hooks, "builds": builds}))


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("selection,build_result,expected_lanes", [
    ({"rust": "true"}, "success", set(select_ci_checks.LINUX_VALIDATION_LANE_JOBS) | {"focused-pr"}),
    ({"rust": "true"}, "failure", {"focused-pr-build", "focused-pr-rust-tests", "focused-pr-runtime-tests", "focused-pr-component-tests", "focused-pr-accounting-build", "focused-pr"}),
    ({"guest": "true"}, "success", {"focused-pr-build", "focused-pr-cli-contracts", "focused-pr"}),
    ({"linux": "true"}, "skipped", {"focused-pr-cli-contracts", "focused-pr"}),
    ({"delegated_expiry_tests": "true"}, "skipped", {"focused-pr-runtime-tests", "focused-pr-component-tests", "focused-pr"}),
    ({"runtime_private_tests": "true"}, "skipped", {"focused-pr-runtime-tests", "focused-pr-component-tests", "focused-pr"}),
    ({"runtime_integration_tests": "true"}, "skipped", {"focused-pr-runtime-tests", "focused-pr-component-tests", "focused-pr"}),
    ({"component_tests": "true"}, "skipped", {"focused-pr-component-tests", "focused-pr"}),
    ({"rust": "true", "reuse_linux": "true"}, "skipped", set()),
])
def test_ubuntu_parallel_lanes_admit_only_required_work_and_gate_on_build(
    event, selection, build_result, expected_lanes,
):
    admitted = {
        job for job in native_producers(
            selection, event, include_linux_lanes=True, build_result=build_result,
        )
        if job in select_ci_checks.LINUX_VALIDATION_JOBS
    }
    assert admitted == expected_lanes
    assert not (set(select_ci_checks.LINUX_VALIDATION_JOBS) & set(
        native_producers(selection, event, cancelled=True, include_linux_lanes=True)
    ))
    if event == "pull_request":
        assert not (set(select_ci_checks.LINUX_VALIDATION_JOBS) & set(
            native_producers(selection, event, action="ready_for_review", include_linux_lanes=True)
        ))


@pytest.mark.parametrize("result", ["success", "failure", "cancelled", "skipped"])
def test_ubuntu_accounting_consumer_requires_its_own_successful_producer(result):
    admitted = native_producers(
        {"rust": "true"}, "pull_request", include_linux_lanes=True,
        build_result="success", accounting_build_result=result,
    )
    assert "focused-pr-accounting-build" in admitted
    assert "focused-pr" in admitted
    assert ("focused-pr-accounting" in admitted) == (result == "success")


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_ubuntu_lane_split_workflow_transition_selects_full_native_checks(history, event):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    current = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    before = copy.deepcopy(current)
    for lane in select_ci_checks.LINUX_VALIDATION_LANE_JOBS:
        before["jobs"].pop(lane)
    before["jobs"]["focused-pr"] = {
        "name": "Native platform validation (Ubuntu)",
        "needs": ["native-changes", "recheck-ubuntu"],
        "runs-on": "ubuntu-latest",
        "steps": [{"name": "Build Linux production inputs", "run": "true"}],
    }
    path.write_text(yaml.dump(before, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "monolithic ubuntu validation job")
    base = git(root, "rev-parse", "HEAD")
    path.write_text(yaml.dump(current, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "split ubuntu validation into parallel lanes and gate")
    selected = run_native(root, base, event)
    assert all(selected[flag] == "true" for flag in select_ci_checks.FULL_NATIVE_CHECKS)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("selection,expected_lanes", [
    ({"macos": "true", "rust": "true", "proxy_dependency_tests": "true"},
     set(select_ci_checks.MACOS_VALIDATION_LANE_JOBS) | {"macos-pr"}),
    ({"macos": "true", "rust": "true"}, {"macos-pr-build", "macos-pr"}),
    ({"macos": "true"}, {"macos-pr-build", "macos-pr"}),
    ({"macos": "true", "proxy_dependency_tests": "true", "reuse_macos": "true"}, set()),
])
def test_macos_parallel_lanes_admit_only_required_work(event, selection, expected_lanes):
    admitted = {
        job for job in native_producers(selection, event, include_macos_lanes=True)
        if job in select_ci_checks.MACOS_VALIDATION_JOBS
    }
    assert admitted == expected_lanes
    assert not (set(select_ci_checks.MACOS_VALIDATION_JOBS) & set(
        native_producers(selection, event, cancelled=True, include_macos_lanes=True)
    ))


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_macos_lane_split_workflow_transition_selects_full_native_checks(history, event):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    current = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    before = copy.deepcopy(current)
    for lane in select_ci_checks.MACOS_VALIDATION_LANE_JOBS:
        before["jobs"].pop(lane)
    before["jobs"]["macos-pr"] = {
        "name": "Relevant macOS platform checks",
        "needs": ["native-changes", "recheck-macos"],
        "runs-on": "macos-latest",
        "steps": [{"name": "Verify the native socket relay", "run": "true"}],
    }
    path.write_text(yaml.dump(before, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "monolithic macos validation job")
    base = git(root, "rev-parse", "HEAD")
    path.write_text(yaml.dump(current, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "split macos validation into parallel lanes and gate")
    selected = run_native(root, base, event)
    assert all(selected[flag] == "true" for flag in select_ci_checks.FULL_NATIVE_CHECKS)
    assert selected["proxy_dependency_tests"] == "true"


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_ubuntu_rust_test_sharding_workflow_transition_selects_full_native_checks(history, event):
    root, _ = history
    path = root / ".github/workflows/proxy-rust.yml"
    path.parent.mkdir(parents=True)
    current = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    before = copy.deepcopy(current)
    before["jobs"].pop("focused-pr-runtime-tests")
    before["jobs"].pop("focused-pr-component-tests")
    before["jobs"]["focused-pr-rust-tests"]["steps"] = [
        {"name": "Check Rust formatting and lint", "run": "true"},
        {"name": "Test focused runtime logic", "run": "true"},
    ]
    before["jobs"]["focused-pr"]["needs"] = [
        need for need in before["jobs"]["focused-pr"]["needs"]
        if need not in {"focused-pr-runtime-tests", "focused-pr-component-tests"}
    ]
    path.write_text(yaml.dump(before, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "six-lane ubuntu validation before rust test sharding")
    base = git(root, "rev-parse", "HEAD")
    path.write_text(yaml.dump(current, Dumper=WORKFLOW_DUMPER, sort_keys=False))
    git(root, "add", ".")
    git(root, "commit", "-qm", "shard ubuntu rust tests into proxy, runtime, and component lanes")
    selected = run_native(root, base, event)
    assert all(selected[flag] == "true" for flag in select_ci_checks.FULL_NATIVE_CHECKS)


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path,selected", [
    ("proxy/src/cli_commands/lib.rs", True),
    ("proxy/src/cli_commands/operator_commands/resources.rs", True),
    ("proxy/src/cli_commands/tests/resources_command.rs", True),
    ("proxy/src/operator_views.rs", True),
    ("proxy/src/host/lib.rs", True),
    ("proxy/src/host_doctor.rs", True),
    ("proxy/src/host/tests/doctor_api.rs", False),
    ("proxy/src/http_support.rs", False),
    ("proxy/component-tests/audit/durability.rs", False),
])
def test_cli_command_changes_select_their_component_without_unrelated_tests(history, event, path, selected):
    root, _ = history
    (root / "proxy/Cargo.lock").write_text((ROOT / "proxy/Cargo.lock").read_text())
    git(root, "add", ".")
    git(root, "commit", "-qm", "actual CLI dependency graph")
    base = git(root, "rev-parse", "HEAD")
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "affected command or unrelated input")
    native = run_native(root, base, event)
    assert (native.get("cli_commands_tests") == "true") is selected
    steps = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["focused-pr-component-tests"]["steps"]
    step = next(step for step in steps
                if step.get("name") == "Test the affected CLI commands component after a shared build")
    assert step["if"] == "needs.native-changes.outputs.cli_commands_tests == 'true'"
    assert step in select_ci_checks.focused_runtime_steps()
    assert steps.index(step) < next(index for index, value in enumerate(steps)
                                    if value.get("name") == "Check Rust formatting and lint")


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path,selected", [
    ("proxy/src/host/lib.rs", True),
    ("proxy/src/host/guest_acquire.rs", True),
    ("proxy/src/host/tests/doctor_api.rs", True),
    ("proxy/src/host_doctor.rs", True),
    ("proxy/src/host_doctor/recovery.rs", True),
    ("proxy/src/operator_views.rs", True),
    ("proxy/src/guest_acquisition/registry.rs", True),
    ("proxy/src/guest_acquisition/components.rs", True),
    ("proxy/src/http_support.rs", False),
    ("proxy/src/cli_commands/operator_commands.rs", False),
])
def test_host_changes_select_their_component_without_unrelated_rust_tests(history, event, path, selected):
    root, _ = history
    (root / "proxy/Cargo.lock").write_text((ROOT / "proxy/Cargo.lock").read_text())
    git(root, "add", ".")
    git(root, "commit", "-qm", "actual host dependency graph")
    base = git(root, "rev-parse", "HEAD")
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "affected host or unrelated input")
    native = run_native(root, base, event)
    assert (native.get("host_component_tests") == "true") is selected
    steps = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")["jobs"]["focused-pr-component-tests"]["steps"]
    step = next(step for step in steps if step.get("name") == "Test the affected host component after a shared build")
    assert step["if"] == "needs.native-changes.outputs.host_component_tests == 'true'"
    assert step in select_ci_checks.focused_runtime_steps()


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path", [
    "proxy/src/observations/observations.rs",
    "proxy/src/observations/packet_capture.rs",
])
def test_observations_production_changes_keep_runtime_and_component_consumers(history, event, path):
    root, _ = history
    (root / "proxy/Cargo.lock").write_text((ROOT / "proxy/Cargo.lock").read_text())
    git(root, "add", ".")
    git(root, "commit", "-qm", "actual observations dependency graph")
    base = git(root, "rev-parse", "HEAD")
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "changed observations implementation")
    selected = run_native(root, base, event)
    for flag in ("observations_tests", "runtime_private_tests", "cli_commands_tests", "host_component_tests"):
        assert selected[flag] == "true"
    step = next(step for step in select_ci_checks.focused_runtime_steps()
                if step.get("name") == "Test the affected observations component")
    assert "-p safeyolo-observations --no-deps --all-targets -- -D warnings" in step["run"]
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    steps = workflow["jobs"]["focused-pr-component-tests"]["steps"]
    names = [entry.get("name") for entry in steps]
    assert names.index(step["name"]) < names.index("Check Rust formatting and lint")


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_retained_observation_runtime_tests_do_not_select_the_leaf_crate(history, event):
    root, _ = history
    (root / "proxy/Cargo.lock").write_text((ROOT / "proxy/Cargo.lock").read_text())
    git(root, "add", ".")
    git(root, "commit", "-qm", "actual observations dependency graph")
    base = git(root, "rev-parse", "HEAD")
    path = root / "proxy/src/observations/tests.rs"
    path.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(path)
    git(root, "add", ".")
    git(root, "commit", "-qm", "changed runtime-owned observation tests")
    assert run_native(root, base, event) == {
        "runtime_integration_tests": "true",
        "runtime_test_targets": json.dumps(["runtime_proxy"]),
    }


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path", [
    "proxy/src/traffic_view/lib.rs", "proxy/src/traffic_view/export.rs",
    "proxy/src/traffic_view/message.rs",
])
def test_traffic_view_production_changes_keep_runtime_and_component_consumers(history, event, path):
    root, _ = history
    (root / "proxy/Cargo.lock").write_text((ROOT / "proxy/Cargo.lock").read_text())
    git(root, "add", ".")
    git(root, "commit", "-qm", "actual traffic view dependency graph")
    base = git(root, "rev-parse", "HEAD")
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "changed traffic view implementation")
    selected = run_native(root, base, event)
    for flag in ("traffic_view_tests", "runtime_private_tests", "cli_commands_tests", "host_component_tests"):
        assert selected[flag] == "true"


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_retained_traffic_view_runtime_tests_do_not_select_the_leaf_crate(history, event):
    root, base = history
    path = root / "proxy/src/traffic_view_runtime_tests.rs"
    path.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(path)
    git(root, "add", ".")
    git(root, "commit", "-qm", "changed runtime-owned traffic view tests")
    assert run_native(root, base, event) == {
        "runtime_integration_tests": "true",
        "runtime_test_targets": json.dumps(["runtime_proxy"]),
    }


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize(("path", "flag", "package", "step_name"), [
    ("proxy/src/credentials/store.rs", "credentials_tests", "safeyolo-credentials", "Test the affected credentials component"),
    ("proxy/src/tls_identity/server.rs", "tls_identity_tests", "safeyolo-tls-identity", "Test the affected TLS identity component"),
    ("proxy/src/host_platform/paths.rs", "host_platform_tests", "safeyolo-host-platform", "Test the affected host platform component"),
])
def test_new_leaf_crate_production_changes_keep_runtime_and_component_consumers(history, event, path, flag, package, step_name):
    root, _ = history
    (root / "proxy/Cargo.lock").write_text((ROOT / "proxy/Cargo.lock").read_text())
    git(root, "add", ".")
    git(root, "commit", "-qm", f"actual {package} dependency graph")
    base = git(root, "rev-parse", "HEAD")
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", f"changed {package} implementation")
    selected = run_native(root, base, event)
    for required in (flag, "runtime_private_tests", "cli_commands_tests", "host_component_tests"):
        assert selected[required] == "true"
    step = next(step for step in select_ci_checks.focused_runtime_steps() if step.get("name") == step_name)
    assert f"-p {package} --no-deps --all-targets -- -D warnings" in step["run"]
    workflow = load_workflow(ROOT / ".github/workflows/proxy-rust.yml")
    names = [entry.get("name") for entry in workflow["jobs"]["focused-pr-component-tests"]["steps"]]
    assert names.index(step["name"]) < names.index("Check Rust formatting and lint")


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path", [
    "proxy/src/tls_identity/tests.rs",
    "proxy/src/tls_identity/server/tests.rs",
])
def test_retained_tls_identity_runtime_tests_do_not_select_the_leaf_crate(history, event, path):
    root, _ = history
    (root / "proxy/Cargo.lock").write_text((ROOT / "proxy/Cargo.lock").read_text())
    git(root, "add", ".")
    git(root, "commit", "-qm", "actual tls_identity dependency graph")
    base = git(root, "rev-parse", "HEAD")
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "changed runtime-owned tls_identity tests")
    assert run_native(root, base, event) == {
        "runtime_integration_tests": "true",
        "runtime_test_targets": json.dumps(["runtime_proxy"]),
    }


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_observations_metrics_private_tests_only_select_observations_component(history, event):
    root, _ = history
    (root / "proxy/Cargo.lock").write_text((ROOT / "proxy/Cargo.lock").read_text())
    git(root, "add", ".")
    git(root, "commit", "-qm", "actual observations dependency graph")
    base = git(root, "rev-parse", "HEAD")
    changed = root / "proxy/src/observations/metrics/tests.rs"
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "changed observations metrics private tests")
    assert run_native(root, base, event) == {"observations_tests": "true", "component_tests": "true"}


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_moved_guest_commands_keeps_guest_and_host_platform_selection(history, event):
    root, _ = history
    (root / "proxy/Cargo.lock").write_text((ROOT / "proxy/Cargo.lock").read_text())
    git(root, "add", ".")
    git(root, "commit", "-qm", "actual host_platform dependency graph")
    base = git(root, "rev-parse", "HEAD")
    changed = root / "proxy/src/host_platform/guest_commands.rs"
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "changed moved guest_commands implementation")
    selected = run_native(root, base, event)
    for required in ("guest", "host_platform_tests", "runtime_private_tests", "rust"):
        assert selected[required] == "true"


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_moved_policy_contracts_runs_policy_unit_and_runtime_contract_suites(history, event):
    root, _ = history
    (root / "proxy/Cargo.lock").write_text((ROOT / "proxy/Cargo.lock").read_text())
    git(root, "add", ".")
    git(root, "commit", "-qm", "actual policy dependency graph")
    base = git(root, "rev-parse", "HEAD")
    changed = root / "proxy/src/policy/contracts.rs"
    changed.parent.mkdir(parents=True, exist_ok=True)
    write_candidate(changed)
    git(root, "add", ".")
    git(root, "commit", "-qm", "changed moved policy contracts implementation")
    selected = run_native(root, base, event)
    for required in ("policy_unit_tests", "rust", "runtime_private_tests", "component_tests"):
        assert selected[required] == "true"


