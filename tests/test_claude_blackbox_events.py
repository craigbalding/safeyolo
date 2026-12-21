"""Exercise the emitted event, literal SSH payload and report return offline."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import textwrap
import zipfile
from pathlib import Path

import pytest

from scripts import claude_blackbox_events as events
from scripts import select_ci_checks
from tests import test_trusted_claude_blackbox as caller_tests

SOURCE = "a" * 40
ROOT = Path(__file__).resolve().parents[1]
invocation = caller_tests.invocation


@pytest.fixture
def transport(invocation, tmp_path, monkeypatch):
    args, controller = invocation
    shutil.copy2(ROOT / "scripts/run_claude_blackbox.py", controller / "scripts/run_claude_blackbox.py")
    for path in (controller / "scripts/select_blackbox_artifacts.py", controller / "tests/blackbox/retained_inputs.py"):
        path.write_text(path.read_text().replace("'d'*40", "__import__('subprocess').check_output(['git','rev-parse','HEAD'], text=True).strip()"))
    (controller / ".gitignore").write_text("__pycache__/\nevents\nprepared/\n")
    for command in (["git", "init", "-q"], ["git", "add", "."],
                    ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "fixture"]):
        subprocess.run(command, cwd=controller, check=True, capture_output=True)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=controller, text=True).strip()
    jobs = tmp_path / "jobs"
    jobs.mkdir()
    (jobs / "ssh_exec.sh").write_text(textwrap.dedent('''\
        set -eu
        test "$1" = owned-host
        test "$3" = 7200
        set +e
        printf '%s' "$2" | base64 -d | bash > "$HARNESS_PRIVATE" 2>&1
        status=$?
        set -e
        if [ "${LOST_RECEIPT:-0}" = 1 ]; then exit 19; fi
        printf 'HARNESS_JSON:{"exit_code":%s,"timed_out":%s}\\n' "${HARNESS_EXIT_OVERRIDE:-$status}" "${HARNESS_TIMEOUT:-false}"
        exit "${WRAPPER_EXIT:-0}"
    '''))
    fetch_python = textwrap.dedent('''\
        import base64, hashlib, json, os, pathlib, sys
        path = pathlib.Path(sys.argv[1])
        if os.environ.get('FETCH_FAULT') == 'missing':
            sys.exit(1)
        data = path.read_bytes()
        receipt = {'content_b64': base64.b64encode(data).decode(),
                   'sha256': hashlib.sha256(data).hexdigest(), 'truncated': False}
        fault = os.environ.get('FETCH_FAULT')
        if fault == 'truncated': receipt['truncated'] = True
        if fault == 'hash': receipt['sha256'] = '0'*64
        if fault == 'base64': receipt['content_b64'] = '!!!'
        print('HARNESS_JSON:' + json.dumps(receipt))
    ''')
    (jobs / "ssh_fetch.sh").write_text(f"set -eu\n{sys.executable} - \"$2\" <<'PY'\n{fetch_python}PY\n")
    binding = tmp_path / "private binding; literal.sh"
    binding.write_text(f"export CLAUDE_PROVISION={shlex.quote(str(args.provision))}\nexport CLAUDE_CREDENTIAL=host-access-only\n")
    config = {"controller": str(controller), "controller_revision": revision,
              "binding": str(binding), "jobs": str(jobs), "host": "owned-host",
              "remote_attempts": str(tmp_path / "remote attempts; literal"), "attempts": str(tmp_path / "attempts")}
    Path(config["attempts"]).mkdir()
    monkeypatch.setenv("HARNESS_PRIVATE", str(tmp_path / "harness-private.log"))
    request = {"trigger": "nightly", "ref": "refs/heads/master", "event_run": 42,
               "event_attempt": 1, "source_revision": None, "host_run": None, "guest_index": None}
    return config, request, controller


@pytest.mark.parametrize("code", [0, 17])
@pytest.mark.parametrize("trigger", ["nightly", "manual", "merge"])
def test_composed_payload_runs_real_caller_and_returns_original_report(transport, monkeypatch, code, trigger):
    config, request, controller = transport
    request["trigger"] = trigger
    if trigger == "merge":
        request.update(source_revision=SOURCE, host_run=123)
    monkeypatch.setenv("FAIL_SMOKE", str(code))
    attempt = Path(config["attempts"]) / "42-1"
    attempt.mkdir()
    result = events.execute(config, request, attempt)
    assert result["exit"] == code, result
    assert result["guest_exit"] == code and result["timed_out"] is False
    remote = Path(result["remote_output"]) / "result.json"
    assert (attempt / "result.json").read_bytes() == remote.read_bytes()
    report = json.loads(remote.read_bytes())
    assert report["exit"] == code
    assert report["controller_revision"] == config["controller_revision"] != SOURCE
    assert report["selection"]["host"]["source_revision"] == SOURCE
    assert "PRIVATE" not in json.dumps(result) + remote.read_text()
    assert "PRIVATE" in (remote.parent / "private.log").read_text()
    rows = [json.loads(line) for line in (controller / "events").read_text().splitlines()]
    assert [row["stage"] for row in rows] == ["selection", "readiness", "binding", "smoke"]
    if trigger == "merge":
        assert rows[0]["args"][-2:] == ["--host-run", "123"]


@pytest.mark.parametrize("fault", ["missing", "truncated", "hash", "base64"])
@pytest.mark.parametrize("code", [0, 17])
def test_report_transport_failures_cannot_pass_or_replace_guest_failure(transport, monkeypatch, fault, code):
    config, request, _ = transport
    monkeypatch.setenv("FETCH_FAULT", fault)
    monkeypatch.setenv("FAIL_SMOKE", str(code))
    attempt = Path(config["attempts"]) / "42-1"
    attempt.mkdir()
    result = events.execute(config, request, attempt)
    assert result["guest_exit"] == code and result["exit"] == (code or 2)
    assert result["report_failure"]
    assert not (attempt / "result.json").exists()


@pytest.mark.parametrize(("variable", "value", "expected"), [
    ("HARNESS_TIMEOUT", "true", 124), ("LOST_RECEIPT", "1", 2), ("WRAPPER_EXIT", "19", 19),
])
def test_timeout_and_uncertain_wrapper_results_retain_completed_report(transport, monkeypatch, variable, value, expected):
    config, request, _ = transport
    monkeypatch.setenv(variable, value)
    attempt = Path(config["attempts"]) / "42-1"
    attempt.mkdir()
    result = events.execute(config, request, attempt)
    assert result["exit"] == expected
    assert json.loads((attempt / "result.json").read_bytes())["exit"] == 0


def test_timeout_without_known_guest_exit_stays_a_timeout(transport, monkeypatch):
    config, request, _ = transport
    monkeypatch.setenv("HARNESS_TIMEOUT", "true")
    monkeypatch.setenv("HARNESS_EXIT_OVERRIDE", "null")
    attempt = Path(config["attempts"]) / "42-1"
    attempt.mkdir()
    result = events.execute(config, request, attempt)
    assert result["exit"] == 124 and result["timed_out"] is True
    assert result["guest_exit"] is None and (attempt / "result.json").is_file()


def test_wrong_deployed_controller_cannot_start_caller_or_provisioning(transport):
    config, request, controller = transport
    config["controller_revision"] = "b" * 40
    attempt = Path(config["attempts"]) / "42-1"
    attempt.mkdir()
    result = events.execute(config, request, attempt)
    assert result["exit"] == result["guest_exit"] == 1
    assert result["report_failure"] and not (controller / "events").exists()


class FakeGitHub:
    def __init__(self, request=None):
        self.posts = []
        self.head = SOURCE
        self.runs = []
        self.ready = False
        self.push = {"path": events.HOST_WORKFLOW, "event": "push", "head_branch": "master",
                     "head_sha": SOURCE, "head_repository": {"full_name": events.REPOSITORY},
                     "status": "completed", "conclusion": "success"}
        self.artifact = {"id": 99, "name": "claude-event-1", "expired": False}
        self.request = request
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("claude-event.json", json.dumps(request))
        self.data = stream.getvalue()
        self.artifact["digest"] = "sha256:" + hashlib.sha256(self.data).hexdigest()

    def api(self, endpoint, payload=None, *, raw=False):
        if payload is not None:
            self.posts.append((endpoint, payload))
            self.runs = [{"id": 123, "run_attempt": 1, "path": events.HOST_WORKFLOW,
                          "event": "workflow_dispatch", "head_branch": "master", "head_sha": SOURCE,
                          "status": "completed"}]
            self.ready = True
            return None
        if endpoint.startswith("commits/"):
            return {"sha": self.head}
        if endpoint == "actions/artifacts/99/zip":
            assert raw
            return self.data
        if endpoint == "actions/runs/15":
            return self.push
        raise AssertionError(endpoint)

    def pages(self, endpoint, field):
        if field == "workflow_runs":
            assert "head_sha=" + SOURCE in endpoint
            return self.runs
        if endpoint == "actions/runs/42/artifacts":
            return [self.artifact]
        if field == "jobs":
            return [{"name": "guest-inputs (amd64) / build", "status": "completed", "conclusion": "success"}]
        if field == "artifacts":
            return [{"name": events.HOST_ARTIFACT, "expired": not self.ready}]
        raise AssertionError(endpoint)


def trusted_run():
    return {"id": 42, "run_attempt": 1, "path": events.EVENT_WORKFLOW, "head_branch": "master",
            "event": "workflow_run", "repository": {"full_name": events.REPOSITORY}}


def merge_request():
    return {"trigger": "merge", "ref": "refs/heads/master", "event_run": 42, "event_attempt": 1,
            "source_revision": SOURCE, "push_run": 15, "host_run": None, "guest_index": None}


@pytest.mark.parametrize(("location", "field", "value"), [
    ("run", "head_branch", "feature"), ("run", "event", "pull_request"),
    ("run", "path", ".github/workflows/other.yml"), ("request", "ref", "refs/heads/feature"),
    ("request", "source_revision", "b" * 40), ("request", "event_run", 41),
    ("push", "event", "pull_request"), ("push", "path", ".github/workflows/ci.yml"),
    ("push", "head_sha", "b" * 40), ("push", "conclusion", "failure"),
])
def test_wrong_branch_source_or_producer_is_rejected_before_any_ssh(transport, monkeypatch, location, field, value):
    config, _, _ = transport
    request = merge_request()
    run = trusted_run()
    if location == "request":
        request[field] = value
    github = FakeGitHub(request)
    if location == "run":
        run[field] = value
    if location == "push":
        github.push[field] = value
    monkeypatch.setattr(events, "execute", lambda *_: pytest.fail("rejected event reached SSH"))
    result = events.consume(config, github, run, "master")
    assert result["exit"] == 2 and result["stage"] == "event-admission"
    assert not github.posts


def test_merge_dispatches_existing_exact_packages_path_once_and_binds_result(transport, monkeypatch):
    config, _, _ = transport
    github = FakeGitHub(merge_request())
    monkeypatch.setattr(events.time, "sleep", lambda _: None)
    seen = []
    monkeypatch.setattr(events, "execute", lambda _config, request, _attempt: seen.append(copy.deepcopy(request)) or {"exit": 0})
    result = events.consume(config, github, trusted_run(), "master")
    assert result["exit"] == 0
    assert github.posts == [("actions/workflows/proxy-rust.yml/dispatches", {
        "ref": "master", "inputs": {"packages_only": "true", "source_revision": SOURCE, "package_architecture": "amd64"}})]
    assert seen[0]["host_run"] == 123 and seen[0]["source_revision"] == SOURCE
    assert events.consume(config, github, trusted_run(), "master") is None
    assert len(seen) == len(github.posts) == 1


def test_missing_exact_artifact_for_old_head_fails_without_dispatch_or_ssh(transport, monkeypatch):
    config, _, _ = transport
    github = FakeGitHub(merge_request())
    github.head = "b" * 40
    monkeypatch.setattr(events, "execute", lambda *_: pytest.fail("missing artifact reached SSH"))
    result = events.consume(config, github, trusted_run(), "master")
    assert result["exit"] == 2 and result["stage"] == "exact-production"
    assert not github.posts


@pytest.mark.parametrize(("field", "value"), [
    ("path", ".github/workflows/ci.yml"), ("event", "push"),
    ("head_branch", "feature"), ("head_sha", "b" * 40),
])
def test_wrong_production_identity_cannot_supply_merge_input(transport, monkeypatch, field, value):
    config, _, _ = transport
    github = FakeGitHub(merge_request())
    github.runs = [{"id": 123, "run_attempt": 1, "path": events.HOST_WORKFLOW,
                    "event": "schedule", "head_branch": "master", "head_sha": SOURCE,
                    "status": "completed", field: value}]
    github.ready = True
    github.head = "b" * 40
    monkeypatch.setattr(events, "execute", lambda *_: pytest.fail("wrong production reached SSH"))
    result = events.consume(config, github, trusted_run(), "master")
    assert result["exit"] == 2 and result["stage"] == "exact-production"
    assert not github.posts


def test_ready_exact_production_is_reused_without_dispatch(transport, monkeypatch):
    config, _, _ = transport
    github = FakeGitHub(merge_request())
    github.runs = [{"id": 123, "run_attempt": 1, "path": events.HOST_WORKFLOW,
                    "event": "schedule", "head_branch": "master", "head_sha": SOURCE,
                    "status": "completed"}]
    github.ready = True
    attempt = Path(config["attempts"]) / "42-1"
    attempt.mkdir()
    assert events.production_run(github, "master", SOURCE, attempt, 0) == 123
    assert not github.posts


def test_cli_returns_completed_failing_report_without_private_logs(transport, monkeypatch, capsys):
    config, _, _ = transport
    config["enabled_since"] = "2026-11-04T00:00:00Z"
    request = merge_request()
    request.update(trigger="manual", source_revision=None, push_run=None)
    github = FakeGitHub(request)
    run = trusted_run()
    run["event"] = "workflow_dispatch"
    original = github.api

    def api(endpoint, *args, **kwargs):
        if endpoint == "":
            return {"default_branch": "master"}
        if endpoint == "actions/runs/42":
            return run
        return original(endpoint, *args, **kwargs)

    monkeypatch.setattr(github, "api", api)
    monkeypatch.setattr(events, "GitHub", lambda _log: github)
    monkeypatch.setenv("FAIL_SMOKE", "17")
    path = Path(config["attempts"]).parent / "config.json"
    path.write_text(json.dumps(config))
    monkeypatch.setattr(sys, "argv", ["events", "--config", str(path), "--event-run", "42"])
    try:
        mask = os.umask(0o022)
        assert events.main() == 17
    finally:
        os.umask(mask)
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2 and lines[0].startswith("CLAUDE_RESULT:")
    assert json.loads(lines[0].removeprefix("CLAUDE_RESULT:"))["exit"] == 17
    assert json.loads(lines[1].removeprefix("CLAUDE_TRANSPORT:"))["guest_exit"] == 17
    assert "PRIVATE" not in "".join(lines)
    attempt = Path(config["attempts"]) / "42-1"
    assert attempt.stat().st_mode & 0o777 == 0o700
    for name in ("transport.json", "result.json", "ssh_exec-private.log", "ssh_fetch-private.log"):
        assert (attempt / name).stat().st_mode & 0o777 == 0o600


def test_unknown_dispatch_is_not_submitted_again(transport, monkeypatch):
    config, _, _ = transport
    github = FakeGitHub(merge_request())
    original = github.api

    def lose_response(endpoint, payload=None, **kwargs):
        value = original(endpoint, payload, **kwargs)
        if payload is not None:
            raise subprocess.TimeoutExpired("gh", 180)
        return value

    monkeypatch.setattr(github, "api", lose_response)
    assert events.consume(config, github, trusted_run(), "master")["exit"] == 2
    assert events.consume(config, github, trusted_run(), "master") is None
    assert len(github.posts) == 1


def test_skipped_merge_notification_does_not_become_a_claude_attempt(transport, monkeypatch):
    config, _, _ = transport
    github = FakeGitHub()
    monkeypatch.setattr(github, "pages", lambda *_: [{"name": "Record trusted Claude invocation", "conclusion": "skipped"}])
    assert events.consume(config, github, trusted_run(), "master") is None
    assert not list(Path(config["attempts"]).iterdir())


@pytest.mark.parametrize("kind", ["schedule", "workflow_dispatch", "workflow_run"])
def test_literal_workflow_event_emission(tmp_path, kind):
    workflow = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/blackbox.yml").read_text())
    job = workflow["jobs"]["claude-event"]
    script = job["steps"][0]["run"]
    payload = tmp_path / "event.json"
    payload.write_text(json.dumps({"workflow_run": {"id": 15, "head_sha": SOURCE}}))
    environment = dict(os.environ, GITHUB_EVENT_PATH=str(payload), GITHUB_EVENT_NAME=kind,
                       GITHUB_REF="refs/heads/master", GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1",
                       HOST_RUN="123" if kind == "workflow_dispatch" else "", GUEST_INDEX="")
    subprocess.run(["bash", "-eu", "-c", script], cwd=tmp_path, env=environment, check=True)
    request = json.loads((tmp_path / "claude-event.json").read_text())
    assert request["trigger"] == {"schedule": "nightly", "workflow_dispatch": "manual", "workflow_run": "merge"}[kind]
    assert request["source_revision"] == (SOURCE if kind == "workflow_run" else None)
    assert request["host_run"] == ("123" if kind == "workflow_dispatch" else None)
    assert workflow["jobs"]["systrap"]["if"] == "github.event_name != 'workflow_run'"
    assert workflow["jobs"]["macos-package"]["if"] == "github.event_name != 'workflow_run'"
    assert "pull_request" not in workflow[True]


@pytest.mark.parametrize(("paths", "publication_only", "policy_only"), [
    (["website/index.html"], True, False),
    (["site/_sources/dispatch/2026-12-11.json", "site/dispatch/2026-12-11.md"], True, False),
    (["proxy/src/policy/budgets.rs"], False, True),
    (["proxy/src/policy/matching.rs"], False, True),
    (["proxy/src/circuits/lib.rs", "proxy/src/policy/budgets.rs"], False, True),
    (["website/index.html", "proxy/src/policy/budgets.rs"], False, False),
    ([".github/workflows/blackbox.yml", "proxy/src/policy/budgets.rs"], False, False),
    (["proxy/coord/Cargo.toml", "proxy/src/policy/budgets.rs"], False, False),
    (["proxy/examples/verify_guest_oci.rs"], False, False),
    (["proxy/examples/verify_guest_oci.rs", "proxy/src/policy/budgets.rs"], False, False),
    (["proxy/examples/verify_guest_oci.rs", "unclassified.py"], None, None),
    (["proxy/src/host_execution/gateway/tests.rs"], False, False),
    (["proxy/src/host_execution/gateway/task_action_tests.rs"], False, False),
    (["proxy/src/host_execution/gateway/tests.rs", "proxy/src/host_execution/gateway/task_action_tests.rs"], False, False),
    (["proxy/src/host_execution/gateway/tests.rs", "tests/proxy_contracts/test_native_host_journeys.py"], False, False),
    (["proxy/src/host_execution/gateway/task_action_tests.rs", "tests/proxy_contracts/test_native_desktop_approvals.py"], False, False),
    (["tests/proxy_contracts/test_native_desktop_approvals.py"], False, False),
    (["tests/proxy_contracts/test_native_host_journeys.py"], False, False),
    (["tests/proxy_contracts/test_native_help.py"], False, False),
    (["tests/proxy_contracts/test_native_human_cli.py"], False, False),
    (["tests/proxy_contracts/test_native_host_cli.py"], False, False),
    (["tests/proxy_contracts/test_native_desktop_approvals.py", "tests/proxy_contracts/test_native_help.py"], False, False),
    (["tests/proxy_contracts/test_native_host_journeys.py", "docs/DEVELOPERS.md"], False, False),
    (["proxy/src/host_execution/gateway/tests.rs", "proxy/src/host_execution/gateway.rs"], False, False),
    (["proxy/src/host_execution/gateway/task_action_tests.rs", "unclassified.py"], None, None),
    ([".github/workflows/native-validation-recheck.yml"], False, False),
    ([".github/workflows/native-validation-recheck.yml", "docs/host-operations.md"], False, False),
    ([".github/workflows/native-validation-recheck.yml", "website/index.html"], False, False),
    ([".github/workflows/native-validation-recheck.yml", "unclassified.py"], None, None),
    (["website/index.html", "unclassified.py"], None, None),
])
def test_native_merge_smoke_scope_uses_complete_git_diff(tmp_path, paths, publication_only, policy_only):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-q")
    git("config", "user.name", "CI fixture")
    git("config", "user.email", "fixture@example.invalid")
    (tmp_path / "proxy").mkdir()
    shutil.copyfile(ROOT / "proxy/Cargo.lock", tmp_path / "proxy/Cargo.lock")
    git("add", ".")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    for path in paths:
        changed = tmp_path / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        changed.write_text("Candidate.\n")
    git("add", ".")
    git("commit", "-qm", "candidate")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for name in ("select_ci_checks.py", "select_codeql_checks.py", "select_native_checks.sh"):
        shutil.copyfile(ROOT / "scripts" / name, scripts / name)
    workflow = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/proxy-rust.yml").read_text())
    steps = workflow["jobs"]["native-changes"]["steps"]
    scope = next(step for step in steps if step.get("id") == "merge-smoke-scope")
    marker = next(step for step in steps if step.get("name") == "Static publication needs no native smoke")
    assert scope["if"] == "github.event_name == 'push'"
    assert marker["if"] == "steps.merge-smoke-scope.outputs.analyze == 'false'"
    output = tmp_path / ".git/scope-output"
    result = subprocess.run(["bash", "-e", "-c", scope["run"]], cwd=tmp_path,
                            env=os.environ | {"BASE": base, "GITHUB_OUTPUT": str(output)},
                            capture_output=True, text=True, timeout=30)
    if publication_only is None:
        assert result.returncode == 1 and "unclassified" in result.stderr
        assert not output.exists()
        return
    assert result.returncode == 0, result.stderr
    assert output.read_text() == ("analyze=false\n" if publication_only else "analyze=true\n")
    policy_marker = next(step for step in steps if step.get("name") == "Focused policy needs no installed merge smoke")
    assert policy_marker["if"] == "steps.changes.outputs.policy_only_merge == 'true'"
    native = next(step for step in steps if step.get("id") == "changes")
    output.unlink()
    result = subprocess.run(["bash", "-e", "-c", native["run"]], cwd=tmp_path,
                            env=os.environ | {"BASE": base, "EVENT": "push", "RUNNER_TEMP": str(tmp_path),
                                              "GITHUB_OUTPUT": str(output)},
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    flags = output.read_text().splitlines() if output.exists() else []
    assert ("policy_only_merge=true" in flags) == policy_only
    matching_marker = next(step for step in steps if step.get("name") == "Matching policy requires native boundary proof")
    assert matching_marker["if"] == "steps.changes.outputs.policy_only_merge == 'true' && steps.changes.outputs.policy_matching_tests == 'true'"
    recheck_marker = next(step for step in steps if step.get("name") ==
                          "Queued validation workflow changes need no installed merge smoke")
    assert recheck_marker["if"] == "steps.changes.outputs.recheck_only_merge == 'true'"
    assert ("recheck_only_merge=true" in flags) == (paths == [".github/workflows/native-validation-recheck.yml"])
    assert ("guest_verifier_only_merge=true" in flags) == (paths == ["proxy/examples/verify_guest_oci.rs"])
    gateway_paths = {"proxy/src/host_execution/gateway/tests.rs", "proxy/src/host_execution/gateway/task_action_tests.rs"}
    process_paths = {f"tests/proxy_contracts/test_native_{name}.py"
                     for name in ("human_cli", "help", "host_cli", "host_journeys", "desktop_approvals")}
    changed = set(paths)
    assert ("gateway_tests=true" in flags) == bool(changed & gateway_paths)
    assert ("gateway_tests_only_merge=true" in flags) == (changed <= gateway_paths)
    if changed & gateway_paths and not changed <= gateway_paths | process_paths:
        assert "rust=true" in flags
    process_only = changed <= process_paths
    assert ("process_only_merge=linux" in flags) == (changed == {"tests/proxy_contracts/test_native_desktop_approvals.py"})
    assert ("process_only_merge=linux-macos" in flags) == (process_only and changed != {"tests/proxy_contracts/test_native_desktop_approvals.py"})
    markers = {step["name"]: step["if"] for step in steps if "if" in step}
    assert markers["Gateway fixture changes need no installed merge smoke"] == "steps.changes.outputs.gateway_tests_only_merge == 'true'"
    assert markers["Linux process tests need no installed merge smoke"] == "steps.changes.outputs.process_only_merge == 'linux'"
    assert markers["Linux and macOS process tests need no installed merge smoke"] == "steps.changes.outputs.process_only_merge == 'linux-macos'"


@pytest.mark.parametrize(("selector", "marker", "consumer", "checks", "expected"), [
    ("success", "static", None, [], "true"),
    ("success", "recheck", None, [], "true"),
    ("failure", "recheck", None, [], "false"),
    ("success", "skipped", None, [], "false"),
    ("success", None, None, [], "false"),
    ("failure", "static", None, [], "false"),
    (None, None, None, [], "false"),
    ("success", "policy", None, [], "false"),
    ("success", "policy", "failure", ["success", "skipped", "skipped", "skipped", "skipped"], "false"),
    ("success", "policy", "success", ["skipped", "skipped", "skipped", "skipped", "skipped"], "false"),
    ("success", "policy", "success", ["success", "skipped", "skipped"], "false"),
    ("success", "policy", "success", ["success", "skipped", "skipped", "skipped"], "false"),
    ("success", "policy", "success", ["skipped", "skipped", "skipped", "success", "success"], "true"),
    ("success", "policy", "success", ["success", "skipped", "skipped", "success", "failure"], "false"),
    ("success", "policy", "success", ["success", "failure", "skipped", "skipped", "skipped"], "false"),
    ("success", "policy", "success", ["success", "skipped", "skipped", "skipped", "skipped"], "true"),
    ("success", "policy", "success", ["skipped", "success", "success", "skipped", "skipped"], "true"),
    ("success", "policy", "success", ["skipped", "skipped", "skipped", "success", "skipped"], "true"),
    ("success", "policy", "success", ["skipped", "skipped", "skipped", "failure", "skipped"], "false"),
    ("success", "policy-matching", "success", ["success", "skipped", "skipped", "success", "success"], "true"),
    ("success", "policy-matching", "success", ["success", "skipped", "skipped", "success", "skipped"], "false"),
    ("success", "policy-matching", "success", ["success", "skipped", "skipped", "success"], "false"),
    ("success", "policy-matching", "success", ["success", "skipped", "skipped", "success", "failure"], "false"),
    ("success", "policy-matching", "success", ["success", "skipped", "skipped", "success", ["success", "success"]], "false"),
    ("success", "verifier", None, [], "false"),
    ("success", "verifier", "success", [], "false"),
    ("success", "verifier", "success", ["success"], "false"),
    ("success", "verifier", "success", ["failure", "success"], "false"),
    ("success", "verifier", "success", ["success", "failure"], "false"),
    ("success", "verifier", "failure", ["success", "success"], "false"),
    ("success", "verifier", "success", ["success", "success"], "true"),
    ("success", "gateway", None, [], "false"),
    ("success", "gateway", "success", ["skipped"], "false"),
    ("success", "gateway", "failure", ["success"], "false"),
    ("success", "gateway", "success", ["success"], "true"),
    ("success", "cli-component", "success", ["success"], "true"),
    ("success", "cli-component", "success", [], "false"),
    ("success", "cli-component", "success", ["success", "success"], "false"),
    ("success", "cli-component", "success", ["skipped"], "false"),
    ("success", "cli-component", "failure", ["success"], "false"),
    ("success", "cli-component", None, [], "false"),
    ("success", "process-linux", "success", ["success"], "true"),
    ("success", "process-linux", None, [], "false"),
    ("success", "process-linux", "success", [None], "false"),
    ("success", "process-linux", "success", [["success", "success"]], "false"),
    ("success", "process-linux", "success", ["skipped"], "false"),
    ("success", "process-linux", "failure", ["success"], "false"),
    ("success", "process-linux", "success", ["success", "success"], "false"),
    ("success", "process-both", "success", ["success", "success"], "true"),
    ("success", "process-both", "success", ["success"], "false"),
    ("success", "process-both", "success", ["success", "skipped"], "false"),
    ("success", "process-both", "success", ["success", None], "false"),
    ("success", "process-both", "success", ["success", ["success", "success"]], "false"),
    ("success", "process-both", "success", ["success", "success", "success"], "false"),
    ("success", "process-both", "failure", ["success", "success"], "false"),
])
def test_blackbox_checks_attested_native_push_before_skipping(tmp_path, selector, marker, consumer, checks, expected):
    workflow = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/blackbox.yml").read_text())
    jobs = workflow["jobs"]
    witness = jobs["merge-scope"]["steps"][0]
    notification = jobs["claude-event"]
    assert notification["needs"] == "merge-scope"
    assert "!cancelled()" in notification["if"]
    assert "github.event_name != 'workflow_run'" in notification["if"]
    assert "needs.merge-scope.result == 'success'" in notification["if"]
    assert "needs.merge-scope.outputs.skip_merge_smoke != 'true'" in notification["if"]
    markers = {"policy": "Focused policy needs no installed merge smoke",
               "policy-matching": "Focused policy needs no installed merge smoke",
               "verifier": "Guest verifier changes need no installed merge smoke",
               "gateway": "Gateway fixture changes need no installed merge smoke",
               "recheck": "Queued validation workflow changes need no installed merge smoke",
               "cli-component": "Operator CLI fixture changes need no installed merge smoke",
               "process-linux": "Linux process tests need no installed merge smoke",
               "process-both": "Linux and macOS process tests need no installed merge smoke"}
    step = {"name": markers.get(marker, "Static publication needs no native smoke"),
            "conclusion": "skipped" if marker == "skipped" else "success"}
    job_rows = [{"name": "Select affected native builds and tests",
                 "conclusion": selector, "steps": [step] if marker else []}]
    if marker == "policy-matching":
        job_rows[0]["steps"].append({"name": "Matching policy requires native boundary proof", "conclusion": "success"})
    if consumer and marker in {"policy", "policy-matching"}:
        names = ["Test budget enforcement and Agent API boundaries", "Test the affected circuit implementation",
                 "Test circuit enforcement, reload and recovery against the built proxy",
                 "Test the affected policy implementation", "Test native policy matching and gateway boundaries"]
        job_rows.append({"name": "Affected proxy control contracts", "conclusion": consumer,
                         "steps": [{"name": name, "conclusion": value} for name, status in zip(names, checks)
                                   for value in (status if isinstance(status, list) else [status])]})
    if consumer and marker == "verifier":
        names = ["Build and test the guest archive verifier", "Check OCI layout verification and extraction"]
        job_rows.append({"name": "Guest archive verifier contracts", "conclusion": consumer,
                         "steps": [{"name": name, "conclusion": status} for name, status in zip(names, checks)]})
    if consumer and marker == "gateway":
        job_rows.append({"name": "Linux host gateway tests", "conclusion": consumer,
                         "steps": [{"name": "Test the Linux host gateway", "conclusion": status} for status in checks]})
    if consumer and marker == "cli-component":
        job_rows.append({"name": "Operator CLI component contracts", "conclusion": consumer,
                         "steps": [{"name": "Test the operator CLI component fixtures", "conclusion": status}
                                   for status in checks]})
    if consumer and marker in {"process-linux", "process-both"}:
        for index, status in enumerate(checks):
            platform = "ubuntu-latest" if index == 0 else "macos-latest"
            statuses = status if isinstance(status, list) else [status] if status else []
            job_rows.append({"name": f"Native CLI and host process contracts ({platform})", "conclusion": consumer,
                             "steps": [{"name": "Run changed public CLI and host assertions", "conclusion": value}
                                       for value in statuses]})
    response = tmp_path / "jobs.json"
    response.write_text(json.dumps({"jobs": job_rows}))
    github = tmp_path / "gh"
    github.write_text('''#!/bin/sh
set -eu
test "$1" = api
test "$2" = 'repos/craigbalding/safeyolo/actions/runs/15/attempts/2/jobs?per_page=100'
test "$3" = --jq
if test "$FIXTURE_LOOKUP_FAILURE" = true; then exit 1; fi
exec jq -r "$4" "$FIXTURE_JOBS"
''')
    github.chmod(0o755)
    output = tmp_path / "scope-output"
    env = os.environ | {"PATH": f"{tmp_path}:{os.environ['PATH']}", "FIXTURE_JOBS": str(response),
                        "FIXTURE_LOOKUP_FAILURE": str(selector is None).lower(),
                        "GITHUB_OUTPUT": str(output), "GITHUB_REPOSITORY": "craigbalding/safeyolo",
                        "PUSH_RUN": "15", "PUSH_ATTEMPT": "2"}
    result = subprocess.run(["bash", "-e", "-c", witness["run"]], env=env,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert output.read_text() == f"skip_merge_smoke={expected}\n"
    if selector is None:
        assert "Keep native merge smoke" in result.stderr
