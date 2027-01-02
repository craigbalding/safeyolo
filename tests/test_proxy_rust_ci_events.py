"""Keep quick PR checks distinct from overnight supported-platform contracts."""

from __future__ import annotations

import copy
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import tomllib
import xml.etree.ElementTree as ET
from functools import lru_cache
from pathlib import Path

import pytest
import yaml

from scripts import diagnose_ci_apt, select_ci_checks
from tools import publish_nightly_host as nightly
from tools.assurance.blackbox_changes import referenced_helpers

# Use the safe C emitter for large workflow fixtures when available.
WORKFLOW_DUMPER = getattr(yaml, "CSafeDumper", yaml.SafeDumper)

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "proxy-rust.yml"

WORK_POLICY_WITNESSES = (
    "coord_rooms::work::tests::factory_tests::online_factory_selection_keeps_active_identities_until_activation",
    *("coord_rooms::work::tests::automatic_tests::" + name for name in (
        "prerequisite_pending_revocation_retains_uncertainty_and_prevents_commit",
        "prerequisite_completed_effect_does_not_restore_revoked_requester_membership",
        "prerequisite_never_retries_without_adoption_and_revoked_recovery_cannot_progress",
        "prerequisite_lost_reply_requires_distinct_recovery_and_bounded_idempotent_retry",
        "automatic_adopted_job_change_while_pending_prevents_work_commit",
        "automatic_cli_reads_new_verifiers_and_identifies_recorded_offline_status",
        "automatic_current_authority_read_invalidates_a_previously_accepted_finding",
    )),
)


MAC_TEST_CONFIG = (
    "${{ matrix.os == 'macos-latest' && '"
    "--config profile.release.package.safeyolo-proxy.opt-level=0 "
    "--config profile.release.package.safeyolo-proxy-runtime.opt-level=0 "
    "--config profile.release.package.safeyolo-jobs-signals.opt-level=0 "
    "--config profile.release.package.safeyolo-host-lifecycle.opt-level=0 "
    "--config profile.release.package.safeyolo-coord-runtime.opt-level=0 "
    "--config profile.release.package.safeyolo-http-proxy.opt-level=0 "
    "--config profile.release.package.safeyolo-proxy-app.opt-level=0 "
    "--config profile.release.package.safeyolo-admin-api.opt-level=0 "
    "--config profile.release.package.safeyolo-host.opt-level=0 "
    "--config profile.release.package.safeyolo-cli-commands.opt-level=0"
    "' || '' }}"
)


@lru_cache(maxsize=16)
def _parsed_rust_workflow(source: bytes) -> dict:
    return select_ci_checks.parse_workflow_yaml(source)


def rust_workflow() -> dict:
    return copy.deepcopy(_parsed_rust_workflow(WORKFLOW.read_bytes()))


def test_rust_workflow_returns_private_copies():
    expected = select_ci_checks.parse_workflow_yaml(WORKFLOW.read_bytes())
    first = rust_workflow()
    assert first == expected
    job = next(job for job in first["jobs"].values() if "steps" in job)
    job["steps"][0]["run"] = "private case"
    assert rust_workflow() == expected


def test_rust_workflow_reads_current_source(tmp_path, monkeypatch):
    path = tmp_path / "workflow.yml"
    monkeypatch.setattr(sys.modules[__name__], "WORKFLOW", path)
    path.write_text("jobs: {first: {}}\n")
    assert rust_workflow() == {"jobs": {"first": {}}}
    path.write_text("jobs: {fresh: {}}\n")
    assert rust_workflow() == {"jobs": {"fresh": {}}}


def test_native_workflow_contracts_use_required_general_ci_without_a_native_duplicate():
    jobs = rust_workflow()["jobs"]
    native = [step for name in select_ci_checks.LINUX_VALIDATION_JOBS for step in jobs[name]["steps"]]
    assert not any("tests/test_proxy_rust_ci_events.py" in step.get("run", "") for step in native)
    general = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name("ci.yml").read_text())["jobs"]["test-addons"]["steps"]
    selected = [step for step in general if "tests/test_proxy_rust_ci_events.py" in step.get("run", "")]
    assert {step["name"] for step in selected} == {
        "Test changed CI selectors without a product build", "Quick runner and workflow checks",
    }
    assert all("cargo" not in step["run"] for step in selected)


def executor_workflow() -> dict:
    return select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name("host-executor.yml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("event,action,selected,policy,packages,expected", [
    ("pull_request", "opened", "", False, False, (False, True, False)),
    ("pull_request", "synchronize", "", False, False, (False, True, False)),
    ("pull_request", "ready_for_review", "", False, False, (False, True, False)),
    ("workflow_dispatch", "", "2151", False, False, (True, False, False)),
    ("workflow_dispatch", "", "", True, False, (True, False, False)),
    ("workflow_dispatch", "", "", False, True, (False, False, False)),
    ("workflow_dispatch", "", "", False, False, (False, False, True)),
    ("schedule", "", "", False, False, (False, False, True)),
    ("push", "", "", False, False, (True, False, False)),
])
def test_native_admission_keeps_ordinary_pushes_small(event, action, selected, policy, packages, expected):
    jobs = rust_workflow()["jobs"]
    values = {
        "github.event_name": event, "github.event.action": action,
        "inputs.pull_request": selected, "inputs.policy_proxy_only": policy,
        "inputs.packages_only": packages,
    }
    admitted = []
    for key in ("native-changes", "await-selection", "contracts"):
        expression = jobs[key]["if"]
        for name, value in values.items():
            expression = expression.replace(name, repr(value))
        expression = re.sub(r"!(?!=)", "not ", expression.replace("&&", " and ").replace("||", " or "))
        admitted.append(bool(eval(expression.strip(), {"__builtins__": {}}, {})))
    assert tuple(admitted) == expected
    for key in ("package-inputs", "guest-inputs"):
        assert "!inputs.pull_request" in jobs[key]["if"]


@pytest.mark.parametrize("defect", [None, "moved-head", "wrong-ref", "wrong-repo", "base", "number", "injection", "packages", "policy", "api"])
def test_selected_native_dispatch_refuses_stale_or_ambiguous_inputs(tmp_path, defect):
    step = next(step for step in rust_workflow()["jobs"]["native-changes"]["steps"] if step.get("id") == "selected-pr")
    commands = tmp_path / "commands"
    commands.mkdir()
    gh = commands / "gh"
    gh.write_text('#!/bin/sh\n[ "$API_FAIL" != true ] || exit 23\nprintf "%s" "$PR_RECORD"\n')
    gh.chmod(0o755)
    head, base = "a" * 40, "b" * 40
    record = ["craigbalding/safeyolo", base, head]
    environment = dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}", BASH_ENV=os.devnull,
                       PR_NUMBER="2151", SOURCE_REVISION=head, GITHUB_SHA=head, PACKAGES_ONLY="false",
                       POLICY_PROXY_ONLY="false", GITHUB_REPOSITORY=record[0],
                       GITHUB_OUTPUT=str(tmp_path / "outputs"), GITHUB_STEP_SUMMARY=str(tmp_path / "summary"))
    if defect == "moved-head":
        record[2] = "c" * 40
    if defect == "wrong-ref":
        environment["GITHUB_SHA"] = "c" * 40
    if defect == "wrong-repo":
        record[0] = "other/repository"
    if defect == "base":
        record[1] = "unknown"
    if defect == "number":
        environment["PR_NUMBER"] = "0"
    if defect == "injection":
        environment["PR_NUMBER"] = '2151; touch injected'
    if defect == "packages":
        environment["PACKAGES_ONLY"] = "true"
    if defect == "policy":
        environment["POLICY_PROXY_ONLY"] = "true"
    environment.update(PR_RECORD="\t".join(record), API_FAIL=str(defect == "api").lower())
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path, env=environment,
                            capture_output=True, text=True, timeout=10)
    assert (result.returncode == 0) == (defect is None), result.stdout + result.stderr
    assert not (tmp_path / "injected").exists()
    if defect is None:
        assert (tmp_path / "outputs").read_text() == f"base={base}\n"
        assert head in (tmp_path / "summary").read_text()
    else:
        assert not (tmp_path / "outputs").exists()


def test_waiting_notice_gives_a_literal_exact_commit_command(tmp_path):
    step = rust_workflow()["jobs"]["await-selection"]["steps"][0]
    environment = dict(os.environ, BASH_ENV=os.devnull, PR_NUMBER="2151", EXPECTED_HEAD="a" * 40,
                       PR_BRANCH="feature/$(touch injected)", GITHUB_STEP_SUMMARY=str(tmp_path / "summary"))
    subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path, env=environment, check=True)
    summary = (tmp_path / "summary").read_text()
    command = next(line for line in summary.splitlines() if line.startswith("gh workflow run"))
    assert shlex.split(command) == ["gh", "workflow", "run", "proxy-rust.yml", "--ref", environment["PR_BRANCH"],
                                    "-f", "pull_request=2151", "-f", "source_revision=" + "a" * 40]
    assert "does not establish native validation" in summary
    assert not (tmp_path / "injected").exists()


@pytest.mark.parametrize("failure", [None, "read", "parse", "compile", "scope", "guard", "test"])
def test_scheduler_accounting_refuses_policy_attempts_and_missing_boundaries(tmp_path, monkeypatch, failure):
    from tests.proxy_contracts.fixtures.policy_accounting import test_scheduler_policy

    binary = tmp_path / "scheduler-tests"
    binary.write_text(f"#!{sys.executable}\n" + '''import os, sys
from pathlib import Path
failure = os.environ.get("FIXTURE_ACCOUNTING_FAILURE")
rows = [f"1\\t1\\t{kind}\\tother:positive-control" for kind in ("read", "parse", "compile")]
if failure != "scope":
    rows.append("2\\t1\\tscheduler_check\\tjob_execution:enter")
if failure != "guard":
    rows.append("3\\t1\\tscheduler_guard\\tjob_execution:job_admitted")
if failure in ("read", "parse", "compile"):
    rows.append(f"4\\t1\\t{failure}\\tjob_execution:attempt")
Path(os.environ["SAFEYOLO_POLICY_ACCOUNTING_LOG"]).write_text("\\n".join(rows) + "\\n")
print("test result: ok. 1 passed; 0 failed;")
raise SystemExit(19 if failure == "test" else 0)
''')
    binary.chmod(0o755)
    monkeypatch.setenv("SAFEYOLO_BUILD_REVISION", "0" * 40)
    monkeypatch.setenv("FIXTURE_ACCOUNTING_FAILURE", failure or "")
    arguments = (tmp_path, (binary, "fixture-digest"), "fixture-case", {"job_execution"}, {"job_admitted"})
    if failure:
        with pytest.raises(AssertionError):
            test_scheduler_policy.test_scheduler_runtime_policy_accounting(*arguments)
    else:
        test_scheduler_policy.test_scheduler_runtime_policy_accounting(*arguments)
    report = json.loads((tmp_path / "scheduler-policy-accounting.json").read_text())
    assert report["case"] == "fixture-case"
    assert report["exit_code"] == (19 if failure == "test" else 0)


def test_native_workflow_can_be_read_by_the_trusted_assurance_checker():
    helpers = referenced_helpers(WORKFLOW.read_text(encoding="utf-8"), ".github/workflows/proxy-rust.yml")
    assert "tools/reuse_native_validation.py" in helpers



@pytest.mark.parametrize("job_name,step_name", [
    ("policy-control", "Test native policy matching and gateway boundaries"),
    ("coord-client", "Test mixed policy matching and gateway boundaries"),
    ("focused-pr-feature-contracts", "Test native policy matching and gateway boundaries after a shared build"),
    ("project-contracts", "Test native policy matching and gateway boundaries with project inputs"),
])
@pytest.mark.parametrize("test_exit", [0, 19])
def test_matching_policy_runs_native_consumers_and_preserves_failures(tmp_path, job_name, step_name, test_exit):
    steps = rust_workflow()["jobs"][job_name]["steps"]
    step = next(step for step in steps if step.get("name") == step_name)
    assert "needs.native-changes.outputs.policy_matching_tests == 'true'" in step["if"]
    commands = tmp_path / "commands"
    commands.mkdir()
    calls = tmp_path / "calls.json"
    uv = commands / "uv"
    uv.write_text(f'#!{sys.executable}\n' + '''import json, os, sys
from pathlib import Path
Path(os.environ['FIXTURE_CALLS']).write_text(json.dumps({
    'args': sys.argv[1:],
    'cli': os.environ['SAFEYOLO_NATIVE_CLI'],
    'proxy': os.environ['SAFEYOLO_RUST_PROXY'],
    'artifacts': os.environ['SAFEYOLO_NATIVE_ARTIFACTS'],
}))
raise SystemExit(int(os.environ['FIXTURE_EXIT']))
''')
    uv.chmod(0o755)
    environment = dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}", BASH_ENV=os.devnull,
                       RUNNER_TEMP=str(tmp_path), FIXTURE_CALLS=str(calls), FIXTURE_EXIT=str(test_exit))
    environment.update({key: value.replace("${{ github.workspace }}", str(tmp_path))
                        for key, value in step["env"].items()})
    if job_name == "policy-control":
        build = next(item for item in steps if item.get("id") == "policy_build")
        assert steps.index(build) < steps.index(step)
        assert "steps.policy_runtime.outputs.reused != 'true'" in build["if"]
        environment["POLICY_MATCHING"] = "true"
        scripts = tmp_path / "scripts"
        scripts.mkdir()
        compiler = scripts / "cargo_with_space.sh"
        compiler.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/compiler-args"\n')
        compiler.chmod(0o755)
        subprocess.run(["bash", "-e", "-c", build["run"]], cwd=tmp_path, env=environment, check=True)
        assert (tmp_path / "compiler-args").read_text().splitlines() == [
            "build", "--release", "--locked", "--manifest-path", "proxy/Cargo.toml",
            "--bin", "safeyolo-proxy", "--bin", "safeyolo", "--message-format=json",
        ]
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path, env=environment,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == test_exit, result.stderr
    observed = json.loads(calls.read_text())
    assert observed["cli"] == str(tmp_path / "proxy/target/release/safeyolo")
    assert observed["proxy"] == str(tmp_path / "proxy/target/release/safeyolo-proxy")
    assert observed["artifacts"] == str(tmp_path / "proxy/target/release")
    assert "tests/proxy_contracts/test_native_network_policy.py" in observed["args"]
    assert "tests/proxy_contracts/test_gateway_scope.py" in observed["args"]
    assert "tests/proxy_contracts/test_native_policy_cli.py::test_candidate_evaluation_reports_actions_without_destination_contact" in observed["args"]


def incremental_session(crate, name, *, locked=True):
    session = crate / name
    session.mkdir(parents=True)
    (session / "object.o").write_bytes(b"reusable compiler output")
    if locked:
        session.with_name(name.rsplit("-", 1)[0] + ".lock").touch()
    return session


@pytest.mark.skipif(os.name == "nt", reason="The CI cache producer runs on Linux and macOS")
@pytest.mark.parametrize("profile", ["release", "aarch64-unknown-linux-gnu/release", "debug"])
def test_cache_pruning_keeps_newest_completed_sessions_and_compiler_outputs(tmp_path, profile):
    target = tmp_path / "Cargo target"
    crate = target / profile / "incremental" / "example-crate"
    old = incremental_session(crate, "s-z-01-abc")
    new = incremental_session(crate, "s-10-02-abc")
    tie = incremental_session(crate, "s-10-03-def")
    working = incremental_session(crate, "s-11-04-working")
    unknown = incremental_session(crate, "unexpected-layout")
    unlocked = incremental_session(crate, "s-y-05-abc", locked=False)
    # Extraction and copied directory timestamps must not reverse selection.
    os.utime(new, (1, 1))
    library = target / profile / "deps" / "libexample.rlib"
    library.parent.mkdir()
    library.write_bytes(b"compiled dependency")
    script = WORKFLOW.parents[2] / "scripts/prune_ci_cargo_cache.py"
    result = subprocess.run([sys.executable, str(script), str(target), str(tmp_path / "missing")],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "Removed 1 superseded incremental sessions" in result.stdout
    assert not old.exists() and not old.with_name("s-z-01.lock").exists()
    for session in (new, tie, working, unknown, unlocked):
        assert (session / "object.o").read_bytes() == b"reusable compiler output"
    assert library.read_bytes() == b"compiled dependency"


@pytest.mark.skipif(os.name == "nt", reason="The CI cache producer runs on Linux and macOS")
@pytest.mark.parametrize("platform,lock_name", [("linux", "flock"), ("darwin", "lockf")])
def test_cache_pruning_preserves_sessions_locked_by_a_compiler(tmp_path, monkeypatch, platform, lock_name):
    from scripts import prune_ci_cargo_cache

    crate = tmp_path / "incremental" / "crate"
    old = incremental_session(crate, "s-10-01-abc")
    new = incremental_session(crate, "s-11-02-abc")
    lock_path = old.with_name("s-10-01.lock")
    command = (
        "import fcntl,sys; f=open(sys.argv[1],'r+b'); "
        f"fcntl.{lock_name}(f,fcntl.LOCK_EX); "
        "print('locked',flush=True); sys.stdin.read()"
    )
    with subprocess.Popen([sys.executable, "-c", command, str(lock_path)],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as compiler:
        assert compiler.stdout.readline().strip() == "locked"
        monkeypatch.setattr(prune_ci_cargo_cache.sys, "platform", platform)
        assert prune_ci_cargo_cache.prune_crate(crate) == 0
        assert old.is_dir() and new.is_dir()
        compiler.communicate(input="", timeout=10)
        assert compiler.returncode == 0
    assert prune_ci_cargo_cache.prune_crate(crate) == 1
    assert not old.exists() and new.is_dir()


@pytest.mark.skipif(os.name == "nt", reason="The CI cache producer runs on Linux and macOS")
def test_cache_pruning_preserves_symlinked_outputs_and_reports_unexpected_failures(tmp_path, monkeypatch):
    from scripts import prune_ci_cargo_cache

    target = tmp_path / "target"
    crate = target / "release" / "incremental" / "crate"
    old = incremental_session(crate, "s-10-01-abc")
    incremental_session(crate, "s-11-02-abc")
    external = tmp_path / "external"
    external_old = incremental_session(external, "s-10-01-abc")
    incremental_session(external, "s-11-02-abc")
    (crate.parent / "linked-crate").symlink_to(external, target_is_directory=True)
    (crate / "s-1-03-abc").symlink_to(external_old, target_is_directory=True)
    (target / "debug").symlink_to(target / "release", target_is_directory=True)
    assert prune_ci_cargo_cache.prune_target(target) == 1
    assert (external_old / "object.o").read_bytes() == b"reusable compiler output"
    assert not old.exists()
    incremental_session(crate, "s-10-01-abc")

    def failed_removal(_):
        raise PermissionError("cache removal denied")

    monkeypatch.setattr(prune_ci_cargo_cache.shutil, "rmtree", failed_removal)
    with pytest.raises(PermissionError, match="cache removal denied"):
        prune_ci_cargo_cache.prune_target(target)


def test_quick_acquisition_finishes_before_any_cargo_compilation():
    jobs = rust_workflow()["jobs"]
    build_job = jobs["focused-pr-build"]
    rust_tests_job = jobs["focused-pr-rust-tests"]
    runtime_tests_job = jobs["focused-pr-runtime-tests"]
    component_tests_job = jobs["focused-pr-component-tests"]
    for lane in (build_job, rust_tests_job, runtime_tests_job, component_tests_job):
        assert lane["env"]["SAFEYOLO_CARGO_SPACE_POLL_SECONDS"] == "1"
    build_steps = build_job["steps"]
    first_build_compile = next(index for index, step in enumerate(build_steps)
                               if "cargo_with_space.sh" in step.get("run", "") or "build_guest_command.sh" in step.get("run", ""))
    for name in (
        "Install uv", "Install the native CLI test environment", "Install preview test system dependency",
        "Check space for patched runtime", "Install patched runtime build dependencies",
        "Prepare the complete patched gVisor runtime", "Install Linux guest build tools",
    ):
        step = next(step for step in build_steps if step.get("name") == name)
        assert build_steps.index(step) < first_build_compile, name
        assert not step.get("continue-on-error")
    test_steps = rust_tests_job["steps"]
    first_test_compile = next(index for index, step in enumerate(test_steps)
                              if "cargo_with_space.sh" in step.get("run", ""))
    for name in (
        "Install uv", "Install the native CLI test environment", "Install preview test system dependency",
        "Prepare the pinned NATS test binary", "Install the pinned Codex execpolicy test consumer",
    ):
        step = next(step for step in test_steps if step.get("name") == name)
        assert test_steps.index(step) < first_test_compile, name
        assert not step.get("continue-on-error")
    runtime_steps = runtime_tests_job["steps"]
    first_runtime_compile = next(index for index, step in enumerate(runtime_steps)
                                 if "cargo_with_space.sh" in step.get("run", ""))
    for name in (
        "Install uv", "Install the native CLI test environment", "Install preview test system dependency",
        "Prepare the pinned NATS test binary",
    ):
        step = next(step for step in runtime_steps if step.get("name") == name)
        assert runtime_steps.index(step) < first_runtime_compile, name
        assert not step.get("continue-on-error")
    nats = next(step for step in runtime_steps if step.get("name") == "Prepare the pinned NATS test binary")
    consumer = next(step for step in jobs["focused-pr-cli-contracts"]["steps"]
                    if step.get("name") == "Test current native Coord fixture boundaries")
    assert nats["if"] == (
        "needs.native-changes.outputs.rust == 'true' || "
        "needs.native-changes.outputs.runtime_integration_tests == 'true'"
    )
    assert consumer["if"] == "needs.native-changes.outputs.rust == 'true'"
    assert "from safeyolo.coord.nats_runtime import ensure_binary" in nats["run"]
    assert "binary = ensure_binary()" in nats["run"]
    assert "SAFEYOLO_COORD_NATS_BINARY={binary}" in nats["run"]
    assert "GITHUB_ENV" in nats["run"]
    assert "SAFEYOLO_COORD_NATS_BINARY" not in consumer["env"]
    assert nats["env"] == {
        "SAFEYOLO_NATS_TEST_INSTANCE": "quick-inputs",
        "SAFEYOLO_COORD_DATA_DIR": "${{ runner.temp }}/nats-inputs",
    }


@pytest.mark.parametrize("rust,hit,retained,available_kib,install_status,expected_status,installed", [
    ("true", "true", "", 10485760, 0, 0, False),
    ("true", "false", "true", 10485760, 0, 0, False),
    ("true", "false", "false", 10485760, 0, 0, True),
    ("true", "", "", 10485760, 0, 0, True),
    ("false", "", "", 10485760, 0, 0, False),
    ("true", "true", "", 10485759, 0, 1, False),
    ("true", "false", "", 10485759, 0, 1, False),
    ("true", "false", "", 10485760, 37, 37, True),
])
def test_quick_runtime_restores_before_cold_dependencies_and_keeps_disk_guard(
    tmp_path, rust, hit, retained, available_kib, install_status, expected_status, installed,
):
    steps = rust_workflow()["jobs"]["focused-pr-build"]["steps"]
    guard = next(step for step in steps if step.get("name") == "Check space for patched runtime")
    restore = next(step for step in steps if step.get("id") == "runsc_cache")
    reuse = next(step for step in steps if step.get("id") == "runsc_retained")
    install = next(step for step in steps if step.get("name") == "Install patched runtime build dependencies")
    prepare = next(step for step in steps if step.get("id") == "runsc_inputs")
    assert steps.index(guard) < steps.index(restore) < steps.index(reuse) < steps.index(install) < steps.index(prepare)
    assert guard["if"] == restore["if"] == prepare["if"]
    assert prepare["env"]["RETAINED_RUNTIME"] == "${{ steps.runsc_retained.outputs.reused }}"
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "df").write_text(
        '#!/bin/sh\nprintf "Filesystem 1024-blocks Used Available Capacity Mounted\\n'
        'fixture 30000000 0 %s 0%% /fixture\\n" "$AVAILABLE_KIB"\n',
    )
    (tools / "sudo").write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$INSTALL_CALLS"\nexit "$INSTALL_STATUS"\n')
    for tool in tools.iterdir():
        tool.chmod(0o755)
    commands = []
    for step in (guard, install):
        condition = step["if"].replace("needs.native-changes.outputs.rust", shlex.quote(rust))
        condition = condition.replace("steps.runsc_cache.outputs.cache-hit", shlex.quote(hit))
        condition = condition.replace("steps.runsc_retained.outputs.reused", shlex.quote(retained))
        commands.append(f"if [[ {condition} ]]; then\n{step['run']}\nfi")
    calls = tmp_path / "install-calls"
    admitted = tmp_path / "runtime-preparation-admitted"
    # Match the default Actions shell: Bash -e, without implicit pipefail.
    result = subprocess.run(
        ["bash", "-e", "-c", "\n".join(commands) + f"\ntouch {shlex.quote(str(admitted))}"],
        capture_output=True, text=True,
        env=dict(os.environ, BASH_ENV=os.devnull, PATH=f"{tools}:{os.environ['PATH']}",
                 RUNNER_TEMP=str(tmp_path), AVAILABLE_KIB=str(available_kib),
                 INSTALL_CALLS=str(calls), INSTALL_STATUS=str(install_status)),
    )
    assert result.returncode == expected_status, result.stderr
    assert admitted.exists() == (expected_status == 0)
    assert calls.exists() == installed
    if installed:
        assert shlex.split(calls.read_text()) == [
            "-n", "apt-get", "install", "-y", "-qq", "--no-install-recommends",
            "crossbuild-essential-arm64", "clang", "libbpf-dev",
        ]


@pytest.mark.parametrize("failure", [False, True])
def test_quick_runtime_acquisition_preserves_pipeline_failure_before_compilation(tmp_path, failure):
    steps = rust_workflow()["jobs"]["focused-pr-build"]["steps"]
    prepare = next(step for step in steps if step.get("id") == "runsc_inputs")
    assert prepare["shell"] == "bash"
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    acquire = scripts / "acquire_runsc.sh"
    acquire.write_text('#!/bin/bash\necho "runtime acquisition diagnostic" >&2\n'
                       'if [[ $ACQUIRE_FAIL == 1 ]]; then exit 23; fi\n'
                       'mkdir -p "$1/gvisor-bin"\nprintf runsc > "$1/runsc"\n'
                       'printf companion > "$1/gvisor-bin/gvisor_sentry"\n')
    acquire.chmod(0o755)
    environment = tmp_path / "github-env"
    compiled = tmp_path / "compiled"
    # Explicit Actions bash uses -e -o pipefail; its default bash uses -e.
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c",
         prepare["run"] + '\ntouch "$COMPILED"'],
        cwd=tmp_path, capture_output=True, text=True,
        env=dict(os.environ, BASH_ENV=os.devnull, RUNNER_TEMP=str(tmp_path), GITHUB_ENV=str(environment),
                 ACQUIRE_FAIL="1" if failure else "0", COMPILED=str(compiled)),
    )
    assert result.returncode == (23 if failure else 0), result.stderr
    assert "runtime acquisition diagnostic" in (tmp_path / "gvisor-preparation.log").read_text()
    assert compiled.exists() == (not failure)
    assert environment.exists() == (not failure)
    if not failure:
        assert environment.read_text() == f"SAFEYOLO_RUNSC_ARTIFACTS={tmp_path}/gvisor-runtime\n"


def test_relevant_pr_updates_and_explicit_integration_checkpoints_trigger_the_workflow() -> None:
    workflow = rust_workflow()
    # PyYAML's YAML 1.1 loader parses the Actions key `on` as boolean True.
    events = workflow[True]
    assert set(events) == {"pull_request", "push", "schedule", "workflow_dispatch"}
    assert set(events["pull_request"]["types"]) == {
        "opened",
        "reopened",
        "synchronize",
        "ready_for_review",
    }
    assert set(events["push"]["branches"]) == {"master", "main"}
    assert "paths" not in events["push"]
    paths = events["pull_request"]["paths"]
    for path in (
        "tests/reference/safeyolo/rust_proxy.py",
        "cli/tests/test_rust_proxy.py",
        "proxy/**",
        "tests/blackbox/proxy_backend.py",
        "tests/blackbox/run-tests.sh",
        "tests/test_blackbox_harness.py",
        "tests/test_proxy_rust_ci_events.py",
        "tests/test_proxy_rust_coord_fixture.py",
        "tests/reference/safeyolo/platform/**",
        "cli/tests/test_vm_control.py",
        "cli/tests/test_vm_diagnostics.py",
        ".github/workflows/proxy-rust.yml",
        ".github/workflows/guest-test-inputs.yml",
        ".github/workflows/host-executor.yml",
        ".github/workflows/ci.yml",
        "scripts/cargo_with_space.sh",
        "scripts/rust_cache_command.sh",
        "scripts/build_host_executor.py",
        "scripts/build_host_packages.py",
        "scripts/rust_build_identity.rs",
        "cli/src/safeyolo/agent_context/skills/safeyolo/scripts/host-operation.py",
        "docs/host-operations.md",
        "tests/test_host_executor_archive.py",
        "LICENSE",
        ".cargo/**",
        "rust-toolchain",
        "rust-toolchain.toml",
    ):
        assert path in paths


def test_ready_transition_does_not_cancel_a_selected_run() -> None:
    workflow = rust_workflow()
    assert workflow["concurrency"]["group"] == (
        "${{ github.workflow }}-${{ github.ref }}-${{ github.event_name }}-"
        "${{ inputs.pull_request && github.sha || (inputs.policy_proxy_only && 'policy-proxy' || (inputs.packages_only && inputs.package_architecture || '')) }}"
    )
    assert workflow["concurrency"]["cancel-in-progress"] == "${{ github.event.action != 'ready_for_review' }}"
    assert "ready_for_review" in workflow[True]["pull_request"]["types"]
    assert "inputs.pull_request != ''" in workflow["jobs"]["focused-pr"]["if"]
    assert not cancels_run(workflow, "pull_request", "pull_request", "refs/pull/123/merge", "ready_for_review")
    assert cancels_run(workflow, "pull_request", "pull_request", "refs/pull/123/merge", "synchronize")


def cancels_run(workflow: dict, running_event: str, incoming_event: str,
                ref: str = "refs/heads/master", action: str = "",
                running_packages: str = "", incoming_packages: str = "") -> bool:
    concurrency = workflow["concurrency"]

    def group(event: str, packages: str) -> str:
        rendered = concurrency["group"]
        for key, value in (("workflow", workflow["name"]), ("ref", ref), ("event_name", event)):
            rendered = rendered.replace("${{ github." + key + " }}", value)
        rendered = rendered.replace("${{ inputs.pull_request && github.sha || (inputs.policy_proxy_only && 'policy-proxy' || (inputs.packages_only && inputs.package_architecture || '')) }}", packages)
        assert "${{" not in rendered, rendered
        return rendered

    cancel = concurrency["cancel-in-progress"]
    if isinstance(cancel, str):
        assert cancel == "${{ github.event.action != 'ready_for_review' }}"
        cancel = action != "ready_for_review"
    assert isinstance(cancel, bool)
    return cancel and group(running_event, running_packages) == group(incoming_event, incoming_packages)


def test_package_dispatch_does_not_cancel_contracts_or_another_package_group():
    workflow = rust_workflow()
    assert not cancels_run(workflow, "workflow_dispatch", "workflow_dispatch", incoming_packages="all")
    assert not cancels_run(workflow, "workflow_dispatch", "workflow_dispatch", running_packages="all")
    assert not cancels_run(workflow, "workflow_dispatch", "workflow_dispatch",
                           running_packages="amd64", incoming_packages="arm64")
    assert cancels_run(workflow, "workflow_dispatch", "workflow_dispatch",
                       running_packages="amd64", incoming_packages="amd64")
    for other in ("", "all", "amd64", "arm64"):
        assert not cancels_run(workflow, "workflow_dispatch", "workflow_dispatch",
                               running_packages=other, incoming_packages="policy-proxy")
        assert not cancels_run(workflow, "workflow_dispatch", "workflow_dispatch",
                               running_packages="policy-proxy", incoming_packages=other)


@pytest.mark.parametrize("workflow_name,full_event", [
    ("ci.yml", "schedule"),
    ("ci.yml", "workflow_dispatch"),
    ("proxy-rust.yml", "schedule"),
    ("proxy-rust.yml", "workflow_dispatch"),
    ("codeql.yml", "schedule"),
])
def test_full_admissions_and_quick_updates_do_not_cancel_each_other(workflow_name, full_event):
    workflow = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name(workflow_name).read_text())
    assert full_event in workflow[True]
    assert not cancels_run(workflow, full_event, "push")
    assert not cancels_run(workflow, "push", full_event)


@pytest.mark.parametrize("workflow_name", ["ci.yml", "proxy-rust.yml", "codeql.yml"])
@pytest.mark.parametrize("event,ref", [
    ("push", "refs/heads/master"),
    ("pull_request", "refs/pull/123/merge"),
])
def test_superseded_quick_runs_still_cancel(workflow_name, event, ref):
    workflow = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name(workflow_name).read_text())
    assert cancels_run(workflow, event, event, ref, "synchronize")


@pytest.mark.parametrize("coord_status", [0, 23])
def test_support_authority_prepares_coord_on_its_own_runner(tmp_path, coord_status):
    step = next(step for step in rust_workflow()["jobs"]["focused-pr-rust-tests"]["steps"]
                if step.get("name") == "Test support authority across four owners")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    cargo = scripts / "cargo_with_space.sh"
    cargo.write_text(f"#!{sys.executable}\n" + """
import json, os, sys
from pathlib import Path
target = Path("proxy/target/release")
target.mkdir(parents=True, exist_ok=True)
with open("calls", "a") as calls:
    calls.write(sys.argv[1] + "\\n")
if sys.argv[1] == "build":
    assert sys.argv[2:] == ["--release", "--locked", "--manifest-path", "proxy/Cargo.toml",
                           "-p", "safeyolo-coord", "--bin", "safeyolo-coord"]
    if int(os.environ["COORD_STATUS"]):
        raise SystemExit(int(os.environ["COORD_STATUS"]))
    (target / "safeyolo-coord").write_text("matching Coord")
else:
    assert (target / "safeyolo-coord").is_file(), "matching Coord was not built on this runner"
    for name in ("safeyolo", "safeyolo-proxy"):
        (target / name).write_text("matching application")
    binary = target / "native_coord"
    binary.write_text("#!/bin/sh\\necho 'test result: ok. 1 passed; 0 failed;'\\n")
    binary.chmod(0o755)
    print(json.dumps({"reason": "compiler-artifact", "target": {"name": "native_coord"},
                      "executable": str(binary.resolve())}))
""")
    cargo.chmod(0o755)
    rustc = scripts / "rustc"
    rustc.write_text("#!/bin/sh\necho fixture-tool-version\n")
    rustc.chmod(0o755)
    environment = dict(os.environ, PATH=f"{scripts}:{os.environ['PATH']}", BASH_ENV=os.devnull,
                       RUNNER_TEMP=str(tmp_path), COORD_STATUS=str(coord_status),
                       SAFEYOLO_BUILD_REVISION="a" * 40, SAFEYOLO_COORD_NATS_BINARY=str(rustc))
    result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", step["run"]], cwd=tmp_path,
                            env=environment, capture_output=True, text=True, timeout=10)
    assert result.returncode == coord_status, result.stdout + result.stderr
    assert (tmp_path / "calls").read_text().splitlines() == (["build"] if coord_status else ["build", "test"])
    checksums = tmp_path / "support-authority/SHA256SUMS"
    if coord_status:
        assert not checksums.exists()
    else:
        assert "proxy/target/release/safeyolo-coord" in checksums.read_text()
        assert "test result: ok. 1 passed; 0 failed;" in (tmp_path / "support-authority/tests.txt").read_text()


def test_focused_pr_job_covers_fast_positive_and_negative_boundaries() -> None:
    jobs = rust_workflow()["jobs"]
    job = jobs["focused-pr"]
    build_job = jobs["focused-pr-build"]
    rust_tests_job = jobs["focused-pr-rust-tests"]
    runtime_tests_job = jobs["focused-pr-runtime-tests"]
    component_tests_job = jobs["focused-pr-component-tests"]
    cli_job = jobs["focused-pr-cli-contracts"]
    installed_job = jobs["focused-pr-installed-contracts"]
    feature_job = jobs["focused-pr-feature-contracts"]
    accounting_build_job = jobs["focused-pr-accounting-build"]
    accounting_job = jobs["focused-pr-accounting"]
    assert "github.event_name == 'push'" in job["if"]
    assert "inputs.pull_request != ''" in job["if"]
    for changed in ("rust", "guest", "linux"):
        assert f"needs.native-changes.outputs.{changed} == 'true'" in job["if"]
    for lane in (build_job, rust_tests_job, runtime_tests_job, component_tests_job, accounting_build_job, accounting_job):
        assert "CARGO_BUILD_JOBS" not in lane["env"]
    assert job["needs"] == [
        "native-changes", "recheck-ubuntu", "focused-pr-build", "focused-pr-rust-tests",
        "focused-pr-runtime-tests", "focused-pr-component-tests",
        "focused-pr-cli-contracts", "focused-pr-installed-contracts",
        "focused-pr-feature-contracts", "focused-pr-accounting-build", "focused-pr-accounting",
    ]
    for lane in (build_job, rust_tests_job, runtime_tests_job, component_tests_job, cli_job, installed_job, feature_job, accounting_build_job, accounting_job):
        checkout = lane["steps"][0]
        assert checkout["with"]["ref"] == "${{ github.event.pull_request.head.sha || github.sha }}"
    classification = jobs["native-changes"]
    assert " ".join(classification["if"].split()) == (
        "github.event_name == 'push' || (github.event_name == 'workflow_dispatch' && (inputs.policy_proxy_only || inputs.pull_request != ''))"
    )
    assert "git rev-parse HEAD" in classification["steps"][1]["run"]
    relay = next(step for step in installed_job["steps"] if step.get("name") == "Verify stock installed Linux guest proxy relay")
    assert "inputs.pull_request != ''" in relay["if"]
    assert relay["env"]["RELAY_BASE"] == "${{ needs.native-changes.outputs.comparison_base }}"
    feature_steps = {step["name"]: step for step in feature_job["steps"] if "name" in step}
    assert "socat" in feature_steps["Install preview test system dependency"]["run"]
    feature_step_names = list(feature_steps)
    assert feature_step_names.index("Install preview test system dependency") < feature_step_names.index(
        "Test native desktop and approval process contracts"
    )
    runtime_steps = {step["name"]: step for step in runtime_tests_job["steps"] if "name" in step}
    component_steps = {step["name"]: step for step in component_tests_job["steps"] if "name" in step}
    native = runtime_steps["Test focused runtime logic"]
    assert native["if"] == ("needs.native-changes.outputs.runtime_private_tests == 'true' || "
                            "needs.native-changes.outputs.runtime_integration_tests == 'true'")
    assert component_steps["Check Rust formatting and lint"]["if"] == (
        "needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || "
        "needs.native-changes.outputs.runtime_private_tests == 'true' || needs.native-changes.outputs.runtime_integration_tests == 'true' || needs.native-changes.outputs.component_tests == 'true'")
    assert component_steps["Install the pinned Rust toolchain"]["if"] == (
        "needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest_command_tests == 'true' || "
        "needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || needs.native-changes.outputs.runtime_integration_tests == 'true' || needs.native-changes.outputs.component_tests == 'true'"
    )
    build_steps = {step["name"]: step for step in build_job["steps"] if "name" in step}
    build_step_names = list(build_steps)
    cli_build = build_steps["Build Linux production inputs"]
    cli_check = build_steps["Record the native CLI contract witness"]
    assert "--bin safeyolo" in cli_build["run"]
    assert build_step_names.index(cli_build["name"]) < build_step_names.index(cli_check["name"])
    assert "tools/review_evidence.py build" in cli_build["run"]
    assert '--binary "$RUNNER_TEMP/review-evidence/safeyolo"' in cli_build["run"]
    assert 'cp proxy/target/release/safeyolo "$RUNNER_TEMP/review-evidence/safeyolo"' in cli_build["run"]
    assert "tools/review_evidence.py test" in cli_check["run"]
    assert "-- '{binary}'" in cli_check["run"]
    assert "--preview --json" in cli_check["run"]
    assert "--binary-env" not in cli_check["run"]
    assert cli_check["if"] == "${{ !cancelled() && steps.linux_host_inputs.outcome == 'success' }}"
    cli_steps = {step["name"]: step for step in cli_job["steps"] if "name" in step}
    assert cli_steps["Test native human CLI contracts"]["env"] == {
        "SAFEYOLO_NATIVE_CLI": "${{ github.workspace }}/proxy/target/release/safeyolo",
        "SAFEYOLO_RUST_PROXY": "${{ github.workspace }}/proxy/target/release/safeyolo-proxy",
        "SAFEYOLO_NATIVE_ARTIFACTS": "${{ github.workspace }}/proxy/target/release",
    }
    all_linux_steps = [step for name in select_ci_checks.LINUX_VALIDATION_JOBS for step in jobs[name]["steps"]]
    assert not any(step.get("name") == "Validate the Dispatch publication tree" for step in all_linux_steps)
    evidence = build_steps["Retain the existing CLI and its recorded test"]
    assert evidence["if"] == "${{ !cancelled() && steps.cli_contract_witness.outcome == 'success' }}"
    assert build_step_names.index(cli_check["name"]) < build_step_names.index(evidence["name"])
    assert {path.strip() for path in evidence["with"]["path"].splitlines()} == {
        "${{ runner.temp }}/review-evidence/safeyolo",
        "${{ runner.temp }}/review-evidence/review-evidence.json",
        "${{ runner.temp }}/review-evidence/review-evidence.log",
    }
    assert "--ignored" not in native["run"]
    runs = "\n".join(step.get("run", "") for step in all_linux_steps)
    for required in (
        "cargo_with_space.sh fmt --all -- --check",
        "cargo_with_space.sh clippy --release --locked --all-targets -- -D warnings",
        "cli/tests/test_rust_proxy.py",
        "cli/tests/test_sockets.py",
        "tests/test_proxy_rust_coord_fixture.py",
        "tests/test_proxy_cutover_deletion_map.py",
        "tests/proxy_contracts/test_native_desktop.py",
        "tests/proxy_contracts/test_native_desktop_delegation.py",
        "tests/proxy_contracts/test_native_web_publication.py",
        "tests/proxy_contracts/test_native_agent_lifecycle.py",
        "tests/test_native_runtime_dependency.py",
        "tests/test_blackbox_harness.py",
        "tests/proxy_contracts/test_readiness.py",
        "tests/proxy_contracts/test_first_agent_launch.py",
        "cli/tests/test_host_setup_scripts.py::test_claude_host_state_choice_controls_auth_preferences_and_extensions",
        "cli/tests/test_host_setup_scripts.py::test_claude_setup_does_not_write_through_guest_created_host_links",
        "-p safeyolo-coord-runtime --lib -- agent_api::",
        "-p safeyolo-host-lifecycle --lib -- host_commands::boot_tests",
        "-p safeyolo-proxy-runtime --lib -- tls::tests",
        "native_configuration_tests host_lifecycle::service_process::tests",
        "tests/proxy_contracts/test_native_oauth_refresh.py",
        "cargo_with_space.sh test --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-audit-log",
        "cargo_with_space.sh test --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-circuits",
        "cargo_with_space.sh test --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-boot",
    ):
        assert required in runs
    assert "../scripts/cargo_with_space.sh test --release --locked --lib" not in native["run"].splitlines()
    # The concurrent resource observation remains in the final full suite;
    # it does not turn each intermediate PR's focused check into a load probe.
    assert "repeated_service_oauth_activity_runs_concurrently" not in runs
    full_runs = "\n".join(step.get("run", "") for step in jobs["contracts"]["steps"])
    assert f"cargo_with_space.sh {MAC_TEST_CONFIG} test --release --locked" in full_runs
    assert not any("tests/proxy_contracts --proxy-backend rust" in step.get("run", "") for step in all_linux_steps)


@pytest.mark.parametrize("rust,host,guest,cancelled,expected", [
    ("true", "success", "success", False, True),
    ("true", "failure", "success", False, False),
    ("true", "skipped", "success", False, False),
    ("true", "cancelled", "success", False, False),
    ("true", "success", "failure", False, False),
    ("true", "success", "skipped", False, False),
    ("true", "success", "cancelled", False, False),
    ("false", "success", "success", False, False),
    ("", "", "", False, False),
    ("true", "success", "success", True, False),
])
def test_linux_input_retention_requires_successful_producers_after_test_failure(rust, host, guest, cancelled, expected):
    job = rust_workflow()["jobs"]["focused-pr-build"]
    producers = {step.get("id"): step for step in job["steps"]}
    host_build = producers["linux_host_inputs"]
    guest_build = producers["linux_guest_inputs"]
    assert (
        "scripts/cargo_with_space.sh build --release --manifest-path proxy/Cargo.toml --locked "
        "--bin safeyolo --bin safeyolo-coord --bin safeyolo-proxy"
    ) in host_build["run"]
    assert "pytest" not in host_build["run"]
    assert guest_build["env"]["REQUIRE_HOST_BUNDLE"] == "${{ needs.native-changes.outputs.rust }}"
    assert guest_build["env"]["SAFEYOLO_BUILD_PROFILE"] == "production"
    for artifact in ("linux-host-amd64-production", "linux-guest-amd64-production"):
        upload = next(step for step in job["steps"] if step.get("with", {}).get("name") == artifact)
        # An explicit Actions status function removes the implicit success()
        # check, so a later failed test does not suppress successful builds.
        condition = upload["if"].strip().removeprefix("${{").removesuffix("}}").strip()
        assert condition.startswith("!cancelled() && ")
        condition = condition.replace("!cancelled()", "'false' == 'true'" if cancelled else "'true' == 'true'")
        for name, value in (("needs.native-changes.outputs.rust", rust),
                            ("steps.linux_host_inputs.outcome", host),
                            ("steps.linux_guest_inputs.outcome", guest)):
            assert name in condition
            condition = condition.replace(name, shlex.quote(value))
        # These string equalities and conjunctions have the same truth table
        # in Bash. This checks admission, not a hosted artifact upload.
        result = subprocess.run(["bash", "-e", "-c", f"[[ {condition} ]]"], capture_output=True, text=True)
        assert result.returncode == (0 if expected else 1), result.stderr
        assert upload["with"]["retention-days"] == 7
        assert upload["with"]["if-no-files-found"] == "error"
        assert job["steps"].index(host_build) < job["steps"].index(upload)
        assert job["steps"].index(guest_build) < job["steps"].index(upload)
    assert not job.get("continue-on-error")


@pytest.mark.parametrize("failure", [None, "identity", "profile", "symbol", "line", "lookup", "panic", "rebuilt"])
def test_production_diagnostics_check_the_retained_executable_and_panic(tmp_path, failure):
    steps = rust_workflow()["jobs"]["focused-pr-build"]["steps"]
    check = next(step for step in steps if step.get("name") == "Verify production proxy diagnostics")
    assert check["if"] == "needs.native-changes.outputs.rust == 'true'"
    for name in ("linux-host-amd64-production", "linux-guest-amd64-production"):
        upload = next(step for step in steps if step.get("with", {}).get("name") == name)
        assert steps.index(upload) < steps.index(check)
    for directory in ("proxy/target/release", "scripts", "commands"):
        (tmp_path / directory).mkdir(parents=True)
    revision = "a" * 40
    selected = "b" * 40 if failure == "identity" else revision
    profile = "debug" if failure == "profile" else "production"
    programs = {
        "proxy/target/release/safeyolo": "exit 0\n",
        "proxy/target/release/safeyolo-coord": "exit 0\n",
        "proxy/target/release/safeyolo-proxy":
            f"printf 'safeyolo-proxy 0.1.0 commit={selected} profile={profile}\\n'\n",
        "commands/nm": "printf '00000001 t safeyolo_proxy::" +
            ("other" if failure == "symbol" else "main") + "\\n'\n",
        "commands/addr2line": "exit 42\n" if failure == "lookup" else
            "printf '" + ("??:0" if failure == "line" else "/source/proxy/src/main.rs:11") + "\\n'\n",
        "scripts/cargo_with_space.sh":
            'touch cargo-call\nexit 99\n',
        "commands/cargo": 'touch cargo-call\nexit 99\n',
        "commands/uv": 'printf "%s\\n" "$*" > python-call\n' +
            ("exit 43\n" if failure == "panic" else
             "printf '\\n' >> proxy/target/release/safeyolo-proxy\n" if failure == "rebuilt" else ""),
    }
    for name, body in programs.items():
        path = tmp_path / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)
    result = subprocess.run(
        ["bash", "-e", "-c", check["run"]], cwd=tmp_path, capture_output=True, text=True,
        env=dict(os.environ, PATH=f"{tmp_path / 'commands'}:{os.environ['PATH']}",
                 SAFEYOLO_BUILD_REVISION=revision, BASH_ENV=os.devnull), timeout=10,
    )
    assert (result.returncode == 0) == (failure is None), result.stderr
    assert not (tmp_path / "cargo-call").exists()
    if failure in (None, "panic", "rebuilt"):
        assert (tmp_path / "python-call").read_text().strip() == "run --frozen python tests/test_rust_build_identity.py"
    else:
        assert not (tmp_path / "python-call").exists()


@pytest.mark.parametrize("name,target", [
    ("Test focused runtime logic", "-p safeyolo-proxy-runtime --lib"),
    ("Test the affected audit component", "-p safeyolo-audit-log"),
    ("Test the affected boot component", "-p safeyolo-boot"),
])
@pytest.mark.parametrize("failure", [False, True])
def test_focused_native_boundaries_preserve_component_and_caller_failures(tmp_path, name, target, failure):
    jobs = rust_workflow()["jobs"]
    steps = [step for key in ("focused-pr-rust-tests", "focused-pr-runtime-tests", "focused-pr-component-tests")
             for step in jobs[key]["steps"]]
    focused = next(step for step in steps if step.get("name") == name)
    assert not any("--test agent_api_audit" in step.get("run", "") or
                   "--test native_configuration" in step.get("run", "") or
                   "--test native_boot" in step.get("run", "") for step in steps)
    (tmp_path / "scripts").mkdir()
    cargo = tmp_path / "scripts/cargo_with_space.sh"
    work_results = "".join(f"test {witness} ... ok\n" for witness in WORK_POLICY_WITNESSES[2:])
    cargo.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "$FIXTURE_CALLS"\nprintf \'test agent_api::audit_tests::case ... ok\ntest agent_api::read_tests::case ... ok\ntest agent_api::agents_tests::case ... ok\ntest agent_api::declarations_tests::case ... ok\ntest agent_api::explain_tests::case ... ok\ntest agent_api::flow_details_tests::case ... ok\ntest agent_api::flows_tests::case ... ok\ntest agent_api::memory_tests::case ... ok\ntest agent_api::trace_tests::case ... ok\ntest tls::tests::case ... ok\ntest native_configuration_tests::case ... ok\ntest host_commands::boot_tests::case ... ok\ntest host_lifecycle::service_process::tests::case ... ok\ntest network_guard::trace_tests::case ... ok\ntest policy::watch::case ... ok\ntest service_catalog_tests::policy_watch::case ... ok\ntest policy_adoption_tests::case ... ok\ntest coord_rooms::work::tests::factory_tests::online_factory_selection_keeps_active_identities_until_activation ... ok\ntest coord_rooms::work::tests::automatic_tests::prerequisite_pending_revocation_retains_uncertainty_and_prevents_commit ... ok\n{work_results}test result: ok. 35 passed; 0 failed;\n\'\nif [ "$RUST_SOURCE" = true ]; then printf \'scheduled broker assertions reached: pending, rejected, active jobs and lifecycle\\n\'; fi\nexit "$FIXTURE_EXIT"\n')
    cargo.chmod(0o755)
    calls = tmp_path / "calls"
    for rust_source in (["true", "false"] if "runtime" in target else ["true"]):
        calls.unlink(missing_ok=True)
        environment = dict(os.environ, BASH_ENV=os.devnull, RUNNER_TEMP=str(tmp_path),
                           RUST_SOURCE=rust_source, COMPONENT_TESTS="false", RUNTIME_PRIVATE_TESTS="true",
                           RUNTIME_INTEGRATION_TESTS="false", RUNTIME_TEST_TARGETS="[]",
                           FIXTURE_CALLS=str(calls), FIXTURE_EXIT="23" if failure else "0")
        environment.pop("SAFEYOLO_COORD_NATS_BINARY", None)
        if rust_source == "true":
            environment["SAFEYOLO_COORD_NATS_BINARY"] = str(cargo)
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", focused["run"]],
            cwd=tmp_path, capture_output=True, text=True, env=environment, timeout=10,
        )
        assert result.returncode == (23 if failure else 0), result.stderr
        assert target in calls.read_text()
        expected_calls = 1 if failure else (5 if name == "Test focused runtime logic" else 2)
        assert len(calls.read_text().splitlines()) == expected_calls
    process = next(step for step in jobs["focused-pr-cli-contracts"]["steps"]
                   if step.get("name") == "Test native OAuth refresh process contracts")
    assert "cargo" not in process["run"] and "test_native_oauth_refresh.py" in process["run"]


def test_private_runtime_selection_does_not_prepare_nats():
    remaining, checks, _ = select_ci_checks.classify_native_inputs(
        ["proxy/component-tests/runtime/agent_api/agent_api_trace.rs"], "HEAD", "HEAD", "pull_request")
    assert remaining == []
    assert checks.get("runtime_private_tests") is True
    assert not checks.get("rust") and not checks.get("runtime_integration_tests")
    preparation = next(step for step in rust_workflow()["jobs"]["focused-pr-runtime-tests"]["steps"]
                       if step.get("name") == "Prepare the pinned NATS test binary")
    condition = preparation["if"]
    for key in ("rust", "runtime_integration_tests"):
        condition = condition.replace(f"needs.native-changes.outputs.{key}", repr(str(bool(checks.get(key))).lower()))
    assert not eval(condition.replace("||", "or"), {"__builtins__": {}}, {})


@pytest.mark.parametrize("missing", [
    "agent_api::audit_tests", "agent_api::read_tests", "agent_api::agents_tests", "agent_api::declarations_tests", "agent_api::explain_tests", "agent_api::flow_details_tests", "agent_api::flows_tests", "agent_api::memory_tests", "agent_api::trace_tests", "tls::tests", "native_configuration_tests", "host_commands::boot_tests", "host_lifecycle::service_process::tests", "network_guard::trace_tests", "policy::watch", "service_catalog_tests::policy_watch", "policy_adoption_tests",
    *WORK_POLICY_WITNESSES, "summary", "scheduled_broker",
])
def test_private_runtime_step_refuses_missing_test_witnesses(tmp_path, missing):
    step = next(step for step in rust_workflow()["jobs"]["focused-pr-runtime-tests"]["steps"]
                if step.get("name") == "Test focused runtime logic")
    runtime_output = [f"test {module}::case ... ok" for module in (
        "tls::tests", "native_configuration_tests", "host_lifecycle::service_process::tests", "network_guard::trace_tests", "policy::watch",
    ) if module != missing]
    runtime_output.append(f"test result: ok. {0 if missing == 'summary' else 10} passed; 0 failed;")
    jobs_signals_output = [f"test {module}::case ... ok" for module in (
        "policy_adoption_tests",
    ) if module != missing]
    jobs_signals_output.append(f"test result: ok. {0 if missing == 'summary' else 1} passed; 0 failed;")
    host_lifecycle_output = [f"test {module}::case ... ok" for module in (
        "host_commands::boot_tests",
    ) if module != missing]
    host_lifecycle_output.append(f"test result: ok. {0 if missing == 'summary' else 1} passed; 0 failed;")
    coord_output = [f"test {module}::case ... ok" for module in (
        "agent_api::audit_tests", "agent_api::read_tests", "agent_api::agents_tests", "agent_api::declarations_tests", "agent_api::explain_tests", "agent_api::flow_details_tests", "agent_api::flows_tests", "agent_api::memory_tests", "agent_api::trace_tests",
    ) if module != missing]
    coord_output.extend(f"test {witness} ... ok" for witness in WORK_POLICY_WITNESSES if witness != missing)
    if missing != "scheduled_broker":
        coord_output.append("scheduled broker assertions reached: pending, rejected, active jobs and lifecycle")
    coord_output.append(f"test result: ok. {0 if missing == 'summary' else 17} passed; 0 failed;")
    http_output = [f"test {module}::case ... ok" for module in (
        "service_catalog_tests::policy_watch",
    ) if module != missing]
    http_output.append(f"test result: ok. {0 if missing == 'summary' else 1} passed; 0 failed;")
    runtime_report = tmp_path / "cargo-output-runtime"
    jobs_signals_report = tmp_path / "cargo-output-jobs-signals"
    host_lifecycle_report = tmp_path / "cargo-output-host-lifecycle"
    coord_report = tmp_path / "cargo-output-coord"
    http_report = tmp_path / "cargo-output-http"
    runtime_report.write_text("\n".join(runtime_output) + "\n")
    jobs_signals_report.write_text("\n".join(jobs_signals_output) + "\n")
    host_lifecycle_report.write_text("\n".join(host_lifecycle_output) + "\n")
    coord_report.write_text("\n".join(coord_output) + "\n")
    http_report.write_text("\n".join(http_output) + "\n")
    (tmp_path / "scripts").mkdir()
    cargo = tmp_path / "scripts/cargo_with_space.sh"
    cargo.write_text(
        "#!/bin/sh\n"
        f'case "$*" in *"-p safeyolo-http-proxy"*) cat {shlex.quote(str(http_report))} ;; '
        f'*"-p safeyolo-coord-runtime"*) cat {shlex.quote(str(coord_report))} ;; '
        f'*"-p safeyolo-host-lifecycle"*) cat {shlex.quote(str(host_lifecycle_report))} ;; '
        f'*"-p safeyolo-jobs-signals"*) cat {shlex.quote(str(jobs_signals_report))} ;; '
        f'*) cat {shlex.quote(str(runtime_report))} ;; esac\n'
    )
    cargo.chmod(0o755)
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path,
                            env=dict(os.environ, BASH_ENV=os.devnull, RUNNER_TEMP=str(tmp_path), SAFEYOLO_COORD_NATS_BINARY=str(cargo),
                                     RUST_SOURCE="true", COMPONENT_TESTS="false", RUNTIME_PRIVATE_TESTS="true",
                                     RUNTIME_INTEGRATION_TESTS="false", RUNTIME_TEST_TARGETS="[]"),
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert (tmp_path / "runtime-unit-tests.txt").read_text() == (
        runtime_report.read_text() + jobs_signals_report.read_text() + host_lifecycle_report.read_text() + coord_report.read_text() + http_report.read_text()
    )



@pytest.mark.parametrize("failure", [None, "preparation", "build", "project", "package", "policy", "factory", "host", "cancelled"])
def test_installed_linux_groups_retain_results_before_later_failures(tmp_path, failure):
    run_installed_group_controls(tmp_path, failure)


def run_installed_group_controls(tmp_path, failure, retained_reports=None):
    """Exercise the workflow shell and upload inputs without compiling or running the product.

    A caller may supply retained policy/factory reports for the original-run
    visibility demonstration. Those bytes remain original evidence, not a new test run.
    """
    jobs = rust_workflow()["jobs"]
    steps = jobs["focused-pr-installed-contracts"]["steps"]
    build = next(step for step in steps if step.get("id") == "linux_host_inputs")
    tests = next(step for step in steps if step.get("name") == "Test installed native policy commands")
    package = next(step for step in steps if step.get("id") == "installed_package")
    assert steps.index(build) < steps.index(package) < steps.index(tests)
    assert package["if"] == "!cancelled() && steps.linux_host_inputs.outcome == 'success'"
    assert sum("time scripts/build_host_packages.sh --directory" in step.get("run", "") for step in steps) == 1
    assert steps.index(build) < steps.index(tests)
    diagnostics = next(step for step in steps if step.get("name") == "Retain runtime preparation and installed policy diagnostics")
    assert steps.index(tests) < steps.index(diagnostics)
    discovery = next(step for step in jobs["focused-pr-cli-contracts"]["steps"]
                     if step.get("name") == "Test native human CLI contracts")
    assert discovery["if"] == "needs.native-changes.outputs.rust == 'true'"
    assert "uv run --frozen pytest -v tests/proxy_contracts/test_native_human_cli.py " in discovery["run"]
    assert "focused-pr-build" in jobs["focused-pr-cli-contracts"]["needs"]
    assert "focused-pr-build" in jobs["focused-pr-installed-contracts"]["needs"]
    assert "strategy" not in jobs["focused-pr-installed-contracts"]
    commands = tmp_path / "commands"
    commands.mkdir()
    uv = commands / "uv"
    uv.write_text(f'#!{sys.executable}\n' + '''import json, os, shutil, sys
from pathlib import Path
args = sys.argv[1:]
report = Path(args[args.index("--junitxml") + 1])
group = report.stem.removeprefix("native-")
with open(os.environ["FIXTURE_UV_CALLS"], "a") as stream:
    stream.write(json.dumps({"args": args, "bundle": os.environ.get("SAFEYOLO_NATIVE_BUNDLE")}) + "\\n")
original = Path(os.environ["FIXTURE_RETAINED_REPORTS"]) / report.name
if os.environ["FIXTURE_RETAINED_REPORTS"] and original.exists():
    shutil.copyfile(original, report)
else:
    count = 7 if group == "factory" else 1
    failed = int(os.environ["FIXTURE_FAILURE"] == group)
    report.write_text(f'<testsuites><testsuite tests="{count}" failures="{failed}" errors="0" skipped="0"/></testsuites>')
if group == "host":
    print("host running", flush=True)
    input()
sys.exit(23 if os.environ["FIXTURE_FAILURE"] == group else 0)
''')
    uv.chmod(0o755)
    calls = tmp_path / "uv-calls"
    environment = dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}",
                       BASH_ENV=os.devnull, RUNNER_TEMP=str(tmp_path),
                       FIXTURE_UV_CALLS=str(calls),
                       FIXTURE_FAILURE=failure or "", FIXTURE_RETAINED_REPORTS=str(retained_reports or ""),
                       SAFEYOLO_BUILD_REVISION="c77128a96b7e70cebbafd0eb3a2c63380a461363",
                       GITHUB_SERVER_URL="https://github.com", GITHUB_REPOSITORY="craigbalding/safeyolo",
                       GITHUB_RUN_ID="47519667490", GITHUB_RUN_ATTEMPT="1",
                       GITHUB_STEP_SUMMARY=str(tmp_path / "summary.md"))
    environment.pop("SAFEYOLO_NATIVE_BUNDLE", None)
    outcomes = {"linux_host_inputs": "failure" if failure == "build" else "skipped" if failure == "preparation" else "success",
                "installed_package": "failure" if failure == "package" else "skipped" if failure in ("preparation", "build") else "success"}
    failed = failure in ("preparation", "build", "project", "package")
    artifacts = tmp_path / "artifacts"
    early_factory = None
    for step in steps[steps.index(tests):steps.index(diagnostics)]:
        assert not step.get("continue-on-error")
        condition = step["if"]
        if step.get("id", "").startswith("installed_") and step is not build:
            producer = "installed_package" if step.get("id") == "installed_policy" else "linux_host_inputs"
            assert condition == f"!cancelled() && steps.{producer}.outcome == 'success'"
        # Actions adds success() only when there is no explicit status function.
        admitted = not failed or "cancelled()" in condition or "always()" in condition
        condition = condition.replace("!cancelled()", shlex.quote(str(failure != "cancelled")) + " == 'True'")
        condition = condition.replace("always()", "'true' == 'true'")
        condition = condition.replace("needs.native-changes.outputs.rust", "'true'")
        for step_id, outcome in outcomes.items():
            condition = condition.replace(f"steps.{step_id}.outcome", shlex.quote(outcome))
        check = subprocess.run(["bash", "-e", "-c", f"[[ {condition} ]]"],
                               capture_output=True, text=True, env=environment)
        assert check.returncode in (0, 1), check.stderr
        if not admitted or check.returncode:
            if "id" in step:
                outcomes[step["id"]] = "skipped"
            continue
        if "uses" in step:
            assert step["uses"].startswith("actions/upload-artifact@")
            assert step["with"]["if-no-files-found"] == "error"
            target = artifacts / step["with"]["name"]
            target.mkdir(parents=True)
            # Retain exactly the action's inputs at this workflow position.
            for path in step["with"]["path"].splitlines():
                source = Path(path.replace("${{ runner.temp }}", str(tmp_path)))
                if source.exists():
                    shutil.copyfile(source, target / source.name)
            assert list(target.glob("*-result.md"))
            continue
        script = tmp_path / "installed-step.sh"
        script.write_text(step["run"])
        step_env = dict(environment)
        if "env" in step:
            reference = step["env"]["TEST_OUTCOME"].removeprefix("${{ steps.").removesuffix(".outcome }}")
            step_env["TEST_OUTCOME"] = outcomes[reference]
        # Default hosted Linux shell is bash -e; explicit bash adds pipefail.
        shell = ["bash", "--noprofile", "--norc", "-eo", "pipefail"] if step.get("shell") == "bash" else ["bash", "-e"]
        with subprocess.Popen(shell + [str(script)], cwd=tmp_path, env=step_env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
            if step.get("id") == "installed_host":
                assert process.stdout.readline() == "host running\n"
                assert process.poll() is None
                report = artifacts / "native-factory-results" / "native-factory.xml"
                early_factory = report.read_bytes()
                suites = ET.fromstring(early_factory).findall("testsuite")
                assert sum(int(suite.attrib["tests"]) for suite in suites) == 7
                assert (artifacts / "native-factory-results" / "native-factory-result.md").exists()
            _, stderr = process.communicate("finish\n", timeout=10)
            status = process.returncode
        if "id" in step:
            outcomes[step["id"]] = "success" if status == 0 else "failure"
        failed = failed or status != 0
        assert status == (23 if step.get("id") == f"installed_{failure}" else 0), stderr
    assert failed == (failure not in (None, "cancelled"))
    build_steps = jobs["focused-pr-build"]["steps"]
    assert sum("--bin safeyolo --bin safeyolo-coord --bin safeyolo-proxy" in step.get("run", "") for step in build_steps) == 1
    selected_groups = set() if failure in ("preparation", "build", "cancelled") else {"policy", "factory", "host"}
    if failure == "package":
        selected_groups.remove("policy")
    executed = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    assert len(executed) == len(selected_groups)
    if selected_groups:
        assert [row["bundle"] for row in executed] == ([str(tmp_path / "uds-host-package")] if "policy" in selected_groups else []) + [None, None]
    for group in ("policy", "factory", "host"):
        selected = group in selected_groups
        report_name = f"native-{group}.xml"
        assert report_name in diagnostics["with"]["path"]
        result = artifacts / f"native-{group}-results" / f"native-{group}-result.md"
        assert ("never ran" in result.read_text()) == (not selected)
        assert environment["SAFEYOLO_BUILD_REVISION"] in result.read_text()
        assert "/actions/runs/47519667490/attempts/1" in result.read_text()
        assert (result.parent / report_name).exists() == selected
        if selected:
            assert ("failure" if failure == group else "success") in result.read_text()
    return early_factory, outcomes


@pytest.mark.parametrize("failure", [None, "build", "fixture"])
def test_quick_coord_fixture_preserves_producer_and_consumer_failures(tmp_path, failure):
    """Run the workflow commands with controlled build and pytest exits."""
    jobs = rust_workflow()["jobs"]
    build = next(step for step in jobs["focused-pr-build"]["steps"] if step.get("id") == "linux_host_inputs")
    fixture = next(step for step in jobs["focused-pr-cli-contracts"]["steps"]
                   if step.get("name") == "Test current native Coord fixture boundaries")
    assert "focused-pr-build" in jobs["focused-pr-cli-contracts"]["needs"]
    assert not build.get("continue-on-error") and not fixture.get("continue-on-error")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    cargo = scripts / "cargo_with_space.sh"
    cargo.write_text('#!/bin/sh\nset -e\nprintf "native preparation\\n"\n'
                     '[ "$FIXTURE_BUILD_EXIT" = 0 ] || exit "$FIXTURE_BUILD_EXIT"\n'
                     'mkdir -p proxy/target/release\nprintf "fixture binary" > proxy/target/release/safeyolo\n')
    cargo.chmod(0o755)
    commands = tmp_path / "commands"
    commands.mkdir()
    uv = commands / "uv"
    uv.write_text('#!/bin/sh\nprintf "%s\\n" "$*" > "$FIXTURE_UV_CALLS"\n'
                  'printf "fixture command diagnostic\\n" >&2\nexit "$FIXTURE_TEST_EXIT"\n')
    uv.chmod(0o755)
    tools = tmp_path / "tools"
    tools.mkdir()
    shutil.copyfile(WORKFLOW.parents[2] / "tools/review_evidence.py", tools / "review_evidence.py")
    (tmp_path / ".gitignore").write_text("*\n")
    subprocess.run(["git", "init", "-q", "--template="], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "-f", ".gitignore"], cwd=tmp_path, check=True)
    subprocess.run(["git", "-c", "user.name=CI test", "-c", "user.email=ci@example.invalid",
                    "commit", "-qm", "fixture"], cwd=tmp_path, check=True)
    calls = tmp_path / "uv-calls"
    result = subprocess.run(
        ["bash", "-e", "-c", build["run"] + "\n" + fixture["run"]], cwd=tmp_path,
        capture_output=True, text=True,
        env=dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}", BASH_ENV=os.devnull,
                 RUNNER_TEMP=str(tmp_path), FIXTURE_BUILD_EXIT="29" if failure == "build" else "0",
                 FIXTURE_TEST_EXIT="23" if failure == "fixture" else "0", FIXTURE_UV_CALLS=str(calls)),
    )
    assert "native preparation" in result.stdout
    # The recorder reports a failed build with exit 1 and retains Cargo's error.
    assert result.returncode == {None: 0, "build": 1, "fixture": 23}[failure]
    if failure == "build":
        assert "non-zero exit status 29" in result.stderr
        assert not calls.exists()
    else:
        assert calls.read_text().splitlines() == ["run --frozen pytest -q tests/test_proxy_rust_coord_fixture.py"]
        assert "fixture command diagnostic" in result.stderr


@pytest.mark.parametrize("packages,architecture,source,ref,expected", [
    (True, "all", "a" * 40, "refs/heads/master", ["amd64", "arm64"]),
    (True, "amd64", "a" * 40, "refs/heads/master", ["amd64"]),
    (True, "arm64", "a" * 40, "refs/heads/master", ["arm64"]),
    (False, "amd64", "", "refs/heads/master", ["amd64", "arm64"]),
    (False, "", "", "refs/heads/ci/proxy-rust-620", ["amd64", "arm64"]),
    (True, "all", "", "refs/heads/master", None),
    (True, "all", "master", "refs/heads/master", None),
    (True, "all", "a" * 7, "refs/heads/master", None),
    (True, "all", "b" * 40, "refs/heads/master", None),
    (True, "all", "a" * 40, "refs/heads/feature", None),
    (True, "all", "a" * 40, "refs/tags/master", None),
    (True, "x86_64", "a" * 40, "refs/heads/master", None),
    (True, 'arm64"; exit 0; #', "a" * 40, "refs/heads/master", None),
    (True, "all", "$(exit 0)", "refs/heads/master", None),
])
def test_package_dispatch_selects_exact_source_before_starting_producers(
    tmp_path, packages, architecture, source, ref, expected
):
    job = rust_workflow()["jobs"]["package-inputs"]
    step = next(step for step in job["steps"] if step.get("id") == "select")
    assert step["env"] == {
        "PACKAGES_ONLY": "${{ github.event_name == 'workflow_dispatch' && inputs.packages_only }}",
        "SOURCE_REVISION": "${{ inputs.source_revision }}",
        "PACKAGE_ARCHITECTURE": "${{ inputs.package_architecture }}",
        "DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}",
    }
    assert "${{" not in step["run"]
    output = tmp_path / "github-output"
    result = subprocess.run(["bash", "-eo", "pipefail", "-c", step["run"]],
                            env={**os.environ, "PACKAGES_ONLY": str(packages).lower(),
                                 "SOURCE_REVISION": source, "PACKAGE_ARCHITECTURE": architecture,
                                 "DEFAULT_BRANCH": "master", "GITHUB_REF": ref, "GITHUB_SHA": "a" * 40,
                                 "GITHUB_OUTPUT": str(output)},
                            capture_output=True, text=True, timeout=10)
    if expected is None:
        assert result.returncode != 0 and "::error::" in result.stdout, result
        assert not output.exists()
    else:
        assert result.returncode == 0, result.stderr
        assert json.loads(output.read_text().removeprefix("architectures=")) == expected


def test_package_dispatch_keeps_existing_producer_identity_profile_and_retention():
    workflow = rust_workflow()
    inputs = workflow[True]["workflow_dispatch"]["inputs"]
    assert inputs["packages_only"]["default"] is False
    assert inputs["policy_proxy_only"]["default"] is False
    assert inputs["package_architecture"]["options"] == ["all", "amd64", "arm64"]
    job = workflow["jobs"]["guest-inputs"]
    assert job["needs"] == "package-inputs"
    assert workflow["jobs"]["package-inputs"]["outputs"]["architectures"] == "${{ steps.select.outputs.architectures }}"
    assert job["strategy"]["matrix"]["architecture"] == "${{ fromJSON(needs.package-inputs.outputs.architectures) }}"
    assert job["uses"] == "./.github/workflows/guest-test-inputs.yml"
    assert job["with"] == {
        "revision": "${{ github.event.pull_request.head.sha || github.sha }}",
        "profile": "production", "architecture": "${{ matrix.architecture }}",
        "host_inputs": True, "retain_packages": True,
    }
    assert workflow["permissions"] == {"contents": "read"}
    assert "continue-on-error" not in job


@pytest.mark.parametrize("workflow_name", ["ci.yml", "proxy-rust.yml"])
def test_linux_input_callers_pin_the_supported_ubuntu_runtime_baseline(workflow_name):
    workflow = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name(workflow_name).read_text())
    caller = workflow["jobs"]["guest-inputs"]
    assert caller["uses"] == "./.github/workflows/guest-test-inputs.yml"
    assert caller["with"]["architecture"] == "${{ matrix.architecture }}"
    assert caller["with"]["profile"] == "production"
    shared = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name("guest-test-inputs.yml").read_text())
    assert shared[True]["workflow_call"]["inputs"]["architecture"]["default"] == "amd64"
    build = shared["jobs"]["build"]
    assert build["runs-on"] == (
        "${{ inputs.architecture == 'arm64' && 'ubuntu-24.04-arm' || 'ubuntu-24.04' }}"
    )
    steps = {step.get("name"): step for step in build["steps"]}
    package = steps["Retain complete Linux production bundle"]["run"]
    # Acquire tmux on the same baseline as the host build and package assembly.
    assert 'sudo -n apt-get "${apt_sources[@]}" -o Acquire::Retries=3 install -y -qq --no-install-recommends tmux' in steps["Install patched runtime build dependencies"]["run"]
    assert '--artifacts proxy/target/release --guest-artifacts guest/command/target/release' in package
    assert '--runtime-artifacts "$(dirname "$(command -v tmux)")"' in package
    assert '--hyperlight-artifacts "$RUNNER_TEMP/hyperlight" --profile production' in package


def test_coord_input_publisher_uses_the_documented_linux_baseline() -> None:
    jobs = rust_workflow()["jobs"]
    assert jobs["coord-client"]["runs-on"] == "${{ matrix.os }}"
    for name in ("Record the required host and guest Coord inputs", "Retain the required host and guest Coord inputs"):
        scoped = next(step for step in jobs["coord-client"]["steps"] if step.get("name") == name)
        shared = next(step for step in jobs["focused-pr-build"]["steps"] if step.get("name") == name)
        scoped_guard = scoped["if"]
        assert "github.ref_name == github.event.repository.default_branch" in scoped_guard
        assert "needs.native-changes.outputs.coord_source == 'true'" in scoped_guard
        assert shared == scoped | {"if": scoped_guard.replace(
            "runner.os == 'Linux'", "needs.native-changes.outputs.shared_linux_coord == 'true'")}


def test_full_matrix_is_overnight_or_explicit_and_uses_the_exact_head() -> None:
    job = rust_workflow()["jobs"]["contracts"]
    assert " ".join(job["if"].split()) == (
        "github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only && !inputs.pull_request)"
    )
    assert job["strategy"]["matrix"]["os"] == ["ubuntu-latest", "macos-latest"]
    checkout = job["steps"][0]
    expected_head = "${{ github.event.pull_request.head.sha || github.sha }}"
    assert checkout["with"]["ref"] == expected_head
    assert job["steps"][1]["env"]["EXPECTED_HEAD"] == expected_head
    assert "git rev-parse HEAD" in job["steps"][1]["run"]
    steps = {step.get("name"): step for step in job["steps"]}
    assert steps["Test the Rust proxy"]["timeout-minutes"] == (
        "${{ matrix.os == 'macos-latest' && 20 || 15 }}"
    )
    assert steps["Check build identity and panic backtraces"]["run"] == (
        "uv run --frozen python tests/test_rust_build_identity.py"
    )
    assert steps["Stop the native Coord fixture"]["if"] == "always()"
    peer = steps["Provide the macOS owned HTTP peer addresses"]
    assert peer["if"] == "matrix.os == 'macos-latest'"
    assert "ifconfig lo0 alias 127.0.0.2" in peer["run"]
    assert "ifconfig lo0 alias 127.0.0.3" in peer["run"]
    assert job["steps"].index(peer) < job["steps"].index(
        steps["Run native proxy component contracts"]
    )
    short_tmp = "${{ matrix.os == 'macos-latest' && '--basetemp=/tmp/sy-rs' || '' }}"
    assert steps["Run native proxy component contracts"]["env"][
        "PYTEST_ADDOPTS"
    ] == short_tmp
    assert (
        "--proxy-backend rust"
        in steps["Run native proxy component contracts"]["run"]
    )


def test_full_matrix_uses_only_the_native_proxy() -> None:
    steps = rust_workflow()["jobs"]["contracts"]["steps"]
    named = {step.get("name"): step for step in steps}
    assert named["Install uv"]["with"]["version"] == "0.12.8"
    installation = named["Install the native CLI test environment"]["run"]
    assert "uv python install 3.12.14" in installation
    assert "uv sync --frozen --group dev --python 3.12.14" in installation
    assert named["Test the Rust proxy"]["env"]["SAFEYOLO_PYTHON"] == (
        "${{ github.workspace }}/.venv/bin/python"
    )
    rendered = str(steps)
    assert "--proxy-backend python" not in rendered
    native_tests = named["Test the Rust proxy"]["run"].splitlines()
    assert f"../scripts/cargo_with_space.sh {MAC_TEST_CONFIG} test --release --locked" in native_tests
    assert f"../scripts/cargo_with_space.sh {MAC_TEST_CONFIG} test --release --locked --test native_signals -- --ignored" in native_tests
    assert "test --release --locked -- --ignored" not in rendered
    assert "git fetch --no-tags --depth=1 origin" not in rendered
    assert "SAFEYOLO_PYTHON_SOURCE" not in rendered


def test_overnight_compilation_prepares_shared_outputs_then_keeps_all_release_targets():
    job = rust_workflow()["jobs"]["contracts"]
    steps = {step.get("name"): step for step in job["steps"]}
    library = steps["Compile Rust library contract target"]
    binaries = steps["Compile Rust binary contract targets"]
    integration = steps["Compile Rust agent API and native contract targets"]
    complete = steps["Compile Rust contract executables"]
    assert library["run"] == (
        f"../scripts/cargo_with_space.sh {MAC_TEST_CONFIG} test --release --locked "
        "--lib --no-run --timings --verbose"
    )
    assert binaries["run"] == (
        f"../scripts/cargo_with_space.sh {MAC_TEST_CONFIG} test --release --locked "
        "--bins --test version --no-run --timings --verbose"
    )
    assert integration["run"] == (
        f"../scripts/cargo_with_space.sh {MAC_TEST_CONFIG} test --release --locked "
        "-p safeyolo-proxy --test 'native*' --no-run --timings --verbose"
    )
    assert complete["run"] == (
        f"../scripts/cargo_with_space.sh {MAC_TEST_CONFIG} test --release --locked --no-run --timings --verbose\n"
        'printf \'SAFEYOLO_CONTRACT_TESTS_COMPILED=true\\n\' >> "$GITHUB_ENV"\n'
    )
    for step in (library, binaries, integration, complete):
        assert step["working-directory"] == "proxy"
        assert step["timeout-minutes"] == "${{ matrix.os == 'macos-latest' && 20 || 25 }}"
        assert step["env"] == {"SAFEYOLO_PYTHON": "${{ github.workspace }}/.venv/bin/python"}
        assert "if" not in step
        assert not step.get("continue-on-error")
    execution = steps["Test the Rust proxy"]["run"]
    test_calls = [line.strip() for line in execution.splitlines()
                  if "cargo_with_space.sh" in line and " test " in line]
    assert len(test_calls) == 6
    assert all(line.count(MAC_TEST_CONFIG) == 1 for line in test_calls)
    production = steps["Download matching production host test inputs"]["with"]
    assert "run-id" not in production
    assert production["path"] == "${{ runner.temp }}/native-host-inputs"
    assert not any(" build " in line for line in execution.splitlines())
    ordered = [steps[name] for name in (
        "Select the matching host executables", "Compile Rust library contract target",
        "Compile Rust binary contract targets",
        "Compile Rust agent API and native contract targets",
        "Compile Rust contract executables", "Retain Rust compilation timings",
        "Start the native Coord fixture", "Test the Rust proxy",
    )]
    assert [job["steps"].index(step) for step in ordered] == sorted(
        job["steps"].index(step) for step in ordered
    )
    timings = steps["Retain Rust compilation timings"]
    assert timings["if"] == "always()"
    assert timings["with"]["path"] == "proxy/target/cargo-timings/*.html"
    assert timings["with"]["if-no-files-found"] == "ignore"
    execution = steps["Test the Rust proxy"]["run"]
    assert f"../scripts/cargo_with_space.sh {MAC_TEST_CONFIG} test --release --locked\n" in execution
    assert "inventory::native_inventory_uses_current_grants_and_fixture_provider_evidence_across_restart -- --exact --ignored" in execution
    assert "../scripts/cargo_with_space.sh build --release --locked --bins" not in execution


@pytest.mark.parametrize("macos", [False, True], ids=["linux", "macos"])
@pytest.mark.parametrize("cargo_status", [0, 23], ids=["compiled", "refused"])
def test_overnight_compile_and_execution_keep_the_same_profile_and_failures(tmp_path, macos, cargo_status):
    steps = rust_workflow()["jobs"]["contracts"]["steps"]
    selected = [step for step in steps if step.get("name", "").startswith("Compile Rust ")
                or step.get("name") == "Test the Rust proxy"]
    scripts, proxy = tmp_path / "scripts", tmp_path / "proxy"
    scripts.mkdir()
    proxy.mkdir()
    calls = tmp_path / "calls.jsonl"
    environment = tmp_path / "job-env"
    cargo = scripts / "cargo_with_space.sh"
    cargo.write_text(f"#!{sys.executable}\nimport json, os, sys\n"
                     "with open(os.environ['CALLS'], 'a') as log:\n"
                     "    log.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                     "sys.exit(int(os.environ['CARGO_STATUS']))\n")
    cargo.chmod(0o755)
    config = [
        "--config", "profile.release.package.safeyolo-proxy.opt-level=0",
        "--config", "profile.release.package.safeyolo-proxy-runtime.opt-level=0",
        "--config", "profile.release.package.safeyolo-jobs-signals.opt-level=0",
        "--config", "profile.release.package.safeyolo-host-lifecycle.opt-level=0",
        "--config", "profile.release.package.safeyolo-coord-runtime.opt-level=0",
        "--config", "profile.release.package.safeyolo-http-proxy.opt-level=0",
        "--config", "profile.release.package.safeyolo-proxy-app.opt-level=0",
        "--config", "profile.release.package.safeyolo-admin-api.opt-level=0",
        "--config", "profile.release.package.safeyolo-host.opt-level=0",
        "--config", "profile.release.package.safeyolo-cli-commands.opt-level=0",
    ] if macos else []
    for step in selected:
        calls.write_text("")
        environment.unlink(missing_ok=True)
        command = step["run"].replace(MAC_TEST_CONFIG, shlex.join(config))
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-c", command], cwd=proxy,
            env=dict(os.environ, BASH_ENV=os.devnull, RUNNER_TEMP=str(tmp_path),
                     CALLS=str(calls), CARGO_STATUS=str(cargo_status), GITHUB_ENV=str(environment)),
            capture_output=True, text=True,
        )
        assert result.returncode == cargo_status, result.stderr
        assert environment.exists() == (step["name"] == "Compile Rust contract executables" and cargo_status == 0)
        if environment.exists():
            assert environment.read_text() == "SAFEYOLO_CONTRACT_TESTS_COMPILED=true\n"
        arguments = [json.loads(line) for line in calls.read_text().splitlines()]
        assert len(arguments) == (6 if step["name"] == "Test the Rust proxy" and not cargo_status else 1)
        assert all(args[:len(config) + 3] == [*config, "test", "--release", "--locked"] for args in arguments)


def test_overnight_compile_cache_change_keeps_native_selection(monkeypatch):
    before, after = rust_workflow(), rust_workflow()
    job = before["jobs"]["contracts"]
    assert job["env"].pop("SAFEYOLO_CONTRACT_TESTS_COMPILED") == "false"
    for step in job["steps"]:
        if "run" in step:
            step["run"] = step["run"].replace("opt-level=0", "opt-level=1")
        if step.get("name") == "Compile Rust contract executables":
            step.pop("id", None)
            step["run"] = step["run"].splitlines()[0]
        if "if" in step:
            step["if"] = step["if"].replace("env.SAFEYOLO_CONTRACT_TESTS_COMPILED == 'true' && ", "")
    monkeypatch.setattr(select_ci_checks, "read_native_workflow",
                        lambda revision, path: before if revision == "base" else after)
    assert select_ci_checks.native_workflow_checks("base", "candidate", "push") == dict.fromkeys(
        select_ci_checks.FULL_NATIVE_CHECKS, True
    )


@pytest.mark.parametrize("compiled", ["true", "false", "failure", ""])
@pytest.mark.parametrize("hit", ["true", "false"])
def test_overnight_cache_save_requires_completed_compilation(compiled, hit):
    steps = {step.get("name"): step for step in rust_workflow()["jobs"]["contracts"]["steps"]}
    prune = steps["Prune superseded macOS incremental sessions"]
    save = steps["Save macOS workspace outputs"]
    assert prune["if"] == save["if"]
    condition = save["if"].removeprefix("${{").removesuffix("}}").strip()
    condition = condition.replace("!cancelled()", "true")
    condition = condition.replace("env.SAFEYOLO_CONTRACT_TESTS_COMPILED", shlex.quote(compiled))
    condition = condition.replace("steps.macos_rust_cache.outcome", "success")
    condition = condition.replace("steps.macos_rust_cache.outputs.cache-hit", shlex.quote(hit))
    result = subprocess.run(["bash", "-e", "-c", f"[[ {condition} ]]"],
                            capture_output=True, text=True)
    assert result.returncode == (0 if compiled == "true" and hit == "false" else 1), result.stderr


@pytest.mark.parametrize("macos", [False, True], ids=["linux", "macos"])
@pytest.mark.parametrize("package_exit", [0, 19], ids=["prepared", "refused"])
def test_overnight_harness_callers_receive_prepared_native_inputs(tmp_path, macos, package_exit):
    job = rust_workflow()["jobs"]["contracts"]
    steps = {step.get("name"): step for step in job["steps"]}
    consumer = steps["Run native proxy component contracts"]
    assert consumer["shell"] == "bash"
    assert "if" not in consumer
    for producer in ("Select the matching host executables", "Restore Linux guest executable permissions",
                     "Start the native Coord fixture", "Prepare macOS VM package inputs"):
        assert job["steps"].index(steps[producer]) < job["steps"].index(consumer)

    commands, scripts = tmp_path / "commands", tmp_path / "scripts"
    commands.mkdir()
    scripts.mkdir()
    calls = tmp_path / "calls.jsonl"
    recorder = (
        f"#!{sys.executable}\nimport json, os, pathlib, sys\n"
        f"with pathlib.Path({str(calls)!r}).open('a') as output:\n"
        "    output.write(json.dumps({'command': pathlib.Path(sys.argv[0]).name, 'args': sys.argv[1:],\n"
        "        'inputs': {key: os.environ.get(key) for key in "
        "('SAFEYOLO_TEST_NATIVE_CLI', 'SAFEYOLO_NATIVE_BUNDLE', 'SAFEYOLO_COORD_NATS_BINARY')}}) + '\\n')\n"
    )
    package = scripts / "build_host_packages.sh"
    package.write_text(recorder + f"raise SystemExit({package_exit})\n")
    uv = commands / "uv"
    uv.write_text(recorder)
    for path in (package, uv, commands / "tmux", tmp_path / "nats-server"):
        if not path.exists():
            path.touch()
        path.chmod(0o755)
    # Match hosted Bash without the sandbox's PATH-changing startup file.
    environment = dict(os.environ, BASH_ENV=os.devnull,
                       PATH=f"{commands}:{os.environ['PATH']}", RUNNER_TEMP=str(tmp_path),
                       SAFEYOLO_NATIVE_ARTIFACTS="/prepared/host", SAFEYOLO_GUEST_ARTIFACTS="/prepared/guest",
                       SAFEYOLO_NATIVE_VM_ARTIFACTS="/prepared/vm" if macos else "",
                       SAFEYOLO_NATIVE_CLI="/prepared/host/safeyolo",
                       SAFEYOLO_COORD_NATS_BINARY=str(tmp_path / "nats-server"))
    result = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", consumer["run"]],
                            cwd=tmp_path, env=environment, capture_output=True, text=True, timeout=10)
    assert result.returncode == package_exit, result.stderr
    observed = [json.loads(line) for line in calls.read_text().splitlines()]
    bundle = str(tmp_path / "native-contract-bundle")
    assert observed[0]["command"] == "build_host_packages.sh"
    assert observed[0]["args"] == [
        "--directory", bundle, "--artifacts", "/prepared/host", "--guest-artifacts", "/prepared/guest",
        "--runtime-artifacts", str(commands), "--profile", "production",
    ] + (["--vm-artifacts", "/prepared/vm"] if macos else [])
    if package_exit:
        assert len(observed) == 1
        return
    assert len(observed) == 3
    for call in observed[1:]:
        assert call["inputs"] == {"SAFEYOLO_TEST_NATIVE_CLI": "/prepared/host/safeyolo",
                                  "SAFEYOLO_NATIVE_BUNDLE": bundle,
                                  "SAFEYOLO_COORD_NATS_BINARY": str(tmp_path / "nats-server")}
    assert observed[1]["args"] == ["run", "--frozen", "pytest", "-q"] + [
        f"tests/test_blackbox_harness.py::{name}" for name in (
            "test_prepared_inputs_reach_native_lifecycle_with_fresh_state",
            "test_shared_approval_transport_keeps_owned_selection_when_preparation_fails",
            "test_blackbox_coord_binding_reaches_real_native_start_and_restart",
            "test_access_launcher_targets_match_selected_guest_requests",
            "test_lifecycle_owner_prepares_pinned_nats_on_independent_ports",
        )
    ]
    assert observed[2]["args"] == ["run", "--frozen", "pytest", "-q", "tests/proxy_contracts", "--proxy-backend", "rust"]


def test_overnight_host_selection_exports_the_downloaded_coord(tmp_path):
    job = rust_workflow()["jobs"]["contracts"]
    assert "SAFEYOLO_COORD_TEST_BINARY" not in job["env"]
    step = next(step for step in job["steps"] if step.get("name") == "Select the matching host executables")
    directory = tmp_path / "native-host-inputs"
    directory.mkdir()
    for binary in ("safeyolo", "safeyolo-coord", "safeyolo-proxy"):
        (directory / binary).touch()
    environment = tmp_path / "job-env"
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path,
                            capture_output=True, text=True,
                            env=dict(os.environ, BASH_ENV=os.devnull, RUNNER_TEMP=str(tmp_path),
                                     GITHUB_ENV=str(environment)))
    assert result.returncode == 0, result.stderr
    exported = dict(line.split("=", 1) for line in environment.read_text().splitlines())
    assert exported == {
        "SAFEYOLO_RUST_PROXY": str(directory / "safeyolo-proxy"),
        "SAFEYOLO_NATIVE_CLI": str(directory / "safeyolo"),
        "SAFEYOLO_COORD_TEST_BINARY": str(directory / "safeyolo-coord"),
        "SAFEYOLO_NATIVE_ARTIFACTS": str(directory),
    }
    assert os.access(exported["SAFEYOLO_COORD_TEST_BINARY"], os.X_OK)


def test_existing_graph_integrity_check_runs_for_quick_cli_and_before_guest_compilation():
    ci = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name("ci.yml").read_text())
    inputs = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name("guest-test-inputs.yml").read_text())
    for job, check_name, following in (
        (ci["jobs"]["test-cli"], "Check acceptance tool source bindings", "Quick CLI checks"),
        (inputs["jobs"]["build"], "Check acceptance tool source bindings before compilation", "Build Linux guest executables and receipts"),
    ):
        steps = {step.get("name"): step for step in job["steps"]}
        check = steps[check_name]
        if check_name == "Check acceptance tool source bindings":
            assert check["if"] == "needs.ci-changes.outputs.cli == 'true'"
            assert check["if"] in steps[following]["if"]
        else:
            assert "if" not in check
        assert 'runpy.run_path("cli/tests/test_host_setup_scripts.py")' in check["run"]
        assert 'test_safeyolo_acceptance_graph_tool_hashes_match_sources' in check["run"]
        assert job["steps"].index(check) < job["steps"].index(steps[following])
    producer = inputs["jobs"]["build"]["steps"]
    check = next(step for step in producer if step.get("name") == "Check acceptance tool source bindings before compilation")
    assert "uv export --frozen --only-group dev" in check["run"]
    assert '"--require-hashes"' in check["run"]
    assert 'if package["name"] in ("pytest", "pyyaml")' in check["run"]
    assert "uv sync" not in check["run"]


@pytest.mark.parametrize("failure", [None, "cleanup", "space", "df"])
def test_quick_native_runner_preparation_preserves_cargo_admission(tmp_path, failure):
    """Execute the hosted Bash steps with controlled SDK and disk capacity."""
    job = rust_workflow()["jobs"]["focused-pr-component-tests"]
    steps = job["steps"]
    prepare = next(step for step in steps if step.get("name") == "Free unused Android SDK space for native checks")
    wait = next(step for step in steps if step.get("name") == "Wait for unused Android SDK cleanup")
    cache = next(step for step in steps if step.get("name") == "Restore Rust dependency cache")
    lint = next(step for step in steps if step.get("name") == "Check Rust formatting and lint")
    assert steps.index(prepare) < steps.index(wait) < steps.index(cache) < steps.index(lint)
    assert prepare["if"] == wait["if"] == cache["if"]
    assert "SAFEYOLO_CARGO_RESERVE_GIB" not in job["env"]
    assert "SAFEYOLO_CARGO_RESERVE_GIB" not in lint.get("env", {})
    assert "shell" not in prepare and "shell" not in wait and "shell" not in lint
    commands = tmp_path / "commands"
    commands.mkdir()
    sdk = tmp_path / "android-sdk"
    sdk.mkdir()
    target = tmp_path / "proxy/target"
    target.mkdir(parents=True)
    dependency = target / "retained-dependency"
    dependency.write_text("useful Rust cache")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    shutil.copy2(WORKFLOW.parents[2] / "scripts/cargo_with_space.sh", scripts)
    sudo = commands / "sudo"
    sudo.write_text(
        f"#!{sys.executable}\n"
        "import os, shutil, sys\n"
        "assert sys.argv[1:] == ['-n', 'rm', '-rf', '--', '/usr/local/lib/android']\n"
        "if os.environ['FIXTURE_FAILURE'] == 'cleanup':\n"
        "    sys.exit(23)\n"
        "shutil.rmtree(os.environ['FIXTURE_SDK'])\n"
    )
    df = commands / "df"
    df.write_text(
        '#!/bin/sh\n'
        '[ "$FIXTURE_FAILURE" != df ] || exit 27\n'
        'available=29360128\n'
        'if [ -d "$FIXTURE_SDK" ]; then available=15868284; '
        'elif [ "$FIXTURE_FAILURE" = space ]; then available=19660800; fi\n'
        'printf "Filesystem 1024-blocks Used Available Capacity Mounted on\\n"\n'
        'printf "fixture 73400320 0 %s 60%% /\\n" "$available"\n'
    )
    calls = tmp_path / "cargo-calls"
    cargo = commands / "cargo"
    cargo.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$FIXTURE_CARGO_CALLS"\n')
    for command in (sudo, df, cargo):
        command.chmod(0o755)
    env = dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}", BASH_ENV=os.devnull,
               RUNNER_TEMP=str(tmp_path),
               FIXTURE_FAILURE=failure or "", FIXTURE_SDK=str(sdk), FIXTURE_CARGO_CALLS=str(calls),
               CARGO_TARGET_DIR=str(target), SAFEYOLO_CARGO_SPACE_POLL_SECONDS="1",
               RUST_SOURCE="true", COMPONENT_TESTS="false", RUNTIME_PRIVATE_TESTS="false")
    env.pop("SAFEYOLO_CARGO_RESERVE_GIB", None)
    # Unspecified Linux Actions steps run Bash -e, without pipefail or nounset.
    preparation = subprocess.run(["bash", "-e", "-c", prepare["run"]], cwd=tmp_path,
                                 capture_output=True, text=True, env=env, check=False, timeout=10)
    if failure == "df":
        assert preparation.returncode == 27
        assert sdk.is_dir()
        assert not calls.exists()
    else:
        assert preparation.returncode == 0, preparation.stderr
        assert "15868284" in preparation.stdout
        waited = subprocess.run(["bash", "-e", "-c", wait["run"]], cwd=tmp_path,
                                capture_output=True, text=True, env=env, check=False, timeout=10)
        if failure == "cleanup":
            assert waited.returncode == 23
            assert sdk.is_dir()
            assert not calls.exists()
        else:
            assert waited.returncode == 0, waited.stderr
            assert not sdk.exists()
            result = subprocess.run(["bash", "-e", "-c", lint["run"]], cwd=tmp_path / "proxy",
                                    capture_output=True, text=True, env=env, check=False)
            if failure == "space":
                assert result.returncode == 75, result.stderr
                assert "below 20 GiB reserve" in result.stderr
                assert not calls.exists()
            else:
                assert result.returncode == 0, result.stderr
                assert "29360128" in result.stdout
                assert calls.read_text().splitlines() == [
                    "fmt --all -- --check", "clippy --release --locked --all-targets -- -D warnings"
                ]
    assert dependency.read_text() == "useful Rust cache"


@pytest.mark.parametrize("outcome", ["success", "failure", "worker-killed", "wait-cancelled"])
def test_android_cleanup_overlaps_setup_and_preserves_failure(tmp_path, outcome):
    steps = rust_workflow()["jobs"]["focused-pr-build"]["steps"]
    prepare = next(step for step in steps if step.get("name") == "Free unused Android SDK space for native checks")
    wait = next(step for step in steps if step.get("name") == "Wait for unused Android SDK cleanup")
    commands = tmp_path / "commands"
    commands.mkdir()
    sudo = commands / "sudo"
    sudo.write_text(
        f"#!{sys.executable}\nimport os, sys, time\nfrom pathlib import Path\n"
        "assert sys.argv[1:] == ['-n', 'rm', '-rf', '--', '/usr/local/lib/android']\n"
        "root = Path(os.environ['RUNNER_TEMP'])\n"
        "(root / 'cleanup-started').touch()\n"
        "while not (root / 'release-cleanup').exists(): time.sleep(0.01)\n"
        "print('cleanup diagnostic')\n"
        "raise SystemExit(int(os.environ['FIXTURE_CLEANUP_EXIT']))\n"
    )
    sudo.chmod(0o755)
    env = dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}", BASH_ENV=os.devnull,
               RUNNER_TEMP=str(tmp_path), FIXTURE_CLEANUP_EXIT="23" if outcome == "failure" else "0")
    cleanup_dir = tmp_path / "android-sdk-cleanup"
    # Separate sessions let the fixture stop every child, as Actions does at job cleanup.
    with subprocess.Popen(["bash", "-e", "-c", prepare["run"]], cwd=tmp_path, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          start_new_session=True) as preparation:
        try:
            stdout, stderr = preparation.communicate(timeout=10)
            assert preparation.returncode == 0, stdout + stderr
            deadline = time.monotonic() + 5
            while not (tmp_path / "cleanup-started").exists():
                assert time.monotonic() < deadline, "cleanup did not start"
                time.sleep(0.01)
            assert not (cleanup_dir / "status").exists()
            with subprocess.Popen(["bash", "-e", "-c", wait["run"]], cwd=tmp_path, env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                  start_new_session=True) as waiting:
                try:
                    with pytest.raises(subprocess.TimeoutExpired):
                        waiting.wait(timeout=0.1)
                    if outcome == "wait-cancelled":
                        os.killpg(waiting.pid, signal.SIGTERM)
                    elif outcome == "worker-killed":
                        os.killpg(preparation.pid, signal.SIGKILL)
                    else:
                        (tmp_path / "release-cleanup").touch()
                    stdout, stderr = waiting.communicate(timeout=10)
                    if outcome in ("worker-killed", "wait-cancelled"):
                        assert waiting.returncode != 0, stdout + stderr
                        assert not (cleanup_dir / "status").exists()
                    else:
                        assert waiting.returncode == (23 if outcome == "failure" else 0), stdout + stderr
                        assert "cleanup diagnostic" in stdout
                finally:
                    if waiting.poll() is None:
                        os.killpg(waiting.pid, signal.SIGKILL)
                        waiting.communicate(timeout=10)
        finally:
            try:
                os.killpg(preparation.pid, signal.SIGKILL)
            except ProcessLookupError:
                # The completed worker has already left the fixture's session.
                pass


def test_native_producers_and_consumers_share_the_existing_compatible_dependency_cache():
    """The pinned action's shared-key replaces its automatic per-job prefix."""
    shared = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name("guest-test-inputs.yml").read_text())
    executor = executor_workflow()
    for workflow in (rust_workflow(), shared, executor):
        for job_id, job in workflow["jobs"].items():
            for step in job.get("steps", []):
                if not str(step.get("uses", "")).startswith("Swatinem/rust-cache@"):
                    continue
                options = step["with"]
                if workflow is executor:
                    assert options["shared-key"] == "executor-${{ matrix.target }}"
                    assert options["workspaces"] == "host-executor -> target"
                    assert "key" not in options
                    assert options["cache-bin"] is False
                    continue
                focused = {
                    "policy-control": "policy-control",
                    "coord-client": "coord-client",
                    "coord-client-macos": "coord-client",
                    "storage-components": "storage-components",
                    "project-contracts": "project-contracts",
                }.get(job_id)
                profile = "development" if focused == "storage-components" else "production"
                expected = (f"{profile}-{focused}" if focused else "production-focused-pr") if workflow is not shared else "${{ inputs.profile }}-focused-pr"
                assert options["shared-key"] == expected
                assert "key" not in options  # The pinned action ignores key when shared-key is set.
                workspaces = ["proxy -> target"]
                if not focused and job_id not in {"native-process-contracts", "focused-pr-accounting-build", "focused-pr-rust-tests", "focused-pr-runtime-tests"}:
                    workspaces += ["guest/command -> target"]
                if workflow is shared:
                    workspaces += ["jobs/hyperlight-host -> target", "jobs/hyperlight-guest -> target"]
                assert options["workspaces"].splitlines() == workspaces
                assert options["cache-bin"] is False
                assert "add-rust-environment-hash-key" not in options
                assert "env-vars" not in options


def test_rust_caches_use_the_selected_compiler_without_disabling_compatibility_hashes():
    for path in WORKFLOW.parent.glob("*.yml"):
        workflow = select_ci_checks.parse_workflow_yaml(path.read_text())
        for job in workflow["jobs"].values():
            for index, step in enumerate(job.get("steps", [])):
                if not str(step.get("uses", "")).startswith("Swatinem/rust-cache@"):
                    continue
                options = step["with"]
                assert options["cmd-format"] == (
                    'bash "${{ github.workspace }}/scripts/rust_cache_command.sh" {0}'
                )
                assert options.get("add-rust-environment-hash-key", True) is True
                selection = next(
                    previous for previous in job["steps"][:index]
                    if previous.get("name") == "Install the pinned Rust toolchain"
                )
                assert selection["working-directory"] == "proxy"
                assert "rustup show active-toolchain" in selection["run"]
                assert "RUSTUP_TOOLCHAIN=%s" in selection["run"]
                compiler_condition, cache_condition = selection.get("if"), step.get("if")
                assert compiler_condition in (None, cache_condition) or (
                    isinstance(cache_condition, str) and cache_condition.startswith(f"{compiler_condition} && (")
                )


@pytest.mark.parametrize("ambient", ["1.98.1", "1.99.0"])
def test_rust_cache_inventory_ignores_unselected_installed_compilers(tmp_path, ambient):
    rustup = tmp_path / "rustup"
    rustup.write_text('#!/bin/sh\nprintf "%s\\n" "$RUSTUP_TOOLCHAIN" "$AMBIENT_TOOLCHAIN"\n')
    rustup.chmod(0o755)
    selected = "1.94.0-aarch64-apple-darwin"
    command = WORKFLOW.parents[2] / "scripts/rust_cache_command.sh"
    environment = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}",
                       RUSTUP_TOOLCHAIN=selected, AMBIENT_TOOLCHAIN=ambient, BASH_ENV="")
    installed = subprocess.run(
        ["rustup", "toolchain", "list", "--quiet"],
        env=environment, text=True, capture_output=True, check=True,
    )
    assert installed.stdout == f"{selected}\n{ambient}\n"
    inventory = subprocess.run(
        ["bash", str(command), "rustup", "toolchain", "list", "--quiet"],
        env=environment, text=True, capture_output=True, check=True,
    )
    assert inventory.stdout == f"{selected}\n"
    # Without the job's explicit compiler, a cache failure must stay visible.
    environment.pop("RUSTUP_TOOLCHAIN")
    missing = subprocess.run(
        ["bash", str(command), "rustup", "toolchain", "list", "--quiet"],
        env=environment, text=True, capture_output=True,
    )
    assert missing.returncode != 0
    assert "Set RUSTUP_TOOLCHAIN" in missing.stderr


def test_rust_cache_command_preserves_metadata_arguments_environment_and_failure(tmp_path):
    command = WORKFLOW.parents[2] / "scripts/rust_cache_command.sh"
    probe = tmp_path / "metadata command"
    probe.write_text('#!/bin/sh\nprintf "%s\\n" "$RUSTFLAGS" "$CARGO_PROFILE_RELEASE_LTO" "$PWD" "$@"\nexit 23\n')
    probe.chmod(0o755)
    arguments = ["metadata", "--manifest-path", "path with spaces/Cargo.toml", "--locked"]
    result = subprocess.run(
        ["bash", str(command), str(probe), *arguments], cwd=tmp_path,
        env=dict(os.environ, RUSTFLAGS="-C opt-level=2", CARGO_PROFILE_RELEASE_LTO="thin"),
        text=True, capture_output=True,
    )
    assert result.returncode == 23
    assert result.stdout.splitlines() == ["-C opt-level=2", "thin", str(tmp_path), *arguments]


def test_hyperlight_adapter_proof_preserves_both_platforms_without_other_builds():
    caller = rust_workflow()["jobs"]["hyperlight-adapter"]
    assert caller["uses"] == "./.github/workflows/hyperlight-adapter.yml"
    assert caller["needs"] == "native-changes"
    assert "outputs.hyperlight == 'true'" in caller["if"]
    assert "outputs.reuse_hyperlight != 'true'" in caller["if"]
    workflow = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name("hyperlight-adapter.yml").read_text())
    assert workflow[True] == {"workflow_call": None}
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["env"] == {"SAFEYOLO_CARGO_SPACE_POLL_SECONDS": "1"}
    job = workflow["jobs"]["check"]
    assert job["strategy"]["matrix"]["os"] == ["ubuntu-latest", "macos-latest"]
    assert job["steps"][0]["with"]["ref"] == "${{ github.event.pull_request.head.sha || github.sha }}"
    commands = job["steps"][-1]["run"].splitlines()
    assert len(commands) == 3
    assert [command.split()[1] for command in commands] == ["fmt", "clippy", "test"]
    assert all("--manifest-path jobs/hyperlight-host/Cargo.toml" in command for command in commands)


def test_guest_operations_use_the_separate_cargo_project_inputs():
    root = WORKFLOW.parents[2]
    jobs = rust_workflow()["jobs"]
    operations = next(step for step in jobs["focused-pr-component-tests"]["steps"]
                      if step.get("name") == "Check native guest command operations")
    artifact = next(step for step in jobs["focused-pr-build"]["steps"] if step.get("id") == "linux_guest_inputs")
    assert operations["if"] == "needs.native-changes.outputs.guest_command_tests == 'true'"
    assert operations["run"] == "bash guest/command/check-ci.sh"
    assert "outputs.guest == 'true'" in artifact["if"]
    assert "outputs.rust == 'true'" in artifact["if"]
    commands = (root / "guest/command/check-ci.sh").read_text().splitlines()[-2:]
    assert [shlex.split(line)[1] for line in commands] == ["test", "clippy"]
    assert all("--manifest-path guest/command/Cargo.toml --locked" in line for line in commands)


def test_operator_cli_fixture_job_runs_both_external_component_targets():
    root = WORKFLOW.parents[2]
    job = rust_workflow()["jobs"]["operator-cli-component-tests"]
    assert job["needs"] == "native-changes"
    assert "outputs.operator_cli_component_tests == 'true'" in job["if"]
    assert "outputs.rust != 'true'" in job["if"]
    assert job["permissions"] == {"contents": "read"}
    assert job["steps"][0]["with"]["ref"] == "${{ github.event.pull_request.head.sha || github.sha }}"
    step = next(s for s in job["steps"] if s.get("name") == "Test the operator CLI component fixtures")
    assert step["working-directory"] == "proxy"
    commands = [shlex.split(line) for line in step["run"].splitlines() if "cargo_with_space.sh" in line]
    component = ["../scripts/cargo_with_space.sh", "test", "--locked", "--manifest-path", "src/operator_cli/Cargo.toml"]
    assert commands == [component, component[:-1] + ["operator-output/Cargo.toml"]]
    shared = job["steps"][-1]
    assert shared["if"] == "needs.native-changes.outputs.operator_cli_no_default_tests == 'true'"
    assert shared["working-directory"] == "proxy"
    assert shlex.split(shared["run"]) == [*component, "--no-default-features"]
    manifest = tomllib.loads((root / "proxy/src/operator_cli/Cargo.toml").read_text())
    assert {target["name"]: target["path"] for target in manifest["test"]} == {
        "terminal_input": "../../component-tests/operator_cli_terminal.rs",
        "operator_contract": "../../component-tests/operator_cli_contract.rs",
    }
    assert not (root / "proxy/src/operator_cli/tests/operator_contract.rs").exists()


def test_platform_changes_add_relevant_macos_checks_without_full_contract_matrix():
    jobs = rust_workflow()["jobs"]
    gate = jobs["macos-pr"]
    build_job = jobs["macos-pr-build"]
    runtime_job = jobs["macos-pr-runtime-tests"]
    assert gate["needs"] == ["native-changes", "recheck-macos", "macos-pr-build", "macos-pr-runtime-tests"]
    assert build_job["needs"] == ["native-changes", "recheck-macos"]
    assert runtime_job["needs"] == ["native-changes", "recheck-macos"]
    for job in (gate, build_job, runtime_job):
        assert "needs.native-changes.outputs.macos == 'true'" in job["if"]
        assert "needs.native-changes.outputs.reuse_macos != 'true'" in job["if"]
        assert "needs.recheck-macos.outputs.reuse_macos != 'true'" in job["if"]
    assert "needs.native-changes.outputs.proxy_dependency_tests == 'true'" in runtime_job["if"]
    assert "needs" not in jobs["native-changes"]
    assert set(jobs["native-changes"]["outputs"]) == {
        "comparison_base",
        "rust", "linux", "macos", "guest", "guest_command_tests", "executor", "hyperlight", "storage_components_only", "storage_callers", "policy",
        "coord", "coord_source", "policy_tests", "policy_unit_tests", "policy_source", "policy_matching_tests", "circuit_tests", "circuit_unit_tests",
        "coord_tests", "coord_policy_tests", "coord_timeline_only", "project", "cli_tests", "host_tests", "host_journey_tests", "desktop_tests", "operator_cli_component_tests", "operator_cli_no_default_tests",
        "shared_linux_process", "shared_linux_coord",
        "project_source", "project_tests", "project_launch_tests", "project_coord_tests", "guest_verifier", "gateway_tests",
        "proxy_dependency_tests", "delegated_expiry_tests", "runtime_private_tests", "scheduler_accounting", "runtime_integration_tests", "runtime_test_targets", "component_tests", "gateway_refresh_tests",
        "inspection_tests", "audit_tests", "archive_tests", "boot_tests", "flow_tests", "trace_tests", "client_tests", "dispatch_component_tests", "cli_commands_tests", "host_component_tests", "observations_tests", "traffic_view_tests", "credentials_tests", "tls_identity_tests", "host_platform_tests", "admin_api_tests", "http_proxy_tests", "coord_runtime_tests", "host_lifecycle_tests", "jobs_signals_tests", "proxy_app_tests",
        "reuse_linux", "reuse_macos", "reuse_macos_coord", "reuse_hyperlight", "pending_ubuntu", "pending_macos",
        "reuse_policy", "reuse_project", "reuse_process_linux", "reuse_process_macos",
        "pending_policy", "pending_project", "pending_process_linux", "pending_process_macos",
    }
    for lane in (build_job, runtime_job):
        assert not any("download-artifact@" in step.get("uses", "") for step in lane["steps"])
        assert lane["runs-on"] == "macos-latest"
    runs = "\n".join(step.get("run", "") for lane in (build_job, runtime_job) for step in lane["steps"])
    assert "test_vm_control.py" in runs
    assert "--test native_host_identity" not in runs
    assert "tests/proxy_contracts/test_native_host_cli.py" in runs
    assert "test_vm_diagnostics.py" in runs
    assert "tests/test_native_runtime_dependency.py" in runs
    assert "tests/proxy_contracts --proxy-backend rust" not in runs
    assert "install.sh" not in runs and "bootstrap" not in runs


@pytest.mark.parametrize("job_name", ["macos-pr-build", "macos-pr-runtime-tests", "contracts", "focused-pr-build", "focused-pr-rust-tests", "focused-pr-accounting-build", "host-executor"])
def test_native_incremental_outputs_survive_dependency_cache_cleanup(tmp_path, job_name):
    executor = job_name == "host-executor"
    workflow = executor_workflow() if executor else rust_workflow()
    job = workflow["jobs"][job_name]
    assert "CARGO_BUILD_JOBS" not in job["env"]
    steps = {step["name"]: step for step in job["steps"] if "name" in step}
    dependency = steps["Restore executor build dependencies" if executor else "Restore Rust dependency cache"]
    platform = "executor" if executor else "Linux" if job_name.startswith("focused-pr-") else "macOS"
    cache_id = "executor_rust_cache" if executor else "linux_rust_cache" if platform == "Linux" else "macos_rust_cache"
    restore = steps[f"Restore {platform} workspace outputs"]
    enable = steps["Use the runner CPUs for the executor build" if executor else
                   "Record runner resources and enable incremental compilation" if platform == "Linux"
                   else "Enable macOS incremental compilation"]
    save = steps[f"Save {platform} workspace outputs"]
    prune = steps[f"Prune superseded {platform} incremental sessions"]
    names = list(steps)
    assert names.index(dependency["name"]) < names.index(restore["name"]) < names.index(enable["name"])
    assert names.index(enable["name"]) < names.index(save["name"])
    assert names.index(prune["name"]) == names.index(save["name"]) - 1
    assert prune["if"] == save["if"]
    target = '"$CARGO_TARGET_DIR"' if executor else "proxy/target"
    host_adapter_target = ["jobs/hyperlight-host/target"] if job_name == "contracts" else []
    shared_targets = (["proxy/target"] if job_name in {"focused-pr-accounting-build", "focused-pr-rust-tests"}
                      else ["proxy/target", "guest/command/target", *host_adapter_target])
    assert prune["run"].splitlines() == [
        "python3 scripts/prune_ci_cargo_cache.py " + (
            target if executor else " ".join(shared_targets)
        ),
        f"python3 scripts/cargo_cache_source_times.py save {target}",
    ]
    assert enable["run"].splitlines()[0] == f"python3 scripts/cargo_cache_source_times.py restore {target}"
    assert dependency["with"].get("cache-targets", True) == (
        "${{ matrix.os != 'macos-latest' }}" if job_name == "contracts" else platform != "macOS"
    )
    assert restore.get("if") == enable.get("if") == (
        "matrix.os == 'macos-latest'" if job_name == "contracts" else dependency.get("if")
    )
    assert restore["with"]["path"] == save["with"]["path"] == (
        "${{ env.CARGO_TARGET_DIR }}" if executor
        else shared_targets[0] if len(shared_targets) == 1
        else "\n".join(shared_targets) + "\n"
    )
    assert "${{ env.RUSTUP_TOOLCHAIN }}" in restore["with"]["key"]
    assert "${{ runner.arch }}" in restore["with"]["key"]
    assert "'scripts/prune_ci_cargo_cache.py'" in restore["with"]["key"]
    assert "'scripts/cargo_cache_source_times.py'" in restore["with"]["key"]
    restore_keys = restore["with"]["restore-keys"].splitlines()
    assert len(restore_keys) == 1
    # Revisions reuse one immutable entry while build definitions stay compatible.
    assert restore["with"]["key"].startswith(restore_keys[0])
    assert "github.sha" not in restore["with"]["key"]
    assert "pull_request.head.sha" not in restore["with"]["key"]
    if executor:
        assert "'.github/workflows/host-executor.yml'" in restore["with"]["key"]
        assert "'.github/workflows/proxy-rust.yml'" not in restore["with"]["key"]
        assert restore_keys[0] == (
            "native-executor-${{ github.job }}-${{ runner.os }}-${{ runner.arch }}-"
            "${{ matrix.target }}-${{ env.RUSTUP_TOOLCHAIN }}-"
        )
        assert names.index("Build the Python-free target archive") < names.index(save["name"])
    else:
        # Moving the accounting producer keeps its existing workspace cache.
        cache_job = "focused-pr-accounting" if job_name == "focused-pr-accounting-build" else "${{ github.job }}"
        assert restore_keys[0] == (
            f"native-{'linux' if platform == 'Linux' else 'macos'}-"
            + cache_job + "-${{ runner.arch }}-${{ env.RUSTUP_TOOLCHAIN }}-"
        )
    assert "cache-primary-key" in save["with"]["key"]
    # An earlier failed check must still save useful compiler outputs; a skipped
    # restore or an exact cache hit must not create another cache entry.
    for cancelled, outcome, hit, expected in [
        (False, "success", "false", True), (False, "success", "true", False),
        (False, "skipped", "", False), (True, "success", "false", False),
    ]:
        condition = save["if"].removeprefix("${{").removesuffix("}}").strip()
        condition = condition.replace("!cancelled()", "'false' == 'true'" if cancelled else "'true' == 'true'")
        condition = condition.replace("env.SAFEYOLO_CONTRACT_TESTS_COMPILED", shlex.quote("true"))
        condition = condition.replace(f"steps.{cache_id}.outcome", shlex.quote(outcome))
        condition = condition.replace(f"steps.{cache_id}.outputs.cache-hit", shlex.quote(hit))
        result = subprocess.run(["bash", "-e", "-c", f"[[ {condition} ]]"], capture_output=True, text=True)
        assert result.returncode == (0 if expected else 1), result.stderr
    environment = tmp_path / "job-env"
    environment.write_text("CARGO_INCREMENTAL=0\n")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    shutil.copyfile(WORKFLOW.parents[2] / "scripts/cargo_cache_source_times.py", scripts / "cargo_cache_source_times.py")
    subprocess.run(["git", "init", "-q", "--template="], cwd=tmp_path, check=True)
    result = subprocess.run(["bash", "-e", "-c", enable["run"]], cwd=tmp_path, capture_output=True, text=True,
                            env=dict(os.environ, GITHUB_ENV=str(environment), RUNNER_TEMP=str(tmp_path),
                                     CARGO_TARGET_DIR=str(tmp_path / "target"), CARGO_INCREMENTAL="0"))
    assert result.returncode == 0, result.stderr
    assert environment.read_text().splitlines()[-1] == "CARGO_INCREMENTAL=1"


def test_native_build_jobs_use_available_cpus():
    jobs = rust_workflow()["jobs"]
    shared = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name("guest-test-inputs.yml").read_text())
    for job in [executor_workflow()["jobs"]["host-executor"], jobs["focused-pr-build"],
                jobs["focused-pr-rust-tests"], jobs["focused-pr-runtime-tests"],
                jobs["focused-pr-component-tests"], jobs["focused-pr-accounting-build"],
                jobs["macos-pr-build"], jobs["macos-pr-runtime-tests"],
                jobs["contracts"], shared["jobs"]["macos-host"]]:
        assert "CARGO_BUILD_JOBS" not in job["env"]
        assert all("CARGO_BUILD_JOBS" not in step.get("env", {}) for step in job["steps"])


@pytest.mark.parametrize("job_name,build_id", [
    ("native-process-contracts", "process_build"),
    ("policy-control", "policy_build"),
    ("project-contracts", "project_build"),
])
def test_focused_runtime_cache_keeps_outputs_and_only_restores_matching_source_times(tmp_path, job_name, build_id):
    steps = rust_workflow()["jobs"][job_name]["steps"]
    restore = next(step for step in steps if step.get("id") == "workspace_cache")
    dependency = steps[steps.index(restore) - 1]
    prepare = steps[steps.index(restore) + 1]
    build = next(step for step in steps if step.get("id") == build_id)
    prune, save = steps[-2:]
    assert dependency["uses"].startswith("Swatinem/rust-cache@")
    # Preserve the build and unit-test guard when executable inputs are reused.
    assert dependency["if"] == restore["if"] == prepare["if"]
    assert steps.index(prepare) < steps.index(build) < steps.index(prune)
    assert restore["with"]["path"] == save["with"]["path"] == "proxy/target"
    key = restore["with"]["key"]
    assert key.startswith(restore["with"]["restore-keys"].strip())
    assert key.endswith("-${{ env.SAFEYOLO_BUILD_REVISION }}")
    assert all(value in key for value in ("${{ github.job }}", "${{ runner.os }}", "${{ runner.arch }}",
                                          "${{ env.RUSTUP_TOOLCHAIN }}", "'scripts/cargo_cache_source_times.py'"))
    assert save["with"]["key"] == "${{ steps.workspace_cache.outputs.cache-primary-key }}"
    assert prune["if"] == save["if"]
    for cancelled, outcome, hit, expected in (
        (False, "success", "false", True), (False, "success", "true", False),
        (False, "skipped", "", False), (True, "success", "false", False),
    ):
        condition = save["if"].removeprefix("${{").removesuffix("}}").strip()
        condition = condition.replace("!cancelled()", str(not cancelled).lower())
        condition = condition.replace("steps.workspace_cache.outcome", repr(outcome))
        condition = condition.replace("steps.workspace_cache.outputs.cache-hit", repr(hit))
        assert eval(condition.replace("&&", " and "), {"__builtins__": {}, "true": True, "false": False}) == expected

    (tmp_path / "scripts").symlink_to(WORKFLOW.parents[2] / "scripts", target_is_directory=True)
    subprocess.run(["git", "init", "-q", "--template="], cwd=tmp_path, check=True)
    unchanged, changed = (tmp_path / name for name in ("unchanged.rs", "changed.rs"))
    for source in (unchanged, changed):
        source.write_text("original source")
        os.utime(source, ns=(1_000_000_000, 1_000_000_001))
    subprocess.run(["git", "add", "unchanged.rs", "changed.rs"], cwd=tmp_path, check=True)
    environment = tmp_path / "job-env"
    environment.write_text("CARGO_INCREMENTAL=0\n")
    command_env = dict(os.environ, GITHUB_ENV=str(environment), RUNNER_OS="Linux", CARGO_BUILD_JOBS="7")
    result = subprocess.run(["bash", "-e", "-c", prune["run"]], cwd=tmp_path,
                            capture_output=True, text=True, env=command_env)
    assert result.returncode == 0, result.stderr
    changed.write_text("changed implementation")
    os.utime(unchanged, None)
    result = subprocess.run(["bash", "-e", "-c", prepare["run"]], cwd=tmp_path,
                            capture_output=True, text=True, env=command_env)
    assert result.returncode == 0, result.stderr
    assert unchanged.stat().st_mtime_ns == 1_000_000_001
    assert changed.stat().st_mtime_ns > 1_000_000_001
    assert changed.read_text() == "changed implementation"
    assert environment.read_text().splitlines()[-2:] == ["CARGO_BUILD_JOBS=7", "CARGO_INCREMENTAL=1"]


@pytest.mark.parametrize("event,selected,packages,cancelled,failed,expected", [
    ("push", "", False, False, False, False),
    ("pull_request", "", False, False, False, False),
    ("pull_request", "true", False, False, False, True),
    ("push", "true", False, False, False, True),
    ("schedule", "", False, False, False, True),
    ("workflow_dispatch", "", False, False, False, True),
    ("workflow_dispatch", "", True, False, False, False),
    ("schedule", "", False, True, False, False),
    ("push", "true", False, False, True, False),
])
@pytest.mark.parametrize("policy_proxy", [False, True])
def test_executor_selection_preserves_full_triggers_and_package_only_dispatch(
    event, selected, packages, cancelled, failed, expected, policy_proxy,
):
    job = rust_workflow()["jobs"]["host-executor"]
    assert job["needs"] == "native-changes"
    assert job["uses"] == "./.github/workflows/host-executor.yml"
    condition = job["if"]
    for key, value in (("github.event_name", repr(event)), ("github.event.action", "''"),
                       ("needs.native-changes.outputs.executor", repr(selected)),
                       ("inputs.packages_only", str(packages)), ("cancelled()", str(cancelled)),
                       ("inputs.policy_proxy_only", str(policy_proxy)), ("inputs.pull_request", "False"),
                       ("failure()", str(failed))):
        condition = condition.replace(key, value)
    condition = condition.replace("!True", "False").replace("!False", "True")
    condition = condition.replace("&&", "and").replace("||", "or")
    assert eval(condition, {"__builtins__": {}}, {}) == (expected and not policy_proxy)
    workflow = executor_workflow()
    assert workflow[True] == "workflow_call"
    steps = workflow["jobs"]["host-executor"]["steps"]
    test = next(step for step in steps if step.get("name") == "Check the shared contract")
    archive = next(step for step in steps if step.get("name") == "Build the Python-free target archive")
    assert "test --release --locked" in test["run"]
    assert "--target \"$EXECUTOR_TARGET\"" in test["run"]
    assert "--no-run" in test["run"]
    assert steps.index(test) < steps.index(archive)
    assert "--target \"$EXECUTOR_TARGET\"" in archive["run"]


@pytest.mark.parametrize("runner_os,cpus,override", [("Linux", "4", ""), ("macOS", "3", ""), ("Linux", "4", "2")])
def test_executor_archive_receives_the_available_cpus(tmp_path, runner_os, cpus, override):
    steps = executor_workflow()["jobs"]["host-executor"]["steps"]
    setup = next(step for step in steps if step.get("name") == "Use the runner CPUs for the executor build")
    commands = tmp_path / "bin"
    commands.mkdir()
    for command in ("sysctl", "nproc"):
        path = commands / command
        path.write_text(f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(cpus)}\n")
        path.chmod(0o755)
    environment = tmp_path / "environment"
    result = subprocess.run(["bash", "-e", "-c", setup["run"]], capture_output=True, text=True,
                            env=dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}", BASH_ENV=os.devnull,
                                     RUNNER_OS=runner_os, CARGO_BUILD_JOBS=override, GITHUB_ENV=str(environment)))
    assert result.returncode == 0, result.stderr
    assert environment.read_text() == f"CARGO_BUILD_JOBS={override or cpus}\nCARGO_INCREMENTAL=1\n"


@pytest.mark.parametrize("build_jobs", [None, "2"])
@pytest.mark.parametrize("job_name", ["focused-pr-build", "focused-pr-runtime-tests", "focused-pr-component-tests"])
def test_linux_build_environment_uses_runner_cpus_and_incremental_compilation(tmp_path, build_jobs, job_name):
    steps = rust_workflow()["jobs"][job_name]["steps"]
    cache = next(step for step in steps if step.get("name") == "Restore Rust dependency cache")
    enable = next(step for step in steps if step.get("name") == "Record runner resources and enable incremental compilation")
    compile_step = next(step for step in steps if "cargo_with_space.sh" in step.get("run", ""))
    assert steps.index(cache) < steps.index(enable) < steps.index(compile_step)
    assert enable["if"] == cache["if"]
    if job_name != "focused-pr-build":
        assert cache["with"].get("cache-targets", True) is True
        assert cache["with"]["cache-on-failure"] is True
        assert not any("actions/cache/" in step.get("uses", "") for step in steps)
        assert not any("linux_rust_cache" in str(step) or "cargo_cache_source_times.py" in step.get("run", "")
                       or "prune_ci_cargo_cache.py" in step.get("run", "") for step in steps)
    environment = tmp_path / "job-env"
    environment.write_text("CARGO_INCREMENTAL=0\n")
    process_environment = dict(os.environ, GITHUB_ENV=str(environment), RUNNER_TEMP=str(tmp_path),
                               CARGO_INCREMENTAL="0")
    process_environment.pop("CARGO_BUILD_JOBS", None)
    if build_jobs is not None:
        process_environment["CARGO_BUILD_JOBS"] = build_jobs
    result = subprocess.run(["bash", "-e", "-c", enable["run"]], capture_output=True, text=True,
                            env=process_environment)
    assert result.returncode == 0, result.stderr
    assert environment.read_text().splitlines()[-1] == "CARGO_INCREMENTAL=1"
    expected_jobs = build_jobs or subprocess.check_output(["nproc"], text=True).strip()
    assert f"CARGO_BUILD_JOBS={expected_jobs}" in environment.read_text().splitlines()
    assert "Available CPUs:" in result.stdout


@pytest.mark.parametrize("path,expected,matcher", [
    ("tests/reference/safeyolo/platform/linux.py", {"linux": "true"}, "available"),
    ("tests/reference/safeyolo/platform/darwin.py", {"macos": "true"}, "available"),
    ("proxy/src/host_platform.rs", {"rust": "true", "linux": "true", "macos": "true", "runtime_private_tests": "true"}, "available"),
    ("proxy/src/host_boot/lib.rs", {"rust": "true", "linux": "true", "macos": "true", "component_tests": "true", "admin_api_tests": "true", "http_proxy_tests": "true", "coord_runtime_tests": "true", "host_lifecycle_tests": "true", "jobs_signals_tests": "true", "proxy_app_tests": "true", "boot_tests": "true", "cli_commands_tests": "true", "host_component_tests": "true"}, "available"),
    ("proxy/component-tests/boot.rs", {"component_tests": "true", "boot_tests": "true"}, "available"),
    ("proxy/src/flow_store/query.rs", {"storage_components_only": "true", "storage_callers": "true"}, "available"),
    ("proxy/component-tests/request-trace/tests.rs", {"storage_components_only": "true", "storage_callers": "false"}, "available"),
    (("proxy/src/trace/lib.rs", "proxy/src/http_support.rs"), {"rust": "true", "runtime_private_tests": "true", "component_tests": "true", "admin_api_tests": "true", "http_proxy_tests": "true", "coord_runtime_tests": "true", "host_lifecycle_tests": "true", "jobs_signals_tests": "true", "proxy_app_tests": "true", "trace_tests": "true", "cli_commands_tests": "true", "host_component_tests": "true"}, "available"),
    ("host-executor/src/package.rs", {"rust": "true", "macos": "true", "executor": "true"}, "available"),
    ("proxy/tests/fixtures/host_execution/package.json", {"rust": "true", "executor": "true"}, "available"),
    ("scripts/build_host_executor.py", {"executor": "true"}, "available"),
    ("scripts/build_host_packages.py", {}, "available"),
    ("scripts/rust_build_identity.rs", dict.fromkeys((*select_ci_checks.FULL_NATIVE_CHECKS, 'guest_command_tests', 'executor',), "true"), "available"),
    ("proxy/rust-toolchain.toml", dict.fromkeys((*select_ci_checks.FULL_NATIVE_CHECKS, 'hyperlight', 'guest_command_tests', 'executor',), "true"), "available"),
    ("docs/host-operations.md", {"executor": "true"}, "available"),
    ("cli/src/safeyolo/agent_context/skills/safeyolo/scripts/host-operation.py", {"executor": "true"}, "available"),
    ("tests/test_host_executor_archive.py", {"executor": "true"}, "available"),
    ("LICENSE", {"executor": "true"}, "available"),
    (".cargo/config.toml", dict.fromkeys((*select_ci_checks.FULL_NATIVE_CHECKS, 'hyperlight', 'guest_command_tests', 'executor',), "true"), "available"),
    ("rust-toolchain.toml", dict.fromkeys((*select_ci_checks.FULL_NATIVE_CHECKS, 'hyperlight', 'guest_command_tests', 'executor',), "true"), "available"),
    ("tests/proxy_contracts/test_native_policy_cli.py", {"rust": "true"}, "available"),
    ("tests/proxy_contracts/test_native_human_cli.py", {"cli_tests": "true"}, "available"),
    ("tests/proxy_contracts/test_native_help.py", {"cli_tests": "true"}, "available"),
    ("tests/proxy_contracts/test_native_host_cli.py", {"host_tests": "true"}, "available"),
    ("tests/proxy_contracts/test_offline_recovery.py", {"host_tests": "true"}, "available"),
    (("tests/proxy_contracts/test_native_host_cli.py", "proxy/src/http_support.rs"),
     {"host_tests": "true", "rust": "true", "runtime_private_tests": "true"}, "available"),
    ("tests/proxy_contracts/test_first_agent_launch.py", {"rust": "true"}, "available"),
    ("tests/proxy_contracts/test_readiness.py", {"rust": "true"}, "available"),
    ("docs/DEVELOPERS.md", {}, "available"),
    ("site/index.md", {}, "available"),
    (".github/workflows/pages.yml", {}, "available"),
    (".github/workflows/host-executor.yml", {"executor": "true"}, "available"),
    (".github/workflows/proxy-rust.yml", dict.fromkeys((*select_ci_checks.FULL_NATIVE_CHECKS,), "true"), "available"),
    (".github/workflows/guest-test-inputs.yml", dict.fromkeys((*select_ci_checks.FULL_NATIVE_CHECKS, 'hyperlight',), "true"), "available"),
    (".github/workflows/ci.yml", {}, "available"),
    ("scripts/rust_cache_command.sh", {"rust": "true", "macos": "true", "executor": "true"}, "available"),
    ("scripts/prune_ci_cargo_cache.py", {"rust": "true", "macos": "true", "executor": "true"}, "available"),
    ("scripts/cargo_cache_source_times.py", {"rust": "true", "macos": "true", "executor": "true"}, "available"),
    ("scripts/cargo_with_space.sh", dict.fromkeys((*select_ci_checks.FULL_NATIVE_CHECKS, 'hyperlight', 'guest_command_tests', 'executor',), "true"), "available"),
    ("tests/test_proxy_rust_coord_fixture.py", {"rust": "true"}, "available"),
    ("tests/test_proxy_rust_ci_events.py", {}, "available"),
    ("tests/test_blackbox_harness.py", {}, "available"),
    ("guest/command/src/main.rs", {"guest": "true", "guest_command_tests": "true"}, "available"),
    ("guest/command/check-ci.sh", {"guest": "true", "guest_command_tests": "true"}, "available"),
    ("proxy/examples/verify_guest_oci.rs", {"guest_verifier": "true"}, "available"),
    (("proxy/examples/verify_guest_oci.rs", "proxy/src/policy/budgets.rs"),
     {"guest_verifier": "true", "policy": "true", "policy_source": "true", "policy_tests": "true", "policy_unit_tests": "true", "cli_commands_tests": "true", "host_component_tests": "true", "component_tests": "true", "admin_api_tests": "true", "http_proxy_tests": "true", "coord_runtime_tests": "true", "host_lifecycle_tests": "true", "jobs_signals_tests": "true", "proxy_app_tests": "true"}, "available"),
    ("proxy/src/host_execution/gateway/tests.rs", {"gateway_tests": "true"}, "available"),
    (("proxy/src/host_execution/gateway/tests.rs", "proxy/src/host_execution/gateway/task_action_tests.rs"),
     {"gateway_tests": "true"}, "available"),
    (("proxy/src/host_execution/gateway/tests.rs", "proxy/src/host_execution/gateway.rs"),
     {"rust": "true", "gateway_tests": "true", "runtime_private_tests": "true", "component_tests": "true", "jobs_signals_tests": "true", "host_lifecycle_tests": "true", "coord_runtime_tests": "true", "admin_api_tests": "true", "http_proxy_tests": "true", "proxy_app_tests": "true", "cli_commands_tests": "true", "host_component_tests": "true"}, "available"),
    ("proxy/src/host_platform.rs", {}, "missing"),
    ("proxy/src/host_platform.rs", {}, "failing"),
], ids=["linux-only", "mac-only", "shared-native", "boot-component", "private-boot-tests", "flow-component", "private-trace-tests", "component-with-caller", "shared-executor",
        "executor-shared-fixture", "executor-builder", "shared-package-builder", "shared-build-identity", "executor-compiler", "executor-guide", "executor-agent-helper", "executor-archive-control", "executor-license", "shared-cargo-config", "root-compiler", "native-policy-only", "native-human-only", "native-help-only", "native-host-only", "offline-recovery-only", "native-host-mixed", "first-agent-only", "readiness-only",
        "docs-only", "dispatch-content", "dispatch-workflow",
        "executor-workflow", "native-profile-workflow", "shared-profile-workflow", "python-profile-workflow", "rust-cache-command", "incremental-cache-pruning", "cargo-source-times",
        "cargo-wrapper-only", "coord-fixture-only", "workflow-controls-only", "blackbox-only", "guest-only", "guest-command-recipe",
        "guest-archive-verifier", "verifier-and-budget", "gateway-tests", "gateway-suite", "gateway-mixed",
        "missing-grep", "failing-grep"])
def test_pr_change_selection_runs_the_matching_platform_checks(tmp_path, path, expected, matcher):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    paths = (path,) if isinstance(path, str) else path
    git("init", "-q", "--template=")
    (tmp_path / "base").touch()
    (tmp_path / "proxy").mkdir()
    (tmp_path / "proxy/Cargo.lock").write_bytes((WORKFLOW.parents[2] / "proxy/Cargo.lock").read_bytes())
    if ".github/workflows/proxy-rust.yml" in paths:
        workflow = select_ci_checks.parse_workflow_yaml(WORKFLOW.read_text())
        native_workflow = tmp_path / ".github/workflows/proxy-rust.yml"
        native_workflow.parent.mkdir(parents=True)
        native_workflow.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    if ".github/workflows/guest-test-inputs.yml" in paths:
        guest_workflow = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name("guest-test-inputs.yml").read_text())
        guest_path = tmp_path / ".github/workflows/guest-test-inputs.yml"
        guest_path.parent.mkdir(parents=True, exist_ok=True)
        guest_path.write_text(yaml.dump(guest_workflow, Dumper=WORKFLOW_DUMPER))
    git("add", ".")
    git("-c", "user.name=Runner test", "-c", "user.email=runner@example.invalid",
        "commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    paths = (path,) if isinstance(path, str) else path
    for selected_path in paths:
        changed = tmp_path / selected_path
        changed.parent.mkdir(parents=True, exist_ok=True)
        if selected_path == ".github/workflows/proxy-rust.yml":
            workflow["env"]["RUSTFLAGS"] = "--cfg fixture_build"
            changed.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
        elif selected_path == ".github/workflows/guest-test-inputs.yml":
            guest_workflow["jobs"]["build"]["env"]["RUSTFLAGS"] = "--cfg fixture_build"
            changed.write_text(yaml.dump(guest_workflow, Dumper=WORKFLOW_DUMPER))
        else:
            changed.touch()
    git("add", *paths)
    git("-c", "user.name=Runner test", "-c", "user.email=runner@example.invalid",
        "commit", "-qm", "change")
    output = tmp_path / "outputs"
    commands = tmp_path / "commands"
    commands.mkdir()
    for name in ("bash", "git", "grep", "python3"):
        executable = shutil.which(name)
        assert executable is not None, f"required hosted-runner command is unavailable: {name}"
        if name == "python3":
            (commands / name).write_text('#!/bin/sh\nexec ' + shlex.quote(executable) + ' "$@"\n')
            (commands / name).chmod(0o755)
        else:
            (commands / name).symlink_to(executable)
    assert shutil.which("rg", path=str(commands)) is None
    if matcher != "available":
        (commands / "grep").unlink()
        if matcher == "failing":
            (commands / "grep").write_text("#!/bin/sh\nexit 2\n")
            (commands / "grep").chmod(0o755)
    jobs = rust_workflow()["jobs"]
    steps = jobs["focused-pr-build"]["steps"]
    cli_steps = jobs["focused-pr-cli-contracts"]["steps"]
    for name in ("select_native_checks.sh", "select_ci_checks.py"):
        selector = tmp_path / "scripts" / name
        selector.parent.mkdir(exist_ok=True)
        shutil.copyfile(WORKFLOW.parents[2] / "scripts" / name, selector)
    step = next(step for step in jobs["native-changes"]["steps"] if step.get("id") == "changes")
    verify = next(step for step in jobs["native-changes"]["steps"] if step.get("name") == "Verify the exact pull-request head")
    for expected_head, code in [(git("rev-parse", "HEAD"), 0), (base, 1), ("", 1)]:
        checked = subprocess.run([str(commands / "bash"), "-e", "-c", verify["run"]],
                                 cwd=tmp_path, capture_output=True, text=True,
                                 env=dict(os.environ, PATH=str(commands), EXPECTED_HEAD=expected_head,
                                          BASH_ENV=os.devnull))
        assert checked.returncode == code, checked.stderr
    # Actions' unspecified Linux shell uses Bash -e, without nounset or pipefail.
    result = subprocess.run([str(commands / "bash"), "-e", "-c", step["run"]],
                            cwd=tmp_path, capture_output=True, text=True, check=False,
                            env=dict(os.environ, PATH=str(commands), BASE=base,
                                     RUNNER_TEMP=str(tmp_path), GITHUB_OUTPUT=str(output), BASH_ENV=os.devnull, EVENT="pull_request"))
    if matcher == "available":
        assert result.returncode == 0, result.stderr
        assert not result.stderr
    else:
        assert result.returncode == 2
        assert "changed-path matcher failed" in result.stderr
    actual = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
    assert actual == expected
    if matcher == "available":
        fixture = next(step for step in cli_steps if step.get("name") == "Test current native Coord fixture boundaries")
        build = next(step for step in steps if step.get("id") == "linux_host_inputs")
        boundaries = next(step for step in cli_steps if step.get("name") == "Test workflow, fixture, deletion, and blackbox runner boundaries")
        assert "tests/test_proxy_rust_coord_fixture.py" not in boundaries["run"]
        assert fixture["if"] == build["if"] == "needs.native-changes.outputs.rust == 'true'"
        assert "focused-pr-build" in jobs["focused-pr-cli-contracts"]["needs"]
        assert fixture["env"] == {
            "SAFEYOLO_NATIVE_CLI": "${{ github.workspace }}/proxy/target/release/safeyolo",
            "SAFEYOLO_RUST_PROXY": "${{ github.workspace }}/proxy/target/release/safeyolo-proxy",
        }
        assert jobs["focused-pr-build"]["env"]["SAFEYOLO_BUILD_REVISION"] == (
            "${{ github.event.pull_request.head.sha || github.sha }}"
        )
    if matcher != "available" or expected.get("guest"):
        return
    installed = next(step for step in steps if step.get("id") == "linux_host_inputs")
    for name in (
        "Install the pinned Rust toolchain", "Restore Rust dependency cache", "Install Linux guest build tools",
        "Build the native guest command artifact", "Build Linux production inputs",
        "Install uv",
        "Install the native CLI test environment", "Install preview test system dependency",
        "Install patched runtime build dependencies", "Prepare the complete patched gVisor runtime",
        installed["name"],
    ):
        prerequisite = next(step for step in steps if step.get("name") == name)
        assert steps.index(prerequisite) <= steps.index(installed)
        condition = prerequisite.get("if", "true")
        for key in sorted(jobs["native-changes"]["outputs"], key=len, reverse=True):
            condition = condition.replace(f"needs.native-changes.outputs.{key}", shlex.quote(actual.get(key, "")))
        # A first run has no restored runtime, so it needs the cold-build tools.
        condition = condition.replace("steps.runsc_cache.outputs.cache-hit", "''")
        condition = condition.replace("steps.runsc_retained.outputs.reused", "''")
        # These string comparisons and disjunctions share Actions' truth table.
        admission = subprocess.run(["bash", "-e", "-c", f"[[ {condition} ]]"],
                                   capture_output=True, text=True, env=dict(os.environ, BASH_ENV=os.devnull))
        selected = expected.get("rust") == "true" or "if" not in prerequisite
        assert admission.returncode == (0 if selected else 1), (name, condition, admission.stderr)


def test_guest_verifier_job_uses_its_standalone_manifest():
    job = rust_workflow()["jobs"]["guest-archive-verifier"]
    build = next(step for step in job["steps"] if step.get("name") == "Build and test the guest archive verifier")
    commands = [shlex.split(line) for line in build["run"].splitlines() if "cargo_with_space.sh" in line]
    assert [tokens[1] for tokens in commands] == ["build", "test"]
    for tokens in commands:
        manifest = tokens[tokens.index("--manifest-path") + 1]
        assert Path(build["working-directory"]) / manifest == Path("proxy/src/guest_acquisition/Cargo.toml")
        assert "--release" in tokens and "--locked" in tokens
    assert commands[0][-2:] == ["--example", "verify_guest_oci_archive"]
    assert commands[1][-1] == "--lib"


@pytest.mark.parametrize("count, cargo_exit, expected", [(25, 0, 0), (0, 0, 1), (25, 2, 2)])
def test_gateway_fixture_check_requires_passing_tests(tmp_path, count, cargo_exit, expected):
    subprocess.run(["git", "init", "-q", "--template=", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=CI fixture", "-c", "user.email=ci@example.invalid",
                    "commit", "-qm", "base", "--allow-empty"], check=True)
    checkout = subprocess.check_output(["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True).strip()
    proxy = tmp_path / "proxy"
    proxy.mkdir()
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    cargo = scripts / "cargo_with_space.sh"
    cargo.write_text(f"#!/bin/sh\nprintf '%s\\n' 'test result: ok. {count} passed; 0 failed;'\nexit {cargo_exit}\n")
    cargo.chmod(0o755)
    check = next(step for step in rust_workflow()["jobs"]["gateway-tests"]["steps"] if step.get("run"))
    completed = subprocess.run(["bash", "-e", "-c", check["run"]], cwd=proxy, capture_output=True, text=True,
                               env=os.environ | {"SAFEYOLO_BUILD_REVISION": checkout, "RUNNER_TEMP": str(tmp_path)})
    assert completed.returncode == expected, completed.stderr


def test_pr_change_selection_keeps_both_paths_of_a_renamed_executor_input(tmp_path):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-q", "--template=")
    original = tmp_path / "host-executor/examples/windows-starter.json"
    original.parent.mkdir(parents=True)
    original.write_bytes((WORKFLOW.parents[2] / "host-executor/examples/windows-starter.json").read_bytes())
    git("add", ".")
    git("-c", "user.name=Runner test", "-c", "user.email=runner@example.invalid",
        "commit", "-qm", "executor input")
    base = git("rev-parse", "HEAD")
    destination = tmp_path / "site/renamed-starter.json"
    destination.parent.mkdir()
    original.rename(destination)
    git("add", ".")
    git("-c", "user.name=Runner test", "-c", "user.email=runner@example.invalid",
        "commit", "-qm", "move executor input")
    assert git("diff", "--name-status", base, "HEAD").startswith("R100\t")
    for name in ("select_native_checks.sh", "select_ci_checks.py"):
        selector = tmp_path / "scripts" / name
        selector.parent.mkdir(exist_ok=True)
        shutil.copyfile(WORKFLOW.parents[2] / "scripts" / name, selector)
    step = next(step for step in rust_workflow()["jobs"]["native-changes"]["steps"]
                if step.get("id") == "changes")
    output = tmp_path / "outputs"
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path,
                            capture_output=True, text=True,
                            env=dict(os.environ, BASE=base, RUNNER_TEMP=str(tmp_path),
                                     GITHUB_OUTPUT=str(output), BASH_ENV=os.devnull, EVENT="pull_request"))
    assert result.returncode == 0, result.stderr
    assert dict(line.split("=", 1) for line in output.read_text().splitlines()) == {
        "executor": "true", "rust": "true", "macos": "true",
    }


@pytest.mark.parametrize("event,timeout_minutes", [
    ("push", 15), ("pull_request", 15), ("schedule", 10), ("workflow_dispatch", 10),
])
def test_general_python_workflow_uses_quick_pr_and_full_overnight_selections(event, timeout_minutes):
    workflow = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name("ci.yml").read_text())
    for job_name, quick_name, all_name, matrix_key in (
        ("test-addons", "Quick runner and workflow checks", "All retained Python tests overnight", "python-version"),
        ("test-cli", "Quick CLI checks", "All retained CLI tests overnight", "os"),
    ):
        job = workflow["jobs"][job_name]
        steps = {step.get("name"): step for step in job["steps"]}
        output = "addons" if job_name == "test-addons" else "cli"
        selected = f"needs.ci-changes.outputs.{output} == 'true' && "
        assert steps[all_name]["if"] == selected + "(github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')"
        quick_selected = selected
        if job_name == "test-cli":
            quick_selected += "(needs.ci-changes.outputs.shell_contract_tests != 'true' || needs.ci-changes.outputs.general_cli_tests == 'true') && "
        assert steps[quick_name]["if"] == quick_selected + "(github.event_name != 'schedule' && github.event_name != 'workflow_dispatch')"
        assert "schedule" in job["strategy"]["matrix"][matrix_key]
        assert "install.sh" not in steps[quick_name]["run"]

    timeout = str(workflow["jobs"]["test-addons"]["timeout-minutes"])
    timeout = timeout.removeprefix("${{").removesuffix("}}")
    timeout = timeout.replace("github.event_name", repr(event))
    # These comparisons and nonzero numeric choices share Actions' truth table.
    timeout = timeout.replace("&&", " and ").replace("||", " or ")
    assert eval(timeout, {"__builtins__": {}}, {}) == timeout_minutes


@pytest.mark.parametrize("event", ["push", "pull_request", "schedule", "workflow_dispatch"])
@pytest.mark.parametrize("shell_contracts", [False, True])
@pytest.mark.parametrize("selected", [False, True])
@pytest.mark.parametrize("runner_os", ["Linux", "macOS"])
def test_cli_preparation_matches_the_selected_consumers(event, shell_contracts, selected, runner_os):
    workflow = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name("ci.yml").read_text())
    job = workflow["jobs"]["test-cli"]
    values = {
        "github.event_name": event,
        "needs.ci-changes.outputs.cli": str(selected).lower(),
        "needs.ci-changes.outputs.shell_contract_tests": str(shell_contracts).lower(),
        "runner.os": runner_os,
    }
    real_journey = shell_contracts or event in {"schedule", "workflow_dispatch"}
    expressions = [
        (step["if"], selected and real_journey and runner_os == os_name)
        for step in job["steps"]
        for os_name, name in [("Linux", "Install CLI test system dependencies"),
                              ("macOS", "Install Mac CLI test dependencies")]
        if step.get("name") == name
    ]
    checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
    expressions.append((checkout["with"]["fetch-depth"], "0" if real_journey else "1"))
    assert len(expressions) == 3
    for expression, expected in expressions:
        condition = expression.removeprefix("${{").removesuffix("}}")
        for name, value in values.items():
            condition = condition.replace(name, repr(value))
        assert eval(condition.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {}) == expected


@pytest.mark.parametrize("failed", [None, "package_tests", "harness_tests", "workflow_tests"])
@pytest.mark.parametrize("selected", ["all", "package_tests", "harness_tests", "workflow_tests"])
def test_parallel_quick_checks_run_only_selected_groups_and_preserve_failures(tmp_path, failed, selected):
    workflow = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name("ci.yml").read_text())
    step = next(step for step in workflow["jobs"]["test-addons"]["steps"]
                if step.get("name") == "Quick runner and workflow checks")
    commands = tmp_path / "bin"
    commands.mkdir()
    uv = commands / "uv"
    uv.write_text(f"#!{sys.executable}\n" + '''import json, os, sys, time
from pathlib import Path
root = Path(os.environ["RUNNER_TEMP"])
group = ("package_tests" if "tests/test_host_packages.py" in sys.argv else
         "harness_tests" if "tests/test_blackbox_harness.py" in sys.argv else "workflow_tests")
(root / (group + ".json")).write_text(json.dumps(sys.argv[1:]))
if os.environ["SELECTED"] == "all":
    deadline = time.monotonic() + 5
    while len(list(root.glob("*_tests.json"))) != 3:
        if time.monotonic() > deadline:
            raise SystemExit("The selected groups did not run concurrently")
        time.sleep(0.01)
(root / (group + ".finished")).touch()
sys.exit(23 if os.environ["FAILED"] == group else 0)
''')
    uv.chmod(0o755)
    groups = {"package_tests", "harness_tests", "workflow_tests"}
    active = groups if selected == "all" else {selected}
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", step["run"]],
        env=dict(os.environ, BASH_ENV=os.devnull, PATH=str(commands) + os.pathsep + os.environ["PATH"],
                 RUNNER_TEMP=str(tmp_path), SELECTED=selected, FAILED=failed or "",
                 **{group.upper(): str(group in active).lower() for group in groups}),
        text=True, capture_output=True, timeout=10,
    )
    assert result.returncode == (23 if failed in active else 0), result.stderr
    selections = []
    for group in groups:
        assert (tmp_path / f"{group}.finished").is_file() == (group in active)
        assert (tmp_path / f"{group}-passed").is_file() == (group in active and group != failed)
        if group in active:
            arguments = json.loads((tmp_path / f"{group}.json").read_text())
            selections.extend(argument for argument in arguments if argument.endswith(".py"))
    assert len(selections) == len(set(selections))
    expected = set().union(*(select_ci_checks.GENERAL_ADDON_TESTS[group] for group in active))
    assert set(selections) == expected


@pytest.mark.parametrize("step_name", [
    "Test affected project contracts after a shared build",
    "Test affected project launch contracts after a shared build",
])
def test_shared_project_callers_supply_the_matching_native_cli(tmp_path, step_name):
    from tests.test_host_packages import executable

    step = next(step for step in rust_workflow()["jobs"]["focused-pr-feature-contracts"]["steps"]
                if step.get("name") == step_name)
    revision = "a" * 40
    native = tmp_path / "proxy/target/release"
    native.mkdir(parents=True)
    for name in ("safeyolo", "safeyolo-proxy"):
        executable(native / name, f"{name} 0.1.0 commit={revision} profile=production")
    commands = tmp_path / "commands"
    commands.mkdir()
    uv = commands / "uv"
    # Exercise the real test fixture's selection and source check under the
    # environment of the published caller, before pytest starts its journeys.
    uv.write_text(f"#!{sys.executable}\nimport os, sys\nfrom pathlib import Path\n"
                  f"sys.path.insert(0, {str(WORKFLOW.parents[2])!r})\n"
                  "from tests.blackbox.native_credentials import native_cli\n"
                  f"native_cli(proxy=Path(os.environ['SAFEYOLO_RUST_PROXY']), revision={revision!r})\n")
    uv.chmod(0o755)
    environment = {key: value for key, value in os.environ.items() if key != "SAFEYOLO_NATIVE_CLI"}
    environment.update({key: value.replace("${{ github.workspace }}", str(tmp_path))
                        for key, value in step["env"].items()})
    environment.update(PATH=str(commands) + os.pathsep + os.environ["PATH"],
                       BASH_ENV=os.devnull, RUNNER_TEMP=str(tmp_path))
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path,
                            capture_output=True, text=True, timeout=10, env=environment)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("failure", ["none", "mirror", "update", "install", "target"])
def test_windows_compiler_preparation_preserves_failure_before_contracts(tmp_path, failure):
    job = executor_workflow()["jobs"]["host-executor"]
    step = next(step for step in job["steps"] if step.get("name") == "Prepare the Windows cross compiler")
    commands = tmp_path / "bin"
    commands.mkdir()
    sudo = commands / "sudo"
    sudo.write_text(
        '#!/bin/bash\nset -e\n[[ "$1" == -n ]]\nshift\n'
        'printf "%s\\n" "$*" >> "$CALLS"\n'
        'if [[ "$1" == tee ]]; then\n'
        '  [[ "$2" == /etc/apt/apt-mirrors.txt ]]\n'
        '  if [[ "$FAILURE" == mirror ]]; then exit 23; fi\n'
        '  exec tee "$MIRRORS"\n'
        'fi\n'
        '[[ "$1" == apt-get ]]\n'
        'if [[ "$2" == "$FAILURE" ]]; then echo "original apt error" >&2; exit 100; fi\n'
    )
    rustup = commands / "rustup"
    rustup.write_text('#!/bin/bash\nprintf "rustup %s\\n" "$*" >> "$CALLS"\n'
                      'if [[ "$FAILURE" == target ]]; then exit 31; fi\n')
    sudo.chmod(0o755)
    rustup.chmod(0o755)
    calls = tmp_path / "calls"
    mirrors = tmp_path / "mirrors"
    mirrors.write_text("http://us-east-2.ec2.archive.ubuntu.com/ubuntu/\tpriority:1\n")
    environment = tmp_path / "github-env"
    # Actions' implicit Linux shell is Bash -e, without implicit pipefail.
    result = subprocess.run(
        ["bash", "-e", "-c", step["run"] + '\nprintf "contract step reached\\n"'],
        capture_output=True, text=True, timeout=10,
        env=dict(os.environ, BASH_ENV=os.devnull, PATH=f"{commands}:{os.environ['PATH']}",
                 CALLS=str(calls), MIRRORS=str(mirrors), FAILURE=failure,
                 EXECUTOR_TARGET="x86_64-pc-windows-gnu", GITHUB_ENV=str(environment)),
    )
    assert result.returncode == {"none": 0, "mirror": 23, "update": 100,
                                 "install": 100, "target": 31}[failure], result.stderr
    assert ("contract step reached" in result.stdout) == (failure == "none")
    if failure == "mirror":
        assert not environment.exists()
        return
    assert mirrors.read_text().splitlines() == [
        "https://archive.ubuntu.com/ubuntu/\tpriority:1", "https://security.ubuntu.com/ubuntu/\tpriority:2",
    ]
    if failure == "update":
        assert calls.read_text().splitlines() == ["tee /etc/apt/apt-mirrors.txt", "apt-get update -qq"]
        assert not environment.exists()
        return
    assert "apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64-win32" in calls.read_text().splitlines()
    assert ("original apt error" in result.stderr) == (failure == "install")
    if failure != "none":
        assert not environment.exists()
        return
    exported = dict(line.split("=", 1) for line in environment.read_text().splitlines())
    assert exported == {
        "CC_x86_64_pc_windows_gnu": "x86_64-w64-mingw32-gcc-win32",
        "AR_x86_64_pc_windows_gnu": "x86_64-w64-mingw32-ar",
        "CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER": "x86_64-w64-mingw32-gcc-win32",
        "CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS": "-C target-feature=+crt-static -C link-arg=-static",
    }


@pytest.mark.parametrize("failure,diagnostic_status", [
    ("none", 0), ("update", 0), ("update", 23), ("update", 124),
    ("install", 0), ("install", 23), ("install", 124),
])
def test_cli_apt_failure_keeps_original_error_and_status(tmp_path, failure, diagnostic_status):
    workflow = select_ci_checks.parse_workflow_yaml(WORKFLOW.with_name("ci.yml").read_text())
    step = next(step for step in workflow["jobs"]["test-cli"]["steps"]
                if step.get("name") == "Install CLI test system dependencies")
    commands = tmp_path / "bin"
    commands.mkdir()
    sudo = commands / "sudo"
    sudo.write_text(
        '#!/bin/bash\nprintf "%s\\n" "$*" >> "$APT_CALLS"\n'
        'if [[ " $* " == *" $FAILURE "* ]]; then echo "original apt error" >&2; exit 100; fi\n'
    )
    diagnostic = commands / "python3"
    diagnostic.write_text(
        '#!/bin/bash\necho diagnostic >> "$APT_CALLS"\n'
        'printf "diagnostic: %s\\n" "$*"\nexit "$DIAGNOSTIC_STATUS"\n'
    )
    sudo.chmod(0o755)
    diagnostic.chmod(0o755)
    calls = tmp_path / "apt-calls"
    sources = tmp_path / "ubuntu.sources"
    sources.write_text("controlled source-file input\n")
    setup = step["run"].replace("/etc/apt/sources.list.d/ubuntu.sources", shlex.quote(str(sources)))
    # Actions' implicit Linux shell is bash -e, without implicit pipefail.
    result = subprocess.run(
        ["bash", "-e", "-c", setup + '\nprintf "following step reached\\n"'],
        cwd=tmp_path, capture_output=True, text=True,
        env=dict(os.environ, BASH_ENV=os.devnull, PATH=f"{commands}:{os.environ['PATH']}",
                 APT_CALLS=str(calls), FAILURE=failure, DIAGNOSTIC_STATUS=str(diagnostic_status)),
        timeout=10,
    )
    selection = f"-o Dir::Etc::sourcelist={sources} -o Dir::Etc::sourceparts=-"
    expected_calls = [f"apt-get {selection} -o APT::Update::Error-Mode=any update -qq"]
    if failure != "update":
        expected_calls.append(f"apt-get {selection} install -y -qq --no-install-recommends libegl1 socat tmux")
    if failure != "none":
        expected_calls.append("diagnostic")
    assert calls.read_text().splitlines() == expected_calls
    assert result.returncode == (0 if failure == "none" else 100)
    assert ("original apt error" in result.stderr) == (failure != "none")
    assert ("diagnostic: scripts/diagnose_ci_apt.py" in result.stdout) == (failure != "none")
    assert ("following step reached" in result.stdout) == (failure == "none")
    assert ("apt diagnostics failed or timed out" in result.stdout) == (diagnostic_status != 0)


def test_apt_diagnostic_config_redacts_credentials_and_probes_only_configured_urls(tmp_path, capsys):
    source = tmp_path / "ubuntu.sources"
    source.write_text(
        "# retired mirror: https://retired.example/ubuntu\n"
        "Types: deb\nURIs: mirror+file:/etc/apt/apt-mirrors.txt\n"
        "Suites: resolute resolute-security\nSigned-By: /usr/share/keyrings/ubuntu.gpg\n"
        "URIs: https://user:private-password@mirror.example/ubuntu?token=private-token#fragment\n"
    )
    assert diagnose_ci_apt.report_config(source) == ["https://mirror.example/ubuntu"]
    output = capsys.readouterr().out
    assert "Suites: resolute resolute-security" in output
    assert "mirror+file:/etc/apt/apt-mirrors.txt" in output
    assert "private-password" not in output
    assert "private-token" not in output
    assert "user:" not in output
    assert "fragment" not in output
    assert "https://retired.example/ubuntu" in output


def test_apt_diagnostic_missing_and_large_configs_remain_bounded(tmp_path, capsys):
    assert diagnose_ci_apt.report_config(tmp_path / "missing.sources") == []
    assert "unavailable:" in capsys.readouterr().out
    source = tmp_path / "apt-mirrors.txt"
    source.write_text("https://configured.example/ubuntu\n" + "x" * 20_000)
    assert diagnose_ci_apt.report_config(source) == ["https://configured.example/ubuntu"]
    output = capsys.readouterr().out
    assert "truncated at 8192 characters" in output
    assert len(output) < 9000


@pytest.mark.parametrize("preceding_line", [False, True])
def test_apt_diagnostic_drops_truncated_credentialed_source_line(tmp_path, capsys, preceding_line):
    source = tmp_path / "ubuntu.list"
    userinfo = "https://ci-user:synthetic-password"
    complete = "deb https://retained.example/ubuntu resolute main\n" if preceding_line else ""
    padding = "#" + "x" * (8192 - len(complete) - len(userinfo) - len("deb ") - 2) + "\n"
    source.write_text(complete + padding + "deb " + userinfo + "@mirror.invalid/ubuntu resolute main\n")

    mirrors = diagnose_ci_apt.report_config(source)
    assert mirrors == (["https://retained.example/ubuntu"] if preceding_line else [])
    output = capsys.readouterr().out
    assert "ci-user" not in output
    assert "synthetic-password" not in output
    assert "mirror.invalid" not in output
    assert "truncated at 8192 characters" in output
    assert len(output) < 9000


def test_apt_diagnostic_reports_lookup_timeout_and_request_failure(monkeypatch, capsys):
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs["timeout"]))
        if command[0] == "getent":
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        return subprocess.CompletedProcess(command, 6, "http_code=000\n", "DNS failure\n" + "x" * 5000)

    monkeypatch.setattr(diagnose_ci_apt.subprocess, "run", run)
    monkeypatch.setattr(diagnose_ci_apt, "report_config", lambda path: ["https://mirror.example/ubuntu"])
    diagnose_ci_apt.main()
    assert len(calls) == 2  # Repeated source URIs produce one probe per configured mirror.
    assert calls[0] == (["getent", "ahosts", "mirror.example"], 5)
    assert calls[1][1] == 6
    assert calls[1][0][-1] == "https://mirror.example/ubuntu"
    assert "--head" in calls[1][0] and "--max-time" in calls[1][0]
    assert "--location" not in calls[1][0]
    output = capsys.readouterr().out
    assert "timed out after 5s" in output
    assert "curl: exit 6" in output and "DNS failure" in output
    assert len(output) < 2500


@pytest.mark.parametrize("packages", [
    "gcc-13-x86-64-linux-gnu 13.3\ncpp-13-x86-64-linux-gnu 13.3\nbinutils-x86-64-linux-gnu 2.42\nlibc6:amd64 2.39\n",
    "gcc-13-aarch64-linux-gnu 13.3\ncpp-13-aarch64-linux-gnu 13.3\nbinutils-aarch64-linux-gnu 2.42\nlibc6:arm64 2.39\n",
    "gcc-14 14.2\nlibgcc-14-dev:arm64 14.2\nlibc6:arm64 2.41\n",
])
def test_executor_metadata_records_installed_packages_without_assuming_target_names(tmp_path, packages):
    step = next(step for step in executor_workflow()["jobs"]["host-executor"]["steps"]
                if step.get("name") == "Record native C and cache tools")
    commands = tmp_path / "bin"
    commands.mkdir()
    for name in ("cc", "ld", "tar", "zstd"):
        command = commands / name
        command.write_text("#!/bin/sh\nprintf '%s\\n' 'tool version'\n")
        command.chmod(0o755)
    query = commands / "dpkg-query"
    package_output = shlex.quote(packages + "unrelated-package 1.0\n")
    query.write_text("#!/bin/sh\nfor argument; do\n"
                     "case \"$argument\" in -W|-f=*) ;; *) exit 1 ;; esac\ndone\n"
                     + f"printf '%s' {package_output}\n")
    query.chmod(0o755)
    result = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True, text=True,
                            env=dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}",
                                     BASH_ENV=os.devnull, RUNNER_OS="Linux"))
    assert result.returncode == 0, result.stderr
    for package in packages.splitlines():
        assert package in result.stdout
    assert "unrelated-package" not in result.stdout
    query.write_text("#!/bin/sh\nexit 7\n")
    failed = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True, text=True,
                            env=dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}",
                                     BASH_ENV=os.devnull, RUNNER_OS="Linux"))
    assert failed.returncode == 7


@pytest.mark.parametrize("job_name,step_name,process_mode", [
    ("policy-control", "Build only the required proxy and CLI", ""),
    ("policy-control", "Build only the required proxy and CLI", "host"),
    ("policy-control", "Build only the required proxy and CLI", "journey"),
    ("policy-control", "Build only the required proxy and CLI", "desktop"),
    ("coord-client", "Build Coord and its affected host API callers", ""),
    ("coord-client", "Build Coord and its affected host API callers", "caller-failure"),
    ("coord-client", "Build the changed guest Coord without a guest command", ""),
])
@pytest.mark.parametrize("build_status", [0, 31])
def test_focused_cargo_summaries_keep_actual_targets_bounds_and_build_failures(tmp_path, job_name, step_name, build_status, process_mode):
    step = next(step for step in rust_workflow()["jobs"][job_name]["steps"] if step.get("name") == step_name)
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    guest = "guest Coord" in step_name
    name = "build_guest_command.sh" if guest else "cargo_with_space.sh"
    build = scripts / name
    build.write_text(f"#!{sys.executable}\n" + '''import json, os, sys
from pathlib import Path
calls = Path(os.environ["CALLS"])
arguments = json.loads(calls.read_text()) if calls.exists() else []
arguments.append(sys.argv[1:])
calls.write_text(json.dumps(arguments))
for index in range(70):
    print(json.dumps({"reason":"compiler-artifact", "package_id":"path+file:///fixture",
                      "target":{"kind":["bin"], "name":f"fixture-{index}"}, "fresh":index % 2 == 0}))
print(json.dumps({"reason":"build-finished", "success":True}))
if os.environ["GUEST"] == "true":
    print("guest/command/target/release/safeyolo-coord")
raise SystemExit(int(os.environ["BUILD_STATUS"]) if len(arguments) == int(os.environ["FAIL_AT"]) else 0)
''')
    build.chmod(0o755)
    calls = tmp_path / "calls.json"
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path,
                            capture_output=True, text=True,
                            env=dict(os.environ, RUNNER_TEMP=str(tmp_path), CALLS=str(calls),
                                     GUEST=str(guest).lower(), BUILD_STATUS=str(build_status), BASH_ENV=os.devnull,
                                     FAIL_AT="2" if process_mode == "caller-failure" else "1",
                                     PROCESS_TESTS=str(bool(process_mode)).lower(),
                                     HOST_JOURNEY_TESTS=str(process_mode == "journey").lower()))
    assert result.returncode == build_status, result.stderr
    invocations = json.loads(calls.read_text())
    arguments = invocations[-1]
    assert ("--coord-only" in arguments) == guest
    separate_coord = job_name == "coord-client" and not guest
    assert len(invocations) == (2 if separate_coord and (not build_status or process_mode == "caller-failure") else 1)
    if separate_coord:
        assert invocations[0][invocations[0].index("-p") + 1] == "safeyolo-coord"
        if len(invocations) == 2:
            assert invocations[1][invocations[1].index("-p") + 1] == "safeyolo-proxy"
    if job_name == "policy-control":
        binaries = [right for left, right in zip(arguments, arguments[1:]) if left == "--bin"]
        assert binaries == (["safeyolo-proxy"] + (["safeyolo"] if process_mode else []) +
                            (["safeyolo-coord"] if process_mode == "journey" else []))
        assert ("--no-default-features" in arguments) == (not process_mode)
    if build_status:
        assert not result.stdout
    else:
        summary = json.loads(result.stdout)
        assert summary["total"] == (140 if separate_coord else 70)
        assert len(summary["targets"]) == 64
        assert summary["targets"][:2] == [
            {"kind":["bin"], "name":"fixture-0", "fresh":True},
            {"kind":["bin"], "name":"fixture-1", "fresh":False},
        ]


@pytest.mark.parametrize(("job", "unit_checks", "build"), [
    ("policy-control", ("Test the affected policy implementation", "Test the affected circuit implementation"),
     "Build only the required proxy and CLI"),
    ("coord-client", ("Test Coord implementation without root integration targets",
                     "Test the affected policy implementation alongside Coord",
                     "Test the affected circuit implementation alongside Coord"),
     "Build Coord and its affected host API callers"),
])
def test_component_unit_checks_gate_production_builds(job, unit_checks, build):
    """The expensive steps must keep GitHub's default success gate after a unit failure."""
    workflow = select_ci_checks.parse_workflow_yaml(WORKFLOW.read_text())
    steps = workflow["jobs"][job]["steps"]
    indexes = {step.get("name"): index for index, step in enumerate(steps)}
    for unit in unit_checks:
        assert indexes["Restore Rust dependency cache"] < indexes[unit] < indexes[build]
        assert indexes["Install uv"] < indexes[build]
        assert not steps[indexes[unit]].get("continue-on-error")
    for dependent in ("Install uv", "Install the focused contract test environment", build):
        condition = steps[indexes[dependent]].get("if", "")
        assert not any(f"{override}()" in condition for override in ("always", "cancelled", "failure"))


@pytest.mark.parametrize("mode,filename", [
    ("CLI_TESTS", "test_native_human_cli.py"),
    ("HOST_TESTS", "test_native_host_cli.py"),
    ("HOST_JOURNEY_TESTS", "test_native_host_journeys.py"),
    ("DESKTOP_TESTS", "test_native_desktop_approvals.py"),
])
@pytest.mark.parametrize("test_exit", [0, 23])
def test_shared_policy_runner_keeps_process_commands_and_failure(tmp_path, mode, filename, test_exit):
    jobs = rust_workflow()["jobs"]
    policy = jobs["policy-control"]["steps"]
    process = jobs["native-process-contracts"]["steps"]
    names = ("Select the verified executable identity", "Install Linux process test prerequisites",
             "Prepare the pinned NATS test binary", "Run changed public CLI and host assertions")
    for name in names:
        shared = next(step for step in policy if step.get("name") == name)
        separate = next(step for step in process if step.get("name") == name)
        assert shared["run"] == separate["run"]
        assert shared.get("env") == separate.get("env")
        assert "env.PROCESS_TESTS == 'true'" in shared["if"]
    shared = next(step for step in policy if step.get("name") == names[-1])
    assert policy.index(next(step for step in policy if step.get("id") == "policy_build")) < policy.index(shared)
    assert policy.index(shared) < policy.index(next(step for step in policy if step.get("id") == "policy_receipt"))
    commands = tmp_path / "commands"
    commands.mkdir()
    uv = commands / "uv"
    uv.write_text(f"#!{sys.executable}\n" + '''import json, os, sys
from pathlib import Path
Path(os.environ['CALLS']).write_text(json.dumps({'args': sys.argv[1:],
    'cli': os.environ['SAFEYOLO_NATIVE_CLI'], 'proxy': os.environ['SAFEYOLO_RUST_PROXY']}))
raise SystemExit(int(os.environ['TEST_EXIT']))
''')
    uv.chmod(0o755)
    calls = tmp_path / "calls.json"
    flags = dict.fromkeys(("CLI_TESTS", "HOST_TESTS", "HOST_JOURNEY_TESTS", "DESKTOP_TESTS"), "false")
    flags[mode] = "true"
    if mode == "CLI_TESTS":
        # CLI assertions can join host assertions on the shared runner.
        flags["HOST_TESTS"] = "true"
    environment = dict(os.environ, **flags, PATH=f"{commands}:{os.environ['PATH']}", BASH_ENV=os.devnull,
                       RUNNER_TEMP=str(tmp_path), RUNNER_OS="Linux", CALLS=str(calls), TEST_EXIT=str(test_exit),
                       SAFEYOLO_NATIVE_CLI="/same-run/safeyolo", SAFEYOLO_RUST_PROXY="/same-run/safeyolo-proxy")
    result = subprocess.run(["bash", "-e", "-c", shared["run"]], cwd=tmp_path, env=environment,
                            capture_output=True, text=True)
    assert result.returncode == test_exit, result.stderr
    observed = json.loads(calls.read_text())
    selected = [value for value in observed["args"] if value.startswith("tests/proxy_contracts/")]
    expected = (["test_native_desktop.py", "test_native_desktop_approvals.py", "test_native_desktop_delegation.py",
                 "test_native_desktop_optional.py", "test_native_web_publication.py", "test_native_agent_lifecycle.py"]
                if mode == "DESKTOP_TESTS" else [filename])
    if mode == "CLI_TESTS":
        expected += ["test_native_help.py", "test_native_host_cli.py", "test_offline_recovery.py"]
    elif mode == "HOST_TESTS":
        expected += ["test_offline_recovery.py"]
    assert selected == ["tests/proxy_contracts/" + name for name in expected]
    assert observed["cli"] == "/same-run/safeyolo"
    assert observed["proxy"] == "/same-run/safeyolo-proxy"


@pytest.mark.parametrize("process,journey,kind,names,narrow_cli", [
    ("false", "false", "policy-proxy", ["safeyolo-proxy"], False),
    ("false", "false", "policy-proxy", ["safeyolo-proxy"], True),
    ("true", "false", "proxy", ["safeyolo-proxy", "safeyolo"], False),
    ("true", "true", "host", ["safeyolo-proxy", "safeyolo", "safeyolo-coord"], False),
])
@pytest.mark.parametrize("host", ["false", "true"])
def test_shared_policy_runtime_reuse_keeps_process_qualification_and_staging(tmp_path, process, journey, kind, names, narrow_cli, host):
    if process == host == "true":
        kind, names = "host", ["safeyolo-proxy", "safeyolo", "safeyolo-coord"]
    jobs = rust_workflow()["jobs"]
    steps = jobs["policy-control"]["steps"]
    lookup = next(step for step in steps if step.get("id") == "policy_runtime")
    build = next(step for step in steps if step.get("id") == "policy_build")
    stage = next(step for step in steps if step.get("name") == "Stage the verified host executables")
    assert "steps.policy_runtime.outputs.reused != 'true'" in build["if"]
    for reused in ("true", "false"):
        for proved in ("true", "false"):
            condition = stage["if"].replace("steps.policy_runtime.outputs.reused", repr(reused))
            condition = condition.replace("steps.proof.outputs.reused", repr(proved))
            admitted = subprocess.run(["bash", "-e", "-c", f"[[ {condition} ]]"], capture_output=True).returncode == 0
            assert admitted == (reused == "true" and proved != "true")
    commands = tmp_path / "commands"
    commands.mkdir()
    python = commands / "python3"
    python.write_text(f"#!{sys.executable}\n" + '''import json, os, sys
from pathlib import Path
calls = Path(os.environ['CALLS'])
prior = json.loads(calls.read_text()) if calls.exists() else []
prior.append(sys.argv[1:])
calls.write_text(json.dumps(prior))
kind = sys.argv[sys.argv.index('--native-input') + 1] if '--native-input' in sys.argv else 'cli'
reused = kind != 'proxy' if os.environ['NARROW_ONLY'] == 'true' else True
with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
    output.write(f'reused={str(reused).lower()}\\n')
''')
    python.chmod(0o755)
    calls = tmp_path / "calls.json"
    environment = dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}", BASH_ENV=os.devnull,
                       RUNNER_TEMP=str(tmp_path), CALLS=str(calls), PROCESS_TESTS=process,
                       HOST_JOURNEY_TESTS=journey, HOST_TESTS=host, POLICY_MATCHING="false",
                       SAFEYOLO_BUILD_REVISION="a" * 40, DEFAULT_BRANCH="master",
                       GITHUB_OUTPUT=str(tmp_path / "reuse-outputs"), NARROW_ONLY=str(narrow_cli).lower())
    result = subprocess.run(["bash", "-e", "-c", lookup["run"]], cwd=tmp_path, env=environment,
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    arguments = json.loads(calls.read_text())[0]
    assert arguments[arguments.index("--native-input") + 1] == kind
    assert ("--require-successful-run" in arguments) == (process == "true")
    assert arguments[arguments.index("--revision") + 1] == "a" * 40
    assert arguments[arguments.index("--profile") + 1] == "production"
    inputs = tmp_path / "policy-input"
    inputs.mkdir()
    for name in names:
        (inputs / name).write_bytes(name.encode())
    result = subprocess.run(["bash", "-e", "-c", stage["run"]], cwd=tmp_path, env=environment,
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    outputs = tmp_path / "proxy/target/release"
    assert sorted(path.name for path in outputs.iterdir()) == sorted(names)
    for name in names:
        assert (outputs / name).read_bytes() == name.encode()
        assert os.access(outputs / name, os.X_OK)
    if narrow_cli:
        # Both separate inputs qualify; no combined CLI/proxy archive qualifies.
        process_steps = jobs["native-process-contracts"]["steps"]
        cli_lookup = next(step for step in process_steps if step.get("id") == "cli_input")
        cli_stage = next(step for step in process_steps if step.get("name") == "Stage verified process executables")
        scripts = tmp_path / "scripts"
        scripts.mkdir()
        (scripts / "native_package.sh").write_text('host_platform() { echo linux-amd64; }\n')
        cli_input = tmp_path / "cli-input"
        cli_input.mkdir()
        (cli_input / "safeyolo").write_bytes(b"qualified standalone CLI")
        for step in (cli_lookup, cli_stage):
            result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path,
                                    env=environment | {"CLI_REUSED": "true", "HOST_REUSED": "false"},
                                    capture_output=True, text=True)
            assert result.returncode == 0, result.stderr
        calls_seen = json.loads(calls.read_text())
        assert len(calls_seen) == 2
        assert calls_seen[1][1] == "stage-cli"
        assert Path(environment["GITHUB_OUTPUT"]).read_text().splitlines() == ["reused=true", "reused=true"]
        assert (outputs / "safeyolo").read_bytes() == b"qualified standalone CLI"
        process_build = next(step for step in process_steps if step.get("id") == "process_build")
        assert "steps.cli_input.outputs.reused != 'true'" in process_build["if"]


@pytest.mark.parametrize("rust,coord", [(False, False), (False, True), (True, False), (True, True)])
def test_macos_recovery_inputs_follow_the_public_process_consumer(tmp_path, rust, coord):
    steps = rust_workflow()["jobs"]["macos-pr-build"]["steps"]
    build = next(step for step in steps if step.get("name") == "Build the shared macOS Coord and host callers")
    consumer = next(step for step in steps if step.get("name") == "Test public native CLI and host process contracts on macOS")
    def selected(step):
        expression = step["if"].replace("needs.native-changes.outputs.rust", repr(str(rust).lower())).replace(
            "needs.native-changes.outputs.coord", repr(str(coord).lower()))
        return eval(expression.replace("&&", "and").replace("||", "or"), {"__builtins__": {}}, {})
    assert selected(build) == selected(consumer) == rust
    assert "tests/proxy_contracts/test_offline_recovery.py" in consumer["run"]
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    cargo = scripts / "cargo_with_space.sh"
    cargo.write_text(f"#!{sys.executable}\n" + '''import json, pathlib, sys
args = sys.argv[1:]
for index, value in enumerate(args[:-1]):
    if value == '--bin':
        name = args[index + 1]
        (pathlib.Path('proxy/target/release') / name).write_text('matching candidate binary')
        print(json.dumps({'reason':'compiler-artifact','package_id':'path+fixture',
                          'target':{'kind':['bin'],'name':name},'fresh':False}))
''')
    cargo.chmod(0o755)
    binaries = tmp_path / "proxy/target/release"
    binaries.mkdir(parents=True)
    # A restored host pair does not establish that the Coord input exists.
    for name in ("safeyolo", "safeyolo-proxy"):
        (binaries / name).write_text("restored host pair")
    if selected(build):
        result = subprocess.run(["bash", "-eo", "pipefail", "-c", build["run"]], cwd=tmp_path,
                                env=dict(os.environ, BASH_ENV=os.devnull, RUNNER_TEMP=str(tmp_path)),
                                capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, result.stderr
        assert all((binaries / name).is_file() for name in ("safeyolo", "safeyolo-proxy", "safeyolo-coord"))
    else:
        assert not (binaries / "safeyolo-coord").exists()



def test_dependency_parser_completion_keeps_five_modules_in_the_runtime_package():
    from scripts import validate_rust_dependencies

    assert validate_rust_dependencies._product_parser_completion_args() == [
        "test", "--manifest-path", "proxy/runtime/Cargo.toml", "--test", "runtime_http", "--",
        "request_completion_h1::", "request_completion_h2::", "response_completion_h1::",
        "response_completion_h2::", "response_head_capture::", "--test-threads=1", "--nocapture",
    ]


NIGHTLY_SOURCE = 'a' * 40
PREVIOUS_NIGHTLY_SOURCE = 'b' * 40


@pytest.mark.parametrize(('status', 'should_publish'), [('ahead', True), ('behind', False)])
def test_latest_moves_only_forward(monkeypatch, status, should_publish):
    monkeypatch.setattr(nightly, 'latest', lambda: {'tag_name': f'host-{PREVIOUS_NIGHTLY_SOURCE}'})
    monkeypatch.setattr(nightly, 'command', lambda *args: json.dumps({'status': status}))
    assert nightly.newer_than_latest(NIGHTLY_SOURCE) is should_publish


def test_same_commit_does_not_publish_again(monkeypatch):
    monkeypatch.setattr(nightly, 'latest', lambda: {'tag_name': f'host-{NIGHTLY_SOURCE}'})
    assert nightly.newer_than_latest(NIGHTLY_SOURCE) is False


def test_incomplete_or_different_draft_asset_is_not_published(tmp_path):
    archive = tmp_path / 'host.tar.gz'
    archive.write_bytes(b'host archive')
    assets = {archive.name: archive}
    assert nightly.missing_assets([], assets) == [archive.name]
    published = {'name': archive.name, 'state': 'uploaded', 'size': archive.stat().st_size,
                 'digest': f'sha256:{nightly.sha256(archive)}'}
    assert not nightly.missing_assets([published], assets)
    with pytest.raises(ValueError, match='differs'):
        nightly.missing_assets([{**published, 'digest': 'sha256:' + '0' * 64}], assets)


def test_existing_nightly_is_the_only_automatic_publisher():
    job = rust_workflow()["jobs"]["publish-nightly-host"]
    assert job['needs'] == 'guest-inputs'
    assert "github.event_name == 'schedule'" in job['if']
    assert 'github.event.repository.default_branch' in job['if']
    assert job['permissions'] == {'actions': 'read', 'contents': 'write'}


def test_owned_draft_resumes_original_nightly():
    draft = {'isDraft': True, 'isPrerelease': False, 'targetCommitish': NIGHTLY_SOURCE,
             'body': nightly.release_notes(NIGHTLY_SOURCE, 123)}
    assert nightly.pending_run(draft, NIGHTLY_SOURCE, 456) == 123
    with pytest.raises(ValueError, match='not created'):
        nightly.pending_run({**draft, 'body': 'Manual draft'}, NIGHTLY_SOURCE, 456)


def test_a_push_build_cannot_publish_a_nightly(monkeypatch):
    run = {'event': 'push', 'head_branch': 'master', 'head_sha': NIGHTLY_SOURCE,
           'path': nightly.packages.HOST_WORKFLOW}
    monkeypatch.setattr(nightly.packages, 'gh', lambda _: run)
    with pytest.raises(ValueError, match='scheduled default-branch'):
        nightly.producer_for_source(42, 'master', NIGHTLY_SOURCE)
    run['event'] = 'schedule'
    nightly.producer_for_source(42, 'master', NIGHTLY_SOURCE)


@pytest.mark.parametrize("conclusion", ["success", "failure"])
def test_nightly_publish_retry_uses_the_retained_producer_attempt(tmp_path, monkeypatch, conclusion):
    platform = "linux-arm64"
    retained_run = {"id": 42, "head_branch": "master", "head_sha": NIGHTLY_SOURCE}
    artifact = {"name": f"nightly-host-{platform}-production", "expired": False,
                "digest": "sha256:" + "d" * 64, "workflow_run": retained_run}
    producer_run = {**retained_run, "event": "schedule", "path": nightly.packages.HOST_WORKFLOW}
    runs = {"actions/runs/42": {**producer_run, "run_attempt": 2},
            "actions/runs/42/attempts/1": {**producer_run, "run_attempt": 1}}
    monkeypatch.setattr(nightly.packages, "gh", runs.__getitem__)

    def list_original_jobs(endpoint, field):
        assert endpoint == "actions/runs/42/attempts/1/jobs?per_page=100"
        assert field == "jobs"
        return [{"id": 101, "name": "guest-inputs (arm64) / build",
                 "status": "completed", "conclusion": conclusion}]

    def read_retained_zip(selected, destination, names):
        assert selected == artifact
        assert set(names) == {"safeyolo-linux-arm64-production.tar.gz",
                              "safeyolo-linux-arm64-production-guest-download.tar.gz",
                              "SHA256SUMS", "build.json"}
        (destination / "build.json").write_text(json.dumps({"producer": {"run_attempt": 1}}))

    def verify_retained_archive(selected, destination, actual_platform, branch):
        assert selected["producer"] == {
            "repository": nightly.REPO, "workflow": nightly.packages.HOST_WORKFLOW,
            "run_id": 42, "run_attempt": 1, "job_id": 101,
        }
        assert actual_platform == platform and branch == "master"
        assert (destination / "build.json").is_file()

    monkeypatch.setattr(nightly.packages, "pages", list_original_jobs)
    monkeypatch.setattr(nightly.packages, "download_artifact", read_retained_zip)
    monkeypatch.setattr(nightly.packages, "verify_host", verify_retained_archive)
    nightly.producer_for_source(42, "master", NIGHTLY_SOURCE)
    if conclusion == "failure":
        with pytest.raises(ValueError, match="producer job did not complete successfully"):
            nightly.retain_package([artifact], tmp_path / "host", platform, "master", NIGHTLY_SOURCE, 42)
    else:
        build = nightly.retain_package([artifact], tmp_path / "host", platform, "master", NIGHTLY_SOURCE, 42)
        assert build["producer"]["run_attempt"] == 1


def test_publish_verifies_all_assets_before_making_release_latest(tmp_path, monkeypatch):
    path = tmp_path / 'host.tar.gz'
    path.write_bytes(b'host archive')
    tag = f'host-{NIGHTLY_SOURCE}'
    asset = {'name': path.name, 'state': 'uploaded', 'size': path.stat().st_size,
             'digest': f'sha256:{nightly.sha256(path)}'}
    draft = {'isDraft': True, 'isPrerelease': False, 'targetCommitish': NIGHTLY_SOURCE,
             'body': nightly.release_notes(NIGHTLY_SOURCE, 42), 'assets': []}
    views = iter((None, draft, {**draft, 'assets': [asset]}))
    monkeypatch.setattr(nightly, 'release_view', lambda _: next(views))
    monkeypatch.setattr(nightly, 'newer_than_latest', lambda _: True)
    monkeypatch.setattr(nightly, 'latest', lambda: {'tag_name': tag, 'draft': False, 'prerelease': False,
                                                    'assets': [asset], 'html_url': 'https://example.test/release'})
    commands = []
    monkeypatch.setattr(nightly, 'command', lambda *args, **kwargs: commands.append(args))
    nightly.publish(tag, NIGHTLY_SOURCE, 42, {path.name: path})
    assert [args[1] for args in commands if args[0] == 'release'] == ['create', 'upload', 'edit']
    assert '--draft' in commands[0]
    assert '--latest' in commands[-1]


@pytest.mark.parametrize("selection,results,expected_exit", [
    ("full", dict.fromkeys(("BUILD", "RUST_TESTS", "RUNTIME_TESTS", "COMPONENT_TESTS", "CLI_CONTRACTS", "INSTALLED_CONTRACTS", "FEATURE_CONTRACTS", "ACCOUNTING_BUILD", "ACCOUNTING"), "success"), 0),
    ("full", {"BUILD": "success", "RUST_TESTS": "failure", "RUNTIME_TESTS": "success", "COMPONENT_TESTS": "success", "CLI_CONTRACTS": "success", "INSTALLED_CONTRACTS": "success", "FEATURE_CONTRACTS": "success", "ACCOUNTING_BUILD": "success", "ACCOUNTING": "success"}, 1),
    ("full", {"BUILD": "success", "RUST_TESTS": "success", "RUNTIME_TESTS": "failure", "COMPONENT_TESTS": "success", "CLI_CONTRACTS": "success", "INSTALLED_CONTRACTS": "success", "FEATURE_CONTRACTS": "success", "ACCOUNTING_BUILD": "success", "ACCOUNTING": "success"}, 1),
    ("full", {"BUILD": "success", "RUST_TESTS": "success", "RUNTIME_TESTS": "success", "COMPONENT_TESTS": "failure", "CLI_CONTRACTS": "success", "INSTALLED_CONTRACTS": "success", "FEATURE_CONTRACTS": "success", "ACCOUNTING_BUILD": "success", "ACCOUNTING": "success"}, 1),
    ("full", {"BUILD": "success", "RUST_TESTS": "success", "RUNTIME_TESTS": "success", "COMPONENT_TESTS": "success", "CLI_CONTRACTS": "success", "INSTALLED_CONTRACTS": "cancelled", "FEATURE_CONTRACTS": "success", "ACCOUNTING_BUILD": "success", "ACCOUNTING": "success"}, 1),
    ("full", {"BUILD": "success", "RUST_TESTS": "success", "RUNTIME_TESTS": "success", "COMPONENT_TESTS": "success", "CLI_CONTRACTS": "success", "INSTALLED_CONTRACTS": "success", "FEATURE_CONTRACTS": "success", "ACCOUNTING_BUILD": "success", "ACCOUNTING": "skipped"}, 1),
    ("linux_only", {"BUILD": "skipped", "RUST_TESTS": "skipped", "RUNTIME_TESTS": "skipped", "COMPONENT_TESTS": "skipped", "CLI_CONTRACTS": "success", "INSTALLED_CONTRACTS": "skipped", "FEATURE_CONTRACTS": "skipped", "ACCOUNTING_BUILD": "skipped", "ACCOUNTING": "skipped"}, 0),
    ("linux_only", {"BUILD": "skipped", "RUST_TESTS": "failure", "RUNTIME_TESTS": "skipped", "COMPONENT_TESTS": "skipped", "CLI_CONTRACTS": "success", "INSTALLED_CONTRACTS": "skipped", "FEATURE_CONTRACTS": "skipped", "ACCOUNTING_BUILD": "skipped", "ACCOUNTING": "skipped"}, 1),
    ("private_only", {"BUILD": "skipped", "RUST_TESTS": "skipped", "RUNTIME_TESTS": "success", "COMPONENT_TESTS": "success", "CLI_CONTRACTS": "skipped", "INSTALLED_CONTRACTS": "skipped", "FEATURE_CONTRACTS": "skipped", "ACCOUNTING_BUILD": "skipped", "ACCOUNTING": "skipped"}, 0),
    ("private_only", {"BUILD": "skipped", "RUST_TESTS": "skipped", "RUNTIME_TESTS": "success", "COMPONENT_TESTS": "failure", "CLI_CONTRACTS": "skipped", "INSTALLED_CONTRACTS": "skipped", "FEATURE_CONTRACTS": "skipped", "ACCOUNTING_BUILD": "skipped", "ACCOUNTING": "skipped"}, 1),
    ("component_only", {"BUILD": "skipped", "RUST_TESTS": "skipped", "RUNTIME_TESTS": "skipped", "COMPONENT_TESTS": "success", "CLI_CONTRACTS": "skipped", "INSTALLED_CONTRACTS": "skipped", "FEATURE_CONTRACTS": "skipped", "ACCOUNTING_BUILD": "skipped", "ACCOUNTING": "skipped"}, 0),
    ("full", {"BUILD": "success", "RUST_TESTS": "success", "RUNTIME_TESTS": "success", "COMPONENT_TESTS": "success", "CLI_CONTRACTS": "success", "INSTALLED_CONTRACTS": "success", "FEATURE_CONTRACTS": "success", "ACCOUNTING_BUILD": "failure", "ACCOUNTING": "skipped"}, 1),
])
def test_ubuntu_parallel_dag_eliminates_duplicate_release_compile_and_gates_required_check(selection, results, expected_exit):
    jobs = rust_workflow()["jobs"]
    build_job = jobs["focused-pr-build"]
    rust_tests_job = jobs["focused-pr-rust-tests"]
    runtime_tests_job = jobs["focused-pr-runtime-tests"]
    component_tests_job = jobs["focused-pr-component-tests"]
    accounting_build_job = jobs["focused-pr-accounting-build"]
    accounting_job = jobs["focused-pr-accounting"]
    gate_job = jobs["focused-pr"]
    assert gate_job["name"] == "Native platform validation (Ubuntu)"
    for lane in (rust_tests_job, runtime_tests_job, component_tests_job):
        assert lane["needs"] == ["native-changes", "recheck-ubuntu"]
    assert accounting_build_job["needs"] == ["native-changes", "recheck-ubuntu"]
    assert accounting_job["needs"] == ["native-changes", "recheck-ubuntu", "focused-pr-build", "focused-pr-accounting-build"]
    upload = next(step for step in accounting_build_job["steps"]
                  if step.get("name") == "Upload built authorization accounting proxy")
    download = next(step for step in accounting_job["steps"]
                    if step.get("name") == "Download built authorization accounting proxy")
    assert upload["with"]["name"] == download["with"]["name"] == "linux-accounting-proxy-${{ env.SAFEYOLO_BUILD_REVISION }}"
    assert upload["with"]["path"] == download["with"]["path"] + "/"
    assert upload["with"]["if-no-files-found"] == "error"
    for lane in (build_job, rust_tests_job, runtime_tests_job, component_tests_job, accounting_build_job):
        steps = lane["steps"]
        prepare = next(step for step in steps if step.get("name") == "Free unused Android SDK space for native checks")
        wait = next(step for step in steps if step.get("name") == "Wait for unused Android SDK cleanup")
        cache = next(step for step in steps if step.get("name") == "Restore Rust dependency cache")
        assert steps.index(prepare) < steps.index(wait) < steps.index(cache)
        assert prepare.get("if") == wait.get("if") == cache.get("if")
    # Production build lane never runs cargo test so safeyolo-proxy-runtime compiles once in --release.
    assert not any("cargo_with_space.sh test" in step.get("run", "") for step in build_job["steps"])
    # Downstream accounting execution lane runs only pytest against downloaded artifacts (no Cargo compile).
    assert not any("cargo_with_space.sh" in step.get("run", "") for step in accounting_job["steps"])
    # Accounting build lane builds the instrumented proxy in --release at t=0 in parallel with focused-pr-build,
    # while isolated runtime unit/expiry tests keep runtime opt-level=0 with warm release dependencies.
    accounting_build = next(step for step in accounting_build_job["steps"]
                            if step.get("name") == "Build proxy for gateway and approval accounting")
    assert "scripts/cargo_with_space.sh build --release --locked" in accounting_build["run"]
    assert "opt-level=0" not in accounting_build["run"]
    for step_name in (
        "Test delegated credential expiry without application binaries",
        "Test focused runtime logic",
    ):
        step = next(step for step in runtime_tests_job["steps"] if step.get("name") == step_name)
        assert "profile.release.package.safeyolo-proxy-runtime.opt-level=0" in step["run"]

    expected_flags = {
        "full": dict.fromkeys(("BUILD", "RUST_TESTS", "RUNTIME_TESTS", "COMPONENT_TESTS", "CLI_CONTRACTS", "INSTALLED_CONTRACTS", "FEATURE_CONTRACTS", "ACCOUNTING_BUILD", "ACCOUNTING"), "true"),
        "linux_only": {"BUILD": "false", "RUST_TESTS": "false", "RUNTIME_TESTS": "false", "COMPONENT_TESTS": "false", "CLI_CONTRACTS": "true", "INSTALLED_CONTRACTS": "false", "FEATURE_CONTRACTS": "false", "ACCOUNTING_BUILD": "false", "ACCOUNTING": "false"},
        "private_only": {"BUILD": "false", "RUST_TESTS": "false", "RUNTIME_TESTS": "true", "COMPONENT_TESTS": "true", "CLI_CONTRACTS": "false", "INSTALLED_CONTRACTS": "false", "FEATURE_CONTRACTS": "false", "ACCOUNTING_BUILD": "false", "ACCOUNTING": "false"},
        "component_only": {"BUILD": "false", "RUST_TESTS": "false", "RUNTIME_TESTS": "false", "COMPONENT_TESTS": "true", "CLI_CONTRACTS": "false", "INSTALLED_CONTRACTS": "false", "FEATURE_CONTRACTS": "false", "ACCOUNTING_BUILD": "false", "ACCOUNTING": "false"},
    }[selection]
    env = dict(os.environ, BASH_ENV=os.devnull)
    for key, value in expected_flags.items():
        env[f"{key}_EXPECTED"] = value
    for key, value in results.items():
        env[f"{key}_RESULT"] = value
    gate_step = gate_job["steps"][0]
    completed = subprocess.run(["bash", "-e", "-c", gate_step["run"]], env=env, capture_output=True, text=True, timeout=10)
    assert completed.returncode == expected_exit, completed.stdout + completed.stderr


@pytest.mark.parametrize("runtime_expected,build_result,runtime_result,proof,expected_exit,expected_proof", [
    ("true", "success", "success", "deadbeef", 0, "coord_proof=deadbeef\n"),
    ("false", "success", "skipped", "deadbeef", 0, "coord_proof=deadbeef\n"),
    ("true", "success", "failure", "deadbeef", 1, ""),
    ("true", "success", "skipped", "deadbeef", 1, ""),
    ("true", "failure", "success", "", 1, ""),
    ("false", "success", "failure", "deadbeef", 1, ""),
])
def test_macos_parallel_dag_splits_runtime_library_and_gates_coord_proof(
    tmp_path, runtime_expected, build_result, runtime_result, proof, expected_exit, expected_proof,
):
    jobs = rust_workflow()["jobs"]
    build_job = jobs["macos-pr-build"]
    runtime_job = jobs["macos-pr-runtime-tests"]
    gate_job = jobs["macos-pr"]
    assert gate_job["name"] == "Relevant macOS platform checks"
    assert build_job["concurrency"]["group"] != runtime_job["concurrency"]["group"]
    assert gate_job["concurrency"]["group"] not in {build_job["concurrency"]["group"], runtime_job["concurrency"]["group"]}
    assert not any(step.get("name") == "Test the changed macOS proxy dependency closure" for step in build_job["steps"])
    assert any(step.get("name") == "Test the changed macOS proxy dependency closure" for step in runtime_job["steps"])
    output = tmp_path / "github-output"
    env = dict(
        os.environ,
        BASH_ENV=os.devnull,
        GITHUB_OUTPUT=str(output),
        BUILD_EXPECTED="true",
        RUNTIME_TESTS_EXPECTED=runtime_expected,
        BUILD_RESULT=build_result,
        RUNTIME_TESTS_RESULT=runtime_result,
        BUILD_COORD_PROOF=proof,
    )
    gate_step = gate_job["steps"][0]
    completed = subprocess.run(["bash", "-e", "-c", gate_step["run"]], env=env, capture_output=True, text=True, timeout=10)
    assert completed.returncode == expected_exit, completed.stdout + completed.stderr
    assert (output.read_text() if output.exists() else "") == expected_proof
