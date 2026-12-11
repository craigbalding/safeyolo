"""Keep quick PR checks distinct from overnight supported-platform contracts."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import yaml

from scripts import diagnose_ci_apt

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "proxy-rust.yml"


MAC_TEST_CONFIG = "${{ matrix.os == 'macos-latest' && '--config profile.release.package.safeyolo-proxy.opt-level=1' || '' }}"


def rust_workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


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


@pytest.mark.skipif(sys.platform != "linux", reason="The focused workspace cache runs on Linux")
@pytest.mark.parametrize("writer_kind", ["target", "cargo"])
def test_linux_cache_saves_settled_failed_checks_and_skips_active_target_processes(tmp_path, writer_kind):
    from scripts import prune_ci_cargo_cache

    target = tmp_path / "target"
    target.mkdir()
    assert subprocess.run(["bash", "-c", "exit 1"]).returncode == 1
    assert prune_ci_cargo_cache.outputs_are_idle([target])
    if writer_kind == "cargo":
        cargo = tmp_path / "cargo"
        cargo.write_text("#!/bin/sh\nprintf 'ready\\n'\nread -r line\nexit 0\n")
        cargo.chmod(0o755)
        command = [str(cargo)]
    else:
        command = [sys.executable, "-c", "import sys; print('ready',flush=True); sys.stdin.read()",
                   str(target / "output.o")]
    with subprocess.Popen(command,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as writer:
        assert writer.stdout.readline().strip() == "ready"
        if writer_kind == "cargo":
            assert Path(f"/proc/{writer.pid}/comm").read_text().strip() == "cargo"
        assert not prune_ci_cargo_cache.outputs_are_idle([target])
        writer.communicate(input="", timeout=10)
        assert writer.returncode == 0
    assert prune_ci_cargo_cache.outputs_are_idle([target])


@pytest.mark.parametrize("observation", ["cargo", "rustc", "unavailable", "incomplete", "empty"])
def test_linux_cache_skips_active_compilers_or_unknown_process_state(tmp_path, monkeypatch, observation):
    from scripts import prune_ci_cargo_cache

    def processes(*_args, **_kwargs):
        if observation == "unavailable":
            raise subprocess.CalledProcessError(1, "ps")
        if observation == "incomplete":
            return "unexpected process row\n"
        if observation == "empty":
            return ""
        return f"12345 S {observation} {observation} --version\n"

    monkeypatch.setattr(prune_ci_cargo_cache.subprocess, "check_output", processes)
    assert not prune_ci_cargo_cache.outputs_are_idle([tmp_path / "target"])


def test_quick_acquisition_finishes_before_any_cargo_compilation():
    job = rust_workflow()["jobs"]["focused-pr"]
    assert job["env"]["SAFEYOLO_CARGO_SPACE_POLL_SECONDS"] == "1"
    steps = job["steps"]
    first_compile = next(index for index, step in enumerate(steps)
                         if "cargo_with_space.sh" in step.get("run", ""))
    for name in (
        "Install uv", "Install the native CLI test environment", "Install preview test system dependency",
        "Check space for patched runtime", "Install patched runtime build dependencies", "Prepare the pinned NATS test binary",
        "Install the pinned Codex execpolicy test consumer", "Prepare the complete patched gVisor runtime",
        "Install Linux guest build tools",
    ):
        step = next(step for step in steps if step.get("name") == name)
        assert steps.index(step) < first_compile, name
        assert not step.get("continue-on-error")
    nats = next(step for step in steps if step.get("name") == "Prepare the pinned NATS test binary")
    consumer = next(step for step in steps if step.get("name") == "Test current native Coord fixture boundaries")
    assert nats["if"] == consumer["if"] == "needs.native-changes.outputs.rust == 'true'"
    assert "from safeyolo.coord.nats_runtime import ensure_binary" in nats["run"]
    assert "binary = ensure_binary()" in nats["run"]
    assert "SAFEYOLO_COORD_NATS_BINARY={binary}" in nats["run"]
    assert "GITHUB_ENV" in nats["run"]
    assert "SAFEYOLO_COORD_NATS_BINARY" not in consumer["env"]
    assert nats["env"] == {
        "SAFEYOLO_NATS_TEST_INSTANCE": "quick-inputs",
        "SAFEYOLO_COORD_DATA_DIR": "${{ runner.temp }}/nats-inputs",
    }


@pytest.mark.parametrize("rust,hit,available_kib,install_status,expected_status,installed", [
    ("true", "true", 10485760, 0, 0, False),
    ("true", "false", 10485760, 0, 0, True),
    ("true", "", 10485760, 0, 0, True),
    ("false", "", 10485760, 0, 0, False),
    ("true", "true", 10485759, 0, 1, False),
    ("true", "false", 10485759, 0, 1, False),
    ("true", "false", 10485760, 37, 37, True),
])
def test_quick_runtime_restores_before_cold_dependencies_and_keeps_disk_guard(
    tmp_path, rust, hit, available_kib, install_status, expected_status, installed,
):
    steps = rust_workflow()["jobs"]["focused-pr"]["steps"]
    guard = next(step for step in steps if step.get("name") == "Check space for patched runtime")
    restore = next(step for step in steps if step.get("id") == "runsc_cache")
    install = next(step for step in steps if step.get("name") == "Install patched runtime build dependencies")
    prepare = next(step for step in steps if step.get("id") == "runsc_inputs")
    assert steps.index(guard) < steps.index(restore) < steps.index(install) < steps.index(prepare)
    assert guard["if"] == restore["if"] == prepare["if"]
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
    steps = rust_workflow()["jobs"]["focused-pr"]["steps"]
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
    assert set(events) == {"pull_request", "push", "workflow_run", "workflow_dispatch"}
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
        "tests/test_proxy_rust_ci_events.py",
        "tests/test_proxy_rust_coord_fixture.py",
        "tests/reference/safeyolo/platform/**",
        "cli/tests/test_vm_control.py",
        "cli/tests/test_vm_diagnostics.py",
        ".github/workflows/proxy-rust.yml",
        ".github/workflows/guest-test-inputs.yml",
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


def test_ready_transition_does_not_cancel_the_same_head_focused_run() -> None:
    workflow = rust_workflow()
    assert workflow["concurrency"]["group"] == (
        "${{ github.workflow }}-${{ github.ref }}-${{ github.event_name }}-"
        "${{ inputs.packages_only && inputs.package_architecture || '' }}"
    )
    assert workflow["concurrency"]["cancel-in-progress"] == "${{ github.event.action != 'ready_for_review' }}"
    assert "ready_for_review" in workflow[True]["pull_request"]["types"]
    assert "github.event.action != 'ready_for_review'" in workflow["jobs"]["focused-pr"]["if"]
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
        rendered = rendered.replace("${{ inputs.packages_only && inputs.package_architecture || '' }}", packages)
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


@pytest.mark.parametrize("workflow_name,full_event", [
    ("ci.yml", "workflow_run"),
    ("ci.yml", "workflow_dispatch"),
    ("proxy-rust.yml", "workflow_run"),
    ("proxy-rust.yml", "workflow_dispatch"),
    ("codeql.yml", "schedule"),
])
def test_full_admissions_and_quick_updates_do_not_cancel_each_other(workflow_name, full_event):
    workflow = yaml.safe_load(WORKFLOW.with_name(workflow_name).read_text())
    assert full_event in workflow[True]
    assert not cancels_run(workflow, full_event, "push")
    assert not cancels_run(workflow, "push", full_event)


@pytest.mark.parametrize("workflow_name", ["ci.yml", "proxy-rust.yml", "codeql.yml"])
@pytest.mark.parametrize("event,ref", [
    ("push", "refs/heads/master"),
    ("pull_request", "refs/pull/123/merge"),
])
def test_superseded_quick_runs_still_cancel(workflow_name, event, ref):
    workflow = yaml.safe_load(WORKFLOW.with_name(workflow_name).read_text())
    assert cancels_run(workflow, event, event, ref, "synchronize")


def test_focused_pr_job_covers_fast_positive_and_negative_boundaries() -> None:
    job = rust_workflow()["jobs"]["focused-pr"]
    assert "github.event_name == 'push'" in job["if"]
    assert "github.event.action != 'ready_for_review'" in job["if"]
    for changed in ("rust", "guest", "linux"):
        assert f"needs.native-changes.outputs.{changed} == 'true'" in job["if"]
    assert job["runs-on"] == "ubuntu-24.04"
    assert "CARGO_BUILD_JOBS" not in job["env"]
    assert job["needs"] == "native-changes"
    checkout = job["steps"][0]
    assert checkout["with"]["ref"] == "${{ github.event.pull_request.head.sha || github.event.workflow_run.head_sha || github.sha }}"
    classification = rust_workflow()["jobs"]["native-changes"]
    assert " ".join(classification["if"].split()) == (
        "github.event_name == 'push' || "
        "(github.event_name == 'pull_request' && github.event.action != 'ready_for_review')"
    )
    assert "git rev-parse HEAD" in classification["steps"][1]["run"]
    steps = {step["name"]: step for step in job["steps"] if "name" in step}
    assert "socat" in steps["Install preview test system dependency"]["run"]
    step_names = list(steps)
    assert step_names.index("Install preview test system dependency") < step_names.index(
        "Test native desktop presentation and host entry"
    )
    native = steps["Test focused native boundaries"]
    assert native["if"] == "needs.native-changes.outputs.rust == 'true'"
    desktop = steps["Test native desktop presentation and host entry"]["run"].split()
    assert [desktop[index + 1] for index, word in enumerate(desktop) if word == "--test"] == [
        "desktop_native", "native_host_cli", "native_human_cli",
    ]
    assert steps["Check Rust formatting and lint"]["if"] == "needs.native-changes.outputs.rust == 'true'"
    assert steps["Install the pinned Rust toolchain"]["if"] == (
        "needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true'"
    )
    cli_build = steps["Build Linux production inputs"]
    cli_check = steps["Record the native CLI contract witness"]
    assert "--bin safeyolo" in cli_build["run"]
    assert step_names.index(cli_build["name"]) < step_names.index(cli_check["name"])
    assert "tools/review_evidence.py build" in cli_build["run"]
    assert '--binary "$RUNNER_TEMP/review-evidence/safeyolo"' in cli_build["run"]
    assert 'cp proxy/target/release/safeyolo "$RUNNER_TEMP/review-evidence/safeyolo"' in cli_build["run"]
    assert "tools/review_evidence.py test" in cli_check["run"]
    assert "-- '{binary}'" in cli_check["run"]
    assert "--preview --json" in cli_check["run"]
    assert "--binary-env" not in cli_check["run"]
    assert cli_check["if"] == "${{ !cancelled() && steps.linux_host_inputs.outcome == 'success' }}"
    assert steps["Test native human CLI contracts"]["env"] == {
        "SAFEYOLO_NATIVE_CLI": "${{ github.workspace }}/proxy/target/release/safeyolo",
        "SAFEYOLO_RUST_PROXY": "${{ github.workspace }}/proxy/target/release/safeyolo-proxy",
        "SAFEYOLO_NATIVE_ARTIFACTS": "${{ github.workspace }}/proxy/target/release",
    }
    assert "Validate the Dispatch publication tree" not in steps
    evidence = steps["Retain the existing CLI and its recorded test"]
    assert evidence["if"] == "${{ !cancelled() && steps.cli_contract_witness.outcome == 'success' }}"
    assert step_names.index(cli_check["name"]) < step_names.index(evidence["name"])
    assert {path.strip() for path in evidence["with"]["path"].splitlines()} == {
        "${{ runner.temp }}/review-evidence/safeyolo",
        "${{ runner.temp }}/review-evidence/review-evidence.json",
        "${{ runner.temp }}/review-evidence/review-evidence.log",
    }
    assert "--ignored" not in native["run"]
    runs = "\n".join(step.get("run", "") for step in job["steps"])
    for required in (
        "cargo_with_space.sh fmt --all -- --check",
        "cargo_with_space.sh clippy --release --locked --all-targets -- -D warnings",
        "cli/tests/test_rust_proxy.py",
        "cli/tests/test_sockets.py",
        "tests/test_proxy_rust_coord_fixture.py",
        "tests/test_proxy_cutover_deletion_map.py",
        "test --release --locked -p safeyolo-native-tests",
        "tests/test_native_runtime_dependency.py",
        "tests/proxy_contracts/test_readiness.py",
        "tests/proxy_contracts/test_first_agent_launch.py",
        "cli/tests/test_host_setup_scripts.py::test_claude_host_state_choice_controls_auth_preferences_and_extensions",
        "cli/tests/test_host_setup_scripts.py::test_claude_setup_does_not_write_through_guest_created_host_links",
        "cargo_with_space.sh test --release --locked --test agent_api_audit",
        "cargo_with_space.sh test --release --locked --test gateway_workflow oauth_refresh_reaches_origin_once_and_shared_flight_reuses_token -- --exact",
        "-p safeyolo-inspection -p safeyolo-operator-cli -p safeyolo-audit-log",
        "-p safeyolo-circuits -p safeyolo-guest-archive -p safeyolo-guest-oci",
        "cargo_with_space.sh test --release --locked -p safeyolo-proxy --test native_configuration --test native_boot",
    ):
        assert required in runs
    general = yaml.safe_load(WORKFLOW.with_name("ci.yml").read_text())
    owner = next(step for step in general["jobs"]["test-addons"]["steps"] if step.get("name") == "Quick runner and workflow checks")
    for name in ("test_blackbox_harness.py", "test_workflow_action_pins.py", "test_blackbox_sinkhole.py"):
        assert name in owner["run"]
        assert name not in runs
    assert "../scripts/cargo_with_space.sh test --release --locked --lib" not in native["run"].splitlines()
    # The concurrent resource observation remains in the final full suite;
    # it does not turn each intermediate PR's focused check into a load probe.
    assert "repeated_service_oauth_activity_runs_concurrently" not in runs
    full_runs = "\n".join(step.get("run", "") for step in rust_workflow()["jobs"]["contracts"]["steps"])
    assert f"cargo_with_space.sh {MAC_TEST_CONFIG} test --release --locked" in full_runs
    assert not any("tests/proxy_contracts --proxy-backend rust" in step.get("run", "") for step in job["steps"])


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
    job = rust_workflow()["jobs"]["focused-pr"]
    producers = {step.get("id"): step for step in job["steps"]}
    host_build = producers["linux_host_inputs"]
    guest_build = producers["linux_guest_inputs"]
    assert (
        "scripts/cargo_with_space.sh build --release --manifest-path proxy/Cargo.toml --locked "
        "--bin safeyolo --bin safeyolo-coord --bin safeyolo-proxy"
    ) in host_build["run"]
    assert "pytest" not in host_build["run"]
    assert guest_build["run"].splitlines()[0] == "scripts/build_guest_command.sh"
    assert guest_build["env"]["RETAIN_GUEST_INPUT"] == "${{ needs.native-changes.outputs.rust }}"
    assert "--native-input guest --save-native-input" in guest_build["run"]
    guest_upload = next(step for step in job["steps"] if step.get("with", {}).get("name") == "linux-guest-amd64-production")
    assert set(guest_upload["with"]["path"].splitlines()) == {
        "guest/command/target/release/safeyolo-guest",
        "guest/command/target/release/safeyolo-guest.version",
        "guest/command/target/release/safeyolo-guest.sha256",
        "guest/command/target/release/safeyolo-coord",
        "guest/command/target/release/safeyolo-coord.version",
        "guest/command/target/release/safeyolo-coord.sha256",
        "guest/command/target/release/native-input.json",
    }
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


@pytest.mark.parametrize("retain,build_status,receipt_status,expected", [
    ("true", 0, 0, 0),
    ("false", 0, 0, 0),
    ("true", 29, 0, 29),
    ("true", 0, 31, 31),
])
def test_linux_guest_receipt_follows_a_successful_retained_build(
    tmp_path, retain, build_status, receipt_status, expected
):
    steps = rust_workflow()["jobs"]["focused-pr"]["steps"]
    build = next(step for step in steps if step.get("id") == "linux_guest_inputs")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    command = scripts / "build_guest_command.sh"
    command.write_text('#!/bin/sh\nprintf "guest build\\n"\nexit "$BUILD_STATUS"\n')
    command.chmod(0o755)
    (scripts / "native_package.sh").write_text("host_platform() { echo linux-amd64; }\n")
    (scripts / "select_blackbox_artifacts.py").write_text(
        "import json, os, sys\nfrom pathlib import Path\n"
        'Path("receipt-call").write_text(json.dumps(sys.argv[1:]))\n'
        'if os.environ["RECEIPT_STATUS"] != "0": raise SystemExit(31)\n'
        'Path("native-input.json").write_text("controlled receipt\\n")\n'
    )
    commands = tmp_path / "commands"
    commands.mkdir()
    (commands / "python3").symlink_to(sys.executable)
    result = subprocess.run(
        ["bash", "-e", "-c", build["run"]], cwd=tmp_path,
        capture_output=True, text=True,
        env=dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}", BASH_ENV=os.devnull,
                 RETAIN_GUEST_INPUT=retain, BUILD_STATUS=str(build_status), RECEIPT_STATUS=str(receipt_status),
                 SAFEYOLO_BUILD_REVISION="a" * 40),
    )
    assert result.returncode == expected, result.stderr
    assert "guest build" in result.stdout
    receipt_called = retain == "true" and build_status == 0
    assert (tmp_path / "receipt-call").exists() == receipt_called
    assert (tmp_path / "native-input.json").exists() == (receipt_called and receipt_status == 0)
    if receipt_called:
        assert json.loads((tmp_path / "receipt-call").read_text()) == [
            "--native-input", "guest", "--save-native-input", "--platform", "linux-amd64",
            "--profile", "production", "--revision", "a" * 40, "--output", "guest/command/target/release",
        ]


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("checks_succeeded", [True, False])
def test_linux_host_upload_is_unique_and_includes_its_receipt(event, checks_succeeded):
    steps = rust_workflow()["jobs"]["focused-pr"]["steps"]
    admitted = []
    for step in steps:
        if step.get("with", {}).get("name") != "linux-host-amd64-production":
            continue
        condition = step["if"].strip().removeprefix("${{").removesuffix("}}").strip()
        # Without a status function, Actions requires all preceding steps to pass.
        if not checks_succeeded and not any(
            status in condition for status in ("success()", "failure()", "cancelled()", "always()")
        ):
            continue
        for name, value in (("github.event_name", event), ("needs.native-changes.outputs.rust", "true"),
                            ("steps.linux_host_inputs.outcome", "success"),
                            ("steps.linux_guest_inputs.outcome", "success")):
            condition = condition.replace(name, shlex.quote(value))
        condition = condition.replace("!cancelled()", "'true' == 'true'")
        result = subprocess.run(["bash", "-e", "-c", f"[[ {condition} ]]"], capture_output=True, text=True)
        assert result.returncode in (0, 1), result.stderr
        if result.returncode == 0:
            admitted.append(step)
    assert len(admitted) == 1, [step["name"] for step in admitted]
    assert set(admitted[0]["with"]["path"].splitlines()) == {
        "proxy/target/release/safeyolo", "proxy/target/release/safeyolo-coord",
        "proxy/target/release/safeyolo-proxy", "proxy/target/release/native-input.json",
    }
    producer = next(step for step in steps if step.get("id") == "linux_host_inputs")
    assert "--native-input host --save-native-input" in producer["run"]


@pytest.mark.parametrize("failure", [None, "identity", "profile", "symbol", "line", "lookup", "panic", "rebuilt"])
def test_production_diagnostics_check_the_retained_executable_and_panic(tmp_path, failure):
    steps = rust_workflow()["jobs"]["focused-pr"]["steps"]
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


@pytest.mark.parametrize("failure", [None, "api", "component", "integration"])
def test_focused_native_boundaries_preserve_component_and_caller_failures(tmp_path, failure):
    steps = rust_workflow()["jobs"]["focused-pr"]["steps"]
    focused = next(step for step in steps if step.get("name") == "Test focused native boundaries")
    components = next(step for step in steps if step.get("name") == "Test focused native components")
    lifecycle = next(step for step in steps if step.get("name") == "Test native lifecycle boundaries")
    for step in (focused, components, lifecycle):
        assert step["if"] == "needs.native-changes.outputs.rust == 'true'"
        assert step["timeout-minutes"] == 10
        assert not step.get("continue-on-error")
    assert steps.index(focused) < steps.index(components) < steps.index(lifecycle)
    command = shlex.split(components["run"])
    assert [command[i + 1] for i, word in enumerate(command) if word == "-p"] == [
        "safeyolo-inspection", "safeyolo-operator-cli", "safeyolo-audit-log", "safeyolo-circuits",
        "safeyolo-guest-archive", "safeyolo-guest-oci", "safeyolo-boot", "safeyolo-flow-store",
        "safeyolo-request-trace", "safeyolo-coord-client", "safeyolo-supervisor-report", "safeyolo-coord-timeline",
    ]
    assert not {"--lib", "--tests", "--no-run", "--exclude"}.intersection(command)
    runs = "\n".join(step.get("run", "") for step in steps)
    assert "--lib --no-run" not in runs
    assert "test --release --locked --lib" not in runs
    assert not any(step.get("id") == "linux_share_test" for step in steps)
    assert not any(step.get("with", {}).get("name") == "linux-share-test-amd64-production" for step in steps)
    for artifact in ("linux-host-amd64-production", "linux-guest-amd64-production"):
        retained = next(step for step in steps if step.get("with", {}).get("name") == artifact)
        producer = next(step for step in steps if step.get("id") == "linux_host_inputs")
        assert steps.index(producer) < steps.index(retained) < steps.index(focused)
    (tmp_path / "scripts").mkdir()
    (tmp_path / "proxy").mkdir()
    cargo = tmp_path / "scripts/cargo_with_space.sh"
    cargo.write_text(
        '#!/bin/sh\nprintf "%s\n" "$*" >> "$FIXTURE_CALLS"\n'
        'case "$*" in\n'
        '  *agent_api_audit*) [ "$FIXTURE_FAILURE" != api ] || exit 13 ;;\n'
        '  *safeyolo-audit-log*) [ "$FIXTURE_FAILURE" != component ] || exit 17 ;;\n'
        '  *native_configuration*) [ "$FIXTURE_FAILURE" != integration ] || exit 23 ;;\n'
        'esac\n'
    )
    cargo.chmod(0o755)
    calls = tmp_path / "calls"
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
         "\n".join(step["run"] for step in (focused, components, lifecycle))],
        cwd=tmp_path / "proxy", capture_output=True, text=True,
        env=dict(os.environ, BASH_ENV=os.devnull, FIXTURE_CALLS=str(calls),
                 FIXTURE_FAILURE=failure or ""), timeout=10,
    )
    assert result.returncode == {None: 0, "api": 13, "component": 17, "integration": 23}[failure], result.stderr
    executed = calls.read_text().splitlines()
    assert any("agent_api_audit" in line for line in executed)
    assert any("safeyolo-audit-log" in line for line in executed) == (failure != "api")
    assert any("native_configuration" in line for line in executed) == (failure not in ("api", "component"))
    assert any("command_centre_lifecycle" in line for line in executed) == (failure is None)


@pytest.mark.parametrize("failure", [None, "preparation", "build", "policy", "factory", "host", "cancelled"])
def test_installed_linux_groups_retain_results_before_later_failures(tmp_path, failure):
    run_installed_group_controls(tmp_path, failure)


def run_installed_group_controls(tmp_path, failure, retained_reports=None):
    """Exercise the workflow shell and upload inputs without compiling or running the product.

    A caller may supply retained policy/factory reports for the original-run
    visibility demonstration. Those bytes remain original evidence, not a new test run.
    """
    steps = rust_workflow()["jobs"]["focused-pr"]["steps"]
    build = next(step for step in steps if step.get("id") == "installed_test_inputs")
    tests = next(step for step in steps if step.get("name") == "Test installed native policy commands")
    assert steps.index(build) < steps.index(tests)
    diagnostics = next(step for step in steps if step.get("name") == "Retain runtime preparation and installed policy diagnostics")
    native_tests = next(step for step in steps if step.get("name") == "Test native desktop presentation and host entry")
    assert steps.index(tests) < steps.index(diagnostics) < steps.index(native_tests)
    discovery = next(step for step in steps if step.get("name") == "Test native human CLI contracts")
    cli_build = next(step for step in steps if step.get("id") == "linux_host_inputs")
    assert steps.index(cli_build) < steps.index(discovery) < steps.index(tests)
    assert discovery["if"] == build["if"] == "needs.native-changes.outputs.rust == 'true'"
    assert "uv run --frozen pytest -v tests/proxy_contracts/test_native_human_cli.py " in discovery["run"]
    assert "native-discovery.xml" in diagnostics["with"]["path"]
    assert "strategy" not in rust_workflow()["jobs"]["focused-pr"]
    commands = tmp_path / "commands"
    commands.mkdir()
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    build_calls = tmp_path / "build-calls"
    cargo = scripts / "cargo_with_space.sh"
    cargo.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$FIXTURE_BUILD_CALLS"\nexit ' + ("29" if failure == "build" else "0") + '\n')
    cargo.chmod(0o755)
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
                       FIXTURE_BUILD_CALLS=str(build_calls), FIXTURE_UV_CALLS=str(calls),
                       FIXTURE_FAILURE=failure or "", FIXTURE_RETAINED_REPORTS=str(retained_reports or ""),
                       SAFEYOLO_BUILD_REVISION="c77128a96b7e70cebbafd0eb3a2c63380a461363",
                       GITHUB_SERVER_URL="https://github.com", GITHUB_REPOSITORY="craigbalding/safeyolo",
                       GITHUB_RUN_ID="47519667490", GITHUB_RUN_ATTEMPT="1",
                       GITHUB_STEP_SUMMARY=str(tmp_path / "summary.md"))
    environment.pop("SAFEYOLO_NATIVE_BUNDLE", None)
    outcomes = {}
    failed = failure == "preparation"
    artifacts = tmp_path / "artifacts"
    early_factory = None
    for step in steps[steps.index(build):steps.index(diagnostics)]:
        assert not step.get("continue-on-error")
        condition = step["if"]
        if step.get("id", "").startswith("installed_") and step is not build:
            assert condition == "!cancelled() && steps.installed_test_inputs.outcome == 'success'"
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
        assert status == (29 if step is build and failure == "build" else
                          23 if step.get("id") == f"installed_{failure}" else 0), stderr
    assert failed == (failure not in (None, "cancelled"))
    actual_builds = build_calls.read_text().splitlines() if build_calls.exists() else []
    assert actual_builds == [build["run"].removeprefix("scripts/cargo_with_space.sh ")] * (failure != "preparation")
    selected = failure not in ("preparation", "build", "cancelled")
    executed = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    assert len(executed) == (3 if selected else 0)
    if selected:
        assert [row["bundle"] for row in executed] == [str(tmp_path / "uds-host-package"), None, None]
    for group in ("policy", "factory", "host"):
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


@pytest.mark.parametrize("failure", [None, "build", "receipt", "fixture"])
def test_quick_coord_fixture_preserves_producer_and_consumer_failures(tmp_path, failure):
    """Run the workflow commands with controlled build and pytest exits."""
    steps = rust_workflow()["jobs"]["focused-pr"]["steps"]
    build = next(step for step in steps if step.get("id") == "linux_host_inputs")
    fixture = next(step for step in steps if step.get("name") == "Test current native Coord fixture boundaries")
    assert steps.index(build) < steps.index(fixture)
    assert not build.get("continue-on-error") and not fixture.get("continue-on-error")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    cargo = scripts / "cargo_with_space.sh"
    cargo.write_text('#!/bin/sh\nset -e\nprintf "native preparation\\n"\n'
                     '[ "$FIXTURE_BUILD_EXIT" = 0 ] || exit "$FIXTURE_BUILD_EXIT"\n'
                     'mkdir -p proxy/target/release\nprintf "fixture binary" > proxy/target/release/safeyolo\n')
    cargo.chmod(0o755)
    (scripts / "native_package.sh").write_text("host_platform() { echo linux-amd64; }\n")
    (scripts / "select_blackbox_artifacts.py").write_text(
        "import json, os, sys\nfrom pathlib import Path\n"
        'Path("receipt-call").write_text(json.dumps(sys.argv[1:]))\n'
        'if os.environ["FIXTURE_RECEIPT_EXIT"] != "0": raise SystemExit(31)\n'
        'Path("proxy/target/release/native-input.json").write_text("controlled receipt\\n")\n'
    )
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
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "-f", ".gitignore"], cwd=tmp_path, check=True)
    subprocess.run(["git", "-c", "user.name=CI test", "-c", "user.email=ci@example.invalid",
                    "commit", "-qm", "fixture"], cwd=tmp_path, check=True)
    calls = tmp_path / "uv-calls"
    result = subprocess.run(
        ["bash", "-e", "-c", build["run"] + "\n" + fixture["run"]], cwd=tmp_path,
        capture_output=True, text=True,
        env=dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}", BASH_ENV=os.devnull,
                 RUNNER_TEMP=str(tmp_path), FIXTURE_BUILD_EXIT="29" if failure == "build" else "0",
                 FIXTURE_RECEIPT_EXIT="31" if failure == "receipt" else "0",
                 FIXTURE_TEST_EXIT="23" if failure == "fixture" else "0", FIXTURE_UV_CALLS=str(calls),
                 SAFEYOLO_BUILD_REVISION="a" * 40),
    )
    assert "native preparation" in result.stdout
    # The recorder reports a failed build with exit 1 and retains Cargo's error.
    assert result.returncode == {None: 0, "build": 1, "receipt": 31, "fixture": 23}[failure]
    if failure == "build":
        assert "non-zero exit status 29" in result.stderr
    else:
        assert json.loads((tmp_path / "receipt-call").read_text()) == [
            "--native-input", "host", "--save-native-input", "--platform", "linux-amd64",
            "--profile", "production", "--revision", "a" * 40, "--output", "proxy/target/release",
        ]
    if failure in ("build", "receipt"):
        assert not calls.exists()
        assert not (tmp_path / "proxy/target/release/native-input.json").exists()
    else:
        assert (tmp_path / "proxy/target/release/native-input.json").read_text() == "controlled receipt\n"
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
    assert inputs["package_architecture"]["options"] == ["all", "amd64", "arm64"]
    job = workflow["jobs"]["guest-inputs"]
    assert job["needs"] == "package-inputs"
    assert workflow["jobs"]["package-inputs"]["outputs"]["architectures"] == "${{ steps.select.outputs.architectures }}"
    assert job["strategy"]["matrix"]["architecture"] == "${{ fromJSON(needs.package-inputs.outputs.architectures) }}"
    assert job["uses"] == "./.github/workflows/guest-test-inputs.yml"
    assert job["with"] == {
        "revision": "${{ github.event.pull_request.head.sha || github.event.workflow_run.head_sha || github.sha }}",
        "profile": "production", "architecture": "${{ matrix.architecture }}",
        "host_inputs": True, "retain_packages": True,
    }
    assert workflow["permissions"] == {"contents": "read", "actions": "read"}
    assert "continue-on-error" not in job


@pytest.mark.parametrize("workflow_name", ["ci.yml", "proxy-rust.yml"])
def test_linux_input_callers_pin_the_supported_ubuntu_runtime_baseline(workflow_name):
    workflow = yaml.safe_load(WORKFLOW.with_name(workflow_name).read_text())
    caller = workflow["jobs"]["guest-inputs"]
    assert caller["uses"] == "./.github/workflows/guest-test-inputs.yml"
    assert caller["with"]["architecture"] == "${{ matrix.architecture }}"
    assert caller["with"]["profile"] == "production"
    shared = yaml.safe_load(WORKFLOW.with_name("guest-test-inputs.yml").read_text())
    assert shared[True]["workflow_call"]["inputs"]["architecture"]["default"] == "amd64"
    build = shared["jobs"]["build"]
    assert build["runs-on"] == (
        "${{ matrix.architecture == 'arm64' && 'ubuntu-24.04-arm' || 'ubuntu-24.04' }}"
    )
    steps = {step.get("name"): step for step in build["steps"]}
    package = steps["Retain complete Linux production bundle"]["run"]
    # Acquire tmux on the same baseline as the host build and package assembly.
    assert "sudo -n apt-get -o Acquire::Retries=3 install -y -qq --no-install-recommends tmux" in steps["Install patched runtime build dependencies"]["run"]
    assert '--artifacts proxy/target/release --guest-artifacts guest/command/target/release' in package
    assert '--runtime-artifacts "$(dirname "$(command -v tmux)")"' in package
    assert '--hyperlight-artifacts "$RUNNER_TEMP/hyperlight" --profile production' in package


def test_full_matrix_is_overnight_or_explicit_and_uses_the_exact_head() -> None:
    job = rust_workflow()["jobs"]["contracts"]
    assert " ".join(job["if"].split()) == (
        "!cancelled() && needs.package-inputs.result == 'success' && (github.event_name == 'workflow_run' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && needs.guest-inputs.result == 'success'))"
    )
    assert job["strategy"]["matrix"]["os"] == ["ubuntu-latest", "macos-latest"]
    checkout = job["steps"][0]
    expected_head = "${{ github.event.pull_request.head.sha || github.event.workflow_run.head_sha || github.sha }}"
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
        "--test 'agent_api*' --test 'native*' --no-run --timings --verbose"
    )
    assert complete["run"] == (
        f"../scripts/cargo_with_space.sh {MAC_TEST_CONFIG} test --release --locked --no-run --timings --verbose"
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
    assert production["run-id"] == "${{ github.event.workflow_run.id || github.run_id }}"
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
@pytest.mark.parametrize("package_exit", [0, 19], ids=["prepared", "refused"])
def test_overnight_harness_callers_receive_prepared_native_inputs(tmp_path, macos, package_exit):
    job = rust_workflow()["jobs"]["contracts"]
    steps = {step.get("name"): step for step in job["steps"]}
    native = steps["Test the Rust proxy"]
    assert {"SAFEYOLO_NATIVE_CLI", "SAFEYOLO_RUST_PROXY"}.isdisjoint(native["env"])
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
    ci = yaml.safe_load(WORKFLOW.with_name("ci.yml").read_text())
    inputs = yaml.safe_load(WORKFLOW.with_name("guest-test-inputs.yml").read_text())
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


@pytest.mark.parametrize("failure", [None, "high-space", "cleanup", "space", "df", "malformed-df"])
def test_quick_native_runner_preparation_preserves_cargo_admission(tmp_path, failure):
    """Execute the hosted Bash steps with controlled SDK and disk capacity."""
    job = rust_workflow()["jobs"]["focused-pr"]
    steps = job["steps"]
    prepare = next(step for step in steps if step.get("name") == "Free unused Android SDK space for native checks")
    cache = next(step for step in steps if step.get("name") == "Restore Rust dependency cache")
    lint = next(step for step in steps if step.get("name") == "Check Rust formatting and lint")
    assert steps.index(prepare) < steps.index(cache) < steps.index(lint)
    assert prepare["if"] == cache["if"]
    assert "SAFEYOLO_CARGO_RESERVE_GIB" not in job["env"]
    assert "SAFEYOLO_CARGO_RESERVE_GIB" not in lint.get("env", {})
    assert "shell" not in prepare and "shell" not in lint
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
        'if [ "$FIXTURE_FAILURE" = malformed-df ]; then available=unknown; '
        'elif [ "$FIXTURE_FAILURE" = high-space ]; then available=75497472; '
        'elif [ -d "$FIXTURE_SDK" ]; then available=15868284; '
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
               FIXTURE_FAILURE=failure or "", FIXTURE_SDK=str(sdk), FIXTURE_CARGO_CALLS=str(calls),
               CARGO_TARGET_DIR=str(target), SAFEYOLO_CARGO_SPACE_POLL_SECONDS="1")
    env.pop("SAFEYOLO_CARGO_RESERVE_GIB", None)
    # Unspecified Linux Actions steps run Bash -e, without pipefail or nounset.
    preparation = subprocess.run(["bash", "-e", "-c", prepare["run"]], cwd=tmp_path,
                                 capture_output=True, text=True, env=env, check=False)
    if failure in {"cleanup", "df", "malformed-df"}:
        assert preparation.returncode == {"cleanup": 23, "df": 27, "malformed-df": 1}[failure]
        assert sdk.is_dir()
        assert not calls.exists()
    else:
        assert preparation.returncode == 0, preparation.stderr
        assert sdk.exists() == (failure == "high-space")
        assert ("75497472" if failure == "high-space" else "15868284") in preparation.stdout
        result = subprocess.run(["bash", "-e", "-c", lint["run"]], cwd=tmp_path / "proxy",
                                capture_output=True, text=True, env=env, check=False)
        if failure == "space":
            assert result.returncode == 75, result.stderr
            assert "below 20 GiB reserve" in result.stderr
            assert not calls.exists()
        else:
            assert result.returncode == 0, result.stderr
            assert ("75497472" if failure == "high-space" else "29360128") in result.stdout
            assert calls.read_text().splitlines() == [
                "fmt --all -- --check", "clippy --release --locked --all-targets -- -D warnings"
            ]
    assert dependency.read_text() == "useful Rust cache"


def test_native_producers_and_consumers_share_the_existing_compatible_dependency_cache():
    """The pinned action's shared-key replaces its automatic per-job prefix."""
    shared = yaml.safe_load(WORKFLOW.with_name("guest-test-inputs.yml").read_text())
    for workflow in (rust_workflow(), shared):
        for job in workflow["jobs"].values():
            for step in job.get("steps", []):
                if not str(step.get("uses", "")).startswith("Swatinem/rust-cache@"):
                    continue
                options = step["with"]
                if job is workflow["jobs"].get("host-executor"):
                    assert options["shared-key"] == "executor-${{ matrix.target }}"
                    assert options["workspaces"] == "host-executor -> target"
                    assert "key" not in options
                    assert options["cache-bin"] is False
                    continue
                focused = next((name for name in ("policy-control", "coord-client", "storage-components", "consumer-contracts", "site-component", "circuit-report-tests")
                                if job is workflow["jobs"].get(name)), None)
                profile = "development" if focused in ("storage-components", "site-component", "circuit-report-tests") else "production"
                expected = (f"{profile}-{focused}" if focused else "production-focused-pr") if workflow is not shared else "${{ (inputs.profile || 'production') }}-focused-pr"
                assert options["shared-key"] == expected
                assert "key" not in options  # The pinned action ignores key when shared-key is set.
                workspaces = ["proxy -> target"]
                if not focused:
                    workspaces += ["guest/command -> target"]
                if workflow is shared:
                    workspaces += ["jobs/hyperlight-host -> target", "jobs/hyperlight-guest -> target"]
                assert options["workspaces"].splitlines() == workspaces
                assert options["cache-bin"] is False
                assert "add-rust-environment-hash-key" not in options
                assert "env-vars" not in options


def test_rust_caches_use_the_selected_compiler_without_disabling_compatibility_hashes():
    for path in WORKFLOW.parent.glob("*.yml"):
        workflow = yaml.safe_load(path.read_text())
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
                assert selection.get("if") in (None, step.get("if"))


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


def test_platform_changes_add_relevant_macos_checks_without_full_contract_matrix():
    jobs = rust_workflow()["jobs"]
    job = jobs["macos-pr"]
    assert job["needs"] == "native-changes"
    assert job["if"] == "needs.native-changes.outputs.macos == 'true'"
    assert "needs" not in jobs["native-changes"]
    assert set(jobs["native-changes"]["outputs"]) == {"rust", "linux", "macos", "guest", "executor", "storage_components_only", "storage_callers", "policy", "policy_source", "coord", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "direct", "direct_source", "coord_source", "site_component", "circuit_unit_tests", "report_unit_tests", "operator_tests", "operator_unit_tests", "hyperlight_adapter"}
    assert not any("download-artifact@" in step.get("uses", "") for step in job["steps"])
    assert job["runs-on"] == "macos-latest"
    runs = "\n".join(step.get("run", "") for step in job["steps"])
    assert "test_vm_control.py" in runs
    assert "--test native_host_identity" in runs
    assert "test_vm_diagnostics.py" in runs
    assert "tests/test_native_runtime_dependency.py" in runs
    assert "tests/proxy_contracts --proxy-backend rust" not in runs
    assert "install.sh" not in runs and "bootstrap" not in runs


@pytest.mark.parametrize("job_name", ["macos-pr", "contracts", "focused-pr", "host-executor"])
def test_native_incremental_outputs_survive_dependency_cache_cleanup(tmp_path, job_name):
    job = rust_workflow()["jobs"][job_name]
    assert "CARGO_BUILD_JOBS" not in job["env"]
    steps = {step["name"]: step for step in job["steps"] if "name" in step}
    executor = job_name == "host-executor"
    dependency = steps["Restore executor build dependencies" if executor else "Restore Rust dependency cache"]
    platform = "executor" if executor else "Linux" if job_name == "focused-pr" else "macOS"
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
    if job_name == "focused-pr":
        assert prune["id"] == "linux_cache_prepare"
        assert "steps.linux_cache_prepare.outputs.cache-ready == 'true'" in save["if"]
    else:
        assert prune["if"] == save["if"]
    target = '"$CARGO_TARGET_DIR"' if executor else "proxy/target"
    prune_commands = [
        "python3 scripts/prune_ci_cargo_cache.py " + (
            target if executor else "proxy/target guest/command/target jobs/hyperlight-host/target"
        ),
        f"python3 scripts/cargo_cache_source_times.py save {target}",
    ]
    if job_name == "focused-pr":
        assert prune["run"].splitlines() == [
            "if ! python3 scripts/prune_ci_cargo_cache.py --check-idle proxy/target guest/command/target jobs/hyperlight-host/target; then",
            "  exit 0",
            "fi",
            *prune_commands,
            "echo 'cache-ready=true' >> \"$GITHUB_OUTPUT\"",
        ]
    else:
        assert prune["run"].splitlines() == prune_commands
    assert enable["run"].splitlines()[0] == f"python3 scripts/cargo_cache_source_times.py restore {target}"
    assert dependency["with"].get("cache-targets", True) == (
        "${{ matrix.os != 'macos-latest' }}" if job_name == "contracts" else platform != "macOS"
    )
    assert restore.get("if") == enable.get("if") == (
        "matrix.os == 'macos-latest'" if job_name == "contracts" else dependency.get("if")
    )
    assert restore["with"]["path"] == save["with"]["path"] == (
        "${{ env.CARGO_TARGET_DIR }}" if executor else "proxy/target\nguest/command/target\njobs/hyperlight-host/target\n"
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
        assert restore_keys[0] == (
            "native-executor-${{ github.job }}-${{ runner.os }}-${{ runner.arch }}-"
            "${{ matrix.target }}-${{ env.RUSTUP_TOOLCHAIN }}-"
        )
        assert names.index("Build the Python-free target archive") < names.index(save["name"])
    else:
        assert restore_keys[0] == (
            f"native-{'linux' if platform == 'Linux' else 'macos'}-"
            "${{ github.job }}-${{ runner.arch }}-${{ env.RUSTUP_TOOLCHAIN }}-"
        )
    assert "cache-primary-key" in save["with"]["key"]
    # A failed assertion keeps useful settled output. Missing restores, exact
    # hits and cancellation save none. Linux also requires the idle preparation.
    for status, outcome, hit, expected in [
        ("success", "success", "false", True), ("success", "success", "true", False),
        ("success", "skipped", "", False), ("success", "failure", "false", False),
        ("failure", "success", "false", True),
        ("cancelled", "success", "false", False),
    ]:
        condition = prune["if"].removeprefix("${{").removesuffix("}}").strip()
        condition = condition.replace("!cancelled()", "'false' == 'true'" if status == "cancelled" else "'true' == 'true'")
        condition = condition.replace(f"steps.{cache_id}.outcome", shlex.quote(outcome))
        condition = condition.replace(f"steps.{cache_id}.outputs.cache-hit", shlex.quote(hit))
        result = subprocess.run(["bash", "-e", "-c", f"[[ {condition} ]]"], capture_output=True, text=True)
        assert result.returncode == (0 if expected else 1), result.stderr
        if job_name == "focused-pr":
            for ready in ("", "true"):
                condition = save["if"].removeprefix("${{").removesuffix("}}").strip()
                condition = condition.replace("!cancelled()", "'false' == 'true'" if status == "cancelled" else "'true' == 'true'")
                condition = condition.replace("steps.linux_cache_prepare.outputs.cache-ready", shlex.quote(ready))
                result = subprocess.run(["bash", "-e", "-c", f"[[ {condition} ]]"], capture_output=True, text=True)
                # Only a successfully completed, idle prune step produces true.
                assert result.returncode == (0 if ready == "true" and status != "cancelled" else 1), result.stderr
    environment = tmp_path / "job-env"
    environment.write_text("CARGO_INCREMENTAL=0\n")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    shutil.copyfile(WORKFLOW.parents[2] / "scripts/cargo_cache_source_times.py", scripts / "cargo_cache_source_times.py")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    result = subprocess.run(["bash", "-e", "-c", enable["run"]], cwd=tmp_path, capture_output=True, text=True,
                            env=dict(os.environ, GITHUB_ENV=str(environment), RUNNER_TEMP=str(tmp_path),
                                     CARGO_TARGET_DIR=str(tmp_path / "target"), CARGO_INCREMENTAL="0"))
    assert result.returncode == 0, result.stderr
    assert environment.read_text().splitlines()[-1] == "CARGO_INCREMENTAL=1"


def test_native_build_jobs_use_available_cpus():
    jobs = rust_workflow()["jobs"]
    shared = yaml.safe_load(WORKFLOW.with_name("guest-test-inputs.yml").read_text())
    for job in [jobs["host-executor"], jobs["focused-pr"], jobs["macos-pr"], jobs["contracts"], shared["jobs"]["macos-host"]]:
        assert "CARGO_BUILD_JOBS" not in job["env"]
        assert all("CARGO_BUILD_JOBS" not in step.get("env", {}) for step in job["steps"])


@pytest.mark.parametrize("event,selected,packages,cancelled,failed,expected", [
    ("push", "", False, False, False, False),
    ("pull_request", "", False, False, False, False),
    ("pull_request", "true", False, False, False, True),
    ("push", "true", False, False, False, True),
    ("workflow_run", "", False, False, False, True),
    ("workflow_dispatch", "", False, False, False, True),
    ("workflow_dispatch", "", True, False, False, False),
    ("workflow_run", "", False, True, False, False),
    ("push", "true", False, False, True, False),
])
def test_executor_selection_preserves_full_triggers_and_package_only_dispatch(
    event, selected, packages, cancelled, failed, expected,
):
    job = rust_workflow()["jobs"]["host-executor"]
    assert job["needs"] == ["native-changes", "package-inputs"]
    condition = job["if"]
    for key, value in (("github.event_name", repr(event)), ("github.event.action", "''"),
                       ("needs.native-changes.outputs.executor", repr(selected)),
                       ("needs.package-inputs.result", repr("success")),
                       ("inputs.packages_only", str(packages)), ("cancelled()", str(cancelled)),
                       ("failure()", str(failed))):
        condition = condition.replace(key, value)
    condition = condition.replace("!True", "False").replace("!False", "True")
    condition = condition.replace("&&", "and").replace("||", "or")
    assert eval(condition, {"__builtins__": {}}, {}) == expected
    steps = job["steps"]
    test = next(step for step in steps if step.get("name") == "Check the shared contract")
    archive = next(step for step in steps if step.get("name") == "Build the Python-free target archive")
    assert "test --release --locked" in test["run"]
    assert "--target \"$EXECUTOR_TARGET\"" in test["run"]
    assert "--no-run" in test["run"]
    assert steps.index(test) < steps.index(archive)
    assert "--target \"$EXECUTOR_TARGET\"" in archive["run"]


@pytest.mark.parametrize("runner_os,cpus,override", [("Linux", "4", ""), ("macOS", "3", ""), ("Linux", "4", "2")])
def test_executor_archive_receives_the_available_cpus(tmp_path, runner_os, cpus, override):
    steps = rust_workflow()["jobs"]["host-executor"]["steps"]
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
def test_linux_build_environment_uses_runner_cpus_and_incremental_compilation(tmp_path, build_jobs):
    steps = rust_workflow()["jobs"]["focused-pr"]["steps"]
    cache = next(step for step in steps if step.get("name") == "Restore Rust dependency cache")
    enable = next(step for step in steps if step.get("name") == "Record runner resources and enable incremental compilation")
    compile_step = next(step for step in steps if "cargo_with_space.sh" in step.get("run", ""))
    assert steps.index(cache) < steps.index(enable) < steps.index(compile_step)
    assert enable["if"] == cache["if"]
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
    ("proxy/src/host_platform.rs", {"rust": "true", "linux": "true", "macos": "true"}, "available"),
    ("proxy/src/host_boot/lib.rs", {"rust": "true", "linux": "true", "macos": "true"}, "available"),
    ("proxy/component-tests/boot.rs", {"rust": "true"}, "available"),
    ("proxy/src/flow_store/query.rs", {"storage_components_only": "true", "storage_callers": "true"}, "available"),
    ("proxy/component-tests/request-trace/tests.rs", {"storage_components_only": "true", "storage_callers": "false"}, "available"),
    (("proxy/src/trace/lib.rs", "proxy/src/http.rs"), {"rust": "true"}, "available"),
    ("host-executor/src/package.rs", {"rust": "true", "macos": "true", "executor": "true"}, "available"),
    ("proxy/tests/fixtures/host_execution/package.json", {"rust": "true", "executor": "true"}, "available"),
    ("scripts/build_host_executor.py", {"executor": "true"}, "available"),
    ("scripts/build_host_packages.py", {"executor": "true"}, "available"),
    ("scripts/rust_build_identity.rs", dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true"), "available"),
    ("proxy/rust-toolchain.toml", dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true"), "available"),
    ("docs/host-operations.md", {"executor": "true"}, "available"),
    ("cli/src/safeyolo/agent_context/skills/safeyolo/scripts/host-operation.py", {"executor": "true"}, "available"),
    ("tests/test_host_executor_archive.py", {"executor": "true"}, "available"),
    ("LICENSE", {"executor": "true"}, "available"),
    (".cargo/config.toml", dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true"), "available"),
    ("rust-toolchain.toml", dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true"), "available"),
    ("tests/proxy_contracts/test_native_policy_cli.py", {"rust": "true"}, "available"),
    ("tests/proxy_contracts/test_native_human_cli.py", {"operator_tests": "true", "direct": "true", "direct_source": "false"}, "available"),
    ("tests/proxy_contracts/test_first_agent_launch.py", {"rust": "true"}, "available"),
    ("tests/proxy_contracts/test_readiness.py", {"rust": "true"}, "available"),
    ("docs/DEVELOPERS.md", {}, "available"),
    ("site/index.md", {}, "available"),
    (".github/workflows/pages.yml", {}, "available"),
    (".github/workflows/proxy-rust.yml", dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true"), "available"),
    (".github/workflows/guest-test-inputs.yml", dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true"), "available"),
    (".github/workflows/ci.yml", dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true"), "available"),
    ("scripts/rust_cache_command.sh", {"rust": "true", "macos": "true", "executor": "true"}, "available"),
    ("scripts/prune_ci_cargo_cache.py", {"rust": "true", "macos": "true", "executor": "true"}, "available"),
    ("scripts/cargo_cache_source_times.py", {"rust": "true", "macos": "true", "executor": "true"}, "available"),
    ("scripts/cargo_with_space.sh", dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true"), "available"),
    ("tests/test_proxy_rust_coord_fixture.py", {"rust": "true"}, "available"),
    ("tests/test_proxy_rust_ci_events.py", {}, "available"),
    ("tests/test_blackbox_harness.py", {}, "available"),
    ("guest/command/src/main.rs", {"guest": "true"}, "available"),
    (("proxy/src/policy/budgets.rs", "proxy/src/policy/circuit_settings.rs"), {"policy_tests": "true", "circuits_tests": "true", "direct": "true", "direct_source": "true"}, "available"),
    (("proxy/src/policy/budgets.rs", "proxy/coord-timeline/src/monitor.rs"), {"policy_tests": "true", "timeline_tests": "true", "direct": "true", "direct_source": "true"}, "available"),
    (("proxy/src/policy/budgets.rs", "proxy/src/project/reconciliation.rs"), {"policy_tests": "true", "project_tests": "true", "direct": "true", "direct_source": "true"}, "available"),
    (("tests/proxy_contracts/test_connect_budgets.py", "tests/proxy_contracts/test_circuit_reload.py"), {"policy_tests": "true", "circuits_tests": "true", "direct": "true", "direct_source": "false"}, "available"),
    (("proxy/src/policy/budgets.rs", "proxy/src/policy/circuit_settings.rs", "website/index.html"), {"policy_tests": "true", "circuits_tests": "true", "direct": "true", "direct_source": "true"}, "available"),
    ("proxy/src/operator_cli/src/cli_spec.rs", {"operator_tests": "true", "direct": "true", "direct_source": "true"}, "available"),
    ("proxy/component-tests/operator-contract.rs", {"operator_unit_tests": "true", "direct": "true", "direct_source": "false"}, "available"),
    (("proxy/src/policy/budgets.rs", "proxy/src/operator_cli/src/cli_spec.rs"), {"policy_tests": "true", "operator_tests": "true", "direct": "true", "direct_source": "true"}, "available"),
    (("proxy/src/policy/budgets.rs", "proxy/src/policy/circuit_settings.rs", "proxy/Cargo.lock"), dict.fromkeys(("rust", "guest", "macos", "linux", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true"), "available"),
    (("proxy/src/policy/budgets.rs", "proxy/src/policy/circuit_settings.rs", "unknown-input"), dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true"), "available"),
    ("proxy/src/host_platform.rs", {}, "missing"),
    ("proxy/src/host_platform.rs", {}, "failing"),
], ids=["linux-only", "mac-only", "shared-native", "boot-component", "private-boot-tests", "flow-component", "private-trace-tests", "component-with-caller", "shared-executor",
        "executor-shared-fixture", "executor-builder", "shared-package-builder", "shared-build-identity", "executor-compiler", "executor-guide", "executor-agent-helper", "executor-archive-control", "executor-license", "shared-cargo-config", "root-compiler", "native-policy-only", "native-human-only", "first-agent-only", "readiness-only",
        "docs-only", "dispatch-content", "dispatch-workflow",
        "native-profile-workflow", "shared-profile-workflow", "python-profile-workflow", "rust-cache-command", "incremental-cache-pruning", "cargo-source-times",
        "cargo-wrapper-only", "coord-fixture-only", "workflow-controls-only", "blackbox-only", "guest-only",
        "budget-circuit", "budget-timeline", "budget-project", "test-only-budget-circuit", "budget-circuit-website", "operator-source", "operator-private", "budget-operator", "mixed-shared-lock", "mixed-unknown",
        "missing-grep", "failing-grep"])
def test_pr_change_selection_runs_the_matching_platform_checks(tmp_path, path, expected, matcher):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-q")
    (tmp_path / "base").touch()
    git("add", "base")
    git("-c", "user.name=Runner test", "-c", "user.email=runner@example.invalid",
        "commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    paths = (path,) if isinstance(path, str) else path
    for selected_path in paths:
        changed = tmp_path / selected_path
        changed.parent.mkdir(parents=True, exist_ok=True)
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
            # A new symlink path loses the virtualenv's pyvenv.cfg lookup.
            (commands / name).write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n')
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
    steps = jobs["focused-pr"]["steps"]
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
                                     RUNNER_TEMP=str(tmp_path), GITHUB_OUTPUT=str(output), BASH_ENV=os.devnull,
                                     GITHUB_WORKSPACE=str(WORKFLOW.parents[2])))
    if matcher == "available":
        assert result.returncode == 0, result.stderr
        assert not result.stderr
    else:
        assert result.returncode == 2
        assert "changed-path matcher failed" in result.stderr
    actual = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
    assert actual == expected
    if matcher == "available":
        fixture = next(step for step in steps if step.get("name") == "Test current native Coord fixture boundaries")
        build = next(step for step in steps if step.get("id") == "linux_host_inputs")
        boundaries = next(step for step in steps if step.get("name") == "Test workflow, fixture, deletion, and blackbox runner boundaries")
        assert "tests/test_proxy_rust_coord_fixture.py" not in boundaries["run"]
        assert fixture["if"] == build["if"] == "needs.native-changes.outputs.rust == 'true'"
        assert steps.index(build) < steps.index(fixture)
        assert fixture["env"] == {
            "SAFEYOLO_NATIVE_CLI": "${{ github.workspace }}/proxy/target/release/safeyolo",
            "SAFEYOLO_RUST_PROXY": "${{ github.workspace }}/proxy/target/release/safeyolo-proxy",
        }
        assert rust_workflow()["jobs"]["focused-pr"]["env"]["SAFEYOLO_BUILD_REVISION"] == (
            "${{ github.event.pull_request.head.sha || github.event.workflow_run.head_sha || github.sha }}"
        )
    if matcher != "available" or expected.get("guest"):
        return
    installed = next(step for step in steps if step.get("id") == "installed_test_inputs")
    for name in (
        "Install the pinned Rust toolchain", "Restore Rust dependency cache", "Install Linux guest build tools",
        "Build the native guest command artifact", "Build Linux production inputs",
        "Install uv",
        "Install the native CLI test environment", "Install preview test system dependency",
        "Install patched runtime build dependencies", "Prepare the complete patched gVisor runtime",
        "Install the pinned Codex execpolicy test consumer", installed["name"],
    ):
        prerequisite = next(step for step in steps if step.get("name") == name)
        assert steps.index(prerequisite) <= steps.index(installed)
        condition = prerequisite.get("if", "true")
        for key in ("rust", "guest"):
            condition = condition.replace(f"needs.native-changes.outputs.{key}", shlex.quote(actual.get(key, "")))
        # A first run has no restored runtime, so it needs the cold-build tools.
        condition = condition.replace("steps.runsc_cache.outputs.cache-hit", "''")
        # These string comparisons and disjunctions share Actions' truth table.
        admission = subprocess.run(["bash", "-e", "-c", f"[[ {condition} ]]"],
                                   capture_output=True, text=True, env=dict(os.environ, BASH_ENV=os.devnull))
        selected = expected.get("rust") == "true" or "if" not in prerequisite
        assert admission.returncode == (0 if selected else 1), (name, condition, admission.stderr)


def test_pr_change_selection_keeps_both_paths_of_a_renamed_executor_input(tmp_path):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-q")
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
    step = next(step for step in rust_workflow()["jobs"]["native-changes"]["steps"]
                if step.get("id") == "changes")
    output = tmp_path / "outputs"
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path,
                            capture_output=True, text=True,
                            env=dict(os.environ, BASE=base, RUNNER_TEMP=str(tmp_path),
                                     GITHUB_OUTPUT=str(output), BASH_ENV=os.devnull))
    assert result.returncode == 0, result.stderr
    assert dict(line.split("=", 1) for line in output.read_text().splitlines()) == {
        "executor": "true", "rust": "true", "macos": "true",
    }


@pytest.mark.parametrize("event,timeout_minutes", [
    ("push", 15), ("pull_request", 15), ("workflow_run", 10), ("workflow_dispatch", 10),
])
def test_general_python_workflow_uses_quick_pr_and_full_overnight_selections(event, timeout_minutes):
    workflow = yaml.safe_load(WORKFLOW.with_name("ci.yml").read_text())
    for job_name, quick_name, all_name, matrix_key in (
        ("test-addons", "Quick runner and workflow checks", "All retained Python tests overnight", "python-version"),
        ("test-cli", "Quick CLI checks", "All retained CLI tests overnight", "os"),
    ):
        job = workflow["jobs"][job_name]
        steps = {step.get("name"): step for step in job["steps"]}
        output = "addons" if job_name == "test-addons" else "cli"
        selected = f"needs.ci-changes.outputs.{output} == 'true' && "
        assert steps[all_name]["if"] == selected + "(github.event_name == 'workflow_run' || github.event_name == 'workflow_dispatch')"
        assert steps[quick_name]["if"] == selected + "(github.event_name != 'workflow_run' && github.event_name != 'workflow_dispatch')"
        assert "workflow_run" in job["strategy"]["matrix"][matrix_key]
        assert "install.sh" not in steps[quick_name]["run"]

    cli_steps = workflow["jobs"]["test-cli"]["steps"]
    packages = next(step for step in cli_steps if step.get("name") == "Install CLI test system dependencies")
    for runner_os, selected in (("Linux", "true"), ("Linux", "false"), ("macOS", "true")):
        condition = packages["if"].replace("needs.ci-changes.outputs.cli", repr(selected))
        condition = condition.replace("runner.os", repr(runner_os)).replace("github.event_name", repr(event))
        condition = condition.replace("&&", " and ").replace("||", " or ")
        expected = selected == "true" and runner_os == "Linux" and event in {"workflow_run", "workflow_dispatch"}
        assert eval(condition, {"__builtins__": {}}, {}) is expected

    timeout = str(workflow["jobs"]["test-addons"]["timeout-minutes"])
    timeout = timeout.removeprefix("${{").removesuffix("}}")
    timeout = timeout.replace("github.event_name", repr(event))
    # These comparisons and nonzero numeric choices share Actions' truth table.
    timeout = timeout.replace("&&", " and ").replace("||", " or ")
    assert eval(timeout, {"__builtins__": {}}, {}) == timeout_minutes


@pytest.mark.parametrize("packages_status,workflows_status", [(0, 0), (23, 0), (0, 37), (23, 37)])
def test_parallel_quick_checks_wait_for_both_groups_and_preserve_failures(tmp_path, packages_status, workflows_status):
    workflow = yaml.safe_load(WORKFLOW.with_name("ci.yml").read_text())
    step = next(step for step in workflow["jobs"]["test-addons"]["steps"]
                if step.get("name") == "Quick runner and workflow checks")
    commands = tmp_path / "bin"
    commands.mkdir()
    uv = commands / "uv"
    uv.write_text(f"#!{sys.executable}\n" + '''import json, os, sys, time
from pathlib import Path
root = Path(os.environ["RUNNER_TEMP"])
group = "packages" if "tests/test_host_packages.py" in sys.argv else "workflows"
other = "workflows" if group == "packages" else "packages"
(root / (group + ".json")).write_text(json.dumps(sys.argv[1:]))
deadline = time.monotonic() + 5
while not (root / (other + ".json")).is_file():
    if time.monotonic() > deadline:
        raise SystemExit("The two groups did not run concurrently")
    time.sleep(0.01)
(root / (group + ".finished")).touch()
sys.exit(int(os.environ[group.upper() + "_STATUS"]))
''')
    uv.chmod(0o755)
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", "-c", step["run"]],
        env=dict(os.environ, BASH_ENV=os.devnull, PATH=str(commands) + os.pathsep + os.environ["PATH"],
                 RUNNER_TEMP=str(tmp_path), PACKAGE_TESTS="true", PACKAGES_STATUS=str(packages_status),
                 WORKFLOWS_STATUS=str(workflows_status)),
        text=True, capture_output=True, timeout=10,
    )
    assert result.returncode == (packages_status or workflows_status), result.stderr
    selections = []
    for group in ("packages", "workflows"):
        assert (tmp_path / f"{group}.finished").is_file()
        arguments = json.loads((tmp_path / f"{group}.json").read_text())
        assert arguments[arguments.index("--basetemp") + 1] == str(tmp_path / f"quick-{group}")
        assert "--durations=20" in arguments
        selections.extend(argument for argument in arguments if argument.endswith(".py"))
    assert len(selections) == len(set(selections))
    assert {"tests/test_host_packages.py", "tests/test_public_installer.py",
            "tests/test_blackbox_harness.py",
            "tests/test_native_runtime_dependency.py"} <= set(selections)


@pytest.mark.parametrize("selection,exit_code", [("false", 0), ("", 1), ("unknown", 1)])
def test_quick_workflows_skip_only_unaffected_package_fixtures(tmp_path, selection, exit_code):
    steps = yaml.safe_load(WORKFLOW.with_name("ci.yml").read_text())["jobs"]["test-addons"]["steps"]
    quick = next(step for step in steps if step.get("name") == "Quick runner and workflow checks")
    early = next(step for step in steps if step.get("name") == "Quick affected receipt and workflow checks")
    assert steps.index(early) < steps.index(quick)
    for path in ("tests/test_ci_input_reuse.py", "tests/test_ci_selection.py", "tests/test_proxy_rust_ci_events.py"):
        assert path in early["run"] and path not in quick["run"]
    commands = tmp_path / "bin"
    commands.mkdir()
    uv = commands / "uv"
    uv.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$RUNNER_TEMP/calls"\n')
    uv.chmod(0o755)
    result = subprocess.run(["bash", "-e", "-c", quick["run"]], capture_output=True, text=True,
                            env=dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}",
                                     BASH_ENV=os.devnull, RUNNER_TEMP=str(tmp_path), PACKAGE_TESTS=selection))
    assert result.returncode == exit_code, result.stderr
    if exit_code:
        assert not (tmp_path / "calls").exists()
    else:
        calls = (tmp_path / "calls").read_text().splitlines()
        assert len(calls) == 1 and "test_host_packages.py" not in calls[0]
        assert "test_public_installer.py" not in calls[0]
        assert "test_blackbox_harness.py" in calls[0]


def test_current_ledger_check_precedes_native_preparation_and_runs_once():
    native = rust_workflow()["jobs"]
    general = yaml.safe_load(WORKFLOW.with_name("ci.yml").read_text())["jobs"]
    for selector in (native["native-changes"], general["ci-changes"]):
        assert "uv sync" not in "\n".join(step.get("run", "") for step in selector["steps"])
        setup = next(step for step in selector["steps"] if step.get("id") == "workflow_uv")
        reader = next(step for step in selector["steps"] if step.get("id") == "workflow_reader")
        assert setup["if"] == "steps.comparison_inputs.outputs.yaml == 'true'"
        assert reader["if"] == "steps.comparison_inputs.outputs.yaml == 'true' && steps.workflow_uv.outcome == 'success'"
        assert setup["continue-on-error"] is reader["continue-on-error"] is True
        assert setup["with"]["prune-cache"] is True
        assert "--require-hashes" in reader["run"] and "--no-deps" in reader["run"]
        assert "uv export --frozen" in reader["run"] and 'package["name"] == "pyyaml"' in reader["run"]
    steps = native["focused-pr"]["steps"]
    check = next(step for step in steps if step.get("name") == "Check current cutover evidence paths before native preparation")
    python = next(step for step in steps if step.get("name") == "Install the native CLI test environment")
    cleanup = next(step for step in steps if step.get("name") == "Free unused Android SDK space for native checks")
    assert steps.index(python) < steps.index(check) < steps.index(cleanup)
    for job in (native["focused-pr"], general["test-addons"]):
        assert sum(step.get("run", "").count("tests/test_proxy_cutover_deletion_map.py") for step in job["steps"]) == 1
    addons = general["test-addons"]["steps"]
    early = next(step for step in addons if step.get("name") == "Quick affected receipt and workflow checks")
    assert "tests/test_proxy_cutover_deletion_map.py" in early["run"]


@pytest.mark.parametrize("runner_os,failure", [
    ("Linux", None), ("Linux", "build"), ("Linux", "save"),
    ("macOS", None), ("macOS", "build"), ("macOS", "helper"), ("macOS", "save"),
])
def test_debug_runtimes_require_manual_selection_and_preserve_recipe_failures(tmp_path, runner_os, failure):
    workflow = rust_workflow()
    events = workflow.get("on", workflow.get(True))
    assert events["workflow_dispatch"]["inputs"]["debug_runtimes"]["default"] is False
    full = workflow["jobs"]["contracts"]
    build = next(step for step in full["steps"] if step.get("name") == "Build explicitly selected diagnostic runtimes")
    upload = next(step for step in full["steps"] if step.get("name") == "Retain explicitly selected diagnostic runtimes")
    assert build["if"] == upload["if"] == "github.event_name == 'workflow_dispatch' && inputs.debug_runtimes"
    assert upload["with"]["if-no-files-found"] == "error"
    for job in ("focused-pr", "macos-pr"):
        assert not any("save-debug" in step.get("run", "") for step in workflow["jobs"][job]["steps"])
    commands = tmp_path / "bin"
    scripts = tmp_path / "scripts"
    commands.mkdir()
    scripts.mkdir()
    for path, action in ((scripts / "cargo_with_space.sh", "build"), (commands / "make", "helper"),
                         (commands / "uv", "save")):
        path.write_text(f'#!/bin/sh\nprintf "%s\\n" "{action} $*" >> "$RUNNER_TEMP/calls"\n'
                        f'[ "$FAILURE" != {action} ] || exit 23\n')
        path.chmod(0o755)
    result = subprocess.run(["bash", "-e", "-c", build["run"]], cwd=tmp_path, capture_output=True, text=True,
                            env=dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}", BASH_ENV=os.devnull,
                                     RUNNER_TEMP=str(tmp_path), RUNNER_OS=runner_os, FAILURE=failure or ""))
    assert result.returncode == (23 if failure else 0), result.stderr
    calls = (tmp_path / "calls").read_text().splitlines()
    actions = [line.split()[0] for line in calls]
    expected = ["build", *(["helper"] if runner_os == "macOS" else []), "save"]
    if failure:
        expected = expected[:expected.index(failure) + 1]
    assert actions == expected
    if not failure:
        assert "--bin safeyolo-proxy" in calls[0]
        assert f"save-debug --output {tmp_path}/host-debug" in calls[-1]


@pytest.mark.parametrize("failure", ["none", "mirror", "update", "install", "target"])
def test_windows_compiler_preparation_preserves_failure_before_contracts(tmp_path, failure):
    job = rust_workflow()["jobs"]["host-executor"]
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
    workflow = yaml.safe_load(WORKFLOW.with_name("ci.yml").read_text())
    step = next(step for step in workflow["jobs"]["test-cli"]["steps"]
                if step.get("name") == "Install CLI test system dependencies")
    commands = tmp_path / "bin"
    commands.mkdir()
    sudo = commands / "sudo"
    sudo.write_text(
        '#!/bin/bash\nprintf "%s\\n" "$*" >> "$APT_CALLS"\n'
        'if [[ "$2" == "$FAILURE" ]]; then echo "original apt error" >&2; exit 100; fi\n'
    )
    diagnostic = commands / "python3"
    diagnostic.write_text(
        '#!/bin/bash\necho diagnostic >> "$APT_CALLS"\n'
        'printf "diagnostic: %s\\n" "$*"\nexit "$DIAGNOSTIC_STATUS"\n'
    )
    sudo.chmod(0o755)
    diagnostic.chmod(0o755)
    calls = tmp_path / "apt-calls"
    # Actions' implicit Linux shell is bash -e, without implicit pipefail.
    result = subprocess.run(
        ["bash", "-e", "-c", step["run"] + '\nprintf "following step reached\\n"'],
        cwd=tmp_path, capture_output=True, text=True,
        env=dict(os.environ, BASH_ENV=os.devnull, PATH=f"{commands}:{os.environ['PATH']}",
                 APT_CALLS=str(calls), FAILURE=failure, DIAGNOSTIC_STATUS=str(diagnostic_status)),
        timeout=10,
    )
    expected_calls = ["apt-get update -qq"]
    if failure != "update":
        expected_calls.append("apt-get install -y -qq --no-install-recommends libegl1 socat tmux")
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
    step = next(step for step in rust_workflow()["jobs"]["host-executor"]["steps"]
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


@pytest.mark.parametrize("job_name,step_name", [
    ("policy-control", "Build only the production proxy"),
    ("coord-client", "Build Coord and its affected host API callers"),
    ("coord-client", "Build the changed guest Coord without a guest command"),
    ("consumer-contracts", "Build only the missing guest Coord"),
])
@pytest.mark.parametrize("build_status", [0, 31])
def test_focused_cargo_summaries_keep_actual_targets_bounds_and_build_failures(tmp_path, job_name, step_name, build_status):
    step = next(step for step in rust_workflow()["jobs"][job_name]["steps"] if step.get("name") == step_name)
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    guest = "guest Coord" in step_name
    name = "build_guest_command.sh" if guest else "cargo_with_space.sh"
    build = scripts / name
    build.write_text(f"#!{sys.executable}\n" + '''import json, os, sys
with open(os.environ["CALLS"], "w") as calls:
    json.dump(sys.argv[1:], calls)
for index in range(70):
    print(json.dumps({"reason":"compiler-artifact", "package_id":"path+file:///fixture",
                      "target":{"kind":["bin"], "name":f"fixture-{index}"}, "fresh":index % 2 == 0}))
print(json.dumps({"reason":"build-finished", "success":True}))
if os.environ["GUEST"] == "true":
    print("guest/command/target/release/safeyolo-coord")
raise SystemExit(int(os.environ["BUILD_STATUS"]))
''')
    build.chmod(0o755)
    calls = tmp_path / "calls.json"
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path,
                            capture_output=True, text=True,
                            env=dict(os.environ, RUNNER_TEMP=str(tmp_path), CALLS=str(calls),
                                     GUEST=str(guest).lower(), BUILD_STATUS=str(build_status), BASH_ENV=os.devnull))
    assert result.returncode == build_status, result.stderr
    arguments = json.loads(calls.read_text())
    assert ("--coord-only" in arguments) == guest
    if build_status:
        assert not result.stdout
    else:
        summary = json.loads(result.stdout)
        assert summary["total"] == 70
        assert len(summary["targets"]) == 64
        assert summary["targets"][:2] == [
            {"kind":["bin"], "name":"fixture-0", "fresh":True},
            {"kind":["bin"], "name":"fixture-1", "fresh":False},
        ]


@pytest.mark.parametrize("job_name,circuits", [("consumer-contracts", "true"), ("consumer-contracts", "false"), ("coord-client", "false")])
@pytest.mark.parametrize("failure", [0, 19])
def test_mixed_budget_step_shares_host_inputs_and_preserves_failure(tmp_path, job_name, circuits, failure):
    job = rust_workflow()["jobs"][job_name]
    name = ("Test affected budget contracts on the Coord host inputs" if job_name == "coord-client"
            else "Test affected budget contracts on the same host inputs")
    step = next(s for s in job["steps"] if s.get("name") == name)
    if job_name == "coord-client":
        producer = next(s for s in job["steps"] if s.get("name") == "Build Coord and its affected host API callers")
        guest = next(s for s in job["steps"] if s.get("name") == "Build the changed guest Coord without a guest command")
        assert job["steps"].index(producer) < job["steps"].index(step) < job["steps"].index(guest)
        assert step["if"] == "runner.os == 'Linux' && needs.native-changes.outputs.policy_tests == 'true'"
        assert step["env"]["SAFEYOLO_RUST_PROXY"].endswith("/proxy/target/release/safeyolo-proxy")
        assert "--bin safeyolo-proxy" in producer["run"]
        assert "build" not in step["run"]
    commands = tmp_path / "bin"
    commands.mkdir()
    uv = commands / "uv"
    uv.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$CALLS"\nexit "$FAILURE"\n')
    uv.chmod(0o755)
    calls = tmp_path / "calls"
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path,
                            env=dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}",
                                CIRCUITS=circuits, FAILURE=str(failure), CALLS=str(calls), RUNNER_TEMP=str(tmp_path),
                                BASH_ENV=os.devnull),
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == failure
    arguments = calls.read_text().splitlines()
    for test in ("agent_api_budgets", "connect_budgets", "operator_budgets", "agent_api_status"):
        assert arguments.count(f"tests/proxy_contracts/test_{test}.py") == 1
    assert arguments.count("tests/proxy_contracts/test_operator_circuits.py") == (circuits != "true")


@pytest.mark.parametrize("selected,failure", [(False, 0), (True, 0), (True, 19)])
def test_direct_component_step_never_defaults_to_the_whole_workspace(tmp_path, selected, failure):
    step = next(s for s in rust_workflow()["jobs"]["consumer-contracts"]["steps"]
                if s.get("name") == "Test changed circuit and timeline components")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    cargo = scripts / "cargo_with_space.sh"
    cargo.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$CALLS"\nexit "$FAILURE"\n')
    cargo.chmod(0o755)
    calls = tmp_path / "calls"
    environment = dict(os.environ, CALLS=str(calls), FAILURE=str(failure), CIRCUITS="false",
                       CIRCUIT_UNIT_TESTS="false", TIMELINE="false", PROJECT="false", REPORT_TESTS="false",
                       OPERATOR="true" if selected else "false", OPERATOR_UNIT_TESTS="false")
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path, env=environment,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == failure
    assert calls.exists() == selected
    if selected:
        assert calls.read_text().splitlines() == [
            "test", "--release", "--locked", "--manifest-path", "proxy/Cargo.toml", "-p", "safeyolo-operator-cli", "--lib",
        ]
