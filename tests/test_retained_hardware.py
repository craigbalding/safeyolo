"""Exercise the reused hardware ownership boundary with retained input callers."""

from __future__ import annotations

import copy
import errno
import fcntl
import hashlib
import json
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import time
from argparse import Namespace
from pathlib import Path

import pytest

from tests.blackbox.execution_receipt import phase_functions
from tests.blackbox.hardware import publish_results as hardware
from tests.blackbox.hardware import vz_watchdog as watchdog
from tests.blackbox.harness import macos_process_argv as macos
from tests.blackbox.selections import PROCEDURES, PYTEST_PHASES, SECTION_DRIVERS

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def hardware_reports(tmp_path):
    return make_hardware_reports(tmp_path, "kvm")


def make_hardware_reports(tmp_path, lane):
    platform = "darwin-arm64" if lane == "vz" else "linux-amd64"
    reports = tmp_path / "reports"
    (reports / "guest").mkdir(parents=True)
    files = dict.fromkeys(("bin/safeyolo", "bin/safeyolo-proxy", "bin/safeyolo-coord", "assets/guest/safeyolo-guest", "assets/guest/safeyolo-coord"), "a" * 64)
    descriptor = {"digest": "sha256:" + "b" * 64, "size": 10}
    selection = {"platform": platform, "controller_revision": "d" * 40, "selected_at": "2026-10-17T08:00:00+00:00",
                 "host": {"source_revision": "c" * 40, "executables_sha256": files},
                 "guest": {**dict.fromkeys(("index", "child", "archive"), descriptor), "source_revision": "e" * 40}}
    run = {"lane": lane, "started_at": "2026-10-17T09:00:00+00:00", "finished_at": "2026-10-17T10:00:00+00:00", "exit": 0,
           "controller_revision": "d" * 40, "controller_dirty": False,
           "host_system": "Darwin" if lane == "vz" else "Linux",
           "host_architecture": "arm64" if lane == "vz" else "x86_64"}
    installed = {"host_source_revision": "c" * 40, "profile": "production", "platform": platform,
                 "guest": dict.fromkeys(("index", "manifest", "archive"), descriptor), "installed_files_sha256": copy.deepcopy(files)}
    sections = {"lane": lane, "source_revision": "c" * 40, "run_id": "selected-run", "preparation": {"exit": 0},
                "sections": [{"section": name, "exit": 0, "result": "passed", "cleanup": "stopped"}
                             for name in hardware.SECTIONS[lane]]}
    data = {"selection.json": selection, "retained-run.json": run, "installed-inputs.json": installed,
            "guest/installed-sections.json": sections}
    for section in hardware.SECTIONS[lane]:
        (reports / "guest" / section).mkdir()
        if section == "continuity":
            data[f"guest/{section}/installed-continuity.json"] = {"cleanup": "stopped", "cleanup_failures": []}
        context = {"platform": lane, "agent": "bbtest", "pid": 123, "start_token": "birth"}
        if section in {"isolation", "ingress", "workloads", "access", "lifecycle"}:
            data[f"guest/{section}/platform.json"] = context
        for phase in SECTION_DRIVERS[section]:
            if phase in PYTEST_PHASES:
                nodes = phase_functions(phase)
                identity = PYTEST_PHASES[phase][0]
                report = {"phase": phase, "lane": lane, "identity": identity,
                          "run_id": "selected-run", "guest": context, "uid": 0 if identity == "guest-root" else 1000,
                          "finished": True, "exit": 0, "collected": nodes.copy(), "selected": nodes.copy(),
                          "tests": {node: dict.fromkeys(("setup", "call", "teardown"), "passed") for node in nodes}}
                if phase in {"guest-agent", "guest-root"}:
                    data[f"guest/{section}/containment-{phase}.json"] = {
                        "phase": phase, "run_id": "selected-run", "guest": context, "status": "passed"}
                name = f"pytest-{phase}.json"
            else:
                report = {"section": phase, "lane": lane, "run_id": "selected-run", "guest": context, "finished": True,
                          "checkpoints": list(PROCEDURES[phase][1]),
                          "identities": {"product": installed,
                                         "controller": {"controller_revision": "d" * 40, "controller_dirty": False},
                                         "guest_selection": selection["guest"]}}
                if section == "access":
                    report["observations"] = {"desktop-sharing": {"fixture": True}}
                name = "procedure.json"
            data[f"guest/{section}/{name}"] = report

    def save():
        for name, value in data.items():
            (reports / name).write_text(json.dumps(value))

    save()
    return reports, copy.deepcopy(selection), data, save


@pytest.mark.parametrize("lane", ["kvm", "vz"])
def test_hardware_collection_transfers_exact_publisher_inputs(tmp_path, lane):
    source, selection, data, _ = make_hardware_reports(tmp_path, lane)
    publisher = ROOT / "tests/blackbox/hardware/publish_results.py"
    paths = subprocess.check_output(
        [sys.executable, str(publisher), "report-paths", "--lane", lane], text=True,
    ).splitlines()
    assert sorted(paths) == sorted(data)
    collected = tmp_path / "collected"
    for name in paths:
        target = collected / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((source / name).read_bytes())
    assert hardware.installed_result(collected, lane, selection, "d" * 40)["complete"]
    (collected / "guest/mounts/procedure.json").unlink()
    result = hardware.installed_result(collected, lane, selection, "d" * 40)
    assert not result["complete"]
    assert not result["execution"]["mounts"]["complete"]


@pytest.mark.parametrize("lane", ["kvm", "vz"])
@pytest.mark.parametrize("defect", [None, "controller", "dirty", "helper", "guest", "missing", "failed"])
def test_reused_selection_keeps_the_executing_controller_bound(tmp_path, lane, defect):
    reports, selection, data, save = make_hardware_reports(tmp_path, lane)
    # Acquisition used another trusted controller; the admitted attempt is d.
    selection["controller_revision"] = "b" * 40
    data["selection.json"] = selection
    if defect == "controller":
        data["retained-run.json"]["controller_revision"] = "b" * 40
    elif defect == "dirty":
        data["retained-run.json"]["controller_dirty"] = True
    elif defect == "helper":
        data["installed-inputs.json"]["installed_files_sha256"]["assets/guest/safeyolo-guest"] = "f" * 64
    elif defect == "guest":
        data["installed-inputs.json"]["guest"]["archive"] = {"digest": "sha256:" + "f" * 64, "size": 10}
    elif defect == "missing":
        del data["guest/mounts/procedure.json"]
        (reports / "guest/mounts/procedure.json").unlink()
    elif defect == "failed":
        data["retained-run.json"]["exit"] = 2
        data["guest/installed-sections.json"]["sections"][0].update(exit=2, result="preparation_failure")
    save()
    frozen = (reports / "selection.json").read_bytes()
    if defect in {"controller", "dirty", "helper", "guest"}:
        with pytest.raises(ValueError):
            hardware.installed_result(reports, lane, selection, "d" * 40)
    else:
        result = hardware.installed_result(reports, lane, selection, "d" * 40)
        assert result["complete"] == (defect is None)
        assert result["controller_revision"] == "d" * 40
        assert result["product_revision"] == "c" * 40
        if defect == "missing":
            assert not result["execution"]["mounts"]["complete"]
    assert (reports / "selection.json").read_bytes() == frozen
    assert selection["controller_revision"] == "b" * 40


@pytest.mark.parametrize("revision", [None, "", "moving-branch", "d" * 39])
def test_hardware_result_requires_a_pinned_attempt_controller(hardware_reports, revision):
    reports, selection, _data, _save = hardware_reports
    with pytest.raises(ValueError, match="pinned controller"):
        hardware.installed_result(reports, "kvm", selection, revision)


def test_finish_preserves_reused_selection_and_failed_execution(hardware_reports, tmp_path, monkeypatch):
    reports, selection, data, save = hardware_reports
    selection.update(controller_revision="b" * 40, default_branch_head="c" * 40, host_build_age_seconds=10)
    data["selection.json"] = selection
    data["retained-run.json"]["exit"] = 2
    data["guest/installed-sections.json"]["sections"][0].update(exit=2, result="preparation_failure")
    del data["guest/mounts/procedure.json"]
    (reports / "guest/mounts/procedure.json").unlink()
    save()
    directory = tmp_path / "attempt"
    (directory / "inputs").mkdir(parents=True)
    frozen = (reports / "selection.json").read_bytes()
    (directory / "inputs/selection.json").write_bytes(frozen)
    hardware.save(directory, {"run_id": "a" * 32, "lane": "kvm", "trigger": "on-demand",
                              "controller_revision": "d" * 40, "started_at": "2026-10-17T09:00:00+00:00",
                              "finished_at": None, "result": None, "inputs": None, "publication": None})
    captured = []

    class Publisher:
        def comment(self, body, _comment_id):
            captured.append(body)
            return {"id": 1}

    monkeypatch.setattr(hardware, "GitHubResults", Publisher)
    assert hardware.finish(directory, 2, "verified", "run", reports) == 2
    retained = hardware.read_json(directory / "attempt.json")
    assert retained["exit"] == 2 and retained["cleanup"] == "verified"
    assert retained["controller_revision"] == retained["result"]["controller_revision"] == "d" * 40
    assert retained["inputs"]["controller_revision"] == "b" * 40
    assert not retained["result"]["complete"]
    assert not retained["result"]["execution"]["mounts"]["complete"]
    assert retained["result"]["sections"][0]["result"] == "preparation_failure"
    assert (directory / "inputs/selection.json").read_bytes() == frozen
    assert captured and json.loads(captured[0].split("```json\n", 1)[1].split("\n```", 1)[0]) == {
        key: retained[key] for key in ("run_id", "lane", "trigger", "controller_revision", "started_at",
                                     "finished_at", "exit", "cleanup", "stage", "inputs", "result")}


@pytest.mark.parametrize("defect", [None, "partial", "cleanup", "failed", "source", "selection", "helper", "private"])
def test_public_projection_preserves_failures_and_artifact_attribution(hardware_reports, defect):
    reports, selection, data, save = hardware_reports
    if defect == "partial":
        data["guest/installed-sections.json"]["sections"].pop()
    elif defect in {"cleanup", "failed"}:
        row = data["guest/installed-sections.json"]["sections"][0]
        row.update(exit=2, result="cleanup_failure" if defect == "cleanup" else "preparation_failure",
                   cleanup="failed" if defect == "cleanup" else "stopped")
    elif defect == "source":
        data["installed-inputs.json"]["host_source_revision"] = "d" * 40
    elif defect == "selection":
        data["selection.json"]["host"]["source_revision"] = "d" * 40
    elif defect == "helper":
        data["installed-inputs.json"]["installed_files_sha256"]["assets/guest/safeyolo-guest"] = "e" * 64
    elif defect == "private":
        data["installed-inputs.json"]["installed_files_sha256"]["private-marker"] = "e" * 64
        data["guest/installed-sections.json"]["sections"][0]["private"] = "private-marker"
    save()
    if defect in {"source", "selection", "helper"}:
        with pytest.raises(ValueError):
            hardware.installed_result(reports, "kvm", selection, "d" * 40)
    else:
        result = hardware.installed_result(reports, "kvm", selection, "d" * 40)
        assert result["complete"] == (defect in {None, "private"})
        assert "private-marker" not in json.dumps(result)
        assert result["product_revision"] == "c" * 40
        assert result["controller_revision"] == "d" * 40
        assert result["guest_revision"] == "e" * 40


@pytest.mark.parametrize("defect", ["missing-report", "parameter-case", "skip", "root-uid", "partial-procedure", "wrong-run", "wrong-guest", "wrong-backend", "setup", "teardown"])
def test_hardware_cannot_publish_complete_from_section_exit_alone(hardware_reports, defect):
    reports, selection, data, save = hardware_reports
    name = "guest/isolation/pytest-guest-root.json"
    report = data[name]
    node = report["collected"][0]
    if defect == "missing-report":
        del data[name]
        (reports / name).unlink()
    elif defect == "parameter-case":
        # Collection retained this exact parameter; its outcome is missing.
        report["collected"].append(node + "[missing-case]")
        report["selected"].append(node + "[missing-case]")
    elif defect == "skip":
        report["tests"][node]["call"] = "skipped"
    elif defect == "root-uid":
        report["uid"] = 1000
    elif defect == "partial-procedure":
        data["guest/workloads/procedure.json"]["checkpoints"].remove("sse")
    elif defect == "wrong-guest":
        report["guest"] = {**report["guest"], "start_token": "another-lifetime"}
    elif defect == "wrong-backend":
        data["guest/isolation/platform.json"]["platform"] = "systrap"
    elif defect == "wrong-run":
        report["run_id"] = "different"
    else:
        report["tests"][node][defect] = "failed"
    save()
    result = hardware.installed_result(reports, "kvm", selection, "d" * 40)
    assert not result["complete"]
    assert any(not section["complete"] for section in result["execution"].values())


@pytest.mark.parametrize("kind", ["symlink", "fifo", "oversized"])
def test_untrusted_report_reader_does_not_follow_or_block(tmp_path, kind):
    path = tmp_path / "report"
    if kind == "symlink":
        (tmp_path / "actual").write_text("{}")
        path.symlink_to(tmp_path / "actual")
    elif kind == "fifo":
        os.mkfifo(path)
    else:
        with path.open("wb") as output:
            output.truncate(hardware.MAX_REPORT_BYTES + 1)
    with pytest.raises((OSError, ValueError)):
        hardware.read_json(path)


def test_uncertain_initial_publication_is_not_replayed(tmp_path):
    class LostReply:
        calls = 0

        def comment(self, *_args):
            self.calls += 1
            raise OSError("controlled lost reply")

    attempt = dict.fromkeys(("controller_revision", "started_at", "finished_at", "exit", "cleanup", "stage", "inputs", "result"))
    attempt.update(run_id="a" * 32, lane="kvm", trigger="overnight", publication=None)
    client = LostReply()
    with pytest.raises(OSError):
        hardware.publish(tmp_path, attempt, client)
    assert json.loads((tmp_path / "attempt.json").read_bytes())["publication_uncertain"]
    with pytest.raises(ValueError, match="uncertain"):
        hardware.publish(tmp_path, attempt, client)
    assert client.calls == 1


@pytest.mark.parametrize("lane", ["kvm", "vz"])
def test_hardware_entry_filters_credentials_and_uses_retained_inputs(tmp_path, lane):
    checkout = tmp_path / "controller"
    (checkout / "tests/blackbox").mkdir(parents=True)
    (checkout / ".gitignore").write_text("/.venv\n")
    (checkout / ".venv").symlink_to(sys.prefix, target_is_directory=True)
    consumer = checkout / "tests/blackbox/retained_inputs.py"
    consumer.write_text('''import json, os, pathlib, subprocess, sys, tempfile
assert 'GH_TOKEN' not in os.environ and 'GITHUB_TOKEN' not in os.environ
assert os.environ['SSL_CERT_FILE'] == 'public-ca-marker'
assert os.environ['SAFEYOLO_MOUNT_HOLDER_PROBE'] == '/owned/mount holder'
assert os.environ['SAFEYOLO_JOB_OBSERVER_PROBE'] == '/owned/job observer'
assert os.environ['BASH_ENV'] == '/dev/null'
temporary = pathlib.Path(subprocess.check_output(['bash', '-c', 'mktemp -d'], text=True).strip())
assert temporary.parent == pathlib.Path(os.environ['TMPDIR']) == pathlib.Path(tempfile.gettempdir())
temporary.rmdir()
assert '--guest-archive' in sys.argv and '--selection' in sys.argv
pathlib.Path(sys.argv[sys.argv.index('--artifacts')+1]).write_text(json.dumps(sys.argv[1:]))
''')
    subprocess.run(["git", "init", "-q", str(checkout)], check=True)
    subprocess.run(["git", "-C", str(checkout), "add", "."], check=True)
    subprocess.run(["git", "-C", str(checkout), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "controller"], check=True)
    revision = subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip()
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    (inputs / "selection.json").write_bytes(b'{"frozen":"bytes"}')
    digest = hashlib.sha256((inputs / "selection.json").read_bytes()).hexdigest()
    command = ["bash", str(ROOT / "tests/blackbox/hardware/run-hardware-lane.sh"), str(checkout), revision,
               lane, str(inputs), digest, str(tmp_path / "handoff.json")]
    temporary = tmp_path / "private temporary directory"
    temporary.mkdir(mode=0o700)
    environment = dict(os.environ, TMPDIR=str(temporary), GH_TOKEN="private-test-marker", GITHUB_TOKEN="private-test-marker",
                       SSL_CERT_FILE="public-ca-marker", SAFEYOLO_MOUNT_HOLDER_PROBE="/owned/mount holder",
                       SAFEYOLO_JOB_OBSERVER_PROBE="/owned/job observer")
    run = subprocess.run(command, env=environment, capture_output=True, text=True, check=False)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "private-test-marker" not in run.stdout + run.stderr + (tmp_path / "handoff.json").read_text()
    # A transferred selection with changed bytes cannot reach the consumer.
    (inputs / "selection.json").write_bytes(b"changed")
    (tmp_path / "handoff.json").unlink()
    assert subprocess.run(command, env=environment, capture_output=True, check=False).returncode != 0
    assert not (tmp_path / "handoff.json").exists()


@pytest.mark.parametrize("system,architecture,model,support,ssh_host,source,expected_exit", [
    ("Darwin", "arm64", "Mac16,11", "1", "bristol", "pinned", 0),
    ("Darwin", "arm64", "Mac16,11", "0", "bristol", "pinned", 1),
    ("Darwin", "arm64", "Mac16,11", "unavailable", "bristol", "pinned", 1),
    ("Linux", "arm64", "Mac16,11", "1", "bristol", "pinned", 1),
    ("Darwin", "x86_64", "Mac16,11", "1", "bristol", "pinned", 1),
    ("Darwin", "arm64", "VirtualMac2,1", "1", "bristol", "pinned", 1),
    ("Darwin", "arm64", "Mac16,11", "1", "another-host", "pinned", 1),
    ("Darwin", "arm64", "Mac16,11", "1", "bristol", "wrong-revision", 1),
    ("Darwin", "arm64", "Mac16,11", "1", "bristol", "dirty", 1),
])
def test_vz_preflight_checks_the_pinned_physical_ssh_target(tmp_path, system, architecture, model, support, ssh_host, source, expected_exit):
    remote = tmp_path / "staged controller $literal"
    remote.mkdir()
    (remote / "tracked").touch()
    subprocess.run(["git", "init", "-q", str(remote)], check=True)
    subprocess.run(["git", "-C", str(remote), "add", "."], check=True)
    subprocess.run(["git", "-C", str(remote), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "controller"], check=True)
    revision = subprocess.check_output(["git", "-C", str(remote), "rev-parse", "HEAD"], text=True).strip()
    if source == "dirty":
        (remote / "tracked").write_text("changed")
    if source == "wrong-revision":
        revision = "0" * 40
    wrapper = (ROOT / "tests/blackbox/hardware/run-vz.sh").read_text()
    preflight = wrapper[wrapper.index("check_target() {"):wrapper.index("collect_reports() {")]
    remote_prologue = '''set -euo pipefail
uname() {
    if [[ $1 = -s ]]; then printf '%s\\n' "$VZ_TEST_SYSTEM";
    else printf '%s\\n' "$VZ_TEST_ARCHITECTURE"; fi
}
sysctl() {
    case "$*" in
        '-n hw.model') printf '%s\\n' "$VZ_TEST_MODEL" ;;
        '-n kern.hv_support')
            [[ $VZ_TEST_SUPPORT != unavailable ]] || return 1
            printf '%s\\n' "$VZ_TEST_SUPPORT" ;;
        *) echo 'unknown oid' >&2; return 1 ;;
    esac
}
hostname() { printf '%s\\n' "$VZ_TEST_SSH_HOST"; }
'''
    # The control caller is Linux. Only the SSH target's predicates may admit VZ.
    prologue = '''set -euo pipefail
remote=$1; controller=$2; VZ_RUNTIME_PATH=$PATH; VZ_HOSTNAME=bristol
uname() { printf 'Linux\\n'; }
hostname() { printf 'control\\n'; }
sysctl() { echo 'sysctl called on control' >&2; return 1; }
vz_ssh() { bash -c "$VZ_TEST_REMOTE_PROLOGUE"$'\\n'"$1"; }
ssh_command=(vz_ssh)
'''
    result = subprocess.run(["bash", "-c", prologue + preflight + "\ncheck_target\nprintf 'preflight-passed\\n'", "preflight", str(remote), revision],
                            env=dict(os.environ, VZ_TEST_SYSTEM=system, VZ_TEST_ARCHITECTURE=architecture,
                                     VZ_TEST_MODEL=model, VZ_TEST_SUPPORT=support, VZ_TEST_SSH_HOST=ssh_host,
                                     VZ_TEST_REMOTE_PROLOGUE=remote_prologue),
                            capture_output=True, text=True, timeout=5, check=False)
    assert result.returncode == expected_exit, result.stdout + result.stderr
    assert ("preflight-passed" in result.stdout) == (expected_exit == 0)
    if expected_exit == 0:
        assert f"controller={remote}\nrevision={revision}\n" in result.stdout
        assert "hostname=bristol\nsystem=Darwin\narchitecture=arm64\nmodel=Mac16,11\nkern.hv_support=1\n" in result.stdout


def test_vz_remote_commands_use_staged_paths_and_keep_publication_on_control(tmp_path):
    calls = tmp_path / "calls.jsonl"
    interpreter = tmp_path / "remote python"
    interpreter.write_text(f'''#!{sys.executable}
import json, os, sys
with open({str(calls)!r}, "a") as stream:
    stream.write(json.dumps({{"argv":sys.argv[1:], "credential":os.environ.get("GH_TOKEN"), "temporary":os.environ.get("TMPDIR")}}) + "\\n")
''')
    interpreter.chmod(0o755)
    wrapper = (ROOT / "tests/blackbox/hardware/run-vz.sh").read_text()
    ports = wrapper[wrapper.index("check_ports() {"):wrapper.index("check_target() {")]
    launch = wrapper[wrapper.index("    env_options=("):wrapper.index("else\n    launched=1; cleanup=unverified")]
    observe = wrapper[wrapper.index("printf -v command", wrapper.index("limit=$((SECONDS")):wrapper.index("while (( SECONDS")]
    cleanup = wrapper[wrapper.index("printf -v command", wrapper.index("stage=cleanup; cleanup=failed")):wrapper.index("if [[ $cleanup != verified")]
    prologue = '''set -euo pipefail
trusted=/control/checkout; remote='/bristol/staged controller $literal'
VZ_PYTHON=$1; attempt=$2; work=/owned/work; states=/owned/states
controller=full-controller-sha; input_digest=selection-digest
VZ_RUNTIME_PATH=$PATH; VZ_NATS_BINARY=/owned/nats; VZ_CA_BUNDLE=/owned/ca; VZ_LOCK=/protected/lock
ssh_command=(bash -c)
'''
    result = subprocess.run(["bash", "-c", prologue + ports + '\ncheck_ports\n' + launch + observe +
                             '\n"${ssh_command[@]}" "$command"\n' + cleanup, "remote", str(interpreter), str(tmp_path)],
                            env=dict(os.environ, GH_TOKEN="private-control-marker"), capture_output=True, text=True, timeout=5, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    records = [json.loads(line) for line in calls.read_text().splitlines()]
    assert len(records) == 5
    remote = "/bristol/staged controller $literal"
    assert records[0]["argv"] == records[4]["argv"] == ["-I", "-B", f"{remote}/tests/blackbox/hardware/publish_results.py", "ports"]
    launch_args = records[1]["argv"]
    assert launch_args[:3] == ["-I", "-B", "-c"]
    assert launch_args[4:9] == [f"{remote}/tests/blackbox/harness", "/owned/work", "/bin/bash", f"{remote}/tests/blackbox/hardware/run-vz.sh", "__execute"]
    assert records[1]["credential"] is None
    assert records[1]["temporary"] == "/owned/work/tmp"
    assert records[2]["argv"] == ["-I", "-B", f"{remote}/tests/blackbox/hardware/vz_watchdog.py", "observe", "/owned/work"]
    assert records[3]["argv"] == ["-I", "-B", f"{remote}/tests/blackbox/harness/macos_process_argv.py", "--owned-roots", "502", "/owned/work", "/owned/states"]
    assert "/control/checkout" not in calls.read_text()


@pytest.mark.parametrize("target", ["recorded-target", "changed-target"])
def test_vz_collection_refuses_a_changed_target_and_keeps_original_evidence(tmp_path, target):
    original = tmp_path / "target-preflight-private.log"
    original.write_text("recorded-target\n")
    wrapper = (ROOT / "tests/blackbox/hardware/run-vz.sh").read_text()
    start = wrapper.index("    launched=1; cleanup=unverified\n    check_target")
    collect = wrapper[start:wrapper.index("\nfi\nlimit=", start)]
    result = subprocess.run(["bash", "-c", 'set -euo pipefail\nattempt=$1; target=$2\ncheck_target() { printf "%s\\n" "$target"; }\n' + collect,
                             "collect", str(tmp_path), target], capture_output=True, text=True, timeout=5, check=False)
    assert (result.returncode == 0) == (target == "recorded-target"), result.stdout + result.stderr
    assert original.read_text() == "recorded-target\n"
    assert (tmp_path / "target-collection-private.log").read_text() == target + "\n"


def test_vz_launcher_carries_explicit_linux_guest_probe_paths(tmp_path):
    wrapper = (ROOT / "tests/blackbox/hardware/run-vz.sh").read_text()
    block = wrapper[wrapper.index("    env_options=("):wrapper.index("    printf -v command '%q ' env -i")]
    prologue = '''set -euo pipefail
work=/owned/work
states=/owned/states
VZ_RUNTIME_PATH=/usr/bin:/bin
VZ_NATS_BINARY=/owned/nats
VZ_CA_BUNDLE=/owned/ca.pem
'''
    result = subprocess.run(["bash", "-c", prologue + block + '\nprintf "%s\\n" "${env_options[@]}"'],
                            env=dict(os.environ, SAFEYOLO_MOUNT_HOLDER_PROBE="/owned/mount holder",
                                     SAFEYOLO_JOB_OBSERVER_PROBE="/owned/job observer"),
                            capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stderr
    assert "SAFEYOLO_MOUNT_HOLDER_PROBE=/owned/mount holder" in result.stdout.splitlines()
    assert "SAFEYOLO_JOB_OBSERVER_PROBE=/owned/job observer" in result.stdout.splitlines()


@pytest.mark.parametrize("finished,code", [(False, 2), (True, 2), (True, 0)])
@pytest.mark.parametrize("unreadable", [None, "missing", "symlink", "fifo", "oversized"])
def test_vz_collection_keeps_later_reports_and_finished_attempts(tmp_path, finished, code, unreadable):
    run_id = "a" * 32
    work = tmp_path / "remote runs" / run_id[:8]
    reports, selection, data, _ = make_hardware_reports(work, "vz")
    private = tmp_path / "private"
    attempt = private / run_id
    (attempt / "inputs").mkdir(parents=True)
    (attempt / "inputs/selection.json").write_bytes((reports / "selection.json").read_bytes())
    attempt_record = {"run_id": run_id, "lane": "vz", "controller_revision": selection["controller_revision"],
                      "finished_at": "2026-12-21T20:01:55+00:00" if finished else None, "exit": code}
    original = json.dumps(attempt_record).encode()
    (attempt / "attempt.json").write_bytes(original)
    (attempt / "target-preflight-private.log").write_text("recorded-target\n")
    (attempt / "vz-supervision-private.json").write_text("original private observation")
    if finished:
        (attempt / "reports").mkdir()
        (attempt / "reports/retained-run.json").write_text("original report")
    record = {"run_id": run_id, "controller_revision": selection["controller_revision"],
              "input_selection_sha256": hashlib.sha256((attempt / "inputs/selection.json").read_bytes()).hexdigest(),
              "state": "failed", "exit": 2, "cleanup": "failed"}
    refused = reports / "selection.json"  # An early absence must not hide later sidecars.
    if unreadable:
        refused.unlink()
    if unreadable == "symlink":
        refused.symlink_to(attempt / "inputs/selection.json")
    elif unreadable == "fifo":
        os.mkfifo(refused)
    elif unreadable == "oversized":
        with refused.open("wb") as stream:
            stream.truncate(hardware.MAX_REPORT_BYTES + 1)
    tools = tmp_path / "tools"
    tools.mkdir()
    remote_python = tools / "remote-python"
    remote_python.write_text(f'''#!{sys.executable}
import json, os, sys
args = sys.argv[1:]
if args[:3] == ['-I', '-B', '-c']:
    os.execv(sys.executable, [sys.executable, *args])
if args[2].endswith('vz_watchdog.py'):
    assert args[3] == 'observe'
    print(json.dumps({record!r}))
elif args[2].endswith('macos_process_argv.py'):
    raise SystemExit(2)  # Cleanup failure must still allow report collection.
else:
    assert args[2].endswith('publish_results.py') and args[3] == 'ports'
''')
    control_python = tools / "control-python"
    finalization = tmp_path / "finalized.json"
    control_python.write_text(f'''#!{sys.executable}
import json, os, pathlib, sys
if sys.argv[2] == 'finish':
    pathlib.Path({str(finalization)!r}).write_text(json.dumps(sys.argv[3:]))
else:
    os.execv(sys.executable, [sys.executable, *sys.argv[1:]])
''')
    ssh = tools / "ssh"
    ssh.write_text(f'''#!{sys.executable}
import os, sys
command = sys.argv[-1]
sys.stdin.buffer.read()  # OpenSSH can consume the report loop's remaining input.
if 'host=$(hostname -s)' in command:
    print('recorded-target')
else:
    os.execv('/bin/bash', ['bash', '-c', command])
''')
    for tool in (ssh, remote_python, control_python):
        tool.chmod(0o755)
    deployment = tmp_path / "deployment.env"
    deployment.write_text("\n".join(f"{key}={shlex.quote(str(value))}" for key, value in {
        "HARDWARE_PYTHON": control_python, "VZ_ATTEMPTS": private, "VZ_SSH_CONFIG": tmp_path / "ssh-config",
        "VZ_CONTROLLER": tmp_path / "staged-controller", "VZ_PYTHON": remote_python,
        "VZ_RUNTIME_PATH": os.environ["PATH"], "VZ_HOSTNAME": "bristol", "VZ_RUNS": work.parent,
    }.items()) + "\n")
    run = subprocess.run(["bash", str(ROOT / "tests/blackbox/hardware/run-vz.sh"), "collect", str(attempt)],
                         env=dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}", VZ_DEPLOYMENT_ENV=str(deployment)),
                         stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, check=False)
    assert run.returncode == (code if finished and not unreadable else 2), run.stdout + run.stderr
    if finished:
        collection, = attempt.glob("collection.*")
        assert not finalization.exists()
        assert (attempt / "vz-supervision-private.json").read_text() == "original private observation"
        assert (attempt / "reports/retained-run.json").read_text() == "original report"
        assert "original finished result is unchanged" in run.stdout
    else:
        collection = attempt
        arguments = json.loads(finalization.read_bytes())
        assert arguments[arguments.index("--exit") + 1] == "2"
        assert arguments[arguments.index("--cleanup") + 1] == "failed"
        assert arguments[arguments.index("--stage") + 1] == ("report" if unreadable else "complete")
    assert (attempt / "attempt.json").read_bytes() == original
    for name in data:
        target = collection / "reports" / name
        if name == "selection.json" and unreadable:
            assert not target.exists()
        else:
            assert target.read_bytes() == (reports / name).read_bytes()
        assert not target.with_name(target.name + ".tmp").exists()
        assert f"Report: {name}\n" in (collection / "fetch-private.log").read_text()


@pytest.mark.parametrize("member", [False, True])
@pytest.mark.parametrize("device_result", ["available", "unreadable", "wrong-api"])
def test_kvm_remote_prerequisites_refresh_only_runner_groups(tmp_path, member, device_result):
    if os.geteuid() == 0:
        pytest.skip("The permission control needs an ordinary test user")
    tools = tmp_path / "tools"
    (tools / ".venv/bin").mkdir(parents=True)
    fixture = tmp_path / "device"
    fixture.touch(mode=0o600)
    if device_result == "unreadable":
        fixture.chmod(0)
    membership = tmp_path / "membership-added"
    record = tmp_path / "sudo-calls.jsonl"
    identity = tools / "id"
    identity.write_text(f'#!{sys.executable}\nimport sys\n'
                        'assert sys.argv[1:] == ["-nG", "agent"]\n'
                        f'print("agent sudo" + (" kvm" if {member!r} else ""))\n')
    sudo = tools / "sudo"
    sudo.write_text(f'''#!{sys.executable}
import json, os, pathlib, sys
args = sys.argv[1:]
with open({str(record)!r}, "a") as stream: stream.write(json.dumps(args) + "\\n")
if args == ["-n", "usermod", "-aG", "kvm", "agent"]:
    pathlib.Path({str(membership)!r}).touch()
else:
    assert args[:5] == ["-n", "-E", "-u", "agent", "--"], args
    assert {member!r} or pathlib.Path({str(membership)!r}).exists()
    os.execvp(args[5], args[5:])
''')
    python = tools / ".venv/bin/python"
    python.write_text(f'''#!{sys.executable}
import fcntl, os, sys
real_open = os.open
def open_device(path, flags):
    assert path == "/dev/kvm" and flags == os.O_RDWR
    return real_open({str(fixture)!r}, flags)
os.open = open_device
fcntl.ioctl = lambda fd, request, value: {11 if device_result == "wrong-api" else 12}
assert sys.argv[1] == "-c"
exec(sys.argv[2])
''')
    lane = tools / "tests/blackbox/hardware/run-hardware-lane.sh"
    lane.parent.mkdir(parents=True)
    lane.write_text(f'''#!/bin/bash
set -eu
test "$(umask)" = 0022
test "$SSL_CERT_FILE" = public-ca-marker
touch {shlex.quote(str(tmp_path / "lane-reached"))}
''')
    for executable in (identity, sudo, python, lane):
        executable.chmod(0o755)
    wrapper = (ROOT / "tests/blackbox/hardware/run-kvm.sh").read_text()
    start = wrapper.index("printf -v command 'set -euo pipefail\n")
    format_block = wrapper[start:wrapper.index("stage=execution\n", start)]
    formatted = subprocess.check_output(["bash", "-c", 'controller=a; input_digest=b\n' + format_block + '\nprintf "%s" "$command"'], text=True)
    prerequisite = formatted[formatted.index("test -c /dev/kvm\n"):]
    # Use a permission-controlled file in place of the absent hardware node.
    prerequisite = prerequisite.replace("test -c /dev/kvm", "test -f " + shlex.quote(str(fixture)))
    result = subprocess.run(["bash", "-c", "set -euo pipefail; umask 077\n" + prerequisite], cwd=tools,
                            env=dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}", SSL_CERT_FILE="public-ca-marker"),
                            capture_output=True, text=True, timeout=10, check=False)
    assert (result.returncode == 0) == (device_result == "available"), result.stdout + result.stderr
    assert (tmp_path / "lane-reached").exists() == (device_result == "available")
    assert membership.exists() == (not member)
    calls = [json.loads(line) for line in record.read_text().splitlines()]
    assert len(calls) == (1 if member else 2)
    assert fixture.stat().st_mode & 0o777 == (0 if device_result == "unreadable" else 0o600)


@pytest.mark.parametrize("missing", [False, True])
@pytest.mark.parametrize("supplier_mode", [0o700, 0o755])
def test_vz_transfer_copies_guest_readable_offline_files(tmp_path, missing, supplier_mode):
    producer = tmp_path / "controller"
    producer.mkdir()
    (producer / "tracked").touch()
    subprocess.run(["git", "init", "-q", str(producer)], check=True)
    subprocess.run(["git", "-C", str(producer), "add", "."], check=True)
    subprocess.run(["git", "-C", str(producer), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "controller"], check=True)
    work = tmp_path / "work $literal"
    subprocess.run(["git", "-C", str(producer), "bundle", "create", str(tmp_path / "controller.bundle"), "HEAD"], check=True)
    archive = tmp_path / "inputs.tar"
    subprocess.run(["tar", "-cf", str(archive), "-C", str(producer), "tracked"], check=True)
    supplier = tmp_path / "supplier"
    supplier.mkdir()
    supplier.chmod(supplier_mode)
    expected = {"debs/python.deb": b"verified Debian bytes", "wheels/pytest.whl": b"locked wheel bytes",
                "mise-node/installs/node/22/bin/node": b"verified executable bytes"}
    for name, content in expected.items():
        path = supplier / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(0o755 if name.endswith("/node") else 0o644)
    for path in supplier.rglob("*"):
        if path.is_dir():
            path.chmod(0o755)
    node = supplier / "mise-node/installs/node/22/bin/node"
    node.rename(tmp_path / "node-input")
    node.symlink_to(tmp_path / "node-input")
    inputs = tmp_path / "offline inputs $literal"
    if not missing:
        inputs.symlink_to(supplier, target_is_directory=True)
    # Execute the actual SSH transfer block locally; no product or VM runs.
    wrapper = (ROOT / "tests/blackbox/hardware/run-vz.sh").read_text()
    transfer = wrapper[wrapper.index("    printf -v command 'set -euo pipefail; mkdir -p"):wrapper.index("    env_options=(")]
    setup = 'umask 077; work=$1; states="$work.states"; run_id=owned-attempt; VZ_TEST_ENV=$2; VZ_OFFLINE_TEST_INPUTS=$3; attempt=$4; VZ_RUNTIME_PATH=$5; ssh_command=(bash -c)\n'
    verified_tools = tmp_path / "verified tools"
    incoming_tools = tmp_path / "incoming-tools"
    verified_tools.mkdir()
    incoming_tools.mkdir()
    selected_git = tmp_path / "selected-git"
    unexpected_git = tmp_path / "unexpected-git"
    git = shutil.which("git")
    assert git
    (verified_tools / "git").write_text('#!/bin/bash\nprintf "selected\\n" >> ' + shlex.quote(str(selected_git)) +
                                      '\nexec ' + shlex.quote(git) + ' "$@"\n')
    (incoming_tools / "git").write_text('#!/bin/bash\ntouch ' + shlex.quote(str(unexpected_git)) + '\nexit 72\n')
    for path in (verified_tools / "git", incoming_tools / "git"):
        path.chmod(0o755)
    result = subprocess.run(["bash", "-c", setup + transfer, "transfer", str(work), sys.prefix, str(inputs), str(tmp_path),
                             f"{verified_tools}:{os.environ['PATH']}"],
                            env=dict(os.environ, PATH=f"{incoming_tools}:{os.environ['PATH']}"),
                            capture_output=True, text=True, timeout=10, check=False)
    assert selected_git.read_text().splitlines() == ["selected"] * 3
    assert not unexpected_git.exists()
    if missing:
        assert result.returncode != 0
        return
    assert result.returncode == 0, result.stdout + result.stderr
    assert supplier.stat().st_mode & 0o777 == supplier_mode
    assert work.stat().st_mode & 0o777 == 0o700
    assert (work / "tmp").stat().st_mode & 0o777 == 0o700
    staged = work / "source/offline"
    assert staged.is_dir() and not staged.is_symlink()
    assert not any(path.is_symlink() for path in staged.rglob("*"))
    # Removing the supplier paths must not break the guest-visible copy.
    inputs.unlink()
    node.unlink()
    (tmp_path / "node-input").unlink()
    for name, content in expected.items():
        copied = staged / name
        assert hashlib.sha256(copied.read_bytes()).digest() == hashlib.sha256(content).digest()
        assert copied.stat().st_mode & 0o777 == (0o755 if name.endswith("/node") else 0o644)
        assert all(parent.stat().st_mode & 0o005 == 0o005 for parent in copied.parents if parent.is_relative_to(staged))
    clean = subprocess.check_output(["git", "-C", str(work / "source"), "status", "--porcelain"], text=True)
    assert clean == ""


@pytest.fixture
def vz_attempt(tmp_path):
    lock = tmp_path / "host.lock"
    lock.touch()

    def prepare(name="work", body="raise SystemExit(0)\n", timeout=10, grace=1):
        work = tmp_path / name
        source = work / "source"
        (source / "tests/blackbox").mkdir(parents=True)
        (source / ".gitignore").write_text("/.venv\n")
        (source / ".venv").symlink_to(sys.prefix, target_is_directory=True)
        (source / "tests/blackbox/retained_inputs.py").write_text(body)
        subprocess.run(["git", "init", "-q", str(source)], check=True)
        subprocess.run(["git", "-C", str(source), "add", "."], check=True)
        subprocess.run(["git", "-C", str(source), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                        "commit", "-qm", "controller"], check=True)
        revision = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
        (work / "inputs").mkdir()
        (work / "owner").write_text(hashlib.sha256(name.encode()).hexdigest()[:32])
        (work / "inputs/selection.json").write_text(json.dumps({
            "platform": "darwin-arm64", "default_branch_head": "a" * 40, "controller_revision": revision,
            "host_build_age_seconds": 1, "host": {}, "guest": {},
        }))
        (work / "states").mkdir()
        digest = hashlib.sha256((work / "inputs/selection.json").read_bytes()).hexdigest()
        command = ["bash", str(ROOT / "tests/blackbox/hardware/run-vz.sh"), "__execute", sys.executable,
                   str(lock), str(work), revision, digest, "--states", str(work / "states"),
                   "--timeout", str(timeout), "--grace", str(grace)]
        return command, work, lock

    return prepare


def test_vz_lock_contender_does_not_execute_or_signal_current_owner(vz_attempt):
    command, work, lock = vz_attempt()
    with lock.open("wb") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=10)
        assert result.returncode == 2, result.stdout + result.stderr
        record = hardware.read_json(work / "supervision.json")
        assert record["state"] == "not_started" and record["child"] is None
        assert not (work / "reports").exists()
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)  # the original owner still holds the lock


def test_vz_cancellation_reaps_the_retained_input_consumer_and_releases_lock(vz_attempt):
    command, work, lock = vz_attempt(body='''import pathlib, sys, time
pathlib.Path(sys.argv[sys.argv.index('--artifacts')+1]).write_text('consumer started')
time.sleep(60)
''')
    with subprocess.Popen(command, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
        try:
            deadline = time.monotonic() + 10
            while not (work / "reports").exists() and child.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            assert (work / "reports").is_file(), "retained consumer did not start"
            child.send_signal(signal.SIGTERM)
            assert child.wait(timeout=10) == 143
        finally:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)
    record = hardware.read_json(work / "supervision.json")
    assert record["exit"] == 143 and record["stop_reason"] == "signal"
    assert record["cleanup"] == "verified"
    with lock.open("rb") as released:
        fcntl.flock(released, fcntl.LOCK_EX | fcntl.LOCK_NB)


@pytest.mark.parametrize("code", [0, 7])
def test_vz_supervisor_binds_normal_and_failed_child_results(vz_attempt, code):
    command, work, lock = vz_attempt(body=f"raise SystemExit({code})\n")
    result = subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == code, result.stderr
    record = hardware.read_json(work / "supervision.json")
    assert record["exit"] == record["child_exit"] == code
    assert record["state"] == "finished" and record["cleanup"] == "verified"
    assert record["child"]["start_token"] and record["supervisor"]["start_token"]
    assert record["signals"] == []
    assert record["cleanup_evidence"]["owned_processes"] == []
    assert record["cleanup_evidence"]["ports_released"] is True
    with lock.open("rb") as released:
        fcntl.flock(released, fcntl.LOCK_EX | fcntl.LOCK_NB)
    # Observation returns the same atomic record and cannot change it.
    before = (work / "supervision.json").read_bytes()
    assert watchdog.observe(work) == 0
    assert (work / "supervision.json").read_bytes() == before
    (work / "vz-supervision-private.json").write_bytes(before)
    attempt = {"run_id": record["run_id"], "controller_revision": record["controller_revision"]}
    assert hardware.vz_outcome(work, attempt) == {"exit": code, "cleanup": "verified"}


def test_vz_timeout_escalates_owned_births_and_preserves_foreign_process(vz_attempt, tmp_path):
    command, work, _lock = vz_attempt(timeout=0.5, grace=0.3, body='''import pathlib, signal, socket, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
sock = socket.socket()
sock.bind(('127.0.0.1', 0))
pathlib.Path(sys.argv[sys.argv.index('--artifacts')+1]).write_text(str(sock.getsockname()[1]))
time.sleep(60)
''')
    observer_command = [sys.executable, "-c", "import time; time.sleep(60)",
                        str(Path(watchdog.__file__).resolve()), "observe", str(work)]
    with (subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", str(tmp_path / "foreign")]) as foreign,
          subprocess.Popen(observer_command) as observer):
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)
            assert result.returncode == 124, result.stderr
            record = hardware.read_json(work / "supervision.json")
            assert record["stop_reason"] == "deadline" and record["cleanup"] == "verified"
            assert {row["signal"] for row in record["signals"]} == {"SIGTERM", "SIGKILL"}
            assert all(row["pid"] not in {foreign.pid, observer.pid} for row in record["signals"])
            assert foreign.poll() is None and observer.poll() is None
            with socket.socket() as rebound:
                rebound.bind(("127.0.0.1", int((work / "reports").read_text())))
        finally:
            foreign.terminate()
            foreign.wait(timeout=5)
            observer.terminate()
            observer.wait(timeout=5)


def test_vz_wrong_birth_never_signals_a_foreign_process():
    with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]) as foreign:
        try:
            with pytest.raises(RuntimeError, match="birth changed"):
                watchdog.signal_owned({"signals": []}, [{"pid": foreign.pid, "start_token": "wrong-birth"}], signal.SIGTERM)
            assert foreign.poll() is None
        finally:
            foreign.terminate()
            foreign.wait(timeout=5)


@pytest.mark.parametrize("defect", ["stale-path", "reused-birth", "exited", "unreadable-birth"])
def test_vz_ownership_is_rechecked_before_a_discovered_pid_is_retained(monkeypatch, defect):
    snapshots = iter([{10: 1, 30: 10}, {10: 1, 30: 77}])
    monkeypatch.setattr(watchdog, "process_parents", lambda: next(snapshots))
    monkeypatch.setattr(watchdog, "owned_paths", lambda _roots: {30})
    final = {"reused-birth": "reused", "exited": None, "unreadable-birth": RuntimeError("controlled unreadable birth")}
    tokens = iter(["prior", "prior", final.get(defect)])

    def birth(pid):
        if pid == 10:
            return "leader"
        if defect == "stale-path":
            return "foreign"
        token = next(tokens)
        if isinstance(token, RuntimeError):
            raise token
        return token

    monkeypatch.setattr(watchdog, "birth", birth)
    monkeypatch.setattr(watchdog, "process_arguments", lambda pid:
                        ["/owned/run/source/control.py"] if pid == 10 or defect != "stale-path" else ["/foreign/run"])
    record = {"work": "/owned/run", "states": "/owned/state", "processes": [],
              "child": {"pid": 10, "start_token": "leader"}}
    if defect == "reused-birth":
        with pytest.raises(RuntimeError, match="birth changed during ownership"):
            watchdog.inspect_owned(record)
    elif defect == "unreadable-birth":
        with pytest.raises(RuntimeError, match="controlled unreadable birth"):
            watchdog.inspect_owned(record)
    else:
        assert watchdog.inspect_owned(record) == [{"pid": 10, "start_token": "leader"}]


def test_vz_dead_watchdog_blocks_reuse_until_cleanup_is_verified(vz_attempt):
    command, work, lock = vz_attempt(body='''import pathlib, sys, time
pathlib.Path(sys.argv[sys.argv.index('--artifacts')+1]).write_text('consumer started')
time.sleep(60)
''')
    with subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True) as supervisor:
        owned_child = None
        try:
            deadline = time.monotonic() + 10
            while not (work / "reports").exists() and supervisor.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            assert (work / "reports").exists()
            record = hardware.read_json(work / "supervision.json")
            owned_child = record["child"]
            before = (work / "supervision.json").read_bytes()
            assert watchdog.observe(work) == 3
            assert (work / "supervision.json").read_bytes() == before
            # Losing an observer has no stop operation. Kill the supervisor to
            # exercise the separate unrecoverable-origin negative case.
            supervisor.kill()
            supervisor.wait(timeout=5)
            assert watchdog.observe(work) == 4
            with lock.open("rb") as released:
                fcntl.flock(released, fcntl.LOCK_EX | fcntl.LOCK_NB)
            blocked, next_work, _lock = vz_attempt("next")
            refused = subprocess.run(blocked, capture_output=True, text=True, timeout=10, check=False)
            assert refused.returncode == 2 and "blocks admission" in refused.stderr
            assert not (next_work / "reports").exists()
            args = Namespace(work=work, lock=lock)
            with pytest.raises(RuntimeError, match="Owned processes remain"):
                watchdog.recover(args)
            assert (work / "supervision.json").read_bytes() == before
            assert watchdog.birth(owned_child["pid"]) == owned_child["start_token"]
            os.kill(owned_child["pid"], signal.SIGTERM)  # This fixture's exact live child; not product recovery.
            deadline = time.monotonic() + 5
            while watchdog.inspect_owned(record) and time.monotonic() < deadline:
                time.sleep(0.02)
            assert watchdog.recover(args) == 0
            recovered = hardware.read_json(work / "supervision.json")
            assert recovered["exit"] == 2 and recovered["stop_reason"] == "watchdog_failure"
            assert recovered["interrupted"] == record and recovered["cleanup"] == "verified"
            resumed, _new_work, _lock = vz_attempt("after-recovery")
            result = subprocess.run(resumed, capture_output=True, text=True, timeout=15, check=False)
            assert result.returncode == 0, result.stderr
        finally:
            if supervisor.poll() is None:
                supervisor.kill()
                supervisor.wait(timeout=5)
            if owned_child is None and (work / "supervision.json").exists():
                owned_child = hardware.read_json(work / "supervision.json").get("child")
            if owned_child and watchdog.birth(owned_child["pid"]) == owned_child["start_token"]:
                os.kill(owned_child["pid"], signal.SIGKILL)


@pytest.mark.parametrize("failure", ["watchdog", "cleanup", "unknown-birth"])
def test_vz_supervisor_failures_retain_a_blocking_result(vz_attempt, monkeypatch, capsys, failure):
    command, work, lock = vz_attempt(body="raise SystemExit(7)\n")
    args = Namespace(work=work, lock=lock, controller=command[6], digest=command[7],
                     states=work / "states", timeout=10, grace=1)

    def fail(*_args):
        raise RuntimeError("controlled observation failure")

    if failure == "watchdog":
        monkeypatch.setattr(watchdog.VZAttempt, "run_child", fail)
    elif failure == "cleanup":
        monkeypatch.setattr(watchdog, "verify_cleanup", fail)
    else:
        monkeypatch.setattr(watchdog, "inspect_owned", fail)
    assert watchdog.VZAttempt(args).run() == 2
    error = capsys.readouterr().err
    assert "Traceback (most recent call last)" in error
    assert "RuntimeError: controlled observation failure" in error
    record = hardware.read_json(work / "supervision.json")
    assert record["state"] == "failed" and record["cleanup"] == "failed" and record["exit"] == 2
    if failure == "cleanup":
        assert record["child_exit"] == 7
    with pytest.raises(ValueError, match="blocks admission"):
        watchdog.admit(work.parent / "later")


def test_vz_publication_requires_the_exact_supervisor_and_keeps_raw_evidence_private(vz_attempt, monkeypatch):
    command, work, _lock = vz_attempt()
    result = subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == 0, result.stderr
    original = hardware.read_json(work / "supervision.json")
    original["private"] = "private-watchdog-marker"
    captured = []

    class Publisher:
        def comment(self, body, _comment_id):
            captured.append(body)
            return {"id": 1}

    monkeypatch.setattr(hardware, "GitHubResults", Publisher)
    monkeypatch.setattr(hardware, "installed_result", lambda *_args: {"complete": True})
    for defect in (None, "missing", "run_id", "controller_revision", "input_selection_sha256",
                   "supervisor", "cleanup", "state", "stop_reason", "signals", "ports", "exit"):
        attempt = {"run_id": original["run_id"], "lane": "vz", "trigger": "overnight",
                   "controller_revision": original["controller_revision"], "started_at": original["started_at"],
                   "finished_at": None, "result": None, "inputs": None, "publication": None}
        hardware.save(work, attempt)
        record = copy.deepcopy(original)
        if defect in {"run_id", "controller_revision", "input_selection_sha256"}:
            record[defect] = "wrong-attempt"
        elif defect == "supervisor":
            record["supervisor"]["start_token"] = None
        elif defect == "cleanup":
            record["cleanup"] = "failed"
        elif defect == "state":
            record.update(state="running", exit=None)
        elif defect == "stop_reason":
            record["stop_reason"] = "deadline"
        elif defect == "signals":
            record["signals"] = [{"signal": "SIGTERM"}]
        elif defect == "ports":
            record["cleanup_evidence"]["ports_released"] = False
        elif defect == "exit":
            record["exit"] = True
        receipt = work / "vz-supervision-private.json"
        receipt.write_text(json.dumps(record))
        if defect == "missing":
            receipt.unlink()
        code = hardware.finish(work, 0, "verified", "complete", work / "reports")
        finished = hardware.read_json(work / "attempt.json")
        assert (code == 0) == (defect is None), defect
        assert finished["result"]["complete"] == (defect is None), defect
    for cleanup in ("unverified", "failed"):
        for valid_receipt in (True, False):
            hardware.save(work, attempt)
            receipt.write_text(json.dumps(original))
            if not valid_receipt:
                receipt.unlink()
            assert hardware.finish(work, 0, cleanup, "cleanup", work / "reports") == 2
            finished = hardware.read_json(work / "attempt.json")
            assert finished["cleanup"] == cleanup and finished["result"]["complete"] is False
    assert captured and all("private-watchdog-marker" not in body for body in captured)
    assert all(original["supervisor"]["start_token"] not in body for body in captured)


def test_account_inspection_preserves_foreign_processes_and_reports_unknowns(monkeypatch):
    monkeypatch.setattr(macos, "account_pids", lambda _uid: [100, 101, 102])
    monkeypatch.setattr(macos.os, "getpid", lambda: 999)
    monkeypatch.setattr(macos, "process_argv", lambda pid: {100: [b"/owned/run/bin/product"], 101: [b"/foreign/run"], 102: [b"/owned/run-sibling"]}[pid])
    assert macos.owned_account_processes(502, ["/owned/run"]) == [100]

    def exited(_pid):
        raise OSError(errno.ESRCH, "controlled exit")

    monkeypatch.setattr(macos, "process_argv", exited)
    assert macos.owned_account_processes(502, ["/owned/run"]) == []
    monkeypatch.setattr(macos, "process_argv", lambda _pid: (_ for _ in ()).throw(PermissionError("controlled denial")))
    with pytest.raises(PermissionError):
        macos.owned_account_processes(502, ["/owned/run"])


@pytest.mark.parametrize("operation", ["size query", "argument read"])
@pytest.mark.parametrize("error", [errno.EINVAL, errno.EIO, errno.EPERM, errno.ESRCH])
def test_macos_argv_failure_names_the_pid_and_operation(monkeypatch, operation, error):
    def sysctl(mib, count, data, size, _new, _length):
        assert list(mib) == [1, 49, 321] and count == 3
        if data is None and operation == "argument read":
            size._obj.value = 64
            return 0
        macos.ctypes.set_errno(error)
        return -1

    monkeypatch.setattr(macos.ctypes, "CDLL", lambda *_args, **_kwargs: Namespace(sysctl=sysctl))
    with pytest.raises(OSError, match=f"KERN_PROCARGS2 {operation} for PID 321") as failure:
        macos.process_argv(321)
    assert failure.value.errno == error
    monkeypatch.setattr(macos, "account_pids", lambda _uid: [321])
    monkeypatch.setattr(macos.os, "getpid", lambda: 999)
    if error == errno.ESRCH:
        assert macos.owned_account_processes(502, ["/owned/run"]) == []
    else:
        with pytest.raises(OSError, match=f"PID 321.*{os.strerror(error)}"):
            macos.owned_account_processes(502, ["/owned/run"])


@pytest.mark.parametrize(("ownership", "held_lock"), [
    ("owned-inactive", None), ("owned-active", None), ("foreign", None),
    ("owned-inactive", "attempt"), ("owned-inactive", "provision"),
])
def test_kvm_reconciliation_requires_inactive_exact_ownership(tmp_path, ownership, held_lock):
    run_id = "a" * 32
    root, pool, jobs, tools = (tmp_path / name for name in ("attempts", "pool", "jobs", "tools"))
    for path in (root, pool, jobs, tools):
        path.mkdir()
    attempt = root / run_id
    attempt.mkdir()
    (attempt / "attempt.json").write_text(json.dumps({"run_id": run_id}))
    guest = f"sy-issue889-{run_id}-fixture" if ownership != "foreign" else "sy-foreign-fixture"
    (attempt / "guest-name").write_text(guest)
    (pool / "domain").write_text(guest)
    (pool / "lease").write_text(guest + "\n")
    (pool / f"{guest}.qcow2").touch()
    (pool / f"{guest}-seed.iso").touch()
    common = f'''POOL_DIR={shlex.quote(str(pool))}
acquire_provision_lock() {{ exec 8>"$POOL_DIR/provision.lock"; flock -n 8; }}
guest_lease_path() {{ printf '%s' "$POOL_DIR/lease"; }}
'''
    (jobs / "_common.sh").write_text(common)
    # The controlled KVM host uses real advisory locks on either test platform.
    flock = tools / "flock"
    flock.write_text(f'''#!{sys.executable}
import fcntl, sys
assert sys.argv[1] == '-n' and len(sys.argv) == 3
fcntl.flock(int(sys.argv[2]), fcntl.LOCK_EX | fcntl.LOCK_NB)
''')
    flock.chmod(0o755)
    virsh = tools / "virsh"
    virsh.write_text(f'''#!/bin/bash
set -eu
case "$3" in
list) cat {shlex.quote(str(pool / 'domain'))};;
domblklist) printf 'file disk vda %s\\n' {shlex.quote(str(pool / (guest + '.qcow2')))};;
domstate) printf '%s\\n' {'running' if ownership == 'owned-active' else "'shut off'"};;
*) exit 99;;
esac
''')
    virsh.chmod(0o755)
    teardown = jobs / "teardown.sh"
    teardown.write_text(f'''#!/bin/bash
set -eu
test "$1" = {shlex.quote(guest)}
rm -- {shlex.quote(str(pool / (guest + '.qcow2')))} {shlex.quote(str(pool / (guest + '-seed.iso')))}
: > {shlex.quote(str(pool / 'domain'))}
rm -- {shlex.quote(str(pool / 'lease'))}
touch {shlex.quote(str(pool / 'teardown-called'))}
''')
    config = tmp_path / "kvm.env"
    config.write_text(f"KVM_ATTEMPTS={shlex.quote(str(root))}\nHARNESS_JOBS={shlex.quote(str(jobs))}\n")
    lock_path = pool / "provision.lock" if held_lock == "provision" else root / ".kvm.lock"
    with lock_path.open("w") as lock:
        if held_lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = subprocess.run(["bash", str(ROOT / "tests/blackbox/hardware/run-kvm.sh"), "reconcile", str(attempt)],
                                env=dict(os.environ, KVM_DEPLOYMENT_ENV=str(config), PATH=f"{tools}:{os.environ['PATH']}"),
                                capture_output=True, text=True, timeout=10, check=False)
    reclaimed = ownership == "owned-inactive" and held_lock is None
    assert (result.returncode == 0) == reclaimed, result.stdout + result.stderr
    assert (pool / "teardown-called").exists() == reclaimed
    assert (pool / f"{guest}.qcow2").exists() != reclaimed
    assert (pool / "lease").exists() != reclaimed
