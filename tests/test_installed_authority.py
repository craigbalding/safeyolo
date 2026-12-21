"""Run authority-controller capture and teardown with real local children."""

import json
import os
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest

from tests import test_guest_acquisition as acquisition
from tests.blackbox import installed_authority as authority
from tests.blackbox import installed_peer_support as peer_support

native_cli = acquisition.native_cli


def test_authority_and_lifecycle_read_native_status_before_guest_effects(native_cli, tmp_path, monkeypatch):
    root = tmp_path / "instance"
    cli = [str(native_cli), "--instance-dir", str(root)]
    subprocess.run([*cli, "--json", "init"], check=True, capture_output=True, text=True, timeout=30)
    for name in ("support", "target"):
        workspace = tmp_path / name
        workspace.mkdir()
        subprocess.run([*cli, "--json", "agent", "create", name, "--workspace", str(workspace),
                        "--launcher", "supervisor", "--command", "exec sleep 300"],
                       check=True, capture_output=True, text=True, timeout=30)
    execute = subprocess.run
    observed = []

    def read_only(command, **options):
        if "grants" in command:
            raise RuntimeError("reached grant discovery after native status reads")
        assert "status" in command, command
        result = execute(command, **options)
        observed.append(json.loads(result.stdout))
        return result

    monkeypatch.setattr(peer_support.subprocess, "run", read_only)
    args = SimpleNamespace(cli=native_cli, root=root, scratch=tmp_path / "scratch", probe_recovery=True,
                           support="support", target="target", output=None)
    with pytest.raises(RuntimeError, match="reached grant discovery"):
        peer_support.run(args)
    assert len(observed) == 2 and all(value["runtime_state"] == "stopped" for value in observed)
    assert observed[0]["agent_id"] != observed[1]["agent_id"]

    # This rejects the historical driver invocation before any guest effect.
    rejected = execute([*cli, "--json", "agent", "shell", "support", "-c", "true"],
                       capture_output=True, text=True, timeout=15)
    assert rejected.returncode == 2 and "agent shell does not support --json" in rejected.stderr

    # Match the installed host pytest path without collecting its guest tests.
    monkeypatch.syspath_prepend(str(acquisition.REPO / "tests/blackbox"))
    from tests.blackbox.host.lifecycle.test_token_lifecycle import TestLiveAgentLifecycle

    monkeypatch.setenv("SAFEYOLO_CONFIG_DIR", str(root))
    monkeypatch.setenv("SAFEYOLO_NATIVE_CLI", str(native_cli))
    with pytest.raises(AssertionError, match="selected sandbox is not running"):
        TestLiveAgentLifecycle()._sandbox(root, "support")
    assert observed[-1]["runtime_state"] == "stopped"


@pytest.mark.parametrize("shell_exit", [0, 2])
def test_peer_driver_reads_raw_guest_response_after_identity_and_stops_on_error(tmp_path, monkeypatch, shell_exit):
    root = tmp_path / "instance"
    root.mkdir()
    folders = {name: tmp_path / name for name in ("support", "target")}
    for folder in folders.values():
        folder.mkdir()
    (root / "policy.toml").write_text("\n".join(
        f"[agents.{name}]\nfolder = {json.dumps(str(folder))}" for name, folder in folders.items()))
    calls, shell_calls = [], []

    def completed(command, **_options):
        words = command[3:]
        calls.append(words)
        if words[:2] == ["agent", "shell"]:
            shell_calls.append(words)
            assert words[2:4] == ["support", "-c"]
            if len(shell_calls) == 2:
                raise RuntimeError("reached the next scope refusal")
            receipt = {"state": "completed", "initiator": {"agent_id": "ag-support"},
                       "target_id": "ag-target", "result": {"runtime_state": "stopped"}}
            return subprocess.CompletedProcess(command, shell_exit, json.dumps(receipt) + "\n200",
                                               "controlled shell failure" if shell_exit else "")
        assert words.pop(0) == "--json", "native metadata readers need structured output"
        if words[:2] == ["agent", "status"]:
            value = {"runtime_state": "stopped", "agent_id": "ag-" + words[2]}
        elif words[:2] == ["support", "grants"]:
            value = {"instance_id": "owned-instance"}
        elif words[:2] == ["support", "preview"]:
            proposal = json.loads((tmp_path / "scratch/proposal.json").read_text())
            value = {"warnings": ["controlled preview"], "after": proposal["grant"],
                     "acknowledgment": "controlled", "authority": {}}
        elif words[:2] == ["support", "apply"]:
            value = {"revision": 1, "lifetime": "standing"}
        else:
            assert words[:2] in (["agent", "start"], ["agent", "stop"])
            value = {}
        return subprocess.CompletedProcess(command, 0, json.dumps(value), "")

    monkeypatch.setattr(peer_support.subprocess, "run", completed)
    monkeypatch.setattr(peer_support, "running_guest", lambda *_args:
                        {"backend_pid": os.getpid(), "backend_token": "controlled"})
    args = SimpleNamespace(cli=tmp_path / "safeyolo", root=root, scratch=tmp_path / "scratch",
                           probe_recovery=False, support="support", target="target",
                           output=tmp_path / "result.json", platform="systrap")
    error, message = ((RuntimeError, "next scope refusal") if shell_exit == 0
                      else (AssertionError, "controlled shell failure"))
    with pytest.raises(error, match=message):
        peer_support.run(args)
    assert len(shell_calls) == (2 if shell_exit == 0 else 1)
    assert calls[-2:] == [["agent", "stop", "target"], ["agent", "stop", "support"]]
    assert not any(tmp_path.glob("*/.support-canary-*"))
    procedure = json.loads((tmp_path / "procedure.json").read_text())
    assert procedure["checkpoints"] == ["identity"] and not procedure["finished"]


@pytest.mark.parametrize("section", ["peer-support", "shared-approvals"])
@pytest.mark.parametrize("outcome", ["success", "failure", "timeout", "capture-failure"])
def test_authority_driver_keeps_parent_owned_logs_and_stops_on_failure(tmp_path, monkeypatch, section, outcome):
    root, output = tmp_path / "owned", tmp_path / "output"
    calls, children = [], []

    def prepare(_base, root, _native):
        root.mkdir()
        (root / ".safeyolo-platform-smoke").touch()
        (root / "services").mkdir()
        for name in authority.NAMES:
            (root / "agents" / name).mkdir(parents=True)

    def native(command, **_options):
        assert command[3] == "--json"
        arguments = command[4:]
        calls.append(arguments)
        return "{}" if arguments[:2] == ["agent", "status"] else ""

    monkeypatch.setattr(authority, "prepare_authority_guests", prepare)
    monkeypatch.setattr(authority, "inputs", lambda *_args: {"guest": {"sha256": "controlled"}})
    monkeypatch.setattr(authority, "checked", native)
    monkeypatch.setattr(authority, "running_guest", lambda _root, name, _status:
        {"backend_pid": os.getpid(), "backend_token": "controlled", "agent_id": name, "run_id": "controlled"})
    monkeypatch.setattr(authority, "_sha256", lambda _path: "controlled")
    monkeypatch.setattr(authority, "owned_processes", lambda _root: [])
    monkeypatch.setattr(authority, "surviving_processes", lambda _processes: [])
    capture = authority.capture_guest_command

    def run_child(command, env, log, failures):
        assert command[:3] == [sys.executable, "-m", "tests.blackbox.installed_" +
                               ("peer_support" if section == "peer-support" else "shared_approvals")]
        assert env["SAFEYOLO_CONFIG_DIR"] == str(root)
        if outcome == "capture-failure":
            log.write_text("existing-log-must-survive")
        program = f'''
import os, stat, sys, time
assert stat.S_ISFIFO(os.fstat(1).st_mode)
assert stat.S_ISFIFO(os.fstat(2).st_mode)
sys.stdout.buffer.write(b'o' * 131072)
sys.stdout.buffer.flush()
sys.stderr.buffer.write(b'e' * 131072)
sys.stderr.buffer.flush()
if {outcome!r} == 'timeout':
    time.sleep(60)
sys.exit(7 if {outcome!r} == 'failure' else 0)
'''
        child, reader, finished = capture([sys.executable, "-c", program], env, log, failures)
        children.append((child, reader))
        if outcome == "timeout":
            wait = child.wait
            monkeypatch.setattr(child, "wait", lambda timeout=None: wait(timeout=1 if timeout == 900 else timeout))
        return child, reader, finished

    monkeypatch.setattr(authority, "capture_guest_command", run_child)
    args = SimpleNamespace(root=root, prepared_config=tmp_path / "prepared", output=output,
                           revision="controlled", section=section)
    if outcome == "success":
        authority.run(args)
    else:
        error = subprocess.TimeoutExpired if outcome == "timeout" else AssertionError
        with pytest.raises(error):
            authority.run(args)
    report = json.loads((output / "result.json").read_text())
    assert report["status"] == ("passed" if outcome == "success" else "incomplete")
    assert report["cleanup"] == ("failed" if outcome == "capture-failure" else "stopped")
    assert calls[-3:] == [["agent", "stop", "bbtest"], ["agent", "stop", "bbpeer"], ["stop"]]
    assert len(children) == 1
    child, reader = children[0]
    assert child.poll() is not None and not reader.is_alive()
    log = output / "driver.log"
    if outcome == "capture-failure":
        assert log.read_text() == "existing-log-must-survive"
        assert any("guest output capture failed" in failure for failure in report["cleanup_failures"])
    else:
        assert log.read_bytes() == b'o' * 131072 + b'e' * 131072
        assert log.stat().st_uid == os.getuid() and log.stat().st_gid == os.getgid()
        assert stat.S_IMODE(log.stat().st_mode) == 0o600
        assert report["cleanup_failures"] == []
        if outcome != "timeout":
            assert report["exit"] == (7 if outcome == "failure" else 0)
