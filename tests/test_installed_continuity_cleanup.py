"""Exercise continuity failure retention without an installed product run."""

import json
import os
import socket
import subprocess
import sys

import pytest

from tests.blackbox import installed_state_transition as continuity


@pytest.mark.parametrize("client_port,monitor_port", [(None, None), (46377, None), (None, 46378), (46377, 46378)])
def test_continuity_nats_start_parses_structured_output(tmp_path, client_port, monitor_port):
    cli = tmp_path / "safeyolo"
    arguments = tmp_path / "arguments.json"
    status = {"status": "running", "client_port": client_port, "monitor_port": monitor_port}
    cli.write_text(f'''#!{sys.executable}
import json, pathlib, sys
pathlib.Path({str(arguments)!r}).write_text(json.dumps(sys.argv[1:]))
print(json.dumps({status!r}) if sys.argv[1:4] == ['--json', 'coord', 'start'] else 'NATS is running')
''')
    cli.chmod(0o755)
    assert continuity.ensure_nats(cli, dict(os.environ), client_port, monitor_port) == status
    command = json.loads(arguments.read_text())
    assert command[:3] == ["--json", "coord", "start"] and command.count("--json") == 1
    for option, port in (("--client-port", client_port), ("--monitor-port", monitor_port)):
        if port is None:
            assert option not in command
        else:
            assert command[command.index(option) + 1] == str(port)


@pytest.mark.parametrize("error_type", [continuity.PreparationError, AssertionError, KeyboardInterrupt])
@pytest.mark.parametrize("marker", [False, True, "unavailable"])
def test_continuity_main_preserves_primary_error_through_cleanup(tmp_path, monkeypatch, error_type, marker):
    root = tmp_path / "instance"
    output = tmp_path / "reports/installed-continuity.json"
    original = error_type("original preparation or assertion failure")
    monkeypatch.setattr(sys, "argv", ["continuity", "--cli", str(tmp_path / "safeyolo"),
                                     "--install-commit", "a" * 40, "--state-parent", str(tmp_path),
                                     "--config-dir", str(root), "--output", str(output),
                                     "--origin-host", "127.0.0.1"])
    monkeypatch.setattr(continuity, "installed_identity", lambda *args: {"package_root": str(tmp_path)})
    monkeypatch.setattr(continuity, "native_cli", lambda cli, **kwargs: cli)

    def fail_init(command, env):
        assert command[-1] == "init"
        if marker:
            data = root / "data"
            data.mkdir()
            (data / "ready.json").write_text(json.dumps({"pid": os.getpid()}))
            (data / "proxy-process.json").write_text(json.dumps({
                "pid": os.getpid(), "token": continuity._process_start_token(os.getpid()),
                "private": "must-not-be-exported",
            }))
        if marker == "unavailable":
            def unavailable(pid):
                raise PermissionError("process observation denied")
            monkeypatch.setattr(continuity, "_process_start_token", unavailable)
        raise original

    monkeypatch.setattr(continuity, "run", fail_init)
    with pytest.raises(error_type) as caught:
        continuity.main()
    assert caught.value is original
    report = json.loads(output.read_text())
    assert report["error_type"] == error_type.__name__
    assert report["error"] == str(original)
    assert report["cleanup"] == ("failed" if marker else "stopped")
    assert len(report["cleanup_failures"]) == int(bool(marker))
    ready, nats = report["runtime_markers"]
    assert ready["path"] == str(root / "data/ready.json") and ready["present"] is bool(marker)
    assert not nats["present"]
    assert "must-not-be-exported" not in output.read_text()
    if marker:
        assert ready["identity"] == ("unavailable" if marker == "unavailable" else "live_matching")
        assert ready["pid"] == os.getpid()
        assert (root / "data/ready.json").is_file()
    procedure = json.loads((output.parent / "procedure.json").read_text())
    assert not procedure["finished"] and "cleanup" not in procedure["checkpoints"]


def test_continuity_cleanup_only_failure_still_fails_and_is_retained(tmp_path):
    output = tmp_path / "result.json"
    report = {"cleanup_failures": ["owned runtime marker remains: data/ready.json"]}
    with pytest.raises(continuity.PreparationError, match="owned cleanup failed"):
        continuity.retain_cleanup_result(output, report, None)
    saved = json.loads(output.read_text())
    assert saved["cleanup"] == "failed" and saved["cleanup_failures"] == report["cleanup_failures"]
    assert "error" not in saved  # There was no earlier failure to replace.


@pytest.mark.parametrize("marker", ["ready.json", "coord/nats/process.json"])
@pytest.mark.parametrize("state", ["live_matching", "stopped", "mismatch", "unavailable"])
def test_continuity_marker_uses_current_process_birth_and_actual_listener(tmp_path, monkeypatch, marker, state):
    child = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.buffer.read()"], stdin=subprocess.PIPE)
    try:
        token = continuity._process_start_token(child.pid)
        assert token
        data = tmp_path / "data"
        data.mkdir()
        listener_path = data / "alice.sock"
        with socket.socket(socket.AF_UNIX) as uds, socket.socket() as tcp:
            uds.bind(str(listener_path))
            uds.listen()
            tcp.bind(("127.0.0.1", 0))
            tcp.listen()
            saved = {"pid": child.pid, "token": token, "admin_port": tcp.getsockname()[1],
                     "client_port": tcp.getsockname()[1], "credential": "must-not-be-exported"}
            if state == "stopped":
                child.terminate()
                child.wait(timeout=5)
            elif state == "mismatch":
                saved["token"] = "prior-process-birth"
            elif state == "unavailable":
                def unavailable(pid):
                    raise PermissionError("process observation denied")
                monkeypatch.setattr(continuity, "_process_start_token", unavailable)
            path = data / marker
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(saved))
            if marker == "ready.json":
                (data / "proxy-process.json").write_text(json.dumps(saved))
            observed = continuity.runtime_marker_observation(tmp_path, marker)
            assert observed["present"] and observed["path"] == str(path)
            assert observed["identity"] == state
            assert observed["pid"] == child.pid and child.poll() == (None if state != "stopped" else -15)
            assert observed["listeners"][0]["accepting"]
            assert "must-not-be-exported" not in json.dumps(observed)
            assert path.is_file()  # Observation never removes the owned receipt.
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=5)
        child.stdin.close()


def test_continuity_observation_and_report_write_failure_keep_primary_error(tmp_path, monkeypatch, capsys):
    marker = tmp_path / "data/ready.json"
    marker.parent.mkdir()
    marker.write_text("malformed marker")
    observed = continuity.runtime_marker_observation(tmp_path, "ready.json")
    assert observed["present"] and observed["identity"] == "unavailable"
    original = continuity.PreparationError("primary setup failure")
    output = tmp_path / "blocked/result.json"
    output.parent.touch()
    report = {"runtime_markers": [observed], "cleanup_failures": [f"owned runtime marker remains: {marker}"]}
    with pytest.raises(continuity.PreparationError) as caught:
        try:
            raise original
        finally:
            continuity.retain_cleanup_result(output, report, sys.exception())
    assert caught.value is original
    stderr = capsys.readouterr().err
    assert "Continuity report write failed" in stderr
    assert "primary setup failure" in stderr and str(marker) in stderr


class NextOperation(RuntimeError):
    """Stop before the first installed proxy operation."""


@pytest.mark.parametrize("case", ["agents_parse", "policy_parse", "coord_text",
                                  "coord_empty", "coord_nonzero", "coord_partial_nonzero", "coord_json"])
def test_actual_driver_parse_and_cleanup_selection(tmp_path, monkeypatch, case):
    root = tmp_path / "instance"
    output = tmp_path / "reports/installed-continuity.json"
    cli = tmp_path / "safeyolo"
    calls = []
    proxy_stops = []
    marker = root / "data/coord/nats/process.json"
    child = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.buffer.read()"],
                             stdin=subprocess.PIPE)
    listeners = [socket.socket(), socket.socket()]
    for listener in listeners:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
    nats_record = {"pid": child.pid, "token": continuity._process_start_token(child.pid),
                   "client_port": listeners[0].getsockname()[1],
                   "monitor_port": listeners[1].getsockname()[1]}
    assert nats_record["token"]

    def prepare(source, destination):
        assert destination == root
        for directory in ("data", "logs", "certs"):
            (root / directory).mkdir(exist_ok=True)
        (root / "config.toml").write_text("")
        (root / "policy.toml").write_text('[hosts."*"]\negress="deny"\n')

    def completed(command, **kwargs):
        calls.append(command)
        original_command = command
        command = [item for item in command if item != "--json"]
        stdout, stderr, status = "", "", 0
        if command[1:3] == ["-I", "-c"]:
            stage = "agents" if "save_agent" in command[3] else "policy"
            stdout = "invalid fixture JSON" if case == stage + "_parse" else json.dumps({stage: "created"})
        elif command[1:3] == ["policy", "check"]:
            stdout = "Valid policy\n"
        elif command[1:3] == ["coord", "start"]:
            assert original_command == [str(cli), "--json", "coord", "start"]
            if case in ("coord_nonzero", "coord_partial_nonzero"):
                status, stderr = 17, "controlled startup refusal"
                if case == "coord_partial_nonzero":
                    marker.parent.mkdir(parents=True)
                    marker.write_text(json.dumps(nats_record))
            else:
                marker.parent.mkdir(parents=True)
                marker.write_text(json.dumps(nats_record))
                if case == "coord_text":
                    stdout = (f"client_port: {nats_record['client_port']}\n"
                              f"monitor_port: {nats_record['monitor_port']}\n"
                              "Use --json for full receipts, permissions and evidence.\n")
                elif case == "coord_empty":
                    stdout = ""
                else:
                    stdout = json.dumps(nats_record)
        elif command[1:3] == ["coord", "stop"]:
            marker.unlink()
            child.terminate()
            child.wait(timeout=5)
            for listener in listeners:
                listener.close()
            stdout = '{"stopped":true}\n'
        else:
            raise AssertionError(f"unexpected controlled command: {command[:3]}")
        return subprocess.CompletedProcess(command, status, stdout, stderr)

    def next_operation(*args):
        raise NextOperation("stopped before the first installed proxy operation")

    monkeypatch.setattr(sys, "argv", ["continuity", "--cli", str(cli),
                                     "--install-commit", "6fe618fdb5e4fd71fa5371153eac37c590b26af2",
                                     "--state-parent", str(tmp_path), "--config-dir", str(root),
                                     "--output", str(output), "--prepared-config", str(tmp_path / "prepared"),
                                     "--origin-host", "127.0.0.1"])
    monkeypatch.setattr(continuity, "installed_identity", lambda *args: {"package_root": str(tmp_path)})
    monkeypatch.setattr(continuity, "native_cli", lambda cli, **kwargs: cli)
    monkeypatch.setattr(continuity, "copy_prepared_nats", lambda *args: None)
    monkeypatch.setattr(continuity, "prepare_native_instance", prepare)
    monkeypatch.setattr(continuity, "store_credential", lambda *args, **kwargs: None)
    monkeypatch.setattr(continuity.subprocess, "run", completed)
    monkeypatch.setattr(continuity, "start", next_operation)
    monkeypatch.setattr(continuity, "stop", lambda *args: proxy_stops.append(args))
    expected_error = (NextOperation if case == "coord_json" else continuity.PreparationError
                      if case in ("coord_nonzero", "coord_partial_nonzero") else json.JSONDecodeError)
    try:
        with pytest.raises(expected_error) as caught:
            continuity.main()
        report = json.loads(output.read_text())
        procedure = json.loads((output.parent / "procedure.json").read_text())
        assert report["error_type"] == expected_error.__name__
        assert report["error"] == str(caught.value)
        assert report["runtimes"] == report["provider_checks"] == []
        assert procedure["checkpoints"] == [] and not procedure["finished"]
        assert not report["runtime_markers"][0]["present"]
        coord_calls = [c[1:] for c in calls if "coord" in c]
        if case.startswith("coord_"):
            assert coord_calls[0] == ["--json", "coord", "start"]
            assert coord_calls[1:] == ([] if case == "coord_nonzero" else [["coord", "stop"]])
        else:
            assert coord_calls == []
        if case in ("coord_text", "coord_empty"):
            assert caught.value.pos == 0
        assert report["cleanup"] == "stopped" and not report["cleanup_failures"]
        assert not report["runtime_markers"][1]["present"]
        assert proxy_stops == ([] if case != "coord_json" else [(cli, root, continuity.env_for(root))])
    finally:
        for listener in listeners:
            listener.close()
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=5)
        child.stdin.close()
