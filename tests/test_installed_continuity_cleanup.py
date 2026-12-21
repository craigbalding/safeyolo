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
print(json.dumps({status!r}) if '--json' in sys.argv else 'NATS is running')
''')
    cli.chmod(0o755)
    assert continuity.ensure_nats(cli, dict(os.environ), client_port, monitor_port) == status
    command = json.loads(arguments.read_text())
    assert command[:2] == ["coord", "start"] and command.count("--json") == 1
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
