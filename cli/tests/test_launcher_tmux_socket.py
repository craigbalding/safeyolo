"""Real tmux routing and viewer I/O; no guest runtime is mocked as acceptance."""

import importlib.util
import os
import pty
import select
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

probe_path = Path(__file__).resolve().parents[2] / "tests/nested-linux/launcher_acceptance.py"
spec = importlib.util.spec_from_file_location("launcher_acceptance", probe_path)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def tmux(socket, *args, check=True):
    return subprocess.run(["tmux", "-S", str(socket), *args], capture_output=True,
                          text=True, check=check)


@pytest.fixture
def servers(tmp_path, monkeypatch):
    installed_tmux = shutil.which("tmux")
    if not installed_tmux:
        pytest.skip("real tmux routing requires tmux")
    root = tmp_path / "config"
    (root / "bin").mkdir(parents=True)
    (root / "bin/tmux").symlink_to(installed_tmux)
    monkeypatch.setenv("SAFEYOLO_CONFIG_DIR", str(root))
    monkeypatch.setenv("SAFEYOLO_LOGS_DIR", str(tmp_path / "logs"))
    record = {"launch_id": "launch-preset-fixture", "pane_id": "%0",
              "launcher": {"script": str(Path(__file__).resolve().parents[1] / "src/safeyolo/launchers/tmux-window.sh")}}
    # Short, private socket paths also fit macOS's Unix socket path limit.
    parent = tempfile.gettempdir()
    if len(os.fsencode(str(Path(parent) / "sy-tmux-xxxxxxxx" / "agent's server"))) >= 104:
        parent = "/tmp"
    with tempfile.TemporaryDirectory(prefix="sy-tmux-", dir=parent) as directory:
        sockets = [Path(directory) / "agent's server", Path(directory) / "viewer"]
        assert all(len(os.fsencode(str(socket))) < 104 for socket in sockets)
        try:
            for index, socket in enumerate(sockets):
                marker = "AGENT-READY" if index == 0 else "WRONG-SERVER"
                command = f"printf '{marker}\\n'; while IFS= read -r line; do printf 'received:%s\\n' \"$line\"; done"
                created = tmux(socket, "-f", "/dev/null", "new-session", "-d", "-P", "-F", "#{pane_id}",
                               "-s", "agent", command)
                assert created.stdout.strip() == "%0", "both servers must have the same pane ID"
                identity = record["launch_id"] if index == 0 else "different-launch"
                tmux(socket, "set-option", "-p", "-t", "%0", "@safeyolo_launch_id", identity)
            record["tmux_socket"] = str(sockets[0])
            yield record, sockets
        finally:
            for socket in sockets:
                # These two test-owned servers contain only the fixture's panes.
                tmux(socket, "kill-server", check=False)


def viewer_environment(record, sockets, *, other_server):
    env = {**os.environ, "SAFEYOLO_AGENT_NAME": "probe", "SAFEYOLO_LAUNCH_ID": record["launch_id"],
           "SAFEYOLO_TMUX_SESSION": "agent", "SAFEYOLO_LAUNCH_PANE": record["pane_id"],
           "SAFEYOLO_TMUX_SOCKET": record["tmux_socket"]}
    env.update(TERM="xterm-256color")
    env.pop("TMUX", None)
    env.pop("TMUX_PANE", None)
    if other_server:
        pid = tmux(sockets[1], "display-message", "-p", "-t", "%0", "#{pid}").stdout.strip()
        env.update(TMUX=f"{sockets[1]},{pid},0", TMUX_PANE="%0")
    return env


def test_status_uses_recorded_server_not_callers_server(servers):
    record, sockets = servers
    result = subprocess.run([record["launcher"]["script"], "status"], text=True, capture_output=True,
                            env=viewer_environment(record, sockets, other_server=True))
    assert result.returncode == 0, result.stderr
    assert '"state":"running"' in result.stdout


def test_same_server_switches_existing_viewer(servers):
    record, sockets = servers
    waiting_pane = tmux(sockets[0], "new-session", "-d", "-P", "-F", "#{pane_id}",
                        "-s", "waiting", "printf 'WAITING-ROOM\\n'; read -r line").stdout.strip()
    master, slave = pty.openpty()
    viewer_tty = os.ttyname(slave)
    env = viewer_environment(record, sockets, other_server=False)
    viewer = subprocess.Popen(["tmux", "-S", str(sockets[0]), "attach-session", "-t", "waiting"],
                              stdin=slave, stdout=slave, stderr=slave, env=env, start_new_session=True)
    os.close(slave)
    output = bytearray()
    try:
        deadline = time.monotonic() + 5
        while b"WAITING-ROOM" not in output and time.monotonic() < deadline:
            probe.read_terminal(master, output)
        assert b"WAITING-ROOM" in output
        pid = tmux(sockets[0], "display-message", "-p", "-t", waiting_pane, "#{pid}").stdout.strip()
        env.update(TMUX=f"{sockets[0]},{pid},1", TMUX_PANE=waiting_pane)
        result = subprocess.run([record["launcher"]["script"], "attach"],
                                env=env, capture_output=True, text=True, timeout=5)
        assert result.returncode == 0, result.stderr
        clients = tmux(sockets[0], "list-clients", "-F", "#{client_pid}:#{session_name}").stdout.splitlines()
        assert clients == [f"{viewer.pid}:agent"], "reuse the existing client, do not nest another viewer"
    finally:
        tmux(sockets[0], "detach-client", "-t", viewer_tty, check=False)
        probe.wait_terminal_exit(viewer, master, output, timeout=5)
        os.close(master)


@pytest.mark.parametrize("other_server", [False, True])
def test_attach_reads_writes_and_disconnects_from_recorded_server(servers, other_server):
    record, sockets = servers
    master, slave = pty.openpty()
    viewer_tty = os.ttyname(slave)
    viewer = subprocess.Popen([record["launcher"]["script"], "attach"], stdin=slave, stdout=slave, stderr=slave,
                              env=viewer_environment(record, sockets, other_server=other_server), start_new_session=True)
    os.close(slave)
    output = bytearray()

    def see(marker):
        deadline = time.monotonic() + 5
        while marker not in output and time.monotonic() < deadline:
            if select.select([master], [], [], 0.05)[0]:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    pytest.fail(f"viewer closed before {marker!r}: {output!r}")
                assert chunk, output
                output.extend(chunk)
        assert marker in output, output

    try:
        see(b"AGENT-READY")
        assert b"WRONG-SERVER" not in output
        os.write(master, b"hello\n")
        see(b"received:hello")
        # Detach this viewer. The agent pane and the other server must survive.
        tmux(sockets[0], "detach-client", "-t", viewer_tty)
        assert probe.wait_terminal_exit(viewer, master, output, timeout=5) == 0
        assert tmux(sockets[0], "show-options", "-p", "-v", "-t", "%0", "@safeyolo_launch_id").stdout.strip() == record["launch_id"]
        assert "received:hello" in tmux(sockets[0], "capture-pane", "-p", "-t", "%0").stdout
        assert "WRONG-SERVER" in tmux(sockets[1], "capture-pane", "-p", "-t", "%0").stdout
    finally:
        os.close(master)
        if viewer.poll() is None:
            viewer.terminate()
        viewer.wait(timeout=5)


def test_missing_server_has_actionable_error_without_fallback(servers):
    record, sockets = servers
    tmux(sockets[0], "kill-server")
    result = subprocess.run([record["launcher"]["script"], "attach"], text=True, capture_output=True,
                            env=viewer_environment(record, sockets, other_server=True))
    assert result.returncode != 0
    assert f"Cannot reach agent pane %0 on tmux server {sockets[0]}" in result.stderr
    assert "WRONG-SERVER" in tmux(sockets[1], "capture-pane", "-p", "-t", "%0").stdout


@pytest.mark.parametrize("nested", [False, True])
def test_detach_keys_return_to_controls_and_preserve_outer_viewer(servers, native_agent, nested):
    advice = subprocess.run([str(native_agent["cli"]), "agent", "launch", "--help"],
                            capture_output=True, text=True, check=True).stdout
    advice = " ".join(advice.split())
    assert "Ctrl-b then d" in advice
    assert "existing tmux session, press Ctrl-b twice then d instead" in advice
    record, sockets = servers
    env = viewer_environment(record, sockets, other_server=False)
    command = shlex.join([record["launcher"]["script"], "attach"])
    command += "; printf '\\nHOST-CONTROLS\\n'; read -r line"
    if nested:
        arguments = ["env", *(f"{key}={env[key]}" for key in (
            "SAFEYOLO_CONFIG_DIR", "SAFEYOLO_AGENT_NAME", "SAFEYOLO_LAUNCH_ID",
            "SAFEYOLO_TMUX_SESSION", "SAFEYOLO_LAUNCH_PANE", "SAFEYOLO_TMUX_SOCKET", "TERM")),
                     "bash", "-c", command]
        tmux(sockets[1], "new-session", "-d", "-s", "controls", shlex.join(arguments))
        arguments = ["tmux", "-S", str(sockets[1]), "attach-session", "-t", "controls"]
    else:
        arguments = ["bash", "-c", command]
    master, slave = pty.openpty()
    viewer = subprocess.Popen(arguments, stdin=slave, stdout=slave, stderr=slave,
                              env=env, start_new_session=True)
    os.close(slave)
    output = bytearray()
    try:
        deadline = time.monotonic() + 5
        while b"AGENT-READY" not in output and time.monotonic() < deadline:
            probe.read_terminal(master, output)
        assert b"AGENT-READY" in output, output
        # Observe each prefix before the next key, as separate human presses.
        # A burst can trigger tmux's assume-paste-time heuristic.
        def prefix_ready(socket):
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if tmux(socket, "list-clients", "-F", "#{client_key_table}").stdout.strip() == "prefix":
                    return
                probe.read_terminal(master, output)
            pytest.fail(f"tmux prefix was not received: {output!r}")

        os.write(master, b"\x02")
        if nested:
            prefix_ready(sockets[1])
            os.write(master, b"\x02")
        prefix_ready(sockets[0])
        os.write(master, b"d")
        deadline = time.monotonic() + 5
        while b"HOST-CONTROLS" not in output and time.monotonic() < deadline:
            probe.read_terminal(master, output)
            if viewer.poll() is not None:
                break
        assert b"HOST-CONTROLS" in output, output
        assert viewer.poll() is None, "the operator's outer viewer must stay attached"
        assert tmux(sockets[0], "list-clients", "-F", "#{client_pid}").stdout.strip() == ""
        assert tmux(sockets[0], "show-options", "-p", "-v", "-t", "%0",
                    "@safeyolo_launch_id").stdout.strip() == record["launch_id"]
        if nested:
            assert tmux(sockets[1], "list-clients", "-F", "#{client_pid}").stdout.strip() == str(viewer.pid)
    finally:
        viewer.terminate()
        probe.wait_terminal_exit(viewer, master, output, timeout=5)
        os.close(master)
