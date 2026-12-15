"""Admin agent lifecycle through native processes with Python unavailable.

The controlled backend retains real namespace and process ownership checks.
These are the public-interface assertions formerly in command_centre_lifecycle.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.blackbox.native_credentials import native_cli
from tests.proxy_contracts.desktop import host_request, wait_for
from tests.proxy_contracts.harness import child_process, wait_ready
from tests.proxy_contracts.owned_run import executable, install_runtime, owned_run
from tests.proxy_contracts.test_native_policy_cli import native_inputs

REPO = Path(__file__).resolve().parents[2]
TOKEN = "native-lifecycle-token"
AGENT = "ag-11111111111111111111111111111111"
pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux namespace and /proc ownership contract")


def write_json(path, value):
    path.write_text(json.dumps(value))


def policy(instance, launcher="supervisor", extra=""):
    (instance.root / "policy.toml").write_text(
        f'[agents.alice]\nagent_id="{AGENT}"\nfolder={json.dumps(str(instance.root / "workspace"))}\n'
        f'launcher={json.dumps(launcher)}\n{extra}'
    )


@contextmanager
def backend(instance):
    generation = uuid.uuid4().hex
    (instance.root / "run-id").write_text(f"safeyolo-{generation}")
    with owned_run(instance.root, name="alice", generation=generation) as process:
        yield process


@pytest.fixture
def lifecycle(tmp_path, monkeypatch):
    artifacts = native_inputs()[0]
    proxy = Path(os.environ.get("SAFEYOLO_RUST_PROXY", artifacts / "safeyolo-proxy")).resolve()
    cli = native_cli(Path(os.environ.get("SAFEYOLO_NATIVE_CLI", artifacts / "safeyolo")), proxy=proxy)
    root = tmp_path / "instance"
    for path in ("workspace", "agents/alice/config-share", "agents/alice/home", "data", "bin"):
        (root / path).mkdir(parents=True, exist_ok=True)
    (root / "config.toml").write_text("audit_log_path='audit.jsonl'\n")
    (root / "token").write_text(TOKEN)
    (root / "data/instance_id").write_text("sy-22222222222222222222222222222222\n")
    (root / "native-policy.toml").write_text(
        '[[permissions]]\naction="network:request"\nresource="*"\neffect="allow"\n'
    )
    install_runtime(root, (REPO / "tests/fixtures/agent-lifecycle-runsc.sh").read_text())
    environment = dict(os.environ, PATH=str(root / "bin"), SAFEYOLO_CONFIG_DIR=str(root),
                       SAFEYOLO_LOG_PATH=str(root / "audit.jsonl"),
                       SAFEYOLO_OPERATOR_INSTANCE_ID_FILE=str(root / "data/instance_id"),
                       SAFEYOLO_CLI_PYTHON="/no/python/interpreter")
    # The proxy and its children use only this fixture's configuration and tools.
    environment.pop("TMUX", None)
    environment.pop("SAFEYOLO_RUNSC_ROOT", None)
    for key in ("PATH", "SAFEYOLO_CONFIG_DIR", "SAFEYOLO_LOG_PATH"):
        monkeypatch.setenv(key, environment[key])
    instance = SimpleNamespace(root=root, cli=cli, environment=environment)
    policy(instance)
    # Keep the Unix socket short even under a long CI runner temporary path.
    with tempfile.TemporaryDirectory(prefix="sy-lifecycle-") as sockets:
        socket_path = Path(sockets) / "alice.sock"
        ready = root / "ready.json"
        configuration = {
            "listeners": [{"agent_id": "alice", "socket_path": str(socket_path)}],
            "policy_file": str(root / "native-policy.toml"), "data_dir": str(root / "data"),
            "admin_port": 0, "admin_api_token_file": str(root / "token"),
            "readiness_file": str(ready), "flow_store_enabled": False,
            "audit_log_path": str(root / "audit.jsonl"),
        }
        write_json(root / "proxy.json", configuration)
        with child_process([str(proxy), "--config", str(root / "proxy.json")], root, environment) as process:
            wait_ready(process, [ready, socket_path], root / "process.log",
                       readiness_file=ready, expected_backend="rust-m2")
            instance.port = json.loads(ready.read_text())["admin_port"]
            yield instance


def admin(instance, method, path, status=200):
    code, _, raw = host_request(instance.port, method, path, headers={"Authorization": f"Bearer {TOKEN}"})
    result = json.loads(raw)
    assert code == status, result
    return result


def assert_stopped(instance, process):
    assert process.wait(timeout=3) is not None
    for path in ("userns.pid", "container.pid"):
        assert not (instance.root / "agents/alice" / path).exists()


def test_admin_lists_starts_observes_and_stops_without_python(lifecycle):
    """Preserve launch reuse, unknown-owner refusal, audit and owned stop cleanup."""
    instance = lifecycle
    root = instance.root
    home = root / "agents/alice/home"
    state_path = home / ".safeyolo-command-supervisor.json"
    launch_path = root / "agents/alice/current-launch.json"
    start, stop = f"/admin/agents/{AGENT}/start", f"/admin/agents/{AGENT}/stop"
    with backend(instance) as process:
        listed = admin(instance, "GET", "/admin/agents")["agents"][0]
        assert {key: listed[key] for key in ("agent_id", "sandbox_state", "control_state", "exec", "agent_state")} == {
            "agent_id": AGENT, "sandbox_state": "running", "control_state": "ready", "exec": True, "agent_state": "stopped",
        }
        started = admin(instance, "POST", start)
        assert started["agent_state"] == "starting"
        assert (root / "agents/alice/config-share/command-supervisor-enabled").is_file()
        launch = json.loads(launch_path.read_text())
        assert launch["launcher"]["kind"] == "supervisor" and launch["state"] == "managed"
        assert admin(instance, "GET", "/admin/agents")["agents"][0]["agent_state"] == "starting"
        reused = admin(instance, "POST", start)
        assert reused["launch_id"] == started["launch_id"] and reused["agent_state"] == "starting"

        original_state, original_launch = state_path.read_bytes(), launch_path.read_bytes()
        (root / "refuse-supervisor-check").touch()
        (root / "coding-agent-running").touch()
        assert admin(instance, "GET", "/admin/agents")["agents"][0]["agent_state"] == "unknown"
        assert "unknown" in json.dumps(admin(instance, "POST", start, 409))
        assert state_path.read_bytes() == original_state and launch_path.read_bytes() == original_launch
        (root / "refuse-supervisor-check").unlink()
        (root / "coding-agent-running").unlink()

        def acknowledge_stop():
            fence_path = home / ".safeyolo-command-supervisor.stop"
            wait_for("guest stop fence", fence_path.exists, timeout=3)
            state, fence = json.loads(state_path.read_text()), json.loads(fence_path.read_text())
            assert fence["supervision_id"] == state["supervision_id"]
            state.update(state="stopped", command_pid=None, command_start_token=None)
            temporary = home / "acknowledged.json"
            write_json(temporary, state)
            temporary.replace(state_path)

        with ThreadPoolExecutor(max_workers=1) as executor:
            acknowledgement = executor.submit(acknowledge_stop)
            stopped = admin(instance, "POST", stop)
            acknowledgement.result(timeout=5)
        assert stopped["sandbox_state"] == stopped["agent_state"] == "stopped"
        assert stopped.get("command_stop_warning") is None
        assert (home / ".safeyolo-command-supervisor.stop").is_file()
        assert not (root / "agents/alice/config-share/command-supervisor-enabled").exists()
        assert (root / "stopped").exists()
        assert_stopped(instance, process)
        audit = (root / "audit.jsonl").read_text()
        assert "agent.started" in audit and "agent.stopped" in audit

    (root / "stopped").unlink()
    with backend(instance) as process, subprocess.Popen(["/bin/sleep", "15"]) as unrelated:
        try:
            pid = unrelated.pid
            ticks = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            write_json(state_path, {
                "schema_version": 1, "name": "alice", "command": "sleep", "state": "running",
                "runtime_owner": "host", "supervisor_pid": pid, "supervisor_start_token": f"linux:{boot}:{pid}:{ticks}",
            })
            stopped = admin(instance, "POST", stop)
            assert "ownership is unverified" in stopped["command_stop_warning"]
            assert unrelated.poll() is None, "unrelated host process was signaled"
            assert stopped["sandbox_state"] == "stopped"
            assert_stopped(instance, process)
        finally:
            unrelated.terminate()
            unrelated.wait(timeout=3)

    (root / "stopped").unlink()
    with backend(instance):
        bob = root / "bob-writable"
        bob.mkdir()
        script = bob / "host-launch.sh"
        executable(script, f"#!/bin/sh\ntouch '{root / 'ran-script'}'\n")
        policy(instance, str(script), f'\n[agents.bob]\nagent_id="ag-33333333333333333333333333333333"\nmounts=["{bob}:/mnt/shared"]\n')
        terminal = json.loads(original_state)
        context = json.loads((root / "agents/alice/config-share/host-launch-context.json").read_text())
        terminal.update(generation=context["generation"], state="failed")
        write_json(state_path, terminal)
        launch = json.loads(launch_path.read_text())
        launch["state"] = "failed"
        write_json(launch_path, launch)
        assert "agent-writable mount" in json.dumps(admin(instance, "POST", start, 500))
        assert not (root / "ran-script").exists()
        launch["launcher"] = {"kind": "script", "script": str(script)}
        write_json(launch_path, launch)
        assert "agent-writable mount" in json.dumps(admin(instance, "POST", stop, 500))
        assert not (root / "ran-script").exists()


def test_tmux_launch_preserves_selected_instance_and_restores_server_environment(lifecycle):
    """Exercise fresh and stale tmux servers with both maintained launch scripts."""
    if not Path("/usr/bin/tmux").is_file():
        pytest.skip("optional tmux launcher is unavailable")
    instance = lifecycle
    root = instance.root
    launch_path = root / "agents/alice/current-launch.json"
    session = f"safeyolo-lifecycle-{os.getpid()}"
    (root / "config.toml").write_text(f'[agent_launcher]\ntmux_session="{session}"\n')
    for name in ("tmux", "dirname"):
        (root / "bin" / name).symlink_to(f"/usr/bin/{name}")
    (root / "bin/safeyolo").symlink_to(instance.cli)
    launchers = root / "assets/launchers"
    launchers.mkdir(parents=True)
    for name in ("tmux-window.sh", "tmux-pane.sh", "tmux-common.sh"):
        shutil.copy2(REPO / "cli/src/safeyolo/launchers" / name, launchers / name)

    def tmux(*args, environment=None):
        result = subprocess.run(["/usr/bin/tmux", "-S", str(root / "data/tmux.sock"), *args],
                                env=environment or instance.environment, capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, result.stderr
        return result.stdout

    def start_and_stop(launcher):
        policy(instance, launcher)
        launch_path.unlink(missing_ok=True)
        (root / "stopped").unlink(missing_ok=True)
        with backend(instance) as process:
            admin(instance, "POST", f"/admin/agents/{AGENT}/start")
            wait_for("tmux coding agent running", lambda: admin(instance, "GET", "/admin/agents")["agents"][0]["agent_state"] == "running", timeout=8)
            runner = json.loads(launch_path.read_text())["runner_pid"]
            environment = Path(f"/proc/{runner}/environ").read_bytes().split(b"\0")
            assert f"SAFEYOLO_CONFIG_DIR={root}".encode() in environment
            assert not any(entry.startswith(b"SAFEYOLO_RUNSC_ROOT=") for entry in environment)
            stopped = admin(instance, "POST", f"/admin/agents/{AGENT}/stop")
            assert stopped["sandbox_state"] == "stopped" and (root / "stopped").exists()
            assert_stopped(instance, process)

    try:
        start_and_stop("tmux-window")
        # A fresh server can exit after its last window closes on Admin stop.
        subprocess.run(["/usr/bin/tmux", "-S", str(root / "data/tmux.sock"), "kill-server"],
                       env=instance.environment, capture_output=True, timeout=10)
        stale = dict(instance.environment, SAFEYOLO_CONFIG_DIR="/old-instance", SAFEYOLO_RUNSC_ROOT="/old-runsc")
        tmux("new-session", "-d", "-s", session, "/bin/sleep", "60", environment=stale)
        for key, value in (("SAFEYOLO_CONFIG_DIR", "/old-instance"), ("SAFEYOLO_RUNSC_ROOT", "/old-runsc")):
            assert tmux("show-environment", "-g", key) == f"{key}={value}\n"
        original = tmux("show-options", "-gqv", "update-environment")
        for launcher in ("tmux-window", "tmux-pane"):
            start_and_stop(launcher)
            assert tmux("show-options", "-gqv", "update-environment") == original
            assert "safeyolo-agent-" not in tmux("list-sessions")
    finally:
        subprocess.run(["/usr/bin/tmux", "-S", str(root / "data/tmux.sock"), "kill-server"],
                       env=instance.environment, capture_output=True, timeout=10)
