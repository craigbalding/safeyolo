"""Lab, ingress and ephemeral-instance contracts consume matching native binaries.

These are the existing command and transport journeys. Private storage and
runtime state tests stay in their Rust components. This module invokes no Cargo.
"""

from __future__ import annotations

import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import tomllib
from contextlib import contextmanager
from pathlib import Path

import pytest

from tests.blackbox.native_credentials import native_cli
from tests.proxy_contracts.harness import child_process, request
from tests.proxy_contracts.test_native_human_cli import selected_cli

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def tmp_path(tmp_path_factory):
    # Short names keep owned Unix socket paths within Linux and macOS limits.
    return tmp_path_factory.mktemp("j")


@pytest.fixture(scope="module")
def binaries():
    cli = selected_cli()
    proxy = Path(os.environ.get("SAFEYOLO_RUST_PROXY", cli.with_name("safeyolo-proxy")))
    native_cli(cli, proxy=proxy, revision=os.environ.get("SAFEYOLO_BUILD_REVISION"))
    coord = cli.with_name("safeyolo-coord")
    identities = [subprocess.run([str(binary), "--version"], check=True, capture_output=True,
                                 text=True, timeout=10).stdout.split()[2:]
                  for binary in (cli, coord)]
    assert identities[0] == identities[1], "Native Coord and CLI source/profile identities differ"
    return {"safeyolo": cli, "safeyolo-proxy": proxy, "safeyolo-coord": coord}


def cli(binaries, root, *arguments, isolated_path=False):
    environment = dict(os.environ, SAFEYOLO_DANGEROUSLY_ALLOW_ROOT="1")
    if isolated_path:
        environment.pop("PYTHONPATH", None)
        environment["PATH"] = "/usr/bin:/bin"
    return subprocess.run([str(binaries["safeyolo"]), "--instance-dir", str(root), *arguments],
                          env=environment, capture_output=True, text=True, timeout=30)


def success(result):
    assert result.returncode == 0, (result.args, result.stdout, result.stderr)
    return result


def wait_file(root, name, process, timeout=15):
    deadline = time.monotonic() + timeout
    while not (root / name).is_file():
        assert process.poll() is None, (root / "process.log").read_text()
        assert time.monotonic() < deadline, f"Timed out waiting for {name}"
        time.sleep(0.02)


@contextmanager
def instance(binaries, root):
    success(cli(binaries, root, "init"))
    config = root / "config.toml"
    config.write_text(config.read_text().replace("admin_port = 9090", "admin_port = 0"))
    runtime = root / "runtime"
    (runtime / "bin").mkdir(parents=True)
    for name, binary in binaries.items():
        (runtime / "bin" / name).symlink_to(binary)
    (root / "bin").symlink_to(runtime / "bin")
    with child_process([str(binaries["safeyolo-proxy"]), "--config", str(config)], root, os.environ) as peer:
        wait_file(root, "data/ready.json", peer)
        wait_file(root, "data/proxy-process.json", peer)
        yield runtime, peer


def ephemeral_command(binaries, root, runtime, script, *, reuse=False):
    command = [str(binaries["safeyolo"]), "--dangerously-allow-root", "--instance-dir", str(root),
               "instance", "run", "--ephemeral", "--runtime", str(runtime)]
    if reuse:
        command.extend(["--reuse-guest-assets-from", str(root)])
    command.extend(["--", "/bin/sh", "-c", script, "instance-proof", str(root)])
    environment = {key: value for key, value in os.environ.items() if key != "SAFEYOLO_DANGEROUSLY_ALLOW_ROOT"}
    environment.update(SAFEYOLO_CONFIG_DIR=str(root), SAFEYOLO_NATIVE_CONFIG_PATH=str(root / "config.toml"),
                       SAFEYOLO_COORD_DATA_DIR=str(root / "data/coord"), SAFEYOLO_RUNSC_ROOT=str(root / "run"),
                       SAFEYOLO_LOGS_DIR=str(root / "logs"))
    return command, environment


def run_ephemeral(binaries, root, runtime, script, *, reuse=False):
    command, environment = ephemeral_command(binaries, root, runtime, script, reuse=reuse)
    return subprocess.run(command, env=environment, text=True, capture_output=True, timeout=45)


def ephemeral_root(root):
    return Path((root / "selected-root").read_text().strip())


def peer_live(binaries, root, peer):
    assert peer.poll() is None, "Unrelated instance was stopped"
    assert json.loads(success(cli(binaries, root, "status", "--json")).stdout)["proxy_state"] == "running"


START = """
set -eu
printf '%s\\n' "$SAFEYOLO_CONFIG_DIR" > "$1/selected-root"
test "$SAFEYOLO_CONFIG_DIR" != "$1"
test "$SAFEYOLO_COORD_DATA_DIR" = "$SAFEYOLO_CONFIG_DIR/data/coord"
test "$SAFEYOLO_RUNSC_ROOT" = "$SAFEYOLO_CONFIG_DIR/run"
safeyolo-proxy --config "$SAFEYOLO_NATIVE_CONFIG_PATH" > "$SAFEYOLO_CONFIG_DIR/logs/proxy.log" 2>&1 &
while [ ! -f "$SAFEYOLO_CONFIG_DIR/data/ready.json" ] || [ ! -f "$SAFEYOLO_CONFIG_DIR/data/proxy-process.json" ]; do sleep 0.02; done
safeyolo status
"""


@pytest.mark.parametrize("packaged", [False, True])
def test_cleanup_stops_only_the_instances_private_tmux_server(tmp_path, binaries, packaged):
    tmux = shutil.which("tmux")
    assert tmux, "Install the existing tmux test prerequisite"
    root = tmp_path / "instance"
    with instance(binaries, root) as (runtime, peer):
        if packaged:
            (runtime / "libexec").mkdir()
            (runtime / "libexec/tmux").symlink_to(tmux)
            entrypoint = runtime / "bin/tmux"
            entrypoint.write_bytes((REPO / "scripts/tmux_runtime.sh").read_bytes())
            entrypoint.chmod(0o755)
        else:
            (runtime / "bin/tmux").symlink_to(tmux)
        peer_socket = root / "data/peer-tmux.sock"
        try:
            subprocess.run([tmux, "-S", str(peer_socket), "new-session", "-d", "-s", "peer", "sleep 60"], check=True)
            success(run_ephemeral(binaries, root, runtime, """set -eu
printf '%s\\n' "$SAFEYOLO_CONFIG_DIR" > "$1/selected-root"
tmux -S "$SAFEYOLO_CONFIG_DIR/data/tmux.sock" new-session -d -s temporary 'sleep 60'
"""))
            assert not ephemeral_root(root).exists()
            subprocess.run([tmux, "-S", str(peer_socket), "has-session", "-t", "peer"], check=True)
            peer_live(binaries, root, peer)
        finally:
            subprocess.run([tmux, "-S", str(peer_socket), "kill-server"], check=False, capture_output=True)


def test_successful_and_failed_commands_remove_only_the_ephemeral_instance(tmp_path, binaries):
    root = tmp_path / "instance"
    with instance(binaries, root) as (runtime, peer):
        identity = (root / "data/instance_id").read_bytes()
        record = (root / "data/proxy-process.json").read_bytes()
        for code in (0, 37):
            result = run_ephemeral(binaries, root, runtime, f"{START}\nexit {code}")
            assert result.returncode == code, result.stderr
            assert not ephemeral_root(root).exists()
            peer_live(binaries, root, peer)
            assert (root / "data/instance_id").read_bytes() == identity
            assert (root / "data/proxy-process.json").read_bytes() == record


def test_interruption_stops_the_command_group_and_preserves_the_other_instance(tmp_path, binaries):
    root = tmp_path / "instance"
    with instance(binaries, root) as (runtime, peer):
        script = f'{START}\nprintf ready > "$1/command-ready"\ntrap \'\' TERM\nwhile :; do sleep 1; done'
        command, environment = ephemeral_command(binaries, root, runtime, script)
        with child_process(command, root, environment, process_group=True) as runner:
            wait_file(root, "command-ready", runner)
            runner.send_signal(signal.SIGINT)
            assert runner.wait(timeout=20) == 130
        assert not ephemeral_root(root).exists()
        peer_live(binaries, root, peer)


def test_mismatched_process_ownership_retains_the_root_without_signalling_the_peer(tmp_path, binaries):
    root = tmp_path / "instance"
    with instance(binaries, root) as (runtime, peer):
        record = json.loads((root / "data/proxy-process.json").read_text())
        for token in (record["token"], "stale-process-birth"):
            (root / "copied-process.json").write_text(json.dumps({**record, "token": token}))
            result = run_ephemeral(binaries, root, runtime, """set -eu
printf '%s\\n' "$SAFEYOLO_CONFIG_DIR" > "$1/selected-root"
cp "$1/copied-process.json" "$SAFEYOLO_CONFIG_DIR/data/proxy-process.json"
""")
            assert result.returncode != 0
            assert "proxy ownership is unverified" in result.stderr
            retained = ephemeral_root(root)
            assert retained.is_dir()
            peer_live(binaries, root, peer)
            (retained / "data/proxy-process.json").unlink()
            success(cli(binaries, retained, "instance", "cleanup"))
            assert not retained.exists()


def test_reuse_is_explicit_pinned_and_read_only_to_guests(tmp_path, binaries):
    root = tmp_path / "instance"
    with instance(binaries, root) as (runtime, peer):
        source = root / "share"
        (source / "rootfs-tree").mkdir(parents=True)
        (source / "rootfs-tree/marker").write_text("original")
        (source / "cache-paths.txt").write_text("")
        if sys.platform == "darwin":
            for name in ("Image", "initramfs.cpio.gz", "rootfs-base.ext4"):
                (source / name).write_text("fixture")
        (root / "workspace").mkdir()
        success(run_ephemeral(binaries, root, runtime, """set -eu
printf '%s\\n' "$SAFEYOLO_CONFIG_DIR" > "$1/selected-root"
test -f "$SAFEYOLO_CONFIG_DIR/data/ephemeral-instance.json"
test -d "$SAFEYOLO_CONFIG_DIR/share/rootfs-tree" || test -f "$SAFEYOLO_CONFIG_DIR/share/rootfs-base.ext4"
""", reuse=True))
        assert not ephemeral_root(root).exists()
        assert (source / "rootfs-tree/marker").read_bytes() == b"original"
        success(run_ephemeral(binaries, root, runtime, """set -eu
printf '%s\\n' "$SAFEYOLO_CONFIG_DIR" > "$1/selected-root"
! safeyolo agent create bad --workspace "$1/share"
safeyolo agent create test --workspace "$1/workspace" --mount "$1/share:/source:ro"
! safeyolo agent configure test --mount "$1/share:/source"
cat "$SAFEYOLO_CONFIG_DIR/data/ephemeral-instance.json" > "$1/manifest-copy"
printf changed > "$1/share/rootfs-tree/marker"
printf changed > "$1/share/rootfs-base.ext4"
if safeyolo agent start test --sandbox-only > "$1/start-out" 2> "$1/start-error"; then exit 90; fi
grep 'reused guest asset changed' "$1/start-error"
""", reuse=True))
        assert not ephemeral_root(root).exists()
        assets = json.loads((root / "manifest-copy").read_text())["assets"]
        assert assets and all(len(asset["sha256"]) == 64 for asset in assets)
        assert (source / "rootfs-tree/marker").read_bytes() == b"changed"
        peer_live(binaries, root, peer)


def test_instance_paths_cannot_be_redirected_to_another_instances_data(tmp_path, binaries):
    root = tmp_path / "instance"
    with instance(binaries, root) as (runtime, peer):
        success(run_ephemeral(binaries, root, runtime, """set -eu
printf '%s\\n' "$SAFEYOLO_CONFIG_DIR" > "$1/selected-root"
cp "$SAFEYOLO_NATIVE_CONFIG_PATH" "$SAFEYOLO_CONFIG_DIR/original.toml"
printf '\\ndata_dir = "%s/data"\\n' "$1" >> "$SAFEYOLO_NATIVE_CONFIG_PATH"
if safeyolo coord stop > "$1/redirect-out" 2> "$1/redirect-error"; then exit 91; fi
grep 'ephemeral instance path escapes' "$1/redirect-error"
cp "$SAFEYOLO_CONFIG_DIR/original.toml" "$SAFEYOLO_NATIVE_CONFIG_PATH"
rm "$SAFEYOLO_NATIVE_CONFIG_PATH"
ln -s "$1/config.toml" "$SAFEYOLO_NATIVE_CONFIG_PATH"
if safeyolo coord stop > "$1/symlink-out" 2> "$1/symlink-error"; then exit 92; fi
grep 'ephemeral config path escapes' "$1/symlink-error"
rm "$SAFEYOLO_NATIVE_CONFIG_PATH"
cp "$SAFEYOLO_CONFIG_DIR/original.toml" "$SAFEYOLO_NATIVE_CONFIG_PATH"
"""))
        assert not ephemeral_root(root).exists()
        peer_live(binaries, root, peer)


@pytest.mark.parametrize("through_alias", [False, True])
def test_named_foreground_binding_reloads_stops_and_restarts_on_the_same_address(tmp_path, binaries, through_alias):
    root = tmp_path / "instance"
    for name in ("data", "logs", "services", "builtin-services"):
        (root / name).mkdir(parents=True)
    (root / "data/instance_id").write_text("sy-" + "b" * 32)
    (root / "data/admin_token").write_text("owned-foreground-admin-token")
    (root / "data/agent_token").write_text("owned-foreground-token")
    (root / "policy.toml").write_text("[hosts.'*']\negress='deny'\n")

    def write_config(reload, listen):
        source = (f"admin_port=0\nflow_store_enabled=false\ncircuit_state_file=''\nreload_id='{reload}'\n"
                  "[[listeners]]\nagent_id='mobile'\nsocket_path='mobile.sock'\n")
        if listen:
            source += f"[[ingress_bindings]]\nname='mobile-test'\nlisten='{listen}'\nagent='mobile'\n"
        (root / "config.toml").write_text(source)

    def ready(process, reload):
        deadline = time.monotonic() + 10
        while True:
            try:
                marker = json.loads((root / "data/ready.json").read_text())
                if marker["reload_id"] == reload:
                    return marker
            except (FileNotFoundError, json.JSONDecodeError):
                pass  # The proxy atomically replaces its readiness record on reload.
            assert process.poll() is None, (root / "process.log").read_text()
            assert time.monotonic() < deadline, (root / "process.log").read_text()
            time.sleep(0.02)

    def health(address):
        host, port = address.rsplit(":", 1)
        connection = http.client.HTTPConnection(host, int(port), timeout=3)
        try:
            connection.request("GET", "http://_safeyolo.proxy.internal/health",
                               headers={"Authorization": "Bearer owned-foreground-token"})
            response = connection.getresponse()
            assert response.status == 200
            return json.loads(response.read())
        finally:
            connection.close()

    config = root / "config.toml"
    if through_alias:
        (tmp_path / "config-alias").symlink_to(root, target_is_directory=True)
        config = tmp_path / "config-alias/config.toml"
    write_config("initial", "127.0.0.1:0")
    with child_process([str(binaries["safeyolo-proxy"]), "--config", str(config)], root, os.environ) as process:
        initial = ready(process, "initial")
        selected_socket = root / "mobile.sock"
        original = selected_socket.stat()
        identity = (original.st_dev, original.st_ino)
        binding = initial["ingress_bindings"][0]
        assert binding["name"] == "mobile-test" and binding["agent"] == "mobile"
        address = binding["address"]
        assert health(address)["agent_api"] == "ok"
        write_config("removed", None)
        process.send_signal(signal.SIGHUP)
        assert ready(process, "removed")["ingress_bindings"] == []
        with socket.socket() as connection:
            with pytest.raises(OSError):
                connection.connect(("127.0.0.1", int(address.rsplit(":", 1)[1])))
        current = selected_socket.stat()
        assert (current.st_dev, current.st_ino) == identity
        assert request(str(selected_socket), "http://_safeyolo.proxy.internal/health",
                       headers={"Authorization": "Bearer owned-foreground-token"})[0] == 200
        write_config("restarted", address)
        process.send_signal(signal.SIGHUP)
        assert ready(process, "restarted")["ingress_bindings"][0]["address"] == address
        assert health(address)["agent_api"] == "ok"
        current = selected_socket.stat()
        assert (current.st_dev, current.st_ino) == identity
        process.terminate()
        assert process.wait(timeout=15) == 0
    assert not (root / "data/ready.json").exists()
    assert not selected_socket.exists()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", int(address.rsplit(":", 1)[1])))


def test_help_retains_lab_factory_and_operator_coord(tmp_path, binaries):
    for arguments, expected in ((["lab", "--help"], "lab [--objective TEXT]"),
                                (["factory", "check", "--help"], "factory check FILE"),
                                (["coord", "send", "--help"], "coord send")):
        assert expected in success(cli(binaries, tmp_path, *arguments, isolated_path=True)).stdout
    assert not (tmp_path / "config.toml").exists()


def test_unrelated_agents_and_cancelled_creation_are_preserved(tmp_path, binaries):
    root, workspace = tmp_path / "instance", tmp_path / "workspace"
    success(cli(binaries, root, "init", isolated_path=True))
    workspace.mkdir()
    (workspace / "marker").write_text("peer")
    success(cli(binaries, root, "agent", "create", "peer", "--workspace", str(workspace), isolated_path=True))
    policy = (root / "policy.toml").read_bytes()
    result = cli(binaries, root, "lab", "--agent", "peer", "--objective", "compare a request", "--yes", isolated_path=True)
    assert result.returncode != 0 and "not owned" in result.stderr
    assert (root / "policy.toml").read_bytes() == policy
    assert cli(binaries, root, "lab", "--workspace", str(workspace), "--objective", "compare a request", isolated_path=True).returncode != 0
    assert (root / "policy.toml").read_bytes() == policy
    assert (workspace / "marker").read_text() == "peer"
    assert not (root / "labs/safeyolo-lab").exists()


def test_failed_preparation_retains_one_lab_and_truthful_stopped_status(tmp_path, binaries):
    root, workspace = tmp_path / "instance", tmp_path / "workspace"
    success(cli(binaries, root, "init", isolated_path=True))
    # Supply the preflight inputs but omit guest identity sidecars. Preparation
    # must fail after the Lab has its durable agent and recovery state.
    (root / "assets/guest").mkdir(parents=True)
    guest_coord = binaries["safeyolo-coord"]
    if sys.platform == "darwin":
        guest_inputs = Path(os.environ.get("SAFEYOLO_GUEST_ARTIFACTS", REPO / "guest/command/target/release"))
        guest_coord = guest_inputs / "safeyolo-coord"
    shutil.copyfile(guest_coord, root / "assets/guest/safeyolo-coord")
    for name in ("safeyolo", "safeyolo-lab-controller"):
        shutil.copytree(REPO / "cli/src/safeyolo/agent_context/skills" / name, root / "assets/skills" / name)
    if sys.platform == "linux":
        (root / "bin").mkdir()
        for name in ("safeyolo", "safeyolo-proxy"):
            target = root / "bin" / name
            shutil.copyfile(binaries[name], target)
            target.chmod(0o755)
    workspace.mkdir()
    result = cli(binaries, root, "lab", "--agent", "experiment", "--workspace", str(workspace),
                 "--objective", "compare $(literal) request", "--yes", isolated_path=True)
    assert result.returncode != 0 and "Runtime: ready" not in result.stdout
    before = tomllib.loads((root / "policy.toml").read_text())
    assert "agents" in before, (result.stdout, result.stderr)
    assert len(before["agents"]) == 1
    identifier = before["agents"]["experiment"]["agent_id"]
    assert (root / "agents/experiment/home/.safeyolo-command").read_bytes().startswith(b"#!/usr/bin/env bash")
    assert cli(binaries, root, "lab", isolated_path=True).returncode != 0
    after = tomllib.loads((root / "policy.toml").read_text())
    assert len(after["agents"]) == 1 and after["agents"]["experiment"]["agent_id"] == identifier
    status = json.loads(success(cli(binaries, root, "lab", "--status", "--json", isolated_path=True)).stdout)
    assert status["lab"]["objective"] == "compare $(literal) request"
    assert status["runtime"]["runtime_state"] == "stopped" and status["guest"] is None
    evidence = root / "agents/experiment/home/.safeyolo/lab-evidence"
    evidence.mkdir()
    (evidence / "marker").write_text("retained")
    result = success(cli(binaries, root, "lab", "--teardown", isolated_path=True))
    assert "experiment stopped. Workspace, authentication and evidence retained." in result.stdout
    assert (evidence / "marker").read_text() == "retained"
    assert tomllib.loads((root / "policy.toml").read_text()) == after


def test_missing_recovery_and_conflicting_modes_do_not_provision_anything(tmp_path, binaries):
    root = tmp_path / "instance"
    success(cli(binaries, root, "init", isolated_path=True))
    policy = (root / "policy.toml").read_bytes()
    for arguments in (["lab", "--recover"], ["lab", "--status", "--teardown"], ["lab", "--json"],
                      ["lab", "--keep-agent"], ["lab", "--objective", "compare a request", "--workspace", str(tmp_path),
                                               "--nested-assets", str(tmp_path / "missing-inputs"), "--yes"]):
        assert cli(binaries, root, *arguments, isolated_path=True).returncode != 0
    assert (root / "policy.toml").read_bytes() == policy
    assert not (root / "labs").exists()
    assert json.loads(success(cli(binaries, root, "lab", "--status", "--json", isolated_path=True)).stdout)["managed"] is False
