"""Installed host commands consume matching CLI and proxy executables.

These public process assertions do not compile Rust. Private vault and runtime
logic retains its Rust owners. Rootfs remapping has an opt-in Rust contract.
"""

from __future__ import annotations

import fcntl
import http.client
import json
import os
import shlex
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
import tomlkit

from tests.blackbox.harness.process_identity import child_exited, process_start_token
from tests.blackbox.native_credentials import native_cli
from tests.proxy_contracts.harness import child_process, connection, request
from tests.proxy_contracts.owned_run import install_runtime, owned_run, subordinate_bases
from tests.proxy_contracts.scenarios import origin_server
from tests.proxy_contracts.test_native_coord_operator import terminal
from tests.proxy_contracts.test_native_human_cli import selected_cli

REPO = Path(__file__).resolve().parents[2]
LINUX = pytest.mark.skipif(sys.platform != "linux", reason="Linux process ownership")


@pytest.fixture
def tmp_path(tmp_path_factory):
    # Keep owned Unix socket paths within Linux and macOS limits.
    return tmp_path_factory.mktemp("host")


@pytest.fixture(scope="module", autouse=True)
def matching_binaries():
    binary = selected_cli().resolve()
    proxy = Path(os.environ.get("SAFEYOLO_RUST_PROXY", binary.with_name("safeyolo-proxy")))
    native_cli(binary, proxy=proxy, revision=os.environ.get("SAFEYOLO_BUILD_REVISION"))
    with pytest.MonkeyPatch.context() as environment:
        if "SAFEYOLO_NATS_TEST_INSTANCE" not in os.environ:
            environment.setenv("SAFEYOLO_NATS_TEST_INSTANCE", "native-host-contracts")
        yield


def cli(root, *arguments, human=False, environment=None, config=None, **options):
    selection = ["--config", str(config)] if config else ["--instance-dir", str(root)]
    return subprocess.run(
        [str(selected_cli()), *selection, *([] if human else ["--json"]), *map(str, arguments)],
        env={**os.environ, "SAFEYOLO_DANGEROUSLY_ALLOW_ROOT": "1", **(environment or {})},
        capture_output=True, text=True, timeout=30, **options,
    )


def value(result):
    assert result.returncode == 0, (result.args, result.stdout, result.stderr)
    return json.loads(result.stdout)


def initialize(root):
    value(cli(root, "init"))
    (root / "bin").mkdir()
    for name, binary in (("safeyolo", selected_cli()),
                         ("safeyolo-proxy", Path(os.environ.get("SAFEYOLO_RUST_PROXY", selected_cli().with_name("safeyolo-proxy"))))):
        (root / "bin" / name).symlink_to(binary.resolve())


@pytest.fixture
def root(tmp_path):
    selected = tmp_path / "i"
    initialize(selected)
    return selected


def create(root, workspace, name="marker", *options):
    return value(cli(root, "agent", "create", name, "--workspace", workspace, *options))


def document(path):
    return tomlkit.parse(path.read_text())


def save(path, data):
    path.write_text(tomlkit.dumps(data))


def executable(path, source):
    path.write_text(source)
    path.chmod(0o755)


def record(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, default=str))


def unknown_agent_runtimes(result):
    assert result.returncode == 1, (result.stdout, result.stderr)
    row = next(check for check in json.loads(result.stdout)["checks"] if check["name"] == "Agent runtimes")
    assert row["status"] == "unknown"
    return row["details"]


def credential_terminal(root, *arguments):
    instance = SimpleNamespace(root=root, environment={
        **os.environ, "SAFEYOLO_DANGEROUSLY_ALLOW_ROOT": "1",
        "SAFEYOLO_CONFIG_DIR": str(root / "conflicting selection"),
    })
    return terminal(instance, ["credentials", *arguments])


def assert_credential_delivery(root, workspace, name, expected):
    """Observe exact stored bytes through the real gateway and an owned origin."""
    create(root, workspace, "alice")
    policy = document(root / "policy.toml")
    policy["hosts"]["*"]["unknown_creds"] = "deny"
    # Permit the synthetic terminal value only at this owned origin.
    policy["hosts"]["127.0.0.1"] = {"allow": ["terminal-fixture:*"]}
    policy["credential"] = {"gateway-fixture": {
        "match": [r"\Asgw_[0-9a-f]{64}\Z"], "headers": ["authorization"], "allowed_hosts": ["127.0.0.1"],
    }, "terminal-fixture": {
        "match": [r"\Aq(?: secret value)?\Z"], "headers": ["authorization"], "allowed_hosts": ["127.0.0.1"],
    }}
    save(root / "policy.toml", policy)
    services = root / "services"
    services.mkdir(exist_ok=True)
    (services / "notes.yaml").write_text(json.dumps({
        "schema_version": 1, "name": "notes", "default_host": "127.0.0.1",
        "auth": {"type": "bearer", "allow_http": True},
        "capabilities": {"reader": {"routes": [{"methods": ["GET"], "path": "/notes/*"}]}},
    }))
    path = root / "alice.sock"
    config = document(root / "config.toml")
    config["agent_api_enabled"] = True
    config["listeners"] = [{"agent_id": "alice", "source_id": "10.0.0.2", "socket_path": str(path)}]
    save(root / "config.toml", config)
    with origin_server(capture_heads=True) as origin, running(root):
        status, _, body = request(str(path), "http://_safeyolo.proxy.internal/policy/capabilities", headers={
            "Authorization": "Bearer " + (root / "data/agent_token").read_text().strip(),
        })
        assert status == 200, body
        # Compare the complete public CLI result with its native library owner.
        assert value(cli(root, "policy", "capabilities")) == json.loads(body)
        value(cli(root, "services", "authorize", "alice", "notes", "--credential", name,
                  "--capability", "reader", "--account", "owned", "--host", "127.0.0.1", "--allow-agent-egress"))
        token = value(cli(root, "services", "authorized", "alice"))["services"]["notes"]["token"]
        client = connection(str(path))
        try:
            client.request("GET", f"http://127.0.0.1:{origin.server_address[1]}/notes/one",
                           headers={"Authorization": "Bearer " + token})
            response = client.getresponse()
            body = response.read()
            assert response.status == 200, body
        finally:
            client.close()
        assert b"Authorization: Bearer " + expected.encode() in origin.request_heads[-1].splitlines()
        assert token.encode() not in origin.request_heads[-1]


def test_approved_key_entry_sequence_keeps_secret_bytes_and_commits_only_after_storage_choice(tmp_path, root):
    config = document(root / "config.toml")
    config["preferred_credential_source"] = "local"
    save(root / "config.toml", config)
    spec = json.loads((REPO / "proxy/operator-cli.json").read_text())
    with credential_terminal(root, "add") as (process, descriptor, until):
        until(b"Credential name: ")
        os.write(descriptor, b"docs\r\n")
        shown = until(b"Kind [1/2/3/s/q]: ")
        assert spec["outputs"]["credentials"]["kind"].encode() in shown.replace(b"\r", b"")
        os.write(descriptor, b"perhaps\n")
        until(b"Choose 1, 2, 3, s or q.")
        os.write(descriptor, b" 1 \r")
        until(b"API key (input hidden): ")
        os.write(descriptor, b" q secret value \r\n")
        assert b"q secret value" not in until(b"Storage [1/2/d/q]: ")
        assert not (root / "data/credentials.enc").exists()
        assert not (root / "data/credentials.key").exists()
        os.write(descriptor, b"d\n")
        until(b"Anyone with both files can decrypt the credentials.")
        os.write(descriptor, b"1\n")
        until(b"Stored docs (API key).")
        assert process.wait(timeout=5) == 0
    for name in ("credentials.enc", "credentials.key"):
        assert (root / "data" / name).stat().st_mode & 0o777 == 0o600
    sequence = next(row["transcript"] for row in spec["examples"] if "Stored docs (API key)." in row["transcript"])
    expected = sequence.rsplit("$ safeyolo credentials list\n", 1)[1].split("$\n", 1)[0]
    result = cli(root, "credentials", "list", human=True)
    assert result.returncode == 0 and result.stdout == expected
    assert_credential_delivery(root, tmp_path, "docs", " q secret value ")


def test_unavailable_reference_source_and_name_cancellation_create_no_store_or_preference(root):
    config = document(root / "config.toml")
    config["onepassword_executable"] = str(root / "absent-op")
    save(root / "config.toml", config)
    before = (root / "config.toml").read_bytes()
    with credential_terminal(root, "reference") as (process, descriptor, until):
        shown = until(b"Source [1]: ")
        assert b"Host credential source" in shown
        assert b"1Password - unavailable (op CLI not installed)" in shown
        os.write(descriptor, b"2\n")
        until(b"Choice [q]: ")
        os.write(descriptor, b" Q \r\n")
        shown = until(b"No source or vault was created.")
        # until consumes its buffer, so read the remaining recovery command too.
        if b"credentials reference" not in shown:
            until(b"credentials reference")
        assert process.wait(timeout=5) == 0
    with credential_terminal(root, "reference") as (process, descriptor, until):
        until(b"Source [1]: ")
        os.write(descriptor, b"1\n")
        shown = until(b"Credential name: ")
        os.write(descriptor, b"docs\n")
        shown += until(b"Kind [1/2/3/s/q]: ")
        assert b"Source: SafeYOLO local vault (selected for this operation)." in shown
        os.write(descriptor, b"q\n")
        assert process.wait(timeout=5) == 0
    with credential_terminal(root, "add") as (process, descriptor, until):
        until(b"Credential name: ")
        os.write(descriptor, b" Q \n")
        assert process.wait(timeout=5) == 0
    assert (root / "config.toml").read_bytes() == before
    assert not (root / "data/credentials.enc").exists()
    assert not (root / "data/credentials.key").exists()


def test_credential_hidden_q_is_a_value_and_cancellation_discards_pending_writes(tmp_path, root):
    config = document(root / "config.toml")
    config["preferred_credential_source"] = "local"
    save(root / "config.toml", config)
    with credential_terminal(root, "add", "docs", "--type", "api_key", "--storage", "local") as (process, descriptor, until):
        until(b"API key (input hidden):")
        os.write(descriptor, b"q\r\n")
        until(b"Stored docs (API key).")
        assert process.wait(timeout=5) == 0
    assert_credential_delivery(root, tmp_path, "docs", "q")
    fresh = tmp_path / "fresh"
    initialize(fresh)
    config = document(fresh / "config.toml")
    config["preferred_credential_source"] = "local"
    save(fresh / "config.toml", config)
    with credential_terminal(fresh, "add", "cancelled", "--type", "api_key") as (process, descriptor, until):
        until(b"API key (input hidden):")
        os.write(descriptor, b"private fixture value\r\n")
        assert b"private fixture value" not in until(b"Storage [1/2/d/q]:")
        os.write(descriptor, b"q\r\n")
        assert process.wait(timeout=5) == 0
    with credential_terminal(fresh, "add", "interrupted", "--type", "api_key") as (process, descriptor, until):
        until(b"API key (input hidden):")
        os.write(descriptor, b"\x03")
        assert process.wait(timeout=5) == 130
    assert not (fresh / "data/credentials.enc").exists()
    assert not (fresh / "data/credentials.key").exists()


def test_service_capabilities_without_descriptions_do_not_look_unavailable(root):
    definition = {"schema_version": 1, "name": "notes", "default_host": "notes.safeyolo.internal",
                  "capabilities": {"reader": {"routes": [{"methods": ["GET"], "path": "/notes"}]},
                                   "writer": {"description": "Write saved notes", "routes": [{"methods": ["POST"], "path": "/notes"}]}}}
    (root / "services").mkdir(exist_ok=True)
    (root / "services/notes.yaml").write_text(json.dumps(definition))
    with running(root):
        human = cli(root, "services", "show", "notes", human=True)
        assert human.returncode == 0
        assert "  reader\n" in human.stdout and "  writer  Write saved notes\n" in human.stdout
        assert "unavailable" not in human.stdout
        assert value(cli(root, "services", "show", "notes"))["definition"] == definition


def test_service_reload_readback_retains_accepted_routes_and_reports_backup_recovery(root):
    definition = {"schema_version": 1, "name": "sample-api", "default_host": "sample.invalid",
                  "capabilities": {"reader": {"routes": [{"methods": ["GET"], "path": "/accepted"}]}}}
    primary = root / "services/sample-api.yaml"
    primary.parent.mkdir(exist_ok=True)
    primary.write_text(json.dumps(definition))
    backup = primary.with_name(".sample-api.backup.yaml")

    def readback(status):
        deadline = time.monotonic() + 15
        while True:
            shown = value(cli(root, "services", "show", "sample-api"))
            if shown["catalogue_reload"]["status"] == status:
                return shown
            assert time.monotonic() < deadline, shown
            time.sleep(0.05)

    with running(root):
        accepted = readback("accepted")
        assert accepted["definition_state"] == "accepted"
        backup.write_bytes(primary.read_bytes())
        candidate = json.loads(json.dumps(definition))
        candidate["capabilities"]["reader"]["routes"][0]["path"] = "/saved"
        primary.write_text(json.dumps(candidate))
        rejected = readback("rejected")
        assert rejected["definition"] == definition
        assert rejected["source"] == str(primary)
        assert rejected["catalogue_reload"]["accepted_at"] == accepted["catalogue_reload"]["accepted_at"]
        problem = rejected["catalogue_reload"]["problems"][0]
        assert "duplicate service name" in problem["reason"]
        assert backup.name in problem["reason"] and primary.name in problem["reason"]
        value(cli(root, "policy", "apply", root / "policy.toml"))
        assert value(cli(root, "services", "show", "sample-api"))["catalogue_reload"] == rejected["catalogue_reload"]
        listed = value(cli(root, "services", "list"))
        assert listed["catalogue_reload"] == rejected["catalogue_reload"]
        assert next(row for row in listed["services"] if row["definition"]["name"] == "sample-api")["definition"] == definition
        human = cli(root, "services", "show", "sample-api", human=True)
        assert human.returncode == 0
        for expected in ("rejected", "Accepted runtime definition", backup.name, primary.name,
                         "GET /accepted", "non-YAML suffix", "Source:"):
            assert expected in human.stdout
        assert "GET /saved" not in human.stdout
        human_list = cli(root, "services", "list", human=True)
        assert human_list.returncode == 0
        assert "rejected" in human_list.stdout and backup.name in human_list.stdout and primary.name in human_list.stdout
        instance = SimpleNamespace(root=root, environment={**os.environ, "NO_COLOR": "1"})
        with terminal(instance, ["services", "show", "sample-api"]) as (process, _, until):
            shown = until(b"GET /accepted")
            assert b"rejected" in shown and backup.name.encode() in shown
            assert process.wait(timeout=5) == 0
        backup.rename(backup.with_suffix(".bak"))
        adopted = readback("accepted")
        assert adopted["definition"] == candidate
        assert adopted["catalogue_reload"]["problems"] == []
        assert adopted["catalogue_reload"]["accepted_at"] > accepted["catalogue_reload"]["accepted_at"]
        human = cli(root, "services", "show", "sample-api", human=True)
        assert human.returncode == 0 and "GET /saved" in human.stdout
        assert "rejected" not in human.stdout and "backup" not in human.stdout


def test_publication_failure_preserves_context_and_recovers_to_real_empty_results(tmp_path, root):
    create(root, tmp_path, "builder")
    assert "agent publish NAME" in cli(root, "agent", "publish", "--help", human=True).stdout
    assert "builder" in cli(root, "agent", "list", human=True).stdout
    assert str(root) in cli(root, "status", human=True).stdout
    config = (root / "config.toml").read_bytes()
    for arguments, human in (
        (("agent", "publications", "builder"), True),
        (("agent", "publications", "builder"), False),
        (("agent", "publish", "builder", "--port", "3000", "--audience", "local"), True),
        (("agent", "unpublish", "builder", "--port", "3000", "--audience", "local"), True),
    ):
        failed = cli(root, *arguments, human=human)
        assert failed.returncode == 1
        if human:
            assert failed.stdout == ""
        else:
            report = json.loads(failed.stdout)
            assert report["command"] == "agent publications" and report["ok"] is False
            assert "agent builder" in report["error"]
        for text in ("agent builder", str(root), "--instance-dir ", " status", "agent publications builder", "before repeating a change"):
            assert text in failed.stderr
        assert "No web publications" not in failed.stderr
        assert not (root / "data/ready.json").exists()
        assert (root / "config.toml").read_bytes() == config
    with running(root):
        assert "No web publications for this agent." in cli(root, "agent", "publications", "builder", human=True).stdout
        assert value(cli(root, "agent", "publications", "builder"))["publications"] == []


@pytest.mark.parametrize("storage", ["local", "passphrase"])
def test_host_subscription_import_keeps_provider_files_outside_agent_state(tmp_path, root, storage):
    passphrase = tmp_path / "storage-passphrase"
    passphrase.write_text("synthetic-subscription-storage-passphrase")
    source = tmp_path / "host-login.json"
    source.write_bytes(b'{"private": "synthetic-not-json')
    assert cli(root, "credentials", "import-client", "account", "--client", "codex", "--auth-file", source).returncode
    assert not (root / "data/credentials.key").exists()
    for client, login in (
        ("codex", {"auth_mode": "chatgpt", "tokens": {"access_token": "header.eyJleHAiOjIwMDAwMDAwMDB9.signature",
                                                   "refresh_token": "synthetic-host-codex-refresh", "account_id": "host-account"}}),
        ("claude", {"claudeAiOauth": {"accessToken": "synthetic-host-claude-access", "refreshToken": "synthetic-host-claude-refresh",
                                     "expiresAt": 2000000000000, "scopes": ["user:inference"]}}),
    ):
        source.write_text(json.dumps(login))
        before = source.read_bytes()
        arguments = ["credentials", "import-client", client, "--client", client, "--auth-file", source,
                     "--expires-at", "2020-01-01T00:00:00Z"]
        if not (root / "data/credentials.key").exists():
            refused = cli(root, *arguments)
            assert refused.returncode and "--storage" in refused.stderr
            assert not (root / "data/credentials.key").exists()
            assert not (root / "data/credentials.enc").exists()
        arguments += ["--storage", storage]
        unlock = ["--passphrase-file", passphrase] if storage == "passphrase" else []
        imported = cli(root, *arguments, *unlock)
        assert imported.returncode == 0, imported.stderr
        assert source.read_bytes() == before and not (root / "agents").exists()
        if storage == "passphrase":
            assert cli(root, "credentials", "list").returncode
            ciphertext = (root / "data/credentials.enc").read_bytes()
            wrong = tmp_path / "wrong-passphrase"
            wrong.write_text("synthetic-wrong-passphrase")
            assert cli(root, *arguments, "--passphrase-file", wrong).returncode
            assert (root / "data/credentials.enc").read_bytes() == ciphertext
            assert "credentials unlock" in imported.stderr
        listing = cli(root, "credentials", "list", *unlock)
        rows = value(listing)
        stored = next(row for row in rows if row["name"] == client)
        assert stored["type"] == "oauth2" and stored["expires_at"] == "2020-01-01T00:00:00Z"
        assert "synthetic-host" not in listing.stdout + imported.stdout
    for service in ("codex", "claude"):
        assert (root / f"builtin-services/{service}.yaml").is_file()


@LINUX
@pytest.mark.parametrize("code,keep_running", [(0, False), (0, True), (9, False)])
def test_foreground_exit_stops_only_its_successful_owned_run_and_retains_saved_files(tmp_path, root, code, keep_running):
    created = create(root, tmp_path, "alice", "--command", "true")
    home = root / "agents/alice/home"
    home.mkdir(parents=True, mode=0o700)
    (home / "session").write_text("retained login fixture")
    environment = {"PATH": f"{root / 'bin'}:/usr/bin:/bin"}
    # An ambient runsc root must not replace this fixture's selected root.
    with pytest.MonkeyPatch.context() as settings:
        settings.delenv("SAFEYOLO_RUNSC_ROOT", raising=False)
        with owned_run(root, name="alice", generation=uuid.uuid4().hex) as process:
            runtime = root / "agents/alice/runtime.json"
            record(runtime, {**json.loads(runtime.read_bytes()), "agent_id": created["configuration"]["id"], "state": "running"})
            install_runtime(root, f'''#!/bin/bash
case "$3" in
  state)
    state=running
    [ ! -e '{root}/stopped' ] || state=stopped
    printf '{{"id":"%s","status":"%s"}}\\n' "$4" "$state";;
  exec)
    case "${{@: -1}}" in
      *'observe check') printf stopped;;
      *'observe exec'*) exit {code};;
      *) exit 2;;
    esac;;
  kill|delete) /usr/bin/touch '{root}/stopped';;
  *) exit 2;;
esac
''')
            # The foreground command must also start its selected proxy.
            try:
                result = cli(root, "agent", "start", "alice", "--foreground",
                             *(["--keep-running"] if keep_running else []), human=True, environment=environment)
                assert result.returncode == code, result.stderr
                observed = value(cli(root, "agent", "status", "alice", environment=environment))
                assert observed["exit_code"] == code
                if code == 0 and not keep_running:
                    process.wait(timeout=5)
                    assert observed["runtime_state"] == "stopped" and result.stdout == ""
                else:
                    assert process.poll() is None and observed["runtime_state"] == "running"
                    assert not (root / "stopped").exists()
                assert observed["agent_id"] == created["configuration"]["id"]
                assert (home / "session").read_text() == "retained login fixture"
                assert (root / "policy.toml").is_file()
            finally:
                value(cli(root, "stop", environment=environment))


@LINUX
def test_failed_preboot_start_retires_only_its_run_and_preserves_peer_listeners(tmp_path, root):
    install_runtime(root, "#!/bin/sh\nexit 17\n")
    for name in ("alice", "marker"):
        create(root, tmp_path, name, "--launcher", "supervisor")
    policy = document(root / "policy.toml")
    for slot, name in enumerate(("alice", "marker")):
        policy["agents"][name]["network_slot"] = slot
    save(root / "policy.toml", policy)
    assets = root / "assets/guest"
    assets.mkdir(parents=True)
    for name in ("guest-init", "guest-init-static", "guest-init-per-run", "guest-proxy-forwarder", "guest-shell-bridge", "guest-desktop"):
        (assets / name).write_bytes(b"#!/bin/sh\n")
    (assets / "safeyolo-guest").write_bytes(b"\x7fELF" + b"\x00" * 16)
    (root / "assets/skills/safeyolo").mkdir(parents=True)
    (root / "assets/skills/safeyolo/SKILL.md").write_text("staging fixture")
    # Only the small rootfs needs genuine subordinate ownership. The original
    # Rust fixture uses the same guest sudo and /var/tmp boundary.
    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="native-preboot-") as temporary:
        rootfs = Path(temporary) / "rootfs-tree"
        (root / "share").mkdir()
        (root / "share/rootfs-tree").symlink_to(rootfs)
        for path in ("etc", "workspace", "safeyolo", "safeyolo-status", "home/agent", "usr/local/share/ca-certificates"):
            (rootfs / path).mkdir(parents=True, exist_ok=True)
        (rootfs / "usr/local/share/ca-certificates/safeyolo.crt").touch()
        rootfs.chmod(0o777)
        uid, gid = subordinate_bases()
        subprocess.run(["sudo", "-n", "chown", f"{uid}:{gid}", str(rootfs)], check=True, timeout=10)
        assert (rootfs.stat().st_uid, rootfs.stat().st_gid) == (uid, gid)
        environment = {"PATH": f"{root / 'bin'}:/usr/bin:/bin"}
        with owned_run(root, name="alice", generation=uuid.uuid4().hex):
            runtime = root / "agents/alice/runtime.json"
            peer = json.loads(runtime.read_bytes())
            peer.update(agent_id=policy["agents"]["alice"]["agent_id"], ip="10.200.0.1", state="running")
            record(runtime, peer)
            context = root / "agents/alice/config-share/host-launch-context.json"
            record(context, {**json.loads(context.read_bytes()), "agent_id": peer["agent_id"], "ip": peer["ip"]})
            peer_runtime = runtime.read_bytes()
            launch = root / "agents/alice/current-launch.json"
            launch.write_bytes(b'{"state":"exited","launch_id":"retained-peer"}\n')
            peer_launch = launch.read_bytes()
            retired_map = root / "data/agent_map.json"
            retired_map.write_bytes(b"retired-map-must-not-be-read")
            with running(root, environment):
                proxy_process = (root / "data/proxy-process.json").read_bytes()
                peer_socket = root / "agents/alice/proxy/proxy.sock"
                peer_inode = peer_socket.stat().st_ino
                marker = root / "agents/marker/proxy/proxy.sock"
                marker.parent.write_bytes(b"occupied directory")

                def stopped_after_failure(result, message):
                    assert result.returncode and message in result.stderr, result.stderr
                    if message == "listener update was not acknowledged":
                        command = shlex.join([str(root / "bin/safeyolo"), "--config", str(root / "config.toml"), "doctor"])
                        assert "for marker" in result.stderr and "logs/proxy.log" in result.stderr
                        assert command in result.stderr
                    assert not (root / "agents/marker/runtime.json").exists()
                    assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "stopped"

                def preserve_peer():
                    assert retired_map.read_bytes() == b"retired-map-must-not-be-read"
                    assert runtime.read_bytes() == peer_runtime and launch.read_bytes() == peer_launch
                    assert (root / "data/proxy-process.json").read_bytes() == proxy_process
                    assert peer_socket.stat().st_ino == peer_inode
                    with socket.socket(socket.AF_UNIX) as client:
                        client.connect(str(peer_socket))

                def sandbox_start():
                    return cli(root, "agent", "start", "marker", "--sandbox-only", environment=environment)

                stopped_after_failure(sandbox_start(), "listener update was not acknowledged")
                lock = root / "data/native-listeners.lock"
                lock.unlink()
                lock.mkdir()
                stopped_after_failure(sandbox_start(), "preboot rollback failed")
                preserve_peer()
                lock.rmdir()
                marker.parent.unlink()
                marker.parent.mkdir()
                with socket.socket(socket.AF_UNIX) as foreign:
                    foreign.bind(str(marker))
                    foreign.listen()
                    stopped_after_failure(sandbox_start(), "listener update was not acknowledged")
                    failed = cli(root, "agent", "start", "marker")
                    stopped_after_failure(failed, "listener update was not acknowledged")
                    assert "API 500" in failed.stderr
                    assert "configuration reload failed: listener already active" in (root / "logs/proxy.log").read_text()
                    preserve_peer()
                marker.unlink()
                entry = root / "host/namespace-entry"
                entry.parent.mkdir(parents=True)
                executable(entry, '#!/bin/sh\nexec "$@"\n')
                namespace_attempt = root / "namespace-attempted"
                executable(root / "bin/unshare", f"#!/bin/sh\nprintf attempted > '{namespace_attempt}'\nexit 17\n")
                acl = root / "bin/setfacl"
                executable(acl, "#!/bin/sh\nexit 17\n")
                retried = sandbox_start()
                stopped_after_failure(retried, "setfacl failed on runsc state directory")
                assert "not acknowledged" not in retried.stderr
                assert not namespace_attempt.exists() and not marker.exists()
                preserve_peer()
                for fault in ("none", "listener", "admin-listener"):
                    executable(acl, "#!/bin/sh\n" + (
                        f"/bin/rm '{lock}'\n/bin/mkdir '{lock}'\n" if fault != "none" else ""
                    ) + "exit 17\n")
                    failed = (cli(root, "agent", "start", "marker", environment=environment)
                              if fault == "admin-listener" else sandbox_start())
                    stopped_after_failure(failed, "setfacl failed on runsc state directory")
                    assert ("preboot rollback failed" in failed.stderr) == (fault != "none")
                    if fault == "admin-listener":
                        assert "API 500 Internal Server Error: Agent operation failed:" in failed.stderr
                    assert not namespace_attempt.exists()
                    with socket.socket(socket.AF_UNIX) as client:
                        try:
                            client.connect(str(marker))
                        except FileNotFoundError:
                            assert fault == "none"
                        else:
                            assert fault != "none"
                    preserve_peer()
                    if lock.is_dir():
                        lock.rmdir()
                executable(acl, "#!/bin/sh\nexit 0\n")
                failed = sandbox_start()
                assert failed.returncode and "user namespace holder" in failed.stderr
                assert namespace_attempt.exists()
                uncertain = (root / "agents/marker/runtime.json").read_bytes()
                assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "unknown"
                assert not marker.exists()
                for operation in ("stop", "start"):
                    assert cli(root, "agent", operation, "marker").returncode
                    assert (root / "agents/marker/runtime.json").read_bytes() == uncertain
                preserve_peer()


def test_initialization_makes_only_the_public_ca_world_readable(tmp_path):
    root = tmp_path / "instance"
    result = subprocess.run(
        ["sh", "-c", 'umask 077; exec "$@"', "init-test", str(selected_cli()),
         "--instance-dir", str(root), "init"],
        env=dict(os.environ, SAFEYOLO_DANGEROUSLY_ALLOW_ROOT="1"),
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    certificate = root / "certs/mitmproxy-ca-cert.pem"
    assert certificate.stat().st_mode & 0o777 == 0o644
    assert "BEGIN CERTIFICATE" in certificate.read_text()
    assert "PRIVATE KEY" not in certificate.read_text()
    for secret in ("certs/mitmproxy-ca.pem", "data/admin_token", "data/agent_token"):
        assert (root / secret).stat().st_mode & 0o777 == 0o600


def test_host_events_preserve_configured_audit_rotation_and_retention(tmp_path, root):
    create(root, tmp_path)
    config = root / "config.toml"
    settings = document(config)
    settings.setdefault("audit", {})["max_bytes"] = 100_000_000
    settings["audit"]["backups"] = 10
    save(config, settings)
    log = root / "logs/audit.jsonl"
    backup = root / "logs/audit.jsonl.5"
    log.parent.mkdir(exist_ok=True)
    backup.write_bytes(b"retained historical backup\n")
    with log.open("wb") as stream:
        stream.write(b'{"event":"historical","summary":"')
        for _ in range(51):
            stream.write(b" " * 1_000_000)
        stream.write(b'"}\n')
    before = log.stat().st_size
    assert value(cli(root, "agent", "stop", "marker"))["runtime_state"] == "stopped"
    assert log.stat().st_size > before
    assert not (root / "logs/audit.jsonl.1").exists()
    assert backup.read_bytes() == b"retained historical backup\n"
    with log.open("rb") as stream:
        stream.seek(before)
        event = json.loads(stream.read())
    assert event["event"] == "agent.stopped"
    assert event["agent"] == "marker"
    assert event["details"]["reason"] == "user_request"


def test_rejected_launcher_selection_precedes_config_setup_and_proxy_or_backend_effects(tmp_path, root):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    unsafe = workspace / "unsafe.sh"
    executable(unsafe, "#!/bin/sh\nexit 0\n")
    setup, marker = tmp_path / "setup.sh", tmp_path / "setup-ran"
    executable(setup, f"#!/bin/sh\ntouch {shlex.quote(str(marker))}\n")
    create(root, workspace)
    policy = (root / "policy.toml").read_bytes()
    config = root / "config.toml"
    original = config.read_text()
    for launcher in ("unsupported-review-launcher", "manager:/missing-817-manager",
                     "manager:relative-script.sh", f"manager:{unsafe}", "/missing-817-script"):
        for operation, name in (("create", "new"), ("configure", "marker")):
            assert cli(root, "agent", operation, name, "--workspace", workspace,
                       "--host-script", setup, "--launcher", launcher).returncode
            assert (root / "policy.toml").read_bytes() == policy
            assert not marker.exists()
        selected = f"{original}\n[agent_launcher]\ndefault = {json.dumps(launcher)}\n"
        config.write_text(selected)
        assert cli(root, "agent", "start", "marker").returncode
        assert config.read_text() == selected
        assert (root / "policy.toml").read_bytes() == policy
        for name in ("logs/proxy.log", "data/proxy-process.json", "data/agent-map.json",
                     "agents/marker/runtime.json", "agents/marker/config-share"):
            assert not (root / name).exists(), name
        config.write_text(original)
    launcher = tmp_path / "launcher.sh"
    executable(launcher, "#!/bin/sh\nexit 0\n")
    for selection in ("tmux-window", "tmux-pane", "supervisor", str(launcher), f"manager:{launcher}"):
        value(cli(root, "agent", "configure", "marker", "--launcher", selection))


def test_workflow_stop_inherits_the_selected_lock_without_releasing_the_parent_barrier(tmp_path, root):
    for name in ("marker", "other"):
        create(root, tmp_path, name)
    lock_path = root / "agents/marker/host-setup.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as lock, lock_path.open("r+b") as contender:
        fcntl.flock(lock, fcntl.LOCK_EX)

        def stop(name):
            return cli(root, "agent", "stop", name,
                       environment={"SAFEYOLO_HOST_SETUP_LOCK_FD": str(lock.fileno())},
                       pass_fds=(lock.fileno(),))

        assert value(stop("marker"))["runtime_state"] == "stopped"
        with pytest.raises(BlockingIOError):
            fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
        rejected = stop("other")
        assert rejected.returncode
        assert "does not belong to the selected agent" in rejected.stderr
        lock.close()
        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_invalid_local_start_selection_cannot_start_proxy_or_change_agent_state(tmp_path, root):
    create(root, tmp_path)
    policy = (root / "policy.toml").read_bytes()
    for args in (("--foreground", "--sandbox-only"), ("--sandbox-only", "--", "fixture argument"),
                 ("--host-executable", "/fixture")):
        assert cli(root, "agent", "start", "marker", *args).returncode
        assert (root / "policy.toml").read_bytes() == policy
        assert not (root / "data/proxy-process.json").exists()
        assert not (root / "agents/marker/current-launch.json").exists()


def test_protected_directories_persist_resolved_paths_and_allow_removal(tmp_path, root):
    future = tmp_path / "future/private"
    alias = tmp_path / "alias"
    alias.symlink_to("future")
    config = root / "config.toml"
    config.write_text("# retain this comment\n" + config.read_text())
    config.chmod(0o640)
    designated = value(cli(root, "mount", "protect", "alias/child/../private", cwd=tmp_path))
    assert designated["protected_host_directories"] == [str(tmp_path.resolve() / "future/private")]
    assert not future.exists()
    saved = config.read_bytes()
    assert b"# retain this comment" in saved
    assert config.stat().st_mode & 0o777 == 0o640
    value(cli(root, "mount", "protect", future))
    assert config.read_bytes() == saved
    assert value(cli(root, "mount", "list"))["protected_host_directories"] == designated["protected_host_directories"]
    other = tmp_path / "other-instance"
    initialize(other)
    assert value(cli(other, "mount", "list"))["protected_host_directories"] == []
    future.mkdir(parents=True)
    assert value(cli(root, "mount", "unprotect", alias / "private"))["protected_host_directories"] == []
    assert value(cli(root, "mount", "list"))["protected_host_directories"] == []
    for args in (("protect", ""), ("protect",), ("list", "extra")):
        saved = config.read_bytes()
        assert cli(root, "mount", *args).returncode
        assert config.read_bytes() == saved
    for target in ("loop", "missing/../loop"):
        loop = tmp_path / "loop"
        loop.symlink_to(target)
        saved = config.read_bytes()
        assert cli(root, "mount", "protect", loop).returncode
        assert config.read_bytes() == saved
        loop.unlink()


def test_protected_directory_settings_use_the_selected_config_and_reject_invalid_types(tmp_path, root):
    selected = root / "selected.toml"
    selected.write_text("protected_host_directories = ['reference']\n")
    assert value(cli(root, "mount", "list", config=selected, cwd=tmp_path))["protected_host_directories"] == [str(root.resolve() / "reference")]
    value(cli(root, "mount", "protect", tmp_path, config=selected))
    assert value(cli(root, "mount", "list"))["protected_host_directories"] == []
    for setting in ("17", "'directory'", "[true]", "[17]", "['']"):
        source = f"protected_host_directories = {setting}\n"
        selected.write_text(source)
        checked = cli(root, "config", "check", selected)
        assert checked.returncode, setting
        assert "config.toml settings" in checked.stderr or "protected_host_directories" in checked.stderr
        assert cli(root, "mount", "unprotect", tmp_path, config=selected).returncode
        assert selected.read_text() == source
    if sys.platform == "linux":
        # Host-mounted workspaces can reject non-UTF-8 names before the product
        # sees them. This tiny directory uses the guest's ordinary filesystem.
        with tempfile.TemporaryDirectory(prefix="host-path-") as temporary:
            directory = Path(temporary) / os.fsdecode(b"reference-\xff")
            directory.mkdir()
            (root / "alias").symlink_to(directory)
            selected.write_text("protected_host_directories = ['alias']\n")
            saved = selected.read_bytes()
            listed = cli(root, "mount", "list", config=selected)
            assert listed.returncode
            assert "UTF-8" in listed.stderr and "panicked" not in listed.stderr
            assert selected.read_bytes() == saved


def test_configuration_rejection_is_atomic_and_current_run_is_unchanged(tmp_path, root):
    first, following = tmp_path / "first", tmp_path / "next"
    first.mkdir()
    following.mkdir()
    created = create(root, first, "marker", "--memory", "512", "--command", "printf marker")
    runtime = root / "agents/marker/runtime.json"
    runtime.parent.mkdir(parents=True, exist_ok=True)
    recorded = b'{"run_id":"0123456789abcdef0123456789abcdef","state":"running","workspace":"old"}'
    runtime.write_bytes(recorded)
    saved = (root / "policy.toml").read_bytes()
    for args in (("--memory", "0"), ("--memory", "true"), ("--workspace", "/missing-817-workspace"),
                 ("--mount", "/:/safeyolo"), ("--mount", "/://"), ("--mount", "/:/workspace:rw")):
        assert cli(root, "agent", "configure", "marker", *args).returncode
        assert (root / "policy.toml").read_bytes() == saved
        assert runtime.read_bytes() == recorded
    changed = value(cli(root, "agent", "configure", "marker", "--workspace", following, "--memory", "768"))
    assert changed["configuration"]["id"] == created["configuration"]["id"]
    assert changed["configuration"]["folder"] == str(following.resolve())
    assert changed["scope"] == "next sandbox start; current run is unchanged"
    assert runtime.read_bytes() == recorded
    output = cli(root, "agent", "create", "unowned", "--workspace", "/")
    if os.geteuid() != 0:
        assert output.returncode
        value(cli(root, "agent", "create", "unowned", "--workspace", "/", "--dangerously-allow-unowned"))


def test_host_scripts_cannot_execute_from_the_proposed_writable_workspace(tmp_path, root):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    script = workspace / "hook"
    executable(script, "#!/bin/sh\nexit 0\n")
    saved = (root / "policy.toml").read_bytes()
    for setting in ("--host-script", "--launcher"):
        output = cli(root, "agent", "create", "unsafe", "--workspace", workspace, setting, script)
        assert output.returncode
        assert "agent-writable" in output.stderr
        assert (root / "policy.toml").read_bytes() == saved


def test_host_setup_keeps_the_explicit_config_and_failed_setup_does_not_publish(tmp_path, root):
    selected = root / "selected.toml"
    selected.write_bytes((root / "config.toml").read_bytes())
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    hook = tmp_path / "setup-hook.sh"
    executable(hook, '#!/bin/sh\nprintf \'%s\\n\' "$SAFEYOLO_NATIVE_CONFIG_PATH" > "$SAFEYOLO_AGENT_HOME/source"\nexit 41\n')
    value(cli(root, "agent", "create", "marker", "--workspace", workspace, config=selected))
    saved = (root / "policy.toml").read_bytes()
    failed = cli(root, "agent", "configure", "marker", "--host-script", hook, config=selected)
    assert failed.returncode
    assert "saved configuration is unchanged" in failed.stderr
    assert (root / "policy.toml").read_bytes() == saved
    assert Path((root / "agents/marker/home/source").read_text().strip()).resolve() == selected.resolve()


def test_same_named_agents_have_separate_native_state_and_read_only_diagnostics(tmp_path, root):
    other = tmp_path / "other"
    initialize(other)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    for instance in (root, other):
        create(instance, workspace)
    assert value(cli(root, "agent", "status", "marker"))["agent_id"] != value(cli(other, "agent", "status", "marker"))["agent_id"]
    policy, identity = (other / "policy.toml").read_bytes(), (other / "data/instance_id").read_bytes()
    directory = root / "agents/marker"
    directory.mkdir(parents=True, exist_ok=True)
    for source in ("corrupt", "null", "[]", "{}", '{"run_id":42}', '{"run_id":"bad"}'):
        (directory / "runtime.json").write_text(source)
        assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "unknown"
        assert unknown_agent_runtimes(cli(root, "doctor"))["agents"][0]["runtime_state"] == "unknown"
        assert (directory / "runtime.json").read_text() == source
    assert (other / "policy.toml").read_bytes() == policy
    assert (other / "data/instance_id").read_bytes() == identity
    assert value(cli(other, "agent", "status", "marker"))["runtime_state"] == "stopped"
    assert cli(other, "agent", "attach", "marker").returncode
    assert not (directory / "launch.json").exists()


def test_help_uses_spec_lifecycle_names_and_keeps_run_as_an_alias(root):
    result = cli(root, "agent", "--help")
    assert result.returncode == 0, result.stderr
    help_text = result.stdout
    commands = help_text.split("\nCommands\n", 1)[1].split("\n\n", 1)[0].splitlines()
    for required in ("add", "start", "attach", "diag", "config", "remove"):
        assert any(line.split()[0] == required for line in commands if line.split()), help_text
    assert "agent COMMAND --help" in help_text
    start = cli(root, "agent", "run", "--help")
    assert start.returncode == 0, start.stderr
    for required in ("start NAME", "--foreground", "--sandbox-only", "agent run"):
        assert required in start.stdout
    for alias in ("agent up", "agent down", "agent check", "python -m", "hostPython", "retire"):
        assert alias not in help_text


@pytest.mark.parametrize("inline", [False, True])
def test_saved_mounts_are_destination_keyed_and_preserve_other_configuration(tmp_path, root, inline):
    for directory in ("workspace", "old", "new", "unrelated"):
        (tmp_path / directory).mkdir()

    def mount(source, destination):
        return f"{tmp_path / source}:{destination}"

    old, unrelated = mount("old", "/mnt/selected"), mount("unrelated", "/mnt/unrelated:ro")
    for name in ("alice", "bob"):
        create(root, tmp_path / "workspace", name, "--launcher", "supervisor")
    value(cli(root, "agent", "configure", "alice", "--mount", old, "--mount", unrelated))
    policy = root / "policy.toml"
    data = document(policy)
    if inline:
        inline_agent = tomlkit.inline_table()
        inline_agent.update(data["agents"]["alice"])
        data["agents"]["alice"] = inline_agent
    bob = tomlkit.dumps({"bob": data["agents"]["bob"]})
    save(policy, data)
    runtime = root / "agents/alice/runtime.json"
    recorded = b'{"state":"running","run_id":"unknown-receipt"}'
    runtime.write_bytes(recorded)
    (tmp_path / "old").rmdir()
    replacement = mount("new", "/mnt//selected/.:ro")
    changed = value(cli(root, "agent", "mounts", "update", "alice", replacement))
    assert changed["destination"] == "/mnt/selected"
    assert changed["saved_configuration_changed"] is True
    assert changed["saved_mounts"] == [replacement, unrelated]
    assert runtime.read_bytes() == recorded
    once = policy.read_bytes()
    for action in ("add", "update", "add"):
        assert value(cli(root, "agent", "mounts", action, "alice", replacement))["saved_configuration_changed"] is False
        assert policy.read_bytes() == once
    value(cli(root, "agent", "configure", "alice", "--mount", replacement, "--mount", replacement))
    assert policy.read_bytes() == once
    for operand in ("/:/safeyolo", "/missing-saved-source:/mnt/new", "/:/mnt/../escape", "/:/mnt/x:rw"):
        assert cli(root, "agent", "mounts", "add", "alice", operand).returncode
        assert policy.read_bytes() == once
    value(cli(root, "agent", "mounts", "update", "alice", mount("new", "/mnt/selected")))
    value(cli(root, "mount", "protect", tmp_path / "new"))
    value(cli(root, "agent", "mounts", "update", "alice", replacement))
    assert cli(root, "agent", "mounts", "update", "alice", mount("new", "/mnt/selected")).returncode
    assert policy.read_bytes() == once
    (tmp_path / "new").rmdir()
    for destination in ("/mnt/selected", "/mnt//selected/."):
        assert value(cli(root, "agent", "mounts", "remove", "alice", destination))["saved_mounts"] == [unrelated]
    assert tomlkit.dumps({"bob": document(policy)["agents"]["bob"]}) == bob
    assert runtime.read_bytes() == recorded


def test_retirement_previews_retention_and_preserves_a_concurrent_saved_writer(tmp_path, root):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    identities = [create(root, workspace, name, "--launcher", "supervisor")["configuration"]["id"]
                  for name in ("alice", "bob")]
    home = root / "agents/alice/home"
    home.mkdir(parents=True)
    (home / "retained").write_bytes(b"operator data")
    saved = (root / "policy.toml").read_bytes()
    preview = value(cli(root, "agent", "retire", "alice"))
    assert preview["retirement_state"] == "preview"
    assert preview["agent_id"] == identities[0]
    assert Path(preview["home"]).resolve() == home.resolve()
    for kind in ("coord", "credentials"):
        assert preview["retained_references"][kind]["state"] == "unknown"
    assert (root / "policy.toml").read_bytes() == saved
    assert not (root / "data/credentials.enc").exists()
    script = tmp_path / "stop.sh"
    executable(script, f"#!/bin/sh\n{shlex.quote(str(selected_cli()))} --instance-dir {shlex.quote(str(root))} agent configure bob --memory 777 >/dev/null\n")
    record(root / "agents/alice/current-launch.json", {
        "name": "alice", "agent_id": identities[0], "launch_id": "launch-retirement", "state": "unknown",
        "launcher": {"kind": "script", "script": script},
    })
    retired = value(cli(root, "agent", "retire", "alice", "--yes"))
    assert retired["retirement_state"] == "retired"
    assert retired["definition_removed"] is True
    assert (home / "retained").read_bytes() == b"operator data"
    agents = document(root / "policy.toml")["agents"]
    assert "alice" not in agents
    assert agents["bob"]["agent_id"] == identities[1]
    assert agents["bob"]["memory_mb"] == 777
    assert not (root / "data/credentials.enc").exists()


@pytest.mark.parametrize("fail_stop", [True, False])
def test_retirement_preserves_definition_on_stop_failure_and_reports_final_write_failure(tmp_path, root, fail_stop):
    if not fail_stop and os.geteuid() == 0:
        pytest.skip("saved write failure requires a non-root operator")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    created = create(root, workspace, "alice", "--launcher", "supervisor")
    directory = root / "agents/alice"
    (directory / "home").mkdir(parents=True)
    (directory / "home/retained").write_text("kept")
    script = tmp_path / "stop.sh"
    executable(script, "#!/bin/sh\n" + ("exit 1\n" if fail_stop else f"chmod 500 {shlex.quote(str(root))}\n"))
    record(directory / "current-launch.json", {
        "name": "alice", "agent_id": created["configuration"]["id"], "launch_id": "launch-failure", "state": "unknown",
        "launcher": {"kind": "script", "script": script},
    })
    saved = (root / "policy.toml").read_bytes()
    try:
        failed = cli(root, "agent", "retire", "alice", "--yes")
    finally:
        root.chmod(0o700)
    assert failed.returncode, failed.stdout
    result = json.loads(failed.stdout)
    assert result["retirement_state"] == "incomplete"
    assert result["failed_stage"] == ("stop" if fail_stop else "saved_removal")
    assert result["definition_removed"] is False
    assert result["saved_definition"]["state"] == "present"
    if fail_stop:
        assert (root / "policy.toml").read_bytes() == saved
    else:
        assert result["cleanup_completed"] is True
        assert result["runtime_state"] == "stopped"
        assert value(cli(root, "agent", "retire", "alice", "--yes"))["retirement_state"] == "retired"
    assert (directory / "home/retained").read_text() == "kept"


def test_operator_clear_mounts_updates_saved_agent_and_preserves_other_configuration(tmp_path, root):
    project = tmp_path / "project"
    project.mkdir()
    first, second, replacement = (f"{project}:/{name}" for name in ("first:ro", "second", "replacement:ro"))
    created = value(cli(root, "agent", "add", "codey", project, "--no-run", "--memory", "6144",
                        "--mount", first, "--mount", second))
    policy = root / "policy.toml"
    original = document(policy)
    mounts = list(original["agents"]["codey"]["mounts"])
    cleared = value(cli(root, "agent", "config", "codey", "--clear-mounts"))
    assert cleared["saved_settings"]["mounts"] == []
    assert cleared["effective_configuration"] is None
    assert value(cli(root, "agent", "config", "codey", "--show"))["saved_settings"]["mounts"] == []
    for clear_first in (True, False):
        value(cli(root, "agent", "config", "codey", "--add-mount", first, "--add-mount", second))
        before = policy.read_bytes()
        assert cli(root, "agent", "config", "codey", "--clear-mounts", "--add-mount", "/missing-saved-source:/invalid").returncode
        assert policy.read_bytes() == before
        options = ("--clear-mounts", "--add-mount", replacement) if clear_first else ("--add-mount", replacement, "--clear-mounts")
        changed = value(cli(root, "agent", "config", "codey", *options))["saved_settings"]
        assert changed["mounts"] == [replacement]
        assert changed["id"] == created["agent"]["id"]
        assert changed["folder"] == str(project.resolve())
        assert changed["memory_mb"] == 6144
        saved = document(policy)
        assert "clear_mounts" not in saved["agents"]["codey"]
        saved["agents"]["codey"]["mounts"] = mounts
        assert tomlkit.dumps(saved) == tomlkit.dumps(original)
        assert not (root / "data/proxy-process.json").exists()


@contextmanager
def running(root, environment=None):
    config = root / "config.toml"
    settings = document(config)
    settings["admin_port"] = 0
    save(config, settings)
    try:
        value(cli(root, "start", environment=environment))
        yield
    finally:
        value(cli(root, "stop", environment=environment))
    assert not (root / "data/ready.json").exists()


def admin_post(root, identity, operation):
    ready = json.loads((root / "data/ready.json").read_bytes())
    # This token belongs to this test's fresh instance and ephemeral listener.
    token = (root / "data/admin_token").read_text().strip()
    connection = http.client.HTTPConnection("127.0.0.1", ready["admin_port"], timeout=5)
    try:
        connection.request("POST", f"/admin/agents/{identity}/{operation}", "null",
                           {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def initialize_command_centre(root):
    initialize(root)
    config = document(root / "config.toml")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        config["command_centre"] = {"enabled": True, "events_port": reservation.getsockname()[1]}
    save(root / "config.toml", config)


def instance_identity(root):
    ready = json.loads((root / "data/ready.json").read_bytes())
    token = (root / "data/admin_token").read_text().strip()
    client = http.client.HTTPConnection("127.0.0.1", ready["admin_port"], timeout=5)
    try:
        client.request("GET", "/admin/instance", headers={"Authorization": f"Bearer {token}"})
        response = client.getresponse()
        body = response.read()
        assert response.status == 200, body
        return json.loads(body)
    finally:
        client.close()


def test_native_discovery_keeps_two_roots_separate_and_has_no_interpreter_fallback(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    with ExitStack() as instances:
        for root in (a, b):
            initialize_command_centre(root)
            instances.enter_context(running(root))
        id_a, id_b = instance_identity(a), instance_identity(b)
        for root, identity in ((a, id_a), (b, id_b)):
            assert identity["host_root"] == str(root.resolve())
            assert identity["host_executable"] == str(root.resolve() / "bin/safeyolo")
            assert "host_python" not in identity
        assert id_a["safeyolo_instance_id"] != id_b["safeyolo_instance_id"]

        executable = a / "bin/safeyolo"
        executable.unlink()
        assert instance_identity(a)["host_executable"] is None
        assert instance_identity(b) == id_b
        executable.write_bytes(b"non-executable fixture")
        assert instance_identity(a)["host_executable"] is None
        executable.unlink()
        executable.symlink_to(selected_cli().resolve())
        assert instance_identity(a) == id_a


def test_native_coord_reads_only_the_connected_instances_store_and_token(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    with ExitStack() as instances:
        for root, marker in ((a, "instance A"), (b, "instance B")):
            initialize_command_centre(root)
            created = create(root, root, "probe")
            config = document(root / "config.toml")
            config["listeners"] = [{"agent_id": "probe", "socket_path": str(root / "probe.sock")}]
            save(root / "config.toml", config)
            # Bootstrap the current schema through the CLI, then seed a
            # receive-only member in each instance's private store.
            value(cli(root, "coord", "room", "list"))
            with closing(sqlite3.connect(root / "data/coord/v0.db")) as database, database:
                database.execute("INSERT INTO rooms(room_id,name,created_at) VALUES ('rm-shared','shared',1)")
                database.execute(
                    "INSERT INTO memberships(room_id,principal_kind,principal_id,permissions,granted_at) "
                    "VALUES ('rm-shared','agent',?,'receive',1)", (created["configuration"]["id"],),
                )
            value(cli(root, "coord", "brief", "set", "shared", marker, "--expected-revision", "0"))
            instances.enter_context(running(root))
        token_a = (a / "data/agent_token").read_text().strip()
        token_b = (b / "data/agent_token").read_text().strip()

        def brief(root, token):
            status, _, body = request(str(root / "probe.sock"),
                                      "http://_safeyolo.proxy.internal/api/coord/rooms/shared/brief",
                                      headers={"Authorization": f"Bearer {token}"})
            return status, json.loads(body)

        brief_a, brief_b = brief(a, token_a), brief(b, token_b)
        assert brief_a[0] == brief_b[0] == 200
        assert brief_a[1]["markdown"] == "instance A"
        assert brief_b[1]["markdown"] == "instance B"
        assert brief(b, token_a)[0] == 401
        value(cli(a, "stop"))
        assert brief(b, token_b) == brief_b


def test_command_centre_handoffs_export_three_pinned_owners_without_printing_credentials(tmp_path):
    roots = [tmp_path / str(index) for index in range(3)]
    identities = set()
    with ExitStack() as instances:
        for root in roots:
            initialize_command_centre(root)
            instances.enter_context(running(root))
            destination = root / "operator-connection.json"
            result = cli(root, "configure", "command-centre", destination, human=True)
            assert result.returncode == 0, (result.stdout, result.stderr)
            content = destination.read_bytes()
            profile = json.loads(content)
            owner = instance_identity(root)
            assert profile["instance_id"] == owner["safeyolo_instance_id"]
            assert profile["owner_root"] == owner["host_root"]
            assert profile["schema"] == "safeyolo.command-centre-connection/v1"
            assert profile["transport"] == "loopback"
            assert profile["token"] == (root / "data/admin_token").read_text().strip()
            assert profile["token"] not in result.stdout
            assert profile["admin_url"].startswith("http://127.0.0.1:")
            assert destination.stat().st_mode & 0o777 == 0o600
            assert cli(root, "configure", "command-centre", destination, human=True).returncode != 0
            assert destination.read_bytes() == content
            identities.add(profile["instance_id"])
        assert len(identities) == 3

        source, target = roots[:2]
        ready = json.loads((target / "data/ready.json").read_bytes())
        original_config = (source / "config.toml").read_bytes()
        original_token = (source / "data/admin_token").read_bytes()
        config = document(source / "config.toml")
        config["admin_port"] = ready["admin_port"]
        try:
            save(source / "config.toml", config)
            shutil.copyfile(target / "data/admin_token", source / "data/admin_token")
            refused_file = source / "wrong-owner.json"
            refused = cli(source, "configure", "command-centre", refused_file, human=True)
            assert refused.returncode != 0 and not refused_file.exists()
            assert "differs from this root" in refused.stderr
        finally:
            (source / "config.toml").write_bytes(original_config)
            (source / "data/admin_token").write_bytes(original_token)


def test_protected_mount_rejection_preserves_native_configuration_and_read_only_controls(tmp_path, root):
    protected, sibling = tmp_path / "reference", tmp_path / "reference-backup"
    child = protected / "child"
    child.mkdir(parents=True)
    sibling.mkdir()
    alias, colon_alias = tmp_path / "alias", tmp_path / "colon-alias"
    alias.symlink_to(protected)
    colon = protected / "with:colon"
    colon.mkdir()
    colon_alias.symlink_to(colon)
    value(cli(root, "mount", "protect", alias))
    readonly, writable, ancestor = f"{alias / 'child'}:/opt/reference:ro", f"{sibling}:/opt/sibling", f"{tmp_path}:/opt/parent"
    created = create(root, protected, "marker", "--mount", readonly, "--mount", writable, "--mount", ancestor)
    assert created["configuration"]["mounts"] == [readonly, writable, ancestor]
    runtime = root / "agents/marker/runtime.json"
    current = b'{"state":"running","run_id":"0123456789abcdef0123456789abcdef"}'
    runtime.write_bytes(current)
    policy, config = (root / "policy.toml").read_bytes(), (root / "config.toml").read_bytes()
    for source in (protected, child, alias, alias / "child/../child", colon_alias):
        spec = f"{source}:/opt/writable"
        for operation, name in (("create", "new"), ("configure", "marker")):
            rejected = cli(root, "agent", operation, name, "--workspace", protected,
                           "--memory", "768", "--mount", writable, "--mount", spec)
            assert rejected.returncode
            for expected in (str(source.resolve()), str(protected.resolve()), f"explicit :ro mount: {spec}:ro"):
                assert expected in rejected.stderr
            assert (root / "policy.toml").read_bytes() == policy
            assert (root / "config.toml").read_bytes() == config
            assert runtime.read_bytes() == current
    assert cli(root, "agent", "configure", "marker", "--mount", f"{protected}:/safeyolo/settings:ro").returncode
    assert (root / "policy.toml").read_bytes() == policy
    rejected = cli(root, "agent", "configure", "marker", "--mount", f"{colon_alias}:/opt/colon")
    remedy = rejected.stderr.split("explicit :ro mount: ", 1)[1].strip()
    value(cli(root, "agent", "configure", "marker", "--mount", remedy))
    assert runtime.read_bytes() == current
    value(cli(root, "mount", "unprotect", protected))
    value(cli(root, "agent", "configure", "marker", "--mount", f"{alias}:/opt/now-writable"))
    assert runtime.read_bytes() == current


def test_mount_source_rejection_preserves_native_configuration(tmp_path, root):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    directory_link = tmp_path / "directory-link"
    directory_link.symlink_to(workspace)
    writable, readonly = f"{workspace}:/opt/writable", f"{directory_link}:/opt/read-only:ro"
    created = create(root, workspace, "marker", "--mount", writable)
    configured = value(cli(root, "agent", "configure", "marker", "--mount", readonly))
    assert configured["configuration"]["id"] == created["configuration"]["id"]
    assert configured["configuration"]["mounts"] == [writable, readonly]
    source = tmp_path / "settings.json"
    source.write_text("{}")
    link = tmp_path / "file-link"
    link.symlink_to(source)
    runtime = root / "agents/marker/runtime.json"
    current = b'{"state":"running","run_id":"0123456789abcdef0123456789abcdef"}'
    runtime.write_bytes(current)
    policy, config = (root / "policy.toml").read_bytes(), (root / "config.toml").read_bytes()
    for path in (source, link):
        for operation, name in (("create", "new"), ("configure", "marker")):
            rejected = cli(root, "agent", operation, name, "--workspace", workspace,
                           "--memory", "768", "--mount", writable, "--mount", f"{path}:/opt/settings.json:ro")
            assert rejected.returncode
            for expected in (str(source.resolve()), "regular file", "dedicated directory"):
                assert expected in rejected.stderr
            assert (root / "policy.toml").read_bytes() == policy
            assert (root / "config.toml").read_bytes() == config
            assert runtime.read_bytes() == current


@pytest.mark.parametrize("scenario", ["new-protection", "retargeted-symlink", "future-directory"])
def test_protected_saved_mounts_refuse_native_and_admin_start_before_guest_effects(tmp_path, root, scenario):
    workspace, source, protected = (tmp_path / name for name in ("workspace", "source", "protected"))
    workspace.mkdir()
    source.mkdir()
    if scenario != "future-directory":
        protected.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(source)
    created = create(root, workspace, "marker", "--mount", f"{alias}:/opt/reference")
    actual = source if scenario == "new-protection" else protected
    value(cli(root, "mount", "protect", actual))
    if scenario != "new-protection":
        protected.mkdir(exist_ok=True)
        alias.unlink()
        alias.symlink_to(protected)
    policy, config = (root / "policy.toml").read_bytes(), (root / "config.toml").read_bytes()
    assert cli(root, "agent", "configure", "marker", "--memory", "768").returncode
    assert (root / "policy.toml").read_bytes() == policy
    for options in ((), ("--sandbox-only",), ("--foreground",)):
        rejected = cli(root, "agent", "start", "marker", *options)
        assert rejected.returncode
        assert str(actual.resolve()) in rejected.stderr and "explicit :ro mount" in rejected.stderr
        assert (root / "config.toml").read_bytes() == config
        assert (root / "policy.toml").read_bytes() == policy
        for path in ("logs/proxy.log", "data/proxy-process.json", "data/agent-map.json",
                     "agents/marker/runtime.json", "agents/marker/config-share"):
            assert not (root / path).exists(), path
    with running(root):
        value(cli(root, "mount", "unprotect", actual))
        value(cli(root, "mount", "protect", actual))
        for operation in ("start", "start-interactive"):
            status, rejected = admin_post(root, created["configuration"]["id"], operation)
            assert status == 500, rejected
            assert str(actual.resolve()) in rejected["error"] and "explicit :ro mount" in rejected["error"]
            assert (root / "policy.toml").read_bytes() == policy
            for path in ("agents/marker/runtime.json", "agents/marker/config-share", "data/agent-map.json"):
                assert not (root / path).exists(), path


@pytest.mark.parametrize("scenario", ["saved-file", "replaced-directory", "retargeted-symlink"])
def test_saved_mount_source_rejection_precedes_native_and_admin_start(tmp_path, root, scenario):
    workspace, source = tmp_path / "workspace", tmp_path / "source"
    workspace.mkdir()
    source.mkdir()
    file = tmp_path / "settings.json"
    file.write_text("{}")
    link = tmp_path / "source-link"
    link.symlink_to(source)
    mounted = link if scenario == "retargeted-symlink" else source
    created = create(root, workspace, "marker", "--mount", f"{mounted}:/opt/settings:ro")
    policy_path = root / "policy.toml"
    actual = file
    if scenario == "saved-file":
        settings = document(policy_path)
        settings["agents"]["marker"]["mounts"] = [f"{file}:/opt/settings:ro"]
        save(policy_path, settings)
    elif scenario == "replaced-directory":
        source.rmdir()
        source.write_text("{}")
        actual = source
    else:
        link.unlink()
        link.symlink_to(file)
    policy, config = policy_path.read_bytes(), (root / "config.toml").read_bytes()
    for options in ((), ("--sandbox-only",), ("--foreground",)):
        rejected = cli(root, "agent", "start", "marker", *options)
        assert rejected.returncode
        for expected in (str(actual.resolve()), "regular file", "dedicated directory"):
            assert expected in rejected.stderr
        assert (root / "config.toml").read_bytes() == config
        assert policy_path.read_bytes() == policy
        for path in ("logs/proxy.log", "data/proxy-process.json", "data/agent-map.json",
                     "agents/marker/runtime.json", "agents/marker/config-share"):
            assert not (root / path).exists(), path
    with running(root):
        for operation in ("start", "start-interactive"):
            status, rejected = admin_post(root, created["configuration"]["id"], operation)
            assert status == 500, rejected
            for expected in (str(actual.resolve()), "regular file", "dedicated directory"):
                assert expected in rejected["error"]
            assert policy_path.read_bytes() == policy
            for path in ("agents/marker/runtime.json", "agents/marker/config-share", "data/agent-map.json"):
                assert not (root / path).exists(), path


def test_conflicting_ids_are_reported_by_admin_without_changing_agents(tmp_path, root):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    hook, markers = tmp_path / "launcher.sh", tmp_path / "markers"
    markers.write_bytes(b"")
    executable(hook, '#!/bin/sh\nprintf \'%s:%s\\n\' "$SAFEYOLO_AGENT_NAME" "$1" >> ' + shlex.quote(str(markers)) + "\n")
    identities = []
    for name in ("alpha", "beta", "gamma"):
        identities.append(create(root, workspace, name, "--launcher", "supervisor")["configuration"]["id"])
        record(root / f"agents/{name}/current-launch.json", {
            "name": name, "agent_id": identities[-1], "launch_id": f"launch-{name}", "state": "unknown",
            "launcher": {"kind": "script", "script": hook},
        })
    assert len(set(identities)) == 3
    with running(root):
        policy = root / "policy.toml"
        settings = document(policy)
        settings["agents"]["beta"]["agent_id"] = identities[0]
        save(policy, settings)
        paths = [root / "config.toml", policy, *(root / f"agents/{name}/current-launch.json" for name in ("alpha", "beta", "gamma")), markers]
        before = [path.read_bytes() for path in paths]
        status, missing = admin_post(root, "ag-00000000000000000000000000000000", "stop")
        assert status == 404
        assert missing["error"] == "Agent not found"
        for operation in ("start", "start-interactive", "stop"):
            status, refused = admin_post(root, identities[0], operation)
            assert status == 500, refused
            for expected in ("alpha", "beta", identities[0]):
                assert expected in refused["error"]
            assert [path.read_bytes() for path in paths] == before
        status, stopped = admin_post(root, identities[2], "stop")
        assert status == 200 and stopped["name"] == "gamma"
        assert markers.read_text() == "gamma:stop\n"
        for index in (1, 2, 3):
            assert paths[index].read_bytes() == before[index]


def test_conflicting_ids_reject_named_operations_without_touching_either_agent(tmp_path, root):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    hook, markers = tmp_path / "launcher.sh", tmp_path / "markers"
    executable(hook, '#!/bin/sh\nprintf \'%s:%s\\n\' "$SAFEYOLO_AGENT_NAME" "$1" >> ' + shlex.quote(str(markers)) + "\n")
    identities = []
    for name in ("alpha", "beta"):
        identities.append(create(root, workspace, name, "--launcher", "supervisor")["configuration"]["id"])
        record(root / f"agents/{name}/current-launch.json", {
            "name": name, "agent_id": identities[-1], "launch_id": f"launch-{name}", "state": "unknown",
            "launcher": {"kind": "script", "script": hook},
        })
        assert value(cli(root, "agent", "stop", name))["name"] == name
    assert identities[0] != identities[1]
    assert markers.read_text() == "alpha:stop\nbeta:stop\n"
    policy = root / "policy.toml"
    settings = document(policy)
    settings["agents"]["beta"]["agent_id"] = identities[0]
    settings["agents"]["policy-only"] = {"hosts": {"example.com": {"egress": "allow"}}}
    save(policy, settings)
    assert cli(root, "policy", "check", policy).returncode == 0
    paths = [policy, root / "config.toml", *(root / f"agents/{name}/current-launch.json" for name in ("alpha", "beta")), markers]
    before = [path.read_bytes() for path in paths]
    for name in ("alpha", "beta"):
        for operation in ("stop", "start", "cleanup", "retire", "status", "attach", "shell", "present"):
            rejected = cli(root, "agent", operation, name, human=operation in ("attach", "shell"))
            assert rejected.returncode
            for expected in ("alpha", "beta", "durable identity"):
                assert expected in rejected.stderr
            assert [path.read_bytes() for path in paths] == before
            assert not (root / "data/proxy-process.json").exists()


@LINUX
def test_runtime_selection_checks_bundled_bytes_with_an_unrelated_runsc_on_path(root):
    def inspect():
        result = cli(root, "doctor", environment={"PATH": str(root / "bin")})
        check = next(check for check in json.loads(result.stdout)["checks"] if check["name"] == "Linux runtime and namespaces")
        if "error" in check["details"]:
            assert check["details"]["error"] in check["message"]
        return check["details"]

    for name in ("runsc", "gvisor-bin/gvisor_sentry", "gvisor-bin/gvisor-sentry-prewarmer",
                 "gvisor-bin/runsc-fd-parking", "gvisor-bin/gvisor-proc-umounter"):
        # Reinstall each complete controlled package, as the Rust fixture did.
        if (root / "libexec").exists():
            shutil.rmtree(root / "libexec")
        install_runtime(root, "#!/bin/sh\nexit 0\n")
        valid = inspect()
        assert valid["version"] == "release-20261222.0-safeyolo.1"
        assert valid["origin"] == "bundled"
        path = root / "libexec" / name
        with path.open("ab") as stream:
            stream.write(b"changed after valid ELF header")
        changed = inspect()
        assert changed["state"] == "unavailable"
        assert "checksum differs" in changed["error"]
        path.unlink()
        missing = inspect()
        assert missing["state"] == "unavailable"
        assert "reinstall the complete SafeYolo host package" in missing["error"]


def test_incomplete_launcher_stop_can_be_repeated_and_cleaned_without_a_new_launch(tmp_path, root):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    created = create(root, workspace)
    identity = value(cli(root, "agent", "status", "marker"))["agent_id"]
    assert identity == created["configuration"]["id"]
    script, actions = tmp_path / "launcher.sh", tmp_path / "actions"
    executable(script, '#!/bin/sh\nprintf \'%s\\n\' "$1" >> ' + shlex.quote(str(actions)) + "\n")
    launch = root / "agents/marker/current-launch.json"
    record(launch, {"name": "marker", "agent_id": identity, "launch_id": "launch-incomplete", "state": "unknown",
                    "launcher": {"kind": "script", "script": script}})
    for _ in range(2):
        stopped = value(cli(root, "agent", "stop", "marker"))
        assert stopped["runtime_state"] == "stopped" and stopped["agent_id"] == identity
    assert actions.read_text() == "stop\nstop\n"
    saved = json.loads(launch.read_bytes())
    assert saved["launch_id"] == "launch-incomplete" and saved["state"] == "stopping"
    value(cli(root, "agent", "cleanup", "marker"))
    assert not launch.exists()
    assert actions.read_text() == "stop\nstop\nstop\n"
    record(launch, {**saved, "agent_id": "another-agent"})
    assert cli(root, "agent", "stop", "marker").returncode
    assert actions.read_text() == "stop\nstop\nstop\n"


def test_missing_runtime_record_does_not_make_unverified_pid_files_stopped(tmp_path, root):
    create(root, tmp_path)
    directory = root / "agents/marker"
    record(directory / "config-share/host-launch-context.json", {"generation": "0123456789abcdef0123456789abcdef"})
    handles = ("userns.pid", "container.pid") if sys.platform == "linux" else ("vm.pid", "vm.token")
    for handle in handles:
        path = directory / handle
        path.write_bytes(b"unverified handle")
        observed = value(cli(root, "agent", "status", "marker"))
        assert observed["runtime_state"] == "unknown" and observed["exec"] is False
        for operation in ("stop", "cleanup"):
            assert cli(root, "agent", operation, "marker").returncode
        assert path.read_bytes() == b"unverified handle"
        assert not (directory / "runtime.json").exists()
        path.unlink()
    assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "stopped"


@LINUX
def test_runsc_state_without_a_runtime_record_holds_native_and_admin_start(tmp_path, root):
    create(root, tmp_path, "marker", "--launcher", "supervisor")
    directory = root / "agents/marker"
    context = directory / "config-share/host-launch-context.json"
    generation = "0123456789abcdef0123456789abcdef"
    record(context, {"generation": generation})
    saved = context.read_bytes()
    runsc = root / "run"
    runsc.mkdir()
    state = runsc / f"safeyolo-{generation}_sandbox:safeyolo-{generation}.state"
    state.write_bytes(b"unreconciled backend state")
    with running(root):
        for operation in ("status", "diagnostics"):
            observed = value(cli(root, "agent", operation, "marker"))
            assert observed["runtime_state"] == observed["sandbox_state"] == "unknown"
            assert observed["exec"] is False and observed["port_forward"] is False
        assert unknown_agent_runtimes(cli(root, "doctor"))["agents"][0]["runtime_state"] == "unknown"
        rejected = cli(root, "agent", "start", "marker")
        assert rejected.returncode and "API 409" in rejected.stderr
        assert cli(root, "agent", "start", "marker", "--sandbox-only").returncode
        for operation in ("stop", "cleanup"):
            assert cli(root, "agent", operation, "marker").returncode
        assert not (directory / "runtime.json").exists()
        assert not (directory / "current-launch.json").exists()
        assert state.read_bytes() == b"unreconciled backend state"
        assert context.read_bytes() == saved
        state.unlink()
        state.symlink_to(runsc / "absent")
        assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "unknown"
        state.unlink()
        blocked = root / "blocked"
        blocked.mkdir()
        blocked.chmod(0)
        try:
            denied = cli(root, "agent", "status", "marker", environment={"SAFEYOLO_RUNSC_ROOT": str(blocked / "run")})
        finally:
            blocked.chmod(0o700)
        assert value(denied)["runtime_state"] == "unknown"
        assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "stopped"
        context.write_bytes(b"corrupt")
        assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "unknown"
        assert context.read_bytes() == b"corrupt"


@contextmanager
def harmless_process(*, root=None, generation="0123456789abcdef0123456789abcdef"):
    if root is None:
        argv = ["sleep", "120"]
    else:
        argv = ["runsc-sandbox", "-c", "read line", f"--root={root / 'run'}", "boot", f"safeyolo-{generation}"]
    process = subprocess.Popen(argv, executable="/bin/sh" if root else None, stdin=subprocess.PIPE)
    try:
        if root is not None:
            from tests.blackbox.harness.process_identity import wait_for_runsc_cmdline

            wait_for_runsc_cmdline(process, generation, root / "run")
        yield process
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=5)


def wait_zombie(process):
    deadline = time.monotonic() + 3
    while not child_exited(process.pid):
        assert time.monotonic() < deadline, "Owned child did not exit"
        time.sleep(0.01)


@LINUX
def test_an_unrelated_live_pid_is_not_a_backend_or_signal_authority(tmp_path, root):
    create(root, tmp_path)
    directory = root / "agents/marker"
    generation = "0123456789abcdef0123456789abcdef"
    record(directory / "config-share/host-launch-context.json", {"generation": generation})
    with harmless_process() as unrelated:
        pid, token = unrelated.pid, process_start_token(unrelated.pid)
        for saved in ({"run_id": generation, "backend_pid": pid, "backend_token": token},
                      {"run_id": generation, "backend_pid": pid, "backend_token": "different-birth"},
                      {"run_id": generation, "backend_pid": pid},
                      {"run_id": generation, "backend_pid": "bad", "backend_token": token}, {"run_id": generation}):
            path = directory / "runtime.json"
            record(path, saved)
            before = path.read_bytes()
            observed = value(cli(root, "agent", "status", "marker"))
            assert observed["runtime_state"] == "unknown"
            assert "unrelated process" in observed["runtime_error"]
            assert cli(root, "agent", "stop", "marker").returncode
            assert path.read_bytes() == before
        assert unrelated.poll() is None, "Unrelated process was signalled"


@LINUX
def test_sentry_arguments_do_not_replace_birth_run_and_namespace_validation(tmp_path, root):
    configured = create(root, tmp_path)
    generation, other = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
    directory = root / "agents/marker"
    (root / "run").mkdir()
    (root / f"run/safeyolo-{generation}_sandbox:safeyolo-{generation}.state").write_bytes(b"unreconciled backend state")
    with harmless_process(root=root) as unrelated:
        token = process_start_token(unrelated.pid)
        saved = {"agent_id": configured["configuration"]["id"], "run_id": generation, "state": "running",
                 "backend_pid": unrelated.pid, "backend_token": token}
        for field, replacement, run, expected in (
            ("backend_token", "different-process-birth", generation, "unknown"),
            ("run_id", other, generation, "unknown"), ("run_id", generation, other, "unknown"),
            ("backend_token", token, generation, "degraded"),
        ):
            path = directory / "runtime.json"
            record(path, {**saved, field: replacement})
            before = path.read_bytes()
            record(directory / "config-share/host-launch-context.json", {"generation": run})
            assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == expected
            assert cli(root, "agent", "stop", "marker").returncode
            assert unrelated.poll() is None, "Unverified process was signalled"
            assert path.read_bytes() == before


@LINUX
@pytest.mark.parametrize("retain_state", [False, True])
def test_an_exited_backend_with_or_without_runsc_state_can_be_cleaned(tmp_path, root, retain_state):
    create(root, tmp_path)
    directory = root / "agents/marker"
    generation, other = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
    context = directory / "config-share/host-launch-context.json"
    record(context, {"generation": generation})
    path = directory / "runtime.json"
    state = root / f"run/safeyolo-{generation}_sandbox:safeyolo-{generation}.state"
    lock = state.with_suffix(".lock")
    other_state = root / f"run/safeyolo-{other}_sandbox:safeyolo-{other}.state"
    with harmless_process(root=root) as backend:
        pid, token = backend.pid, process_start_token(backend.pid)
        assert token is not None
        _, boot, _, started = token.split(":")
        record(path, {"run_id": generation, "backend_pid": pid, "backend_token": token})
        saved = path.read_bytes()
        metadata = {"id": f"safeyolo-{generation}", "sandbox": {"id": f"safeyolo-{generation}", "pid": pid}}
        if retain_state:
            record(state, metadata)
            lock.write_bytes(b"")
            other_state.write_bytes(b"another retained incarnation")
            other_state.with_suffix(".lock").write_bytes(b"")
        live = value(cli(root, "agent", "status", "marker"))
        assert live["runtime_state"] == "degraded" and live["run_id"] == generation
        assert live["exec"] is False and live["port_forward"] is False
        assert cli(root, "agent", "stop", "marker").returncode
        assert path.read_bytes() == saved
        os.kill(pid, signal.SIGKILL)
        wait_zombie(backend)
        assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "stopped"
        record(path, {**json.loads(saved), "backend_token": f"linux:{boot}:{pid}:{int(started) + 1}"})
        wrong_birth = path.read_bytes()
        assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "unknown"
        assert cli(root, "agent", "stop", "marker").returncode
        assert path.read_bytes() == wrong_birth
        path.write_bytes(saved)
        backend.wait(timeout=5)
    assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "stopped"

    assert path.read_bytes() == saved
    with harmless_process() as unrelated:
        other_token = process_start_token(unrelated.pid)
        before_context = context.read_bytes()
        for invalid in (None, "", other_token, f"linux::{pid}:{started}", f"linux:not-a-boot-id:{pid}:{started}",
                        f"linux:{boot}:{pid}", f"linux:{boot}:{pid}:bad", f"linux:{boot}:{pid}:{started}:extra", f"darwin:{pid}:1:0"):
            record(path, {**json.loads(saved), "backend_token": invalid})
            before = path.read_bytes()
            assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "unknown"
            assert unknown_agent_runtimes(cli(root, "doctor"))["agents"][0]["runtime_state"] == "unknown"
            for operation in ("stop", "cleanup"):
                assert cli(root, "agent", operation, "marker").returncode
            assert path.read_bytes() == before and context.read_bytes() == before_context
            if retain_state:
                assert json.loads(state.read_bytes()) == metadata and lock.exists()
        assert unrelated.poll() is None and process_start_token(unrelated.pid) == other_token
    record(path, {**json.loads(saved), "run_id": other})
    wrong_run = path.read_bytes()
    assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "unknown"
    assert cli(root, "agent", "stop", "marker").returncode
    assert cli(root, "agent", "cleanup", "marker").returncode
    assert path.read_bytes() == wrong_run
    path.write_bytes(saved)
    if retain_state:
        assert json.loads(state.read_bytes()) == metadata and lock.exists()
        state.chmod(0)
        if os.geteuid() != 0:
            with pytest.raises(PermissionError):
                state.read_bytes()
        assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "stopped"
    assert value(cli(root, "agent", "stop", "marker"))["runtime_state"] == "stopped"
    assert not state.exists() and not lock.exists()
    if retain_state:
        lock.write_bytes(b"")
    for operation in ("stop", "cleanup", "cleanup", "stop"):
        assert value(cli(root, "agent", operation, "marker"))["runtime_state"] == "stopped"
        assert not state.exists() and not lock.exists()
        if retain_state:
            assert other_state.read_bytes() == b"another retained incarnation"
            assert other_state.with_suffix(".lock").exists()
    assert not path.exists()
    assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "stopped"



def test_fresh_proxy_uses_the_explicit_toml_and_keeps_the_other_instance_unchanged(tmp_path, root):
    other = tmp_path / "other"
    initialize(other)
    selected = root / "selected.toml"
    source = ('parent_proxy = "http://127.0.0.1:18080"\nparent_proxy_agents = ["marker"]\n'
              'parent_proxy_hosts = ["auth.example.test"]\n' +
              (root / "config.toml").read_text().replace("admin_port = 9090", "admin_port = 0"))
    selected.write_text(source)
    defaults = [(instance / "config.toml").read_bytes() for instance in (root, other)]
    environment = {"SAFEYOLO_NATIVE_CONFIG_PATH": str(selected), "SAFEYOLO_CONFIG_DIR": str(other)}

    def selected_command(*arguments):
        return subprocess.run([str(selected_cli()), "--json", *map(str, arguments)], capture_output=True,
                              text=True, timeout=30, env={**os.environ, **environment, "SAFEYOLO_DANGEROUSLY_ALLOW_ROOT": "1"})

    try:
        value(selected_command("start"))
        assert (root / "data/ready.json").is_file() and not (other / "data/ready.json").exists()
        ready = json.loads((root / "data/ready.json").read_bytes())
        connection = http.client.HTTPConnection("127.0.0.1", ready["admin_port"], timeout=5)
        try:
            connection.request("GET", "/stats?allocator=true")
            denied = connection.getresponse()
            assert denied.status == 401
            denied.read()
            token = (root / "data/admin_token").read_text().strip()
            connection.request("GET", "/stats?allocator=true", headers={"Authorization": f"Bearer {token}"})
            response = connection.getresponse()
            assert response.status == 200
            build = json.loads(response.read())["allocator"]["build"]
        finally:
            connection.close()
        compiled = subprocess.check_output([str(selected_cli()), "--version"], text=True)
        fields = dict(part.split("=", 1) for part in compiled.split() if "=" in part)
        assert build["revision"] == fields["commit"]
        assert build["profile"] == fields["profile"]
        assert selected.read_text() == source
        settings = document(selected)
        assert settings["parent_proxy"] == "http://127.0.0.1:18080"
        assert settings["parent_proxy_agents"] == ["marker"]
        assert settings["parent_proxy_hosts"] == ["auth.example.test"]
        assert [(instance / "config.toml").read_bytes() for instance in (root, other)] == defaults
        value(selected_command("agent", "create", "marker", "--workspace", tmp_path))
        assert value(selected_command("agent", "status", "marker"))["name"] == "marker"
        assert "[agents.marker]" not in (other / "policy.toml").read_text()
    finally:
        value(selected_command("stop"))
    selected.write_text("agent_launcher = false\n")
    failed = selected_command("agent", "status", "marker")
    assert failed.returncode and "config.toml settings" in failed.stderr
    assert [(instance / "config.toml").read_bytes() for instance in (root, other)] == defaults


def install_tmux(root):
    tmux = shutil.which("tmux")
    assert tmux, "Native launcher fixtures require installed tmux"
    (root / "bin/tmux").symlink_to(Path(tmux).resolve())


@contextmanager
def tmux_server(root):
    socket = root / "data/tmux.sock"
    try:
        yield socket
    finally:
        subprocess.run(["tmux", "-S", str(socket), "kill-server"], capture_output=True, timeout=5, check=False)


def wait_path(path, timeout=3):
    deadline = time.monotonic() + timeout
    while not path.exists():
        assert time.monotonic() < deadline, f"Timed out waiting for {path.name}"
        time.sleep(0.02)


@LINUX
def test_native_tmux_launch_uses_current_environment_on_the_owned_socket(tmp_path, root):
    install_tmux(root)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    created = create(root, workspace)
    record(root / "agents/marker/current-launch.json", {
        "name": "marker", "agent_id": created["configuration"]["id"], "launch_id": "launch-env",
        "launcher": {"kind": "tmux-window"}, "state": "starting", "tmux_session": "fixture",
    })
    with tmux_server(root) as socket:
        previous = subprocess.run(["tmux", "-S", str(socket), "new-session", "-d", "-s", "control", "sleep", "30"],
                                  env=dict(os.environ, SAFEYOLO_RUNSC_ROOT="old-server-root", SAFEYOLO_CONFIG_DIR="old-server-config"),
                                  capture_output=True, text=True, timeout=5)
        assert previous.returncode == 0, previous.stderr
        (root / "bin/safeyolo").unlink()
        executable(root / "bin/safeyolo", '#!/bin/sh\nprintf \'%s\\n\' "$SAFEYOLO_CONFIG_DIR" "${SAFEYOLO_RUNSC_ROOT-unset}" > "$SAFEYOLO_CONFIG_DIR/environment-marker"\nexec sleep 30\n')
        environment = dict(os.environ, SAFEYOLO_CONFIG_DIR=str(root), SAFEYOLO_DANGEROUSLY_ALLOW_ROOT="1")
        environment.pop("SAFEYOLO_RUNSC_ROOT", None)
        started = subprocess.run([str(selected_cli()), "--json", "--instance-dir", str(root), "agent", "launcher-session", "marker", "launch-env"],
                                 env=environment, capture_output=True, text=True, timeout=10)
        assert value(started)["tmux_socket"] == str(socket)
        marker = root / "environment-marker"
        wait_path(marker)
        assert marker.read_text() == f"{root}\nunset\n"
        assert subprocess.run(["tmux", "-S", str(socket), "has-session", "-t", "=control"], capture_output=True, timeout=5).returncode == 0


@pytest.mark.parametrize("kind,preset", [("script", "tmux-window"), ("manager", "tmux-pane")])
def test_custom_launchers_can_delegate_to_the_shipped_tmux_presets(tmp_path, root, kind, preset):
    install_tmux(root)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    created = create(root, workspace)
    path = root / "agents/marker/current-launch.json"
    saved = {"name": "marker", "agent_id": created["configuration"]["id"], "launch_id": "launch-custom",
             "launcher": {"kind": kind}, "state": "starting", "tmux_session": "custom"}
    record(path, saved)
    (root / "bin/safeyolo").unlink()
    executable(root / "bin/safeyolo", '#!/bin/sh\nprintf entered > "$SAFEYOLO_CONFIG_DIR/custom-entry"\nexec sleep 30\n')
    with tmux_server(root) as socket:
        invalid = cli(root, "agent", "launcher-session", "marker", "launch-custom", environment={"SAFEYOLO_TMUX_LAYOUT": "invalid"})
        assert invalid.returncode and not (root / "custom-entry").exists()
        script = REPO / f"cli/src/safeyolo/launchers/{preset}.sh"

        def launch():
            return subprocess.run(["bash", str(script), "launch"], capture_output=True, text=True, timeout=15,
                                  env=dict(os.environ, SAFEYOLO_EXECUTABLE=str(selected_cli()),
                                           SAFEYOLO_NATIVE_CONFIG_PATH=str(root / "config.toml"), SAFEYOLO_CONFIG_DIR=str(root),
                                           SAFEYOLO_AGENT_NAME="marker", SAFEYOLO_LAUNCH_ID="launch-custom", SAFEYOLO_TMUX_SESSION="custom",
                                           SAFEYOLO_TMUX_SOCKET=str(socket), SAFEYOLO_DANGEROUSLY_ALLOW_ROOT="1"))

        installed, held = root / "bin/tmux", root / "bin/tmux-held"
        installed.rename(held)
        missing = launch()
        assert missing.returncode and "Installed tmux runtime is missing" in missing.stderr
        assert not (root / "custom-entry").exists() and not socket.exists()
        held.rename(installed)
        assert Path(value(launch())["tmux_socket"]).resolve() == socket.resolve()
        wait_path(root / "custom-entry")
        assert (root / "custom-entry").read_bytes() == b"entered"
        assert json.loads(path.read_bytes()) == saved


def test_native_demo_preserves_a_shared_proxy_when_guest_prerequisites_fail(tmp_path, root):
    alias = tmp_path / "selected"
    alias.symlink_to(root)
    with running(alias):
        process = root / "data/proxy-process.json"
        saved = process.read_bytes()
        failed = cli(alias, "demo", "--task", "tiny-web-app", human=True)
        assert failed.returncode
        specification = json.loads((REPO / "proxy/operator-cli.json").read_bytes())
        assert specification["outputs"]["demo"]["cleanup"] in failed.stdout
        assert process.read_bytes() == saved
        status = value(cli(alias, "status"))
        assert status["proxy_state"] == "running" and status["agents"] == []
        assert not list((root / "agents").iterdir())
        assert not any(path.name.startswith("demo-") for path in (root / "data").iterdir())


def test_native_demo_is_discoverable_and_early_cancellation_preserves_workspace(root):
    help_text = cli(root, "demo", "--help")
    assert help_text.returncode == 0
    assert "demo" in cli(root, "--help").stdout
    saved = (root / "policy.toml").read_bytes()
    cancelled = cli(root, "demo", human=True, input="cancel\n")
    assert cancelled.returncode == 0, cancelled.stderr
    specification = json.loads((REPO / "proxy/operator-cli.json").read_bytes())
    assert cancelled.stdout.endswith(specification["outputs"]["demo"]["cancelled"] + "\n")
    assert value(cli(root, "agent", "list"))["agents"] == []
    workspace = root / "existing-work"
    workspace.mkdir()
    (workspace / "marker").write_text("operator files")
    refused = cli(root, "demo", "--task", "tiny-web-app", "--workspace", workspace, human=True)
    assert refused.returncode and "empty workspace" in refused.stderr
    assert (workspace / "marker").read_text() == "operator files"
    assert (root / "policy.toml").read_bytes() == saved


def test_operator_spec_controls_native_agent_journey(tmp_path, root):
    project, alias, reference = (tmp_path / name for name in ("codey project", "project alias", "references"))
    project.mkdir()
    reference.mkdir()
    alias.symlink_to(project)
    (project / "keep.txt").write_text("project file")
    assert value(cli(root, "cli", "spec"))["version"] == 2
    browser = cli(root, "cli", "reference", human=True)
    assert browser.returncode == 0
    for expected in ("agent add NAME FOLDER", 'href="#agent-add"', '<section id="agent-add">'):
        assert expected in browser.stdout
    created = value(cli(root, "agent", "add", "codey", alias, "--no-run", "-m", f"{reference}:/reference:ro"))
    assert created["state"] == "saved"
    assert created["agent"]["folder"] == str(project.resolve())
    identity = created["agent"]["id"]
    assert not (root / "data/proxy-process.json").exists()
    assert value(cli(root, "agent", "list"))["agents"][0]["name"] == "codey"
    settings = value(cli(root, "agent", "config", "codey", "--memory", "6144", "--remove-mount", "/reference"))
    assert settings["saved_settings"]["memory_mb"] == 6144
    assert settings["saved_settings"]["mounts"] == [] and settings["saved_settings"]["id"] == identity
    assert settings["effective_configuration"] is None
    assert value(cli(root, "agent", "config", "--tmux-session", "operator"))["host_defaults"]["tmux_session"] == "operator"
    diagnose = value(cli(root, "agent", "diag", "codey"))
    assert diagnose["runtime_state"] == "stopped" and diagnose["proxy_state"] == "unavailable"
    assert diagnose["shell"]["state"] == "unavailable"
    assert str(root) in diagnose["diagnostic_commands"]["doctor"]["command"]
    human = cli(root, "agent", "diag", "codey", human=True)
    assert human.returncode == 0
    for observed in ("codey - diagnostics", "Sandbox", "stopped", "Proxy", "unavailable", "Shell"):
        assert observed in human.stdout
    assert '"agent_id"' not in human.stdout
    assert not (root / "data/proxy-process.json").exists()
    home = root / "agents/codey/home"
    home.mkdir(parents=True)
    (home / "private.txt").write_text("private agent file")
    preview = cli(root, "agent", "remove", "codey")
    assert preview.returncode == 2 and "--yes" in json.loads(preview.stdout)["error"]
    assert (home / "private.txt").is_file()
    assert value(cli(root, "agent", "list"))["agents"][0]["agent_id"] == identity
    removed = value(cli(root, "agent", "remove", "codey", "--yes"))
    assert removed["definition_removed"] is True and removed["home_retained"] is False
    assert not home.exists() and (project / "keep.txt").is_file()


@contextmanager
def owned_agent(root, name="alice"):
    with owned_run(root, name=name, generation=uuid.uuid4().hex) as process:
        yield process


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS VZ process identity")
def test_dead_vz_handle_and_stale_socket_can_be_cleaned_without_signalling_a_live_pid(tmp_path, root):
    configured = create(root, tmp_path)
    socket_path = root / "data/vm-control/marker.sock"
    socket_path.parent.mkdir(parents=True)
    with socket.socket(socket.AF_UNIX) as control:
        control.bind(str(socket_path))
    path = root / "agents/marker/runtime.json"
    with harmless_process() as child:
        token = process_start_token(child.pid)
        assert token and token.startswith(f"darwin:{child.pid}:")
        run = {"agent_id": configured["configuration"]["id"], "state": "running",
               "run_id": "0123456789abcdef0123456789abcdef", "backend_pid": child.pid, "backend_token": token}
        record(path, run)
        saved = path.read_bytes()
        assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "unknown"
        assert cli(root, "agent", "stop", "marker").returncode
        assert child.poll() is None and path.read_bytes() == saved and socket_path.exists()
        socket_path.unlink()
        without_control = value(cli(root, "agent", "status", "marker"))
        assert without_control["runtime_state"] == "unknown" and isinstance(without_control["next_action"], str)
        with socket.socket(socket.AF_UNIX) as control:
            control.bind(str(socket_path))
        child.kill()
        child.wait(timeout=5)
    record(path, {**run, "backend_token": "unrelated-fixture"})
    malformed = path.read_bytes()
    assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "unknown"
    for operation in ("stop", "cleanup"):
        assert cli(root, "agent", operation, "marker").returncode
        assert path.read_bytes() == malformed and socket_path.exists()
    record(path, run)
    assert value(cli(root, "agent", "status", "marker"))["runtime_state"] == "stopped"
    shell = root / "data/shell-sockets/marker.sock"
    shell.parent.mkdir(parents=True)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(shell))
        listener.listen()
        assert cli(root, "agent", "cleanup", "marker").returncode
        assert socket_path.exists() and path.exists()
    assert value(cli(root, "agent", "cleanup", "marker"))["runtime_state"] == "stopped"
    assert not socket_path.exists() and not shell.exists() and not path.exists()


def wait_for(check, label, timeout=10):
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline, f"Timed out waiting for {label}"
        time.sleep(0.01)


@LINUX
@pytest.mark.parametrize("pause", ["transport", "entrypoint", "absent-pane"])
def test_concurrent_starts_reuse_a_terminal_before_guest_command_observation(tmp_path, root, pause):
    install_tmux(root)
    preset = REPO / "cli/src/safeyolo/launchers/tmux-window.sh"
    launcher = tmp_path / "launcher.sh"
    executable(launcher, f'''#!/bin/bash
case "$1" in
  launch)
    '{preset}' launch > "$SAFEYOLO_CONFIG_DIR/target.json" || exit
    printf ready > "$SAFEYOLO_CONFIG_DIR/launcher-ready"
    read -r release < "$SAFEYOLO_CONFIG_DIR/launcher-gate"
    /bin/cat "$SAFEYOLO_CONFIG_DIR/target.json";;
  pre_launch|post_launch|on_exit)
    printf '%s %s\\n' "$SAFEYOLO_LAUNCH_ID" "$1" >> "$SAFEYOLO_CONFIG_DIR/hooks";;
  *) exec '{preset}' "$@";;
esac
''')
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    created = create(root, workspace, "alice", "--command", "printf marker", "--launcher", launcher)
    environment = dict(os.environ, PATH=f"{root}/bin:/usr/bin:/bin", SAFEYOLO_DANGEROUSLY_ALLOW_ROOT="1")
    environment.pop("SAFEYOLO_RUNSC_ROOT", None)
    entrypoint_paused = pause != "transport"
    gates = [root / f"{name}-gate" for name in ("launcher", "entrypoint", "transport")]
    for gate in gates:
        os.mkfifo(gate, 0o600)

    def release(gate):
        with gate.open("w") as stream:
            stream.write("release\n")

    calls = []
    with owned_agent(root) as run, tmux_server(root), running(root, environment=environment):
        (root / "bin/safeyolo").unlink()
        executable(root / "bin/safeyolo", f'''#!/bin/bash
if [ "$4" = entrypoint ] && [ '{pause}' != transport ]; then
  printf ready > "$SAFEYOLO_CONFIG_DIR/entrypoint-ready"
  read -r release < "$SAFEYOLO_CONFIG_DIR/entrypoint-gate"
fi
exec '{selected_cli()}' "$@"
''')
        install_runtime(root, f'''#!/bin/bash
case "$3" in
  state) printf '{{"id":"%s","status":"running"}}\\n' "$4";;
  exec)
    case "${{@: -1}}" in
      *'observe check')
        [ ! -e '{root}/observer-error' ] || exit 2
        if [ -e '{root}/observed' ]; then printf running; else printf stopped; fi;;
      *'observe exec'*)
        printf '%s\\n' "$$" >> '{root}/starts'
        read -r release < '{root}/transport-gate'
        printf ready > '{root}/observed'
        exec /bin/sleep 30;;
      *) exit 2;;
    esac;;
  *) exit 2;;
esac
''')
        runtime_path = root / "agents/alice/runtime.json"
        runtime = runtime_path.read_bytes()
        launch_path = root / "agents/alice/current-launch.json"

        def launch():
            return json.loads(launch_path.read_bytes())

        def start():
            call = subprocess.Popen([str(selected_cli()), "--json", "--instance-dir", str(root), "agent", "start", "alice"],
                                    env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            calls.append(call)
            return call

        status = value(cli(root, "agent", "status", "alice", environment=environment))
        assert status["runtime_state"] == "running" and status["agent_state"] == "stopped"
        try:
            first = start()
            wait_for(lambda: (root / "launcher-ready").exists() and (
                (root / "entrypoint-ready").exists() if entrypoint_paused else
                (root / "starts").exists() and isinstance(launch().get("pid"), int)), "pending managed launch")
            assert first.poll() is None
            start()
            release(root / "launcher-gate")
            results = []
            for call in calls:
                stdout, stderr = call.communicate(timeout=15)
                assert call.returncode == 0, (stdout, stderr)
                results.append(json.loads(stdout))
            for result in results:
                assert result["agent_id"] == created["configuration"]["id"]
                assert result["run_id"] == status["run_id"]
                assert result["launch_id"] == results[0]["launch_id"]
                assert result["agent_state"] == ("starting" if entrypoint_paused else "launching")
            pending_record = launch()
            pane = pending_record["pane_id"]

            def tmux(*args):
                result = subprocess.run(["tmux", "-S", pending_record["tmux_socket"], *args],
                                        capture_output=True, text=True, timeout=5)
                assert result.returncode == 0, result.stderr
                return result.stdout.strip()

            def pane_observation():
                return tmux("display-message", "-p", "-t", pane, "#{@safeyolo_launch_id}:#{pane_dead}")

            live_pane = f"{pending_record['launch_id']}:0"
            assert pane_observation() == live_pane
            if entrypoint_paused:
                assert not (root / "starts").exists()
                saved_launch = launch_path.read_bytes()
                if pause == "absent-pane":
                    tmux("kill-pane", "-t", pane)
                else:
                    tmux("set-option", "-p", "-t", pane, "@safeyolo_launch_id", "another-launch")
                unknown = value(cli(root, "agent", "status", "alice", environment=environment))
                assert unknown["agent_state"] == "unknown" and unknown["runtime_state"] == "running"
                assert unknown["run_id"] == status["run_id"]
                assert unknown["terminal_state"] == "absent" and unknown["attachable"] is False
                refused = cli(root, "agent", "start", "alice", environment=environment)
                assert refused.returncode and "API 409 Conflict: Agent cannot start while unknown" in refused.stderr
                code, refused = admin_post(root, created["configuration"]["id"], "start")
                assert code == 409 and refused["error"] == "Agent cannot start while unknown"
                assert launch_path.read_bytes() == saved_launch and runtime_path.read_bytes() == runtime
                assert not (root / "starts").exists() and not (root / "hooks").exists()
                assert process_start_token(run.pid) == json.loads(runtime)["backend_token"]
                if pause == "absent-pane":
                    return
                assert pane_observation() == "another-launch:0"
                tmux("set-option", "-p", "-t", pane, "@safeyolo_launch_id", pending_record["launch_id"])
                assert pane_observation() == live_pane
            else:
                pending = launch_path.read_bytes()
                current = launch()
                record(launch_path, {**current, "process_token": "different-birth"})
                changed = launch_path.read_bytes()
                refused = cli(root, "agent", "start", "alice", environment=environment)
                assert refused.returncode and "API 409 Conflict: Agent cannot start while finishing" in refused.stderr
                assert launch_path.read_bytes() == changed
                assert process_start_token(current["pid"]) == current["process_token"]
                launch_path.write_bytes(pending)
            if entrypoint_paused:
                assert not (root / "starts").exists()
                release(root / "entrypoint-gate")
            wait_path(root / "starts", timeout=10)
            wait_for(lambda: (root / "hooks").exists() and f"{results[0]['launch_id']} post_launch" in
                     (root / "hooks").read_text().splitlines(), "post_launch hook")
            release(root / "transport-gate")
            wait_path(root / "observed", timeout=10)
            code, observed = admin_post(root, created["configuration"]["id"], "start")
            assert code == 200 and observed["agent_state"] == "running"
            assert observed["launch_id"] == results[0]["launch_id"] and observed["terminal_state"] == "running"
            assert observed["attachable"] is True and pane_observation() == live_pane
            assert launch()["state"] == "running"
            assert len((root / "starts").read_text().splitlines()) == 1
            assert len((root / "hooks").read_text().splitlines()) == 2
            assert runtime_path.read_bytes() == runtime and run.poll() is None
            saved_launch = launch_path.read_bytes()
            for failure in ("stopped", "error"):
                if failure == "stopped":
                    (root / "observed").unlink()
                else:
                    (root / "observer-error").write_text("unverified guest observation")
                unknown = value(cli(root, "agent", "status", "alice", environment=environment))
                assert unknown["agent_state"] == "unknown" and unknown["terminal_state"] == "running"
                assert unknown["attachable"] is True and pane_observation() == live_pane
                refused = cli(root, "agent", "start", "alice", environment=environment)
                assert refused.returncode and "API 409 Conflict: Agent cannot start while unknown" in refused.stderr
                assert launch_path.read_bytes() == saved_launch and runtime_path.read_bytes() == runtime
                assert len((root / "starts").read_text().splitlines()) == 1
                (root / "observed").write_text("ready")
            (root / "observer-error").unlink()
            record(launch_path, {**launch(), "state": "exited"})
            unclaimed = launch_path.read_bytes()
            code, manual = admin_post(root, created["configuration"]["id"], "start")
            assert code == 200 and manual["agent_state"] == "manual" and manual["launcher"]["kind"] == "manual"
            assert manual["terminal_state"] == "absent" and manual["attachable"] is False
            assert manual["run_id"] == status["run_id"] and pane_observation() == live_pane
            assert launch_path.read_bytes() == unclaimed and runtime_path.read_bytes() == runtime
            assert len((root / "starts").read_text().splitlines()) == 1
            assert len((root / "hooks").read_text().splitlines()) == 2
            launch_path.write_bytes(saved_launch)
        except (AssertionError, subprocess.TimeoutExpired):
            observed = subprocess.run(["tmux", "-S", str(root / "data/tmux.sock"), "capture-pane", "-p", "-S", "-40"],
                                      capture_output=True, text=True, timeout=5)
            print(observed.stdout[-4000:], file=sys.stderr)
            raise
        finally:
            for gate in gates:
                try:
                    descriptor = os.open(gate, os.O_WRONLY | os.O_NONBLOCK)
                except OSError as error:
                    if error.errno != 6:  # ENXIO: no reader remains after an early refusal.
                        raise
                else:
                    with os.fdopen(descriptor, "w") as stream:
                        stream.write("release\n")
            for call in calls:
                if call.poll() is None:
                    call.kill()
                call.communicate(timeout=5)




@LINUX
@pytest.mark.parametrize("change", ["none", "birth", "incarnation"])
def test_holder_stop_pins_the_original_birth_and_run_before_delete(tmp_path, root, change):
    configured = create(root, tmp_path, "alice")
    path = root / "agents/alice/runtime.json"
    foreign_root = tmp_path / "foreign"
    with owned_agent(root) as run, owned_agent(foreign_root) as foreign:
        saved = json.loads(path.read_bytes())
        saved.update(agent_id=configured["configuration"]["id"], state="running")
        record(path, saved)
        changed = dict(saved)
        if change == "birth":
            changed["holder_token"] = "changed-birth"
        elif change == "incarnation":
            changed = json.loads((foreign_root / "agents/alice/runtime.json").read_bytes())
        record(root / "changed.json", changed)
        install_runtime(root, f'''#!/bin/sh
case "$3" in
  state) printf '{{"id":"%s","status":"stopped"}}\\n' "$4";;
  delete)
    /bin/cp '{path}' '{root}/stopping.json'
    /bin/cp '{root}/changed.json' '{path}'
    if [ '{change}' = incarnation ]; then
      /bin/cp '{foreign_root}/agents/alice/userns.pid' '{root}/agents/alice/userns.pid'
      /bin/cp '{foreign_root}/agents/alice/config-share/host-launch-context.json' '{root}/agents/alice/config-share/host-launch-context.json'
    fi;;
  *) exit 2;;
esac
''')
        output = cli(root, "agent", "stop", "alice", human=True, environment={"PATH": str(root / "bin")})
        assert (root / "stopping.json").exists(), (output.stdout, output.stderr)
        stopping = json.loads((root / "stopping.json").read_bytes())
        assert stopping["state"] == "stopping" and stopping["agent_id"] == saved["agent_id"]
        assert foreign.poll() is None, "Foreign incarnation was signalled"
        if change == "none":
            assert output.returncode == 0, output.stderr
            assert not (root / "agents/alice/userns.pid").exists()
        else:
            assert output.returncode and "state was preserved" in output.stderr
            assert run.poll() is None, "Changed holder identity authorized a signal"
            assert json.loads(path.read_bytes()) == changed
            assert (root / "agents/alice/userns.pid").exists()


@LINUX
def test_unverified_holders_never_authorize_nsenter_or_signal(tmp_path, root):
    create(root, tmp_path, "alice")
    path = root / "agents/alice/runtime.json"
    with owned_agent(root) as run, owned_agent(tmp_path / "foreign") as foreign:
        saved = json.loads(path.read_bytes())
        executable(root / "bin/nsenter", f"#!/bin/sh\nprintf attempted >> '{root}/nsenter-attempts'; exit 99\n")
        for case in ("reused", "birth", "missing-token", "lookup-unavailable", "zombie"):
            current = {**saved, "backend_pid": None, "backend_token": None}
            pid = foreign.pid if case == "reused" else (0xFFFF_FFFF if case == "lookup-unavailable" else run.pid)
            current["holder_pid"] = pid
            if case == "birth":
                current["holder_token"] = "different-birth"
            elif case in ("missing-token", "lookup-unavailable"):
                current["holder_token"] = None
            elif case == "zombie":
                os.kill(run.pid, signal.SIGKILL)
                wait_zombie(run)
            record(path, current)
            before = path.read_bytes()
            (root / "agents/alice/userns.pid").write_text(str(pid))
            output = cli(root, "agent", "stop", "alice", human=True, environment={"PATH": str(root / "bin")})
            assert output.returncode and "unverified" in output.stderr, (case, output.stderr)
            assert path.read_bytes() == before and foreign.poll() is None
        assert not (root / "nsenter-attempts").exists()


@LINUX
def test_provider_failures_have_request_correlated_reasons_and_generic_502(tmp_path, root):
    create(root, tmp_path, "alice")
    path = root / "agents/alice/runtime.json"
    with owned_agent(root):
        saved = path.read_bytes()
        (root / "services").mkdir(exist_ok=True)
        (root / "services/alice.yaml").write_text("schema_version: 1\nname: alice\ndefault_host: proofspot.safeyolo.internal\ncapabilities:\n  reader:\n    routes:\n      - methods: [GET]\n        path: /api/**\n")
        (root / "policy.toml").write_text(
            "[hosts.\"proofspot.safeyolo.internal\"]\nservice='alice'\negress='allow'\nallow=['unknown:*']\n"
            "[hosts.\"*\"]\negress='deny'\n[agents.alice]\nagent_id='ag-11111111111111111111111111111111'\n"
            f"folder={json.dumps(str(tmp_path))}\n[agents.bob]\nagent_id='ag-22222222222222222222222222222222'\n"
            "[agents.bob.services.alice]\ncapability='reader'\n")
        socket = root / "bob.sock"
        config = root / "config.toml"
        config.write_text("admin_port=0\nflow_store_enabled=false\nagent_api_enabled=true\ngateway_services_dir='services'\n"
                          "readiness_file='data/ready.json'\n[[listeners]]\nagent_id='bob'\n" + f"socket_path={json.dumps(str(socket))}\n")
        install_runtime(root, f'''#!/bin/sh
mode=$(/bin/cat '{root}/mode')
case "$3" in
  state)
    [ "$mode" != state-error ] || {{ printf 'private-stderr secret-token' >&2; exit 1; }}
    if [ "$mode" = not-ready ]; then state=stopped; else state=running; fi
    printf '{{"id":"%s","status":"%s"}}\\n' "$4" "$state";;
  port-forward)
    case "$mode" in
      refused) printf 'connection was refused: /private/path secret-token' >&2; exit 1;;
      timeout) exec /bin/sleep 30;;
      *) printf 'private-stderr secret-token' >&2; exit 1;;
    esac;;
  delete) exit 0;;
  *) exit 2;;
esac
''')
        (root / "mode").write_text("refused")
        environment = dict(os.environ, SAFEYOLO_CONFIG_DIR=str(root), PATH=str(root / "bin"))
        proxy = Path(os.environ.get("SAFEYOLO_RUST_PROXY", selected_cli().with_name("safeyolo-proxy")))
        try:
            with child_process([str(proxy), "--config", str(config)], root, environment) as process:
                wait_path(root / "data/ready.json", timeout=15)
                wait_path(socket, timeout=15)
                api_token = (root / "data/agent_token").read_text().strip()
                _, _, raw = request(str(socket), "http://_safeyolo.proxy.internal/gateway/services", headers={"Authorization": f"Bearer {api_token}"})
                token = json.loads(raw)["authorized"]["alice"]["token"]
                for mode, reason in (
                    ("not-ready", "provider runtime is not ready"),
                    ("namespace", "provider namespace control is unavailable or recovery failed"),
                    ("state-error", "provider runsc command, state or port forwarding failed"),
                    ("forward-error", "provider runsc command, state or port forwarding failed"),
                    ("refused", "provider guest port refused the connection"), ("timeout", "provider transport timed out"),
                ):
                    (root / "mode").write_text(mode)
                    if mode == "namespace":
                        record(path, {**json.loads(saved), "holder_token": "unverified-holder", "backend_token": "unverified-backend"})
                    else:
                        path.write_bytes(saved)
                    status, headers, raw = request(str(socket), "http://proofspot.safeyolo.internal:8764/api/ready",
                                                   headers={"Authorization": f"Bearer {token}"}, timeout=25)
                    assert status == 502 and json.loads(raw) == {"error": "Proxy request failed"}, mode
                    request_id = {key.lower(): value for key, value in headers.items()}["x-safeyolo-request-id"]
                    logs = (root / "process.log").read_text()
                    assert f"request {request_id} failed: {reason}" in logs
                    assert not any(canary in logs for canary in ("secret-token", "private-stderr", "/private/path"))
                    assert "traffic.egress" not in (root / "logs/audit.jsonl").read_text()
                path.write_bytes(saved)
                (root / "mode").write_text("not-ready")
                stopped = cli(root, "agent", "stop", "alice", environment={"PATH": str(root / "bin")})
                assert stopped.returncode == 0, stopped.stderr
                value(cli(root, "stop"))
                assert process.wait(timeout=5) == 0
        finally:
            value(cli(root, "stop"))
