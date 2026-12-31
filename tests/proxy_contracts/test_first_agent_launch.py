"""First-launch host consent and the shared numbered operator interaction.

The proxy and policy effects are real. These controls do not claim a booted
guest or provider result; those require the authorized installed witness.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest
import tomlkit

from safeyolo.runtime_identity import process_is_alive, process_start_token
from safeyolo.rust_proxy import _ensure_signing_ca
from tests.proxy_contracts import test_native_credentials_cli as credentials
from tests.proxy_contracts.harness import launch_proxy, request
from tests.proxy_contracts.scenarios import OriginHandler, origin_server
from tests.proxy_contracts.test_https_contract import intercepted_request, mapped_https_origin
from tests.proxy_contracts.test_native_coord_operator import terminal, wait_terminal_exit
from tests.proxy_contracts.test_native_policy_cli import native_inputs, native_instance, restarted_proxy

AGENTS = '''
[agents.alice]
agent_id="ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[agents.bob]
agent_id="ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
'''
REPO = Path(__file__).resolve().parents[2]
OPERATOR_CLI = json.loads((REPO / "proxy/operator-cli.json").read_text())


def prompt(group, state, **bindings):
    text = OPERATOR_CLI["outputs"][group][state]
    for key, value in bindings.items():
        text = text.replace("{" + key + "}", str(value))
    return text.encode()


def _wait_for_active_policy(instance):
    deadline = time.monotonic() + 4
    while not instance.show()["saved_matches_active"]:
        assert time.monotonic() < deadline
        time.sleep(0.02)


@pytest.mark.parametrize("kind", ["network", "credential"])
@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_first_run_numbered_decisions_show_and_enforce_their_real_scope(tmp_path, kind, decision):
    network = "prompt" if kind == "network" else "allow"
    policy = f'''budget=12000
[hosts]
"*"={{egress="{network}",unknown_creds="prompt"}}
[credential.synthetic]
match=["first-launch-key"]
headers=["authorization"]
''' + AGENTS
    with origin_server(capture_heads=True) as origin, native_instance(tmp_path, source=policy) as instance:
        target = f"http://127.0.0.1:{origin.server_address[1]}/first-launch"
        headers = {"Authorization": "Bearer first-launch-key"} if kind == "credential" else {}
        status, _, _ = request(instance.paths["alice"], target, headers=headers)
        assert status == 428 and origin.accepts == 0
        with terminal(instance, ["approvals", "review", "--agent", "alice"]) as (process, master, until):
            output = until(prompt("watch", "choice_prompt"))
            if kind == "network":
                assert b"Network access" in output and b"[a] Always" in output
            else:
                assert b"Credential use" in output and b"Applies to all agents on this instance" in output
                assert b"first-launch-key" not in output
            key = OPERATOR_CLI["decisions"]["watch"]["approve" if decision == "approve" else "reject"]
            os.write(master, key.encode() + b"\n")
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
            assert b"first-launch-key" not in output
        _wait_for_active_policy(instance)
        status, _, body = request(instance.paths["alice"], target, headers=headers)
        if decision == "reject":
            assert status == 428 and origin.accepts == 0
        else:
            assert (status, body) == (200, b"hello")
            other_status, _, _ = request(instance.paths["bob"], target, headers=headers)
            assert other_status == (428 if kind == "network" else 200)
            assert origin.accepts == (1 if kind == "network" else 2)


def test_credential_picker_does_not_attribute_old_requests_to_a_recreated_name(tmp_path):
    policy = '''budget=12000
[hosts]
"*"={egress="allow",unknown_creds="prompt"}
[credential.synthetic]
match=["first-launch-key"]
headers=["authorization"]
''' + AGENTS
    with origin_server() as origin, native_instance(tmp_path, source=policy) as instance:
        target = f"http://127.0.0.1:{origin.server_address[1]}/identity"
        status, _, _ = request(instance.paths["alice"], target, headers={"Authorization": "Bearer first-launch-key"})
        assert status == 428 and origin.accepts == 0
        pending = instance.admin("GET", "/admin/approvals")["approvals"]
        identifier = pending[0]["request_id"]
        instance.apply(policy.replace("ag-" + "a" * 32, "ag-" + "c" * 32))
        refused = instance.cli("approvals", "approve", identifier, "--agent", "alice")
        assert refused.returncode != 0 and "selected current agent" in refused.stderr
        assert origin.accepts == 0 and not instance.show()["effective"]["hosts"].get("127.0.0.1")


@pytest.mark.parametrize("choice", ["decline", "interrupt"])
@pytest.mark.parametrize("harness,guided", [("claude", True), ("codex", False), ("pi", False), ("pi", True)])
def test_launch_refusal_has_no_setup_service_or_agent_effect(tmp_path, choice, harness, guided):
    artifacts, _, _ = native_inputs()
    binary = artifacts / "safeyolo"
    root, workspace = tmp_path / "installed", tmp_path / "workspace"
    workspace.mkdir()
    # This control stops before staging. No guest or provider input is used.
    initialized = subprocess.run([str(binary), "--dangerously-allow-root", "--instance-dir", str(root), "init"], capture_output=True, text=True, timeout=15)
    assert initialized.returncode == 0, initialized.stderr
    # These controls select an existing policy before exercising auth/workspace choices.
    policy_path = root / "policy.toml"
    policy_path.write_text(policy_path.read_text() + "\n# Explicit operator policy for this control.\n")
    (root / "bin").mkdir()
    (root / "bin/safeyolo").symlink_to(binary.resolve())
    scripts = root / "assets/contrib"
    scripts.mkdir(parents=True)
    shutil.copy2(REPO / f"contrib/{harness}-host-setup.sh", scripts)
    instance = SimpleNamespace(root=root, environment={**os.environ, "SAFEYOLO_DANGEROUSLY_ALLOW_ROOT": "1", "TERM": "xterm-256color"})
    policy = (root / "policy.toml").read_bytes()
    # Exercise guided and explicit selection before any setup effect.
    arguments = ["agent", "launch", "--auth", "client"] + ([] if guided else ["--harness", harness])
    with terminal(instance, arguments, cwd=workspace) as (process, master, until):
        if guided:
            until(prompt("launch", "harness_prompt"))
            os.write(master, b"3\n" if harness == "pi" else b"1\n")
        output = until(prompt("launch", "consent_prompt"))
        assert b"Shared read/write:" in output and b"runs in YOLO mode" in output
        canonical_workspace = workspace.resolve()
        home = Path.home().resolve()
        displayed_workspace = ("~/" + str(canonical_workspace.relative_to(home))
                               if canonical_workspace.is_relative_to(home) else str(canonical_workspace))
        assert displayed_workspace.encode() in output
        if choice == "decline":
            os.write(master, b"n\n")
            until(prompt("launch", "cancelled_new"))
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
        else:
            process.send_signal(signal.SIGINT)
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) in (-signal.SIGINT, 130)
    assert (root / "policy.toml").read_bytes() == policy
    assert not (root / "agents").exists()
    assert not (root / "data/proxy-process.json").exists()
    assert not (root / "data/coord/nats/process.json").exists()


@pytest.fixture
def codex_login_launch(tmp_path, _binary_cache):
    """Exercise consent, identity and the real import without a guest/build lane."""
    artifacts, _, _ = native_inputs()
    binary = (artifacts / "safeyolo").resolve()
    root, workspace = tmp_path / "installed", tmp_path / "workspace"
    workspace.mkdir()
    initialized = subprocess.run([str(binary), "--dangerously-allow-root", "--instance-dir", str(root), "init"],
                                 capture_output=True, text=True, timeout=15)
    assert initialized.returncode == 0, initialized.stderr
    # These controls select an existing policy before exercising auth/workspace choices.
    policy_path = root / "policy.toml"
    policy_path.write_text(policy_path.read_text() + "\n# Explicit operator policy for this control.\n")
    (root / "bin").mkdir()
    (root / "bin/safeyolo").symlink_to(binary)
    scripts = root / "assets/contrib"
    scripts.mkdir(parents=True)
    # Setup's command payload is immaterial to this boundary. No proxy or guest
    # artifacts are installed, so successful selection must stop before client
    # startup at the real missing-proxy diagnostic.
    script = scripts / "codex-host-setup.sh"
    script.write_text('#!/bin/sh\nset -eu\n'
                      'mkdir -p "$SAFEYOLO_AGENT_HOME/.codex"\n'
                      'printf "#!/bin/sh\\nexit 0\\n" > "$SAFEYOLO_AGENT_HOME/.safeyolo-command"\n'
                      'chmod 700 "$SAFEYOLO_AGENT_HOME/.safeyolo-command"\n')
    script.chmod(0o700)
    host_codex = tmp_path / ".codex"
    host_codex.mkdir()
    login = host_codex / "auth.json"
    login.write_text(json.dumps({"auth_mode": "chatgpt", "tokens": {
        "access_token": 'synthetic-first-launch-access.eyJleHAiOjIwMDAwMDAwMDB9.signature', "refresh_token": "synthetic-first-launch-refresh",
    }}) + "\n")
    login.chmod(0o600)
    instance = SimpleNamespace(root=root, environment={**os.environ, "SAFEYOLO_DANGEROUSLY_ALLOW_ROOT": "1", "TERM": "xterm-256color",
                                                     "CODEX_HOME": str(host_codex),
                                                     "SAFEYOLO_NATS_TEST_INSTANCE": str(root)})
    instance.arguments = ["agent", "launch", str(workspace), "--name", "first", "--harness", "codex", "--auth", "client"]
    instance.login = login
    instance.config_path = root / "config.toml"
    instance.policy = root / "policy.toml"

    def cli(*args):
        result = subprocess.run([str(binary), "--instance-dir", str(root), "--json", *args],
                                env=instance.environment, capture_output=True, text=True, timeout=15)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout) if result.stdout.startswith(("[", "{")) else result.stdout

    instance.cli = cli
    try:
        # Prewarm every isolated root from the session's reviewed binary.
        instance.cli("coord", "start", "--binary", str(_binary_cache))
        instance.cli("coord", "stop")
        yield instance
    finally:
        # A failed proxy spawn can still complete the independently owned NATS
        # start. Retire this fixture's Coord before pytest removes its state.
        # Coord's root-based stop resolves config.toml. Restore the fixture's
        # default filename after the selected-config assertions have finished.
        if instance.config_path != root / "config.toml":
            instance.config_path.rename(root / "config.toml")
        saved = instance.cli("coord", "status").get("process")
        subprocess.run([str(binary), "--instance-dir", str(root), "coord", "stop"],
                       env=instance.environment, capture_output=True, check=True, timeout=15)
        assert instance.cli("coord", "status") == {"state": "stopped"}
        if saved and process_is_alive(saved["pid"]):
            token = process_start_token(saved["pid"])
            assert token is not None and token != saved["token"], saved


def _codex_choice(until, master, *, new=True):
    if new:
        until(prompt("launch", "consent_prompt"))
        os.write(master, b"y\n")
    output = until(prompt("launch", "codex_choice"))
    assert b"Codex login" in output
    assert b"synthetic-first-launch-access" not in output
    assert b"synthetic-first-launch-refresh" not in output


def _copy_codex_file(instance):
    with terminal(instance, ["agent", "auth", "first"]) as (process, master, until):
        until(prompt("launch", "codex_review_prompt"))
        os.write(master, b"i\n")
        until(prompt("launch", "codex_file_prompt"))
        os.write(master, str(instance.login).encode() + b"\n")
        until(prompt("launch", "codex_file_copy_prompt", name="first"))
        os.write(master, b"y\n")
        output = until(b"Login copied to first.")
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
        return output


def _codex_adoption(until, master):
    os.write(master, b"1\n")
    output = until(prompt("launch", "codex_adoption_prompt"))
    assert b"Network and other credential controls still apply." in output
    os.write(master, b"y\n")
    return output + until(prompt("credentials", "storage_prompt"))


@pytest.mark.parametrize("selection", ["host", "file"])
def test_codex_client_api_key_copy_preserves_custody_policy_and_does_not_create_a_vault(
    codex_login_launch, selection, blackbox_chain_material,
):
    instance = codex_login_launch
    # Valid-format fixture input exercises the real classifier, never a provider.
    key = "sk-proj-" + "a1b2c3d4e5f6g7h8i9j0" * 4
    instance.login.write_text(json.dumps({"OPENAI_API_KEY": key}) + "\n")
    original = instance.login.read_bytes()
    if selection == "file":
        with terminal(instance, instance.arguments) as (process, master, until):
            _codex_choice(until, master)
            os.write(master, b"q\n")
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
        copied_output = _copy_codex_file(instance)
        assert b"Login copied to first." in copied_output and key.encode() not in copied_output
    with terminal(instance, instance.arguments) as (process, master, until):
        if selection == "host":
            _codex_choice(until, master)
        policy = (instance.root / "policy.toml").read_bytes()
        if selection == "host":
            os.write(master, b"1\n")
        output = until(b"First-agent services failed")
        if selection == "host":
            assert b"API-key login copied for first" in output
        assert key.encode() not in output
        assert prompt("credentials", "storage_prompt") not in output
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) != 0
    copied = instance.root / "agents/first/home/.codex/auth.json"
    assert copied.read_bytes() == original == instance.login.read_bytes()
    assert copied.stat().st_mode & 0o777 == 0o600
    assert (instance.root / "policy.toml").read_bytes() == policy
    assert not (instance.root / "data/credentials.enc").exists()
    assert not (instance.root / "data/credentials.key").exists()
    # Copying grants no authority. Use the initialized policy and copied input
    # at the native HTTPS boundary; this controlled reply is not a model task.
    public, private = blackbox_chain_material
    selected_key = json.loads(copied.read_text())["OPENAI_API_KEY"]

    class ApiRequest(OriginHandler):
        def do_POST(self):
            self.server.credential = self.headers.get("Authorization")
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.do_GET()

    with mapped_https_origin(public / "sinkhole.crt", private / "sinkhole.key",
                             ("api.openai.com", "attacker.com")) as (origin, parent):
        origin.RequestHandlerClass = ApiRequest
        directory = instance.root.parent / "controlled-provider"
        _ensure_signing_ca(directory / "ca")
        with launch_proxy("rust", directory, policy.decode(), native_product=True, tls=True,
                          upstream_ca=public / "ca.crt", parent_proxy=parent, agents=("first",)) as proxy:
            headers = {"Authorization": "Bearer " + selected_key}
            status, _, _ = intercepted_request(proxy, "api.openai.com", agent="first",
                                               path="/v1/responses", method="POST", headers=headers, body=b'{}')
            assert status == 200 and len(origin.requests) == 1
            assert origin.credential == headers["Authorization"]
            assert proxy.events("security.credential_guard")[0]["decision"] == "allow"
            status, _, _ = intercepted_request(proxy, "attacker.com", agent="first",
                                               path="/v1/responses", method="POST", headers=headers, body=b'{}')
            assert status == 428 and len(origin.requests) == 1
    assert (instance.root / "policy.toml").read_bytes() == policy


@pytest.mark.parametrize("custom_name", [False, True])
def test_return_launch_reuses_saved_codex_without_repeating_the_harness(codex_login_launch, custom_name):
    instance = codex_login_launch
    workspace = instance.arguments[2]
    arguments = ["agent", "launch", workspace, "--harness", "codex", "--auth", "client"]
    if custom_name:
        arguments += ["--name", "my-codex"]
    with terminal(instance, arguments) as (process, master, until):
        _codex_choice(until, master)
        os.write(master, b"q\n")
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
    policy = (instance.root / "policy.toml").read_bytes()
    name, = tomllib.loads(policy.decode())["agents"]
    identifier = tomllib.loads(policy.decode())["agents"][name]["agent_id"]
    # Both workspace lookup and explicit name retain generated/custom names.
    for selection in ([workspace], [workspace, "--name", name], ["--name", name]):
        with terminal(instance, ["agent", "launch", *selection]) as (process, master, until):
            output = until(prompt("launch", "codex_choice"))
            assert b"Copy the supported host login" in output
            assert identifier.encode() not in output
            assert prompt("launch", "consent_prompt") not in output
            os.write(master, b"q\n")
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
        assert (instance.root / "policy.toml").read_bytes() == policy
    assert not (instance.root / "data/proxy-process.json").exists()


def test_return_launch_resolves_ambiguity_and_respects_explicit_harness(codex_login_launch):
    instance = codex_login_launch
    with terminal(instance, instance.arguments) as (process, master, until):
        _codex_choice(until, master)
        os.write(master, b"q\n")
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
    workspace = instance.arguments[2]
    instance.cli("agent", "create", "other", "--workspace", workspace)
    scripts = instance.root / "assets/contrib"
    shutil.copy2(scripts / "codex-host-setup.sh", scripts / "claude-host-setup.sh")
    policy_path = instance.root / "policy.toml"
    policy = tomlkit.parse(policy_path.read_text())
    policy["agents"]["other"]["host_script"] = str(scripts / "claude-host-setup.sh")
    policy_path.write_text(tomlkit.dumps(policy))
    saved = policy_path.read_bytes()
    binary = (instance.root / "bin/safeyolo").resolve()
    result = subprocess.run([str(binary), "--instance-dir", str(instance.root), "agent", "launch", workspace],
                            env=instance.environment, capture_output=True, text=True, timeout=10)
    assert result.returncode != 0
    assert "first" in result.stderr and "other" in result.stderr and "--name NAME" in result.stderr
    with terminal(instance, ["agent", "launch", workspace]) as (process, master, until):
        output = until(b"Agent [")
        assert b"first" in output and b"other" in output
        os.write(master, b"1\n")
        until(prompt("launch", "codex_choice"))
        os.write(master, b"q\n")
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
    # An explicit harness selects the matching saved binding before any default.
    with terminal(instance, ["agent", "launch", workspace, "--harness", "codex"]) as (process, master, until):
        output = until(prompt("launch", "codex_choice"))
        assert b"Copy the supported host login" in output and b"Agent [" not in output
        os.write(master, b"q\n")
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
    conflict = subprocess.run([str(binary), "--instance-dir", str(instance.root), "agent", "launch", workspace,
                               "--harness", "claude", "--name", "first"],
                              env=instance.environment, capture_output=True, text=True, timeout=10)
    assert conflict.returncode != 0 and "different workspace, harness or launcher" in conflict.stderr
    assert policy_path.read_bytes() == saved


@pytest.mark.parametrize("selection", ["host", "default_host", "file"])
def test_codex_launch_authorizes_selected_login_for_created_identity_before_startup(codex_login_launch, selection):
    instance = codex_login_launch
    if selection == "default_host":
        instance.environment.pop("CODEX_HOME")
        instance.environment["HOME"] = str(instance.login.parent.parent)
    original = instance.login.read_bytes(), instance.login.stat()
    if selection == "file":
        with terminal(instance, instance.arguments) as (process, master, until):
            _codex_choice(until, master)
            os.write(master, b"q\n")
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
        _copy_codex_file(instance)
    arguments = ["agent", "auth", "first"] if selection == "file" else instance.arguments
    with terminal(instance, arguments) as (process, master, until):
        _codex_choice(until, master, new=selection != "file")
        assert instance.cli("credentials", "list") == []
        policy = (instance.root / "policy.toml").read_bytes()
        agent = tomllib.loads(policy.decode())["agents"]["first"]
        output = _codex_adoption(until, master)
        assert not (instance.root / "data/credentials.key").exists()
        os.write(master, b"1\n")
        output += until(b"Codex login adoption recorded for first")
        if selection != "file":
            output += until(b"First-agent services failed")
            assert output.index(b"Codex login adoption recorded") < output.index(b"First-agent services failed")
        assert b"synthetic-first-launch-access" not in output and b"synthetic-first-launch-refresh" not in output
        assert (wait_terminal_exit(process, master, bytearray(), timeout=5) == 0) == (selection == "file")
    imported, = instance.cli("credentials", "list")
    assert imported["type"] == "codex_subscription"
    assert imported["codex"]["agent"] == "first"
    assert imported["codex"]["agent_id"] == agent["agent_id"]
    assert imported["codex"]["run_id"] is None
    home = instance.root / "agents/first/home"
    auth = home / ".codex/auth.json"
    marker = home / ".codex/.safeyolo-provenance.json"
    assert auth.read_bytes() == original[0] and auth.stat().st_mode & 0o777 == 0o600
    assert json.loads(marker.read_text())["state"] == "agent-local"
    assert instance.login.read_bytes() == original[0]
    assert instance.login.stat().st_ino == original[1].st_ino
    assert instance.login.stat().st_mode == original[1].st_mode
    assert (instance.root / "policy.toml").read_bytes() == policy
    saved = {path: path.read_bytes() for path in (auth, marker, instance.root / "data/credentials.enc")}
    # A stopped repeat does not silently import again or undo a revocation.
    for revoke in (False, True):
        if revoke:
            instance.cli("credentials", "remove", imported["name"])
        with terminal(instance, instance.arguments) as (process, master, until):
            output = until(b"First-agent services failed")
            assert prompt("launch", "codex_choice") not in output
            assert b"Codex login adoption recorded" not in output
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) != 0
        assert instance.cli("credentials", "list") == ([] if revoke else [imported])
        for path in (auth, marker):
            assert path.read_bytes() == saved[path]
        if not revoke:
            assert (instance.root / "data/credentials.enc").read_bytes() == saved[instance.root / "data/credentials.enc"]
    with terminal(instance, ["agent", "auth", "first"]) as (process, master, until):
        _codex_choice(until, master, new=False)
        os.write(master, b"1\n")
        until(prompt("launch", "codex_adoption_prompt"))
        os.write(master, b"y\n")
        until(b"Codex login adoption recorded for first")
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
    restored, = instance.cli("credentials", "list")
    assert restored["codex"]["agent_id"] == agent["agent_id"]
    assert restored["codex"]["import_id"] != imported["codex"]["import_id"]
    assert auth.read_bytes() == original[0]


def test_codex_launch_offers_passphrase_storage_on_its_first_import(codex_login_launch):
    instance = codex_login_launch
    protected = b"synthetic-codex-storage-passphrase"
    with terminal(instance, instance.arguments) as (process, master, until):
        _codex_choice(until, master)
        output = _codex_adoption(until, master)
        assert not (instance.root / "data/credentials.key").exists()
        os.write(master, b"2\n")
        output += until(prompt("credentials", "new_passphrase"))
        os.write(master, protected + b"\n")
        output += until(prompt("credentials", "repeat_passphrase"))
        os.write(master, protected + b"\n")
        output += until(b"First-agent services failed")
        assert b"Codex login adoption recorded for first" in output
        assert protected not in output
        assert b"synthetic-first-launch-access" not in output
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) != 0
    assert (instance.root / "data/credentials.key").read_text() == "safeyolo-passphrase-v1"
    pass_file = instance.root.parent / "passphrase"
    pass_file.write_bytes(protected)
    imported, = instance.cli("credentials", "list", "--passphrase-file", str(pass_file))
    assert imported["codex"]["agent"] == "first"


def test_locked_passphrase_start_keeps_services_and_unrelated_traffic_ready(tmp_path, monkeypatch):
    # Use the installed startup command, real NATS and synthetic storage. No
    # guest or provider login is needed to observe this credential boundary.
    monkeypatch.setenv("SAFEYOLO_NATS_TEST_INSTANCE", f"locked-{tmp_path.name}")
    protected = "synthetic-locked-start-passphrase"
    wrong = "synthetic-wrong-start-passphrase"
    pass_file, wrong_file, value_file = (tmp_path / name for name in ("passphrase", "wrong", "value"))
    for path, value in ((pass_file, protected), (wrong_file, wrong), (value_file, credentials.LOCAL)):
        path.write_text(value)
        path.chmod(0o600)
    source = credentials.POLICY + r'''
[credential.locked-fixture]
match=['\Asynthetic-native-local-credential-[0-9]+\Z']
headers=['authorization']
[hosts."127.0.0.1"]
allow=["gateway-fixture:*", "locked-fixture:*"]
'''
    with origin_server(capture_heads=True) as origin, native_instance(
        tmp_path, source,
        services=True, capture=True,
        service_sources={"notes.yaml": json.dumps(credentials.SERVICE)},
    ) as instance:
        credentials.cli(instance, "credentials", "add", "local", "--storage", "passphrase",
                        "--passphrase-file", str(pass_file), "--value-file", str(value_file))
        credentials.authorize(instance)
        credential = credentials.token(instance)
        credentials.deliver(instance, origin, credential)
        files = [instance.root / "data" / name for name in ("credentials.enc", "credentials.key")]
        saved = [(path.read_bytes(), path.stat()) for path in files]
        assert saved[1][0] == b"safeyolo-passphrase-v1"
        # Prime the existing reviewed NATS cache, outside the locked start.
        arguments = ["coord", "start"]
        if binary := os.environ.get("SAFEYOLO_COORD_NATS_BINARY"):
            arguments += ["--binary", binary]
        # The quick CI lane may acquire NATS with host curl/tar. Restore the
        # native-only PATH before observing locked service startup and traffic.
        with monkeypatch.context() as preparation:
            preparation.setitem(instance.environment, "PATH", os.environ["PATH"])
            credentials.cli(instance, *arguments)
        credentials.cli(instance, "coord", "stop")

        def locked_controls():
            body = credentials.deliver(instance, origin, credential, status=503)
            assert b"VAULT_LOCKED" in body
            assert b"credentials unlock" in body
            assert b"still be starting" not in body
            target = f"http://127.0.0.1:{origin.server_address[1]}/ordinary"
            before = origin.accepts
            status, _, body = request(instance.paths["alice"], target)
            assert (status, body) == (200, b"hello")
            status, headers, body = request(instance.paths["alice"], target,
                                            headers={"Authorization": "Bearer " + credentials.DETECTED})
            assert status == 403 and headers["x-blocked-by"] == "credential-guard"
            assert credentials.DETECTED.encode() not in body
            credentials.deliver(instance, origin, credential, agent="bob", status=403)
            status, _, _ = request(instance.paths["alice"], target.replace("127.0.0.1", "localhost"))
            assert status == 403 and origin.accepts == before + 1
            for path, (content, metadata) in zip(files, saved):
                assert path.read_bytes() == content
                current = path.stat()
                assert (current.st_uid, current.st_gid, current.st_mode) == (
                    metadata.st_uid, metadata.st_gid, metadata.st_mode,
                )

        with restarted_proxy(instance):
            ready = json.loads((instance.root / "data/ready.json").read_text())
            proxy = json.loads((instance.root / "data/proxy-process.json").read_text())
            assert ready["ready"] and ready["pid"] == proxy["pid"]
            instance.admin("GET", "/admin/instance")
            assert instance.agent_api("alice", "/health")["agent_api"] == "ok"
            coord = credentials.cli(instance, "coord", "status")
            assert coord["state"] == "running"
            nats = coord["process"]
            births = {record["pid"]: process_start_token(record["pid"]) for record in (proxy, nats)}
            assert all(births.values())
            assert all(births[record["pid"]] == record["token"] for record in (proxy, nats))
            ports = [ready["admin_port"], nats["client_port"], nats["monitor_port"]]
            for port in ports:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    pass
            credential = credentials.token(instance)
            locked_controls()
            # Neither a missing/wrong unlock, an explicit CLI read nor service
            # reuse may silently unlock the running proxy.
            for arguments in (("credentials", "list"), ("credentials", "unlock"),
                              ("credentials", "unlock", "--passphrase-file", str(wrong_file))):
                refused = instance.cli(*arguments)
                assert refused.returncode != 0
                assert all(value not in refused.stdout + refused.stderr for value in (protected, wrong, credentials.LOCAL))
                locked_controls()
            assert credentials.cli(instance, "credentials", "list", "--passphrase-file", str(pass_file))[0]["name"] == "local"
            credentials.cli(instance, "start")
            assert json.loads((instance.root / "data/ready.json").read_text())["pid"] == proxy["pid"]
            locked_controls()
            credentials.cli(instance, "credentials", "unlock", "--passphrase-file", str(pass_file))
            credentials.deliver(instance, origin, credential)
            credentials.deliver(instance, origin, credential, agent="bob", status=403)
            credentials.cli(instance, "credentials", "lock")
            locked_controls()
            credentials.cli(instance, "credentials", "unlock", "--passphrase-file", str(pass_file))
            credentials.deliver(instance, origin, credential)
            credentials.surfaces(instance, (credentials.LOCAL, credentials.EXTERNAL, credentials.AUTH,
                                            credentials.DETECTED, protected, wrong))
        assert credentials.cli(instance, "coord", "status") == {"state": "stopped"}
        assert not (instance.root / "data/ready.json").exists()
        assert not any(Path(path).exists() for path in instance.paths.values())
        for pid, birth in births.items():
            assert not process_is_alive(pid) or process_start_token(pid) != birth
        for port in ports:
            with socket.socket() as listener:
                listener.settimeout(1)
                assert listener.connect_ex(("127.0.0.1", port)) != 0


def test_codex_login_selection_uses_the_launch_config(codex_login_launch):
    instance = codex_login_launch
    config = instance.root / "selected.toml"
    (instance.root / "config.toml").rename(config)
    instance.config_path = config
    binary = str(instance.root / "bin/safeyolo")
    with terminal(instance, command=[binary, "--config", str(config), *instance.arguments]) as (process, master, until):
        _codex_choice(until, master)
        _codex_adoption(until, master)
        os.write(master, b"1\n")
        output = until(b"First-agent services failed")
        assert b"Codex login adoption recorded for first" in output
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) != 0
    result = subprocess.run([binary, "--config", str(config), "--json", "credentials", "list"],
                            env=instance.environment, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    record, = json.loads(result.stdout)
    agent = tomllib.loads((instance.root / "policy.toml").read_text())["agents"]["first"]
    assert record["codex"]["agent_id"] == agent["agent_id"]
    assert not (instance.root / "config.toml").exists()


@pytest.mark.parametrize("choice", ["skip", "cancel", "eof", "interrupt", "bad_input", "changed_identity"])
def test_codex_login_refusal_and_failed_selection_create_no_authority(codex_login_launch, choice):
    instance = codex_login_launch
    original = instance.login.read_bytes()
    with terminal(instance, instance.arguments) as (process, master, until):
        _codex_choice(until, master)
        if choice == "skip":
            os.write(master, b"2\n")
            until(b"First-agent services failed")
        elif choice == "interrupt":
            process.send_signal(signal.SIGINT)
        elif choice == "eof":
            os.write(master, b"\x04")
            until(b"Launch cancelled")
        elif choice == "changed_identity":
            policy = instance.root / "policy.toml"
            document = tomlkit.parse(policy.read_text())
            document["agents"]["first"]["agent_id"] = "ag-" + "f" * 32
            policy.write_text(tomlkit.dumps(document))
            os.write(master, b"1\n")
            until(b"configuration identity changed")
        else:
            if choice == "bad_input":
                os.write(master, b"not-a-choice\n")
                output = until(prompt("launch", "codex_choice"))
                assert OPERATOR_CLI["decisions"]["launch"]["codex"]["invalid"].encode() in output
            os.write(master, b"q\n")
            until(b"Launch cancelled")
        code = wait_terminal_exit(process, master, bytearray(), timeout=5)
        if choice == "interrupt":
            assert code in (-signal.SIGINT, 130)
        elif choice in ("skip", "changed_identity"):
            assert code != 0
        else:
            assert code == 0
    assert instance.cli("credentials", "list") == []
    assert not (instance.root / "agents/first/home/.codex/auth.json").exists()
    assert instance.login.read_bytes() == original
    assert not (instance.root / "data/proxy-process.json").exists()
    if choice == "skip":
        # Skipping login reaches service startup. Coord is independent of the
        # missing proxy; a ready owned NATS is not credential authority.
        status = instance.cli("coord", "status")
        assert status["state"] in ("running", "stopped"), status
    else:
        assert not (instance.root / "data/coord/nats/process.json").exists()


@pytest.mark.parametrize("failure", ["malformed", "existing_login", "symlink", "directory"])
def test_codex_login_import_errors_preserve_owned_login_and_allow_cancellation(codex_login_launch, failure):
    instance = codex_login_launch
    with terminal(instance, instance.arguments) as (process, master, until):
        _codex_choice(until, master)
        os.write(master, b"q\n")
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
    auth = instance.root / "agents/first/home/.codex/auth.json"
    source = instance.login
    if failure == "malformed":
        source.write_text('{"tokens": "invalid-synthetic-login"}\n')
    elif failure == "directory":
        source = instance.login.parent
    original = instance.login.read_bytes()
    with terminal(instance, ["agent", "auth", "first"]) as (process, master, until):
        until(prompt("launch", "codex_review_prompt"))
        os.write(master, b"i\n")
        until(prompt("launch", "codex_file_prompt"))
        os.write(master, str(source).encode() + b"\n")
        if failure in ("existing_login", "symlink"):
            until(prompt("launch", "codex_file_copy_prompt", name="first"))
            if failure == "existing_login":
                auth.write_bytes(b"existing-agent-login\n")
                auth.chmod(0o600)
            else:
                auth.symlink_to(source)
            os.write(master, b"y\n")
            output = until(b"Host import refused: this agent now has login state.")
        else:
            output = until(prompt("credentials", "unsupported_file", client="Codex"))
        for secret in (b"synthetic-first-launch-access", b"synthetic-first-launch-refresh", b"invalid-synthetic-login"):
            assert secret not in output
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) != 0
    # The failed command grants nothing and leaves the original files intact.
    # Reopening the supported review gives a separate, cancellable selection.
    with terminal(instance, ["agent", "auth", "first"]) as (process, master, until):
        until(prompt("launch", "codex_choice") if failure in ("existing_login", "symlink")
              else prompt("launch", "codex_review_prompt"))
        os.write(master, b"q\n")
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
    assert instance.cli("credentials", "list") == []
    assert instance.login.read_bytes() == original
    if failure == "existing_login":
        assert auth.read_bytes() == b"existing-agent-login\n"
    elif failure == "symlink":
        assert auth.is_symlink()
    else:
        assert not auth.exists()
    assert not (instance.root / "data/proxy-process.json").exists()


@pytest.mark.parametrize("sources", ["absent", "host", "agent", "both", "unsupported", "unreadable"])
def test_codex_auth_offers_only_actions_supported_by_inspected_sources(codex_login_launch, sources):
    instance = codex_login_launch
    login = instance.login.read_bytes()
    with terminal(instance, instance.arguments) as (process, master, until):
        _codex_choice(until, master)
        os.write(master, b"q\n")
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
    auth = instance.root / "agents/first/home/.codex/auth.json"
    if sources in ("agent", "both"):
        auth.write_bytes(login)
        auth.chmod(0o600)
    if sources in ("absent", "agent"):
        instance.login.unlink()
    elif sources == "unsupported":
        instance.login.write_text('{"tokens":"unsupported-input"}\n')
    elif sources == "unreadable":
        instance.login.chmod(0)
    original_policy = instance.policy.read_bytes()
    with terminal(instance, ["agent", "auth", "first"]) as (process, master, until):
        if sources in ("agent", "both"):
            output = until(prompt("launch", "codex_choice"))
            assert b"Review authorization for this agent's saved login" in output
            assert b"Host import unavailable: this agent already has login state." in output
            assert b"Copy the supported host login" not in output
            os.write(master, b"q\n")
            expected_code = 0
        else:
            output = until(prompt("launch", "codex_review_prompt"))
            assert b"sandbox-held login missing" in output
            assert b"Copy an existing login file" in output
            if sources == "absent":
                os.write(master, b"q\n")
                expected_code = 0
            else:
                os.write(master, b"i\n")
                until(prompt("launch", "codex_file_prompt"))
                os.write(master, str(instance.login).encode() + b"\n")
                if sources == "host":
                    output += until(prompt("launch", "codex_file_copy_prompt", name="first"))
                    assert b"Supported Codex login found" in output
                    os.write(master, b"n\n")
                    expected_code = 0
                else:
                    output += until(prompt("credentials", "unreadable_file" if sources == "unreadable" else "unsupported_file", client="Codex"))
                    expected_code = 1
        assert b"synthetic-first-launch-access" not in output
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == expected_code
    if sources == "unreadable":
        instance.login.chmod(0o600)
    assert auth.exists() == (sources in ("agent", "both"))
    if auth.exists():
        assert auth.read_bytes() == login
    assert instance.policy.read_bytes() == original_policy
    assert instance.cli("credentials", "list") == []
    assert not (instance.root / "data/proxy-process.json").exists()


def test_codex_authorization_failure_reports_and_retains_the_completed_copy(codex_login_launch):
    instance = codex_login_launch
    original = instance.login.read_bytes()
    with terminal(instance, instance.arguments) as (process, master, until):
        _codex_choice(until, master)
        # A failed storage write happens after the actual selected-login copy.
        # This owned directory supplies that failure without changing the source.
        policy = instance.policy.read_bytes()
        _codex_adoption(until, master)
        (instance.root / "data/credentials.enc").mkdir()
        os.write(master, b"1\n")
        output = until(b"no failed authorization is retried automatically")
        assert b"Any completed copy is retained" in output
        assert b"agent auth first --json" in output
        assert b"synthetic-first-launch-access" not in output
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) != 0
    auth = instance.root / "agents/first/home/.codex/auth.json"
    assert auth.read_bytes() == original == instance.login.read_bytes()
    assert auth.stat().st_mode & 0o777 == 0o600
    assert instance.policy.read_bytes() == policy
    assert (instance.root / "data/credentials.enc").is_dir()
    assert not (instance.root / "data/proxy-process.json").exists()

    # Reconcile the completed copy before repairing this fixture's failed
    # storage operand. The supported auth command resumes that exact login.
    inspected = instance.cli("agent", "auth", "first")
    assert inspected["local_login"]["state"] == "found"
    unavailable = subprocess.run(
        [str(instance.root / "bin/safeyolo"), "--instance-dir", str(instance.root),
         "credentials", "list", "--json"],
        env=instance.environment, capture_output=True, text=True, timeout=15,
    )
    assert unavailable.returncode != 0 and not unavailable.stdout
    assert "corrupted vault" in unavailable.stderr
    (instance.root / "data/credentials.enc").rmdir()
    assert instance.cli("credentials", "list") == []
    with terminal(instance, ["agent", "auth", "first"]) as (process, master, until):
        _codex_choice(until, master, new=False)
        output = _codex_adoption(until, master)
        os.write(master, b"1\n")
        output += until(b"Codex login adoption recorded for first")
        assert b"synthetic-first-launch-access" not in output
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
    imported, = instance.cli("credentials", "list")
    agent = tomllib.loads(policy.decode())["agents"]["first"]
    assert imported["type"] == "codex_subscription"
    assert imported["codex"]["agent_id"] == agent["agent_id"]
    assert imported["codex"]["run_id"] is None
    assert auth.read_bytes() == original == instance.login.read_bytes()
    assert instance.policy.read_bytes() == policy
    assert not (instance.root / "data/proxy-process.json").exists()


def test_codex_retained_login_recovery_activates_only_its_selected_provider(
    tmp_path, blackbox_chain_material,
):
    """Join installed auth recovery to real proxy enforcement, without a login or model task."""
    access = "synthetic-first-launch-access.eyJleHAiOjIwMDAwMDAwMDB9.signature"
    policy = '''budget=12000
[hosts]
"*"={egress="allow",unknown_creds="prompt"}
[credential.synthetic]
match=["synthetic-first-launch-access[.][A-Za-z0-9._-]+", "synthetic-other-login"]
headers=["authorization"]
''' + AGENTS
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    configured = tomlkit.parse(policy)
    configured["agents"]["alice"]["folder"] = str(workspace)
    configured["agents"]["alice"]["host_script"] = str(
        tmp_path / "installed/assets/contrib/codex-host-setup.sh"
    )
    configured["agents"]["alice"]["authentication"] = "client"
    public, private = blackbox_chain_material
    with mapped_https_origin(public / "sinkhole.crt", private / "sinkhole.key",
                             ("chatgpt.com", "attacker.com")) as (origin, parent), native_instance(
        tmp_path, source=tomlkit.dumps(configured), parent_proxy=parent,
        extra_config=f'upstream_ca_file={json.dumps(str(public / "ca.crt"))}\n'
                     'tls_ca_file="certs/mitmproxy-ca.pem"\n',
    ) as instance:
        instance.environment["PATH"] = os.pathsep.join((str(instance.root / "bin"), "/usr/bin", "/bin"))
        instance.environment["CODEX_HOME"] = str(tmp_path / "empty-host/.codex")
        saved_policy = instance.policy.read_bytes()
        auth = instance.root / "agents/alice/home/.codex/auth.json"
        auth.parent.mkdir(parents=True, exist_ok=True)
        auth.write_text(json.dumps({"auth_mode": "chatgpt", "tokens": {
            "access_token": access, "refresh_token": "synthetic-first-launch-refresh",
        }}) + "\n")
        auth.chmod(0o600)
        saved_login = auth.read_bytes()
        # Complete the supported agent-local adoption step after sign-in. Its
        # provenance marker retains client state and grants no proxy access.
        adopted = subprocess.run(
            [str(instance.root / "bin/safeyolo-coord"), "codex-state", "--home",
             str(auth.parent.parent), "adopt"],
            env=instance.environment, capture_output=True, text=True, timeout=15,
        )
        assert adopted.returncode == 0, adopted.stderr
        assert json.loads(instance.cli("credentials", "list").stdout) == []
        headers = {"Authorization": "Bearer " + access}
        path = "/backend-api/wham/usage"
        ca_file = instance.root / "certs/mitmproxy-ca-cert.pem"
        # The ended request stays ended throughout inspection and setup.
        assert intercepted_request(instance, "chatgpt.com", agent="alice", path=path,
                                   headers=headers, ca_file=ca_file)[0] == 428
        pending = instance.admin("GET", "/admin/approvals")["approvals"]
        identifier = pending[0]["approval_id"]
        assert len(pending) == 1 and not origin.requests
        assert instance.cli("approvals", "show", identifier).returncode == 0
        assert instance.show()["saved_matches_active"]
        assert instance.cli("agent", "stop", "alice").returncode == 0
        for choice in (b"q\n", b"1\n"):
            with terminal(instance, ["agent", "auth", "alice"]) as (process, master, until):
                output = until(prompt("launch", "codex_choice"))
                assert b"Review authorization for this agent's saved login" in output
                assert b"Host import unavailable: this agent already has login state." in output
                os.write(master, choice)
                if choice == b"1\n":
                    output += until(prompt("launch", "codex_adoption_prompt"))
                    os.write(master, b"y\n")
                    output += until(prompt("credentials", "storage_prompt"))
                    os.write(master, b"1\n")
                    output += until(b"Codex login adoption recorded for alice")
                assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
                assert access.encode() not in output
            assert auth.read_bytes() == saved_login and auth.stat().st_mode & 0o777 == 0o600
            assert instance.policy.read_bytes() == saved_policy and not origin.requests
            assert instance.admin("GET", f"/admin/approvals/{identifier}")["status"] == "pending"
            if choice == b"q\n":
                assert json.loads(instance.cli("credentials", "list").stdout) == []
        imported, = json.loads(instance.cli("credentials", "list").stdout)
        assert imported["codex"]["agent_id"] == "ag-" + "a" * 32
        assert imported["codex"]["run_id"] is None
        assert instance.show()["saved_matches_active"]
        assert intercepted_request(instance, "chatgpt.com", agent="alice", path=path,
                                   headers=headers, ca_file=ca_file)[0] == 200
        assert len(origin.requests) == 1
        for agent, host, credential in [("bob", "chatgpt.com", access),
                                        ("alice", "attacker.com", access),
                                        ("alice", "chatgpt.com", "synthetic-other-login")]:
            assert intercepted_request(instance, host, agent=agent, path=path,
                                       headers={"Authorization": "Bearer " + credential}, ca_file=ca_file)[0] == 428
            assert len(origin.requests) == 1
        assert instance.policy.read_bytes() == saved_policy and auth.read_bytes() == saved_login


@pytest.mark.parametrize("missing_input", (
    ["rootfs-base.ext4", "Image", "initramfs.cpio.gz", "helper"]
    if os.uname().sysname == "Darwin" else ["rootfs-tree"]
))
@pytest.mark.parametrize("harness,host_settings", [("claude", False), ("claude", True), ("codex", False), ("pi", False)])
def test_missing_guest_retry_keeps_agent_setup_services_and_unrelated_traffic(missing_input, harness, host_settings):
    policy = 'budget=12000\n[hosts]\n"*"={egress="allow",unknown_creds="allow"}\n'
    # Agent listeners use the installed root, not the fixture's separate proxy
    # socket directory. A normal Darwin pytest path can fail before boot entry.
    with tempfile.TemporaryDirectory(prefix="sy-first-", dir=Path.home()) as directory, \
            origin_server() as origin, native_instance(Path(directory), source=policy) as instance:
        tmp_path = Path(directory)
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        host_home = tmp_path / "host-home"
        host_home.mkdir()
        if host_settings:
            (host_home / ".claude").mkdir()
            (host_home / ".claude/settings.json").write_text('{"model":"selected-fixture-model"}\n')
        if os.uname().sysname == "Darwin":
            agent_socket = instance.root.resolve() / "data/sockets/10.200.0.1_first/proxy.sock"
            assert len(os.fsencode(agent_socket)) < 104, agent_socket
            # These bytes cannot boot a guest. The selected missing input (or
            # missing executable) must prevent any helper from being spawned.
            share = instance.root / "share"
            share.mkdir(exist_ok=True)
            for name in ("rootfs-base.ext4", "Image", "initramfs.cpio.gz"):
                if name != missing_input:
                    (share / name).write_bytes(b"prelaunch fixture, not a boot image\n")
            if missing_input == "helper":
                (instance.root / "bin/safeyolo-vm").unlink()
                diagnostic = b"No such file or directory (os error 2)"
            else:
                diagnostic = f"missing agent boot input: {share / missing_input}".encode()
        else:
            diagnostic = f"installed rootfs tree is missing: {instance.root / 'share/rootfs-tree'}".encode()
        instance.environment.update(HOME=str(host_home), CODEX_HOME=str(host_home / ".codex"),
                                    PATH=f"{instance.root / 'bin'}:/usr/bin:/bin",
                                    TERM="xterm-256color", SAFEYOLO_NATS_TEST_INSTANCE=f"launch-{tmp_path.name}")
        arguments = ["coord", "start"]
        if binary := os.environ.get("SAFEYOLO_COORD_NATS_BINARY"):
            arguments += ["--binary", binary]
        started = instance.cli(*arguments)
        assert started.returncode == 0, started.stderr
        nats = json.loads(started.stdout)
        harness_args = ["--harness", harness, "--auth", "client"]
        try:
            receipt = instance.root / "assets/guest/safeyolo-coord.sha256"
            missing = receipt.with_name("coord-checksum.fixture-missing")
            policy_before_setup = instance.policy.read_bytes()
            receipt.rename(missing)
            try:
                with terminal(instance, ["agent", "launch", str(workspace), "--name", "first", *harness_args]) as (process, master, until):
                    until(prompt("launch", "consent_prompt"))
                    os.write(master, b"y\n")
                    output = until(b"First-agent host setup failed", timeout=30)
                    assert b"Copy these available host inputs?" not in output
                    assert wait_terminal_exit(process, master, bytearray(), timeout=5) != 0
                assert instance.policy.read_bytes() == policy_before_setup
                assert instance.process.poll() is None
            finally:
                missing.rename(receipt)
            with terminal(instance, ["agent", "launch", str(workspace), "--name", "first", *harness_args]) as (process, master, until):
                until(prompt("launch", "consent_prompt"))
                os.write(master, b"y\n")
                output = b""
                if harness == "codex":
                    output = until(prompt("launch", "codex_sign_in"))
                    os.write(master, b"\n")
                output += until(diagnostic, timeout=30)
                if harness == "codex":
                    assert b"Copy these available host inputs?" not in output
                assert diagnostic in output, output
                assert wait_terminal_exit(process, master, bytearray(), timeout=5) != 0
            runtime = instance.root / "agents/first/runtime.json"
            assert not runtime.exists()
            assert json.loads(instance.cli("agent", "status", "first").stdout)["runtime_state"] == "stopped"
            if harness == "pi":
                observed = json.loads(instance.cli("agent", "status", "first").stdout)
                assert observed["harness"] == "pi"
                assert observed["harness_capabilities"]["authentication"] == ["client"]
                auth_report = instance.cli("agent", "auth", "first", "--json")
                assert auth_report.returncode == 0, auth_report.stderr
                assert json.loads(auth_report.stdout)["provider_validity"] == "unknown"
            policy_bytes = instance.policy.read_bytes()
            command = instance.root / "agents/first/home/.safeyolo-command"
            previous = command.stat()
            command_bytes = command.read_bytes()
            home = command.parent
            if os.uname().sysname == "Linux":
                # Missing rootfs preparation fails before command wrapping or
                # selection of a launch generation. Keep the setup input.
                assert not (home / ".safeyolo-command.payload").exists()
                assert not (home.parent / "config-share/host-launch-context.json").exists()
            if harness == "codex":
                # macOS reaches backend input validation after wrapping. Linux
                # retains the original command until rootfs preparation passes.
                codex_command = (home / ".safeyolo-command.payload"
                                 if os.uname().sysname == "Darwin" else command)
                assert codex_command.read_bytes() == (REPO / "contrib/codex-command.sh").read_bytes()
                config = home / ".codex/config.toml"
                document = tomlkit.parse(config.read_text())
                document["model"] = "operator-selected-model"
                config.write_text(tomlkit.dumps(document))
                auth = home / ".codex/auth.json"
                auth.write_text('{"synthetic": "selected-agent-login"}\n')
                auth.chmod(0o600)
                adopted = subprocess.run([str(instance.root / "bin/safeyolo-coord"), "codex-state", "--home", str(home), "adopt"],
                                         env=instance.environment, capture_output=True, text=True, timeout=15)
                assert adopted.returncode == 0, adopted.stderr
                selected_state = {path: path.read_bytes() for path in (config, auth, home / ".codex/.safeyolo-provenance.json")}
            # The actual default selection finds the intended named agent.
            # It neither reapplies setup nor creates a second identity.
            with terminal(instance, ["agent", "launch", str(workspace), "--launcher", "tmux-window", *harness_args]) as (process, master, until):
                output = b""
                if harness == "codex":
                    output = until(prompt("launch", "codex_choice"))
                    os.write(master, b"2\n")
                output += until(diagnostic, timeout=30)
                assert prompt("launch", "consent_prompt") not in output
                assert diagnostic in output, output
                assert wait_terminal_exit(process, master, bytearray(), timeout=5) != 0
            assert not runtime.exists()
            assert instance.policy.read_bytes() == policy_bytes
            assert command.stat().st_ino == previous.st_ino and command.read_bytes() == command_bytes
            if harness == "pi":
                for selection in ([str(workspace)], ["--name", "first"]):
                    with terminal(instance, ["agent", "launch", *selection]) as (process, master, until):
                        output = until(diagnostic, timeout=30)
                        assert prompt("launch", "harness_prompt") not in output
                        assert prompt("launch", "consent_prompt") not in output
                        assert wait_terminal_exit(process, master, bytearray(), timeout=5) != 0
                    assert instance.policy.read_bytes() == policy_bytes
                    assert command.read_bytes() == command_bytes
            command.unlink()
            with terminal(instance, ["agent", "launch", str(workspace), *harness_args]) as (process, master, until):
                until(prompt("launch", "consent_prompt"))
                os.write(master, b"y\n")
                if harness == "codex":
                    until(prompt("launch", "codex_choice"))
                    os.write(master, b"2\n")
                output = until(diagnostic, timeout=30)
                assert diagnostic in output, output
                assert wait_terminal_exit(process, master, bytearray(), timeout=5) != 0
            assert not runtime.exists()
            assert command.read_bytes() == command_bytes
            if harness == "codex":
                assert {path: path.read_bytes() for path in selected_state} == selected_state
                assert codex_command.read_bytes() == (REPO / "contrib/codex-command.sh").read_bytes()
            # Explicit repair uses the existing TOML writer. Whitespace can
            # change, while every saved policy choice and agent field stays.
            assert tomllib.loads(instance.policy.read_text()) == tomllib.loads(policy_bytes.decode())
            assert json.loads(instance.cli("coord", "status").stdout)["process"] == nats
            assert instance.process.poll() is None
            target = f"http://127.0.0.1:{origin.server_address[1]}/unrelated-agent"
            assert request(instance.paths["alice"], target)[0] == 200
            launcher_conflict = instance.cli("agent", "launch", str(workspace), "--name", "first", "--launcher", "tmux-pane", *harness_args)
            assert launcher_conflict.returncode != 0 and "different workspace, harness or launcher" in launcher_conflict.stderr
            other = tmp_path / "other-workspace"
            other.mkdir()
            conflict = instance.cli("agent", "launch", str(other), "--name", "first", *harness_args)
            assert conflict.returncode != 0
            assert prompt("agent", "collision", name="first", existing_workspace=str(workspace),
                          command="safeyolo", workspace=str(other), alternative_name="first-review").decode() in conflict.stderr
            other_harness = "claude" if harness == "codex" else "codex"
            conflict = instance.cli("agent", "launch", str(workspace), "--name", "first", "--harness", other_harness)
            assert conflict.returncode != 0 and "different workspace, harness or launcher" in conflict.stderr
            assert tomllib.loads(instance.policy.read_text()) == tomllib.loads(policy_bytes.decode())
        finally:
            stopped = instance.cli("coord", "stop")
            assert stopped.returncode == 0, stopped.stderr
            assert json.loads(instance.cli("coord", "status").stdout)["state"] == "stopped"


def test_launch_waits_for_activation_without_applying_an_invalid_saved_policy(tmp_path):
    policy = 'budget=12000\n[hosts]\n"*"={egress="allow",unknown_creds="allow"}\n' + AGENTS
    # This refusal precedes guest startup; use source assets and real native
    # services without acquiring an unrelated installed runtime.
    with origin_server() as origin, native_instance(tmp_path, source=policy, source_fixture=True) as instance:
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        instance.environment.update(PATH=f"{instance.root / 'bin'}:/usr/bin:/bin", TERM="xterm-256color",
                                    CODEX_HOME=str(tmp_path / "empty-host/.codex"))
        arguments = ["coord", "start"]
        if binary := os.environ.get("SAFEYOLO_COORD_NATS_BINARY"):
            arguments += ["--binary", binary]
        started = instance.cli(*arguments)
        assert started.returncode == 0, started.stderr
        try:
            with terminal(instance, ["agent", "launch", str(workspace), "--name", "first",
                                     "--harness", "codex", "--auth", "client"]) as (process, master, until):
                until(prompt("launch", "consent_prompt"))
                os.write(master, b"y\n")
                until(prompt("launch", "codex_sign_in"))
                saved = instance.policy.read_bytes()
                command = instance.root / "agents/first/home/.safeyolo-command"
                command_bytes = command.read_bytes()
                # The operator changes the saved file while launch awaits input.
                # The watcher must retain its active generation on rejection.
                invalid = b"[hosts\n"
                instance.policy.write_bytes(invalid)
                os.write(master, b"\n")
                until(prompt("policy_setup", "apply_uncertain"), timeout=10)
                assert wait_terminal_exit(process, master, bytearray(), timeout=5) != 0
            assert instance.policy.read_bytes() == invalid
            assert not instance.show()["saved_matches_active"]
            assert command.read_bytes() == command_bytes
            assert not (command.parent / ".codex/auth.json").exists()
            assert not (command.parent.parent / "runtime.json").exists()
            assert not (command.parent.parent / "config-share/host-launch-context.json").exists()
            assert instance.process.poll() is None
            target = f"http://127.0.0.1:{origin.server_address[1]}/unrelated-agent"
            assert request(instance.paths["alice"], target)[0] == 200
            # Only explicit repair activates the retained, valid setup.
            instance.apply(saved.decode())
            assert instance.show()["saved_matches_active"]
            assert command.read_bytes() == command_bytes
        finally:
            stopped = instance.cli("coord", "stop")
            assert stopped.returncode == 0, stopped.stderr


def test_unsupported_launch_harness_is_rejected_before_instance_mutation(tmp_path):
    artifacts, _, _ = native_inputs()
    root = tmp_path / "installed"
    initialized = subprocess.run([str(artifacts / "safeyolo"), "--dangerously-allow-root", "--instance-dir", str(root), "init"],
                                 capture_output=True, text=True, timeout=15)
    assert initialized.returncode == 0, initialized.stderr
    # These controls select an existing policy before exercising auth/workspace choices.
    policy_path = root / "policy.toml"
    policy_path.write_text(policy_path.read_text() + "\n# Explicit operator policy for this control.\n")
    saved = {name: (root / name).read_bytes() for name in ("policy.toml", "config.toml")}
    result = subprocess.run([str(artifacts / "safeyolo"), "--instance-dir", str(root), "agent", "launch", "--harness", "unknown"],
                            capture_output=True, text=True, timeout=15)
    assert result.returncode != 0
    assert "available: claude, codex" in result.stderr
    assert {name: (root / name).read_bytes() for name in saved} == saved
    assert not (root / "agents").exists()
    assert not (root / "data/proxy-process.json").exists()
    assert not (root / "data/coord/nats/process.json").exists()


@pytest.mark.parametrize("auth_state", ["unadopted", "symlink"])
def test_codex_launch_keeps_selected_authentication_on_setup_refusal(tmp_path, auth_state):
    with native_instance(tmp_path) as instance:
        instance.environment.update(PATH=f"{instance.root / 'bin'}:/usr/bin:/bin", TERM="xterm-256color")
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        home = instance.root / "agents/first/home"
        codex = home / ".codex"
        codex.mkdir(parents=True, mode=0o700)
        config = codex / "config.toml"
        config.write_text('model = "operator-selected-model"\n')
        config.chmod(0o600)
        original_config = config.read_bytes()
        auth = codex / "auth.json"
        if auth_state == "symlink":
            target = tmp_path / "unrelated-auth"
            target.write_text("synthetic-unrelated-login\n")
            target.chmod(0o600)
            auth.symlink_to(target)
            diagnostic = b"unsafe agent-local path"
        else:
            auth.write_text("synthetic-unadopted-login\n")
            auth.chmod(0o600)
            diagnostic = b"codex-state adopt"
        original_auth = auth.read_bytes()
        policy = instance.policy.read_bytes()
        with terminal(instance, ["agent", "launch", str(workspace), "--name", "first", "--harness", "codex", "--auth", "client"]) as (process, master, until):
            until(prompt("launch", "consent_prompt"))
            os.write(master, b"y\n")
            output = until(b"First-agent host setup failed", timeout=30)
            assert diagnostic in output
            assert original_auth not in output
            assert b"Copy these available host inputs?" not in output
            assert not (instance.root / "agents/first/runtime.json").exists()
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) != 0
        assert instance.policy.read_bytes() == policy
        assert config.read_bytes() == original_config
        assert auth.read_bytes() == original_auth
        assert auth.is_symlink() == (auth_state == "symlink")
        if auth_state == "unadopted":
            assert json.loads((codex / ".safeyolo-provenance.json").read_text())["state"] == "legacy-unknown"
        assert not (instance.root / "data/coord/nats/process.json").exists()
        assert instance.process.poll() is None


CREDENTIAL_RETRY_POLICY = '''budget=12000
[hosts]
"*"={egress="allow",unknown_creds="prompt"}
[credential.synthetic]
match=["first-launch-key", "second-launch-key"]
headers=["authorization", "x-api-key"]
''' + AGENTS


def test_pending_credential_list_does_not_derive_authority_from_retained_audit(tmp_path):
    with origin_server() as origin, native_instance(tmp_path, source=CREDENTIAL_RETRY_POLICY) as instance:
        target = f"http://127.0.0.1:{origin.server_address[1]}/pending"
        assert request(instance.paths["alice"], target,
                       headers={"Authorization": "Bearer first-launch-key"})[0] == 428
        original = instance.admin("GET", "/admin/approvals")["approvals"][0]
        audit = instance.root / "logs/audit.jsonl"
        seed = next(row for row in map(json.loads, audit.read_text().splitlines())
                    if row.get("event") == "security.credential_guard")
        prompts = []
        for index in range(4000):
            fingerprint = f"hmac:{index:016x}"
            prompts.append({**seed, "request_id": f"req-{index:032x}",
                            "approval": {**seed["approval"], "key": fingerprint},
                            "details": {**seed["details"], "fingerprint": fingerprint}})
        # Duplicate and altered audit deliveries cannot create or replace
        # authority in the host-owned approval record.
        prompts.append({**prompts[0],
                        "approval": {**seed["approval"], "key": "hmac:second"},
                        "details": {**seed["details"], "fingerprint": "hmac:second"}})
        audit.write_text("".join(json.dumps(row) + "\n" for row in prompts))
        before = instance.policy.read_bytes()
        pending = instance.admin("GET", "/admin/approvals")["approvals"]
        listed = instance.cli("approvals", "list", "--agent", "alice", "--json")
        assert listed.returncode == 0, listed.stderr
        listed = json.loads(listed.stdout)["approvals"]
        assert [(row["request_id"], row["action"]) for row in listed] == [
            (row["request_id"], row["action"]) for row in pending]
        assert len(pending) == 1
        assert pending[0]["approval_id"] == original["approval_id"]
        assert pending[0]["action"] == original["action"]
        assert pending[0]["authority_digest"] == original["authority_digest"]
        assert instance.policy.read_bytes() == before and origin.accepts == 0


@pytest.mark.parametrize("surface", ["approvals", "inspect"])
@pytest.mark.parametrize("window", ["primary", "detail"])
@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_credential_retry_keeps_the_inspected_action(tmp_path, surface, window, decision):
    policy = CREDENTIAL_RETRY_POLICY
    with origin_server() as origin, native_instance(tmp_path, source=policy) as instance:
        target = f"http://127.0.0.1:{origin.server_address[1]}/retry"
        headers = {"Authorization": "Bearer first-launch-key"}
        assert request(instance.paths["alice"], target, headers=headers)[0] == 428
        first = instance.admin("GET", "/admin/approvals")["approvals"][0]
        original = first["approval_id"]
        arguments = (["approvals", "review", "--agent", "alice"] if surface == "approvals"
                     else ["inspect", "--agent", "alice"])
        with terminal(instance, arguments) as (process, master, until):
            if surface == "inspect":
                until(prompt("inspect", "prompt"))
                os.write(master, b"a\n")
            output = until(prompt("watch", "choice_prompt"))
            if window == "detail":
                os.write(master, b"d\n")
                output += until(prompt("watch", "details_prompt"))
            assert request(instance.paths["alice"], target, headers=headers)[0] == 428
            newest = instance.admin("GET", "/admin/approvals")["approvals"][0]
            assert newest["approval_id"] == original
            assert newest["action"] == first["action"]
            shown = instance.cli("approvals", "show", original, "--agent", "alice", "--json")
            assert shown.returncode == 0, shown.stderr
            view = json.loads(shown.stdout)
            assert view["approval_id"] == original and view["status"] == "pending"
            assert view["request_id"] == first["request_id"]
            if window == "detail":
                os.write(master, b"b\n")
                until(prompt("watch", "choice_prompt"))
            assert b"Credential use" in output and b"Applies to all agents on this instance" in output
            key = OPERATOR_CLI["decisions"]["watch"]["approve" if decision == "approve" else "reject"]
            os.write(master, key.encode() + b"\n")
            if surface == "inspect":
                until(prompt("inspect", "prompt"))
                os.write(master, b"q\n")
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
            assert b"API 404 " not in output and b"first-launch-key" not in output
        assert origin.accepts == 0
        _wait_for_active_policy(instance)
        status, _, _ = request(instance.paths["alice"], target, headers=headers)
        assert status == (200 if decision == "approve" else 428)
        assert origin.accepts == (1 if decision == "approve" else 0)


@pytest.mark.parametrize("window", ["primary", "detail"])
@pytest.mark.parametrize("change", ["other_agent", "fingerprint", "destination", "identity", "refusal", "policy_allow"])
def test_credential_selection_retains_its_authority_and_rechecks_policy(tmp_path, window, change):
    policy = CREDENTIAL_RETRY_POLICY
    with origin_server() as origin, native_instance(tmp_path, source=policy) as instance:
        target = f"http://127.0.0.1:{origin.server_address[1]}/stale"
        headers = {"Authorization": "Bearer first-launch-key"}
        assert request(instance.paths["alice"], target, headers=headers)[0] == 428
        identifier = instance.admin("GET", "/admin/approvals")["approvals"][0]["approval_id"]
        view = json.loads(instance.cli("approvals", "show", identifier, "--json").stdout)
        with terminal(instance, ["approvals", "review", "--agent", "alice"]) as (process, master, until):
            until(prompt("watch", "choice_prompt"))
            if window == "detail":
                os.write(master, b"d\n")
                until(prompt("watch", "details_prompt"))
            if change == "other_agent":
                assert request(instance.paths["bob"], target, headers=headers)[0] == 428
            elif change in ("fingerprint", "destination"):
                changed_target = target.replace("127.0.0.1", "localhost") if change == "destination" else target
                changed_headers = {"Authorization": "Bearer second-launch-key"} if change == "fingerprint" else headers
                assert request(instance.paths["alice"], changed_target, headers=changed_headers)[0] == 428
            elif change == "identity":
                instance.apply(policy.replace("ag-" + "a" * 32, "ag-" + "c" * 32))
            elif change == "refusal":
                instance.admin("POST", f"/admin/approvals/{identifier}", {"decision": "reject"})
            else:
                credential = view["action"]["credentials"][0]
                instance.admin("POST", "/admin/policy/baseline/approve",
                               {"destination": "127.0.0.1", "cred_id": credential})
            before = instance.policy.read_bytes()
            audit = instance.root / "logs/audit.jsonl"
            before_events = [row for row in audit.read_text().splitlines() if '"admin.approval_added"' in row or '"admin.denial"' in row]
            if change in ("other_agent", "fingerprint", "destination"):
                current = instance.admin("GET", f"/admin/approvals/{identifier}")
                assert current["status"] == "pending" and current["action"] == view["action"]
                assert current["authority_digest"] == view["authority_digest"]
                pending = instance.admin("GET", "/admin/approvals")["approvals"]
                assert len({row["approval_id"] for row in pending}) == 2
                if window == "detail":
                    os.write(master, b"b\n")
                    until(prompt("watch", "choice_prompt"))
                os.write(master, b"a\n")
                assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
                approved = instance.admin("GET", f"/admin/approvals/{identifier}")
                assert approved["status"] == "approved" and approved["action"] == view["action"]
                assert origin.accepts == 0
                assert request(instance.paths["alice"], target, headers=headers)[0] == 200
                if change == "other_agent":
                    assert request(instance.paths["bob"], target, headers=headers)[0] == 200
                else:
                    assert request(instance.paths["alice"], changed_target, headers=changed_headers)[0] == 428
                return
            if window == "detail":
                os.write(master, b"b\n")
                until(prompt("watch", "choice_prompt"))
            os.write(master, b"a\n")
            if change != "refusal":
                output = until(prompt("watch", "stale", number=1).replace(b"\n", b"\r\n"))
                os.write(master, b"q\n")
            else:
                output = until(prompt("watch", "resolved", number=1))
            assert b"API 404 " not in output
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
            assert instance.policy.read_bytes() == before and origin.accepts == 0
            after_events = [row for row in audit.read_text().splitlines() if '"admin.approval_added"' in row or '"admin.denial"' in row]
            assert after_events == before_events
        for decision in ("approve", "reject"):
            stale = instance.cli("approvals", decision, identifier, "--agent", "alice", "--json")
            if change == "identity":
                assert stale.returncode != 0 and "selected current agent" in stale.stderr
            elif change == "policy_allow":
                assert stale.returncode != 0 and "superseded" in stale.stderr
                assert instance.admin("GET", f"/admin/approvals/{identifier}")["status"] == "superseded"
            else:
                assert stale.returncode == 0, stale.stderr
                assert json.loads(stale.stdout)["status"] == "rejected"
        assert instance.policy.read_bytes() == before and origin.accepts == 0


@pytest.mark.parametrize("surface", ["direct", "inspect"])
@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_direct_credential_decision_keeps_the_selected_destination(tmp_path, decision, surface):
    policy = CREDENTIAL_RETRY_POLICY
    with origin_server() as origin, native_instance(tmp_path, source=policy) as instance:
        port = origin.server_address[1]
        target = f"http://127.0.0.1:{port}/selected"
        changed = f"http://localhost:{port}/other-destination"
        headers = {"Authorization": "Bearer first-launch-key"}
        assert request(instance.paths["alice"], target, headers=headers)[0] == 428
        identifier = instance.admin("GET", "/admin/approvals")["approvals"][0]["request_id"]
        assert request(instance.paths["alice"], target, headers=headers)[0] == 428
        assert request(instance.paths["alice"], changed, headers=headers)[0] == 428
        expected = "approved" if decision == "approve" else "rejected"
        if surface == "direct":
            result = instance.cli("approvals", decision, identifier, "--agent", "alice", "--json")
            assert result.returncode == 0, result.stderr
            assert json.loads(result.stdout)["status"] == expected
        else:
            with terminal(instance, ["inspect", "--agent", "alice"]) as (process, master, until):
                until(prompt("inspect", "prompt"))
                os.write(master, f"approval {identifier}\n".encode())
                output = until(prompt("inspect", "prompt"))
                assert b"Credential use" in output and b"127.0.0.1" in output
                assert instance.admin("GET", f"/admin/approvals/{identifier}")["status"] == "pending"
                os.write(master, f"{decision} {identifier}\n".encode())
                output = until(prompt("inspect", "prompt"))
                outcome = f"Request {identifier}: {expected}".encode()
                assert output.count(outcome) == 1, output
                assert b"first-launch-key" not in output
                os.write(master, b"q\n")
                assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
        canonical = instance.admin("GET", f"/admin/approvals/{identifier}")
        assert canonical["status"] == expected and canonical["action"]["host"] == "127.0.0.1"
        _wait_for_active_policy(instance)
        assert request(instance.paths["alice"], changed, headers=headers)[0] == 428
        assert origin.accepts == 0
        assert request(instance.paths["alice"], target, headers=headers)[0] == (200 if decision == "approve" else 428)


def test_credential_policy_write_cannot_bypass_canonical_approval(tmp_path):
    policy = CREDENTIAL_RETRY_POLICY
    with origin_server() as origin, native_instance(tmp_path, source=policy) as instance:
        target = f"http://127.0.0.1:{origin.server_address[1]}/decision"
        assert request(instance.paths["alice"], target,
                       headers={"Authorization": "Bearer first-launch-key"})[0] == 428
        identifier = instance.admin("GET", "/admin/approvals")["approvals"][0]["request_id"]
        view = instance.admin("GET", f"/admin/approvals/{identifier}")
        action = view["action"]
        body = {"destination": action["host"], "cred_id": action["credentials"],
                "approval_request_id": identifier, "approval_action": action}
        before = instance.policy.read_bytes()
        for field, changed in (("host", "localhost"), ("agent_id", "ag-" + "c" * 32),
                               ("credentials", ["hmac:different"])):
            instance.admin("POST", "/admin/policy/baseline/approve",
                           {**body, "approval_action": {**action, field: changed}}, expected_status=409)
            assert instance.policy.read_bytes() == before and origin.accepts == 0
        instance.admin("POST", "/admin/policy/baseline/approve",
                       {**body, "approval_request_id": "req-" + "0" * 32}, expected_status=409)
        assert instance.policy.read_bytes() == before and origin.accepts == 0
        # A matching pending action reaches the policy write. Refuse that write
        # without changing the canonical request or the active credential rule.
        instance.root.chmod(0o500)
        try:
            failed = instance.admin("POST", "/admin/policy/baseline/approve", body, expected_status=503)
            assert failed["status"] == "rejected"
            assert failed["error"] == "credential approval could not be saved or activated"
        finally:
            instance.root.chmod(0o700)
        assert instance.policy.read_bytes() == before
        assert request(instance.paths["alice"], target,
                       headers={"Authorization": "Bearer first-launch-key"})[0] == 428
        instance.admin("POST", "/admin/policy/baseline/deny",
                       {"destination": action["host"], "cred_id": action["credentials"][0]})
        # The old denial endpoint only logs. Audit alone cannot decide the
        # canonical record; the shared resolver records the actual refusal.
        pending = instance.admin("GET", f"/admin/approvals/{view['approval_id']}")
        assert pending["status"] == "pending" and pending["action"] == action
        assert pending["request_id"] == identifier
        instance.admin("POST", f"/admin/approvals/{view['approval_id']}", {"decision": "reject"})
        instance.admin("POST", "/admin/policy/baseline/approve", body, expected_status=409)
        replay = instance.admin("POST", f"/admin/approvals/{view['approval_id']}",
                                {"decision": "approve", "option": "persistent"})
        assert replay["status"] == "rejected" and replay["action"] == action
        assert request(instance.paths["alice"], target,
                       headers={"Authorization": "Bearer first-launch-key"})[0] == 428
        assert instance.policy.read_bytes() == before and origin.accepts == 0
