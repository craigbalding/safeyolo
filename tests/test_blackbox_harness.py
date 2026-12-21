"""Regression tests for blackbox harness isolation and backend selection."""

import base64
import hashlib
import http.client
import importlib.util
import json
import os
import shlex
import shutil
import signal
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import partial
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from tests.blackbox import installed_access, installed_federation, installed_sections, installed_shared_approvals
from tests.blackbox import installed_lifecycle as lifecycle
from tests.blackbox import installed_state_transition as continuity
from tests.blackbox.harness.vz_fixture import P2Fixture, Parent, VZRequest
from tests.blackbox.installed_ingress import installed_identity
from tests.blackbox.isolation import installed_access as guest
from tests.blackbox.isolation import installed_lifecycle as guest_lifecycle
from tests.blackbox.isolation import installed_workloads as guest_workloads
from tests.blackbox.proxy_backend import SelectionError, identity
from tests.proxy_contracts import harness as proxy_harness
from tests.proxy_contracts.websocket_peer import Peer, read_head


@pytest.mark.parametrize("failure", [None, "wrong-status", "destination-effect", "transport", "observer", "revocation-status",
                                   "wrong-origin-instance", "wrong-origin-agent"])
def test_installed_federation_binds_destination_and_observes_before_asserting(tmp_path, monkeypatch, failure):
    root, output = tmp_path / "source", tmp_path / "output"
    destination = tmp_path / "source-destination"
    messages, requests, homes, observations, cleanups = [], [], [], [], []
    state = {"revoked": False, "last": None}

    def prepare(base, selected):
        selected.mkdir()
        (selected / "config.toml").touch()
        (selected / ".safeyolo-platform-smoke").touch()
        (selected / "data").mkdir()
        (selected / "data/instance_id").write_text(selected.name)

    def command(arguments, **kwargs):
        if arguments[0] == "openssl":
            Path(arguments[arguments.index("-keyout") + 1]).touch()
            return ""
        assert arguments[3] == "--json"
        selected, words = Path(arguments[2]), arguments[4:]
        if words[:2] == ["agent", "status"]:
            return json.dumps({"agent_id": "ag-" + words[2]})
        if words == ["coord", "start"]:
            return json.dumps({"client_port": 12345})
        if words[:3] == ["coord", "federation", "home"]:
            homes.append(words[3:])
        if words[:2] == ["coord", "send"]:
            messages.append({"body": words[3], "sender_kind": "operator"})
        if words[:2] == ["coord", "watch"]:
            assert selected == destination
            observations.append(state["last"])
            if failure == "observer" and state["last"] == "wrong-instance":
                raise RuntimeError("destination observer unavailable")
            return "\n".join(json.dumps(row) for row in messages)
        if words[:3] == ["coord", "federation", "revoke"]:
            state["revoked"] = True
        return ""

    def guest_shell(arguments, **kwargs):
        # Exercise the real guest HTTP helper through its native-shell boundary.
        assert arguments[:5] == [str(tmp_path / "bin/safeyolo"), "--instance-dir", str(root), "agent", "shell"]
        actor = arguments[5]
        words = shlex.split(arguments[-1])
        url = urlsplit(words[-1])
        query = parse_qs(url.query)
        assert url.path == "/api/coord/rooms/shared/send" and query["home"] == ["destination"]
        body = json.loads(words[words.index("--data-binary") + 1])["body"]
        label = next(name for name in ("wrong-principal", "wrong-instance", "allowed", "revoked") if body.endswith(name))
        requests.append((label, actor, query))
        state["last"] = label
        if label == "wrong-instance":
            assert query["instance_id"] == [root.name]
            if failure == "transport":
                return subprocess.CompletedProcess(arguments, 28, "", "fixture timeout")
            status = 200 if failure == "wrong-status" else 409
            if failure == "destination-effect":
                messages.append({"body": body, "sender_kind": "agent"})
        elif actor == "bbpeer" or state["revoked"]:
            assert "instance_id" not in query
            status = 200 if failure == "revocation-status" and state["revoked"] else 403
        else:
            assert "instance_id" not in query
            status = 200
            messages.append({"body": body, "sender_kind": "agent", "sender_agent_name": "remote-bbtest",
                             "sender_agent_id": "remote-principal",
                             "origin_instance_id": destination.name if failure == "wrong-origin-instance" else root.name,
                             "origin_agent_id": "ag-bbpeer" if failure == "wrong-origin-agent" else "ag-bbtest"})
        return subprocess.CompletedProcess(arguments, 0, f"{{}}\nBB_STATUS:{status}\nBB_APPROVAL:\nBB_REQUEST:", "")

    monkeypatch.setattr(installed_federation, "inputs", lambda *args: {"guest": {"sha256": "fixture-guest"}})
    monkeypatch.setattr(installed_federation, "prepare_authority_guests", lambda base, selected, native: prepare(base, selected))
    monkeypatch.setattr(installed_federation, "prepare_native_instance", prepare)
    monkeypatch.setattr(installed_federation, "copy_prepared_nats", lambda *args: None)
    monkeypatch.setattr(installed_federation, "checked", command)
    monkeypatch.setattr(installed_federation, "_sha256", lambda path: "fixture-guest")
    monkeypatch.setattr(installed_federation, "running_guest", lambda *args: {"backend_pid": 42, "backend_token": "fixture"})
    monkeypatch.setattr(installed_federation, "cleanup_instance", lambda cli, selected: cleanups.append(selected) or [])
    monkeypatch.setattr(subprocess, "run", guest_shell)
    args = SimpleNamespace(prepared_config=tmp_path, root=root, output=output, revision="test")
    if failure:
        expected = RuntimeError if failure == "observer" else AssertionError
        with pytest.raises(expected):
            installed_federation.run(args)
    else:
        installed_federation.run(args)

    report = json.loads((output / "result.json").read_text())
    assert cleanups == [root, destination] and report["cleanup"] == "stopped"
    assert len(homes) == 1 and homes[0][:2] == ["destination", destination.name]
    refused = report["refusals"]["wrong-instance"]
    assert refused["enforcement"] == "source-instance-selection"
    assert refused["home"] == "destination" and refused["instance_id"] == root.name
    assert refused["status"] == (None if failure == "transport" else 200 if failure == "wrong-status" else 409)
    assert "wrong-instance" in observations
    assert refused["destination_unchanged"] == (None if failure == "observer" else failure != "destination-effect")
    assert report["refusals"]["wrong-principal"]["status"] == 403
    assert report["status"] == ("incomplete" if failure else "passed")
    if failure is None or failure == "revocation-status":
        assert [row[0] for row in requests] == ["wrong-principal", "wrong-instance", "allowed", "revoked"]
        assert report["allowed_status"] == 200 and report["revocation_destination_unchanged"]
        assert report["revocation_status"] == (200 if failure else 403)
    elif failure in {"wrong-origin-instance", "wrong-origin-agent"}:
        assert [row[0] for row in requests] == ["wrong-principal", "wrong-instance", "allowed"]
        assert report["allowed_status"] == 200 and len(report["destination_messages"]) == 2
        assert not state["revoked"] and "revocation_status" not in report


def test_installed_federation_generates_a_trusted_server_leaf_despite_host_ca_default(tmp_path, monkeypatch):
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID

    configuration = tmp_path / "openssl.cnf"
    configuration.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\n"
        "[ca]\nbasicConstraints=critical,CA:TRUE\n"
    )
    monkeypatch.setenv("OPENSSL_CONF", str(configuration))
    root, output = tmp_path / "source", tmp_path / "output"
    destination = tmp_path / "source-destination"
    cleanups = []
    checked = installed_federation.checked

    def prepare(base, selected):
        selected.mkdir()
        (selected / "config.toml").touch()
        (selected / ".safeyolo-platform-smoke").touch()
        (selected / "data").mkdir()
        (selected / "data/instance_id").write_text(selected.name)

    def command(arguments, **kwargs):
        if arguments[0] == "openssl":
            return checked(arguments, **kwargs)
        assert arguments[3] == "--json"
        selected, words = Path(arguments[2]), arguments[4:]
        if words == ["coord", "start"] and (selected / "coord-federation.json").exists():
            raise RuntimeError("stop before starting TLS broker")
        if words == ["agent", "status", "bbtest"]:
            return json.dumps({"agent_id": "ag-source"})
        return ""

    def cleanup(cli, selected):
        cleanups.append(selected)
        return []

    monkeypatch.setattr(installed_federation, "inputs", lambda *args: {})
    monkeypatch.setattr(installed_federation, "prepare_authority_guests", lambda base, selected, native: prepare(base, selected))
    monkeypatch.setattr(installed_federation, "prepare_native_instance", prepare)
    monkeypatch.setattr(installed_federation, "copy_prepared_nats", lambda *args: None)
    monkeypatch.setattr(installed_federation, "checked", command)
    monkeypatch.setattr(installed_federation, "cleanup_instance", cleanup)
    with pytest.raises(RuntimeError, match="stop before starting TLS broker"):
        installed_federation.run(SimpleNamespace(prepared_config=tmp_path, root=root, output=output, revision="test"))

    broker = json.loads((destination / "coord-federation.json").read_text())
    certificate, key = Path(broker["cert_file"]), Path(broker["key_file"])
    assert broker["ca_file"] == str(certificate) and broker["local_server_name"] == "127.0.0.1"
    leaf = x509.load_pem_x509_certificate(certificate.read_bytes())
    constraints = leaf.extensions.get_extension_for_class(x509.BasicConstraints)
    assert constraints.critical and not constraints.value.ca
    assert list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.SERVER_AUTH]
    usage = leaf.extensions.get_extension_for_class(x509.KeyUsage)
    assert usage.critical and usage.value.digital_signature and usage.value.key_encipherment
    assert not usage.value.key_cert_sign
    assert key.stat().st_mode & 0o777 == 0o600
    for address, expected in (("127.0.0.1", 0), ("127.0.0.2", 2)):
        result = subprocess.run(
            ["openssl", "verify", "-CAfile", str(certificate), "-purpose", "sslserver", "-verify_ip", address, str(certificate)],
            capture_output=True, text=True, timeout=10, check=False,
        )
        assert result.returncode == expected, result.stderr
    assert cleanups == [root, destination]
    report = json.loads((output / "result.json").read_text())
    assert report["status"] == "incomplete" and report["cleanup"] == "stopped"
    assert report["tls_certificate_sha256"] == hashlib.sha256(certificate.read_bytes()).hexdigest()


@pytest.mark.parametrize("outcome", ["native", "http403", "http428", "unrelated", "timeout", "origin", "active_grant", "wrong_approval", "http200", "native_with_http"])
def test_stale_launch_context_refusal_requires_paired_effects_and_restores_context(tmp_path, monkeypatch, capsys, outcome):
    context = tmp_path / "host-launch-context.json"
    original = b'{"generation":"current-run","agent_id":"owned-worker"}\n'
    context.write_bytes(original)
    hits = [(49123, "/earlier-request")]
    reads = []
    command = [sys.executable, "-c", "import sys; sys.stderr.write('safeyolo: provider sandbox or guest port is unavailable\\n'); sys.exit(1)"]
    run_command = subprocess.run

    def attempt(arguments, **kwargs):
        assert arguments == command
        assert json.loads(context.read_text())["generation"] == "old-run"
        assert kwargs == {"capture_output": True, "text": True, "timeout": 60}
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(arguments, 60)
        if outcome.startswith("http"):
            return subprocess.CompletedProcess(arguments, 0, json.dumps({"status": int(outcome[4:])}), "")
        if outcome == "unrelated":
            return subprocess.CompletedProcess(arguments, 1, "", "unrelated transport failure")
        if outcome == "origin":
            hits.append((49123, "/forbidden-request"))
        result = run_command(arguments, **kwargs)
        if outcome == "native_with_http":
            result.stdout = json.dumps({"status": 428})
        return result

    def read_approval(identifier):
        reads.append(identifier)
        return {"approval_id": "other-approval" if outcome == "wrong_approval" else identifier,
                "grant_active": outcome == "active_grant"}

    monkeypatch.setattr(installed_shared_approvals.subprocess, "run", attempt)
    if outcome in {"native", "http403", "http428"}:
        result = installed_shared_approvals.check_stale_launch_context(
            context, "old-run", "current-run", "old-approval", command, hits, read_approval)
        assert result["outcome"] == ("native_refusal" if outcome == "native" else "http_refusal")
        assert result["returncode"] == (1 if outcome == "native" else 0)
        assert result["http"] == (None if outcome == "native" else {"status": int(outcome[4:])})
        assert result["stdout"] == ("" if outcome == "native" else json.dumps(result["http"]))
        assert result["stderr"] == ("safeyolo: provider sandbox or guest port is unavailable\n" if outcome == "native" else "")
        assert result["approval_id"] == result["grant"]["approval_id"] == "old-approval"
        assert result["grant"]["grant_active"] is False
        assert result["original_run_id"] == "old-run" and result["current_run_id"] == "current-run"
        assert result["origin_hits_before"] == result["origin_hits_after"] == [(49123, "/earlier-request")]
        assert result["origin_count_before"] == result["origin_count_after"] == 1
        assert reads == ["old-approval"]
    else:
        diagnosis = {"unrelated": "unexpected stale-context transport failure", "timeout": "timed out",
                     "origin": "stale context reached origin", "http200": "stale context did not refuse HTTP",
                     "native_with_http": "native refusal returned an HTTP result",
                     "active_grant": "old approval grant remains active",
                     "wrong_approval": "stale-context read returned a different approval"}[outcome]
        with pytest.raises(subprocess.TimeoutExpired if outcome == "timeout" else AssertionError, match=diagnosis):
            installed_shared_approvals.check_stale_launch_context(
                context, "old-run", "current-run", "old-approval", command, hits, read_approval)
        assert reads == (["old-approval"] if outcome in {"origin", "active_grant", "wrong_approval"} else [])
    assert context.read_bytes() == original
    emitted = json.loads(capsys.readouterr().out)
    assert emitted["phase"] == "stale_context"
    assert emitted["phase_passed"] == (outcome in {"native", "http403", "http428"})
    observation = emitted["observation"]
    assert observation["approval_id"] == "old-approval"
    assert observation["original_run_id"] == "old-run" and observation["current_run_id"] == "current-run"
    assert observation["origin_count_before"] == 1
    assert observation["origin_count_after"] == len(hits)
    assert observation["origin_hits_after"] == [list(hit) for hit in hits]
    if outcome in {"native", "http403", "http428"}:
        assert observation == json.loads(json.dumps(result))
    elif outcome == "timeout":
        assert "outcome" not in observation and "returncode" not in observation
    elif outcome in {"origin", "active_grant", "wrong_approval"}:
        assert "grant" in observation
    # Ordinary guest checks must still reject this same nonzero native exit.
    monkeypatch.setattr(installed_shared_approvals.subprocess, "run", run_command)
    with pytest.raises(AssertionError, match="command failed"):
        installed_shared_approvals.checked(command)


@pytest.mark.parametrize("failure", ["reviewer_start", "replacement_stop", "cleanup", "crash_only", "crash_restart",
    "crash_inactive", "crash_replay", "crash_retry", "crash_cleanup"])
def test_lifecycle_late_failure_keeps_completed_observations_and_cleanup(tmp_path, monkeypatch, capsys, failure):
    """Controlled inputs reach the real driver's late failures and teardown."""
    root = tmp_path
    original_policy = ('[agents.worker]\nagent_id="worker-id"\nfolder=' + json.dumps(str(root))
        + '\n[agents.helper]\nagent_id="helper-id"\n')
    (root / "policy.toml").write_text(original_policy)
    (root / "config.toml").touch()
    cli, proxy = root / "safeyolo", root / "safeyolo-proxy"
    cli.touch()
    proxy.touch()
    commit = "a" * 40
    crash_mode = failure.startswith("crash")
    proxy_run = {"pid": 123, "start_token": "controlled"}
    if crash_mode:
        (root / "data").mkdir()
        with sqlite3.connect(root / "data/approvals.sqlite3") as connection:
            connection.execute("CREATE TABLE approvals (record TEXT)")
    version = f"commit={commit} profile=production"
    listeners = [{"agent_id": name, "path": str(root / (name + ".sock"))} for name in ("worker", "helper")]
    for name in ("worker", "helper"):
        directory = root / "agents" / name
        (directory / "config-share").mkdir(parents=True)
        (directory / "runtime.json").write_text(json.dumps({"agent_id": name + "-id", "run_id": name + "-old"}))
        (directory / "config-share/host-launch-context.json").write_text(json.dumps({"generation": name + "-old"}))
    monkeypatch.setattr(installed_shared_approvals, "_require_disposable", lambda _root: None)
    monkeypatch.setattr(installed_shared_approvals, "_agent_listeners", lambda _root: listeners)
    monkeypatch.setattr(installed_shared_approvals, "_cli_identity", lambda _cli: {"version": version, "profile": "production"})
    monkeypatch.setattr(installed_shared_approvals, "_rust_identity", lambda _proxy: (None, {"version": version}))
    monkeypatch.setattr(installed_shared_approvals, "_native_config", lambda *_args: {
        "raw": {"admin_api_token_file": str(root / "operator-token")},
        "policy_file": str(root / "policy.toml"), "readiness_file": str(root / "ready.json")})
    monkeypatch.setattr(installed_shared_approvals, "_runtime_observation", lambda *_args, **_kwargs: {
        "readiness": {"admin_port": 1}, "pid": proxy_run["pid"],
        "receipt": {"start_token": proxy_run["start_token"]}, "listeners": listeners})
    monkeypatch.setattr(installed_shared_approvals, "runsc_identity", lambda *_args, **_kwargs: {"controlled": True})
    monkeypatch.setattr(installed_shared_approvals, "surviving_processes", lambda _processes: [])
    monkeypatch.setattr(installed_shared_approvals, "_socket_accepting", lambda _path: False)
    for key in ("SAFEYOLO_CONFIG_DIR", "SAFEYOLO_NATIVE_CONFIG_PATH", "SAFEYOLO_LOGS_DIR"):
        monkeypatch.setenv(key, str(root))
    # Native identity, operator replies and guest transport are controlled.
    # The maintained driver owns its real origins, snapshots and cleanup.
    def apply_policy(_operator, source):
        (root / "policy.toml").write_text(source)
    monkeypatch.setattr(installed_shared_approvals, "apply_fixture_policy", apply_policy)
    real_connection = http.client.HTTPConnection
    delegation_applies = []
    authority = {"owners": [], "considered": {"report_id": "controlled-lifecycle"}}
    class OperatorReply:
        def __init__(self, *_args, **_kwargs):
            pass
        def request(self, _method, _path, body, _headers):
            self.proposal = json.loads(body)
            self.status = 200
            if _path.endswith("/apply"):
                assert self.proposal["authority"] == authority
                delegation_applies.append(_path)
                self.status = 200 if len(delegation_applies) == 1 else 409
        def getresponse(self):
            return SimpleNamespace(status=self.status, read=lambda _limit: json.dumps({
                "after": self.proposal["delegation"], "acknowledgment": None, "authority": authority}).encode())
        def close(self):
            pass
    monkeypatch.setattr(installed_shared_approvals.http.client, "HTTPConnection", OperatorReply)
    servers = []
    origin_addresses = {}
    def origin_server(address, handler):
        # Keep logical policy destinations separate from portable local listeners.
        server = HTTPServer(("127.0.0.1", address[1]), handler)
        servers.append(server)
        origin_addresses[(address[0], server.server_port)] = server.server_address
        return server
    monkeypatch.setattr(installed_shared_approvals, "HTTPServer", origin_server)
    (root / "operator-token").write_text("synthetic-operator-token")
    approvals = {}
    stopped = []
    emitted_before_failure = []
    origin_url = None
    # Retain an independent real HTTP path for the guest's permitted request.
    def request_origin(url):
        destination = urlsplit(url)
        connection = real_connection(*origin_addresses[(destination.hostname, destination.port)], timeout=2)
        try:
            connection.request("GET", destination.path)
            response = connection.getresponse()
            return {"status": response.status, "body": response.read().decode()}
        finally:
            connection.close()
    def checked(command, **_kwargs):
        nonlocal origin_url
        if command[0] == "controlled-guest":
            text = command[2]
            if text.endswith("safeyolo-guest --version"):
                return version
            method, url, _body = json.loads(shlex.split(text)[-1])
            if "_safeyolo.proxy.internal" not in url:
                origin_url = url
                if approvals and list(approvals.values())[-1]["grant_active"]:
                    reply = request_origin(url)
                    if failure == "crash_retry":
                        request_origin(url)
                    return json.dumps(reply)
                identifier = "approval-" + ("1" if not approvals else "2")
                approvals.setdefault(identifier, {"approval_id": identifier, "status": "pending", "grant_active": False,
                    "result": {"issued_access": {"beneficiary": {"run_id": json.loads((root / "agents/worker/runtime.json").read_text())["run_id"]}}}})
                return json.dumps({"status": 428, "approval_id": identifier})
            identifier = url.split("/approvals/", 1)[1].split("/")[0]
            if method == "POST":
                approvals[identifier].update(status="approved", grant_active=True)
                if crash_mode:
                    import tomlkit

                    document = tomlkit.parse((root / "policy.toml").read_text())
                    document["approval_results"] = {identifier: json.dumps({"option": "run", "result": approvals[identifier]["result"]})}
                    document["agents"]["worker"]["network_grants"] = {identifier: json.dumps(approvals[identifier]["result"]["issued_access"])}
                    (root / "policy.toml").write_text(tomlkit.dumps(document))
                    return json.dumps({"status": 409})
            return json.dumps({"status": 200 if approvals[identifier]["grant_active"] or approvals[identifier]["status"] == "pending" else 404})
        assert command[3] == "--json"
        operands = command[4:]
        if operands == ["coord", "status"]:
            return json.dumps({"state": "running", "process": {"client_port": 19422, "monitor_port": 19822}})
        if operands[:2] == ["approvals", "show"]:
            return json.dumps(approvals[operands[2]])
        if operands[:2] == ["agent", "create"]:
            (root / "policy.toml").write_text((root / "policy.toml").read_text() + '\n[agents.worker]\nagent_id="replacement-id"\n')
            return json.dumps({"configuration": {"id": "replacement-id"}})
        if operands == ["start"]:
            if failure == "crash_restart":
                raise AssertionError("controlled restart failure")
            with sqlite3.connect(root / "data/approvals.sqlite3") as connection:
                assert connection.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall() == []
            proxy_run.update(pid=124, start_token="restarted")
            if failure == "crash_inactive":
                approvals["approval-1"]["grant_active"] = False
            if failure == "crash_replay":
                request_origin(origin_url)
            return ""
        assert operands == ["stop"]
        stopped.append("proxy")
        return ""
    def stop_guest(_cli, _root, name):
        stopped.append(name)
        if failure == "crash_cleanup" and name == "worker":
            raise AssertionError("controlled cleanup failure")
        if failure == "replacement_stop" and name == "worker" and stopped.count(name) == 2:
            emitted_before_failure.extend(json.loads(line) for line in capsys.readouterr().out.splitlines())
            raise AssertionError("controlled replacement stop failure")
        if failure == "cleanup" and name == "worker" and stopped.count(name) == 3:
            emitted_before_failure.extend(json.loads(line) for line in capsys.readouterr().out.splitlines())
            raise AssertionError("controlled cleanup failure")
        if name == "worker":
            for approval in approvals.values():
                approval["grant_active"] = False
    def start_guest(_cli, _root, name):
        if name == "helper" and failure == "reviewer_start":
            emitted_before_failure.extend(json.loads(line) for line in capsys.readouterr().out.splitlines())
            raise AssertionError("controlled reviewer start failure")
        directory = root / "agents" / name
        (directory / "runtime.json").write_text(json.dumps({"agent_id": name + "-id", "run_id": name + "-new"}))
        (directory / "config-share/host-launch-context.json").write_text(json.dumps({"generation": name + "-new"}))
    monkeypatch.setattr(installed_shared_approvals, "checked", checked)
    monkeypatch.setattr(installed_shared_approvals, "guest_command_args", lambda _cli, name, command: ["controlled-guest", name, command])
    monkeypatch.setattr(installed_shared_approvals.subprocess, "run", lambda command, **_kwargs: subprocess.CompletedProcess(
        command, 1, "", "safeyolo: provider sandbox or guest port is unavailable\n"))
    monkeypatch.setattr(installed_shared_approvals, "stop_guest", stop_guest)
    monkeypatch.setattr(installed_shared_approvals, "start_guest", start_guest)
    if crash_mode:
        def kill(pid, selected_signal):
            assert pid == 123 and selected_signal == signal.SIGKILL
            emitted_before_failure.extend(json.loads(line) for line in capsys.readouterr().out.splitlines())
            assert [row["phase"] for row in emitted_before_failure] == ["proxy_crash_before"]
        monkeypatch.setattr(installed_shared_approvals.os, "kill", kill)
        monkeypatch.setattr(lifecycle, "_runtime_observation", installed_shared_approvals._runtime_observation)
        monkeypatch.setattr(lifecycle, "_pid_alive", lambda _pid: False)
        monkeypatch.setattr(lifecycle, "_process_start_token", lambda _pid: "controlled")
    args = SimpleNamespace(config_dir=root, native_cli=cli, native_proxy=proxy, transport_cli=str(cli),
        worker="worker", helper="helper", commit=commit, interfaces=False, real_helper=False, model_unavailable=False,
        shared_room=None, delegated_lifecycle=True, delegated_lifecycle_remainder=not crash_mode,
        delegated_lifecycle_crash_only=crash_mode)
    if crash_mode:
        if failure == "crash_only":
            installed_shared_approvals.run(args)
        else:
            with pytest.raises(AssertionError):
                installed_shared_approvals.run(args)
        emitted_before_failure.extend(json.loads(line) for line in capsys.readouterr().out.splitlines())
        phases = {row["phase"]: row["observation"] for row in emitted_before_failure if "phase" in row}
        before = phases["proxy_crash_before"]["before_crash"]
        assert before["approval"]["approval_id"] == "approval-1" and before["approval"]["grant_active"] is True
        assert before["policy_receipt"]["result"] == before["approval"]["result"]
        assert before["network_grant"] == before["approval"]["result"]["issued_access"]
        assert before["origin_hits"] == before["origin_requests"] == []
        if failure != "crash_restart":
            after = phases["proxy_crash_recovered"]["after_restart"]
            assert after["approval"]["approval_id"] == before["approval"]["approval_id"]
            assert after["policy_receipt"] == before["policy_receipt"]
            assert after["network_grant"] == before["network_grant"]
            assert after["approval"]["grant_active"] is (failure != "crash_inactive")
            assert len(after["origin_hits"]) == int(failure == "crash_replay")
        if failure in {"crash_only", "crash_retry", "crash_cleanup"}:
            retry = phases["proxy_crash_retry"]["explicit_retry"]
            assert retry["response"]["status"] == 200
            assert len(retry["origin_hits"]) == (2 if failure == "crash_retry" else 1)
        else:
            assert "proxy_crash_retry" not in phases
        assert ("lifecycle_checks" in phases) is (failure in {"crash_only", "crash_cleanup"})
        final = [row for row in emitted_before_failure if row.get("owned_guests_proxy_and_origins_stopped")]
        assert bool(final) is (failure == "crash_only")
        if final:
            assert final[0]["lifecycle_selection"] == "crash_only"
            assert final[0]["crash_recovery"] == phases["proxy_crash_retry"]
        assert stopped == ["worker", "helper", "proxy"], "crash-only selection ran guest turnover"
        assert len(servers) == 2 and all(server.fileno() == -1 for server in servers)
        assert (root / "policy.toml").read_text() == original_policy
        return
    with pytest.raises(AssertionError, match="controlled (reviewer start|replacement stop|cleanup) failure"):
        installed_shared_approvals.run(args)
    assert capsys.readouterr().out == ""
    expected_phases = ["lifecycle_setup", "stale_context"]
    if failure != "reviewer_start":
        expected_phases.append("reviewer_restart")
    if failure == "cleanup":
        expected_phases.append("lifecycle_checks")
    assert [row["phase"] for row in emitted_before_failure] == expected_phases
    assert all(row["phase_passed"] is True for row in emitted_before_failure)
    stale = emitted_before_failure[1]["observation"]
    assert stale["approval_id"] == "approval-1" and stale["grant"]["grant_active"] is False
    assert stale["original_run_id"] == "worker-old" and stale["current_run_id"] == "worker-new"
    assert stale["origin_count_before"] == stale["origin_count_after"] == 0
    assert stale["origin_hits_before"] == stale["origin_hits_after"] == []
    if failure != "reviewer_start":
        restarted = emitted_before_failure[2]["observation"]
        assert restarted["old_run_id"] == "helper-old" and restarted["current_run_id"] == "helper-new"
        assert restarted["approval"]["approval_id"] == "approval-2" and restarted["approval"]["grant_active"] is True
        assert len(restarted["origin_hits"]) == 1
    assert not any(key in json.dumps(emitted_before_failure) for key in (
        "proxy_crash_kept_exact_receipt", "owned_guests_proxy_and_origins_stopped"))
    if failure == "cleanup":
        assert emitted_before_failure[-1]["observation"]["same_name_replacement_refused"] is True
        assert emitted_before_failure[-1]["observation"]["replacement_grant"]["grant_active"] is False
    else:
        assert "same_name_replacement_refused" not in json.dumps(emitted_before_failure)
    assert stopped[-3:] == ["worker", "helper", "proxy"]
    assert len(servers) == 2 and all(server.fileno() == -1 for server in servers)
    assert (root / "policy.toml").read_text() == original_policy
    assert json.loads((root / "agents/worker/config-share/host-launch-context.json").read_text()) == {"generation": "worker-new"}


@pytest.mark.parametrize("control", ["clean", "wrong_option", "delivery_published"])
def test_delegated_clients_wait_for_selected_operator_choices_with_failed_attention(tmp_path, monkeypatch, capsys, control):
    """Controlled clients exercise the maintained driver and real owned origins."""
    root = tmp_path
    original = '[agents.worker]\nagent_id="worker-id"\n[agents.helper]\nagent_id="helper-id"\n'
    (root / "policy.toml").write_text(original)
    (root / "config.toml").touch()
    (root / "data").mkdir()
    (root / "operator-token").write_text("synthetic-operator-token")
    cli, proxy = root / "safeyolo", root / "safeyolo-proxy"
    cli.touch()
    proxy.touch()
    commit = "a" * 40
    version = f"commit={commit} profile=production"
    listeners = [{"agent_id": name, "path": str(root / (name + ".sock"))} for name in ("worker", "helper")]
    monkeypatch.setattr(installed_shared_approvals, "_require_disposable", lambda _root: None)
    monkeypatch.setattr(installed_shared_approvals, "_agent_listeners", lambda _root: listeners)
    monkeypatch.setattr(installed_shared_approvals, "_cli_identity", lambda _cli: {"version": version, "profile": "production"})
    monkeypatch.setattr(installed_shared_approvals, "_rust_identity", lambda _proxy: (None, {"version": version}))
    monkeypatch.setattr(installed_shared_approvals, "_native_config", lambda *_args: {
        "raw": {"admin_api_token_file": str(root / "operator-token")},
        "policy_file": str(root / "policy.toml"), "readiness_file": str(root / "ready.json")})
    monkeypatch.setattr(installed_shared_approvals, "_runtime_observation", lambda *_args, **_kwargs: {
        "readiness": {"admin_port": 1}, "pid": 123, "receipt": {"start_token": "controlled"}, "listeners": listeners})
    monkeypatch.setattr(installed_shared_approvals, "runsc_identity", lambda *_args, **_kwargs: {"controlled": True})
    monkeypatch.setattr(installed_shared_approvals, "surviving_processes", lambda _processes: [])
    monkeypatch.setattr(installed_shared_approvals, "_socket_accepting", lambda _path: False)
    monkeypatch.setattr(installed_shared_approvals, "apply_fixture_policy",
                        lambda _operator, policy: (root / "policy.toml").write_text(policy))
    monkeypatch.setattr(installed_shared_approvals, "guest_command_args",
                        lambda _cli, name, command: ["controlled-guest", name, command])
    monkeypatch.setattr(installed_shared_approvals, "guest_coord", lambda *_args: {"joined": True})
    monkeypatch.setattr(installed_shared_approvals, "run_helper", lambda *_args: pytest.fail("client selection launched a model"))
    for key in ("SAFEYOLO_CONFIG_DIR", "SAFEYOLO_NATIVE_CONFIG_PATH", "SAFEYOLO_LOGS_DIR"):
        monkeypatch.setenv(key, str(root))
    real_connection = http.client.HTTPConnection
    class OperatorReply:
        def __init__(self, *_args, **_kwargs):
            pass
        def request(self, method, path, _body, _headers):
            assert method == "GET" and path == "/admin/services"
        def getresponse(self):
            return SimpleNamespace(status=200, read=lambda _limit: b'{"services":[{"definition":{"name":"delegated-fixture"}}]}')
        def close(self):
            pass
    monkeypatch.setattr(installed_shared_approvals.http.client, "HTTPConnection", OperatorReply)
    servers, stopped, choices = [], [], []
    origin_addresses = {}
    records = {}
    delegation_previews, delegation_applies = {}, []
    coord = {"state": "running", "process": {"client_port": 19422, "monitor_port": 19822}}
    def origin_server(address, handler):
        # Each logical origin retains its own allocated local address and port.
        server = HTTPServer(("127.0.0.1", address[1]), handler)
        servers.append(server)
        origin_addresses[(address[0], server.server_port)] = server.server_address
        return server
    monkeypatch.setattr(installed_shared_approvals, "HTTPServer", origin_server)
    monkeypatch.setattr(installed_shared_approvals, "stop_guest", lambda _cli, _root, name: stopped.append(name))
    def checked(command, **_kwargs):
        if command[0] != "controlled-guest":
            assert command[3] == "--json"
            arguments = command[4:]
            if arguments == ["coord", "status"]:
                return json.dumps(coord)
            if arguments == ["coord", "stop"]:
                coord["state"] = "stopped"
                return ""
            if arguments == ["stop"]:
                stopped.append("proxy")
                return ""
            if arguments[:2] == ["approvals", "show"]:
                return json.dumps(records[arguments[2]])
            assert arguments[:2] == ["approvals", "delegation"]
            proposal = json.loads(Path(arguments[-2]).read_text())
            name = arguments[3]
            if arguments[2] == "preview":
                delegation_previews[name] = {"owners": [], "considered": {"report_id": "controlled-" + name}}
            else:
                assert arguments[2] == "apply"
                assert proposal["authority"] == delegation_previews[name]
                delegation_applies.append(name)
            return json.dumps({"after": proposal["delegation"], "acknowledgment": "controlled", "revision": "controlled",
                               "authority": delegation_previews[name]})
        name, text = command[1:]
        if text.endswith("safeyolo-guest --version"):
            return version
        method, url, _body, *extra = json.loads(shlex.split(text)[-1])
        headers = extra[0] if extra else {}
        if "_safeyolo.proxy.internal" in url:
            if url.endswith("/gateway/services"):
                body = {"authorized": {"delegated-fixture": {"token": "synthetic-gateway-token"}}}
            elif method == "POST":
                return json.dumps({"status": 403, "body": "self-decision refused"})
            elif url.endswith("/approvals"):
                body = {"approvals": [row for row in records.values() if row["status"] == "pending"]}
            else:
                body = records[url.rsplit("/", 1)[1]]
            return json.dumps({"status": 200, "body": json.dumps(body)})
        destination = urlsplit(url)
        if destination.port == servers[1].server_port:
            return json.dumps({"status": 403, "body": "wrong port"})
        if name == "helper":
            return json.dumps({"status": 428, "body": "reviewer has no worker grant"})
        kind = "gateway" if method == "POST" else "credential" if headers else "network"
        identifier = "apr-" + str(["network", "credential", "gateway"].index(kind) + 1) * 32
        record = records.setdefault(identifier, {"approval_id": identifier, "status": "pending",
            "action": {"kind": kind, "credentials": ["hmac:synthetic"]},
            "reviewer_delivery": {"helper-id:revision": "published" if control == "delivery_published" else
                "unavailable or unknown; canonical list and operator controls remain available"}})
        if record["status"] != "approved" or kind == "gateway" and record.get("consumed"):
            return json.dumps({"status": 428, "approval_id": identifier})
        connection = real_connection(*origin_addresses[(destination.hostname, destination.port)], timeout=2)
        try:
            connection.request(method, destination.path + ("?" + destination.query if destination.query else ""), headers=headers)
            reply = connection.getresponse()
            body = reply.read().decode()
            record["consumed"] = True
            return json.dumps({"status": reply.status, "body": body})
        finally:
            connection.close()
    def choose(read, action, timeout):
        canonical = read()
        assert coord["state"] == "stopped" and canonical["action"] == action and timeout == 1
        assert canonical["status"] == "pending"
        option = "delegated_once" if action["kind"] == "gateway" else "run"
        choices.append(option)
        record = records[canonical["approval_id"]]
        record.update(status="approved", option="persistent" if control == "wrong_option" else option,
            result={"issued_access": {"beneficiary": {"agent_id": "worker-id"}, "delegation": "", "option": option}})
        return read()
    monkeypatch.setattr(installed_shared_approvals, "checked", checked)
    monkeypatch.setattr(installed_shared_approvals, "wait_for_operator", choose)
    args = SimpleNamespace(config_dir=root, native_cli=cli, native_proxy=proxy, transport_cli=str(cli),
        worker="worker", helper="helper", commit=commit, interfaces=False, real_helper=False, model_unavailable=False,
        shared_room=None, delegated_clients=True, helper_events=None, operator_timeout=1, reconcile_seconds=0)
    if control == "clean":
        installed_shared_approvals.run(args)
    else:
        with pytest.raises(AssertionError, match="different lifetime" if control == "wrong_option" else "attention did not fail"):
            installed_shared_approvals.run(args)
    output = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert delegation_applies == list(delegation_previews)
    pending = [row["observation"] for row in output if row.get("phase") == "client_pending"]
    assert [row["type"] for row in pending] == (["network", "credential", "gateway"] if control == "clean" else ["network"])
    assert pending[0]["origin_hits_before"] == []
    final = [row for row in output if row.get("owned_guests_proxy_and_origins_stopped")]
    assert bool(final) is (control == "clean")
    if final:
        assert choices == ["run", "run", "delegated_once"]
        assert [len(row["origin_hits_after"]) for row in final[0]["exchanges"]] == [1, 2, 3]
        for exchange in final[0]["exchanges"]:
            assert exchange["retry"]["status"] == 200
            assert exchange["helper_refusal"]["status"] == 428
            assert exchange["port_refusal"]["status"] == 403
            assert exchange["decision"]["option"] == exchange["expected_option"]
        assert final[0]["exchanges"][-1]["consumed_once_retry"]["status"] == 428
    else:
        assert not any(row.get("phase") == "client_retry" for row in output)
    assert stopped == ["worker", "helper", "proxy"]
    assert all(server.fileno() == -1 for server in servers)
    assert (root / "policy.toml").read_text() == original


@pytest.fixture
def native_binary(tmp_path):
    binary = tmp_path / "safeyolo-proxy"
    binary.write_text("#!/bin/sh\nprintf 'safeyolo-proxy 0.1.0 (fixture)\\n'\n")
    binary.chmod(0o755)
    return binary


@pytest.mark.parametrize("namespace_entry", [False, True], ids=["without-entry", "with-entry"])
def test_prepared_inputs_reach_native_lifecycle_with_fresh_state(monkeypatch, namespace_entry):
    """Prepared executables serve fresh section state through the real caller."""
    binary = os.environ.get("SAFEYOLO_TEST_NATIVE_CLI")
    if not binary:
        pytest.skip("requires the built native CLI (SAFEYOLO_TEST_NATIVE_CLI)")

    with tempfile.TemporaryDirectory(prefix="sy908-", dir="/tmp") as directory:
        parent = Path(directory)
        source = parent / "prepared"
        (source / "bin").mkdir(parents=True)
        (source / "bin/safeyolo").symlink_to(binary)
        (source / "assets").mkdir()
        (source / "assets/input").write_bytes(b"immutable prepared input")
        entry = source / "host/namespace-entry"
        if namespace_entry:
            entry.parent.mkdir(mode=0o700)
            entry.write_bytes(b'#!/bin/sh\nexec "$@"\n')
            entry.chmod(0o755)
            entry_metadata = entry.stat()
        roots = [parent / name for name in ("subject", "owner")]
        for root in roots:
            installed_sections.prepare_native_instance(source, root)
            monkeypatch.setenv("SAFEYOLO_CONFIG_DIR", str(root))
            monkeypatch.delenv("SAFEYOLO_NATIVE_CONFIG_PATH", raising=False)
            assert json.loads(subprocess.check_output([str(root / "bin/safeyolo"), "--instance-dir", str(root), "--json", "status"]))["agents"] == []
            assert (root / "bin/safeyolo").resolve() == Path(binary).resolve()
            assert (root / "assets/input").stat().st_ino == (source / "assets/input").stat().st_ino
            if namespace_entry:
                selected_entry = root / "host/namespace-entry"
                # AppArmor attaches to the prepared executable's canonical
                # path. A copy at a different path would lose that attachment.
                assert selected_entry.resolve() == entry
                assert selected_entry.stat() == entry.stat()
                arguments = ["argument with spaces", "semi;colon", ""]
                result = subprocess.run([str(selected_entry), sys.executable, "-c",
                                         "import json, sys; print(json.dumps(sys.argv[1:])); sys.exit(17)",
                                         *arguments], capture_output=True, text=True, timeout=10)
                assert result.returncode == 17, result.stderr
                assert json.loads(result.stdout) == arguments
            else:
                assert not (root / "host").exists()
        assert (roots[0] / "data/admin_token").read_bytes() != (roots[1] / "data/admin_token").read_bytes()
        assert (roots[0] / "config.toml").stat().st_ino != (roots[1] / "config.toml").stat().st_ino
        assert not (source / "config.toml").exists()
        if namespace_entry:
            assert installed_sections.cleanup_instance(Path(binary), roots[0]) == []
            shutil.rmtree(roots[0])
            installed_sections.prepare_native_instance(source, roots[0])
            assert all((root / "host/namespace-entry").resolve() == entry for root in roots)
            assert entry.read_bytes() == b'#!/bin/sh\nexec "$@"\n'
            current = entry.stat()
            assert (current.st_ino, current.st_mode, current.st_uid, current.st_gid) == (
                entry_metadata.st_ino, entry_metadata.st_mode, entry_metadata.st_uid, entry_metadata.st_gid)


def test_shared_approval_transport_keeps_owned_selection_when_preparation_fails(tmp_path_factory, monkeypatch):
    """An inherited TOML cannot redirect the actual native status/stop transport."""
    binary = os.environ.get("SAFEYOLO_TEST_NATIVE_CLI")
    if not binary:
        pytest.skip("requires the built native CLI (SAFEYOLO_TEST_NATIVE_CLI)")
    # Native stop derives a Unix socket path; keep the owned fixture short.
    tmp_path = tmp_path_factory.mktemp("s821")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    owned, unrelated = tmp_path / "owned", tmp_path / "unrelated"
    identities = {}
    for root in (owned, unrelated):
        installed_shared_approvals.checked([binary, "--dangerously-allow-root", "--instance-dir", str(root), "init"])
        for name in ("worker", "helper"):
            created = installed_shared_approvals.checked([
                binary, "--instance-dir", str(root), "agent", "create", name,
                "--workspace", str(workspace), "--launcher", "supervisor",
            ])
            identities[root, name] = json.loads(created)["configuration"]["id"]
    (owned / ".safeyolo-platform-smoke").touch()
    (owned / "data/agent_map.json").write_text(json.dumps({
        "worker": {"ip": "127.0.0.2"}, "helper": {"ip": "127.0.0.3"},
    }))
    untouched = {path: path.read_bytes() for path in (unrelated / "config.toml", unrelated / "policy.toml")}
    monkeypatch.setenv("SAFEYOLO_CONFIG_DIR", str(unrelated))
    monkeypatch.setenv("SAFEYOLO_NATIVE_CONFIG_PATH", str(unrelated / "config.toml"))
    # Restore the process environment after the driver selects its own root.
    monkeypatch.setenv("SAFEYOLO_LOGS_DIR", str(unrelated / "logs"))
    with pytest.raises(FileNotFoundError):
        installed_shared_approvals.run(SimpleNamespace(
            config_dir=owned, worker="worker", helper="helper",
            native_cli=Path(binary), native_proxy=tmp_path / "missing-proxy",
        ))
    for operation in ("status", "stop"):
        observed = json.loads(installed_shared_approvals.checked([binary, "agent", operation, "worker"]))
        assert observed["agent_id"] == identities[owned, "worker"]
        assert observed["agent_id"] != identities[unrelated, "worker"]
    assert {path: path.read_bytes() for path in untouched} == untouched


def test_model_fixture_policy_runs_without_retired_product_python(tmp_path):
    """Standalone U3 preparation preserves model routing and credential controls."""
    policy = '''# retained model route
budget=17
[hosts]
"chatgpt.com:443"={egress="allow"}
"127.0.0.2:49124"={egress="allow"}
[controls.credentials]
enabled=true
[agents.worker]
agent_id="worker-id"
folder="/owned/worker"
[agents.worker.hosts]
"127.0.0.2:49124"={egress="allow"}
[agents.helper]
agent_id="helper-id"
folder="/owned/helper"
evidence_reads=[{request_id="old-id"}]
'''
    (tmp_path / "policy.toml").write_text(policy)
    # pytest includes tests/reference for historical tests. Exercise the
    # installed driver's ordinary import path so that cannot mask retirement.
    script = (
        "from pathlib import Path\n"
        "from tests.blackbox.installed_shared_approvals import model_fixture_policy\n"
        "import sys\n"
        "print(model_fixture_policy(Path(sys.argv[1]), ('worker', 'helper'), 49123))\n"
    )
    result = subprocess.run([sys.executable, "-c", script, str(tmp_path)],
        cwd=Path(__file__).resolve().parents[1], env={**os.environ, "PYTHONPATH": "."},
        capture_output=True, text=True, check=True, timeout=15)
    selected = tomllib.loads(result.stdout)
    assert "# retained model route" in result.stdout
    assert selected["hosts"] == {"chatgpt.com:443": {"egress": "allow"}}
    assert selected["controls"]["credentials"]["enabled"] is True
    assert selected["budget"] == 17
    for name in ("worker", "helper"):
        assert selected["agents"][name]["agent_id"] == name + "-id"
        assert selected["agents"][name]["folder"] == "/owned/" + name
        assert selected["agents"][name]["hosts"] == {
            "127.0.0.2": {"egress": "deny"}, "127.0.0.2:49123": {"egress": "prompt"}}
    assert "evidence_reads" not in selected["agents"]["helper"]
    assert (tmp_path / "policy.toml").read_text() == policy


def test_shared_approval_coord_uses_staged_home_binary(tmp_path, monkeypatch):
    """The shared-room caller works with ordinary home staging alone."""
    homes = {name: tmp_path / name / "home/agent" for name in ("helper", "worker")}
    for name, home in homes.items():
        executable = home / ".safeyolo/safeyolo-coord"
        executable.parent.mkdir(parents=True)
        executable.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            f"print(json.dumps({{'agent': {name!r}, 'operation': sys.argv[1:], 'arguments': json.load(sys.stdin)}}))\n"
        )
        executable.chmod(0o755)
    transport = tmp_path / "selected-safeyolo"

    def guest_shell(cli, name, command):
        assert cli == transport
        # Map the guest's absolute home path into this isolated staging tree.
        # No config-share Coord binary is supplied.
        guest_executable = shlex.split(command)[4]
        staged = homes[name] / Path(guest_executable).relative_to("/home/agent")
        return ["sh", "-c", command.replace(guest_executable, shlex.quote(str(staged)), 1)]

    monkeypatch.setattr(installed_shared_approvals, "guest_command_args", guest_shell)
    for name, operation, arguments in (
        ("helper", "join_room", {"room_name": "operator-821"}),
        ("worker", "join_room", {"room_name": "operator-821"}),
        ("helper", "send", {"room_name": "operator-821", "body": "quoted ' $(exit 7) `exit 8`", "notify": ["worker"]}),
        ("worker", "read_room", {"room_name": "operator-821", "since_sequence": 5, "limit": 1}),
    ):
        assert installed_shared_approvals.guest_coord(transport, name, operation, arguments) == {
            "agent": name, "operation": ["call", operation], "arguments": arguments,
        }


@pytest.mark.parametrize("unavailable_model_port", [None, 49124], ids=["real-helper", "model-unavailable"])
@pytest.mark.parametrize("agents", [
    pytest.param('''[agents.worker]
agent_id="worker-id"
folder="/owned/worker"
network_slot=1
evidence_reads=[{request_id="worker-kept"}]
[agents.helper]
agent_id="helper-id"
folder="/owned/helper"
network_slot=2
evidence_reads=[{request_id="helper-stale"}]
''', id="regular-absent-hosts"),
    pytest.param('''[agents]
worker={agent_id="worker-id",folder="/owned/worker",network_slot=1,evidence_reads=[{request_id="worker-kept"}]}
helper={agent_id="helper-id",folder="/owned/helper",network_slot=2,evidence_reads=[{request_id="helper-stale"}]}
''', id="inline-agent"),
    pytest.param('''agents={worker={agent_id="worker-id",network_slot=1},helper={agent_id="helper-id",network_slot=2}}
''', id="inline-parent"),
    pytest.param('''[agents]
worker.agent_id="worker-id"
worker.folder="/owned/worker"
worker.network_slot=1
helper.agent_id="helper-id"
helper.folder="/owned/helper"
helper.network_slot=2
''', id="dotted-agent"),
    pytest.param('''agents.worker.agent_id="worker-id"
agents.worker.folder="/owned/worker"
agents.worker.network_slot=1
agents.helper.agent_id="helper-id"
agents.helper.folder="/owned/helper"
agents.helper.network_slot=2
''', id="root-dotted-agent"),
    pytest.param('''[agents.worker]
agent_id="worker-id"
hosts={}
[agents.helper]
agent_id="helper-id"
hosts={}
''', id="empty-inline-hosts"),
    pytest.param('''[agents.worker]
agent_id="worker-id"
[agents.worker.hosts]
"model.test:443"={egress="allow"}
"127.0.0.2:49125"={egress="allow"}
"127.0.0.3:49124"={egress="allow"}
[agents.helper]
agent_id="helper-id"
[agents.helper.hosts]
"model.test:443"={egress="allow"}
''', id="existing-hosts"),
    pytest.param('''[agents]
worker={agent_id="worker-id",hosts={"model.test:443"={egress="allow"}}}
helper={agent_id="helper-id",hosts={"model.test:443"={egress="allow"}}}
''', id="existing-inline-hosts"),
    pytest.param('''[agents.worker]
agent_id="worker-id"
[agents.helper]
agent_id="helper-id"
[agents.worker.hosts]
"model.test:443"={egress="allow"}
''', id="out-of-order-hosts"),
])
def test_model_fixture_policy_preserves_hierarchy_scope_and_saved_policy(tmp_path, agents, unavailable_model_port):
    """Supported TOML forms retain identity and the exact Worker/Helper scope."""
    original = 'budget=17\n' + agents + '''
[hosts]
"chatgpt.com:443"={egress="allow"}
"127.0.0.2:49125"={egress="allow"}
"127.0.0.3:49124"={egress="allow"}
[controls.credentials]
enabled=true
'''
    (tmp_path / "policy.toml").write_text(original)
    saved = tomllib.loads(original)
    policy = tomllib.loads(installed_shared_approvals.model_fixture_policy(
        tmp_path, ("worker", "helper"), 49123, unavailable_model_port=unavailable_model_port))
    assert set(policy) == set(saved)
    assert policy["budget"] == saved["budget"]
    assert policy["controls"] == saved["controls"]
    assert policy["hosts"] == {
        "chatgpt.com:443": {"egress": "allow"},
        **({"127.0.0.3:49124": {"egress": "allow"}} if unavailable_model_port is None else {}),
    }
    assert set(policy["agents"]) == {"worker", "helper"}
    for name in ("worker", "helper"):
        original_agent = saved["agents"][name]
        expected_hosts = {"127.0.0.2": {"egress": "deny"}, "127.0.0.2:49123": {"egress": "prompt"}}
        if "model.test:443" in original_agent.get("hosts", {}):
            expected_hosts["model.test:443"] = {"egress": "allow"}
        if unavailable_model_port is not None:
            expected_hosts["127.0.0.3"] = {"egress": "deny"}
            if name == "helper":
                expected_hosts["127.0.0.3:49124"] = {"egress": "allow"}
        elif "127.0.0.3:49124" in original_agent.get("hosts", {}):
            expected_hosts["127.0.0.3:49124"] = {"egress": "allow"}
        retained = {key: value for key, value in original_agent.items()
                    if key != "hosts" and not (name == "helper" and key == "evidence_reads")}
        assert policy["agents"][name] == {**retained, "hosts": expected_hosts}
    assert (tmp_path / "policy.toml").read_text() == original


def test_fixture_policy_validation_precedes_apply_without_disclosing_parser_keys():
    """A valid prefix cannot hide an invalid tail or expose its private key."""
    calls = []

    def operator(method, path, body):
        calls.append((method, path, body))
        return {"status": 200}

    private_key = "synthetic-private-policy-key"
    policy = 'budget=17\n[hosts]\n"model.test:443"={egress="allow"}\n'
    with pytest.raises(AssertionError) as failure:
        installed_shared_approvals.apply_fixture_policy(operator, policy + f'{private_key}={{a=1,a=2}}\n')
    assert str(failure.value) == "fixture policy is invalid TOML; baseline was not applied"
    assert private_key not in str(failure.value)
    assert failure.value.__suppress_context__
    assert calls == []
    installed_shared_approvals.apply_fixture_policy(operator, policy)
    assert calls == [("PUT", "/admin/policy/baseline", {"source": policy})]


@pytest.mark.parametrize("status,diagnosis", [
    (400, "native policy request rejected"),
    (401, "operator authentication required"),
    (403, "operator request refused"),
    (500, "native policy apply failed"),
    (503, "native runtime unavailable"),
])
def test_fixture_policy_apply_failure_reports_status_without_private_bytes(status, diagnosis):
    """Rejected applies identify the failing boundary without a response dump."""
    policy = 'budget=17\nprivate="synthetic-policy-secret"\n'
    private_response = "synthetic-response-secret\x1b[2J" * 10000

    def operator(method, path, body):
        assert (method, path, body) == ("PUT", "/admin/policy/baseline", {"source": policy})
        return {"status": status, "body": {"error": private_response}}

    with pytest.raises(AssertionError) as failure:
        installed_shared_approvals.apply_fixture_policy(operator, policy)
    assert str(failure.value) == (
        f"fixture baseline apply returned HTTP {status}: {diagnosis}; inspect private native logs")
    assert "synthetic" not in str(failure.value)


def test_unavailable_model_origin_observes_before_returning_diagnosable_503():
    """Exercise the real HTTP failure injection independently of a model run."""
    observations = []
    marker = "821-owned-model-control"
    server = HTTPServer(("127.0.0.1", 0), partial(
        installed_shared_approvals.UnavailableModelOrigin, marker=marker, observe=observations.append))
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    connection = http.client.HTTPConnection(*server.server_address, timeout=3)
    request = {"model": "configured-model", "input": [{"role": "user", "content": "Diagnose req-selected"}]}
    try:
        connection.request("POST", "/v1/responses", json.dumps(request),
            {"Content-Type": "application/json", "X-SafeYolo-U6": marker})
        response = connection.getresponse()
        assert response.status == 503
        assert json.loads(response.read()) == {"error": {
            "message": marker + ": model unavailable", "type": "server_error", "code": "model_unavailable"}}
        assert observations == [{**request, "marker": marker, "authenticated": False}]
        connection.request("POST", "/wrong-model-path", json.dumps(request))
        response = connection.getresponse()
        assert response.status == 400
        response.read()
        assert len(observations) == 1
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
    assert not thread.is_alive()


def test_unavailable_model_command_and_capture_preserve_specific_failure(tmp_path):
    """A failed turn needs its initialized thread and actual injected diagnosis."""
    marker = "821-controlled"
    arguments = installed_shared_approvals.unavailable_model_arguments(49124, marker)
    overrides = [arguments[index + 1] for index, value in enumerate(arguments) if value == "-c"]
    configuration = tomllib.loads("\n".join(overrides))
    provider = configuration["model_providers"][configuration["model_provider"]]
    assert provider["base_url"] == "http://127.0.0.3:49124/v1"
    assert provider["requires_openai_auth"] is False and provider["supports_websockets"] is False
    assert provider["request_max_retries"] == provider["stream_max_retries"] == 0
    assert provider["http_headers"] == {"X-SafeYolo-U6": marker}
    assert set(configuration) == {"model_provider", "model_providers"}
    message = f"unexpected status 503 Service Unavailable: {marker}: model unavailable"
    events = [
        {"type": "thread.started", "thread_id": "owned-thread"},
        {"type": "turn.started"}, {"type": "turn.failed", "error": {"message": message}},
    ]
    output = "\n".join(json.dumps(event) for event in events) + "\n"
    path = tmp_path / "failed-model.jsonl"
    captured = installed_shared_approvals.run_helper(
        [sys.executable, "-c", f"import sys; sys.stdout.write({output!r}); sys.exit(1)"],
        path, expected_exit=1)
    assert installed_shared_approvals.model_failure_diagnosis(captured, marker) == ("owned-thread", message)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    for replacement in ("missing launcher", "authentication required", "unexpected status 403", "unrelated 503 model unavailable"):
        bad_events = [*events[:-1], {"type": "turn.failed", "error": {"message": replacement}}]
        with pytest.raises(AssertionError, match="not the injected model failure"):
            installed_shared_approvals.model_failure_diagnosis("\n".join(json.dumps(event) for event in bad_events), marker)
    with pytest.raises(AssertionError, match="model turn did not start"):
        installed_shared_approvals.model_failure_diagnosis("\n".join(json.dumps(event) for event in (events[0], events[2])), marker)
    with pytest.raises(AssertionError, match="reported success"):
        installed_shared_approvals.model_failure_diagnosis(output + '{"type":"turn.completed"}\n', marker)
    with pytest.raises(AssertionError, match="Helper exited 0; expected 1"):
        installed_shared_approvals.run_helper(
            [sys.executable, "-c", f"print({output!r})"], tmp_path / "false-success.jsonl", expected_exit=1)


def test_helper_journey_waits_for_external_canonical_decision(monkeypatch):
    """Pending preparation never decides; a later human outcome unlocks retry."""
    action = {"kind": "network_allow", "agent": "worker", "agent_id": "worker-id",
              "host": "127.0.0.2", "port": 49123, "revision": "selected"}
    pending = {"request_id": "selected", "status": "pending", "action": action}
    approved = {**pending, "status": "approved"}
    replies = iter([pending, pending, approved])
    reads = []

    def read():
        reply = next(replies)
        reads.append(reply["status"])
        return reply

    monkeypatch.setattr(installed_shared_approvals.time, "sleep", lambda _seconds: None)
    assert installed_shared_approvals.wait_for_operator(read, action, 1) == approved
    assert reads == ["pending", "pending", "approved"]
    assert pending["status"] == "pending"


@pytest.mark.parametrize("status", ["rejected", "unavailable"])
def test_helper_journey_refuses_nonapproval(status):
    action = {"agent": "worker", "host": "127.0.0.2", "port": 49123}
    with pytest.raises(AssertionError, match="no Worker retry"):
        installed_shared_approvals.wait_for_operator(lambda: {"action": action, "status": status}, action, 1)


def test_helper_journey_expiry_and_changed_action_do_not_grant():
    action = {"agent": "worker", "host": "127.0.0.2", "port": 49123}
    with pytest.raises(AssertionError, match="no automatic approval"):
        installed_shared_approvals.wait_for_operator(lambda: {"action": action, "status": "pending"}, action, 0)
    with pytest.raises(AssertionError, match="operator action changed"):
        installed_shared_approvals.wait_for_operator(lambda: {
            "action": {**action, "port": 49124}, "status": "approved"}, action, 1)


def test_failed_real_helper_output_survives_before_parsing(tmp_path):
    """One failed model attempt retains its operands without a diagnostic rerun."""
    events = tmp_path / "helper-events.jsonl"
    command = [sys.executable, "-c", 'import sys; print("unparsed failing event"); print("failure operand", file=sys.stderr); raise SystemExit(1)']
    with pytest.raises(AssertionError, match="inspect private events"):
        installed_shared_approvals.run_helper(command, events)
    assert events.read_text() == "unparsed failing event\n"
    assert stat.S_IMODE(events.stat().st_mode) == 0o600
    errors = tmp_path / "helper-events.jsonl.stderr"
    assert errors.read_text() == "failure operand\n"
    assert stat.S_IMODE(errors.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        installed_shared_approvals.run_helper([sys.executable, "-c", 'print("replacement")'], events)
    assert events.read_text() == "unparsed failing event\n"


PRIVATE_CAPTURE_DESCRIPTOR_CHECK = "\n".join([
    "import os, stat, sys",
    "assert all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (1, 2))",
    "assert os.fstat(1).st_ino != os.fstat(2).st_ino",
    "saved = [os.stat(path) for path in sys.argv[1:3]]",
    "directory = '/proc/self/fd' if os.path.isdir('/proc/self/fd') else '/dev/fd'",
    "for entry in os.listdir(directory):",
    "    try: current = os.fstat(int(entry))",
    "    except OSError: continue  # The directory enumeration FD is already closed.",
    "    assert all((current.st_dev, current.st_ino) != (path.st_dev, path.st_ino) for path in saved), 'private capture descriptor reached child'",
])


def test_helper_capture_refuses_a_donated_private_file_descriptor(tmp_path):
    events = tmp_path / "events"
    errors = tmp_path / "errors"
    errors.write_bytes(b"")
    with events.open("xb") as donated:
        result = subprocess.run(
            [sys.executable, "-c", PRIVATE_CAPTURE_DESCRIPTOR_CHECK, str(events), str(errors)],
            pass_fds=(donated.fileno(),), capture_output=True, timeout=5,
        )
    assert result.returncode != 0
    assert b"private capture descriptor reached child" in result.stderr


def test_helper_capture_keeps_private_files_in_parent_and_flushes_before_exit(tmp_path):
    """Actual child descriptors are pipes; both large streams are readable live."""
    events = tmp_path / "helper-events.jsonl"
    errors = events.with_name(events.name + ".stderr")
    stdout_unit = b'{"event":"private output"}\r\n'
    stderr_unit = b"private stderr\r\n\x00\xff"
    stdout, stderr = stdout_unit * 32768, stderr_unit * 32768
    tail = b'{"event":"after barrier"}\r\n'
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        script = "\n".join([
            "import os, socket, stat, sys, threading",
            PRIVATE_CAPTURE_DESCRIPTOR_CHECK,
            "def write(fd, data):",
            "    while data: data = data[os.write(fd, data):]",
            "outputs = [threading.Thread(target=write, args=(fd, data)) for fd, data in",
            f"           ((1, {stdout_unit!r} * 32768), (2, {stderr_unit!r} * 32768))]",
            "for output in outputs: output.start()",
            "for output in outputs: output.join()",
            f"with socket.create_connection({listener.getsockname()!r}, timeout=5) as barrier:",
            "    assert barrier.recv(1) == b'x'",
            f"write(1, {tail!r})",
        ])
        with ThreadPoolExecutor(max_workers=1) as executor:
            result = executor.submit(installed_shared_approvals.run_helper,
                [sys.executable, "-c", script, str(events), str(errors)], events, timeout=5)
            connection, _ = listener.accept()
            with connection:
                try:
                    deadline = time.monotonic() + 3
                    while events.read_bytes() != stdout or errors.read_bytes() != stderr:
                        assert time.monotonic() < deadline, "output was not flushed before exit"
                        time.sleep(0.01)
                    assert not result.done()
                    for path in (events, errors):
                        state = path.stat()
                        assert stat.S_IMODE(state.st_mode) == 0o600
                        assert (state.st_uid, state.st_gid) == (os.getuid(), os.getgid())
                    assert events.stat().st_ino != errors.stat().st_ino
                finally:
                    connection.sendall(b"x")
            assert result.result(timeout=5) == (stdout + tail).decode().replace("\r\n", "\n")
    assert events.read_bytes() == stdout + tail
    assert errors.read_bytes() == stderr


@pytest.mark.parametrize("failure", ["nonzero", "launch", "timeout", "closed_timeout", "lingering_zero", "lingering_nonzero"])
def test_helper_capture_preserves_partial_bytes_and_precleanup_exit(tmp_path, monkeypatch, failure):
    """A live writer cannot hide a completed exit or prevent owned cleanup."""
    events = tmp_path / "helper-events.jsonl"
    errors = events.with_name(events.name + ".stderr")
    stdout, stderr = b"partial\r\n\x00\xff", b"stderr\r\n\xff"
    lingering = failure.startswith("lingering_")
    live = failure in {"timeout", "closed_timeout"}
    code = 17 if failure in {"nonzero", "lingering_nonzero"} else 0
    script = f"import os,sys,time\nos.write(1,{stdout!r})\nos.write(2,{stderr!r})\n"
    if failure == "closed_timeout":
        script += "os.close(1);os.close(2)\n"
    script += "time.sleep(5)\n" if live else f"sys.exit({code})\n"
    command = [str(tmp_path / "absent")] if failure == "launch" else [sys.executable, "-c", script]
    popen = subprocess.Popen
    children, writers = [], []

    def launch(*args, **kwargs):
        assert kwargs["stdout"] == kwargs["stderr"] == subprocess.PIPE
        if lingering:
            stdout_read, stdout_write = os.pipe()
            stderr_read, stderr_write = os.pipe()
            try:
                process = popen(*args, **{**kwargs, "stdout": stdout_write, "stderr": stderr_write})
                process.stdout = os.fdopen(stdout_read, "rb", buffering=0)
                process.stderr = os.fdopen(stderr_read, "rb", buffering=0)
                writers.append(popen([sys.executable, "-c", "import time;time.sleep(10)"],
                    stdout=stdout_write, stderr=stderr_write))
                process.wait(timeout=3)
            finally:
                os.close(stdout_write)
                os.close(stderr_write)
        else:
            process = popen(*args, **kwargs)
        children.append(process)
        return process

    monkeypatch.setattr(installed_shared_approvals.subprocess, "Popen", launch)
    expected = FileNotFoundError if failure == "launch" else AssertionError if code else subprocess.TimeoutExpired
    started = time.monotonic()
    try:
        with pytest.raises(expected) as raised:
            installed_shared_approvals.run_helper(command, events, timeout=0.2)
        assert time.monotonic() - started < 3
        assert all(child.poll() is not None for child in children)
        assert events.read_bytes() == (b"" if failure == "launch" else stdout)
        assert errors.read_bytes() == (b"" if failure == "launch" else stderr)
        if code:
            assert "Helper exited 17" in str(raised.value)
            assert children[0].returncode == 17
        if failure == "lingering_nonzero":
            assert isinstance(raised.value.__cause__, subprocess.TimeoutExpired)
            assert "capture also failed" in raised.value.__notes__[0]
        elif not code:
            observed = "0" if lingering else "unknown"
            assert f"exit before cleanup: {observed}" in raised.value.__notes__[0]
        if live:
            assert children[0].returncode < 0
        if lingering:
            assert children[0].returncode == code and all(writer.poll() is None for writer in writers)
        # This is the caller's independently owned cleanup, after capture returned.
    finally:
        for child in [*children, *writers]:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=3)
    for path in (events, errors):
        state = path.stat()
        assert stat.S_IMODE(state.st_mode) == 0o600
        assert (state.st_uid, state.st_gid) == (os.getuid(), os.getgid())


@pytest.mark.parametrize("exit_code", [None, 0, 17])
def test_helper_capture_write_failure_keeps_partial_output_and_original_error(tmp_path, monkeypatch, exit_code):
    events = tmp_path / "helper-events.jsonl"
    children = []
    popen, fdopen = subprocess.Popen, os.fdopen

    def launch(*args, **kwargs):
        process = popen(*args, **kwargs)
        children.append(process)
        if exit_code is not None:
            process.wait(timeout=3)
        return process

    class FailedEvents:
        def __init__(self, file):
            self.file = file

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self.file.__exit__(*args)

        def write(self, data):
            self.file.write(data[:4])
            self.file.flush()
            raise PermissionError("controlled private capture failure")

    def open_output(fd, *args, **kwargs):
        file = fdopen(fd, *args, **kwargs)
        return FailedEvents(file) if os.fstat(fd).st_ino == events.stat().st_ino else file

    monkeypatch.setattr(installed_shared_approvals.subprocess, "Popen", launch)
    monkeypatch.setattr(installed_shared_approvals.os, "fdopen", open_output)
    script = "import os,sys,time\nos.write(1,b'partial output')\n"
    script += "time.sleep(5)\n" if exit_code is None else f"sys.exit({exit_code})\n"
    with pytest.raises(AssertionError if exit_code == 17 else PermissionError) as raised:
        installed_shared_approvals.run_helper([sys.executable, "-c", script], events, timeout=3)
    assert events.read_bytes() == b"part"
    assert len(children) == 1 and children[0].poll() is not None
    if exit_code == 17:
        assert "Helper exited 17" in str(raised.value)
        assert isinstance(raised.value.__cause__, PermissionError)
        assert "controlled private capture failure" in raised.value.__notes__[0]
    else:
        assert str(raised.value) == "controlled private capture failure"
        observed = "unknown" if exit_code is None else "0"
        assert f"exit before cleanup: {observed}" in raised.value.__notes__[0]
    if exit_code is None:
        assert children[0].returncode < 0
    else:
        assert children[0].returncode == exit_code


def test_harness_assigns_distinct_proxy_admin_and_web_ports():
    harness = (Path(__file__).parent / "blackbox" / "run-tests.sh").read_text()

    assert "TEST_PROXY_PORT=8180" in harness
    assert "TEST_ADMIN_PORT=9190" in harness
    assert "TEST_WEB_PORT=8181" in harness
    assert "TEST_PROXY_PORT=8180" in harness
    assert 'config["admin_port"] = int(sys.argv[2])' in harness
    assert "TEST_WEB_PORT=8181" in harness


def test_native_isolation_lane_selects_rust_before_test_start():
    """Ordinary installed guest runs select the production native runtime."""
    harness = (Path(__file__).parent / "blackbox" / "run-tests.sh").read_text()

    selector = "INSTALLED_RUST_BIN="
    start = "safeyolo start"
    assert 'PROXY_IMPL="rust"' in harness
    assert selector in harness
    assert harness.index(selector) < harness.index(start)


def test_installed_native_vm_lane_fails_before_instance_setup_without_packaged_binary(tmp_path):
    """A native guest label cannot fall back to a checkout binary or Python."""
    cli = tmp_path / "safeyolo"
    cli.write_text("#!/bin/sh\nprintf 'safeyolo fixture\\n'\n")
    cli.chmod(0o755)
    config_dir = tmp_path / "test-instance"
    result = subprocess.run(
        [str(Path(__file__).parent / "blackbox" / "run-tests.sh"), "--isolation", "--proxy-impl", "rust"],
        env={
            **os.environ,
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "SAFEYOLO_TEST_CONFIG_DIR": str(config_dir),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "installed CLI has no usable packaged Rust proxy" in result.stderr
    assert not config_dir.exists()


@pytest.mark.parametrize("options", [
    ["--expect-platform", "vz", "--proxy-impl", "rust", "--workloads"],
    ["--expect-platform", "kvm", "--proxy-impl", "python", "--workloads"],
    ["--expect-platform", "kvm", "--proxy-impl", "rust", "--workloads", "--ingress"],
])
def test_workloads_reject_a_different_lane_before_setup(tmp_path, options):
    config_dir = tmp_path / "test-instance"
    result = subprocess.run(
        [str(Path(__file__).parent / "blackbox" / "run-tests.sh"), *options],
        env={**os.environ, "SAFEYOLO_TEST_CONFIG_DIR": str(config_dir)},
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 2
    if "python" in options:
        assert "unsupported proxy implementation" in result.stderr
    else:
        assert "--workloads requires --expect-platform kvm|systrap --proxy-impl rust" in result.stderr
    assert not config_dir.exists()


def test_runner_cleanup_only_reclaims_owned_sinkhole_processes():
    """The compatibility lane must not kill unrelated process names."""
    runner = (Path(__file__).parent / "blackbox" / "run-tests.sh").read_text()

    assert "pkill" not in runner
    assert "killall" not in runner
    assert 'SINKHOLE_PID_FILE="$SAFEYOLO_CONFIG_DIR/sinkhole.pid"' in runner
    assert (
        'stop_owned_pid_file "$SINKHOLE_PID_FILE" "$SINKHOLE_SCRIPT" "$SINKHOLE_ARGV_FILE"'
        in runner
    )
    assert 'SINKHOLE_ARGV_FILE="$SAFEYOLO_CONFIG_DIR/sinkhole.argv"' in runner
    assert 'printf \'%s\\n%s\\n\' "$SINKHOLE_PID" "$SINKHOLE_START_ID" > "$SINKHOLE_PID_FILE"' in runner
    assert 'kill "$HOST_LISTENER_PID"' in runner
    assert "run_pytest_phase" in runner
    assert '--pytest-phase guest-root' in runner


def test_vz_fixture_shares_http_origin_parent_and_control_without_losing_capture(tmp_path):
    """The fixed HTTP listener serves each path and rejects an unknown direct host."""
    from server import clear_requests, get_requests

    with Parent(None, None, host="127.0.0.1", request_handler=VZRequest) as server:
        server.https_port = 1
        server.p2_fixture = P2Fixture(tmp_path)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            clear_requests()

            def get(target, host, **headers):
                connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                try:
                    connection.request("GET", target, headers={"Host": host, **headers})
                    response = connection.getresponse()
                    return response.status, response.read()
                finally:
                    connection.close()

            assert get("/health", "127.0.0.1")[0] == 200
            assert get("/p2/health", "127.0.0.1")[0] == 200
            assert get("/p4/echo/p4-" + "a" * 32, "failing.test") == (
                200, b"echo:p4-" + b"a" * 32
            )
            assert get("/p4/echo/invalid", "failing.test")[0] == 400
            assert get("/direct", "httpbin.org")[0] == 200
            assert get("http://httpbin.org/absolute?x=1", "httpbin.org",
                       **{"Proxy-Authorization": "Basic fixture"})[0] == 200
            assert get("/unknown", "unknown.test")[0] == 400
            assert get(f"http://127.0.0.1:{server.server_port}/health", "127.0.0.1")[0] == 502
            assert get("http://httpbin.org:bad/path", "httpbin.org")[0] == 400
            assert get("/requests", "127.0.0.1")[0] == 200
            captured = get_requests(host="httpbin.org")
            assert [(item.path, item.raw_target) for item in captured] == [
                ("/direct", "/direct"),
                ("/absolute", "/absolute?x=1"),
            ]
            assert "Proxy-Authorization" not in captured[1].headers
        finally:
            server.shutdown()
            thread.join(timeout=5)
            clear_requests()


def _runner_cleanup_helpers():
    runner = (Path(__file__).parent / "blackbox" / "run-tests.sh").read_text()
    start = runner.index("canonical_path() {")
    end = runner.index("\ncleanup() {", start)
    return runner[start:end]


def _run_cleanup_probe(tmp_path, mode, *, reference_path=None):
    target = tmp_path / "owned-process.py"
    target.write_text(
        "import signal\n"
        "import sys\n"
        "import time\n"
        "from pathlib import Path\n"
        "if '--ignore-term' in sys.argv:\n"
        "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "Path(sys.argv[0] + '.ready').write_text('ready')\n"
        "time.sleep(60)\n"
    )
    probe = tmp_path / f"cleanup-{mode}.sh"
    probe.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        + _runner_cleanup_helpers()
        + """
expected="$1"
mode="$2"
pid_file="$3"
argv_file="$4"
target_pid=""
owned_pids=()

cleanup_probe() {
    local pid
    for pid in ${owned_pids[@]+"${owned_pids[@]}"}; do
        kill "$pid" 2>/dev/null || true
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "$pid" 2>/dev/null; then kill -KILL "$pid" 2>/dev/null || true; fi
        wait "$pid" 2>/dev/null || true
    done
}
trap cleanup_probe EXIT

record_process() {
    local pid="$1"
    local output="$2"
    local start
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        start="$(process_start_identity "$pid" 2>/dev/null || true)"
        if [ -n "$start" ] && capture_process_argv "$pid" "$output" && [ -s "$output" ]; then
            printf '%s\n' "$start"
            return 0
        fi
        sleep 0.05
    done
    return 1
}

case "$mode" in
    owned)
        python3 "$expected" &
        target_pid=$!
        owned_pids+=("$target_pid")
        start="$(record_process "$target_pid" "$argv_file")"
        printf '%s\n%s\n' "$target_pid" "$start" > "$pid_file"
        stop_owned_pid_file "$pid_file" "$expected" "$argv_file"
        if kill -0 "$target_pid" 2>/dev/null; then
            echo 'result=owned_survived'
            exit 1
        fi
        echo 'result=owned_stopped'
        ;;
    ignore)
        rm -f "$expected.ready"
        python3 "$expected" --ignore-term &
        target_pid=$!
        owned_pids+=("$target_pid")
        start="$(record_process "$target_pid" "$argv_file")"
        for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40; do
            [ ! -e "$expected.ready" ] || break
            sleep 0.05
        done
        test -e "$expected.ready"
        printf '%s\n%s\n' "$target_pid" "$start" > "$pid_file"
        stop_owned_pid_file "$pid_file" "$expected" "$argv_file"
        if kill -0 "$target_pid" 2>/dev/null; then
            echo 'result=ignore_survived'
            exit 1
        fi
        echo 'result=ignore_stopped'
        ;;
    unrelated)
        python3 -c 'import time; time.sleep(60)' "$expected" &
        target_pid=$!
        owned_pids+=("$target_pid")
        start="$(record_process "$target_pid" "$argv_file")"
        printf '%s\n%s\n' "$target_pid" "$start" > "$pid_file"
        stop_owned_pid_file "$pid_file" "$expected" "$argv_file"
        if ! kill -0 "$target_pid" 2>/dev/null; then
            echo 'result=unrelated_killed'
            exit 1
        fi
        echo 'result=unrelated_survived'
        ;;
    stale)
        python3 "$expected" &
        stale_pid=$!
        owned_pids+=("$stale_pid")
        stale_start="$(record_process "$stale_pid" "$argv_file")"
        kill "$stale_pid"
        wait "$stale_pid" 2>/dev/null || true
        owned_pids=()
        printf '%s\n%s\n' "$stale_pid" "$stale_start" > "$pid_file"
        stop_owned_pid_file "$pid_file" "$expected" "$argv_file"
        echo 'result=stale_safe'
        ;;
    reused)
        python3 "$expected" &
        stale_pid=$!
        owned_pids+=("$stale_pid")
        stale_start="$(record_process "$stale_pid" "$argv_file")"
        kill "$stale_pid"
        wait "$stale_pid" 2>/dev/null || true
        owned_pids=()
        python3 -c 'import time; time.sleep(60)' "$expected" &
        target_pid=$!
        owned_pids+=("$target_pid")
        printf '%s\n%s\n' "$target_pid" "$stale_start" > "$pid_file"
        stop_owned_pid_file "$pid_file" "$expected" "$argv_file"
        if ! kill -0 "$target_pid" 2>/dev/null; then
            echo 'result=reused_killed'
            exit 1
        fi
        echo 'result=reused_survived'
        ;;
    bootstrap_failure)
        python3 "$expected" --ignore-term &
        target_pid=$!
        owned_pids+=("$target_pid")
        printf '%s\n' "$target_pid" > "$pid_file"
        for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
            [ ! -e "$expected.ready" ] || break
            sleep 0.05
        done
        test -e "$expected.ready"
        # Challenge a real failed child import before an ownership receipt.
        python3 -c 'from safeyolo.runtime_identity import process_start_token'
        ;;
    *)
        echo "unknown mode: $mode" >&2
        exit 2
        ;;
esac
"""
    )
    probe.chmod(0o755)
    result = subprocess.run(
        [str(probe), str(target), mode, str(tmp_path / "owned.pid"), str(tmp_path / "owned.argv")],
        env={**os.environ, "SCRIPT_DIR": str(Path(__file__).parent / "blackbox"),
             "PYTHONPATH": str(reference_path if reference_path is not None else Path(__file__).parent / "reference")},
        text=True,
        capture_output=True,
        check=False,
        timeout=15,
    )
    if mode == "bootstrap_failure":
        assert result.returncode != 0 and "ModuleNotFoundError" in result.stderr, result.stderr + result.stdout
        return result.stdout
    assert result.returncode == 0, result.stderr + result.stdout
    return result.stdout


@pytest.mark.parametrize("mode", ["owned", "unrelated", "stale", "reused", "ignore"])
def test_runner_cleanup_process_identity_behaves_as_owned_only(tmp_path, mode):
    output = _run_cleanup_probe(tmp_path, mode)

    assert f"result={mode}_" in output
    if mode == "ignore":
        assert "Escalating owned process" in output
    else:
        assert "Escalating owned process" not in output


def test_cleanup_probe_reaps_term_ignoring_child_after_failed_bootstrap(tmp_path):
    _run_cleanup_probe(tmp_path, "bootstrap_failure", reference_path=tmp_path / "absent-reference")
    assert (tmp_path / "owned-process.py.ready").exists()
    pid = int((tmp_path / "owned.pid").read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


@pytest.mark.parametrize("forwarded", [False, True])
def test_runner_vm_forwarding_preserves_arguments_without_shell_execution(tmp_path, forwarded):
    """Empty and supplied VM arguments work with the host's /bin/bash."""
    from tests.blackbox.guest_exec import run_guest_pytest

    sentinel = tmp_path / "injected"
    fake_python = tmp_path / "guest-python.py"
    fake_python.write_text(
        f"#!{sys.executable}\nimport json,sys\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "from tests.blackbox.execution_receipt import phase_functions\n"
        "from tests.blackbox.selections import PYTEST_PHASES\n"
        "from pathlib import Path\n"
        "phase = sys.argv[sys.argv.index('--phase')+1]\n"
        "nodes = phase_functions(phase)\n"
        "Path(sys.argv[sys.argv.index('--output')+1]).write_text(json.dumps({\n"
        " 'phase': phase, 'lane': 'kvm', 'identity': PYTEST_PHASES[phase][0], 'uid':1000,\n"
        " 'run_id':sys.argv[sys.argv.index('--run-id')+1], 'finished':True,'exit':0,\n"
        " 'collected':nodes,'selected':nodes,\n"
        " 'tests':{node:dict.fromkeys(('setup','call','teardown'),'passed') for node in nodes}}))\n"
        "print(json.dumps(sys.argv[sys.argv.index('--')+1:]))\n"
    )
    fake_python.chmod(0o755)
    cli = tmp_path / "native-cli"
    cli.write_text(f"#!{sys.executable}\nimport subprocess,sys\n"
                   f"command=sys.argv[-1].replace('/usr/bin/python3', {shlex.quote(str(fake_python))!r})\n"
                   "sys.exit(subprocess.run(['/bin/bash','-c',command]).returncode)\n")
    cli.chmod(0o755)
    arguments = ["--marker", "value with spaces", f"$(touch {sentinel})", f"semi;touch {sentinel}",
                 "*", "quote\"single'", "line1\nline2"] if forwarded else []
    result = run_guest_pytest(str(cli), "bbtest", "guest-agent", "kvm", tmp_path / "receipt.json", arguments)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == arguments
    assert not sentinel.exists()


@pytest.mark.parametrize("lane,selected,expected", [
    ("systrap", [], ["isolation", "lifecycle"]),
    ("kvm", [], ["isolation", "ingress"]),
    ("systrap", ["isolation", "workloads", "lifecycle"], ["isolation", "workloads", "lifecycle"]),
    ("", ["workloads"], None),
])
@pytest.mark.parametrize("exit_code", [0, 1, 2])
def test_installed_package_forwards_sections_and_retains_failure(tmp_path, lane, selected, expected, exit_code):
    runner = (Path(__file__).parent / "blackbox/run-installed-package.sh").read_text()
    capture = tmp_path / "arguments.json"
    consumer = tmp_path / "run-installed.sh"
    consumer.write_text(
        f"#!{sys.executable}\nimport json,sys\nfrom pathlib import Path\n"
        f"Path({str(capture)!r}).write_text(json.dumps(sys.argv[1:]))\nsys.exit({exit_code})\n"
    )
    consumer.chmod(0o755)
    start = runner.index('if [[ -n $LANE ]]; then\n    if')
    end = runner.index('export SAFEYOLO_CONFIG_DIR="$PACKAGE_DIR/instance"')
    probe = tmp_path / "sections.sh"
    probe.write_text(
        'uname() { echo Linux; }\n' + runner[:runner.index('PACKAGE_DIR=')]
        + f'\nSCRIPT_DIR={shlex.quote(str(tmp_path))}\n'
        + 'PACKAGE_DIR=owned\nREVISION=revision\nARTIFACTS=reports\n'
        + runner[start:end]
    )
    archive = tmp_path / "host.tar.gz"
    archive.touch()
    args = ["--package", str(archive), "--sha256", "a" * 64]
    if lane:
        args += ["--lane", lane]
    for section in selected:
        args += ["--section", section]
    result = subprocess.run(["bash", str(probe), *args], capture_output=True, text=True, timeout=10)
    if expected is None:
        assert result.returncode == 2 and "--section requires" in result.stderr
        assert not capture.exists()
    else:
        assert result.returncode == exit_code, result.stdout + result.stderr
        sections = [arg for section in expected for arg in ("--section", section)]
        assert json.loads(capture.read_text()) == [
            lane, "--prepared-config", "owned/prepared", "--install-commit", "revision",
            *sections, "--artifacts", "reports/guest",
        ]


@pytest.mark.parametrize("lane,host", [
    ("vz", "Darwin"), ("systrap", "Linux"), ("kvm", "Linux"),
    ("", "Linux"), ("", "Darwin"), ("vz", "Linux"), ("systrap", "Darwin"),
])
def test_installed_package_smoke_selects_admin_binding_with_lane(tmp_path, lane, host):
    """Run the wrapper's selection, config writer and callers with controlled consumers."""
    runner = (Path(__file__).parent / "blackbox/run-installed-package.sh").read_text()
    commands = tmp_path / "commands"
    commands.mkdir()
    for name in ("safeyolo", "safeyolo-proxy"):
        binary = commands / name
        binary.touch()
        binary.chmod(0o755)
    config = tmp_path / "config.toml"
    config.write_text("admin_port=9090\nparent_proxy='inherited'\nretained='owned'\n")
    capture = '''import json, sys, tomllib
from pathlib import Path
def _installed_rust_binary(cli):
    return Path(cli).with_name('safeyolo-proxy'), {}
if __name__ == '__main__':
    args = sys.argv[1:]
    report = {'arguments': args}
    if '--rust-config' in args:
        path = Path(args[args.index('--rust-config') + 1])
        report['config'] = tomllib.loads(path.read_text())
    Path(args[args.index('--output') + 1]).write_text(json.dumps(report))
'''
    for name in ("installed_host_smoke.py", "installed_state_transition.py"):
        (commands / name).write_text(capture)
    probe = tmp_path / "package-smoke.sh"
    probe.write_text(
        f"uname() {{ printf '%s\\n' {shlex.quote(host)}; }}\n"
        # Keep the actual --lane parser and host validation. Installation and
        # guest boot are outside this fixture-config regression.
        + runner[:runner.index('PACKAGE_DIR=')]
        + f'\nSCRIPT_DIR={shlex.quote(str(commands))}\n'
        + f'REPO_ROOT={shlex.quote(str(tmp_path))}\n'
        + 'PACKAGE_DIR="$REPO_ROOT"\nARTIFACTS="$REPO_ROOT"\n'
        + 'export SAFEYOLO_CONFIG_DIR="$REPO_ROOT"\n'
        + f'export PATH="$SCRIPT_DIR:{shlex.quote(str(Path(sys.executable).parent))}:$PATH"\n'
        + 'REVISION=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
        + f'python3() {{ if [[ "$1" != -m && "$1" != */execution_receipt.py ]]; then {shlex.quote(sys.executable)} "$@"; fi; }}\n'
        + runner[runner.index('python3 - "$SAFEYOLO_CONFIG_DIR/config.toml"'):]
    )
    archive = tmp_path / "host.tar.gz"
    archive.touch()
    args = ["--package", str(archive), "--sha256", "a" * 64]
    if lane:
        args += ["--lane", lane]
    result = subprocess.run(["/bin/bash", str(probe), *args], capture_output=True, text=True, timeout=10)
    output = tmp_path / "host-package.json"
    if (lane, host) in {("vz", "Linux"), ("systrap", "Darwin")}:
        assert result.returncode == 2 and "Unsupported lane/host" in result.stderr
        assert not output.exists()
        assert tomllib.loads(config.read_text())["admin_port"] == 9090
        return
    assert result.returncode == 0, result.stdout + result.stderr
    smoke = json.loads(output.read_text())
    assert smoke["config"]["admin_port"] == (46371 if lane == "vz" else 0)
    assert smoke["config"]["parent_proxy"] == ""
    assert smoke["config"]["retained"] == "owned"
    assert smoke["config"]["listeners"] == [
        {"agent_id": "bbpackage", "socket_path": str(tmp_path / "data/bbpackage.sock")},
    ]
    continuity_args = json.loads((tmp_path / "installed-continuity.json").read_text())["arguments"]
    for arguments, ports in (
        (smoke["arguments"], {"--http-port": "46373", "--nats-client-port": "46370", "--nats-monitor-port": "46372"}),
        (continuity_args, {"--admin-port": "46371", "--http-port": "46373", "--https-port": "46374",
                           "--oauth-port": "46375", "--nats-client-port": "46370", "--nats-monitor-port": "46372"}),
    ):
        for option, value in ports.items():
            if lane == "vz":
                assert arguments[arguments.index(option) + 1] == value
            else:
                assert option not in arguments


def test_kvm_lane_delegates_mapping_and_access_to_product_preparation():
    lane = (Path(__file__).parent / "blackbox/run-lane.sh").read_text()
    assert "u:100000:rw" not in lane
    assert 'host prepare --yes' in lane
    assert 'export SAFEYOLO_RUNSC_PLATFORM=$lane' in lane
    assert 'safeyolo bootstrap' not in lane


@pytest.mark.parametrize("instance", [None, "retained-disposable-instance"])
def test_blackbox_native_autostart_receives_disposable_coord_binding(tmp_path, instance):
    runner = (ROOT / "tests/blackbox/run-tests.sh").read_text()
    probe = tmp_path / "coord-environment.sh"
    probe.write_text(runner[:runner.index("# Test instance ports")]
                     + f'\n{shlex.quote(sys.executable)} -c '
                     + shlex.quote("import json, os; print(json.dumps({k: os.environ[k] for k in ('SAFEYOLO_NATS_TEST_INSTANCE', 'SAFEYOLO_COORD_DATA_DIR')}))") + "\n")
    root = tmp_path / "disposable"
    env = {key: value for key, value in os.environ.items()
           if key not in {"SAFEYOLO_NATS_TEST_INSTANCE", "SAFEYOLO_COORD_DATA_DIR"}}
    env["SAFEYOLO_TEST_CONFIG_DIR"] = str(root)
    if instance:
        env["SAFEYOLO_NATS_TEST_INSTANCE"] = instance
    result = subprocess.run(["bash", str(probe)], env=env, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    observed = json.loads(result.stdout)
    assert observed["SAFEYOLO_COORD_DATA_DIR"] == str(root / "data/coord")
    if instance:
        assert observed["SAFEYOLO_NATS_TEST_INSTANCE"] == instance
    else:
        assert len(observed["SAFEYOLO_NATS_TEST_INSTANCE"]) == 32


def test_blackbox_coord_binding_reaches_real_native_start_and_restart(tmp_path):
    cli = os.environ.get("SAFEYOLO_TEST_NATIVE_CLI")
    nats = os.environ.get("SAFEYOLO_COORD_NATS_BINARY")
    if not cli or not nats:
        pytest.skip("requires the native CLI and pinned NATS binary")
    runner = (ROOT / "tests/blackbox/run-tests.sh").read_text()
    probe = tmp_path / "coord-start.sh"
    probe.write_text(runner[:runner.index("# Test instance ports")]
                     + '\nexec "$SELECTED_NATIVE_CLI" --instance-dir "$SAFEYOLO_CONFIG_DIR" coord start --binary "$SELECTED_NATS"\n')
    root = tmp_path / "disposable"
    env = {key: value for key, value in os.environ.items()
           if key not in {"SAFEYOLO_NATS_TEST_INSTANCE", "SAFEYOLO_COORD_DATA_DIR", "SAFEYOLO_NATIVE_CONFIG_PATH"}}
    env.update(SAFEYOLO_TEST_CONFIG_DIR=str(root), SELECTED_NATIVE_CLI=cli, SELECTED_NATS=nats)
    subprocess.run([cli, "--dangerously-allow-root", "--instance-dir", str(root), "init"], env=env,
                   capture_output=True, text=True, timeout=10, check=True)
    try:
        for _ in range(2):
            result = subprocess.run(["bash", str(probe)], env=env, capture_output=True, text=True, timeout=20)
            assert result.returncode == 0, result.stderr
            process = json.loads(result.stdout)
            assert process["client_port"] not in {4222, 8222}
            assert process["monitor_port"] not in {4222, 8222, process["client_port"]}
            status = subprocess.run([cli, "--instance-dir", str(root), "coord", "status"], env=env,
                                    capture_output=True, text=True, timeout=10, check=True)
            assert json.loads(status.stdout)["process"] == process
            subprocess.run([cli, "--instance-dir", str(root), "coord", "stop"], env=env,
                           capture_output=True, text=True, timeout=10, check=True)
    finally:
        subprocess.run([cli, "--instance-dir", str(root), "coord", "stop"], env=env,
                       capture_output=True, text=True, timeout=10, check=True)


@pytest.mark.parametrize("lane,acl_exit,expected", [("kvm", 0, 0), ("kvm", 7, 7), ("systrap", 0, 2)])
def test_kvm_access_only_preparation_reuses_acl_and_stops_before_installation(tmp_path, lane, acl_exit, expected):
    device = tmp_path / "kvm-device"
    device.touch()
    # Substitute the device path only; execute the maintained shell preparer.
    probe = tmp_path / "run-lane.sh"
    probe.write_text((ROOT / "tests/blackbox/run-lane.sh").read_text().replace("/dev/kvm", str(device)))
    tools, checkout, assets = tmp_path / "tools", tmp_path / "checkout", tmp_path / "assets"
    for path in (tools, checkout, assets / "rootfs-tree"):
        path.mkdir(parents=True)
    (tools / "uname").write_text('#!/bin/sh\nprintf "Linux\\n"\n')
    calls = tmp_path / "acl-command.json"
    native = tools / "safeyolo"
    native.write_text(f'#!{sys.executable}\nimport json,os,sys\n'
                      f'assert os.environ["SAFEYOLO_RUNSC_PLATFORM"] == "kvm"\n'
                      f'open({str(calls)!r}, "w").write(json.dumps(sys.argv[1:]))\nsys.exit({acl_exit})\n')
    unexpected = tmp_path / "unexpected-install-or-sync"
    failure_script = f'#!/bin/sh\ntouch {shlex.quote(str(unexpected))}\nexit 8\n'
    (tools / "uv").write_text(failure_script)
    (checkout / "install.sh").write_text(failure_script)
    for name in ("runsc", "newuidmap", "newgidmap", "setfacl", "unshare"):
        (tools / name).write_text('#!/bin/sh\nexit 0\n')
    for path in (*tools.iterdir(), checkout / "install.sh"):
        path.chmod(0o755)
    env = dict(os.environ, PATH=f'{tools}:{os.environ["PATH"]}',
               SAFEYOLO_PLATFORM_ASSETS=str(assets), SAFEYOLO_CONFIG_DIR=str(tmp_path / "prepared"),
               SAFEYOLO_NATIVE_CLI=str(native))
    result = subprocess.run(["bash", str(probe), lane, "--install-checkout", str(checkout), "--prepare-kvm-only"],
                            env=env, capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == expected, result.stderr
    assert not unexpected.exists() and not (tmp_path / "prepared").exists()
    if lane == "kvm":
        assert json.loads(calls.read_text()) == ["--instance-dir", str(tmp_path / "prepared"), "host", "prepare", "--yes"]
        assert ("KVM access prepared" in result.stdout) == (acl_exit == 0)
    else:
        assert not calls.exists() and "requires the KVM lane" in result.stderr


@pytest.mark.parametrize('lane,system', [('vz', 'Darwin'), ('proxy', 'Linux')])
@pytest.mark.parametrize('start_exit', [0, 7])
def test_lane_preparation_selects_vz_coord_ports_and_preserves_start_failure(tmp_path, lane, system, start_exit):
    """Execute the maintained preparer with controlled installer/tool output."""
    tools = tmp_path / 'tools'
    checkout = tmp_path / 'checkout'
    root = tmp_path / 'owned'
    assets = tmp_path / 'assets'
    for path in (tools, checkout, assets):
        path.mkdir()
    for name in ('Image', 'initramfs.cpio.gz', 'rootfs-base.ext4'):
        (assets / name).touch()
    (tools / 'uname').write_text(f'#!/bin/sh\nprintf "%s\\n" {system}\n')
    (tools / 'uv').write_text('#!/bin/sh\nexit 0\n')
    native = tools / 'selected-native'
    calls = tmp_path / 'calls'
    native.write_text(f'''#!{sys.executable}
import json,sys
with open({str(calls)!r}, 'a') as stream:
    stream.write(json.dumps(sys.argv[1:])+'\\n')
if sys.argv[4] == 'start': sys.exit({start_exit})
''')
    (checkout / 'install.sh').write_text(
        f'#!/bin/sh\nmkdir -p {shlex.quote(str(root / "bin"))}\n'
        f'cp {shlex.quote(str(native))} {shlex.quote(str(root / "bin/safeyolo"))}\n'
    )
    for path in (tools / 'uname', tools / 'uv', native, checkout / 'install.sh'):
        path.chmod(0o755)
    env = dict(os.environ, PATH=f'{tools}:{os.environ["PATH"]}', SAFEYOLO_CONFIG_DIR=str(root),
               SAFEYOLO_PLATFORM_ASSETS=str(assets), SAFEYOLO_NATIVE_BUNDLE=str(tmp_path / 'bundle'),
               SAFEYOLO_COORD_NATS_BINARY=str(tmp_path / 'pinned-nats'))
    result = subprocess.run([str(ROOT / 'tests/blackbox/run-lane.sh'), lane,
                             '--install-checkout', str(checkout), '--prepare-only'],
                            env=env, capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == start_exit, result.stderr
    commands = [json.loads(line) for line in calls.read_text().splitlines()]
    expected = ['--instance-dir', str(root), 'coord', 'start', '--binary', env['SAFEYOLO_COORD_NATS_BINARY']]
    if lane == 'vz':
        expected += ['--client-port', '46370', '--monitor-port', '46372']
    assert commands == [expected] + ([] if start_exit else [['--instance-dir', str(root), 'coord', 'stop']])
    assert ('no test guest started' in result.stdout) == (start_exit == 0)


def test_backend_selector_records_actual_rust_binary_identity(tmp_path):
    """Rust evidence comes from the executable's version and bytes."""
    binary = tmp_path / "safeyolo-proxy"
    binary.write_text("#!/bin/sh\nprintf 'safeyolo-proxy 0.1.0 (fixture)\\n'\n")
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR)

    result = identity("rust", rust_bin=binary, test_suite_root=Path(__file__).parents[1])

    assert result["executable"] == str(binary.resolve())
    assert result["executable_version"].startswith("safeyolo-proxy 0.1.0")
    assert result["policy_mode"] == "native"
    assert len(result["executable_sha256"]) == 64
    assert result["test_suite"]["root"] == str(Path(__file__).parents[1].resolve())

    wrong = tmp_path / "wrong-program"
    wrong.write_text("#!/bin/sh\nprintf 'something-else\\n'\n")
    wrong.chmod(wrong.stat().st_mode | stat.S_IXUSR)
    try:
        identity("rust", rust_bin=wrong)
    except SelectionError as exc:
        assert "unexpected identity" in str(exc)
    else:
        raise AssertionError("an unrelated executable was accepted as Rust")


def test_backend_selector_reports_unknown_interpreter_for_pytest_wrapper(tmp_path, monkeypatch, native_binary):
    """A shell wrapper must not be reported as a Python interpreter."""
    launcher = tmp_path / "pytest"
    launcher.write_text('#!/bin/sh\nexec python3 -m pytest "$@"\n')
    launcher.chmod(launcher.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")

    python = identity("rust", rust_bin=native_binary, test_suite_root=Path(__file__).parents[1])["python"]
    assert python["pytest_launcher"] == str(launcher)
    assert python["interpreter"] is None
    assert python["interpreter_version"] is None

    launcher.write_text(f"#!{sys.executable}\n")
    python = identity("rust", rust_bin=native_binary, test_suite_root=Path(__file__).parents[1])["python"]
    assert Path(python["interpreter"]).resolve() == Path(sys.executable).resolve()
    assert python["interpreter_version"] == sys.version


@pytest.mark.parametrize("selector", ["wasm", "python", "both"])
def test_selected_runner_rejects_bad_selector_and_missing_binary(tmp_path, selector):
    """Invalid selections fail before setup can touch a live instance."""
    runner = Path(__file__).parent / "blackbox" / "run-tests.sh"
    invalid = subprocess.run(
        [str(runner), "--proxy", "--proxy-impl", selector],
        text=True,
        capture_output=True,
        check=False,
    )
    assert invalid.returncode == 2
    assert "unsupported proxy implementation" in invalid.stderr

    missing = subprocess.run(
        [str(runner), "--proxy", "--proxy-impl", "rust", "--rust-bin", str(tmp_path / "gone")],
        text=True,
        capture_output=True,
        check=False,
    )
    assert missing.returncode == 2
    assert "Rust proxy executable" in missing.stderr


def test_selected_runner_rejects_wrong_rust_executable_before_pytest(tmp_path):
    """A wrong program is infrastructure failure, without a fallback run."""
    binary = tmp_path / "wrong-program"
    binary.write_text("#!/bin/sh\nprintf 'unrelated-program 1.0\\n'\n")
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
    pytest_log = tmp_path / "pytest-ran"
    fake_pytest = tmp_path / "pytest"
    fake_pytest.write_text(f"#!/bin/sh\ntouch {pytest_log}\nexit 0\n")
    fake_pytest.chmod(fake_pytest.stat().st_mode | stat.S_IXUSR)
    artifacts = tmp_path / "artifacts"
    env = {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "SAFEYOLO_BLACKBOX_ARTIFACTS_DIR": str(artifacts),
    }

    result = subprocess.run(
        [
            str(Path(__file__).parent / "blackbox" / "run-tests.sh"),
            "--proxy",
            "--proxy-impl",
            "rust",
            "--rust-bin",
            str(binary),
        ],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 2
    assert "unexpected identity" in result.stderr
    assert not pytest_log.exists()
    evidence = json.loads((artifacts / "proxy-rust-runtime.json").read_text())
    assert evidence["backend"] == "rust"
    assert evidence["status"] == "infrastructure_failure"


@pytest.mark.parametrize(
    "pytest_exit,expected",
    [(1, 1), (2, 2), (3, 2), (4, 2), (5, 2)],
    ids=["test-failure", "interrupted", "internal", "usage", "no-collection"],
)
def test_selected_runner_classifies_pytest_exit_codes(tmp_path, pytest_exit, expected, native_binary):
    """Only pytest's ordinary test-failure code remains a test failure."""
    fake_pytest = tmp_path / "pytest"
    fake_pytest.write_text(f"#!/bin/sh\nexit {pytest_exit}\n")
    fake_pytest.chmod(fake_pytest.stat().st_mode | stat.S_IXUSR)
    python = tmp_path / "python3"
    python.write_text(f"#!{sys.executable}\nimport os,sys\n"
                      "if sys.argv[1].endswith('/execution_receipt.py'):\n"
                      f"    os.execv({str(fake_pytest)!r}, [{str(fake_pytest)!r}, *sys.argv[2:]])\n"
                      f"os.execv({sys.executable!r}, [{sys.executable!r}, *sys.argv[1:]])\n")
    python.chmod(0o755)
    env = {
        **os.environ,
        "BASH_ENV": "/dev/null",
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "SAFEYOLO_BLACKBOX_ARTIFACTS_DIR": str(tmp_path / "artifacts"),
    }

    result = subprocess.run(
        [
            str(Path(__file__).parent / "blackbox" / "run-tests.sh"),
            "--proxy",
            "--proxy-impl",
            "rust",
            "--rust-bin",
            str(native_binary),
        ],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == expected


INSTALLED_PYTEST_SLOTS = (
    "PROXY", "FIREWALL", "IDENTITY", "ISOLATION", "ROOT_ISOLATION", "LIFECYCLE",
)


@pytest.fixture
def installed_pytest_runner(tmp_path):
    """Run the installed suite commands and summary with controlled command exits."""
    directory = tmp_path / "pytest-runner"
    (directory / "host").mkdir(parents=True)
    runner = (Path(__file__).parent / "blackbox/run-tests.sh").read_text()
    script = directory / "run-tests.sh"
    script.write_text(
        "#!/bin/bash\nset -euo pipefail\n"
        + r'''
SCRIPT_DIR="$(dirname "$0")"
RUN_PROXY=${FIXTURE_RUN_PROXY:-true}
RUN_ISOLATION=true
LISTENER_RESTART=${FIXTURE_LISTENER_RESTART:-false}
AGENT_NAME=bbtest
INSTALLED_CLI=fixture-package-cli
VERBOSE=
PYTEST_FORWARD_ARGS=()
EXPECTED_PLATFORM=systrap
ARTIFACTS_DIR="$SCRIPT_DIR/reports"
CONFIG_SHARE="$SCRIPT_DIR/controlled-share"
SAFEYOLO_CONFIG_DIR="$SCRIPT_DIR/controlled-instance"

fixture_suite_exit() {
    printf '%s\n' "$1" >> "$SCRIPT_DIR/suites.log"
    local variable="FIXTURE_${1}_EXIT"
    return "${!variable:-0}"
}

run_pytest_phase() {
    case "$1" in
        native) fixture_suite_exit PROXY ;;
        security) fixture_suite_exit FIREWALL ;;
        identity) fixture_suite_exit IDENTITY ;;
        host-lifecycle|listener-restart) fixture_suite_exit LIFECYCLE ;;
        *) return 99 ;;
    esac
}

python3() {
    if [[ "$1" == */harness/containment.py ]]; then
        # This fixture controls process exits, not delivery observations.
        # Unwrap the host observer and retain its actual guest command.
        while [[ "$1" != -- ]]; do shift; done
        shift
        shift
        python3 "$@"
        return
    fi
    if [[ "$1" != */guest_exec.py ]]; then
        command python3 "$@"
        return
    fi
    case "$*" in
        *"--pytest-phase guest-root"*) fixture_suite_exit ROOT_ISOLATION ;;
        *) fixture_suite_exit ISOLATION ;;
    esac
}
'''
        + runner[runner.index("# --- Phase 2: Run tests ---"):]
    )
    script.chmod(0o755)
    return script


@pytest.mark.parametrize("suite_exit,expected", [(0, 0), (1, 1), (2, 2), (3, 2), (4, 2), (5, 2), (127, 2)])
def test_listener_restart_runner_selects_only_delta_and_classifies_failure(
    installed_pytest_runner, suite_exit, expected
):
    env = dict(os.environ, FIXTURE_RUN_PROXY="false", FIXTURE_LISTENER_RESTART="true",
               FIXTURE_LIFECYCLE_EXIT=str(suite_exit))
    result = subprocess.run([str(installed_pytest_runner)], env=env, capture_output=True, text=True)
    assert result.returncode == expected, result.stderr
    assert installed_pytest_runner.with_name("suites.log").read_text().splitlines() == ["LIFECYCLE"]


@pytest.mark.parametrize("slot", INSTALLED_PYTEST_SLOTS)
@pytest.mark.parametrize("suite_exit,expected", [(1, 1), (2, 2), (3, 2), (4, 2), (5, 2), (127, 2)])
def test_installed_runner_classifies_each_suite_exit(installed_pytest_runner, slot, suite_exit, expected):
    env = {**os.environ, **{f"FIXTURE_{name}_EXIT": "0" for name in INSTALLED_PYTEST_SLOTS}}
    env[f"FIXTURE_{slot}_EXIT"] = str(suite_exit)
    result = subprocess.run(
        [str(installed_pytest_runner)], env=env, capture_output=True, text=True, timeout=10, check=False,
    )
    assert result.returncode == expected, result.stdout + result.stderr
    assert installed_pytest_runner.with_name("suites.log").read_text().splitlines() == list(INSTALLED_PYTEST_SLOTS)


@pytest.mark.parametrize("suite_exits,expected", [
    ((0, 0, 0, 0, 0, 0), 0),
    ((3, 0, 0, 0, 0, 1), 2),
    ((1, 0, 0, 0, 0, 3), 2),
], ids=["all-success", "infrastructure-before-assertion", "infrastructure-after-assertion"])
def test_installed_runner_failure_precedence(installed_pytest_runner, suite_exits, expected):
    env = {**os.environ, **{
        f"FIXTURE_{slot}_EXIT": str(code) for slot, code in zip(INSTALLED_PYTEST_SLOTS, suite_exits, strict=True)
    }}
    result = subprocess.run(
        [str(installed_pytest_runner)], env=env, capture_output=True, text=True, timeout=10, check=False,
    )
    assert result.returncode == expected, result.stdout + result.stderr
    assert installed_pytest_runner.with_name("suites.log").read_text().splitlines() == list(INSTALLED_PYTEST_SLOTS)


def test_selected_runner_classifies_readiness_failure_as_infrastructure(tmp_path, native_binary):
    """A legacy pytest plugin's code-1 readiness report is still infrastructure."""
    fake_pytest = tmp_path / "pytest"
    fake_pytest.write_text(
        "#!/bin/sh\n"
        "for arg in \"$@\"; do\n"
        "  case \"$arg\" in --junitxml=*) junit=\"${arg#*=}\";; esac\n"
        "done\n"
        "printf '%s\\n' '<testsuite><testcase><failure>ReadinessError: timed out</failure></testcase></testsuite>' > \"$junit\"\n"
        "exit 1\n"
    )
    fake_pytest.chmod(fake_pytest.stat().st_mode | stat.S_IXUSR)
    artifacts = tmp_path / "artifacts"
    python = tmp_path / "python3"
    python.write_text(f"#!{sys.executable}\nimport os,sys\n"
                      "if sys.argv[1].endswith('/execution_receipt.py'):\n"
                      f"    os.execv({str(fake_pytest)!r}, [{str(fake_pytest)!r}, *sys.argv[2:]])\n"
                      f"os.execv({sys.executable!r}, [{sys.executable!r}, *sys.argv[1:]])\n")
    python.chmod(0o755)
    env = {
        **os.environ,
        "BASH_ENV": "/dev/null",
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "SAFEYOLO_BLACKBOX_ARTIFACTS_DIR": str(artifacts),
    }

    result = subprocess.run(
        [
            str(Path(__file__).parent / "blackbox" / "run-tests.sh"),
            "--proxy",
            "--proxy-impl",
            "rust",
            "--rust-bin",
            str(native_binary),
        ],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 2


@pytest.mark.parametrize("native_policy", [False, True])
def test_selected_rust_runner_requires_native_policy_provenance(tmp_path, monkeypatch, native_policy):
    """Every Rust fixture supplies its policy file and records native ownership."""
    runner = (Path(__file__).parent / "blackbox" / "run-tests.sh").read_text()
    selector = (Path(__file__).parent / "proxy_contracts" / "run.py").read_text()
    assert "SAFEYOLO_RUST_NATIVE_ONLY" not in runner + selector

    binary = tmp_path / "safeyolo-proxy"
    binary.write_text("fixture binary")
    monkeypatch.setenv("SAFEYOLO_RUST_PROXY", str(binary))

    @contextmanager
    def fake_child_process(command, directory, env, *, process_group=False):
        assert command[0] == str(binary)
        yield object()

    monkeypatch.setattr(proxy_harness, "child_process", fake_child_process)
    monkeypatch.setattr(proxy_harness, "wait_ready", lambda *args, **kwargs: None)
    directory = tmp_path / "fixture"
    with proxy_harness.launch_proxy(
        "rust", directory, '[hosts]\n"*" = { egress = "deny" }\n',
        native_policy=native_policy,
    ):
        config = json.loads((directory / "proxy.json").read_text())
        provenance = json.loads((directory / "native-policy-provenance.json").read_text())

    assert config["policy_file"] == str(directory / "policy.toml")
    assert "temporary_policy_socket" not in config
    assert provenance == {
        "backend": "rust",
        "policy_mode": "native",
        "policy_file": config["policy_file"],
        "temporary_policy_socket": None,
        "temporary_policy_adapter": False,
    }


ROOT = Path(__file__).resolve().parents[1]
REQUEST_ID = "req-" + "a" * 32
MARKER = "p3-" + "b" * 32
OTHER_REVISION = "b" * 40
SELECTED_REVISION = "a" * 40


@pytest.mark.parametrize("mode,expected", [
    ("ready", 0), ("xrandr-only", 0), ("assertion-failure", 1), ("startup-failure", 2),
    ("timeout", 2), ("invalid-display", 2), ("missing-xvfb", 2),
    ("missing-probe", 2), ("supplied-display", 0), ("macos", 0), ("other-section", 0),
])
def test_access_host_display_startup_and_owned_cleanup(tmp_path, mode, expected):
    """Exercise the real launcher/trap with a controlled display child, without X11 or a guest."""
    commands = tmp_path / "commands"
    commands.mkdir()
    xvfb = commands / "Xvfb"
    xvfb.write_text(f"#!{sys.executable}\n" + '''
import json, os, pathlib, sys, time
root = pathlib.Path(os.environ['SAFEYOLO_CONFIG_DIR'])
(root / 'fixture-display-pid').write_text(str(os.getpid()))
(root / 'fixture-display-args.json').write_text(json.dumps(sys.argv[1:]))
mode = os.environ['FIXTURE_DISPLAY_MODE']
if mode == 'startup-failure':
    print('controlled startup failure', flush=True)
    raise SystemExit(7)
if mode != 'timeout':
    os.write(3, b'invalid\\n' if mode == 'invalid-display' else b'211\\n')
time.sleep(60)
''')
    xvfb.chmod(0o755)
    for name, body in (("uname", "Darwin" if mode == "macos" else "Linux"),
                       ("xdpyinfo", "unused"), ("xrandr", "unused")):
        program = commands / name
        program.write_text(f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(body)}\n")
        program.chmod(0o755)
    root = tmp_path / "instance"
    root.mkdir()
    runner = (ROOT / "tests/blackbox/run-tests.sh").read_text()
    cleanup = runner[runner.index("cleanup() {"):runner.index("# --- Access host display ---")]
    display = runner[runner.index("# --- Access host display ---"):runner.index("# --- Clean stale state")]
    script = tmp_path / "display-probe.sh"
    script.write_text(
        "#!/bin/bash\nset -euo pipefail\n"
        f"SCRIPT_DIR={shlex.quote(str(ROOT / 'tests/blackbox'))}\n"
        "STARTED_VM=false\nSTARTED_INGRESS_PEER=false\nSTARTED_PROXY=false\n"
        "STARTED_PARENT=false\nSTARTED_SINKHOLE=false\nLIFECYCLE=false\n"
        "PARENT_PID=\nSINKHOLE_PID=\nHOST_LISTENER_PID=\nACCESS_XVFB_PID=\nPROXY_IMPL=rust\n"
        f"ACCESS={'false' if mode == 'other-section' else 'true'}\n"
        + '''command() {
    if [ "$1" = -v ]; then
        case "$FIXTURE_DISPLAY_MODE:$2" in
            missing-xvfb:Xvfb|missing-probe:xdpyinfo|missing-probe:xrandr|xrandr-only:xdpyinfo) return 1 ;;
        esac
    fi
    builtin command "$@"
}
'''
        + cleanup + display
        + 'printf "%s\\n" "${DISPLAY:-}" > "$SAFEYOLO_CONFIG_DIR/fixture-selected-display"\n'
        + f"exit {1 if mode == 'assertion-failure' else 0}\n"
    )
    env = dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}",
               SAFEYOLO_CONFIG_DIR=str(root), SAFEYOLO_COORD_DATA_DIR=str(root / "coord"),
               FIXTURE_DISPLAY_MODE=mode, DISPLAY=":777" if mode == "supplied-display" else "")
    foreign = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        result = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, timeout=15)
        assert result.returncode == expected, (result.stdout, result.stderr)
        assert "Cleanup complete" in result.stdout
        assert foreign.poll() is None, "owned cleanup stopped an unrelated process"
        pid_file = root / "fixture-display-pid"
        if pid_file.exists():
            with pytest.raises(ProcessLookupError):
                os.kill(int(pid_file.read_text()), 0)
            assert json.loads((root / "fixture-display-args.json").read_text()) == [
                "-displayfd", "3", "-screen", "0", "1280x800x24", "-nolisten", "tcp",
            ]
        if mode in {"ready", "xrandr-only", "assertion-failure", "supplied-display", "macos", "other-section"}:
            selected = (root / "fixture-selected-display").read_text().strip()
            owned = mode in {"ready", "xrandr-only", "assertion-failure"}
            assert selected == (":211" if owned else ":777" if mode == "supplied-display" else "")
            assert pid_file.exists() == owned
        else:
            assert not (root / "fixture-selected-display").exists(), "failed setup reached the test body"
            assert "host display" in result.stderr or "host Xvfb" in result.stderr
            if mode == "startup-failure":
                assert "controlled startup failure" in (root / "desktop-display.log").read_text()
    finally:
        foreign.terminate()
        foreign.wait(timeout=5)


@pytest.mark.parametrize("platform,operator_journey", [("systrap", False), ("systrap", True),
                                                        ("vz", False), ("vz", True)])
def test_access_launcher_targets_match_selected_guest_requests(tmp_path, monkeypatch, platform, operator_journey):
    """Read the launcher's final native policy and capture its matching guest calls."""
    binary = os.environ.get('SAFEYOLO_TEST_NATIVE_CLI')
    if not binary:
        pytest.skip('requires built native CLI (SAFEYOLO_TEST_NATIVE_CLI)')
    tools = tmp_path / 'tools'
    tools.mkdir()
    (tools / 'safeyolo').symlink_to(binary)
    source = tmp_path / "source-instance"
    instance = tmp_path / "test-instance"
    environment = os.environ.copy()
    environment.update(
        SAFEYOLO_CONFIG_DIR=str(source),
        SAFEYOLO_TEST_CONFIG_DIR=str(instance),
        SAFEYOLO_NATIVE_CLI=str(binary),
        PATH=f"{tools}:{Path(sys.executable).parent}:{environment['PATH']}",
        PYTHONPATH=f"{ROOT / 'tests/reference'}:{ROOT}",
    )
    command = [
        str(ROOT / "tests/blackbox/run-tests.sh"),
        "--expect-platform",
        platform,
        "--proxy-impl",
        "rust",
        "--access-config-only",
    ]
    if operator_journey:
        command.append("--operator-journey")
    prepared = subprocess.run(command, env=environment, cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert prepared.returncode == 0, prepared.stdout[-1000:] + prepared.stderr[-1000:]
    assert "no proxy or guest started" in prepared.stdout
    config = tomllib.loads((instance / "config.toml").read_text())
    assert config.get("desktop", {}).get("present_host_port", 0) == (
        46375 if platform == "vz" and operator_journey else 0
    )
    targets = tomllib.loads((instance / "policy.toml").read_text())["controls"]["test_context"]["target_hosts"]
    policy = tomllib.loads((instance / "policy.toml").read_text())
    assert policy["hosts"][guest.BASIC_HOST]["service"] == "p3_basic"
    assert policy["hosts"][guest.CONTRACT_HOST]["service"] == "p3_contract"
    assert policy["hosts"]["failing.test"]["egress"] == "allow"

    calls: list[tuple[str, str, bool]] = []

    def exchange(method, target, *, headers=None, **_kwargs):
        calls.append((method, urlsplit(target).hostname, bool(headers and "X-SafeYolo-Test-Context" in headers)))
        status = 428 if method == "POST" else 200
        return status, {"x-safeyolo-request-id": REQUEST_ID}, b'{"received":true}'

    declared = None
    flow_searches = 0

    def api(method, path, *, payload=None):
        nonlocal declared, flow_searches
        if method == "POST" and path == "/api/test-context/current":
            declared = {"run": "installed-p3", "agent": "bbtest", "test": MARKER}
            return 200, {}, {"context": declared}
        if method == "GET" and path == "/api/test-context/current":
            return 200, {}, {"context": declared}
        if method == "GET" and path.startswith("/trace?"):
            return 200, {}, {"agent_id": "bbtest"}
        if method == "POST" and path == "/api/flows/search":
            flow_searches += 1
            if flow_searches == 1:
                return 200, {}, {"flows": []}
            return 200, {}, {"flows": [{"id": "owned-flow", "request_id": REQUEST_ID,
                                       "agent_id": "bbtest", "evidence_owner": "bbtest"}]}
        if method == "GET" and path == "/api/flows/owned-flow":
            return 200, {}, {"request_id": REQUEST_ID}
        if method == "DELETE" and path == "/api/test-context/current":
            declared = None
            return 200, {}, {"status": "cleared"}
        raise AssertionError((method, path, payload))

    monkeypatch.setattr(guest, "service_token", lambda _service: "sgw_fixture")
    monkeypatch.setattr(guest, "exchange", exchange)
    monkeypatch.setattr(guest, "api", api)
    monkeypatch.setattr(guest.time, "sleep", lambda _: None)
    guest.basic_read(MARKER)
    guest.contract_prompt()
    guest.context_and_evidence("bbtest", MARKER)
    assert flow_searches == 2

    assert calls == [
        ("GET", guest.BASIC_HOST, False),
        ("POST", guest.CONTRACT_HOST, False),
        ("GET", guest.BASIC_HOST, True),
    ]
    assert targets == ["failing.test"], (
        "access needs an owned activation target without mandatory context on ordinary hosts"
    )
    assert all(host not in targets or has_context for _, host, has_context in calls)
    assert guest.BASIC_HOST not in targets, "the explicit header must exercise a non-target host"

    # The operator's execution-970 configuration would block both ordinary calls.
    old_targets = ["httpbin.org", "failing.test", "legitimate-api.com", "httpbin.org"]
    assert [host for _, host, has_context in calls if host in old_targets and not has_context] == [
        guest.BASIC_HOST,
        guest.CONTRACT_HOST,
    ]


def test_installed_setup_command_failure_is_infrastructure(tmp_path):
    cli = tmp_path / "safeyolo"
    cli.write_text("#!/bin/sh\nif [ \"$1\" = --version ]; then\n"
                   "echo 'safeyolo 0.1.0 commit=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa profile=debug'\n"
                   "exit 0\nfi\necho 'deliberate init failure' >&2\nexit 1\n")
    cli.chmod(0o755)
    environment = {**os.environ,
                   "PATH": f"{tmp_path}:{Path(sys.executable).parent}:{os.environ['PATH']}",
                   "SAFEYOLO_NATIVE_CLI": str(cli),
                   "SAFEYOLO_CONFIG_DIR": str(tmp_path / "prepared"),
                   "SAFEYOLO_TEST_CONFIG_DIR": str(tmp_path / "section")}
    result = subprocess.run(
        [str(ROOT / "tests/blackbox/run-tests.sh"), "--expect-platform", "systrap",
         "--access-config-only"],
        env=environment, capture_output=True, text=True, check=False, timeout=20,
    )
    assert "deliberate init failure" in result.stderr
    assert result.returncode == 2
    assert "Starting sinkhole" not in result.stdout


def test_held_guest_keeps_preamble_and_observation(monkeypatch):
    observation = {
        "phase": "drain",
        "agent": "bbtest",
        "forwarder": {"pid": 42},
        "result": {"http": "completed", "connect_closed": True},
    }
    script = (
        "print('shell preamble'); "
        "print('P4_READY=drain', flush=True); "
        f"print('P4_OBSERVATION=' + {json.dumps(json.dumps(observation))}, flush=True)"
    )
    monkeypatch.setattr(lifecycle, "guest_command", lambda *_args: [sys.executable, "-u", "-c", script])

    process, first = lifecycle.held_guest("unused", "bbtest", "drain", "p4-" + "a" * 32)
    assert lifecycle.finish_guest(process, first, "drain", "bbtest") == observation["result"]


def test_held_guest_reports_exit_before_ready(monkeypatch):
    monkeypatch.setattr(
        lifecycle,
        "guest_command",
        lambda *_args: [sys.executable, "-u", "-c", "print('shell preamble', flush=True); raise SystemExit(4)"],
    )

    with pytest.raises(AssertionError, match="exited before its admitted-work boundary"):
        lifecycle.held_guest("unused", "bbtest", "drain", "p4-" + "a" * 32)


@pytest.mark.parametrize("client", [guest_workloads, guest_lifecycle], ids=["workloads", "lifecycle"])
@pytest.mark.parametrize("chunked", [False, True], ids=["close-delimited", "chunked"])
def test_guest_sse_decodes_http_before_reporting_admitted_event(monkeypatch, client, chunked):
    marker = "p2-" + "a" * 32
    first, last = (f"data: {position}:{marker}\n\n".encode() for position in ("first", "last"))
    admitted = threading.Event()
    errors = []

    def report(*_args, **_kwargs):
        admitted.set()

    def serve(listener):
        try:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(3)
                _, headers = read_head(connection)
                assert headers["host"] == ["failing.test"]
                framing = b"Transfer-Encoding: chunked\r\n" if chunked else b""
                connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                                   + framing + b"Connection: close\r\n\r\n")

                def send_event(payload):
                    for part in (payload[:7], payload[7:-1], payload[-1:]):
                        connection.sendall(f"{len(part):x}\r\n".encode() + part + b"\r\n" if chunked else part)

                send_event(first)
                assert admitted.wait(3), "guest did not admit the first event before origin release"
                send_event(last)
                if chunked:
                    connection.sendall(b"0\r\n\r\n")
        except (OSError, AssertionError) as exc:
            errors.append(exc)

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(3)
        monkeypatch.setattr(client, "PROXY", listener.getsockname())
        monkeypatch.setattr(client, "print", report, raising=False)
        server = threading.Thread(target=serve, args=(listener,))
        server.start()
        try:
            result = client.sse(marker, "bbtest") if client is guest_workloads else client.sse(marker)
            assert result == {"first": first.decode(), "last": last.decode()}
        finally:
            admitted.set()
            server.join(timeout=5)
        assert not server.is_alive()
        assert errors == []


@pytest.mark.parametrize("body,message", [(b"data: truncated", "ended before"), (b"x" * 8192, "exceeded")],
                         ids=["incomplete", "oversized"])
def test_guest_sse_rejects_incomplete_or_oversized_events(body, message):
    reader, writer = socket.socketpair()
    errors = []

    def send():
        try:
            writer.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + body)
            writer.shutdown(socket.SHUT_WR)
        except OSError as exc:
            errors.append(exc)

    with reader, writer:
        reader.settimeout(3)
        writer.settimeout(3)
        writer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024)
        # macOS's socketpair buffer cannot hold this whole response before a read.
        # A small buffer also exercises producer backpressure on Linux.
        sender = threading.Thread(target=send, name="SSE fixture sender")
        sender.start()
        try:
            with http.client.HTTPResponse(reader) as response:
                response.begin()
                with pytest.raises(AssertionError, match=message):
                    guest_workloads._event(response)
        finally:
            reader.close()
            sender.join(timeout=5)
            assert not sender.is_alive(), "SSE fixture sender did not stop after socket cleanup"
        assert errors == []


def test_retained_python_timeout_reports_blocked_sse_and_cleans_sockets(tmp_path):
    """The retained job's signal timeout reports the blocked read and runs finally."""
    cleanup = tmp_path / "cleanup.json"
    control = tmp_path / "test_blocked_sse.py"
    control.write_text(f'''import http.client
import json
import socket
from pathlib import Path
from tests.blackbox.isolation.installed_workloads import _event

def test_blocked_sse_input():
    reader, writer = socket.socketpair()
    response = http.client.HTTPResponse(reader)
    try:
        writer.sendall(b"HTTP/1.1 200 OK\\r\\nConnection: close\\r\\n\\r\\ndata: unfinished")
        response.begin()
        _event(response)
    finally:
        response.close()
        reader.close()
        writer.close()
        Path({str(cleanup)!r}).write_text(json.dumps([reader.fileno(), writer.fileno()]))
''')
    environment = {**os.environ, "PYTHONPATH": str(ROOT)}
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "--noconftest", "-v", "--tb=short",
         "--timeout=1", "--timeout-method=signal", str(control)],
        cwd=ROOT, env=environment, capture_output=True, text=True, timeout=10, check=False,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 1, output
    assert "Timeout (>1.0s)" in output, output
    assert "test_blocked_sse_input" in output and "installed_workloads.py" in output, output
    assert json.loads(cleanup.read_text()) == [-1, -1]


@pytest.mark.parametrize("artifact_install", [False, True], ids=["source", "package"])
def test_selected_installed_identity_requires_native_source_binary_and_instance(tmp_path, artifact_install):
    checkout = tmp_path / 'checkout'
    checkout.mkdir()
    subprocess.run(['git', 'init', '-q', str(checkout)], check=True)
    subprocess.run(['git', '-C', str(checkout), '-c', 'user.name=Fixture', '-c', 'user.email=fixture@test',
                    '-c', 'core.hooksPath=/dev/null', 'commit', '--allow-empty', '-qm', 'fixture'], check=True)
    revision = subprocess.check_output(['git', '-C', str(checkout), 'rev-parse', 'HEAD'], text=True).strip()
    package = tmp_path / 'package'
    (package / 'bin').mkdir(parents=True)
    packaged = package / 'bin/safeyolo-proxy'
    packaged.write_bytes(b'selected native bytes')
    cli = package / 'bin/safeyolo'
    root = tmp_path / 'instance'
    status = {'proxy_state': 'running', 'root': str(root)}
    diagnostic = {'root': str(root), 'checks': [
        {'name': 'Proxy process', 'status': 'pass'},
        {'name': 'Admin API and runtime identity', 'status': 'pass'},
    ], 'counts': {'pass': 2, 'warn': 0, 'fail': 0, 'skip': 0, 'unknown': 0},
        'exit_code': 0, 'verdict': 'pass'}

    def write_cli():
        cli.write_text(f'''#!{sys.executable}
import json, sys
assert sys.argv[1:4] == ['--instance-dir', {str(root)!r}, '--json'], sys.argv
print(json.dumps({{'status': {status!r}, 'doctor': {diagnostic!r}}}[sys.argv[4]]))
''')

    write_cli()
    cli.chmod(0o755)
    runtime = {'status': 'attached_ready', 'instance': {'config_dir': str(root)},
               'cli': {'path': str(cli), 'package_root': str(package), 'source_revision': revision, 'profile': 'debug'},
               'candidate': {'path': str(packaged), 'sha256': hashlib.sha256(packaged.read_bytes()).hexdigest()},
               'runtime': {'status': 'ready', 'actual_executable': str(packaged),
                           'authenticated_runtime_identity': {'status': 'authenticated'}}, 'native': {}}
    selected_checkout = None if artifact_install else checkout
    selected = installed_identity(runtime, selected_checkout, expected_revision=revision)
    assert selected['build_identity']['source_revision'] == revision
    assert selected['cli_status'] == status
    assert selected['cli_diagnostics'] == diagnostic
    with pytest.raises(AssertionError, match='CLI source differs'):
        installed_identity(runtime, selected_checkout, expected_revision=OTHER_REVISION)
    packaged.write_bytes(b'substituted')
    with pytest.raises(AssertionError):
        installed_identity(runtime, selected_checkout, expected_revision=revision)
    packaged.write_bytes(b'selected native bytes')
    for observation in (status, diagnostic):
        observation['root'] = str(tmp_path / 'other')
        write_cli()
        with pytest.raises(AssertionError, match='selected running instance'):
            installed_identity(runtime, selected_checkout, expected_revision=revision)
        observation['root'] = str(root)
    status['proxy_state'] = 'unavailable'
    write_cli()
    with pytest.raises(AssertionError, match='running proxy'):
        installed_identity(runtime, selected_checkout, expected_revision=revision)
    status['proxy_state'] = 'running'
    for check in diagnostic['checks']:
        check['status'] = 'warn'
        write_cli()
        with pytest.raises(AssertionError, match='authenticated runtime'):
            installed_identity(runtime, selected_checkout, expected_revision=revision)
        check['status'] = 'pass'


def test_install_commit_option_needs_an_installed_selection(tmp_path):
    result = subprocess.run(
        [str(ROOT / "tests/blackbox/run-tests.sh"), "--install-commit", SELECTED_REVISION],
        cwd=ROOT,
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": str(tmp_path),
            "SAFEYOLO_TEST_CONFIG_DIR": str(tmp_path / "test-instance"),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "requires an installed ingress, workloads, access, or lifecycle selection" in result.stderr
    assert not (tmp_path / "test-instance").exists()


@pytest.mark.parametrize("selection", ["default", "matching", "mismatched", "missing_checkout"])
@pytest.mark.parametrize("section", ["workloads", "ingress"])
def test_direct_installed_selection_resolves_current_source_before_setup(tmp_path, selection, section):
    checkout = tmp_path / "source"
    checkout.mkdir()
    subprocess.run(["git", "init", "-q", str(checkout)], check=True)
    (checkout / "source.txt").write_text("selected source\n")
    subprocess.run(["git", "-C", str(checkout), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(checkout), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
         "commit", "-qm", "Selected source"], check=True,
    )
    revision = subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip()
    instance = tmp_path / "test-instance"
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "SAFEYOLO_TEST_CONFIG_DIR": str(instance)}
    if selection != "missing_checkout":
        env["SAFEYOLO_BLACKBOX_INSTALL_CHECKOUT"] = str(checkout)
    options = ["--expect-platform", "systrap", "--" + section]
    if selection != "default":
        options += ["--install-commit", OTHER_REVISION if selection == "mismatched" else revision]
    result = subprocess.run(
        [str(ROOT / "tests/blackbox/run-tests.sh"), *options], env=env,
        capture_output=True, text=True, check=False, timeout=30,
    )
    assert result.returncode == 2
    if selection in {"default", "matching"}:
        assert f"Installed source: {revision}" in result.stdout
        assert "installed safeyolo CLI is required" in result.stderr
    elif selection == "mismatched":
        assert "install checkout or prepared package must contain the exact full selected commit" in result.stderr
        assert "Installed source:" not in result.stdout
    else:
        assert "installed sections need SAFEYOLO_BLACKBOX_INSTALL_CHECKOUT" in result.stderr
    assert not instance.exists()


@pytest.fixture
def installed_section_commands(tmp_path, monkeypatch):
    """Owned subprocesses exercise preparation reuse and section cleanup."""
    repository = tmp_path / "repository"
    scripts = repository / "tests/blackbox"
    scripts.mkdir(parents=True)
    prepare = scripts / "run-lane.sh"
    stop_script = f"#!{sys.executable}\n" + "\n".join([
        "import os, pathlib, sys",
        "root = pathlib.Path(os.environ['SAFEYOLO_CONFIG_DIR'])",
        "if os.environ.get('FAIL_CLEANUP') and root.name == 'isolation': sys.exit(7)",
        "for marker in root.glob('agents/*/container.pid'): marker.unlink()",
        "for marker in root.glob('data/proxy*.json'): marker.unlink()",
        "",
    ])
    prepare.write_text(
        f"#!{sys.executable}\n"
        "import os, pathlib, sys\n"
        "root = pathlib.Path(os.environ['SAFEYOLO_CONFIG_DIR'])\n"
        "if sys.argv[-1] == '--prepare-kvm-only':\n"
        "    assert sys.argv[1] == 'kvm' and (root / 'prepared-once').is_file()\n"
        "    with (root / 'kvm-preparations').open('a') as stream: stream.write('prepared\\n')\n"
        "    if os.environ.get('FAIL_KVM_RESTORATION') and (root / 'kvm-lost').exists(): sys.exit(9)\n"
        "    (root / 'kvm-access').touch()\n"
        "    sys.exit(0)\n"
        "root.mkdir(parents=True)\n"
        "(root / 'prepared-once').write_text('one installation')\n"
        "if sys.argv[1] == 'kvm': (root / 'kvm-access').touch()\n"
        "assert sys.argv[-1] == '--prepare-only'\n"
        "if os.environ.get('FAIL_PREPARATION'): sys.exit(9)\n"
        "(root / 'share').mkdir()\n"
        "(root / 'share/kernel').write_bytes(b'compatible immutable boot input')\n"
        "binary_dir = root / 'bin'\n"
        "binary_dir.mkdir(parents=True)\n"
        f"(binary_dir / 'safeyolo').write_text({stop_script!r})\n"
        "(binary_dir / 'safeyolo').chmod(0o755)\n"
    )
    section = scripts / "run-tests.sh"
    section.write_text(
        f"#!{sys.executable}\n"
        "import json, os, pathlib, sys, uuid\n"
        "root = pathlib.Path(os.environ['SAFEYOLO_TEST_CONFIG_DIR'])\n"
        "source = pathlib.Path(os.environ['SAFEYOLO_CONFIG_DIR'])\n"
        "assert '--proxy-impl' in sys.argv and 'rust' in sys.argv\n"
        "assert os.environ['SAFEYOLO_COORD_DATA_DIR'] == str(root / 'data/coord')\n"
        "assert os.environ['SAFEYOLO_BLACKBOX_ARTIFACTS_DIR'].endswith('/' + root.name)\n"
        "assert not root.exists(), 'a section received another section writable state'\n"
        "root.mkdir(parents=True)\n"
        "(root / 'share').symlink_to(source / 'share')\n"
        "(root / 'config.toml').write_text('owned section configuration')\n"
        "(root / 'agents/bbtest').mkdir(parents=True)\n"
        "(root / 'agents/bbtest/container.pid').write_text(str(os.getpid()))\n"
        "(root / 'data').mkdir()\n"
        "(root / 'data/proxy-process.json').write_text(json.dumps({'pid': os.getpid()}))\n"
        "for name in ('token', 'certificate', 'capture', 'approval', 'overlay'):\n"
        "    (root / name).write_text(uuid.uuid4().hex)\n"
        "(root / 'selection.json').write_text(json.dumps(sys.argv[1:]))\n"
        "(root / 'guest-test-inputs').write_text(os.environ.get('SAFEYOLO_GUEST_TEST_INPUTS', ''))\n"
        "(root / 'nats-instance').write_text(os.environ['SAFEYOLO_NATS_TEST_INSTANCE'])\n"
        "if sys.argv[sys.argv.index('--expect-platform')+1] == 'kvm':\n"
        "    actual = 'kvm' if (source / 'kvm-access').is_file() else 'systrap'\n"
        "    if root.name == 'ingress' and os.environ.get('KVM_BACKEND_MISMATCH'): actual = 'systrap'\n"
        "    artifacts = pathlib.Path(os.environ['SAFEYOLO_BLACKBOX_ARTIFACTS_DIR'])\n"
        "    (artifacts / 'platform.json').write_text(json.dumps({'platform': actual}))\n"
        "    (source / 'kvm-access').unlink(missing_ok=True)\n"
        "    (source / 'kvm-lost').touch()\n"
        "    if actual != 'kvm': sys.exit(2)\n"
        "if root.name == 'isolation': sys.exit(int(os.environ.get('FAIL_SECTION', '0')))\n"
    )
    # The fixture emits named execution reports as the real driver now does.
    # Keep real test identities available to the stdlib-only receipt reader.
    for name in ("execution_receipt.py", "selections.py"):
        shutil.copy2(ROOT / "tests/blackbox" / name, scripts / name)
    receipt_script = """
from execution_receipt import phase_functions
from selections import AUTHORITY_CONTROLS, SECTION_DRIVERS, PYTEST_PHASES, PROCEDURES
artifacts = pathlib.Path(os.environ['SAFEYOLO_BLACKBOX_ARTIFACTS_DIR'])
context = {'platform':sys.argv[sys.argv.index('--expect-platform')+1], 'agent':'bbtest', 'pid':123, 'start_token':'birth'}
(artifacts / 'platform.json').write_text(json.dumps(context))
phases = ('listener-restart',) if '--listener-restart' in sys.argv else SECTION_DRIVERS[root.name]
for phase in phases:
    report = {'run_id': os.environ['SAFEYOLO_BLACKBOX_RUN_ID'], 'guest':context}
    if phase in PYTEST_PHASES:
        nodes = phase_functions(phase, pathlib.Path(TRUSTED_ROOT))
        report.update(phase=phase, lane=sys.argv[sys.argv.index('--expect-platform')+1],
                      identity=PYTEST_PHASES[phase][0], uid=0 if phase == 'guest-root' else 1000,
                      finished=True, exit=0, collected=nodes, selected=nodes,
                      tests={node: dict.fromkeys(('setup','call','teardown'),'passed') for node in nodes})
        name = 'pytest-' + phase + '.json'
        if phase in {'guest-agent', 'guest-root'}:
            observer = {'status':'passed', 'phase':phase, 'guest':context, 'run_id':report['run_id']}
            (root / 'data' / ('containment-' + phase + '.json')).write_text(json.dumps(observer))
    else:
        required = next((names for section, names in AUTHORITY_CONTROLS.values() if section == phase), ())
        report.update(section=phase, finished=True, checkpoints=list(PROCEDURES[phase][1]),
                      observations={name: {'controlled_driver': name} for name in required})
        name = 'procedure.json'
    (artifacts / name).write_text(json.dumps(report))
""".replace("TRUSTED_ROOT", repr(str(ROOT)))
    body = section.read_text()
    body = body.replace("if root.name == 'isolation': sys.exit", receipt_script + "\nif root.name == 'isolation': sys.exit")
    section.write_text(body)
    prepare.chmod(0o755)
    section.chmod(0o755)
    monkeypatch.setattr(installed_sections, "REPOSITORY", repository)
    return repository


@pytest.mark.parametrize("failure", [None, "restoration", "backend", "cleanup"])
def test_installed_kvm_sections_restore_access_without_reinstalling(
    tmp_path, monkeypatch, installed_section_commands, failure
):
    if failure:
        monkeypatch.setenv({"restoration": "FAIL_KVM_RESTORATION", "backend": "KVM_BACKEND_MISMATCH",
                            "cleanup": "FAIL_CLEANUP"}[failure], "1")
    directory, artifacts = tmp_path / "installed", tmp_path / "artifacts"
    assert installed_sections.run_sections(
        "kvm", ("isolation", "ingress", "workloads"), installed_section_commands, "a" * 40, directory, artifacts
    ) == (2 if failure else 0)
    source = directory / "prepared"
    assert (source / "prepared-once").read_text() == "one installation"
    assert (source / "kvm-preparations").read_text().splitlines() == ["prepared"] * (1 if failure == "cleanup" else 3)
    report = json.loads((artifacts / "installed-sections.json").read_text())
    rows = report["sections"]
    assert [row["section"] for row in rows] == (["isolation"] if failure == "cleanup" else ["isolation", "ingress", "workloads"])
    assert rows[0]["result"] == ("cleanup_failure" if failure == "cleanup" else "passed")
    if failure == "restoration":
        assert [row["result"] for row in rows[1:]] == ["preparation_failure"] * 2
        assert all("exit status 9" in row["error"] for row in rows[1:])
        assert not (directory / "ingress").exists() and not (directory / "workloads").exists()
    elif failure == "backend":
        assert rows[1]["result"] == "preparation_failure" and rows[2]["result"] == "passed"
        assert json.loads((artifacts / "ingress/platform.json").read_text())["platform"] == "systrap"
    elif failure is None:
        assert all(row["result"] == "passed" and row["cleanup"] == "stopped" for row in rows)
        roots = [directory / row["section"] for row in rows]
        assert len({(root / "token").read_text() for root in roots}) == 3
        assert len({(root / "nats-instance").read_text() for root in roots}) == 3
        assert len({(root / "share/kernel").stat().st_ino for root in roots}) == 1


@pytest.mark.parametrize("failure,expected", [(0, 0), (1, 1), (2, 2)])
@pytest.mark.parametrize("offline", [False, True])
def test_installed_sections_reuse_preparation_and_separate_live_state(
    tmp_path, monkeypatch, installed_section_commands, failure, expected, offline
):
    monkeypatch.setenv("FAIL_SECTION", str(failure))
    inputs = "/workspace/offline inputs $literal" if offline else ""
    monkeypatch.setenv("SAFEYOLO_GUEST_TEST_INPUTS", inputs)
    directory, artifacts = tmp_path / "installed", tmp_path / "artifacts"
    result = installed_sections.run_sections(
        "systrap", ("isolation", "access"), installed_section_commands, "a" * 40, directory, artifacts
    )
    assert result == expected
    report = json.loads((artifacts / "installed-sections.json").read_text())
    assert report["preparation"]["exit"] == 0
    assert [row["section"] for row in report["sections"]] == ["isolation", "access"]
    assert report["selected_sections"] == ["isolation", "access"]
    assert report["controls"]["BB-23"]["execution_complete"] is True
    assert report["controls"]["BB-23"]["execution"]["phases"][0]["observations"]["desktop-sharing"]
    assert report["controls"]["BB-26"]["selected"] is False
    assert report["controls"]["BB-26"]["execution_complete"] is False
    assert all(row["cleanup"] == "stopped" for row in report["sections"])
    assert report["sections"][0]["result"] == {
        0: "passed", 1: "assertion_failure", 2: "preparation_failure"
    }[failure]
    first, second = directory / "isolation", directory / "access"
    assert (first / "guest-test-inputs").read_text() == inputs
    assert (second / "guest-test-inputs").read_text() == inputs
    assert (first / "share/kernel").stat().st_ino == (second / "share/kernel").stat().st_ino
    for name in ("token", "certificate", "capture", "approval", "overlay", "nats-instance"):
        assert (first / name).read_text() != (second / name).read_text()
    assert not list(directory.glob("*/agents/*/container.pid"))
    assert not list(directory.glob("*/data/proxy-process.json"))
    selected = json.loads((second / "selection.json").read_text())
    assert "--access" in selected and selected[-2:] == ["--install-commit", "a" * 40]
    assert "--operator-journey" not in selected


def test_installed_sections_reuse_an_artifact_install_without_reinstalling_or_selecting_source(
    tmp_path, monkeypatch, installed_section_commands
):
    source = tmp_path / "installed-package"
    env = {**os.environ, "SAFEYOLO_CONFIG_DIR": str(source)}
    subprocess.run([str(installed_section_commands / "tests/blackbox/run-lane.sh"),
                    "systrap", "--prepare-only"], env=env, check=True)
    monkeypatch.setenv("SAFEYOLO_BLACKBOX_INSTALL_CHECKOUT", "/missing/unrelated-source")
    directory, artifacts = tmp_path / "sections", tmp_path / "reports"
    assert installed_sections.run_sections(
        "systrap", ("isolation", "lifecycle"), installed_section_commands, "a" * 40,
        directory, artifacts, prepared_config=source,
    ) == 0
    report = json.loads((artifacts / "installed-sections.json").read_text())
    assert report["preparation"]["reused_installation"] is True
    assert report["preparation"]["config_dir"] == str(source)
    assert not (directory / "prepared").exists()
    for row in report["sections"]:
        assert row["result"] == "passed" and row["cleanup"] == "stopped"
        root = Path(row["config_dir"])
        assert (root / "share").resolve() == source / "share"
        assert row["prepared_config_dir"] == str(source)


@pytest.mark.parametrize("lane,configured_parent,failure", [
    ("systrap", False, None), ("systrap", True, None),
    ("kvm", False, None), ("vz", False, None),
    ("systrap", True, "assertion"), ("systrap", True, "cleanup"),
])
@pytest.mark.parametrize("explicit_ports", [False, True])
def test_installed_boundary_paths_fit_delegated_sockets_and_keep_owned_cleanup(
    tmp_path, monkeypatch, installed_section_commands, lane, configured_parent, failure, explicit_ports
):
    from tests.blackbox import execution_receipt as receipts
    from tests.blackbox.selections import BOUNDARY_SECTIONS, PROCEDURES, SECTIONS

    # Keep fixture state on disk. An alias must not hide the canonical length.
    parent = Path("/var/tmp").resolve()
    monkeypatch.setattr(Path, "home", lambda: parent)
    alias = tmp_path / "state-parent"
    alias.symlink_to(parent, target_is_directory=True)
    if configured_parent:
        monkeypatch.setenv("SAFEYOLO_BLACKBOX_STATE_PARENT", str(alias))
    else:
        monkeypatch.delenv("SAFEYOLO_BLACKBOX_STATE_PARENT", raising=False)
    sections = tuple(section for section in BOUNDARY_SECTIONS if section in SECTIONS[lane])
    artifacts = tmp_path / "reports"
    ports = {"admin-port": 46374, "upstream-port": 46372, "nats-client-port": 46375, "nats-monitor-port": 46378}
    monkeypatch.setattr(sys, "argv", ["run-installed", lane, "--artifacts", str(artifacts),
                                     *[item for section in sections for item in ("--section", section)],
                                     *[item for name, port in ports.items() for item in ("--boundary-" + name, str(port))
                                       if explicit_ports]])
    monkeypatch.setattr(installed_sections.subprocess, "check_output",
                        lambda args, **kwargs: "a" * 40 if "rev-parse" in args else "")
    run_command, cleanup = subprocess.run, installed_sections.cleanup_instance
    roots, cleaned, directories = [], [], []
    make_directory = tempfile.mkdtemp

    def state_directory(**kwargs):
        directory = Path(make_directory(**kwargs))
        directories.append(directory.resolve())
        assert kwargs["dir"] == (alias if configured_parent else parent)
        return str(directory)

    def run_boundary(arguments, **kwargs):
        if not arguments[1].endswith("installed_boundaries.py"):
            return run_command(arguments, **kwargs)
        selected = dict(zip(arguments[2::2], arguments[3::2], strict=True))
        root, output = Path(selected["--instance-dir"]), Path(selected["--output"])
        section, env = selected["--section"], kwargs["env"]
        roots.append(root)
        assert root.parent == directories[0] and not root.exists()
        assert root == root.resolve() and root.parent.parent == parent
        assert output == artifacts / section
        assert env["SAFEYOLO_TEST_CONFIG_DIR"] == str(root)
        assert env["SAFEYOLO_COORD_DATA_DIR"] == str(root / "data/coord")
        assert selected["--prepared-config"] == str(root.parent / "prepared")
        assert selected["--revision"] == "a" * 40 and selected["--lane"] == lane
        for name, port in ports.items():
            if explicit_ports:
                assert selected["--" + name] == str(port)
            else:
                assert "--" + name not in selected
        # This is the full Linux delegated-job suffix from jobs.rs/network.rs.
        suffix = Path("data/job-XXXXXX/agents") / ("job-" + "a" * 32) / "proxy/proxy.sock"
        assert len(bytes(Path("/home/agent/sy-systrap-19p__oi_/job-network") / suffix)) == 120
        normal_socket = Path("/home/agent") / root.parent.name / root.name / suffix
        assert len(bytes(normal_socket)) < 108
        # Darwin jobs use their separately selected TMPDIR. VZ instance sockets
        # still use this root and must fit Darwin's 104-byte bound with NUL.
        darwin_socket = lane == "vz" or sys.platform == "darwin"
        path = root / ("data/vm-control/bbtest.sock" if darwin_socket else suffix)
        if darwin_socket:
            assert len(bytes(path)) + 1 <= 104
        path.parent.mkdir(parents=True)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(path))
        path.unlink()
        (root / "config.toml").write_text("owned boundary instance\n")
        failed = section == "job-network" and failure is not None
        receipts.save(output / "procedure.json", {
            "section": section, "run_id": env["SAFEYOLO_BLACKBOX_RUN_ID"], "lane": lane,
            "finished": not failed, "checkpoints": list(PROCEDURES[section][1])[:1 if failed else None],
            "identities": {"product": {"source_revision": "a" * 40},
                           "controller": {"controller_revision": "b" * 40, "controller_dirty": False},
                           "guest_selection": {"index": "fixture"}},
        })
        receipts.save(output / "boundary-result.json", {
            "finished": not failed, "cleanup_failures": ["owned fixture cleanup failed"]
            if failed and failure == "cleanup" else [],
        })
        return subprocess.CompletedProcess(arguments, int(failed))

    def clean_boundary(cli, root):
        cleaned.append(root)
        return cleanup(cli, root)

    monkeypatch.setattr(tempfile, "mkdtemp", state_directory)
    monkeypatch.setattr(installed_sections.subprocess, "run", run_boundary)
    monkeypatch.setattr(installed_sections, "cleanup_instance", clean_boundary)
    try:
        assert installed_sections.main() == {None: 0, "assertion": 1, "cleanup": 2}[failure]
        rows = json.loads((artifacts / "installed-sections.json").read_text())["sections"]
        expected = sections[:2] if failure == "cleanup" else sections
        assert [row["section"] for row in rows] == list(expected)
        assert [row["config_dir"] for row in rows] == list(map(str, roots))
        assert len(set(roots)) == len(roots) and roots == cleaned
        for row in rows:
            failed = row["section"] == "job-network" and failure is not None
            assert row["execution"]["complete"] is not failed
            assert row["result"] == ("cleanup_failure" if failed and failure == "cleanup" else
                                     "assertion_failure" if failed else "passed")
    finally:
        for directory in directories:
            shutil.rmtree(directory)


@pytest.mark.parametrize("runtime_present", [True, False])
def test_installed_section_host_collection_uses_prepared_runtime(
    tmp_path, monkeypatch, installed_section_commands, runtime_present
):
    """Reach the host collection guard with only the selected package on PATH."""
    if not runtime_present and any(Path(path).is_file() for path in ("/usr/bin/runsc", "/usr/local/bin/runsc")):
        pytest.skip("the missing-runtime control needs a host without system runsc")
    repository = installed_section_commands
    scripts = repository / "tests/blackbox"
    source = tmp_path / "installed-package"
    subprocess.run([str(scripts / "run-lane.sh"), "systrap", "--prepare-only"],
                   env=dict(os.environ, SAFEYOLO_CONFIG_DIR=str(source)), check=True)
    runtime = source / "libexec/runsc"
    if runtime_present:
        runtime.parent.mkdir()
        runtime.write_text('#!/bin/sh\necho "selected runtime"\n')
        runtime.chmod(0o755)
    # Exercise the Linux runsc collection guard on either test host.
    guard = (ROOT / "tests/blackbox/conftest.py").read_text()
    (scripts / "conftest.py").write_text(guard.replace("sys.platform", repr("linux")))
    host = scripts / "host"
    host.mkdir(exist_ok=True)
    (host / "test_runtime.py").write_text('''import os, shutil, subprocess
def test_selected_runtime():
    assert shutil.which('runsc') == os.environ['SELECTED_RUNSC']
    assert subprocess.check_output(['runsc', '--version'], text=True) == 'selected runtime\\n'
''')
    (scripts / "run-tests.sh").write_text(
        '#!/bin/bash\nexec ' + shlex.quote(sys.executable) + ' -m pytest -q --confcutdir='
        + shlex.quote(str(repository)) + ' --basetemp="$SAFEYOLO_BLACKBOX_ARTIFACTS_DIR/pytest" '
        + shlex.quote(str(host)) + '\n'
    )
    monkeypatch.setenv("SELECTED_RUNSC", str(runtime))
    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}:/usr/bin:/bin")
    directory, artifacts = tmp_path / "sections", tmp_path / "reports"
    assert installed_sections.run_sections(
        "systrap", ("isolation",), repository, "a" * 40, directory, artifacts, prepared_config=source,
    ) == 2
    row = json.loads((artifacts / "installed-sections.json").read_text())["sections"][0]
    assert row["exit"] == (2 if runtime_present else 5)
    assert row["result"] == ("incomplete" if runtime_present else "preparation_failure")
    assert not row["execution"]["complete"]
    assert row["cleanup"] == "stopped" and not row["cleanup_failures"]


def test_listener_restart_selection_reuses_installation_and_owned_cleanup(
    tmp_path, installed_section_commands
):
    source = tmp_path / "prepared"
    env = {**os.environ, "SAFEYOLO_CONFIG_DIR": str(source)}
    subprocess.run([str(installed_section_commands / "tests/blackbox/run-lane.sh"),
                    "systrap", "--prepare-only"], env=env, check=True)
    directory, artifacts = tmp_path / "sections", tmp_path / "reports"
    assert installed_sections.run_sections(
        "systrap", ("isolation",), installed_section_commands, "a" * 40, directory, artifacts,
        prepared_config=source, listener_restart=True,
    ) == 0
    selection = json.loads((directory / "isolation/selection.json").read_text())
    assert "--listener-restart" in selection
    report = json.loads((artifacts / "installed-sections.json").read_text())
    assert report["preparation"]["reused_installation"] and report["isolation_selection"] == "listener-restart"
    assert report["sections"][0]["cleanup"] == "stopped"


@pytest.mark.parametrize("platform", ["systrap", "vz"])
def test_installed_operator_selection_keeps_one_access_root_and_owned_cleanup(
    tmp_path, installed_section_commands, platform
):
    directory, artifacts = tmp_path / "installed", tmp_path / "artifacts"
    assert installed_sections.run_sections(
        platform, ("access",), installed_section_commands, "a" * 40, directory, artifacts,
        operator_journey=True,
    ) == 0
    selected = json.loads((directory / "access/selection.json").read_text())
    assert selected == ["--expect-platform", platform, "--proxy-impl", "rust", "--access",
                        "--operator-journey", "--install-commit", "a" * 40]
    report = json.loads((artifacts / "installed-sections.json").read_text())
    assert len(report["sections"]) == 1 and report["sections"][0]["cleanup"] == "stopped"
    assert not list(directory.glob("*/agents/*/container.pid"))


@pytest.mark.parametrize("platform", ["systrap", "vz"])
def test_installed_continuity_passes_only_vz_fixed_ports(
    tmp_path, installed_section_commands, platform
):
    repository = installed_section_commands
    (repository / ".venv/bin").mkdir(parents=True)
    (repository / ".venv/bin/python").symlink_to(sys.executable)
    driver = repository / "tests/blackbox/installed_state_transition.py"
    driver.write_text(
        "import json, pathlib, sys\n"
        "args = dict(zip(sys.argv[2::2], sys.argv[3::2], strict=True))\n"
        "root = pathlib.Path(args['--config-dir'])\n"
        "root.mkdir(parents=True)\n"
        "(root / 'selection.json').write_text(json.dumps(args))\n"
        "from execution_receipt import ProcedureReceipt\n"
        "from selections import PROCEDURES\n"
        "receipt = ProcedureReceipt('continuity', pathlib.Path(args['--output']))\n"
        "for name in PROCEDURES['continuity'][1]: receipt.checkpoint(name)\n"
        "pathlib.Path(args['--output']).write_text(json.dumps({'cleanup': 'stopped', 'cleanup_failures': []}))\n"
    )
    directory, artifacts = tmp_path / "installed", tmp_path / "artifacts"
    assert installed_sections.run_sections(
        platform, ("continuity",), repository, "a" * 40, directory, artifacts
    ) == 0
    selected = json.loads((directory / "continuity/selection.json").read_text())
    expected = {"--cli": str(directory / "prepared/bin/safeyolo"),
                "--install-commit": "a" * 40, "--state-parent": str(directory),
                "--config-dir": str(directory / "continuity"),
                "--prepared-config": str(directory / "prepared"),
                "--output": str(artifacts / "continuity/installed-continuity.json")}
    if platform == "vz":
        expected.update({"--origin-bind": "127.0.0.1", "--http-port": "46373",
                         "--https-port": "46374", "--oauth-port": "46375",
                         "--admin-port": "46371", "--nats-client-port": "46370",
                         "--nats-monitor-port": "46372"})
    assert selected == expected
    report = json.loads((artifacts / "installed-sections.json").read_text())
    assert report["sections"][0]["cleanup"] == "stopped"


@pytest.mark.parametrize("platform,sections,valid", [
    ("systrap", ["access"], True), ("vz", ["access"], True),
    ("kvm", ["isolation"], False), ("vz", [], False),
    ("vz", ["access", "lifecycle"], False),
])
def test_operator_cli_selection_requires_one_supported_access_section(
    tmp_path, monkeypatch, platform, sections, valid
):
    arguments = ["run-installed", platform, "--operator-journey"]
    for section in sections:
        arguments.extend(["--section", section])
    monkeypatch.setattr(sys, "argv", arguments)
    monkeypatch.setattr(installed_sections.subprocess, "check_output",
                        lambda args, **kwargs: "a" * 40 if "rev-parse" in args else "")
    calls = []
    monkeypatch.setattr(installed_sections, "run_sections", lambda *args, **kwargs: calls.append((args, kwargs)) or 0)
    monkeypatch.setattr(installed_sections.tempfile, "mkdtemp", lambda **kwargs: str(tmp_path))
    if valid:
        assert installed_sections.main() == 0
        assert calls[0][0][:2] == (platform, ("access",))
        assert calls[0][1] == {
            "operator_journey": True, "prepared_config": None, "listener_restart": False,
            "boundary_admin_port": None, "boundary_upstream_port": None,
            "boundary_nats_client_port": None, "boundary_nats_monitor_port": None,
        }
    else:
        with pytest.raises(SystemExit) as error:
            installed_sections.main()
        assert error.value.code == 2 and calls == []


@pytest.mark.parametrize("platform", ["systrap", "vz"])
def test_operator_access_checks_selected_source_before_runtime_setup(tmp_path, platform):
    """Both operator paths must reach the existing installed-source refusal."""
    result = subprocess.run([
        sys.executable, str(ROOT / "tests/blackbox/installed_access.py"),
        "--config-dir", str(tmp_path / "uncreated"), "--agent", "bbtest",
        "--runtime", str(tmp_path / "unread-runtime.json"), "--platform", platform,
        "--output", str(tmp_path / "unwritten.json"), "--install-commit", "a" * 40,
        "--operator-journey",
    ], env={**os.environ, "SAFEYOLO_BLACKBOX_INSTALL_CHECKOUT": str(ROOT),
            "PYTHONPATH": f"{ROOT / 'tests/reference'}:{ROOT}"},
        capture_output=True, text=True, timeout=15)
    assert result.returncode == 1 and "expected " + "a" * 40 in result.stderr, result.stderr
    assert not (tmp_path / "uncreated").exists() and not (tmp_path / "unwritten.json").exists()


@pytest.mark.parametrize("section,platform", [
    ("workloads", "systrap"), ("workloads", "kvm"), ("ingress", None),
    ("lifecycle", "systrap"), ("lifecycle", "vz"),
])
@pytest.mark.parametrize("artifact_install", [False, True], ids=["source", "package"])
def test_installed_sections_check_source_before_runtime_setup(tmp_path, section, platform, artifact_install):
    arguments = [
        sys.executable, str(ROOT / f"tests/blackbox/installed_{section}.py"),
        "--config-dir", str(tmp_path / "uncreated"), "--agent", "bbtest",
        "--runtime", str(tmp_path / "unread-runtime.json"),
        "--output", str(tmp_path / "unwritten.json"), "--install-commit", "a" * 40,
    ]
    if platform is not None:
        arguments.extend(["--platform", platform])
    environment = {**os.environ, "PYTHONPATH": f"{ROOT / 'tests/reference'}:{ROOT}"}
    if artifact_install:
        environment.pop("SAFEYOLO_BLACKBOX_INSTALL_CHECKOUT", None)
    else:
        environment["SAFEYOLO_BLACKBOX_INSTALL_CHECKOUT"] = str(ROOT)
    result = subprocess.run(arguments, env=environment, capture_output=True, text=True, timeout=15)
    assert result.returncode == 1, result.stderr
    if artifact_install:
        assert "FileNotFoundError" in result.stderr and "unread-runtime.json" in result.stderr, result.stderr
    else:
        assert "expected " + "a" * 40 in result.stderr and "FileNotFoundError" not in result.stderr, result.stderr
    assert not (tmp_path / "uncreated").exists() and not (tmp_path / "unwritten.json").exists()


@pytest.mark.parametrize("failure", ["missing", "foreign", "duplicate", "api_error"])
def test_access_flow_wait_preserves_missing_identity_and_api_failures(monkeypatch, failure):
    row = {"id": 7, "request_id": "req-owned", "agent_id": "bbtest", "evidence_owner": "bbtest"}
    if failure == "missing":
        row["request_id"] = "req-unrelated"
    elif failure == "foreign":
        row["evidence_owner"] = "bbpeer"
    rows = [row, row] if failure == "duplicate" else [row]
    calls = []

    def api(method, path, *, payload):
        calls.append((method, path, payload))
        return (403 if failure == "api_error" else 200), {}, {"flows": rows}

    times = iter((0, 8))
    monkeypatch.setattr(guest.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(guest, "api", api)
    with pytest.raises(AssertionError):
        guest.wait_for_owned_flow("bbtest", guest.BASIC_HOST, "req-owned", limit=30)
    assert calls == [("POST", "/api/flows/search", {"host": guest.BASIC_HOST, "limit": 30})]


@pytest.mark.parametrize("status,headers", [(200, {}), (403, {}), (403, {"x-blocked-by": "credentials"}),
                                         (403, {"x-blocked-by": "network-guard"})])
def test_operator_traffic_distinguishes_policy_refusal_from_an_origin_response(monkeypatch, status, headers):
    owned = {"agent_id": "bbtest", "request_id": "req-owned", "flow_id": 7}
    monkeypatch.setattr(guest, "seed_owned_flow", lambda agent, marker: owned)
    requests = []

    def exchange(method, target):
        requests.append((method, target))
        return status, headers, b"controlled response"

    monkeypatch.setattr(guest, "exchange", exchange)
    if headers.get("x-blocked-by") != "network-guard":
        with pytest.raises(AssertionError):
            guest.operator_traffic("bbtest", "r3-owned")
    else:
        assert guest.operator_traffic("bbtest", "r3-owned") == {
            "allowed": owned, "denied_status": 403, "blocked_by": "network-guard",
        }
    assert requests == [("GET", "http://evil.com/installed-flow/r3-owned/bbtest")]


@pytest.mark.parametrize("status,body,reason", [
    (409, {"diagnostic": {"code": "desktop_missing"}}, "desktop_missing"),
    (409, {"diagnostic": {"code": "operator_preview_path_unavailable"}}, "operator_preview_path_unavailable"),
    (403, {"error": "trusted current-run requester identity required"}, "trusted current-run requester identity required"),
    (503, {"error": "operator actions unavailable"}, "operator actions unavailable"),
    (400, {"error": "private-response"}, "unrecognized_response"),
    (409, {"diagnostic": {"code": "private-response"}}, "unrecognized_response"),
    (503, "private-response", "non_json_response"),
    (503, ["private-response"], "unrecognized_response"),
])
def test_desktop_sharing_retains_peer_and_safe_request_failure(tmp_path, monkeypatch, status, body, reason):
    (tmp_path / "policy.toml").write_text('[agents.worker]\nagent_id="ag-worker"\n[agents.bbpeer]\nagent_id="ag-peer"\n')
    peer = {"agent_id": "ag-peer", "url": "http://peer.localhost:1234/?private-url",
            "page_status": 200, "page_bytes": 100, "vnc_banner": "RFB 003.008\n"}
    monkeypatch.setattr(installed_access, "operator_desktop", lambda api, agent: dict(peer))
    if isinstance(body, dict):
        body = {**body, "private": "private-response",
                "diagnostic": {**body.get("diagnostic", {}), "message": "private-response",
                               "operator_details": "private-response"}}
    payload = body if isinstance(body, str) else json.dumps(body)

    def command(arguments, *, timeout):
        assert arguments[:4] == ["selected-cli", "agent", "shell", "worker"]
        assert timeout == 60
        words = shlex.split(arguments[-1])
        assert words[:2] == ["python3", "-c"]
        assert json.loads(words[-1]) == ["POST", "http://_safeyolo.proxy.internal/operator-actions",
                                        {"action_id": "desktop.present", "parameters": {"ttl_seconds": 120}}]
        return SimpleNamespace(stdout=json.dumps({"status": status, "body": payload, "approval_id": None}))

    monkeypatch.delenv("SAFEYOLO_CONFIG_DIR", raising=False)
    monkeypatch.setattr(installed_access, "checked", command)
    with pytest.raises(AssertionError, match="desktop action request failed") as error:
        installed_access.desktop_sharing(SimpleNamespace(), "selected-cli", tmp_path, "worker", tmp_path / "access.json")
    raw = (tmp_path / "desktop-effects.json").read_text()
    report = json.loads(raw)
    assert report["status"] == "incomplete"
    assert report["peer_positive"] == {key: value for key, value in peer.items() if key != "url"}
    assert report["sessions"] == {"revocation": {"request": {"http_status": status, "reason": reason}}}
    assert "private-response" not in raw + str(error.value) and "private-url" not in raw


@pytest.mark.parametrize("failure", [None, "live-viewer", "retired-access", "active-authority", "unknown-authority", "active-preview"])
def test_desktop_sharing_uses_body_approval_and_saves_viewer_before_cessation(tmp_path, monkeypatch, failure):
    (tmp_path / "policy.toml").write_text('[agents.worker]\nagent_id="ag-worker"\n[agents.bbpeer]\nagent_id="ag-peer"\n')
    phases = ("revocation", "expiry", "stale-run")
    current = {}
    resolved = set()
    revoked = []
    approval_reads = []
    observed = {"agent_id": "ag-worker", "page_status": 200, "page_bytes": 100, "vnc_banner": "RFB 003.008\n"}

    def command(arguments, **kwargs):
        if arguments[1:4] == ["agent", "shell", "worker"] or arguments[1:4] == ["agent", "shell", "bbpeer"]:
            method, url, body = json.loads(shlex.split(arguments[-1])[-1])
            if url.endswith("/operator-actions"):
                assert method == "POST"
                phase = phases[len(resolved)]
                current.update(phase=phase, identifier="approval-" + phase, ending=False)
                assert body["parameters"]["ttl_seconds"] == (10 if phase == "expiry" else 120)
                payload = {"approval_id": current["identifier"], "status": "pending_approval"}
                return SimpleNamespace(stdout=json.dumps({"status": 202, "body": json.dumps(payload),
                                                          "approval_id": None}))
            assert url.endswith("/approvals/" + current["identifier"] + "/resolve")
            assert body == {"decision": "approve", "delegation": "bb-desktop", "option": "once"}
            if current["identifier"] not in resolved:
                with (tmp_path / "desktop-openings").open("a") as openings:
                    openings.write("opened\n")
                resolved.add(current["identifier"])
            return SimpleNamespace(stdout=json.dumps({"status": 200, "body": "{}"}))
        assert arguments[:3] == ["selected-cli", "--instance-dir", str(tmp_path)]
        if arguments[3] == "--json":
            assert arguments[4:6] == ["agent", "status"]
            return SimpleNamespace(stdout=json.dumps({"agent_id": "ag-worker", "run_id": "run-after"}))
        assert arguments[3:5] in (["agent", "stop"], ["agent", "start"])
        return SimpleNamespace(stdout="")

    def approval(identifier):
        approval_reads.append(identifier)
        assert identifier == current["identifier"]
        active = not current["ending"]
        return {"action": {"agent_id": "ag-worker", "presentation": "local", "run": {"run_id": "run-before"}},
                "grant_active": None if failure == "unknown-authority" and not active else active or failure == "active-authority",
                "result": {"status": "expired" if current["ending"] and current["phase"] == "expiry" else "started",
                           "preview_active": active or failure == "active-preview"},
                "operator_preview": {"private": "private-preview"}}

    def admin(method, route, *, json):
        if route.endswith("/preview"):
            return {"after": json["delegation"], "acknowledgment": "owned", "authority": {}, "revision": 1}
        if route.endswith("/revoke"):
            revoked.append(current["phase"])
        else:
            assert route.endswith("/apply")

    class Viewer:
        def recv(self, *, timeout):
            assert timeout == 8
            assert json.loads((tmp_path / "desktop-effects.json").read_text())["sessions"][current["phase"]]["positive"] == observed
            if failure == "live-viewer":
                return b"unexpected live bytes"
            raise installed_access.ConnectionClosed(None, None)

    def desktop(api, agent_id, *, presentation=None, after_banner=None):
        if agent_id == "ag-peer":
            return {**observed, "agent_id": agent_id, "url": "http://peer.localhost:1234/?private-url"}
        assert presentation == {"private": "private-preview"}
        current["ending"] = True
        session = after_banner(Viewer(), "private-cookie", urlsplit("http://worker.localhost:1235"), observed)
        return {**observed, "url": "http://worker.localhost:1235/?private-url", "session": session}

    monkeypatch.delenv("SAFEYOLO_CONFIG_DIR", raising=False)
    monkeypatch.setattr(installed_access, "checked", command)
    monkeypatch.setattr(installed_access, "operator_desktop", desktop)
    monkeypatch.setattr(installed_access, "prepare_guest_tests", lambda *args: None)

    def refused(url, cookie, *, retired=False):
        if retired:
            assert failure not in {"active-authority", "unknown-authority", "active-preview"}, "observer ran before authority ended"
        if retired and failure == "retired-access":
            raise AssertionError("retired access still allowed")
        return 410 if retired else 403

    monkeypatch.setattr(installed_access, "refused_viewer", refused)
    api = SimpleNamespace(approval=approval, _request=admin)
    if failure:
        with pytest.raises(AssertionError, match="retired desktop kept delivering|retired access still allowed|retired desktop authority"):
            installed_access.desktop_sharing(api, "selected-cli", tmp_path, "worker", tmp_path / "access.json")
    else:
        installed_access.desktop_sharing(api, "selected-cli", tmp_path, "worker", tmp_path / "access.json")
    raw = (tmp_path / "desktop-effects.json").read_text()
    report = json.loads(raw)
    assert report["status"] == ("incomplete" if failure else "passed")
    assert list(report["sessions"]) == list(phases[:1] if failure else phases)
    assert report["sessions"]["revocation"]["positive"]["vnc_banner"] == "RFB 003.008\n"
    assert len(revoked) == (1 if failure else 3)
    if failure == "retired-access":
        assert report["sessions"]["revocation"]["active_viewer_closed"] is True
    assert approval_reads and None not in approval_reads
    if not failure:
        assert all(report["sessions"][phase]["retired_authority"] == {"grant_active": False, "preview_active": False}
                   for phase in phases)
    elif failure in {"active-authority", "unknown-authority", "active-preview"}:
        assert report["sessions"]["revocation"]["active_viewer_closed"] is True
        assert "old_session" not in report["sessions"]["revocation"]
    assert all(secret not in raw for secret in ("private-preview", "private-cookie", "private-url"))


def test_retired_viewer_observes_close_before_handshake():
    from websockets.sync.client import ClientConnection

    class ClosedBeforeHandshake(ClientConnection):
        def handshake(self, *args, **kwargs):
            assert self.response_rcvd.wait(2), "owned listener did not close"
            return super().handshake(*args, **kwargs)

    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as worker:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(3)
        port = listener.getsockname()[1]

        def retire():
            stream, _ = listener.accept()
            with stream:
                stream.shutdown(socket.SHUT_RDWR)

        closing = worker.submit(retire)
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(installed_access, "ClientConnection", ClosedBeforeHandshake, raising=False)
            result = installed_access.refused_viewer(urlsplit(f"http://worker.localhost:{port}"), "owned", retired=True)
        closing.result(timeout=3)
    assert result == "listener-closed-before-upgrade"


@pytest.mark.parametrize("failure,expected,message", [
    ("live-close", AssertionError, "live viewer observer was unavailable"),
    ("upgraded-close", AssertionError, "viewer closed after an HTTP response"),
    ("received-close", AssertionError, "unexpected viewer close frame"),
    ("sent-close", AssertionError, "unexpected viewer close frame"),
    ("timeout", TimeoutError, "controlled transport failure"),
    ("reset", ConnectionResetError, "controlled transport failure"),
])
def test_refused_viewer_preserves_upgrade_and_transport_failures(monkeypatch, failure, expected, message):
    from websockets.exceptions import ConnectionClosedError
    from websockets.frames import Close

    state = SimpleNamespace(response=SimpleNamespace(status_code=101) if failure == "upgraded-close" else None)
    monkeypatch.setattr(installed_access.socket, "create_connection", lambda *args, **kwargs: object())
    monkeypatch.setattr(installed_access, "ClientConnection", lambda *args, **kwargs: state, raising=False)

    def connect(*args, **kwargs):
        kwargs["create_connection"]()
        if failure in {"timeout", "reset"}:
            error = {"timeout": TimeoutError, "reset": ConnectionResetError}[failure]
            raise error("controlled transport failure")
        raise ConnectionClosedError(Close(1008, "") if failure == "received-close" else None,
                                    Close(1008, "") if failure == "sent-close" else None)

    monkeypatch.setattr(installed_access, "connect", connect)
    with pytest.raises(expected, match=message):
        installed_access.refused_viewer(urlsplit("http://worker.localhost:1235"), "owned", retired=failure != "live-close")


@pytest.mark.parametrize("reply", [401, 403, 404, 410, 500, "malformed", "upgrade", "viewer-bytes"])
def test_refused_viewer_checks_real_http_upgrade(reply):
    from websockets.exceptions import InvalidMessage
    from websockets.utils import accept_key

    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as worker:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(3)
        port = listener.getsockname()[1]

        def respond():
            stream, _ = listener.accept()
            with stream:
                stream.settimeout(3)
                request, headers = read_head(stream)
                assert request == "GET /_safeyolo_desktop/viewer HTTP/1.1"
                assert headers["host"] == [f"worker.localhost:{port}"]
                assert headers["cookie"] == ["owned"] and headers["origin"] == [f"http://worker.localhost:{port}"]
                if isinstance(reply, int):
                    stream.sendall(f"HTTP/1.1 {reply} Controlled\r\nContent-Length: 0\r\n\r\n".encode())
                elif reply == "malformed":
                    stream.sendall(b"not an HTTP response\r\n\r\n")
                else:
                    key = accept_key(headers["sec-websocket-key"][0])
                    stream.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                    f"Sec-WebSocket-Accept: {key}\r\nSec-WebSocket-Protocol: binary\r\n\r\n").encode())
                    peer = Peer(stream, client=False, compressed=False)
                    if reply == "viewer-bytes":
                        peer.send(2, b"RFB 003.008\n")
                    assert peer.receive_control()[0] == 8
                    peer.close()

        serving = worker.submit(respond)
        url = urlsplit(f"http://worker.localhost:{port}")
        if reply in {401, 403, 404, 410}:
            assert installed_access.refused_viewer(url, "owned", retired=True) == reply
        elif reply == "malformed":
            with pytest.raises(InvalidMessage, match="did not receive a valid HTTP response"):
                installed_access.refused_viewer(url, "owned", retired=True)
        else:
            with pytest.raises(AssertionError, match="unexpected viewer refusal" if reply == 500 else "unauthorized viewer completed its upgrade"):
                installed_access.refused_viewer(url, "owned", retired=True)
        serving.result(timeout=3)


@pytest.mark.parametrize("retired", [False, True])
def test_refused_viewer_requires_retirement_for_connection_refusal(retired):
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        url = urlsplit(f"http://worker.localhost:{reserved.getsockname()[1]}")
        if retired:
            assert installed_access.refused_viewer(url, "owned", retired=True) == "listener-closed"
        else:
            with pytest.raises(AssertionError, match="live viewer observer was unavailable"):
                installed_access.refused_viewer(url, "owned")


@pytest.mark.parametrize("failure,diagnosis", [
    (None, None),
    ("split-vnc", None),
    ("wrong-target", "another target"),
    ("nonlocal", "local presentation"),
    ("legacy-path", "native desktop path"),
    ("unlock-403", "unlock failed: status=403"),
    ("no-cookie", "session cookie"),
    ("cookie-refused", "status=401"),
    ("page-503", "status=503"),
    ("legacy-page", "'title': False"),
    ("missing-title", "'title': False"),
    ("missing-screen", "'screen': False"),
    ("missing-script", "'script': False"),
    ("oversized-page", "bytes_read=1000001"),
    ("no-vnc", "no live VNC banner"),
    ("text-vnc", "type=str"),
    ("malformed-vnc", "no live VNC banner"),
    ("missing-500", "missing desktop target did not report not found"),
    ("missing-open", "missing desktop target unexpectedly opened"),
])
def test_operator_desktop_reaches_unlocked_page_and_requires_vnc_and_missing_target(failure, diagnosis):
    requests = []
    page = (Path(__file__).resolve().parents[1] / "proxy/src/desktop_page.html").read_bytes()
    if failure == "legacy-page":
        page = b"<html>noVNC</html>"
    elif failure in {"missing-title", "missing-screen", "missing-script"}:
        marker = {"missing-title": b"<title>SafeYolo Desktop</title>", "missing-screen": b'id="screen"',
                  "missing-script": b'src="/_safeyolo_desktop/page.js"'}[failure]
        page = page.replace(marker, b"")
    elif failure == "oversized-page":
        page += b" " * (1_000_001 - len(page))

    class Page(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            requests.append((self.path, body))
            self.send_response(403 if failure == "unlock-403" else 303)
            if failure != "no-cookie":
                self.send_header("Set-Cookie", "fixture_preview=owned; Path=/; HttpOnly")
            self.end_headers()

        def do_GET(self):
            requests.append((self.path, self.headers.get("Cookie")))
            if self.headers.get("Cookie") != "fixture_preview=owned" or failure == "cookie-refused":
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b"private response body")
                return
            target = urlsplit(self.path)
            if target.path == "/_safeyolo_desktop/viewer":
                self.connection.settimeout(5)
                self.protocol_version = "HTTP/1.1"
                self.send_response(101)
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
                self.send_header("Sec-WebSocket-Protocol", "binary")
                self.end_headers()
                requests.append(("viewer headers", self.headers.get("Origin"), self.headers.get("Sec-WebSocket-Protocol")))
                peer = Peer(self.connection, client=False, compressed=False)
                banner = {"no-vnc": b"not VNC", "malformed-vnc": b"RFB invalid\n"}.get(failure, b"RFB 003.008\n")
                if failure == "split-vnc":
                    peer.send(2, banner[:2])
                    peer.send(2, banner[2:])
                else:
                    peer.send(1 if failure == "text-vnc" else 2, banner)
                peer.receive_control()
                peer.close()
                return
            if self.path != "/_safeyolo_desktop/":
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(503 if failure == "page-503" else 200)
            self.end_headers()
            self.wfile.write(page)

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Page)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    authority = f"127.0.0.1:{server.server_port}"
    targets = []

    def present(agent_id):
        targets.append(agent_id)
        if agent_id != "ag-owned":
            if failure == "missing-open":
                return {"agent_id": agent_id}
            raise installed_access.APIError("controlled missing target", 500 if failure == "missing-500" else 404)
        return {"agent_id": "ag-other" if failure == "wrong-target" else agent_id,
                "url": "https://example.com/_safeyolo_desktop/" if failure == "nonlocal" else
                       f"http://{authority}" + ("/vnc.html" if failure == "legacy-path" else "/_safeyolo_desktop/"),
                "unlock_code": "synthetic-only"}

    try:
        api = SimpleNamespace(present_desktop=present)
        if diagnosis:
            with pytest.raises(AssertionError, match=diagnosis) as error:
                installed_access.operator_desktop(api, "ag-owned")
            assert all(secret not in str(error.value) for secret in (
                "synthetic-only", "fixture_preview=owned", "private response body"))
        else:
            callbacks = []

            def after_banner(websocket, cookie, url, observed):
                callbacks.append(dict(observed))
                assert cookie == "fixture_preview=owned" and url.netloc == authority
                assert observed["vnc_banner"] == "RFB 003.008\n" and "url" not in observed
                return {"observed_before_cessation": True}

            observed = installed_access.operator_desktop(api, "ag-owned", after_banner=after_banner)
            assert observed["agent_id"] == "ag-owned" and observed["missing_target_status"] == 404
            assert observed["page_status"] == 200 and observed["page_bytes"] == len(page)
            assert observed["vnc_banner"] == "RFB 003.008\n" and "unlock_code" not in observed
            assert observed["observation_scope"] == "unlocked native desktop page and live VNC banner; no visual interaction"
            assert len(callbacks) == 1 and observed["session"] == {"observed_before_cessation": True}
        if failure in {"wrong-target", "nonlocal", "legacy-path"}:
            assert requests == []
        else:
            assert requests[0] == ("/_safeyolo_preview/unlock", b"code=synthetic-only")
            if failure not in {"unlock-403", "no-cookie"}:
                assert requests[1] == ("/_safeyolo_desktop/", "fixture_preview=owned")
        if failure in {None, "split-vnc", "no-vnc", "text-vnc", "malformed-vnc", "missing-500", "missing-open"}:
            viewer = urlsplit(requests[2][0])
            assert viewer.path == "/_safeyolo_desktop/viewer"
            assert len(viewer.query) == 32 and all(char in "0123456789abcdef" for char in viewer.query)
            assert requests[2][1] == "fixture_preview=owned"
            assert requests[3] == ("viewer headers", f"http://{authority}", "binary")
        assert targets[0] == "ag-owned"
        if failure in {None, "split-vnc", "missing-500", "missing-open"}:
            assert len(targets) == 2 and targets[1] != "ag-owned"
        else:
            assert len(targets) == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()


def test_installed_sections_do_not_continue_across_unclean_boundary(
    tmp_path, monkeypatch, installed_section_commands
):
    monkeypatch.setenv("FAIL_CLEANUP", "1")
    directory, artifacts = tmp_path / "installed", tmp_path / "artifacts"
    assert installed_sections.run_sections(
        "systrap", ("isolation", "access"), installed_section_commands, "a" * 40, directory, artifacts
    ) == 2
    report = json.loads((artifacts / "installed-sections.json").read_text())
    assert len(report["sections"]) == 1
    assert report["sections"][0]["cleanup"] == "failed"
    assert any("agent stop bbtest exited 7" in error for error in report["sections"][0]["cleanup_failures"])
    assert (directory / "isolation/agents/bbtest/container.pid").exists()
    assert not (directory / "access").exists()


@pytest.mark.parametrize("leave_process_live,section_exit,aggregate", [
    (True, 1, False), (False, 1, False), (False, 3, False),
    (False, 3, True), (True, 3, True),
], ids=["survivor", "clean-assertion-failure", "clean-pytest-internal-error",
        "clean-aggregated-pytest-internal-error", "survivor-with-aggregated-infrastructure"])
@pytest.mark.parametrize("owner", [False, True], ids=["subject", "lifecycle-owner"])
def test_installed_sections_preserve_inner_cleanup_outcome(
    tmp_path, monkeypatch, installed_section_commands, installed_pytest_runner,
    leave_process_live, section_exit, aggregate, owner
):
    """Run the real inner trap and outer loop when stop removes a PID marker."""
    repository = installed_section_commands
    scripts = repository / "tests/blackbox"
    stop_script = f"#!{sys.executable}\n" + f"""
import json, os, pathlib, signal, sys, time
sys.path.insert(0, {str(ROOT)!r})
from tests.blackbox.installed_host_smoke import _pid_alive
root = pathlib.Path(os.environ['SAFEYOLO_CONFIG_DIR'])
marker = root / 'data/proxy-process.json'
if marker.exists():
    pid = json.loads(marker.read_text())['pid']
    marker.unlink()
    if os.environ['LEAVE_PROCESS_LIVE'] == '0':
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + 5
        while _pid_alive(pid) and time.monotonic() < deadline:
            time.sleep(0.01)
        assert not _pid_alive(pid)
"""
    prepare = scripts / "run-lane.sh"
    prepare.write_text(prepare.read_text()
                       + f"(binary_dir / 'safeyolo').write_text({stop_script!r})\n")
    runner = (ROOT / "tests/blackbox/run-tests.sh").read_text()
    trap_start = runner.index("cleanup() {")
    trap_end = runner.index("\n# --- Clean stale state", trap_start)
    section = scripts / "run-tests.sh"
    first_section = "lifecycle" if owner else "isolation"
    owned_root = '"${SAFEYOLO_CONFIG_DIR%/*}/lifecycle-owner"' if owner else '"$SAFEYOLO_CONFIG_DIR"'
    access_receipt = "from pathlib import Path; import os,json; from tests.blackbox.execution_receipt import ProcedureReceipt; from tests.blackbox.selections import PROCEDURES; context={'platform':'systrap','agent':'bbtest','pid':123,'start_token':'birth'}; os.environ['SAFEYOLO_BLACKBOX_GUEST_IDENTITY']=json.dumps(context); output=Path(os.environ['SAFEYOLO_BLACKBOX_ARTIFACTS_DIR']); (output/'platform.json').write_text(json.dumps(context)); receipt=ProcedureReceipt('access',output/'installed-access.json'); [receipt.checkpoint(name, controlled_driver=name) for name in PROCEDURES['access'][1]]"
    section.write_text(
        "#!/bin/bash\nset -euo pipefail\n"
        "export SAFEYOLO_CONFIG_DIR=\"$SAFEYOLO_TEST_CONFIG_DIR\"\n"
        "mkdir -p \"$SAFEYOLO_CONFIG_DIR/data\"\n"
        "touch \"$SAFEYOLO_CONFIG_DIR/config.toml\"\n"
        "if [ \"${SAFEYOLO_CONFIG_DIR##*/}\" = access ]; then\n"
        "    touch \"$SAFEYOLO_CONFIG_DIR/access-started\"\n"
        + f"    {shlex.quote(sys.executable)} -c {shlex.quote(access_receipt)}\n"
        + "    exit 0\n"
        "fi\n"
        f"SCRIPT_DIR={str(ROOT / 'tests/blackbox')!r}\n"
        f"STARTED_VM=false\nSTARTED_PROXY={'false' if owner else 'true'}\n"
        "STARTED_PARENT=false\nSTARTED_SINKHOLE=false\nACCESS=false\n"
        "PARENT_PID=\nSINKHOLE_PID=\nHOST_LISTENER_PID=\nPROXY_IMPL=rust\nAGENT_NAME=bbtest\n"
        f"LIFECYCLE={'true' if owner else 'false'}\n"
        + _runner_cleanup_helpers()
        + runner[trap_start:trap_end]
        + f"\nowned_root={owned_root}\n"
        + 'mkdir -p "$owned_root/data"\ntouch "$owned_root/config.toml"\n'
        + "printf '{\"pid\":%s}\\n' \"$OWNED_TEST_PID\" > \"$owned_root/data/proxy-process.json\"\n"
        + ('set +e\n"$FIXTURE_INSTALLED_RUNNER"\nexit $?\n' if aggregate else f"exit {section_exit}\n")
    )
    section.chmod(0o755)
    directory, artifacts = tmp_path / "installed", tmp_path / "artifacts"
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    # This fixture owns the child. Reap it while the inner stop command waits,
    # rather than leaving a Darwin zombie until run_sections returns.
    reaper = threading.Thread(target=process.wait)
    reaper.start()
    monkeypatch.setenv("OWNED_TEST_PID", str(process.pid))
    monkeypatch.setenv("LEAVE_PROCESS_LIVE", "1" if leave_process_live else "0")
    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}:{os.environ['PATH']}")
    monkeypatch.setenv("FIXTURE_INSTALLED_RUNNER", str(installed_pytest_runner))
    for slot in INSTALLED_PYTEST_SLOTS:
        monkeypatch.setenv(f"FIXTURE_{slot}_EXIT", str(section_exit if slot == "ISOLATION" else 0))
    try:
        result = installed_sections.run_sections(
            "systrap", (first_section, "access"), repository, "a" * 40, directory, artifacts
        )
        report = json.loads((artifacts / "installed-sections.json").read_text())
        first = report["sections"][0]
        if aggregate:
            assert installed_pytest_runner.with_name("suites.log").read_text().splitlines() == list(INSTALLED_PYTEST_SLOTS)
        assert not (directory / ("lifecycle-owner" if owner else "isolation") / "data/proxy-process.json").exists()
        if leave_process_live:
            assert process.poll() is None, "the injected stop must leave the owned lifetime live"
            assert result == 2
            assert first["result"] == "cleanup_failure" and first["cleanup"] == "failed"
            assert len(report["sections"]) == 1
            assert not (directory / "access/access-started").exists()
        else:
            process.wait(timeout=5)
            expected = 1 if section_exit == 1 else 2
            assert result == expected
            assert first["exit"] == expected
            assert first["result"] == ("assertion_failure" if expected == 1 else "preparation_failure")
            assert first["cleanup"] == "stopped"
            assert len(report["sections"]) == 2
            assert (directory / "access/access-started").is_file()
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=5)
        reaper.join(timeout=5)
        assert not reaper.is_alive()


def test_installed_sections_attribute_preparation_failure_without_starting_section(
    tmp_path, monkeypatch, installed_section_commands
):
    monkeypatch.setenv("FAIL_PREPARATION", "1")
    directory, artifacts = tmp_path / "installed", tmp_path / "artifacts"
    assert installed_sections.run_sections(
        "systrap", ("isolation", "access"), installed_section_commands, "a" * 40, directory, artifacts
    ) == 2
    report = json.loads((artifacts / "installed-sections.json").read_text())
    assert report["preparation"]["exit"] == 9
    assert report["sections"] == []
    assert not (directory / "isolation").exists()


@pytest.mark.parametrize("failure,expected,results", [
    ({}, 0, ["passed", "passed"]),
    ({"FAIL_SECTION": "1"}, 1, ["assertion_failure", "passed"]),
    ({"FAIL_SECTION": "2"}, 2, ["preparation_failure", "passed"]),
    ({"FAIL_PREPARATION": "1"}, 2, []),
    ({"FAIL_CLEANUP": "1"}, 2, ["cleanup_failure"]),
])
def test_installed_sections_start_and_clean_up_without_an_installed_python_package(
    tmp_path, installed_section_commands, failure, expected, results
):
    """A clean-shell parent must inspect cleanup and save each section result."""
    repository = installed_section_commands
    scripts = repository / "tests/blackbox"
    for name in ("run-installed.sh", "installed_sections.py", "installed_host_smoke.py", "execution_receipt.py", "selections.py"):
        shutil.copy2(ROOT / "tests/blackbox" / name, scripts / name)
    (scripts / 'harness').mkdir(exist_ok=True)
    shutil.copy2(ROOT / 'tests/blackbox/harness/process_identity.py', scripts / 'harness/process_identity.py')
    package = repository / "tests/reference/safeyolo"
    package.mkdir(parents=True)
    for name in ("__init__.py", "runtime_identity.py"):
        shutil.copy2(ROOT / "tests/reference/safeyolo" / name, package / name)
    for test_source in (ROOT / "tests/blackbox").rglob("test_*.py"):
        destination = scripts / test_source.relative_to(ROOT / "tests/blackbox")
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(test_source, destination)
    (repository / ".gitignore").write_text("__pycache__/\n")
    for command in (
        ["git", "init", "--quiet"],
        ["git", "add", "."],
        ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
         "-c", "core.hooksPath=/dev/null", "commit", "--quiet", "-m", "clean host fixture"],
    ):
        subprocess.run(command, cwd=repository, check=True, capture_output=True)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repository, text=True).strip()
    clean_env = tmp_path / "clean-python"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(clean_env)], check=True)
    env = {key: value for key, value in os.environ.items()
           if key not in {"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"}
           and not key.startswith("FAIL_")}
    home = tmp_path / "bare-home"
    home.mkdir()
    env.update(PATH=f"{clean_env / 'bin'}:/usr/bin:/bin", HOME=str(home),
               PYTHONNOUSERSITE="1", **failure)
    # This interpreter has neither the checkout package nor development
    # dependencies. A later preparation child cannot add imports to its parent.
    subprocess.run([str(clean_env / "bin/python3"), "-c",
                    "import importlib.util; assert importlib.util.find_spec('safeyolo') is None"],
                   cwd=repository, env=env, check=True)
    assert not (repository / ".venv").exists()
    artifacts = tmp_path / "literal artifacts $(unused) ; [space]"
    result = subprocess.run(
        [str(scripts / "run-installed.sh"), "systrap", "--section", "isolation",
         "--section", "access", "--install-checkout", str(repository),
         "--install-commit", revision, "--artifacts", str(artifacts)],
        cwd=repository, env=env, capture_output=True, text=True, timeout=30, check=False,
    )
    assert result.returncode == expected, result.stdout + result.stderr
    report = json.loads((artifacts / "installed-sections.json").read_text())
    assert report["source_revision"] == revision
    assert report["preparation"]["exit"] == (9 if "FAIL_PREPARATION" in failure else 0)
    assert [row["result"] for row in report["sections"]] == results
    for row in report["sections"]:
        root = Path(row["config_dir"])
        if row["result"] == "cleanup_failure":
            assert row["cleanup"] == "failed" and row["cleanup_failures"]
            assert (root / "data/proxy-process.json").exists()
            assert not (root.parent / "access").exists()
        else:
            assert row["cleanup"] == "stopped" and row["cleanup_failures"] == []
            assert not (root / "data/proxy-process.json").exists()
            assert not (root / "agents/bbtest/container.pid").exists()
        if row["section"] == "access":
            selected = json.loads((root / "selection.json").read_text())
            assert selected[-2:] == ["--install-commit", revision]


def test_installed_source_rejects_ambiguous_commit_before_preparation(tmp_path):
    result = subprocess.run(
        [str(ROOT / "tests/blackbox/run-installed.sh"), "systrap", "--install-commit", "abcd1234"],
        cwd=ROOT, capture_output=True, text=True, check=False, timeout=10,
    )
    assert result.returncode == 2
    assert "exact full selected commit" in result.stderr
    assert "Prepared product and section state:" not in result.stdout


def test_cleanup_cannot_hide_a_live_owned_process_by_removing_its_pid_file(tmp_path):
    root = tmp_path / "instance"
    (root / "data").mkdir(parents=True)
    (root / "config.toml").write_text("owned fixture")
    cli = tmp_path / "cli"
    cli.write_text(
        f"#!{sys.executable}\n"
        "import os, pathlib\n"
        "(pathlib.Path(os.environ['SAFEYOLO_CONFIG_DIR']) / 'data/proxy-process.json').unlink()\n"
    )
    cli.chmod(0o755)
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        (root / "data/proxy-process.json").write_text(json.dumps({"pid": process.pid}))
        failures = installed_sections.cleanup_instance(cli, root)
        assert not (root / "data/proxy-process.json").exists()
        assert any(f"owned process {process.pid} is still live" == error for error in failures)
        assert process.poll() is None
    finally:
        process.terminate()
        process.wait(timeout=5)


@pytest.fixture
def continuity_provider_snapshot(tmp_path):
    snapshot = tmp_path / "fixture.json"
    lease = {"resource": "slot", "state": "held",
             "holder_agent_id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
             "observed_at": 700_000, "valid_until": 1_000_000}
    snapshot.write_text(json.dumps({"leases": [lease]}))
    return snapshot, {"snapshot_sha256": continuity.sha(snapshot), "lease": {
        **lease, "provider": "fixture", "freshness": "fresh", "provenance": "provider_owned_lease",
    }}


@pytest.mark.parametrize("window,changes,accepted", [
    ((-2, -1), {}, True),
    ((0, 1), {"state": "unknown", "holder_agent_id": None, "freshness": "stale"}, True),
    ((-1, 0), {}, True),
    ((-1, 0), {"state": "unknown", "holder_agent_id": None, "freshness": "stale"}, True),
    ((-2, -1), {"state": "unknown", "holder_agent_id": None, "freshness": "unknown"}, False),
    ((-2, -1), {"state": "unknown", "holder_agent_id": None, "freshness": "stale"}, False),
    ((0, 1), {}, False),
    ((0, 1), {"freshness": "stale"}, False),
    ((-2, -1), {"holder_agent_id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, False),
    ((-2, -1), {"provenance": "agent_declared"}, False),
    ((-2, -1), {"observed_at": 700_001}, False),
    ((-2, -1), {"valid_until": 1_000_001}, False),
    ((-2, -1), {"resource": "other"}, False),
])
def test_continuity_provider_lease_preserves_ownership_and_expiry(
    tmp_path, monkeypatch, continuity_provider_snapshot, window, changes, accepted
):
    """Check fixture assertions against the native projection contract; no installed consumer runs."""
    snapshot, expected = continuity_provider_snapshot
    response = expected["lease"] | changes | {"private": "omit from selected operands"}
    monkeypatch.setattr(continuity, "json_request", lambda *args: (200, {"resource_leases": [response]}))
    clock = iter((1_000_000 + offset) / 1000 for offset in window)
    monkeypatch.setattr(continuity.time, "time", lambda: next(clock))
    observations = []
    output = tmp_path / "reports/installed-continuity.json"
    arguments = ("native_return", tmp_path / "bob.sock", "synthetic-token", snapshot,
                 expected, observations, output)
    if accepted:
        assert continuity.check_provider_lease(*arguments) == response
    else:
        with pytest.raises(AssertionError, match="native_return did not preserve provider-owned lease"):
            continuity.check_provider_lease(*arguments)
    report = json.loads(output.read_text())
    assert report["result"] == "installed_native_continuity_incomplete"
    assert report["provider_checks"] == observations
    assert observations[0]["lease"] == ({key: value for key, value in response.items() if key != "private"}
                                        if response["resource"] == "slot" else {})
    assert observations[0]["expected"] == expected


@pytest.mark.parametrize("status,body,changed_snapshot", [
    (503, None, False), (200, {"resource_leases": []}, False), (200, None, True),
])
def test_continuity_provider_failure_retains_operands(
    tmp_path, monkeypatch, continuity_provider_snapshot, status, body, changed_snapshot
):
    snapshot, expected = continuity_provider_snapshot
    if changed_snapshot:
        snapshot.write_text(snapshot.read_text() + "\n")
        body = {"resource_leases": [expected["lease"]]}
    monkeypatch.setattr(continuity, "json_request", lambda *args: (status, body))
    monkeypatch.setattr(continuity.time, "time", lambda: 999)
    output = tmp_path / "installed-continuity.json"
    with pytest.raises(AssertionError, match="native_restart did not preserve provider-owned lease"):
        continuity.check_provider_lease("native_restart", tmp_path / "bob.sock", "synthetic-token",
                                         snapshot, expected, [], output)
    observation, = json.loads(output.read_text())["provider_checks"]
    assert observation["status"] == status
    assert observation["snapshot_sha256"] == continuity.sha(snapshot)
    assert (observation["snapshot_sha256"] == expected["snapshot_sha256"]) is not changed_snapshot
    assert observation["lease"] == (expected["lease"] if changed_snapshot else {})


def test_archive_caller_retains_both_provider_reads_when_stdout_is_cropped(
    tmp_path, monkeypatch, continuity_provider_snapshot
):
    """Run the existing caller's failure path with controlled archive execution."""
    from tests import test_guest_acquisition as acquisition

    snapshot, expected = continuity_provider_snapshot
    archive = tmp_path / "host.tar.gz"
    archive.write_bytes(b"controlled archive boundary")
    monkeypatch.setenv("SAFEYOLO_TEST_HOST_ARCHIVE", str(archive))
    monkeypatch.setenv("SAFEYOLO_COORD_NATS_BINARY", str(tmp_path / "nats-server"))
    monkeypatch.setattr(acquisition, "compressed_archive", lambda: b"controlled guest")
    monkeypatch.setattr(continuity.time, "time", lambda: 999)
    rows = iter([expected["lease"], expected["lease"] | {"holder_agent_id": "wrong-owner"}])
    monkeypatch.setattr(continuity, "json_request", lambda *args: (200, {"resource_leases": [next(rows)]}))

    def failed_archive(command, **kwargs):
        assert command[0] == str(acquisition.REPO / "tests/blackbox/run-installed-package.sh")
        output = Path(kwargs["env"]["SAFEYOLO_BLACKBOX_ARTIFACTS_DIR"]) / "installed-continuity.json"
        observations = []
        continuity.check_provider_lease("native_restart", tmp_path / "bob.sock", "synthetic-token",
                                         snapshot, expected, observations, output)
        with pytest.raises(AssertionError, match="native_return did not preserve provider-owned lease"):
            continuity.check_provider_lease("native_return", tmp_path / "bob.sock", "synthetic-token",
                                             snapshot, expected, observations, output)
        return subprocess.CompletedProcess(
            command, 1, "initial operands\n" + "x" * 7000 + "\nstdout tail",
            "initial error\n" + "y" * 7000 + "\nreturn assertion failed",
        )

    monkeypatch.setattr(acquisition.subprocess, "run", failed_archive)
    caller = tmp_path / "caller"
    caller.mkdir()
    with pytest.raises(AssertionError, match="return assertion failed") as failure:
        acquisition.test_host_archive_smoke_runs_normal_native_guest_acquisition(
            ({}, [], {}, {}), caller, tmp_path / "guest-store")
    message = str(failure.value)
    assert "initial operands" not in message
    assert "initial error" not in message
    assert "stdout tail" in message
    assert message.endswith("return assertion failed")
    assert len(message) <= 12000
    report = json.loads((caller / "reports/installed-continuity.json").read_text())
    assert [row["stage"] for row in report["provider_checks"]] == ["native_restart", "native_return"]
    assert report["provider_checks"][0]["lease"] == expected["lease"]
    assert report["provider_checks"][1]["lease"]["holder_agent_id"] == "wrong-owner"


def test_continuity_keeps_nats_in_its_state_directory_with_a_valid_instance(tmp_path, monkeypatch):
    from safeyolo.coord import nats_runtime

    root = tmp_path / ("installed-native-continuity-" + "x" * 80)
    env = continuity.env_for(root)
    for key in ("SAFEYOLO_NATS_TEST_INSTANCE", "SAFEYOLO_COORD_DATA_DIR"):
        monkeypatch.setenv(key, env[key])
    assert nats_runtime.nats_root() == root / "data/coord/nats"
    assert env["SAFEYOLO_NATS_TEST_INSTANCE"] != continuity.env_for(root.with_name("peer"))["SAFEYOLO_NATS_TEST_INSTANCE"]


@pytest.mark.parametrize("platform", ["systrap", "vz"])
def test_lifecycle_owner_prepares_pinned_nats_on_independent_ports(monkeypatch, platform):
    """Exercise the real owner setup while stopping before its guest boot."""
    bundle = os.environ.get("SAFEYOLO_NATIVE_BUNDLE")
    nats = os.environ.get("SAFEYOLO_COORD_NATS_BINARY")
    if not bundle or not nats:
        pytest.skip("requires a native host bundle and pinned NATS binary")
    parent = Path(tempfile.mkdtemp(prefix="syv-", dir=Path.home()))
    source, owner = parent / "p", parent / "o"
    cli = str(source / "bin/safeyolo")
    original_checked = lifecycle.checked
    owner_nats = []

    class GuestBootBoundary(Exception):
        pass

    def checked(command, **kwargs):
        if command[1:3] == ["agent", "start"]:
            raise GuestBootBoundary
        if command[1:] == ["start"] or command[1:3] == ["coord", "start"]:
            assert (owner / "data/coord/nats/bin/2.14.5/nats-server").is_file(), (
                "owner needs the prepared NATS binary before native startup")
        result = original_checked(command, **kwargs)
        if command[1:3] == ["coord", "start"]:
            owner_nats.append(json.loads(result.stdout))
        return result

    monkeypatch.setenv("SAFEYOLO_BLACKBOX_PLATFORM", platform)
    monkeypatch.setenv("SAFEYOLO_LIFECYCLE_OWNER_ADMIN_PORT", "46375" if platform == "vz" else "0")
    monkeypatch.setenv("SAFEYOLO_NATS_TEST_INSTANCE", os.urandom(16).hex())
    monkeypatch.setenv("SAFEYOLO_CONFIG_DIR", str(source))
    monkeypatch.setenv("SAFEYOLO_COORD_DATA_DIR", str(source / "data/coord"))
    monkeypatch.delenv("SAFEYOLO_NATIVE_CONFIG_PATH", raising=False)
    monkeypatch.setattr(lifecycle, "checked", checked)
    try:
        original_checked([str(Path(bundle) / "install.sh"), "--instance-dir", str(source),
                          "--command-dir", str(source / "commands"), "--no-guest-download"])
        (source / "share").mkdir(exist_ok=True)
        primary_args = [cli, "--instance-dir", str(source), "coord", "start", "--binary", nats]
        if platform == "vz":
            primary_args += ["--client-port", "46370", "--monitor-port", "46372"]
        primary = original_checked(primary_args)
        before = original_checked([cli, "--instance-dir", str(source), "coord", "status"]).stdout
        upstream_ca = str(source / "certs/mitmproxy-ca-cert.pem")
        assert Path(upstream_ca).is_file()
        with pytest.raises(GuestBootBoundary):
            lifecycle.prepare_owner(cli, owner, source,
                                    {"parent_proxy": "", "upstream_ca_file": upstream_ca},
                                    str(source / "bin/safeyolo-proxy"), parent / "unused.json")
        assert tomllib.loads((owner / "config.toml").read_text())["upstream_ca_file"] == upstream_ca
        observed = json.loads(original_checked([cli, "--instance-dir", str(owner), "coord", "status"]).stdout)
        assert observed["state"] == "running", observed
        owner_status = observed["process"]
        primary_status = json.loads(primary.stdout)
        if platform == "vz":
            assert len(owner_nats) == 1
            assert owner_status["client_port"] == 46377
            assert owner_status["monitor_port"] == 46378
        else:
            assert owner_nats == []
        assert owner_status["pid"] != primary_status["pid"]
        assert {owner_status["client_port"], owner_status["monitor_port"]}.isdisjoint(
            {primary_status["client_port"], primary_status["monitor_port"]})
        binary = Path("data/coord/nats/bin/2.14.5/nats-server")
        assert (source / binary).read_bytes() == (owner / binary).read_bytes()
        assert (source / binary).stat().st_ino != (owner / binary).stat().st_ino
        assert original_checked([cli, "--instance-dir", str(source), "coord", "status"]).stdout == before
        assert installed_sections.cleanup_instance(Path(cli), owner, owner=True) == []
        assert original_checked([cli, "--instance-dir", str(source), "coord", "status"]).stdout == before
    finally:
        failures = []
        for root, is_owner in ((owner, True), (source, False)):
            if root.exists():
                failures += installed_sections.cleanup_instance(Path(cli), root, owner=is_owner)
        assert not failures, failures
    shutil.rmtree(parent)


@pytest.mark.parametrize("host,bind_host", [
    ("127.0.0.1", "127.0.0.1"),
    # Use Darwin's configured IPv6 loopback as the second bind address.
    ("::1", "::1") if sys.platform == "darwin" else ("127.0.0.2", "127.0.0.2"),
    ("127.0.0.2", "127.0.0.1"),
])
def test_continuity_tls_origin_uses_selected_bind_address_and_certificate(tmp_path, host, bind_host):
    family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
    with socket.socket(family) as reserve:
        reserve.bind((bind_host, 0))
        port = reserve.getsockname()[1]
    origin, root_cert = continuity.https_origin(tmp_path, host, port, bind_host)
    assert origin.server_address[:2] == (bind_host, port)
    thread = threading.Thread(target=origin.serve_forever)
    thread.start()
    context = ssl.create_default_context(cafile=root_cert)
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    try:
        with socket.create_connection((bind_host, port), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=host) as secured:
                connection = http.client.HTTPConnection(host, port, timeout=3)
                connection.sock = secured
                try:
                    connection.request("GET", "/selected-host")
                    response = connection.getresponse()
                    assert response.status == 200 and response.read() == continuity.BODY
                finally:
                    connection.close()
        wrong_host = "127.0.0.2" if host == "127.0.0.1" else "127.0.0.1"
        with socket.create_connection((bind_host, port), timeout=3) as raw:
            with pytest.raises(ssl.SSLCertVerificationError):
                context.wrap_socket(raw, server_hostname=wrong_host)
        with socket.create_connection((bind_host, port), timeout=3) as raw:
            with pytest.raises(ssl.SSLCertVerificationError):
                ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        assert [row["path"] for row in origin.seen] == ["/selected-host"]
    finally:
        origin.shutdown()
        origin.server_close()
        thread.join(timeout=3)
        assert not thread.is_alive()


def test_continuity_owned_parent_routes_only_its_tls_origin(tmp_path):
    tls_origin, root_cert = continuity.https_origin(tmp_path, "127.0.0.2", bind_host="127.0.0.1")
    origin = continuity.Origin(("127.0.0.1", 0))
    origin.tls_target = ("127.0.0.2", tls_origin.server_port)
    origin.tls_address = tls_origin.server_address
    threads = [threading.Thread(target=server.serve_forever) for server in (origin, tls_origin)]
    for thread in threads:
        thread.start()
    try:
        connection = http.client.HTTPSConnection(*origin.server_address, timeout=3,
                                                context=ssl.create_default_context(cafile=root_cert))
        connection.set_tunnel(*origin.tls_target)
        try:
            connection.request("GET", "/selected-tunnel")
            response = connection.getresponse()
            assert response.status == 200 and response.read() == continuity.BODY
        finally:
            connection.close()
        invalid = http.client.HTTPConnection(*origin.server_address, timeout=3)
        try:
            invalid.request("CONNECT", f"127.0.0.2:{tls_origin.server_port+1}")
            response = invalid.getresponse()
            assert response.status == 400
            response.read()
        finally:
            invalid.close()
        assert not origin.seen
        assert [row["path"] for row in tls_origin.seen] == ["/selected-tunnel"]
    finally:
        for server in (origin, tls_origin):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=3)
            assert not thread.is_alive()


def test_continuity_owned_parent_keeps_oauth_provider_separate():
    origin = continuity.Origin(("127.0.0.1", 0))
    oauth = continuity.Origin(("127.0.0.1", 0), oauth=True)
    origin.oauth_address = oauth.server_address
    threads = [threading.Thread(target=server.serve_forever) for server in (origin, oauth)]
    for thread in threads:
        thread.start()
    connection = http.client.HTTPConnection(*origin.server_address, timeout=3)
    try:
        connection.request("POST", f"http://127.0.0.1:{oauth.server_port}/oauth/token",
                           body=b"grant_type=refresh_token&refresh_token=synthetic-test")
        response = connection.getresponse()
        payload = json.loads(response.read())
        assert response.status == 200 and payload["access_token"] == "synthetic-r638-access-v1"
        assert len(oauth.seen) == 1 and oauth.seen[0]["path"] == "/oauth/token"
        assert oauth.seen[0]["body"] == b"grant_type=refresh_token&refresh_token=synthetic-test"
        assert not origin.seen
        connection.request("POST", f"http://127.0.0.2:{origin.server_port}/ordinary?item=one",
                           body=b"separate-origin-body")
        response = connection.getresponse()
        assert response.status == 200 and response.read() == continuity.BODY
        assert origin.seen == [{"method": "POST", "path": "/ordinary?item=one",
                                "body": b"separate-origin-body", "authorization": ""}]
        assert len(oauth.seen) == 1
    finally:
        connection.close()
        for server in (origin, oauth):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=3)
            assert not thread.is_alive()


@pytest.mark.parametrize("fault", [None, "root", "gid", "operator"])
def test_installed_identity_probe_checks_selected_uid_and_gid_maps(tmp_path, monkeypatch, fault):
    spec = importlib.util.spec_from_file_location("host_mapping_probe", ROOT / "tests/blackbox/host/identity/test_agent_identity.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "_CONFIG_DIR", tmp_path)
    agent = tmp_path / "agents" / module._AGENT_NAME
    agent.mkdir(parents=True)
    (agent / "userns.pid").write_text("173971")
    (tmp_path / "config.toml").write_text("[linux]\nuid_base=300000\ngid_base=500000\n")
    uid, gid = os.getuid(), os.getgid()
    values = {
        "/proc/173971/uid_map": f"0 {0 if fault == 'root' else 300000} 1000\n1000 {uid+1 if fault == 'operator' else uid} 1\n1001 301001 64535\n",
        "/proc/173971/gid_map": f"0 {300000 if fault == 'gid' else 500000} 1000\n1000 {gid} 1\n1001 501001 64535\n",
    }
    read, exists = Path.read_text, Path.exists
    monkeypatch.setattr(Path, "read_text", lambda path, *a, **kw: values[str(path)] if str(path) in values else read(path, *a, **kw))
    monkeypatch.setattr(Path, "exists", lambda path: str(path) in values or exists(path))
    if fault:
        with pytest.raises(AssertionError, match="differs from the selected"):
            module.TestRootlessUidMapping().test_sandbox_root_maps_to_subordinate_host_uid()
    else:
        module.TestRootlessUidMapping().test_sandbox_root_maps_to_subordinate_host_uid()


@pytest.mark.parametrize("primary_exit", [1, 2])
def test_continuity_inner_failure_survives_successful_outer_cleanup(
    tmp_path, installed_section_commands, primary_exit
):
    repository = installed_section_commands
    (repository / ".venv/bin").mkdir(parents=True)
    (repository / ".venv/bin/python").symlink_to(sys.executable)
    driver = repository / "tests/blackbox/installed_state_transition.py"
    driver.write_text(
        "import json, pathlib, sys\n"
        "args = dict(zip(sys.argv[2::2], sys.argv[3::2], strict=True))\n"
        "root = pathlib.Path(args['--config-dir'])\n"
        "root.mkdir(parents=True)\n"
        "pathlib.Path(args['--output']).write_text(json.dumps({\n"
        f" 'error_type': {'AssertionError' if primary_exit == 1 else 'PreparationError'!r}, 'error': 'original failure',\n"
        " 'cleanup': 'failed', 'cleanup_failures': ['inner owned marker remained'],\n"
        " 'runtime_markers': [{'path': str(root / 'data/ready.json'), 'present': True, 'identity': 'stopped'}]}))\n"
        f"sys.exit({primary_exit})\n"
    )
    directory, artifacts = tmp_path / "installed", tmp_path / "artifacts"
    assert installed_sections.run_sections(
        "systrap", ("continuity", "isolation"), repository, "a" * 40, directory, artifacts
    ) == 2
    report = json.loads((artifacts / "installed-sections.json").read_text())
    row, = report["sections"]
    assert row["exit"] == primary_exit and row["result"] == "cleanup_failure"
    assert row["continuity"]["error"] == "original failure"
    assert row["continuity"]["error_type"] == ("AssertionError" if primary_exit == 1 else "PreparationError")
    assert row["continuity"]["runtime_markers"][0]["identity"] == "stopped"
    assert row["cleanup_failures"] == ["inner owned marker remained"]
    assert not (directory / "isolation").exists()


@pytest.mark.parametrize("primary_exit", [0, 1, 2])
def test_continuity_missing_report_is_an_observation_gap_with_clean_outer_state(
    tmp_path, installed_section_commands, primary_exit
):
    repository = installed_section_commands
    (repository / ".venv/bin").mkdir(parents=True)
    (repository / ".venv/bin/python").symlink_to(sys.executable)
    driver = repository / "tests/blackbox/installed_state_transition.py"
    driver.write_text(f"import sys; sys.exit({primary_exit})\n")
    directory, artifacts = tmp_path / "installed", tmp_path / "artifacts"
    assert installed_sections.run_sections(
        "systrap", ("continuity", "isolation"), repository, "a" * 40, directory, artifacts
    ) == (primary_exit or 2)
    report = json.loads((artifacts / "installed-sections.json").read_text())
    first, second = report["sections"]
    assert first["exit"] == (primary_exit or 2)
    assert first["cleanup"] == "stopped" and not first["cleanup_failures"]
    assert first["continuity"]["observation_error"]
    assert second["result"] == "passed"



def test_operator_terminal_keeps_json_out_of_real_pty_and_independent_shell(tmp_path):
    cli = tmp_path / "terminal-cli"
    cli.write_text(f"#!{sys.executable}\n" + r"""
import json, os, pathlib, sys, tty
args = sys.argv[1:]
assert args[0] == '--instance-dir'
root = pathlib.Path(args[1])
words = args[2:]
structured = words[0] == '--json'
if structured:
    words.pop(0)
assert words.pop(0) == 'agent'
action = words[0]
with (root / 'calls.jsonl').open('a') as log:
    log.write(json.dumps({'action': action, 'json': structured}) + '\n')
if action == 'status':
    assert structured
    print(json.dumps({'agent_state': 'running', 'agent_id': 'ag-worker',
                      'run_id': 'run-before', 'launch_id': 'launch-before'}))
elif action == 'attach':
    assert not structured
    tty.setraw(0)
    print('owned-terminal-marker', flush=True)
    assert os.read(0, 2) == b'\x02d'
elif action == 'shell':
    assert not structured
    print(os.getpid())
    print(1000)
else:
    assert action in ('configure', 'start')
""")
    cli.chmod(0o755)
    result = installed_access.operator_terminal(str(cli), tmp_path, "worker", "owned-terminal-marker")
    assert result["detached_command_running"] and result["shell_uid"] == 1000
    assert (result["agent_id"], result["run_id"], result["launch_id"]) == (
        "ag-worker", "run-before", "launch-before")
    calls = [json.loads(line) for line in (tmp_path / "calls.jsonl").read_text().splitlines()]
    assert [row["action"] for row in calls] == ["configure", "start", "status", "attach", "shell", "status"]
    assert all(row["json"] == (row["action"] == "status") for row in calls)


@pytest.mark.parametrize("platform", ["systrap", "vz"])
@pytest.mark.parametrize("same_run", [False, True])
def test_operator_restart_reads_json_status_and_rejects_reused_runs(tmp_path, monkeypatch, platform, same_run):
    (tmp_path / "data").mkdir()
    (tmp_path / "data/instance_id").write_text("owned-instance\n")
    (tmp_path / "policy.toml").write_text("unchanged policy\n")
    calls, status_calls = [], []

    def command(arguments, **_kwargs):
        assert arguments[:3] == ["selected-cli", "--instance-dir", str(tmp_path)]
        words = arguments[3:]
        calls.append(words)
        if words[0] == "--json":
            assert words[1:] == ["agent", "status", "worker"]
            status_calls.append(words)
            value = ({"runtime_state": "stopped"} if len(status_calls) == 1 else {
                "runtime_state": "running", "agent_id": "ag-worker",
                "run_id": "run-before" if same_run else "run-after"})
            return SimpleNamespace(stdout=json.dumps(value))
        assert words[:2] in (["agent", "stop"], ["agent", "start"], ["coord", "start"]) or words in (["stop"], ["start"])
        return SimpleNamespace(stdout="")

    def attach(arguments, **_kwargs):
        assert arguments[3:] == ["agent", "attach", "worker"]
        return SimpleNamespace(returncode=1, stderr="terminal is stopped")

    monkeypatch.setattr(installed_access, "checked", command)
    monkeypatch.setattr(installed_access.subprocess, "run", attach)
    monkeypatch.setattr(installed_access, "prepare_guest_tests", lambda *_args: None)
    monkeypatch.setattr(installed_access, "guest", lambda *_args, **_kwargs: {"retained": True})
    sinkhole = SimpleNamespace(get_requests=lambda: [
        SimpleNamespace(host="api.github.com", path=f"/installed-flow/marker-{phase}/worker")
        for phase in ("before", "after")])
    terminal = {"agent_id": "ag-worker", "run_id": "run-before"}
    if same_run:
        with pytest.raises(AssertionError, match="restart reused the stopped guest run"):
            installed_access.operator_restart("selected-cli", tmp_path, "worker", "marker", terminal, sinkhole, platform=platform)
    else:
        result = installed_access.operator_restart(
            "selected-cli", tmp_path, "worker", "marker", terminal, sinkhole, platform=platform)
        assert result["before_run_id"] != result["after_run_id"]
        assert result["retained_coord"] == {"retained": True} and result["allowed_origin_deliveries"] == 2
    assert len(status_calls) == 2
    nats = [words for words in calls if words[:2] == ["coord", "start"]]
    assert nats == ([["coord", "start", "--client-port", "46370", "--monitor-port", "46372"]] if platform == "vz" else [])
