"""Offline recovery through the native host CLI and real terminal prompts."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import tomlkit

from tests.proxy_contracts.test_native_coord_operator import POLICY, terminal, wait_terminal_exit
from tests.proxy_contracts.test_native_human_cli import discovery_cli, discovery_command, selected_cli
from tests.proxy_contracts.test_native_policy_cli import native_instance


def offline_instance(tmp_path):
    root = tmp_path / "offline instance"
    discovery_cli(root, "init")
    config = root / "config.toml"
    config.write_text(config.read_text().replace("admin_port = 9090", "admin_port = 0"))
    return SimpleNamespace(
        root=root,
        environment=dict(os.environ, SAFEYOLO_DANGEROUSLY_ALLOW_ROOT="1", SAFEYOLO_NATS_TEST_INSTANCE=str(root)),
    )


def failed_flow():
    return {
        "schema_version": 2, "kind": "traffic", "event": "traffic.flow", "severity": "medium",
        "summary": "private audit text", "ts": "2026-01-01T00:00:00Z", "request_id": "req-" + "a" * 32,
        "details": {"instance_id": "instance", "runtime_id": "runtime", "client_connection_id": "connection",
                    "first_failure": {"component": "proxy", "stage": "dns", "category": "timed_out", "elapsed_ms": 52}},
    }


def test_capture_and_classification_are_private_and_read_only(tmp_path):
    root = offline_instance(tmp_path).root
    dest = tmp_path / "case"
    flow = failed_flow()
    (root / "logs/audit.jsonl").write_text(json.dumps(flow) + "\ninvalid row\n")
    plain = json.loads(discovery_command(root, "doctor", "--json").stdout)
    report = json.loads(discovery_command(
        root, "doctor", "--symptom", "TLS handshake failed secret-marker", "--capture", str(dest), "--json",
    ).stdout)
    assert report["symptom"]["topic"] == "upstream"
    assert plain["troubleshooting"] == report["troubleshooting"]
    assert plain["troubleshooting"]["action"] == "start"
    assert not (root / "data/proxy-process.json").exists()
    assert dest.stat().st_mode & 0o777 == 0o700
    before = dest / "before.json"
    assert before.stat().st_mode & 0o777 == 0o600
    saved = before.read_text()
    assert json.loads(saved)["build"] == report["build"]
    audit = json.loads(saved)["audit"]
    assert audit["state"] == "partial" and audit["invalid_rows"] == 1
    fact, = audit["traffic"]
    assert fact["finding"] == "failure" and fact["stage"] == "dns" and fact["category"] == "timed_out"
    assert fact["ts"] == flow["ts"] and fact["request_id"] == flow["request_id"]
    assert fact["instance_id"] == "instance" and fact["runtime_id"] == "runtime"
    assert "serving" not in {row["id"] for row in plain["checks"]}
    assert "private audit text" not in saved
    assert all(value not in saved for value in [
        "secret-marker", '"details"', (root / "data/admin_token").read_text().strip(),
    ])
    assert discovery_command(root, "doctor", "--capture", str(dest)).returncode
    assert before.read_text() == saved
    assert discovery_command(root, "doctor", "--recover", "--json").returncode
    assert "needs a terminal" in discovery_command(root, "doctor", "--recover").stderr
    (root / "policy.toml").write_text("not valid toml")
    broken = json.loads(discovery_command(root, "doctor", "--json").stdout)
    assert broken["troubleshooting"]["action"] is None
    assert not (root / "data/proxy-process.json").exists()


def test_stalled_admin_streams_findings_before_timeout(tmp_path):
    instance = offline_instance(tmp_path)
    config = instance.root / "config.toml"
    with socket.socket() as admin:
        admin.bind(("127.0.0.1", 0))
        admin.listen()
        config.write_text(config.read_text().replace("admin_port = 0", f"admin_port = {admin.getsockname()[1]}"))
        command = [selected_cli(), "--instance-dir", instance.root, "doctor"]
        with terminal(instance, command=command) as (process, _, until):
            # Drain progress before accepting: a full macOS PTY can otherwise
            # block Doctor before it reaches the Admin connection.
            output = until(b"Checking Admin API", timeout=8)
            admin.settimeout(2)
            with admin.accept()[0]:
                assert b"commit=" in output and b"Configuration" in output and b"Proxy process" in output
                assert process.poll() is None
                process.send_signal(signal.SIGINT)
                process.wait(timeout=3)


def test_doctor_checks_admin_identity_and_each_listener_independently(tmp_path):
    with native_instance(tmp_path, source=POLICY, agent_api=True,
                         extra_config='tls_ca_file="certs/mitmproxy-ca.pem"\n',
                         source_fixture=True, guest_assets=False) as instance:
        ready = instance.root / "data/ready.json"
        token = instance.root / "data/admin_token"
        marker, original = json.loads(ready.read_text()), token.read_bytes()

        def observe(failure):
            dest = tmp_path / failure
            report = json.loads(instance.cli("doctor", "--capture", str(dest)).stdout)
            checks = {row["id"]: row for row in report["checks"]}
            assert report["troubleshooting"]["action"] is None
            assert checks["certificate"]["status"] == "pass"
            assert checks["admin"]["details"]["failure"] == failure
            assert checks["coord"]["status"] == "skip"
            saved = json.loads((dest / "before.json").read_text())
            assert next(r for r in saved["checks"] if r["id"] == "admin")["failure"] == failure
            return checks["pipeline"]

        try:
            ready.write_text(json.dumps(dict(marker, pid=marker["pid"] + 1)))
            assert observe("stale_readiness")["details"]["responsive"]
            ready.write_text(json.dumps(dict(marker, instance_id="another-runtime")))
            assert observe("identity_mismatch")["details"]["responsive"]
            config = instance.root / "config.toml"
            original_config = config.read_text()
            settings = tomlkit.parse(original_config)
            ready.write_text(json.dumps(marker))
            settings["reload_id"] = "pending-listener-update"
            try:
                config.write_text(tomlkit.dumps(settings))
                dest = tmp_path / "listeners"
                pending = json.loads(instance.cli("doctor", "--capture", str(dest)).stdout)
                checks = {row["id"]: row for row in pending["checks"]}
                assert checks["admin"]["status"] == "warn"
                assert checks["pipeline"]["status"] == "pass"
                assert "after reload" in pending["troubleshooting"]["finding"]
                assert pending["troubleshooting"]["action"] is None
                saved = json.loads((dest / "before.json").read_text())
                admin = next(row for row in saved["checks"] if row["id"] == "admin")
                assert admin["listener_update_acknowledged"] is False
            finally:
                config.write_text(original_config)
            settings = tomlkit.parse(original_config)
            settings["admin_port"] = marker["admin_port"]
            try:
                config.write_text(tomlkit.dumps(settings))
                ready.unlink()
                assert observe("identity_unverified")["details"]["responsive"]
            finally:
                config.write_text(original_config)
            ready.write_text(json.dumps(marker))
            token.write_text("invalid-test-admin-token")
            bob = Path(instance.paths["bob"])
            moved = bob.rename(bob.with_suffix(".offline"))
            try:
                pipeline = observe("authentication")
                assert pipeline["status"] == "warn"
                outcomes = {r["agent"]: r["probe_outcome"] for r in pipeline["details"]["agents"]}
                assert outcomes == {"alice": "responded", "bob": "socket_missing"}
                with terminal(instance, ["doctor", "--recover"]) as (process, fd, until):
                    output = until(b"Only some listeners returned HTTP")
                    assert b"Admin rejected authentication (HTTP 401)" in output
                    assert b"invalid-test-admin-token" not in output
                    wait_terminal_exit(process, fd, bytearray(), timeout=5)
            finally:
                moved.rename(bob)
        finally:
            ready.write_text(json.dumps(marker))
            token.write_bytes(original)
        restored = json.loads(instance.cli("doctor").stdout)
        checks = {row["id"]: row for row in restored["checks"]}
        assert checks["admin"]["status"] == checks["pipeline"]["status"] == "pass"
        assert checks["process"]["details"]["pid"] == marker["pid"]


def test_decline_and_stale_review(tmp_path):
    instance = offline_instance(tmp_path)
    root = instance.root
    for answer in (b"\r", b"y\r"):
        command = [selected_cli(), "--instance-dir", root, "doctor", "--recover"]
        with terminal(instance, command=command) as (process, descriptor, until):
            preview = until(b"q to cancel]")
            assert b"Sandboxes stay running" in preview and b"Private evidence" in preview
            if answer == b"y\r":
                (root / "data/proxy-process.json").write_text("{}")
            os.write(descriptor, answer)
            until(b"Recovery declined" if answer == b"\r" else b"Recovery did not complete")
            wait_terminal_exit(process, descriptor, bytearray(), timeout=5)
        if answer == b"\r":
            assert not list((root / "logs").glob("doctor-*"))
    recovery = json.loads(next((root / "logs").glob("doctor-*/after.json")).read_text())["recovery"]
    assert not recovery["command_completed"]
    assert recovery["failure_reason"] == "ownership_unverified"
    assert recovery["force_confirmed"] is None


@pytest.mark.parametrize("filename", ["policy.toml", "config.toml"])
def test_doctor_refuses_changed_recovery_inputs(tmp_path, filename):
    instance = offline_instance(tmp_path)
    root = instance.root
    command = [selected_cli(), "--instance-dir", root, "doctor", "--recover"]
    with terminal(instance, command=command) as (process, descriptor, until):
        until(b"Proceed with proxy start?")
        with (root / filename).open("a") as stream:
            stream.write("\n# private review edit\n")
        os.write(descriptor, b"y\r")
        until(b"configuration or policy changed")
        assert wait_terminal_exit(process, descriptor, bytearray(), timeout=5) != 0
    after = next((root / "logs").glob("doctor-*/after.json")).read_text()
    assert json.loads(after)["recovery"]["failure_reason"] == "configuration_changed"
    assert "private review edit" not in after
    assert not (root / "data/proxy-process.json").exists()


@pytest.mark.skipif(not shutil.which("jq"), reason="requires jq")
def test_logs_help_queries_run_offline(tmp_path):
    root = offline_instance(tmp_path).root
    page = discovery_cli(root, "logs", "help")
    assert page == discovery_cli(root, "logs", "--help")
    for family in ("admin", "agent", "coord", "gateway", "network", "ops", "security", "traffic"):
        assert family + "." in page
    flow = failed_flow()
    progress = dict(flow, event="traffic.response_progress", details={
        "instance_id": "instance", "runtime_id": "runtime", "client_connection_id": "connection",
        "phase": "terminal", "upstream_status": 200, "headers_unix_ms": 1, "elapsed_ms": 10,
        "last_progress_age_ms": 10, "upstream_body_bytes": 0, "downstream_body_bytes": 0,
        "upstream_protocol": "aborted", "downstream_body": "unobserved", "client_receipt": "unknown",
    })
    (root / "logs/audit.jsonl").write_text(json.dumps(flow) + "\n" + json.dumps(progress) + "\n")
    queries = [line for line in page.splitlines() if line.startswith("safeyolo logs --raw")]
    assert len(queries) == 3
    for index, query in enumerate(queries):
        command, jq = query.split(" | jq ", 1)
        raw = discovery_cli(root, *shlex.split(command)[1:])
        result = subprocess.run(["jq", "-c", *shlex.split(jq)], input=raw, text=True, capture_output=True, check=True)
        if index == 0:
            assert [json.loads(line) for line in result.stdout.splitlines()] == [
                ["traffic.flow", 1], ["traffic.response_progress", 1],
            ]
        elif index == 1:
            assert json.loads(result.stdout) == flow["details"]["first_failure"]
        else:
            assert json.loads(result.stdout) == [flow["request_id"], "terminal"]


@pytest.mark.skipif(not os.getenv("SAFEYOLO_COORD_NATS_BINARY"), reason="requires pinned NATS")
def test_recover_then_force_stalled_services(tmp_path):
    instance = offline_instance(tmp_path)
    root = instance.root
    with tempfile.TemporaryDirectory(prefix="doctor-") as directory:
        config = root / "config.toml"
        listener = f'listeners = [{{agent_id="alice",source_id="192.0.2.1",socket_path="{directory}/live.sock"}}]'
        config.write_text(config.read_text().replace("listeners = []", listener))
        exercise_recovery(instance)


def exercise_recovery(instance):
    root = instance.root
    (root / "bin").mkdir()
    proxy = selected_cli().with_name("safeyolo-proxy")
    (root / "bin/safeyolo-proxy").symlink_to(proxy.resolve())
    (root / "bin/safeyolo").symlink_to(selected_cli().resolve())
    nats = root / "data/coord/nats"
    binary = nats / "bin/2.14.5/nats-server"
    binary.parent.mkdir(parents=True)
    shutil.copy2(os.environ["SAFEYOLO_COORD_NATS_BINARY"], binary)
    try:
        with terminal(instance, ["doctor", "--recover"]) as (process, descriptor, until):
            until(b"Proceed with proxy start?")
            os.write(descriptor, b"y\r")
            until(b"Verified the proxy process and Admin API", timeout=30)
            wait_terminal_exit(process, descriptor, bytearray(), timeout=5)
        directory, = (root / "logs").glob("doctor-*")
        assert json.loads((directory / "before.json").read_text())["proposed_action"] == "start"
        assert json.loads((directory / "after.json").read_text())["recovery"]["proxy_and_admin_verified"]
        proxy_record = root / "data/proxy-process.json"
        broker_record = nats / "process.json"
        before_pid = json.loads(proxy_record.read_text())["pid"]
        before_broker = broker_record.read_bytes()
        # A missing dynamic Admin port leaves the owned proxy alive.
        ready = root / "data/ready.json"
        saved = ready.read_bytes()
        ready.unlink()
        healthy = json.loads(discovery_command(root, "doctor", "--json").stdout)
        assert healthy["troubleshooting"]["action"] is None
        checks = {c["id"]: c for c in healthy["checks"]}
        assert checks["pipeline"]["details"]["responsive"]
        assert checks["admin"]["status"] == "fail"
        assert checks["admin"]["details"]["failure"] == "missing_readiness"
        with socket.socket() as stalled:
            stalled.bind(("127.0.0.1", 0))
            stalled.listen()
            ready.write_text(json.dumps(dict(json.loads(saved), admin_port=stalled.getsockname()[1])))
            timed_out = json.loads(discovery_command(root, "doctor", "--json").stdout)
            assert timed_out["troubleshooting"]["action"] is None
            by_id = {c["id"]: c for c in timed_out["checks"]}
            assert by_id["admin"]["details"]["failure"] == "timeout"
            assert by_id["pipeline"]["details"]["responsive"]
        ready.unlink()
        os.kill(before_pid, signal.SIGSTOP)
        # Change the policy after its check but before Doctor finishes the
        # two-second listener probe. Taking the first digest at the prompt
        # would silently accept the new file.
        with terminal(instance, ["doctor", "--recover"]) as (process, descriptor, until):
            until(b"Checking independent local request path", timeout=15)
            with (root / "policy.toml").open("a") as stream:
                stream.write("\n# edited during diagnosis\n")
            output = until(b"configuration or policy changed", timeout=10)
            assert b"Proceed with proxy restart?" not in output
            assert wait_terminal_exit(process, descriptor, bytearray(), timeout=5) != 0
        with terminal(instance, ["doctor", "--recover"]) as (process, descriptor, until):
            preview = until(b"Proceed with proxy restart?", timeout=15)
            assert b"Sandboxes stay running" in preview
            os.kill(before_pid, signal.SIGCONT)
            os.write(descriptor, b"y\r")
            until(b"No service was changed.", timeout=15)
        assert json.loads(proxy_record.read_text())["pid"] == before_pid
        assert broker_record.read_bytes() == before_broker
        os.kill(before_pid, signal.SIGSTOP)
        with terminal(instance, ["doctor", "--recover"]) as (process, descriptor, until):
            until(b"Proceed with proxy restart?", timeout=15)
            os.write(descriptor, b"y\r")
            # Permit a graceful exit only once the reviewed proxy actually receives TERM.
            deadline = time.monotonic() + 10
            status = Path(f"/proc/{before_pid}/status")
            if not status.exists():
                # On macOS allow the two-second listener recheck to expire.
                time.sleep(3)
            while status.exists():
                fields = dict(line.split(":", 1) for line in status.read_text().splitlines())
                if int(fields["ShdPnd"], 16) & (1 << (signal.SIGTERM - 1)):
                    break
                assert time.monotonic() < deadline
                time.sleep(0.02)
            os.kill(before_pid, signal.SIGCONT)
            until(b"Verified the proxy process and Admin API", timeout=30)
            wait_terminal_exit(process, descriptor, bytearray(), timeout=5)
        assert json.loads(proxy_record.read_text())["pid"] != before_pid
        assert broker_record.read_bytes() == before_broker
        exercise_proxy_only_force(instance, proxy_record, broker_record)
        # A copied record alone must never authorize a signal across instances.
        other = root.parent / "other"
        discovery_cli(other, "init")
        shutil.copy2(proxy_record, other / "data/proxy-process.json")
        refused = discovery_command(other, "stop", "--force")
        assert refused.returncode and "proxy ownership is unverified" in refused.stderr
        assert json.loads(discovery_cli(root, "status", "--json"))["proxy_state"] == "running"
        for path in (proxy_record, broker_record):
            os.kill(json.loads(path.read_text())["pid"], signal.SIGSTOP)
        failed = discovery_command(root, "stop")
        assert failed.returncode and "stop --force" in failed.stderr and str(root) in failed.stderr
        stopped = json.loads(discovery_cli(root, "stop", "--force", "--json"))
        assert stopped["agents"] == "unchanged"
        assert stopped["proxy_state"] == stopped["nats_state"] == "stopped"
        assert not (nats / "process.json").exists()
        discovery_cli(root, "stop", "--force", "--all")
    finally:
        discovery_command(root, "stop", "--force")


def exercise_proxy_only_force(instance, proxy_record, broker_record):
    old_pid = json.loads(proxy_record.read_text())["pid"]
    broker = broker_record.read_bytes()
    policy = instance.root / "policy.toml"
    os.kill(old_pid, signal.SIGSTOP)
    for case in ("decline", "changed", "accept"):
        directory = instance.root / case
        with terminal(instance, ["doctor", "--recover", "--capture", str(directory)]) as (process, fd, until):
            until(b"Proceed with proxy restart?", timeout=18)
            os.write(fd, b"y\r")
            warning = until(b"Force-restart only this proxy?", timeout=18)
            assert b"in-flight requests" in warning and b"NATS and agent sandboxes" in warning
            assert (directory / "before.json").is_file()
            if case == "changed":
                with policy.open("a") as stream:
                    stream.write("\n# concurrent edit\n")
            os.write(fd, b"\r" if case == "decline" else b"y\r")
            until({"decline": b"No force applied", "changed": b"configuration or policy changed",
                   "accept": b"Verified the proxy process and Admin API"}[case], timeout=35)
            code = wait_terminal_exit(process, fd, bytearray(), timeout=5)
        recovery = json.loads((directory / "after.json").read_text())["recovery"]
        assert recovery["graceful_shutdown_timed_out"] and recovery["force_confirmed"] == (case != "decline")
        assert recovery["failure_reason"] == {
            "decline": "shutdown_timeout", "changed": "configuration_changed", "accept": None,
        }[case]
        assert recovery["proxy_and_admin_verified"] == (case == "accept")
        assert broker_record.read_bytes() == broker
        assert (json.loads(proxy_record.read_text())["pid"] != old_pid) == (case == "accept")
        if case != "accept":
            assert code != 0
            os.kill(old_pid, 0)


def test_doctor_reports_gaps_separately_from_live_service_health(tmp_path):
    instance = offline_instance(tmp_path)
    root = instance.root
    audit = root / "logs/audit.jsonl"

    def report():
        return json.loads(discovery_command(root, "doctor", "--json").stdout)

    missing = report()
    assert missing["audit"]["state"] == "missing" and "missing" in missing["audit"]["notice"]
    audit.touch()
    empty = report()
    assert empty["audit"]["valid_rows"] == 0 and "notice" not in empty["audit"]
    event = {
        "schema_version": 2, "kind": "ops", "event": "ops.policy_error", "severity": "high",
        "summary": "private error", "ts": "2026-01-01T00:00:00Z",
        "details": {"native_watcher": "failed", "runtime_id": "previous", "error": "private error"},
    }
    resource = dict(event, event="ops.resource_condition", details={
        "condition": "memory_pressure", "state": "entered", "runtime_id": "previous",
    })
    recovered = dict(resource, details=dict(resource["details"], state="recovered"))
    audit.write_text("invalid record\n" + "".join(json.dumps(e) + "\n" for e in [event, resource, recovered]))
    partial = report()
    history = partial["audit"]["recorded_conditions"]
    assert history["policy_reload"] == {"state": "failed", "runtime_id": "previous", "ts": event["ts"]}
    assert history["memory_pressure"]["state"] == "recovered"
    assert "private error" not in json.dumps(partial["audit"])
    assert "Some audit rows" in partial["audit"]["notice"]
    with terminal(instance, command=[selected_cli(), "--instance-dir", root, "doctor"]) as (process, master, until):
        output = until(b"failed policy reload")
        assert b"Some audit rows" in output and b"private error" not in output
        assert wait_terminal_exit(process, master, bytearray(), timeout=6) in (0, 1)
    audit.write_text((json.dumps(event) + "\n") * 1800)
    limited = report()
    assert limited["audit"]["prefix_omitted"] and "--lines" in limited["audit"]["notice"]
    assert all(r["troubleshooting"]["action"] == missing["troubleshooting"]["action"]
               for r in [empty, partial, limited])


def test_scoped_progress_lookup_explains_omissions_and_conflicts(tmp_path):
    root = offline_instance(tmp_path).root
    audit = root / "logs/audit.jsonl"
    request = failed_flow()
    progress = dict(request, event="traffic.response_progress", agent="alice", details={
        "instance_id": "instance", "runtime_id": "runtime", "client_connection_id": "connection",
        "phase": "terminal", "upstream_status": 200, "prepared_status": 200,
        "headers_unix_ms": 1, "elapsed_ms": 10, "last_progress_age_ms": 10,
        "upstream_body_bytes": 0, "downstream_body_bytes": 0, "upstream_protocol": "complete",
        "downstream_body": "complete", "client_receipt": "unknown",
        "sandbox_run": {"agent": "alice", "agent_id": "alice-id", "run_id": "a" * 32},
    })
    args = ("logs", "request", request["request_id"], "--agent", "alice", "--instance", "instance",
            "--runtime", "runtime", "--sandbox-run", "a" * 32)
    unrelated = dict(progress, request_id="req-" + "b" * 32)
    audit.write_text(json.dumps(progress) + "\n" + json.dumps(unrelated) + "\n")
    clipped = json.loads(discovery_cli(root, *args, "--lines", "1", "--json"))
    assert not clipped["records"] and "larger --lines" in clipped["search"]["notice"]
    full = json.loads(discovery_cli(root, *args, "--json"))
    item, = full["diagnoses"]
    assert item["id"] == "response.empty"
    assert item["conclusion"] in discovery_cli(root, *args)
    assert any(link["field"] == "details.client_connection_id" for link in full["links"])
    other = dict(progress, details=dict(progress["details"], sandbox_run={
        "agent": "alice", "agent_id": "alice-id", "run_id": "b" * 32,
    }))
    audit.write_text(json.dumps(progress) + "\n" + json.dumps(other) + "\n")
    conflict = json.loads(discovery_cli(root, *args, "--json"))
    assert "Conflicting" in conflict["search"]["notice"] and not conflict.get("diagnoses")
