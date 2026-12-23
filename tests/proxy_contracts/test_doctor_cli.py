"""Doctor observes current decisions and retained storage without repairing it."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
from pathlib import Path

import pytest
import tomlkit

from tests.proxy_contracts.harness import request
from tests.proxy_contracts.scenarios import origin_server, wait_for_reserved_audit
from tests.proxy_contracts.test_first_agent_launch import CREDENTIAL_RETRY_POLICY
from tests.proxy_contracts.test_native_coord_operator import terminal, wait_terminal_exit
from tests.proxy_contracts.test_native_policy_cli import native_inputs, native_instance, restarted_proxy

DOCTOR_HOST_BINARIES = ("safeyolo", "safeyolo-proxy")


def doctor_instance(directory, *args, **kwargs):
    source_fixture = not bool(os.environ.get("SAFEYOLO_NATIVE_BUNDLE"))
    return native_instance(
        directory,
        *args,
        source_fixture=source_fixture,
        link_binaries=source_fixture,
        guest_assets=not source_fixture,
        host_binaries=DOCTOR_HOST_BINARIES,
        **kwargs,
    )


def checks(report):
    assert sum(report["counts"].values()) == len(report["checks"])
    assert report["exit_code"] == int(report["counts"]["fail"] + report["counts"]["unknown"] > 0)
    return {row["name"]: row for row in report["checks"]}


def test_doctor_names_missing_listeners_without_claiming_requests_were_probed(tmp_path):
    with doctor_instance(tmp_path, agent_addresses={}) as instance:
        result = instance.cli("doctor")
        report = json.loads(result.stdout)
        assert result.returncode == report["exit_code"]
        pipeline = checks(report)["Request pipeline and egress controls"]
        assert pipeline["status"] == "warn" and pipeline["details"]["agents"] == []
        assert "no requests were probed" in pipeline["message"]
        assert "agent launch" in pipeline["next_action"]
        with terminal(instance, ["doctor"]) as (process, master, until):
            output = until(b"Overall:")
            assert b"no requests were probed" in output and b"agent launch" in output
            assert b"Inspect failed pipeline findings" not in output
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) in (0, 1)


def test_doctor_surfaces_current_pending_decisions_and_keeps_review_read_only(tmp_path):
    with origin_server() as origin, doctor_instance(tmp_path, source=CREDENTIAL_RETRY_POLICY) as instance:
        def report():
            result = instance.cli("doctor")
            value = json.loads(result.stdout)
            assert result.returncode == value["exit_code"]
            return checks(value)

        assert report()["Pending approvals"]["status"] == "pass"
        target = f"http://127.0.0.1:{origin.server_address[1]}/doctor"
        assert request(instance.paths["alice"], target,
                       headers={"Authorization": "Bearer first-launch-key"})[0] == 428
        pending = instance.admin("GET", "/admin/approvals")["approvals"]
        policy = instance.policy.read_bytes()
        approval = report()["Pending approvals"]
        assert approval["status"] == "warn" and approval["details"]["count"] == 1
        assert "watch" in approval["next_action"] and str(instance.root) in approval["next_action"]
        with terminal(instance, ["doctor"]) as (process, master, until):
            output = until(b"Overall:")
            assert b"WARN" in output and b"1 pending operator decisions" in output
            assert b"first-launch-key" not in output and b"request_id" not in output
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) in (0, 1)
        assert instance.policy.read_bytes() == policy and origin.accepts == 0
        assert instance.admin("GET", "/admin/approvals")["approvals"] == pending


def test_doctor_inspects_selected_storage_without_creating_or_repairing_it(tmp_path):
    binary = native_inputs()[0] / "safeyolo"
    root = tmp_path / "instance with spaces"
    subprocess.run([str(binary), "--dangerously-allow-root", "--instance-dir", str(root), "init"],
                   capture_output=True, text=True, check=True, timeout=15)
    audit = tmp_path / "separate audit" / "current.jsonl"
    database = tmp_path / "separate flows" / "current.sqlite3"
    config = root / "config.toml"
    settings = tomlkit.parse(config.read_text())
    settings.update(audit_log_path=str(audit), flow_store_db_path=str(database), flow_store_enabled=False)
    config.write_text(tomlkit.dumps(settings))
    original = config.read_bytes(), (root / "policy.toml").read_bytes()

    def report():
        result = subprocess.run([str(binary), "--instance-dir", str(root), "doctor", "--json"],
                                capture_output=True, text=True, timeout=15)
        value = json.loads(result.stdout)
        assert result.returncode == value["exit_code"]
        return checks(value)

    absent = report()
    assert absent["Local logs"]["status"] == "pass"
    assert absent["Local logs"]["details"]["bytes"] is None
    assert absent["Retained flow store"]["details"]["exists"] is False
    assert not audit.parent.exists() and not database.parent.exists()
    audit.parent.mkdir()
    # Sparse input exercises the inherited 100 MB warning without allocating it.
    with audit.open("wb") as stream:
        stream.truncate(100_000_001)
    database.parent.mkdir()
    with sqlite3.connect(database) as connection:
        connection.execute("CREATE TABLE flows(id INTEGER PRIMARY KEY)")
        connection.executemany("INSERT INTO flows VALUES (?)", [(1,), (2,)])
    before = hashlib.sha256(database.read_bytes()).hexdigest()
    database.chmod(0o400)
    populated = report()
    assert populated["Local logs"]["status"] == "warn"
    assert populated["Local logs"]["details"]["path"] == str(audit)
    assert populated["Local logs"]["details"]["free_bytes"] > 0
    assert populated["Retained flow store"]["status"] == "pass"
    assert populated["Retained flow store"]["details"]["count"] == 2
    assert populated["Retained flow store"]["details"]["enabled"] is False
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before
    database.chmod(0o600)
    database.write_bytes(b"unreadable SQLite content")
    corrupt = report()["Retained flow store"]
    assert corrupt["status"] == "unknown" and str(database) in corrupt["message"]
    assert database.read_bytes() == b"unreadable SQLite content"
    database.chmod(0)
    try:
        assert report()["Retained flow store"]["status"] == "unknown"
    finally:
        database.chmod(0o600)
    assert (config.read_bytes(), (root / "policy.toml").read_bytes()) == original
    assert not (root / "data/proxy-process.json").exists()
    assert os.geteuid() != 0


@pytest.mark.parametrize("kind", ["fifo", "directory"])
@pytest.mark.parametrize("structured", [False, True])
def test_doctor_reports_non_regular_flow_path_without_waiting_or_changing_it(tmp_path, kind, structured):
    binary = native_inputs()[0] / "safeyolo"
    root = tmp_path / "selected instance"
    subprocess.run([str(binary), "--dangerously-allow-root", "--instance-dir", str(root), "init"],
                   capture_output=True, text=True, check=True, timeout=15)
    database = tmp_path / "unusable flows"
    if kind == "fifo":
        os.mkfifo(database, 0o600)
    else:
        database.mkdir()
    config = root / "config.toml"
    settings = tomlkit.parse(config.read_text())
    settings.update(flow_store_db_path=str(database), flow_store_enabled=False)
    config.write_text(tomlkit.dumps(settings))
    original = config.read_bytes(), (root / "policy.toml").read_bytes(), database.stat()
    result = subprocess.run(
        [str(binary), "--instance-dir", str(root), "doctor", *(["--json"] if structured else [])],
        capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 1, result.stderr
    if structured:
        report = json.loads(result.stdout)
        rows = checks(report)
        flow = rows["Retained flow store"]
        assert flow["status"] == "unknown"
        assert report["counts"]["unknown"] > 0
        assert "Local logs" in rows
        message = flow["message"]
    else:
        assert "UNKNOWN Retained flow store" in result.stdout
        assert "Local logs" in result.stdout and "Overall:" in result.stdout
        message = result.stdout
    assert str(database) in message and "Not an ordinary flow database file" in message
    assert (config.read_bytes(), (root / "policy.toml").read_bytes(), database.stat()) == original
    assert not (root / "data/proxy-process.json").exists()


def test_scoped_diagnostic_evidence_agrees_across_readers(tmp_path):
    source = '''budget=12000
[hosts]
"*"={egress="allow"}
"limited.invalid"={rate=1}
"approval.invalid"={egress="prompt"}
"denied.invalid"={egress="deny"}
[controls.test_context]
target_hosts=["context.invalid"]
inject_declared=false
'''
    with origin_server() as origin, doctor_instance(
        tmp_path, source, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}", agent_api=True,
    ) as instance:
        class Reply(origin.RequestHandlerClass):
            def do_GET(self):
                for code in (401, 403, 407, 428, 429):
                    if f"origin{code}.invalid" in self.path:
                        self.send_response(code)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                super().do_GET()

        origin.RequestHandlerClass = Reply
        observed = []
        diagnoses = {}
        lookups = []
        for host, headers, expected in (
            ("origin401", {}, "upstream"),
            ("origin403", {}, "upstream"),
            ("origin407", {}, "upstream"),
            ("denied", {}, "denied"),
            ("origin428", {}, "upstream"),
            ("origin429", {}, "upstream"),
            ("approval", {}, "approval"),
            ("context", {}, "missing_context"),
            ("context", {"X-SafeYolo-Test-Context": "private-marker"}, "malformed_context"),
            ("limited", {}, None),
            ("limited", {}, None),
            ("limited", {}, "budget"),
        ):
            status, response, _ = request(instance.paths["alice"], f"http://{host}.invalid:8123/test",
                                          headers=headers)
            if expected is None:
                assert status == 200
                continue
            if host.startswith("origin"):
                assert status == int(host[6:])
            else:
                assert status == {"denied": 403, "budget": 429}.get(expected, 428)
            request_id = response["x-safeyolo-request-id"]
            path = f"/explain?request_id={request_id}"
            explanation = instance.agent_api("alice", path)
            other = instance.agent_api("bob", path)
            assert not other.get("facts") and not other.get("diagnoses")
            item, = explanation["diagnoses"]
            assert item["id"] == {
                "upstream": f"upstream.{status}",
                "denied": "network.denied",
                "approval": "network.approval",
                "missing_context": "context.missing",
                "malformed_context": "context.malformed",
                "budget": "network.budget",
            }[expected], explanation["facts"]
            assert item["service_recovery"] is False
            assert item["prepared_status"] == status
            diagnoses[request_id] = item
            fact, = [f for f in explanation["facts"] if f["finding"] == expected]
            assert fact["agent"] == "alice" and fact["request_id"] == request_id
            flow, = [f for f in explanation["facts"] if f["source"] == "traffic.flow"]
            assert flow["prepared_status"] == status
            if expected == "upstream":
                assert flow["upstream_status"] == status
                assert not any("decision" in f for f in explanation["facts"])
            else:
                assert flow["upstream_status"] is None
            args = ("logs", "request", request_id, "--instance", fact["instance_id"],
                    "--runtime", fact["runtime_id"], "--agent", "alice", "--lines", "1000")
            entries = json.loads(instance.cli(*args).stdout)["records"]
            assert fact in [entry.get("fact") for entry in entries]
            observed.extend([fact, flow])
            lookups.append((args, fact))
        dest = tmp_path / "captured"
        instance.cli("doctor", "--capture", str(dest))
        saved = (dest / "before.json").read_text()
        assert "private-marker" not in saved
        capture = json.loads(saved)
        assert capture["schema_version"] == 2
        assert {d["request_id"]: d for d in capture["audit"]["diagnoses"]} == diagnoses
        for fact in observed:
            assert fact in capture["audit"]["traffic"]
        with restarted_proxy(instance):
            for args, fact in lookups:
                replay = json.loads(instance.cli(*args).stdout)
                assert fact in [entry.get("fact") for entry in replay["records"]]
                assert replay["diagnoses"] == [diagnoses[fact["request_id"]]]


def test_local_access_and_wrapped_responses_agree_across_readers(tmp_path):
    policy = '''[hosts]
"*"={egress="allow"}
[[scan_patterns]]
name="request-canary"
pattern="request-canary"
target="request"
scope=["url"]
action="block"
[[scan_patterns]]
name="response-canary"
pattern="response-canary"
target="response"
scope=["body"]
action="block"
[controls.patterns]
request="block"
response="block"
'''
    with origin_server() as parent, doctor_instance(
        tmp_path, policy, parent_proxy=f"http://127.0.0.1:{parent.server_address[1]}", agent_api=True,
    ) as instance:
        class Parent(parent.RequestHandlerClass):
            def do_CONNECT(self):
                self.send_response(407)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                data = b"response-canary"
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(data)

        parent.RequestHandlerClass = Parent
        expected = {}
        for url, method, status, cause in (
            ("http://_safeyolo.proxy.internal/status", "GET", 401, "agent_api.missing"),
            ("http://scanner.invalid/request-canary", "GET", 403, "scanner.request"),
            ("http://scanner.invalid/data", "GET", 502, "scanner.response"),
            (f"http://127.0.0.1:{instance.port}/", "GET", 403, "admin.denied"),
            ("parent.invalid:443", "CONNECT", 502, "parent.407"),
        ):
            actual, headers, _ = request(instance.paths["alice"], url, method=method,
                                         headers={"Host": url} if method == "CONNECT" else None)
            assert actual == status
            rid = headers["x-safeyolo-request-id"]
            path = f"/explain?request_id={rid}"
            item, = instance.agent_api("alice", path)["diagnoses"]
            assert item["id"] == cause and item["prepared_status"] == status
            assert not item["service_recovery"]
            assert not instance.agent_api("bob", path).get("diagnoses")
            pivot = instance.cli("logs", "request", rid, "--instance", item["instance_id"],
                                 "--runtime", item["runtime_id"], "--agent", "alice", "--lines", "1000")
            assert json.loads(pivot.stdout)["diagnoses"] == [item]
            expected[rid] = item
        dest = tmp_path / "capture"
        instance.cli("doctor", "--capture", str(dest))
        saved = (dest / "before.json").read_text()
        assert "request-canary" not in saved and "response-canary" not in saved
        assert {d["request_id"]: d for d in json.loads(saved)["audit"]["diagnoses"]} == expected


def test_server_failures_match_the_recorded_hop_across_readers(tmp_path):
    policy = '''[hosts]
"*"={egress="allow"}
[[scan_patterns]]
name="buffer-response"
pattern="unused-canary"
target="response"
scope=["body"]
action="block"
[controls.patterns]
response="block"
[controls.circuits]
failure_threshold=2
success_threshold=1
timeout_seconds=300
use_exponential_backoff=false
jitter_factor=0.0
'''
    with origin_server() as parent, doctor_instance(
        tmp_path, policy, parent_proxy=f"http://127.0.0.1:{parent.server_address[1]}", agent_api=True,
    ) as instance:
        arrivals = []

        class Parent(parent.RequestHandlerClass):
            def do_CONNECT(self):
                arrivals.append(self.path)
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                arrivals.append(self.path)
                if self.path.endswith("/disconnect"):
                    self.close_connection = True
                    return
                if "/incomplete/" in self.path:
                    self.send_response(int(self.path.rsplit("/", 1)[1]))
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", "64")
                    self.end_headers()
                    self.wfile.write(b"partial")
                    self.close_connection = True
                    return
                self.send_response(int(self.path.rsplit("/", 1)[1]))
                self.send_header("Content-Length", "0")
                self.send_header("Retry-After", "90")
                self.send_header("X-Blocked-By", "circuit-breaker")
                self.end_headers()

        parent.RequestHandlerClass = Parent
        expected = {}
        for url, method, status, cause in (
            ("http://gateway.invalid/502", "GET", 502, "upstream.502"),
            ("http://slow.invalid/504", "GET", 504, "upstream.504"),
            ("http://short.invalid/incomplete/502", "GET", 502, "proxy.response_failed"),
            ("http://short.invalid/incomplete/200", "GET", 502, "proxy.response_failed"),
            ("http://closed.invalid/disconnect", "GET", 502, "transport.http"),
            ("connect.invalid:443", "CONNECT", 502, "parent.http_refusal"),
            ("http://busy.invalid/503", "GET", 503, "upstream.503"),
            ("http://busy.invalid/503", "GET", 503, "upstream.503"),
            ("http://busy.invalid/200", "GET", 503, "circuit.open"),
        ):
            before = len(arrivals)
            actual, headers, _ = request(instance.paths["alice"], url, method=method,
                                         headers={"Host": url} if method == "CONNECT" else None)
            assert actual == status and len(arrivals) == before + (cause != "circuit.open")
            rid = headers["x-safeyolo-request-id"]
            # Compare readers once the terminal flow is available. The HTTP
            # client can see the response before the audit writer sees the flow.
            wait_for_reserved_audit(instance.root / "logs/audit.jsonl", 0, "traffic.flow", request_id=rid)
            path = f"/explain?request_id={rid}"
            item, = instance.agent_api("alice", path)["diagnoses"]
            assert item["id"] == cause and item["prepared_status"] == status, item
            assert not item["service_recovery"]
            if cause == "parent.http_refusal":
                assert item["hop_status"] == 503 and item["stage"] == "parent_connect"
            if cause == "circuit.open":
                assert 0 < item["retry_after_seconds"] <= 300
            else:
                assert "retry_after_seconds" not in item
            assert not instance.agent_api("bob", path).get("diagnoses")
            pivot = instance.cli("logs", "request", rid, "--instance", item["instance_id"],
                                 "--runtime", item["runtime_id"], "--agent", "alice", "--lines", "1000")
            assert json.loads(pivot.stdout)["diagnoses"] == [item]
            expected[rid] = item

        with terminal(instance, ["doctor"]) as (process, master, until):
            output = until(b"--lines 10000")
            assert b"circuit breaker" in output and rid.encode() in output
            assert b"retry delay" in output and b"at the time of this request" in output
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) in (0, 1)
        dest = tmp_path / "capture"
        report = json.loads(instance.cli("doctor", "--capture", str(dest)).stdout)
        saved = json.loads((dest / "before.json").read_text())
        assert {d["request_id"]: d for d in saved["audit"]["diagnoses"]} == expected
        assert report["audit"] == saved["audit"]
        assert report["troubleshooting"]["action"] is None


def test_missing_check_evidence_is_a_local_503(tmp_path):
    missing = tmp_path / "unavailable.json"
    policy = tomlkit.dumps({
        "hosts": {"*": {"egress": "allow"}},
        "checks": {"ip": {
            "source_id": "controlled-provider", "meaning": "fixture membership",
            "subject": "ip", "result_type": "finding", "influences": ["hard_exclusion"],
            "implementation_version": "fixture-1", "configuration_version": "selected-1",
            "max_age_seconds": 60, "source": {"kind": "recorded", "path": str(missing)},
        }},
        "check_rules": [{
            "name": "probe", "host": "*", "stage": "connect", "required": True,
            "influence": "hard_exclusion", "priority": 0, "when": {"op": "finding", "check": "ip"},
            "on_match": "deny", "on_unavailable": "unresolved",
        }],
    })
    with origin_server() as origin, doctor_instance(tmp_path, policy, agent_api=True) as instance:
        status, headers, _ = request(instance.paths["alice"], f"http://127.0.0.1:{origin.server_address[1]}/")
        assert status == 503 and origin.accepts == 0
        rid = headers["x-safeyolo-request-id"]
        item, = instance.agent_api("alice", f"/explain?request_id={rid}")["diagnoses"]
        assert item["id"] == "policy.unresolved" and item["stage"] == "local_policy"
        assert not item["service_recovery"] and str(missing) not in json.dumps(item)
        dest = tmp_path / "capture"
        instance.cli("doctor", "--capture", str(dest))
        assert json.loads((dest / "before.json").read_text())["audit"]["diagnoses"] == [item]


def test_gateway_denial_and_injection_failure_are_distinct(tmp_path):
    from tests.proxy_contracts import test_native_credentials_cli as credentials

    with origin_server(capture_heads=True) as origin, doctor_instance(
        tmp_path, credentials.POLICY, services=True, capture=True,
    ) as instance:
        credentials.setup(instance, tmp_path)
        token = credentials.token(instance)
        expected = {}
        for path, code, cause in (("/notes/risky", 502, "gateway.approval_identity"),
                                  ("/outside", 403, "gateway.denied"),
                                  ("/notes/one", 503, "gateway.credential_missing")):
            if code == 503:
                credentials.cli(instance, "credentials", "remove", "local")
            status, headers, _ = request(instance.paths["alice"],
                                         f"http://127.0.0.1:{origin.server_address[1]}{path}",
                                         headers={"Authorization": f"Bearer {token}"})
            assert status == code and origin.accepts == 0
            rid = headers["x-safeyolo-request-id"]
            item, = instance.agent_api("alice", f"/explain?request_id={rid}")["diagnoses"]
            assert item["id"] == cause and not item["service_recovery"]
            expected[rid] = item
        dest = tmp_path / "capture"
        instance.cli("doctor", "--capture", str(dest))
        saved = (dest / "before.json").read_text()
        assert credentials.LOCAL not in saved and token not in saved
        assert {d["request_id"]: d for d in json.loads(saved)["audit"]["diagnoses"]} == expected


def test_429_guard_is_distinct_from_the_exhausted_budget(tmp_path):
    """The same blocking guard can report two different limits on a live proxy."""
    policy = '''budget=12000
[hosts."credential.invalid"]
egress="allow"
[[hosts."credential.invalid".rules]]
action="credential:use"
resource="credential.invalid/*"
effect="budget"
budget=1
[hosts."network.invalid"]
egress="allow"
rate=1
[[hosts."network.invalid".rules]]
action="credential:use"
resource="network.invalid/*"
effect="allow"
[credential.synthetic]
match=["key-[a-z]+"]
headers=["authorization"]
allowed_hosts=["credential.invalid","network.invalid"]
'''
    with origin_server() as origin, doctor_instance(
        tmp_path, policy, parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}", agent_api=True,
    ) as instance:
        marked = {"Authorization": "Bearer key-approve"}
        expected = {}
        for host, kind, scope, warmup in (
            ("credential", "credential_use", "destination_credential_type", [marked, marked]),
            ("network", "network_request", "destination", [{}]),
        ):
            url = f"http://{host}.invalid:8123/test"
            for headers in warmup:
                assert request(instance.paths["alice"], url, headers=headers)[0] == 200
            before = origin.accepts
            status, response, _ = request(instance.paths["alice"], url, headers=marked)
            assert status == 429 and origin.accepts == before
            assert response["x-blocked-by"] == "credential-guard"
            rid = response["x-safeyolo-request-id"]
            path = f"/explain?request_id={rid}"
            item, = instance.agent_api("alice", path)["diagnoses"]
            assert not instance.agent_api("bob", path).get("diagnoses")
            assert item["request_id"] == rid and item["agent"] == "alice"
            assert item["guard"] == "credential_guard" and item["service_recovery"] is False
            assert (item["budget_kind"], item["budget_scope"]) == (kind, scope)
            expected[rid] = item
            pivot = instance.cli("logs", "request", rid, "--instance", item["instance_id"],
                                 "--runtime", item["runtime_id"], "--agent", "alice", "--lines", "1000")
            assert json.loads(pivot.stdout)["diagnoses"] == [item]

        with terminal(instance, ["doctor"]) as (process, master, until):
            output = until(b"--lines 10000")
            assert b"credential guard" in output and b"network request limit" in output
            assert rid.encode() in output and b"key-approve" not in output
            assert wait_terminal_exit(process, master, bytearray(), timeout=5) in (0, 1)

        # Real, unrelated traffic evicts both decisions from the ordinary sample.
        before = json.loads(instance.cli("doctor").stdout)
        audit_path = Path(checks(before)["Local logs"]["details"]["path"])
        recent_bytes = before["audit"]["recent_bytes"]
        baseline_bytes = audit_path.stat().st_size
        for _ in range(1000):
            assert request(instance.paths["alice"], "http://credential.invalid:8123/unrelated")[0] == 200
            if audit_path.stat().st_size - baseline_bytes > recent_bytes:
                break
        else:
            raise AssertionError(
                f"unrelated traffic did not grow {audit_path} past {recent_bytes} bytes "
                f"(delta={audit_path.stat().st_size - baseline_bytes})"
            )
        ordinary = json.loads(instance.cli("doctor").stdout)["audit"]
        assert ordinary["prefix_omitted"] and not ordinary["diagnoses"]
        dest = tmp_path / "429-capture"
        report = json.loads(instance.cli("doctor", "--capture", str(dest)).stdout)
        saved = (dest / "before.json").read_text()
        assert "key-approve" not in saved and "network.invalid" not in saved
        audit = json.loads(saved)["audit"]
        assert audit == report["audit"]
        assert {d["request_id"]: d for d in audit["diagnoses"]} == expected
        assert report["troubleshooting"]["action"] is None


def test_doctor_isolates_a_missing_socket_and_samples_the_owned_process(tmp_path):
    with origin_server() as origin, doctor_instance(tmp_path, '[hosts."*"]\negress="allow"\n', agent_api=True) as instance:
        target = f"http://127.0.0.1:{origin.server_address[1]}/echo"
        assert request(instance.paths["alice"], target)[0] == 200
        socket = Path(instance.paths["bob"])
        parked = socket.rename(socket.with_suffix(".parked"))
        try:
            dest = tmp_path / "socket-capture"
            report = json.loads(instance.cli("doctor", "--capture", str(dest)).stdout)
            rows = checks(report)
            probes = rows["Request pipeline and egress controls"]["details"]["agents"]
            assert {p["agent"]: p["probe_outcome"] for p in probes} == {
                "alice": "responded", "bob": "socket_missing",
            }
            assert report["troubleshooting"]["action"] is None
            sample = rows["Host resources"]["details"]
            assert sample["pid"] == instance.process.pid
            assert sample["available_bytes"] > 0 and sample["rss_bytes"] > 0
            assert sample["fd_count"] > 0 and sample["fd_count_truncated"] is False
            if os.uname().sysname == "Linux":
                assert sample["host_available_bytes"] > 0
                assert sample["fd_soft_limit"] > sample["fd_count"] and sample["fd_limit_reached"] is False
            saved = json.loads((dest / "before.json").read_text())
            captured = {row["id"]: row for row in saved["checks"]}
            assert captured["resources"]["fd_count"] == sample["fd_count"]
            assert any(
                p["agent"] == "bob" and p["probe_outcome"] == "socket_missing"
                for p in captured["pipeline"]["agents"]
            )
            assert request(instance.paths["alice"], target)[0] == 200
        finally:
            parked.rename(socket)
        assert request(instance.paths["bob"], target)[0] == 200


def test_doctor_separates_failed_reload_from_active_policy(tmp_path):
    source = '[hosts."*"]\negress="allow"\n'
    with origin_server() as origin, doctor_instance(tmp_path, source, agent_api=True) as instance:
        target = f"http://127.0.0.1:{origin.server_address[1]}/echo"
        assert request(instance.paths["alice"], target)[0] == 200
        # Compiler acceptance precedes detector activation, which rejects this regex.
        candidate = source.replace("allow", "deny") + "\n[credential.activation_failure]\nmatch = ['\\uD800']\n"
        instance.policy.write_text(candidate)
        wait_for_reserved_audit(instance.root / "logs/audit.jsonl", 0, "ops.policy_error", timeout_seconds=6)
        report = json.loads(instance.cli("doctor").stdout)
        active = checks(report)["Active policy"]
        assert active["status"] == "warn" and active["details"]["saved_status"] == "saved_differs"
        assert report["audit"]["recorded_conditions"]["policy_reload"]["state"] == "failed"
        assert report["troubleshooting"]["action"] is None
        assert request(instance.paths["alice"], target)[0] == 200
        instance.apply(source)
        restored = json.loads(instance.cli("doctor").stdout)
        assert checks(restored)["Active policy"]["status"] == "pass"
        assert restored["audit"]["recorded_conditions"]["policy_reload"]["state"] == "failed"
        assert restored["troubleshooting"]["action"] is None
        assert request(instance.paths["alice"], target)[0] == 200


def test_doctor_reports_missing_active_feed_with_matching_policy(tmp_path):
    policy = """
[hosts.'*']
egress='allow'
[checks.threat]
source_id='selected-threats'
meaning='positive means membership in this selected threat list'
subject='hostname'
result_type='finding'
influences=['advisory']
implementation_version='feed-membership-1'
configuration_version='test-1'
max_age_seconds=60
source={kind='feed',name='absent'}
[[check_rules]]
name='research-warning'
host='*.test'
stage='request'
influence='advisory'
priority=0
required=true
when={op='finding',check='threat'}
on_match='deny'
on_unavailable='approval'
"""
    with origin_server() as origin, doctor_instance(tmp_path, policy, agent_api=True) as instance:
        report = json.loads(instance.cli("doctor").stdout)
        active = checks(report)["Active policy"]
        assert active["details"]["saved_matches_active"] is True
        assert active["details"]["unavailable_feeds"] == 1
        assert active["status"] == "warn" and "policy feeds status" in active["next_action"]
        assert report["troubleshooting"]["action"] is None
        assert request(instance.paths["alice"], f"http://127.0.0.1:{origin.server_address[1]}/echo")[0] == 200


def test_doctor_distinguishes_invalid_configuration_from_missing_instance(tmp_path):
    root = tmp_path / "selected instance"
    root.mkdir()
    config = root / "config.toml"
    config.write_text("admin_port = [\n")
    result = subprocess.run(
        [str(native_inputs()[0] / "safeyolo"), "--instance-dir", str(root), "doctor", "--json"],
        capture_output=True, text=True, timeout=5,
    )
    report = json.loads(result.stdout)
    assert result.returncode == report["exit_code"] == 1
    rows = checks(report)
    assert rows["Configuration"]["status"] == "fail"
    assert str(config) in rows["Configuration"]["next_action"]
    assert rows["Saved policy"]["status"] == rows["Active policy"]["status"] == "skip"
    assert report["troubleshooting"]["action"] is None
    assert config.read_text() == "admin_port = [\n"


def test_recorded_storage_pressure_does_not_authorize_recovery(tmp_path):
    # Exercise the actual sampler without exhausting the host filesystem.
    config = 'tls_ca_file="certs/mitmproxy-ca.pem"\n[resource_diagnostics]\nstorage_free_bytes=4611686018427387904\nsustain_seconds=0\n'
    with origin_server() as origin, doctor_instance(
        tmp_path, '[hosts."*"]\negress="allow"\n', agent_api=True, extra_config=config,
    ) as instance:
        target = f"http://127.0.0.1:{origin.server_address[1]}/"
        assert request(instance.paths["alice"], target)[0] == 200
        wait_for_reserved_audit(instance.root / "logs/audit.jsonl", 0, "ops.resource_condition", timeout_seconds=12)
        dest = tmp_path / "capture"
        report = json.loads(instance.cli("doctor", "--capture", str(dest)).stdout)
        saved = json.loads((dest / "before.json").read_text())
        recorded = saved["audit"]["recorded_conditions"]["storage_headroom"]
        admin = next(row for row in saved["checks"] if row["id"] == "admin")
        assert recorded["state"] in {"entered", "continuing", "worsened"}
        assert recorded["runtime_id"] == admin["runtime_id"]
        assert report["troubleshooting"]["action"] is None
        assert request(instance.paths["alice"], target)[0] == 200
