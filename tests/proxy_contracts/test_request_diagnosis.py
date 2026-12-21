"""Offline diagnosis uses the real proxy's retained, scoped metadata."""

import copy
import http.client
import json
import os
import socket
import socketserver
import ssl
import subprocess
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest

from safeyolo.rust_proxy import _ensure_signing_ca
from tests.blackbox.native_credentials import native_cli
from tests.proxy_contracts.harness import REPO, launch_proxy, read_events, request, request_log_report
from tests.proxy_contracts.scenarios import origin_server
from tests.proxy_contracts.test_http2_contract import origin_certificate
from tests.proxy_contracts.test_http2_contract import origin_server as tls_origin
from tests.proxy_contracts.test_native_policy_cli import native_instance
from tests.proxy_contracts.test_tunnel_contract import tunnel

POLICY = '[hosts."*"]\negress = "allow"\n'


def operator_request(proxy, identifier):
    flow, = [row for row in read_events(proxy.audit_log)
             if row["event"] == "traffic.flow" and row["request_id"] == identifier]
    return request_log_report(proxy, flow)


def initialize(directory):
    proxy = Path(os.environ.get("SAFEYOLO_RUST_PROXY", REPO / "proxy/target/release/safeyolo-proxy"))
    binary = native_cli(Path(os.environ.get("SAFEYOLO_NATIVE_CLI", proxy.with_name("safeyolo"))), proxy=proxy)
    subprocess.run([str(binary), "--instance-dir", str(directory), "init", "--json"],
                   check=True, capture_output=True, timeout=15)


@contextmanager
def closing_origin():
    class CloseRequest(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            self.request.recv(4096)
            # Deliberately close without an HTTP response or a TLS handshake.

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), CloseRequest) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()


@pytest.mark.parametrize("stage", ["dns", "parent_tls", "http_send_or_headers"])
def test_offline_pre_response_failure_stage(tmp_path, monkeypatch, stage):
    initialize(tmp_path)
    # Bound the controlled resolver failure without changing the proxy route.
    monkeypatch.setenv("RES_OPTIONS", "attempts:1 timeout:1")
    with closing_origin() as port:
        options = {"parent_proxy": f"https://localhost:{port}"} if stage == "parent_tls" else {}
        url = "http://safeyolo-owned-nonexistent.invalid/" if stage == "dns" else f"http://localhost:{port}/"
        with launch_proxy("rust", tmp_path, POLICY, native_product=True, **options) as proxy:
            status, headers, _ = request(proxy.paths["alice"], url)
            assert status == 502
    result = operator_request(proxy, headers["x-safeyolo-request-id"])
    flow, = [entry["record"]["details"] for entry in result["records"]
             if entry["record"]["event"] == "traffic.flow"]
    diagnosis, = result["diagnoses"]
    assert diagnosis["stage"] == stage and not diagnosis["service_recovery"]
    assert diagnosis["id"] == {"dns": "transport.dns", "parent_tls": "transport.tls",
                               "http_send_or_headers": "transport.http"}[stage]
    assert flow["first_failure"]["stage"] == stage
    assert flow["first_failure"]["component"] == "proxy"
    assert flow["first_failure"]["elapsed_ms"] >= 0
    assert flow["route"] == ("parent" if stage == "parent_tls" else "direct")
    assert diagnosis["route"] == flow["route"]
    assert flow["prepared_status"] == 502 and flow["upstream_status"] is None
    assert not (tmp_path / "flows.sqlite3").exists()


@pytest.mark.parametrize("configured,category,cause", [
    (True, "unknown_ca_alert", "transport.client_trust"),
    (False, "proxy_ca_unavailable", "transport.proxy_ca"),
])
def test_client_tls_failure_has_no_invented_inner_request(tmp_path, configured, category, cause):
    initialize(tmp_path)
    _ensure_signing_ca(tmp_path / "ca")
    with origin_server() as origin:
        with launch_proxy("rust", tmp_path, POLICY, native_product=True, tls=configured) as proxy:
            with tunnel(proxy.paths["alice"], f"localhost:{origin.server_address[1]}") as raw:
                # Only a configured CA can reach the client's trust check.
                error = ssl.SSLCertVerificationError if configured else (ssl.SSLEOFError, ConnectionResetError)
                with pytest.raises(error):
                    ssl.create_default_context().wrap_socket(raw, server_hostname="localhost")
    flow, = proxy.events("traffic.flow")
    assert flow["details"]["prepared_status"] == 200
    assert flow["details"]["first_failure"]["stage"] == "client_tls"
    assert flow["details"]["connect_request_id"] is None
    assert flow["details"]["upstream_status"] is None
    assert origin.requests == []
    item, = operator_request(proxy, flow["request_id"])["diagnoses"]
    assert item["id"] == cause and item["category"] == category, item
    assert item["prepared_status"] == 200 and not item["service_recovery"]


def test_native_transport_diagnoses_agree_across_readers(tmp_path):
    pem, _ = origin_certificate(tmp_path)
    _ensure_signing_ca(tmp_path / "ca")
    ca = tmp_path / "ca/mitmproxy-ca.pem"
    with (
        socket.socket() as reserved,
        tls_origin(pem, ("http/1.1",)) as origin,
        origin_server() as control,
        native_instance(tmp_path, POLICY, agent_api=True,
                        extra_config=f'tls_ca_file = {json.dumps(str(ca))}\n') as instance,
    ):
        reserved.bind(("127.0.0.1", 0))
        healthy = f"http://127.0.0.1:{control.server_address[1]}/"
        assert request(instance.paths["alice"], healthy)[0] == 200
        expected = {}
        for url, stage, cause in (
            (f"http://127.0.0.1:{reserved.getsockname()[1]}/", "direct_tcp", "transport.refused"),
            (f"https://localhost:{origin.server_address[1]}/", "origin_tls", "transport.certificate"),
        ):
            status, headers, _ = request(instance.paths["alice"], url)
            assert status == 502 and not origin.requests
            rid = headers["x-safeyolo-request-id"]
            path = f"/explain?request_id={rid}"
            item, = instance.agent_api("alice", path)["diagnoses"]
            assert item["id"] == cause and item["stage"] == stage, item
            assert item["route"] == "direct" and not item["service_recovery"]
            assert not instance.agent_api("bob", path).get("diagnoses")
            lookup = instance.cli("logs", "request", rid, "--instance", item["instance_id"],
                                  "--runtime", item["runtime_id"], "--agent", "alice", "--lines", "1000")
            assert json.loads(lookup.stdout)["diagnoses"] == [item]
            expected[rid] = item
        assert request(instance.paths["alice"], healthy)[0] == 200
        report = json.loads(instance.cli("doctor", "--capture", str(tmp_path / "capture")).stdout)
        assert {d["request_id"]: d for d in report["audit"]["diagnoses"]} == expected
        assert report["troubleshooting"]["action"] is None


@pytest.mark.parametrize("effect,status,reason", [
    ("deny", 403, "deny"),
    ("prompt", 428, "require_approval"),
    ("budget", 429, "budget_exceeded"),
])
def test_offline_credential_decision_is_local(tmp_path, effect, status, reason):
    budget = "budget = 1" if effect == "budget" else ""
    policy = f'''[hosts."127.0.0.1"]
egress = "allow"
[[hosts."127.0.0.1".rules]]
action = "credential:use"
resource = "127.0.0.1/*"
effect = "{effect}"
{budget}
[credential.synthetic]
match = ["key-[a-z]+"]
headers = ["authorization"]
allowed_hosts = ["127.0.0.1"]
'''
    with origin_server() as origin:
        with launch_proxy("rust", tmp_path, policy) as proxy:
            def attempt():
                return request(proxy.paths["alice"], f"http://127.0.0.1:{origin.server_address[1]}/",
                               headers={"Authorization": "Bearer key-approve"})

            admitted = 2 if effect == "budget" else 0
            for _ in range(admitted):
                assert attempt()[0] == 200
            observed, headers, _ = attempt()
            assert observed == status
    result = operator_request(proxy, headers["x-safeyolo-request-id"])
    rows = [entry["record"] for entry in result["records"]]
    decision, = [row for row in rows if row["event"] == "security.credential_guard"]
    assert decision["decision"] == reason
    facts = [entry["fact"] for entry in result["records"] if "fact" in entry]
    fact, = [f for f in facts if f["source"] == "security.credential_guard"]
    diagnosis, = result["diagnoses"]
    assert diagnosis["id"] == {"deny": "credential.denied", "prompt": "credential.approval",
                               "budget": "credential.budget"}[effect]
    assert fact["finding"] == {"deny": "denied", "prompt": "approval", "budget": "budget"}[effect]
    flow, = [row["details"] for row in rows if row["event"] == "traffic.flow"]
    assert flow["prepared_status"] == status and flow["upstream_status"] is None
    assert flow["server_connection_id"] is None
    assert origin.accepts == admitted
    assert "key-approve" not in json.dumps(result)


@pytest.mark.parametrize("permitted, status, diagnosis", [
    (False, 403, "gateway.challenge"),
    (True, 428, "gateway.approval"),
])
def test_route_challenge_and_required_approval_are_different(tmp_path, permitted, status, diagnosis):
    import yaml

    from tests.proxy_contracts.test_service_route_challenge import FIXTURE, _api, _traffic, route_fixture

    initialize(tmp_path)
    service = yaml.safe_load(FIXTURE.read_text())
    path = "/notes/risk"
    service["risky_routes"][0]["path"] = path
    if permitted:
        service["capabilities"]["operator"]["routes"].append({"methods": ["POST"], "path": path})
    with route_fixture(tmp_path, service_source=json.dumps(service)) as fixture:
        actual, headers, _ = _traffic(fixture, path)
        assert actual == status and not fixture.sink.deliveries
        rid = headers["x-safeyolo-request-id"]
        explanation = _api(fixture, f"/explain?request_id={rid}")
        item, = explanation["diagnoses"]
        assert item["id"] == diagnosis and not item["service_recovery"]
        assert item["sandbox_run_id"]
        assert operator_request(fixture.proxy, rid)["diagnoses"] == [item]


@pytest.mark.parametrize("passthrough", [False, True], ids=["unparsed", "opaque-tls"])
def test_opaque_or_unparsed_tunnel_and_missing_request_have_limits(tmp_path, passthrough):
    with closing_origin() as port:
        options = {"ignore_hosts": [f"localhost:{port}"]} if passthrough else {}
        with launch_proxy("rust", tmp_path, POLICY, **options) as proxy:
            with tunnel(proxy.paths["alice"], f"localhost:{port}") as stream:
                payload = b"\x00unparsed"
                if passthrough:
                    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
                    client = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname="localhost")
                    with pytest.raises(ssl.SSLWantReadError):
                        client.do_handshake()
                    payload = outgoing.read()
                stream.sendall(payload)
                assert stream.recv(1) == b""
    flow, = proxy.events("traffic.flow")
    assert flow["details"]["prepared_status"] == 200 and flow["details"]["upstream_status"] is None
    assert flow["details"]["connect_request_id"] is None
    ended, = proxy.events("traffic.tunnel")
    assert ended["details"]["coverage"] == ("configured_passthrough" if passthrough else "opaque")
    result = request_log_report(proxy, flow)
    assert "Opaque or unparsed traffic" in result["search"]["limits"]
    assert "Opaque or unparsed traffic" in request_log_report(proxy, flow, structured=False)
    missing = copy.deepcopy(flow)
    missing["request_id"] = "req-" + "0" * 32
    assert request_log_report(proxy, missing)["records"] == []


def test_connect_join_rejects_other_owners_siblings_and_restart(tmp_path):
    initialize(tmp_path)
    with origin_server() as origin:
        with launch_proxy("rust", tmp_path, POLICY, native_product=True) as proxy:
            with tunnel(proxy.paths["alice"], f"localhost:{origin.server_address[1]}") as stream:
                client = http.client.HTTPConnection("localhost", origin.server_address[1], timeout=5)
                client.sock = stream
                identifiers = []
                for path in ("/selected", "/sibling"):
                    client.request("GET", path)
                    response = client.getresponse()
                    identifiers.append(response.getheader("x-safeyolo-request-id"))
                    assert response.status == 200
                    response.read()
                client.close()
        rows = read_events(proxy.audit_log)
        selected, = [row for row in rows if row["event"] == "traffic.flow"
                     and row["request_id"] == identifiers[0]]
        outer_id = selected["details"]["connect_request_id"]
        outer, = [row for row in rows if row["event"] == "traffic.flow" and row["request_id"] == outer_id]
        result = operator_request(proxy, identifiers[0])
        assert {entry["record"]["request_id"] for entry in result["records"]
                if entry["record"]["event"] == "traffic.flow"} == {identifiers[0], outer_id}
        original = proxy.audit_log.read_bytes()
        for field, value in (("runtime_id", "previous-runtime"), ("instance_id", "other-instance"),
                             ("client_connection_id", "other-client"), ("agent", "bob"),
                             ("sandbox_run", {"agent": "alice", "agent_id": "ag-other", "run_id": "a" * 32}),
                             ("attribution", {"attribution_status": "unavailable"})):
            changed = copy.deepcopy(outer)
            if field == "agent":
                changed[field] = value
            else:
                changed["details"][field] = value
            altered = [changed if row == outer else row for row in rows]
            proxy.audit_log.write_text("".join(json.dumps(row) + "\n" for row in altered))
            result = operator_request(proxy, identifiers[0])
            link, = [link for link in result["links"] if link["field"] == "details.connect_request_id"]
            assert link["status"] == "unavailable", field
        proxy.audit_log.write_bytes(original)
        with launch_proxy("rust", tmp_path, POLICY, native_product=True) as restarted:
            status, headers, _ = request(restarted.paths["alice"], f"http://localhost:{origin.server_address[1]}/restart")
            assert status == 200
        result = operator_request(restarted, identifiers[0])
        assert all(entry["record"]["details"]["runtime_id"] == selected["details"]["runtime_id"]
                   for entry in result["records"])
        assert headers["x-safeyolo-request-id"] not in json.dumps(result)
