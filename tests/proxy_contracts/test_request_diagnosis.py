"""Offline diagnosis uses the real proxy's retained, scoped metadata."""

import copy
import http.client
import json
import os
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
    assert flow["first_failure"]["stage"] == stage
    assert flow["first_failure"]["component"] == "proxy"
    assert flow["first_failure"]["elapsed_ms"] >= 0
    assert flow["route"] == ("parent" if stage == "parent_tls" else "direct")
    assert flow["prepared_status"] == 502 and flow["upstream_status"] is None
    assert not (tmp_path / "flows.sqlite3").exists()


def test_client_tls_failure_has_no_invented_inner_request(tmp_path):
    initialize(tmp_path)
    _ensure_signing_ca(tmp_path / "ca")
    with origin_server() as origin:
        with launch_proxy("rust", tmp_path, POLICY, native_product=True, tls=True) as proxy:
            with tunnel(proxy.paths["alice"], f"localhost:{origin.server_address[1]}") as raw:
                # The client deliberately does not trust this fixture's interception CA.
                with pytest.raises(ssl.SSLError):
                    ssl.create_default_context().wrap_socket(raw, server_hostname="localhost")
    flow, = proxy.events("traffic.flow")
    assert flow["details"]["prepared_status"] == 200
    assert flow["details"]["first_failure"]["stage"] == "client_tls"
    assert flow["details"]["connect_request_id"] is None
    assert flow["details"]["upstream_status"] is None
    assert origin.requests == []
    operator_request(proxy, flow["request_id"])


@pytest.mark.parametrize("effect,status", [("deny", 403), ("prompt", 428)])
def test_offline_credential_decision_is_local(tmp_path, effect, status):
    policy = f'''[hosts."127.0.0.1"]
egress = "allow"
[[hosts."127.0.0.1".rules]]
action = "credential:use"
resource = "127.0.0.1/*"
effect = "{effect}"
[credential.synthetic]
match = ["key-[a-z]+"]
headers = ["authorization"]
allowed_hosts = ["127.0.0.1"]
'''
    with origin_server() as origin:
        with launch_proxy("rust", tmp_path, policy) as proxy:
            observed, headers, _ = request(proxy.paths["alice"], f"http://127.0.0.1:{origin.server_address[1]}/",
                                           headers={"Authorization": "Bearer key-approve"})
            assert observed == status
    result = operator_request(proxy, headers["x-safeyolo-request-id"])
    rows = [entry["record"] for entry in result["records"]]
    decision, = [row for row in rows if row["event"] == "security.credential_guard"]
    assert decision["decision"] == ("deny" if effect == "deny" else "require_approval")
    flow, = [row["details"] for row in rows if row["event"] == "traffic.flow"]
    assert flow["prepared_status"] == status and flow["upstream_status"] is None
    assert flow["server_connection_id"] is None
    assert origin.accepts == 0
    assert "key-approve" not in json.dumps(result)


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
