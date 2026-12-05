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

from tests.proxy_contracts.harness import launch_proxy, read_events, request
from tests.proxy_contracts.scenarios import origin_server
from tests.proxy_contracts.test_single_event_log import operator_request
from tests.proxy_contracts.test_tunnel_contract import tunnel

POLICY = '[hosts."*"]\negress = "allow"\n'


def initialize(directory):
    binary = Path(os.environ["SAFEYOLO_NATIVE_CLI"])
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
    assert flow["first_failure"]["elapsed_ms"] >= 0
    assert flow["route"] == ("parent" if stage == "parent_tls" else "direct")
    assert flow["prepared_status"] == 502 and flow["upstream_status"] is None
    assert not (tmp_path / "flows.sqlite3").exists()


def test_client_tls_failure_has_no_invented_inner_request(tmp_path):
    initialize(tmp_path)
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


def test_connect_join_rejects_other_owners_siblings_and_restart(tmp_path):
    initialize(tmp_path)
    with origin_server() as origin:
        with launch_proxy("rust", tmp_path, POLICY, native_product=True) as proxy:
            with tunnel(proxy.paths["alice"], f"localhost:{origin.server_address[1]}") as stream:
                client = http.client.HTTPConnection("localhost", timeout=5)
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
