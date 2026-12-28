"""Connection and request budgets through the shared real Python/Rust proxy lane."""

import http.client
import json
import socket
import time

import pytest

from safeyolo.api import AdminAPI
from tests.proxy_contracts.harness import connection, read_events
from tests.proxy_contracts.harness import request as send_request
from tests.proxy_contracts.scenarios import FORGED_REQUEST_ID, origin_server
from tests.proxy_contracts.test_agent_api_contract import api_request, assert_api_response
from tests.proxy_contracts.test_native_network_policy import assert_rejection, policy_proxy
from tests.proxy_contracts.test_operator_budgets import RESET_EVENTS, TOKEN, operator_wire, reset_audits

PER_HOST_POLICY = '''[[permissions]]
action = "network:request"
resource = "*"
effect = "budget"
budget = 1
'''
GLOBAL_POLICY = '''[budgets]
"network:request" = 1
[[permissions]]
action = "network:request"
resource = "*"
effect = "allow"
'''
REFILL_RATE = 20
REFILL_PER_HOST = PER_HOST_POLICY.replace("budget = 1", f"budget = {REFILL_RATE}")
REFILL_GLOBAL = GLOBAL_POLICY.replace('"network:request" = 1', f'"network:request" = {REFILL_RATE}')


def connect(path, authority, agent):
    """Make one fresh tunnel attempt without sending an inner HTTP request."""
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(5)
        stream.connect(path)
        forged_agent = "bob" if agent == "alice" else "alice"
        stream.sendall((
            f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
            f"X-SafeYolo-Agent: {forged_agent}\r\n"
            f"X-SafeYolo-Request-Id: {FORGED_REQUEST_ID}\r\n"
            "Connection: close\r\n\r\n"
        ).encode())
        response = http.client.HTTPResponse(stream)
        response.begin()
        status = response.status
        headers = dict(response.getheaders())
        body = response.read() if status != 200 else b""
        response.close()
    return status, headers, body


def wait_for_accepts(origin, expected):
    deadline = time.monotonic() + 3
    while origin.accepts < expected and time.monotonic() < deadline:
        time.sleep(0.01)
    assert origin.accepts == expected


def wait_for_request_outcome(proxy, request_id):
    deadline = time.monotonic() + 3
    while True:
        rows = [row for row in proxy.events("traffic.request_outcome")
                if row["request_id"] == request_id]
        if rows:
            assert len(rows) == 1, rows
            return
        assert time.monotonic() < deadline, f"Missing request outcome for {request_id}"
        time.sleep(0.01)


@pytest.mark.parametrize("scope", ["per-host", "global"])
def test_network_connect_limit_recovers_after_refill(proxy_backend, tmp_path, scope):
    """A denied fresh tunnel does not reset its separate GCRA budget."""
    policy = REFILL_PER_HOST if scope == "per-host" else REFILL_GLOBAL
    directory = tmp_path / proxy_backend
    with origin_server() as target, origin_server() as neighbor:
        with policy_proxy(
            proxy_backend, directory, policy, eager_connect=True, agent_api=True,
            audit_log_request_start=True,
        ) as proxy:
            attempts = []

            def attempt(agent, host, origin):
                before = (origin.accepts, len(origin.requests), len(proxy.events("traffic.egress")))
                status, headers, body = connect(
                    proxy.paths[agent], f"{host}:{origin.server_address[1]}", agent
                )
                request_id = {name.lower(): value for name, value in headers.items()}[
                    "x-safeyolo-request-id"
                ]
                wait_for_request_outcome(proxy, request_id)
                if status == 200:
                    wait_for_accepts(origin, before[0] + 1)
                    assert len(proxy.events("traffic.egress")) == before[2] + 1
                else:
                    assert_rejection(status, headers, body, 429, host)
                    assert json.loads(body)["reason"] == f"Request budget exceeded for {host}"
                    assert (origin.accepts, len(proxy.events("traffic.egress"))) == (before[0], before[2])
                assert len(origin.requests) == before[1]
                assert request_id and request_id != FORGED_REQUEST_ID
                row = {
                    "agent": agent, "host": host, "port": origin.server_address[1],
                    "status": status, "request_id": request_id,
                }
                attempts.append(row)
                return row

            # Rate 20 permits a small burst, then one new admission after the
            # three-second emission interval. Do not assume the burst count.
            for _ in range(6):
                row = attempt("alice", "127.0.0.1", target)
                if row["status"] == 429:
                    break
                if len(attempts) == 1:
                    first_admission = time.monotonic()
            else:
                pytest.fail("The configured CONNECT budget did not exhaust")
            assert any(row["status"] == 200 for row in attempts)
            assert attempt("alice", "127.0.0.1", target)["status"] == 429

            neighbor_status = attempt("bob", "localhost", neighbor)["status"]
            assert neighbor_status == (200 if scope == "per-host" else 429)

            suffix = "127.0.0.1" if scope == "per-host" else "__global__"
            connect_key = f"network:connect:{suffix}"
            request_key = f"network:request:{suffix}"
            before_request = assert_api_response(api_request(proxy, "/budgets"), 200)["budgets"]
            assert connect_key in before_request and request_key not in before_request

            # CONNECT has not spent the ordinary HTTP request counter.
            before = (target.accepts, len(target.requests), len(proxy.events("traffic.egress")))
            status, headers, body = send_request(
                proxy.paths["alice"], f"http://127.0.0.1:{target.server_address[1]}/connect-control"
            )
            assert (status, body) == (200, b"hello")
            http_id = {name.lower(): value for name, value in headers.items()}[
                "x-safeyolo-request-id"
            ]
            wait_for_request_outcome(proxy, http_id)
            wait_for_accepts(target, before[0] + 1)
            assert len(target.requests) == before[1] + 1
            assert target.requests[-1] == {"method": "GET", "target": "/connect-control"}
            assert len(proxy.events("traffic.egress")) == before[2] + 1
            after_request = assert_api_response(api_request(proxy, "/budgets"), 200)["budgets"]
            assert {connect_key, request_key} <= set(after_request)

            # The denied attempts do not change the refill schedule. Wait
            # beyond the first admission's interval, with a timing margin.
            time.sleep(max(0, first_admission + 3.5 - time.monotonic()))
            recovered = attempt("alice", "127.0.0.1", target)
            assert recovered["status"] == 200
            assert len({row["request_id"] for row in attempts}) == len(attempts)
            assert http_id not in {row["request_id"] for row in attempts}
            assert reset_audits(proxy, proxy_backend) == []

            audits = [
                row for row in read_events(directory / "audit.jsonl")
                if row.get("event") == "security.network_guard"
                and row.get("details", {}).get("method") == "CONNECT"
            ]
            assert [
                (row["agent"], row["host"], row["request_id"], row["decision"])
                for row in audits
            ] == [
                (row["agent"], row["host"], row["request_id"],
                 "budget_exceeded" if row["status"] == 429 else "allow")
                for row in attempts
            ]
            assert all(row["details"]["port"] == attempt["port"]
                       for row, attempt in zip(audits, attempts, strict=True))
            assert all(row["details"]["connection_id"] for row in audits)
            connect_requests = [
                row for row in proxy.events("traffic.request_outcome")
                if row["request_id"] in {attempt["request_id"] for attempt in attempts}
            ]
            if proxy_backend == "rust":
                assert [(row["request_id"], row["details"]["status"]) for row in connect_requests] == [
                    (row["request_id"], row["status"]) for row in attempts
                ]
                assert [row["details"]["connection_id"] for row in connect_requests] == [
                    row["details"]["connection_id"] for row in audits
                ]
            else:
                assert connect_requests == []  # Python records CONNECT in the security audit.
            assert target.accepts == sum(
                row["status"] == 200 and row["host"] == "127.0.0.1" for row in attempts
            ) + 1  # The one independent HTTP request.
            assert neighbor.accepts == int(neighbor_status == 200)
            assert len(target.requests) == 1 and neighbor.requests == []
            assert len(proxy.events("traffic.egress")) == target.accepts + neighbor.accepts


@pytest.mark.parametrize("scope", ["per-host", "global"])
def test_network_limits_count_reused_requests_and_fresh_tunnels(proxy_backend, tmp_path, scope):
    """Exhaust both budget actions and observe the separate origin effects."""
    policy = REFILL_PER_HOST if scope == "per-host" else REFILL_GLOBAL
    directory = tmp_path / proxy_backend
    with origin_server(keep_alive=True) as target, origin_server() as neighbor:
        with policy_proxy(
            proxy_backend, directory, policy, eager_connect=True, agent_api=True,
            audit_log_request_start=True,
        ) as proxy:
            attempts = []

            def tunnel(agent, host, origin):
                before = (origin.accepts, len(origin.requests), len(proxy.events("traffic.egress")))
                status, headers, body = connect(
                    proxy.paths[agent], f"{host}:{origin.server_address[1]}", agent,
                )
                request_id = {name.lower(): value for name, value in headers.items()}[
                    "x-safeyolo-request-id"
                ]
                wait_for_request_outcome(proxy, request_id)
                if status == 200:
                    wait_for_accepts(origin, before[0] + 1)
                    assert len(proxy.events("traffic.egress")) == before[2] + 1
                else:
                    assert_rejection(status, headers, body, 429, host)
                    assert json.loads(body)["reason"] == f"Request budget exceeded for {host}"
                    assert (origin.accepts, len(proxy.events("traffic.egress"))) == (before[0], before[2])
                assert len(origin.requests) == before[1]
                attempts.append(("CONNECT", agent, host, origin.server_address[1], status, request_id))
                return status

            first_connect = time.monotonic()
            for _ in range(6):
                if tunnel("alice", "127.0.0.1", target) == 429:
                    break
            else:
                pytest.fail("The configured CONNECT budget did not exhaust")
            assert any(row[0] == "CONNECT" and row[4] == 200 for row in attempts)
            assert tunnel("alice", "127.0.0.1", target) == 429
            assert tunnel("bob", "localhost", neighbor) == (200 if scope == "per-host" else 429)

            suffix = "127.0.0.1" if scope == "per-host" else "__global__"
            connect_key = f"network:connect:{suffix}"
            request_key = f"network:request:{suffix}"
            budgets = assert_api_response(api_request(proxy, "/budgets"), 200)["budgets"]
            assert connect_key in budgets and request_key not in budgets

            client = connection(proxy.paths["alice"])
            client_socket = client.sock
            forwarded = []

            def http_request(path):
                before = (target.accepts, len(target.requests), len(proxy.events("traffic.egress")))
                assert client.sock is client_socket
                client.request(
                    "GET", f"http://127.0.0.1:{target.server_address[1]}{path}",
                    headers={"Connection": "keep-alive", "X-SafeYolo-Agent": "bob",
                             "X-SafeYolo-Request-Id": FORGED_REQUEST_ID},
                )
                response = client.getresponse()
                status, headers, body = response.status, dict(response.getheaders()), response.read()
                response.close()
                identifier = {name.lower(): value for name, value in headers.items()}[
                    "x-safeyolo-request-id"
                ]
                wait_for_request_outcome(proxy, identifier)
                if status == 200:
                    assert body == b"hello"
                    assert client.sock is client_socket
                    forwarded.append({"method": "GET", "target": path})
                    assert len(target.requests) == before[1] + 1
                else:
                    assert_rejection(status, headers, body, 429, "127.0.0.1")
                    assert json.loads(body)["reason"] == "Request budget exceeded for 127.0.0.1"
                    assert (target.accepts, len(target.requests), len(proxy.events("traffic.egress"))) == before
                assert [(row["method"], row["target"]) for row in target.requests] == [
                    (row["method"], row["target"]) for row in forwarded
                ]
                attempts.append(("GET", "alice", "127.0.0.1", target.server_address[1],
                                 status, identifier))
                return status

            try:
                first_request = time.monotonic()
                for index in range(6):
                    if http_request(f"/reused-{index}") == 429:
                        break
                else:
                    pytest.fail("The configured request budget did not exhaust")
                assert len(forwarded) >= 2
            finally:
                client.close()
            assert all(row["connection_id"] for row in target.requests)

            before = (neighbor.accepts, len(neighbor.requests), len(proxy.events("traffic.egress")))
            status, headers, body = send_request(
                proxy.paths["bob"], f"http://localhost:{neighbor.server_address[1]}/neighbor"
            )
            identifier = {name.lower(): value for name, value in headers.items()}[
                "x-safeyolo-request-id"
            ]
            wait_for_request_outcome(proxy, identifier)
            assert status == (200 if scope == "per-host" else 429)
            if status == 200:
                assert body == b"hello"
                assert len(neighbor.requests) == before[1] + 1
            else:
                assert_rejection(status, headers, body, 429, "localhost")
                assert (neighbor.accepts, len(neighbor.requests), len(proxy.events("traffic.egress"))) == before
            attempts.append(("GET", "bob", "localhost", neighbor.server_address[1],
                             status, identifier))

            budgets = assert_api_response(api_request(proxy, "/budgets"), 200)["budgets"]
            assert {connect_key, request_key} <= set(budgets)
            time.sleep(max(0, max(first_connect, first_request) + 3.5 - time.monotonic()))
            assert tunnel("alice", "127.0.0.1", target) == 200
            status, headers, body = send_request(
                proxy.paths["alice"], f"http://127.0.0.1:{target.server_address[1]}/recovered"
            )
            assert (status, body) == (200, b"hello")
            assert [(row["method"], row["target"]) for row in target.requests] == [
                (row["method"], row["target"]) for row in forwarded
            ] + [("GET", "/recovered")]
            identifier = {name.lower(): value for name, value in headers.items()}[
                "x-safeyolo-request-id"
            ]
            wait_for_request_outcome(proxy, identifier)
            attempts.append(("GET", "alice", "127.0.0.1", target.server_address[1],
                             status, identifier))
            assert len({row[5] for row in attempts}) == len(attempts)
            assert FORGED_REQUEST_ID not in {row[5] for row in attempts}
            assert reset_audits(proxy, proxy_backend) == []

            denials = [
                row for row in read_events(directory / "audit.jsonl")
                if row.get("event") == "security.network_guard"
                and row.get("decision") == "budget_exceeded"
            ]
            assert [(row["details"]["method"], row["agent"], row["host"],
                     row["details"]["port"], row["request_id"]) for row in denials] == [
                (method, agent, host, port, request_id)
                for method, agent, host, port, status, request_id in attempts if status == 429
            ]
            http_ids = {attempt[5] for attempt in attempts if attempt[0] == "GET"}
            requests = [row for row in proxy.events("traffic.request_outcome")
                        if row["request_id"] in http_ids]
            assert [(row["agent"], row["host"], row["details"]["status"], row["request_id"])
                    for row in requests] == [
                (agent, host, status, request_id)
                for method, agent, host, _port, status, request_id in attempts if method == "GET"
            ]


@pytest.mark.parametrize("scope", ["per-host", "global"])
def test_network_connect_limit_scope_and_request_separation(proxy_backend, tmp_path, monkeypatch, scope):
    """Count admitted dials, local 429s and an independent HTTP request."""
    def no_operator_defaults():
        raise AssertionError("Use only the fixture-owned operator endpoint and token")

    monkeypatch.setattr("safeyolo.api.get_admin_token", no_operator_defaults)
    monkeypatch.setattr("safeyolo.api.load_config", no_operator_defaults)
    directory = tmp_path / proxy_backend
    directory.mkdir()
    token_file = tmp_path / "operator-token"
    token_file.touch(mode=0o600)
    token_file.write_text(TOKEN + "\n")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        admin_port = reservation.getsockname()[1]
    assert admin_port != 9090
    policy = PER_HOST_POLICY if scope == "per-host" else GLOBAL_POLICY
    with origin_server() as target, origin_server() as neighbor:
        with policy_proxy(
            proxy_backend,
            directory,
            policy,
            eager_connect=True,
            agent_api=True,
            admin_port=admin_port,
            admin_api_token_file=token_file,
            audit_log_request_start=True,
        ) as proxy:
            started = time.monotonic()
            client = AdminAPI(base_url=f"http://127.0.0.1:{admin_port}", token=TOKEN, timeout=5)
            attempts = []

            def attempt(agent, host, origin):
                before = (origin.accepts, len(origin.requests), len(proxy.events("traffic.egress")))
                status, headers, body = connect(
                    proxy.paths[agent], f"{host}:{origin.server_address[1]}", agent
                )
                request_id = {name.lower(): value for name, value in headers.items()}[
                    "x-safeyolo-request-id"
                ]
                wait_for_request_outcome(proxy, request_id)
                if status == 200:
                    wait_for_accepts(origin, before[0] + 1)
                    assert len(proxy.events("traffic.egress")) == before[2] + 1
                else:
                    assert_rejection(status, headers, body, 429, host)
                    assert json.loads(body)["reason"] == f"Request budget exceeded for {host}"
                    assert (origin.accepts, len(proxy.events("traffic.egress"))) == (before[0], before[2])
                assert len(origin.requests) == before[1]
                assert request_id and request_id != FORGED_REQUEST_ID
                attempts.append({
                    "agent": agent, "host": host, "port": origin.server_address[1],
                    "status": status, "request_id": request_id,
                    "headers": headers, "body_hex": body.hex(),
                    "origin_accepts_before": before[0], "origin_accepts_after": origin.accepts,
                    "origin_requests_before": before[1], "origin_requests_after": len(origin.requests),
                })
                (directory / "connect-limit-wire.json").write_text(json.dumps(attempts, indent=2) + "\n")
                return status

            # Rate one permits a small GCRA burst. Observe exhaustion well
            # before refill, without asserting a token-bucket window edge.
            for index in range(4):
                status = attempt(("alice", "bob")[index % 2], "127.0.0.1", target)
                if status == 429:
                    break
            else:
                pytest.fail("The configured CONNECT budget did not exhaust within four attempts")
            assert any(row["status"] == 200 for row in attempts)

            neighbor_status = attempt("bob", "localhost", neighbor)
            assert neighbor_status == (200 if scope == "per-host" else 429)

            # A direct HTTP request to the exhausted host has its own counter.
            before = (target.accepts, len(target.requests))
            status, headers, body = send_request(
                proxy.paths["alice"], f"http://127.0.0.1:{target.server_address[1]}/connect-control"
            )
            assert (status, body) == (200, b"hello")
            wait_for_accepts(target, before[0] + 1)
            assert len(target.requests) == before[1] + 1
            assert target.requests[-1] == {"method": "GET", "target": "/connect-control"}
            report = assert_api_response(api_request(proxy, "/budgets"), 200)
            suffix = "127.0.0.1" if scope == "per-host" else "__global__"
            assert {f"network:connect:{suffix}", f"network:request:{suffix}"} <= set(report["budgets"])

            unauthorized = operator_wire(
                proxy, admin_port, "POST", "/admin/budgets/reset", body=b"{}", token=None
            )
            assert len(unauthorized) == 1 and unauthorized[0]["status"] == 401
            assert attempt("alice", "127.0.0.1", target) == 429
            resource = "network:connect:127.0.0.1" if scope == "per-host" else None
            reset_result = client.reset_budget(resource)
            assert reset_result == {"status": "ok", "resource": resource or "all", "reset_count": 0}
            assert attempt("alice", "127.0.0.1", target) == 200
            assert reset_audits(proxy, proxy_backend) == RESET_EVENTS

            requests = proxy.events("traffic.request_outcome")
            connect_ids = {row["request_id"] for row in attempts}
            connect_requests = [row for row in requests if row["request_id"] in connect_ids]
            if proxy_backend == "rust":
                assert [
                    (row["agent"], row["host"], row["details"]["port"], row["details"]["status"], row["request_id"])
                    for row in connect_requests
                ] == [
                    (row["agent"], row["host"], row["port"], row["status"], row["request_id"])
                    for row in attempts
                ]
            else:
                assert connect_requests == []  # Python records CONNECT in the security audit.
            assert len(requests) == len(connect_requests) + 2
            request_id = {name.lower(): value for name, value in headers.items()}[
                "x-safeyolo-request-id"
            ]
            request_event = next(row for row in requests if row["request_id"] == request_id)
            budget_read_event = next(row for row in requests if row["host"] == "_safeyolo.proxy.internal")
            assert (budget_read_event["host"], budget_read_event["details"]["status"], budget_read_event["details"]["decision"]) == (
                "_safeyolo.proxy.internal", 200, "local"
            )
            assert (request_event["agent"], request_event["host"], request_event["details"]["port"],
                    request_event["details"]["status"], request_event["request_id"]) == (
                "alice", "127.0.0.1", target.server_address[1], 200, request_id,
            )
            assert len({row["request_id"] for row in attempts}) == len(attempts)

            audits = [
                row for row in read_events(directory / "audit.jsonl")
                if row.get("event") == "security.network_guard" and row.get("details", {}).get("method") == "CONNECT"
            ]
            assert [
                (row["agent"], row["host"], row["request_id"], row["decision"])
                for row in audits
            ] == [
                (row["agent"], row["host"], row["request_id"],
                 "budget_exceeded" if row["status"] == 429 else "allow")
                for row in attempts
            ]
            assert all(row["details"]["port"] == attempt["port"] for row, attempt in zip(audits, attempts, strict=True))
            assert all(row["details"]["connection_id"] for row in audits)
            if proxy_backend == "rust":
                assert [row["details"]["connection_id"] for row in connect_requests] == [
                    row["details"]["connection_id"] for row in audits
                ]
            assert target.accepts == sum(row["status"] == 200 and row["host"] == "127.0.0.1" for row in attempts) + 1
            assert neighbor.accepts == int(neighbor_status == 200)
            assert len(target.requests) == 1 and neighbor.requests == []
            assert len(proxy.events("traffic.egress")) == target.accepts + neighbor.accepts
            assert time.monotonic() - started < 30, "Scenario crossed the rate-one no-refill interval"
            (directory / "connect-limit-origin.json").write_text(json.dumps({
                "target_accepts": target.accepts, "target_requests": target.requests,
                "neighbor_accepts": neighbor.accepts, "neighbor_requests": neighbor.requests,
            }, indent=2) + "\n")
