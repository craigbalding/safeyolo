"""Join a native response ID to its retained flow with a prepared proxy."""

import json
import sqlite3
import time

from tests.proxy_contracts.harness import connection, request
from tests.proxy_contracts.test_http_test_context import parent_server
from tests.proxy_contracts.test_native_network_policy import policy_proxy

TOKEN = "synthetic-installed-flow-token"
SPOOF = "req-" + "d" * 32


def test_installed_native_response_header_opens_retained_owned_flow(proxy_backend, tmp_path):
    directory = tmp_path / "proxy"
    policy = json.dumps({
        "permissions": [{"action": "network:request", "resource": "*", "effect": "allow"}],
        "addons": {"test_context": {"target_hosts": ["127.0.0.1"]}},
    })
    with parent_server(response_body=b"response text", response_status=201, response_content_type="text/plain",
                       response_headers=[("X-SafeYolo-Request-Id", SPOOF)]) as origin:
        with policy_proxy(proxy_backend, directory, policy, policy_format="json", agent_api=True,
                          agent_api_token=TOKEN.encode(), flow_store_enabled=True,
                          test_context_block=True, circuit_breaker_enabled=False) as proxy:
            client = connection(proxy.paths["alice"])
            try:
                client.request("POST", f"http://127.0.0.1:{origin.server_port}/owned", body=b"request text",
                               headers={"X-SafeYolo-Test-Context": "run=installed;agent=alice;test=lookup;role=tester",
                                        "X-SafeYolo-Request-Id": SPOOF, "Content-Type": "text/plain",
                                        "Connection": "close"})
                response = client.getresponse()
                assert response.status == 201
                identifiers = [value for name, value in response.getheaders()
                               if name.lower() == "x-safeyolo-request-id"]
                assert len(identifiers) == 1
                identifier = identifiers[0]
                assert identifier.startswith("req-") and identifier != SPOOF
                assert response.read() == b"response text"
            finally:
                client.close()
            assert origin.requests[0]["body"] == b"request text"

            # Wait for the same asynchronous SQLite boundary as the Rust test.
            # The consumer then makes exactly one authenticated API request.
            deadline = time.monotonic() + 5
            while True:
                with sqlite3.connect(directory / "flows.sqlite3") as database:
                    retained = database.execute("SELECT id FROM flows WHERE request_id = ?",
                                                (identifier,)).fetchone()
                if retained is not None:
                    break
                assert time.monotonic() < deadline, "owned flow was not retained"
                time.sleep(0.01)
            status, _, body = request(
                proxy.paths["alice"], f"http://_safeyolo.proxy.internal/api/flows/by-request-id/{identifier}",
                headers={"Authorization": f"Bearer {TOKEN}", "Connection": "close"},
            )
            assert status == 200, body
            value = json.loads(body)
            assert value["flow"]["request_id"] == identifier
            assert value["flow"]["method"] == "POST"
            assert value["flow"]["status_code"] == 201
            assert value["request_body"]["body_text"] == "request text"
            assert value["response_body"]["body_text"] == "response text"
