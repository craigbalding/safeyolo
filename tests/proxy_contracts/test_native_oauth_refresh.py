"""OAuth refresh, reload and restart through the selected native processes."""

import json
import os
import signal
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from safeyolo.api import AdminAPI
from safeyolo.operator_approvals import approve
from tests.blackbox.native_credentials import native_cli, store_credential
from tests.proxy_contracts.harness import launch_proxy, read_events, request
from tests.proxy_contracts.test_gateway_redirect import AGENT_API, AGENT_TOKEN, _origin, _wire
from tests.proxy_contracts.test_gateway_risk_approval import _wait_for

SERVICE = """schema_version: 1
name: simple
default_host: 127.0.0.1
auth:
  type: bearer
  header: Authorization
  scheme: Bearer
  allow_http: true
  refresh_on_401: true
capabilities:
  reader:
    routes:
      - methods: [GET]
        path: /v1/value
"""


@contextmanager
def held_token_endpoint():
    """Release the provider only after the real follower and control requests."""
    entered, release = threading.Event(), threading.Event()
    requests = []

    class TokenResponse(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append((self.path, self.rfile.read(int(self.headers["Content-Length"]))))
            entered.set()
            if not release.wait(10):
                return
            body = b'{"access_token":"synthetic-refreshed-access","expires_in":3600}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), TokenResponse)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port, entered, release, requests
    finally:
        release.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()


def test_oauth_refresh_reaches_origin_once_and_shared_flight_reuses_token(tmp_path):
    binary = native_cli(proxy=Path(os.environ["SAFEYOLO_RUST_PROXY"]))
    services = tmp_path / "services"
    services.mkdir()
    (services / "simple.yaml").write_text(SERVICE)
    builtin = tmp_path / "builtin"
    builtin.mkdir()
    admin_token = tmp_path / "admin-token"
    admin_token.write_text("operator-token")
    authorization = {"Authorization": f"Bearer {AGENT_TOKEN}"}

    with _origin("127.0.0.1") as origin, held_token_endpoint() as (port, entered, release, refreshes):
        origin_port = origin.server_address[1]
        policy = f'''[hosts."127.0.0.1"]
service = "simple"
[hosts."127.0.0.1:{origin_port}"]
egress = "allow"
[hosts."*"]
egress = "deny"
[agents.alice]
agent_id = "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[agents.bob]
agent_id = "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
[controls.credentials]
enabled = true
detection_level = "none"
use_default_credential_rules = false
standard_auth_headers = []
[controls.credentials.entropy]
min_length = 1000
'''

        def store(expiry):
            store_credential(tmp_path / "data", "simple-secret", "synthetic-expired-access", kind="oauth2",
                             refresh_token="synthetic-refresh", token_url=f"http://127.0.0.1:{port}/oauth/token",
                             client_id="synthetic-client", client_secret="synthetic-client-secret",
                             expires_at=expiry, binary=binary)

        def start(source):
            return launch_proxy("rust", tmp_path, source, native_product=True, agent_api=True,
                                admin_port=0, admin_api_token_file=admin_token,
                                gateway_services_dir=services, gateway_builtin_services_dir=builtin)

        def token(proxy):
            def read():
                status, _, body = request(proxy.paths["alice"], AGENT_API + "/gateway/services", headers=authorization)
                return json.loads(body).get("authorized", {}).get("simple", {}).get("token") if status == 200 else None
            return _wait_for(read, "authorized gateway token")

        def send(proxy, selected):
            return request(proxy.paths["alice"], f"http://127.0.0.1:{origin_port}/v1/value",
                           headers={"Authorization": f"Bearer {selected}"})

        store("2099-01-01T00:00:00Z")
        with start(policy) as proxy:
            pending_status, pending_headers, _ = request(
                proxy.paths["alice"], AGENT_API + "/gateway/request-access", method="POST",
                headers=authorization | {"Content-Type": "application/json"},
                body=json.dumps({"service": "simple", "capability": "reader", "reason": "integration"}).encode(),
            )
            assert pending_status == 202
            ready = json.loads(proxy.readiness_file.read_text())
            api = AdminAPI(base_url=f"http://127.0.0.1:{ready['admin_port']}", token="operator-token", timeout=3)
            selected = api.approval(pending_headers["x-safeyolo-request-id"])
            events = [event for event in api.pending_approvals()
                      if all(event.get(key) == selected.get(key)
                             for key in ("approval_id", "request_id", "agent", "action"))]
            assert len(events) == 1 and events[0]["approval"]["approval_type"] == "service"
            assert all(events[0]["action"][key] == value for key, value in {
                "kind": "service_authorize", "agent": "alice", "agent_id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "service": "simple", "capability": "reader",
            }.items())
            assert approve(events[0], api, service_credential="simple-secret") == "authorized"
            current = token(proxy)
            assert send(proxy, current)[0] == 200
            assert not refreshes and len(origin.requests) == 1
            assert b"Authorization: Bearer synthetic-expired-access" in _wire(origin.requests[0])
            store("2020-01-01T00:00:00Z")
            with ThreadPoolExecutor(max_workers=10) as pool:
                first = pool.submit(send, proxy, current)
                try:
                    assert entered.wait(3), read_events(proxy.audit_log)
                    health = [pool.submit(request, proxy.paths["alice"], AGENT_API + "/health", headers=authorization)
                              for _ in range(8)]
                    stats = pool.submit(api.stats)
                    for future in health:
                        status, _, body = future.result(timeout=3)
                        assert status == 200 and "agent_api" in json.loads(body)
                    assert stats.result(timeout=3)
                    assert len(refreshes) == 1
                    proxy.process.send_signal(signal.SIGHUP)
                    reloaded = _wait_for(lambda: (value if (value := token(proxy)) != current else None), "reloaded token")
                    second = pool.submit(send, proxy, reloaded)
                    _wait_for(lambda: any(row["details"].get("outcome") == "refresh_follower"
                                          for row in proxy.events("gateway.evaluated")), "shared refresh follower")
                    assert not first.done() and not second.done()
                    assert len(origin.requests) == 1 and len(refreshes) == 1
                    release.set()
                    for future in (first, second):
                        status, _, body = future.result(timeout=3)
                        assert status == 200 and body == b"untrusted-observer"
                finally:
                    release.set()
            assert len(refreshes) == 1 and b"refresh_token=synthetic-refresh" in refreshes[0][1]
            assert len(origin.requests) == 3
            assert all(b"Authorization: Bearer synthetic-refreshed-access" in _wire(row) for row in origin.requests[1:])
            assert send(proxy, reloaded)[0] == 200
            assert len(origin.requests) == 4 and len(refreshes) == 1
            policy = (tmp_path / "policy.toml").read_text()
        with start(policy) as restarted:
            replacement = token(restarted)
            assert send(restarted, reloaded)[0] == 403
            assert send(restarted, replacement)[0] == 200
            assert len(origin.requests) == 5 and len(refreshes) == 1
            assert b"Authorization: Bearer synthetic-refreshed-access" in _wire(origin.requests[-1])
        assert proxy.process.poll() is not None and restarted.process.poll() is not None
