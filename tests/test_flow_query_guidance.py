"""Execute the documented flow-query shell wrapper against a local synthetic API."""

from __future__ import annotations

import json
import shlex
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def test_sy_api_preserves_query_payloads_http_errors_timeouts_and_invalid_json(tmp_path):
    guidance = (
        Path(__file__).resolve().parents[1]
        / "cli/src/safeyolo/agent_context/skills/safeyolo/references/agent-api.md"
    ).read_text()
    recipe = "sy_api() (" + guidance.split("sy_api() (", 1)[1].split("\n)", 1)[0] + "\n)"
    token = tmp_path / "synthetic-token"
    token.write_text("synthetic-query-token")
    release_slow = threading.Event()
    requests = []
    payloads = {
        "/empty": {"flows": [], "count": 0, "hints": [{"code": "no_matching_records"}],
                   "effective_query": {"filters": {"limit": 50}}},
        "/invalid": {"error": "unknown filter(s): methd", "validation": {
            "code": "unknown_filter", "field": "methd", "alternatives": ["method"]}},
        "/unavailable": {"error": "Flow store not available", "code": "flow_store_unavailable"},
    }

    class Api(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            assert self.headers["Authorization"] == "Bearer synthetic-query-token"
            requests.append(self.path)
            if self.path == "/slow":
                release_slow.wait(2)
                return
            self.send_response({"/invalid": 400, "/unavailable": 503}.get(self.path, 200))
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(
                b"{broken" if self.path == "/malformed" else
                b"" if self.path == "/no-json" else json.dumps(payloads[self.path]).encode()
            )

    server = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    recipe = recipe.replace("/app/agent_token", shlex.quote(str(token))).replace(
        "http://_safeyolo.proxy.internal", f"http://127.0.0.1:{server.server_port}"
    )
    try:
        for path, expected_status in [("/empty", 0), ("/invalid", 22), ("/unavailable", 22),
                                      ("/slow", None), ("/malformed", None), ("/no-json", None)]:
            command = recipe + '\nset -o pipefail\nsy_api "$1" --max-time "$2" | jq -e .'
            reply = subprocess.run(
                ["bash", "-c", command, "flow-query-example", path, "0.1" if path == "/slow" else "2"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            if expected_status is None:
                assert reply.returncode != 0, (path, reply.stderr)
            else:
                assert reply.returncode == expected_status, (path, reply.stderr)
            if path in payloads:
                assert json.loads(reply.stdout) == payloads[path]
            else:
                assert not reply.stdout
            assert "synthetic-query-token" not in reply.stdout + reply.stderr
            if path == "/slow":
                assert "curl: (28)" in reply.stderr
                release_slow.set()
    finally:
        release_slow.set()
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
    assert requests == ["/empty", "/invalid", "/unavailable", "/slow", "/malformed", "/no-json"]
