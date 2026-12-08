"""Real SSE socket ownership during cancellation and graceful shutdown."""

from __future__ import annotations

import http.client
import json
import os
import select
import socket
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.proxy_contracts.harness import (
    RunningProxy,
    child_process,
    connection,
    launch_proxy,
    request,
    request_log_report,
    wait_ready,
)
from tests.proxy_contracts.scenarios import POLICY

FIRST = b"data: first\n\n"
LAST = b"data: last\n\n"


class EventOrigin(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *, headers_only=False, truncate=False, content_type="text/event-stream"):
        self.headers_only = headers_only
        self.truncate = truncate
        self.content_type = content_type
        self.first_sent = threading.Event()
        self.release = threading.Event()
        self.peer_closed = threading.Event()
        self.finished = threading.Event()
        self.requests = 0
        super().__init__(("127.0.0.1", 0), EventHandler)


class EventHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        self.server.requests += 1
        assert self.path == "/events"
        self.send_response(200)
        self.send_header("Content-Type", self.server.content_type)
        self.send_header("X-Fixture-Private", "synthetic-private-header1874")
        self.send_header("Connection", "close")
        if self.server.truncate:
            self.send_header("Content-Length", str(len(FIRST) + len(LAST)))
        self.end_headers()
        try:
            if not self.server.headers_only:
                self.wfile.write(FIRST)
                self.wfile.flush()
                self.server.first_sent.set()
            deadline = time.monotonic() + 12
            while not self.server.release.is_set() and time.monotonic() < deadline:
                readable, _, _ = select.select([self.connection], [], [], 0.02)
                if readable and not self.connection.recv(1, socket.MSG_PEEK):
                    self.server.peer_closed.set()
                    return
            if self.server.release.is_set() and not self.server.truncate:
                self.wfile.write(LAST)
                self.wfile.flush()
        except (ConnectionResetError, BrokenPipeError):
            self.server.peer_closed.set()
        finally:
            self.server.finished.set()


@contextmanager
def event_origin(**options):
    origin = EventOrigin(**options)
    worker = threading.Thread(target=origin.serve_forever)
    worker.start()
    try:
        yield origin
    finally:
        origin.release.set()
        origin.shutdown()
        origin.server_close()
        worker.join(timeout=3)
        assert not worker.is_alive()


def wait_until(predicate, timeout=2):
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline
        time.sleep(0.02)


def event_url(origin):
    return f"http://127.0.0.1:{origin.server_address[1]}/events"


def test_early_sse_disconnect_exits_and_restarts(proxy_backend, tmp_path):
    directory = tmp_path / proxy_backend
    with launch_proxy(proxy_backend, directory, POLICY, native_policy=True) as proxy:
        config = (directory / "proxy.json").read_bytes()
        policy = (directory / "policy.toml").read_bytes()
        with event_origin() as origin:
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(proxy.paths["alice"])
                url = event_url(origin)
                client.sendall(f"GET {url} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode())
                received = bytearray()
                while FIRST not in received:
                    part = client.recv(4096)
                    assert part, received
                    received.extend(part)
                assert b"200" in received.split(b"\r\n", 1)[0]
                assert origin.first_sent.is_set()
            # The raw client socket is now actually gone. Observe the origin
            # close before SIGTERM, so shutdown cannot cause the cancellation.
            assert origin.peer_closed.wait(2), "upstream stayed open after client disconnect"
            assert origin.finished.wait(2)
            assert origin.requests == 1
            wait_until(lambda: proxy.events("traffic.response_progress"))
            final, = [e["details"] for e in proxy.events("traffic.response_progress")]
            assert final["downstream_body"] == "released_before_eof"
            assert final["downstream_body_bytes"] == len(FIRST) and final["client_receipt"] == "unknown"

        first_pid = proxy.process.pid
        start = time.monotonic()
        proxy.process.terminate()
        wait_until(lambda: not proxy.readiness_file.exists())
        assert proxy.process.wait(timeout=3) == 0
        assert time.monotonic() - start < 3
        for path in proxy.paths.values():
            with socket.socket(socket.AF_UNIX) as client:
                assert client.connect_ex(path) != 0

        restart_dir = directory / "restart"
        restart_dir.mkdir()
        environment = os.environ.copy()
        environment["SAFEYOLO_LOG_PATH"] = str(directory / "audit.jsonl")
        with child_process(proxy.process.args, restart_dir, environment) as process:
            wait_ready(
                process, [proxy.readiness_file, *proxy.paths.values()],
                restart_dir / "process.log", readiness_file=proxy.readiness_file,
                expected_backend="rust-m2",
            )
            restarted = RunningProxy(proxy.paths, proxy.audit_log, process, proxy.readiness_file)
            assert process.pid != first_pid
            assert json.loads(proxy.readiness_file.read_text())["pid"] == process.pid
            assert (directory / "proxy.json").read_bytes() == config
            assert (directory / "policy.toml").read_bytes() == policy
            with event_origin() as origin:
                origin.release.set()
                assert request(restarted.paths["alice"], event_url(origin))[0] == 200
                status, headers, _ = request(restarted.paths["bob"], event_url(origin))
                headers = {name.lower(): value for name, value in headers.items()}
                assert status == 403 and headers.get("x-blocked-by") == "network-guard"
                assert origin.requests == 1
        assert not proxy.readiness_file.exists()
    report = request_log_report(proxy, proxy.events("traffic.response_progress")[0])
    progress = [row["record"] for row in report["records"]
                if row["record"]["event"] == "traffic.response_progress"]
    assert len(progress) == 1
    assert progress[0]["details"]["downstream_body"] == "released_before_eof"


def test_live_sse_response_shutdown_behavior(proxy_backend, tmp_path):
    with launch_proxy(proxy_backend, tmp_path / proxy_backend, POLICY, native_policy=True) as proxy:
        with event_origin() as origin:
            client = connection(proxy.paths["alice"])
            response = None
            try:
                client.request("GET", event_url(origin), headers={"Connection": "close"})
                response = client.getresponse()
                assert response.status == 200
                assert response.read(len(FIRST)) == FIRST
                # HTTPConnection detaches a close-delimited HTTPResponse. Its
                # close() does not close the still-open response socket.
                client.close()
                assert not origin.peer_closed.is_set()
                start = time.monotonic()
                proxy.process.terminate()
                wait_until(lambda: not proxy.readiness_file.exists())
                if proxy_backend == "rust":
                    assert proxy.process.poll() is None
                    assert not origin.peer_closed.is_set()
                    origin.release.set()
                    assert response.read() == LAST
                else:
                    assert origin.peer_closed.wait(2)
                    origin.release.set()
                    assert response.read() == b""
                assert origin.finished.wait(2)
                assert proxy.process.wait(timeout=3) == 0
                assert time.monotonic() - start < 3
            finally:
                origin.release.set()
                if response is not None:
                    response.close()
                client.close()


@pytest.mark.parametrize("headers_only", [True, False])
def test_host_locates_quiet_sse_before_recovery(proxy_backend, tmp_path, headers_only):
    with event_origin(headers_only=headers_only) as origin:
        with launch_proxy(proxy_backend, tmp_path / "quiet", POLICY, native_policy=True) as proxy:
            client = connection(proxy.paths["alice"])
            client.request("GET", event_url(origin))
            response = client.getresponse()
            request_id = response.getheader("x-safeyolo-request-id")
            if not headers_only:
                assert response.read(len(FIRST)) == FIRST

            def snapshots():
                return [e["details"] for e in proxy.events("traffic.response_progress") if e["request_id"] == request_id]
            wait_until(lambda: snapshots(), timeout=9)
            stalled, = snapshots()
            assert stalled["phase"] == "waiting_for_upstream_data"
            assert stalled["last_progress_age_ms"] >= 4900
            assert bool(stalled["upstream_body_bytes"]) == origin.first_sent.is_set()
            assert (stalled["first_data_ms"] is None) == headers_only
            origin.release.set()
            assert response.read() == LAST
            response.close()
            client.close()
        stalled, final = snapshots()
        assert final["phase"] == "terminal" and final["upstream_protocol"] == "complete"
        assert final["downstream_body"] == "complete" and final["client_receipt"] == "unknown"
        assert final["upstream_body_bytes"] == len(LAST) + (0 if headers_only else len(FIRST))
        assert final["downstream_body_bytes"] == final["upstream_body_bytes"]
        assert final["last_data_ms"] >= stalled["elapsed_ms"]
        assert "data: " not in json.dumps(final)
        observed = next(e for e in proxy.events("traffic.response_progress") if e["request_id"] == request_id)
        report = request_log_report(proxy, observed)
        retained = [row["record"]["details"] for row in report["records"]
                    if row["record"]["event"] == "traffic.response_progress"]
        assert retained == [stalled, final]
        assert "synthetic-private-header1874" not in json.dumps(report)
        assert "data: " not in json.dumps(report)
        assert "synthetic-private-header1874" not in proxy.audit_log.read_text()
        assert report["search"]["omitted_rows"] == 0
        assert "outside-window" in report["search"]["limits"]
        text = request_log_report(proxy, observed, structured=False)
        assert request_id in text and "traffic.response_progress" in text
        assert "Client receipt: unknown" in text
        assert "Upstream body:" in text and "Downstream body:" in text
        assert "Last progress age:" in text and "waiting_for_upstream_data" in text
        limited = request_log_report(proxy, observed, lines=1)
        assert limited["search"]["omitted_rows"] > 0
        assert limited["search"]["retained_rows"] == 1
        assert not request_log_report(proxy, observed, agent="bob")["records"]


def test_host_locates_truncated_upstream_body(proxy_backend, tmp_path):
    with event_origin(truncate=True) as origin:
        with launch_proxy(proxy_backend, tmp_path / "short", POLICY, native_policy=True) as proxy:
            client = connection(proxy.paths["alice"])
            client.request("GET", event_url(origin))
            response = client.getresponse()
            assert response.status == 200 and response.read(len(FIRST)) == FIRST
            request_id = response.getheader("x-safeyolo-request-id")
            origin.release.set()
            with pytest.raises(http.client.IncompleteRead):
                response.read()
            response.close()
            client.close()
        final, = [e["details"] for e in proxy.events("traffic.response_progress") if e["request_id"] == request_id]
        assert final["upstream_protocol"] == "aborted"
        assert final["upstream_body_bytes"] == len(FIRST)
        observed, = proxy.events("traffic.response_progress")
        report = request_log_report(proxy, observed)
        assert any(row["record"] == observed for row in report["records"])


def test_host_distinguishes_inspection_replacement_from_upstream_reply(proxy_backend, tmp_path):
    policy = POLICY + '''
[[scan_patterns]]
name = "sse-first-event"
pattern = "data: first"
target = "response"
scope = ["body"]
action = "block"
'''
    with event_origin(content_type="text/plain") as origin:
        origin.release.set()
        with launch_proxy(proxy_backend, tmp_path / "inspected", policy,
                          native_policy=True, inspection={"block_response": True}) as proxy:
            status, headers, body = request(proxy.paths["alice"], event_url(origin))
            assert status == 502 and headers["x-blocked-by"] == "pattern-scanner", (status, headers)
            assert origin.finished.wait(2) and origin.requests == 1
    observed, = proxy.events("traffic.response_progress")
    final = observed["details"]
    assert final["upstream_status"] == 200 and final["prepared_status"] == 502
    assert final["upstream_body_bytes"] == len(FIRST) + len(LAST)
    assert final["downstream_body_bytes"] == len(body)
    assert final["upstream_protocol"] == "complete" and final["downstream_body"] == "complete"
    report = request_log_report(proxy, observed)
    assert any(row["record"] == observed for row in report["records"])
    assert "synthetic-private-header1874" not in json.dumps(report)
    assert "data: " not in json.dumps(report)
    assert "synthetic-private-header1874" not in proxy.audit_log.read_text()
