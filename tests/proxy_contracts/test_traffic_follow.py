"""Exercise the installed traffic CLI against ordinary proxied HTTP exchanges.

SAFEYOLO_NATIVE_CLI initializes private instances and must match SAFEYOLO_RUST_PROXY.
For a CLI-only correction, SAFEYOLO_TRAFFIC_FOLLOW_CLI selects the command under
test. These contracts need no Rust test compilation.
"""

from __future__ import annotations

import array
import base64
import fcntl
import json
import os
import pty
import select
import signal
import socket
import subprocess
import termios
import time
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path

import pytest

from safeyolo.rust_proxy import _ensure_signing_ca
from tests.proxy_contracts.harness import REPO, connection, launch_proxy, request
from tests.proxy_contracts.test_http2_contract import origin_certificate
from tests.proxy_contracts.test_https_contract import intercepted_request, mapped_https_origin
from tests.proxy_contracts.test_request_diagnosis import initialize
from tests.proxy_contracts.test_websocket_contract import read_head

POLICY = 'budget=12000\n[hosts]\n"*"={egress="allow"}\n'


def command(root, *arguments):
    proxy = Path(os.environ.get("SAFEYOLO_RUST_PROXY", REPO / "proxy/target/release/safeyolo-proxy"))
    cli = Path(os.environ.get("SAFEYOLO_TRAFFIC_FOLLOW_CLI",
                             os.environ.get("SAFEYOLO_NATIVE_CLI", proxy.with_name("safeyolo")))).resolve()
    return [str(cli), "--instance-dir", str(root), "traffic", "follow", *arguments]


@contextmanager
def follower(root, *arguments):
    process = subprocess.Popen(command(root, *arguments), stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, bufsize=0)
    try:
        assert event(process)["event"] == "ready"
        yield process
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        process.stdout.close()
        process.stderr.close()


def event(process):
    assert select.select([process.stdout], [], [], 5)[0], "traffic event did not arrive"
    line = process.stdout.readline()
    assert line, process.stderr.read().decode()
    return json.loads(line)


@pytest.mark.parametrize("headers,body", [(False, False), (True, False), (False, True), (True, True)])
@pytest.mark.parametrize("agent", [None, "alice"])
def test_follow_selects_fields_and_agents_before_sse_completes(tmp_path, headers, body, agent):
    root = tmp_path / "instance"
    initialize(root)
    arguments = ["--json"]
    if headers:
        arguments.append("--headers")
    if body:
        arguments.append("--body")
    if agent:
        arguments += ["--agent", agent]
    with ExitStack() as stack:
        origin = stack.enter_context(socket.socket())
        origin.bind(("127.0.0.1", 0))
        origin.listen()
        origin.settimeout(5)
        target = f"http://127.0.0.1:{origin.getsockname()[1]}"
        proxy = stack.enter_context(launch_proxy("rust", root, POLICY, native_product=True, admin_port=0))
        # A completed exchange before subscription must not be replayed.
        assert request(proxy.paths["alice"], "http://127.0.0.1:1/before-subscription")[0] == 502
        following = stack.enter_context(follower(root, *arguments))
        records = []
        streams = {}
        # Both requests remain open together. Headers cannot relabel Bob as Alice.
        for name in ("alice", "bob"):
            client = stack.enter_context(closing(connection(proxy.paths[name])))
            client.putrequest("POST", f"{target}/{name}")
            client.putheader("X-SafeYolo-Agent", "alice")
            client.putheader("X-Repeat", "one")
            client.putheader("X-Repeat", "two")
            client.putheader("Content-Length", "2")
            client.endheaders(b"{}")
            upstream, _ = origin.accept()
            stack.enter_context(upstream)
            read_head(upstream)
            streams[name] = upstream
            if agent is None or agent == name:
                head = event(following)
                assert head["event"] == "request" and head["method"] == "POST"
                assert head["url"] == f"{target}/{name}"
                assert ("headers" in head) == headers
                if headers:
                    repeated = [v for k, v in head["headers"] if k.lower() == "x-repeat"]
                    assert repeated == ["one", "two"]
                records.append(head)
                if body:
                    upload = event(following)
                    assert upload["event"] == "body" and upload["side"] == "request"
                    assert base64.b64decode(upload["data_base64"]) == b"{}"
                    records.append(upload)
        for name in ("bob", "alice"):
            upstream = streams[name]
            upstream.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                             b"X-Repeat: first\r\nX-Repeat: second\r\nConnection: close\r\n\r\n")
            if agent is None or agent == name:
                response = event(following)
                assert response["event"] == "response" and response["status"] == 200
                assert ("headers" in response) == headers
                if headers:
                    repeated = [v for k, v in response["headers"] if k.lower() == "x-repeat"]
                    assert repeated == ["first", "second"]
                records.append(response)
            for payload in (b"data: first\n\n", b"data: second\n\n"):
                upstream.sendall(payload)
                if body and (agent is None or agent == name):
                    chunk = event(following)
                    assert chunk["event"] == "body" and chunk["side"] == "response"
                    assert base64.b64decode(chunk["data_base64"]) == payload
                    assert "headers" not in chunk
                    records.append(chunk)
        # Every assertion above precedes origin closure; no completed-body read
        # can satisfy this test. Each side must use the same authoritative ID.
        ids = {row["agent"]: row["id"] for row in records if row["event"] == "request"}
        assert len(set(ids.values())) == (1 if agent else 2)
        for row in records:
            assert row["id"] == ids[row["agent"]]
            assert isinstance(row["timestamp"], (int, float)) and row["timestamp"] > 0
        assert not select.select([following.stdout], [], [], 0.1)[0], "unselected traffic leaked"


def terminal_until(descriptor, needle):
    output = bytearray()
    deadline = time.monotonic() + 5
    while needle not in output:
        assert select.select([descriptor], [], [], max(0, deadline - time.monotonic()))[0], output
        output.extend(os.read(descriptor, 65536))
    return output.decode()


def test_follow_observes_intercepted_https_without_test_context(tmp_path):
    root = tmp_path / "instance"
    initialize(root)
    _ensure_signing_ca(root / "ca")
    pem, ca = origin_certificate(tmp_path)
    with mapped_https_origin(pem, pem, ("localhost",)) as (_, parent):
        with launch_proxy("rust", root, POLICY, native_product=True, tls=True,
                          upstream_ca=ca, parent_proxy=parent, admin_port=0) as proxy:
            with follower(root, "--headers", "--body", "--json") as following:
                status, _, payload = intercepted_request(proxy, "localhost", path="/secure")
                assert status == 200 and payload == b"hello"
                head, response, data = [event(following) for _ in range(3)]
                assert head["event"] == "request" and head["url"] == "https://localhost/secure"
                assert response["event"] == "response" and response["status"] == 200
                assert data["event"] == "body" and data["side"] == "response"
                assert base64.b64decode(data["data_base64"]) == payload
                assert {row["id"] for row in (head, response, data)} == {head["id"]}
                assert {row["agent"] for row in (head, response, data)} == {"alice"}


def test_follow_terminal_escapes_payload_and_cancels_with_ctrl_c(tmp_path):
    root = tmp_path / "instance"
    initialize(root)
    with ExitStack() as stack:
        origin = stack.enter_context(socket.socket())
        origin.bind(("127.0.0.1", 0))
        origin.listen()
        origin.settimeout(5)
        target = f"http://127.0.0.1:{origin.getsockname()[1]}/terminal"
        proxy = stack.enter_context(launch_proxy("rust", root, POLICY, native_product=True, admin_port=0))
        pid, terminal = pty.fork()
        if pid == 0:
            os.execv(command(root)[0], command(root, "--headers", "--body"))
        reaped = False
        try:
            assert "all agents" in terminal_until(terminal, b"Ctrl-C to stop.")
            client = stack.enter_context(closing(connection(proxy.paths["alice"])))
            client.request("GET", target, headers={"X-Terminal": "synthetic-terminal-value"})
            upstream, _ = origin.accept()
            stack.enter_context(upstream)
            read_head(upstream)
            upstream.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                             b"Connection: close\r\n\r\ndata: first\x1b[31m end\n\n")
            display = terminal_until(terminal, b"end\\n\\n")
            assert "alice" in display and f"> GET {target}" in display
            assert "synthetic-terminal-value" in display and "< HTTP 200" in display
            assert "\\u{1b}[31m" in display and "\x1b" not in display
            print(display)
            os.write(terminal, b"\x03")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                found, status = os.waitpid(pid, os.WNOHANG)
                if found:
                    reaped = True
                    assert os.waitstatus_to_exitcode(status) == 0
                    break
                time.sleep(0.01)
            assert reaped, "Ctrl-C did not stop the terminal subscriber"
        finally:
            if not reaped:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            os.close(terminal)


def test_follow_reports_disconnect_and_exits_when_idle_pipe_closes(tmp_path):
    root = tmp_path / "instance"
    initialize(root)
    with launch_proxy("rust", root, POLICY, native_product=True, admin_port=0) as proxy:
        with follower(root, "--json") as following:
            following.stdout.close()
            assert following.wait(timeout=3) == 0
        with follower(root, "--json") as following:
            proxy.process.terminate()
            assert following.wait(timeout=5) != 0
            error = following.stderr.read().decode()
            assert "Traffic stream disconnected" in error and "Events may be missing" in error


@pytest.mark.skipif(not hasattr(fcntl, "F_GETPIPE_SZ"), reason="pipe-capacity probe requires Linux")
@pytest.mark.parametrize("action", ["sigint", "close", "resume"])
def test_follow_handles_a_full_output_pipe(tmp_path, action):
    root = tmp_path / "instance"
    initialize(root)
    with ExitStack() as stack:
        origin = stack.enter_context(socket.socket())
        origin.bind(("127.0.0.1", 0))
        origin.listen()
        origin.settimeout(5)
        proxy = stack.enter_context(launch_proxy("rust", root, POLICY, native_product=True, admin_port=0))
        following = stack.enter_context(follower(root, "--body", "--json"))
        capacity = fcntl.fcntl(following.stdout, fcntl.F_GETPIPE_SZ)
        client = stack.enter_context(closing(connection(proxy.paths["alice"])))
        client.request("GET", f"http://127.0.0.1:{origin.getsockname()[1]}/blocked-output")
        upstream, _ = origin.accept()
        stack.enter_context(upstream)
        read_head(upstream)
        marker = b"body-under-backpressure\n"
        payload = marker * max(4096, 2 * capacity // len(marker) + 1)
        upstream.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(payload)).encode()
                         + b"\r\n\r\n" + payload)
        response = client.getresponse()
        assert response.status == 200 and response.read() == payload
        deadline = time.monotonic() + 3
        while True:
            queued = array.array("i", [0])
            fcntl.ioctl(following.stdout, termios.FIONREAD, queued)
            if queued[0] >= capacity:
                break
            assert time.monotonic() < deadline, (
                f"stdout did not fill: capacity={capacity} queued={queued[0]} code={following.poll()}"
            )
            time.sleep(0.01)
        assert following.poll() is None
        started = time.monotonic()
        if action == "close":
            following.stdout.close()
        else:
            if action == "resume":
                received = bytearray()
                while len(received) < len(payload):
                    record = event(following)
                    if record["event"] == "body":
                        assert record["side"] == "response"
                        received.extend(base64.b64decode(record["data_base64"]))
                assert received == payload
            following.send_signal(signal.SIGINT)
        assert following.wait(timeout=3) == 0
        assert not following.stderr.read(), "successful cancellation must not report a failure"
        print(f"full-pipe {action}: capacity={capacity} queued={queued[0]} "
              f"body={len(payload)} elapsed={time.monotonic() - started:.3f}s")
