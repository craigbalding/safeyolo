"""Real watch commands distinguish failed attachments, recovery and new gaps.

The stream-failure control uses an owned HTTP/WebSocket peer. The gap control
uses the selected native proxy and its actual audit reader. No guest starts.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import queue
import select
import socket
import sqlite3
import struct
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from websockets.sync.client import connect

from tests.proxy_contracts.harness import launch_proxy, read_events, request
from tests.proxy_contracts.test_native_coord_operator import terminal
from tests.proxy_contracts.test_native_policy_cli import native_inputs


def wait_for(condition):
    deadline = time.monotonic() + 8
    while not condition():
        assert time.monotonic() < deadline, "watch did not retry or refresh canonical state"
        time.sleep(0.02)


class StreamFailures(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        peer = self.server
        if self.path != "/admin/events":
            kind = "signals" if self.path.startswith("/admin/coord/signals?") else "approvals"
            assert self.path.startswith("/admin/coord/signals?") or self.path == "/admin/approvals"
            peer.reads[kind] += 1
            error = peer.approval_error if kind == "approvals" else None
            body = json.dumps({"error": error} if error else
                              {"items": [], "next_after": None} if kind == "signals" else {"approvals": []}).encode()
            self.send_response(503 if error else 200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        peer.attachments += 1
        accept = base64.b64encode(hashlib.sha1(
            (self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode(),
        ).digest()).decode()
        self.send_response(101)
        self.send_header("Connection", "Upgrade")
        self.send_header("Upgrade", "websocket")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        try:
            if peer.mode == "interrupt":
                self.wfile.write(b"\x88\x00")
                return
            self.event({"type": "operator_state", "log": "following"})
            while True:
                action = peer.actions.get(timeout=10)
                if action == "close":
                    self.wfile.write(b"\x88\x00")
                    break
                self.event(action)
        except (OSError, queue.Empty):
            pass
        finally:
            self.close_connection = True

    def event(self, value):
        event = json.dumps(value).encode()
        length = bytes([len(event)]) if len(event) < 126 else b"\x7e" + struct.pack("!H", len(event))
        self.wfile.write(b"\x81" + length + event)
        self.wfile.flush()


@pytest.mark.parametrize("legacy,page_size", [(False, 100), (False, 6), (True, 6)])
def test_watch_batches_cold_and_changed_signals_and_skips_unchanged_revisions(tmp_path, legacy, page_size):
    from urllib.parse import parse_qs, urlsplit

    def record(index, revision):
        signal = {"signal_id": f"signal-{index}", "room_id": "room", "revision": revision,
                  "kind": "blocker", "author": {"kind": "agent", "id": "agent"}, "basis": "observed",
                  "needs_operator": True, "state": "current"}
        digest = f"hash-{index}-{revision}"
        return dict(signal, content_hash=digest), {"signal": dict(signal, summary="recorded"), "content_hash": digest}

    class Pending(StreamFailures):
        def answer(self, value, status=200):
            body = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.startswith("/admin/coord/signals?"):
                query = parse_qs(urlsplit(self.path).query)
                if legacy and "total" in query:
                    self.answer({"error": "invalid signal query"}, 400)
                    return
                assert query.get("total") == (None if legacy else ["false"])
                after = query.get("after", [""])[0]
                rows = [m for m in self.server.metadata if m["signal_id"] > after]
                items = rows[:page_size]
                page = {"items": items, "supports_revision_batch": True,
                        "next_after": items[-1]["signal_id"] if len(rows) > page_size else None}
                if legacy:
                    page["total"] = len(self.server.metadata)
                self.answer(page)
            else:
                super().do_GET()

        def do_POST(self):
            assert self.path == "/admin/coord/signals/revisions"
            keys = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.server.batches.append(keys)
            self.answer([self.server.revisions[key["signal_id"], key["revision"]] for key in keys])

    peer = ThreadingHTTPServer(("127.0.0.1", 0), Pending)
    peer.mode, peer.attachments, peer.approval_error = "live", 0, None
    peer.reads, peer.actions, peer.batches = {"approvals": 0}, queue.Queue(), []
    records = [record(i, revision) for revision in (1, 2) for i in range(10)]
    peer.metadata = [meta for meta, _ in records[:10]]
    peer.revisions = {(meta["signal_id"], meta["revision"]): value for meta, value in records}
    config = tmp_path / "config.toml"
    config.write_text(f'admin_port={peer.server_port}\nadmin_api_token_file="admin-token"\n')
    (tmp_path / "admin-token").write_text("synthetic-watch-token")
    thread = threading.Thread(target=peer.serve_forever, daemon=True)
    thread.start()
    process = subprocess.Popen([str(native_inputs()[0] / "safeyolo"), "--instance-dir", str(tmp_path),
                                "watch", "--json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        first_batches = [10] if page_size >= 10 else [6, 4]
        wait_for(lambda: peer.reads["approvals"] >= 1)
        assert [len(keys) for keys in peer.batches] == first_batches
        # An unchanged refresh must finish without resolving any exact revision.
        count = peer.reads["approvals"]
        peer.actions.put({"type": "operator_state", "log": "following"})
        wait_for(lambda: peer.reads["approvals"] > count)
        assert [len(keys) for keys in peer.batches] == first_batches
        # Four changed revisions, one cleared signal, and five unchanged.
        peer.metadata = [meta for meta, _ in records[10:14] + records[4:9]]
        peer.actions.put({"type": "operator_state", "log": "following"})
        wait_for(lambda: len(peer.batches) == len(first_batches) + 1)
        assert [key["revision"] for key in peer.batches[-1]] == [2] * 4
        deadline = time.monotonic() + 5
        raw = b""
        while raw.count(b"\n") < 15:
            assert time.monotonic() < deadline, raw
            if select.select([process.stdout], [], [], 0.1)[0]:
                raw += os.read(process.stdout.fileno(), 65536)
        rows = [json.loads(line) for line in raw.splitlines()]
        assert rows[-1] == {"signal_id": "signal-9", "needs_operator": False}
        assert [row["signal"]["revision"] for row in rows[:-1]] == [1] * 10 + [2] * 4
    finally:
        process.terminate()
        process.communicate(timeout=5)
        peer.actions.put("close")
        peer.shutdown()
        peer.server_close()
        thread.join()


@pytest.mark.parametrize("interactive", [True, False])
def test_watch_reports_stream_failure_episodes_and_keeps_retrying(tmp_path, interactive):
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    root = tmp_path / "watch"
    (root / "bin").mkdir(parents=True)
    (root / "bin/safeyolo").symlink_to(native_inputs()[0] / "safeyolo")
    (root / "admin-token").write_text("synthetic-watch-token")
    (root / "config.toml").write_text(f'admin_port={port}\nadmin_api_token_file="admin-token"\n')
    peer = ThreadingHTTPServer(("127.0.0.1", port), StreamFailures, bind_and_activate=False)
    peer.mode = "interrupt"
    peer.attachments = 0
    peer.reads = {"signals": 0, "approvals": 0}
    peer.approval_error = None
    peer.actions = queue.Queue()
    started = False

    def exercise(until, process):
        nonlocal started
        # The selected port has no listener, matching a stopped proxy.
        output = until(b"Operator stream unavailable (")
        time.sleep(2.2)
        peer.server_bind()
        peer.server_activate()
        threading.Thread(target=peer.serve_forever, daemon=True).start()
        started = True
        # A handshake with no event does not end this outage or merit a new warning.
        wait_for(lambda: peer.attachments >= 3 and peer.reads["approvals"] >= 3)
        peer.mode = "live"
        output += until(b"Operator stream recovered.")
        if interactive:
            current = b"No pending requests."
            if current not in output:
                output += until(current)
            assert output.count(current) == 1, output
        assert output.count(b"Operator stream unavailable (") == 1, output
        assert b"Operator stream interrupted" not in output
        assert output.count(b"Watch is retrying.") == 1 and b"doctor" in output
        assert output.count(b"Operator stream recovered.") == 1, output
        assert peer.reads["signals"] >= 3, peer.reads
        # The same interruption is visible again after actual recovery.
        peer.mode = "interrupt"
        peer.actions.put("close")
        repeated = until(b"Operator stream interrupted (")
        peer.approval_error = "approvals also unavailable"
        before = peer.attachments
        wait_for(lambda: peer.attachments >= before + 2)
        # A current empty snapshot can arrive on a short-lived reconnect
        # before the first live event. Reattach once more in the same outage.
        peer.approval_error = None
        repeated += until(b"Pending approvals recovered;")
        before = peer.attachments
        wait_for(lambda: peer.attachments > before)
        peer.mode = "live"
        repeated += until(b"Operator stream recovered.")
        assert repeated.count(b"Pending approvals recovered;") == 1, repeated
        if interactive:
            if current not in repeated:
                repeated += until(current)
            assert repeated.count(current) == 1, repeated
        assert repeated.count(b"Operator stream interrupted (") == 1, repeated
        assert repeated.count(b"Operator stream recovered.") == 1, repeated
        # Repeated state controls retain log status and the last gap. Neither
        # is a new notice, but a distinct same-reason gap must remain visible.
        state = {"type": "operator_state", "log": "unavailable", "history_gap": "invalid record", "history_gap_id": "one"}
        for value in [state, state, {**state, "history_gap_id": "two"},
                      {**state, "history_gap_id": "two", "log": "following"}]:
            peer.actions.put(value)
        notices = until(b"Recorded event feed recovered. Following new records. Earlier history is still unverified.")
        assert notices.count(b"Recorded event feed unavailable.") == 1, notices
        assert notices.count(b"Recorded event history gap:") == 2, notices
        assert notices.count(b"Recorded event feed recovered.") == 1, notices
        for value in [{**state, "history_gap_id": "two"},
                      {**state, "history_gap_id": "two", "log": "following"}]:
            peer.actions.put(value)
        notices = until(b"Recorded event feed recovered. Following new records. Earlier history is still unverified.")
        assert notices.count(b"Recorded event feed unavailable.") == 1, notices
        assert b"Recorded event history gap:" not in notices, notices
        # An approvals-only read outage must recover independently. It must
        # not leave the view waiting for a nonexistent stream-failure reset.
        peer.approval_error = "canonical approvals unavailable"
        peer.actions.put({"type": "operator_state", "log": "following"})
        notices = until(b"Pending approvals unavailable;")
        before = peer.reads["approvals"]
        wait_for(lambda: peer.reads["approvals"] >= before + 2)
        peer.approval_error = None
        notices += until(b"Pending approvals recovered;")
        assert notices.count(b"Pending approvals unavailable;") == 1, notices
        assert b"safeyolo approvals show ID" in notices
        if interactive:
            assert current in notices, notices
        assert process.poll() is None

    try:
        if interactive:
            instance = SimpleNamespace(root=root, environment={**os.environ, "TERM": "xterm-256color"})
            with terminal(instance, ["watch", "--no-color"]) as (process, fd, until):
                exercise(until, process)
                os.write(fd, b"q\n")
                assert process.wait(timeout=5) == 0
        else:
            process = subprocess.Popen([str(root / "bin/safeyolo"), "--instance-dir", str(root), "watch", "--json"],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            captured = bytearray()

            def until(marker):
                deadline = time.monotonic() + 8
                while marker not in captured:
                    assert time.monotonic() < deadline, bytes(captured)
                    assert process.poll() is None, bytes(captured)
                    if select.select([process.stderr], [], [], 0.1)[0]:
                        captured.extend(os.read(process.stderr.fileno(), 65536))
                result = bytes(captured)
                captured.clear()
                return result

            try:
                exercise(until, process)
            finally:
                process.terminate()
                stdout, _ = process.communicate(timeout=5)
            assert stdout == b"", "stream notices must not enter JSON stdout"
    finally:
        peer.actions.put("close")
        if started:
            peer.shutdown()
        peer.server_close()


def test_populated_approval_list_keeps_only_effective_pending_requests(tmp_path):
    token = tmp_path / "admin-token"
    token.write_text("synthetic-approval-list-token")
    root = tmp_path / "instance"
    root.mkdir()
    (root / "blocked.txt").write_text("".join(f"blocked-{n}.example.invalid\n" for n in range(25_000)))
    worker = "ag-11111111111111111111111111111111"
    policy = (f"budget=40\n[agents.worker]\nagent_id='{worker}'\n"
              "[hosts]\n'127.0.0.1'={egress='prompt'}\n[lists]\nblocked='blocked.txt'\n"
              "[hosts.'$blocked']\negress='deny'\n[controls.credentials]\nenabled=false\n")

    def approvals(*arguments):
        result = subprocess.run(
            [str(native_inputs()[0] / "safeyolo"), "--instance-dir", str(root), "--json", "approvals", *arguments],
            env={**os.environ, "SAFEYOLO_DANGEROUSLY_ALLOW_ROOT": "1"}, capture_output=True, text=True, timeout=15,
        )
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    with launch_proxy("rust", root, policy, native_product=True, admin_port=0,
                      admin_api_token_file=token, agents=("worker",)) as proxy:
        assert request(proxy.paths["worker"], "http://127.0.0.1:14321/marker")[0] == 428
        with sqlite3.connect(root / "data/approvals.sqlite3") as db:
            template = json.loads(db.execute("SELECT record FROM approvals").fetchone()[0])
            expected = [template["approval_id"]]
            # Use canonical authority material and populate the installed incident's status mix.
            for n in range(125):
                status = "pending" if n < 3 else "challenged" if n < 28 else "rejected"
                row = dict(template, approval_id=f"apr-{n:032x}", request_id=f"req-{n:032x}", status=status)
                db.execute("INSERT INTO approvals(approval_id,authority_digest,status,record) VALUES(?,?,?,?)",
                           (row["approval_id"], row["authority_digest"], status, json.dumps(row)))
                if status == "pending":
                    expected.append(row["approval_id"])
        assert [row["approval_id"] for row in approvals("list")["approvals"]] == expected
        # A saved change may supersede a stored pending row. Read it again on the next list.
        (root / "policy.toml").write_text(policy.replace(worker, "ag-22222222222222222222222222222222"))
        assert approvals("list")["approvals"] == []
        assert approvals("show", expected[0])["status"] == "superseded"
        (root / "policy.toml").write_text(policy)
        wait_for(lambda: [row["approval_id"] for row in approvals("list")["approvals"]] == expected)
        approvals("reject", expected[0])
        assert approvals("show", expected[0])["status"] == "rejected"
        assert [row["approval_id"] for row in approvals("list")["approvals"]] == expected[1:]


def test_native_feed_distinguishes_new_gaps_with_the_same_reason(tmp_path):
    token = "synthetic-gap-observer-token"
    token_file = tmp_path / "admin-token"
    token_file.write_text(token)
    policy = '[[permissions]]\naction="network:request"\nresource="*"\neffect="deny"\n'
    with launch_proxy("rust", tmp_path / "gap", policy, native_product=True,
                      admin_port=0, admin_api_token_file=token_file) as proxy:
        port = json.loads(proxy.readiness_file.read_text())["admin_port"]
        with connect(f"ws://127.0.0.1:{port}/admin/events",
                     additional_headers={"Authorization": f"Bearer {token}"}, proxy=None) as events:
            def gap(previous=None):
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    state = json.loads(events.recv(timeout=max(0.01, deadline - time.monotonic())))
                    if state.get("history_gap_id") and state["history_gap_id"] != previous:
                        return state
                pytest.fail("native audit reader did not report the new gap")

            audit = proxy.audit_log
            with audit.open("a") as output:
                output.write("invalid first audit record\n")
            first = gap()
            # A fresh subscriber sees the retained observation, not a new gap.
            with connect(f"ws://127.0.0.1:{port}/admin/events",
                         additional_headers={"Authorization": f"Bearer {token}"}, proxy=None) as other:
                retained = json.loads(other.recv(timeout=5))
                assert retained["history_gap_id"] == first["history_gap_id"]
            with audit.open("a") as output:
                output.write("invalid second audit record\n")
            second = gap(first["history_gap_id"])
            assert second["history_gap"] == first["history_gap"]
            assert second["history_gap_id"] != first["history_gap_id"]


def operator_record(index, event="agent.api_response", **fields):
    return {"schema_version": 2, "event_id": f"evt-{index:032x}",
            "ts": "2026-12-13T00:00:00Z", "event": event,
            "kind": event.split(".")[0], "severity": "low",
            "summary": "Synthetic operator-feed control", "details": {}, **fields}


def events_through(events, last):
    """Use a later audit record to bound the ordered delivery assertion."""
    received = []
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        record = json.loads(events.recv(timeout=max(0.01, deadline - time.monotonic())))
        if "event" in record:
            received.append(record)
        if record.get("event_id") == last["event_id"]:
            return received
    pytest.fail(f"native operator feed did not reach {last['event_id']}")


def test_native_feed_omits_successful_api_responses_but_keeps_audit(tmp_path):
    token_file = tmp_path / "admin-token"
    token_file.write_text("synthetic-operator-feed")
    agent_token = b"synthetic-operator-feed-agent"
    with launch_proxy("rust", tmp_path / "feed", "", native_product=True,
                      agent_api=True, agent_api_token=agent_token,
                      admin_port=0, admin_api_token_file=token_file) as proxy:
        port = json.loads(proxy.readiness_file.read_text())["admin_port"]
        with connect(f"ws://127.0.0.1:{port}/admin/events",
                     additional_headers={"Authorization": f"Bearer {token_file.read_text()}"},
                     proxy=None) as events:
            url = "http://_safeyolo.proxy.internal/health"
            assert request(proxy.paths["alice"], url,
                           headers={"Authorization": f"Bearer {agent_token.decode()}"})[0] == 200
            assert request(proxy.paths["alice"], url)[0] == 401
            wait_for(lambda: len(proxy.events("agent.api_response")) == 2)
            audit = proxy.events("agent.api_response")
            assert [record["details"]["status"] for record in audit] == [200, 401]
            marker = operator_record(1, "agent.filter_boundary")
            with proxy.audit_log.open("a") as output:
                output.write(json.dumps(marker) + "\n")
            delivered = events_through(events, marker)
            assert [record for record in delivered if record["event"] == "agent.api_response"] == audit[1:]
            assert proxy.events("agent.api_response") == audit


def test_native_feed_filters_retained_complete_lines_without_replaying_old_events(tmp_path):
    token_file = tmp_path / "admin-token"
    token_file.write_text("synthetic-operator-feed")
    with launch_proxy("rust", tmp_path / "feed", "", native_product=True,
                      admin_port=0, admin_api_token_file=token_file) as proxy:
        port = json.loads(proxy.readiness_file.read_text())["admin_port"]
        options = {"additional_headers": {"Authorization": f"Bearer {token_file.read_text()}"},
                   "proxy": None}
        records = [operator_record(10, details={"status": 200})]
        records += [operator_record(index, details={"status": status})
                    for index, status in enumerate((201, 401, 500), 11)]
        records += [operator_record(14),
                    operator_record(15, details={"status": 200}, approval={
                        "required": True, "approval_type": "diagnostic", "key": "synthetic",
                        "target": "synthetic", "scope_hint": {},
                    }),
                    operator_record(16, "agent.started", details={"status": 200}),
                    operator_record(17, "ops.proxy_stop", details={"status": 200})]
        old = operator_record(9, "agent.before_attachment")
        with connect(f"ws://127.0.0.1:{port}/admin/events", **options) as previous:
            with proxy.audit_log.open("a") as output:
                output.write(json.dumps(old) + "\n")
            assert events_through(previous, old) == [old]
        with connect(f"ws://127.0.0.1:{port}/admin/events", **options) as events:
            # The handshake fixes the attachment before these complete lines arrive.
            # Keep the last line unfinished until the reader has delivered its predecessor.
            with proxy.audit_log.open("a") as output:
                for record in records[:-1]:
                    output.write(json.dumps(record) + "\n")
                output.write(json.dumps(records[-1]))
            delivered = events_through(events, records[-2])
            assert delivered == records[1:-1]
            deadline = time.monotonic() + 0.2
            while time.monotonic() < deadline:
                try:
                    state = json.loads(events.recv(timeout=max(0.01, deadline - time.monotonic())))
                except TimeoutError:
                    break
                assert "event" not in state, "an incomplete audit line became an event"
            with proxy.audit_log.open("a") as output:
                output.write("\n")
            assert events_through(events, records[-1]) == records[-1:]
            assert read_events(proxy.audit_log)[-len(records):] == records
        with connect(f"ws://127.0.0.1:{port}/admin/events", **options) as events:
            marker = operator_record(18, "agent.after_reconnect")
            with proxy.audit_log.open("a") as output:
                output.write(json.dumps(marker) + "\n")
            assert events_through(events, marker) == [marker]
