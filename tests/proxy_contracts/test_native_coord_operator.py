"""Native G5 inputs, PTY drafts, withheld PubAck and room/event observation.

The Python driver owns one disposable installed instance and real pinned NATS.
Product commands run without a Python import path. These are host/UDS probes;
the Ubuntu guest witness in tests/nested-linux/operator_coord_acceptance.py
supplies the actual guest observation. Readiness is 15 seconds and each PTY
observation is bounded to the existing 10-second chat fixture deadline, with
five seconds of driver allowance for the preserved ten-second clipboard timeout.
"""

from __future__ import annotations

import asyncio
import errno
import fcntl
import hashlib
import json
import os
import pty
import select
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import termios
import time
from contextlib import contextmanager
from importlib import import_module
from pathlib import Path

import nats
import pytest

from tests.proxy_contracts.harness import connection, request
from tests.proxy_contracts.test_native_policy_cli import native_instance

REPO = Path(__file__).resolve().parents[2]
wait_terminal_exit = import_module("tests.nested-linux.launcher_acceptance").wait_terminal_exit
ROOM = "operator-chat"
POLICY = '''[controls.network]
enabled=false
[agents.alice]
agent_id='ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
[agents.bob]
agent_id='ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
[[permissions]]
action='network:request'
resource='*'
effect='allow'
'''


@contextmanager
def coord_room_instance(directory, *, source_fixture=False):
    with native_instance(directory, source=POLICY, agent_api=True, source_fixture=source_fixture,
                         link_binaries=source_fixture, guest_assets=not source_fixture) as instance:
        instance.environment["SAFEYOLO_NATS_TEST_INSTANCE"] = f"native-chat-{directory.name}"
        instance.environment["TERM"] = "xterm-256color"
        arguments = ["coord", "start"]
        if binary := os.environ.get("SAFEYOLO_COORD_NATS_BINARY"):
            arguments += ["--binary", binary]
        result = instance.cli(*arguments)
        assert result.returncode == 0, result.stderr
        instance.nats = json.loads(result.stdout)
        try:
            for args in (("room", "create", ROOM), ("grant", ROOM, "alice"), ("grant", ROOM, "bob")):
                result = instance.cli("coord", *args)
                assert result.returncode == 0, result.stderr
            yield instance
        finally:
            stopped = instance.cli("coord", "stop")
            assert stopped.returncode == 0, stopped.stderr
            assert json.loads(instance.cli("coord", "status").stdout)["state"] == "stopped"


@pytest.fixture
def instance(tmp_path):
    with coord_room_instance(tmp_path) as instance:
        yield instance


def cli(instance, *args, input=None):
    return subprocess.run(
        [str(instance.root / "bin/safeyolo"), "--instance-dir", str(instance.root), "coord", *args],
        cwd=instance.root.parent, env=instance.environment, input=input,
        capture_output=True, text=isinstance(input, str) or input is None, timeout=15,
    )


def history(instance, room=ROOM):
    result = cli(instance, "history", room, "--json")
    assert result.returncode == 0, result.stderr
    return [json.loads(line) for line in result.stdout.splitlines()]


def agent_send(instance, body, room=ROOM, *, sender="alice", **extra):
    payload = json.dumps({"body": body, "notify": "none", **extra}).encode()
    status, _, raw = request(instance.paths[sender], f"http://_safeyolo.proxy.internal/api/coord/rooms/{room}/send",
                          method="POST", body=payload,
                          headers={"Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}"})
    assert status == 200, raw
    return json.loads(raw)


def test_installed_continuity_setup_uses_native_room_grants_and_readers(instance):
    from tests.blackbox.installed_access import setup_coord

    room = "continuity-current"
    prepared = setup_coord(str(instance.root / "bin/safeyolo"), instance.root, "alice", "bob", room=room)
    joined = instance.agent_api("bob", f"/api/coord/rooms/{room}/join", method="POST")
    sent = agent_send(instance, "continuity-read", room=room, notify=["bob"])
    page = instance.agent_api("bob", f"/api/coord/rooms/{room}/messages")
    assert prepared["room_id"] == joined["room_id"]
    assert [row["body"] for row in page["messages"]] == ["continuity-read"]
    attention = instance.agent_api("bob", "/api/coord/attention/wait?since=0&limit=5&timeout=0.1")
    assert any(edge["object_id"] == sent["envelope"]["msg_id"] for edge in attention["edges"])
    revoked = instance.cli("coord", "revoke", room, "bob", "--operation-id", "continuity-revoke")
    assert revoked.returncode == 0, revoked.stderr
    status, _, raw = request(instance.paths["bob"], f"http://_safeyolo.proxy.internal/api/coord/rooms/{room}/messages",
                             headers={"Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}"})
    assert status in (403, 404), raw


def test_human_membership_and_signal_receipts_retain_the_canonical_effect(instance):
    operation = "human-membership-grant"
    granted = cli(instance, "grant", ROOM, "alice", "receive", "--operation-id", operation)
    assert granted.returncode == 0, granted.stderr
    assert f"Room: {ROOM}" in granted.stdout and "Agent: alice" in granted.stdout
    assert "Granted room permissions: receive" in granted.stdout
    assert "send" not in granted.stdout and "page_operator" not in granted.stdout
    replay = cli(instance, "grant", ROOM, "alice", "receive", "--operation-id", operation, "--json")
    assert replay.returncode == 0, replay.stderr
    receipt = json.loads(replay.stdout)
    assert receipt["permissions"] == ["receive"] and receipt["operation_id"] == operation
    assert receipt["room_name"] == ROOM and receipt["agent"] == "alice"
    revoked = cli(instance, "revoke", ROOM, "alice", "--operation-id", "human-membership-revoke")
    assert revoked.returncode == 0, revoked.stderr
    assert f"Room: {ROOM}" in revoked.stdout and "Agent: alice" in revoked.stdout
    assert "Room membership revoked" in revoked.stdout
    status, _, raw = request(instance.paths["alice"], f"http://_safeyolo.proxy.internal/api/coord/rooms/{ROOM}/state",
                             headers={"Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}"})
    assert status in (403, 404), raw
    created = cli(instance, "signal", "create", ROOM, "result", "Observed human output", "--basis", "observed", "--json")
    assert created.returncode == 0, created.stderr
    signal_id = json.loads(created.stdout)["signal"]["signal_id"]
    shown = cli(instance, "signal", "show", ROOM, signal_id)
    assert shown.returncode == 0, shown.stderr
    assert f"Signal: {signal_id}" in shown.stdout and "Kind: result" in shown.stdout
    assert "Summary: Observed human output" in shown.stdout and "Recorded state: current" in shown.stdout
    assert "Revision: 1" in shown.stdout and "Report author: operator" in shown.stdout
    assert "Observation basis: observed" in shown.stdout
    with terminal(instance, ["coord", "signal", "show", ROOM, signal_id]) as (process, fd, until):
        until(b"Summary: Observed human output")
        assert wait_terminal_exit(process, fd, bytearray(), timeout=5) == 0


async def stream_control(instance, no_ack=None, *, delete=(), purge=False):
    # Only this driver reads the fixture's host-local NATS credential. Neither
    # the guest command nor test output receives it.
    credential = (instance.root / "data/coord/nats/creds").read_text().strip()
    connection = await nats.connect(f"nats://127.0.0.1:{instance.nats['client_port']}",
                                    user="safeyolo", password=credential)
    try:
        js = connection.jetstream()
        streams = await js.streams_info()
        stream = next(s for s in streams if s.config.name.startswith("ROOM_"))
        if no_ack is not None:
            stream.config.no_ack = no_ack
            await js.update_stream(config=stream.config)
        for sequence in delete:
            await js.delete_msg(stream.config.name, sequence)
        if purge:
            await js.purge_stream(stream.config.name)
        return (await js.stream_info(stream.config.name)).state.messages
    finally:
        await connection.close()


@contextmanager
def terminal(instance, arguments=None, *, cwd=None, command=None, columns=80):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, columns, 0, 0))
    process = subprocess.Popen(
        command if command is not None else [
            str(instance.root / "bin/safeyolo"), "--instance-dir", str(instance.root),
            *(arguments if arguments is not None else ["coord", "chat", ROOM, "--to", "bob"]),
        ],
        cwd=cwd if cwd is not None else instance.root.parent, env=instance.environment,
        stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
    )
    os.close(slave)
    buffer = bytearray()

    def until(marker, timeout=10):
        deadline = time.monotonic() + timeout
        while marker not in buffer and time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                try:
                    buffer.extend(os.read(master, 65536))
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    # Linux reports EIO when the PTY slave has closed. Expose
                    # captured diagnostics instead of losing the failure.
                    raise AssertionError(bytes(buffer)) from None
            # The child can exit with unread PTY bytes. Drain until the
            # marker or EOF instead of treating process exit as end of output.
        assert marker in buffer, bytes(buffer)
        captured = bytes(buffer)
        buffer.clear()
        return captured

    try:
        yield process, master, until
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            wait_terminal_exit(process, master, buffer, timeout=5)
        finally:
            os.close(master)


def test_scripted_inputs_payloads_authority_and_rejections(instance, tmp_path):
    body = "first café\nsecond\r\x1b[31m\n"
    message = tmp_path / "message.txt"
    message.write_bytes(body.encode())
    for args, input in ((("send", ROOM, body, "--to", "bob", "--content-type", "text/plain"), None),
                        (("send", ROOM, "--file", str(message)), None),
                        (("send", ROOM, "--stdin"), body.encode())):
        result = cli(instance, *args, input=input)
        assert result.returncode == 0, result.stderr
    messages = history(instance)
    assert [m["body"] for m in messages] == [body] * 3
    assert [m["content_type"] for m in messages] == ["text/plain", "text/markdown", "text/markdown"]
    assert all(m["sender_kind"] == "operator" and m["sender_agent_id"] is None for m in messages)
    assert messages[0]["attention_intent"] == {
        "mode": "targeted", "agent_ids": ["ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
    }
    for args, input in ((("send", ROOM), None), (("send", ROOM, " "), None),
                        (("send", ROOM, "x", "--file", str(message)), None),
                        (("send", ROOM, "--stdin", "--file", str(message)), b"x"),
                        (("send", ROOM, "--stdin"), b""), (("send", ROOM, "--stdin"), b"\xff"),
                        (("send", ROOM, "x", "--content-type", "application/json"), None),
                        (("send", ROOM, "x", "--to", "unknown"), None),
                        (("chat", ROOM), None)):
        assert cli(instance, *args, input=input).returncode != 0
    assert len(history(instance)) == 3
    result = agent_send(instance, "forged operator", sender_kind="operator", sender_agent_id="operator")
    assert result["envelope"]["sender_kind"] == "agent"
    assert result["envelope"]["sender_agent_name"] == "alice"


def test_pty_draft_receive_unknown_count_and_later_send(instance):
    prefix = "横e\u0301 " * 30  # More than one terminal row, with combining text.
    with terminal(instance) as (process, fd, until):
        until(b"op> ")
        os.write(fd, (prefix + "draft café tail").encode())
        agent_send(instance, "arrives mid-draft\x1b]52;c;CANARY\x07\r\u202e")
        output = until(b"arrives mid-draft")
        assert b"\x1b]52;c;CANARY" not in output and b"\\x1b]52;c;CANARY\\x07\\x0d" in output
        # Move back four characters and insert while the draft is redrawn.
        os.write(fd, b"\x1b[D" * 4 + b"complete " + b"\r")
        until(b"message accepted;")
        agent_send(instance, "reply after send")
        until(b"reply after send")
        asyncio.run(stream_control(instance, no_ack=True))
        before = asyncio.run(stream_control(instance))
        os.write(fd, b"ack withheld marker\r")
        until(b"message acceptance is UNKNOWN")
        assert asyncio.run(stream_control(instance)) == before + 1
        asyncio.run(stream_control(instance, no_ack=False))
        os.write(fd, b"later independent marker\r")
        until(b"message accepted;")
        os.write(fd, b":q\r")
        wait_terminal_exit(process, fd, bytearray(), timeout=5)
        assert process.returncode == 0
    messages = history(instance)
    operator = [m for m in messages if m["sender_kind"] == "operator"]
    assert [m["body"] for m in operator] == [prefix + "draft café complete tail", "ack withheld marker", "later independent marker"]
    assert all(m["sender_agent_id"] is None and m["sender_agent_name"] is None for m in operator)
    assert all(m["attention_intent"]["mode"] == "targeted" for m in operator)


@pytest.mark.parametrize("exit_input", [b":q\r", b"\x04", b"\x03"], ids=["quit", "eof", "interrupt"])
def test_pty_queued_arrivals_exit_without_another_message(instance, exit_input):
    before = asyncio.run(stream_control(instance))
    messages = [f"queued arrival {index}" for index in range(3)]
    with terminal(instance) as (process, fd, until):
        until(b"op> ")
        # A bracketed paste keeps readline in its raw input reader while
        # arrivals fill the external-printer channel. Ending the empty paste
        # and quitting in one write makes terminal input ready before that
        # channel is consumed. No product failure seam or extra message is used.
        os.write(fd, b"\x1b[200~")
        for message in messages:
            agent_send(instance, message)
        # Allow the receiver to reach its blocked send while paste is open;
        # this is a fixture scheduling window, not a product timeout.
        time.sleep(0.15)
        os.write(fd, b"\x1b[201~" + exit_input)
        output = bytearray()
        wait_terminal_exit(process, fd, output, timeout=5)
        assert process.returncode == 0
        assert b"receive stopped:" not in output
    assert [message["body"] for message in history(instance)] == messages
    assert asyncio.run(stream_control(instance)) == before + len(messages)


def test_clipboard_editor_confirmation_and_cancellation(instance):
    instance.environment["PATH"] += ":/usr/bin:/bin"
    clipboard = instance.root / "bin/pbpaste"
    clipboard.write_text("#!/bin/sh\nprintf 'clipboard café\\nsecond line\\n'\n")
    clipboard.chmod(0o755)
    editor = instance.root / "bin/fixture-editor"
    editor.write_text('#!/bin/sh\nprintf "editor café\\nlast line\\n" > "$1"\n')
    editor.chmod(0o755)
    instance.environment["EDITOR"] = str(editor)
    instance.environment["VISUAL"] = ""
    with terminal(instance) as (process, fd, until):
        until(b"op> ")
        os.write(fd, b":paste\r")
        until(b"send? [Y/n]")
        os.write(fd, b"n\r")
        until(b"cancelled")
        assert history(instance) == []
        os.write(fd, b":p\r")
        until(b"send? [Y/n]")
        os.write(fd, b"y\r")
        until(b"message accepted;")
        os.write(fd, b":edit\r")
        until(b"send? [Y/n]")
        os.write(fd, b"\r")
        until(b"message accepted;")
        clipboard.write_text("#!/bin/sh\nprintf '\\377\\n'\n")
        os.write(fd, b":paste\r")
        until(b"send? [Y/n]")
        os.write(fd, b"y\r")
        until(b"message accepted;")
        clipboard.write_text("#!/bin/sh\nexec /bin/sleep 30\n")
        os.write(fd, b":paste\r")
        until(b"clipboard command timed out; nothing sent", timeout=15)
        os.write(fd, b"after clipboard timeout\r")
        until(b"message accepted;")
        os.write(fd, b":q\r")
        wait_terminal_exit(process, fd, bytearray(), timeout=5)
        assert process.returncode == 0
    assert [m["body"] for m in history(instance)] == [
        "clipboard café\nsecond line\n", "editor café\nlast line\n", "\ufffd\n",
        "after clipboard timeout",
    ]


def test_watch_timeline_payload_modes_and_cursor_reconnect(instance):
    event = json.dumps({"type": "item.completed", "item": {"type": "mcp_tool_call", "server": "coord",
                         "tool": "send", "status": "completed", "arguments": {"room_name": ROOM,
                         "body": "hidden body", "token": "synthetic-secret"}, "result": "hidden result"}})
    agent_send(instance, event)
    result = cli(instance, "watch", ROOM, "--once")
    assert "completed coord.send status=completed room=operator-chat" in result.stdout
    assert "hidden" not in result.stdout and "synthetic-secret" not in result.stdout
    raw = cli(instance, "watch", ROOM, "--once", "--raw")
    assert event in raw.stdout
    canonical = cli(instance, "watch", ROOM, "--once", "--json")
    assert json.loads(canonical.stdout)["body"] == event
    marker = json.loads(canonical.stdout)["sequence"]
    # Real connection loss: stop the owned NATS process, restart its same
    # endpoint/store and observe only messages beyond the saved cursor.
    process = subprocess.Popen([str(instance.root / "bin/safeyolo"), "--instance-dir", str(instance.root),
                                "coord", "watch", ROOM, "--since", str(marker), "--json"],
                               env=instance.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert instance.cli("coord", "stop").returncode == 0
        result = instance.cli("coord", "start", "--client-port", str(instance.nats["client_port"]),
                              "--monitor-port", str(instance.nats["monitor_port"]))
        assert result.returncode == 0, result.stderr
        agent_send(instance, "after reconnect")
        assert select.select([process.stdout], [], [], 10)[0]
        resumed = json.loads(process.stdout.readline())
        assert resumed["body"] == "after reconnect" and resumed["sequence"] > marker
    finally:
        process.terminate()
        process.wait(timeout=5)


def read_page(instance, since=0, limit=200, *, expected_status=200):
    status, _, raw = request(
        instance.paths["alice"],
        f"http://_safeyolo.proxy.internal/api/coord/rooms/{ROOM}/messages?since={since}&limit={limit}",
        headers={"Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}"},
    )
    assert status == expected_status, raw
    return json.loads(raw)


def test_history_byte_limit_returns_partial_pages_and_watch_tail(instance):
    bodies = [f"large-{index:02d}:" + "x" * 249991 for index in range(18)] + ["recent-small"]
    for body in bodies:
        agent_send(instance, body)
    for limit in (15, 16, 200):
        cursor, messages = 0, []
        while True:
            page = read_page(instance, cursor, limit)
            assert 0 < len(page["messages"]) <= limit
            assert sum(len(json.dumps(m).encode()) for m in page["messages"]) < 4 * 1024 * 1024
            assert page["next_cursor"] > cursor
            assert not page["history_truncated"]
            messages.extend(page["messages"])
            cursor = page["next_cursor"]
            if not page["has_more"]:
                break
        assert [m["sequence"] for m in messages] == list(range(1, 20))
        assert [m["body"] for m in messages] == bodies
        assert cursor == 19
    for arguments, expected in ((("--since", "0"), bodies), (("--history", "30"), bodies),
                                (("--history", "3"), bodies[-3:])):
        watched = cli(instance, "watch", ROOM, *arguments, "--once", "--json")
        assert watched.returncode == 0, watched.stderr
        assert [json.loads(line)["body"] for line in watched.stdout.splitlines()] == expected
    with terminal(instance, ["coord", "watch", ROOM, "--history", "1", "--json"]) as (_, _, until):
        until(b"recent-small")
        agent_send(instance, "after-large-history")
        until(b"after-large-history")
    assert asyncio.run(stream_control(instance)) == 20


@pytest.mark.parametrize("retained", ["empty", "purged", "gapped"])
def test_empty_retained_ranges_finish_and_watch_follows(instance, retained):
    if retained != "empty":
        for index in range(5):
            agent_send(instance, f"retained-{index + 1}")
        asyncio.run(stream_control(instance, purge=retained == "purged",
                                   delete=(1, 3, 5) if retained == "gapped" else ()))
    cursor, sequences = 0, []
    for _ in range(4):
        page = read_page(instance, cursor, 1)
        assert page["history_truncated"] == (retained != "empty" and cursor == 0)
        sequences.extend(m["sequence"] for m in page["messages"])
        assert page["next_cursor"] >= cursor
        if page["has_more"]:
            assert page["next_cursor"] > cursor
        cursor = page["next_cursor"]
        if not page["has_more"]:
            break
    else:
        pytest.fail("retained range did not finish")
    assert sequences == ([2, 4] if retained == "gapped" else [])
    assert cursor == (0 if retained == "empty" else 5)
    future = read_page(instance, cursor + 10)
    assert future["messages"] == [] and future["next_cursor"] == cursor + 10 and not future["has_more"]
    watched = cli(instance, "watch", ROOM, "--since", "0", "--once", "--json")
    assert watched.returncode == 0, watched.stderr
    assert [json.loads(line)["sequence"] for line in watched.stdout.splitlines()] == sequences
    with terminal(instance, ["coord", "watch", ROOM, "--since", "0", "--json"]) as (_, _, until):
        # The watcher must scan the old range before it can follow this event.
        agent_send(instance, "after-empty-range")
        until(b"after-empty-range")
        agent_send(instance, "following-empty-range")
        until(b"following-empty-range")
    assert asyncio.run(stream_control(instance)) == len(sequences) + 2


def publication_facts(instance, dest):
    result = instance.cli("doctor", "--capture", str(dest))
    report = json.loads(result.stdout)
    assert report["troubleshooting"]["action"] is None
    capture = json.loads((dest / "before.json").read_text())
    facts = [row for row in capture["audit"]["traffic"] if row["source"] == "coord.publish_progress"]
    return facts, report["audit"]["diagnoses"]


def test_publish_evidence_scoped_and_distinct_from_sender_receipt(instance, tmp_path):
    sent = agent_send(instance, "private-room-payload")
    # An ordinary validation failure has no publish progress or server conflict.
    status, _, _ = request(instance.paths["alice"], f"http://_safeyolo.proxy.internal/api/coord/rooms/{ROOM}/send",
                           method="POST", body=b"{}",
                           headers={"Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}"})
    assert status == 400
    facts, diagnoses = publication_facts(instance, tmp_path / "success")
    item, = facts
    assert not diagnoses
    assert item["stage"] == "complete" and not item["cancelled"]
    assert item["message_id"] == sent["envelope"]["msg_id"]
    assert item["sequence"] == sent["sequence"] and item["attention"] == sent["attention_status"]
    assert item["prepared_ms"] <= item["publishing_ms"] <= item["submitted_ms"] <= item["acknowledged_ms"] <= item["elapsed_ms"]
    assert item["client_receipt"] == item["peer_visibility"] == "unknown"
    assert "private-room-payload" not in (tmp_path / "success/before.json").read_text()
    path = f"/explain?request_id={item['request_id']}"
    assert item in instance.agent_api("alice", path)["facts"]
    assert not instance.agent_api("bob", path).get("facts")
    args = ("logs", "request", item["request_id"], "--instance", item["instance_id"],
            "--runtime", item["runtime_id"], "--agent", "alice", "--lines", "1000")
    records = json.loads(instance.cli(*args).stdout)["records"]
    progress, = [e["record"]["details"] for e in records if e["record"]["event"] == "coord.publish_progress"]
    assert progress["message_id"] == item["message_id"] and progress["sequence"] == item["sequence"]
    output = instance.cli(*args, json_output=False).stdout
    assert item["message_id"] in output and f"Broker acknowledged sequence {sent['sequence']}" in output


def test_native_coord_send_attempt_is_scoped_and_queryable(instance, tmp_path):
    environment = dict(instance.environment, SAFEYOLO_COORD_SOCKET=str(instance.paths["alice"]),
                       SAFEYOLO_COORD_TOKEN_PATH=str(instance.root / "data/agent_token"))
    sent = subprocess.run([instance.root / "bin/safeyolo-coord", "call", "send"],
                          input=json.dumps({"room_name": ROOM, "body": "private-attempt-text", "notify": "none"}),
                          text=True, capture_output=True, check=True, timeout=15, env=environment)
    receipt = json.loads(sent.stdout)
    facts, diagnoses = publication_facts(instance, tmp_path / "attempt")
    item, = facts
    assert not diagnoses and item["message_id"] == receipt["envelope"]["msg_id"]
    attempt = item["attempt_id"]
    assert len(attempt) == 32 and int(attempt, 16)
    path = f"/explain?attempt_id={attempt}"
    doc = instance.agent_api("alice", path)
    assert doc["correlation"] == "observed" and doc["request_id"] == item["request_id"]
    assert [e["event"] for e in doc["events"]] == ["coord.send_received", "coord.publish_progress"]
    assert item in doc["facts"] and "private-attempt-text" not in json.dumps(doc)
    other = instance.agent_api("bob", path)
    assert other["correlation"] == "unavailable" and not other["events"] and other["request_id"] is None
    for invalid in (path + "&request_id=" + item["request_id"], path + "&attempt_id=" + attempt,
                    "/explain?attempt_id=invalid", "/explain?attempt_id=" + "A" * 32):
        instance.agent_api("alice", invalid, status=400)
    # Reuse is ambiguous and never changes the identity of either write.
    headers = {"Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}",
               "X-SafeYolo-Attempt-Id": attempt}
    status, _, raw = request(instance.paths["alice"], f"http://_safeyolo.proxy.internal/api/coord/rooms/{ROOM}/send",
                             method="POST", body=b'{"body":"another","notify":"none"}', headers=headers)
    assert status == 200 and json.loads(raw)["sequence"] != item["sequence"]
    duplicate = instance.agent_api("alice", path)
    assert duplicate["correlation"] == "ambiguous" and duplicate["request_id"] is None
    assert not any(duplicate.get(key) for key in ("events", "facts", "diagnoses"))
    assert item in instance.agent_api("alice", f"/explain?request_id={item['request_id']}")["facts"]


def test_coord_attempt_record_precedes_body_and_survives_disconnect(instance, tmp_path):
    attempt = "12" * 16
    path = f"/explain?attempt_id={attempt}"
    client = connection(instance.paths["alice"])
    try:
        client.putrequest("POST", f"http://_safeyolo.proxy.internal/api/coord/rooms/{ROOM}/send")
        client.putheader("Authorization", f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}")
        client.putheader("X-SafeYolo-Attempt-Id", attempt)
        client.putheader("Content-Length", "200")
        client.endheaders(b"{")
        deadline = time.monotonic() + 4
        while True:
            doc = instance.agent_api("alice", path)
            if doc["events"]:
                break
            assert time.monotonic() < deadline
            time.sleep(0.02)
        assert [f["source"] for f in doc["facts"]] == ["coord.send_received"]
        assert not doc.get("diagnoses")
    finally:
        client.close()
    deadline = time.monotonic() + 4
    while True:
        after = instance.agent_api("alice", path)
        if after.get("diagnoses"):
            break
        assert time.monotonic() < deadline
        time.sleep(0.02)
    diagnosis, = after["diagnoses"]
    assert diagnosis["request_id"] == doc["request_id"] and diagnosis["attempt_id"] == attempt
    assert diagnosis["id"] == "coord.publish_interrupted" and not diagnosis["service_recovery"]
    assert diagnosis["stage"] in ("read_body", "authorize") and "message_id" not in diagnosis
    _, diagnoses = publication_facts(instance, tmp_path / "early")
    assert diagnoses == [diagnosis]
    assert attempt in instance.cli("doctor", json_output=False).stdout
    assert not history(instance)


def test_coord_attempt_requires_authentication_and_local_send_route(instance):
    attempt = "cd" * 16
    room = f"http://_safeyolo.proxy.internal/api/coord/rooms/{ROOM}"
    status, _, _ = request(instance.paths["alice"], room + "/send", method="POST",
                           headers={"X-SafeYolo-Attempt-Id": attempt}, body=b"{}")
    assert status == 401
    status, _, _ = request(instance.paths["alice"], room + "/messages",
                           headers={"X-SafeYolo-Attempt-Id": attempt,
                                    "Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}"})
    assert status == 200
    report = instance.agent_api("alice", f"/explain?attempt_id={attempt}")
    assert report["correlation"] == "unavailable" and not report["events"]


def test_invalid_or_duplicate_attempt_headers_are_ignored(instance, tmp_path):
    for ids in (["bad-attempt"], ["a" * 32, "b" * 32]):
        client = connection(instance.paths["alice"])
        try:
            client.putrequest("POST", f"http://_safeyolo.proxy.internal/api/coord/rooms/{ROOM}/send")
            client.putheader("Authorization", f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}")
            for identifier in ids:
                client.putheader("X-SafeYolo-Attempt-Id", identifier)
            body = b'{"body":"sample","notify":"none"}'
            client.putheader("Content-Length", str(len(body)))
            client.endheaders(body)
            response = client.getresponse()
            assert response.status == 200
            response.read()
        finally:
            client.close()
    facts, diagnoses = publication_facts(instance, tmp_path / "ignored")
    assert len(facts) == 2 and not diagnoses and all("attempt_id" not in fact for fact in facts)
    assert "bad-attempt" not in (tmp_path / "ignored/before.json").read_text()


def test_disconnect_while_waiting_for_publish_ack(instance, tmp_path):
    agent_send(instance, "setup")
    asyncio.run(stream_control(instance, no_ack=True))
    client = connection(instance.paths["alice"])
    try:
        client.request("POST", f"http://_safeyolo.proxy.internal/api/coord/rooms/{ROOM}/send",
                       body=json.dumps({"body": "interrupted", "notify": "none"}).encode(),
                       headers={"X-SafeYolo-Attempt-Id": "c" * 32,
                                "Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}"})
        # The broker has retained the message. Drop the waiting connection before
        # the missing PubAck expires. Do not retry the write.
        deadline = time.monotonic() + 2
        while asyncio.run(stream_control(instance)) != 2:
            assert time.monotonic() < deadline
            time.sleep(0.01)
    finally:
        client.close()
        asyncio.run(stream_control(instance, no_ack=False))
    messages = instance.agent_api("bob", f"/api/coord/rooms/{ROOM}/messages")["messages"]
    found, = [m for m in messages if m["body"] == "interrupted"]
    facts, diagnoses = publication_facts(instance, tmp_path / "cancelled")
    item, = [f for f in facts if f["message_id"] == found["msg_id"]]
    assert item["stage"] == "ack" and item["cancelled"] and "sequence" not in item
    diagnosis, = diagnoses
    assert diagnosis["id"] == "coord.publish_unknown" and not diagnosis["service_recovery"]
    assert diagnosis["message_id"] == found["msg_id"]
    lookup = instance.agent_api("alice", "/explain?attempt_id=" + "c" * 32)
    assert lookup["diagnoses"] == diagnoses and lookup["request_id"] == item["request_id"]
    assert instance.agent_api("alice", f"/explain?request_id={item['request_id']}")["diagnoses"] == diagnoses
    pivot = instance.cli("logs", "request", item["request_id"], "--instance", item["instance_id"],
                         "--runtime", item["runtime_id"], "--agent", "alice", "--lines", "1000")
    assert json.loads(pivot.stdout)["diagnoses"] == diagnoses
    assert not instance.agent_api("bob", f"/explain?request_id={item['request_id']}").get("diagnoses")


def test_doctor_reconciles_withheld_publish_ack_against_peer_history(instance, tmp_path):
    agent_send(instance, "before")
    asyncio.run(stream_control(instance, no_ack=True))
    try:
        status, _, raw = request(
            instance.paths["alice"], f"http://_safeyolo.proxy.internal/api/coord/rooms/{ROOM}/send",
            method="POST", body=json.dumps({"body": "withheld", "notify": "none"}).encode(),
            headers={"Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}"},
            timeout=15,
        )
        assert status == 503 and json.loads(raw)["send_outcome"] == "unknown"
    finally:
        asyncio.run(stream_control(instance, no_ack=False))
    dest = tmp_path / "uncertain"
    report = json.loads(instance.cli("doctor", "--capture", str(dest)).stdout)
    assert report["troubleshooting"]["action"] is None
    checks = {row["id"]: row for row in report["checks"]}
    assert checks["coord"]["status"] == "pass" and "delivery was not tested" in checks["coord"]["message"]
    item, = [d for d in report["audit"]["diagnoses"] if d["id"] == "coord.publish_unknown"]
    assert not item["service_recovery"] and "Do not resend" in item["next"]
    assert item["stage"] == "ack" and item["prepared_status"] == 503
    assert not item["cancelled"] and "sequence" not in item
    assert item["message_id"] in instance.cli("doctor", json_output=False).stdout
    assert item in json.loads((dest / "before.json").read_text())["audit"]["diagnoses"]
    path = f"/explain?request_id={item['request_id']}"
    assert instance.agent_api("alice", path)["diagnoses"] == [item]
    assert not instance.agent_api("bob", path).get("diagnoses")
    messages = instance.agent_api("bob", f"/api/coord/rooms/{ROOM}/messages")["messages"]
    assert [m["body"] for m in messages] == ["before", "withheld"]
    assert messages[-1]["msg_id"] == item["message_id"]


def test_history_provider_failure_remains_an_error(instance):
    agent_send(instance, "before-provider-stop")
    assert instance.cli("coord", "stop").returncode == 0
    assert read_page(instance, expected_status=503)["error"] == "coordination substrate unavailable"
    report = json.loads(instance.cli("doctor").stdout)
    item, = [d for d in report["audit"]["diagnoses"] if d["id"] == "coord.unavailable"]
    assert item["agent"] == "alice" and not item["service_recovery"]
    rid = item["request_id"]
    assert instance.agent_api("alice", f"/explain?request_id={rid}")["diagnoses"] == [item]
    detail = instance.cli("logs", "request", rid, "--instance", item["instance_id"],
                          "--runtime", item["runtime_id"], "--agent", "alice", "--lines", "1000")
    assert json.loads(detail.stdout)["diagnoses"] == [item]
    watched = cli(instance, "watch", ROOM, "--once", "--json")
    assert watched.returncode != 0 and not watched.stdout
    assert "coordination substrate unavailable" in watched.stderr


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="Model-turn execution belongs to the Linux guest, including VZ guests",
)
def test_supervisor_events_reach_coord_and_live_watch(instance, tmp_path):
    """Exercise the real sender/API contract with a deterministic model seam."""
    binary = Path(os.environ.get("SAFEYOLO_COORD_TEST_BINARY", instance.root / "bin/safeyolo-coord"))
    home = tmp_path / "supervised-home"
    (home / ".codex").mkdir(parents=True)
    (home / ".codex/config.toml").write_text(f'''forced_chatgpt_auth=false
model_provider="fixture"
model="fixture-model"
[mcp_servers.safeyolo-coord]
command={json.dumps(str(binary))}
[model_providers.fixture.auth]
command="/usr/bin/true"
args=[]
''')
    harness = tmp_path / "fixture-codex"
    harness.write_text(f'''#!{sys.executable}
import json,sys
if "--version" in sys.argv:
    print("fixture-harness");sys.exit(0)
sys.stdin.read()
events = [
    {{"type":"thread.started","thread_id":"fixture-thread"}},
    {{"type":"turn.started"}},
    {{"type":"item.completed","item":{{"type":"command_execution",
      "command":"printf live-watcher-marker","exit_code":0,"status":"completed"}}}},
    {{"type":"turn.completed"}},
]
for event in events:
    print(json.dumps(event),flush=True)
''')
    harness.chmod(0o755)
    config = tmp_path / "supervisor.json"
    config.write_text(json.dumps({"agent_name": "alice", "rooms": [ROOM],
                                 "coordinators": ["bob"], "agent_room": ROOM,
                                 "workspace": str(tmp_path), "wait_seconds": 1}))
    sent = cli(instance, "send", ROOM, "Observe this disposable coding turn.", "--to", "alice")
    assert sent.returncode == 0, sent.stderr
    marker = history(instance)[-1]["sequence"]
    environment = dict(instance.environment, HOME=str(home), CODEX_HOME=str(home / ".codex"),
                       SAFEYOLO_CODEX_BIN=str(harness), SAFEYOLO_COORD_SOCKET=instance.paths["alice"],
                       SAFEYOLO_COORD_TOKEN_PATH=str(instance.root / "data/agent_token"))
    result = subprocess.run([str(binary), "supervise", "--config", str(config),
                             "--state", str(tmp_path / "supervisor-state.json"),
                             "--once", "--confirm-fresh-identity"],
                            env=environment, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, (result.stdout, result.stderr)
    messages = [m for m in history(instance) if m["sequence"] > marker]
    events = [json.loads(m["body"]) for m in messages]
    assert {"thread.started", "turn.started", "item.completed", "turn.completed"} <= {
        event["type"] for event in events
    }, result.stderr
    assert all(m["sender_agent_name"] == "alice" and m["content_type"] == "text/plain"
               and m["attention_intent"]["mode"] == "none" for m in messages)
    watched = cli(instance, "watch", ROOM, "--since", str(marker), "--once")
    assert watched.returncode == 0, watched.stderr
    assert "TOOL    completed command rc=0 printf live-watcher-marker" in watched.stdout


@pytest.fixture
def supervised(instance, tmp_path):
    """Stage one named worker; optional executable overrides reuse an installed fixture."""
    for variable, name in (("SAFEYOLO_COORD_TEST_BINARY", "safeyolo-coord"),
                           ("SAFEYOLO_COORD_TEST_CLI", "safeyolo")):
        if source := os.environ.get(variable):
            shutil.copy2(source, instance.root / "bin" / name)
    policy = instance.root / "policy.toml"
    policy.write_text(policy.read_text().replace(
        "[agents.alice]\n", f"[agents.alice]\nfolder={json.dumps(str(tmp_path))}\nlauncher='supervisor'\n"))
    home = instance.root / "agents/alice/home"
    directory = home / ".safeyolo"
    directory.mkdir(parents=True)
    config = directory / "coord-supervisor.json"
    config.write_text(json.dumps({"agent_name": "alice", "rooms": [ROOM], "coordinators": ["bob"],
                                  "agent_room": ROOM, "workspace": str(tmp_path), "wait_seconds": 1,
                                  "terminate_grace_seconds": 1, "completion_grace_seconds": 5}))
    state = directory / "coord-supervisor-state.json"
    environment = dict(instance.environment, HOME=str(home), CODEX_HOME=str(home / ".codex"),
                       SAFEYOLO_COORD_SOCKET=instance.paths["alice"],
                       SAFEYOLO_COORD_TOKEN_PATH=str(instance.root / "data/agent_token"))
    return instance, config, state, environment


def watch_once(instance, *arguments):
    return subprocess.run([str(instance.root / "bin/safeyolo"), "--instance-dir", str(instance.root),
                           "agent", "watch", "alice", "--once", "--plain", *arguments],
                          env=instance.environment, capture_output=True, text=True, timeout=15)


def test_agent_watch_tool_summaries_omit_private_payloads(supervised):
    instance, _, state, _ = supervised
    bodies, secrets = [], []
    for index, key in enumerate(("token", "password", "delegation", "authorization", "secret", "environment")):
        secret = f"peer-private-{index}"
        secrets.append(secret)
        for phase in ("started", "completed"):
            body = json.dumps({"type": f"item.{phase}", "item": {
                "type": "mcp_tool_call", "server": "safeyolo-coord", "tool": "read_approval",
                "status": phase, "arguments": {"approval_id": "apr-" + "1" * 32, key: secret},
                "result": {"structured_content": {"status": "pending", "body": secret}}}},
                separators=(",", ":") if index % 2 else (", ", ": "))
            agent_send(instance, body, sender="bob")
            bodies.append(body)
    unknown = json.dumps({"type": "unrecognized-event", "arguments": {"token": "unknown-private"}})
    agent_send(instance, unknown, sender="bob")
    bodies.append(unknown)
    for harness in ("codex", "pi"):
        for kind in ("unknown_tool_call", "unrecognized-event", "mcp_tool_call"):
            secret = f"{harness}-oversize-private-{kind}"
            secrets.append(secret)
            summary = {"type": kind, "arguments": {"token": secret}, "result": {"body": secret}}
            if kind == "mcp_tool_call":
                summary.update(server="safeyolo-coord", tool="read_approval", status="completed",
                               result={"structured_content": {"status": "pending", "body": secret}})
            body = json.dumps({"type": f"safeyolo.{harness}.oversize",
                               "original_type": "unrecognized-event" if kind == "unrecognized-event" else "item.completed",
                               "summary": summary, "original_bytes": 65536, "omitted_middle_bytes": 64000,
                               "sha256": "a" * 64})
            agent_send(instance, body, sender="bob")
            bodies.append(body)
    before = history(instance)
    assert [message["body"] for message in before] == bodies
    assert all(message["sender_agent_name"] == "bob" for message in before)
    result = watch_once(instance)
    assert result.returncode == 0, result.stderr
    assert result.stdout.count("room message from bob:") == len(bodies)
    assert not any(secret in result.stdout for secret in [*secrets, "unknown-private"])
    assert "safeyolo-coord.read_approval" in result.stdout and "approval_status=pending" in result.stdout
    assert result.stdout.count("original_bytes=65536 omitted_bytes=64000") == 6
    for choice in ("--raw", "--json", "--show-unknown"):
        explicit = cli(instance, "watch", ROOM, "--once", choice)
        assert explicit.returncode == 0, explicit.stderr
        for harness in ("codex", "pi"):
            assert f"{harness}-oversize-private-unknown_tool_call" in explicit.stdout
        if choice == "--json":
            assert [json.loads(line)["body"] for line in explicit.stdout.splitlines()] == bodies
    assert history(instance) == before
    for body in bodies:
        agent_send(instance, body)
    selected_history = history(instance)
    assert [(message["sender_agent_name"], message["body"]) for message in selected_history[len(before):]] == [
        ("alice", body) for body in bodies]
    selected = watch_once(instance, "--since", str(before[-1]["sequence"]))
    assert selected.returncode == 0, selected.stderr
    assert not any(secret in selected.stdout for secret in [*secrets, "unknown-private"])
    assert "room message from bob:" not in selected.stdout
    assert selected.stdout.count("original_bytes=65536 omitted_bytes=64000") == 6
    assert history(instance) == selected_history
    assert not state.exists() and not state.with_name(state.name + ".lock").exists()


def test_agent_watch_checkpoint_and_tool_targets_omit_url_credentials(supervised):
    instance, _, state, _ = supervised
    for target, shown in (
        ("https://url-user-canary:url-pass-canary@example.test/item?url-query-canary#url-fragment-canary",
         "https://example.test/item?<omitted>#<omitted>"),
        ("http://url-user-canary@example.test:8080/item", "http://example.test:8080/item"),
        ("https://url%40user:url%3Apass@[::1]:8443/item@route?url-query-canary",
         "https://[::1]:8443/item@route?<omitted>"),
        ("https://password:url-pass-canary@example.test/item", "https://example.test/item"),
        ("ssh://url-user-canary:url-pass-canary@example.test/item", "ssh://example.test/item"),
        ("https://github.com/craigbalding/safeyolo/issues/1632#issuecomment-6882721322",
         "https://github.com/craigbalding/safeyolo/issues/1632#issuecomment-6882721322"),
        ("https://github.com/craigbalding/safeyolo/pull/1650?token=url-query-canary#discussion_r1234",
         "https://github.com/craigbalding/safeyolo/pull/1650?<omitted>#discussion_r1234"),
    ):
        attention_id = "attn-" + "2" * 32
        state.write_text(json.dumps({
            "schema": "safeyolo.coord-supervisor/v1", "harness": "codex", "thread_id": None,
            "safe_cursor": 0, "recent_attention_ids": [], "consecutive_failures": 0,
            "owned_process": None, "repair_selection": None, "phase": "accepted", "briefs": {},
            "in_flight": [{"attention_id": attention_id, "room_name": ROOM,
                           "sender_agent_id": "ag-" + "b" * 32, "sender_agent_name": "bob",
                           "sequence": 1, "body": f"TASK target={target} assignee=alice",
                           "requires_terminal": True}],
            "awaiting_handoffs": [{"room_name": ROOM, "request": "REVIEW_READY", "recipient_agent": "bob",
                                   "body": f"REVIEW_READY target={target}", "correlation": {"target": target},
                                   "parent_attention_id": attention_id}],
        }))
        body = json.dumps({"type": "item.completed", "item": {
            "type": "mcp_tool_call", "server": "safeyolo-coord", "tool": "send", "status": "completed",
            "arguments": {"body": f"DONE target={target} attention_id={attention_id}"}}})
        agent_send(instance, body)
        before = history(instance)
        checkpoint = state.read_bytes()
        result = watch_once(instance, "--since", str(before[-1]["sequence"] - 1))
        assert result.returncode == 0, result.stderr
        for prefix in ("pending TASK target=", "waiting for REVIEW_READY reply from bob target=", "message=DONE target="):
            assert prefix + shown in result.stdout
        assert not any(secret in result.stdout for secret in (
            "url-user-canary", "url-pass-canary", "url%40user", "url%3Apass", "url-query-canary", "url-fragment-canary"))
        assert state.read_bytes() == checkpoint and history(instance) == before
        assert not state.with_name(state.name + ".lock").exists()


def test_agent_watch_public_references_and_secrets_in_terminal_and_pipe(supervised, monkeypatch):
    instance, _, state, _ = supervised
    references = [
        "https://github.com/craigbalding/safeyolo/issues/1632#issuecomment-6882721322",
        "https://github.com/craigbalding/safeyolo/pull/1650#discussion_r1234",
        "https://github.com/craigbalding/safeyolo/blob/205a9a6efbb87eeb12bd9778b3b61359b2af3a55/proxy/src/coord_timeline.rs#L513-L545",
    ]
    for reference in references:
        agent_send(instance, json.dumps({"type": "item.completed", "item": {
            "type": "agent_message", "text": f"[reference]({reference}) token=assignment-canary"}}))
    agent_send(instance, json.dumps({"type": "item.completed", "item": {
        "type": "agent_message", "text": "https://url-user:url-pass@github.com/craigbalding/safeyolo/issues/1632?private=query-canary#token=fragment-canary"}}))
    agent_send(instance, json.dumps({"type": "item.completed", "item": {
        "type": "agent_message", "text": "references-end"}}))
    before = history(instance)
    piped = watch_once(instance, "--history", "10")
    assert piped.returncode == 0, piped.stderr
    monkeypatch.delitem(instance.environment, "NO_COLOR", raising=False)
    with terminal(instance, ["agent", "watch", "alice", "--once", "--history", "10"], columns=240) as (_, _, until):
        rendered = until(b"references-end").decode()
    assert "\x1b[" in rendered
    for output in (piped.stdout, rendered):
        assert all(reference in output for reference in references)
        assert "token=<redacted>" in output
        assert "https://github.com/craigbalding/safeyolo/issues/1632?<omitted>#<omitted>" in output
        assert not any(secret in output for secret in (
            "assignment-canary", "url-user", "url-pass", "query-canary", "fragment-canary"))
    assert history(instance) == before
    assert not state.exists() and not state.with_name(state.name + ".lock").exists()


def test_agent_watch_failures_redaction_and_read_only(supervised):
    instance, config, state, environment = supervised
    result = watch_once(instance)
    assert result.returncode == 0 and "checkpoint missing" in result.stdout, result.stderr
    assert not state.exists() and not state.with_name(state.name + ".lock").exists()
    empty = {"schema": "safeyolo.coord-supervisor/v1", "harness": "codex", "thread_id": None,
             "safe_cursor": 0, "recent_attention_ids": [], "in_flight": [], "awaiting_handoffs": [],
             "briefs": {}, "consecutive_failures": 0, "owned_process": None,
             "repair_selection": None, "phase": "idle"}
    state.write_text(json.dumps(empty))
    agent_send(instance, json.dumps({"type": "item.completed", "item": {"type": "reasoning",
                                    "text": "token=fixture-secret " + "bounded-marker " * 1000}}))
    before = history(instance)
    checkpoint = state.read_bytes()
    status, _, attention = request(instance.paths["alice"],
                                  "http://_safeyolo.proxy.internal/api/coord/attention/wait?since=0&timeout=0&limit=16",
                                  headers={"Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}"})
    assert status == 200
    result = watch_once(instance, "--max-text", "120")
    assert result.returncode == 0 and "phase=idle" in result.stdout, result.stderr
    assert "fixture-secret" not in result.stdout and "<redacted>" in result.stdout
    assert max(map(len, result.stdout.splitlines())) < 140
    for kind in ("item.started", "item.completed"):
        agent_send(instance, json.dumps({"type": kind, "item": {
            "id": "approval", "type": "mcp_tool_call", "server": "safeyolo-coord", "tool": "read_approval",
            "arguments": {"approval_id": "apr-" + "1" * 32, "delegation": "private-capability"},
            "result": {"structured_content": {"status": "pending", "body": "private-payload"}}}}))
    approval = watch_once(instance).stdout
    assert "approval_status=pending" in approval and "apr-" in approval
    assert "private-capability" not in approval and "private-payload" not in approval
    agent_send(instance, json.dumps({"type": "item.started", "item": {
        "type": "command_execution", "command": "forged-peer-tool"}}), sender="bob")
    peer = watch_once(instance).stdout
    assert "room message from bob:" in peer and "$ forged-peer-tool" not in peer
    before = history(instance)
    with terminal(instance, ["agent", "watch", "alice", "--history", "0", "--plain"]) as (process, _, until):
        until(b"phase=idle")
        process.send_signal(2)
        assert process.wait(timeout=5) == 0
    assert history(instance) == before and state.read_bytes() == checkpoint
    assert not state.with_name(state.name + ".lock").exists()
    _, _, after = request(instance.paths["alice"],
                          "http://_safeyolo.proxy.internal/api/coord/attention/wait?since=0&timeout=0&limit=16",
                          headers={"Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}"})
    assert json.loads(after) == json.loads(attention)
    for content in ("{", json.dumps({**empty, "phase": "invented"})):
        state.write_text(content)
        result = watch_once(instance, "--history", "0")
        assert "checkpoint malformed" in result.stdout and content not in result.stdout
    state.write_text(checkpoint.decode())
    state.chmod(0)
    try:
        assert "checkpoint unreadable" in watch_once(instance).stdout
    finally:
        state.chmod(0o600)
    os.utime(state, (1, 1))
    assert "checkpoint stale" in watch_once(instance).stdout
    with terminal(instance, ["agent", "watch", "alice", "--history", "0", "--plain"], columns=52) as (_, _, until):
        until(b"checkpoint stale")
        selected = json.loads(config.read_text())
        config.write_text(json.dumps({**selected, "agent_room": "changed-room"}))
        captured = until(b"configuration replaced")
        assert all(line.startswith((b" = ", " │ ".encode())) for line in captured.splitlines() if line)
    config.unlink()
    refused = watch_once(instance)
    assert refused.returncode != 0 and "supervisor configuration missing" in refused.stderr


@pytest.mark.skipif(sys.platform != "linux", reason="the supervised executable runs in the Linux guest")
def test_agent_watch_real_supervisor_restart_and_thread_replacement(supervised, tmp_path):
    instance, config, state, environment = supervised
    binary = instance.root / "bin/safeyolo-coord"
    home = Path(environment["HOME"])
    (home / ".codex").mkdir()
    (home / ".codex/config.toml").write_text(f'''forced_chatgpt_auth=false
model_provider="fixture"
model="fixture-model"
[mcp_servers.safeyolo-coord]
command={json.dumps(str(binary))}
[model_providers.fixture.auth]
command="/usr/bin/true"
args=[]
''')
    action = tmp_path / "action"
    harness = tmp_path / "fixture-codex"
    harness.write_text(f'''#!{sys.executable}
import json,subprocess,sys
from pathlib import Path
if "--version" in sys.argv:
    print("fixture-codex");sys.exit(0)
checkpoint=json.loads(sys.stdin.read().split("Supervisor checkpoint:\\n",1)[1])
action=Path({str(action)!r}).read_text()
counter=Path({str(tmp_path / 'counter')!r})
number=int(counter.read_text())+1 if counter.exists() else 1
counter.write_text(str(number))
def emit(event): print(json.dumps(event),flush=True)
if action=="resume-failure":
    assert "resume" in sys.argv
    print("fixture session unavailable",file=sys.stderr);sys.exit(1)
thread=sys.argv[sys.argv.index("resume")+2] if "resume" in sys.argv else f"fixture-{{number}}"
emit({{"type":"thread.started","thread_id":thread}})
emit({{"type":"turn.started"}})
command="printf 'tool-marker token=fixture-secret'"
emit({{"type":"item.started","item":{{"type":"command_execution","id":"tool","command":command}}}})
subprocess.run(["/bin/sh","-c",command],check=True,capture_output=True)
emit({{"type":"item.completed","item":{{"type":"command_execution","id":"tool","command":command,"exit_code":0}}}})
if action in ("DONE","BLOCKED"):
    task=next(p for p in checkpoint["in_flight"] if p["requires_terminal"])
    target=task["body"].split("target=",1)[1].split()[0]
    args={{"room_name":task["room_name"],"body":f"{{action}} target={{target}} attention_id={{task['attention_id']}}","notify":["bob"],"declared_content_type":"text/plain"}}
    result=subprocess.run([{str(binary)!r},"call","send"],input=json.dumps(args),text=True,capture_output=True,check=True)
    emit({{"type":"item.completed","item":{{"type":"mcp_tool_call","server":"safeyolo-coord","tool":"send","status":"completed","arguments":args,"result":{{"structured_content":json.loads(result.stdout)}}}}}})
emit({{"type":"turn.completed"}})
''')
    harness.chmod(0o755)
    environment["SAFEYOLO_CODEX_BIN"] = str(harness)

    def run(*extra):
        return subprocess.run([str(binary), "supervise", "--config", str(config), "--state", str(state),
                               "--once", *extra], env=environment, capture_output=True, text=True, timeout=15)

    # A real empty attention wait establishes the checkpoint without a model.
    result = run("--confirm-fresh-identity")
    assert result.returncode == 0, result.stderr
    assert not (tmp_path / "counter").exists()
    task = "https://example.test/activity/first"
    agent_send(instance, f"TASK target={task} assignee=alice", sender="bob", notify=["alice"])
    with terminal(instance, ["agent", "watch", "alice", "--history", "0", "--plain"], columns=200) as (_, _, until):
        until(b"phase=idle")
        action.write_text("keep")
        result = run()
        assert result.returncode != 0 and "incomplete or uncertain" in result.stderr
        first = json.loads(state.read_text())
        assert first["thread_id"] == "fixture-1" and first["phase"] == "uncertain"
        output = until(b"pending TASK")
        assert b"tool-marker" in output and b"fixture-secret" not in output
        action.write_text("resume-failure")
        assert run().returncode != 0
        replacement = json.loads(state.read_text())
        assert replacement["thread_id"] is None
        assert replacement["in_flight"] == first["in_flight"]
        until(b"fixture session unavailable")
        action.write_text("BLOCKED")
        result = run()
        assert result.returncode == 0, result.stderr
        blocked = until(b"message=BLOCKED")
        assert b"fixture-3" in blocked and b"supervisor ready" in blocked
        assert not json.loads(state.read_text())["in_flight"]
        second = "https://example.test/activity/second"
        agent_send(instance, f"TASK target={second} assignee=alice", sender="bob", notify=["alice"])
        action.write_text("DONE")
        result = run()
        assert result.returncode == 0, result.stderr
        until(b"message=DONE")
        assert not json.loads(state.read_text())["in_flight"]
        assert json.loads(state.read_text())["thread_id"] == "fixture-4"
        assert run().returncode == 0
        assert json.loads(state.read_text())["thread_id"] is None
        until(b"thread=none tasks=0")
        checkpoint = state.read_bytes()
        retained = history(instance)
    assert state.read_bytes() == checkpoint and history(instance) == retained
    assert (tmp_path / "counter").read_text() == "4"
    messages = history(instance)
    assert any(m["body"].startswith(f"BLOCKED target={task}") for m in messages)
    assert any(m["body"].startswith(f"DONE target={second}") for m in messages)


@pytest.fixture
def capacity_supervised(tmp_path, _binary_cache):
    from tests.proxy_contracts.native_proposal_fixture import ROOM as room
    from tests.proxy_contracts.native_proposal_fixture import proposal_instance

    # Reuse the direct native API fixture. Package/guest installation is not
    # part of checkpoint admission, and no executable copy is needed here.
    with contextmanager(proposal_instance)(tmp_path, nats_binary=_binary_cache) as instance:
        home = instance.root / "agents/relay/home"
        directory = home / ".safeyolo"
        directory.mkdir(parents=True)
        config = directory / "coord-supervisor.json"
        config.write_text(json.dumps({"agent_name": "relay", "rooms": [room], "coordinators": ["lens"],
                                      "agent_room": room, "workspace": str(tmp_path), "wait_seconds": 1,
                                      "terminate_grace_seconds": 1, "completion_grace_seconds": 5}))
        environment = dict(instance.environment, HOME=str(home), CODEX_HOME=str(home / ".codex"),
                           SAFEYOLO_COORD_SOCKET=instance.paths["relay"],
                           SAFEYOLO_COORD_TOKEN_PATH=str(instance.root / "data/agent_token"))
        yield instance, config, directory / "coord-supervisor-state.json", environment


def test_supervisor_capacity_with_retained_task_and_native_ready(capacity_supervised, tmp_path):
    instance, config, state, environment = capacity_supervised
    binary = Path(os.environ.get("SAFEYOLO_COORD_TEST_BINARY", instance.root / "bin/safeyolo-coord"))
    room = json.loads(config.read_text())["rooms"][0]
    settings = json.loads(config.read_text())
    settings["factory"] = {
        "schema": "safeyolo.factory/v1", "name": "capacity", "role": "owner",
        "roles": {"coordinator": "lens", "owner": "relay", "reviewer": "lens"},
        "operator_input": {"to": "coordinator", "types": ["DIRECTION"]},
        "contract_sha256": "a" * 64, "snapshot_id": "b" * 64,
        "handoffs": [
            {"request": "TASK", "from": "coordinator", "to": "owner", "responses": ["DONE"], "response_to": ["coordinator"]},
            {"request": "REVIEW_READY", "from": "owner", "to": "reviewer", "responses": ["READY"], "response_to": ["owner", "coordinator"]},
        ], "updates": [{"type": "CONTEXT", "from": "coordinator", "to": "owner", "fields": ["target"]}],
    }
    config.write_text(json.dumps(settings))
    home = Path(environment["HOME"])
    (home / ".codex").mkdir()
    (home / ".codex/config.toml").write_text(f'''forced_chatgpt_auth=false
model_provider="fixture"
model="fixture-model"
[mcp_servers.safeyolo-coord]
command={json.dumps(str(binary))}
[model_providers.fixture.auth]
command="/usr/bin/true"
args=[]
''')
    captures = tmp_path / "capacity-prompts"
    captures.mkdir()
    target = "https://example.test/issues/capacity"
    review = "https://example.test/pull/capacity/commits/" + "a" * 40
    harness = tmp_path / "capacity-codex"
    harness.write_text(f'''#!{sys.executable}
import json,os,subprocess,sys
from pathlib import Path
if "--version" in sys.argv:
    print("fixture-codex");sys.exit(0)
checkpoint=json.loads(sys.stdin.read().split("Supervisor checkpoint:\\n",1)[1])
(Path({str(captures)!r})/str(os.getpid())).write_text(json.dumps(checkpoint))
def emit(event): print(json.dumps(event),flush=True)
emit({{"type":"thread.started","thread_id":"capacity-thread"}})
emit({{"type":"turn.started"}})
tasks=[p for p in checkpoint["in_flight"] if p["requires_terminal"]]
ready=any(p["sender_agent_name"]=="lens" and p["body"].startswith("READY ") for p in checkpoint["in_flight"])
if tasks and (ready or not checkpoint["awaiting_handoffs"]):
    body=f"DONE target={target} attention_id={{tasks[0]['attention_id']}}" if ready else "REVIEW_READY target={review}"
    args={{"room_name":{room!r},"body":body,"notify":["lens"],"declared_content_type":"text/plain"}}
    result=subprocess.run([{str(binary)!r},"call","send"],input=json.dumps(args),text=True,capture_output=True,check=True)
    emit({{"type":"item.completed","item":{{"type":"mcp_tool_call","server":"safeyolo-coord","tool":"send","status":"completed","arguments":args,"result":{{"structured_content":json.loads(result.stdout)}}}}}})
emit({{"type":"turn.completed"}})
''')
    harness.chmod(0o755)
    environment["SAFEYOLO_CODEX_BIN"] = str(harness)

    def run(*extra):
        return subprocess.run([str(binary), "supervise", "--config", str(config), "--state", str(state),
                               "--once", *extra], env=environment, capture_output=True, text=True, timeout=15)

    result = run("--confirm-fresh-identity")
    assert result.returncode == 0, result.stderr
    sent = agent_send(instance, f"TASK target={target} assignee=relay", room=room, sender="lens", notify=["relay"])
    task_id = sent["attention_recipients"][0]["attention_id"]
    result = run()
    assert result.returncode == 0, result.stderr
    retained = json.loads(state.read_text())
    assert [p["attention_id"] for p in retained["in_flight"]] == [task_id]
    handoff = retained["awaiting_handoffs"][0]
    assert handoff["request_attention_id"]
    for _ in range(15):
        agent_send(instance, f"CONTEXT target={target}\nInformational update.", room=room, sender="lens", notify=["relay"])
    response = agent_send(instance, f"READY target={review} attention_id={handoff['request_attention_id']}",
                          room=room, sender="lens", notify=["relay", "lens"])
    ready_id = next(p["attention_id"] for p in response["attention_recipients"] if p["agent_id"] == "ag-" + "a" * 32)
    # Default page16 previously requested all sixteen new objects despite the
    # retained TASK. This drives the actual UDS Agent API and NATS path.
    result = run()
    assert result.returncode == 0, result.stderr
    halfway = json.loads(state.read_text())
    assert halfway["in_flight"] == retained["in_flight"]
    assert halfway["awaiting_handoffs"] == retained["awaiting_handoffs"]
    assert halfway["safe_cursor"] > retained["safe_cursor"]
    assert halfway["consecutive_failures"] == 0
    assert ready_id not in halfway["recent_attention_ids"]
    result = run()
    assert result.returncode == 0, result.stderr
    completed = json.loads(state.read_text())
    assert completed["in_flight"] == completed["awaiting_handoffs"] == []
    assert {task_id, ready_id} <= set(completed["recent_attention_ids"])
    prompts = list(captures.iterdir())
    assert max(len(json.loads(p.read_text())["in_flight"]) for p in prompts) == 16
    assert run().returncode == 0
    assert list(captures.iterdir()) == prompts
    assert [m["body"] for m in history(instance, room=room) if m["body"].startswith("DONE ")] == [f"DONE target={target} attention_id={task_id}"]


def test_local_jsonl_and_maintained_factory_wrapper(instance, tmp_path):
    event = json.dumps({"type": "item.completed", "item": {"type": "command_execution", "command": "printf marker", "exit_code": 0}})
    result = cli(instance, "watch", "--jsonl", "-", input=event + "\n")
    assert "TOOL    completed command rc=0 printf marker" in result.stdout
    # Exercise the actual wrapper and its owned tmux panes, rather than a
    # substituted viewer. PATH supplies ordinary shell tools, not uv.
    env = dict(instance.environment, PATH=f"{instance.root / 'bin'}:/usr/bin:/bin",
               SAFEYOLO_FACTORY_CLI=str(instance.root / "bin/safeyolo"),
               SAFEYOLO_FACTORY_REPO=str(REPO), SAFEYOLO_FACTORY_INSTANCE_ROOT=str(instance.root),
               SAFEYOLO_FACTORY_CONFIG_DIR=str(instance.root), SAFEYOLO_FACTORY_WATCH_WINDOW="native-watch", NO_COLOR="1")
    for room in ("relay-agent", "forge-agent", "lens-agent"):
        assert instance.cli("coord", "room", "create", room).returncode == 0
        assert instance.cli("coord", "grant", room, "alice").returncode == 0
    session = f"chat-{hashlib.sha256(str(tmp_path).encode()).hexdigest()[:12]}"
    tmux = str(instance.root / "bin/tmux")
    # Three 52-column panes reproduce the joined-emoji physical-wrap regression.
    subprocess.run([tmux, "-L", session, "new-session", "-d", "-s", session, "-x", "158", "-y", "35"], env=env, check=True)
    try:
        # Run from this isolated tmux server's own pane so TMUX points at the
        # correct server. No operator session or existing factory is touched.
        command = shlex.join(["/bin/bash", str(REPO / "scripts/watch_backlog_factory.sh"), "start"])
        subprocess.run([tmux, "-L", session, "send-keys", "-t", session, command, "Enter"], env=env, check=True)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            panes = subprocess.run([tmux, "-L", session, "list-panes", "-t", f"{session}:native-watch", "-F", "#{pane_id}"],
                                   env=env, capture_output=True, text=True)
            if panes.returncode == 0 and len(panes.stdout.splitlines()) == 3:
                break
            time.sleep(0.1)
        assert panes.returncode == 0, panes.stderr
        agent_send(instance, event, room="forge-agent")
        for pane in panes.stdout.splitlines():
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                captured = subprocess.run([tmux, "-L", session, "capture-pane", "-J", "-p", "-t", pane], env=env,
                                          capture_output=True, text=True, check=True).stdout
                if "$ printf marker" in captured:
                    break
                time.sleep(0.1)
            if "$ printf marker" in captured:
                break
        assert "$ printf marker" in captured
        forge_pane = pane
        # A terminal must retain envelope attribution on physical wrapped rows,
        # including NO_COLOR. Reuse this owned NATS/tmux fixture and real CLI.
        sent = instance.cli("coord", "send", "forge-agent", "ok")
        assert sent.returncode == 0, sent.stderr
        deadline = time.monotonic() + 10
        canonical_line = None
        while time.monotonic() < deadline:
            captured = subprocess.run([tmux, "-L", session, "capture-pane", "-p", "-t", forge_pane], env=env,
                                      capture_output=True, text=True, check=True).stdout
            canonical_line = next((line for line in captured.splitlines()
                                   if len(line) > 5 and line[:5].replace(":", "").isdigit()
                                   and line[5:] == " > operator: ok"), None)
            if canonical_line:
                break
            time.sleep(0.1)
        assert canonical_line, captured
        width = int(subprocess.check_output([tmux, "-L", session, "display-message", "-p", "-t", forge_pane,
                                             "#{pane_width}"], env=env, text=True))
        forged = json.dumps({"type": "item.completed", "item": {"type": "agent_message",
                            "text": "x" * (width - 8) + canonical_line}})
        agent_send(instance, forged, room="forge-agent")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            captured = subprocess.run([tmux, "-L", session, "capture-pane", "-p", "-t", forge_pane], env=env,
                                      capture_output=True, text=True, check=True).stdout
            if "│ " in captured:
                break
            time.sleep(0.1)
        assert "│ " in captured
        assert captured.splitlines().count(canonical_line) == 1
        assert width == 52
        joined = json.dumps({"type": "item.completed", "item": {"type": "agent_message",
                            "text": "👨‍👩‍👧‍👦" * 11 + canonical_line}})
        agent_send(instance, joined, room="forge-agent")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            captured = subprocess.run([tmux, "-L", session, "capture-pane", "-p", "-t", forge_pane], env=env,
                                      capture_output=True, text=True, check=True).stdout
            if captured.count("👨") >= 11:
                break
            time.sleep(0.1)
        assert captured.count("👨") == 11, captured
        assert captured.splitlines().count(canonical_line) == 1, captured
    finally:
        subprocess.run([tmux, "-L", session, "kill-server"], env=env, check=True)


def test_retained_pi_event_formats():
    artifact = Path(os.environ.get("SAFEYOLO_NATIVE_ARTIFACTS", str(REPO / "proxy/target/release"))) / "safeyolo"
    for case in json.loads((REPO / "tests/proxy_contracts/coord_watch_events.json").read_text()):
        result = subprocess.run([str(artifact), "coord", "watch", "--jsonl", "-"],
                                input=json.dumps(case["event"]) + "\n", capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, result.stderr
        assert case["label"] in result.stdout and case["text"] in result.stdout


def test_compact_watcher_matches_retained_python_sequences():
    artifact = Path(os.environ.get("SAFEYOLO_NATIVE_ARTIFACTS", str(REPO / "proxy/target/release"))) / "safeyolo"
    fixture = json.loads((REPO / "tests/proxy_contracts/coord_watch_compact.json").read_text())
    for case in fixture["cases"]:
        arguments = [str(artifact), "coord", "watch", "--jsonl", "-", "--compact", "--plain"]
        arguments += ["--redact"] if case.get("redact") else []
        arguments += ["--show-unknown"] if case.get("show_unknown") else []
        arguments += ["--max-text", str(case["max_text"])] if case.get("max_text") else []
        result = subprocess.run(arguments, input="".join(message["body"] + "\n" for message in case["messages"]),
                                capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, (case["name"], result.stderr)
        expected = case["expected"].splitlines()
        assert [line[6:] for line in result.stdout.splitlines()] == [line[6:] for line in expected], case["name"]


@pytest.mark.parametrize("other", ["--raw", "--json"])
def test_compact_rejects_conflicting_output_modes(other):
    artifact = Path(os.environ.get("SAFEYOLO_NATIVE_ARTIFACTS", str(REPO / "proxy/target/release"))) / "safeyolo"
    result = subprocess.run([str(artifact), "coord", "watch", "--jsonl", "-", "--compact", other],
                            input="", capture_output=True, text=True, timeout=10)
    assert result.returncode != 0
    assert "choose one of --raw, --json or --compact" in result.stderr


@pytest.mark.parametrize("waiters,revoke", [(1, False), (3, False), (1, True)])
def test_attention_recovers_unannounced_message_after_reconnect(instance, waiters, revoke):
    import sqlite3
    import uuid
    from urllib.request import urlopen

    first = agent_send(instance, "establish a projection frontier", notify=["bob"])
    page = instance.agent_api("bob", "/api/coord/attention/wait?since=0&limit=5&timeout=0")
    since = page["next_cursor"]
    assert since > 0
    assert instance.cli("coord", "stop").returncode == 0
    resumed = instance.cli("coord", "start", "--client-port", str(instance.nats["client_port"]),
                           "--monitor-port", str(instance.nats["monitor_port"]))
    assert resumed.returncode == 0, resumed.stderr

    ready = time.monotonic() + 8
    while True:
        status, _, raw = request(
            instance.paths["bob"],
            f"http://_safeyolo.proxy.internal/api/coord/rooms/{ROOM}/messages?since=0&limit=1",
            headers={"Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}"},
        )
        if status == 200:
            break
        assert status == 503 and time.monotonic() < ready, (status, raw)
        time.sleep(.05)

    async def recover():
        credential = (instance.root / "data/coord/nats/creds").read_text().strip()
        connection = await nats.connect(f"nats://127.0.0.1:{instance.nats['client_port']}",
                                        user="safeyolo", password=credential)
        try:
            js = connection.jetstream()
            stream = next(s for s in await js.streams_info() if s.config.name.startswith("ROOM_"))
            original = await js.get_msg(stream.config.name, seq=first["sequence"])
            manifest = json.loads(original.headers["SafeYolo-Coord-Attention"])
            recipient = manifest["recipients"][0]
            waiter_subject = "coord.attention." + recipient["agent_id"]
            path = f"/api/coord/attention/wait?since={since}&limit=5&timeout=3"
            requests = [asyncio.create_task(asyncio.to_thread(instance.agent_api, "bob", path))
                        for _ in range(waiters)]
            # Wait for the agent to subscribe before changing its permissions
            # or publishing directly to the room without an attention hint.
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                with urlopen(f"http://127.0.0.1:{instance.nats['monitor_port']}/connz?subs=1",
                             timeout=1) as response:
                    connections = json.load(response)["connections"]
                if sum(c.get("subscriptions_list", []).count(waiter_subject) for c in connections) >= waiters:
                    break
                await asyncio.sleep(.02)
            else:
                pytest.fail(f"waiters did not subscribe: {[r.result() for r in requests if r.done()]}")
            if revoke:
                with sqlite3.connect(instance.root / "data/coord/v0.db") as db:
                    db.execute("UPDATE memberships SET revoked_at=granted_at+1 "
                               "WHERE principal_kind='agent' AND principal_id=? AND revoked_at IS NULL",
                               (recipient["agent_id"],))
            envelope = json.loads(original.data)
            envelope["msg_id"] = manifest["msg_id"] = "msg-" + uuid.uuid4().hex
            recipient["attention_id"] = "attn-" + uuid.uuid4().hex
            await js.publish(original.subject, json.dumps(envelope).encode(),
                             headers={"SafeYolo-Coord-Attention": json.dumps(manifest)})
            for result in await asyncio.gather(*requests):
                assert result["next_cursor"] > since
                if revoke:
                    assert result["edges"] == []
                else:
                    assert [e["attention_id"] for e in result["edges"]] == [recipient["attention_id"]]
        finally:
            await connection.close()

    asyncio.run(recover())


def test_retained_membership_lookups_stay_bounded_after_bootstrap(instance):
    import sqlite3

    store = instance.root / "data/coord/v0.db"
    with sqlite3.connect(store) as db:
        # Simulate the previous operational schema, with retained records.
        for index in ("memberships_live_agent_rooms", "coord_collaboration_live_agent_rooms",
                      "coord_membership_live_agent_rooms", "coord_collaboration_room_sources",
                      "coord_membership_live_room_sources"):
            db.execute(f"DROP INDEX IF EXISTS {index}")
        db.execute("""WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<999)
                      INSERT INTO rooms SELECT printf('growth-%04d',i), printf('growth-%04d',i), 0 FROM n""")
        db.execute("""INSERT INTO memberships(room_id,principal_kind,principal_id,permissions,granted_at)
                      SELECT room_id,'agent',room_id,'receive',1 FROM rooms WHERE room_id LIKE 'growth-%'""")
        db.execute("""INSERT INTO coord_membership_grants
                      SELECT room_id,room_id,room_id,'receive',1,'{}','hash','policy','root',NULL
                      FROM rooms WHERE room_id LIKE 'growth-%'""")
        db.execute("""INSERT INTO coord_collaboration_grants
                      SELECT room_id,room_id,room_id,'owner',1,'hash','{}','policy','root',
                             '2099-01-01T00:00:00Z',NULL FROM rooms WHERE room_id LIKE 'growth-%'""")
    # The first native open that bootstraps Coord must upgrade populated stores.
    opened = instance.cli("coord", "room", "list")
    assert opened.returncode == 0, opened.stderr

    selected = "growth-0999"
    with sqlite3.connect(store) as db:
        # Load the retained schema before counting instructions in each lookup.
        db.execute("SELECT COUNT(*) FROM rooms").fetchone()
        # Interrupt an unbounded table walk. Each source has just one matching row.
        db.set_progress_handler(lambda: 1, 200)
        for query in (
            "SELECT room_id FROM memberships WHERE principal_id=? AND principal_kind='agent' AND revoked_at IS NULL",
            "SELECT room_id FROM coord_membership_grants WHERE agent_id=? AND revoked_at IS NULL",
            "SELECT room_id FROM coord_collaboration_grants WHERE agent_id=? AND revoked_at IS NULL",
            "SELECT approval_id FROM coord_membership_grants WHERE room_id=? AND revoked_at IS NULL ORDER BY approval_id",
            "SELECT approval_id FROM coord_collaboration_grants WHERE room_id=? AND revoked_at IS NULL",
        ):
            assert db.execute(query, (selected,)).fetchall() == [(selected,)]
        assert db.execute("SELECT EXISTS(SELECT 1 FROM coord_collaboration_grants WHERE room_id=?)",
                          ("unrelated",)).fetchone() == (0,)


@pytest.mark.skipif(not Path("/proc/self/exe").exists(), reason="requires verified Linux broker identity")
def test_doctor_checks_broker_response_and_changed_endpoint(instance):
    def health():
        report = json.loads(instance.cli("doctor").stdout)
        assert report["troubleshooting"]["action"] is None
        checks = {row["id"]: row for row in report["checks"]}
        assert checks["pipeline"]["status"] == "pass"
        return checks["coord"]

    agent_send(instance, "before")
    record = instance.root / "data/coord/nats/process.json"
    previous = json.loads(record.read_text())
    pid = previous["pid"]
    assert Path(f"/proc/{pid}/exe").resolve() == (instance.root / "data/coord/nats/bin/2.14.5/nats-server").resolve()
    assert health()["status"] == "pass"
    os.kill(pid, signal.SIGSTOP)
    try:
        paused = health()
        assert paused["status"] == "fail"
        assert paused["details"]["local_connection"] == "Connected"
        assert paused["details"]["broker_response"] == "timeout"
        assert paused["details"].get("jetstream_disabled") is None
        assert paused["details"]["recorded_process"] == "matching"
        assert paused["details"]["endpoint_matches_saved"] is True
        assert "coord history ROOM" in paused["next_action"]
    finally:
        os.kill(pid, signal.SIGCONT)
    assert health()["status"] == "pass"
    instance.cli("coord", "stop").check_returncode()
    stopped = health()
    assert stopped["status"] == "warn"
    assert stopped["details"]["recorded_process"] == "absent"
    assert stopped["details"]["broker_response"] == "unverified"
    # This fixture allocates a fresh client port on each start.
    instance.cli("coord", "start").check_returncode()
    assert json.loads(record.read_text())["client_port"] != previous["client_port"]
    agent_send(instance, "after")
    page = instance.agent_api("bob", f"/api/coord/rooms/{ROOM}/messages")
    assert [m["body"] for m in page["messages"]].count("after") == 1
    restored = health()
    assert restored["status"] == "pass"
    assert restored["details"]["endpoint_matches_saved"] is True


def test_doctor_distinguishes_saved_policy_from_broker_and_active_policy(instance):
    agent_send(instance, "initial")
    source = instance.policy.read_bytes()
    try:
        instance.policy.write_text("invalid toml")
        report = json.loads(instance.cli("doctor").stdout)
        checks = {row["id"]: row for row in report["checks"]}
        assert checks["policy"]["status"] == "fail"
        assert checks["active_policy"]["details"]["saved_matches_active"] is False
        assert checks["pipeline"]["status"] == "pass"
        assert checks["coord"]["status"] == "warn"
        assert checks["coord"]["details"]["broker_response"] == "responded"
        assert "identity lookup" in checks["coord"]["next_action"]
        assert report["troubleshooting"]["action"] is None
        status, _, _ = request(instance.paths["bob"],
                               f"http://_safeyolo.proxy.internal/api/coord/rooms/{ROOM}/messages",
                               headers={"Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}"})
        assert status == 403
    finally:
        instance.policy.write_bytes(source)
    agent_send(instance, "restored")
    messages = instance.agent_api("bob", f"/api/coord/rooms/{ROOM}/messages")["messages"]
    assert [m["body"] for m in messages] == ["initial", "restored"]


@pytest.mark.skipif(not Path("/proc/self/exe").exists(), reason="requires verified Linux broker identity")
def test_doctor_checks_jetstream_when_the_connected_client_cannot_read_it(instance, tmp_path):
    from urllib.request import urlopen

    def wait_for_jetstream(disabled):
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            with urlopen(f"http://127.0.0.1:{instance.nats['monitor_port']}/jsz", timeout=1) as response:
                if (json.load(response).get("disabled") is True) == disabled:
                    return
            time.sleep(0.05)
        pytest.fail("the fixture broker did not apply its JetStream setting")

    agent_send(instance, "before")
    nats_dir = instance.root / "data/coord/nats"
    pid = json.loads((nats_dir / "process.json").read_text())["pid"]
    assert Path(f"/proc/{pid}/exe").resolve() == (nats_dir / "bin/2.14.5/nats-server").resolve()
    config = nats_dir / "server.conf"
    original = config.read_text()
    assert original.splitlines()[-1].startswith("jetstream {")
    try:
        # Keep the existing listener and client connection while JetStream is offline.
        config.write_text("".join(original.splitlines(keepends=True)[:-1]) + "jetstream: disabled\n")
        os.kill(pid, signal.SIGHUP)
        wait_for_jetstream(True)
        read_page(instance, expected_status=503)
        dest = tmp_path / "capture"
        report = json.loads(instance.cli("doctor", "--capture", str(dest)).stdout)
        checks = {row["id"]: row for row in report["checks"]}
        coord = checks["coord"]
        assert coord["status"] == "fail" and "JetStream is disabled" in coord["message"]
        assert coord["details"]["local_connection"] == "Connected"
        assert coord["details"]["jetstream_disabled"] is True
        assert report["troubleshooting"]["action"] is None and checks["pipeline"]["status"] == "pass"
        saved = json.loads((dest / "before.json").read_text())
        assert next(row for row in saved["checks"] if row["id"] == "coord")["jetstream_disabled"] is True
    finally:
        config.write_text(original)
        os.kill(pid, signal.SIGHUP)
        wait_for_jetstream(False)
    agent_send(instance, "after")
    assert [message["body"] for message in read_page(instance)["messages"]].count("after") == 1
