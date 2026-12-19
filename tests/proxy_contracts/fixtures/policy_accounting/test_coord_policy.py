"""Activated local Coord authority on the existing real-process workload."""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import sqlite3
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from functools import partial

import pytest

from tests.proxy_contracts import test_native_policy_cli
from tests.proxy_contracts.fixtures.policy_accounting.test_policy_accounting import (
    assert_coord_authorization,
    configure_policy_observers,
    measure,
    rows,
    selected_inputs,
)
from tests.proxy_contracts.fixtures.policy_accounting.test_work_page import (
    ROOM as WORK_ROOM,
)
from tests.proxy_contracts.fixtures.policy_accounting.test_work_page import (
    SMALL,
    STATES,
    STRUCTURED,
    prepare_work,
)
from tests.proxy_contracts.harness import connection
from tests.proxy_contracts.test_codex_approval_fallback import _routing_run
from tests.proxy_contracts.test_native_policy_cli import AGENT_TOKEN, native_instance

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux policy accounting observers")
ALICE, BOB = "ag-" + "a" * 32, "ag-" + "b" * 32
ROOM = "/api/coord/rooms/activated-policy"


@pytest.mark.parametrize("source", [SMALL, STRUCTURED], ids=["small", "structured"])
def test_local_coord_uses_activated_policy_with_delegated_membership(tmp_path, monkeypatch, source):
    native_log, file_log = configure_policy_observers(tmp_path, monkeypatch)
    monkeypatch.setattr(test_native_policy_cli, "wait_ready", partial(test_native_policy_cli.wait_ready, timeout=120))
    instrumented = os.environ.get("SAFEYOLO_POLICY_ACCOUNTING_EXPECT") == "1"
    report = {"instrumented": instrumented, "measurements": []}
    try:
        with native_instance(tmp_path, source, source_fixture=True, link_binaries=True,
                             guest_assets=False, agent_api=True) as instance, _routing_run(instance) as alice:
            report["inputs"] = selected_inputs(instance)
            # Reuse the controlled backend for both current-run identities, as
            # in delegated_approvals::bound_runs. This does not boot a guest.
            bob = alice.parent / "bob"
            shutil.copytree(alice, bob)
            run = json.loads((bob / "runtime.json").read_text())
            run.update(name="bob", agent_id=BOB)
            (bob / "runtime.json").write_text(json.dumps(run))
            context = bob / "config-share/host-launch-context.json"
            context.write_text(json.dumps({"agent_id": BOB, "generation": run["run_id"]}))
            instance.environment["PATH"] += os.pathsep + os.defpath

            def cli(*args):
                result = instance.cli("coord", *args, timeout=60)
                assert result.returncode == 0, result.stderr
                return json.loads(result.stdout)

            start = ["start"]
            if binary := os.environ.get("SAFEYOLO_COORD_NATS_BINARY"):
                start += ["--binary", binary]
            cli(*start)
            try:
                report["proxy_version"] = report["inputs"]["safeyolo-proxy"]["version"]
                room = cli("room", "create", "activated-policy")["room_id"]
                cli("grant", "activated-policy", "bob")
                cli("room", "create", "work-baseline")
                for agent in ("alice", "bob"):
                    cli("grant", "work-baseline", agent)
                expected_work, expected_signals = prepare_work(instance)
                with sqlite3.connect(instance.root / "data/coord/v0.db") as database:
                    participants = [{"principal_kind": kind, "principal_id": principal,
                                     "permissions": permissions.split(",")}
                                    for kind, principal, permissions in database.execute(
                                        "SELECT principal_kind,principal_id,permissions FROM memberships "
                                        "WHERE room_id=? AND revoked_at IS NULL ORDER BY principal_kind,principal_id",
                                        (room,))]
                participants.append({"principal_kind": "agent", "principal_id": ALICE,
                                     "permissions": ["receive", "send"]})
                delegation = {"expected_revision": None, "delegation": {
                    "reviewers": [{"name": "bob", "agent_id": BOB}],
                    "beneficiaries": [{"name": "alice", "agent_id": ALICE}],
                    "scopes": [{"type": "coord_room", "room_id": room, "permissions": ["receive", "send"],
                                "participants": participants}],
                    "expires_at": None, "grant_seconds": None, "gateway_once": False, "acknowledgment": None,
                }}
                preview = instance.admin("POST", "/admin/approval-delegations/coord/preview", delegation)
                delegation.update(delegation=preview["after"], authority=preview["authority"])
                delegation["delegation"]["acknowledgment"] = preview["revision"]
                instance.admin("POST", "/admin/approval-delegations/coord/apply", delegation)
                pending = instance.agent_api("alice", "/api/coord/request-access", method="POST", body={
                    "room_name": "activated-policy", "permissions": ["receive", "send"], "operation_id": "coord-active",
                })
                instance.agent_api("bob", f'/approvals/{pending["approval_id"]}/resolve', method="POST", body={
                    "decision": "approve", "delegation": "coord", "option": "run",
                })
                instance.agent_api("alice", ROOM + "/join", method="POST")
                saved = instance.policy.read_text()
                # Private approval views have a separate migration owner. The
                # measured attention window contains only the room messages.
                attention_cursor = instance.agent_api(
                    "bob", "/api/coord/attention/wait?since=0&limit=200&timeout=0.1")["next_cursor"]

                def activate(budget):
                    # Change one fixture value without reparsing thousands of
                    # unrelated tables in the Python test's preparation step.
                    source, changed = re.subn(r"(?m)^budget[ \t]*=[ \t]*\d+[ \t]*$", f"budget={budget}", saved)
                    assert changed == 1, "fixture must have one integer budget"
                    activated = instance.admin("PUT", "/admin/policy/baseline", {"source": source})
                    assert activated["status"] == "active"

                def measured(label, action, repetitions=1, handlers=None):
                    start = time.monotonic_ns()
                    result = measure(instance, native_log, file_log, label, action, repetitions=repetitions)
                    hooks = rows(native_log, instance.process.pid, start, time.monotonic_ns())
                    counts = Counter(kind for kind, site in hooks if site.startswith("coord:"))
                    result["coord_authorization"] = {key: counts[key] for key in ("read", "parse", "compile")}
                    result["coord_config_parses"] = counts["config_parse"]
                    report["measurements"].append(result)
                    if instrumented:
                        assert counts["coord_check"] > 0, "Coord authorization accounting did not run"
                        assert result["coord_authorization"] == {"read": 0, "parse": 0, "compile": 0}, result
                        if handlers:
                            assert_coord_authorization(result, handlers)
                    return result

                sent = []

                def send():
                    result = instance.agent_api("alice", ROOM + "/send", method="POST", body={
                        "body": "activated-policy-accounting", "notify": ["bob"],
                    })
                    sent.append(result["sequence"])

                measured("delegated_100_sends", send, repetitions=100)
                assert len(set(sent)) == 100

                def read_paths():
                    history = instance.agent_api("bob", ROOM + "/messages?since=0&limit=100")
                    assert len(history["messages"]) == 100
                    assert all(message["sender_agent_id"] == ALICE for message in history["messages"])
                    state = instance.agent_api("alice", ROOM + "/state")
                    assert {member["display_name"] for member in state["members"]} == {"alice", "bob"}
                    instance.agent_api("alice", ROOM + f"/wait?since={sent[-1]}&timeout=0.1&include_self=true")
                    attention = instance.agent_api(
                        "bob", f"/api/coord/attention/wait?since={attention_cursor}&limit=200&timeout=0.1")
                    messages = [edge for edge in attention["edges"] if edge["kind"] == "message" and edge["room_id"] == room]
                    assert len(messages) == 100
                    instance.agent_api("bob", f'/api/coord/attention/{messages[0]["attention_id"]}/object')

                measured("active_read_receive_wait_attention", read_paths)
                replacement = instance.root / "invalid-policy"
                replacement.write_text("[invalid")
                replacement.replace(instance.policy)
                measured("invalid_saved_read_receive_wait_attention", read_paths)
                activate(12001)
                measured("activated_read_receive_wait_attention", read_paths)

                def work_refresh():
                    with ThreadPoolExecutor(max_workers=4) as executor:
                        pages = list(executor.map(lambda state: instance.agent_api(
                            "alice", WORK_ROOM + f"/work?state={state}&limit=100"), STATES))
                    actual = {work["work_id"]: work["state"] for page in pages for work in page["items"]}
                    assert actual == expected_work
                    signals = instance.agent_api("alice", WORK_ROOM + "/signals?state=current&limit=100")
                    assert {item["signal"]["signal_id"] for item in signals["items"]} == expected_signals
                    state = instance.agent_api("alice", WORK_ROOM + "/state")
                    assert {member["display_name"] for member in state["members"]} == {"alice", "bob"}

                measured("work_refresh_six_calls", work_refresh, handlers={"work": 4, "signals": 1, "room_state": 2})

                monitor_port = json.loads((instance.root / "data/coord/nats/process.json").read_text())["monitor_port"]

                def pending_pull():
                    monitor = http.client.HTTPConnection("127.0.0.1", monitor_port, timeout=2)
                    try:
                        monitor.request("GET", "/jsz?accounts=true&streams=true&consumers=true")
                        response = monitor.getresponse()
                        assert response.status == 200
                        state = json.loads(response.read())
                    finally:
                        monitor.close()
                    return any(consumer.get("num_waiting", 0) > 0
                               for account in state.get("account_details", [])
                               for stream in account.get("stream_detail", []) if stream["name"] == "ROOM_" + room
                               for consumer in stream.get("consumer_detail", []))

                def wait_after_admission():
                    wire = connection(instance.paths["alice"], timeout=15)
                    try:
                        wire.request("GET", "http://_safeyolo.proxy.internal" + ROOM +
                                     f"/wait?since={sent[-1]}&timeout=10&include_self=true",
                                     headers={"Authorization": f"Bearer {AGENT_TOKEN}"})
                        response = wire.getresponse()
                        return response.status, json.loads(response.read())
                    finally:
                        wire.close()

                with ThreadPoolExecutor(max_workers=1) as executor:
                    waiting = executor.submit(wait_after_admission)
                    deadline = time.monotonic() + 5
                    while not pending_pull():
                        assert not waiting.done(), waiting.result() if waiting.done() else None
                        assert time.monotonic() < deadline, "room wait never reached a pending NATS pull"
                        time.sleep(0.01)
                    activate(12002)
                    instance.admin("POST", "/admin/approval-delegations/coord/revoke", {
                        "expected_revision": preview["revision"],
                    })
                    instance.agent_api("bob", ROOM + "/send", method="POST", body={"body": "wake-after-revoke", "notify": "room"})
                    status, result = waiting.result(timeout=12)
                    assert status == 404 or (status == 200 and result["messages"] == []), (status, result)
                # Previously admitted messages remain exactly once. An independent
                # grant restores only its own rights and a new receive generation.
                cli("grant", "activated-policy", "alice", "receive")
                joined = instance.agent_api("alice", ROOM + "/join", method="POST")
                assert joined["permissions"] == ["receive"]
                history = instance.agent_api("alice", ROOM + "/messages?since=0&limit=200")
                assert len(history["messages"]) == 101
                assert sum(message["body"] == "wake-after-revoke" for message in history["messages"]) == 1
                report["paused_wait"] = "pending pull observed; activated then revoked; no replay"
                if instrumented:
                    startup = rows(native_log, instance.process.pid)
                    assert all(any(kind == wanted for kind, _ in startup) for wanted in ("read", "parse", "compile"))
                assert any(kind == "read" for kind, _ in rows(file_log, instance.process.pid))
            finally:
                cli("stop")
                shutil.rmtree(bob)
    finally:
        output = tmp_path / "coord-policy-accounting.json"
        output.write_text(json.dumps(report, indent=2, default=str) + "\n")
        print(f"Coord policy accounting: {output}")
