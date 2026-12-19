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
import tomlkit

from tests.proxy_contracts import test_native_policy_cli
from tests.proxy_contracts.fixtures.policy_accounting.test_policy_accounting import (
    API,
    accounting_ports,
    assert_coord_authorization,
    assert_coord_reconciliation,
    assert_known_policy_load,
    configure_policy_observers,
    coord_start_arguments,
    event_clock_ns,
    file_observations,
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
from tests.proxy_contracts.harness import connection, request
from tests.proxy_contracts.test_codex_approval_fallback import _routing_run
from tests.proxy_contracts.test_native_policy_cli import AGENT_TOKEN, native_instance

pytestmark = pytest.mark.skipif(sys.platform not in {"linux", "darwin"}, reason="Linux and macOS policy observers")
ALICE, BOB = "ag-" + "a" * 32, "ag-" + "b" * 32
ROOM = "/api/coord/rooms/activated-policy"


def bind_bob(alice):
    """Reuse the controlled current-run fixture for the second identity."""
    bob = alice.parent / "bob"
    shutil.copytree(alice, bob)
    run = json.loads((bob / "runtime.json").read_text())
    run.update(name="bob", agent_id=BOB)
    (bob / "runtime.json").write_text(json.dumps(run))
    (bob / "config-share/host-launch-context.json").write_text(
        json.dumps({"agent_id": BOB, "generation": run["run_id"]}))
    return bob


def wait_for_reconciliation(native_log, pid, start, cycles, *, notification=False):
    """Observe the existing workers without changing their intervals."""
    deadline = time.monotonic() + 20
    while True:
        sites = Counter(f"{kind}:{site}" for kind, site in rows(native_log, pid, start))
        assert not any(sites[f"coord_cycle_failed:coord:{site}"] for site in cycles), "selected reconciliation worker failed"
        complete = all(sites[f"coord_cycle_complete:coord:{site}"] >= minimum
                       and (site == "outbox_reconcile" or sites[f"coord_cycle_ok:coord:{site}"] >= minimum)
                       for site, minimum in cycles.items())
        if complete and (not notification or sites["coord_delivery:coord:attention-nats"] > 0):
            return
        assert time.monotonic() < deadline, "selected reconciliation workers did not complete"
        time.sleep(0.05)


@pytest.mark.skipif(os.environ.get("SAFEYOLO_POLICY_ACCOUNTING_EXPECT") != "1",
                    reason="requires the exact instrumented proxy")
def test_notification_targets_and_diagnostic_rooms_keep_activated_metadata(tmp_path, monkeypatch):
    native_log, file_log = configure_policy_observers(tmp_path, monkeypatch)
    report = {"measurements": []}
    try:
        with native_instance(tmp_path, SMALL, source_fixture=True, link_binaries=True, guest_assets=False,
                             agent_api=True, admin_port=accounting_ports()[1]) as instance, _routing_run(instance) as alice:
            bob = bind_bob(alice)
            report["inputs"] = selected_inputs(instance)
            instance.environment["PATH"] += os.pathsep + os.defpath

            def cli(*arguments):
                result = instance.cli("coord", *arguments, timeout=60)
                assert result.returncode == 0, result.stderr
                return json.loads(result.stdout)

            cli(*coord_start_arguments())
            try:
                room = cli("room", "create", "metadata-active")["room_id"]
                cli("grant", "metadata-active", "bob")
                pending = instance.agent_api("alice", "/api/coord/request-access", method="POST", body={
                    "room_name": "metadata-active", "permissions": ["receive", "send"],
                    "operation_id": "metadata-room-access",
                })
                instance.admin("POST", f'/admin/approvals/{pending["approval_id"]}',
                               {"decision": "approve", "option": "run"})
                instance.agent_api("alice", "/api/coord/rooms/metadata-active/join", method="POST")
                supervisor = alice / "home/.safeyolo"
                supervisor.mkdir(parents=True)
                (supervisor / "coord-supervisor.json").write_text(json.dumps({
                    "agent_name": "alice", "rooms": ["metadata-active"], "coordinators": ["bob"],
                }))
                (supervisor / "coord-supervisor-state.json").write_text(json.dumps({
                    "schema": "safeyolo.coord-supervisor/v1", "harness": "codex", "thread_id": None,
                    "safe_cursor": 7, "recent_attention_ids": [], "in_flight": [], "awaiting_handoffs": [],
                    "briefs": {}, "consecutive_failures": 0, "owned_process": None,
                    "repair_selection": None, "phase": "idle",
                }))
                identity = (instance.root / "data/instance_id").read_text().strip()
                grant = {"expected_revision": None, "grant": {
                    "instance_id": identity, "support": {"name": "bob", "agent_id": BOB},
                    "targets": [{"name": "alice", "agent_id": ALICE}], "guest_admin": False,
                    "guest_logs": [], "lifecycle": [], "notifications": ["observation_health"],
                    "signal_rooms": [], "expires_at": None, "acknowledgment": None,
                }}
                path = instance.root / "support.json"
                path.write_text(json.dumps(grant))
                preview = instance.cli("support", "preview", "metadata", "--file", str(path), "--json")
                assert preview.returncode == 0, preview.stderr
                preview = json.loads(preview.stdout)
                grant["grant"] = preview["after"]
                grant["grant"]["acknowledgment"] = preview["acknowledgment"]
                grant["authority"] = preview["authority"]
                path.write_text(json.dumps(grant))
                applied = instance.cli("support", "apply", "metadata", "--file", str(path), "--json")
                assert applied.returncode == 0, applied.stderr
                pending = instance.agent_api("bob", "/support/diagnostics/requests", method="POST", body={
                    "operation_id": "metadata-diagnostics", "instance_id": identity, "subjects": ["alice"],
                    "scope": {"audit": False, "runtime": False, "system_categories": [],
                              "rooms": [{"room_id": room, "history": False, "membership": True, "attention": True}],
                              "history": {"since": None, "until": None, "future": True}, "snapshot": False},
                    "expires_at": None, "reason": "Observe the selected synthetic room and recipient",
                })
                approval = pending["approval_id"]
                reviewed = instance.admin("GET", f"/admin/approvals/{approval}")
                decision = instance.admin("POST", f"/admin/approvals/{approval}", {
                    "decision": "approve", "option": "diagnostics",
                    "expected_selection_revision": (reviewed["result"] or {}).get("selection_revision"),
                })
                assert decision["status"] == "approved", decision
                assert decision["result"]["permission_changed"] is True, decision
                report["approval_decision"] = {
                    "approval_id": approval, "status": decision["status"], "permission_changed": True,
                }
                assert_known_policy_load(native_log, file_log, instance.process.pid, True)
                instance.policy.write_text("[invalid")

                def observe():
                    start = event_clock_ns()
                    deadline = time.monotonic() + 20
                    while not any(kind == "coord_handler" and site == "coord:operational_target"
                                  for kind, site in rows(native_log, instance.process.pid, start)):
                        assert time.monotonic() < deadline, "active notification target was not observed"
                        time.sleep(0.05)
                    value = instance.agent_api("bob", "/support/diagnostics/query", method="POST", body={
                        "operation_id": "metadata-query", "grant": approval, "limit": 200,
                    })
                    report["diagnostic_result"] = value
                    membership = [entry for entry in value["rows"] if entry["source"] == "coord_membership"]
                    assert len(membership) == 1
                    participants = [member["participant"] for member in membership[0]["record"]["members"]]
                    assert any(participant["principal_kind"] == "agent" and participant["principal_id"] == ALICE
                               and set(participant["permissions"]) == {"receive", "send"}
                               for participant in participants)
                    assert any(entry["source"] == "coord_attention" and entry["subject_id"] == ALICE
                               and entry["record"].get("recipient_cursor", {}).get("safe_cursor") == 7
                               for entry in value["rows"])

                measured = measure(instance, native_log, file_log, "active_notification_and_diagnostic_metadata",
                                   observe, repetitions=1)
                report["measurements"].append(measured)
                assert_coord_reconciliation(measured, {"diagnostic_room": 1}, {"diagnostic_room": 1})
                assert measured["hook_sites"].get("coord_handler:coord:operational_target", 0) > 0
                report["limits"] = "Controlled backend identity; operational probe availability is not guest health proof."
            finally:
                cli("stop")
                shutil.rmtree(bob)
    finally:
        output = tmp_path / "coord-metadata-accounting.json"
        output.write_text(json.dumps(report, indent=2) + "\n")
        print(f"Coord metadata accounting: {output}")


@pytest.mark.parametrize("source", [SMALL, STRUCTURED], ids=["small", "structured"])
def test_local_coord_uses_activated_policy_with_delegated_membership(tmp_path, monkeypatch, source):
    native_log, file_log = configure_policy_observers(tmp_path, monkeypatch)
    monkeypatch.setattr(test_native_policy_cli, "wait_ready", partial(test_native_policy_cli.wait_ready, timeout=120))
    instrumented = os.environ.get("SAFEYOLO_POLICY_ACCOUNTING_EXPECT") == "1"
    report = {"instrumented": instrumented, "measurements": []}
    try:
        with native_instance(tmp_path, source, source_fixture=True, link_binaries=True,
                             guest_assets=False, agent_api=True, admin_port=accounting_ports()[1]) as instance, _routing_run(instance) as alice:
            report["inputs"] = selected_inputs(instance)
            # Reuse the controlled backend for both current-run identities, as
            # in delegated_approvals::bound_runs. This does not boot a guest.
            bob = bind_bob(alice)
            instance.environment["PATH"] += os.pathsep + os.defpath

            def cli(*args):
                result = instance.cli("coord", *args, timeout=60)
                assert result.returncode == 0, result.stderr
                return json.loads(result.stdout)

            start = coord_start_arguments()
            cli(*start)
            try:
                report["proxy_version"] = report["inputs"]["safeyolo-proxy"]["version"]
                if instrumented:
                    cycles = {"approval_reconcile": 2, "operational_reconcile": 1, "outbox_reconcile": 3}
                    idle = measure(instance, native_log, file_log, "idle_reconciliation",
                                   lambda: wait_for_reconciliation(native_log, instance.process.pid,
                                                                   event_clock_ns(), cycles),
                                   repetitions=1)
                    report["measurements"].append(idle)
                    assert_coord_reconciliation(idle, cycles, {"approval_page": 2})
                room = cli("room", "create", "activated-policy")["room_id"]
                cli("grant", "activated-policy", "bob")
                work_room = cli("room", "create", "work-baseline")["room_id"]
                for agent in ("alice", "bob"):
                    cli("grant", "work-baseline", agent)
                expected_work, expected_signals = prepare_work(instance)
                cli("revoke", "work-baseline", "alice")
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
                                "participants": participants},
                               {"type": "coord_room", "room_id": work_room,
                                "permissions": ["receive", "send"], "participants": participants}],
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
                work_access = instance.agent_api("alice", "/api/coord/request-access", method="POST", body={
                    "room_name": "work-baseline", "permissions": ["receive", "send"],
                    "operation_id": "work-active",
                })
                instance.agent_api("bob", f'/approvals/{work_access["approval_id"]}/resolve', method="POST", body={
                    "decision": "approve", "delegation": "coord", "option": "run",
                })
                instance.agent_api("alice", ROOM + "/join", method="POST")
                instance.agent_api("alice", WORK_ROOM + "/join", method="POST")

                # Populate derived review/acceptance state and a linked signal.
                selected_id = next(key for key, state in expected_work.items() if state == "open")
                work = instance.agent_api("alice", WORK_ROOM + f"/work?work_id={selected_id}")
                work = instance.agent_api("alice", WORK_ROOM + "/work", method="POST", body={
                    "action": "claim", "work_id": selected_id, "expected_version": work["version"],
                    "expected_generation": work["claim_generation"], "operation_id": "selected-claim",
                })["work"]
                artifact = tmp_path / "work-result.txt"
                artifact.write_text("Retained synthetic result\n")
                work = instance.agent_api("alice", WORK_ROOM + "/work", method="POST", body={
                    "action": "publish_output", "work_id": selected_id, "expected_version": work["version"],
                    "expected_generation": work["claim_generation"], "expected_target_generation": 0,
                    "target_ref": artifact.as_uri(), "execution_outcome": "succeeded",
                    "summary": "Retained synthetic result", "operation_id": "selected-publish",
                })["work"]
                check = instance.agent_api("alice", WORK_ROOM + "/work", method="POST", body={
                    "action": "request_check", "subject": {"kind": "output", "work_id": selected_id,
                                                           "target_generation": work["target_generation"]},
                    "criterion": "Inspect the retained result", "reviewer": {"kind": "agent", "id": BOB},
                    "independent": True, "operation_id": "selected-check",
                })["work"]
                instance.agent_api("alice", WORK_ROOM + "/work", method="POST", body={
                    "action": "set_requirements", "work_id": selected_id, "expected_version": work["version"],
                    "expected_generation": work["claim_generation"], "expected_requirements_version": 0,
                    "authorities": [{"kind": "agent", "id": ALICE}], "deciders": [{"kind": "agent", "id": BOB}],
                    "independent": True, "checks": [{"work_id": check["work_id"], "version": check["version"]}],
                    "challenges": [], "reason": "Require the named independent review", "operation_id": "selected-reviews",
                })
                expected_work[selected_id] = "claimed"
                expected_work[check["work_id"]] = "open"
                linked = instance.agent_api("alice", WORK_ROOM + "/signals", method="POST", body={
                    "action": "create", "kind": "result", "basis": "observed", "work_id": selected_id,
                    "summary": "Synthetic linked result", "operation_id": "linked-result",
                })["signal"]
                expected_signals.add(linked["signal_id"])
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
                    start = event_clock_ns()
                    result = measure(instance, native_log, file_log, label, action, repetitions=repetitions)
                    hooks = rows(native_log, instance.process.pid, start, event_clock_ns())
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

                def send_batch():
                    start = event_clock_ns()
                    measured("delegated_100_sends", send, repetitions=100)
                    if instrumented:
                        wait_for_reconciliation(native_log, instance.process.pid, start,
                                                {"outbox_reconcile": 3}, notification=True)

                if instrumented:
                    populated = measure(instance, native_log, file_log, "populated_reconciliation",
                                        send_batch, repetitions=1)
                    report["measurements"].append(populated)
                    assert_coord_reconciliation(populated, {"outbox_reconcile": 3}, {"outbox_deliver": 1})
                    assert populated["hook_sites"]["coord_delivery:coord:attention-nats"] > 0
                else:
                    send_batch()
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
                    listed = {work["work_id"]: work for page in pages for work in page["items"]}
                    assert listed[selected_id]["acceptance_status"]["state"] == "pending"
                    assert listed[check["work_id"]]["review_status"] == {
                        "kind": "check", "subject_current": True, "state": "pending",
                    }
                    signals = instance.agent_api("alice", WORK_ROOM + "/signals?state=current&limit=100")
                    assert {item["signal"]["signal_id"] for item in signals["items"]} == expected_signals
                    assert next(item["signal"] for item in signals["items"]
                                if item["signal"]["signal_id"] == linked["signal_id"])["work_id"] == selected_id
                    state = instance.agent_api("alice", WORK_ROOM + "/state")
                    assert {member["display_name"] for member in state["members"]} == {"alice", "bob"}

                measured("work_refresh_six_calls", work_refresh, handlers={"work": 4, "signals": 1, "room_state": 2})

                def paginated_work():
                    full = instance.agent_api("alice", WORK_ROOM + "/work?limit=100")["items"]
                    for state in (None, *STATES):
                        items, after = [], ""
                        while True:
                            suffix = f"&state={state}" if state else ""
                            page = instance.agent_api("alice", WORK_ROOM + f"/work?limit=7&after={after}{suffix}")
                            items.extend(page["items"])
                            after = page["next_after"]
                            if after is None:
                                break
                        expected = [item for item in full if state is None or item["state"] == state]
                        assert sorted(items, key=lambda item: item["work_id"]) == sorted(
                            expected, key=lambda item: item["work_id"])

                measured("delegated_work_pagination_and_derived_state", paginated_work, handlers={"work": 1})
                instance.policy.write_text("[invalid")
                measured("invalid_saved_work_refresh", work_refresh, handlers={"work": 4, "signals": 1, "room_state": 2})
                activate(12003)

                def denied_reads():
                    for path in (WORK_ROOM + "/work?limit=100", WORK_ROOM + "/signals?state=current"):
                        wire = connection(instance.paths["alice"], timeout=15)
                        try:
                            wire.request("GET", "http://_safeyolo.proxy.internal" + path,
                                         headers={"Authorization": f"Bearer {AGENT_TOKEN}"})
                            response = wire.getresponse()
                            raw = response.read()
                            assert response.status in (403, 404), (response.status, raw)
                            assert "items" not in json.loads(raw)
                        finally:
                            wire.close()

                current_run = (alice / "runtime.json").read_text()
                changed_run = json.loads(current_run)
                changed_run["run_id"] = "1" * 32
                (alice / "runtime.json").write_text(json.dumps(changed_run))
                try:
                    measured("changed_run_work_and_signals_refused", denied_reads)
                finally:
                    (alice / "runtime.json").write_text(current_run)
                measured("current_run_work_refresh", work_refresh, handlers={"work": 4, "signals": 1, "room_state": 2})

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
                measured("revoked_work_and_signals_refused", denied_reads)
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
                assert file_observations(file_log, instance.process.pid)["file_observer"]["read"] > 0
            finally:
                cli("stop")
                shutil.rmtree(bob)
    finally:
        output = tmp_path / "coord-policy-accounting.json"
        output.write_text(json.dumps(report, indent=2, default=str) + "\n")
        print(f"Coord policy accounting: {output}")


@pytest.mark.skipif(sys.platform != "linux", reason="uses the Linux host executor fixture")
def test_direction_automatic_work_and_withheld_results_use_activated_policy(tmp_path, monkeypatch):
    native_log, file_log = configure_policy_observers(tmp_path, monkeypatch)
    instrumented = os.environ.get("SAFEYOLO_POLICY_ACCOUNTING_EXPECT") == "1"
    report = {"instrumented": instrumented, "measurements": []}
    try:
        with native_instance(tmp_path, SMALL, source_fixture=True, link_binaries=True,
                             guest_assets=False, agent_api=True, admin_port=accounting_ports()[1]) as instance, _routing_run(instance) as alice:
            bob = bind_bob(alice)
            report["inputs"] = selected_inputs(instance)
            instance.environment["PATH"] += os.pathsep + os.defpath

            def cli(*args):
                result = instance.cli(*args, timeout=60)
                assert result.returncode == 0, (result.stdout, result.stderr)
                return json.loads(result.stdout)

            def observed(label, action, handlers, cycles=None):
                result = measure(instance, native_log, file_log, label, action, repetitions=1)
                report["measurements"].append(result)
                if instrumented:
                    # These windows include the existing background workers.
                    # Keep independent file totals separate from scoped counts.
                    assert_coord_reconciliation(result, cycles or {}, handlers)

            start = ["coord", "start"]
            if binary := os.environ.get("SAFEYOLO_COORD_NATS_BINARY"):
                start += ["--binary", binary]
            cli(*start)
            try:
                cli("coord", "room", "create", "activated-policy")
                for agent in ("alice", "bob"):
                    cli("coord", "grant", "activated-policy", agent)
                (instance.root / "role.md").write_text("Use assigned native Work and independent review.\n")
                factory = instance.root / "factory.toml"
                factory.write_text('''schema="safeyolo.factory/v1"
name="accounting"
room="activated-policy"
[roles.owner]
agent="alice"
contract="role.md"
[roles.reviewer]
agent="bob"
contract="role.md"
[operator_input]
to="owner"
types=["DIRECTION"]
[work]
creators=["owner"]
authorities=["reviewer"]
deciders=["reviewer"]
independent=true
[[work.checks]]
reviewer="reviewer"
criterion="Inspect the exact retained output"
independent=true
''')
                approved = instance.cli("factory", "approve", str(factory), "--yes", timeout=60)
                assert approved.returncode == 0, (approved.stdout, approved.stderr)
                snapshot = (instance.root / "factories/accounting/approved").read_text().strip()
                reference = {"name": "accounting", "snapshot_id": snapshot}
                identity = (instance.root / "data/instance_id").read_text().strip()
                grant = {"expected_revision": None, "grant": {
                    "instance_id": identity, "support": {"name": "bob", "agent_id": BOB},
                    "targets": [{"name": "alice", "agent_id": ALICE}], "guest_admin": False,
                    "guest_logs": [], "lifecycle": [], "notifications": [], "signal_rooms": [],
                    "factory_directions": [{"factory": "accounting", "snapshot_id": snapshot,
                                             "types": ["DIRECTION"]}],
                    "expires_at": None, "acknowledgment": None,
                }}
                grant_path = instance.root / "support.json"
                grant_path.write_text(json.dumps(grant))
                preview = cli("support", "preview", "direction", "--file", str(grant_path), "--json")
                grant["grant"] = preview["after"]
                grant["grant"]["acknowledgment"] = preview["acknowledgment"]
                grant["authority"] = preview["authority"]
                grant_path.write_text(json.dumps(grant))
                cli("support", "apply", "direction", "--file", str(grant_path), "--json")
                saved = instance.policy.read_text()
                instance.policy.write_text("[invalid")

                def create_work():
                    work = instance.agent_api("alice", ROOM + "/work", method="POST", body={
                        "action": "create", "title": "Active automatic configuration", "factory": reference,
                        "operation_id": "active-automatic-configuration",
                    })["work"]
                    assert work["created_by"] == {"kind": "agent", "id": ALICE}
                    assert work["factory"]["checks"][0]["reviewer"] == {"kind": "agent", "id": BOB}
                    report["factory_work_id"] = work["work_id"]

                observed("invalid_saved_automatic_factory_work", create_work, {
                    "automatic_runtime": 1, "automatic_configuration": 1, "automatic_current": 1,
                    "factory_work": 1,
                })

                def direction():
                    result = instance.agent_api("bob", "/support/operations", method="POST", body={
                        "purpose": "Deliver the selected factory direction", "operation_id": "direction-accounting",
                        "grant": "direction", "instance_id": identity, "target_id": ALICE,
                        "expected_run": json.loads((alice / "runtime.json").read_text())["run_id"],
                        "operation": {"action": "factory_direction", "factory": "accounting",
                                      "snapshot_id": snapshot, "kind": "DIRECTION", "text": "Keep the assigned Work."},
                    })
                    publication = result["result"]["publication"]
                    envelope = publication["envelope"]
                    assert envelope["sender_kind"] == "agent" and envelope["sender_agent_id"] == BOB
                    assert [recipient["agent_id"] for recipient in publication["attention_recipients"]] == [ALICE]
                    assert envelope["factory_direction"]["initiator"]["agent_id"] == BOB
                    report["direction_sequence"] = publication["sequence"]

                observed("invalid_saved_factory_direction", direction, {"factory_direction": 1, "direction_access": 1})

                # Prepare one real terminal approval result through its owner.
                # Identity withdrawal makes its delivery permanently private.
                instance.policy.write_text(saved)
                cli("coord", "room", "create", "private-result")
                pending = instance.agent_api("alice", "/api/coord/request-access", method="POST", body={
                    "room_name": "private-result", "permissions": ["receive"], "operation_id": "private-result",
                })
                approval = pending["approval_id"]
                instance.admin("POST", f"/admin/approvals/{approval}", {"decision": "reject", "option": "run"})
                deadline = time.monotonic() + 10
                while True:
                    with sqlite3.connect(instance.root / "data/coord/v0.db") as database:
                        edge = database.execute("SELECT attention_id FROM coord_attention_edges "
                                                "WHERE object_id=? AND kind='approval_result'", (approval,)).fetchone()
                    if edge:
                        break
                    assert time.monotonic() < deadline, "terminal approval was not projected"
                    time.sleep(0.01)
                replacement = tomlkit.parse(saved)
                # Replace only the declared identity. Keep the acknowledged
                # support grant unchanged so activation can reach withdrawal.
                replacement["agents"]["alice"]["agent_id"] = "ag-" + "4" * 32
                changed = tomlkit.dumps(replacement)
                assert changed != saved
                instance.admin("PUT", "/admin/policy/baseline", {"source": changed})
                instance.admin("PUT", "/admin/policy/baseline", {"source": saved})
                own = instance.agent_api("alice", f"/approvals/{approval}")
                assert own["status"] == "rejected" and own["result_delivery"]["status"] == "withheld"
                instance.policy.write_text("[invalid")

                def withheld():
                    start = event_clock_ns()
                    page = instance.agent_api("alice", "/api/coord/attention/wait?since=0&limit=200&timeout=0.1")
                    assert all(item["object_id"] != approval for item in page["edges"])
                    status, _, raw = request(instance.paths["alice"], API + f"/api/coord/attention/{edge[0]}/object",
                                             headers={"Authorization": f"Bearer {AGENT_TOKEN}"})
                    assert status == 404, (status, raw)
                    if instrumented:
                        wait_for_reconciliation(native_log, instance.process.pid, start, {"approval_reconcile": 2})

                observed("withheld_private_result_reconciliation", withheld, {"approval_page": 2, "approval_result": 1},
                         {"approval_reconcile": 2} if instrumented else {})
                report["withheld_approval_id"] = approval
            finally:
                cli("coord", "stop")
                shutil.rmtree(bob)
    finally:
        output = tmp_path / "coord-policy-accounting.json"
        output.write_text(json.dumps(report, indent=2, default=str) + "\n")
        print(f"Coord policy accounting: {output}")
