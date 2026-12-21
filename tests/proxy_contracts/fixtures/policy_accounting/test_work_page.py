"""Measure the fixed six-call Work refresh without changing client scheduling."""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from urllib.parse import urlencode

import pytest

from tests.proxy_contracts import test_native_policy_cli
from tests.proxy_contracts.fixtures.policy_accounting.test_policy_accounting import (
    API,
    accounting_ports,
    assert_coord_authorization,
    assert_known_policy_load,
    configure_policy_observers,
    coord_start_arguments,
    cpu_observer,
    measure,
    rows,
    selected_inputs,
)
from tests.proxy_contracts.harness import connection
from tests.proxy_contracts.test_codex_approval_fallback import ROUTING_POLICY, _routing_run
from tests.proxy_contracts.test_native_policy_cli import AGENT_TOKEN, native_instance

pytestmark = pytest.mark.skipif(sys.platform not in {"linux", "darwin"}, reason="Linux and macOS policy observers")
STATES = ("open", "claimed", "done", "cancelled")
ROOM = "/api/coord/rooms/work-baseline"
SMALL = ROUTING_POLICY + "\n[controls.network]\nenabled=false\n"
STRUCTURED = SMALL + "".join(
    f'\n[agents.u{index:04d}]\nagent_id="ag-{index + 1000:032x}"\n' for index in range(5000)
)
PADDED = SMALL + "#" + "x" * (len(STRUCTURED.encode()) - len(SMALL.encode()) - 2) + "\n"


def prepare_work(instance):
    """Populate all filters through real mutations in the disposable room."""
    expected = {}
    for state, count in (("open", 40), ("claimed", 2), ("done", 2), ("cancelled", 2)):
        for index in range(count):
            owner = "b" if state == "open" and index % 2 else "a"
            operation = f"fixture-{state}-{index}"
            work = instance.agent_api("alice", ROOM + "/work", method="POST", body={
                "action": "create", "title": operation,
                "assignee": {"kind": "agent", "id": "ag-" + owner * 32}, "operation_id": operation,
            })["work"]
            actions = ("claim", "complete") if state == "done" else ("claim",) if state == "claimed" else ("cancel",) if state == "cancelled" else ()
            for action in actions:
                body = {"action": action, "work_id": work["work_id"],
                        "expected_version": work["version"], "expected_generation": work["claim_generation"],
                        "operation_id": operation + "-" + action}
                if action == "cancel":
                    body["reason"] = "Synthetic cancelled Work-page fixture"
                work = instance.agent_api("alice", ROOM + "/work", method="POST", body=body)["work"]
            assert work["state"] == state
            expected[work["work_id"]] = work["state"]
    signals = set()
    for index in range(5):
        signal = instance.agent_api("alice", ROOM + "/signals", method="POST", body={
            "action": "create", "kind": "result", "basis": "observed",
            "summary": f"Synthetic current Work-page result {index}", "operation_id": f"fixture-signal-{index}",
        })["signal"]
        signals.add(signal["signal_id"])
    return expected, signals


@pytest.mark.parametrize("variant", ["small", "padded", "structured"])
def test_work_page_policy_accounting(tmp_path, monkeypatch, variant):
    source = {"small": SMALL, "padded": PADDED, "structured": STRUCTURED}[variant]
    assert len(PADDED.encode()) == len(STRUCTURED.encode())
    native_log, file_log = configure_policy_observers(tmp_path, monkeypatch)
    # Native startup checks saved-agent paths for all 5,000 entries. Allow
    # that unmeasured setup to finish on a debug proxy in a Linux guest.
    monkeypatch.setattr(test_native_policy_cli, "wait_ready",
                        partial(test_native_policy_cli.wait_ready, timeout=120))
    monkeypatch.setenv("SAFEYOLO_STARTUP_TIMINGS", "1")
    report = {"variant": variant, "policy_bytes": len(source.encode()), "platform": platform.platform(),
              "machine": platform.machine(), "test_revision": subprocess.check_output(
                  ["git", "rev-parse", "HEAD"], text=True).strip(),
              **cpu_observer(),
              "instrumented": os.environ.get("SAFEYOLO_POLICY_ACCOUNTING_EXPECT") == "1",
              "measurements": [], "fixed_refresh": "four concurrent filtered lists (limit 100), current signals, room state"}
    output = tmp_path / "work-page-accounting.json"
    output.write_text(json.dumps(report, indent=2) + "\n")
    try:
        with native_instance(tmp_path, source=source, source_fixture=True, link_binaries=True,
                             guest_assets=False, agent_api=True, admin_port=accounting_ports()[1]) as instance, _routing_run(instance):
            report["inputs"] = selected_inputs(instance)
            report["proxy_version"] = report["inputs"]["safeyolo-proxy"]["version"]
            report["source"] = next(field.removeprefix("commit=") for field in report["proxy_version"].split()
                                    if field.startswith("commit="))
            report["proxy_sha256"] = report["inputs"]["safeyolo-proxy"]["sha256"]
            instance.environment["PATH"] += os.pathsep + os.defpath
            start = coord_start_arguments()
            for args in (start, ["room", "create", "work-baseline"],
                         ["grant", "work-baseline", "alice"], ["grant", "work-baseline", "bob"]):
                result = instance.cli("coord", *args, timeout=60)
                assert result.returncode == 0, result.stderr
            try:
                assert_known_policy_load(native_log, file_log, instance.process.pid, report["instrumented"])
                report["known_load_detected"] = True
                expected, signals = prepare_work(instance)
                assert len(expected) == 46 and len(signals) == 5
                report["fixture"] = {"work_counts": dict(Counter(expected.values())), "current_signals": len(signals),
                                     "unrelated_agents": 5000 if variant == "structured" else 0,
                                     "activation": "initial native readiness; no later policy edit"}
                client = []

                def read(path):
                    started = time.monotonic_ns()
                    wire = connection(instance.paths["alice"], timeout=90)
                    connected = time.monotonic_ns()
                    try:
                        wire.request("GET", API + path, headers={"Authorization": f"Bearer {AGENT_TOKEN}"})
                        response = wire.getresponse()
                        raw = response.read()
                        received = time.monotonic_ns()
                        assert response.status == 200, (path, response.status, raw[:400])
                        value = json.loads(raw)
                        decoded = time.monotonic_ns()
                    finally:
                        wire.close()
                    client.append({"path": path, "connection_setup_ms": (connected - started) / 1e6,
                                   "request_and_proxy_ms": (received - connected) / 1e6,
                                   "json_decode_ms": (decoded - received) / 1e6, "response_bytes": len(raw),
                                   "total_ms": (decoded - started) / 1e6})
                    return value

                def work_path(state=None, limit=100, after=None):
                    fields = {"limit": limit}
                    if state:
                        fields["state"] = state
                    if after:
                        fields["after"] = after
                    return ROOM + "/work?" + urlencode(fields)

                def all_pages(path):
                    items, pages = [], 0
                    while True:
                        page = read(path)
                        items.extend(page["items"])
                        pages += 1
                        if not page["next_after"]:
                            return items, pages
                        path = path.split("&after=", 1)[0] + "&after=" + page["next_after"]

                unfiltered = read(work_path())["items"]
                assert {w["work_id"]: w["state"] for w in unfiltered} == expected
                pagination = {}
                for state in (None, *STATES):
                    items, pages = all_pages(work_path(state, limit=7))
                    selected = [w for w in unfiltered if state is None or w["state"] == state]
                    assert sorted(items, key=lambda w: w["work_id"]) == sorted(selected, key=lambda w: w["work_id"])
                    pagination[state or "all"] = pages
                signal_path = ROOM + "/signals?state=current&limit=100"
                all_signals = read(signal_path)["items"]
                assert {s["signal"]["signal_id"] for s in all_signals} == signals
                items, pages = all_pages(ROOM + "/signals?state=current&limit=2")
                def signal_key(item):
                    return item["signal"]["signal_id"]
                assert sorted(items, key=signal_key) == sorted(all_signals, key=signal_key)
                pagination["signals"] = pages
                state_path = ROOM + "/state"
                members = read(state_path)["members"]
                labels = {m["agent_id"]: m["display_name"] for m in members}
                assert labels == {"ag-" + "a" * 32: "alice", "ag-" + "b" * 32: "bob"}
                assert {labels[w["assignee"]["id"]] for w in unfiltered} == {"alice", "bob"}
                report["worker_labels"] = labels
                report["pagination_pages"] = pagination
                report["equivalent_paginated_results"] = True

                def measured(label, action, handlers):
                    before = len(client)
                    result = measure(instance, native_log, file_log, label, action)
                    calls = client[before:]
                    result["samples"] = result["requests"]
                    result["requests"] = len(calls)
                    result["client_calls"] = calls
                    report["measurements"].append(result)
                    if report["instrumented"]:
                        assert_coord_authorization(result, {
                            handler: per_sample * result["samples"] for handler, per_sample in handlers.items()
                        })

                def read_work(state=None):
                    page = read(work_path(state))
                    selected = {key: value for key, value in expected.items() if state is None or value == state}
                    assert {w["work_id"]: w["state"] for w in page["items"]} == selected
                    return page

                for state in STATES:
                    measured(f"list_work_{state}", lambda state=state: read_work(state), {"work": 1})
                measured("list_work_unfiltered", read_work, {"work": 1})
                measured("list_signals_current", lambda: read(signal_path), {"signals": 1})
                measured("get_room_state", lambda: read(state_path), {"room_state": 2})
                started = time.monotonic_ns()
                batch_details = []
                with ThreadPoolExecutor(max_workers=4) as pool:
                    barrier = threading.Barrier(5)
                    warm = [pool.submit(barrier.wait, 5) for _ in range(4)]
                    barrier.wait(5)
                    for future in warm:
                        future.result()
                    report["client_setup"] = {"per_call_process_startup_ms": 0,
                                               "thread_pool_startup_ms": (time.monotonic_ns() - started) / 1e6,
                                               "setup_outside_measurements": True}

                    def refresh():
                        batch_start, before = time.monotonic_ns(), len(client)
                        futures = [pool.submit(read, work_path(state)) for state in STATES]
                        works = [future.result() for future in futures]
                        current_signals = read(signal_path)
                        room = read(state_path)
                        assert {w["work_id"]: w["state"] for page in works for w in page["items"]} == expected
                        assert {s["signal"]["signal_id"] for s in current_signals["items"]} == signals
                        assert {m["agent_id"]: m["display_name"] for m in room["members"]} == labels
                        elapsed = (time.monotonic_ns() - batch_start) / 1e6
                        calls = client[before:]
                        critical = max(call["total_ms"] for call in calls[:4]) + sum(call["total_ms"] for call in calls[4:])
                        batch_details.append({"elapsed_ms": elapsed, "client_scheduling_and_validation_ms": elapsed - critical})
                    measured("work_refresh_six_calls", refresh, {"work": 4, "signals": 1, "room_state": 2})
                report["measurements"][-1]["batch_details"] = batch_details
                if report["instrumented"]:
                    hooks = rows(native_log, instance.process.pid)
                    assert all(any(kind == wanted for kind, _ in hooks) for wanted in ("read", "parse", "compile"))
                report["complete"] = True
            finally:
                stopped = instance.cli("coord", "stop", timeout=30)
                assert stopped.returncode == 0, stopped.stderr
    finally:
        output.write_text(json.dumps(report, indent=2) + "\n")
        print(f"Work page accounting result: {output}")


@pytest.mark.skipif(os.environ.get("SAFEYOLO_POLICY_ACCOUNTING_EXPECT") != "1",
                    reason="intentional regressions require the disposable instrumented proxy")
@pytest.mark.parametrize("regression", ["direct_read", "indirect_compile"])
def test_work_route_guard_rejects_policy_regressions(tmp_path, monkeypatch, regression):
    native_log, file_log = configure_policy_observers(tmp_path, monkeypatch)
    monkeypatch.setenv("SAFEYOLO_POLICY_ACCOUNTING_REGRESSION", regression)
    report = {"regression": regression}
    try:
        with native_instance(tmp_path, source=SMALL, source_fixture=True, link_binaries=True,
                             guest_assets=False, agent_api=True, admin_port=accounting_ports()[1]) as instance, _routing_run(instance):
            report["inputs"] = selected_inputs(instance)
            instance.environment["PATH"] += os.pathsep + os.defpath
            start = coord_start_arguments()
            for arguments in (start, ["room", "create", "work-baseline"],
                              ["grant", "work-baseline", "alice"]):
                command = instance.cli("coord", *arguments, timeout=60)
                assert command.returncode == 0, command.stderr
            try:
                result = measure(instance, native_log, file_log, "list_work_regression",
                                 lambda: instance.agent_api("alice", ROOM + "/work?limit=100"), repetitions=1)
                report["measurement"] = result
                # The actual Work handler must reach the injected direct read
                # or reconstruct a Policy inside its live run recheck.
                with pytest.raises(AssertionError, match="authorization policy I/O"):
                    assert_coord_authorization(result, {"work": 1})
                assert result["coord_authorization"]["read"] > 0
                assert result["file_observer"]["open"] == result["policy_read_attempts"] > 0
                if regression == "indirect_compile":
                    assert result["coord_authorization"]["parse"] > 0
                    assert result["coord_authorization"]["compile"] > 0
                report["guard_rejected_regression"] = True
            finally:
                stopped = instance.cli("coord", "stop", timeout=30)
                assert stopped.returncode == 0, stopped.stderr
    finally:
        output = tmp_path / "work-regression-accounting.json"
        output.write_text(json.dumps(report, indent=2) + "\n")
        print(f"Work regression result: {output}")


@pytest.mark.skipif(os.environ.get("SAFEYOLO_POLICY_ACCOUNTING_EXPECT") != "1",
                    reason="requires the exact instrumented proxy and its real startup events")
def test_work_page_known_load_requires_compiler_rows(tmp_path, monkeypatch):
    from tests.proxy_contracts.fixtures.policy_accounting import test_policy_accounting as accounting

    observed_rows = accounting.rows

    def without_compiler(*args, **kwargs):
        return [row for row in observed_rows(*args, **kwargs) if row[0] != "compile"]

    # Keep read, parse and file observations. Only the collected compiler rows
    # disappear. The real Work entry point must reject this missing coverage.
    monkeypatch.setattr(accounting, "rows", without_compiler)
    with pytest.raises(AssertionError, match="known policy load"):
        test_work_page_policy_accounting(tmp_path, monkeypatch, "small")
