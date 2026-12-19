"""Focused source and observation controls; native sensitivity uses Work routes."""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.blackbox.harness.process_identity import process_start_token
from tests.proxy_contracts.fixtures.policy_accounting import test_policy_accounting as observation
from tests.proxy_contracts.fixtures.policy_accounting.policy_accounting import (
    ACCOUNTING_SOURCES,
    AUTHORIZATION_FUNCTIONS,
    COORD_ASYNC_SCOPES,
    check_authorization_sources,
    function_source,
    instrument,
)
from tests.proxy_contracts.fixtures.policy_accounting.test_policy_accounting import (
    assert_coord_authorization,
    assert_coord_reconciliation,
)
from tests.proxy_contracts.test_codex_approval_fallback import _routing_run

ROOT = Path(__file__).resolve().parents[4]


def test_controlled_routing_identity_has_a_native_birth(tmp_path):
    with _routing_run(SimpleNamespace(root=tmp_path)) as agent:
        record = json.loads((agent / "runtime.json").read_text())
        assert record["backend_token"] == process_start_token(record["backend_pid"])
        first = observation.proxy_image(record["backend_pid"])
        assert first["birth"] == record["backend_token"]
        assert observation.proxy_image(record["backend_pid"]) == first
        assert observation.cpu_seconds(record["backend_pid"]) >= 0
    assert not (tmp_path / "agents").exists()


def test_accounting_ports_preserve_defaults_and_explicit_selection(monkeypatch):
    monkeypatch.delenv("SAFEYOLO_POLICY_ACCOUNTING_PORTS", raising=False)
    monkeypatch.setattr(observation.sys, "platform", "linux")
    assert observation.accounting_ports() == (0, 0, None, None)
    monkeypatch.setattr(observation.sys, "platform", "darwin")
    with pytest.raises(AssertionError, match="four permitted ports"):
        observation.accounting_ports()
    monkeypatch.setenv("SAFEYOLO_POLICY_ACCOUNTING_PORTS", "46370,46371,46372,46373")
    assert observation.accounting_ports() == (46370, 46371, 46372, 46373)
    monkeypatch.setenv("SAFEYOLO_POLICY_ACCOUNTING_PORTS", "46370,46370,46372,46373")
    with pytest.raises(AssertionError):
        observation.accounting_ports()


@pytest.mark.parametrize("missing", [None, "read", "parse", "compile", "file_read"])
def test_known_load_requires_both_observers(tmp_path, missing):
    native, files = tmp_path / "hooks.tsv", tmp_path / "files.tsv"
    native.write_text("".join(f"1\t123\t{kind}\tsource\n" for kind in ("read", "parse", "compile")
                              if kind != missing))
    events = [("open", 0)] + ([] if missing == "file_read" else [("read", 1)])
    files.write_text("".join(f"1\t123\t{kind}\t" + (
        json.dumps({"bytes": size, "identity": "current"}) if sys.platform == "linux" else str(size)
    ) + "\n" for kind, size in events))
    if missing:
        with pytest.raises(AssertionError, match="known policy"):
            observation.assert_known_policy_load(native, files, 123, True)
    else:
        observation.assert_known_policy_load(native, files, 123, True)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux policy file identities and open flags")
def test_file_observer_distinguishes_replacement_and_stale_descriptors(tmp_path, monkeypatch):
    root = tmp_path / "installed"
    root.mkdir()
    policy, old, replacement, unrelated = [root / name for name in ("policy.toml", "old", "replacement", "unrelated")]
    policy.write_text("original policy")
    os.link(policy, old)
    replacement.write_text("replacement policy")
    unrelated.write_text("unrelated file")
    initial = [policy.stat().st_dev, policy.stat().st_ino]
    current = [replacement.stat().st_dev, replacement.stat().st_ino]
    source, binary = tmp_path / "replacement-control.c", tmp_path / "replacement-control"
    source.write_text(r'''
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    assert(argc == 6);
    char byte;
    int retained = open(argv[1], O_RDONLY | O_CLOEXEC);
    assert(retained >= 0 && read(retained, &byte, 1) == 1);
    int fd = open(argv[2], O_RDONLY);
    assert(fd >= 0 && close(fd) == 0);
    assert(rename(argv[3], argv[1]) == 0);
    assert(read(retained, &byte, 1) == 1);
    fd = open(argv[2], O_RDONLY);
    assert(fd >= 0 && read(fd, &byte, 1) == 1 && close(fd) == 0);
    fd = open(argv[1], O_WRONLY | O_APPEND);
    assert(fd >= 0 && write(fd, "x", 1) == 1 && close(fd) == 0);
    assert(chdir(argv[5]) == 0);
    fd = openat(AT_FDCWD, "policy.toml", O_PATH | O_CLOEXEC);
    assert(fd >= 0 && close(fd) == 0);
    fd = openat(AT_FDCWD, "policy.toml", O_RDONLY | O_CLOEXEC);
    assert(fd >= 0 && read(fd, &byte, 1) == 1 && close(fd) == 0);
    fd = open(argv[4], O_RDONLY);
    assert(fd >= 0 && read(fd, &byte, 1) == 1 && close(fd) == 0);
    assert(unlink(argv[1]) == 0);
    fd = open(argv[2], O_RDONLY);
    assert(fd >= 0 && read(fd, &byte, 1) == 1 && close(fd) == 0);
    assert(close(retained) == 0);
    errno = 0;
    assert(open(argv[1], O_RDONLY) == -1 && errno == ENOENT);
    return 0;
}
''')
    subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(binary)], check=True)
    _, log = observation.configure_policy_observers(tmp_path, monkeypatch)
    with subprocess.Popen([str(binary), *map(str, (policy, old, replacement, unrelated, root))]) as child:
        assert child.wait(timeout=10) == 0
    result = observation.file_observations(log, child.pid)
    assert result["file_observer"] == {"open": 5, "read": 2, "write": 1}
    assert result["file_stale_observer"] == {"open": 2, "read": 3, "write": 0}
    assert result["file_unresolved_observer"] == {"open": 0, "read": 0, "write": 0}
    assert result["file_read_bytes"] == 2 and result["file_stale_read_bytes"] == 3
    opens = result["file_open_identities"]
    assert sum(event["count"] for event in opens) == 7
    assert all(event["initial"] == initial for event in opens)
    current_opens = [event for event in opens if event["identity"] == "current"]
    assert all(event["opened"] == event["current"] for event in current_opens)
    assert [event["opened"] for event in current_opens] == [initial, initial, current, current, current]
    assert [event["exact_path"] for event in current_opens] == [True, False, True, False, False]
    assert [event["flags"] for event in current_opens] == [
        os.O_RDONLY | os.O_CLOEXEC, os.O_RDONLY, os.O_WRONLY | os.O_APPEND,
        os.O_PATH | os.O_CLOEXEC, os.O_RDONLY | os.O_CLOEXEC,
    ]
    stale = [event for event in opens if event["identity"] == "stale"]
    assert [event["opened"] for event in stale] == [initial, initial]
    assert [event["current"] for event in stale] == [current, None]
    assert observation.file_observations(log, child.pid + 1)["file_open_identities"] == []


def test_migrated_authorization_sources():
    check_authorization_sources(ROOT)


@pytest.mark.parametrize("relative,function,regression", [
    ("agent_api/coord.rs", "principal_id", "let _ = std::fs::read_to_string(path);"),
    ("agent_api/coord/inventory.rs", "configured_agents", "let _ = fs::read_to_string(path);"),
    ("agent_api/coord/inventory.rs", "read_current", "let _: DocumentMut = source.parse::<DocumentMut>()?;"),
    ("agent_api/coord/work.rs", "respond", "let _ = Policy::from_native_path(path);"),
    ("agent_api/coord/signals.rs", "respond", "let _ = Policy::parse(source, Format::Toml);"),
    ("agent_api/coord/operational.rs", "reconcile", "let _ = crate::host_agents::list();"),
    ("agent_api/coord/diagnostics.rs", "diagnostic_room", "let _ = crate::host_agents::list();"),
    ("agent_api/coord/diagnostics.rs", "diagnostic_room", "let _ = crate::coord_rooms::membership::effective(conn, room);"),
    ("agent_watch.rs", "recipient_cursor", "let _ = host_agents::refresh(agent);"),
])
def test_source_guard_rejects_direct_reads_and_loaders(tmp_path, relative, function, regression):
    for name in AUTHORIZATION_FUNCTIONS:
        target = tmp_path / "proxy/src" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "proxy/src" / name, target)
    path = tmp_path / "proxy/src" / relative
    source = path.read_text()
    body = function_source(source, function)
    path.write_text(source.replace(body, body.replace("{", "{\n" + regression, 1), 1))
    with pytest.raises(AssertionError, match=rf"{relative}::{function}"):
        check_authorization_sources(tmp_path)


def test_instrumentation_spans_the_real_blocking_projections(tmp_path):
    for relative in ACCOUNTING_SOURCES:
        target = tmp_path / "proxy/src" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "proxy/src" / relative, target)
    counts = instrument(tmp_path)
    for relative, function, handler, projection in (
        ("agent_api/coord/work.rs", "respond", "work", "match mutation"),
        ("agent_api/coord/signals.rs", "respond", "signals", "match mutation"),
        ("agent_api/coord/inventory.rs", "read_current", "room_state", "read_inventory("),
    ):
        body = function_source((tmp_path / "proxy/src" / relative).read_text(), function)
        assert relative in counts
        worker = body.index("tokio::task::spawn_blocking(move || {")
        scope = body.index("let _handler_scope = crate::policy_accounting::coord_scope();")
        marker = body.index(f'event("coord_handler", "{handler}")')
        assert worker < scope < marker < body.index(projection, marker)
        assert body.index("})", marker) < body.index(".await", marker)
        if handler != "room_state":
            assert marker < body.index(".bound_current()", marker) < body.index(projection, marker)
    recheck = function_source((tmp_path / "proxy/src/agent_api/coord.rs").read_text(), "bound_current")
    assert recheck.index("let _run_scope") < recheck.index('coord_regression("run_check")')
    grants = function_source((tmp_path / "proxy/src/agent_api/coord/inventory.rs").read_text(), "retain_active_grants")
    assert grants.index("coord_scope()") < grants.index("state.read()")
    for relative, functions in COORD_ASYNC_SCOPES.items():
        source = (tmp_path / "proxy/src" / relative).read_text()
        for function, site in functions.items():
            body = function_source(source, function)
            assert f'coord_future("{site}", async {{' in body
            if function == "drain_destination":
                assert re.search(r"\}\)\.await\s*\}$", body)
            else:
                assert 'if result.is_ok()' in body
                assert '"coord_cycle_failed"' in body
                assert re.search(r"\bresult\s*\}$", body)
    results = (tmp_path / "proxy/src/agent_api/coord/approval_results.rs").read_text()
    operational = (tmp_path / "proxy/src/agent_api/coord/operational.rs").read_text()
    marker = operational.index('event("coord_handler", "operational_target")')
    inventory = re.search(r"\bpolicy\s*\.\s*configured_agents\(\)", operational)
    assert inventory is not None
    assert inventory.start() < marker < operational.index("events::observe(", marker)
    for function, call, site in (("canonical", "store.result(", "approval_result"),
                                 ("reconcile", "store.result_page(", "approval_page")):
        body = function_source(results, function)
        worker = body.index("tokio::task::spawn_blocking(move || {")
        marker = body.index(f'event("coord_handler", "{site}")', worker)
        assert worker < body.index("coord_scope()", worker) < marker < body.index(call, marker)
    automatic = (tmp_path / "proxy/src/coord_rooms/work/automatic.rs").read_text()
    configuration = function_source(automatic, "configuration")
    online, offline = configuration.split("} else {", 1)
    assert '"automatic_configuration"' in online
    assert "coord_scope()" not in offline
    assert "Policy::from_native_path" in offline
    delivery = function_source((tmp_path / "proxy/src/agent_api/coord/outbox.rs").read_text(), "deliver")
    marker = delivery.index('event("coord_delivery", destination)')
    assert delivery.index('"attention-nats" =>') < delivery.index("connection.flush().await?;") < marker
    assert marker < delivery.index('"federation-nats" =>')
    with pytest.raises(AssertionError, match="already installed"):
        instrument(tmp_path)


@pytest.mark.parametrize("defect", [None, "marker", "read", "parse", "compile", "unobserved_open", "unresolved_identity"])
def test_route_assertions_require_observation_and_zero_counts(defect):
    result = {"hook_sites": {"coord_handler:coord:work": 1},
              "file_observer": {"open": 0}, "policy_read_attempts": 0}
    if defect == "marker":
        result["hook_sites"].clear()
    elif defect == "unobserved_open":
        result["file_observer"]["open"] = 1
    elif defect == "unresolved_identity":
        result["file_unresolved_observer"] = {"open": 1, "read": 0, "write": 0}
    elif defect:
        result["hook_sites"][f"{defect}:coord:indirect_helper"] = 1
    if defect:
        with pytest.raises(AssertionError):
            assert_coord_authorization(copy.deepcopy(result), {"work": 1})
    else:
        assert_coord_authorization(result, {"work": 1})
        assert result["coord_authorization"] == {"read": 0, "parse": 0, "compile": 0}


@pytest.mark.parametrize("defect", [None, "unfinished", "unconfirmed", "failed", "missing_worker", "read", "parse", "compile"])
def test_reconciliation_requires_completed_cycles_and_worker_observation(defect):
    result = {"hook_sites": {"coord_handler:coord:approval_page": 1,
                             "coord_cycle_ok:coord:approval_reconcile": 1,
                             "coord_cycle_complete:coord:approval_reconcile": 1},
              "file_observer": {"open": 0}, "policy_read_attempts": 0}
    if defect == "unfinished":
        del result["hook_sites"]["coord_cycle_complete:coord:approval_reconcile"]
    elif defect == "unconfirmed":
        del result["hook_sites"]["coord_cycle_ok:coord:approval_reconcile"]
    elif defect == "failed":
        result["hook_sites"]["coord_cycle_failed:coord:approval_reconcile"] = 1
    elif defect == "missing_worker":
        del result["hook_sites"]["coord_handler:coord:approval_page"]
    elif defect:
        result["hook_sites"][f"{defect}:coord:indirect_helper"] = 1
    if defect:
        with pytest.raises(AssertionError):
            assert_coord_reconciliation(result, {"approval_reconcile": 1}, {"approval_page": 1})
    else:
        assert_coord_reconciliation(result, {"approval_reconcile": 1}, {"approval_page": 1})


def test_reconciliation_keeps_unattributed_opens_separate_from_scoped_counts():
    result = {"hook_sites": {"coord_handler:coord:approval_page": 1,
                             "coord_cycle_ok:coord:approval_reconcile": 1,
                             "coord_cycle_complete:coord:approval_reconcile": 1},
              "file_observer": {"open": 4, "read": 2}, "policy_read_attempts": 2,
              "file_opens_minus_read_hooks": 2}
    assert_coord_reconciliation(result, {"approval_reconcile": 1}, {"approval_page": 1})
    assert result["coord_authorization"] == {"read": 0, "parse": 0, "compile": 0}
    assert result["file_observer"] == {"open": 4, "read": 2}
    assert result["file_opens_minus_read_hooks"] == 2
