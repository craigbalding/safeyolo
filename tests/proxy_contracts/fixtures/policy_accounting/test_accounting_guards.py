"""Focused source and observation controls; native sensitivity uses Work routes."""

from __future__ import annotations

import copy
import re
import shutil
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
        import json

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
    files.write_text("1\t123\topen\t0\n" + ("" if missing == "file_read" else "1\t123\tread\t1\n"))
    if missing:
        with pytest.raises(AssertionError, match="known policy"):
            observation.assert_known_policy_load(native, files, 123, True)
    else:
        observation.assert_known_policy_load(native, files, 123, True)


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


@pytest.mark.parametrize("defect", [None, "marker", "read", "parse", "compile", "unobserved_open"])
def test_route_assertions_require_observation_and_zero_counts(defect):
    result = {"hook_sites": {"coord_handler:coord:work": 1},
              "file_observer": {"open": 0}, "policy_read_attempts": 0}
    if defect == "marker":
        result["hook_sites"].clear()
    elif defect == "unobserved_open":
        result["file_observer"]["open"] = 1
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
