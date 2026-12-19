"""Focused source and observation controls; native sensitivity uses Work routes."""

from __future__ import annotations

import copy
import shutil
from pathlib import Path

import pytest

from tests.proxy_contracts.fixtures.policy_accounting.policy_accounting import (
    ACCOUNTING_SOURCES,
    AUTHORIZATION_FUNCTIONS,
    check_authorization_sources,
    function_source,
    instrument,
)
from tests.proxy_contracts.fixtures.policy_accounting.test_policy_accounting import assert_coord_authorization

ROOT = Path(__file__).resolve().parents[4]


def test_migrated_authorization_sources():
    check_authorization_sources(ROOT)


@pytest.mark.parametrize("relative,function,regression", [
    ("agent_api/coord.rs", "principal_id", "let _ = std::fs::read_to_string(path);"),
    ("agent_api/coord/inventory.rs", "configured_agents", "let _ = fs::read_to_string(path);"),
    ("agent_api/coord/inventory.rs", "read_current", "let _: DocumentMut = source.parse::<DocumentMut>()?;"),
    ("agent_api/coord/work.rs", "respond", "let _ = Policy::from_native_path(path);"),
    ("agent_api/coord/signals.rs", "respond", "let _ = Policy::parse(source, Format::Toml);"),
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
