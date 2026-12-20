"""Approval, preview and inspection checks use the activated policy."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import pytest
import tomlkit

from tests.proxy_contracts import desktop as desktop_fixture
from tests.proxy_contracts.desktop_transport import (
    closed_connection,
    guest_server,
    preview_guest,
    preview_viewer,
    viewer_message,
)
from tests.proxy_contracts.fixtures.policy_accounting.test_policy_accounting import (
    ISSUED_ACCESS_POLICY,
    configure_policy_observers,
    file_observations,
    measure,
    rows,
)
from tests.proxy_contracts.harness import request
from tests.proxy_contracts.owned_run import owned_run
from tests.proxy_contracts.scenarios import origin_server
from tests.proxy_contracts.test_codex_approval_fallback import _routing_run
from tests.proxy_contracts.test_native_desktop import bind_run, present, settings, unlock
from tests.proxy_contracts.test_native_policy_cli import native_instance

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux policy accounting observers")
ALICE, BOB = "ag-" + "a" * 32, "ag-" + "b" * 32

DESKTOP_SCOPES = {
    "preview_target", "preview_running", "preview_expiry", "preview_extend",
    "preview_authority", "configuration_current", "inspection_before_observe", "inspection_after_observe",
}


@pytest.fixture
def accounted_desktop(tmp_path, monkeypatch, request):
    native_log, file_log = configure_policy_observers(tmp_path, monkeypatch)
    # Install observers before the existing desktop fixture starts its proxy.
    monkeypatch.setenv("SAFEYOLO_POLICY_ACCOUNTING_SOURCE", str(tmp_path / "d/policy.toml"))
    report = {"instrumented": os.environ.get("SAFEYOLO_POLICY_ACCOUNTING_EXPECT") == "1",
              "test_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
              "measurements": []}
    try:
        instance = request.getfixturevalue("desktop")
        report["proxy_version"] = subprocess.check_output([str(instance.proxy_binary), "--version"], text=True).strip()
        with Path(f"/proc/{instance.process.pid}/exe").open("rb") as binary:
            report["proxy_sha256"] = hashlib.file_digest(binary, "sha256").hexdigest()
        native = Counter(kind for kind, _ in rows(native_log, instance.process.pid))
        files = file_observations(file_log, instance.process.pid)
        report["startup_control"] = {"hooks": dict(native), **files}
        assert all(files["file_observer"][kind] > 0 for kind in ("open", "read")), "independent policy observer did not run"
        if report["instrumented"]:
            assert all(native[kind] > 0 for kind in ("read", "parse", "compile")), report["startup_control"]
        yield instance, native_log, file_log, report
    finally:
        output = tmp_path / "approval-policy-accounting.json"
        output.write_text(json.dumps(report, indent=2) + "\n")
        print(f"Desktop and inspection policy accounting result: {output}")


def measured_desktop(accounted, label, action, required):
    instance, native_log, file_log, report = accounted
    start = time.monotonic_ns()
    try:
        result = action()
    finally:
        end = time.monotonic_ns()
        native = rows(native_log, instance.process.pid, start, end)
        counts = {scope: Counter(kind for kind, site in native if site.startswith(scope + ":"))
                  for scope in DESKTOP_SCOPES}
        measurement = {"path": label, "duration_ms": (end - start) / 1e6,
                       "checks": {scope: dict(count) for scope, count in counts.items()},
                       "other_hook_sites": dict(Counter(f"{kind}:{site}" for kind, site in native
                                                        if site.split(":", 1)[0] not in DESKTOP_SCOPES)),
                       "proxy_pid": instance.process.pid, "window_ns": [start, end],
                       **file_observations(file_log, instance.process.pid, start, end)}
        report["measurements"].append(measurement)
    if report["instrumented"]:
        assert all(counts[scope]["desktop_check"] > 0 for scope in required), measurement
        assert all(count[kind] == 0 for count in counts.values() for kind in ("read", "parse", "compile")), measurement
    return result


def test_preview_and_renewal_policy_accounting(accounted_desktop):
    i, _, _, _ = accounted_desktop
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    settings(i, desktop={"present_host_port": port})
    i.stack.enter_context(guest_server(i.root / "guest.sock", lambda stream: preview_guest(stream, "alice")))
    identifier = i.ask({"ttl_seconds": 60})["approval_id"]
    assert i.decide(identifier)["result"]["status"] == "started"
    shown = i.admin("GET", f"/admin/approvals/{identifier}")["operator_preview"]
    cookie, _ = unlock(port, shown["unlock_code"], host=f"alice.localhost:{port}", origin=False)
    viewer = i.stack.enter_context(preview_viewer(port, "alice", cookie))
    source = i.policy.read_text()
    context = i.root / "agents/alice/config-share/host-launch-context.json"
    original_context = context.read_bytes()

    def renew():
        viewer_message(viewer, "alice")
        items = i.admin("GET", "/admin/previews")["items"]
        item = next(item for item in items if item["kind"] == "desktop_preview" and item["agent"] == "alice")
        extension = i.admin("POST", "/admin/previews", {
            "id": item["id"], "revision": item["revision"], "add_seconds": 1,
        })["extension"]
        assert extension["current"]["expires_at"] == extension["previous"]["expires_at"] + 1

    for label in ("active", "invalid_saved", "absent_saved"):
        if label == "invalid_saved":
            invalid = "[controls.network]\naction='invalid'\n"
            i.policy.write_text(invalid)
            i.admin("PUT", "/admin/policy/baseline", {"source": invalid}, expected_status=400)
        elif label == "absent_saved":
            i.policy.unlink()
        measured_desktop(accounted_desktop, label, renew, {
            "preview_target", "preview_running", "preview_expiry", "preview_extend", "preview_authority", "configuration_current",
        })

    def turnover():
        context.write_text(json.dumps({"agent_id": desktop_fixture.ALICE, "generation": "2" * 32}))
        closed_connection(viewer)

    measured_desktop(accounted_desktop, "run_turnover", turnover, {"preview_authority"})
    context.write_bytes(original_context)
    i.policy.write_text(source)
    # Existing public preview inputs cover activated removal and replacement.
    # Activation events stay outside the synchronous authorization scopes.
    replacement = tomlkit.parse(source)
    replacement["agents"]["alice"]["agent_id"] = BOB
    for label, candidate in (("same_name_replacement", tomlkit.dumps(replacement)),
                             ("activated_removal", "")):
        i.admin("PUT", "/admin/policy/baseline", {"source": source})
        shown = present(i)
        cookie, _ = unlock(port, shown["unlock_code"], host=f"alice.localhost:{port}", origin=False)
        connection = i.stack.enter_context(preview_viewer(port, "alice", cookie))
        def retire():
            i.admin("PUT", "/admin/policy/baseline", {"source": candidate})
            closed_connection(connection)

        measured_desktop(accounted_desktop, label, retire, {"preview_target"})
        assert i.backend.poll() is None, "preview retirement stopped the owned backend"


def test_sandbox_inspection_policy_accounting(accounted_desktop):
    i, _, _, _ = accounted_desktop
    i.stack.enter_context(owned_run(i.root, name="bob", generation="1" * 32))
    bind_run(i.root, "bob", desktop_fixture.BOB)
    pending = i.action("POST", "/operator-actions", {"action_id": "host.inspect", "parameters": {
        "target": {"kind": "sandbox_workload", "agent_id": desktop_fixture.ALICE}, "ttl_seconds": 60,
    }}, caller="bob", status=202)
    identifier = pending["approval_id"]
    assert i.decide(identifier)["status"] == "approved"
    source = i.policy.read_text()
    runtime = i.root / "agents/alice/runtime.json"
    stopped = json.loads(runtime.read_text())
    i.backend.terminate()
    i.backend.wait(timeout=5)
    stopped["state"] = "stopped"
    runtime.write_text(json.dumps(stopped))

    def inspect(expected):
        result = i.action("GET", f"/operator-actions/{identifier}/sandbox_workload_state", caller="bob")
        assert result["observation"]["state"] == expected, result

    invalid = "[controls.network]\naction='invalid'\n"
    i.policy.write_text(invalid)
    i.admin("PUT", "/admin/policy/baseline", {"source": invalid}, expected_status=400)
    i.policy.unlink()
    for expected in ("stopped", "unknown"):
        if expected == "unknown":
            runtime.write_text(json.dumps({"state": "running", "run_id": "unverified"}))
        measured_desktop(accounted_desktop, expected, lambda: inspect(expected), {
            "inspection_before_observe", "inspection_after_observe", "configuration_current",
        })
    removed = tomlkit.parse(source)
    inspection_grant = removed["agents"]["bob"]["service_triage_grants"][identifier]
    assert json.loads(inspection_grant)["action"]["parameters"]["target"] == {
        "kind": "sandbox_workload", "agent_id": desktop_fixture.ALICE,
    }
    del removed["agents"]["alice"]
    replacement = tomlkit.parse(source)
    replacement["agents"]["alice"]["agent_id"] = ALICE
    i.policy.write_text(source)
    for label, candidate in (("same_name_replacement", tomlkit.dumps(replacement)),
                             ("activated_removal", tomlkit.dumps(removed))):
        configured = tomlkit.parse(candidate)["agents"]
        assert configured["bob"]["service_triage_grants"][identifier].as_string() == inspection_grant.as_string()
        if label == "same_name_replacement":
            assert configured["alice"]["agent_id"] == ALICE
        i.admin("PUT", "/admin/policy/baseline", {"source": source})
        i.admin("PUT", "/admin/policy/baseline", {"source": candidate})
        measured_desktop(accounted_desktop, label, lambda: i.action(
            "GET", f"/operator-actions/{identifier}/sandbox_workload_state", caller="bob", status=503,
        ), {"inspection_before_observe", "configuration_current"})


def test_approval_reads_and_reviewer_checks_do_no_policy_io(tmp_path, monkeypatch):
    native_log, file_log = configure_policy_observers(tmp_path, monkeypatch)
    report = {"instrumented": os.environ.get("SAFEYOLO_POLICY_ACCOUNTING_EXPECT") == "1",
              "test_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
              "measurements": []}
    output = tmp_path / "approval-policy-accounting.json"
    try:
        with origin_server(capture_heads=True) as origin, native_instance(
            tmp_path, source=ISSUED_ACCESS_POLICY, source_fixture=True, link_binaries=True,
            guest_assets=False, agent_api=True,
            parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
        ) as instance, _routing_run(instance) as alice:
            report["proxy_version"] = subprocess.check_output(
                [str(instance.root / "bin/safeyolo-proxy"), "--version"], text=True).strip()
            with Path(f"/proc/{instance.process.pid}/exe").open("rb") as binary:
                report["proxy_sha256"] = hashlib.file_digest(binary, "sha256").hexdigest()
            bob = alice.parent / "bob"
            shutil.copytree(alice, bob)
            try:
                run = json.loads((bob / "runtime.json").read_text())
                run.update(name="bob", agent_id=BOB)
                (bob / "runtime.json").write_text(json.dumps(run))
                (bob / "config-share/host-launch-context.json").write_text(json.dumps({
                    "agent_id": BOB, "generation": run["run_id"],
                }))
                proposal = {"expected_revision": None, "delegation": {
                    "reviewers": [{"name": "bob", "agent_id": BOB}],
                    "beneficiaries": [{"name": "alice", "agent_id": ALICE}],
                    "scopes": [{"type": "network_egress", "host": "network.invalid", "ports": [80],
                                "all_ports": False, "actions": ["request"]}],
                    "expires_at": None, "grant_seconds": None, "gateway_once": False, "acknowledgment": None,
                }}
                preview = instance.admin("POST", "/admin/approval-delegations/reads/preview", proposal)
                proposal.update(delegation=preview["after"], authority=preview["authority"])
                proposal["delegation"]["acknowledgment"] = preview["revision"]
                instance.admin("POST", "/admin/approval-delegations/reads/apply", proposal)
                status, _, _ = request(instance.paths["alice"], "http://network.invalid/value")
                assert status == 428
                pending = instance.admin("GET", "/admin/approvals")["approvals"]
                identifier, = [view["approval_id"] for view in pending if view["status"] == "pending"]

                def measured(label, action, repetitions=3):
                    start = time.monotonic_ns()
                    result = measure(instance, native_log, file_log, label, action, repetitions=repetitions)
                    hooks = rows(native_log, instance.process.pid, start, time.monotonic_ns())
                    counts = Counter(kind for kind, site in hooks if site.startswith("approval:"))
                    result["approval_authorization"] = {key: counts[key] for key in ("read", "parse", "compile")}
                    report["measurements"].append(result)
                    if report["instrumented"]:
                        assert counts["approval_check"] > 0, "approval accounting did not run"
                        assert result["approval_authorization"] == {"read": 0, "parse": 0, "compile": 0}, result

                def read_paths():
                    for agent in ("alice", "bob"):
                        assert instance.agent_api(agent, f"/approvals/{identifier}")["status"] == "pending"
                    views = instance.agent_api("bob", "/approvals")["approvals"]
                    assert any(view["approval_id"] == identifier for view in views)
                    assert instance.admin("GET", f"/admin/approvals/{identifier}")["status"] == "pending"
                    assert instance.admin("GET", "/admin/approvals")["approvals"]
                    assert instance.admin("POST", f"/admin/approvals/{identifier}/explain", {})["status"] == "pending"

                def decide(decision):
                    result = instance.agent_api("bob", f"/approvals/{identifier}/resolve", method="POST", body={
                        "decision": decision, "delegation": "reads", "option": "run",
                    })
                    assert result["status"] == ("rejected" if decision == "reject" else "pending")

                measured("ordinary_approval_reads", read_paths)
                measured("defer", lambda: decide("defer"))
                measured("reject", lambda: decide("reject"), repetitions=1)
                assert origin.accepts == 0, "an approval read or decision retried the blocked request"
            finally:
                shutil.rmtree(bob)
    finally:
        output.write_text(json.dumps(report, indent=2) + "\n")
        print(f"Approval policy accounting result: {output}")
