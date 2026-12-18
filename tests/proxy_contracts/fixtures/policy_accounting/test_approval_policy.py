"""Approval reads and reviewer authorization use the activated policy."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import pytest

from tests.proxy_contracts.fixtures.policy_accounting.test_policy_accounting import (
    ISSUED_ACCESS_POLICY,
    configure_policy_observers,
    measure,
    rows,
)
from tests.proxy_contracts.harness import request
from tests.proxy_contracts.scenarios import origin_server
from tests.proxy_contracts.test_codex_approval_fallback import _routing_run
from tests.proxy_contracts.test_native_policy_cli import native_instance

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux policy accounting observers")
ALICE, BOB = "ag-" + "a" * 32, "ag-" + "b" * 32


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
