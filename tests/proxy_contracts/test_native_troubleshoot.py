"""Read retained state through the shipped host readers with Admin stopped.

The Python driver creates real approval, audit and flow records using the native
proxy. No Rust compilation or running guest is required for these reader cases.
Session handoff and sandbox lifetime remain separate controls.
"""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import subprocess

import pytest

from tests.proxy_contracts.harness import launch_proxy, request
from tests.proxy_contracts.scenarios import origin_server
from tests.proxy_contracts.test_native_policy_cli import NativeInstance, native_inputs

AGENT = "ag-11111111111111111111111111111111"
INSTANCE = "sy-11111111111111111111111111111111"
PRIVATE = "private-troubleshooting-fixture-never-disclose"
POLICY = f'''budget=12000
[hosts]
"*"={{egress="prompt"}}
[agents.alice]
agent_id="{AGENT}"
folder="/{PRIVATE}"
egress="prompt"
[agents.bob]
agent_id="ag-22222222222222222222222222222222"
egress="allow"
'''
pytestmark = pytest.mark.skipif(os.uname().sysname != "Linux", reason="Native Linux host reader controls")


def read(root, query, entry="safeyolo"):
    environment = dict(os.environ)
    for key in ("SAFEYOLO_CONFIG_DIR", "SAFEYOLO_NATIVE_CONFIG_PATH", "SAFEYOLO_HOME"):
        environment.pop(key, None)
    result = subprocess.run(
        [str(native_inputs()[0] / entry), "--internal-troubleshoot-read", str(root / "config.toml"), query],
        env=environment, capture_output=True, text=True, timeout=12,
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert PRIVATE not in result.stdout + result.stderr
    return json.loads(result.stdout)


@pytest.mark.parametrize("entry", ["safeyolo", "safeyolo-troubleshoot"])
def test_admin_down_readers_follow_real_approval_audit_and_flow(tmp_path, entry):
    root = tmp_path / "instance"
    (root / "data").mkdir(parents=True)
    (root / "data/instance_id").write_text(INSTANCE)
    token = root / "data/admin_token"
    token.write_text("synthetic-troubleshoot-owner-token")
    token.chmod(0o600)
    with socket.socket() as destination, origin_server() as origin:
        destination.bind(("127.0.0.1", 0))
        destination.listen()
        destination.setblocking(False)
        with launch_proxy("rust", root, POLICY, native_product=True, admin_port=0,
                          admin_api_token_file=str(token), flow_store_enabled=True) as proxy:
            assert read(root, "read approvals", entry)["data"] == []
            assert read(root, "read policy/support", entry)["data"] == []
            # Prepare a saved grant with the existing owner before stopping Admin.
            instance = NativeInstance(root, proxy.process, proxy.paths, os.environ)
            authored = {"expected_revision": None, "grant": {
                "instance_id": INSTANCE, "support": {"name": "alice", "agent_id": AGENT},
                "targets": [{"name": "bob", "agent_id": "ag-22222222222222222222222222222222"}],
                "guest_admin": False, "guest_logs": [], "lifecycle": [], "notifications": [],
                "signal_rooms": [], "expires_at": None, "acknowledgment": None,
            }}
            preview = instance.admin("POST", "/admin/support-grants/reader-scope/preview", authored)
            authored.update(grant=preview["after"], authority=preview["authority"])
            authored["grant"]["acknowledgment"] = preview["revision"]
            instance.admin("POST", "/admin/support-grants/reader-scope/apply", authored)
            status, headers, body = request(
                proxy.paths["alice"], f"http://127.0.0.1:{destination.getsockname()[1]}/{PRIVATE}",
            )
            assert status == 428, (status, body)
            request_id = next(value for name, value in headers.items()
                              if name.lower() == "x-safeyolo-request-id")
            approval = read(root, "read approvals", entry)["data"][0]
            captured, flow_headers, _ = request(
                proxy.paths["bob"], f"http://127.0.0.1:{origin.server_address[1]}/{PRIVATE}",
                headers={"X-SafeYolo-Test-Context": "run=host-state-reader;agent=bob;test=retained-metadata"},
            )
            assert captured == 200
            captured_id = next(value for name, value in flow_headers.items()
                               if name.lower() == "x-safeyolo-request-id")
            port = json.loads(proxy.readiness_file.read_text())["admin_port"]
        # This is an offline read, not a query to a working Admin endpoint.
        with pytest.raises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", port), timeout=0.2)
        with pytest.raises(BlockingIOError):
            destination.accept()
    assert read(root, "read proxy/process", entry)["verified"] is False
    listing = read(root, "read agents", entry)
    assert listing["evidence"] == "saved"
    agent_ref = next(row["reference"] for row in listing["data"] if row["agent_id"] == AGENT)
    agent = read(root, f"read {agent_ref}", entry)
    assert agent["evidence"] == "host-observed"
    assert agent["data"]["agent_id"] == AGENT
    support = read(root, "read policy/support", entry)
    assert support["evidence"] == "saved"
    assert support["data"][0]["grant_id"] == "reader-scope"
    assert support["data"][0]["acknowledged_and_unexpired"] is True
    # Keep private record columns populated so absence in the reply is material.
    with sqlite3.connect(root / "data/approvals.sqlite3") as database:
        database.execute("UPDATE approvals SET record=json_set(record,'$.untrusted_reason_text',?)", (PRIVATE,))
    recorded = read(root, f"read {approval['reference']}", entry)
    assert recorded["evidence"] == "recorded"
    assert recorded["data"][0]["recorded_status"] == "pending"
    assert recorded["data"][0]["sensitive_references"]
    assert recorded["data"][0]["request_id"] == request_id
    # A recorded pending row reports no verified policy-application effect.
    assert "effective" not in recorded["data"][0]
    activity_ref = next(ref for ref in recorded["data"][0]["references"] if ref.startswith("activity/"))
    activity = read(root, f"read {activity_ref}", entry)
    events = activity["data"]["records"]
    assert activity["evidence"] == "retained" and events
    assert any(row["request_id"] == request_id and row["decision"] == "require_approval" for row in events)
    flow_ref = next(ref for ref in events[0]["references"] if ref.startswith("flows/"))
    flows = read(root, f"read {flow_ref}", entry)
    # NetworkGuard refused before capture. A successful empty read is material.
    assert flows["evidence"] == "retained" and flows["data"] == []
    with sqlite3.connect(root / "flows.sqlite3") as database:
        assert PRIVATE in database.execute("SELECT full_url FROM flows WHERE request_id=?", (captured_id,)).fetchone()[0]
        database.execute("UPDATE flows SET request_body_stored=1,request_body_blob=? WHERE request_id=?",
                         (PRIVATE.encode(), captured_id))
    captured_events = read(root, f"read activity/{captured_id}", entry)["data"]["records"]
    flow_ref = next(ref for ref in captured_events[0]["references"] if ref.startswith("flows/"))
    flows = read(root, f"read {flow_ref}", entry)
    assert flows["data"][0]["request_id"] == captured_id
    assert flows["data"][0]["status_code"] == 200
    private_ref = flows["data"][0]["sensitive_references"][0]
    assert "error" in read(root, f"read {private_ref}", entry)
    # Launch state is interpreted by its existing owner, including stale identity.
    directory = root / "agents/alice"
    directory.mkdir(parents=True, exist_ok=True)
    launch = "launch-11111111111111111111111111111111"
    path = directory / "current-launch.json"
    path.write_text(json.dumps({"agent_id": AGENT, "name": "alice", "launch_id": launch,
                               "state": "failed", "exit_code": 17, "private": PRIVATE}))
    saved = read(root, f"read {agent_ref}", entry)["data"]["recorded_launch"]
    assert saved == {"status": "recorded", "launch_id": launch, "state": "failed", "exit_code": 17}
    path.write_text(json.dumps({"agent_id": "ag-replacement", "name": "alice", "launch_id": launch}))
    assert read(root, f"read {agent_ref}", entry)["data"]["recorded_launch"]["status"] == "stale"


def test_retained_reads_distinguish_empty_missing_corrupt_and_stale(tmp_path):
    root = tmp_path / "instance"
    root.mkdir()
    (root / "policy.toml").write_text(POLICY)
    (root / "config.toml").write_text("policy_file='policy.toml'\ndata_dir='data'\n"
                                    "audit_log_path='audit.jsonl'\nflow_store_db_path='flows.sqlite3'\n")
    for reference in ("approvals", "activity", "flows"):
        assert read(root, f"read {reference}")["status"] == "unavailable"
    assert not (root / "data/approvals.sqlite3").exists()
    assert not (root / "flows.sqlite3").exists()
    # Empty retained audit is a successful read; invalid rows are incomplete.
    audit = root / "audit.jsonl"
    audit.touch()
    empty = read(root, "read activity")
    assert empty["data"]["coverage"] == "retained" and empty["data"]["records"] == []
    audit.write_text(PRIVATE + "\n")
    assert read(root, "read activity")["data"]["coverage"] == "incomplete"
    event = {"schema_version": 2, "kind": "security", "event": "security.troubleshoot_fixture",
             "severity": "low", "ts": "2026-12-01T00:00:00Z", "summary": PRIVATE,
             "details": {"private": PRIVATE}, "decision": "deny"}
    (root / "data").mkdir()
    (root / "data/instance_id").write_text(INSTANCE)
    request_id = "req-33333333333333333333333333333333"
    event.update(request_id=request_id)
    event["details"].update(instance_id=INSTANCE, runtime_id="a" * 32)
    foreign = json.loads(json.dumps(event))
    foreign["details"]["instance_id"] = "sy-22222222222222222222222222222222"
    restarted = json.loads(json.dumps(event))
    restarted["details"]["runtime_id"] = "b" * 32
    audit.write_text("\n".join(json.dumps(row) for row in (event, foreign, restarted)) + "\n")
    records = read(root, f"read activity/{request_id}")["data"]["records"]
    assert len(records) == 2 and records[0]["runtime_id"] != records[1]["runtime_id"]
    assert all(row["verified_instance_scope"] for row in records)
    audit.write_text((json.dumps(event) + "\n") * 101)
    page = read(root, "read activity")
    assert len(page["data"]["records"]) == 100
    continuation = page["next_reference"]
    assert len(read(root, f"read {continuation}")["data"]["records"]) == 1
    audit.write_text("")
    assert read(root, f"read {continuation}")["data"]["coverage"] == "stale"
    audit.unlink()
    os.mkfifo(audit)
    assert read(root, "read activity")["status"] == "unavailable"
    assert read(root, "read agents")["evidence"] == "saved"
    assert "error" in read(root, "read sensitive/flows/req-fixture/request-body")
