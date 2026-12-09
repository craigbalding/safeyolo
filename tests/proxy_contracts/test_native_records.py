"""Shared custody through the real native CLI, MCP, Agent API and SQLite owner."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import pty
import sqlite3
import subprocess
import time
from contextlib import closing

from tests.proxy_contracts.harness import connection, request
from tests.proxy_contracts.test_native_coord_operator import ROOM, cli, coord_room_instance, wait_terminal_exit
from tests.proxy_contracts.test_native_policy_cli import restarted_proxy
from tests.proxy_contracts.test_native_work_context import BOB, expectations, mcp, owner_command


def record_bytes(*records):
    return (json.dumps({"schema": "safeyolo.record-set/v1",
                        "reference_schemas": {"research.observation/v1": []},
                        "records": list(records)}, ensure_ascii=False) + "\n").encode()


def observation(name, **extra):
    return {"id": name, "type": "research.observation/v1",
            "data": {"reported_author": "a source, not the authenticated submitter"}, **extra}


def retain(instance, data, operation, actor="alice"):
    return mcp(instance, actor, "retain_record_set",
               {"record_set_base64": base64.b64encode(data).decode(), "operation_id": operation})


def lose_retention_reply(instance, data, operation):
    """Close the real client without reading its possibly committed response."""
    token = (instance.root / "data/agent_token").read_text().strip()
    body = json.dumps({"action": "retain", "record_set_base64": base64.b64encode(data).decode(),
                       "operation_id": operation}).encode()
    path = f"/api/coord/rooms/{ROOM}/records"
    with closing(connection(instance.paths["alice"])) as client:
        client.request("POST", "http://_safeyolo.proxy.internal" + path, body=body,
                       headers={"Authorization": f"Bearer {token}"})
        # Observe custody on a second connection, then discard the unread reply.
        deadline = time.monotonic() + 5
        while True:
            status, _, raw = request(instance.paths["alice"], "http://_safeyolo.proxy.internal" + path,
                                    method="POST", body=json.dumps({"action": "read_operation",
                                                                    "operation_id": operation}).encode(),
                                    headers={"Authorization": f"Bearer {token}"})
            if status == 200:
                return json.loads(raw)
            assert status == 404 and time.monotonic() < deadline, (status, raw)
            time.sleep(0.02)


def ref(receipt, record_id):
    return {key: receipt[key] for key in ("owner", "set")} | {"id": record_id}


def test_record_receipt_recovery_claim_loss_and_replacement_publication(tmp_path):
    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        created = cli(instance, "work", "create", ROOM, "Assess research", "--json")
        assert created.returncode == 0, created.stderr
        work = json.loads(created.stdout)["work"]
        work = mcp(instance, "alice", "claim_work", {**expectations(work), "operation_id": "claim"})["work"]
        data = record_bytes(observation("observation"))
        first = lose_retention_reply(instance, data, "capture-1")
        original = first["receipt"]
        recovered = mcp(instance, "alice", "read_record_operation", {"operation_id": "capture-1"})
        assert recovered == first
        assert retain(instance, data, "capture-1") == first
        conflict = mcp(instance, "alice", "retain_record_set", {
            "record_set_base64": base64.b64encode(data + b"\n").decode(),
            "operation_id": "capture-1"}, error="conflicts")
        assert conflict["isError"]
        assert original["submitter"]["id"].startswith("ag-aaaa")
        assert original["collector"]["principal"] == original["submitter"]
        assert original["set"] == "sha256:" + hashlib.sha256(data).hexdigest()
        work = owner_command(instance, "reassign", work, "--agent-id", BOB["id"], "--operation-id", "replace")
        # Record custody does not depend on retaining the Work claim.
        second = retain(instance, data, "capture-after-claim-loss")["receipt"]
        assert second["set"] == original["set"] and second["receipt_id"] != original["receipt_id"]
        before = mcp(instance, "bob", "query_records", {"query": {"kind": "receipts", "unpublished": True}})
        assert len(before["items"]) == 2
        result = mcp(instance, "bob", "publish_work_output", {
            **expectations(work), "expected_target_generation": 0,
            "target_ref": f"coord-record-set://{original['owner']}/{original['set']}",
            "execution_outcome": "succeeded", "summary": "Exact acquired research is retained",
            "operation_id": "replacement-publication"})["work"]
        assert result["output"]["producer"]["id"].startswith("ag-bbbb")
        after = mcp(instance, "bob", "query_records", {"query": {"kind": "receipts", "unpublished": True}})
        assert after["items"] == []
        exact = mcp(instance, "bob", "read_record_set", {"owner": original["owner"], "set": original["set"]})
        assert base64.b64decode(exact["record_set_base64"]) == data
        receipt = mcp(instance, "bob", "read_record_receipt", {"receipt_id": original["receipt_id"]})["receipt"]
        assert receipt == original
        assert result["state"] == "claimed"  # publication did not complete execution
        # Loss of send authority permits receipt reads, never a new write or write replay.
        narrowed = cli(instance, "grant", ROOM, "alice", "receive", "--operation-id", "receive-only")
        assert narrowed.returncode == 0, narrowed.stderr
        assert mcp(instance, "alice", "read_record_operation", {"operation_id": "capture-1"}) == first
        mcp(instance, "alice", "retain_record_set", {
            "record_set_base64": base64.b64encode(data).decode(), "operation_id": "capture-1"}, error="send")
        revoked = cli(instance, "revoke", ROOM, "alice", "--operation-id", "revoke")
        assert revoked.returncode == 0, revoked.stderr
        status, _, _ = request(instance.paths["alice"],
                               f"http://_safeyolo.proxy.internal/api/coord/rooms/{ROOM}/records",
                               method="POST", body=json.dumps({"action": "read_receipt", "receipt_id": original["receipt_id"]}).encode(),
                               headers={"Authorization": f"Bearer {(instance.root / 'data/agent_token').read_text().strip()}"})
        assert status in (403, 404)


def test_record_query_snapshot_isolation_gaps_and_index_restore(tmp_path):
    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        first = retain(instance, record_bytes(observation("one"), observation("two")), "first")["receipt"]
        page = mcp(instance, "bob", "query_records", {"query": {"kind": "records", "limit": 1}})
        retain(instance, record_bytes(observation("later")), "later")
        next_page = mcp(instance, "bob", "query_records", {"query": {
            "kind": "records", "limit": 1, "after": page["next_after"]}})
        assert next_page["next_after"] is None
        assert {page["items"][0]["reference"]["id"], next_page["items"][0]["reference"]["id"]} == {"one", "two"}
        # A reference to a private owner is visible source data, but its custody is enforced.
        room = cli(instance, "room", "create", "private", "--json")
        assert room.returncode == 0, room.stderr
        granted = cli(instance, "grant", "private", "alice", "--operation-id", "private-grant")
        assert granted.returncode == 0, granted.stderr
        private_file = tmp_path / "private.json"
        private_file.write_bytes(record_bytes(observation("private-record")))
        retained = cli(instance, "records", "retain", "private", str(private_file), "--operation-id", "private", "--json")
        assert retained.returncode == 0, retained.stderr
        private = json.loads(retained.stdout)["receipt"]
        private_export = mcp(instance, "alice", "export_records", {
            "room_name": "private", "roots": [ref(private, "private-record")]})
        mcp(instance, "bob", "import_records", {
            "export": private_export, "operation_id": "cross-owner-import"}, error="accessible")
        source_data = record_bytes(observation("source", references=[
            {"relation": "depends_on", "target": ref(private, "private-record")},
            {"relation": "depends_on", "target": ref(first, "absent")},
        ]))
        source = retain(instance, source_data, "source")["receipt"]
        mcp(instance, "bob", "read_record", {"reference": ref(private, "private-record")}, error="accessible")
        graph = mcp(instance, "bob", "query_records", {"query": {"kind": "references", "reference": ref(source, "source")}})
        assert graph["items"] == [] and graph["resolution_complete"] is False
        exported = mcp(instance, "bob", "export_records", {"roots": [ref(source, "source")]})
        assert not exported["complete"]
        assert {gap["reason"] for gap in exported["gaps"]} == {"missing", "unavailable"}
        assert len(exported["sets"]) == 1
        # Index rebuild changes no bytes, receipts or Work acceptance.
        rebuilt = cli(instance, "records", "rebuild", ROOM, "--json")
        assert rebuilt.returncode == 0, rebuilt.stderr
        exact = mcp(instance, "bob", "read_record_set", {key: source[key] for key in ("owner", "set")})
        assert base64.b64decode(exact["record_set_base64"]) == source_data
        # Changed access cannot reuse a cursor from its previous authorized view.
        grant = cli(instance, "grant", "private", "bob", "--operation-id", "bob-private")
        assert grant.returncode == 0, grant.stderr
        mcp(instance, "bob", "query_records", {"query": {
            "kind": "records", "limit": 1, "after": page["next_after"]}}, error="access changed")
        imported = mcp(instance, "bob", "import_records", {
            "export": private_export, "operation_id": "cross-owner-import"})
        narrowed = cli(instance, "grant", "private", "bob", "receive", "--operation-id", "private-read-only")
        assert narrowed.returncode == 0, narrowed.stderr
        assert mcp(instance, "bob", "read_record_operation", {"operation_id": "cross-owner-import"}) == imported
        mcp(instance, "bob", "import_records", {
            "export": private_export, "operation_id": "cross-owner-import"}, error="send")


def test_context_uses_retained_reference_and_import_preserves_reported_origins(tmp_path):
    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        data = record_bytes({"id": "intent", "type": "safeyolo.work-context/v1", "data": {
            "outcome": "Compare the selected room and date", "criteria": [], "inputs": []}})
        retained = retain(instance, data, "context")["receipt"]
        created = cli(instance, "work", "create", ROOM, "Compare the venue", "--json")
        assert created.returncode == 0, created.stderr
        work = json.loads(created.stdout)["work"]
        selected = owner_command(instance, "select-context", work,
                                 "--expected-context-generation", "0", "--set-digest", retained["set"],
                                 "--owner", retained["owner"], "--record-id", "intent",
                                 "--reason", "Select the retained intent", "--operation-id", "select-retained")
        assert selected["context_generation"] == 1 and selected["state"] == "open"
        assert selected["selected_context"]["record"]["reference"] == ref(retained, "intent")
        exported = mcp(instance, "alice", "export_records", {"roots": [ref(retained, "intent")]})
        assert exported["complete"]
        imported = mcp(instance, "alice", "import_records", {"export": exported, "operation_id": "import"})
        assert imported["source_attribution"] == "reported"
        assert imported["receipts"][0]["reported_acquisitions"] == [retained]
        assert imported["receipts"][0]["collector"]["principal"] == retained["submitter"]
        assert mcp(instance, "alice", "import_records", {"export": exported, "operation_id": "import"}) == imported
        before = mcp(instance, "alice", "query_records", {"query": {"kind": "receipts"}})
        broken = {**exported, "sets": [*exported["sets"], {
            "owner": retained["owner"], "set": "sha256:" + "0" * 64,
            "record_set_base64": base64.b64encode(data).decode(), "receipts": []}]}
        mcp(instance, "alice", "import_records", {"export": broken, "operation_id": "invalid-import"}, error="digest")
        after = mcp(instance, "alice", "query_records", {"query": {"kind": "receipts"}})
        assert after["items"] == before["items"]
        mcp(instance, "alice", "read_record_operation", {"operation_id": "invalid-import"}, error="not found")
        with sqlite3.connect(instance.root / "data/coord/v0.db") as conn:
            assert conn.execute("SELECT COUNT(*) FROM coord_work").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM record_sets").fetchone()[0] == 1
        # Restart uses the same canonical bytes and original operation outcome.
        with restarted_proxy(instance):
            recovered = mcp(instance, "alice", "read_record_operation", {"operation_id": "context"})
            assert recovered["receipt"] == retained
            exact = mcp(instance, "alice", "read_record", {"reference": ref(retained, "intent")})
            assert exact["record"]["data"]["outcome"] == "Compare the selected room and date"


def test_native_record_terminal_and_direct_api_refusals(tmp_path):
    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        for arguments in (("records", "list"), ("records", "unknown-command", ROOM),
                          ("records", "list", ROOM, "--unknown-option", "true")):
            refused = cli(instance, *arguments)
            assert refused.returncode != 0, refused
            assert "use coord records --help" not in refused.stdout + refused.stderr
        source = tmp_path / "observations.json"
        source.write_bytes(record_bytes(observation("terminal")))
        master, slave = pty.openpty()
        try:
            command = [str(instance.root / "bin/safeyolo"), "--instance-dir", str(instance.root),
                       "coord", "records", "retain", ROOM, str(source), "--operation-id", "terminal"]
            process = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, env=instance.environment)
            os.close(slave)
            output = bytearray()
            assert wait_terminal_exit(process, master, output, timeout=15) == 0, output
            assert b"Retained record acquisition" in output and b"Original operation: terminal" in output
            assert b"Work publication and completion" in output
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
            os.close(master)
        token = (instance.root / "data/agent_token").read_text().strip()
        url = f"http://_safeyolo.proxy.internal/api/coord/rooms/{ROOM}/records"
        for body in (b'{"action":"retain","record_set_base64":"invalid","operation_id":"bad"}',
                     b'{"action":"retain","record_set_base64":"e30=","operation_id":""}',
                     b'{"action":"read_record","reference":{"owner":"private","set":"invalid","id":"x"}}'):
            status, _, _ = request(instance.paths["alice"], url, method="POST", body=body,
                                   headers={"Authorization": f"Bearer {token}"})
            assert status == 400
        status, _, _ = request(instance.paths["alice"], url, headers={"Authorization": f"Bearer {token}"})
        assert status == 405
