"""Delegated desktop authority and canonical recovery through native processes.

Controlled guest streams do not establish graphical or model-visible delivery.
"""

import copy
import fcntl
import json
import os
import socket
import sqlite3
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import urlsplit

import pytest
import tomlkit

from tests.proxy_contracts.desktop import ALICE, BOB, wait_for
from tests.proxy_contracts.desktop_transport import (
    closed_connection,
    guest_server,
    preview_guest,
    preview_viewer,
    raw_request,
    status,
    viewer_message,
)
from tests.proxy_contracts.owned_run import executable, owned_run, subordinate_bases
from tests.proxy_contracts.test_native_desktop import bind_run, settings, unlock

pytestmark = pytest.mark.skipif(os.uname().sysname != "Linux", reason="Controlled desktop backend uses Linux namespaces")


def delegate(instance, name, input):
    preview = instance.admin("POST", f"/admin/approval-delegations/{name}/preview", input)
    updated = {**input, "delegation": preview["after"], "authority": preview["authority"]}
    updated["delegation"]["acknowledgment"] = preview["revision"]
    instance.admin("POST", f"/admin/approval-delegations/{name}/apply", updated)
    return updated, preview["revision"]


def test_delegated_desktop_renewal_uses_effective_expiry_and_still_revokes(desktop):
    i, root = desktop, desktop.root
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        preview_port = reserved.getsockname()[1]
    uid_base, gid_base = subordinate_bases()
    settings(i, desktop={"size": "1280x800", "present_host_port": preview_port}, linux={
        "host_uid": os.getuid(), "host_gid": os.getgid(), "uid_base": uid_base, "gid_base": gid_base,
        "runsc": str(root / "libexec/runsc"), "runsc_origin": "bundled",
    })
    run = bind_run(root, "alice", ALICE)
    i.stack.enter_context(owned_run(root, name="bob", generation=uuid.uuid4().hex))
    bind_run(root, "bob", BOB)
    i.stack.enter_context(guest_server(root / "guest.sock", lambda stream: preview_guest(stream, "alice")))
    _, revision = delegate(i, "desktop", {"expected_revision": None, "delegation": {
        "reviewers": [{"name": "bob", "agent_id": BOB}], "beneficiaries": [{"name": "alice", "agent_id": ALICE}],
        "scopes": [{"type": "desktop_present", "run": run, "presentation": "local", "browser_urls": [None],
                    "any_browser_url": False, "max_ttl_seconds": 60}],
        "expires_at": None, "grant_seconds": None, "gateway_once": False, "acknowledgment": None,
    }})
    identifier = i.ask({"ttl_seconds": 6})["approval_id"]
    approved = i.action("POST", f"/approvals/{identifier}/resolve", {
        "decision": "approve", "delegation": "desktop", "option": "once",
    }, caller="bob")
    assert approved["result"]["status"] == "started"
    view = i.admin("GET", f"/admin/approvals/{identifier}")
    issued = view["result"]["issued_access"]
    original_expiry = datetime.fromisoformat(issued["expires_at"]).timestamp()
    preview = view["operator_preview"]
    cookie, _ = unlock(preview_port, preview["unlock_code"], host=f"alice.localhost:{preview_port}", origin=False)
    connected = i.stack.enter_context(preview_viewer(preview_port, "alice", cookie))
    items = i.admin("GET", "/admin/expiring-access")["items"]
    item = next(item for item in items if item["kind"] == "desktop_preview" and item["agent"] == "alice")
    renewed = i.admin("POST", "/admin/expiring-access", {
        "id": item["id"], "revision": item["revision"], "add_seconds": 6,
    })
    extension = renewed["extension"]
    assert extension["current"]["expires_at"] == extension["previous"]["expires_at"] + 6
    wait_for("original issued expiry was not reached", lambda: time.time() >= original_expiry, timeout=8)
    viewer_message(connected, "alice")
    current = i.admin("GET", f"/admin/approvals/{identifier}")
    assert current["grant_active"] is True
    assert current["result"]["issued_access"] == issued, "renewal replaced the stored authority"
    assert datetime.fromisoformat(current["effective_grant_expires_at"]).timestamp() > original_expiry
    i.admin("POST", "/admin/approval-delegations/desktop/revoke", {"expected_revision": revision})
    closed_connection(connected, timeout=2)
    assert i.admin("GET", f"/admin/approvals/{identifier}")["grant_active"] is False


@pytest.mark.parametrize("desktop", [{}, {"mode": "passive"}], ids=["result-page", "result-reference"], indirect=True)
def test_delegated_desktop_preserves_independent_sources_and_recovers_results(desktop):
    i, root = desktop, desktop.root
    reference_reader = i.config_path.suffix == ".json"
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        preview_port = reserved.getsockname()[1]
    uid_base, gid_base = subordinate_bases()
    settings(i, desktop={"size": "1280x800", "present_host_port": preview_port}, linux={
        "host_uid": os.getuid(), "host_gid": os.getgid(), "uid_base": uid_base, "gid_base": gid_base,
        "runsc": str(root / "libexec/runsc"), "runsc_origin": "bundled",
    })
    executable(root / "bin/xdg-open", '''#!/bin/sh
if [ -p "$SAFEYOLO_CONFIG_DIR/open-gate" ]; then read -r proceed < "$SAFEYOLO_CONFIG_DIR/open-gate"; fi
printf '%s\\n' "$1" >> "$SAFEYOLO_CONFIG_DIR/opened"
''')
    run = bind_run(root, "alice", ALICE)
    i.stack.enter_context(owned_run(root, name="bob", generation=uuid.uuid4().hex))
    bind_run(root, "bob", BOB)
    i.stack.enter_context(guest_server(root / "guest.sock", lambda stream: preview_guest(stream, "alice")))
    input = {"expected_revision": None, "delegation": {
        "reviewers": [{"name": "bob", "agent_id": BOB}], "beneficiaries": [{"name": "alice", "agent_id": ALICE}],
        "scopes": [{"type": "desktop_present", "run": run, "presentation": "local", "browser_urls": [None, "about:blank"],
                    "any_browser_url": False, "max_ttl_seconds": 60}],
        "expires_at": None, "grant_seconds": None, "gateway_once": False, "acknowledgment": None,
    }}
    for field, value in (("command", "arbitrary"), ("type", "*"), ("run", {**run, "run_id": "0" * 32}),
                         ("presentation", "tailnet"), ("max_ttl_seconds", 86401), ("reviewers", None)):
        bad = copy.deepcopy(input)
        if field == "reviewers":
            bad["delegation"][field] = bad["delegation"]["beneficiaries"]
        else:
            bad["delegation"]["scopes"][0][field] = value
        i.admin("POST", "/admin/approval-delegations/desktop/preview", bad, expected_status=409)
    _, revision = delegate(i, "desktop", input)

    def ask(ttl, url=None):
        return i.ask({"ttl_seconds": ttl, "browser_url": url})["approval_id"]

    def decide(identifier, decision="approve", source="desktop", *, expected_status=200):
        return i.action("POST", f"/approvals/{identifier}/resolve", {
            "decision": decision, "delegation": source, "option": "once",
        }, caller="bob", status=expected_status)

    def inspect(identifier):
        return i.admin("GET", f"/admin/approvals/{identifier}")

    def revoke(name, rev):
        return i.admin("POST", f"/admin/approval-delegations/{name}/revoke", {"expected_revision": rev})

    def viewer(identifier):
        view = inspect(identifier)
        preview = view["operator_preview"]
        port = urlsplit(preview["url"]).port
        cookie, _ = unlock(port, preview["unlock_code"], host=f"alice.localhost:{port}", origin=False)
        connection = i.stack.enter_context(preview_viewer(port, "alice", cookie))
        return view, connection, cookie

    identifier = ask(30, "about:blank")
    assert i.action("POST", "/desktop/present", {"ttl_seconds": 30, "browser_url": "about:blank"}, status=202)["approval_id"] == identifier
    i.action("POST", f"/approvals/{identifier}/resolve", {"decision": "approve", "delegation": "desktop", "option": "once"}, status=(403, 409))
    partial = copy.deepcopy(input)
    scope = partial["delegation"]["scopes"][0]
    scope.update(max_ttl_seconds=2, browser_urls=["about:blank"])
    partial["delegation"]["scopes"].append({**scope, "max_ttl_seconds": 60, "browser_urls": [None]})
    delegate(i, "partial", partial)
    decide(identifier, source="partial", expected_status=409)
    broad = copy.deepcopy(input)
    broad["delegation"]["scopes"][0].update(browser_urls=[], any_browser_url=True, max_ttl_seconds=86400)
    _, broad_revision = delegate(i, "broad", broad)
    revoke("broad", broad_revision)
    facts = i.action("GET", f"/approvals/{identifier}", caller="bob")
    assert facts["observed"]["worker_run"] == run and facts["choices"][0]["option"] == "once"
    source = i.policy.read_text()

    def save_policy(text):
        # A foreground proxy watches policy changes. Publish complete fixture
        # documents so a truncating test write cannot briefly erase identities.
        replacement = i.policy.with_suffix(".replacement")
        replacement.write_text(text)
        replacement.replace(i.policy)

    before = i.saved(identifier)
    narrow = copy.deepcopy(input)
    narrow["expected_revision"] = revision
    narrow["delegation"]["scopes"][0]["max_ttl_seconds"] = 2
    preview = i.admin("POST", "/admin/approval-delegations/desktop/preview", narrow)
    narrowed = preview["after"]
    narrowed["acknowledgment"] = preview["revision"]
    for change in ("revoke", "narrow"):
        document = tomlkit.parse(source)
        if change == "revoke":
            del document["approval_delegations"]["desktop"]
        else:
            document["approval_delegations"]["desktop"] = json.dumps(narrowed)
        save_policy(tomlkit.dumps(document))
        wait_for("reviewer change did not become active", lambda: i.show()["saved_matches_active"])
        for decision in ("reject", "approve", "defer"):
            decide(identifier, decision, expected_status=409)
            assert i.saved(identifier) == before
    save_policy(source)
    wait_for("restored delegation policy did not become active", lambda: i.show()["saved_matches_active"])
    audit, held = root / "audit.jsonl", root / "held-audit.jsonl"
    with (root / "audit.jsonl.lock").open() as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        audit.rename(held)
        audit.mkdir()
    try:
        unavailable = i.action("GET", f"/approvals/{identifier}", caller="bob", status=503)
        assert unavailable["error"] == "approval state unavailable" and inspect(identifier)["status"] == "pending"
        explanation = i.admin("POST", f"/admin/approvals/{identifier}/explain", {"option": "once"}, expected_status=503)
        assert explanation["error"] == "explanation audit unavailable; no permission was changed"
    finally:
        with (root / "audit.jsonl.lock").open() as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            audit.rmdir()
            held.rename(audit)
    recovered = i.action("GET", f"/approvals/{identifier}", caller="bob")
    assert recovered["status"] == "pending" and recovered["choices"][0]["option"] == "once"
    assert not (root / "opened").exists()
    decide(ask(30, "https://outside.invalid/"), expected_status=409)
    failed_id = ask(31)
    (root / "start-fails").touch()
    failed = decide(failed_id)
    failed_result = failed["result"]
    assert failed_result["status"] == "failed" and failed_result["preview_active"] is False
    assert isinstance(failed_result["expires_at"], str) and isinstance(failed_result["diagnostic"]["code"], str)
    failed_read = i.action("GET", f"/approvals/{failed_id}", caller="bob")
    assert failed_read["result"] == failed_result
    (root / "start-fails").unlink()
    decide(ask(29), "reject")
    assert not (root / "opened").exists()

    def recover_result(key):
        if reference_reader:
            pending = json.loads(i.saved(key))
            attention = pending["result_delivery"]["attention_id"]
            with sqlite3.connect(root / "data/coord/v0.db") as database:
                database.execute("INSERT INTO coord_attention_edges(recipient_agent_id,feed_sequence,attention_id,room_id,kind,object_id,revision_or_sequence,membership_granted_at,created_at) SELECT ?,coalesce(max(feed_sequence),0)+1,?,NULL,'approval_result',?,1,0,0 FROM coord_attention_edges WHERE recipient_agent_id=?", (ALICE, attention, key, ALICE))
            # Canonical recovery precedes the unavailable broker read. Inspect
            # the saved record, not the broker error, to prove that ordering.
            i.action("GET", f"/api/coord/attention/{attention}/object", status=503)
        wait_for("canonical result reader did not recover the receipt",
                 lambda: isinstance(json.loads(i.saved(key))["result_delivery"].get("expires_at"), int), timeout=5)
        return json.loads(i.saved(key))

    gate = root / "open-gate"
    os.mkfifo(gate, 0o600)
    with gate.open("r+b", buffering=0) as release, ThreadPoolExecutor(max_workers=1) as executor:
        accepted = executor.submit(decide, identifier)
        try:
            wait_for("canonical decision did not commit", lambda: json.loads(i.saved(identifier))["status"] == "approved")
            starting = recover_result(identifier)
        finally:
            release.write(b"continue\n")
            release.flush()
        accepted = accepted.result(timeout=15)
    gate.unlink()
    assert starting["status"] == "approved" and starting["result"]["status"] == "starting"
    assert starting["result"].get("diagnostic") is None
    accepted_result = accepted["result"]
    assert "unlock_code" not in json.dumps(accepted)
    assert accepted_result["status"] == "started" and accepted_result["preview_active"] is True
    assert isinstance(accepted_result["expires_at"], str)
    view, connected, cookie = viewer(identifier)
    assert view["result"]["status"] == "started" and view["result"]["issued_access"]["delegation_revision"] == revision
    share = next(item for item in i.admin("GET", "/admin/previews")["items"] if item["agent"] == "alice" and item["kind"] == "desktop_preview")
    assert share["max_add_seconds"] <= 60
    i.admin("POST", "/admin/previews", {"id": share["id"], "revision": share["revision"], "add_seconds": 61}, expected_status=409)
    opened = (root / "opened").read_bytes()
    reviewer = i.action("GET", f"/approvals/{identifier}", caller="bob")
    assert reviewer["result"] == accepted_result
    for response in (accepted, reviewer, failed, failed_read):
        for secret in ("operator_preview", "unlock_code", "issued_access", "execution_session_id", view["operator_preview"]["url"], view["operator_preview"]["unlock_code"]):
            assert secret not in json.dumps(response)
    for _ in range(3):
        assert decide(identifier)["result"] == accepted_result
    assert (root / "opened").read_bytes() == opened, "decision replayed opener"
    worker = json.dumps(i.action("GET", f"/operator-actions/{identifier}"))
    assert all(secret not in worker for secret in ("unlock_code", "sources", "operator_preview"))
    revoke("desktop", revision)
    closed_connection(connected, timeout=1)
    stale = raw_request(preview_port, "GET", "/_safeyolo_desktop/", host=f"alice.localhost:{preview_port}", headers=[("Cookie", cookie)])
    assert not stale or status(stale) in (403, 404)
    assert inspect(identifier)["result"]["status"] == "revoked"
    decide(identifier, expected_status=409)
    _, revision = delegate(i, "desktop", input)
    _, other_revision = delegate(i, "other", input)
    first = ask(26, "about:blank")
    decide(first)
    _, shared, _ = viewer(first)
    decide(ask(27), source="other")
    narrower = copy.deepcopy(input)
    narrower["expected_revision"] = revision
    narrower["delegation"]["scopes"][0]["max_ttl_seconds"] = 1
    _, narrow_revision = delegate(i, "desktop", narrower)
    assert inspect(first)["result"]["status"] == "revoked"
    viewer_message(shared, "alice")
    revoke("other", other_revision)
    closed_connection(shared, timeout=1)
    revoke("desktop", narrow_revision)
    i.admin("POST", f"/admin/agents/{ALICE}/desktop/present", {})
    _, revision = delegate(i, "desktop", input)
    next_id = ask(28)
    decide(next_id)
    _, independent, _ = viewer(next_id)
    revoke("desktop", revision)
    time.sleep(0.4)
    viewer_message(independent, "alice")
    assert inspect(next_id)["result"]["status"] == "revoked"
    delegate(i, "desktop", input)
    assert inspect(next_id)["result"]["status"] == "revoked", "identical delegation revived an old source"
    # The finite lifetime includes guest readiness. Allow the real command to
    # complete before testing expiry of an active source on slower hosts.
    short = ask(3)
    assert decide(short)["result"]["status"] == "started"
    wait_for("short preview source did not expire", lambda: inspect(short)["result"]["status"] == "expired", timeout=6)
    viewer_message(independent, "alice")
    assert inspect(short)["result"]["status"] == "expired"
    raced = ask(24)
    before = len((root / "opened").read_text().splitlines())
    with ThreadPoolExecutor(max_workers=1) as executor:
        reviewer = executor.submit(decide, raced)
        operator = i.decide(raced, "reject")
        reviewer = reviewer.result(timeout=15)
    assert reviewer["status"] == operator["status"], "one terminal decision must win"
    assert len((root / "opened").read_text().splitlines()) - before == int(operator["status"] == "approved")
    lost = ask(23)
    before = (root / "opened").read_bytes()
    with sqlite3.connect(root / "data/approvals.sqlite3") as database:
        database.execute(f"CREATE TRIGGER fail_desktop_save BEFORE UPDATE OF record ON approvals WHEN NEW.approval_id='{lost}' BEGIN SELECT RAISE(FAIL,'controlled canonical write failure'); END;")
    decide(lost, expected_status=(409, 503))
    assert (root / "opened").read_bytes() == before
    pending = json.loads(i.saved(lost))
    assert pending["status"] == "pending"
    receipt = json.loads(tomlkit.parse(i.policy.read_text())["approval_results"][lost])
    assert receipt["result"]["status"] == "starting"
    with sqlite3.connect(root / "data/approvals.sqlite3") as database:
        database.execute("DROP TRIGGER fail_desktop_save")
    scanned = recover_result(lost)
    assert scanned["status"] == "approved" and scanned["result"]["status"] == "outcome_unknown"
    assert scanned["result"]["diagnostic"]["code"] == "preview_execution_interrupted"
    assert scanned["result"]["issued_access"] == receipt["result"]["issued_access"]
    assert scanned["authority_digest"] == pending["authority_digest"]
    assert scanned["result_delivery"]["attention_id"] == pending["result_delivery"]["attention_id"]
    assert (root / "opened").read_bytes() == before
    decide(lost)
    recovered = inspect(lost)
    assert recovered["status"] == "approved" and recovered["result"]["status"] == "outcome_unknown"
    assert recovered["result"]["issued_access"]["beneficiary"] == run and recovered["result"]["preview_active"] is False
    assert recovered["result"]["diagnostic"]["code"] == "preview_execution_interrupted"
    for _ in range(3):
        decide(lost)
    assert (root / "opened").read_bytes() == before, "recovery replayed opener"
    fresh = ask(25)
    configuration = root / "config.toml"
    configuration.write_text(configuration.read_text().replace("1280x800", "1024x768"))
    decide(fresh, expected_status=409)
    viewer_message(independent, "alice")
