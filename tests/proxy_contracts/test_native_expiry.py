"""Expiry journeys use matching native processes and the existing PTY/MM drivers.

These controls exercise current host authority and actual terminal interaction.
They do not qualify package installation or a real guest's isolation.
"""

import copy
import json
import os
import time
import tomllib
from pathlib import Path

import pytest

from tests.proxy_contracts import test_native_desktop_approvals as desktop_fixture
from tests.proxy_contracts import test_native_mattermost as mattermost
from tests.proxy_contracts.harness import read_events
from tests.proxy_contracts.test_native_coord_operator import ROOM, terminal, wait_terminal_exit

pytestmark = pytest.mark.skipif(os.uname().sysname != "Linux", reason="Controlled mapped backend uses Linux namespaces")
desktop = desktop_fixture.desktop

exchange = mattermost.exchange


@pytest.fixture
def native_coord_instance(desktop):
    instance = desktop
    instance.environment["SAFEYOLO_NATS_TEST_INSTANCE"] = "expiry-" + instance.root.parent.name
    arguments = ["coord", "start"]
    if binary := os.environ.get("SAFEYOLO_COORD_NATS_BINARY"):
        arguments += ["--binary", binary]
    result = instance.cli(*arguments)
    assert result.returncode == 0, (result.stdout, result.stderr)
    instance.nats = json.loads(result.stdout)
    try:
        for arguments in (("room", "create", ROOM), ("grant", ROOM, "alice"), ("grant", ROOM, "bob")):
            result = instance.cli("coord", *arguments)
            assert result.returncode == 0, result.stderr
        yield instance
    finally:
        stopped = instance.cli("coord", "stop")
        assert stopped.returncode == 0, stopped.stderr


def test_mattermost_expiry_and_stale_duplicate_without_watch_or_command_centre(exchange):
    mattermost.test_expiry_warning_extends_the_reviewed_declaration_once(exchange)
    instance, _ = exchange
    settings = tomllib.loads((instance.root / "config.toml").read_text())
    audit = instance.root / Path(settings["audit_log_path"])
    assert audit.is_file()
    renewed = [event for event in read_events(audit) if event["event"] == "admin.expiring_access_extended"]
    assert len(renewed) == 1
    assert renewed[0]["details"]["mattermost_operator"] == mattermost.HUMAN


def test_mattermost_reports_audit_failure_without_repeating_renewal(exchange):
    instance, remote = exchange
    config = instance.root / "coord-mattermost.toml"
    config.write_text(config.read_text().replace(
        "[[rooms]]", f'expiry_warning_room="{ROOM}"\n'
        'expiry_warning_lead_seconds=90\nexpiry_warning_extend_seconds=120\n[[rooms]]', 1))
    instance.agent_api("alice", "/api/test-context/current", method="POST",
                       body={"context": "run=private-audit-context;agent=alice", "ttl": 60})
    before = instance.admin("GET", "/admin/expiring-access")["items"][0]

    def warning():
        with remote.lock:
            return next((copy.deepcopy(post) for post in remote.posts
                         if "safeyolo_expiry" in post["props"]), None)

    with mattermost.daemon(instance):
        post = mattermost.until(warning)
        context = post["props"]["attachments"][0]["actions"][0]["integration"]["context"]
        payload = {"user_id": mattermost.HUMAN, "channel_id": mattermost.CHANNEL,
                   "post_id": post["id"], "context": context}
        settings = tomllib.loads((instance.root / "config.toml").read_text())
        audit = instance.root / Path(settings["audit_log_path"])
        saved = audit.with_suffix(".before-failure")
        audit.rename(saved)
        audit.mkdir()  # Fail the real writer after startup, without changing renewal authority.
        try:
            status, response = mattermost.callback(instance, payload)
            assert status == 200, response
            after = instance.admin("GET", "/admin/expiring-access")["items"][0]
            assert after["id"] == before["id"] and after["revision"] == before["revision"] + 1
            assert abs(after["expires_at"] - before["expires_at"] - 120) <= 1
            assert "now expires at" in response["ephemeral_text"]
            assert "Renewed, but the audit write could not be confirmed." in response["ephemeral_text"]
            with remote.lock:
                updated = next(item for item in remote.posts if item["id"] == post["id"])
                assert updated["message"] == response["ephemeral_text"]
                assert updated["props"]["attachments"] == []
                assert "private-audit-context" not in json.dumps(updated)
            assert mattermost.callback(instance, payload)[0] == 200
            assert instance.admin("GET", "/admin/expiring-access")["items"][0] == after
        finally:
            audit.rmdir()
            saved.rename(audit)


def test_watch_expiry_review_cancel_stale_confirmation_and_current_result(desktop):
    instance = desktop
    instance.agent_api("alice", "/api/test-context/current", method="POST",
                       body={"context": "run=private-watch-context;agent=alice", "ttl": 60})
    original = instance.admin("GET", "/admin/expiring-access")["items"][0]
    with terminal(instance, ["watch", "--no-color"], columns=160) as (process, master, until):
        until(b"\x1b[?2004h")
        os.write(master, b"expiry\n")
        first = until(b"Extend which item?")
        assert b"left" in first and b"private-watch-context" not in first
        os.write(master, b"1\n")
        until(b"Extend by duration or until time")
        os.write(master, b"2m\n")
        until(b"[y/N]:")
        os.write(master, b"n\n")
        until(b"\x1b[?2004h")
        assert instance.admin("GET", "/admin/expiring-access")["items"][0]["revision"] == original["revision"]

        os.write(master, b"expiry\n")
        until(b"Extend which item?")
        os.write(master, b"1\n")
        until(b"Extend by duration or until time")
        os.write(master, b"2m\n")
        until(b"[y/N]:")
        concurrent = instance.admin("POST", "/admin/expiring-access", {
            "id": original["id"], "revision": original["revision"], "add_seconds": 30,
        })["extension"]["current"]
        os.write(master, b"y\n")
        until(b"Type expiry to check current state")
        assert instance.admin("GET", "/admin/expiring-access")["items"][0]["revision"] == concurrent["revision"]

        os.write(master, b"expiry\n")
        until(b"Extend which item?")
        os.write(master, b"1\n")
        until(b"Extend by duration or until time")
        os.write(master, b"2m\n")
        until(b"[y/N]:")
        os.write(master, b"y\n")
        until(b"Extended ")
        os.write(master, b"q\n")
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
    current = instance.admin("GET", "/admin/expiring-access")["items"][0]
    assert current["id"] == original["id"] and current["revision"] != concurrent["revision"]
    assert abs(current["expires_at"] - concurrent["expires_at"] - 120) <= 1
    settings = tomllib.loads((instance.root / "config.toml").read_text())
    audit = instance.root / Path(settings["audit_log_path"])
    assert audit.is_file()
    events = read_events(audit)
    renewed = [event for event in events if event["event"] == "admin.expiring_access_extended"]
    assert len(renewed) == 2
    for event in renewed:
        details = event["details"]
        assert details["operator"] == "operator"
        assert details["extension"]["previous"]["id"] == details["extension"]["current"]["id"]
        assert details["extension"]["current"]["expires_at"] > details["extension"]["previous"]["expires_at"]
    assert "private-watch-context" not in json.dumps(renewed)


@pytest.mark.parametrize(("duration", "seconds"), [("4h", 14400), ("3d", 259200), ("60", 60)])
def test_publish_cli_duration_reaches_the_host_expiry(desktop, duration, seconds):
    instance = desktop
    before = time.time()
    result = instance.human_cli("agent", "publish", "alice", "--port", "3000", "--audience", "local", "--ttl", duration, "--json")
    publication = json.loads(result)
    assert publication["agent"] == "alice"
    item = next(item for item in instance.admin("GET", "/admin/expiring-access")["items"]
                if item["kind"] == "web_publication")
    assert abs(item["expires_at"] - before - seconds) < 3
    assert item["guest_port"] == 3000 and item["audience"] == "local"
    assert "unlock_code" not in item and "cookie" not in item
