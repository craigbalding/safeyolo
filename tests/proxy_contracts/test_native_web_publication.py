"""Guest web HTTP, approval and lifetime contracts on matching executables."""

import json
import os
import socket
import time
from urllib.parse import urlsplit

import pytest

from tests.proxy_contracts.desktop import ALICE, connectable
from tests.proxy_contracts.desktop_transport import guest_server, raw_request, read_exact, read_head, status
from tests.proxy_contracts.test_native_coord_operator import terminal, wait_terminal_exit
from tests.proxy_contracts.test_native_desktop import unlock

pytestmark = pytest.mark.skipif(os.uname().sysname != "Linux", reason="Controlled desktop backend uses Linux namespaces")


def test_guest_web_publication_preserves_http_and_owns_only_its_run_port_and_lifetime(desktop):
    i, root = desktop, desktop.root
    i.environment["SAFEYOLO_TEST_GUEST_PORT"] = "3000"
    i.restart()
    paths = []

    def app(stream):
        head = read_head(stream)
        path = head.split()[1].decode()
        paths.append(path)
        assert path in ("/login", "/callback?done=1", "/events", "/socket", "/submit"), head
        method = "POST" if path == "/submit" else "GET"
        assert head.startswith(f"{method} {path} HTTP/1.1\r\n".encode())
        assert b"Host: 127.0.0.1:" in head
        assert b"safeyolo_preview_token_" not in head and b"forged.invalid" not in head
        assert b"x-forwarded-" not in head.lower()
        if path == "/login":
            stream.sendall(b"HTTP/1.1 303 See Other\r\nLocation: /callback?done=1\r\nSet-Cookie: app_session=known; Path=/; HttpOnly\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        elif path == "/callback?done=1":
            assert b"app_session=known" in head
            stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone")
        elif path == "/events":
            stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: first\n\n")
            time.sleep(2)
        elif path == "/socket":
            stream.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
            assert read_exact(stream, 8) == b"\x81\x82\x01\x02\x03\x04ik"
            stream.sendall(b"\x81\x02hi")
        else:
            assert read_exact(stream, 3) == b"one"
            # The form committed and lost its reply. The listening observer
            # stays alive to detect a second send during the original window.

    for port in (8080, 9090):
        refused = i.admin("POST", f"/admin/agents/{ALICE}/web", {"guest_port": port, "audience": "local"}, expected_status=400)
        assert "reserved" in json.dumps(refused)
    pending = i.action("POST", "/operator-actions", {
        "action_id": "web.publish", "parameters": {"guest_port": 3000, "audience": "local", "ttl_seconds": 3},
        "reason": "Show the app running in this guest",
    }, status=202)
    assert pending["action_id"] == "web.publish" and pending["status"] == "pending_approval"
    assert pending["result"] is None or pending["result"].get("url") is None
    identifier = pending["approval_id"]
    with terminal(i, ["approvals", "review", "--agent", "alice"]) as (process, master, until):
        primary = until(b"Choice [l]:").decode()
        for expected in ("Publish agent web port", "3000", "local", "3 seconds"):
            assert expected in primary, primary
        assert "Present agent desktop" not in primary and "Presentation: unavailable" not in primary
        os.write(master, b"d\n")
        preview = until(b"Details [b]:").decode()
        for expected in ("Details: Publish agent web port", f"Approval ID: {identifier}"):
            assert expected in preview, preview
        assert "Present agent desktop" not in preview and "Presentation: unavailable" not in preview
        os.write(master, b"b\n")
        until(b"Choice [l]:")
        os.write(master, b"q\n")
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
    i.action("POST", "/operator-actions", {"action_id": "web.publish", "parameters": {"guest_port": 3000, "audience": "local", "agent_id": "other"}}, status=400)
    assert i.decide(identifier)["result"]["status"] == "started"
    assert i.action("GET", f"/operator-actions/{identifier}")["result"].get("unlock_code") is None
    response = raw_request(i.port, "POST", f"/admin/agents/{ALICE}/web", body=b'{"guest_port":3000,"audience":"local"}')
    assert status(response) == 401
    published = json.loads(i.human_cli("agent", "publish", "alice", "--port", "3000", "--audience", "local", "--ttl", "4h", "--json"))
    assert published["guest_port"] == 3000 and published["ttl_seconds"] == 14400
    assert published["agent_id"] == ALICE and published["reused"] is True
    publication = next(item for item in i.admin("GET", "/admin/expiring-access")["items"] if item["kind"] == "web_publication" and item["guest_port"] == 3000)
    share = next(item for item in i.admin("GET", "/admin/previews")["items"] if item["id"] == publication["id"])
    assert isinstance(share["revision"], str)
    opened = i.admin("POST", "/admin/previews/open", {"id": share["id"]})
    assert opened["url"] == published["url"] and opened["unlock_code"] != published["unlock_code"]
    after = next(item for item in i.admin("GET", "/admin/previews")["items"] if item["id"] == share["id"])
    assert after["revision"] == share["revision"] and abs(after["expires_at"] - share["expires_at"]) <= 1
    extension = {"id": publication["id"], "revision": share["revision"], "add_seconds": 60}
    change = i.admin("POST", "/admin/previews", extension)["extension"]
    assert change["previous"]["id"] == change["current"]["id"]
    assert change["current"]["expires_at"] == change["previous"]["expires_at"] + 60
    i.admin("POST", "/admin/previews", extension, expected_status=409)
    port = urlsplit(published["url"]).port
    locked = raw_request(port, "GET", "/callback?done=1")
    assert b"return_to" in locked and b"app_session" not in locked
    cookie, unlocked = unlock(port, opened["unlock_code"], return_to="%2Flogin")
    assert b"Location: /login\r\n" in unlocked
    with guest_server(root / "guest.sock", app):
        login = raw_request(port, "GET", "/login", headers=[("Cookie", cookie), ("X-Forwarded-Host", "forged.invalid")])
        assert status(login) == 303 and b"Set-Cookie: app_session=known" in login
        assert raw_request(port, "GET", "/callback?done=1", headers=[("Cookie", cookie + "; app_session=known")]).endswith(b"done")
        with socket.create_connection(("127.0.0.1", port), timeout=1) as events:
            events.sendall(f"GET /events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\n\r\n".encode())
            start = time.monotonic()
            received = bytearray()
            while not received.endswith(b"data: first\n\n"):
                received.extend(read_exact(events, 1))
            assert time.monotonic() - start < 1
        with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
            stream.sendall((f"GET /socket HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nCookie: {cookie}\r\n"
                            "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").encode())
            assert status(read_head(stream)) == 101
            stream.sendall(b"\x81\x82\x01\x02\x03\x04ik")
            assert read_exact(stream, 4) == b"\x81\x02hi"
        assert status(raw_request(port, "POST", "/submit", headers=[("Cookie", cookie)], body=b"one")) == 502
        time.sleep(1.2)
        assert paths == ["/login", "/callback?done=1", "/events", "/socket", "/submit"], "publication replayed a submitted form"
    active = i.admin("GET", f"/admin/approvals/{identifier}")
    assert active["grant_active"] is True and isinstance(active["effective_grant_expires_at"], str)
    assert not (root / "desktop-start-command").exists() and not (root / "desktop-ready").exists()
    other = i.admin("POST", f"/admin/agents/{ALICE}/web", {"guest_port": 3001, "audience": "local", "ttl_seconds": 1})
    other_port = urlsplit(other["url"]).port
    stopped = i.admin("DELETE", f"/admin/agents/{ALICE}/web", {"guest_port": 3000, "audience": "local"})
    assert stopped["stopped"] is True and not connectable(port) and connectable(other_port)
    time.sleep(1.5)
    assert not connectable(other_port)
