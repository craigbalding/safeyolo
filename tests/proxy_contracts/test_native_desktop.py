"""Desktop Admin, guest transport and readiness contracts on matching binaries.

Controlled namespace commands do not prove an installed graphical desktop.
The opt-in real-browser case retains its separate tools and venue limits.
"""

from __future__ import annotations

import copy
import json
import os
import socket
import subprocess
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import tomlkit

from tests.proxy_contracts.desktop import (
    ALICE,
    connectable,
    host_request,
)
from tests.proxy_contracts.desktop_transport import (
    closed_connection,
    guest_server,
    preview_guest,
    preview_viewer,
    raw_request,
    read_exact,
    read_head,
    status,
    viewer_message,
)
from tests.proxy_contracts.harness import read_events
from tests.proxy_contracts.owned_run import executable, owned_run

pytestmark = pytest.mark.skipif(os.uname().sysname != "Linux", reason="Controlled desktop backend uses Linux namespaces")


def settings(instance, **values):
    path = instance.root / "config.toml"
    document = tomlkit.parse(path.read_text())
    document.update(values)
    path.write_text(tomlkit.dumps(document))


def present(instance, name=ALICE, *, expected_status=200):
    return instance.admin("POST", f"/admin/agents/{name}/desktop/present", {}, expected_status=expected_status)


def unlock(port, code, *, host=None, return_to=None, origin=True):
    body = f"code={code}" + (f"&return_to={return_to}" if return_to is not None else "")
    headers = [("Content-Type", "application/x-www-form-urlencoded")]
    if origin:
        headers.append(("Origin", f"http://{host or f'127.0.0.1:{port}'}"))
    response = raw_request(port, "POST", "/_safeyolo_preview/unlock", host=host,
                           headers=headers, body=body.encode())
    assert status(response) == 303, response
    cookie = next(line.removeprefix("Set-Cookie: ") for line in response.decode().split("\r\n")
                  if line.startswith("Set-Cookie: "))
    assert cookie.endswith("Path=/; HttpOnly; SameSite=Strict") and "Domain=" not in cookie
    return cookie.split(";", 1)[0], response


def bind_run(root, name, agent_id):
    directory = root / "agents" / name
    runtime = json.loads((directory / "runtime.json").read_text())
    runtime.update(name=name, agent_id=agent_id, state="running")
    (directory / "runtime.json").write_text(json.dumps(runtime))
    (directory / "config-share/host-launch-context.json").write_text(json.dumps({
        "agent_id": agent_id, "generation": runtime["run_id"],
    }))
    return {"agent": name, "agent_id": agent_id, "run_id": runtime["run_id"]}


def assert_staged_desktop_size(root, expected):
    share = root / "agents/alice/config-share"
    assert (share / "desktop-size").read_text() == expected + "\n"
    # Execute the staged Bash consumer at its capability check. Explicit size
    # arguments retain precedence without starting graphical processes.
    launcher = root / "consume-guest-desktop"
    launcher.write_text((share / "guest-desktop").read_text().replace("/safeyolo/", str(share) + "/").replace(
        'action="${1:-start}"',
        '_check_capability() { printf \'%s\\n\' "${width}x${height}x${depth}"; exit 0; }\naction="${1:-start}"',
    ))
    for args, geometry in ((["start"], expected), (["start", "800x600"], "800x600"), (["start", "invalid"], None)):
        result = subprocess.run(["/bin/bash", str(launcher), *args], env={"PATH": str(root / "bin"), "HOME": str(root)},
                                capture_output=True, text=True, timeout=5)
        if geometry is None:
            assert result.returncode == 2 and "usage: guest-desktop start" in result.stderr
        else:
            assert result.returncode == 0, result.stderr
            assert result.stdout == geometry + "x24\n"


@pytest.mark.parametrize("fault,code,command_state", [
    ("nonzero", "desktop_not_ready", "completed"),
    ("timeout", "desktop_readiness_timeout", "timed_out"),
    ("spawn", "desktop_readiness_command_failed", "command_error"),
    ("signal", "desktop_readiness_command_failed", "transport_cancelled"),
])
def test_desktop_readiness_failures_are_distinct_private_and_cleaned_up(desktop, fault, code, command_state):
    i, root = desktop, desktop.root
    (root / "desktop-ready").touch()
    script = root / "libexec/fixture-runsc.sh"
    script.write_text(script.read_text().replace(
        '*"guest-desktop status"*) [ -e "$SAFEYOLO_CONFIG_DIR/desktop-ready" ];;',
        '''*"guest-desktop status"*)
        if [ ! -e "$SAFEYOLO_CONFIG_DIR/readiness-checked" ]; then
          : > "$SAFEYOLO_CONFIG_DIR/readiness-checked"
          if [ "''' + fault + '''" = spawn ]; then /bin/chmod -x "$SAFEYOLO_CONFIG_DIR/libexec/runsc"; fi
          exit 0
        fi
        printf 'private-readiness-output'
        printf 'private-readiness-error' >&2
        case "''' + fault + r'''" in
          nonzero)
            /usr/bin/head -c 131072 /dev/zero | /usr/bin/tr '\000' x
            /usr/bin/head -c 131072 /dev/zero | /usr/bin/tr '\000' y >&2
            exit 23;;
          timeout) exec /bin/sleep 30;;
          signal) kill -TERM $$;;
          *) exit 2;;
        esac
        ;;''',
    ))
    identifier = i.ask({"ttl_seconds": 60})["approval_id"]
    assert i.action("GET", f"/approvals/{identifier}")["result"] is None
    start = time.monotonic()
    approved = i.decide(identifier)
    assert approved["status"] == "approved" and approved["result"]["status"] == "failed"
    diagnostic = approved["result"]["diagnostic"]
    assert diagnostic["code"] == code
    details = diagnostic["operator_details"]
    assert details["phase"] == "desktop_readiness" and details["state"] == command_state
    if fault == "nonzero":
        assert details["exit_code"] == 23
        for stream in ("stdout", "stderr"):
            assert len(details[stream]) == 4096 and details[stream + "_truncated"] is True
    elif fault == "timeout":
        assert 8 <= time.monotonic() - start < 12
        assert details["stdout"] == "private-readiness-output" and details["stderr"] == "private-readiness-error"
        assert details["exit_code"] is None
    elif fault == "spawn":
        assert isinstance(details["error_kind"], str) and isinstance(details["error"], str)
    else:
        assert details["transport_signal"] == 15 and details["exit_code"] is None
    retained = i.admin("GET", f"/admin/approvals/{identifier}")
    assert retained["result"]["diagnostic"] == diagnostic
    assert retained["grant_active"] is False and retained["result"]["preview_active"] is False
    for path in (f"/operator-actions/{identifier}", f"/approvals/{identifier}"):
        response = i.action("GET", path)
        assert "operator_details" not in json.dumps(response) and "private-readiness" not in json.dumps(response)
        assert response["result"]["diagnostic"]["code"] == code
    explanation = i.action("GET", f"/explain?request_id={approved['request_id']}")
    assert "operator_details" not in json.dumps(explanation) and "private-readiness" not in json.dumps(explanation)
    assert explanation["status"] == "complete"
    requested = next(row for row in explanation["events"] if row["event"] == "agent.operator_action_requested")
    assert requested["details"].get("result") is None
    event = next(row for row in explanation["events"] if row["event"] == "admin.operator_action_result")
    assert event["request_id"] == approved["request_id"]
    assert event["details"]["approval_id"] == identifier and event["details"]["authority_digest"] == approved["authority_digest"]
    assert event["details"]["result"]["status"] == "failed"
    assert event["details"]["result"]["diagnostic"]["code"] == code
    assert event["details"]["result"]["issued_access"] == approved["result"]["issued_access"]
    assert all(not (root / name).exists() for name in ("opened", "desktop-start-command", "desktop-stopped"))
    assert (root / "desktop-ready").exists()


@pytest.mark.parametrize("desktop", [{"mode": "passive", "desktop": {}}], indirect=True)
def test_native_admin_desktop_starts_reuses_unlocks_and_closes(desktop):
    i, root = desktop, desktop.root
    i.environment["SAFEYOLO_PREVIEW_SCREEN_SIZE"] = "1920x1080"
    i.restart()
    (root / "config.toml").unlink()
    # Withhold the owned run binding so this request cannot mint authority.
    context_path = root / "agents/alice/config-share/host-launch-context.json"
    context = context_path.read_bytes()
    context_path.unlink()
    try:
        i.action("POST", "/desktop/present", {}, status=403)
        assert i.admin("GET", "/admin/approvals")["approvals"] == []
    finally:
        context_path.write_bytes(context)
    (root / "agents/alice/current-launch.json").write_text(json.dumps({"agent_id": ALICE, "name": "alice", "state": "exited"}))
    first = present(i, "alice")
    assert first["agent_id"] == ALICE and first["reused"] is False
    assert i.admin("GET", "/admin/approvals")["approvals"] == []
    assert (root / "desktop-ready").exists()
    assert_staged_desktop_size(root, "1760x900")
    original_start = (root / "desktop-start-command").read_bytes()
    assert original_start.endswith(b"guest-desktop start 1760x900\n")
    assert not (root / "config.toml").exists()
    port = urlsplit(first["url"]).port
    assert b"Unlock Preview" in raw_request(port, "GET", "/vnc.html")
    with socket.create_connection(("127.0.0.1", port), timeout=5) as oversized:
        oversized.sendall((f"POST /_safeyolo_preview/unlock HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                           f"Origin: http://127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                           "Content-Length: 1048577\r\nConnection: close\r\n\r\n").encode())
        assert status(read_head(oversized)) == 413
    cookie, _ = unlock(port, first["unlock_code"])
    auth = [("Cookie", cookie)]
    assert b"Session and diagnostics" in raw_request(port, "GET", "/_safeyolo_desktop/", headers=auth)
    assert host_request(port, "GET", "/_safeyolo_desktop/diagnostics")[0] == 401
    assert status(raw_request(port, "GET", "/_safeyolo_desktop/diagnostics", headers=auth + [("Origin", "https://other.test")])) == 403
    assert status(raw_request(port, "GET", "/websockify", headers=auth + [
        ("Origin", "http://127.0.0.1:9"), ("Upgrade", "websocket"), ("Connection", "Upgrade"),
    ])) == 403

    def diagnosis():
        code, _, body = host_request(port, "GET", "/_safeyolo_desktop/diagnostics", headers=dict(auth))
        assert code == 200
        return json.loads(body)

    observed = diagnosis()
    assert observed["recorded_agent_state"] == "exited"
    assert observed["runtime"]["state"] == "running" and observed["runtime"]["disagreement"] is False
    runtime_path = root / "agents/alice/runtime.json"
    runtime = json.loads(runtime_path.read_text())
    wrong_generation, wrong_birth, unrelated = (copy.deepcopy(runtime) for _ in range(3))
    wrong_generation["run_id"] = "9" * 32
    wrong_birth.update(holder_token="different-birth", backend_token="different-birth")
    ticks = Path(f"/proc/{os.getpid()}/stat").read_text().rsplit(")", 1)[1].split()[19]
    token = f"linux:{Path('/proc/sys/kernel/random/boot_id').read_text().strip()}:{os.getpid()}:{ticks}"
    unrelated.update(holder_pid=os.getpid(), backend_pid=os.getpid(), holder_token=token, backend_token=token)
    refused = (None, wrong_generation, wrong_birth, unrelated)

    def save(value):
        if value is None:
            runtime_path.unlink()
        else:
            runtime_path.write_text(json.dumps(value))

    for value in refused:
        save(value)
        present(i, "alice")
        assert status(raw_request(port, "GET", "/_safeyolo_desktop/", headers=auth)) == 200
        save(runtime)
    save(None)
    time.sleep(3.1)
    observed = diagnosis()
    assert observed["saved_run"] == "missing_or_unreadable" and observed["runtime"]["disagreement"] is False
    save(runtime)
    (root / "state-id").write_text("safeyolo-" + "9" * 32)
    time.sleep(3.1)
    assert diagnosis()["runtime"]["state"] == "unknown"
    (root / "state-id").unlink()
    (root / "state-status").write_text("stopped")
    (root / "agents/alice/current-launch.json").write_text(json.dumps({"agent_id": ALICE, "name": "alice", "state": "running"}))
    time.sleep(3.1)
    observed = diagnosis()
    assert observed["runtime"]["state"] == "stopped" and observed["recorded_agent_state"] == "running"
    assert observed["runtime"]["disagreement"] is False
    (root / "state-status").unlink()
    for value in refused:
        save(value)
        assert status(raw_request(port, "GET", "/vnc.html", headers=auth)) == 502
        save(runtime)
    received = []

    def origin(stream):
        head = read_head(stream)
        received.append(head)
        assert head.startswith(b"GET /vnc.html HTTP/1.1\r\n") and b"X-SafeYolo-Preview: 1" in head
        assert b"safeyolo_preview_token_" not in head
        stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nalive")

    with guest_server(root / "guest.sock", origin):
        for extra in ([], [("X-Byte", "\xff")]):
            response = raw_request(port, "GET", "/vnc.html", headers=auth + extra)
            assert status(response) == 200 and response.endswith(b"alive")
        assert len(received) == 2 and b"X-Byte: \xff\r\n" in received[1]
        assert status(raw_request(port, "GET", "/vnc.html", headers=auth + [("Content-Length", "0")])) == 502
        assert len(received) == 2, "ambiguous request reached guest"
    second = present(i, "alice")
    assert second["reused"] is True and second["url"] == first["url"] and second["unlock_code"] != first["unlock_code"]
    bob = present(i, "bob")
    assert host_request(urlsplit(bob["url"]).port, "GET", "/_safeyolo_desktop/diagnostics", headers=dict(auth))[0] == 401
    context = root / "agents/alice/config-share/host-launch-context.json"
    saved = context.read_bytes()
    context.write_text(json.dumps({"generation": "9" * 32}))
    assert status(raw_request(port, "GET", "/_safeyolo_desktop/diagnostics", headers=auth)) == 410
    context.write_bytes(saved)
    policy = i.policy.read_text()
    i.policy.write_text("[controls.network]\naction='invalid'\n")
    assert status(raw_request(port, "GET", "/_safeyolo_desktop/diagnostics", headers=auth)) == 200
    assert i.admin("PUT", "/admin/policy/baseline", {"source": ""})["status"] == "active"
    assert status(raw_request(port, "GET", "/_safeyolo_desktop/diagnostics", headers=auth)) == 410
    i.admin("PUT", "/admin/policy/baseline", {"source": policy})
    i.process.terminate()
    assert i.process.wait(timeout=10) == 0
    assert not connectable(port)
    audit = (root / "audit.jsonl").read_text()
    for event in ("agent.preview_open", "agent.preview_unlock", "traffic.preview_request", "traffic.preview_response", "agent.preview_close"):
        assert event in audit
    assert original_start == (root / "desktop-start-command").read_bytes()


@pytest.mark.parametrize("desktop", [{"mode": "passive", "desktop": {}}], indirect=True)
def test_named_desktop_previews_keep_agent_run_and_connection_ownership(desktop):
    i, root = desktop, desktop.root
    i.stack.enter_context(owned_run(root, name="bob", generation=uuid.uuid4().hex))
    (root / "desktop-targets").mkdir()
    for name in ("alice", "bob"):
        run = json.loads((root / f"agents/{name}/config-share/host-launch-context.json").read_text())
        (root / "desktop-targets" / ("safeyolo-" + run["generation"])).write_text(name)
        i.stack.enter_context(guest_server(root / f"guest-{name}.sock", lambda stream, name=name: preview_guest(stream, name)))
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    settings(i, desktop={"present_host_port": port})
    assert not connectable(port), "proxy startup opened a preview route"
    cookies, codes = [], []
    for name in ("alice", "bob"):
        shown = present(i, name)
        assert shown["url"] == f"http://{name}.localhost:{port}/_safeyolo_desktop/"
        host = f"{name}.localhost:{port}"
        assert b"Unlock Preview" in raw_request(port, "GET", "/_safeyolo_desktop/", host=host)
        if name == "bob":
            assert status(raw_request(port, "POST", "/_safeyolo_preview/unlock", host=host,
                                      body=f"code={codes[0]}".encode())) == 403
        cookie, _ = unlock(port, shown["unlock_code"], host=host)
        cookies.append(cookie)
        codes.append(shown["unlock_code"])
    assert cookies[0] != cookies[1]
    host = f"alice.localhost:{port}"
    for unknown in ("127.0.0.1", "localhost", "carol.localhost", "unknown.localhost", "alice.localhost.evil",
                    "alice.bob.localhost", "alice%2elocalhost", "user@alice.localhost", "alice.localhost:bad", "alice.localhost:"):
        assert status(raw_request(port, "GET", "/_safeyolo_desktop/", host=unknown, headers=[("Cookie", cookies[0])])) == 404
    assert status(raw_request(port, "GET", "/_safeyolo_desktop/", host=host, headers=[("Host", f"bob.localhost:{port}")])) == 404
    for index, name in enumerate(("alice", "bob")):
        own = [("Cookie", cookies[index])]
        target = f"{name}.localhost:{port}"
        asset = raw_request(port, "GET", "/_safeyolo_desktop/assets/0123456789abcdef0123456789abcdef/core/rfb.js", host=target, headers=own)
        assert status(asset) == 200 and asset.endswith(name.encode())
        assert status(raw_request(port, "GET", "/_safeyolo_desktop/diagnostics", host=target, headers=[("Cookie", cookies[1 - index])])) == 401
        for origin in (f"http://{('bob', 'alice')[index]}.localhost:{port}", "https://other.test"):
            assert status(raw_request(port, "GET", "/websockify", host=target, headers=own + [
                ("Origin", origin), ("Upgrade", "websocket"), ("Connection", "Upgrade"),
                ("X-Forwarded-Host", "other.test"), ("X-Forwarded-Proto", "https"),
            ])) == 403
    assert raw_request(port, "GET", "/agents/bob/vnc.html", host=host, headers=[("Cookie", cookies[0])]).endswith(b"alice")
    alice = i.stack.enter_context(preview_viewer(port, "alice", cookies[0]))
    bob = i.stack.enter_context(preview_viewer(port, "bob", cookies[1]))
    streaming = i.stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=7))
    streaming.sendall(f"GET /stream HTTP/1.1\r\nHost: {host}\r\nCookie: {cookies[0]}\r\n\r\n".encode())
    assert status(read_head(streaming)) == 200 and read_exact(streaming, 5) == b"hello"
    (root / "alice-stopped").touch()
    runtime_path = root / "agents/alice/runtime.json"
    saved = runtime_path.read_bytes()
    runtime = json.loads(saved)
    runtime["state"] = "stopped"
    runtime_path.write_text(json.dumps(runtime))
    assert status(raw_request(port, "GET", "/vnc.html", host=host, headers=[("Cookie", cookies[0])])) == 502
    closed_connection(alice)
    closed_connection(streaming)
    (root / "alice-stopped").unlink()
    runtime_path.write_bytes(saved)
    attempt = "0123456789abcdef0123456789abcdef"
    managed = i.stack.enter_context(preview_viewer(port, "alice", cookies[0], f"/_safeyolo_desktop/viewer?{attempt}"))
    for name, cookie, state in (("alice", cookies[0], "open"), ("bob", cookies[1], "closed")):
        response = raw_request(port, "GET", f"/_safeyolo_desktop/session?{attempt}", host=f"{name}.localhost:{port}", headers=[("Cookie", cookie)])
        assert json.loads(response.split(b"\r\n\r\n", 1)[1])["state"] == state
    generation = uuid.uuid4().hex
    i.stack.enter_context(owned_run(root, name="alice", generation=generation))
    (root / "desktop-targets" / ("safeyolo-" + generation)).write_text("alice")
    assert status(raw_request(port, "GET", "/_safeyolo_desktop/diagnostics", host=host, headers=[("Cookie", cookies[0])])) == 410
    closed_connection(managed)
    viewer_message(bob, "bob")
    reopened = present(i, "alice")
    assert reopened["reused"] is False and reopened["url"] == f"http://alice.localhost:{port}/_safeyolo_desktop/"
    assert status(raw_request(port, "GET", "/_safeyolo_desktop/diagnostics", host=host, headers=[("Cookie", cookies[0])])) == 401
    renewed, _ = unlock(port, reopened["unlock_code"], host=host, origin=False)
    current = raw_request(port, "GET", "/vnc.html", host=host, headers=[("Cookie", renewed)])
    assert status(current) == 200 and current.endswith(b"alice")
    pending = i.stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=7))
    pending.sendall(b"GET /")
    i.process.terminate()
    assert i.process.wait(timeout=10) == 0
    closed_connection(bob)
    closed_connection(pending)
    assert not connectable(port)
    events = read_events(root / "audit.jsonl")
    for name in ("alice", "bob"):
        for event in ("agent.preview_open", "agent.preview_unlock", "traffic.preview_request", "traffic.preview_response", "agent.preview_close"):
            assert any(row["event"] == event and row["agent"] == name and row["details"]["host_port"] == port for row in events), (name, event)


@pytest.mark.parametrize("desktop", [{"mode": "passive", "desktop": {}}], indirect=True)
def test_commander_desktop_uses_durable_id_and_rolls_back_owned_failures(desktop):
    i, root = desktop, desktop.root
    i.environment["SAFEYOLO_PREVIEW_SCREEN_SIZE"] = "1920x1080"
    i.restart()
    present(i, "alice")
    original_start = (root / "desktop-start-command").read_bytes()
    (root / "data/instance_id").write_text("sy-22222222222222222222222222222222\n")
    i.environment.update(SAFEYOLO_OPERATOR_INSTANCE_ID_FILE=str(root / "data/instance_id"),
                         FAKE_TAILSCALE_STATE_DIR=str(root / "tailnet"))
    executable(root / "bin/tailscale", '''#!/bin/sh
root=$FAKE_TAILSCALE_STATE_DIR
/bin/mkdir -p "$root"
if [ "$1" = status ] && [ "$2" = --json ]; then
    if [ -e "$root/disconnected" ]; then
        printf '{"BackendState":"Stopped"}\\n'
    else
        printf '{"BackendState":"Running","Self":{"DNSName":"host.test.ts.net."}}\\n'
    fi
elif [ "$1" = serve ] && [ "$2" = status ] && [ "$3" = --json ]; then
    if [ -f "$root/8443.target" ]; then
        target=$(/bin/cat "$root/8443.target")
        printf '{"TCP":{"8443":{"HTTPS":true}},"Web":{"8443":{"Handlers":{"/":{"Proxy":"%s"}}}}}\\n' "$target"
    else
        printf '{}\\n'
    fi
elif [ "$1" = serve ] && [ "$2" = --yes ]; then
    marker=$root/${3#--https=}.target
    trap '/bin/rm -f "$marker"; exit 0' TERM
    printf '%s' "$4" > "$marker"
    while :; do /bin/sleep 0.1; done
else
    exit 2
fi
''')
    settings(i, command_centre={"share": "tailnet"}, desktop={"size": " 1920X1080 "})
    # Keep an already running desktop. Configuration stages the next size;
    # it must not restart that desktop or interrupt its viewers (#1040).
    i.restart()
    listed = i.admin("GET", "/admin/agents")["agents"]
    listed_id = next(row["agent_id"] for row in listed if row["name"] == "alice")
    assert listed_id == ALICE
    present(i, "ag-" + "9" * 32, expected_status=404)
    present(i, "alice", expected_status=404)
    shown = present(i, listed_id)
    assert shown["agent_id"] == listed_id
    assert_staged_desktop_size(root, "1920x1080")
    assert (root / "desktop-start-command").read_bytes() == original_start
    assert tomlkit.parse((root / "config.toml").read_text())["desktop"]["size"] == " 1920X1080 "
    assert shown["url"].startswith("https://host.test.ts.net:8443/_safeyolo_desktop/")
    reused = present(i, listed_id)
    assert reused["reused"] is True and reused["url"] == shown["url"]
    assert (root / "tailnet/8443.target").exists()
    i.process.terminate()
    assert i.process.wait(timeout=10) == 0
    assert not (root / "tailnet/8443.target").exists()
    (root / "desktop-ready").unlink()
    (root / "tailnet/disconnected").touch()
    i.restart()
    present(i, listed_id, expected_status=409)
    assert (root / "desktop-stopped").exists() and not (root / "desktop-ready").exists()
    assert not (root / "tailnet/8443.target").exists()

    # Remove the installed selector only for this owned compiled fixture.
    i.environment.pop("SAFEYOLO_OPERATOR_INSTANCE_ID_FILE")
    i.environment.pop("FAKE_TAILSCALE_STATE_DIR")
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        settings(i, command_centre={"share": "local"}, desktop={"present_host_port": occupied.getsockname()[1]})
        i.restart()
        failed = present(i, "alice", expected_status=409)
        assert failed["error"] == "Desktop presentation failed"
        assert (root / "desktop-stopped").is_file() and not (root / "desktop-ready").exists()
    staged = (root / "agents/alice/config-share/desktop-size").read_bytes()
    for size in ("639x480", "640x479", "01280x800", "1280x800x24", "invalid"):
        settings(i, desktop={"size": size})
        present(i, "alice", expected_status=409)
        assert (root / "agents/alice/config-share/desktop-size").read_bytes() == staged
        assert not (root / "desktop-ready").exists()
    settings(i, desktop={})
    (root / "agent-stopped").touch()
    present(i, "alice")
    (root / "agent-stopped").unlink()
    i.policy.write_text("[controls.network]\naction='invalid'\n")
    present(i, "alice")
    i.admin("PUT", "/admin/policy/baseline", {"source": ""})
    present(i, "alice", expected_status=404)


@pytest.mark.parametrize("replacement", [False, True], ids=["removed", "same-name-replacement"])
def test_preview_viewer_keeps_rejected_edits_and_loses_activated_target(desktop, replacement):
    i, root = desktop, desktop.root
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    settings(i, desktop={"present_host_port": port})
    i.stack.enter_context(guest_server(root / "guest.sock", lambda stream: preview_guest(stream, "alice")))
    shown = present(i)
    cookie, _ = unlock(port, shown["unlock_code"], host=f"alice.localhost:{port}")
    viewer = i.stack.enter_context(preview_viewer(port, "alice", cookie))
    source = i.policy.read_text()
    invalid = "[controls.network]\naction='invalid'\n"
    i.policy.write_text(invalid)
    i.admin("PUT", "/admin/policy/baseline", {"source": invalid}, expected_status=400)
    viewer_message(viewer, "alice")
    assert present(i)["reused"] is True
    viewer_message(viewer, "alice")
    run_before = (root / "agents/alice/runtime.json").read_bytes()
    candidate = source.replace(ALICE, "ag-33333333333333333333333333333333") if replacement else ""
    i.admin("PUT", "/admin/policy/baseline", {"source": candidate})
    closed_connection(viewer)
    present(i, expected_status=404)
    assert i.backend.poll() is None, "preview retirement stopped the owned backend"
    assert (root / "agents/alice/runtime.json").read_bytes() == run_before
