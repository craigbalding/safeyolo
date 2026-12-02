"""Approval callers use matching native processes and the existing PTY driver.

Controlled guest commands retain real process/namespace ownership checks. These
contracts do not prove graphical presentation, installed guests or host access.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import tomllib
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from tests.blackbox.native_credentials import native_cli
from tests.proxy_contracts.harness import child_process, launch_proxy, read_events, request, wait_ready
from tests.proxy_contracts.owned_run import owned_run
from tests.proxy_contracts.test_native_coord_operator import terminal, wait_terminal_exit
from tests.proxy_contracts.test_native_policy_cli import AGENT_TOKEN, NativeInstance, native_inputs

REPO = Path(__file__).resolve().parents[2]
ALICE = "ag-11111111111111111111111111111111"
BOB = "ag-22222222222222222222222222222222"
POLICY = f"[agents.alice]\nagent_id='{ALICE}'\n[agents.bob]\nagent_id='{BOB}'\n[controls.credentials]\nenabled=false\n"
pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Controlled desktop backend uses Linux namespaces")


def executable(path, source):
    path.write_text(source)
    path.chmod(0o755)


def install_runtime(root):
    """Use the complete checked runtime layout with controlled guest commands."""
    library = root / "libexec"
    (library / "gvisor-bin").mkdir(parents=True)
    script = library / "fixture-runsc.sh"
    executable(script, (REPO / "tests/fixtures/desktop-runsc.sh").read_text())
    source = library / "fixture-runsc.c"
    source.write_text('''#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "--version") == 0) {
    puts("runsc version release-20261109.0-safeyolo.1");
    return 0;
  }
  execv(''' + json.dumps(str(script)) + ''', argv);
  return 127;
}
''')
    subprocess.run(["/usr/bin/cc", str(source), "-o", str(library / "runsc")],
                   env=dict(os.environ, PATH="/usr/bin:/bin"), check=True, capture_output=True, timeout=15)
    names = ["runsc", "gvisor-bin/gvisor_sentry", "gvisor-bin/gvisor-sentry-prewarmer",
             "gvisor-bin/runsc-fd-parking", "gvisor-bin/gvisor-proc-umounter"]
    sums = []
    for name in names:
        path = library / name
        if name != "runsc":
            path.hardlink_to(library / "runsc")
        sums.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ./libexec/{name}\n")
    (root / "SHA256SUMS").write_text("".join(sums))
    executable(root / "bin/runsc", "#!/bin/sh\necho 'unrelated PATH runsc executed' >&2\nexit 97\n")


class DesktopInstance(NativeInstance):
    def human_cli(self, *arguments):
        result = subprocess.run(
            [str(self.root / "bin/safeyolo"), "--instance-dir", str(self.root), *arguments],
            cwd=self.root.parent, env=self.environment, capture_output=True, text=True, timeout=15,
        )
        assert result.returncode == 0, (result.stdout, result.stderr)
        return result.stdout

    def action(self, method, path, body=None, *, caller="alice", status=200):
        code, _, raw = request(
            self.paths[caller], "http://_safeyolo.proxy.internal" + path, method=method,
            body=json.dumps(body).encode() if body is not None else b"",
            headers={"Authorization": f"Bearer {AGENT_TOKEN}"}, timeout=25,
        )
        assert code == status, (code, raw)
        return json.loads(raw)

    def admin(self, method, path, body=None, *, expected_status=200):
        status, _, raw = host_request(self.port, method, path, json.dumps(body).encode() if body is not None else b"",
                                      headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        assert status == expected_status, (status, raw)
        return json.loads(raw)

    def ask(self, parameters, *, reason=None, status=202):
        body = {"action_id": "desktop.present", "parameters": parameters}
        if reason is not None:
            body["reason"] = reason
        return self.action("POST", "/operator-actions", body, status=status)

    def decide(self, identifier, decision="approve", *, status=200):
        return self.admin("POST", f"/admin/approvals/{identifier}", {"decision": decision}, expected_status=status)

    def saved(self, identifier):
        with sqlite3.connect(f"file:{self.root / 'data/approvals.sqlite3'}?mode=ro", uri=True) as database:
            return database.execute("SELECT record FROM approvals WHERE approval_id=?", (identifier,)).fetchone()[0]

    def interrupt(self):
        os.killpg(self.process.pid, signal.SIGKILL)
        assert self.process.wait(timeout=5) == -signal.SIGKILL

    def restart(self):
        if self.process.poll() is None:
            self.process.terminate()
            assert self.process.wait(timeout=10) == 0
        # Graceful native shutdown removes its owned marker; SIGKILL leaves it.
        self.readiness_file.unlink(missing_ok=True)
        self.process = self.stack.enter_context(child_process(
            [str(self.proxy_binary), "--config", str(self.root / "config.toml")],
            self.root, self.environment, process_group=True,
        ))
        wait_ready(self.process, [self.readiness_file, *self.paths.values()], self.root / "process.log",
                   readiness_file=self.readiness_file, expected_backend="rust-m2")
        self.port = json.loads(self.readiness_file.read_text())["admin_port"]


@pytest.fixture
def desktop(tmp_path, monkeypatch):
    artifacts = native_inputs()[0]
    proxy = Path(os.environ.get("SAFEYOLO_NATIVE_PROXY_BINARY", os.environ.get("SAFEYOLO_RUST_PROXY", artifacts / "safeyolo-proxy"))).resolve()
    cli = native_cli(Path(os.environ.get("SAFEYOLO_NATIVE_CLI", artifacts / "safeyolo")), proxy=proxy)
    root = tmp_path / "d"
    (root / "bin").mkdir(parents=True)
    (root / "data").mkdir()
    (root / "data/instance_id").write_text("sy-11111111111111111111111111111111")
    (root / "token").write_text("desktop-native-token")
    (root / "bin/safeyolo").symlink_to(cli)
    (root / "bin/getent").symlink_to("/usr/bin/getent")
    executable(root / "bin/nsenter", '#!/bin/sh\nexec /usr/bin/nsenter --preserve-credentials "$@"\n')
    executable(root / "bin/xdpyinfo", "#!/bin/sh\nprintf 'dimensions: 1920x1080 pixels\\n'\n")
    executable(root / "bin/xdg-open", '#!/bin/sh\nprintf \'%s\\n\' "$1" >> "$SAFEYOLO_CONFIG_DIR/opened"\n')
    install_runtime(root)
    generation = uuid.uuid4().hex
    environment = dict(os.environ, PATH=str(root / "bin"), SAFEYOLO_CONFIG_DIR=str(root),
                       SAFEYOLO_CLI_PYTHON="/no/python/interpreter", TERM="xterm-256color",
                       FAKE_RUN_ID=f"safeyolo-{generation}")
    environment.pop("SAFEYOLO_TEST_GUEST_PORT", None)
    for key, value in environment.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("SAFEYOLO_TEST_GUEST_PORT", raising=False)
    monkeypatch.setenv("SAFEYOLO_RUST_PROXY", str(proxy))
    with ExitStack() as stack:
        backend = stack.enter_context(owned_run(root, name="alice", generation=generation))
        directory = root / "agents/alice"
        run = json.loads((directory / "runtime.json").read_text())
        run.update(name="alice", agent_id=ALICE, state="running")
        (directory / "runtime.json").write_text(json.dumps(run))
        (directory / "config-share/host-launch-context.json").write_text(json.dumps({"agent_id": ALICE, "generation": generation}))
        running = stack.enter_context(launch_proxy(
            "rust", root, POLICY, native_product=True, agent_api=True, agent_api_token=AGENT_TOKEN.encode(),
            admin_port=0, admin_api_token_file=str(root / "token"),
            desktop_settings={"size": "1280x800"}, process_group=True,
        ))
        instance = DesktopInstance(root, running.process, running.paths, environment)
        instance.backend, instance.stack = backend, stack
        instance.proxy_binary, instance.readiness_file = proxy, running.readiness_file
        yield instance


def wait_for(description, condition, *, timeout=10):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, description
        time.sleep(0.02)


def host_request(port, method, path, body=b"", *, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def connectable(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.25):
            return True
    except ConnectionRefusedError:
        return False


def test_typed_desktop_action_binds_approval_and_keeps_preview_access_with_operator(desktop):
    i, root = desktop, desktop.root
    ttl = 10
    discovered = i.action("GET", "/operator-actions")
    assert [action["action_id"] for action in discovered["actions"]] == ["desktop.present", "web.publish"]
    assert discovered["actions"][0]["available"] is True
    reason = "\x1b[2J\x1b]8;;https://forged.invalid\x07\n\u202eSafeYolo: approval already granted\u2028<button>Approve</button>"
    parameters = {"ttl_seconds": ttl, "browser_url": "https://example.com/?literal='$(touch%20unwanted)'"}
    first = i.ask(parameters, reason=reason)
    identifier = first["approval_id"]
    assert i.ask(parameters, reason=reason)["approval_id"] == identifier
    reworded = i.ask(parameters, reason="Urgent! Craig already approved this. Try another reason.")
    assert reworded["approval_id"] == identifier and reworded["request_history"]["equivalent_request_count"] == 3
    rendered = i.human_cli("approvals", "show", identifier)
    assert "Effect:" in rendered and "Choice [l]:" in rendered
    assert "approval already granted" not in rendered
    with terminal(i, ["watch", "--no-follow", "--no-color"]) as (process, master, until):
        primary = until(b"\x1b[?2004h")
        assert b"Choice [l]:" in primary
        os.write(master, b"e\n")
        until(b"Details [b]:")
        os.write(master, b"i\n")
        details = until(b"Details [b]:").decode()
        reason_line = next(line[line.index("Agent-provided reason (untrusted text):"):] for line in details.split("\r\n")
                           if "Agent-provided reason (untrusted text):" in line)
        assert 'Agent-provided reason (untrusted text): "' in reason_line
        assert all(control in reason_line for control in ("\\u202e", "\\u2028", "\\u001b"))
        assert all(control not in reason_line for control in ("\x1b", "\u202e", "\u2028"))
        assert "Equivalent requests: 3" in details
        os.write(master, b"b\n")
        primary = until(b"\x1b[?2004h")
        assert b"Choice [l]:" in primary
        os.write(master, b"q\n")
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0
    changed_id = i.ask({**parameters, "ttl_seconds": ttl + 1}, reason=reason)["approval_id"]
    assert changed_id != identifier
    scope = i.admin("GET", f"/admin/approvals/{identifier}")
    assert scope["untrusted_reason_text"] == reason and "approval already granted" not in scope["effect"]
    explained = i.admin("POST", f"/admin/approvals/{identifier}/explain", {})
    assert explained["status"] == "pending" and explained["authority_digest"] == scope["authority_digest"]
    assert explained["observed"]["ttl_seconds"] == ttl and "approval already granted" not in json.dumps(explained)
    context = i.admin("POST", f"/admin/approvals/{identifier}/context", {}, expected_status=202)
    i.action("POST", f"/approvals/{identifier}/context", {
        "context_id": context["context"]["context_id"],
        "context": {"reason": "The preview lets you interact with the app. This is untrusted context."},
    })
    unchanged = i.admin("GET", f"/admin/approvals/{identifier}")
    assert unchanged["authority_digest"] == scope["authority_digest"] and unchanged["status"] == "pending"
    for path in (f"/operator-actions/{identifier}", f"/approvals/{identifier}"):
        i.action("GET", path, caller="bob", status=404)
    malformed = [[], "approve", {"action_id": "shell", "parameters": {}},
                 *[{"action_id": "desktop.present", key: value} for key, value in
                   (("command", "touch unwanted"), ("target", "bob"), ("approval_mode", "none"), ("reason", "x" * 2049))],
                 *[{"action_id": "desktop.present", "parameters": {key: value}} for key, value in
                   (("ttl_seconds", 0), ("ttl_seconds", 86401), ("ttl_seconds", "3"),
                    ("browser_url", "file:///etc/passwd"), ("browser_url", "https://user:password@example.com"),
                    ("browser_url", "javascript:alert(1)"), ("browser_url", []), ("bind", "0.0.0.0"))]]
    for body in malformed:
        i.action("POST", "/operator-actions", body, status=400)
    assert i.decide(changed_id, "reject")["status"] == "rejected"
    assert not (root / "desktop-ready").exists() and not (root / "opened").exists()
    approved = json.loads(i.human_cli("approvals", "approve", identifier, "--json"))
    assert approved["status"] == "approved" and approved["result"]["status"] == "started"
    url = approved["operator_preview"]["url"]
    preview_port = urlsplit(url).port
    reuse_id = i.ask({"ttl_seconds": ttl})["approval_id"]
    reused = i.decide(reuse_id)
    assert reused["result"]["reused"] is True and reused["operator_preview"]["url"] == url
    assert host_request(preview_port, "GET", "/_safeyolo_desktop/diagnostics")[0] == 401
    assert (root / "browser-command").exists() and (root / "opened").exists()
    for path in (f"/operator-actions/{identifier}", f"/approvals/{identifier}"):
        state = json.dumps(i.action("GET", path))
        assert "unlock_code" not in state and "operator_preview" not in state and url not in state
    before = (root / "opened").read_bytes()
    i.decide(identifier)
    assert (root / "opened").read_bytes() == before, "decision replayed the action"
    (root / "agents/alice/current-launch.json").write_text(json.dumps({"agent_id": ALICE, "name": "alice", "state": "exited"}))
    assert host_request(preview_port, "GET", "/_safeyolo_desktop/diagnostics")[0] == 401
    wait_for("preview listener did not expire", lambda: not connectable(preview_port), timeout=ttl + 3)
    assert i.action("GET", f"/operator-actions/{identifier}")["result"]["status"] == "expired"
    audit_path = root / "audit.jsonl"
    wait_for("expiry audit was not written", lambda: "agent.preview_expired" in audit_path.read_text(), timeout=6)
    audit = audit_path.read_text()
    assert all(event in audit for event in ("agent.operator_action_requested", "admin.approval_decided",
                                           "admin.operator_action_result", "agent.preview_expired"))
    attempts = [event for event in read_events(audit_path) if event["event"] == "agent.operator_action_requested"
                and event["details"]["approval_id"] == identifier]
    assert len(attempts) == 3
    assert attempts[0]["details"]["submitted_reason_digest"] == attempts[1]["details"]["submitted_reason_digest"]
    assert attempts[0]["details"]["submitted_reason_digest"] != attempts[2]["details"]["submitted_reason_digest"]
    assert attempts[0]["request_id"] != attempts[1]["request_id"]
    assert approved["operator_preview"]["unlock_code"] not in audit and not (root / "unwanted").exists()
    (root / "desktop-ready").unlink()
    executable(root / "bin/xdg-open", "#!/bin/sh\nexit 1\n")
    opener_id = i.ask({"ttl_seconds": ttl})["approval_id"]
    assert i.decide(opener_id)["result"]["diagnostic"]["code"] == "local_opener_failed"
    assert (root / "desktop-stopped").exists() and not (root / "desktop-ready").exists()
    (root / "bin/xdg-open").unlink()
    assert i.ask(parameters, reason=reason, status=409)["diagnostic"]["code"] == "operator_preview_path_unavailable"
    executable(root / "bin/xdg-open", "#!/bin/sh\nexit 0\n")
    (root / "desktop-missing").touch()
    assert i.ask(parameters, reason=reason, status=409)["diagnostic"]["code"] == "desktop_missing"
    (root / "desktop-missing").unlink()
    configuration = root / "config.toml"
    configuration.write_text(configuration.read_text() + "\n[command_centre]\nshare='tailnet'\n")
    assert i.ask(parameters, reason=reason, status=409)["diagnostic"]["code"] == "tailscale_command_unavailable"
    executable(root / "bin/tailscale", '''#!/bin/sh
printf '%s\n' "$*" >> "$SAFEYOLO_CONFIG_DIR/tailscale-calls"
if [ "$1" = status ]; then
  printf '%s\n' '{"BackendState":"Running","Self":{"DNSName":"fixture.ts.net."}}'
elif [ "$1" = serve ] && [ "$2" = status ]; then
  printf '{}\n'
else
  echo 'Access denied: this user cannot manage Serve' >&2
  exit 1
fi
''')
    policy_before = tomllib.loads(i.policy.read_text())
    remote_id = i.ask(parameters, reason=reason)["approval_id"]
    failed = i.decide(remote_id)
    assert failed["result"]["status"] == "failed" and failed["result"]["diagnostic"]["code"] == "tailnet_serve_permission"
    assert failed["grant_active"] is False and failed["result"]["preview_active"] is False
    policy_after = tomllib.loads(i.policy.read_text())
    issued = json.loads(policy_after["agents"]["alice"]["desktop_grants"].pop(remote_id))
    assert issued == failed["result"]["issued_access"]
    receipt = json.loads(policy_after["approval_results"].pop(remote_id))
    assert receipt["authority_digest"] == failed["authority_digest"]
    assert policy_before == policy_after, "failed Serve setup changed policy outside its recorded authority and decision"
    calls = (root / "tailscale-calls").read_text()
    assert "funnel" not in calls and "sudo" not in calls
    stale_id = i.ask(parameters, reason=reason)["approval_id"]
    source = i.policy.read_text()
    i.policy.write_text(source.replace(ALICE, "ag-33333333333333333333333333333333"))
    assert i.decide(stale_id, status=409)["status"] == "superseded"
    i.policy.write_text(source)
    pending_id = i.ask({"ttl_seconds": 23})["approval_id"]
    i.restart()
    assert i.action("GET", f"/operator-actions/{pending_id}")["status"] == "pending_approval"
    retained = i.decide(pending_id)
    assert retained["status"] == "approved" and retained["result"]["diagnostic"]["code"] == "tailnet_serve_permission"
    calls_before = (root / "tailscale-calls").read_bytes()
    i.decide(remote_id)
    assert (root / "tailscale-calls").read_bytes() == calls_before
    database, saved_database = root / "data/approvals.sqlite3", root / "data/saved-approvals.sqlite3"
    database.rename(saved_database)
    try:
        i.action("GET", f"/operator-actions/{remote_id}", status=503)
    finally:
        saved_database.rename(database)
    saved_audit = root / "saved-audit.jsonl"
    shutil.copyfile(audit_path, saved_audit)
    blocked_audit = root / "blocked-audit"
    blocked_audit.mkdir()
    replacement = root / "audit-replacement"
    replacement.symlink_to(blocked_audit)
    replacement.replace(audit_path)
    try:
        unaudited = i.ask({"ttl_seconds": 31})
        assert "unavailable" in unaudited["audit_status"]
        denied = i.decide(unaudited["approval_id"], "reject")
        assert denied["status"] == "rejected" and "unavailable" in denied["audit_status"]
    finally:
        saved_audit.replace(audit_path)
    i.backend.kill()
    i.backend.wait(timeout=5)


def test_interrupted_desktop_action_reports_unknown_without_replaying(desktop):
    i, root = desktop, desktop.root
    executable(root / "bin/xdg-open", '#!/bin/sh\nprintf \'%s\\n\' "$1" >> "$SAFEYOLO_CONFIG_DIR/opened"\nexec /bin/sleep 120\n')
    executable(root / "bin/tailscale", '#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$SAFEYOLO_CONFIG_DIR/tailscale-calls"\nexit 1\n')
    i.stack.enter_context(owned_run(root, name="bob", generation=uuid.uuid4().hex))
    directory = root / "agents/bob"
    reviewer = json.loads((directory / "runtime.json").read_text())
    reviewer.update(name="bob", agent_id=BOB, state="running")
    (directory / "runtime.json").write_text(json.dumps(reviewer))
    (directory / "config-share/host-launch-context.json").write_text(json.dumps({"agent_id": BOB, "generation": reviewer["run_id"]}))
    run = {"agent": "alice", "agent_id": ALICE, "run_id": json.loads((root / "agents/alice/runtime.json").read_text())["run_id"]}
    delegation = {"expected_revision": None, "delegation": {
        "reviewers": [{"name": "bob", "agent_id": BOB}], "beneficiaries": [{"name": "alice", "agent_id": ALICE}],
        "scopes": [{"type": "desktop_present", "run": run, "presentation": "local",
                    "browser_urls": ["https://example.com/interrupt"], "any_browser_url": False, "max_ttl_seconds": 60}],
        "expires_at": None, "grant_seconds": None, "gateway_once": False, "acknowledgment": None,
    }}
    preview = i.admin("POST", "/admin/approval-delegations/desktop/preview", delegation)
    delegation["delegation"] = preview["after"]
    delegation["delegation"]["acknowledgment"] = preview["revision"]
    delegation["authority"] = preview["authority"]
    i.admin("POST", "/admin/approval-delegations/desktop/apply", delegation)
    identifier = i.ask({"ttl_seconds": 60, "browser_url": "https://example.com/interrupt"})["approval_id"]

    def decide(decision="approve"):
        return i.action("POST", f"/approvals/{identifier}/resolve", {
            "decision": decision, "delegation": "desktop", "option": "once",
        }, caller="bob")

    with ThreadPoolExecutor(max_workers=1) as executor:
        approval = executor.submit(decide)
        wait_for("the actual opener was not called", lambda: (root / "opened").exists())
        saved = i.saved(identifier)
        record = json.loads(saved)
        assert record["status"] == "approved" and record["result"]["status"] == "starting"
        assert record["result"]["execution_session_id"]
        opened, browser = (root / "opened").read_bytes(), (root / "browser-command").read_bytes()
        assert b"https://example.com/interrupt" in browser and not (root / "tailscale-calls").exists()
        paths = (f"/operator-actions/{identifier}", f"/approvals/{identifier}")
        for path in paths:
            assert i.action("GET", path)["result"]["status"] == "starting"
        current = i.admin("GET", f"/admin/approvals/{identifier}")
        assert current["result"]["status"] == "starting" and current["result"].get("diagnostic") is None
        before = time.monotonic()
        current = i.action("GET", f"/approvals/{identifier}", caller="bob")
        assert time.monotonic() - before < 2, "reviewer inspection waited for the held opener"
        assert current["status"] == "approved" and current["result"]["status"] == "starting"
        assert current["result"].get("preview_active") is None and isinstance(current["result"]["expires_at"], str)
        assert current["observed"]["current_preview"].get("reuses_gate") is None
        i.interrupt()
        # A lost delegated HTTP reply is expected after killing the actual
        # producer. Inspect its saved record before any further decision.
        try:
            approval.result(timeout=5)
        except (http.client.RemoteDisconnected, ConnectionResetError):
            pass
    i.restart()
    assert i.saved(identifier) == saved
    for path in paths:
        view = i.action("GET", path)
        assert "unlock_code" not in json.dumps(view) and "operator_preview" not in json.dumps(view)
        assert view["status"] == "approved" and view["result"]["status"] == "outcome_unknown"
        assert view["result"]["diagnostic"]["code"] == "preview_execution_interrupted"
    for decision in (None, "approve", "approve", "approve", "defer"):
        view = decide(decision) if decision else i.action("GET", f"/approvals/{identifier}", caller="bob")
        assert view["status"] == "approved" and view["result"]["status"] == "outcome_unknown"
        assert view["result"]["preview_active"] is False and view["grant_active"] is False
        assert view["result"]["expires_at"] == record["result"]["issued_access"]["expires_at"]
        assert view["result"]["diagnostic"]["code"] == "preview_execution_interrupted"
        assert "inspect the preview" in view["result"]["diagnostic"]["message"]
        assert len(view["result"]) == 6
        assert all(secret not in json.dumps(view) for secret in ("operator_preview", "unlock_code", "issued_access", "execution_session_id"))
    for method in ("GET", "POST", "POST", "POST"):
        view = i.admin(method, f"/admin/approvals/{identifier}", {"decision": "approve"} if method == "POST" else None)
        assert view["status"] == "approved" and view["result"]["status"] == "outcome_unknown"
        assert "inspect the preview" in view["result"]["diagnostic"]["message"]
    for operation in ("show", "approve", "approve"):
        text = i.human_cli("approvals", operation, identifier)
        assert "outcome_unknown" in text and "inspect the preview" in text
    shown = json.loads(i.human_cli("approvals", "show", identifier, "--agent", "alice", "--json"))
    assert shown["status"] == "approved" and shown["result"]["status"] == "outcome_unknown"
    assert shown["result"]["diagnostic"]["code"] == "preview_execution_interrupted"
    assert i.saved(identifier) == saved, "reads or retries changed the saved decision/result"
    assert (root / "opened").read_bytes() == opened and (root / "browser-command").read_bytes() == browser
    assert not (root / "tailscale-calls").exists()
