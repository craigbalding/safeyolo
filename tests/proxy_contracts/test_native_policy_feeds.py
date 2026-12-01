"""Policy setup and maintained-feed journeys against matching native binaries.

These controls use the existing HTTP and PTY contract drivers. They require no
Cargo invocation, installed guest, or external provider. The fixture parent
records raw acquisition requests and supplies deliberately malformed responses.
"""

from __future__ import annotations

import json
import os
import socketserver
import subprocess
import sys
import threading
import time
import tomllib
from contextlib import contextmanager
from pathlib import Path

import pytest
import tomlkit

from tests.blackbox.native_credentials import native_cli
from tests.proxy_contracts.harness import request
from tests.proxy_contracts.test_native_coord_operator import terminal, wait_terminal_exit
from tests.proxy_contracts.test_native_policy_cli import NativeInstance, native_inputs

ENDPOINT = "http://feeds.test/private-test-key/list?token=synthetic-query-secret"
FIRST = b"a.test\nb.test\nc.test\nd.test\n"
SECOND = b"b.test\nc.test\nd.test\ne.test\n"


def response(status, content_type, body, headers=""):
    return (f"HTTP/1.1 {status} Fixture\r\nContent-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n{headers}Connection: close\r\n\r\n").encode() + body


class FeedHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        raw = bytearray()
        while not raw.endswith(b"\r\n\r\n") and len(raw) < 65536:
            byte = self.request.recv(1)
            if not byte:
                break
            raw.extend(byte)
        text = raw.decode(errors="replace")
        self.server.requests.append(text)
        destination = text.split()[1] if text.split() else ""
        while self.server.held.is_set() and not self.server.stopping.is_set():
            time.sleep(0.005)
        reply = self.server.responses.get(destination)
        if reply is None:
            reply = response(503, "text/plain", b"outage\n") if destination.startswith("http://feeds.test/") else response(200, "text/plain", b"sinkhole\n")
        if self.server.conditional:
            lines = reply.decode(errors="replace").splitlines()
            for provided, conditional in [("ETag: ", "If-None-Match: "), ("Last-Modified: ", "If-Modified-Since: ")]:
                values = [line[len(provided):] for line in lines if line.startswith(provided)]
                if any(conditional + value in text.splitlines() for value in values):
                    reply = response(304, "text/plain", b"")
                    break
        self.request.sendall(reply)


class FeedOrigin(socketserver.TCPServer):
    def __init__(self):
        self.responses = {}
        self.requests = []
        self.held = threading.Event()
        self.stopping = threading.Event()
        self.conditional = False
        super().__init__(("127.0.0.1", 0), FeedHandler)
        self.address = f"http://127.0.0.1:{self.server_address[1]}"

    def reply(self, endpoint, data):
        self.responses[endpoint] = data

    def feed(self, body, etag):
        self.reply(ENDPOINT, response(200, "text/plain", body, f"ETag: {etag}\r\n"))

    def feed_requests(self):
        return [row for row in self.requests if "http://feeds.test/" in row]


class FeedInstance(NativeInstance):
    def __init__(self, root, origin, binaries):
        self.root = root
        cli, proxy = binaries
        self.environment = dict(os.environ, SAFEYOLO_DANGEROUSLY_ALLOW_ROOT="1",
                                http_proxy=origin.address, https_proxy=origin.address,
                                HTTP_PROXY=origin.address, HTTPS_PROXY=origin.address)
        initialized = subprocess.run([str(cli), "--instance-dir", str(root), "--json", "init"],
                                     env=self.environment, capture_output=True, text=True, timeout=15)
        successful(initialized)
        (root / "bin").mkdir()
        (root / "bin/safeyolo").symlink_to(cli)
        (root / "bin/safeyolo-proxy").symlink_to(proxy)
        (root / "config.toml").write_text(
            f"admin_port=0\nflow_store_enabled=false\nparent_proxy={json.dumps(origin.address)}\n"
            "[[listeners]]\nagent_id='alice'\nsocket_path='traffic.sock'\n")
        self.paths = {"alice": str(root / "traffic.sock")}

    def json(self, *args):
        result = self.cli(*args)
        successful(result)
        return json.loads(result.stdout)

    def configure(self, overrides=None):
        config = {"endpoint": ENDPOINT, "format": "domains", "scope": "hostname", "cadence_seconds": 2,
                  "max_age_seconds": 20, "timeout_seconds": 3, "max_bytes": 256, "min_entries": 2,
                  "max_entries": 20, "max_change_percent": 60, "retry_seconds": 4, "max_retry_seconds": 8,
                  "on_stale": "deny", "on_unavailable": "deny"}
        config.update(overrides or {})
        path = self.root / "source-input.toml"
        path.write_text(tomlkit.dumps({"sources": {"test": config}}))
        return self.cli("policy", "feeds", "configure", str(path))

    def source_status(self):
        return self.json("policy", "feeds", "status")["sources"]["test"]

    def snapshot_path(self):
        return self.root / "data/policy-feeds/test/accepted.json"

    def snapshot(self):
        return self.snapshot_path().read_bytes()

    def request(self, host, body=None):
        return request(self.paths["alice"], f"http://{host}/", method="POST" if body is not None else "GET",
                       headers={"Content-Type": "text/plain"}, body=(body or "").encode())[0]

    def wait_for(self, description, condition):
        deadline = time.monotonic() + 16
        while not condition():
            assert time.monotonic() < deadline, (description, self.source_status())
            time.sleep(0.1)

    def apply_feed(self):
        path = self.root / "candidate.toml"
        path.write_text("[lists]\nbad={feed='test'}\n[hosts]\n'*'={egress='allow',unknown_creds='allow'}\n'$bad'={egress='deny'}\n")
        self.json("policy", "apply", str(path))


def successful(result):
    assert result.returncode == 0, (result.stdout, result.stderr)


@pytest.fixture(scope="module")
def feed_binaries():
    artifacts = native_inputs()[0]
    proxy = Path(os.environ.get("SAFEYOLO_NATIVE_PROXY_BINARY", os.environ.get("SAFEYOLO_PROXY_BINARY", artifacts / "safeyolo-proxy"))).resolve()
    cli = native_cli(Path(os.environ.get("SAFEYOLO_NATIVE_CLI", artifacts / "safeyolo")), proxy=proxy)
    return cli, proxy


@pytest.fixture
def feed_origin():
    with FeedOrigin() as origin:
        worker = threading.Thread(target=origin.serve_forever, kwargs={"poll_interval": 0.01})
        worker.start()
        try:
            yield origin
        finally:
            origin.stopping.set()
            origin.held.clear()
            origin.shutdown()
            worker.join(timeout=5)
            assert not worker.is_alive()


@pytest.fixture
def feed_instance(tmp_path, feed_origin, feed_binaries):
    @contextmanager
    def create(name="i"):
        instance = FeedInstance(tmp_path / name, feed_origin, feed_binaries)
        try:
            yield instance
        finally:
            instance.cli("stop")
    return create


def test_policy_setup_activates_selected_network_and_content_through_the_real_proxy(feed_origin, feed_instance):
    feed_origin.feed(FIRST, '"setup"')
    with feed_instance() as i:
        path = i.root / "policy.toml"
        path.write_text(path.read_text() + "\n[hosts.'registry.npmjs.org']\negress='deny'\n")
        successful(i.configure({"cadence_seconds": 86400}))
        i.json("start")
        selected = i.json("policy", "setup", "--network", "recommended", "--feed", "test", "--content", "secrets-pii", "--apply")
        assert selected["activation"] == "active"
        assert selected["feed_status"]["stale"] is False
        assert i.request("a.test") == 403
        assert i.request("legitimate.test") == 200
        before = len(feed_origin.requests)
        assert i.request("legitimate.test", "-----BEGIN " + "PRIVATE KEY-----") == 403
        assert len(feed_origin.requests) == before, "blocked content reached upstream"
        assert i.request("legitimate.test", "alice@example.test") == 200, "PII must remain log-only"
        state = i.json("policy", "show")
        assert state["effective"]["budget"] == 12000
        assert state["effective"]["controls"]["credentials"]["enabled"] is True
        strict = i.json("policy", "setup", "--network", "allowlist", "--content", "keep", "--apply")
        assert strict["activation"] == "active"
        assert i.request("api.openai.com") == 200
        assert i.request("registry.npmjs.org") == 403, "starter replaced explicit denial"
        assert i.request("legitimate.test") == 403
        custom = i.root / "private-patterns.toml"
        custom.write_text("keywords=['launch-code[42]']\n# Matches launch-code[42]; does not match launch-code442.\n")
        i.json("policy", "setup", "--network", "unrestricted", "--content", "custom", "--patterns", str(custom), "--apply")
        assert i.request("legitimate.test", "launch-code[42]") == 403
        assert i.request("legitimate.test", "launch-code442") == 200
        assert i.request("a.test") == 200, "unrestricted retained setup deny rule"
        i.json("policy", "setup", "--network", "keep", "--content", "custom", "--patterns", str(custom), "--apply")
        assert len(i.json("policy", "show")["effective"]["scan_patterns"]) == 1


def test_policy_setup_preview_unattended_and_failed_acquisition_preserve_policy(feed_origin, feed_instance):
    with feed_instance() as i:
        path = i.root / "policy.toml"
        saved = path.read_bytes()
        incomplete = i.cli("policy", "setup")
        assert incomplete.returncode != 0 and "explicit --network" in incomplete.stderr
        preview = i.json("policy", "setup", "--network", "recommended", "--content", "secrets", "--preview")
        assert preview["activation"] == "preview only"
        assert not (i.root / "policy-feeds.toml").exists()
        assert i.cli("policy", "setup", "--network", "keep", "--content", "none", "--apply").returncode != 0
        assert i.configure().returncode != 0
        args = ("policy", "setup", "--network", "recommended", "--feed", "test", "--content", "none", "--apply")
        failed = i.cli(*args)
        assert failed.returncode != 0 and "policy choices were not applied" in failed.stderr
        assert path.read_bytes() == saved
        feed_origin.feed(FIRST, '"setup-stale"')
        successful(i.configure({"max_age_seconds": 1, "cadence_seconds": 86400}))
        time.sleep(1.2)
        feed_origin.reply(ENDPOINT, response(503, "text/plain", b"outage"))
        assert i.cli(*args).returncode != 0
        assert path.read_bytes() == saved


def test_policy_setup_terminal_reviews_cancels_and_applies_the_same_choices(feed_origin, feed_instance):
    with feed_instance() as i:
        i.json("start")
        path = i.root / "policy.toml"
        saved = path.read_bytes()
        with terminal(i, ["policy", "setup"]) as (process, fd, until):
            until(b"Network choice")
            os.write(fd, b"q\n")
            assert wait_terminal_exit(process, fd, bytearray(), timeout=5) == 0
        assert path.read_bytes() == saved
        with terminal(i, ["policy", "setup"]) as (process, fd, until):
            until(b"Network choice")
            os.write(fd, b"3\n")
            until(b"Content choice")
            os.write(fd, b"2\n")
            until(b"Apply these choices")
            concurrent = saved.decode() + "\n# Concurrent operator edit.\n"
            path.write_text(concurrent)
            os.write(fd, b"a\n")
            until(b"changed during review")
            assert wait_terminal_exit(process, fd, bytearray(), timeout=5) == 1
        assert path.read_text() == concurrent
        with terminal(i, ["policy", "setup"]) as (process, fd, until):
            until(b"Network choice")
            os.write(fd, b"3\n")
            until(b"Content choice")
            os.write(fd, b"3\n")
            text = until(b"Apply these choices")
            assert b"PII stays log-only" in text
            assert b"credential protection stays separate" in text
            os.write(fd, b"d\n")
            until(b"secrets")
            os.write(fd, b"a\n")
            until(b"choices are active")
            assert wait_terminal_exit(process, fd, bytearray(), timeout=5) == 0
        assert i.request("legitimate.test", "-----BEGIN " + "PRIVATE KEY-----") == 403
        assert i.request("legitimate.test", "alice@example.test") == 200
        feed_origin.feed(FIRST, '"source-review"')
        successful(i.configure({"cadence_seconds": 86400}))
        before_source = path.read_bytes()
        with terminal(i, ["policy", "setup", "--network", "recommended", "--feed", "test", "--content", "keep"]) as (process, fd, until):
            until(b"Apply these choices")
            source_path = i.root / "policy-feeds.toml"
            changed = tomlkit.parse(source_path.read_text())
            changed["sources"]["test"]["scope"] = "domain_suffix"
            source_path.write_text(tomlkit.dumps(changed))
            os.write(fd, b"a\n")
            until(b"source changed during review")
            assert wait_terminal_exit(process, fd, bytearray(), timeout=5) == 1
        assert path.read_bytes() == before_source


@pytest.mark.parametrize("endpoint,redirect", [
    ("http://feeds.test/plain", None), ("http://feeds.test/a[1-2]", None),
    ("http://feeds.test/{one,two}", None), ("http://feeds.test/query?part=[1-2]", None),
    ("http://feeds.test/start", "http://feeds.test/final[1-2]"),
    ("http://feeds.test/start", "http://feeds.test/final?part={one,two}"),
])
def test_installed_refresh_preserves_literal_initial_and_redirect_endpoints(feed_origin, feed_instance, endpoint, redirect):
    with feed_instance() as i:
        if redirect:
            feed_origin.reply(endpoint, response(302, "text/plain", b"", f"Location: {redirect}\r\n"))
            feed_origin.reply(redirect, response(200, "text/plain", FIRST))
        else:
            feed_origin.reply(endpoint, response(200, "text/plain", FIRST))
        before = len(feed_origin.feed_requests())
        result = i.configure({"endpoint": endpoint, "redirect_endpoints": [redirect] if redirect else []})
        destinations = [row.split()[1] for row in feed_origin.feed_requests()[before:]]
        assert destinations == ([endpoint, redirect] if redirect else [endpoint])
        successful(result)
        assert i.source_status()["snapshot"]["entries"] == 4


def test_installed_refresh_after_rollback_recovers_unchanged_provider_membership(feed_origin, feed_instance):
    feed_origin.conditional = True
    validators = 'ETag: "one"\r\nLast-Modified: Thu, 12 Nov 2026 10:00:00 GMT\r\n'
    feed_origin.reply(ENDPOINT, response(200, "text/plain", FIRST, validators))
    with feed_instance() as i:
        successful(i.configure({"cadence_seconds": 86400, "max_age_seconds": 8}))
        initial = i.source_status()
        validators = 'ETag: "two"\r\nLast-Modified: Fri, 13 Nov 2026 10:00:00 GMT\r\n'
        feed_origin.reply(ENDPOINT, response(200, "text/plain", SECOND, validators))
        i.json("policy", "feeds", "refresh", "test")
        second = i.snapshot()
        i.json("policy", "feeds", "refresh", "test")
        assert i.snapshot() == second, "304 replaced accepted bytes"
        last = feed_origin.feed_requests()[-1]
        assert 'If-None-Match: "two"' in last
        assert "If-Modified-Since: Fri, 13 Nov 2026 10:00:00 GMT" in last
        before_rollback = i.source_status()
        i.json("start")
        i.apply_feed()
        assert i.request("ordinary.test") == 200
        assert i.request("e.test") == 403
        i.wait_for("second snapshot expiry", lambda: i.source_status()["stale"] is True)
        assert i.request("ordinary.test") == 403
        rolled_back = i.json("policy", "feeds", "rollback", "test")["sources"]["test"]
        assert rolled_back["snapshot"] == initial["snapshot"]
        for field in ["next_refresh", "last_attempt", "last_success", "last_failure", "consecutive_failures"]:
            assert rolled_back[field] == before_rollback[field], field
        recovered = i.json("policy", "feeds", "refresh", "test")["sources"]["test"]
        assert json.loads(i.snapshot())["entries"] == ["b.test", "c.test", "d.test", "e.test"]
        assert recovered["snapshot"]["source_sha256"] == before_rollback["snapshot"]["source_sha256"]
        assert recovered["last_failure"] is None
        assert recovered["consecutive_failures"] == 0
        assert recovered["snapshot"]["evidence_first_observed_at"] == before_rollback["snapshot"]["evidence_first_observed_at"], "refetch renewed evidence age"
        assert recovered["stale"] is True
        for field in ["acquired_at", "validated_at"]:
            assert recovered["snapshot"][field] > before_rollback["snapshot"][field], field
        i.apply_feed()
        assert i.request("ordinary.test") == 403
        last = feed_origin.feed_requests()[-1]
        assert "If-None-Match:" not in last and "If-Modified-Since:" not in last
        accepted = i.snapshot()
        i.json("policy", "feeds", "refresh", "test")
        assert i.snapshot() == accepted
        last = feed_origin.feed_requests()[-1]
        assert 'If-None-Match: "two"' in last
        assert "If-Modified-Since: Fri, 13 Nov 2026 10:00:00 GMT" in last
        feed_origin.feed(b"c.test\nd.test\ne.test\nf.test\n", '"three"')
        changed = i.json("policy", "feeds", "refresh", "test")["sources"]["test"]
        assert changed["snapshot"]["evidence_first_observed_at"] == changed["snapshot"]["acquired_at"]
        assert changed["stale"] is False
        i.apply_feed()
        assert i.request("ordinary.test") == 200
        assert i.request("f.test") == 403


def test_installed_setup_refresh_retention_expiry_restart_rollback_and_recovery(feed_origin, feed_instance):
    feed_origin.feed(FIRST, '"one"')
    with feed_instance() as i:
        successful(i.configure())
        initial = i.source_status()
        assert isinstance(initial["snapshot"]["version"], str)
        assert (i.root / "policy-feeds.toml").stat().st_mode & 0o777 == 0o600
        i.json("start")
        i.apply_feed()
        for host in ["a.test", "A.TEST", "a.test."]:
            assert i.request(host) == 403
        assert i.request("e.test") == 200
        feed_origin.reply(ENDPOINT, response(304, "text/plain", b"", 'ETag: "one"\r\n'))
        count = len(feed_origin.feed_requests())
        i.wait_for("automatic conditional fetch", lambda: len(feed_origin.feed_requests()) > count)
        assert 'If-None-Match: "one"' in feed_origin.feed_requests()[-1]
        assert i.source_status()["snapshot"] == initial["snapshot"]
        feed_origin.feed(SECOND, '"two"')
        i.wait_for("changed membership activated", lambda: i.request("a.test") == 200 and i.request("e.test") == 403)
        second = i.snapshot()
        active = i.json("policy", "show")
        assert active["list_files"]["bad"]["active_snapshot"]["source_sha256"] == i.source_status()["snapshot"]["source_sha256"]
        assert active["list_files"]["bad"]["saved_matches_active"] is True
        feed_origin.reply(ENDPOINT, response(200, "text/html", b"<html>sign in</html>\n"))
        i.wait_for("failed refresh recorded", lambda: "content type" in (i.source_status()["last_failure"] or ""))
        assert i.snapshot() == second
        assert i.request("e.test") == 403
        failed = i.source_status()
        count = len(feed_origin.feed_requests())
        i.json("stop")
        i.json("start")
        time.sleep(0.35)
        assert len(feed_origin.feed_requests()) == count, "restart reset retry deadline"
        assert i.source_status()["next_refresh"] == failed["next_refresh"]
        assert i.request("e.test") == 403
        i.json("policy", "feeds", "rollback", "test")
        i.wait_for("rollback activated", lambda: i.request("a.test") == 403 and i.request("e.test") == 200)
        assert i.source_status()["snapshot"] == initial["snapshot"]
        assert i.source_status()["next_refresh"] == failed["next_refresh"]
        assert i.configure({"max_age_seconds": 1}).returncode != 0
        i.wait_for("expiry denies unknown members", lambda: i.request("ordinary.test") == 403)
        assert i.request("a.test") == 403
        assert i.source_status()["stale"] is True
        feed_origin.feed(b"b.test\nc.test\nd.test\nf.test\n", '"three"')
        successful(i.configure({"max_age_seconds": 20}))
        i.wait_for("recovery activated", lambda: i.request("f.test") == 403 and i.request("ordinary.test") == 200)
        summary = i.source_status()
        assert summary["last_failure"] is None and summary["consecutive_failures"] == 0
        for visible in [json.dumps(summary), json.dumps(i.json("policy", "show")), (i.root / "logs/proxy.log").read_text()]:
            assert "private-test-key" not in visible and "synthetic-query-secret" not in visible
        assert not any(row.startswith("GET http://f.test/") for row in feed_origin.requests)


def test_installed_download_validation_and_adopted_redirect_boundaries(feed_origin, feed_instance):
    feed_origin.feed(FIRST, '"one"')
    with feed_instance() as i:
        for name in ["hagezi", "stevenblack"]:
            result = i.cli("policy", "feeds", "example", name)
            successful(result)
            assert tomllib.loads(result.stdout)["sources"][name]["endpoint"].startswith("https://")
        successful(i.configure())
        accepted = i.snapshot()
        time.sleep(1)
        i.json("policy", "feeds", "refresh", "test")
        assert i.snapshot() == accepted, "unchanged HTTP200 renewed evidence"
        feed_origin.feed(b"# changed wrapper, unchanged evidence\na.test\nb.test\nc.test\nd.test\n", '"wrapper"')
        i.json("policy", "feeds", "refresh", "test")
        assert json.loads(i.snapshot())["evidence_first_observed_at"] == json.loads(accepted)["evidence_first_observed_at"]
        accepted = i.snapshot()
        failures = [
            ("HTML", response(200, "text/plain", b"<html>login</html>\n")),
            ("empty", response(200, "text/plain", b"# no entries\n")),
            ("truncated", b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\na.test\nb.test\n"),
            ("oversize", response(200, "text/plain", b"x" * 257)),
            ("streaming oversize", b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + b"x" * 257),
            ("churn", response(200, "text/plain", b"new.test\nunrelated.test\n")),
            ("URL", response(200, "text/plain", b"https://shared.test/one\nhttps://shared.test/two\n")),
            ("redirect", response(302, "text/plain", b"", "Location: http://unadopted.test/private\r\n")),
        ]
        for index, (name, reply) in enumerate(failures):
            feed_origin.reply(ENDPOINT, reply)
            assert i.cli("policy", "feeds", "refresh", "test").returncode != 0, name
            assert i.snapshot() == accepted, name
            status = i.source_status()
            assert isinstance(status["last_failure"], str)
            delay = status["next_refresh"] - status["last_attempt"]
            expected = 4 if index == 0 else 8
            assert expected <= delay <= expected + 4, (name, delay)
        assert not any("unadopted.test" in row for row in feed_origin.requests)
        target = "http://feeds.test/adopted-final"
        feed_origin.reply(ENDPOINT, response(302, "text/plain", b"", f"Location: {target}\r\n"))
        feed_origin.reply(target, response(200, "text/plain", SECOND, 'ETag: "two"\r\n'))
        successful(i.configure({"redirect_endpoints": [target]}))
        assert i.source_status()["snapshot"]["entries"] == 4
        assert any(target in row for row in feed_origin.feed_requests())


def test_installed_first_start_failure_recovers_automatically_without_approvals(feed_origin, feed_instance):
    with feed_instance() as i:
        assert i.configure().returncode != 0
        first = i.source_status()
        assert first["snapshot"] is None and "503" in first["last_failure"]
        i.json("start")
        i.apply_feed()
        for _ in range(3):
            assert i.request("ordinary.test") == 403
        assert "pending" not in json.dumps(i.json("approvals", "list", "--json"))
        feed_origin.feed(FIRST, '"first"')
        i.wait_for("first usable snapshot", lambda: i.request("a.test") == 403 and i.request("ordinary.test") == 200)
        assert isinstance(i.source_status()["snapshot"]["version"], str)


def test_installed_named_feed_only_fallback_refresh_preview_restart_and_rollback(feed_origin, feed_instance, tmp_path):
    with feed_instance() as i:
        policy_root = i.root / "selected-policy"
        policy_root.mkdir()
        (i.root / "policy.toml").rename(policy_root / "active.toml")
        config = i.root / "config.toml"
        config.write_text("policy_file='selected-policy/active.toml'\n" + config.read_text())
        assert i.configure({"on_stale": "retain", "max_age_seconds": 60}).returncode != 0
        i.json("start")
        candidate = tmp_path / "named-candidate.toml"
        candidate.write_text('''
[hosts.'*']
egress='allow'
unknown_creds='allow'
[checks.threat]
source_id='selected-threats'
meaning='positive means membership in this selected threat list'
subject='hostname'
result_type='finding'
influences=['advisory']
implementation_version='feed-membership-1'
configuration_version='test-1'
max_age_seconds=60
source={kind='feed',name='test'}
[[check_rules]]
name='research-warning'
host='*.test'
stage='request'
influence='advisory'
priority=0
required=true
when={op='finding',check='threat'}
on_match='deny'
on_unavailable='approval'
''')
        i.json("policy", "check", str(candidate))
        i.json("policy", "apply", str(candidate))
        for _ in range(3):
            assert i.request("a.test") == 428
        assert i.request("outside.invalid") == 200
        assert "pending" not in json.dumps(i.json("approvals", "list", "--json"))
        feed_origin.feed(FIRST, '"named-A"')
        i.wait_for("named-only first snapshot", lambda: i.request("a.test") == 403 and i.request("e.test") == 200)
        first = i.source_status()["snapshot"]
        assert not i.json("policy", "show").get("list_files")
        for host, status in [("a.test", 403), ("e.test", 200)]:
            assert i.request(host) == status
        feed_origin.feed(SECOND, '"named-B"')
        i.wait_for("named-only automatic replacement", lambda: i.request("a.test") == 200 and i.request("e.test") == 403)
        successful(i.configure({"on_stale": "retain", "cadence_seconds": 86400, "max_age_seconds": 60}))
        accepted_path = policy_root / "data/policy-feeds/test/accepted.json"
        second = accepted_path.read_bytes()
        i.wait_for("named source configuration", lambda: i.json("policy", "show")["feed_sources"]["test"]["saved_matches_active"] is True)
        active = i.json("policy", "show")
        assert active["feed_sources"]["test"]["active_snapshot"] == i.source_status()["snapshot"]
        assert active["feed_sources"]["test"]["saved_matches_active"] is True
        for host, action, status in [("a.test", "allow", 200), ("e.test", "deny", 403)]:
            path = i.root / "request.json"
            path.write_text(json.dumps({"agent": "alice", "host": host, "port": 80, "scheme": "http", "method": "GET", "path": "/"}))
            before = len(feed_origin.requests)
            preview = i.json("policy", "evaluate", str(candidate), str(path))
            assert preview["result"]["action"] == action, preview
            evidence = preview["result"]["stages"][1]["evidence"]["threat"]
            assert evidence["result"]["source"]["source_observed_at_ms"] is None
            assert evidence["feed_version"]["snapshot_version"] == i.source_status()["snapshot"]["version"]
            assert len(feed_origin.requests) == before, "offline preview contacted source/destination"
            assert i.request(host) == status
            if status == 403:
                assert not any(row.startswith(f"GET http://{host}/ ") for row in feed_origin.requests[before:])
        feed_origin.reply(ENDPOINT, response(200, "text/html", b"<html>sign in</html>\n"))
        assert i.cli("policy", "feeds", "refresh", "test").returncode != 0
        assert accepted_path.read_bytes() == second
        assert i.request("a.test") == 200 and i.request("e.test") == 403
        retry = i.source_status()["next_refresh"]
        i.json("stop")
        i.json("start")
        assert i.source_status()["next_refresh"] == retry
        assert i.request("e.test") == 403
        i.json("policy", "feeds", "rollback", "test")
        i.wait_for("named-only rollback", lambda: i.request("a.test") == 403 and i.request("e.test") == 200)
        assert i.source_status()["snapshot"] == first
        assert i.configure({"on_stale": "retain", "cadence_seconds": 86400, "max_age_seconds": 1}).returncode != 0
        i.wait_for("named fallback overrides local-list retain", lambda: i.request("a.test") == 428 and i.request("e.test") == 428)
        assert i.request("outside.invalid") == 200
        assert i.source_status()["stale"] is True
        i.json("stop")
        i.json("start")
        assert i.request("a.test") == 428 and i.request("e.test") == 428
        feed_origin.feed(b"b.test\nc.test\nd.test\nf.test\n", '"named-C"')
        successful(i.configure({"on_stale": "retain", "cadence_seconds": 86400, "max_age_seconds": 60}))
        i.wait_for("named-only recovery", lambda: i.request("f.test") == 403 and i.request("a.test") == 200)
        assert "pending" not in json.dumps(i.json("approvals", "list", "--json"))
        for visible in [json.dumps(preview), json.dumps(i.json("policy", "show")), (i.root / "logs/proxy.log").read_text()]:
            assert "private-test-key" not in visible and "synthetic-query-secret" not in visible


def test_pending_acquisition_rechecks_source_adoption_and_retains_interrupted_schedule(feed_origin, feed_instance):
    feed_origin.feed(FIRST, '"one"')
    with feed_instance() as i:
        target = "http://feeds.test/adopted-final"
        successful(i.configure({"redirect_endpoints": [target], "retry_seconds": 15, "max_retry_seconds": 30}))
        accepted = i.snapshot()
        feed_origin.reply(ENDPOINT, response(302, "text/plain", b"", f"Location: {target}\r\n"))
        feed_origin.reply(target, response(200, "text/plain", SECOND))
        feed_origin.held.set()
        count = len(feed_origin.feed_requests())
        command = [str(i.root / "bin/safeyolo"), "--instance-dir", str(i.root), "--json", "policy", "feeds", "refresh", "test"]
        with subprocess.Popen(command, env=i.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            i.wait_for("pending source request", lambda: len(feed_origin.feed_requests()) > count)
            if sys.platform == "linux":
                children = set()
                for task in Path(f"/proc/{child.pid}/task").iterdir():
                    children.update((task / "children").read_text().split())
                assert children, "pending acquisition has no transport child"
                for pid in children:
                    argv = Path(f"/proc/{pid}/cmdline").read_bytes()
                    assert b"private-test-key" not in argv and b"synthetic-query-secret" not in argv
            successful(i.configure({"redirect_endpoints": [], "retry_seconds": 15, "max_retry_seconds": 30}))
            feed_origin.held.clear()
            output = child.communicate(timeout=15)
            assert child.returncode != 0, output
        assert i.snapshot() == accepted
        assert not any(target in row for row in feed_origin.feed_requests())
        feed_origin.feed(FIRST, '"one"')
        i.json("policy", "feeds", "refresh", "test")
        current = i.snapshot()
        feed_origin.held.set()
        count = len(feed_origin.feed_requests())
        with subprocess.Popen(command, env=i.environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
            i.wait_for("request before interruption", lambda: len(feed_origin.feed_requests()) > count)
            pending = i.source_status()
            assert pending["attempt_pending_or_interrupted"] is True
            child.kill()
            child.wait(timeout=5)
        feed_origin.held.clear()
        assert i.snapshot() == current
        assert i.source_status()["next_refresh"] == pending["next_refresh"]
        i.json("start")
        time.sleep(0.35)
        assert len(feed_origin.feed_requests()) == count + 1, "restart replayed interrupted acquisition"


def test_feed_setup_and_candidate_check_keep_the_selected_policy_directory(feed_origin, feed_instance, tmp_path):
    feed_origin.feed(FIRST, '"one"')
    with feed_instance() as i:
        config = i.root / "config.toml"
        initial = config.read_text()
        config.write_text("invalid config\n")
        successful(i.cli("policy", "feeds", "--help"))
        successful(i.cli("policy", "feeds", "example", "hagezi"))
        directory = i.root / "policy"
        directory.mkdir()
        (i.root / "policy.toml").rename(directory / "current.toml")
        config.write_text("policy_file='policy/current.toml'\n" + initial)
        successful(i.configure())
        assert i.json("policy", "feeds", "status")["policy_directory"] == str(directory)
        assert (directory / "policy-feeds.toml").is_file()
        assert not (i.root / "policy-feeds.toml").exists()
        candidate = tmp_path / "outside-candidate.toml"
        (tmp_path / "local-hosts.txt").write_text("local.test\n")
        candidate.write_text("[lists]\nbad={feed='test'}\nlocal='local-hosts.txt'\n[hosts]\n'$bad'={egress='deny'}\n'$local'={egress='deny'}\n")
        successful(i.cli("policy", "check", str(candidate)))
