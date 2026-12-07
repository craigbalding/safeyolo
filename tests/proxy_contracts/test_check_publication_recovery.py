"""Real named jobs, Gateway transport and native acceptance against an owned provider.

Run on Linux with SAFEYOLO_PUBLICATION_JOB_ROOT naming a disposable prepared
instance with the selected shared guest and complete bundled runsc. The tests
read its runtime inputs and keep their policy, credentials and Coord separate.
No external provider is contacted. Synthetic signing keys stay in pytest scratch.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import tomlkit
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from tests.blackbox.harness.sinkhole_parent import Parent, Request
from tests.proxy_contracts.harness import request
from tests.proxy_contracts.test_check_publication_work import publication_factory, publication_settings
from tests.proxy_contracts.test_native_policy_cli import AGENT_TOKEN, native_instance, restarted_proxy

pytestmark = pytest.mark.skipif(
    not os.environ.get("SAFEYOLO_PUBLICATION_JOB_ROOT"),
    reason="requires an explicitly selected prepared Linux process-job instance; no runtime build or download",
)


class GitHubResponse(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass  # Requests are retained as bounded structured observations below.

    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def respond(self):
        provider = self.server
        path = urlsplit(self.path).path
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = json.loads(raw) if raw else None
        # Never retain Authorization (including the synthetic JWT).
        provider.calls.append({"method": self.command, "path": path, "body": body})
        status = 200
        if self.command == "POST" and path == "/app/installations/8/access_tokens":
            assert body == {"repositories": ["repo"], "permissions": {"checks": "write"}}
            status = 201
            result = {"token": "ghs_" + "synthetic0" * 4, "expires_at":
                      (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                      "repositories": [{"full_name": "owner/repo"}], "permissions": {"checks": "write"}}
        elif self.command == "GET" and path == "/repos/owner/repo/pulls/42":
            result = {"number": 42, "head": {"sha": provider.head},
                      "base": {"sha": provider.base, "repo": {"full_name": "owner/repo"}},
                      "state": "open", "body": "owned fixture"}
        elif self.command == "POST" and path == "/repos/owner/repo/check-runs":
            assert body["name"] == "Extra check"
            assert body["head_sha"] == provider.head
            result = {**body, "id": len(provider.runs) + 1, "app": {"id": 7}}
            provider.runs.append(result)
            if provider.hold_post:
                provider.reached.set()
                assert provider.release.wait(30), "test did not release its pending provider response"
            if provider.drop_reply:
                # The provider committed the effect; only its acknowledgment is lost.
                provider.drop_reply = False
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
                return
            status = 201
        elif self.command == "GET" and path.startswith("/repos/owner/repo/check-runs/"):
            identifier = int(path.rsplit("/", 1)[1])
            result = next(run for run in provider.runs if run["id"] == identifier)
        elif self.command == "GET" and path.startswith("/repos/owner/repo/commits/"):
            result = {"total_count": len(provider.runs), "check_runs": provider.runs[-1:]}
        else:
            raise AssertionError((self.command, path, body))
        payload = json.dumps(result).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)


@contextmanager
def synthetic_github(directory, head, base):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.github.com")])
    now = datetime.now(UTC)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("api.github.com")]), False)
                   .sign(key, hashes.SHA256()))
    pem = directory / "provider.pem"
    pem.touch(mode=0o600)
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()) + certificate.public_bytes(serialization.Encoding.PEM))
    ca = directory / "provider-ca.pem"
    ca.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    provider = ThreadingHTTPServer(("127.0.0.1", 0), GitHubResponse)
    provider.socket = context.wrap_socket(provider.socket, server_side=True)
    provider.head, provider.base = head, base
    provider.calls, provider.runs, provider.errors = [], [], []
    provider.reached, provider.release = threading.Event(), threading.Event()
    provider.hold_post = provider.drop_reply = False

    def record_error(_request, _address):
        provider.errors.append(sys.exception())

    provider.handle_error = record_error

    class GitHubParent(Request):
        def _peer(self, host, port, *, tls_origin):
            assert tls_origin and host == "api.github.com" and port == 443, (host, port)
            return socket.create_connection(provider.server_address, timeout=5), False

    parent = Parent(None, None, request_handler=GitHubParent)
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (provider, parent)]
    for thread in threads:
        thread.start()
    try:
        yield provider, f"http://127.0.0.1:{parent.server_port}", ca
    finally:
        provider.release.set()
        for server in (parent, provider):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=5)
            assert not thread.is_alive()
        # Preserve nonsecret observations even when fixture setup fails.
        (directory / "provider-observations.json").write_text(json.dumps(
            {"calls": provider.calls, "check_runs": provider.runs}, indent=2) + "\n")
        assert not provider.errors, provider.errors


def action(work, name, **fields):
    return {"action": name, "work_id": work["work_id"], "expected_version": work["version"],
            "expected_generation": work["claim_generation"], **fields}


def work_api(instance, agent="alice", body=None, work_id=None, status=200):
    path = "/api/coord/rooms/owned/work" + ("?work_id=" + work_id if work_id else "")
    observed, _, raw = request(instance.paths[agent], "http://_safeyolo.proxy.internal" + path,
                               method="POST" if body else "GET", body=json.dumps(body).encode() if body else None,
                               headers={"Authorization": f"Bearer {AGENT_TOKEN}"}, timeout=120)
    assert observed == status, (observed, raw)
    return json.loads(raw)


def current_work(instance, work):
    return work_api(instance, work_id=work["work_id"])


def independent_review(instance, work):
    work = current_work(instance, work)
    work = work_api(instance, body=action(work, "complete"))["work"]
    check = work_api(instance, work_id=work["factory"]["current_checks"][0])
    check = work_api(instance, "bob", action(check, "claim"))["work"]
    work_api(instance, "bob", action(check, "answer_check", verdict="approve", summary="independent fixture review",
                                     evidence_refs=[]))
    return current_work(instance, work)


def approve(instance, work, status=200):
    work = current_work(instance, work)
    return work_api(instance, "bob", action(work, "decide_acceptance", expected_target_generation=work["target_generation"],
                    expected_requirements_version=work["acceptance_requirements"]["version"], verdict="approve",
                    summary="exact-output independent decision"), status=status)


def reconcile(instance, work):
    work = current_work(instance, work)
    work_api(instance, body=action(work, "resolve_action", obligation_id="required_publication", outcome="pending",
                                 summary="inspect the retained synthetic provider result", evidence_refs=["fixture:provider"]))
    return current_work(instance, work)


@contextmanager
def publication_work(directory, *, positive=True):
    settings, service = publication_settings(directory, "available")
    # Author stable contract metadata before the first policy compilation.
    # Grant-store initialization otherwise fills these fields only on disk,
    # making a later restart observe a different authority from the first run.
    for gate in ("metadata", "publisher"):
        binding = settings["agents"]["gate:" + gate]["contract_bindings"][0]
        binding.update(binding_id="cbs_fixture_" + gate, created="2026-12-01T00:00:00Z")
    # The credential guard also checks the provider token's type/destination;
    # Gateway operation grants do not replace that distinct host permission.
    settings["hosts"]["api.github.com"]["allow"] = ["github:*"]
    check = settings["checks"]["extra"]
    spec = Path(check["source"]["spec"])
    definition = json.loads(spec.read_text())
    definition.update(timeout_seconds=30, memory_mb=256, network=False)
    spec.write_text(json.dumps(definition))
    check["source"]["spec_sha256"] = hashlib.sha256(spec.read_bytes()).hexdigest()
    check["source"]["limits"]["timeout_ms"] = 90000
    check["max_age_seconds"] = 600
    script = directory / "harmless.py"
    script.write_text('import json, os\nfrom pathlib import Path\n'
                      'assert not any(k in os.environ for k in ("GITHUB_TOKEN", "GH_TOKEN"))\n'
                      'assert not Path("/input/synthetic-app.pem").exists()\n'
                      f'print(json.dumps({{"finding":{{"kind":"finding","positive":{positive!r}}}}}))\n')
    check["publication"]["files"]["harmless.py"]["sha256"] = hashlib.sha256(script.read_bytes()).hexdigest()
    git = directory / "objects.git"
    subprocess.run(["git", "init", "--bare", "-q", str(git)], check=True)
    tree = subprocess.check_output(["git", "--git-dir", str(git), "mktree"], input=b"").strip().decode()
    identity = dict(os.environ, GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.test",
                    GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.test")
    base = subprocess.check_output(["git", "--git-dir", str(git), "commit-tree", tree, "-m", "base"], env=identity).strip().decode()
    head = subprocess.check_output(["git", "--git-dir", str(git), "commit-tree", tree, "-p", base, "-m", "head"], env=identity).strip().decode()
    next_head = subprocess.check_output(["git", "--git-dir", str(git), "commit-tree", tree, "-p", head, "-m", "next"], env=identity).strip().decode()
    check["publication"]["git"] = str(git)
    factory = publication_factory(directory)
    configuration = {"tls_ca_file": "certs/mitmproxy-ca.pem"}
    prepared = Path(os.environ["SAFEYOLO_PUBLICATION_JOB_ROOT"]).resolve(strict=True)
    saved = tomllib.loads((prepared / "config.toml").read_text())
    if "linux" in saved:
        configuration["linux"] = saved["linux"]
    with synthetic_github(directory, head, base) as (provider, parent, ca), native_instance(
        directory, source=tomlkit.dumps(settings), source_fixture=True, link_binaries=True, guest_assets=False,
        agent_api=True, services=True, service_sources={"github.yaml": service}, parent_proxy=parent,
        extra_config=tomlkit.dumps({**configuration, "upstream_ca_file": str(ca)}),
    ) as instance, ExitStack() as cleanup:
        provider.next_head = next_head
        # PATH is deliberately limited by native_instance. Supply the actual
        # host tools used by the product, without replacing their behavior.
        for name in ("git", "newuidmap", "newgidmap", "getent", "setfacl", "unshare", "tail", "nsenter", "ip", "tar"):
            executable = shutil.which(name)
            assert executable, f"prepared process-job host requires {name}"
            (instance.root / "bin" / name).symlink_to(executable)
        assert prepared != instance.root
        # Individual runtime links keep fixture teardown from mutating a
        # shared libexec directory through a directory symlink.
        (instance.root / "libexec").mkdir(exist_ok=True)
        for entry in (prepared / "libexec").iterdir():
            (instance.root / "libexec" / entry.name).symlink_to(entry.resolve())
        for name in ("share", "host", "package-info", "SHA256SUMS", "lib"):
            source = prepared / name
            if source.exists():
                (instance.root / name).symlink_to(source.resolve())
        key = directory / "synthetic-app.pem"
        subprocess.run(["openssl", "genrsa", "-out", str(key), "2048"], check=True, capture_output=True, timeout=15)
        permissions = directory / "permissions.json"
        permissions.write_text('{"checks":"write"}\n')
        setup = instance.cli("credentials", "add", "host-app", "--type", "github_app", "--app-id", "7", "--installation-id", "8",
                             "--repository", "owner/repo", "--permissions-file", str(permissions),
                             "--client-secret-file", str(key), "--storage", "local")
        assert setup.returncode == 0, setup.stderr
        instance.environment["SAFEYOLO_NATS_TEST_INSTANCE"] = "publication-" + directory.name
        binary = os.environ["SAFEYOLO_COORD_NATS_BINARY"]
        instance.cli("coord", "start", "--binary", binary).check_returncode()
        cleanup.callback(lambda: instance.cli("coord", "stop").check_returncode())
        for arguments in (("room", "create", "owned"), ("grant", "owned", "alice"), ("grant", "owned", "bob")):
            result = instance.cli("coord", *arguments)
            assert result.returncode == 0, result.stderr
        result = instance.cli("factory", "approve", str(factory), "--yes")
        assert result.returncode == 0, result.stderr
        work = work_api(instance, body={"action": "create", "title": "additional adopted publisher",
                        "external_ref": "https://github.com/owner/repo/issues/1",
                        "assignee": {"kind": "agent", "id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
                        "operation_id": "create-output"})["work"]
        work = work_api(instance, body=action(work, "claim"))["work"]
        publication = action(work, "publish_output", expected_target_generation=0,
                             target_ref="https://github.com/owner/repo/pull/42/commits/" + head,
                             execution_outcome="succeeded", summary="owned output", operation_id="publish-output")
        yield instance, provider, work, publication, settings


@pytest.fixture
def publication_directory(tmp_path_factory):
    # Native delegated listeners have the platform's Unix socket path bound.
    # A short case directory also permits a readable caller-selected basetemp.
    return tmp_path_factory.mktemp("p")


@pytest.mark.parametrize("positive", [True, False], ids=["qualifying", "failing"])
def test_native_publication_receipt_controls_independent_acceptance(publication_directory, positive):
    with publication_work(publication_directory, positive=positive) as (instance, provider, work, publication, _settings):
        work_api(instance, body=publication)
        work = current_work(instance, work)
        observation = next(o for o in work["acceptance_status"]["obligations"] if o["kind"] == "automatic_check")
        assert len(provider.runs) == 1, observation
        evidence = work["automatic"][0]["evidence"]
        assert evidence["execution"]["outcome"] == {"kind": "exit", "code": 0}, evidence
        assert evidence["result"]["finding"] == {"kind": "finding", "positive": positive}
        assert provider.runs[0]["conclusion"] == ("success" if positive else "failure")
        receipt = work["automatic"][0]["evidence"]["execution"]["publication"]
        assert receipt["check_run_id"] == provider.runs[0]["id"]
        assert receipt["verifier_qualified"] is positive
        assert work["acceptance_status"]["state"] == "pending", "independent review is still required"
        work_api(instance, body=publication)
        work_api(instance, body={**publication, "summary": "different input under the same ID"}, status=409)
        assert len(provider.runs) == 1
        work = independent_review(instance, work)
        approve(instance, work, status=200 if positive else 409)
        assert current_work(instance, work)["state"] == "done"
        assert len(provider.runs) == 1
        if positive:
            assert current_work(instance, work)["acceptance_status"]["state"] == "accepted"
            old_check = work["factory"]["current_checks"][0]
            work = current_work(instance, work)
            work = work_api(instance, body=action(work, "continue", reason="next immutable output",
                            evidence_refs=["fixture:next-head"], operation_id="continue-output"))["work"]
            assert current_work(instance, work)["acceptance_status"]["state"] == "pending"
            assert work["automatic"][0]["claim_generation"] != work["claim_generation"]
            provider.head = provider.next_head
            work_api(instance, body=action(work, "publish_output", expected_target_generation=1,
                        target_ref="https://github.com/owner/repo/pull/42/commits/" + provider.head,
                        execution_outcome="succeeded", summary="replacement output", operation_id="replace-output"))
            work = current_work(instance, work)
            replacement = work["automatic"][0]["evidence"]["execution"]["publication"]
            assert replacement["invocation_id"] != receipt["invocation_id"]
            assert replacement["subject"]["head_sha"] == provider.next_head
            assert work_api(instance, work_id=old_check)["review_status"]["subject_current"] is False
            work = independent_review(instance, work)
            approve(instance, work)
            assert len(provider.runs) == 2


@pytest.mark.parametrize("change", ["head", "authority"])
def test_native_publication_revalidates_changes_during_provider_io(publication_directory, change):
    with publication_work(publication_directory) as (instance, provider, work, publication, settings), ThreadPoolExecutor() as pool:
        provider.hold_post = True
        pending = pool.submit(work_api, instance, body=publication)
        try:
            deadline = time.monotonic() + 90
            while not provider.reached.wait(0.02):
                if pending.done():
                    pending.result()
                    pytest.fail(str(current_work(instance, work)["automatic"][0]["detail"]))
                assert time.monotonic() < deadline, "publication did not reach the synthetic provider"
            if change == "head":
                provider.head = "2" * 40
            else:
                settings["checks"]["extra"]["configuration_version"] = "revoked-during-provider-io"
                instance.apply(tomlkit.dumps(settings))
        finally:
            provider.release.set()
        pending.result(timeout=30)
        assert len(provider.runs) == 1, "the already reached provider effect is retained"
        work = independent_review(instance, work)
        approve(instance, work, status=409)
        assert current_work(instance, work)["acceptance_status"]["state"] == "pending"
        assert len(provider.runs) == 1


def test_native_publication_lost_ack_reconciles_after_restart_without_second_create(publication_directory):
    with publication_work(publication_directory) as (instance, provider, work, publication, _settings):
        provider.drop_reply = True
        work_api(instance, body=publication)
        work = current_work(instance, work)
        assert len(provider.runs) == 1
        evidence = work["automatic"][0]["evidence"]
        assert evidence["execution"]["publication_state"] == "uncertain"
        invocation = evidence["execution"]["publication_invocation_id"]
        assert provider.runs[0]["external_id"] == invocation
        work = independent_review(instance, work)
        approve(instance, work, status=409)
        authority = work["automatic"][0]["policy_hash"]
        with restarted_proxy(instance):
            work = reconcile(instance, work)
            assert work["automatic"][0]["policy_hash"] == authority, "restart must retain the authored authority"
            receipt = work["automatic"][0]["evidence"]["execution"]["publication"]
            assert receipt["invocation_id"] == invocation
            assert receipt["check_run_id"] == provider.runs[0]["id"]
            approve(instance, work)
            assert len(provider.runs) == 1


def test_native_publication_confirmed_effect_survives_failed_work_commit(publication_directory):
    with publication_work(publication_directory) as (instance, provider, work, publication, _settings):
        database = instance.root / "data/coord/v0.db"
        # Fail only the protected local result revision, leaving the publication
        # ledger intact. This is a real SQLite failure in the disposable instance.
        with sqlite3.connect(database) as connection:
            connection.execute("""CREATE TRIGGER fail_publication_result BEFORE INSERT ON coord_work_revisions
                WHEN json_extract(NEW.document_json,'$.automatic[0].state')='satisfied'
                BEGIN SELECT RAISE(ABORT,'controlled publication Work commit failure'); END""")
        try:
            result = work_api(instance, body=publication)
            assert len(provider.runs) == 1
            assert "controlled publication Work commit failure" in result["automatic_error"]["error"]
            with sqlite3.connect(database) as connection:
                rows = connection.execute("SELECT outcome_json FROM coord_operations WHERE operation_type=?",
                                          ("github.check.publication",)).fetchall()
            retained = [json.loads(row[0]) for row in rows]
            confirmed = next(row for row in retained if row["state"] == "confirmed")
            assert confirmed["receipt"]["check_run_id"] == provider.runs[0]["id"]
        finally:
            with sqlite3.connect(database) as connection:
                connection.execute("DROP TRIGGER fail_publication_result")
        work = reconcile(instance, work)
        assert work["automatic"][0]["evidence"]["execution"]["publication"]["invocation_id"] == confirmed["id"]
        work = independent_review(instance, work)
        approve(instance, work)
        assert len(provider.runs) == 1
