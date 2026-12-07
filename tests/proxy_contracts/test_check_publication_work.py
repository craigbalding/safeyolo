"""Exercise native required publication with unavailable credentials and settled execution."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from contextlib import ExitStack

import tomlkit

from tests.proxy_contracts.scenarios import origin_server
from tests.proxy_contracts.test_native_policy_cli import native_instance


def test_native_publication_requirement_holds_acceptance_without_holding_completion(tmp_path):
    script = tmp_path / "harmless.py"
    script.write_text('print(\'{"finding":{"kind":"finding","positive":true}}\')\n')
    job = tmp_path / "job.json"
    job.write_text(json.dumps({"engine": {"kind": "platform"}, "gate_id": "verifier", "argv": ["/usr/bin/python3", "/input/checks/harmless.py"],
        "timeout_seconds": 10, "max_input_bytes": 1048576, "max_input_entries": 1000, "retain_bytes": 4096}))
    check = {"source_id": "extra", "meaning": "fixture verifier", "subject": "value", "result_type": "finding", "influences": ["hard_exclusion"],
        "implementation_version": "fixture", "configuration_version": "fixture", "max_age_seconds": 60,
        "source": {"kind": "job", "spec": str(job), "spec_sha256": hashlib.sha256(job.read_bytes()).hexdigest(), "effects": "passive",
            "limits": {"timeout_ms": 15000, "max_input_bytes": 1048576, "max_output_bytes": 4096, "max_concurrent": 1, "max_pending": 1, "max_cached": 0}},
        "publication": {"binding": {"repository": "owner/repo", "check_name": "Extra check", "app_id": 7, "installation_id": 8,
            "gate_id": "publisher", "read_gate_id": "metadata", "service": "github", "read_capability": "read_checks", "write_capability": "publish_checks"},
            "git": str(tmp_path), "files": {"harmless.py": {"path": str(script), "sha256": hashlib.sha256(script.read_bytes()).hexdigest()}}}}
    binding = {"name": "required_publication", "room": "owned", "factory": "example", "boundary": "publish_check", "job": "extra",
        "repository": "owner/repo", "input": "published_work", "on_failure": "hold", "retry": "never", "require": {"op": "finding", "check": "extra"}}
    policy = tomlkit.dumps({"agents": {"alice": {"agent_id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, "bob": {"agent_id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}},
        "hosts": {"*": {"egress": "deny"}}, "checks": {"extra": check}, "work_bindings": [binding]})
    role = tmp_path / "role.md"
    role.write_text("Use native Work; independently inspect the exact output.\n")
    factory = tmp_path / "factory.toml"
    factory.write_text('''schema="safeyolo.factory/v1"
name="example"
room="owned"
[roles.producer]
agent="alice"
contract="role.md"
[roles.reviewer]
agent="bob"
contract="role.md"
[operator_input]
to="reviewer"
types=["DIRECTION"]
[work]
creators=["producer"]
authorities=["reviewer"]
deciders=["reviewer"]
independent=true
[[work.checks]]
reviewer="reviewer"
criterion="Inspect this exact output"
independent=true
''')
    with origin_server() as parent, native_instance(tmp_path, source=policy, agent_api=True, source_fixture=True, link_binaries=True, guest_assets=False,
                                                   parent_proxy=f"http://127.0.0.1:{parent.server_port}") as instance, ExitStack() as cleanup:
        instance.environment["SAFEYOLO_NATS_TEST_INSTANCE"] = f"check-publication-{tmp_path.name}"
        start_arguments = ["coord", "start"]
        if binary := os.environ.get("SAFEYOLO_COORD_NATS_BINARY"):
            start_arguments += ["--binary", binary]
        started = instance.cli(*start_arguments)
        assert started.returncode == 0, started.stderr
        cleanup.callback(lambda: instance.cli("coord", "stop").check_returncode())
        for args in (("room", "create", "owned"), ("grant", "owned", "alice"), ("grant", "owned", "bob")):
            result = instance.cli("coord", *args)
            assert result.returncode == 0, result.stderr
        result = instance.cli("factory", "approve", str(factory), "--yes")
        assert result.returncode == 0, result.stderr
        path = "/api/coord/rooms/owned/work"

        def mutate(agent, body, status=200):
            return instance.agent_api(agent, path, method="POST", body=body, status=status)

        def read(work_id):
            return instance.agent_api("alice", path + "?work_id=" + work_id)

        def action(work, name, **fields):
            return {"action": name, "work_id": work["work_id"], "expected_version": work["version"],
                "expected_generation": work["claim_generation"], **fields}

        work = mutate("alice", {"action": "create", "title": "owned check fixture", "external_ref": "https://github.com/owner/repo/issues/1",
            "assignee": {"kind": "agent", "id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, "operation_id": "create-bound-output"})["work"]
        assert work["factory"]["reference"]["name"] == "example", "omitted Factory cannot bypass publication scope"
        work = mutate("alice", action(work, "claim"))["work"]
        work = mutate("alice", action(work, "publish_output", expected_target_generation=0,
            target_ref="https://github.com/owner/repo/pull/42/commits/" + "1" * 40, execution_outcome="succeeded", summary="fixture output"))["work"]
        work = read(work["work_id"])
        assert work["automatic"][0]["binding"]["boundary"] == "publish_check"
        assert work["acceptance_status"]["state"] == "pending"
        work = mutate("alice", action(work, "complete", short_result="execution settled while publication is unavailable"))["work"]
        assert work["state"] == "done"
        check_work = read(work["factory"]["current_checks"][0])
        check_work = mutate("bob", action(check_work, "claim"))["work"]
        mutate("bob", action(check_work, "answer_check", verdict="approve", summary="fixture independent review", evidence_refs=[]))
        work = read(work["work_id"])
        response = mutate("bob", action(work, "decide_acceptance", expected_target_generation=1,
            expected_requirements_version=work["acceptance_requirements"]["version"], verdict="approve", summary="publication must hold acceptance"), status=409)
        assert "requirement" in response["error"] or "publication" in response["error"]
        mutate("alice", action(work, "resolve_action", obligation_id="required_publication", outcome="completed",
            summary="a caller cannot certify publication", evidence_refs=[]), status=400)
        assert read(work["work_id"])["state"] == "done"
        assert parent.accepts == 0, "missing grants must contact no provider"

        # Adoption also covers already-published issue Work without Factory metadata.
        unbound = tomlkit.parse(policy)
        del unbound["work_bindings"]
        instance.apply(tomlkit.dumps(unbound))
        existing = mutate("alice", {"action": "create", "title": "pre-adoption output",
            "external_ref": "https://github.com/owner/repo/issues/2", "operation_id": "create-pre-adoption"})["work"]
        assert existing["factory"] is None
        existing = mutate("alice", action(existing, "claim"))["work"]
        existing = mutate("alice", action(existing, "publish_output", expected_target_generation=0,
            target_ref="https://github.com/owner/repo/pull/42/commits/" + "1" * 40, execution_outcome="succeeded", summary="existing output"))["work"]
        existing = mutate("alice", action(existing, "complete"))["work"]
        instance.apply(policy)
        existing = read(existing["work_id"])
        existing = mutate("alice", action(existing, "resolve_action", obligation_id="required_publication", outcome="pending",
            summary="evaluate current adopted requirement", evidence_refs=[]))["work"]
        assert existing["state"] == "done" and existing["automatic"][0]["binding"]["boundary"] == "publish_check"


def test_native_app_setup_keeps_key_in_the_encrypted_host_store(tmp_path):
    with native_instance(tmp_path, source_fixture=True, link_binaries=True, guest_assets=False) as instance:
        key = tmp_path / "synthetic-app.pem"
        subprocess.run(["openssl", "genrsa", "-out", str(key), "2048"], check=True, capture_output=True, timeout=15)
        permissions = tmp_path / "permissions.json"
        permissions.write_text('{"checks":"write"}\n')
        setup = instance.cli("credentials", "add", "host-app", "--type", "github_app", "--app-id", "7", "--installation-id", "8",
            "--repository", "owner/repo", "--permissions-file", str(permissions), "--client-secret-file", str(key), "--storage", "local")
        assert setup.returncode == 0, setup.stderr
        assert key.read_text().strip() not in setup.stdout + setup.stderr
        metadata = instance.cli("credentials", "list")
        assert metadata.returncode == 0, metadata.stderr
        assert '"github_app"' in metadata.stdout and "PRIVATE KEY" not in metadata.stdout
        assert b"PRIVATE KEY" not in (instance.root / "data/credentials.enc").read_bytes()
