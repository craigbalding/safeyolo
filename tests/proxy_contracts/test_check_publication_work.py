"""Exercise native publication custody, output identity and execution settlement."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from contextlib import ExitStack
from pathlib import Path

import pytest
import tomlkit
import yaml

from tests.proxy_contracts.scenarios import origin_server
from tests.proxy_contracts.test_native_policy_cli import native_instance


def publication_settings(tmp_path, dependency):
    script = tmp_path / "harmless.sh"
    script.write_text('printf \'%s\\n\' \'{"finding":{"kind":"finding","positive":true}}\'\n')
    job = tmp_path / "job.json"
    job.write_text(json.dumps({"engine": {"kind": "platform"}, "gate_id": "verifier", "argv": ["/bin/bash", "/input/checks/harmless.sh"],
        "timeout_seconds": 10, "max_input_bytes": 1048576, "max_input_entries": 1000, "retain_bytes": 4096}))
    check = {"source_id": "extra", "meaning": "fixture verifier", "subject": "value", "result_type": "finding", "influences": ["hard_exclusion"],
        "implementation_version": "fixture", "configuration_version": "fixture", "max_age_seconds": 60,
        "source": {"kind": "job", "spec": str(job), "spec_sha256": hashlib.sha256(job.read_bytes()).hexdigest(), "effects": "passive",
            "limits": {"timeout_ms": 15000, "max_input_bytes": 1048576, "max_output_bytes": 4096, "max_concurrent": 1, "max_pending": 1, "max_cached": 0}},
        "publication": {"binding": {"repository": "owner/repo", "check_name": "Extra check", "app_id": 7, "installation_id": 8,
            "gate_id": "publisher", "read_gate_id": "metadata", "service": "github", "read_capability": "read_checks", "write_capability": "publish_checks"},
            "git": str(tmp_path), "files": {"harmless.sh": {"path": str(script), "sha256": hashlib.sha256(script.read_bytes()).hexdigest()}}}}
    binding = {"name": "required_publication", "room": "owned", "factory": "example", "boundary": "publish_check", "job": "extra",
        "repository": "owner/repo", "input": "published_work", "on_failure": "hold", "retry": "never", "require": {"op": "finding", "check": "extra"}}
    settings = {"agents": {"alice": {"agent_id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, "bob": {"agent_id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}},
        "hosts": {"*": {"egress": "deny"}}, "checks": {"extra": check}, "work_bindings": [binding]}
    service_source = (Path(__file__).resolve().parents[2] / "cli/src/safeyolo/services/github.yaml").read_text()
    if dependency != "missing":
        service = yaml.safe_load(service_source)
        egress = "allow" if dependency == "available" else "deny"
        settings["hosts"]["api.github.com"] = {"service": "github", "egress": egress}
        for gate, capability, values in (("metadata", "read_checks", {"owner": "owner", "repository": "repo"}),
                                         ("publisher", "publish_checks", {"owner": "owner", "repository": "repo", "check_name": "Extra check"})):
            contract = service["capabilities"][capability]["contract"]
            settings["agents"]["gate:" + gate] = {
                "services": {"github": {"capability": capability, "token": "host-app"}},
                "hosts": {"api.github.com": {"egress": egress, "allow": ["github:" + capability]}},
                "contract_bindings": [{"service": "github", "capability": capability, "template": contract["template"], "bound_values": values,
                                       "grantable_operations": [operation["name"] for operation in contract["operations"]]}]}
    return settings, service_source


def publication_factory(tmp_path):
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
    return factory


@pytest.mark.parametrize("dependency", ["missing", "network_denied"])
def test_native_publication_requirement_holds_acceptance_without_holding_completion(tmp_path, dependency):
    settings, service_source = publication_settings(tmp_path, dependency)
    settings["checks"]["extra"]["invokers"] = ["alice"]
    policy = tomlkit.dumps(settings)
    factory = publication_factory(tmp_path)
    with origin_server() as parent, native_instance(tmp_path, source=policy, agent_api=True, source_fixture=True, link_binaries=True, guest_assets=False,
                                                   services=dependency == "network_denied", service_sources={"github.yaml": service_source} if dependency == "network_denied" else None,
                                                   extra_config='tls_ca_file="certs/mitmproxy-ca.pem"\n',
                                                   parent_proxy=f"http://127.0.0.1:{parent.server_port}") as instance, ExitStack() as cleanup:
        if dependency == "network_denied":
            key = tmp_path / "synthetic-app.pem"
            subprocess.run(["openssl", "genrsa", "-out", str(key), "2048"], check=True, capture_output=True, timeout=15)
            permissions = tmp_path / "permissions.json"
            permissions.write_text('{"checks":"write"}\n')
            setup = instance.cli("credentials", "add", "host-app", "--type", "github_app", "--app-id", "7", "--installation-id", "8",
                "--repository", "owner/repo", "--permissions-file", str(permissions), "--client-secret-file", str(key), "--storage", "local")
            assert setup.returncode == 0, setup.stderr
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
        invocation = {"check": "extra", "subject": {"kind": "value", "value": json.dumps({
            "target_ref": "https://github.com/owner/repo/pull/42/commits/" + "1" * 40})}}
        for field in ("spec", "argv", "repository", "check_name", "app_id", "credential", "evidence", "result"):
            rejected = instance.agent_api("alice", "/checks/invoke", method="POST",
                body={**invocation, field: "caller replacement"}, status=400)
            assert "only an adopted check name and typed subject" in rejected["error"]
        instance.agent_api("bob", "/checks/invoke", method="POST", body=invocation, status=403)
        assert parent.accepts == 0
        publication = action(work, "publish_output", expected_target_generation=0,
            target_ref="https://github.com/owner/repo/pull/42/commits/" + "1" * 40, execution_outcome="succeeded",
            summary="fixture output", operation_id="publish-bound-output")
        work = mutate("alice", publication)["work"]
        work = read(work["work_id"])
        assert work["automatic"][0]["binding"]["boundary"] == "publish_check"
        subject = json.loads(work["automatic"][0]["subject"]["value"])
        assert subject["requirements_version"] == work["acceptance_requirements"]["version"]
        assert work["acceptance_status"]["state"] == "pending"
        observed = next(o for o in work["acceptance_status"]["obligations"] if o["kind"] == "automatic_check")
        assert observed["detail"] == work["automatic"][0]["detail"]
        assert "authority changed" not in observed["detail"]
        if dependency == "missing":
            assert "missing adopted publication dependency grant" in observed["detail"]
            assert "restore the required input or access" in observed["recovery"]
        else:
            refusal = observed["result"]["execution"]["publication_refusal"]
            assert refusal["status"] == 403 and refusal["before_egress"] is True
            assert refusal["method"] == "GET"
            assert "Access denied" in observed["detail"]
            assert "denied access" in observed["recovery"]
        shown = instance.cli("coord", "work", "show", "owned", work["work_id"])
        assert shown.returncode == 0, shown.stderr
        shown_work = json.loads(shown.stdout)
        shown_work = shown_work.get("work", shown_work)
        shown_observation = next(o for o in shown_work["acceptance_status"]["obligations"] if o["kind"] == "automatic_check")
        assert shown_observation["detail"] == observed["detail"]
        human = instance.cli("coord", "work", "show", "owned", work["work_id"], json_output=False)
        assert human.returncode == 0, human.stderr
        assert observed["detail"] in human.stdout
        assert observed["recovery"] in human.stdout
        replay = mutate("alice", publication)["work"]
        assert replay["target_generation"] == 1
        assert replay["factory"]["current_checks"] == work["factory"]["current_checks"]
        mutate("alice", {**publication, "summary": "changed input under the same operation"}, status=409)
        assert read(work["work_id"])["version"] == work["version"]
        work = mutate("alice", action(work, "complete", short_result="execution settled while publication is unavailable"))["work"]
        assert work["state"] == "done"
        check_work = read(work["factory"]["current_checks"][0])
        check_work = mutate("bob", action(check_work, "claim"))["work"]
        mutate("bob", action(check_work, "answer_check", verdict="approve", summary="fixture independent review", evidence_refs=[]))
        work = read(work["work_id"])
        response = mutate("bob", action(work, "decide_acceptance", expected_target_generation=1,
            expected_requirements_version=work["acceptance_requirements"]["version"], verdict="approve", summary="publication must hold acceptance"), status=409)
        assert observed["detail"] in response["error"]
        mutate("alice", action(work, "resolve_action", obligation_id="required_publication", outcome="completed",
            summary="a caller cannot certify publication", evidence_refs=[]), status=400)
        requirements = work["acceptance_requirements"]
        mutate("alice", action(work, "set_requirements",
            expected_requirements_version=requirements["version"], authorities=requirements["authorities"],
            deciders=[{"kind": "agent", "id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}], independent=False,
            checks=[], challenges=[], reason="worker attempts to remove independent acceptance"), status=403)
        mutate("alice", action(work, "decide_acceptance", expected_target_generation=1,
            expected_requirements_version=requirements["version"], verdict="approve",
            summary="worker attempts to certify its own output"), status=403)
        assert read(work["work_id"])["version"] == work["version"]
        assert read(work["work_id"])["state"] == "done"

        # A continued producer must publish a new output under its new claim.
        previous = work
        work = mutate("alice", action(work, "continue", reason="new evidence for the same assignment",
            evidence_refs=["fixture:changed-evidence"], operation_id="continue-bound-output"))["work"]
        assert work["claim_generation"] == 2 and work["state"] == "claimed"
        assert work["automatic"][0]["claim_generation"] == 1
        assert read(work["work_id"])["acceptance_status"]["state"] == "pending"
        replacement = action(work, "publish_output", expected_target_generation=1,
            target_ref="https://github.com/owner/repo/pull/42/commits/" + "2" * 40, execution_outcome="succeeded",
            summary="replacement output", operation_id="replace-bound-output")
        mutate("alice", {**replacement, "expected_generation": 1}, status=409)
        work = mutate("alice", replacement)["work"]
        assert work["target_generation"] == 2
        assert len(work["automatic"]) == 1
        obligation = work["automatic"][0]
        assert obligation["claim_generation"] == 2 and obligation["target_generation"] == 2
        subject = json.loads(obligation["subject"]["value"])
        assert subject["target_ref"] == work["target_ref"]
        assert subject["claim_generation"] == 2 and subject["target_generation"] == 2
        assert subject["requirements_version"] == work["acceptance_requirements"]["version"]
        assert work["factory"]["current_checks"] != previous["factory"]["current_checks"]
        assert read(previous["factory"]["current_checks"][0])["review_status"]["subject_current"] is False
        work = read(work["work_id"])
        work = mutate("alice", action(work, "complete", short_result="replacement execution settled"))["work"]
        assert work["state"] == "done" and read(work["work_id"])["acceptance_status"]["state"] == "pending"
        assert parent.accepts == 0, "missing grants must contact no provider"

        changed = tomlkit.parse(policy)
        changed["checks"]["extra"]["configuration_version"] = "changed-adopted-authority"
        instance.apply(tomlkit.dumps(changed))
        changed_work = read(work["work_id"])
        changed_observation = next(o for o in changed_work["acceptance_status"]["obligations"] if o["kind"] == "automatic_check")
        assert "authority changed" in changed_observation["detail"]
        assert changed_observation["status"] == "pending"
        instance.apply(policy)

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
