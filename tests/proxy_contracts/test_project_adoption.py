"""Exact project review/adoption through matching native CLI/proxy binaries.

These wire and terminal journeys compile no Rust. Each proxy owns isolated
policy, approval and service state; no guest, provider or installed factory runs.
"""
from __future__ import annotations

import http.client
import json
import os
import sqlite3
import subprocess
import time
import tomllib

import pytest

from tests.proxy_contracts.harness import launch_proxy, request
from tests.proxy_contracts.test_native_coord_operator import terminal
from tests.proxy_contracts.test_native_policy_cli import AGENT_TOKEN, NativeInstance, native_inputs
from tests.proxy_contracts.test_native_project_cli import SERVICE, definition, manifest

BASE = '''# operator-authored comment
version="2.0"
budget=12000
[hosts]
"*"={egress="deny",unknown_creds="prompt"}
[agents.alice]
agent_id="ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
launcher="codex"
[agents.alice.hosts]
"inherited.test"={egress="allow"}
"restricted.test"={egress="deny"}
[agents.bob]
agent_id="ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
memory_mb=2048
'''


@pytest.fixture
def instance(tmp_path):
    root = tmp_path / "instance"
    initialized = subprocess.run([str(native_inputs()[0] / "safeyolo"), "--instance-dir", str(root), "--json", "init"],
                                 env=os.environ | {"SAFEYOLO_DANGEROUSLY_ALLOW_ROOT": "1"},
                                 capture_output=True, text=True, timeout=15, check=False)
    assert initialized.returncode == 0, (initialized.stdout, initialized.stderr)
    admin_token = root / "fixture-admin-token"
    admin_token.touch(mode=0o600)
    admin_token.write_text("synthetic-project-fixture-admin-token")
    with launch_proxy("rust", root, BASE, native_product=True, agent_api=True,
                      admin_api_token_file=admin_token, agent_api_token=AGENT_TOKEN.encode(), admin_port=int(os.environ.get("SAFEYOLO_PROJECT_TEST_ADMIN_PORT", "0"))) as proxy:
        (root / "bin").mkdir()
        for name in ("safeyolo", "safeyolo-proxy"):
            (root / "bin" / name).symlink_to(native_inputs()[0] / name)
        yield NativeInstance(root, proxy.process, proxy.paths, dict(os.environ, TERM="xterm-256color"))


def project(directory, source='[hosts]\n"project.test"={egress="allow"}\n', requirements=""):
    directory.mkdir(exist_ok=True)
    (directory / "access.toml").write_text(source)
    return manifest(directory, definition("access", "policy", "access.toml"), requirements)


def review(instance, manifest_path, operation="req-11111111111111111111111111111111", *extra, code=0):
    result = instance.cli("project", "review", str(manifest_path), "--agent", "worker=alice",
                          "--operation-id", operation, *extra)
    assert result.returncode == code, (result.stdout, result.stderr)
    return json.loads(result.stdout) if result.returncode == 0 else result


def approval_count(instance):
    with sqlite3.connect(instance.root / "data/approvals.sqlite3") as connection:
        return connection.execute("SELECT COUNT(*) FROM approvals").fetchone()[0]


def test_scoped_adoption_retains_same_candidate_bindings_and_full_inherited_authority(instance, tmp_path):
    path = project(tmp_path / "project", requirements='[requirements.checkout]\nkind="workspace"\nsubject="worker"\n')
    bindings = tmp_path / "bindings.toml"
    bindings.write_text('schema="safeyolo.project-bindings/v1"\n[values]\ncheckout=' + json.dumps(str(tmp_path / "workspace")) + '\n')
    checked = instance.cli("project", "check", str(path), "--bindings", str(bindings))
    assert checked.returncode == 0, checked.stderr
    checked = json.loads(checked.stdout)["candidate"]
    prepared = review(instance, path, "req-11111111111111111111111111111111", "--bindings", str(bindings))
    assert prepared["status"] == "pending"
    pending_count = approval_count(instance)
    same_pending = review(instance, path, "req-cccccccccccccccccccccccccccccccc", "--bindings", str(bindings))
    assert same_pending["approval_id"] == prepared["approval_id"]
    assert approval_count(instance) == pending_count
    assert instance.policy.read_text() == BASE
    assessment = prepared["assessment"]
    assert assessment["project"]["candidate"] == checked
    assert "inherited.test" in json.dumps(assessment["effective"]["before"])
    assert "restricted.test" in assessment["exact_diff"]["before"]
    result = instance.cli("project", "adopt", prepared["approval_id"])
    assert result.returncode == 0, (result.stdout, result.stderr)
    result = json.loads(result.stdout)
    assert result["status"] == "approved" and result["result"]["status"] == "active"
    actual = tomllib.loads(instance.policy.read_text())
    assert actual["agents"]["alice"]["folder"] == str(tmp_path / "workspace")
    assert actual["agents"]["alice"]["hosts"]["project.test"]["egress"] == "allow"
    assert actual["hosts"] == tomllib.loads(BASE)["hosts"]
    assert actual["agents"]["bob"] == tomllib.loads(BASE)["agents"]["bob"]
    assert "# operator-authored comment" in instance.policy.read_text()
    count = approval_count(instance)
    repeated = review(instance, path, "req-22222222222222222222222222222222", "--bindings", str(bindings))
    assert repeated["project_status"] == "unchanged"
    assert repeated["approval_id"] == prepared["approval_id"]
    assert approval_count(instance) == count
    recovered = instance.cli("approvals", "show", "req-11111111111111111111111111111111")
    assert json.loads(recovered.stdout)["result"]["status"] == "active"
    assert instance.show()["saved_matches_active"] is True
    stored = instance.cli("project", "show", "project")
    assert stored.returncode == 0, stored.stderr
    stored = json.loads(stored.stdout)
    assert stored["control_status"] == "retained"
    assert stored["assessment"]["project"]["bindings"]["values"]["checkout"] == str(tmp_path / "workspace")
    # The current policy selects a canonical private snapshot; it stores no
    # second copy of the controls or of machine-specific bindings.
    selected = json.loads(actual["project_bindings"]["project"])
    assert selected["review_operation"] == "req-11111111111111111111111111111111"


def test_denial_changes_need_operator_owner_and_instance_scope_is_explicit(instance, tmp_path):
    path = project(tmp_path / "project", '[hosts]\n"restricted.test"={egress="allow"}\n')
    prepared = review(instance, path)
    status, _, _ = request(instance.paths["alice"], "http://_safeyolo.proxy.internal/admin/project/review",
                           method="POST", body=b"{}", headers={"Authorization": f"Bearer {AGENT_TOKEN}"})
    assert status != 200
    assert tomllib.loads(instance.policy.read_text())["agents"]["alice"]["hosts"]["restricted.test"]["egress"] == "deny"
    assert 'egress="allow"' in prepared["assessment"]["exact_diff"]["after"].replace(' ', '')
    assert instance.cli("project", "adopt", prepared["approval_id"]).returncode == 0
    assert tomllib.loads(instance.policy.read_text())["agents"]["alice"]["hosts"]["restricted.test"]["egress"] == "allow"
    path = project(tmp_path / "instance-project", 'budget=88\n[hosts]\n"wide.test"={egress="allow"}\n')
    refused = review(instance, path, "req-33333333333333333333333333333333", code=1)
    assert "--scope instance" in refused.stderr
    wide = review(instance, path, "req-44444444444444444444444444444444", "--scope", "instance")
    assert wide["assessment"]["project"]["deployment"]["scope"] == "instance"
    assert instance.cli("project", "adopt", wide["approval_id"]).returncode == 0
    actual = tomllib.loads(instance.policy.read_text())
    assert actual["hosts"]["wide.test"]["egress"] == "allow"
    assert actual["budget"] == 88


def test_stale_base_and_changed_local_selection_cannot_retarget_review(instance, tmp_path):
    path = project(tmp_path / "project", requirements='[requirements.memory]\nkind="memory_mb"\nsubject="worker"\nchoice="default"\nvalue=512\n')
    prepared = review(instance, path)
    bindings = tmp_path / "bindings.toml"
    bindings.write_text('schema="safeyolo.project-bindings/v1"\n[values]\nmemory=1024\n')
    refused = review(instance, path, "req-11111111111111111111111111111111", "--bindings", str(bindings), code=1)
    assert "changed project selection" in refused.stderr
    assert instance.policy.read_text() == BASE
    instance.apply(BASE + '\n# intervening operator edit\n')
    stale = instance.cli("project", "adopt", prepared["approval_id"])
    assert stale.returncode != 0
    assert json.loads(stale.stdout)["status"] == "stale"
    assert "intervening operator edit" in instance.policy.read_text()
    assert "project.test" not in instance.policy.read_text()


def test_new_service_uses_existing_owner_and_same_name_substitution_is_stale(instance, tmp_path):
    project_dir = tmp_path / "project"
    path = project(project_dir, '[agents.worker.services]\nreports="read"\n')
    (project_dir / "reports.yaml").write_text(SERVICE)
    path.write_text(path.read_text() + definition("reports", "service", "reports.yaml"))
    refused = review(instance, path, code=2)
    preview = json.loads(refused.stdout)
    assert preview["status"] == "dependency_adoption_required"
    assert preview["approval_created"] is False
    assert preview["assessment"]["service_changes"][0]["before"] is None
    assert "reports" in json.dumps(preview["assessment"]["services"]["after"])
    # The existing operator catalogue owner adopts exact YAML before dependent policy.
    checked = instance.cli("services", "check", str(project_dir / "reports.yaml"))
    assert checked.returncode == 0, checked.stderr
    (instance.root / "services/reports.yaml").write_text(SERVICE)
    deadline = time.monotonic() + 8
    while True:
        listed = instance.cli("services", "list")
        if "reports" in listed.stdout:
            break
        assert time.monotonic() < deadline, (listed.stdout, listed.stderr)
        time.sleep(0.05)
    prepared = review(instance, path, "req-55555555555555555555555555555555")
    assert instance.policy.read_text() == BASE
    (instance.root / "services/reports.yaml").write_text(SERVICE.replace("/reports", "/different"))
    deadline = time.monotonic() + 8
    while True:
        shown = instance.cli("services", "show", "reports")
        if "/different" in shown.stdout:
            break
        assert time.monotonic() < deadline, (shown.stdout, shown.stderr)
        time.sleep(0.05)
    stale = instance.cli("project", "adopt", prepared["approval_id"])
    assert stale.returncode != 0 and json.loads(stale.stdout)["status"] == "stale"
    assert instance.policy.read_text() == BASE
    # Keep the new definition selected explicitly and prove the permitted control.
    (project_dir / "reports.yaml").write_text(SERVICE.replace("/reports", "/different"))
    current = review(instance, path, "req-66666666666666666666666666666666")
    assert instance.cli("project", "adopt", current["approval_id"]).returncode == 0
    assert tomllib.loads(instance.policy.read_text())["agents"]["alice"]["services"]["reports"] == "read"


def test_lost_reply_reads_original_receipt_and_interrupted_owner_never_replays(instance, tmp_path):
    path = project(tmp_path / "project")
    prepared = review(instance, path)
    client = http.client.HTTPConnection("127.0.0.1", instance.port, timeout=5)
    client.request("POST", f'/admin/approvals/{prepared["approval_id"]}',
                   body=json.dumps({"decision": "approve", "option": "apply"}),
                   headers={"Authorization": f"Bearer {instance.token}", "Content-Type": "application/json"})
    # Leave the connection open so the owner can receive the request, but never
    # read its response. Recover the result through the original operation.
    deadline = time.monotonic() + 8
    while True:
        recovered = instance.cli("approvals", "show", "req-11111111111111111111111111111111")
        receipt = json.loads(recovered.stdout)
        if receipt["status"] == "approved":
            break
        assert time.monotonic() < deadline, receipt
        time.sleep(0.05)
    client.close()
    saved = instance.policy.read_text()
    assert receipt["result"]["status"] == "active"
    assert instance.cli("project", "adopt", prepared["approval_id"]).returncode == 0
    assert instance.policy.read_text() == saved
    # Retain a previous owner's interrupted pre-effect state in the same native
    # record. This targets recovery, not an actual host power-loss claim.
    other = project(tmp_path / "other", '[hosts]\n"other.test"={egress="allow"}\n')
    pending = review(instance, other, "req-77777777777777777777777777777777")
    with sqlite3.connect(instance.root / "data/approvals.sqlite3") as connection:
        record = json.loads(connection.execute("SELECT record FROM approvals WHERE approval_id=?", (pending["approval_id"],)).fetchone()[0])
        record["status"] = "applying"
        record["result"] = {"owner_session": "interrupted-fixture-owner", "status": "applying"}
        connection.execute("UPDATE approvals SET status='applying',record=? WHERE approval_id=?", (json.dumps(record), pending["approval_id"]))
    readback = instance.cli("approvals", "show", pending["approval_id"])
    interrupted = json.loads(readback.stdout)
    assert interrupted["status"] == "failed"
    assert interrupted["result"]["status"] == "interrupted_before_apply"
    assert instance.policy.read_text() == saved


def test_terminal_review_has_selected_scope_full_diff_and_no_permission_prompt(instance, tmp_path):
    path = project(tmp_path / "project")
    with terminal(instance, ["project", "review", str(path), "--agent", "worker=alice",
                             "--operation-id", "req-88888888888888888888888888888888"]) as (process, _master, until):
        output = until(b"Reject or defer through approvals.", timeout=30)
        assert process.wait(timeout=10) == 0
    assert b"Selected deployment" in output and b"alice" in output
    assert b"Policy candidate assessment" in output and b"project.test" in output
    assert b"Changes:" in output and b"Allows:" in output
    assert instance.policy.read_text() == BASE


def test_host_secrets_and_later_list_data_remain_with_their_owners(instance, tmp_path):
    host_list = instance.root / "domains.txt"
    host_list.write_text("old-list.test\n")
    source = BASE + '\n[lists]\nselected=' + json.dumps(str(host_list)) + '\n[agents.alice.hosts."$selected"]\negress="deny"\n[operator_extension]\npassword="synthetic-host-held-secret"\n'
    instance.apply(source)
    path = project(tmp_path / "project")
    prepared = review(instance, path, "req-99999999999999999999999999999999")
    assert "synthetic-host-held-secret" not in json.dumps(prepared)
    adopted = instance.cli("project", "adopt", prepared["approval_id"])
    assert adopted.returncode == 0, (adopted.stdout, adopted.stderr)
    assert tomllib.loads(instance.policy.read_text())["operator_extension"]["password"] == "synthetic-host-held-secret"
    host_list.write_text("new-list.test\n")
    shown = instance.show()
    assert shown["list_files"]["selected"]["status"] == "saved_differs"
    assert shown["effective"]["lists"]["selected"] == ["old-list.test"]
    # The existing list/policy owner selects current data; the retained project
    # controls neither freeze it nor silently change its activation boundary.
    instance.apply(instance.policy.read_text())
    assert instance.show()["effective"]["lists"]["selected"] == ["new-list.test"]
    retained = json.loads(instance.cli("project", "show", "project").stdout)
    assert retained["control_status"] == "retained"
    assert retained["assessment"]["project"]["candidate"]["candidate_id"] == prepared["assessment"]["project"]["candidate"]["candidate_id"]


def test_receipt_failure_rolls_back_policy_and_preserves_prior_dependency_adoption(instance, tmp_path):
    project_dir = tmp_path / "project"
    path = project(project_dir, '[agents.worker.services]\nreports="read"\n')
    (project_dir / "reports.yaml").write_text(SERVICE)
    path.write_text(path.read_text() + definition("reports", "service", "reports.yaml"))
    (instance.root / "services/reports.yaml").write_text(SERVICE)
    deadline = time.monotonic() + 8
    while "reports" not in instance.cli("services", "list").stdout:
        assert time.monotonic() < deadline
        time.sleep(0.05)
    prepared = review(instance, path, "req-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    with sqlite3.connect(instance.root / "data/approvals.sqlite3") as connection:
        connection.execute("CREATE TRIGGER project_receipt_failure BEFORE UPDATE ON approvals WHEN NEW.status='approved' BEGIN SELECT RAISE(ABORT, 'fixture receipt failure'); END")
    failed = instance.cli("project", "adopt", prepared["approval_id"])
    assert failed.returncode != 0, failed.stdout
    receipt = json.loads(failed.stdout)
    assert receipt["status"] == "failed"
    assert receipt["result"]["policy_changed"] is False
    assert instance.policy.read_text() == BASE
    assert instance.show()["saved_matches_active"] is True
    assert "reports" in instance.cli("services", "show", "reports").stdout
    with sqlite3.connect(instance.root / "data/approvals.sqlite3") as connection:
        connection.execute("DROP TRIGGER project_receipt_failure")
    current = review(instance, path, "req-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    assert instance.cli("project", "adopt", current["approval_id"]).returncode == 0


def test_selected_controls_survive_the_ordinary_pending_snapshot_deadline(instance, tmp_path):
    path = project(tmp_path / "project")
    prepared = review(instance, path)
    assert instance.cli("project", "adopt", prepared["approval_id"]).returncode == 0
    with sqlite3.connect(instance.root / "data/approvals.sqlite3") as connection:
        record = json.loads(connection.execute("SELECT record FROM approvals WHERE approval_id=?", (prepared["approval_id"],)).fetchone()[0])
        record["decided_at"] = int(time.time()) - 8 * 86400
        record["authority"]["expires_at"] = "2020-01-01T00:00:00Z"
        connection.execute("UPDATE approvals SET record=? WHERE approval_id=?", (json.dumps(record), prepared["approval_id"]))
    # The current saved policy selects the snapshot independently of pending
    # decision expiry. This read creates no new decision and restores no policy.
    retained = instance.cli("project", "show", "project")
    assert retained.returncode == 0, retained.stderr
    retained = json.loads(retained.stdout)
    assert retained["control_status"] == "retained"
    assert retained["assessment"]["project"]["candidate"] == prepared["assessment"]["project"]["candidate"]


def test_material_saved_deployment_change_is_stale_before_policy_activation(instance, tmp_path):
    path = project(tmp_path / "project")
    prepared = review(instance, path)
    config = instance.root / "config.toml"
    config.write_text(config.read_text() + '\n[agent_launcher]\ndefault="claude"\n')
    result = instance.cli("project", "adopt", prepared["approval_id"])
    assert result.returncode != 0
    assert json.loads(result.stdout)["status"] == "stale"
    assert instance.policy.read_text() == BASE


def test_local_service_and_credential_choices_bind_the_actual_selected_definition(instance, tmp_path):
    project_dir = tmp_path / "project"
    path = project(project_dir, '[agents.worker.services]\nreports="read"\n',
                   '[requirements.reports]\nkind="service"\ncapabilities=["read"]\n[requirements.key]\nkind="credential"\nsubject="worker"\nservice="reports"\n')
    local = tmp_path / "local-definitions"
    local.mkdir()
    service = SERVICE.replace("name: reports", "name: local_reports")
    (local / "reports.yaml").write_text(service)
    bindings = tmp_path / "private.toml"
    bindings.write_text('schema="safeyolo.project-bindings/v1"\n[sources]\nlocal=' + json.dumps(str(local)) + '\n[values]\nkey="selected-vault-reference"\n[services.reports]\nsource="local"\npath="reports.yaml"\n')
    (instance.root / "services/reports.yaml").write_text(service)
    deadline = time.monotonic() + 8
    while "local_reports" not in instance.cli("services", "list").stdout:
        assert time.monotonic() < deadline
        time.sleep(0.05)
    prepared = review(instance, path, "req-dddddddddddddddddddddddddddddddd", "--bindings", str(bindings))
    assert prepared["assessment"]["project"]["deployment"]["services"] == {"reports": "local_reports"}
    result = instance.cli("project", "adopt", prepared["approval_id"])
    assert result.returncode == 0, (result.stdout, result.stderr)
    selected = tomllib.loads(instance.policy.read_text())["agents"]["alice"]["services"]
    assert "reports" not in selected
    assert selected["local_reports"] == {"capability": "read", "token": "selected-vault-reference"}


def test_same_name_service_preview_exposes_shared_consumers_before_owner_adoption(instance, tmp_path):
    (instance.root / "services/reports.yaml").write_text(SERVICE)
    deadline = time.monotonic() + 8
    while "reports" not in instance.cli("services", "list").stdout:
        assert time.monotonic() < deadline
        time.sleep(0.05)
    base = BASE + '\n[agents.bob.services]\nreports="read"\n'
    instance.apply(base)
    project_dir = tmp_path / "project"
    path = project(project_dir, '[agents.worker.services]\nreports="read"\n')
    (project_dir / "reports.yaml").write_text(SERVICE.replace("/reports", "/changed"))
    path.write_text(path.read_text() + definition("reports", "service", "reports.yaml"))
    result = review(instance, path, code=2)
    preview = json.loads(result.stdout)
    change = preview["assessment"]["service_changes"][0]
    assert change["shared_consumers"] == ["bob"]
    assert change["before_revision"] != change["after_revision"]
    assert "/reports" in json.dumps(change["before"])
    assert "/changed" in json.dumps(change["after"])
    assert preview["approval_created"] is False
    assert instance.policy.read_text() == base


@pytest.mark.parametrize("kind", ["memory_mb", "mount", "workspace", "credential"])
@pytest.mark.parametrize("conflict", [False, True])
def test_resolved_alias_requirements_coalesce_or_refuse_before_approval(instance, tmp_path, kind, conflict):
    first = "first-reference" if kind == "credential" else str(tmp_path / "first")
    second = "second-reference" if kind == "credential" else str(tmp_path / "second")
    source = '[hosts]\n"project.test"={egress="allow"}\n'
    if kind == "credential":
        source += '[agents.worker.services]\nreports="read"\n'
        (instance.root / "services/reports.yaml").write_text(SERVICE)
        deadline = time.monotonic() + 8
        while "reports" not in instance.cli("services", "list").stdout:
            assert time.monotonic() < deadline
            time.sleep(0.05)
    requirements = ""
    for name, subject, value in [("first", "worker", 512), ("second", "alias", 513 if conflict else 512)]:
        requirements += f'[requirements.{name}]\nkind="{kind}"\nsubject="{subject}"\n'
        if kind == "memory_mb":
            requirements += f'choice="fixed"\nvalue={value}\n'
        elif kind == "mount":
            requirements += f'destination="/data"\nread_only={str(not (conflict and name == "second")).lower()}\n'
        elif kind == "credential":
            requirements += 'service="reports"\n'
    path = project(tmp_path / "project", source, requirements)
    bindings = tmp_path / "bindings.toml"
    bindings.write_text('schema="safeyolo.project-bindings/v1"\n[values]\n' + (
        "" if kind == "memory_mb" else 'first=' + json.dumps(first) + '\nsecond=' + json.dumps(
            second if conflict and kind != "mount" else first) + '\n'))
    pending_before = approval_count(instance)
    prepared = review(instance, path, "req-dddddddddddddddddddddddddddddddd",
                      "--agent", "alias=alice", "--bindings", str(bindings), code=int(conflict))
    assert instance.policy.read_text() == BASE
    if conflict:
        assert "requirements.first" in prepared.stderr and "requirements.second" in prepared.stderr
        assert "agents.alice" in prepared.stderr
        assert approval_count(instance) == pending_before
        return
    result = instance.cli("project", "adopt", prepared["approval_id"])
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert json.loads(result.stdout)["result"]["status"] == "active"
    configured = tomllib.loads(instance.policy.read_text())["agents"]["alice"]
    if kind == "memory_mb":
        assert configured["memory_mb"] == 512
    elif kind == "mount":
        assert configured["mounts"] == [f"{first}:/data:ro"]
    elif kind == "workspace":
        assert configured["folder"] == first
    else:
        assert configured["services"]["reports"] == {"capability": "read", "token": first}
