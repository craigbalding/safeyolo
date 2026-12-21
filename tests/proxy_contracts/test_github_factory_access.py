"""Shipped repository bindings at the native gateway and controlled HTTP targets.

These controls do not establish adoption into a sandbox or live GitHub access.
Only the fixture's origin and HTTP credential transport differ from the shipped
definition. No GitHub credential or external provider is used.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import httpx
import tomlkit
import yaml

from tests.blackbox.host.uds_transport import UDSProxyTransport
from tests.blackbox.native_credentials import store_credential
from tests.proxy_contracts.harness import launch_proxy, request
from tests.proxy_contracts.test_gateway_redirect import (
    AGENT_API,
    AGENT_TOKEN,
    VAULT_CREDENTIAL,
    VAULT_NAME,
    _authorization,
    _origin,
    _wire,
)

REPO = Path(__file__).resolve().parents[2]
GITHUB = REPO / "cli/src/safeyolo/services/github.yaml"
POLICY = REPO / "docs/factories/backlog-native/github-policy.example.toml"
ROLES = {
    "ci-analyst": "read_actions",
    "forge": "publish_candidate",
    "lens": "record_evidence",
    "relay": "integrate_candidate",
    "metadata": "read_work",
}
PREFIX = "/repos/selected/project"


def _prepare(directory, definition, port):
    (directory / "builtin").mkdir(parents=True)
    (directory / "services").mkdir()
    definition["endpoints"]["api"]["origin"] = f"http://127.0.0.1:{port}"
    definition["auth"]["allow_http"] = True
    (directory / "services/service.yaml").write_text(yaml.safe_dump(definition, sort_keys=False))
    data = directory / "data"
    data.mkdir()
    token_file = data / "agent_token"
    token_file.write_text(AGENT_TOKEN)
    token_file.chmod(0o600)
    store_credential(data, VAULT_NAME, VAULT_CREDENTIAL)


def _policy(port, redirect_port):
    source = POLICY.read_text().replace("api.github.com", "127.0.0.1").replace(
        "EXAMPLE-OWNER", "selected").replace("EXAMPLE-REPOSITORY", "project").replace(
        "download.example.test", "127.0.0.2").replace("/EXAMPLE-ARTIFACT-PATH", "/retained.zip")
    document = tomlkit.parse(source)
    document["service_endpoints"] = {f"http://127.0.0.1:{port}": "github"}
    host = document["hosts"]["127.0.0.1"]
    host["credentials"] = ["synthetic-gateway-vault:*"]
    for rule in host["rules"]:
        if "port" in rule["condition"]:
            rule["condition"]["port"] = port
    for agent in document["agents"].values():
        agent["services"]["github"]["token"] = VAULT_NAME
    # Preserve the shipped permissive network default. The example must
    # contain plain analyst API reads through its own scoped rules.
    document["hosts"]["*"] = {"egress": "allow"}
    for rule in document["hosts"]["127.0.0.2"]["rules"]:
        if "port" in rule["condition"]:
            rule["condition"]["port"] = redirect_port
    document["agents"]["metadata"] = {"services": {"github": {
        "capability": "read_work", "token": VAULT_NAME,
    }}}
    for suffix in ("issues/", "pulls/"):
        host["rules"].append({
            "action": "network:request", "resource": "127.0.0.1/*", "effect": "allow",
            "condition": {"agent": "metadata", "method": "GET", "port": port,
                          "path_prefix": PREFIX + "/" + suffix},
        })
    document["credential_rules"] = [{
        "name": "synthetic-gateway-vault", "patterns": [VAULT_CREDENTIAL],
        "allowed_hosts": ["127.0.0.1"], "header_names": ["authorization"],
    }]
    return tomlkit.dumps(document)


def test_github_https_transport_and_enclosed_scope(tmp_path):
    """The shipped example admits both HTTPS authorities, then scopes requests."""
    source = tomlkit.parse(POLICY.read_text().replace("EXAMPLE-OWNER", "selected").replace(
        "EXAMPLE-REPOSITORY", "project").replace("/EXAMPLE-ARTIFACT-PATH", "/retained.zip"))
    source["hosts"]["*"] = {"egress": "deny"}
    policy = tmp_path / "policy.toml"
    policy.write_text(tomlkit.dumps(source))
    original = policy.read_bytes()
    request_file = tmp_path / "request.json"
    profile = os.environ.get("SAFEYOLO_BUILD_PROFILE", "production")
    binaries = Path(os.environ.get("SAFEYOLO_NATIVE_ARTIFACTS", REPO / "proxy/target" / (
        "release" if profile == "production" else "debug")))
    selected = {"agent": "ci-analyst", "port": 443, "scheme": "https"}
    for host, method, path, changes, expected in (
        ("api.github.com", "CONNECT", "", {}, "allow"),
        ("download.example.test", "CONNECT", "", {}, "allow"),
        ("api.github.com", "GET", PREFIX + "/actions/runs/1", {}, "allow"),
        ("download.example.test", "GET", "/retained.zip?signature=fixture", {}, "allow"),
        ("other.example.test", "CONNECT", "", {}, "deny"),
        ("api.github.com", "CONNECT", "", {"port": 444}, "deny"),
        ("download.example.test", "CONNECT", "", {"agent": "outsider"}, "deny"),
        ("api.github.com", "GET", "/repos/other/project/actions/runs/1", {}, "deny"),
        ("api.github.com", "POST", PREFIX + "/actions/runs/1/rerun", {}, "deny"),
        ("download.example.test", "GET", "/outside.zip", {}, "deny"),
    ):
        request_file.write_text(json.dumps({**selected, "host": host, "method": method, "path": path, **changes}))
        evaluated = subprocess.run([
            str(binaries / "safeyolo"), "--instance-dir", str(tmp_path / "stopped"), "--json",
            "policy", "evaluate", str(policy), str(request_file),
        ], text=True, capture_output=True, timeout=10)
        assert evaluated.returncode == 0, evaluated.stderr
        result = json.loads(evaluated.stdout)["result"]
        assert result["action"] == expected, (host, method, path, changes, result)
        assert result["destination_contact"] is False
        assert result["dependency_calls"] == []
        assert result["live_budgets_consumed"] is False
    assert policy.read_bytes() == original


def _token(proxy, agent, service, capability):
    status, _, body = request(
        proxy.paths[agent], AGENT_API + "/gateway/services",
        headers={"Authorization": f"Bearer {AGENT_TOKEN}"},
    )
    assert status == 200, body
    view = json.loads(body)
    assert view["agent"] == agent
    assert view["authorized"][service]["capability"] == capability
    return view["authorized"][service]["token"]


def test_github_binding_denies_unselected_operations(proxy_backend, tmp_path):
    with _origin("127.0.0.1") as origin:
        port = origin.server_address[1]
        _prepare(tmp_path, yaml.safe_load(GITHUB.read_text()), port)
        policy = tomlkit.parse(_policy(port, port))
        policy["agents"]["ci-analyst"]["contract_bindings"][0]["grantable_operations"] = ["read_run"]
        with launch_proxy(
            proxy_backend, tmp_path, tomlkit.dumps(policy), native_policy=True, agent_api=True,
            gateway_services_dir=tmp_path / "services",
            gateway_builtin_services_dir=tmp_path / "builtin",
            network_guard_enabled=True, network_guard_block=True,
            agents=("ci-analyst",),
        ) as proxy:
            token = _token(proxy, "ci-analyst", "github", "read_actions")
            headers = {"Authorization": f"Bearer {token}"}
            url = f"http://127.0.0.1:{port}"
            for run_id in ("1", "29"):
                path = PREFIX + f"/actions/runs/{run_id}"
                status, _, body = request(proxy.paths["ci-analyst"], url + path, headers=headers)
                assert status == 200, body
                assert _authorization(_wire(origin.requests[-1])) == [f"Bearer {VAULT_CREDENTIAL}".encode()]
            before = len(origin.requests)
            for suffix in ("/attempts/1", "/attempts/1/jobs", "/attempts/1/logs", "/artifacts"):
                path = PREFIX + "/actions/runs/1" + suffix
                status, _, body = request(proxy.paths["ci-analyst"], url + path, headers=headers)
                assert status == 403, (path, status, body)
                assert len(origin.requests) == before


def test_github_repository_read_write_and_redirect_scope(proxy_backend, tmp_path):
    definition = yaml.safe_load(GITHUB.read_text())
    with _origin("127.0.0.1") as origin, _origin("127.0.0.2") as download:
        port, download_port = origin.server_address[1], download.server_address[1]
        _prepare(tmp_path, definition, port)
        artifact = PREFIX + "/actions/artifacts/3/zip"
        download_url = f"http://127.0.0.2:{download_port}/retained.zip?signature=fixture"
        origin.redirect_paths[artifact] = download_url
        policy = _policy(port, download_port)
        with launch_proxy(
            proxy_backend, tmp_path, policy, native_policy=True, agent_api=True,
            gateway_services_dir=tmp_path / "services",
            gateway_builtin_services_dir=tmp_path / "builtin",
            network_guard_enabled=True, network_guard_block=True,
            agents=tuple(ROLES),
        ) as proxy:
            tokens = {agent: _token(proxy, agent, "github", capability)
                      for agent, capability in ROLES.items()}
            url = f"http://127.0.0.1:{port}"
            for path in (
                PREFIX + "/actions/runs/1",
                PREFIX + "/actions/runs/1/attempts/2",
                PREFIX + "/actions/runs/1/attempts/2/jobs?per_page=100&page=1",
                PREFIX + "/actions/jobs/4",
                PREFIX + "/actions/jobs/4/logs",
                PREFIX + "/actions/runs/1/attempts/2/logs",
                PREFIX + "/actions/runs/1/artifacts?per_page=100",
                PREFIX + "/actions/artifacts/3",
                artifact,
            ):
                with httpx.Client(transport=UDSProxyTransport(proxy.paths["ci-analyst"]),
                                  follow_redirects=True, timeout=5) as client:
                    response = client.get(url + path,
                                          headers={"Authorization": f"Bearer {tokens['ci-analyst']}"})
                assert response.status_code == 200, response.text
                if path == artifact:
                    assert [row.status_code for row in response.history] == [302]
                    assert str(response.url) == download_url
                    assert "authorization" not in response.request.headers
            assert len(download.requests) == 1
            assert _authorization(_wire(download.requests[0])) == []
            status, _, body = request(
                proxy.paths["metadata"], url + PREFIX + "/issues/9",
                headers={"Authorization": f"Bearer {tokens['metadata']}"},
            )
            assert status == 200, body

            writes = [
                ("forge", "POST", PREFIX + "/pulls",
                 {"title": "controlled candidate", "head": "candidate", "base": "main"}),
                ("lens", "POST", PREFIX + "/issues/9/comments", {"body": "controlled evidence"}),
                ("relay", "PUT", PREFIX + "/pulls/7/merge", {"sha": "a" * 40, "merge_method": "merge"}),
            ]
            for agent, method, path, body in writes:
                status, _, result = request(
                    proxy.paths[agent], url + path, method=method, body=json.dumps(body),
                    headers={"Authorization": f"Bearer {tokens[agent]}", "Content-Type": "application/json"},
                )
                assert status == 200, result
                wire = _wire(origin.requests[-1])
                assert wire.startswith(f"{method} {path} HTTP/1.1".encode())
                assert json.loads(wire.split(b"\r\n\r\n", 1)[1]) == body

            before = len(origin.requests), len(download.requests)
            refusals = [
                ("ci-analyst", "GET", "/repos/other/project/actions/runs/1", None),
                ("ci-analyst", "GET", "/repos/selected/other/actions/runs/1", None),
                ("ci-analyst", "GET", PREFIX + "/actions/runs/1?unknown=true", None),
                ("ci-analyst", "POST", PREFIX + "/actions/runs/1/rerun", {}),
                ("ci-analyst", "POST", PREFIX + "/pulls", writes[0][3]),
                ("ci-analyst", "POST", PREFIX + "/issues/9/comments", writes[1][3]),
                ("ci-analyst", "PUT", PREFIX + "/pulls/7/merge", writes[2][3]),
                ("metadata", "GET", PREFIX + "/actions/runs/1", None),
                ("metadata", "POST", PREFIX + "/issues", {"title": "Follow-up"}),
                ("metadata", "PATCH", PREFIX + "/issues/9", {"state": "closed"}),
                ("metadata", "POST", PREFIX + "/issues/9/comments", writes[1][3]),
                ("forge", "PUT", PREFIX + "/pulls/7/merge", writes[2][3]),
                ("lens", "POST", PREFIX + "/pulls", writes[0][3]),
                ("lens", "GET", PREFIX + "/issues/9", None),
                ("lens", "POST", PREFIX + "/issues", {"title": "Follow-up"}),
                ("lens", "PATCH", PREFIX + "/issues/9", {"state": "closed"}),
                ("relay", "POST", PREFIX + "/issues/9/comments", writes[1][3]),
                ("relay", "PUT", PREFIX + "/pulls/7/merge", {}),
                ("forge", "POST", "/repos/selected/other/pulls", writes[0][3]),
                ("lens", "POST", "/repos/other/project/issues/9/comments", writes[1][3]),
                ("relay", "PUT", "/repos/selected/other/pulls/7/merge", writes[2][3]),
                ("ci-analyst", "GET", "/repos/other/project/actions/runs/1", "plain"),
            ]
            for agent, method, path, body in refusals:
                headers = {} if body == "plain" else {"Authorization": f"Bearer {tokens[agent]}"}
                payload = None if body in (None, "plain") else json.dumps(body)
                status, _, result = request(proxy.paths[agent], url + path, method=method,
                                            body=payload, headers={"Content-Type": "application/json", **headers})
                assert status == 403, (agent, method, path, status, result)
            assert (len(origin.requests), len(download.requests)) == before
            status, _, _ = request(proxy.paths["forge"], url + PREFIX + "/actions/runs/1",
                                   headers={"Authorization": f"Bearer {tokens['ci-analyst']}"})
            assert status == 403
            for record in origin.requests:
                assert _authorization(_wire(record)) == [f"Bearer {VAULT_CREDENTIAL}".encode()]
            for record in download.requests:
                wire = _wire(record)
                assert VAULT_CREDENTIAL.encode() not in wire
                assert all(token.encode() not in wire for token in tokens.values())
            # A token issued to the analyst grants no authority at the redirect host.
            status, _, _ = request(proxy.paths["ci-analyst"], download_url,
                                   headers={"Authorization": f"Bearer {tokens['ci-analyst']}"})
            assert status == 503
            assert len(download.requests) == before[1]


def test_github_issue_management_scope(proxy_backend, tmp_path):
    """Issue operations reach the bound repository; refused requests send no bytes."""
    with _origin("127.0.0.1") as origin:
        port = origin.server_address[1]
        _prepare(tmp_path, yaml.safe_load(GITHUB.read_text()), port)
        policy = tomlkit.parse(_policy(port, port))
        policy["agents"]["issue-manager"] = {
            "services": {"github": {"capability": "manage_issues", "token": VAULT_NAME}},
            "contract_bindings": [{
                "service": "github", "capability": "manage_issues",
                "template": "github.manage_issues.v1",
                "bound_values": {"owner": "selected", "repository": "project"},
                "grantable_operations": ["list_issues", "read_issue", "list_issue_comments",
                                         "create_issue", "update_issue", "comment_issue"],
            }],
        }
        with launch_proxy(
            proxy_backend, tmp_path, tomlkit.dumps(policy), native_policy=True, agent_api=True,
            gateway_services_dir=tmp_path / "services",
            gateway_builtin_services_dir=tmp_path / "builtin",
            network_guard_enabled=True, network_guard_block=True,
            agents=("issue-manager",),
        ) as proxy:
            token = _token(proxy, "issue-manager", "github", "manage_issues")
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            url = f"http://127.0.0.1:{port}"
            allowed = [
                ("GET", "/issues", None),
                ("GET", "/issues?state=all&labels=bug,triage&sort=updated&direction=desc&per_page=100&page=2", None),
                ("GET", "/issues/9", None),
                ("GET", "/issues/9/comments?per_page=1&page=2", None),
                ("POST", "/issues", {"title": "Follow-up"}),
                ("POST", "/issues", {"title": "Follow-up", "body": "Details", "labels": ["bug"],
                                     "assignees": ["owner"], "milestone": 1}),
                ("POST", "/issues", {"title": "Follow-up", "milestone": None}),
                ("PATCH", "/issues/9", {"title": "Revised", "body": "Evidence", "state": "closed",
                                       "state_reason": "completed", "labels": [], "assignees": [],
                                       "milestone": None}),
                ("PATCH", "/issues/9", {"state": "closed", "state_reason": "not_planned", "milestone": 2}),
                ("PATCH", "/issues/9", {"state": "open", "state_reason": "reopened"}),
                ("PATCH", "/issues/9", {"state_reason": None}),
                ("POST", "/issues/9/comments", {"body": "Disposition"}),
            ]
            for method, suffix, body in allowed:
                path = PREFIX + suffix
                before = len(origin.requests)
                status, _, result = request(
                    proxy.paths["issue-manager"], url + path, method=method, headers=headers,
                    body=None if body is None else json.dumps(body),
                )
                assert status == 200, (method, path, status, result)
                assert len(origin.requests) == before + 1
                wire = _wire(origin.requests[-1])
                assert wire.startswith(f"{method} {path} HTTP/1.1".encode())
                assert _authorization(wire) == [f"Bearer {VAULT_CREDENTIAL}".encode()]
                sent_body = wire.split(b"\r\n\r\n", 1)[1]
                assert (json.loads(sent_body) if sent_body else None) == body
                assert token.encode() not in wire

            refused = [
                ("GET", PREFIX + "/issues?unknown=true", None),
                ("GET", PREFIX + "/issues/9?state=open", None),
                ("GET", PREFIX + "/issues/9/comments?since=2026-01-01", None),
                ("GET", PREFIX + "/issues?per_page=0", None),
                ("GET", PREFIX + "/issues/9/comments?per_page=101", None),
                ("GET", PREFIX + "/issues?page=two", None),
                ("GET", PREFIX + "/issues/9", {}),
                ("POST", PREFIX + "/issues?unknown=true", {"title": "Follow-up"}),
                ("POST", PREFIX + "/issues", {}),
                ("POST", PREFIX + "/issues", {"title": 1}),
                ("POST", PREFIX + "/issues", {"title": "Extra field", "draft": True}),
                ("POST", PREFIX + "/issues", {"title": "Wrong type", "labels": [1]}),
                ("POST", PREFIX + "/issues", {"title": "Wrong type", "assignees": "owner"}),
                ("POST", PREFIX + "/issues", {"title": "Wrong type", "milestone": "1"}),
                ("PATCH", PREFIX + "/issues/9", {"state": "merged"}),
                ("PATCH", PREFIX + "/issues/9", {"state_reason": "duplicate"}),
                ("PATCH", PREFIX + "/issues/9", {"maintainer_can_modify": True}),
                ("POST", PREFIX + "/issues/9/comments", {}),
                ("POST", PREFIX + "/issues/9/comments", {"body": "Extra field", "path": "file"}),
                ("GET", "/repos/other/project/issues/9", None),
                ("POST", "/repos/selected/other/issues", {"title": "Wrong repository"}),
                ("DELETE", PREFIX + "/issues/9", None),
                ("PUT", PREFIX + "/issues/9", {"state": "closed"}),
                ("PUT", PREFIX + "/pulls/9/merge", {"sha": "a" * 40}),
                ("POST", PREFIX + "/actions/workflows/ci.yml/dispatches", {"ref": "main"}),
                ("POST", PREFIX + "/git/refs", {"ref": "refs/heads/extra"}),
                ("POST", PREFIX + "/check-runs", {"name": "extra"}),
                ("POST", PREFIX + "/releases", {"tag_name": "extra"}),
                ("POST", "/graphql", {"query": "mutation {}"}),
            ]
            before = len(origin.requests)
            for method, path, body in refused:
                status, _, result = request(
                    proxy.paths["issue-manager"], url + path, method=method, headers=headers,
                    body=None if body is None else json.dumps(body),
                )
                assert status == 403, (method, path, status, result)
                assert len(origin.requests) == before


def test_github_rerun_failed_actions_scope(proxy_backend, tmp_path):
    """Rerun-failed-jobs stays bound to one repository and refuses broader Actions writes."""
    with _origin("127.0.0.1") as origin:
        port = origin.server_address[1]
        _prepare(tmp_path, yaml.safe_load(GITHUB.read_text()), port)
        policy = tomlkit.parse(_policy(port, port))
        policy["agents"]["ci-retrier"] = {
            "services": {"github": {"capability": "rerun_failed_actions", "token": VAULT_NAME}},
            "contract_bindings": [{
                "service": "github", "capability": "rerun_failed_actions",
                "template": "github.rerun_failed_actions.v1",
                "bound_values": {"owner": "selected", "repository": "project"},
                "grantable_operations": ["rerun_failed_jobs"],
            }],
        }
        with launch_proxy(
            proxy_backend, tmp_path, tomlkit.dumps(policy), native_policy=True, agent_api=True,
            gateway_services_dir=tmp_path / "services",
            gateway_builtin_services_dir=tmp_path / "builtin",
            network_guard_enabled=True, network_guard_block=True,
            agents=("ci-retrier",),
        ) as proxy:
            token = _token(proxy, "ci-retrier", "github", "rerun_failed_actions")
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            url = f"http://127.0.0.1:{port}"
            for suffix, body in (
                ("/actions/runs/42/rerun-failed-jobs", None),
                ("/actions/runs/42/rerun-failed-jobs", {}),
                ("/actions/runs/42/rerun-failed-jobs", {"enable_debug_logging": False}),
                ("/actions/runs/99/rerun-failed-jobs", {"enable_debug_logging": True}),
            ):
                path = PREFIX + suffix
                before = len(origin.requests)
                status, _, result = request(
                    proxy.paths["ci-retrier"], url + path, method="POST", headers=headers,
                    body=None if body is None else json.dumps(body),
                )
                assert status == 200, (path, body, status, result)
                assert len(origin.requests) == before + 1
                wire = _wire(origin.requests[-1])
                assert wire.startswith(f"POST {path} HTTP/1.1".encode())
                assert _authorization(wire) == [f"Bearer {VAULT_CREDENTIAL}".encode()]
                assert token.encode() not in wire

            refused = [
                ("POST", PREFIX + "/actions/runs/42/rerun-failed-jobs?unknown=1", {}),
                ("POST", PREFIX + "/actions/runs/42/rerun-failed-jobs", {"enable_debug_logging": "yes"}),
                ("POST", PREFIX + "/actions/runs/42/rerun-failed-jobs", {"extra": True}),
                ("POST", PREFIX + "/actions/runs/42/rerun", {}),
                ("POST", PREFIX + "/actions/runs/42/cancel", {}),
                ("POST", PREFIX + "/actions/workflows/ci.yml/dispatches", {"ref": "master"}),
                ("GET", PREFIX + "/actions/runs/42", None),
                ("DELETE", PREFIX + "/actions/runs/42", None),
                ("POST", "/repos/other/project/actions/runs/42/rerun-failed-jobs", {}),
                ("POST", "/repos/selected/other/actions/runs/42/rerun-failed-jobs", {}),
            ]
            before = len(origin.requests)
            for method, path, body in refused:
                status, _, result = request(
                    proxy.paths["ci-retrier"], url + path, method=method, headers=headers,
                    body=None if body is None else json.dumps(body),
                )
                assert status == 403, (method, path, status, result)
                assert len(origin.requests) == before
