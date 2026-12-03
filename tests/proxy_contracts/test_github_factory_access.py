"""Shipped repository bindings at the native gateway and controlled HTTP targets.

These controls do not establish adoption into a sandbox or live GitHub access.
Only the fixture's origin and HTTP credential transport differ from the shipped
definition. No GitHub credential or external provider is used.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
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
ROLES = {
    "analyst": "read_actions",
    "forge": "publish_candidate",
    "lens": "record_evidence",
    "relay": "integrate_candidate",
    "metadata": "read_work",
}
PREFIX = "/repos/selected/project"


def _prepare(directory, definition):
    (directory / "builtin").mkdir(parents=True)
    (directory / "services").mkdir()
    definition["default_host"] = "127.0.0.1"
    definition["auth"]["allow_http"] = True
    (directory / "services/service.yaml").write_text(yaml.safe_dump(definition, sort_keys=False))
    data = directory / "data"
    data.mkdir()
    token_file = data / "agent_token"
    token_file.write_text(AGENT_TOKEN)
    token_file.chmod(0o600)
    store_credential(data, VAULT_NAME, VAULT_CREDENTIAL)


def _binding(agent, service, capability, contract, values):
    operations = [op["name"] for op in contract["operations"]]
    return f'''
[[agents.{agent}.contract_bindings]]
service = "{service}"
capability = "{capability}"
template = "{contract['template']}"
bound_values = {{ {', '.join(f'{key} = {json.dumps(value)}' for key, value in values.items())} }}
grantable_operations = {json.dumps(operations)}
'''


def _policy(definition, port, roles, *, values, redirect_port=None):
    service = definition["name"]
    text = f'''[hosts."127.0.0.1"]
service = "{service}"
credentials = ["synthetic-gateway-vault:*"]
[hosts."*"]
egress = "deny"
[[credential_rules]]
name = "synthetic-gateway-vault"
patterns = ["{VAULT_CREDENTIAL}"]
allowed_hosts = ["127.0.0.1"]
header_names = ["authorization", "x-rundeck-auth-token"]
'''
    if redirect_port is not None:
        text += f'''[hosts."127.0.0.2:{redirect_port}"]
egress = "allow"
'''
    for agent, capability in roles.items():
        text += f'''[agents.{agent}.services.{service}]
capability = "{capability}"
token = "{VAULT_NAME}"
'''
        contract = definition["capabilities"][capability].get("contract")
        if contract:
            text += _binding(agent, service, capability, contract, values)
        paths = {
            "read_actions": [("GET", PREFIX + "/actions/**")],
            "publish_candidate": [("POST", PREFIX + "/pulls")],
            "record_evidence": [("POST", PREFIX + "/issues/*/comments")],
            "integrate_candidate": [("PUT", PREFIX + "/pulls/*/merge")],
            "read_work": [("GET", PREFIX + "/issues/**"), ("GET", PREFIX + "/pulls/**")],
        }[capability]
        for method, path in paths:
            text += f'''[[hosts."127.0.0.1".rules]]
action = "network:request"
resource = "127.0.0.1/*"
effect = "allow"
condition = {{ agent = "{agent}", method = "{method}", path_prefix = "{path.split('*', 1)[0]}" }}
'''
    return text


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


def test_github_repository_read_write_and_redirect_scope(proxy_backend, tmp_path):
    definition = yaml.safe_load(GITHUB.read_text())
    _prepare(tmp_path, definition)
    values = {"owner": "selected", "repository": "project"}
    with _origin("127.0.0.1") as origin, _origin("127.0.0.2") as download:
        port, download_port = origin.server_address[1], download.server_address[1]
        artifact = PREFIX + "/actions/artifacts/3/zip"
        download_url = f"http://127.0.0.2:{download_port}/retained.zip?signature=fixture"
        origin.redirect_paths[artifact] = download_url
        policy = _policy(definition, port, ROLES, values=values, redirect_port=download_port)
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
                with httpx.Client(transport=UDSProxyTransport(proxy.paths["analyst"]),
                                  follow_redirects=True, timeout=5) as client:
                    response = client.get(url + path,
                                          headers={"Authorization": f"Bearer {tokens['analyst']}"})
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
                ("analyst", "GET", "/repos/other/project/actions/runs/1", None),
                ("analyst", "GET", "/repos/selected/other/actions/runs/1", None),
                ("analyst", "GET", PREFIX + "/actions/runs/1?unknown=true", None),
                ("analyst", "POST", PREFIX + "/actions/runs/1/rerun", {}),
                ("analyst", "POST", PREFIX + "/pulls", writes[0][3]),
                ("analyst", "POST", PREFIX + "/issues/9/comments", writes[1][3]),
                ("analyst", "PUT", PREFIX + "/pulls/7/merge", writes[2][3]),
                ("metadata", "GET", PREFIX + "/actions/runs/1", None),
                ("forge", "PUT", PREFIX + "/pulls/7/merge", writes[2][3]),
                ("lens", "POST", PREFIX + "/pulls", writes[0][3]),
                ("relay", "POST", PREFIX + "/issues/9/comments", writes[1][3]),
                ("relay", "PUT", PREFIX + "/pulls/7/merge", {}),
                ("forge", "POST", "/repos/selected/other/pulls", writes[0][3]),
                ("lens", "POST", "/repos/other/project/issues/9/comments", writes[1][3]),
                ("relay", "PUT", "/repos/selected/other/pulls/7/merge", writes[2][3]),
                ("analyst", "GET", "/repos/other/project/actions/runs/1", "plain"),
            ]
            for agent, method, path, body in refusals:
                headers = {} if body == "plain" else {"Authorization": f"Bearer {tokens[agent]}"}
                payload = None if body in (None, "plain") else json.dumps(body)
                status, _, result = request(proxy.paths[agent], url + path, method=method,
                                            body=payload, headers={"Content-Type": "application/json", **headers})
                assert status == 403, (agent, method, path, status, result)
            assert (len(origin.requests), len(download.requests)) == before
            status, _, _ = request(proxy.paths["forge"], url + PREFIX + "/actions/runs/1",
                                   headers={"Authorization": f"Bearer {tokens['analyst']}"})
            assert status == 403
            for record in origin.requests:
                assert _authorization(_wire(record)) == [f"Bearer {VAULT_CREDENTIAL}".encode()]
            for record in download.requests:
                wire = _wire(record)
                assert VAULT_CREDENTIAL.encode() not in wire
                assert all(token.encode() not in wire for token in tokens.values())
            # A token issued to the analyst grants no authority at the redirect host.
            status, _, _ = request(proxy.paths["analyst"], download_url,
                                   headers={"Authorization": f"Bearer {tokens['analyst']}"})
            assert status == 503
            assert len(download.requests) == before[1]
