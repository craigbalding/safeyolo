"""Native MCP stdio boundary: canonical results, validation and uncertain writes."""
from __future__ import annotations

import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

ROOT = Path(__file__).resolve().parents[2]
IDS = ["attn-" + digit * 32 for digit in "ab"]


@pytest.fixture
def adapter(tmp_path):
    binary = Path(os.environ.get("SAFEYOLO_COORD_TEST_BINARY", ROOT / "proxy/target/release/safeyolo-coord"))
    assert binary.is_file(), "Build safeyolo-coord first"
    token = tmp_path / "token"
    token.write_text("fixture-token")
    calls = []
    replies = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            self.reply(None)

        def do_POST(self):
            self.reply(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))

        def reply(self, payload):
            path = urlsplit(self.path).path
            calls.append((self.command, self.path, payload, self.headers.get("Authorization")))
            status, value = replies.get(path, (200, {"envelope": {"msg_id": "msg-fixture"}, "sequence": 41}))
            body = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    env = {**os.environ, "HTTP_PROXY": f"http://127.0.0.1:{server.server_port}", "SAFEYOLO_COORD_TOKEN_PATH": str(token)}
    env.pop("SAFEYOLO_COORD_SOCKET", None)

    def rpc(requests):
        result = subprocess.run([str(binary), "mcp"], input="".join(json.dumps(item) + "\n" for item in requests), capture_output=True, text=True, env=env, timeout=8)
        assert result.returncode == 0, result.stderr
        return {item["id"]: item for item in map(json.loads, result.stdout.splitlines())}

    def call(name, args):
        return rpc([{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}])[1]["result"]

    yield call, rpc, calls, replies, token
    server.shutdown()
    server.server_close()
    thread.join()


def test_discovery_and_rpc_errors(adapter):
    _, rpc, calls, _, _ = adapter
    results = rpc([
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        [], {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 3, "method": "missing"},
    ])
    assert results[1]["result"]["protocolVersion"] == "2025-03-26"
    tools = results[2]["result"]["tools"]
    by_name = {tool["name"]: tool for tool in tools}
    assert len(tools) == len(by_name)
    assert set(by_name) == {
        "join_room", "read_brief", "get_room_state", "declare_capabilities", "request_room_access", "request_collaboration",
        "send", "send_task", "read_room", "wait_for_coord", "wait_for_attention",
        "read_attention", "wait_for_message",
        "list_approvals", "read_approval", "resolve_approval",
        "create_work", "list_work", "read_work", "claim_work", "release_work", "complete_work", "continue_work",
        "create_signal", "read_signal", "list_signals",
        "publish_work_output", "read_work_applicability", "list_work_outputs", "cancel_work", "attest_work", "list_work_attestations", "read_work_timeline",
        "request_check", "answer_check", "raise_challenge", "respond_challenge", "resolve_challenge", "list_work_reviews",
        "retain_record_set", "import_records", "read_record_set", "read_record",
        "read_record_receipt", "read_record_operation", "query_records", "export_records",
        "set_work_requirements", "select_work_review", "select_work_context", "decide_work_acceptance", "read_work_actions", "receive_work_action",
        "import_github_work", "read_github_work",
        "support_grants", "support_operation", "read_support_operation",
        "diagnostic_evidence", "request_diagnostic_access", "query_diagnostic_evidence", "read_diagnostic_artifact",
        "request_policy_snapshot", "read_policy_snapshot", "discover_policy_capabilities",
        "validate_policy_capability", "observe_support_capability", "assess_policy",
        "submit_policy_change", "read_policy_change",
        "read_work_prerequisite", "resolve_work_prerequisite", "retry_work_prerequisite",
        "read_lifecycle", "request_self_stop", "read_self_stop_request",
    }
    for name, required in {
        "request_room_access": ["room_name", "permissions", "operation_id"],
        "request_collaboration": ["participants", "operation_id"],
        "list_approvals": [],
        "read_approval": ["approval_id"],
        "resolve_approval": ["approval_id", "decision", "delegation", "option"],
        "read_lifecycle": [],
        "request_self_stop": ["operation_id", "shutdown_work_id"],
        "read_self_stop_request": ["operation_id"],
    }.items():
        schema = by_name[name]["inputSchema"]
        assert schema["type"] == "object" and schema["additionalProperties"] is False
        assert schema["required"] == required
        optional = set()
        if name == "request_collaboration":
            optional = {"topic", "ttl_seconds"}
        elif name in {"list_approvals", "read_approval", "resolve_approval"}:
            optional = {"home"}
        assert set(schema["properties"]) == set(required) | optional
    assert by_name["resolve_approval"]["inputSchema"]["properties"]["decision"]["enum"] == ["approve", "reject", "defer"]
    publication = by_name["publish_work_output"]
    assert "64 lowercase hex digits" in publication["description"]
    assert "omit artifact_base64" in publication["description"]
    properties = publication["inputSchema"]["properties"]
    assert "decoded bytes" in properties["target_ref"]["description"]
    assert "Omit for an external reference" in properties["artifact_base64"]["description"]
    assert "artifact_base64" not in publication["inputSchema"]["required"]
    assert by_name["request_room_access"]["inputSchema"]["properties"] == {
        "room_name": {"type": "string"},
        "permissions": {"type": "array", "items": {"type": "string", "enum": ["send", "receive", "page_operator"]}, "minItems": 1},
        "operation_id": {"type": "string"},
    }
    assert results[None]["error"]["code"] == -32600
    assert results[3]["error"]["code"] == -32601
    assert calls == []


def test_selected_context_and_generation_reach_the_canonical_work_api(adapter):
    call, _rpc, calls, _replies, _env = adapter
    expected = {"room_name": "backlog", "work_id": "work-selected", "expected_version": 3,
                "expected_generation": 1, "expected_context_generation": 2}
    context = {"reference": {"owner": "planning", "set": "sha256:" + "a" * 64, "id": "intent"},
               "record_set_base64": "e30="}
    for selected in (context, None):
        result = call("select_work_context", {**expected, "context": selected, "reason": "Amend selected date", "operation_id": f"select-{selected is None}"})
        assert not result.get("isError", False), result
        assert calls[-1][2] == {**{k: v for k, v in expected.items() if k != "room_name"},
                                "action": "select_context", "context": selected, "reason": "Amend selected date", "operation_id": f"select-{selected is None}"}
    for name, extra in (
        ("complete_work", {"short_result": "Result reconciled"}),
        ("publish_work_output", {"expected_target_generation": 0, "target_ref": "artifact:result", "execution_outcome": "succeeded", "summary": "Reconciled result"}),
        ("decide_work_acceptance", {"expected_target_generation": 1, "expected_requirements_version": 1, "verdict": "approve", "summary": "Required review satisfied"}),
    ):
        result = call(name, {**expected, **extra})
        assert not result.get("isError", False), result
        assert calls[-1][2]["expected_context_generation"] == 2
    before = len(calls)
    result = call("select_work_context", {**expected, "reason": "Missing operand", "operation_id": "missing"})
    assert result["isError"]
    assert len(calls) == before


def test_native_exact_work_target_requests(adapter):
    call, _, calls, _, _ = adapter
    target = {"work_id": "work-example", "expected_version": 3, "expected_generation": 1,
              "expected_target_generation": 2, "target_ref": "opaque:sha256:candidate-π",
              "execution_outcome": "succeeded", "summary": "Retained exact candidate",
              "evidence_refs": ["opaque:sha256:evidence"], "operation_id": "publish-output"}
    call("publish_work_output", {"room_name": "backlog", **target})
    assert calls[-1][0:2] == ("POST", "http://_safeyolo.proxy.internal/api/coord/rooms/backlog/work")
    assert calls[-1][2] == {"action": "publish_output", **target}
    call("list_work_outputs", {"room_name": "backlog", "work_id": "work-example", "after_version": 3, "limit": 2})
    assert calls[-1][0] == "GET"
    request = urlsplit(calls[-1][1])
    assert request.path == "/api/coord/rooms/backlog/work"
    assert parse_qs(request.query) == {"work_id": ["work-example"], "outputs": ["true"], "limit": ["2"], "after": ["3"]}
    cancel = {"work_id": "work-example", "expected_version": 4, "expected_generation": 1,
              "reason": "The requested run was cancelled", "operation_id": "cancel-output"}
    call("cancel_work", {"room_name": "backlog", **cancel})
    assert calls[-1][0:2] == ("POST", "http://_safeyolo.proxy.internal/api/coord/rooms/backlog/work")
    assert calls[-1][2] == {"action": "cancel", **cancel}
    evidence = {"work_id": "work-example", "target_generation": 3, "kind": "acceptance",
                "verdict": "reject", "summary": "Check this exact candidate", "evidence_refs": ["https://untrusted.invalid/ref"],
                "operation_id": "attestation"}
    call("attest_work", {"room_name": "backlog", **evidence})
    assert calls[-1][2] == {"action": "attest", **evidence}
    call("list_work_attestations", {"room_name": "backlog", "work_id": "work-example", "after": "att-previous", "limit": 2})
    assert calls[-1][0] == "GET"
    request = urlsplit(calls[-1][1])
    assert request.path == "/api/coord/rooms/backlog/work"
    assert parse_qs(request.query) == {"work_id": ["work-example"], "attestations": ["true"], "limit": ["2"], "after": ["att-previous"]}



def test_native_work_delivery_uses_current_actions_and_canonical_receipt_keys(adapter):
    call, _, calls, _, _ = adapter
    assignee = {"kind": "agent", "id": "bob"}
    call("create_work", {"room_name": "backlog", "title": "Inspect output", "assignee": assignee, "operation_id": "assigned"})
    assert calls[-1][2] == {"action": "create", "title": "Inspect output", "assignee": assignee, "operation_id": "assigned"}
    factory = {"name": "reports", "snapshot_id": "a" * 64}
    call("create_work", {"room_name": "backlog", "title": "Selected report", "factory": factory, "operation_id": "factory"})
    assert calls[-1][2] == {"action": "create", "title": "Selected report", "factory": factory, "operation_id": "factory"}
    call("read_work_actions", {"room_name": "backlog", "work_id": "work-output", "include_received": True})
    assert parse_qs(urlsplit(calls[-1][1]).query) == {"work_id": ["work-output"], "actions": ["true"], "include_received": ["true"]}
    call("receive_work_action", {"room_name": "backlog", "work_id": "work-output", "action_key": "action-exact"})
    assert calls[-1][2] == {"action": "receive_action", "work_id": "work-output", "action_key": "action-exact"}


def test_native_continuation_keeps_explicit_context_and_rejects_a_new_recipient(adapter):
    call, _, calls, _, _ = adapter
    args = {"room_name": "backlog", "work_id": "work-report", "expected_version": 5,
            "expected_generation": 1, "reason": "Inspect the new observation",
            "evidence_refs": ["signal:unmet-need", "artifact:new-observation"],
            "operation_id": "continue-report"}
    call("continue_work", args)
    assert calls[-1][0:2] == ("POST", "http://_safeyolo.proxy.internal/api/coord/rooms/backlog/work")
    assert calls[-1][2] == {"action": "continue", **{key: value for key, value in args.items() if key != "room_name"}}
    before = len(calls)
    for changed in [
        {**args, "participant": {"kind": "agent", "id": "other"}},
        {key: value for key, value in args.items() if key != "operation_id"},
    ]:
        assert call("continue_work", changed)["isError"] is True
    assert len(calls) == before


def test_native_assigned_review_requests_and_revision_reads(adapter):
    call, _, calls, _, _ = adapter
    subject = {"kind": "output", "work_id": "work-output", "target_generation": 3}
    reviewer = {"kind": "agent", "id": "bob"}
    check = {"subject": subject, "criterion": "Inspect the retained result", "reviewer": reviewer, "independent": True, "operation_id": "request-check"}
    call("request_check", {"room_name": "backlog", **check})
    assert calls[-1][2] == {"action": "request_check", **check}
    answer = {"work_id": "work-check", "expected_version": 2, "expected_generation": 1, "verdict": "reject", "summary": "Observed omission", "operation_id": "answer-check"}
    call("answer_check", {"room_name": "backlog", **answer})
    assert calls[-1][2] == {"action": "answer_check", **answer}
    challenge = {"subject": {"kind": "check", "work_id": "work-check", "version": 3}, "assertion": "The conclusion omits evidence", "grounds": "Retained result", "responder": {"kind": "agent", "id": "alice"}, "deciders": [reviewer], "independent": True}
    call("raise_challenge", {"room_name": "backlog", **challenge})
    assert calls[-1][2] == {"action": "raise_challenge", **challenge}
    response = {"work_id": "work-objection", "expected_version": 2, "expected_generation": 1, "summary": "Retained correction", "correction": subject}
    call("respond_challenge", {"room_name": "backlog", **response})
    assert calls[-1][2] == {"action": "respond_challenge", **response}
    disposition = {"work_id": "work-objection", "expected_version": 3, "expected_generation": 1, "expected_response_version": 3, "decision": "dismissed", "reason": "Inspected correction"}
    call("resolve_challenge", {"room_name": "backlog", **disposition})
    assert calls[-1][2] == {"action": "resolve_challenge", **disposition}
    call("read_work", {"room_name": "backlog", "work_id": "work-objection", "version": 3})
    assert parse_qs(urlsplit(calls[-1][1]).query) == {"work_id": ["work-objection"], "version": ["3"]}
    call("list_work_reviews", {"room_name": "backlog", "work_id": "work-output", "after": "work-previous", "limit": 1})
    assert parse_qs(urlsplit(calls[-1][1]).query) == {"work_id": ["work-output"], "reviews": ["true"], "after": ["work-previous"], "limit": ["1"]}


def test_native_acceptance_requirements_and_decisions_share_the_work_endpoint(adapter):
    call, _, calls, _, _ = adapter
    requirements = {"work_id": "work-output", "expected_version": 3, "expected_generation": 1,
                    "expected_requirements_version": 0, "authorities": [{"kind": "agent", "id": "coordinator"}],
                    "deciders": [{"kind": "agent", "id": "reviewer"}], "independent": True,
                    "checks": [{"work_id": "work-check", "version": 2}], "challenges": [], "reason": "Select review"}
    call("set_work_requirements", {"room_name": "backlog", **requirements})
    assert calls[-1][2] == {"action": "set_requirements", **requirements}
    decision = {"work_id": "work-output", "expected_version": 4, "expected_generation": 1,
                "expected_requirements_version": 1, "expected_target_generation": 2,
                "verdict": "approve", "summary": "Observed the retained revision"}
    call("decide_work_acceptance", {"room_name": "backlog", **decision})
    assert calls[-1][2] == {"action": "decide_acceptance", **decision}
    call("set_work_requirements", {"room_name": "backlog", **requirements, "checks": [{"work_id": "work-check", "version": 2, "verdict": "approve"}]})
    assert len(calls) == 2
    call("decide_work_acceptance", {"room_name": "backlog", **decision, "author": "forged"})
    assert len(calls) == 2


@pytest.mark.parametrize("kind", ["check", "challenge"])
@pytest.mark.parametrize("replace", [None, "work-previous-review"])
def test_narrow_review_selection_uses_the_native_work_mutation(adapter, kind, replace):
    call, _, calls, _, _ = adapter
    selection = {"work_id": "work-output", "expected_version": 7, "expected_generation": 1,
                 "expected_requirements_version": 2, "review_kind": kind,
                 "review": {"work_id": "work-new-review", "version": 3},
                 "reason": "Select the current review", "operation_id": "select-current-review"}
    if replace is not None:
        selection["replace_work_id"] = replace
    result = call("select_work_review", {"room_name": "backlog", **selection})
    assert result.get("isError") is not True
    assert calls[0][0:2] == ("POST", "http://_safeyolo.proxy.internal/api/coord/rooms/backlog/work")
    assert calls[0][2] == {"action": "select_review", **selection}


@pytest.mark.parametrize("change", [
    {"review_kind": "unknown"}, {"review": {"work_id": "work-review"}},
    {"review": {"work_id": "work-review", "version": "3"}},
    {"review": {"work_id": "work-review", "version": 3, "definition": {}}},
    {"authorities": []}, {"independent": False}, {"replace_work_id": []},
])
def test_invalid_review_selections_and_policy_fields_never_send(adapter, change):
    call, _, calls, _, _ = adapter
    selection = {"room_name": "backlog", "work_id": "work-output", "expected_version": 7,
                 "expected_generation": 1, "expected_requirements_version": 2, "review_kind": "check",
                 "review": {"work_id": "work-review", "version": 3}, "reason": "Select review"}
    result = call("select_work_review", {**selection, **change})
    assert result["isError"] is True
    assert calls == []


@pytest.mark.parametrize("change", [
    {"subject": {"kind": "output", "work_id": "work-output", "target_generation": 1, "producer": "forged"}},
    {"subject": {"kind": "output", "work_id": "work-output", "version": 1}},
    {"subject": {"kind": "unknown", "work_id": "work-output", "version": 1}},
    {"deciders": ["bob"]}, {"deciders": [{"kind": "agent", "id": "bob", "author": "forged"}]},
    {"independent": "true"}, {"author": "forged"},
])
def test_malformed_review_subjects_and_actors_never_send(adapter, change):
    call, _, calls, _, _ = adapter
    result = call("raise_challenge", {"room_name": "backlog", "subject": {"kind": "output", "work_id": "work-output", "target_generation": 1}, "assertion": "Omission", "grounds": "Evidence", "responder": {"kind": "agent", "id": "alice"}, "deciders": [{"kind": "agent", "id": "bob"}], **change})
    assert result["isError"] is True
    assert calls == []


def test_github_import_uses_local_create_replay_without_remote_access(adapter):
    call, _, calls, _, _ = adapter
    call("import_github_work", {"room_name": "backlog", "url": "https://github.com/owner/repo/issues/42#comment", "operation_id": "seed42"})
    assert len(calls) == 1
    assert calls[0][2] == {"action": "create", "title": "GitHub owner/repo#42", "external_ref": "https://github.com/owner/repo/issues/42", "operation_id": "seed42"}
    call("import_github_work", {"room_name": "backlog", "url": "https://evil.test/o/r/issues/42"})
    assert len(calls) == 1


def test_github_read_without_service_returns_local_work_and_no_secret(adapter):
    call, _, calls, replies, _ = adapter
    work = {"work_id": "work-42", "external_ref": "https://github.com/owner/repo/pull/42", "state": "claimed", "claim_agent_id": "alice", "version": 3, "target_generation": 2}
    replies["/api/coord/rooms/backlog/work"] = (200, work)
    replies["/gateway/services"] = (200, {"authorized": {"other": {"token": "sgw_PRIVATE"}}})
    result = call("read_github_work", {"room_name": "backlog", "work_id": "work-42"})
    assert result["structuredContent"]["work"] == work
    assert result["structuredContent"]["external"]["status"] == "unavailable"
    assert "PRIVATE" not in json.dumps(result)
    assert all(method == "GET" for method, *_ in calls)
    assert [urlsplit(path).path for _, path, *_ in calls] == ["/api/coord/rooms/backlog/work", "/gateway/services", "/api/coord/rooms/backlog/work"]


def test_github_read_requires_current_room_access_even_when_service_is_unavailable(adapter):
    call, _, calls, replies, _ = adapter
    replies["/api/coord/rooms/backlog/work"] = (403, {"error": "room revoked"})
    result = call("read_github_work", {"room_name": "backlog", "work_id": "work-42"})
    assert result["isError"] is True
    assert len(calls) == 1


def test_native_send_defaults_and_exact_task_producer(adapter):
    call, _, calls, _, token = adapter
    result = call("send", {"room_name": "backlog", "body": "marker"})
    assert result["structuredContent"]["sequence"] == 41
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
    assert calls[-1][2] == {"body": "marker", "declared_content_type": "text/markdown", "notify": "none"}
    token.write_text("rotated-fixture-token")
    result = call("send_task", {"room_name": "backlog", "assignee": "forge", "target": "https://example.test/818", "body": "Keep assignee=forge in explanatory text."})
    assert result["isError"] is False
    assert calls[-1][2]["body"] == "TASK target=https://example.test/818 assignee=forge\n\nKeep assignee=forge in explanatory text."
    assert calls[-1][2]["notify"] == ["forge"]
    assert calls[-1][3] == "Bearer rotated-fixture-token"


@pytest.mark.parametrize("change", [{"target": "https://[bad"}, {"target": "issue-818"}, {"assignee": "forge extra"}, {"room_name": ""}, {"body": "TASK target=https://example.test/other assignee=forge"}])
def test_malformed_task_never_sends(adapter, change):
    call, _, calls, _, _ = adapter
    result = call("send_task", {"room_name": "backlog", "assignee": "forge", "target": "https://example.test/818", "body": "work", **change})
    assert result["isError"] is True
    assert calls == []


@given(st.one_of(st.none(), st.booleans(), st.integers(), st.lists(st.integers()), st.dictionaries(st.text(max_size=10), st.integers(), max_size=3)))
@settings(max_examples=30, deadline=None)
def test_untrusted_field_types_do_not_reach_transport(value):
    binary = Path(os.environ.get("SAFEYOLO_COORD_TEST_BINARY", ROOT / "proxy/target/release/safeyolo-coord"))
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "send", "arguments": {"room_name": "backlog", "body": value}}}
    result = subprocess.run([str(binary), "mcp"], input=json.dumps(request) + "\n", capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stderr
    response = json.loads(result.stdout)
    assert response["result"]["isError"] is True
    assert "invalid type or value for body" in response["result"]["content"][0]["text"]


def test_whole_page_resolution_and_failure_hide_cursor(adapter):
    call, _, calls, replies, _ = adapter
    instance = "instance-fixture"
    edges = [{"attention_id": id, "object_id": f"msg-{i}", "room_id": "rm-backlog",
              "kind": "message", "revision_or_sequence": i + 8} for i, id in enumerate(IDS)]
    replies["/api/coord/attention/wait"] = (200, {"edges": edges, "next_cursor": 9, "instance_id": instance})
    for edge in edges:
        replies[f'/api/coord/attention/{edge["attention_id"]}/object'] = (200, {"edge": edge, "object": {"msg_id": edge["object_id"]}})
    result = call("wait_for_coord", {"since_sequence": 7, "limit": 2, "timeout_seconds": 0})
    assert result["structuredContent"] == {
        "next_cursor": 9, "instance_id": instance,
        "objects": [{"edge": edge, "object": {"msg_id": edge["object_id"]}, "instance_id": instance} for edge in edges],
    }
    assert len(calls) == 3
    for _, path, _, authorization in calls[1:]:
        assert parse_qs(urlsplit(path).query) == {"instance_id": [instance]}
        assert authorization == "Bearer fixture-token"
    replies[f"/api/coord/attention/{IDS[1]}/object"] = (403, {"error": "membership revoked"})
    result = call("wait_for_coord", {"since_sequence": 7, "limit": 2, "timeout_seconds": 0})
    assert result["isError"] is True
    failure = result["structuredContent"]
    assert failure["response_received"] is True
    assert failure["http_status"] == 403
    assert failure["error_details"] == {"error": "membership revoked"}
    assert "next_cursor" not in json.dumps(result)
    assert len(calls) == 6  # One read of each object per call, with no retry.
    assert all(method == "GET" for method, *_ in calls)  # Resolution creates no receipt.


@pytest.mark.parametrize("status,value", [(403, {"error": "unauthorized room"}), (503, {"error": "NATS unavailable"}), (503, {"error": "receipt unavailable", "send_outcome": "unknown"})])
def test_refused_unavailable_and_uncertain_sends_are_not_retried(adapter, status, value):
    call, _, calls, replies, _ = adapter
    replies["/api/coord/rooms/backlog/send"] = status, value
    result = call("send", {"room_name": "backlog", "body": "marker"})
    assert result["isError"] is True
    failure = result["structuredContent"]
    assert failure["response_received"] is True
    assert failure["http_status"] == status
    assert failure["error_details"] == value
    assert failure["details_limited"] is False
    assert failure["request_id"] is None
    assert failure["correlation"] == "missing"
    if status == 503:
        diagnostic = failure["diagnostic"]
        assert diagnostic["collection_state"] == "missing_correlation"
        assert diagnostic["reads"] == []
        assert diagnostic["evidence"] is None
    else:
        assert failure["diagnostic"] is None
    assert len(calls) == 1
    if value.get("send_outcome") == "unknown":
        assert "outcome unknown" in result["content"][0]["text"]


def test_failed_send_diagnostics_redact_and_bound_the_response(adapter):
    call, _, calls, replies, _ = adapter
    replies["/api/coord/rooms/backlog/send"] = 503, {
        "error": "receipt unavailable", "send_outcome": "unknown",
        "password": "private-fixture-password", "reason": "fixture-token" + "x" * 4096,
        "request_id": "req-" + "a" * 32,
    }
    result = call("send", {"room_name": "backlog", "body": "marker"})
    assert result["isError"] is True
    failure = result["structuredContent"]
    assert failure["http_status"] == 503
    assert failure["error_details"]["send_outcome"] == "unknown"
    assert failure["error_details"]["password"] == "<redacted>"
    assert failure["error_details"]["reason"].startswith("<redacted>")
    assert len(failure["error_details"]["reason"]) <= 1027
    assert failure["details_limited"] is True
    # A body-supplied identifier cannot select another request's evidence.
    assert failure["request_id"] is None
    assert failure["diagnostic"]["collection_state"] == "missing_correlation"
    assert failure["diagnostic"]["reads"] == []
    serialized = json.dumps(result)
    assert "private-fixture-password" not in serialized
    assert "fixture-token" not in serialized
    assert len(serialized) < 16 * 1024
    assert len(calls) == 1  # No send retry or fabricated-correlation read.


def test_new_collaboration_request_uses_local_canonical_approval_route(adapter):
    call, _, calls, _, _ = adapter
    request = {"participants": ["reviewer"], "topic": "Check the repair", "ttl_seconds": 120,
               "operation_id": "collaboration-request"}
    call("request_collaboration", request)
    assert calls[-1][0:2] == ("POST", "http://_safeyolo.proxy.internal/api/coord/request-collaboration")
    assert calls[-1][2] == request
    before = len(calls)
    assert call("request_collaboration", {**request, "home": "peer"})["isError"]
    assert len(calls) == before
