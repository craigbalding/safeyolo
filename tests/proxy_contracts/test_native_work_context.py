"""Selected Work context through the native CLI, MCP, Agent API and owned NATS."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import pty
import subprocess
import time

import pytest

from tests.proxy_contracts.test_native_coord_operator import ROOM, cli, coord_room_instance, wait_terminal_exit

ALICE = {"kind": "agent", "id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
BOB = {"kind": "agent", "id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
OPERATOR = {"kind": "operator", "id": "operator"}


def mcp(instance, actor, name, arguments, *, error=None):
    environment = {**instance.environment, "SAFEYOLO_COORD_SOCKET": str(instance.paths[actor]),
                   "SAFEYOLO_COORD_TOKEN_PATH": str(instance.root / "data/agent_token")}
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": name, "arguments": {"room_name": ROOM, **arguments}}}
    result = subprocess.run([str(instance.root / "bin/safeyolo-coord"), "mcp"],
                            input=json.dumps(request) + "\n", text=True, capture_output=True,
                            env=environment, timeout=15)
    assert result.returncode == 0, result.stderr
    response = json.loads(result.stdout)["result"]
    if error is not None:
        assert response["isError"], response
        assert error in str(response), response
        return response
    assert not response.get("isError", False), response
    return response["structuredContent"]


def expectations(work):
    return {"work_id": work["work_id"], "expected_version": work["version"],
            "expected_generation": work["claim_generation"]}


def owner_command(instance, command, work, *arguments):
    result = cli(instance, "work", command, ROOM, work["work_id"],
                 "--expected-version", str(work["version"]),
                 "--expected-generation", str(work["claim_generation"]), *arguments, "--json")
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)["work"]


def select(instance, work, path, operation):
    return owner_command(instance, "select-context", work,
                         "--expected-context-generation", str(work["context_generation"]),
                         "--record-set", str(path), "--owner", "planning", "--record-id", "intent",
                         "--reason", "Select the agreed booking request", "--operation-id", operation)


def context_file(path, outcome):
    path.write_text(json.dumps({"schema": "safeyolo.record-set/v1", "records": [{
        "id": "intent", "type": "safeyolo.work-context/v1", "data": {
            "outcome": outcome, "criteria": [{"id": "available", "requirement": "Assess the selected room and date"}],
            "constraints": ["Use the selected room"], "profile": {"local": "review"}, "inputs": []}},
        {"id": "review", "type": "planning.review-profile/v1", "data": {"depth": "Review selected criteria"}}]}) + "\n")
    return path


def publication(work, operation):
    return {**expectations(work), "expected_target_generation": work["target_generation"],
            "expected_context_generation": work["context_generation"], "target_ref": f"artifact:{operation}",
            "execution_outcome": "succeeded", "summary": "The booking assessment is retained", "operation_id": operation}


def review(instance, work, operation):
    check = mcp(instance, "alice", "request_check", {
        "subject": {"kind": "output", "work_id": work["work_id"], "target_generation": work["target_generation"]},
        "criterion": "Assess every criterion in the exact selected booking context", "reviewer": BOB,
        "independent": True, "operation_id": operation})["work"]
    assert check["check"]["subject"]["context"] == work["output"]["context"]
    check = mcp(instance, "bob", "claim_work", {**expectations(check), "operation_id": operation + "-claim"})["work"]
    mcp(instance, "bob", "answer_check", {**expectations(check), "verdict": "approve",
                                         "summary": "All selected criteria were independently assessed",
                                         "operation_id": operation + "-answer"})
    return mcp(instance, "bob", "read_work", {"work_id": check["work_id"]})


def acceptance(work, operation):
    return {**expectations(work), "expected_requirements_version": work["acceptance_requirements"]["version"],
            "expected_target_generation": work["target_generation"], "expected_context_generation": work["context_generation"],
            "verdict": "approve", "summary": "Selected criteria and required review are satisfied", "operation_id": operation}


def record_input(data, owner="planning", record_id="assessment"):
    raw = json.dumps(data).encode()
    return {"reference": {"owner": owner, "set": "sha256:" + hashlib.sha256(raw).hexdigest(), "id": record_id},
            "record_set_base64": base64.b64encode(raw).decode()}


def criterion_context(path, *, rule=None, premises=(), inputs=(), **profile):
    rule = rule or {"rule": "Assess honestly", "accepted": ["met", "not_met", "unverified", "not_applicable"],
                    "require_support": True}
    data = {"schema": "safeyolo.record-set/v1", "records": [
        {"id": "intent", "type": "safeyolo.work-context/v1", "data": {
            "outcome": "Assess the selected room and date", "criteria": [
                {"id": "available", "requirement": "Assess availability for the selected room and date"}],
            "profile": {"local": "review"}, "inputs": list(inputs)}},
        {"id": "review", "type": "safeyolo.criterion-profile/v1", "data": {
            "rules": {"available": rule}, "premises": list(premises), **profile}}]}
    path.write_text(json.dumps(data))
    return path


def assessed_publication(work, operation, *, rows=None, contributions=(), review=None, extra=()):
    context = work["selected_context"]["record"]["reference"]
    selected = json.loads(base64.b64decode(work["selected_context"]["record"]["record_set_base64"]))
    profile_link = next(record["data"]["profile"] for record in selected["records"] if record["id"] == context["id"])
    profile = {**context, "id": profile_link["local"]} if "local" in profile_link else profile_link
    rows = rows if rows is not None else [{"id": "available", "rule": "Assess honestly",
        "disposition": "unverified", "rationale": "Two attributable sources disagree",
        "support": [{"local": "positive"}], "challenges": [{"local": "contrary"}],
        "reported_author": "An AI-generated assessment, retained as reported"}]
    assessment = {"context": context, "profile": profile, "criteria": rows,
                  "contributions": list(contributions), "review": review or {"disposition": "complete"}}
    data = {"schema": "safeyolo.record-set/v1", "records": [
        {"id": "assessment", "type": "safeyolo.work-assessment/v1", "data": assessment},
        {"id": "positive", "type": "safeyolo.observation/v1", "data": {
            "text": "The first source reported availability", "basis_kind": "reported"}},
        {"id": "contrary", "type": "safeyolo.observation/v1", "data": {
            "text": "The second source reported no availability", "basis_kind": "reported"}}, *extra]}
    return {**publication(work, operation), "assessment": record_input(data)}


def new_work(instance, operation):
    work = mcp(instance, "alice", "create_work", {"title": "Assess selected criteria", "assignee": ALICE,
                                                 "operation_id": operation})["work"]
    return mcp(instance, "alice", "claim_work", {**expectations(work), "operation_id": operation + "-claim"})["work"]


def publish_assessment(instance, work, operation, **kwargs):
    return mcp(instance, "alice", "publish_work_output", assessed_publication(work, operation, **kwargs))["work"]


def applicability(instance, work, actor="bob"):
    return mcp(instance, actor, "read_work_applicability", {"work_id": work["work_id"]})


def finding_codes(report):
    return {row["code"] for row in report["evaluation"]["findings"]}


def test_criterion_coverage_negative_delivery_and_required_review_renewal(tmp_path):
    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        work = new_work(instance, "coverage")
        work = select(instance, work, criterion_context(tmp_path / "criteria.json"), "criteria")
        work = owner_command(instance, "set-requirements", work, "--expected-requirements-version", "0",
                             "--authorities", json.dumps([OPERATOR]), "--deciders", json.dumps([BOB]),
                             "--independent", "true", "--reason", "Independent domain assessment", "--operation-id", "policy")
        work = mcp(instance, "alice", "publish_work_output", publication(work, "no-assessment"))["work"]
        assert "missing_assessment" in finding_codes(applicability(instance, work))
        mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "missing-approval"), error="criterion evaluation")
        work = publish_assessment(instance, work, "omission", rows=[])
        report = applicability(instance, work)
        assert report["evaluation"]["missing_criteria"] == ["available"]
        assert not report["evaluation"]["accounted"]
        payload = assessed_publication(work, "weaker")
        data = json.loads(base64.b64decode(payload["assessment"]["record_set_base64"]))
        data["records"][0]["data"]["profile"]["id"] = "weaker-profile"
        payload["assessment"] = record_input(data)
        work = mcp(instance, "alice", "publish_work_output", payload)["work"]
        assert "selected_contract_mismatch" in finding_codes(applicability(instance, work))
        work = publish_assessment(instance, work, "unsupported-na", rows=[{
            "id": "available", "rule": "Assess honestly", "rationale": "No evidence is available",
            "disposition": "not_applicable", "support": [{"local": "positive"}]}])
        assert "unsupported_not_applicable" in finding_codes(applicability(instance, work))
        work = publish_assessment(instance, work, "inconclusive")
        report = applicability(instance, work)
        assert report["evaluation"]["accounted"] and report["evaluation"]["eligible"]
        assert report["evaluation"]["criteria"][0]["disposition"] == "unverified"
        assert len(report["evaluation"]["premises"]) == 2
        assert report["evaluation"]["source_update_coverage"] == "unknown"
        assert report["evaluation"]["submitter"] == ALICE
        # Both explicit JSON and human terminal presentation use the same read.
        shown = cli(instance, "work", "show", ROOM, work["work_id"], "--applicability", "true", "--json")
        assert shown.returncode == 0, shown.stderr
        assert json.loads(shown.stdout)["evaluation"]["criteria"] == report["evaluation"]["criteria"]
        human = cli(instance, "work", "show", ROOM, work["work_id"], "--applicability", "true")
        assert human.returncode == 0 and "Domain outcome: unverified" in human.stdout, human
        master, slave = pty.openpty()
        process = None
        try:
            process = subprocess.Popen([str(instance.root / "bin/safeyolo"), "--instance-dir", str(instance.root),
                "coord", "work", "show", ROOM, work["work_id"], "--applicability", "true"],
                stdin=slave, stdout=slave, stderr=slave, env=instance.environment)
            os.close(slave)
            output = bytearray()
            assert wait_terminal_exit(process, master, output, timeout=15) == 0, output
            assert b"Domain outcome: unverified" in output and b"Source update coverage: unknown" in output
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
            os.close(master)
        check = review(instance, work, "domain-review")
        work = owner_command(instance, "select-review", work,
                             "--expected-requirements-version", str(work["acceptance_requirements"]["version"]),
                             "--review-kind", "check", "--review", json.dumps({"work_id": check["work_id"], "version": check["version"]}),
                             "--reason", "Use exact domain review", "--operation-id", "select-domain-review")
        work = mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "negative-delivery"))["work"]
        assert applicability(instance, work)["acceptance_status"]["state"] == "accepted"
        mcp(instance, "alice", "continue_work", {**expectations(check), "reason": "Recheck changed evidence",
            "evidence_refs": ["case:changed-evidence"], "operation_id": "unauthorized-renewal"}, error="root acceptance-amendment authority")
        check = owner_command(instance, "continue", check, "--reason", "Recheck changed evidence",
                              "--evidence-refs", json.dumps(["case:changed-evidence"]), "--operation-id", "renewal")
        report = applicability(instance, work)
        assert report["acceptance_status"]["state"] == "pending"
        assert report["native_rechecks"][0]["action"] == "answer_check"
        mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "old-answer"), error="obligations are unmet")
        mcp(instance, "bob", "answer_check", {**expectations(check), "verdict": "approve",
            "summary": "The inconclusive result remains justified", "operation_id": "renewed-answer"})
        work = mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "renewed-approval"))["work"]
        assert applicability(instance, work)["acceptance_status"]["state"] == "accepted"
        # Reported budget exhaustion and required repairs remain unresolved;
        # optional suggestions do not become a new acceptance gate.
        work = publish_assessment(instance, work, "exhausted", review={"disposition": "blocked", "budget_exhausted": True,
            "required_repairs": ["Resolve the contradictory input"], "suggestions": ["Rephrase the title"]})
        report = applicability(instance, work)
        assert "review_unresolved" in finding_codes(report)
        assert report["native_rechecks"][0]["replacement_required"]
        assert report["native_rechecks"][0]["action"] is None
        assert report["native_rechecks"][0]["authority"] == [OPERATOR]


def test_exact_contributions_bind_authorized_dimensions_and_expose_cycles(tmp_path):
    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        dimensions = {"room": "A", "date": "2026-12-10", "scope": "booking"}
        children = []
        for index in range(2):
            child = new_work(instance, f"child-{index}")
            path = context_file(tmp_path / f"child-{index}.json", "Assess a contribution")
            data = json.loads(path.read_text())
            data["records"][0]["data"]["dimensions"] = dimensions
            path.write_text(json.dumps(data))
            child = select(instance, child, path, f"child-context-{index}")
            child = mcp(instance, "alice", "publish_work_output", publication(child, f"child-output-{index}"))["work"]
            children.append(child)
        work = new_work(instance, "aggregate")
        rule = {"rule": "Assess honestly", "accepted": ["unverified"], "require_support": True,
                "dimensions": dimensions, "contributions": ["cost", "capacity"], "disjoint": True}
        work = select(instance, work, criterion_context(tmp_path / "aggregate.json", rule=rule), "aggregate-context")
        contributions = [{"id": name, "criterion": "available", "rationale": f"{name} for the selected booking",
            "dimensions": dimensions, "portions": [name], "output": {key: child[key] for key in (
                "room_id", "work_id", "target_generation", "target_ref")}} for name, child in zip(("cost", "capacity"), children, strict=True)]
        work = publish_assessment(instance, work, "aggregate-output", contributions=contributions)
        assert applicability(instance, work)["evaluation"]["eligible"]
        # A later publication does not erase the exact historical child output.
        children[0] = mcp(instance, "alice", "publish_work_output", publication(children[0], "later-child"))["work"]
        assert applicability(instance, work)["evaluation"]["eligible"]
        rule["current_contributions"] = True
        work = select(instance, work, criterion_context(tmp_path / "aggregate.json", rule=rule), "require-current-child")
        work = publish_assessment(instance, work, "current-child-output", contributions=contributions)
        assert "child_output_unavailable" in finding_codes(applicability(instance, work))
        rule["current_contributions"] = False
        work = select(instance, work, criterion_context(tmp_path / "aggregate.json", rule=rule), "historical-child")
        contributions[1]["dimensions"] = {**dimensions, "date": "2026-12-11"}
        work = publish_assessment(instance, work, "wrong-date", contributions=contributions)
        assert "incompatible_contribution" in finding_codes(applicability(instance, work))
        contributions[1]["dimensions"] = dimensions
        # A producer's correct-looking labels cannot rewrite a child's context.
        path = context_file(tmp_path / "changed-child.json", "Assess a different room")
        data = json.loads(path.read_text())
        data["records"][0]["data"]["dimensions"] = {**dimensions, "room": "B"}
        path.write_text(json.dumps(data))
        children[1] = select(instance, children[1], path, "changed-child-context")
        children[1] = mcp(instance, "alice", "publish_work_output", publication(children[1], "changed-child"))["work"]
        contributions[1]["output"] = {key: children[1][key] for key in ("room_id", "work_id", "target_generation", "target_ref")}
        work = publish_assessment(instance, work, "false-label", contributions=contributions)
        assert "child_output_unavailable" in finding_codes(applicability(instance, work))
        contributions[1]["dimensions"] = {}
        contributions[1]["portions"] = ["cost"]
        contributions[0]["depends_on"] = ["capacity"]
        contributions[1]["depends_on"] = ["cost"]
        work = publish_assessment(instance, work, "overlap-cycle", contributions=contributions)
        codes = finding_codes(applicability(instance, work))
        assert {"overlapping_contribution", "circular_contribution"} <= codes
        contributions[1]["output"]["target_generation"] += 1
        work = publish_assessment(instance, work, "wrong-generation", contributions=contributions[:1])
        assert "missing_contribution" in finding_codes(applicability(instance, work))
        work = publish_assessment(instance, work, "unavailable-generation", contributions=contributions)
        assert "child_output_unavailable" in finding_codes(applicability(instance, work))
        contributions[0]["output"] = {key: work[key] for key in ("room_id", "work_id", "target_generation", "target_ref")}
        contributions[0]["output"].update(target_generation=work["target_generation"] + 1, target_ref="artifact:self-justification")
        work = publish_assessment(instance, work, "self-justification", contributions=contributions)
        assert any("circular parent" in f["detail"] for f in applicability(instance, work)["evaluation"]["findings"])


def test_material_basis_selective_updates_expiry_and_current_revision(tmp_path):
    from tests.proxy_contracts.test_native_records import record_bytes, ref, retain

    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        source = retain(instance, record_bytes({"id": "source", "type": "safeyolo.source/v1", "data": {
            "text": "Venue report", "reported_author": "Venue contact"}}), "source")["receipt"]
        source_ref = ref(source, "source")
        claims = [
            {"id": "price", "type": "safeyolo.assumption/v1", "data": {"text": "Price may cover the booking",
                "basis_kind": "assumed", "material": True, "dependencies": [{"reference": source_ref,
                    "part": "/text", "mode": "current", "selection": source_ref}]}},
            {"id": "capacity", "type": "safeyolo.claim/v1", "data": {"text": "Capacity remains a separate use",
                "dependencies": [{"reference": source_ref, "part": "/reported_author"}]}},
            {"id": "decision", "type": "safeyolo.decision/v1", "data": {"text": "Proceed within the selected tolerance"}},
        ]
        first = retain(instance, record_bytes(*claims), "claims")["receipt"]
        affected = mcp(instance, "bob", "query_records", {"query": {"kind": "affected", "reference": source_ref,
            "changed_parts": ["/text"], "limit": 1}})
        found = list(affected["items"])
        while affected["next_after"]:
            affected = mcp(instance, "bob", "query_records", {"query": {"kind": "affected", "reference": source_ref,
                "changed_parts": ["/text"], "limit": 1, "after": affected["next_after"]}})
            found.extend(affected["items"])
        assert [row["source"]["id"] for row in found] == ["price"]
        work = new_work(instance, "material")
        path = criterion_context(tmp_path / "material.json", premises=[ref(first, "price")], inputs=[source_ref],
                                 require_consequences=True, require_resolution=True, require_proceed_decision=True)
        work = select(instance, work, path, "material-context")
        work = publish_assessment(instance, work, "material-output")
        assert {"missing_consequences", "missing_resolution_condition", "missing_proceed_decision"} <= finding_codes(applicability(instance, work))
        claims[0]["data"].update(consequences="A larger budget may be required", resolution_condition="Obtain an exact quote",
                                  proceed_decision={"local": "decision"})
        resolved = retain(instance, record_bytes(*claims), "relied-upon")["receipt"]
        path = criterion_context(path, premises=[ref(resolved, "price")], inputs=[source_ref],
                                 require_consequences=True, require_resolution=True, require_proceed_decision=True)
        work = select(instance, work, path, "relied-upon-context")
        work = publish_assessment(instance, work, "relied-upon-output")
        report = applicability(instance, work)
        assert report["evaluation"]["eligible"]
        assert any(p["basis_kind"] == "assumed" and p["material"] for p in report["evaluation"]["premises"])
        update = retain(instance, record_bytes({"id": "source", "type": "safeyolo.source/v1", "data": {
            "text": "Updated venue report"}, "supersedes": [source_ref]}), "update")["receipt"]
        report = applicability(instance, work)
        assert report["evaluation"]["applicability"] == "potentially_affected"
        assert report["evaluation"]["source_update_coverage"] == "unknown"
        assert report["effects"] == "none" and work["state"] == "claimed"
        dependency = claims[0]["data"]["dependencies"][0]
        dependency.update(mode="freshness_bound", expires_at_ms=int(time.time() * 1000) - 1)
        expired = retain(instance, record_bytes(*claims), "expired")["receipt"]
        path = criterion_context(path, premises=[ref(expired, "price")], inputs=[source_ref])
        work = select(instance, work, path, "expired-context")
        work = publish_assessment(instance, work, "expired-output")
        assert "expired_basis" in finding_codes(applicability(instance, work))
        dependency.update(mode="current", selection=ref(update, "source"))
        revised = retain(instance, record_bytes(*claims), "current-revision")["receipt"]
        path = criterion_context(path, premises=[ref(revised, "price")], inputs=[ref(update, "source")])
        work = select(instance, work, path, "current-revision-context")
        work = publish_assessment(instance, work, "current-revision-output")
        assert "selected_revision_changed" in finding_codes(applicability(instance, work))


@pytest.mark.parametrize("support_kind", ["inline_domain", "retained_domain", "shared", "shared_envelope"])
def test_required_basis_closure_controls_native_acceptance(tmp_path, support_kind):
    from tests.proxy_contracts.test_native_records import ref, retain

    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        work = new_work(instance, "basis-closure")
        path = criterion_context(tmp_path / "basis-context.json")
        work = select(instance, work, path, "basis-context")
        work = owner_command(instance, "set-requirements", work, "--expected-requirements-version", "0",
                             "--authorities", json.dumps([OPERATOR]), "--deciders", json.dumps([BOB]),
                             "--independent", "true", "--reason", "Independent basis review", "--operation-id", "basis-policy")
        source = record_input({"schema": "safeyolo.record-set/v1", "records": [{
            "id": "source", "type": "safeyolo.observation/v1", "data": {"text": "The source is retained"}}]},
                              owner=work["room_id"], record_id="source")
        missing = source["reference"]
        bridge = {"id": "bridge", "type": "venue.analysis/v1", "data": {"a": missing}}
        schemas = {"venue.analysis/v1": [{"pointer": "/a", "relation": "basis"}]}
        if support_kind == "shared":
            bridge = {"id": "bridge", "type": "safeyolo.observation/v1",
                      "data": {"text": "The analysis relies on a source", "basis": [missing]}}
        elif support_kind == "shared_envelope":
            bridge = {"id": "bridge", "type": "safeyolo.observation/v1",
                      "data": {"text": "The analysis relies on a source"},
                      "references": [{"relation": "basis", "target": missing}]}
        support = {"local": "bridge"}
        extra = [bridge]
        if support_kind == "retained_domain":
            retained = retain(instance, json.dumps({"schema": "safeyolo.record-set/v1",
                "reference_schemas": schemas, "records": [bridge]}).encode(), "retain-bridge")["receipt"]
            support = ref(retained, "bridge")
            extra = []
        payload = assessed_publication(work, "basis-output", rows=[{
            "id": "available", "rule": "Assess honestly", "disposition": "unverified",
            "rationale": "The analysis relies on the exact source", "support": [support]}], extra=extra)
        data = json.loads(base64.b64decode(payload["assessment"]["record_set_base64"]))
        data["reference_schemas"] = schemas
        payload["assessment"] = record_input(data)
        work = mcp(instance, "alice", "publish_work_output", payload)["work"]
        report = applicability(instance, work)
        assert report["evaluation"]["accounted"]
        assert not report["evaluation"]["eligible"]
        assert report["evaluation"]["applicability"] == "unknown"
        assert any(row["code"] == "unavailable_basis" and row["reference"] == missing
                   for row in report["evaluation"]["findings"])
        shown = cli(instance, "work", "show", ROOM, work["work_id"], "--applicability", "true")
        assert shown.returncode == 0, shown.stderr
        assert "unavailable_basis" in shown.stdout
        mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "missing-basis-approval"),
            error="criterion evaluation")
        assert mcp(instance, "bob", "read_work", {"work_id": work["work_id"]})["acceptance_status"]["state"] != "accepted"

        retain(instance, base64.b64decode(source["record_set_base64"]), "retain-source")
        report = applicability(instance, work)
        assert report["evaluation"]["eligible"]
        assert report["evaluation"]["applicability"] == "current"
        work = mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "resolved-basis-approval"))["work"]
        assert mcp(instance, "bob", "read_work", {"work_id": work["work_id"]})["acceptance_status"]["state"] == "accepted"


def test_criterion_acceptance_revalidates_current_source_access(tmp_path):
    from tests.proxy_contracts.test_native_records import record_bytes, ref

    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        result = cli(instance, "room", "create", "evidence-private", "--json")
        assert result.returncode == 0, result.stderr
        granted = cli(instance, "grant", "evidence-private", "alice", "--operation-id", "private-alice")
        assert granted.returncode == 0, granted.stderr
        path = tmp_path / "private-source.json"
        path.write_bytes(record_bytes({"id": "observation", "type": "safeyolo.observation/v1", "data": {
            "text": "A private source reported availability", "basis_kind": "observed"}}))
        retained = cli(instance, "records", "retain", "evidence-private", str(path), "--json")
        assert retained.returncode == 0, retained.stderr
        receipt = json.loads(retained.stdout)["receipt"]
        work = new_work(instance, "access")
        context = criterion_context(tmp_path / "access-context.json", premises=[ref(receipt, "observation")])
        work = select(instance, work, context, "access-context")
        work = owner_command(instance, "set-requirements", work, "--expected-requirements-version", "0",
                             "--authorities", json.dumps([OPERATOR]), "--deciders", json.dumps([BOB]),
                             "--independent", "true", "--reason", "Independent source assessment", "--operation-id", "access-policy")
        work = publish_assessment(instance, work, "access-output")
        assert applicability(instance, work, "alice")["evaluation"]["eligible"]
        assert "unavailable_basis" in finding_codes(applicability(instance, work))
        mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "inaccessible-approval"), error="criterion evaluation")
        granted = cli(instance, "grant", "evidence-private", "bob", "receive", "--operation-id", "private-bob")
        assert granted.returncode == 0, granted.stderr
        assert applicability(instance, work)["evaluation"]["eligible"]
        work = mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "accessible-approval"))["work"]
        assert applicability(instance, work)["acceptance_status"]["state"] == "accepted"
        revoked = cli(instance, "revoke", "evidence-private", "bob", "--operation-id", "private-bob-revoke")
        assert revoked.returncode == 0, revoked.stderr
        report = applicability(instance, work)
        assert report["acceptance_status"]["state"] == "accepted"  # historical decision
        assert "unavailable_basis" in finding_codes(report)  # present applicability


def test_missing_selected_profile_stays_unknown_until_exact_custody_is_available(tmp_path):
    from tests.proxy_contracts.test_native_records import retain

    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        work = new_work(instance, "missing-profile")
        profile_set = {"schema": "safeyolo.record-set/v1", "records": [{"id": "review",
            "type": "safeyolo.criterion-profile/v1", "data": {"rules": {"available": {
                "rule": "Assess honestly", "accepted": ["unverified"], "require_support": True}}}}]}
        raw = json.dumps(profile_set).encode()
        profile_ref = {"owner": work["room_id"], "set": "sha256:" + hashlib.sha256(raw).hexdigest(), "id": "review"}
        path = criterion_context(tmp_path / "missing-profile.json")
        data = json.loads(path.read_text())
        data["records"][0]["data"]["profile"] = profile_ref
        data["records"] = data["records"][:1]
        path.write_text(json.dumps(data))
        work = select(instance, work, path, "missing-profile-context")
        work = publish_assessment(instance, work, "missing-profile-output")
        report = applicability(instance, work)
        assert "unavailable_profile" in finding_codes(report)
        assert not report["evaluation"]["eligible"]
        retain(instance, raw, "make-profile-available")
        report = applicability(instance, work)
        assert report["evaluation"]["eligible"]
        assert report["evaluation"]["profile"] == profile_ref


def test_selected_factory_regenerates_exact_reviews_and_keeps_context_free_work(tmp_path):
    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        directory = tmp_path / "factory"
        directory.mkdir()
        (directory / "role.md").write_text("Assess the exact selected criteria and retained output.\n")
        source = directory / "factory.toml"
        source.write_text(f'''schema="safeyolo.factory/v1"
name="criterion-fixture"
room="{ROOM}"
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
criterion="Independently assess the exact criteria and output"
independent=true
''')
        approved = instance.cli("factory", "approve", str(source), "--yes", "--json")
        assert approved.returncode == 0, approved.stderr
        snapshot = (instance.root / "factories/criterion-fixture/approved").read_text().strip()
        factory = {"name": "criterion-fixture", "snapshot_id": snapshot}
        work = mcp(instance, "alice", "create_work", {"title": "Factory criterion assessment", "assignee": ALICE,
            "factory": factory, "operation_id": "factory-create"})["work"]
        path = criterion_context(tmp_path / "factory-context.json", independent_acceptance=True)
        context = record_input(json.loads(path.read_text()), record_id="intent")
        mcp(instance, "alice", "select_work_context", {**expectations(work), "expected_context_generation": 0,
            "context": context, "reason": "Producer attempts to change the selected criteria",
            "operation_id": "factory-producer-amendment"}, error="recorded authority")
        work = select(instance, work, path, "factory-select")
        work = mcp(instance, "alice", "claim_work", {**expectations(work), "operation_id": "factory-claim"})["work"]
        previous = None
        for generation in range(2):
            work = publish_assessment(instance, work, f"factory-output-{generation}")
            checks = work["factory"]["current_checks"]
            assert len(checks) == 1 and checks[0] != previous
            previous = checks[0]
            assert len(work["acceptance_requirements"]["checks"]) == 1
            report = applicability(instance, work)
            assert report["evaluation"]["eligible"]
            assert report["acceptance_status"]["state"] == "pending"
            check = mcp(instance, "bob", "read_work", {"work_id": checks[0]})
            assert check["check"]["subject"]["context"] == work["output"]["context"]
            check = mcp(instance, "bob", "claim_work", {**expectations(check), "operation_id": f"factory-review-claim-{generation}"})["work"]
            mcp(instance, "bob", "answer_check", {**expectations(check), "verdict": "approve",
                "summary": "The exact inconclusive assessment is supported", "operation_id": f"factory-review-answer-{generation}"})
            work = mcp(instance, "bob", "decide_work_acceptance", acceptance(work, f"factory-accept-{generation}"))["work"]
            assert applicability(instance, work)["acceptance_status"]["state"] == "accepted"
        minimal = mcp(instance, "alice", "create_work", {"title": "Minimal factory work", "assignee": ALICE,
            "factory": factory, "operation_id": "factory-minimal"})["work"]
        minimal = mcp(instance, "alice", "claim_work", {**expectations(minimal), "operation_id": "factory-minimal-claim"})["work"]
        minimal = mcp(instance, "alice", "publish_work_output", publication(minimal, "factory-minimal-output"))["work"]
        assert len(minimal["factory"]["current_checks"]) == 1
        assert applicability(instance, minimal)["evaluation"] is None


def test_context_amendment_preserves_history_and_requires_explicit_continuation(tmp_path):
    with coord_room_instance(tmp_path, source_fixture=True) as instance:
        work = mcp(instance, "alice", "create_work", {"title": "Assess a booking", "assignee": ALICE,
                                                     "external_ref": "case:booking-42", "operation_id": "create"})["work"]
        original = work
        first = context_file(tmp_path / "first.json", "Assess availability for Tuesday")
        work = select(instance, work, first, "select-first")
        selected = work
        visible = mcp(instance, "bob", "read_work", {"work_id": work["work_id"]})
        assert visible["selected_context"]["data"]["outcome"] == "Assess availability for Tuesday"
        decoded = base64.b64decode(work["selected_context"]["record"]["record_set_base64"])
        assert decoded == first.read_bytes()
        assert work["selected_context"]["record"]["reference"]["set"] == "sha256:" + hashlib.sha256(decoded).hexdigest()
        work = mcp(instance, "alice", "claim_work", {**expectations(work), "operation_id": "claim"})["work"]
        work = mcp(instance, "alice", "publish_work_output", publication(work, "first-output"))["work"]
        check = review(instance, work, "first-review")
        work = owner_command(instance, "set-requirements", work, "--expected-requirements-version", "0",
                             "--authorities", json.dumps([OPERATOR]), "--deciders", json.dumps([BOB]),
                             "--independent", "true", "--checks", json.dumps([{"work_id": check["work_id"], "version": check["version"]}]),
                             "--reason", "Require independent review of all selected criteria", "--operation-id", "requirements")
        work = mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "accept-first"))["work"]
        work = mcp(instance, "alice", "complete_work", {**expectations(work), "expected_context_generation": 1,
                                                        "operation_id": "complete-first"})["work"]
        historical_version = work["version"]
        second = context_file(tmp_path / "second.json", "Assess availability for Wednesday")
        work = select(instance, work, second, "select-second")
        assert work["state"] == "done" and work["claim_generation"] == 1
        current = mcp(instance, "bob", "read_work", {"work_id": work["work_id"]})
        assert current["external_ref"] == "case:booking-42"
        assert current["acceptance_status"]["state"] == "pending"
        assert current["acceptance_status"]["reason"] == "context_changed"
        assert current["acceptance_status"]["decisions"][0]["context"]["generation"] == 1
        assert current["acceptance_status"]["decisions"][0]["stale_reason"] == "context_changed"
        history = mcp(instance, "bob", "read_work", {"work_id": work["work_id"], "version": historical_version})
        assert history["acceptance_decisions"][0]["context"]["generation"] == 1
        assert history["selected_context"]["data"]["outcome"] == "Assess availability for Tuesday"
        assert select(instance, original, first, "select-first") == selected
        mcp(instance, "alice", "select_work_context", {**expectations(work), "expected_context_generation": 2,
                                                       "context": None, "reason": "Omit old criteria", "operation_id": "weaken"}, error="recorded authority")
        stale = {**publication(work, "stale-output"), "expected_context_generation": 1}
        mcp(instance, "alice", "publish_work_output", stale, error="stale selected context")
        mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "stale-acceptance"), error="earlier context")
        for actor in ("alice", "bob"):
            actions = mcp(instance, actor, "read_work_actions", {"work_id": work["work_id"], "include_received": True})["actions"]
            assert not any(a["kind"] in {"execute_work", "decide_acceptance"} for a in actions)
        work = owner_command(instance, "continue", work, "--reason", "Assess the selected new date",
                             "--evidence-refs", json.dumps(["case:booking-42/amendment"]), "--operation-id", "continue")
        assert work["state"] == "claimed" and work["claim_generation"] == 2
        work = mcp(instance, "alice", "publish_work_output", publication(work, "second-output"))["work"]
        mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "omit-review"), error="obligations are unmet")
        replacement = review(instance, work, "second-review")
        work = owner_command(instance, "select-review", work,
                             "--expected-requirements-version", str(work["acceptance_requirements"]["version"]),
                             "--review-kind", "check", "--review", json.dumps({"work_id": replacement["work_id"], "version": replacement["version"]}),
                             "--replace-work-id", check["work_id"], "--reason", "Review the current selected request", "--operation-id", "replace-review")
        work = mcp(instance, "bob", "decide_work_acceptance", acceptance(work, "accept-second"))["work"]
        current = mcp(instance, "bob", "read_work", {"work_id": work["work_id"]})
        assert current["acceptance_status"]["state"] == "accepted"
        assert current["acceptance_status"]["context"]["generation"] == 2
