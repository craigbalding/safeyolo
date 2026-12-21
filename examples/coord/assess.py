#!/usr/bin/env python3
"""Publish a domain assessment through the installed native Coord interfaces.

Run inside the assigned producer's agent environment. This example submits
records and native Work operations; it performs no procurement, research query,
host change or monitoring action. Independent review runs in another session.
"""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import uuid
from pathlib import Path


def call(binary, room, output, tool, arguments):
    """Keep the exact pending request before calling the native client once."""
    arguments = {"room_name": room, **arguments}
    pending = output / "pending-request.json"
    pending.write_text(json.dumps({"tool": tool, "arguments": arguments}, indent=2) + "\n")
    result = subprocess.run([binary, "call", tool], input=json.dumps(arguments),
                            capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError(f"{tool} failed: {result.stderr or result.stdout}\nExact request retained at {pending}")
    response = json.loads(result.stdout)
    pending.unlink()
    return response


def expectations(work):
    return {"work_id": work["work_id"], "expected_version": work["version"],
            "expected_generation": work["claim_generation"]}


def publish(args):
    """Keep domain input construction separate from native storage and judgment."""
    example = json.loads(args.input.read_text())
    args.output.mkdir(parents=True, exist_ok=True)
    if (args.output / "pending-request.json").exists():
        raise ValueError("Reconcile the existing pending-request.json before another call")

    def invoke(tool, **operands):
        return call(args.coord_binary, args.room, args.output, tool, operands)

    producer = {"kind": "agent", "id": args.producer_agent_id}
    reviewer = {"kind": "agent", "id": args.reviewer_agent_id}
    work = invoke("create_work", title=example["title"], assignee=producer,
                  operation_id=args.run_id + "-create")["work"]
    work = invoke("claim_work", **expectations(work), operation_id=args.run_id + "-claim")["work"]
    encoded = base64.b64encode((json.dumps(example["record_set"], ensure_ascii=False) + "\n").encode()).decode()
    receipt = invoke("retain_record_set", record_set_base64=encoded,
                     operation_id=args.run_id + "-retain")["receipt"]

    def reference(record_id):
        return {"owner": receipt["owner"], "set": receipt["set"], "id": record_id}

    work = invoke("select_work_context", **expectations(work), expected_context_generation=0,
                  context={"reference": reference("intent")}, reason="Select the domain request and review rules",
                  operation_id=args.run_id + "-context")["work"]
    work = invoke("set_work_requirements", **expectations(work), expected_requirements_version=0,
                  authorities=[producer], deciders=[reviewer], independent=True, checks=[], challenges=[],
                  reason="The distinct reviewer decides native acceptance",
                  operation_id=args.run_id + "-requirements")["work"]

    contributions = []
    for delegate in example.get("delegates", []):
        name = delegate["id"]
        child = invoke("create_work", title=delegate["title"], assignee=producer,
                       operation_id=args.run_id + "-" + name + "-create")["work"]
        child = invoke("claim_work", **expectations(child),
                       operation_id=args.run_id + "-" + name + "-claim")["work"]
        child = invoke("select_work_context", **expectations(child), expected_context_generation=0,
                       context={"reference": reference(delegate["context"])},
                       reason="Bind the contribution to its actual room and date",
                       operation_id=args.run_id + "-" + name + "-context")["work"]
        child = invoke("publish_work_output", **expectations(child), expected_target_generation=0,
                       expected_context_generation=child["context_generation"],
                       target_ref=f"coord-record-set://{receipt['owner']}/{receipt['set']}",
                       execution_outcome="succeeded", summary=delegate["summary"],
                       operation_id=args.run_id + "-" + name + "-publish")["work"]
        invoke("complete_work", **expectations(child), expected_context_generation=child["context_generation"],
               short_result=delegate["summary"], operation_id=args.run_id + "-" + name + "-complete")
        contributions.append({"id": name, "criterion": delegate["criterion"],
                              "output": {key: child[key] for key in (
                                  "room_id", "work_id", "target_generation", "target_ref")},
                              "dimensions": delegate["dimensions"], "portions": delegate["portions"],
                              "rationale": delegate["summary"]})

    # These links name domain inputs in the first acquisition, not new copies
    # of the sources or observations in the assessment acquisition.
    rows = example["criteria"]
    for row in rows:
        for field in ("support", "challenges"):
            row[field] = [reference(record_id) for record_id in row.get(field, [])]
    assessment = {"schema": "safeyolo.record-set/v1", "records": [{
        "id": "assessment", "type": "safeyolo.work-assessment/v1", "data": {
            "context": reference("intent"), "profile": reference("review"), "criteria": rows,
            "contributions": contributions, "review": {"disposition": "complete"}}}]}
    retained = invoke("retain_record_set", record_set_base64=base64.b64encode(
        (json.dumps(assessment) + "\n").encode()).decode(),
        operation_id=args.run_id + "-assessment")["receipt"]
    work = invoke("publish_work_output", **expectations(work), expected_target_generation=0,
                  expected_context_generation=work["context_generation"],
                  target_ref=f"coord-record-set://{retained['owner']}/{retained['set']}",
                  assessment={"reference": {"owner": retained["owner"], "set": retained["set"], "id": "assessment"}},
                  execution_outcome=example["execution_outcome"], summary=example["summary"],
                  operation_id=args.run_id + "-publish")["work"]
    check = invoke("request_check", subject={"kind": "output", "work_id": work["work_id"],
                                            "target_generation": work["target_generation"]},
                   criterion="Assess the exact selected criteria, domain inputs and residual obligations",
                   reviewer=reviewer, independent=True, operation_id=args.run_id + "-check")["work"]
    work = invoke("select_work_review", **expectations(work),
                  expected_requirements_version=work["acceptance_requirements"]["version"],
                  review_kind="check", review={"work_id": check["work_id"], "version": check["version"]},
                  reason="Require independent assessment of this exact output",
                  operation_id=args.run_id + "-select-check")["work"]
    work = invoke("complete_work", **expectations(work), expected_context_generation=work["context_generation"],
                  short_result=example["summary"], operation_id=args.run_id + "-complete")["work"]
    report = invoke("read_work_applicability", work_id=work["work_id"])
    result = {"run_id": args.run_id, "work_id": work["work_id"], "check_id": check["work_id"],
              "context": reference("intent"), "assessment": work["output"]["assessment"]["reference"],
              "input_receipt_id": receipt["receipt_id"], "contributions": contributions,
              "evaluation": report["evaluation"], "acceptance_status": report["acceptance_status"]}
    (args.output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="One of the four domain JSON examples")
    parser.add_argument("--room", required=True, help="Existing authorized room")
    parser.add_argument("--producer-agent-id", required=True)
    parser.add_argument("--reviewer-agent-id", required=True)
    parser.add_argument("--run-id", default=uuid.uuid4().hex,
                        help="Operation ID prefix; generated and retained when omitted")
    parser.add_argument("--output", type=Path, required=True, help="Local result and pending-request directory")
    parser.add_argument("--coord-binary", default="safeyolo-coord")
    publish(parser.parse_args())


if __name__ == "__main__":
    main()
