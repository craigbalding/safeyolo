"""Exercise a prepared project's fixed model through its installed Codex.

The caller supplies an owned, running project whose selected agent already has
the required model arguments and privately provisioned authentication. This
procedure invokes one Codex turn, then reapplies the project. It checks the
actual answer, fixed arguments, identities, active Factory snapshot and live
brief. The caller owns preparation, definition adoption and normal cleanup.
No Rust compilation or credential transfer occurs.
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import time
from pathlib import Path

from tests.blackbox.execution_receipt import save


def run(cli: Path, root: Path, project: str, agent: str, model: str,
        room: str, output: Path) -> dict:
    report = {"instance_dir": str(root), "project": project, "agent": agent,
              "model": model, "steps": [], "model_invocations": 0}
    assert not output.exists(), "inspect the original result before repeating the procedure"
    save(output, report)

    def command(*words):
        started = time.monotonic()
        result = subprocess.run([str(cli), "--instance-dir", str(root), "--json", *words],
                                capture_output=True, text=True, timeout=180)
        row = {"command": list(words), "exit": result.returncode,
               "seconds": time.monotonic() - started, "stderr": result.stderr}
        report["steps"].append(row)
        save(output, report)
        assert result.returncode == 0, row
        return json.loads(result.stdout)

    before = command("project", "run", project)
    report["before"] = before
    brief = command("coord", "brief", "show", room)
    report["brief_before"] = brief
    save(output, report)
    assert before["status"] == "ready"
    selected, = [entry for entry in before["agents"] if entry["name"] == agent]
    assert selected["configuration"]["user_default_args"] == ["--model", model]
    assert selected["readiness"]["ready"] and not selected["pending_restart"]
    assert before["factories"] and all(item["readiness"]["status"] == "ready"
                                        for item in before["factories"])

    # Use the adopted fixed argument bytes in the real client invocation. A
    # successful terminal or authentication preflight cannot establish this.
    expected = "PROJECT_MODEL_OK"
    arguments = ["codex", "exec", *selected["configuration"]["user_default_args"],
                 "--json", "--skip-git-repo-check", "--sandbox", "read-only",
                 "Reply with exactly PROJECT_MODEL_OK. Do not use any tools."]
    report["model_command"] = arguments
    report["model_invocations"] = 1
    save(output, report)
    started = time.monotonic()
    try:
        result = subprocess.run([str(cli), "--instance-dir", str(root), "agent", "shell",
                                 agent, "-c", shlex.join(arguments)],
                                capture_output=True, text=True, timeout=180)
        exit_code, stdout, stderr = result.returncode, result.stdout, result.stderr
        timed_out = False
    except subprocess.TimeoutExpired as error:
        # A timeout can follow a reached remote effect. Retain the client's
        # partial output before failure; this procedure does not retry it.
        exit_code, timed_out = None, True
        stdout = (error.stdout or b"").decode(errors="replace")
        stderr = (error.stderr or b"").decode(errors="replace")
    events = []
    transport_output = []
    for line in stdout.splitlines():
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            transport_output.append(line)
    report["model_result"] = {"exit": exit_code, "timed_out": timed_out,
                              "seconds": time.monotonic() - started, "events": events,
                              "transport_output": transport_output, "stderr": stderr}
    save(output, report)
    assert not timed_out and exit_code == 0, report["model_result"]
    answers = [event["item"]["text"] for event in events
               if event.get("type") == "item.completed"
               and event.get("item", {}).get("type") == "agent_message"]
    assert answers == [expected], report["model_result"]
    assert any(event.get("type") == "turn.completed" for event in events)

    after = command("project", "run", project)
    report["after"] = after
    report["brief_after"] = command("coord", "brief", "show", room)
    save(output, report)
    assert after["status"] == "ready" and after["candidate_id"] == before["candidate_id"]
    for key in ("revision", "content_hash", "markdown"):
        assert report["brief_after"][key] == brief[key]
    assert [(item["factory"], item["snapshot"]) for item in after["factories"]] == [
        (item["factory"], item["snapshot"]) for item in before["factories"]]
    assert {item["agent_id"] for item in after["agents"]} == {
        item["agent_id"] for item in before["agents"]}
    for old in before["agents"]:
        current, = [item for item in after["agents"] if item["agent_id"] == old["agent_id"]]
        assert current["configuration"] == old["configuration"]
        assert current["runtime"]["run_id"] == old["runtime"]["run_id"]
        assert current["runtime"]["launch_id"] == old["runtime"]["launch_id"]
        assert current["readiness"]["ready"] and not current["pending_restart"]
    report["passed"] = True
    save(output, report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--instance-dir", type=Path, required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--agent", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--room", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.cli.resolve(), args.instance_dir.resolve(), args.project, args.agent,
        args.model, args.room, args.output)


if __name__ == "__main__":
    main()
