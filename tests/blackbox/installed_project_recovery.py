"""Check project readiness after a shell terminal recovers on the same guest.

Run against an owned, running adopted shell agent with a tmux-window launcher
and no fixed argument requirement. The caller owns guest startup and cleanup.
Only the selected agent's arguments and identity-checked terminal are changed;
the original arguments are restored through agent configure and policy apply.
No Rust compilation or model request occurs.
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import time
from pathlib import Path

from tests.blackbox.execution_receipt import save


def run(cli: Path, root: Path, project: str, agent: str, output: Path) -> dict:
    report = {"instance_dir": str(root), "project": project, "agent": agent, "steps": []}
    assert not output.exists(), "inspect the original result before repeating the procedure"
    save(output, report)

    def command(*words, code=0):
        started = time.monotonic()
        result = subprocess.run([str(cli), "--instance-dir", str(root), "--json", *words],
                                capture_output=True, text=True, timeout=100)
        row = {"command": list(words), "exit": result.returncode,
               "seconds": time.monotonic() - started, "stderr": result.stderr}
        report["steps"].append(row)
        save(output, report)
        assert result.returncode == code, row
        return json.loads(result.stdout)

    def project_run(code=0):
        value = command("project", "run", project, code=code)
        selected, = [entry for entry in value["agents"] if entry["name"] == agent]
        report.setdefault("observations", []).append({"status": value["status"], "agent": selected})
        save(output, report)
        return selected

    def arguments(value):
        command("agent", "configure", agent, "--user-default-args", shlex.join(value))
        command("policy", "apply", str(root / "policy.toml"))

    initial = project_run()
    assert initial["readiness"]["ready"] and not initial["pending_restart"]
    assert initial["runtime"]["harness"] == "shell"
    assert initial["runtime"]["launcher"]["kind"] == "tmux-window"
    original = initial["configuration"]["user_default_args"]
    # This argument is valid for the staged bash shell but differs from the
    # running terminal. A healthy launch must stay put and still need restart.
    changed = ["-c", "exit 23"]
    assert original != changed
    try:
        arguments(changed)
        pending = project_run(code=2)
        assert pending["pending_restart"] and not pending["readiness"]["ready"]
        assert pending["runtime"]["launch_id"] == initial["runtime"]["launch_id"]
        launch = json.loads((root / "agents" / agent / "current-launch.json").read_text())
        assert launch["launch_id"] == initial["runtime"]["launch_id"]
        tmux = [str(root / "bin/tmux"), "-S", launch["tmux_socket"]]
        view = subprocess.run([*tmux, "display-message", "-p", "-t", launch["pane_id"],
                               "#{@safeyolo_launch_id}:#{pane_dead}"],
                              capture_output=True, text=True, check=True, timeout=10)
        assert view.stdout.strip() == launch["launch_id"] + ":0", "selected terminal changed"
        subprocess.run([*tmux, "kill-pane", "-t", launch["pane_id"]], check=True, timeout=10)
        deadline = time.monotonic() + 10
        while True:
            stopped = command("agent", "status", agent)
            if stopped["agent_state"] == "exited":
                break
            assert time.monotonic() < deadline, "selected terminal did not exit"
            time.sleep(0.05)
        assert stopped["runtime_state"] == "running"
        failed = project_run(code=2)
        assert not failed["pending_restart"]
        assert not failed.get("readiness", {}).get("ready", False)
        assert failed["runtime"]["run_id"] == initial["runtime"]["run_id"]
        assert failed["runtime"]["launch_configuration"] == failed["configuration"]
        # Restore the intended shell with a changed argv. This terminal's first
        # project run must consume it and report ready without a second run.
        arguments(["-l", *original])
        recovered = project_run()
        assert recovered["readiness"]["ready"] and not recovered["pending_restart"]
        assert recovered["agent_id"] == initial["agent_id"]
        assert recovered["runtime"]["run_id"] == initial["runtime"]["run_id"]
        assert recovered["runtime"]["launch_id"] != initial["runtime"]["launch_id"]
        assert recovered["runtime"]["launch_configuration"] == recovered["configuration"]
        report["passed"] = True
        return report
    finally:
        arguments(original)
        save(output, report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--instance-dir", type=Path, required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--agent", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.cli.resolve(), args.instance_dir.resolve(), args.project, args.agent, args.output)


if __name__ == "__main__":
    main()
