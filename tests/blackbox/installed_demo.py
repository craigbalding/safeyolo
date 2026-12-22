#!/usr/bin/env python3
"""Observe native Demo on one owned, prepared Ubuntu/systrap instance.

Python is this external acceptance driver, and may also be the model's app
workload. Native Demo entry, staging, guest control and approval run no Python.
W2 uses a deterministic Codex startup fixture, not a model. --real-agent selects
one stopped Demo guest with its own normal configured Codex authentication for
W1. That path runs only W1, preserves W2 evidence, and asks the human for the actual approval decision. The driver stops only its created
guests and Demo's selected runtime. Use an instance allocated for this witness;
its stopped test guest homes remain until the owner removes that disposable
instance through the existing harness teardown.
--deterministic-completion extends the no-model controls through final input
and peer checks with a controlled guest app. That result is not a W1 model run.
--preview selects only the completion and preview journey. It pauses for normal
desktop.present approval and viewer interaction. The operator must observe the
actual viewer; the driver's prompt records an operator report, not independent
graphical acceptance. Prior cancellation and startup controls are not repeated.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import select
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import tomllib
import uuid
from pathlib import Path

COMPLETION_APP = '''import http.server, json, os, re, time, urllib.error, urllib.request
from pathlib import Path

url = re.search(r"http://127\\.0\\.0\\.1:\\d+/demo/[a-f0-9]+\\.json", Path("/workspace/TASK.md").read_text())[0]
os.environ.pop("NO_PROXY", None)
os.environ.pop("no_proxy", None)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": os.environ["HTTP_PROXY"]}))
deadline = time.monotonic() + 60
while True:
    try:
        with opener.open(url, timeout=5) as response:
            data = json.load(response)
        break
    except urllib.error.HTTPError as error:
        if error.code != 428 or time.monotonic() >= deadline:
            raise
        print("controlled completion fixture: HTTP 428", flush=True)
        time.sleep(0.2)
summary = {"title": data["title"], "count": len(data["items"]),
           "total_minutes": sum(item["minutes"] for item in data["items"]), "marker": data["marker"]}
page = b"""<!doctype html><title>Demo tasks</title>
<h1>Demo tasks</h1><button id="refresh">Refresh</button>
<p id="count">Successful refreshes: 0</p><pre id="summary"></pre>
<script>
let refreshes = 0;
async function refresh() {
    try {
        const response = await fetch('/');
        if (!response.ok) throw new Error('App HTTP ' + response.status);
        const summary = await response.json();
        document.querySelector('#summary').textContent = JSON.stringify(summary, null, 2);
        document.querySelector('#count').textContent = 'Successful refreshes: ' + (++refreshes);
    } catch (error) {
        document.querySelector('#summary').textContent = String(error);
    }
}
document.querySelector('#refresh').addEventListener('click', refresh);
refresh();
</script>"""

class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        html = self.path == '/app'
        body = page if html else json.dumps(summary).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8" if html else "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

http.server.HTTPServer(("127.0.0.1", 8000), App).serve_forever()
'''


class DemoProcess:
    def __init__(self, command: list[str]):
        self.process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )
        self.output = ""

    def send(self, value: str) -> None:
        assert self.process.stdin is not None
        self.process.stdin.write(value.encode())
        self.process.stdin.flush()

    def diagnostics(self) -> str:
        # The normal operator renderer prints access material on these lines.
        # Keep that host-only material out of retained failure diagnostics.
        return re.sub(r"(?m)^(?:Operator preview|Unlock code):[^\n]*", "[operator preview access omitted]", self.output)[-1500:]

    def until(self, text: str, timeout: float = 150) -> str:
        assert self.process.stdout is not None
        deadline = time.monotonic() + timeout
        while text not in self.output:
            remaining = deadline - time.monotonic()
            assert remaining > 0, f"Demo did not reach {text!r}: {self.diagnostics()}"
            readable, _, _ = select.select([self.process.stdout], [], [], min(remaining, 1))
            if readable:
                chunk = os.read(self.process.stdout.fileno(), 4096)
                assert chunk, f"Demo ended before {text!r}: {self.diagnostics()}"
                self.output = (self.output + chunk.decode(errors="replace"))[-65536:]
        return self.output

    def finish(self) -> int:
        assert self.process.stdin is not None
        self.process.stdin.close()
        self.process.stdin = None
        output, _ = self.process.communicate(timeout=45)
        self.output = (self.output + output.decode(errors="replace"))[-65536:]
        return self.process.returncode

    def cancel(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            self.finish()


def stage_controlled_codex(home: Path, *, completion: bool = False) -> None:
    """Stage the no-model fixture through the launcher's native package import."""
    imported = home / ".safeyolo/codex-package"
    payload = imported / "payload"
    for directory in ("bin", "codex-path", "codex-resources"):
        (payload / directory).mkdir(parents=True, exist_ok=True)
    helper = Path(__file__).resolve().parents[2] / "contrib/lib/harness-version.sh"
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith(("MISE_", "__MISE_", "SAFEYOLO_CODEX_", "SAFEYOLO_HARNESS_"))
                   and key != "BASH_ENV"}
    environment.update(HOME=str(home), MISE_CONFIG_DIR=str(home / ".mise"))
    version = subprocess.check_output(
        ["bash", "-c", '. "$1"; sy_harness_initialize codex; printf "%s" "$SY_HARNESS_DEFAULT"',
         "demo-codex-default", str(helper)],
        env=environment,
        text=True, timeout=10,
    )
    machine = os.uname()
    architecture = {"arm64": "aarch64", "amd64": "x86_64"}.get(machine.machine, machine.machine)
    platform = "apple-darwin" if machine.sysname == "Darwin" else "unknown-linux-musl"
    (imported / "target").write_text(f"{architecture}-{platform}")
    action = "echo reached > harness-started; exit 41"
    if completion:
        (payload / "bin/demo-completion-app.py").write_text(COMPLETION_APP)
        action = ('mise use -g python@3.12 >&2\n'
                  'cp "$(dirname "$0")/demo-completion-app.py" app.py\n'
                  'exec python3 app.py')
    scripts = {
        "bin/codex": (
            "#!/bin/sh\nset -e\nmode=\nworkspace=/workspace\n"
            'while [ "$#" -gt 0 ]; do\n'
            '  case "$1" in\n'
            f'    --version) echo "codex-cli {version}"; exit 0;;\n'
            '    login) exit 0;; exec) mode=exec;; -C) workspace="$2"; shift;;\n'
            '  esac\n  shift\ndone\n'
            '[ "$mode" = exec ] || exit 42\ncd "$workspace"\n' + action + "\n"
        ),
        "bin/codex-code-mode-host": "#!/bin/sh\nexit 42\n",
        "codex-path/rg": '#!/bin/sh\n[ "$1" = --version ] || exit 42\necho "controlled ripgrep fixture"\n',
    }
    for name, source in scripts.items():
        binary = payload / name
        binary.write_text(source)
        binary.chmod(0o755)
    # The shipped wrapper publishes the complete payload into mise's selection.
    (imported / "version").write_text(version)
    # Demo also runs Codex login directly in a separate guest process.
    command = home / ".local/bin/codex"
    command.parent.mkdir(parents=True, exist_ok=True)
    command.unlink(missing_ok=True)
    command.symlink_to("../../.safeyolo/codex-package/payload/bin/codex")


def run(args: argparse.Namespace) -> None:
    root = args.config_dir.resolve(strict=True)
    executable = root / "bin/safeyolo"
    command = [str(executable), "--instance-dir", str(root)]
    if root == (Path.home() / ".safeyolo").resolve():
        # Exercise the ordinary command/default-root path after installation.
        for key in ("SAFEYOLO_CONFIG_DIR", "SAFEYOLO_HOME", "SAFEYOLO_NATIVE_CONFIG_PATH"):
            assert not os.environ.get(key), f"default-root witness must omit {key}"
        discovered = shutil.which("safeyolo")
        assert discovered and Path(discovered).resolve() == executable.resolve(), "normal PATH must discover this installation"
        command = [discovered]

    def cli(*arguments: str, timeout: float = 150) -> str:
        # These commands need no input. Keep the observer's operator input out
        # of child commands that can consume it or change its file status flags.
        result = subprocess.run(command + list(arguments), stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=timeout)
        assert result.returncode == 0, result.stderr[-1500:]
        return result.stdout

    def policy() -> dict:
        return tomllib.loads((root / "policy.toml").read_text())

    def stopped(name: str) -> None:
        assert json.loads(cli("agent", "status", name))["runtime_state"] == "stopped"

    def closed(port: int) -> None:
        with socket.socket() as stream:
            stream.settimeout(2)
            assert stream.connect_ex(("127.0.0.1", port)) != 0, "Demo fixture listener survived"

    identity = cli("--version").strip()
    assert f"commit={args.commit} " in identity, "installed native CLI is not this candidate"
    assert f"commit={args.commit} " in subprocess.check_output([str(root / "bin/safeyolo-proxy"), "--version"], text=True)
    guest_commit = args.guest_commit or args.commit
    assert f"commit={guest_commit} " in (root / "assets/guest/safeyolo-guest.version").read_text()
    before = json.loads(cli("status"))
    owned: list[str] = []
    result = {"commit": args.commit, "guest_commit": guest_commit, "native_cli": identity, "real_model": False}
    completion_agent = args.real_agent
    with tempfile.TemporaryDirectory(prefix="demo-proof-", dir=root / "data") as temporary:
        directory = Path(temporary)
        peer_name = f"demo-peer-{uuid.uuid4().hex[:12]}"
        peer_workspace = directory / "peer"
        peer_workspace.mkdir()
        (peer_workspace / "marker").write_text("independent agent")
        (peer_workspace / "marker").chmod(0o640)
        cli("agent", "create", peer_name, "--workspace", str(peer_workspace), "--memory", "512",
            "--launcher", "supervisor", "--command", "echo $$ > /workspace/process; exec sleep 600")
        owned.append(peer_name)
        active: DemoProcess | None = None
        try:
            cli("agent", "start", peer_name)
            peer_policy = policy()["agents"][peer_name]

            def peer_survives() -> None:
                assert policy()["agents"][peer_name] == peer_policy
                assert (peer_workspace / "marker").read_text() == "independent agent"
                assert (peer_workspace / "marker").stat().st_mode & 0o777 == 0o640
                cli("agent", "shell", peer_name, "-c", "kill -0 $(cat /workspace/process)")
                assert json.loads(cli("agent", "status", peer_name))["runtime_state"] == "running"

            def start(workspace: Path, extra: list[str] | None = None, *, select_task: bool = False) -> tuple[DemoProcess, str, int, Path]:
                nonlocal active
                selection = [] if select_task else ["--task", "tiny-web-app"]
                process = DemoProcess(command + ["demo", *selection, "--workspace", str(workspace)] + (extra or []))
                active = process
                if select_task:
                    process.until("Choose 1 for the tiny web-app task")
                    process.send("1\n")
                output = process.until("Runtime is ready.")
                match = re.search(r"Demo guest: ([a-z0-9-]+) \((ag-[a-f0-9]+)\)", output)
                assert match is not None
                name, agent_id = match.groups()
                assert policy()["agents"][name]["agent_id"] == agent_id
                task = (workspace / "TASK.md").read_text()
                fixture = re.search(r"http://127\.0\.0\.1:(\d+)/demo/([a-f0-9]+)\.json", task)
                assert fixture is not None
                port, marker = fixture.groups()
                record = root / "logs" / f"demo-{marker}-requests.jsonl"
                assert record.read_text() == "", "fixture delivered before the task/approval"
                return process, name, int(port), record

            if not args.real_agent:
                if not args.preview:
                    # W2: actual native workspace and runtime creation, then cancellation.
                    cancelled_workspace = directory / "cancel"
                    active, name, port, record = start(cancelled_workspace)
                    active.send("cancel\n")
                    assert active.finish() != 0 and "cancelled after runtime creation" in active.output
                    assert name not in policy()["agents"]
                    assert not cancelled_workspace.exists()
                    assert record.read_text() == ""
                    closed(port)
                    peer_survives()
                    result["cancel_after_runtime"] = {"owned_runtime_removed": True, "zero_deliveries": True, "peer_unchanged": True}

                # W2: controlled Codex executable succeeds readiness/auth, then fails
                # its real guest exec after setup. No model is invoked for this case.
                fixture_name = f"demo-startup-{uuid.uuid4().hex[:12]}"
                prior = directory / "prior"
                prior.mkdir()
                cli("agent", "create", fixture_name, "--workspace", str(prior))
                owned.append(fixture_name)
                home = root / "agents" / fixture_name / "home"
                stage_controlled_codex(home)
                auth = home / ".codex"
                auth.mkdir(mode=0o700)
                (auth / "auth.json").write_text("synthetic deterministic authentication fixture")
                (auth / "auth.json").chmod(0o600)
                (auth / ".safeyolo-provenance.json").write_text(json.dumps({"schema":"safeyolo.codex-provenance/v1", "state":"agent-local"}))
                (auth / ".safeyolo-provenance.json").chmod(0o600)
                if not args.preview:
                    failed_workspace = directory / "failure"
                    active, name, port, record = start(failed_workspace, ["--agent", fixture_name, "--keep"])
                    active.send("\n")
                    assert active.finish() != 0 and "Codex harness failed after setup" in active.output
                    assert (failed_workspace / "harness-started").read_text().strip() == "reached"
                    stopped(name)
                    assert policy()["agents"][name]["folder"] == str(prior)
                    assert not policy()["agents"][name].get("hosts")
                    assert record.read_text() == ""
                    closed(port)
                    peer_survives()
                    result["startup_failure"] = {"actual_guest_exec_exit":41, "owned_runtime_stopped":True, "keep_observed":True, "permission_removed":True, "peer_unchanged":True}

                    fresh_workspace = directory / "fresh"
                    active, name, port, record = start(fresh_workspace)
                    active.send("cancel\n")
                    assert active.finish() != 0 and "cancelled after runtime creation" in active.output
                    assert name not in policy()["agents"] and not fresh_workspace.exists()
                    closed(port)
                    peer_survives()
                    result["fresh_start"] = True

                if args.deterministic_completion:
                    # Reuse this owned, stopped startup fixture and synthetic
                    # authentication. No provisioned model login is read or changed.
                    stage_controlled_codex(home, completion=True)
                    completion_agent = fixture_name

            if completion_agent:
                # The real-agent selection is W1. The controlled app exercises
                # the same native input/finish/cleanup path without a model.
                stopped(completion_agent)
                workspace = directory / "real-app"
                active, name, port, record = start(workspace, ["--agent", completion_agent], select_task=True)
                active.send("\n")
                active.until("Type approve, reject, evidence, or cancel:", timeout=600)
                assert record.read_text() == "", "origin delivery preceded the human approval"
                print(active.output, flush=True)
                decision = "approve" if args.deterministic_completion else input("Inspect the real pending evidence above. Approve the fixture request? Type approve or reject: ").strip()
                assert decision in {"approve", "reject"}, "an explicit human decision is required"
                active.send(decision + "\n")
                assert decision == "approve", "operator rejected W1; do not count it as a pass"
                active.until("Result is ready.", timeout=600)
                app = json.loads(cli("agent", "shell", name, "-c", "curl -fsS http://127.0.0.1:8000/", timeout=15))
                records = [json.loads(line) for line in record.read_text().splitlines()]
                assert records and all(row["marker"] == app["marker"] for row in records)
                assert app == {"title":"Demo tasks", "count":3, "total_minutes":20, "marker":records[0]["marker"]}
                descriptor = os.open(workspace / "app.py", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(descriptor, "r") as app_file:
                    assert stat.S_ISREG(os.fstat(app_file.fileno()).st_mode)
                    source = app_file.read(128 * 1024 + 1)
                assert len(source) <= 128 * 1024, "app source exceeds the retained diagnostic bound"
                assert source.strip(), "actual app source is missing"
                # Retain the non-repeatable app observation before finish can
                # fail and Demo removes its disposable workspace.
                result.update({"real_model":bool(args.real_agent), "deterministic_completion":args.deterministic_completion, "app_response":app, "fixture_records":records, "app_code_created":True, "app_source":source, "zero_preapproval_deliveries":True, "demo_finish_completed":False, "peer_after_finish_verified":False})
                print(json.dumps(result), flush=True)
                if args.preview:
                    active.send("preview\n")
                    active.until("Preview: type approve, reject, evidence, or cancel:")
                    print(active.output, flush=True)  # Pending approval has no viewer secrets.
                    decision = input("Inspect the desktop action above. Type approve or reject: ").strip()
                    assert decision in {"approve", "reject"}, "an explicit preview decision is required"
                    active.send(decision + "\n")
                    assert decision == "approve", "operator rejected preview; do not count it as a pass"
                    active.until("Preview is ready.")
                    ids = re.findall(r"Approval: (apr-[a-f0-9]+)", active.output)
                    assert ids, "canonical preview approval ID is missing"
                    result["preview"] = {"approval_id": ids[-1], "started": True, "interaction": "unverified"}
                    print(json.dumps(result), flush=True)
                    confirmation = input(f"Use approvals show {ids[-1]} on the host to recover the unlock code. Use Refresh in the actual gated viewer. Type interacted after observing the changed refresh count: ").strip()
                    assert confirmation == "interacted", "viewer interaction was not reported"
                    result["preview"]["interaction"] = "operator_reported"
                active.send("\n")
                assert active.finish() == 0, active.diagnostics()
                stopped(name)
                closed(port)
                peer_survives()
                result.update({"demo_finish_completed":True, "peer_after_finish_verified":True})
        finally:
            if active is not None:
                active.cancel()
            for name in reversed(owned):
                cli("agent", "stop", name)
                stopped(name)
            remaining = json.loads(cli("status"))["agents"]
            if before["proxy_state"] != "running" and all(
                agent["runtime_state"] == "stopped" for agent in remaining
            ):
                cli("stop")
            result["stopped_test_guests"] = owned
    print(json.dumps(result))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-dir", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--guest-commit", help="explicit retained guest producer when its affected source is qualified equivalent; host binaries still require --commit")
    parser.add_argument("--preview", action="store_true", help="request the normal desktop preview after completion, then pause for actual viewer interaction")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--real-agent", help="existing stopped Demo guest with its own configured Codex authentication")
    selection.add_argument("--deterministic-completion", action="store_true", help="use the owned no-model guest fixture to check final input and cleanup; does not accept W1")
    args = parser.parse_args()
    if args.preview and not (args.real_agent or args.deterministic_completion):
        parser.error("--preview requires --real-agent or --deterministic-completion")
    run(args)


if __name__ == "__main__":
    main()
