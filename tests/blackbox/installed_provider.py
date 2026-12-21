#!/usr/bin/env python3
"""Compose a native HTTP service through two real Linux/systrap sandboxes.

On an owned Linux host, supply Python 3.11+, tomlkit, a prepared installation
with the selected CLI/proxy/guest binaries, pinned runsc and native host
preparation, and a free Admin port. --instance-dir and --output must be new disk-backed
directories with traversable parents. The driver reuses immutable inputs and
creates two credential-free agents. It grants only the caller's reader
capability, exercises refusal and revocation, then stops its guests, proxy and
broker. It preserves the prepared installation.
No model, external service credential or Coord message is used.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import select
import socket
import subprocess
import threading
import time
import uuid
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import tomlkit

from tests.blackbox.execution_receipt import ProcedureReceipt, save
from tests.blackbox.guest_exec import guest_command_args
from tests.blackbox.installed_host_smoke import (
    _agent_listeners,
    _native_config,
    _require_disposable,
    _runtime_observation,
    _sha256,
)
from tests.blackbox.installed_ingress import runsc_identity
from tests.blackbox.installed_lifecycle import running_guest
from tests.blackbox.installed_sections import (
    copy_prepared_nats,
    owned_processes,
    prepare_native_instance,
    surviving_processes,
)

SERVICE = """schema_version: 1
name: proofspot
default_host: proofspot.safeyolo.internal
capabilities:
  reader:
    routes:
      - methods: [GET]
        path: /api/v1/**
"""
POLICY = '''[hosts."proofspot.safeyolo.internal"]
service = "proofspot"
egress = "deny"
[hosts."proofspot.safeyolo.internal:8088"]
egress = "allow"
[hosts."*"]
egress = "deny"
[controls.network]
enabled = true
action = "block"
'''
NAMES = ("proofspot", "caller")


def checked(command, *, env=None, timeout=90, diagnostics=None):
    result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=timeout)
    if diagnostics is not None:
        with diagnostics.open("a") as log:
            log.write(f"{json.dumps(command)}: exit {result.returncode}\n{result.stderr}\n")
    if result.returncode:
        # Native authorization views can contain gateway tokens. Do not put
        # command output in an assertion or the returned nonsecret report.
        raise RuntimeError(f"{Path(command[0]).name} failed with exit {result.returncode}")
    return result.stdout


class ParentObserver(HTTPServer):
    """Count TCP accepts, including attempts that never form an HTTP request."""

    def __init__(self, address=("127.0.0.1", 0)):
        self.accepts = 0
        super().__init__(address, ParentResponse)

    def get_request(self):
        connection, address = super().get_request()
        self.accepts += 1
        connection.settimeout(5)
        return connection, address


class ParentResponse(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "8")
        self.end_headers()
        self.wfile.write(b"fallback")

    def log_message(self, *_args):
        pass  # The observer retains only its accept count, never HTTP headers.


def origin_observation(workspace):
    accepts = workspace / "accepts"
    requests = workspace / "requests.tsv"
    return {
        "accepts": len(accepts.read_text().splitlines()) if accepts.exists() else 0,
        "requests": [line.split("\t") for line in requests.read_text().splitlines()]
        if requests.exists() else [],
    }


def client_observation(workspace):
    path = workspace / "results.tsv"
    if not path.exists():
        return {}
    return {label: {"status": int(status), "body_sha256": digest}
            for label, status, digest in (line.split("\t") for line in path.read_text().splitlines())}


def wait_file(path, child):
    deadline = time.monotonic() + 65
    while not path.exists():
        if child.poll() is not None:
            raise RuntimeError(f"guest command exited before {path.name}: {child.returncode}")
        if time.monotonic() >= deadline:
            raise TimeoutError(f"guest command did not reach {path.name}")
        time.sleep(0.05)


def capture_guest_command(command, env, path, failures):
    """Drain the guest CLI's pipe into a private file owned only by the parent."""
    child = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    finished = threading.Event()

    def capture():
        try:
            with child.stdout as stream:
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(descriptor, "wb") as log:
                    drain_deadline = None
                    while True:
                        # A descendant can keep writing after the CLI exits.
                        # Bound that drain so owned teardown can finish.
                        if finished.is_set():
                            if drain_deadline is None:
                                drain_deadline = time.monotonic() + 1
                            elif time.monotonic() >= drain_deadline:
                                failures.append(f"guest output pipe remained open after exit: {path.name}")
                                return
                        readable, _, _ = select.select([stream], [], [], 0.1)
                        if readable:
                            chunk = os.read(stream.fileno(), 65536)
                            if not chunk:
                                return
                            log.write(chunk)
                            log.flush()
                        elif finished.is_set():
                            failures.append(f"guest output pipe remained open after exit: {path.name}")
                            return
        except OSError as error:
            # Report a failed capture after owned teardown; it is not success.
            failures.append(f"guest output capture failed for {path.name}: {error}")

    reader = threading.Thread(target=capture)
    reader.start()
    return child, reader, finished


def prepare(base, root, admin_port, parent_port):
    prepare_native_instance(base, root)
    root.chmod(0o755)
    (root / "data").chmod(0o755)
    (root / ".safeyolo-platform-smoke").touch()
    copy_prepared_nats(base, root)
    config = tomlkit.parse((root / "config.toml").read_text())
    assert "linux" in config, "the prepared installation needs native Linux settings"
    config.update(admin_port=admin_port, flow_store_enabled=False,
                  parent_proxy=f"http://127.0.0.1:{parent_port}",
                  gateway_services_dir="services", gateway_builtin_services_dir="builtin-services")
    (root / "config.toml").write_text(tomlkit.dumps(config))
    (root / "services/proofspot.yaml").write_text(SERVICE)
    (root / "policy.toml").write_text(POLICY)


def inputs(base, revision):
    result = {}
    for name, path in (("cli", base / "bin/safeyolo"), ("proxy", base / "bin/safeyolo-proxy"),
                       ("guest", base / "assets/guest/safeyolo-guest")):
        version = checked([str(path), "--version"]).strip()
        assert f"commit={revision}" in version, f"{name} does not match the selected source"
        result[name] = {"path": str(path.resolve()), "sha256": _sha256(path), "version": version}
    result["rootfs"] = str((base / "share/rootfs-tree").resolve(strict=True))
    for name in ("package-info", "share/guest-selection.json"):
        if (base / name).is_file():
            result[name] = (base / name).read_text()
    return result


def run(args):
    base, root, output = args.prepared_config.resolve(), args.root.resolve(), args.output.resolve()
    assert not root.exists(), "--instance-dir must be new"
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    assert not any(output.iterdir()), "--output must be empty"
    output.chmod(0o700)
    runtime_revision = args.runtime_revision or args.revision
    report = {"started_at": datetime.now(UTC).isoformat(), "revision": args.revision,
              "runtime_revision": runtime_revision,
              "root": str(root), "status": "failed", "cleanup": "unverified"}
    original = {base / name: (base / name).read_bytes() for name in ("config.toml", "policy.toml")}
    cli = str(base / "bin/safeyolo")
    env = os.environ | {"SAFEYOLO_CONFIG_DIR": str(root), "SAFEYOLO_NATS_TEST_INSTANCE": uuid.uuid4().hex,
                        "SAFEYOLO_RUNSC_DEBUG": "1", "SAFEYOLO_RUNSC_PLATFORM": "systrap",
                        "TMPDIR": str(root / "data/tmp")}

    def native(*arguments):
        return checked([cli, "--instance-dir", str(root), "--json", *arguments], env=env,
                       diagnostics=output / "native.log")

    def guest_shell(name, command):
        return checked(guest_command_args(cli, name, command, env=env), env=env,
                       diagnostics=output / "native.log")
    producer, caller = root / "workspaces/proofspot", root / "workspaces/caller"
    children = []
    capture_failures = []
    parent = ParentObserver()
    parent_thread = threading.Thread(target=parent.serve_forever)
    parent_thread.start()
    try:
        report["inputs"] = inputs(base, runtime_revision)
        prepare(base, root, args.admin_port, parent.server_port)
        (root / "data/tmp").mkdir(mode=0o755)
        _require_disposable(root)
        for name in NAMES:
            workspace = root / "workspaces" / name
            workspace.mkdir(parents=True, mode=0o755)
            native("agent", "create", name, "--workspace", str(workspace), "--memory", "512")
        for filename, workspace in (("provider-origin.sh", producer), ("provider-caller.sh", caller)):
            source = Path(__file__).parent / "isolation" / filename
            target = workspace / filename
            target.write_bytes(source.read_bytes())
            target.chmod(0o755)
        native("start")
        native("services", "authorize", "caller", "proofspot", "--capability", "reader")
        report["participants"] = {}
        for name in NAMES:
            native("agent", "start", name, "--sandbox-only")
            status = json.loads(native("agent", "status", name))
            listener = next(row for row in _agent_listeners(root) if row["agent_id"] == name)
            participant = report["participants"][name] = {"runtime": running_guest(root, name, status)}
            participant["ingress"] = runsc_identity(root, name, Path(listener["path"]), platform="systrap")
            # Netlink does not depend on the absent /sys/class/net directory.
            participant["interfaces"] = json.loads(guest_shell(name, "ip -j link show"))
            assert [link["ifname"] for link in participant["interfaces"]] == ["lo"], participant["interfaces"]
            assert "LOOPBACK" in participant["interfaces"][0]["flags"], participant["interfaces"]
            participant["guest_sha256"] = _sha256(root / "agents" / name / "config-share/safeyolo-guest")
            assert participant["guest_sha256"] == report["inputs"]["guest"]["sha256"]
        native_config = _native_config(root / "config.toml", root)
        report["proxy"] = _runtime_observation(root, native_config, base / "bin/safeyolo-proxy",
            config_path=root / "config.toml", working_directory=root, require_running=True,
            require_authenticated_identity=True)
        doctor = json.loads(native("doctor"))
        runtime = next(check["details"] for check in doctor["checks"] if check["name"] == "Linux runtime and namespaces")
        runtime_path = Path(runtime["path"])
        report["runsc"] = {**runtime, "sha256": _sha256(runtime_path)}
        observed = report["participants"]["caller"]["runtime"]
        context = {"platform": "systrap", "agent": "caller", "pid": observed["backend_pid"],
                   "start_token": observed["backend_token"]}
        save(output / "platform.json", context)
        receipt = ProcedureReceipt("provider", output / "result.json")
        receipt.document["guest"] = context
        receipt.checkpoint('identity')

        def guest_process(name, command):
            child, reader, finished = capture_guest_command(
                guest_command_args(cli, name, command, env=env), env, output / f"{name}.log", capture_failures)
            children.append((name, child, reader, finished))
            return child

        server = guest_process("proofspot", "echo $$ > /workspace/server.pid; "
            "exec socat TCP4-LISTEN:8088,bind=127.0.0.1,reuseaddr,fork EXEC:/workspace/provider-origin.sh")
        # Inspect the listener without generating an origin accept.
        guest_shell("proofspot", "for ((i=0;i<200;i++)); do ss -ltnH 'sport = :8088' | "
                    "grep -q . && exit 0; sleep 0.1; done; exit 1")
        worker = guest_process("caller", "exec /bin/bash /workspace/provider-caller.sh")

        def phase(name, expected, count):
            if name != "refusals":
                (caller / f"{name}.go").touch()
            wait_file(caller / f"{name}.ready", worker)
            report["clients"] = client_observation(caller)
            report["origin"] = origin_observation(producer)
            report["parent_accepts"] = parent.accepts
            (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
            assert all(report["clients"][label]["status"] in statuses
                       for label, statuses in expected.items()), report["clients"]
            assert report["origin"]["accepts"] == count, report["origin"]
            assert parent.accepts == 0, "provider route reached the ordinary parent transport"

        phase("refusals", {name: {403} for name in ("method", "path", "destination", "port")}, 0)
        unrelated = guest_shell("proofspot",
            "curl --silent --show-error --max-time 15 --output /dev/null --write-out '%{http_code}' "
            "-H 'X-SafeYolo-Agent-ID: forged-id' "
            "http://proofspot.safeyolo.internal:8088/api/v1/value")
        report["unrelated_identity_status"] = int(unrelated)
        report["origin"] = origin_observation(producer)
        assert int(unrelated) == 403 and report["origin"]["accepts"] == 0
        receipt.checkpoint('scope', clients=dict(report["clients"]), origin=report["origin"],
                           unrelated_identity_status=report["unrelated_identity_status"])
        phase("allowed", {"allowed": {200}}, 1)
        caller_id = report["participants"]["caller"]["runtime"]["agent_id"]
        assert report["origin"]["requests"] == [["GET /api/v1/value HTTP/1.1", caller_id, "caller",
                                                "proofspot.safeyolo.internal:8088", "0", "0", "1", "1"]]
        assert report["clients"]["allowed"]["body_sha256"] == hashlib.sha256(b"native-http-service\n").hexdigest()
        receipt.checkpoint('delivery', client=report["clients"]["allowed"], origin=report["origin"])
        native("services", "revoke", "caller", "proofspot")
        phase("revoked", {"revoked": {403}}, 1)
        native("services", "authorize", "caller", "proofspot", "--capability", "reader")
        phase("recovered", {"recovered": {200}}, 2)
        assert report["origin"]["requests"] == [report["origin"]["requests"][0]] * 2
        assert report["clients"]["recovered"]["body_sha256"] == report["clients"]["allowed"]["body_sha256"]
        receipt.checkpoint('revoke-recover', clients=dict(report["clients"]), origin=report["origin"])
        guest_shell("proofspot", 'kill -TERM "$(cat /workspace/server.pid)"')
        server.wait(timeout=20)
        phase("closed", {"closed": {502, 503}}, 2)
        native("agent", "stop", "proofspot")
        phase("stopped", {"stopped": {502, 503}}, 2)
        assert worker.wait(timeout=20) == 0
        receipt.checkpoint('closed-stopped', clients=dict(report["clients"]), origin=report["origin"],
                           fallback_accepts=report["parent_accepts"])
        # Prove that the parent observer was live throughout the zero-hit checks.
        control = http.client.HTTPConnection("127.0.0.1", parent.server_port, timeout=5)
        try:
            control.request("GET", "/positive-control")
            response = control.getresponse()
            assert response.status == 200 and response.read() == b"fallback"
        finally:
            control.close()
        report["parent_control_accepts"] = parent.accepts
        assert parent.accepts == 1
        receipt.checkpoint('observer', control_accepts=parent.accepts,
                           denied_fallback_accepts=report["parent_accepts"])
        report["status"] = "passed"
    finally:
        failures = []
        if (root / ".safeyolo-platform-smoke").is_file():
            try:
                processes = owned_processes(root)
            except (OSError, ValueError, KeyError) as error:
                # A broken receipt must not prevent stopping the owned instance.
                processes = []
                failures.append(f"cannot inspect owned processes: {error}")
            # The producer was stopped during the unavailable-provider case.
            # Its removed PID file must not hide a surviving original backend.
            processes.extend({"pid": row["runtime"]["backend_pid"],
                              "start_token": row["runtime"]["backend_token"]}
                             for row in report.get("participants", {}).values())
            # Creation or startup can fail before participants has a receipt.
            # These directories belong to this new, disposable instance.
            for name in NAMES:
                if (root / "agents" / name).is_dir():
                    try:
                        native("agent", "stop", name)
                    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                        failures.append(f"agent stop {name}: {error}")
            try:
                native("stop")
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                failures.append(f"global stop: {error}")
            report["commands"] = []
            for name, child, reader, finished in children:
                forced_stop = False
                try:
                    child.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    forced_stop = True
                    child.kill()
                    child.wait(timeout=5)
                    failures.append("native guest command survived owned stop")
                finally:
                    finished.set()
                    reader.join(timeout=5)
                report["commands"].append({"agent": name, "exit": child.returncode,
                                            "forced_stop": forced_stop, "log": f"{name}.log"})
                if reader.is_alive():
                    failures.append(f"guest output capture survived owned stop: {name}")
            failures.extend(capture_failures)
            failures.extend(surviving_processes(processes))
            if (root / "data/ready.json").exists():
                failures.append("proxy readiness survived owned stop")
            for row in _agent_listeners(root):
                try:
                    with socket.socket(socket.AF_UNIX) as listener:
                        if listener.connect_ex(row["path"]) == 0:
                            failures.append("owned agent listener survived stop")
                except OSError as error:
                    failures.append(f"cannot inspect owned agent listener: {error}")
        for path, content in original.items():
            if path.read_bytes() != content:
                failures.append(f"prepared input changed: {path.name}")
        parent.shutdown()
        parent.server_close()
        parent_thread.join(timeout=10)
        if parent_thread.is_alive():
            failures.append("parent observer thread survived stop")
        for name, workspace, observation in (("origin", producer, origin_observation),
                                              ("clients", caller, client_observation)):
            try:
                report[name] = observation(workspace)
            except (OSError, ValueError) as error:
                failures.append(f"cannot read {name} observations: {error}")
        report.update(cleanup="failed" if failures else "stopped", cleanup_failures=failures,
                      finished_at=datetime.now(UTC).isoformat())
        (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
        # Cleanup findings must not replace an exception from the journey.
        if report["status"] == "passed":
            assert not failures, failures
    receipt.checkpoint('finished')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared-config", type=Path, required=True)
    parser.add_argument("--instance-dir", dest="root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--runtime-revision", help="binary source commit; defaults to --revision")
    parser.add_argument("--admin-port", type=int, required=True)
    args = parser.parse_args()
    report = run(args)
    print(json.dumps({"status": report["status"], "cleanup": report["cleanup"],
                      "report": str(args.output / "result.json")}))


if __name__ == "__main__":
    main()
