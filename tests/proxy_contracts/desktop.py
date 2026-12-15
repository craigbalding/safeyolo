"""Shared native desktop process and namespace fixture."""

import http.client
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import time
import uuid
from contextlib import ExitStack
from pathlib import Path

import pytest
import tomlkit

from tests.blackbox.native_credentials import native_cli
from tests.proxy_contracts.harness import RunningProxy, child_process, launch_proxy, request, wait_ready
from tests.proxy_contracts.owned_run import executable, install_runtime, owned_run
from tests.proxy_contracts.test_native_policy_cli import AGENT_TOKEN, NativeInstance, native_inputs

REPO = Path(__file__).resolve().parents[2]
ALICE = "ag-11111111111111111111111111111111"
BOB = "ag-22222222222222222222222222222222"
POLICY = f"[agents.alice]\nagent_id='{ALICE}'\n[agents.bob]\nagent_id='{BOB}'\n[controls.credentials]\nenabled=false\n"


class DesktopInstance(NativeInstance):
    def human_cli(self, *arguments):
        result = subprocess.run(
            [str(self.root / "bin/safeyolo"), "--instance-dir", str(self.root), *arguments],
            cwd=self.root.parent, env=self.environment, capture_output=True, text=True, timeout=15,
        )
        assert result.returncode == 0, (result.stdout, result.stderr)
        return result.stdout

    def action(self, method, path, body=None, *, caller="alice", status=200):
        code, _, raw = request(
            self.paths[caller], "http://_safeyolo.proxy.internal" + path, method=method,
            body=json.dumps(body).encode() if body is not None else b"",
            headers={"Authorization": f"Bearer {AGENT_TOKEN}"}, timeout=25,
        )
        assert code in (status if isinstance(status, tuple) else (status,)), (code, raw)
        return json.loads(raw)

    def admin(self, method, path, body=None, *, expected_status=200):
        status, _, raw = host_request(self.port, method, path, json.dumps(body).encode() if body is not None else b"",
                                      headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        assert status == expected_status, (status, raw)
        return json.loads(raw)

    def ask(self, parameters, *, reason=None, status=202):
        body = {"action_id": "desktop.present", "parameters": parameters}
        if reason is not None:
            body["reason"] = reason
        return self.action("POST", "/operator-actions", body, status=status)

    def decide(self, identifier, decision="approve", *, status=200):
        return self.admin("POST", f"/admin/approvals/{identifier}", {"decision": decision}, expected_status=status)

    def saved(self, identifier):
        with sqlite3.connect(f"file:{self.root / 'data/approvals.sqlite3'}?mode=ro", uri=True) as database:
            return database.execute("SELECT record FROM approvals WHERE approval_id=?", (identifier,)).fetchone()[0]

    def interrupt(self):
        os.killpg(self.process.pid, signal.SIGKILL)
        assert self.process.wait(timeout=5) == -signal.SIGKILL

    def restart(self):
        if self.process.poll() is None:
            self.process.terminate()
            assert self.process.wait(timeout=10) == 0
        # Graceful native shutdown removes its owned marker; SIGKILL leaves it.
        self.readiness_file.unlink(missing_ok=True)
        self.process = self.stack.enter_context(child_process(
            [str(self.proxy_binary), "--config", str(self.config_path)],
            self.root, self.environment, process_group=True,
        ))
        wait_ready(self.process, [self.readiness_file, *self.paths.values()], self.root / "process.log",
                   readiness_file=self.readiness_file, expected_backend="rust-m2")
        self.port = json.loads(self.readiness_file.read_text())["admin_port"]


@pytest.fixture
def desktop(tmp_path, monkeypatch, request):
    options = getattr(request, "param", {})
    artifacts = native_inputs()[0]
    proxy = Path(os.environ.get("SAFEYOLO_NATIVE_PROXY_BINARY", os.environ.get("SAFEYOLO_RUST_PROXY", artifacts / "safeyolo-proxy"))).resolve()
    cli = native_cli(Path(os.environ.get("SAFEYOLO_NATIVE_CLI", artifacts / "safeyolo")), proxy=proxy)
    root = tmp_path / "d"
    if options.get("browser_storage"):
        root = Path(os.environ["SAFEYOLO_DESKTOP_STORAGE"]) / ("desktop-" + uuid.uuid4().hex)
        request.addfinalizer(lambda: shutil.rmtree(root))
    (root / "bin").mkdir(parents=True)
    (root / "data").mkdir()
    (root / "data/instance_id").write_text("sy-11111111111111111111111111111111")
    (root / "token").write_text("desktop-native-token")
    (root / "bin/safeyolo").symlink_to(cli)
    (root / "bin/getent").symlink_to("/usr/bin/getent")
    (root / "bin/head").symlink_to("/usr/bin/head")
    executable(root / "bin/nsenter", '#!/bin/sh\nexec /usr/bin/nsenter --preserve-credentials "$@"\n')
    executable(root / "bin/xdpyinfo", "#!/bin/sh\nprintf 'dimensions: 1920x1080 pixels\\n'\n")
    executable(root / "bin/xdg-open", '#!/bin/sh\nprintf \'%s\\n\' "$1" >> "$SAFEYOLO_CONFIG_DIR/opened"\n')
    install_runtime(root, (REPO / "tests/fixtures/desktop-runsc.sh").read_text())
    generation = uuid.uuid4().hex
    environment = dict(os.environ, PATH=str(root / "bin"), SAFEYOLO_CONFIG_DIR=str(root),
                       SAFEYOLO_CLI_PYTHON="/no/python/interpreter", TERM="xterm-256color",
                       FAKE_RUN_ID=f"safeyolo-{generation}", SAFEYOLO_LOG_PATH=str(root / "audit.jsonl"),
                       SAFEYOLO_REQUESTER_PATH=os.environ["PATH"])
    environment.pop("SAFEYOLO_TEST_GUEST_PORT", None)
    for key, value in environment.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("SAFEYOLO_TEST_GUEST_PORT", raising=False)
    monkeypatch.setenv("SAFEYOLO_RUST_PROXY", str(proxy))
    with ExitStack() as stack:
        backend = stack.enter_context(owned_run(root, name="alice", generation=generation))
        directory = root / "agents/alice"
        run = json.loads((directory / "runtime.json").read_text())
        run.update(name="alice", agent_id=ALICE, state="running")
        (directory / "runtime.json").write_text(json.dumps(run))
        (directory / "config-share/host-launch-context.json").write_text(json.dumps({"agent_id": ALICE, "generation": generation}))
        mode = options.get("mode", "native")
        settings = options.get("desktop", {"size": "1280x800"})
        if mode == "passive":
            # The existing compiled launcher leaves native_config_dir unset.
            # This selects the passive canonical reader without the ordinary
            # result-page worker. No product switch or public API is added.
            environment["HOME"] = str(root)
            (root / ".safeyolo").symlink_to(".")
            configuration = {
                "listeners": [{"agent_id": name, "socket_path": str(root / f"{name}.sock")}
                              for name in ("alice", "bob")],
                "policy_file": str(root / "policy.toml"), "data_dir": str(root / "data"),
                "native_product": True, "agent_api_enabled": True, "admin_port": 0,
                "admin_api_token_file": str(root / "token"), "readiness_file": str(root / "ready"),
                "flow_store_enabled": False, "audit_log_path": str(root / "audit.jsonl"),
            }
            (root / "policy.toml").write_text(POLICY)
            (root / "data/agent_token").write_text(AGENT_TOKEN)
            (root / "config.toml").write_text(tomlkit.dumps({
                "admin_port": 0, "admin_api_token_file": "token", "readiness_file": "ready",
                "policy_file": "policy.toml", "audit_log_path": "audit.jsonl", "desktop": settings,
            }))
            bootstrap = subprocess.run([str(cli), "--instance-dir", str(root), "--json", "coord", "room", "list"],
                                       env=environment, capture_output=True, text=True, timeout=15)
            assert bootstrap.returncode == 0, bootstrap.stderr
            config_path = root / "proxy.json"
            config_path.write_text(json.dumps(configuration))
            process = stack.enter_context(child_process([str(proxy), "--config", str(config_path)],
                                                        root, environment, process_group=True))
            paths = {item["agent_id"]: item["socket_path"] for item in configuration["listeners"]}
            wait_ready(process, [root / "ready", *map(Path, paths.values())], root / "process.log",
                       readiness_file=root / "ready", expected_backend="rust-m2")
            running = RunningProxy(paths, root / "audit.jsonl", process, root / "ready")
        else:
            running = stack.enter_context(launch_proxy(
                "rust", root, POLICY, native_product=mode == "native", agent_api=True,
                agent_api_token=AGENT_TOKEN.encode(), admin_port=0, admin_api_token_file=str(root / "token"),
                desktop_settings=settings, process_group=True,
            ))
            config_path = root / ("config.toml" if mode == "native" else "proxy.json")
            if mode != "native":
                (root / "config.toml").write_text(tomlkit.dumps({
                    "admin_api_token_file": "token", "readiness_file": "ready", "desktop": settings,
                    "audit_log_path": "audit.jsonl", "policy_file": "policy.toml",
                }))
        instance = DesktopInstance(root, running.process, running.paths, environment)
        instance.backend, instance.stack = backend, stack
        instance.proxy_binary, instance.readiness_file = proxy, running.readiness_file
        instance.config_path = config_path
        environment["SAFEYOLO_DATA_DIR"] = str(root / ("api-data" if mode == "compiled" else "data"))
        configuration = tomlkit.parse((root / "config.toml").read_text())
        configuration["admin_port"] = instance.port
        (root / "config.toml").write_text(tomlkit.dumps(configuration))
        yield instance


def wait_for(description, condition, *, timeout=10):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, description
        time.sleep(0.02)


def host_request(port, method, path, body=b"", *, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def connectable(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.25):
            return True
    except ConnectionRefusedError:
        return False
