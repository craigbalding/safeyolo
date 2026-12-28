"""Launch the native proxy with private state for each contract scenario."""

from __future__ import annotations

import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

import tomlkit

REPO = Path(__file__).resolve().parents[2]


class ReadinessError(AssertionError):
    """A selected proxy could not establish its owned startup contract."""


def read_events(path):
    """Read completed JSONL events while a proxy may still be writing."""
    if not path.exists():
        return []
    # A live writer may have appended only part of the final JSONL record.
    # Split bytes first so an unfinished UTF-8 character in that tail is safe.
    complete_lines = path.read_bytes().split(b"\n")[:-1]
    return [json.loads(line) for line in complete_lines if line]


@dataclass
class RunningProxy:
    paths: dict[str, str]
    audit_log: Path
    process: subprocess.Popen
    readiness_file: Path
    # Kept for historical resource comparisons; current native runs have no child adapter.
    policy_process: subprocess.Popen | None = None

    def events(self, kind):
        return [row for row in read_events(self.audit_log) if row["event"] == kind]


def request_log_report(proxy, event, *, agent="alice", lines=1000, structured=True):
    """Read an observed request through the owning host's offline logs command."""
    from tests.blackbox.native_credentials import native_cli

    selected_proxy = Path(os.environ.get("SAFEYOLO_RUST_PROXY", REPO / "proxy/target/release/safeyolo-proxy"))
    binary = native_cli(Path(os.environ.get("SAFEYOLO_NATIVE_CLI", selected_proxy.with_name("safeyolo"))),
                        proxy=selected_proxy)
    details = event["details"]
    command = [str(binary), "--dangerously-allow-root", "logs", "request", event["request_id"],
               "--instance", details["instance_id"], "--runtime", details["runtime_id"],
               "--agent", agent, "--file", str(proxy.audit_log), "--lines", str(lines)]
    if structured:
        command.append("--json")
    result = subprocess.run(command, capture_output=True, text=True, check=True, timeout=10)
    return json.loads(result.stdout) if structured else result.stdout


@contextmanager
def child_process(command, directory, env, *, process_group=False):
    with (directory / "process.log").open("w") as log:
        process = subprocess.Popen(
            command,
            cwd=directory,
            env={**env, "SAFEYOLO_DANGEROUSLY_ALLOW_ROOT": "1"},
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=process_group,
        )
        try:
            yield process
        finally:
            if process.poll() is None:
                if process_group:
                    os.killpg(process.pid, signal.SIGTERM)
                else:
                    process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                if process_group:
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
                process.wait(timeout=5)
                raise AssertionError(f"Process did not shut down: {command}")


def _connectable_unix_socket(path, *, timeout=0.25):
    """Return whether ``path`` is a real, accepting Unix stream socket."""
    try:
        if not path.is_socket():
            return False
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            client.connect(str(path))
    except OSError:
        return False
    return True


def wait_ready(process, paths, log, *, readiness_file=None, expected_backend=None,
               timeout=15, socket_timeout=0.25):
    paths = [Path(path) for path in paths]
    marker_path = Path(readiness_file) if readiness_file is not None else None
    if marker_path is not None and expected_backend is None:
        raise ValueError("expected_backend is required with a readiness marker")
    socket_paths = [path for path in paths if path != marker_path]
    deadline = time.monotonic() + timeout
    while True:
        if process.poll() is not None:
            raise ReadinessError(f"Proxy process exited {process.returncode}:\n{log.read_text()}")
        ready = all(_connectable_unix_socket(path, timeout=socket_timeout) for path in socket_paths)
        if ready and marker_path is not None:
            try:
                marker = json.loads(marker_path.read_text())
            except (FileNotFoundError, json.JSONDecodeError):
                # The fixture may be replacing its marker; only a complete
                # marker naming this child can establish startup completion.
                ready = False
            else:
                ready = (
                    isinstance(marker, dict)
                    and marker.get("ready") is True
                    and marker.get("pid") == process.pid
                    and (expected_backend is None or marker.get("backend") == expected_backend)
                )
        if ready:
            return
        if time.monotonic() >= deadline:
            raise ReadinessError(f"Readiness timed out: {paths}\n{log.read_text()}")
        time.sleep(min(0.025, max(0, deadline - time.monotonic())))


@contextmanager
def launch_proxy(backend, directory, policy_text, *, parent_proxy=None, parent_proxy_agents=None,
                 parent_proxy_hosts=None, tls=False, upstream_ca=None,
                 target_ip_mappings=None,
                 ignore_hosts=(), eager_connect=False, inspection=None, native_policy=False,
                 audit_passthrough=False, audit_log_request_start=None,
                 network_guard_enabled=None, network_guard_block=None, network_guard_homoglyph=None,
                 agent_api=False, agent_api_token=b"fixture-agent-api-token-one", policy_format="toml",
                 admin_port=None, admin_api_token_file=None,
                 circuit_breaker_enabled=None, circuit_state_file=None,
                 agent_addresses=None, stream_large_bodies=None, credential_head_decision=False,
                 flow_store_enabled=False, via_token=None,
                 test_context_block=None,
                 gateway_services_dir=None, gateway_builtin_services_dir=None, onepassword_executable=None,
                 agents=("alice", "bob"), services_dir=None,
                 connect_trace_path=None, native_product=False, linux_settings=None,
                 desktop_settings=None, process_group=False):
    """Start one native process in isolated fixture state."""
    if backend != "rust":
        raise ValueError(f"Unknown proxy backend: {backend}")
    if policy_format not in {"toml", "yaml", "json"}:
        raise ValueError(f"Unknown fixture policy format: {policy_format}")
    directory.mkdir(parents=True, exist_ok=True)
    policy = directory / f"policy.{policy_format}"
    policy.write_text(policy_text)
    # Darwin's default temp root leaves too little sun_path for reloaded listeners.
    socket_root = os.environ.get("SAFEYOLO_TEST_SOCKET_DIR") or ("/tmp" if sys.platform == "darwin" else None)
    with tempfile.TemporaryDirectory(prefix="sy-contract-", dir=socket_root) as sockets, ExitStack() as stack:
        if agent_addresses is None:
            paths = {name: str(Path(sockets) / f"10.0.0.{index}_{name}" / "proxy.sock")
                     for index, name in enumerate(agents, 2)}
        else:
            if not isinstance(agent_addresses, dict) or not all(
                isinstance(name, str) and isinstance(ip, str)
                for name, ip in agent_addresses.items()
            ):
                raise ValueError("agent_addresses must map agent names to IPv4 strings")
            paths = {name: str(Path(sockets) / f"{ip}_{name}" / "proxy.sock")
                     for name, ip in agent_addresses.items()}
        config = {
            "listeners": [{"agent_id": name, "socket_path": path} for name, path in paths.items()],
            # Native policy startup creates its process-owned credential HMAC
            # file even when the gateway fixture is not enabled.  Keep that
            # state inside this run so the selected Rust process never falls
            # back to the host's /safeyolo/data path.
            "readiness_file": str(directory / "ready"),
            "audit_log_path": str(directory / "audit.jsonl"),
            # Keep native policy/evidence state inside this fixture. The Rust
            # default (/safeyolo/data) is unavailable in ordinary runs.
            "data_dir": str(directory / "data"),
            "flow_store_enabled": flow_store_enabled,
            "flow_store_db_path": str(directory / "flows.sqlite3"),
        }
        Path(config["data_dir"]).mkdir(parents=True, exist_ok=True)
        if inspection is not None:
            config["inspection"] = {"policy_file": str(policy), **inspection}
        for name, value in (("network_guard_enabled", network_guard_enabled),
                            ("network_guard_block", network_guard_block),
                            ("network_guard_homoglyph", network_guard_homoglyph),
                            ("test_context_block", test_context_block),
                            ("audit_log_request_start", audit_log_request_start)):
            if value is not None:
                config[name] = value
        if upstream_ca:
            config["upstream_ca_file"] = str(upstream_ca)
        if onepassword_executable is not None:
            config["onepassword_executable"] = str(onepassword_executable)
        if via_token is not None:
            config["via_token"] = via_token
        if gateway_services_dir is not None:
            if gateway_builtin_services_dir is None:
                raise ValueError("Gateway fixture requires both service directories")
            config["gateway_services_dir"] = str(gateway_services_dir)
            config["gateway_builtin_services_dir"] = str(gateway_builtin_services_dir)
        if admin_port is not None:
            config["admin_port"] = admin_port
        if admin_api_token_file is not None:
            config["admin_api_token_file"] = str(admin_api_token_file)
        if services_dir is not None:
            config["services_dir"] = str(services_dir)
        if circuit_breaker_enabled is not None or circuit_state_file is not None:
            config["circuit_breaker_enabled"] = True if circuit_breaker_enabled is None else circuit_breaker_enabled
            config["circuit_state_file"] = str(directory / "circuit-state.json") if circuit_state_file is None else str(circuit_state_file)
        env = os.environ.copy()
        env["SAFEYOLO_LOG_PATH"] = str(directory / "audit.jsonl")
        if agent_api:
            api_data = Path(config["data_dir"]) if native_product else directory / "api-data"
            api_data.mkdir(exist_ok=True)
            if agent_api_token is not None:
                token_file = api_data / "agent_token"
                token_file.touch(mode=0o600)
                token_file.write_bytes(agent_api_token)
            env["SAFEYOLO_DATA_DIR"] = str(api_data)
        # The explicit product parent setting belongs to this fixture. Standard
        # HTTP(S)_PROXY and CA environment variables remain untouched.
        if parent_proxy:
            env["SAFEYOLO_UPSTREAM_PROXY"] = parent_proxy
            config["parent_proxy"] = parent_proxy
        else:
            env.pop("SAFEYOLO_UPSTREAM_PROXY", None)
        if parent_proxy_agents is not None:
            config["parent_proxy_agents"] = list(parent_proxy_agents)
        if parent_proxy_hosts is not None:
            config["parent_proxy_hosts"] = list(parent_proxy_hosts)
        if target_ip_mappings is not None:
            config["target_ip_mappings"] = target_ip_mappings
        config["ignore_hosts"] = list(ignore_hosts)
        config["agent_api_enabled"] = agent_api
        config["policy_file"] = str(policy)
        (directory / "native-policy-provenance.json").write_text(
            json.dumps({
                "backend": "rust", "policy_mode": "native",
                "policy_file": str(policy), "temporary_policy_socket": None,
                "temporary_policy_adapter": False,
            }, indent=2) + "\n"
        )
        if tls:
            config["tls_ca_file"] = str(directory / "ca/mitmproxy-ca.pem")
        binary = Path(os.environ.get("SAFEYOLO_RUST_PROXY", str(REPO / "proxy/target/release/safeyolo-proxy")))
        if not binary.is_file():
            raise FileNotFoundError(f"Build the Rust proxy or set SAFEYOLO_RUST_PROXY: {binary}")
        command = [str(binary)]
        config_path = directory / "proxy.json"
        config_path.write_text(json.dumps(config))
        if native_product:
            # A host CLI consumer must reach the native TOML startup path;
            # internal JSON launchers retain their historical Admin payloads.
            for name in ("builtin-services", "services"):
                (directory / name).mkdir(exist_ok=True)
            config_path = directory / "config.toml"
            if linux_settings is not None:
                config["linux"] = linux_settings
            if desktop_settings is not None:
                config["desktop"] = desktop_settings
            config_path.write_text(tomlkit.dumps(config))
        if connect_trace_path is not None:
            tracer = shutil.which("strace")
            if sys.platform != "linux" or tracer is None:
                raise RuntimeError("IP connect observation requires Linux strace")
            # -D leaves the proxy as the Popen child, preserving the readiness
            # PID and shutdown contract while a detached tracer follows threads.
            # Include datagram sends so a lookup through another resolver is
            # visible even if its client does not call connect().
            command = [tracer, "-D", "-f", "-e", "trace=network", "-o",
                       str(connect_trace_path), *command]
        process = stack.enter_context(child_process(
            command + ["--config", str(config_path)], directory, env, process_group=process_group,
        ))
        readiness = Path(config["readiness_file"])
        wait_ready(
            process,
            [readiness, *map(Path, paths.values())],
            directory / "process.log",
            readiness_file=readiness,
            expected_backend="rust-m2",
        )
        yield RunningProxy(paths, Path(config["audit_log_path"]), process, readiness)


def connection(path, *, timeout=5):
    """Speak ordinary HTTP proxy wire format over the trusted UDS listener."""
    client = http.client.HTTPConnection("fixture", timeout=timeout)
    client.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.sock.settimeout(timeout)
    try:
        client.sock.connect(path)
    except OSError:
        client.close()
        raise
    return client


def request(path, url, *, headers=None, method="GET", body=None, timeout=5):
    client = connection(path, timeout=timeout)
    try:
        client.request(method, url, headers=headers or {}, body=body)
        response = client.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        client.close()
