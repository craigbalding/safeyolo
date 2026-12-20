#!/usr/bin/env python3
"""Check installed native state through restart, replacement and recovery.

Use the current installed CLI and its exact --install-commit.
No agent is booted: this is installed host composition, not guest isolation.
Each return process must read durable state, enforce any active task policy,
and enforce revocations before deliberately restoring access.

The procedure uses four native process lifetimes. Historical cross-backend
receipts remain recorded in the issue; they are not a current execution mode.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import http.server
import ipaddress
import json
import os
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

if __package__:
    from .execution_receipt import ProcedureReceipt
    from .harness.sinkhole_parent import Request as ParentRequest
    from .installed_access import setup_coord
    from .installed_host_smoke import (
        SmokeError,
        _native_config,
        _pid_alive,
        _process_start_token,
        _runtime_observation,
        _socket_accepting,
    )
    from .installed_sections import copy_prepared_nats, owned_processes, prepare_native_instance, surviving_processes
    from .native_credentials import native_cli, store_credential
else:
    from execution_receipt import ProcedureReceipt
    from harness.sinkhole_parent import Request as ParentRequest
    from installed_access import setup_coord
    from installed_host_smoke import (
        SmokeError,
        _native_config,
        _pid_alive,
        _process_start_token,
        _runtime_observation,
        _socket_accepting,
    )
    from installed_sections import copy_prepared_nats, owned_processes, prepare_native_instance, surviving_processes
    from native_credentials import native_cli, store_credential

BODY = b"owned-r638-response-needle\n"
TASK_ID = "r638-continuity"


class PreparationError(RuntimeError):
    """An installed command or owned cleanup did not complete."""


def check(value: bool, message: str) -> None:
    if not value:
        raise AssertionError(message)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def runtime_marker_observation(root: Path, marker: str) -> dict:
    """Inspect fixed owned paths without exporting configuration or credentials."""
    path = root / "data" / marker
    observation = {"path": str(path), "present": None}
    try:
        with path.open() as stream:
            observation["present"] = True
            content = stream.read(16385)
        if len(content) > 16384:
            raise ValueError("runtime marker exceeds observation limit")
        saved = json.loads(content)
        if not isinstance(saved, dict):
            raise ValueError("runtime marker is not an object")
    except FileNotFoundError:
        return {"path": str(path), "present": False}
    except (OSError, ValueError) as exc:
        observation.update(identity="unavailable", observation_error=f"{type(exc).__name__}: {exc}")
        return observation
    try:
        pid = saved.get("pid")
        if type(pid) is not int or pid <= 1:
            raise ValueError("runtime marker has no valid PID")
        alive = _pid_alive(pid)
        observation.update(pid=pid, pid_alive=alive)
        observed_token = _process_start_token(pid) if alive else None
        observation["observed_start_token"] = observed_token
        receipt = saved
        if marker == "ready.json":
            receipt_path = root / "data/proxy-process.json"
            observation["receipt_path"] = str(receipt_path)
            with receipt_path.open() as stream:
                receipt_content = stream.read(16385)
            if len(receipt_content) > 16384:
                raise ValueError("process receipt exceeds observation limit")
            receipt = json.loads(receipt_content)
            if not isinstance(receipt, dict):
                raise ValueError("process receipt is not an object")
        recorded_token = receipt.get("token")
        observation["recorded_start_token"] = recorded_token[:256] if isinstance(recorded_token, str) else None
        observation["receipt_pid"] = receipt.get("pid") if type(receipt.get("pid")) is int else None
        if receipt.get("pid") != pid:
            observation["identity"] = "mismatch"
        elif not alive:
            observation["identity"] = "stopped"
        elif observed_token and recorded_token and observed_token != recorded_token:
            observation["identity"] = "mismatch"
        elif not observed_token or not recorded_token:
            observation["identity"] = "unavailable"
        else:
            observation["identity"] = "live_matching"
    except (OSError, ValueError) as exc:
        observation.update(identity="unavailable", observation_error=f"{type(exc).__name__}: {exc}")
    listeners = []
    if marker == "ready.json":
        listeners = [{"path": str(socket_for(root, agent)), "accepting": _socket_accepting(socket_for(root, agent))}
                     for agent in ("alice", "bob")]
    for key in (("admin_port",) if marker == "ready.json" else ("client_port", "monitor_port")):
        port = saved.get(key)
        if type(port) is not int or not 0 < port < 65536:
            continue
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                accepting = True
        except OSError:
            accepting = False
        listeners.append({"listener": key, "host": "127.0.0.1", "port": port, "accepting": accepting})
    observation["listeners"] = listeners
    return observation


def retain_cleanup_result(output: Path, report: dict, primary_error: BaseException | None) -> None:
    """Retain both failures while the original exception keeps its exit meaning."""
    errors = report["cleanup_failures"]
    report["cleanup"] = "failed" if errors else "stopped"
    if primary_error is None and not errors:
        return
    report["result"] = "installed_native_continuity_failed"
    if primary_error is not None:
        report.update(error_type=type(primary_error).__name__, error=str(primary_error)[:2000])
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2) + "\n")
    except OSError as exc:
        # The stderr fallback must not replace a failure already in flight.
        print(f"Continuity report write failed: {exc}; {json.dumps(report)}", file=sys.stderr, flush=True)
        if primary_error is None:
            raise PreparationError(f"continuity report write failed: {exc}; cleanup: {errors}") from exc
    if errors and primary_error is None:
        raise PreparationError("owned cleanup failed: " + "; ".join(errors))


def check_provider_lease(stage: str, socket_path: Path, token: str, snapshot: Path,
                         expected: dict, observations: list[dict], output: Path | None) -> dict:
    started_at = int(time.time() * 1000)
    status, room_state = json_request(
        socket_path, "GET", "/api/coord/rooms/r638-rollback/state", token)
    finished_at = int(time.time() * 1000)
    leases = room_state.get("resource_leases", []) if isinstance(room_state, dict) else []
    lease = next((row for row in leases
                  if row.get("provider") == "fixture" and row.get("resource") == "slot"), {})
    selected = {key: lease[key] for key in expected["lease"] if key in lease}
    wanted = expected["lease"].copy()
    # The native projection hides an expired holder, retaining the original
    # timestamps and provenance. A read spanning expiry can return either side.
    fresh = lease.get("freshness") == "fresh"
    if fresh:
        time_matches = started_at < wanted["valid_until"] and finished_at >= wanted["observed_at"]
    else:
        time_matches = finished_at >= wanted["valid_until"]
        wanted.update(state="unknown", holder_agent_id=None, freshness="stale")
    observation = {"stage": stage, "status": status, "lease": selected,
                   "read_started_at": started_at, "read_finished_at": finished_at,
                   "snapshot_sha256": sha(snapshot), "expected": expected}
    observations.append(observation)
    # Persist before checking: the archive caller retains only a stdout suffix.
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps({"result": "installed_native_continuity_incomplete",
                                      "provider_checks": observations}, indent=2) + "\n")
    print(json.dumps({"native_provider": observation}), flush=True)
    check(status == 200 and selected == wanted and time_matches and
          observation["snapshot_sha256"] == expected["snapshot_sha256"],
          f"{stage} did not preserve provider-owned lease: {observation}")
    return lease


def private_file(path: Path) -> None:
    check(path.is_file() and path.stat().st_mode & 0o777 == 0o600,
          f"private state file missing or has changed mode: {path}")


def ca_files(root: Path) -> dict[str, tuple[str, int]]:
    certs = root / "certs"
    return {path.name: (sha(path), path.stat().st_mode & 0o777)
            for path in certs.glob("mitmproxy-ca*") if path.is_file()}


def key_fingerprint(path: Path) -> str:
    return hmac.new(path.read_bytes(), b"synthetic-credential", hashlib.sha256).hexdigest()[:16]


def eventually(predicate, message: str, seconds: float = 8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.1)
    raise AssertionError(message() if callable(message) else message)


def _process_running(pid: int) -> bool:
    return _pid_alive(pid)


class Origin(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, *, oauth: bool = False):
        self.address_family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        super().__init__(address, OriginHandler)
        self.oauth = oauth
        self.seen: list[dict] = []
        self.next_status = 200
        self.oauth_generation = 1
        self.tls_target = None
        self.tls_address = None
        self.oauth_address = None


class OriginHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    # Reuse the owned parent tunnel for a fixture authority bound elsewhere.
    do_CONNECT = ParentRequest.do_CONNECT

    def _peer(self, host, port, *, tls_origin):
        if tls_origin and (host, port) == self.server.tls_target:
            address = self.server.tls_address
        elif not tls_origin and (host, port) == self.server.oauth_address:
            address = self.server.oauth_address
        else:
            raise ValueError("parent target is outside the owned fixtures")
        return socket.create_connection(address, timeout=5), False

    def respond(self):
        target = urlsplit(self.path)
        if target.scheme == "http" and (target.hostname, target.port) == self.server.oauth_address:
            # Host credential refresh follows the configured parent too.
            ParentRequest._forward_http(self)
            return
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        path = ((target.path or "/") + (f"?{target.query}" if target.query else "")
                if target.scheme else self.path)
        self.server.seen.append({
            "method": self.command,
            "path": path,
            "body": body,
            "authorization": self.headers.get("Authorization", ""),
        })
        if self.server.oauth:
            generation = self.server.oauth_generation
            self.server.oauth_generation += 1
            payload = json.dumps({
                "access_token": f"synthetic-r638-access-v{generation}",
                "refresh_token": f"synthetic-r638-refresh-v{generation}",
                "expires_in": 3600,
            }).encode()
            content_type = "application/json"
        else:
            payload = BODY
            content_type = "text/plain"
        status = self.server.next_status
        self.server.next_status = 200
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path: Path):
        super().__init__("localhost", timeout=5)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(5)
        self.sock.connect(str(self.path))


def request(socket_path: Path, method: str, target: str, *, token: str | None = None,
            body: bytes = b"", headers: dict | None = None,
            response_headers: dict | None = None):
    connection = UnixHTTP(socket_path)
    fields = {"Host": "_safeyolo.proxy.internal" if target in ("/health", "/circuits")
              or target.startswith("/api/") or target.startswith("/gateway/") else urlsplit(target).netloc}
    if token:
        fields["Authorization"] = f"Bearer {token}"
    if body:
        fields["Content-Type"] = "application/json"
    fields.update(headers or {})
    try:
        connection.request(method, target, body=body, headers=fields)
        response = connection.getresponse()
        data = response.read(4 * 1024 * 1024)
        if response_headers is not None:
            response_headers.update((name.lower(), value) for name, value in response.getheaders())
        return response.status, data
    finally:
        connection.close()


def json_request(socket_path: Path, method: str, target: str, token: str,
                 payload: dict | None = None):
    status, raw = request(socket_path, method, target, token=token,
                          body=json.dumps(payload).encode() if payload is not None else b"")
    return status, json.loads(raw) if raw else None


def check_unapproved_port(socket_path: Path, host: str, origin: Origin, tls_origin: Origin) -> int:
    """Probe a port outside both approved origin authorities without a listener."""
    port = origin.server_port % 65535 + 1
    while port in (origin.server_port, tls_origin.server_port):
        port = port % 65535 + 1
    before = (len(origin.seen), len(tls_origin.seen))
    status, _ = request(socket_path, "GET", f"http://{host}:{port}/wrong-port")
    check(status == 403 and (len(origin.seen), len(tls_origin.seen)) == before,
          "scoped approval leaked to another port")
    return status


def run(command: list[str], env: dict, *, timeout: float = 25) -> str:
    result = subprocess.run(command, env=env, capture_output=True, text=True,
                            timeout=timeout, check=False)
    if result.returncode:
        raise PreparationError(f"{command[0]} {command[1:3]} exited {result.returncode}: "
                             f"{result.stderr[-1000:]} {result.stdout[-500:]}")
    return result.stdout


def installed_identity(cli: Path, revision: str) -> dict:
    if __package__:
        from .installed_host_smoke import _cli_identity
    else:
        from installed_host_smoke import _cli_identity
    identity = _cli_identity(cli)
    check(identity["source_revision"] == revision, "installed native revision mismatch")
    return identity


def env_for(root: Path) -> dict:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    env.pop("SAFEYOLO_RUST_PROXY", None)
    env.pop("SAFEYOLO_PYTHON_SOURCE", None)
    env.pop("SAFEYOLO_PDP_DIR", None)
    env["SAFEYOLO_CONFIG_DIR"] = str(root)
    env["SAFEYOLO_NATIVE_CONFIG_PATH"] = str(root / "config.toml")
    env["SAFEYOLO_LOGS_DIR"] = str(root / "logs")
    env["SAFEYOLO_COORD_DATA_DIR"] = str(root / "data" / "coord")
    env["SAFEYOLO_NATS_TEST_INSTANCE"] = "continuity-" + hashlib.sha256(os.fsencode(root)).hexdigest()[:16]
    return env


def socket_for(root: Path, agent: str) -> Path:
    return root / "data" / f"{agent}.sock"


def start(cli: Path, root: Path, env: dict, revision: str) -> dict:
    config = tomllib.loads((root / "config.toml").read_text())
    check("backend" not in config, "package selection used a retired backend selector")
    package = installed_identity(cli, revision)
    run([str(cli), "--instance-dir", str(root), "--json", "start"], env, timeout=45)
    path = socket_for(root, "alice")
    check(path.is_socket(), "native proxy did not publish Alice's listener")
    token = (root / "data" / "agent_token").read_text().strip()
    status, health = json_request(path, "GET", "/health", token)
    check(status == 200 and isinstance(health, dict), "native proxy health failed")
    pid = json.loads((root / "data" / "proxy-process.json").read_text())["pid"]
    expected = Path(package["package_root"]) / "bin" / "safeyolo-proxy"
    native_path = root / "config.toml"
    runtime = _runtime_observation(
        root, _native_config(native_path, Path.cwd()), expected,
        config_path=native_path, working_directory=Path.cwd(),
        require_running=True, require_authenticated_identity=True,
    )
    executable = runtime["actual_executable"]
    command = str(expected)
    identity = {"backend": "rust", "pid": pid, "executable": executable,
                "command": command[:220], "health_status": status,
                "cli": str(cli), "package": package}
    identity["runtime"] = runtime
    identity["binary_sha256"] = sha(Path(executable))
    identity["binary_version"] = run([executable, "--version"], env).strip()
    return identity


def stop(cli: Path, root: Path, env: dict) -> None:
    processes = owned_processes(root)
    run([str(cli), "stop"], env)
    check(not surviving_processes(processes), "stop left an owned native/NATS process alive")
    check(not any((root / "data" / marker).exists() for marker in
                  ("proxy.pid", "ready.json")),
          "stop left a process or readiness marker")
    for agent in ("alice", "bob"):
        with socket.socket(socket.AF_UNIX) as probe:
            try:
                probe.settimeout(0.25)
                probe.connect(str(socket_for(root, agent)))
            except OSError:
                # A stopped listener must reject connection attempts.
                continue
        raise AssertionError(f"{agent}'s listener remained accepting after stop")


def admin(root: Path, method: str, target: str, payload: dict | None = None):
    port = json.loads((root / "data" / "ready.json").read_text())["admin_port"]
    token = (root / "data" / "admin_token").read_text().strip()
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    body = json.dumps(payload).encode() if payload is not None else None
    headers = {"Authorization": f"Bearer {token}"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    try:
        connection.request(method, target, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read(1024 * 1024)
        return response.status, json.loads(data) if data else None
    finally:
        connection.close()


def fixture_python(env: dict, code: str, *args: str):
    """Run unshipped reference readers/state constructors in the test driver."""
    reference = Path(__file__).resolve().parents[1] / "reference"
    bootstrap = "import sys; sys.path.insert(0, " + repr(str(reference)) + ");\n"
    result = run([sys.executable, "-I", "-c", bootstrap + code, *args], env)
    return json.loads(result) if result.strip() else None


def ensure_nats(cli: Path, env: dict, client_port: int | None = None,
                monitor_port: int | None = None) -> dict:
    command = [str(cli), "--json", "coord", "start"]
    for option, port in (("--client-port", client_port), ("--monitor-port", monitor_port)):
        if port is not None:
            command += [option, str(port)]
    return json.loads(run(command, env))


def summary_value(value: bytes) -> dict:
    return {"bytes": len(value), "sha256": hashlib.sha256(value).hexdigest()}


def native_flow(root: Path, listener: Path, token: str, flow_id: int, tag: str) -> dict:
    """Read persisted ownership, exact bodies, tag and correlated durable audit."""
    status, flow = json_request(listener, "GET", f"/api/flows/{flow_id}", token)
    check(status == 200 and flow["agent_id"] == flow["evidence_owner"] == "alice",
          "replacement lost exact persisted flow ownership")
    value = "owned" if tag == "native" else "rollback"
    check(any(item.get("tag") == tag and item.get("value") == value
              for item in flow["tags"]), "replacement lost persisted flow tag")
    for side, expected in (("request", b"owned-r638-request-needle"), ("response", BODY)):
        status, body = json_request(listener, "GET", f"/api/flows/{flow_id}/{side}-body", token)
        check(status == 200 and base64.b64decode(body["body_base64"], validate=True) == expected,
              f"replacement changed exact persisted {side} body")
    check(any((event := json.loads(line)).get("event") == "traffic.response" and
              event.get("request_id") == flow["request_id"] and event.get("agent") == "alice"
              for line in (root / "logs/audit.jsonl").read_text().splitlines() if line.strip()),
          "replacement lost durable audit correlation")
    return flow


def https_origin(root: Path, host: str = "127.0.0.2", port: int = 0,
                 bind_host: str | None = None) -> tuple[Origin, Path]:
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "r638-owned-root")])
    now = datetime.now(UTC)
    root_cert = (x509.CertificateBuilder()
        .subject_name(root_name).issuer_name(root_name).public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False),
            critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()),
            critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False)
        .sign(root_key, hashes.SHA256()))
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "r638-owned-origin")])
    leaf_cert = (x509.CertificateBuilder()
        .subject_name(leaf_name).issuer_name(root_name).public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
            key_encipherment=True, data_encipherment=False, key_agreement=False,
            key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False),
            critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False)
        .add_extension(x509.SubjectAlternativeName(
            [x509.IPAddress(ipaddress.ip_address(host))]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False)
        .sign(root_key, hashes.SHA256()))
    cert_path = root / "owned-origin-root.pem"
    leaf_path = root / "owned-origin-cert.pem"
    key_path = root / "owned-origin-key.pem"
    cert_path.write_bytes(root_cert.public_bytes(serialization.Encoding.PEM))
    leaf_path.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    key_path.chmod(0o600)
    server = Origin((bind_host or host, port))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(leaf_path), str(key_path))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server, cert_path


def trusted_tls_request(socket_path: Path, origin_port: int, root: Path,
                        host: str = "127.0.0.2") -> dict:
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(5)
        connection.connect(str(socket_path))
        connection.sendall((f"CONNECT {host}:{origin_port} HTTP/1.1\r\n"
                            f"Host: {host}:{origin_port}\r\n\r\n").encode())
        response = bytearray()
        while b"\r\n\r\n" not in response and len(response) < 8192:
            response.extend(connection.recv(4096))
        check(response.startswith(b"HTTP/1.1 200") or response.startswith(b"HTTP/1.0 200"),
              f"proxy CONNECT failed: {response[:100]!r}")
        context = ssl.create_default_context(cafile=str(root / "certs/mitmproxy-ca-cert.pem"))
        with context.wrap_socket(connection, server_hostname=host) as secured:
            peer = secured.getpeercert(binary_form=True)
            secured.sendall((f"GET /tls HTTP/1.1\r\nHost: {host}:{origin_port}\r\n"
                             "X-SafeYolo-Test-Context: run=owned;agent=alice;test=R638\r\n"
                             "Connection: close\r\n\r\n").encode())
            reply = http.client.HTTPResponse(secured)
            reply.begin()
            body = reply.read()
            check(reply.status == 200 and body == BODY,
                  f"trusted TLS response changed: {reply.status} {body[:180]!r}")
            return {"status": reply.status, "body": summary_value(body),
                    "peer_certificate_sha256": hashlib.sha256(peer).hexdigest()}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--native", action="store_true", help="Run the native installed continuity selection")
    parser.add_argument("--cli", "--rust-cli", dest="cli", required=True, type=Path)
    parser.add_argument("--install-commit", "--rust-revision", dest="rust_revision", required=True)
    parser.add_argument("--state-parent", required=True, type=Path)
    parser.add_argument("--config-dir", type=Path, help="New isolated directory for the native procedure")
    parser.add_argument("--output", type=Path, help="Bounded native result report")
    parser.add_argument("--prepared-config", type=Path, help="Prepared product's verified NATS executable")
    parser.add_argument("--origin-host", default="127.0.0.2", help="HTTP/TLS fixture authority and policy host")
    parser.add_argument("--origin-bind", help="Fixture bind address; uses the owned HTTP parent when different from --origin-host")
    parser.add_argument("--http-port", type=int, default=0, help="HTTP fixture port (default: ephemeral)")
    parser.add_argument("--https-port", type=int, default=0, help="TLS fixture port (default: ephemeral)")
    parser.add_argument("--oauth-port", type=int, default=0, help="OAuth fixture port (default: ephemeral)")
    parser.add_argument("--admin-port", type=int, default=0, help="Installed admin listener port (default: ephemeral)")
    parser.add_argument("--nats-client-port", type=int, help="Native Coord client listener port")
    parser.add_argument("--nats-monitor-port", type=int, help="Native Coord monitor listener port")
    parser.add_argument("--native-cli", type=Path, help="Matching native credential CLI (defaults to installed bin/safeyolo)")
    args = parser.parse_args()
    receipt = ProcedureReceipt('continuity', args.output or args.state_parent / "installed-continuity.json")
    origin_bind = args.origin_bind or args.origin_host
    task_policy = {"permissions": [{"action": "network:request", "resource": f"{args.origin_host}/*",
                                    "effect": "deny", "condition": {"agent": "alice"}}]}
    package_id = installed_identity(args.cli, args.rust_revision)
    args.native_cli = native_cli(args.native_cli or args.cli, proxy=Path(package_id["package_root"]) / "bin/safeyolo-proxy", revision=args.rust_revision)
    args.state_parent.mkdir(parents=True, exist_ok=True)
    if args.config_dir is not None:
        root = args.config_dir.resolve()
        root.mkdir(parents=True, exist_ok=False)
    else:
        root = Path(tempfile.mkdtemp(prefix="installed-continuity-", dir=args.state_parent))
    env = env_for(root)
    if args.prepared_config is not None:
        copy_prepared_nats(args.prepared_config, root)
    stages: list[dict] = []
    provider_checks: list[dict] = []
    active: Path | None = None
    nats_started = False
    origin = Origin((origin_bind, args.http_port))
    oauth = Origin(("127.0.0.1", args.oauth_port), oauth=True)
    tls_origin, tls_cert_path = https_origin(root, args.origin_host, args.https_port, origin_bind)
    parent = ""
    if origin_bind != args.origin_host:
        origin.tls_target = (args.origin_host, tls_origin.server_port)
        origin.tls_address = tls_origin.server_address
        origin.oauth_address = oauth.server_address
        parent = f"http://{origin_bind}:{origin.server_port}"
    threads = [threading.Thread(target=server.serve_forever, daemon=True)
               for server in (origin, oauth, tls_origin)]
    for thread in threads:
        thread.start()
    try:
        if args.prepared_config is not None:
            prepare_native_instance(args.prepared_config, root)
        if args.prepared_config is None:
            run([str(args.cli), "init"], env)
        (root / ".safeyolo-platform-smoke").touch()
        import tomlkit
        config = tomlkit.parse((root / "config.toml").read_text())
        config.update(admin_port=args.admin_port, upstream_ca_file=str(tls_cert_path),
                      parent_proxy=parent, gateway_services_dir="services",
                      gateway_builtin_services_dir=str(args.prepared_config / "assets/services") if args.prepared_config else "services",
                      circuit_state_file="data/circuit_breaker_state.json")
        config["listeners"] = [
            {"agent_id": name, "socket_path": f"data/{name}.sock", "source_id": ip}
            for name, ip in (("alice", "10.4.0.2"), ("bob", "10.4.0.3"))]
        (root / "config.toml").write_text(tomlkit.dumps(config))
        (root / "data/agent_map.json").write_text(json.dumps({
            "alice": {"ip": "10.4.0.2"}, "bob": {"ip": "10.4.0.3"}}))
        fixture_python(env, """
import json,sys
from safeyolo.agents_store import save_agent
save_agent('alice',{'agent_id':'ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','folder':sys.argv[1]})
save_agent('bob',{'agent_id':'ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','folder':sys.argv[1]})
print(json.dumps({'agents':'registered'}))
""", str(root))
        store_credential(root / "data", "contract-secret", "synthetic-r638-expired",
                         kind="oauth2", refresh_token="synthetic-r638-refresh-v0",
                         token_url=f"http://127.0.0.1:{oauth.server_port}/oauth/token",
                         client_id="r638", client_secret="synthetic-client",
                         expires_at="2020-01-01T00:00:00+00:00", binary=args.native_cli)
        # A service file is an operator-authored input, shared by both releases.
        service_dir = root / "services"
        service_dir.mkdir(exist_ok=True)
        (service_dir / "contract.yaml").write_text(f"""schema_version: 1
name: contract
default_host: {args.origin_host}
auth:
  type: bearer
  header: Authorization
  scheme: Bearer
  allow_http: true
  refresh_on_401: true
risky_routes:
  - path: /v1/write
    methods: [POST]
    tactics: [exfiltration]
capabilities:
  writer:
    routes:
      - methods: [POST, GET]
        path: /v1/write
    contract:
      template: contract.write.v1
      bindings:
        project:
          source: operator
          type: enum
          options: [alpha]
        ticket:
          source: operator
          type: string
      operations:
        - name: write
          request:
            method: POST
            path: /v1/write
            query:
              allow:
                ticket:
                  equals_var: ticket
            body:
              allow:
                project:
                  equals_var: project
        - name: read
          request:
            method: GET
            path: /v1/write
      enforcement:
        request_shape: enforced
        transport_hygiene: enforced
        state_capture: declared
        state_enforcement: declared
""")
        catalog_override = service_dir / "gmail.yaml"
        catalog_override.write_text(f"""schema_version: 1
name: gmail
description: r638 disposable user override
default_host: {args.origin_host}
capabilities:
  reader:
    routes:
      - methods: [GET]
        path: /v1/catalog
""")
        fixture_python(env, """
import json,sys,tomlkit
from pathlib import Path
from safeyolo.policy.toml_roundtrip import add_host_credential,locked_policy_mutate
def update(doc):
    host=tomlkit.inline_table(); host['service']='contract'
    doc['hosts'][sys.argv[3]]=host
    add_host_credential(doc,sys.argv[3],['unknown:*'])
    # Credential guard checks network permission without an agent. The exact
    # HTTP endpoint is reachable there; agent denials still control requests.
    endpoint=tomlkit.inline_table(); endpoint['egress']='allow'
    doc['hosts'][sys.argv[3]+':'+sys.argv[4]]=endpoint
    doc['agents']=tomlkit.table()
    doc['agents']['alice']=tomlkit.table()
    doc['agents']['alice']['agent_id']='ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    doc['agents']['alice']['folder']=str(Path(sys.argv[1]).parent)
    doc['agents']['alice']['hosts']=tomlkit.table()
    denied=tomlkit.inline_table(); denied['egress']='deny'
    doc['agents']['alice']['hosts'][sys.argv[3]]=denied
    tls_host=tomlkit.inline_table(); tls_host['egress']='allow'; tls_host['rate']=600
    doc['agents']['alice']['hosts'][sys.argv[3]+':'+sys.argv[2]]=tls_host
    doc['agents']['bob']=tomlkit.table()
    doc['agents']['bob']['agent_id']='ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
    doc['agents']['bob']['folder']=str(Path(sys.argv[1]).parent)
    doc['agents']['bob']['hosts']=tomlkit.table()
    doc['agents']['bob']['hosts'][sys.argv[3]]=denied
    doc['controls']=tomlkit.table()
    doc['controls']['test_context']=tomlkit.table()
    doc['controls']['test_context']['target_hosts']=[sys.argv[3]]
    doc['controls']['test_context']['inject_declared']=True
    doc['controls']['credentials']=tomlkit.table()
    doc['controls']['credentials']['enabled']=True
    doc['controls']['credentials']['detection_level']='none'
    doc['controls']['credentials']['use_default_credential_rules']=False
    doc['controls']['credentials']['entropy']=tomlkit.table()
    doc['controls']['credentials']['entropy']['min_length']=1000
    doc['controls']['circuits']=tomlkit.table()
    doc['controls']['circuits']['failure_threshold']=2
    doc['controls']['circuits']['success_threshold']=1
    doc['controls']['circuits']['timeout_seconds']=120
    doc['controls']['circuits']['use_exponential_backoff']=False
    doc['controls']['circuits']['jitter_factor']=0
locked_policy_mutate(Path(sys.argv[1]),update)
print(json.dumps({'policy':'created'}))
""", str(root / "policy.toml"), str(tls_origin.server_port), args.origin_host,
                       str(origin.server_port))
        policy = tomlkit.parse((root / "policy.toml").read_text())
        policy["hosts"]["*"]["egress"] = "deny"
        (root / "policy.toml").write_text(tomlkit.dumps(policy))
        run([str(args.cli), "policy", "check", str(root / "policy.toml")], env)
        check(tomllib.loads((root / "policy.toml").read_text())["hosts"]["*"]["egress"] == "deny",
              "installed policy writer did not set wildcard egress deny")
        provider_dir = root / "coord-providers"
        provider_dir.mkdir()
        provider_snapshot = provider_dir / "fixture.json"
        observed_at = int(time.time() * 1000)
        provider_snapshot.write_text(json.dumps({"leases": [{
            "resource": "slot", "state": "held", "holder_agent_id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "observed_at": observed_at, "valid_until": observed_at + 300_000,
        }]}))
        provider_hash = sha(provider_snapshot)
        provider_expected = {"snapshot_sha256": provider_hash, "lease": {
            "provider": "fixture", "resource": "slot", "state": "held",
            "holder_agent_id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "observed_at": observed_at, "valid_until": observed_at + 300_000,
            "freshness": "fresh", "provenance": "provider_owned_lease",
        }}
        print(json.dumps({"state": str(root), "installed_package": package_id}), flush=True)
        ensure_nats(args.cli, env, args.nats_client_port, args.nats_monitor_port)
        nats_started = True
        active = args.cli
        stages.append(start(active, root, env, args.rust_revision))
        agent_token = (root / "data/agent_token").read_text().strip()
        alice = socket_for(root, "alice")
        initial_coord = setup_coord(str(args.cli), root, "alice", "bob", room="r638-rollback")
        run([str(args.cli), "--instance-dir", str(root), "coord", "inventory", "advertise-resource",
             "r638-rollback", "fixture", "slot", "--operation-id", "r638-resource-advertisement"], env)
        status, sent = json_request(alice, "POST", "/api/coord/rooms/r638-rollback/send", agent_token,
                                   {"body": "initial-native-r638", "declared_content_type": "text/plain",
                                    "notify": ["bob"]})
        check(status == 200 and sent.get("envelope", {}).get("msg_id"),
              f"initial native Coord send failed: {status} {sent}")
        bob = socket_for(root, "bob")
        status, page = json_request(bob, "GET", "/api/coord/rooms/r638-rollback/messages?since=0&limit=5", agent_token)
        check(status == 200 and [m.get("body") for m in page.get("messages", [])] == ["initial-native-r638"],
              f"initial native Coord read failed: {status} {page}")
        lease = check_provider_lease("native_initial", bob, agent_token, provider_snapshot,
                                     provider_expected, provider_checks, args.output)
        initial_coord.update(message_id=sent["envelope"]["msg_id"], sequence=page["messages"][0]["sequence"],
                             attention_status=sent["attention_status"], provider_owned_lease=lease["state"])
        status, denied = request(alice, "GET",
                                 f"http://{args.origin_host}:{origin.server_port}/initial")
        check(status == 403 and not origin.seen,
              f"initial native process did not deny unapproved origin: {status}")
        ca = root / "certs/mitmproxy-ca.pem"
        hmac = root / "data/hmac_secret"
        check(ca.is_file() and hmac.is_file(), "initial native process did not create CA/HMAC state")
        ca_snapshot = ca_files(root)
        check(len(ca_snapshot) >= 2, "installed launcher did not create CA and key files")
        for path in (ca, hmac, root / "data/credentials.key", root / "data/credentials.enc"):
            private_file(path)
        initial_tls = trusted_tls_request(alice, tls_origin.server_port, root, args.origin_host)
        initial_state = {"ca_sha256": sha(ca), "hmac_sha256": sha(hmac),
                         "hmac_fingerprint": key_fingerprint(hmac),
                         "vault_sha256": sha(root / "data/credentials.enc"),
                         "policy_sha256": sha(root / "policy.toml")}
        stop(active, root, env)
        active = None
        print(json.dumps({"old_initial": stages[-1], "state": initial_state,
                          "denied_status": status, "coord": initial_coord,
                          "trusted_tls": initial_tls}),
              flush=True)
        nats_identity = ensure_nats(args.cli, env, args.nats_client_port, args.nats_monitor_port)
        print(json.dumps({"nats": nats_identity}), flush=True)
        active = args.cli
        receipt.checkpoint('initial')
        stages.append(start(active, root, env, args.rust_revision))
        native = _native_config(root / "config.toml", root)["raw"]
        check(Path(native["circuit_state_file"]) == root / "data/circuit_breaker_state.json",
              "Rust generated a different circuit path")
        check(Path(native["flow_store_db_path"]) == root / "logs/flows.sqlite3",
              "Rust generated a different flow path")
        check(Path(native["gateway_services_dir"]) == root / "services",
              "Rust generated a different service directory")
        check(ca_files(root) == ca_snapshot and sha(hmac) == initial_state["hmac_sha256"]
              and key_fingerprint(hmac) == initial_state["hmac_fingerprint"],
              "native restart changed the CA files, HMAC key, or synthetic fingerprint")
        private_file(root / "data/credentials.enc")
        private_file(hmac)
        native_tls = trusted_tls_request(alice, tls_origin.server_port, root, args.origin_host)
        bob = socket_for(root, "bob")
        coord_status, coord_page = json_request(
            bob, "GET", "/api/coord/rooms/r638-rollback/messages?since=0&limit=5", agent_token)
        check(coord_status == 200 and any(m.get("body") == "initial-native-r638"
                                          for m in coord_page.get("messages", [])),
              f"native Coord did not read initial retained message: {coord_status} {coord_page}")
        attention_status, attention_page = json_request(
            bob, "GET", "/api/coord/attention/wait?since=0&limit=5&timeout=0.1", agent_token)
        check(attention_status == 200 and attention_page.get("edges"),
              f"native Coord did not read initial attention: {attention_status} {attention_page}")
        check_provider_lease("native_restart", bob, agent_token, provider_snapshot,
                             provider_expected, provider_checks, args.output)
        coord_send_status, coord_sent = json_request(
            alice, "POST", "/api/coord/rooms/r638-rollback/send", agent_token,
            {"body": "native-written-r638", "declared_content_type": "text/plain",
             "notify": ["bob"]})
        check(coord_send_status == 200 and coord_sent.get("envelope", {}).get("msg_id"),
              f"native Coord send failed: {coord_send_status} {coord_sent}")
        print(json.dumps({"native_coord": {"old_message_read": True,
                          "old_attention_read": True, "new_message_id":
                          coord_sent["envelope"]["msg_id"]}}), flush=True)
        status, services = json_request(alice, "GET", "/gateway/services", agent_token)
        check(status == 200 and any(item.get("name") == "contract"
                                    for item in services.get("available", [])),
              f"Rust did not load old service catalog: {status} {services}")
        check(any(item.get("name") == "gmail" and
                  item.get("description") == "r638 disposable user override"
                  for item in services["available"]),
              "Rust did not select old user catalog override")
        status, denied = request(alice, "GET",
                                 f"http://{args.origin_host}:{origin.server_port}/initial-rust")
        check(status == 403 and not origin.seen,
              f"Rust did not keep initial denial: {status}")
        status, approved = admin(root, "POST", "/admin/policy/host/allow",
                                 {"host": args.origin_host, "port": origin.server_port,
                                  "agent": "alice", "rate": 600})
        check(status == 200, f"Rust host approval failed: {status} {approved}")
        check(tomllib.loads((root / "policy.toml").read_text())["hosts"]["*"]["egress"] == "deny",
              "Rust host approval changed wildcard egress")
        def approved_request():
            value, data = request(alice, "POST",
                                  f"http://{args.origin_host}:{origin.server_port}/flow",
                                  body=b"owned-r638-request-needle",
                                  headers={"X-SafeYolo-Test-Context":
                                           "run=owned;agent=alice;test=R638"})
            return (value, data) if value == 200 else None
        allowed_status, allowed_bytes = eventually(approved_request,
                                                   "Rust did not activate scoped host approval")
        check(allowed_bytes == BODY and origin.seen[-1]["body"] == b"owned-r638-request-needle",
              "approved request bytes changed")
        before = len(origin.seen)
        bob_status, _ = request(bob, "GET", f"http://{args.origin_host}:{origin.server_port}/bob")
        check(bob_status == 403 and len(origin.seen) == before,
              "Alice's scoped approval leaked to Bob")
        wrong_port_status = check_unapproved_port(alice, args.origin_host, origin, tls_origin)
        task_target = f"http://{args.origin_host}:{origin.server_port}/task-lifetime"
        task_headers = {"X-SafeYolo-Test-Context": "run=owned;agent=alice;test=R638"}
        policy_before_task = sha(root / "policy.toml")
        task_status, _ = admin(root, "GET", f"/admin/policy/task/{TASK_ID}")
        check(task_status == 404, "native task registry was not initially empty")
        task_status, registered = admin(root, "PUT", f"/admin/policy/task/{TASK_ID}",
                                        {"policy": task_policy})
        check(task_status == 200 and registered.get("permission_count") == 1,
              f"native task registration failed: {task_status} {registered}")
        task_status, saved_task = admin(root, "GET", f"/admin/policy/task/{TASK_ID}")
        check(task_status == 200 and saved_task.get("policy") == task_policy,
              "native task registry did not retain the registered document")
        registered_status, registered_body = request(alice, "GET", task_target,
                                                     headers=task_headers)
        check(registered_status == 200 and registered_body == BODY,
              f"native task registration changed enforcement before activation: "
              f"{registered_status} {registered_body[:180]!r}")
        task_status, activated = admin(root, "POST", f"/admin/policy/task/{TASK_ID}/activate")
        check(task_status == 200 and activated.get("permission_count") == 1,
              f"native task activation failed: {task_status} {activated}")
        before = len(origin.seen)
        active_task_status, active_task_body = request(alice, "GET", task_target,
                                                       headers=task_headers)
        check(active_task_status == 403 and len(origin.seen) == before,
              f"native active task overlay did not deny before origin contact: "
              f"{active_task_status} {active_task_body[:180]!r}, "
              f"origin_delta={len(origin.seen) - before}")
        task_status, cleared = admin(root, "DELETE", f"/admin/policy/task/{TASK_ID}")
        check(task_status == 200 and cleared.get("status") == "cleared",
              f"native task clear failed: {task_status} {cleared}")
        task_status, _ = admin(root, "GET", f"/admin/policy/task/{TASK_ID}")
        check(task_status == 404, "native task clear retained its registration")
        cleared_task_status, cleared_task_body = request(alice, "GET", task_target,
                                                         headers=task_headers)
        check(cleared_task_status == 200 and cleared_task_body == BODY,
              "native task clear did not restore scoped host approval")
        check(sha(root / "policy.toml") == policy_before_task,
              "native task registration, activation, or clear changed durable policy")
        fixture_python(env, """
import json,sys
from pathlib import Path
from safeyolo.policy.toml_roundtrip import locked_policy_mutate
def update(doc): del doc['controls']['test_context']
locked_policy_mutate(Path(sys.argv[1]),update)
print(json.dumps({'test_context':'removed_after_flow'}))
""", str(root / "policy.toml"))
        time.sleep(0.8)
        print(json.dumps({"rust_read": stages[-1], "catalog_status": status,
                          "approval": approved, "allowed_status": allowed_status,
                          "allowed_body": summary_value(allowed_bytes),
                          "bob_status": bob_status, "wrong_port_status": wrong_port_status,
                          "origin_count": len(origin.seen),
                          "task_registered_status": registered_status,
                          "task_active_status": active_task_status,
                          "task_cleared_status": cleared_task_status}), flush=True)
        status, authorization = admin(root, "POST", "/admin/agents/alice/services",
                                      {"service": "contract", "capability": "writer",
                                       "credential": "contract-secret"})
        check(status == 200, f"native service authorization failed: {status} {authorization}")
        def current_gateway_token():
            value, catalog = json_request(alice, "GET", "/gateway/services", agent_token)
            if value != 200:
                return None
            return catalog.get("authorized", {}).get("contract", {}).get("token")
        gateway_token = eventually(current_gateway_token, "native service authorization not active")
        before = len(origin.seen)
        refusal_headers = {}
        status, refusal = request(alice, "POST",
                            f"http://{args.origin_host}:{origin.server_port}/v1/write?ticket=T-1",
                            token=gateway_token, body=b'{"project":"alpha"}',
                            response_headers=refusal_headers)
        # Native policy lets an implicit route miss reach contract binding.
        check(status == 403 and refusal_headers.get("x-blocked-by") == "service-gateway"
              and json.loads(refusal)["error"] == "CONTRACT_NOT_BOUND"
              and len(origin.seen) == before,
              f"unbound contract did not refuse before origin contact: {status} {refusal}")
        status, binding = admin(root, "POST", "/admin/gateway/contract-binding", {
            "agent": "alice", "service": "contract", "capability": "writer",
            "template": "contract.write.v1", "bindings": {"project": "alpha", "ticket": "T-1"},
            "grantable_operations": ["write"]})
        check(status == 200 and binding.get("binding_id"),
              f"native contract binding failed: {status} {binding}")
        binding_id = binding["binding_id"]
        def ungranted_request():
            token = current_gateway_token()
            if token is None:
                return None
            response_headers = {}
            value, body = request(
                alice, "POST", f"http://{args.origin_host}:{origin.server_port}/v1/write?ticket=T-1",
                token=token, body=b'{"project":"alpha"}', response_headers=response_headers)
            check(len(origin.seen) == before, "ungranted route reached the origin")
            return (value == 428 and response_headers.get("x-blocked-by") == "service-gateway"
                    and json.loads(body)["error"] == "GATEWAY_RISKY_ROUTE")
        eventually(ungranted_request, "bound route did not reach the gateway grant prompt")
        status, grant = admin(root, "POST", "/admin/gateway/grant", {
            "agent": "alice", "service": "contract", "method": "POST",
            "path": "/v1/write", "lifetime": "remembered"})
        check(status == 200 and grant.get("grant_id"),
              f"native grant failed: {status} {grant}")
        grant_id = grant["grant_id"]
        gateway_token = eventually(current_gateway_token, "native token disappeared")
        last_gateway_response = []
        first_gateway_responses = []
        def granted_request():
            token = current_gateway_token()
            if token is None:
                return None
            value, body = request(alice, "POST",
                                  f"http://{args.origin_host}:{origin.server_port}/v1/write?ticket=T-1",
                                  token=token, body=b'{"project":"alpha"}')
            last_gateway_response[:] = [value, body[:300].decode(errors="replace")]
            if len(first_gateway_responses) < 8:
                first_gateway_responses.append(last_gateway_response.copy())
            return (value, body) if value == 200 else None
        gateway_status, gateway_body = eventually(granted_request,
                                                  lambda: "native binding/grant did not pass live "
                                                  f"request; first={first_gateway_responses}; "
                                                  f"last={last_gateway_response}")
        check(gateway_body == BODY and origin.seen[-1]["body"] == b'{"project":"alpha"}',
              "granted service changed exact request/response bytes")
        check(origin.seen[-1]["authorization"] == "Bearer synthetic-r638-access-v1",
              "native OAuth refresh did not inject refreshed credential: "
              f"{origin.seen[-1]['authorization'][-24:]!r}; provider calls={len(oauth.seen)}")
        check(len(oauth.seen) == 1, "native OAuth did not call provider exactly once")
        native_vault_hash = sha(root / "data/credentials.enc")
        check(native_vault_hash != initial_state["vault_sha256"],
              "native OAuth refresh did not durably change vault")
        private_file(root / "data/credentials.enc")
        print(json.dumps({"native_write": {"authorization": authorization,
                          "binding_id": binding_id, "grant_id": grant_id,
                          "request_status": gateway_status,
                          "response": summary_value(gateway_body),
                          "oauth_provider_calls": len(oauth.seen),
                          "vault_changed": True,
                          "policy_changed": sha(root / "policy.toml") != initial_state["policy_sha256"]}}),
              flush=True)
        flow_db = root / "logs/flows.sqlite3"
        with sqlite3.connect(flow_db) as connection:
            row = connection.execute("SELECT id, request_id FROM flows WHERE path='/flow' AND agent_id='alice' "
                                     "AND status_code=200 ORDER BY id DESC LIMIT 1").fetchone()
        check(row is not None, "native did not retain the exact flow in installed SQLite path")
        flow_id, flow_request_id = row
        status, recorded_flow = json_request(alice, "GET", f"/api/flows/{flow_id}", agent_token)
        check(status == 200 and recorded_flow is not None, "native flow consumer failed")
        status, native_tag = json_request(alice, "POST", f"/api/flows/{flow_id}/tag",
                                          agent_token, {"tag": "native", "value": "owned"})
        check(status == 200, f"native flow tag writer failed: {status} {native_tag}")
        audit = root / "logs/audit.jsonl"
        check(any((event := json.loads(line)).get("event") == "traffic.response" and
                  event.get("request_id") == flow_request_id and event.get("agent") == "alice" and
                  event.get("details", {}).get("status") == 200
                  for line in audit.read_text().splitlines() if line.strip()),
              "native durable audit response is not correlated with owned flow")
        for _ in range(2):
            origin.next_status = 500
            failure_status, _ = request(
                alice, "GET", f"http://{args.origin_host}:{origin.server_port}/circuit-failure")
            check(failure_status == 500, f"native failure did not reach origin: {failure_status}")
        circuit_status, native_circuit = json_request(alice, "GET", "/circuits", agent_token)
        check(circuit_status == 200 and
              native_circuit.get("domains", {}).get(args.origin_host, {}).get("state") == "open",
              f"native circuit did not open: {circuit_status} {native_circuit}")
        before = len(origin.seen)
        blocked_status, _ = request(
            alice, "GET", f"http://{args.origin_host}:{origin.server_port}/circuit-blocked")
        check(blocked_status == 503 and len(origin.seen) == before,
              "native open circuit reached origin")
        # Leave an active registration in the native process at replacement.
        policy_before_task = sha(root / "policy.toml")
        task_status, registered = admin(root, "PUT", f"/admin/policy/task/{TASK_ID}",
                                        {"policy": task_policy})
        check(task_status == 200 and registered.get("permission_count") == 1,
              f"native task re-registration failed: {task_status} {registered}")
        task_status, activated = admin(root, "POST", f"/admin/policy/task/{TASK_ID}/activate")
        check(task_status == 200 and activated.get("permission_count") == 1,
              f"native task reactivation failed: {task_status} {activated}")
        check(sha(root / "policy.toml") == policy_before_task,
              "native task reactivation changed durable policy")
        stop(active, root, env)
        check((root / "data/circuit_breaker_state.json").is_file(),
              "native open circuit was not persisted on close")
        active = None
        ensure_nats(args.cli, env, args.nats_client_port, args.nats_monitor_port)
        active = args.cli
        receipt.checkpoint('restart')
        stages.append(start(active, root, env, args.rust_revision))
        check(ca_files(root) == ca_snapshot and sha(hmac) == initial_state["hmac_sha256"]
              and key_fingerprint(hmac) == initial_state["hmac_fingerprint"],
              "Python rollback changed CA/HMAC identity")
        private_file(root / "data/credentials.enc")
        private_file(hmac)
        task_status, retained_task = admin(root, "GET", f"/admin/policy/task/{TASK_ID}")
        check(task_status == 200 and retained_task.get("policy") == task_policy,
              "replacement did not restore the registered task policy")
        before = len(origin.seen)
        replacement_task_status, _ = request(alice, "GET", task_target)
        check(replacement_task_status == 403 and len(origin.seen) == before,
              "replacement did not enforce the restored active task policy")
        task_status, cleared = admin(root, "DELETE", f"/admin/policy/task/{TASK_ID}")
        check(task_status == 200 and cleared.get("status") == "cleared",
              "replacement did not clear the restored task policy")
        replacement_circuit_status, replacement_circuit = json_request(alice, "GET", "/circuits", agent_token)
        check(replacement_circuit_status == 200 and
              replacement_circuit.get("domains", {}).get(args.origin_host, {}).get("state") == "open",
              f"replacement native process did not load native open circuit: {replacement_circuit_status} {replacement_circuit}")
        before = len(origin.seen)
        replacement_headers = {}
        replacement_blocked_status, _ = request(
            alice, "GET", f"http://{args.origin_host}:{origin.server_port}/old-circuit-blocked",
            response_headers=replacement_headers)
        check(replacement_blocked_status == 503 and len(origin.seen) == before,
              f"replacement open circuit check got HTTP {replacement_blocked_status}, "
              f"blocked_by={replacement_headers.get('x-blocked-by')}, origin_delta={len(origin.seen) - before}")
        reset_status, reset = admin(root, "POST", "/admin/circuit-breaker/reset",
                                    {"host": args.origin_host})
        check(reset_status == 200, f"replacement native process circuit reset failed: {reset_status} {reset}")
        replacement_recovered_status, old_recovered = request(
            alice, "GET", f"http://{args.origin_host}:{origin.server_port}/old-after-reset")
        check(replacement_recovered_status == 200 and old_recovered == BODY,
              "replacement native process circuit reset did not restore origin use")
        task_status, _ = admin(root, "GET", f"/admin/policy/task/{TASK_ID}")
        check(task_status == 404, "replacement retained the cleared task registration")
        old_task_status, old_task_body = request(alice, "GET", task_target)
        check(old_task_status == 200 and old_task_body == BODY,
              "replacement did not restore access after clearing the task and resetting the circuit")
        policy_before_old_task = sha(root / "policy.toml")
        task_status, old_registered = admin(root, "PUT", f"/admin/policy/task/{TASK_ID}",
                                            {"policy": task_policy})
        check(task_status == 200 and old_registered.get("permission_count") == 1,
              f"replacement native process task registration failed: {task_status} {old_registered}")
        task_status, old_saved_task = admin(root, "GET", f"/admin/policy/task/{TASK_ID}")
        check(task_status == 200 and old_saved_task.get("policy") == task_policy,
              "replacement native process did not retain its own task registration")
        task_status, _ = admin(root, "POST", f"/admin/policy/task/{TASK_ID}/activate")
        check(task_status == 200,
              "replacement task activation returned an unexpected result")
        before = len(origin.seen)
        old_task_status, old_task_body = request(alice, "GET", task_target)
        check(old_task_status == 403 and len(origin.seen) == before,
              "replacement active task did not deny before origin delivery")
        task_status, cleared = admin(root, "DELETE", f"/admin/policy/task/{TASK_ID}")
        check(task_status == 200 and cleared.get("status") == "cleared",
              "replacement task clear failed")
        restored_status, restored_body = request(alice, "GET", task_target)
        check(restored_status == 200 and restored_body == BODY,
              "replacement task clear did not restore scoped host approval")
        check(sha(root / "policy.toml") == policy_before_old_task,
              "replacement native process task registration changed durable policy")
        replacement_tls = trusted_tls_request(alice, tls_origin.server_port, root, args.origin_host)
        replacement_catalog_status, replacement_catalog = json_request(alice, "GET", "/gateway/services", agent_token)
        check(replacement_catalog_status == 200 and replacement_catalog.get("authorized", {}).get("contract"),
              f"replacement native process did not read native service authorization: {replacement_catalog_status}")
        check(any(item.get("name") == "gmail" and
                  item.get("description") == "r638 disposable user override"
                  for item in replacement_catalog["available"]),
              "replacement native process did not read user catalog override")
        old_gateway_token = replacement_catalog["authorized"]["contract"]["token"]
        replacement_gateway_status, old_gateway_bytes = request(
            alice, "POST", f"http://{args.origin_host}:{origin.server_port}/v1/write?ticket=T-1",
            token=old_gateway_token, body=b'{"project":"alpha"}')
        check(replacement_gateway_status == 200 and old_gateway_bytes == BODY,
              f"replacement native process did not use native grant/binding: {replacement_gateway_status}")
        check(origin.seen[-1]["authorization"] == "Bearer synthetic-r638-access-v1",
              "replacement native process did not inject native-refreshed vault credential")
        status, page = json_request(bob, "GET", "/api/coord/rooms/r638-rollback/messages?since=0&limit=5", agent_token)
        check(status == 200 and [m.get("body") for m in page.get("messages", [])] == [
            "initial-native-r638", "native-written-r638"],
              f"replacement native Coord lost retained messages: {status} {page}")
        status, attention = json_request(bob, "GET", "/api/coord/attention/wait?since=0&limit=5&timeout=0.1", agent_token)
        check(status == 200 and attention.get("edges"),
              f"replacement native Coord lost retained attention: {status} {attention}")
        lease = check_provider_lease("native_replacement", bob, agent_token, provider_snapshot,
                                     provider_expected, provider_checks, args.output)
        status, sent = json_request(bob, "POST", "/api/coord/rooms/r638-rollback/send", agent_token,
                                   {"body": "replacement-native-r638", "declared_content_type": "text/plain",
                                    "notify": ["alice"]})
        check(status == 200 and sent.get("envelope", {}).get("msg_id"),
              f"replacement native Coord send failed: {status} {sent}")
        replacement_coord_read = {"messages_read": len(page["messages"]), "attention_edges": len(attention["edges"]),
                                  "new_message_id": sent["envelope"]["msg_id"], "provider_owned_lease": lease["state"]}
        native_flow(root, alice, agent_token, flow_id, "native")
        status, _ = json_request(alice, "POST", f"/api/flows/{flow_id}/tag", agent_token,
                                 {"tag": "replacement", "value": "rollback"})
        check(status == 200, "replacement could not write its durable flow tag")
        store_credential(root / "data", "contract-secret", "synthetic-r638-access-v1",
                         kind="oauth2", refresh_token="synthetic-r638-refresh-v1",
                         token_url=f"http://127.0.0.1:{oauth.server_port}/oauth/token",
                         client_id="r638", client_secret="synthetic-client",
                         expires_at="2020-01-01T00:00:00+00:00", binary=args.native_cli)
        eventually(granted_request, "replacement native OAuth did not deliver")
        check(origin.seen[-1]["authorization"] == "Bearer synthetic-r638-access-v2",
              "replacement native OAuth did not inject the second refreshed value")
        revocation_token = eventually(current_gateway_token,
                                      "replacement service token unavailable before revocation")
        before = len(origin.seen)
        status, body = request(
            alice, "POST", f"http://{args.origin_host}:{origin.server_port}/v1/write?ticket=T-1",
            token=revocation_token, body=b'{"project":"alpha"}')
        check(status == 200 and body == BODY and len(origin.seen) == before + 1
              and origin.seen[-1]["body"] == b'{"project":"alpha"}',
              f"replacement service token did not deliver before revocation: {status} {body}")
        replacement_read = fixture_python(env, """
import json,sys
from pathlib import Path
from safeyolo.policy.toml_roundtrip import load_agents,load_roundtrip,locked_policy_mutate,upsert_agent
root=Path(sys.argv[1]); binding_id=sys.argv[2]; grant_id=sys.argv[3]
policy=root/'policy.toml'; alice=load_agents(load_roundtrip(policy))['alice']
assert any(g['grant_id']==grant_id for g in alice['grants'])
assert any(b['binding_id']==binding_id for b in alice['contract_bindings'])
def revoke(doc):
    alice=load_agents(doc)['alice']; assert alice['services']['contract']['capability']=='writer'
    del alice['services']['contract']
    if not alice['services']: alice.pop('services')
    alice['grants']=[g for g in alice['grants'] if g['grant_id']!=grant_id]
    alice['contract_bindings']=[b for b in alice['contract_bindings'] if b['binding_id']!=binding_id]
    if not alice['grants']: alice.pop('grants')
    if not alice['contract_bindings']: alice.pop('contract_bindings')
    upsert_agent(doc,'alice',alice)
locked_policy_mutate(policy,revoke,save_if_unchanged=False)
alice=load_agents(load_roundtrip(policy))['alice']
assert not alice.get('services') and not alice.get('grants') and not alice.get('contract_bindings')
print(json.dumps({'native_grant_read':True,
          'native_binding_read':True,'service_revoked':True}))
""", str(root), binding_id, grant_id)
        check(len(oauth.seen) == 2, "replacement native process OAuth writer did not call provider")
        check(sha(root / "data/credentials.enc") != native_vault_hash,
              "replacement native process OAuth did not durably update native vault")
        private_file(root / "data/credentials.enc")
        check(sha(provider_snapshot) == provider_hash,
              "replacement changed the provider-owned snapshot")
        catalog_override.unlink()
        eventually(lambda: current_gateway_token() is None,
                   "replacement native process retained revoked service authorization")
        before = len(origin.seen)
        refusal_headers = {}
        status, refusal = request(
            alice, "POST", f"http://{args.origin_host}:{origin.server_port}/v1/write?ticket=T-1",
            token=revocation_token, body=b'{"project":"alpha"}', response_headers=refusal_headers)
        check(status == 403 and refusal_headers.get("x-blocked-by") == "service-gateway"
              and json.loads(refusal)["error"] == "INVALID_TOKEN" and len(origin.seen) == before,
              f"replacement service revocation did not reach the gateway: {status} {refusal}")
        # The fresh native contract applies edited policy through its existing
        # Admin transaction; the retired host DELETE route is not a prerequisite.
        revoked_policy = tomlkit.parse((root / "policy.toml").read_text())
        del revoked_policy["agents"]["alice"]["hosts"][f"{args.origin_host}:{origin.server_port}"]
        candidate = root / "revoked-host.toml"
        candidate.write_text(tomlkit.dumps(revoked_policy))
        removed = json.loads(run([str(args.cli), "--json", "policy", "apply", str(candidate)], env))
        check(removed.get("status") == "active", "native scoped host removal was not activated")
        candidate.unlink()
        host_policy = tomllib.loads((root / "policy.toml").read_text())
        check(f"{args.origin_host}:{origin.server_port}" not in host_policy["agents"]["alice"].get("hosts", {}),
              "replacement native process writer did not revoke scoped host approval")
        print(json.dumps({"native_replacement": stages[-1], "gateway_status": replacement_gateway_status,
                          "retained_task_status": replacement_task_status,
                          "gateway_response": summary_value(old_gateway_bytes),
                          "replacement_consumer": replacement_read, "oauth_provider_calls": len(oauth.seen),
                          "coord": replacement_coord_read,
                          "circuit_reset_status": replacement_recovered_status,
                          "host_approval_revoked": True}),
              flush=True)
        policy_before_return_task = sha(root / "policy.toml")
        task_status, registered = admin(root, "PUT", f"/admin/policy/task/{TASK_ID}",
                                        {"policy": task_policy})
        check(task_status == 200 and registered.get("permission_count") == 1,
              "replacement could not register the task before its final stop")
        task_status, activated = admin(root, "POST", f"/admin/policy/task/{TASK_ID}/activate")
        check(task_status == 200 and activated.get("permission_count") == 1,
              "replacement could not activate the task before its final stop")
        check(sha(root / "policy.toml") == policy_before_return_task,
              "replacement task activation changed durable policy")
        stop(active, root, env)
        active = None
        ensure_nats(args.cli, env, args.nats_client_port, args.nats_monitor_port)
        active = args.cli
        receipt.checkpoint('replacement')
        stages.append(start(active, root, env, args.rust_revision))
        check(stages[-1]["pid"] != stages[1]["pid"], "return reused the first Rust process")
        task_status, retained_task = admin(root, "GET", f"/admin/policy/task/{TASK_ID}")
        check(task_status == 200 and retained_task.get("policy") == task_policy,
              "return process did not restore the registered task policy")
        task_status, cleared = admin(root, "DELETE", f"/admin/policy/task/{TASK_ID}")
        check(task_status == 200 and cleared.get("status") == "cleared",
              "return process did not clear the restored task policy")
        check(ca_files(root) == ca_snapshot and sha(hmac) == initial_state["hmac_sha256"]
              and key_fingerprint(hmac) == initial_state["hmac_fingerprint"],
              "return Rust changed CA/HMAC identity")
        for path in (ca, hmac, root / "data/credentials.key", root / "data/credentials.enc"):
            private_file(path)
        returned_tls = trusted_tls_request(alice, tls_origin.server_port, root, args.origin_host)
        status, returned_circuit = json_request(alice, "GET", "/circuits", agent_token)
        check(status == 200 and returned_circuit.get("domains", {}).get(args.origin_host, {})
              .get("state", "closed") != "open", "return Rust resurrected open circuit")
        before = len(origin.seen)
        host_revoked_status, _ = request(
            alice, "GET", f"http://{args.origin_host}:{origin.server_port}/after-host-revocation")
        check(host_revoked_status == 403 and len(origin.seen) == before,
              "return Rust resurrected replacement-revoked scoped host approval")
        status, returned_catalog = json_request(alice, "GET", "/gateway/services", agent_token)
        check(status == 200 and not returned_catalog.get("authorized", {}).get("contract"),
              "return Rust resurrected replacement-revoked service authorization")
        check(any(item.get("name") == "gmail" and
                  item.get("description") != "r638 disposable user override"
                  for item in returned_catalog["available"]),
              "return Rust retained removed user catalog override")
        before = len(origin.seen)
        refusal_headers = {}
        revoked_status, refusal = request(
            alice, "POST", f"http://{args.origin_host}:{origin.server_port}/v1/write?ticket=T-1",
            token=gateway_token, body=b'{"project":"alpha"}', response_headers=refusal_headers)
        check(revoked_status == 403 and refusal_headers.get("x-blocked-by") == "network-guard"
              and len(origin.seen) == before,
              "return Rust crossed replacement-revoked grant/binding")
        status, returned_flow = json_request(alice, "GET", f"/api/flows/{flow_id}", agent_token)
        check(status == 200 and any(t.get("tag") == "replacement" and t.get("value") == "rollback"
                                    for t in returned_flow.get("tags", [])),
              f"return Rust did not read replacement flow tag: {status} {returned_flow}")
        native_flow(root, alice, agent_token, flow_id, "replacement")
        status, returned_coord = json_request(
            alice, "GET", "/api/coord/rooms/r638-rollback/messages?since=0&limit=5", agent_token)
        check(status == 200 and [m.get("body") for m in returned_coord.get("messages", [])] == [
            "initial-native-r638", "native-written-r638", "replacement-native-r638"],
              f"return Rust lost Coord history: {status} {returned_coord}")
        lease = check_provider_lease("native_return", bob, agent_token, provider_snapshot,
                                     provider_expected, provider_checks, args.output)
        approval_status, _ = admin(root, "POST", "/admin/policy/host/allow",
                                   {"host": args.origin_host, "port": origin.server_port,
                                    "agent": "alice", "rate": 600})
        check(approval_status == 200, "return Rust could not reapprove scoped host")
        def returned_circuit_request():
            value, body = request(alice, "GET",
                                  f"http://{args.origin_host}:{origin.server_port}/after-circuit-reset")
            return (value, body) if value == 200 else None
        return_circuit_status, return_circuit_body = eventually(
            returned_circuit_request, "return Rust did not use replacement reset circuit")
        check(return_circuit_body == BODY, "return Rust changed recovered response body")
        return_task_status, return_task_body = request(alice, "GET", task_target)
        check(return_task_status == 200 and return_task_body == BODY,
              "fresh Rust retained a previous process task overlay")
        status, _ = admin(root, "POST", "/admin/agents/alice/services",
                          {"service": "contract", "capability": "writer",
                           "credential": "contract-secret"})
        check(status == 200, "return Rust could not reauthorize service")
        status, rebound = admin(root, "POST", "/admin/gateway/contract-binding", {
            "agent": "alice", "service": "contract", "capability": "writer",
            "template": "contract.write.v1", "bindings": {"project": "alpha", "ticket": "T-1"},
            "grantable_operations": ["write"]})
        check(status == 200 and rebound.get("binding_id") != binding_id,
              "return Rust did not create a distinct binding")
        status, regrant = admin(root, "POST", "/admin/gateway/grant", {
            "agent": "alice", "service": "contract", "method": "POST",
            "path": "/v1/write", "lifetime": "remembered"})
        check(status == 200 and regrant.get("grant_id") != grant_id,
              "return Rust did not create a distinct grant")
        def returned_granted_request():
            token = current_gateway_token()
            if token is None:
                return None
            value, body = request(
                alice, "POST", f"http://{args.origin_host}:{origin.server_port}/v1/write?ticket=T-1",
                token=token, body=b'{"project":"alpha"}')
            return (value, body) if value == 200 else None
        final_status, final_bytes = eventually(
            returned_granted_request, "return Rust did not activate deliberate regrant")
        check(final_bytes == BODY and origin.seen[-1]["authorization"] ==
              "Bearer synthetic-r638-access-v2", "return Rust did not use refreshed vault")
        check(len(oauth.seen) == 2, "return Rust unexpectedly refreshed unexpired OAuth token")
        print(json.dumps({"rust_return": stages[-1], "revoked_status": revoked_status,
                          "host_revoked_status": host_revoked_status,
                          "regranted_status": final_status, "response": summary_value(final_bytes),
                          "replacement_flow_tag_read": True, "coord_messages": len(returned_coord["messages"]),
                          "circuit_reset_status": return_circuit_status,
                          "task_cleared_status": return_task_status,
                          "oauth_provider_calls": len(oauth.seen),
                          "ca_hmac_unchanged": True,
                          "provider_owned_lease": lease["state"],
                          "trusted_tls_statuses": [initial_tls["status"], native_tls["status"],
                                                   replacement_tls["status"], returned_tls["status"]]}),
              flush=True)
        stop(active, root, env)
        active = None
        run([str(args.cli), "coord", "stop"], env)
        nats_started = False
        check(len({stage["runtime"]["receipt"]["start_token"] for stage in stages}) == 4,
              "native replacement reused a prior process identity")
        receipt.checkpoint('return')
    finally:
        primary_error = sys.exception()
        cleanup_errors = []
        if active is not None:
            try:
                stop(active, root, env)
            except Exception as exc:
                print(f"cleanup failed: {type(exc).__name__}: {exc}", flush=True)
                cleanup_errors.append(str(exc))
        if nats_started or (root / "data/coord/nats/process.json").is_file():
            try:
                run([str(args.cli), "coord", "stop"], env)
            except Exception as exc:
                print(f"NATS cleanup failed: {type(exc).__name__}: {exc}", flush=True)
                cleanup_errors.append(str(exc))
        for server, thread in zip((origin, oauth, tls_origin), threads, strict=True):
            try:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                if thread.is_alive():
                    cleanup_errors.append("owned origin is still live")
            except Exception as exc:
                cleanup_errors.append(f"owned origin cleanup: {type(exc).__name__}: {exc}")
        for stage in stages:
            try:
                if _pid_alive(stage["pid"]):
                    token = _process_start_token(stage["pid"])
                    if token is None:
                        cleanup_errors.append(f"cannot verify owned native process {stage['pid']} stopped")
                    elif token == stage["runtime"]["receipt"]["start_token"]:
                        cleanup_errors.append(f"owned native process {stage['pid']} is still live")
            except (OSError, ValueError) as exc:
                cleanup_errors.append(f"owned process observation: {type(exc).__name__}: {exc}")
        markers = [runtime_marker_observation(root, marker)
                   for marker in ("ready.json", "coord/nats/process.json")]
        cleanup_errors.extend(f"owned runtime marker remains: {row['path']}"
                              for row in markers if row["present"])
        cleanup_errors.extend(f"cannot inspect owned runtime marker: {row['path']}"
                              for row in markers if row["present"] is None)
        retain_cleanup_result(args.output or args.state_parent / "installed-continuity.json", {
            "source_revision": args.rust_revision, "state": str(root),
            "provider_checks": provider_checks, "runtimes": stages,
            "cleanup_failures": cleanup_errors, "runtime_markers": markers,
        }, primary_error)
    receipt.checkpoint("cleanup")
    report = {
        "result": "installed_native_continuity_passed", "source_revision": args.rust_revision,
        "fixture_bindings": {"http": list(origin.server_address), "https": list(tls_origin.server_address),
                             "oauth": list(oauth.server_address), "authority": args.origin_host, "parent": parent},
        "state": str(root), "runtimes": stages, "agents_started": 0,
        "provider_checks": provider_checks,
        "flow": {"id": flow_id, "request_body_bytes": len(b"owned-r638-request-needle"),
                 "response_body_bytes": len(BODY), "audit_correlated": True,
                 "replacement_tag_read": True},
        "circuit": {"replacement_blocked_status": replacement_blocked_status,
                    "reset_status": replacement_recovered_status, "fresh_return_status": return_circuit_status},
        "revocation": {"host_status": host_revoked_status, "service_status": revoked_status,
                       "regranted_status": final_status, "catalog_override_removed": True},
        "coord": {"messages": len(returned_coord["messages"]),
                  "retained_attention_edges": replacement_coord_read["attention_edges"],
                  "provider_owned_lease": lease["state"], "provider_snapshot_unchanged": True},
        "task_policy": "process-local registration and activation reset",
        "oauth": {"provider_calls": len(oauth.seen), "stored_credential_reused": True},
        "tls_statuses": [initial_tls["status"], native_tls["status"], replacement_tls["status"], returned_tls["status"]],
        "private_file_mode": "0600", "ca_hmac_unchanged": True, "cleanup": "stopped",
        "limitations": ["Host composition only; no guest or hardware isolation observed."],
    }
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report), flush=True)
    receipt.checkpoint('finished')


if __name__ == "__main__":
    try:
        main()
    except (PreparationError, SmokeError, OSError, subprocess.SubprocessError) as exc:
        print(f"Preparation or cleanup failed: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
