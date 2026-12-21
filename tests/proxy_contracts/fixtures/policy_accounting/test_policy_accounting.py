"""Policy I/O and issued-access decisions on real proxy paths; no timing gate.

Select a proxy and its matching host binaries with the existing contract
environment. See policy_accounting.md for the explicit test-only build delta.
"""

from __future__ import annotations

import copy
import ctypes
import functools
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest
import tomlkit

from tests.blackbox.harness.process_identity import process_start_token
from tests.proxy_contracts import test_service_route_challenge as route_challenges
from tests.proxy_contracts.harness import request
from tests.proxy_contracts.scenarios import origin_server
from tests.proxy_contracts.test_codex_approval_fallback import ROUTING_POLICY, _routing_run
from tests.proxy_contracts.test_native_policy_cli import native_instance

SERVICE = """schema_version: 1
name: baseline
default_host: baseline.invalid
capabilities:
  reader:
    routes:
      - methods: [GET, POST]
        path: /v1/**
risky_routes:
  - methods: [POST]
    path: /v1/operate
    tactics: [impact]
"""
POLICY = ROUTING_POLICY + '''
[controls.network]
enabled=false
[hosts."baseline.invalid"]
service="baseline"
egress="allow"
[agents.alice.services.baseline]
capability="reader"
[[risk]]
tactics=["impact"]
decision="require_approval"
'''
API = "http://_safeyolo.proxy.internal"
pytestmark = pytest.mark.skipif(sys.platform not in {"linux", "darwin"}, reason="Linux and macOS policy observers")


def workload(source: str, *, large: bool) -> tuple[str, dict]:
    """Grow unrelated real rules and issued grants, leaving requested access fixed."""
    policy = tomlkit.parse(source)
    grants = policy["agents"]["alice"]["credential_grants"]
    assert len(grants) == 1, "setup must issue one real current-run credential grant"
    template = json.loads(next(iter(grants.values())))
    for index in range(64 if large else 0):
        grant = copy.deepcopy(template)
        identifier = f"apr-{index + 1:032x}"
        grant["approval_id"] = identifier
        grant["action"]["host"] = f"unrelated-grant-{index}.invalid"
        grants[identifier] = json.dumps(grant, separators=(",", ":"))
    source = tomlkit.dumps(policy)
    rules = 0
    parts = [source]
    size = len(source.encode())
    while large and size < 317_000:
        rule = f'\n[hosts."unrelated-rule-{rules:05d}.invalid"]\negress="deny"\n'
        parts.append(rule)
        size += len(rule.encode())
        rules += 1
    return "".join(parts), {"bytes": size, "unrelated_rules": rules,
                            "unrelated_credential_grants": 64 if large else 0}


def rows(path: Path, pid: int, start=0, end=2**64) -> list[tuple[str, str]]:
    if not path.exists():
        return []
    result = []
    for line in path.read_bytes().split(b"\n")[:-1]:
        timestamp, process, kind, site = line.decode().split("\t")
        if int(process) == pid and start <= int(timestamp) < end:
            result.append((kind, site))
    return result


def file_observations(path: Path, pid: int, start=0, end=2**64) -> dict:
    """Keep current policy I/O separate from stale and unresolved identities."""
    observed = rows(path, pid, start, end)
    if sys.platform != "linux":
        counts = Counter(kind for kind, _ in observed)
        return {"file_observer": {kind: counts[kind] for kind in ("open", "read", "write")},
                "file_read_bytes": sum(int(size) for kind, size in observed if kind == "read")}
    counts = {identity: Counter() for identity in ("current", "stale", "unresolved")}
    read_bytes = Counter()
    opens = Counter()
    for kind, detail in observed:
        event = json.loads(detail)
        identity = event["identity"]
        counts[identity][kind] += 1
        if kind == "read":
            read_bytes[identity] += event["bytes"]
        if kind == "open":
            opens[detail] += 1
    result = {"file_observer": {kind: counts["current"][kind] for kind in ("open", "read", "write")},
              "file_read_bytes": read_bytes["current"],
              "file_open_identities": [{**json.loads(detail), "count": count} for detail, count in opens.items()]}
    for identity in ("stale", "unresolved"):
        result[f"file_{identity}_observer"] = {kind: counts[identity][kind] for kind in ("open", "read", "write")}
        result[f"file_{identity}_read_bytes"] = read_bytes[identity]
    return result


@functools.cache
def darwin_cpu_unit_seconds():
    """Convert libproc's Mach CPU ticks, without claiming update resolution."""
    class Timebase(ctypes.Structure):
        _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]

    library = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    library.mach_timebase_info.argtypes = [ctypes.POINTER(Timebase)]
    library.mach_timebase_info.restype = ctypes.c_int
    timebase = Timebase()
    assert library.mach_timebase_info(ctypes.byref(timebase)) == 0 and timebase.denom
    return timebase.numer / timebase.denom / 1e9


def cpu_observer():
    if sys.platform == "darwin":
        return {"cpu_unit_seconds": darwin_cpu_unit_seconds(), "cpu_resolution_seconds": None,
                "cpu_observer": "libproc Mach ticks; accounting update resolution unknown"}
    return {"cpu_resolution_seconds": 1 / os.sysconf("SC_CLK_TCK")}


def cpu_seconds(pid: int) -> float:
    if sys.platform == "darwin":
        # rusage_info_v0 is a UUID followed by ten uint64_t fields.
        usage = (ctypes.c_uint64 * 12)()
        library = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        library.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        library.proc_pid_rusage.restype = ctypes.c_int
        if library.proc_pid_rusage(pid, 0, ctypes.byref(usage)):
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        return (usage[2] + usage[3]) * darwin_cpu_unit_seconds()
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def event_clock_ns():
    # C and Rust observers use this clock. Python's default differs on Darwin.
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def proxy_image(pid):
    """Bind the observed process to its birth, path, stat and file digest."""
    token = process_start_token(pid)
    assert token, "proxy process birth is unavailable"
    if sys.platform == "darwin":
        library = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        library.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        library.proc_pidpath.restype = ctypes.c_int
        buffer = ctypes.create_string_buffer(4096)
        if library.proc_pidpath(pid, buffer, len(buffer)) <= 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        path = Path(os.fsdecode(buffer.value)).resolve()
    else:
        path = Path(f"/proc/{pid}/exe")
    status = path.stat()
    with path.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    return {"birth": token, "path": str(path.resolve()), "sha256": digest,
            "stat": [status.st_dev, status.st_ino, status.st_size, status.st_mtime_ns]}


def accounting_ports():
    """Select origin, Admin, NATS client and NATS monitor ports explicitly."""
    value = os.environ.get("SAFEYOLO_POLICY_ACCOUNTING_PORTS")
    if not value:
        assert sys.platform != "darwin", "set SAFEYOLO_POLICY_ACCOUNTING_PORTS to four permitted ports"
        return 0, 0, None, None
    ports = tuple(int(part) for part in value.split(","))
    assert len(ports) == len(set(ports)) == 4 and all(0 < port < 65536 for port in ports)
    return ports


def coord_start_arguments():
    arguments = ["start"]
    if binary := os.environ.get("SAFEYOLO_COORD_NATS_BINARY"):
        arguments += ["--binary", binary]
    for option, port in zip(("--client-port", "--monitor-port"), accounting_ports()[2:], strict=True):
        if port is not None:
            arguments += [option, str(port)]
    return arguments


def assert_known_policy_load(native_log, file_log, pid, instrumented):
    if instrumented:
        hooks = rows(native_log, pid)
        assert all(any(kind == wanted for kind, _ in hooks) for wanted in ("read", "parse", "compile")), \
            "known policy load did not trigger read, parse and compile accounting"
    observed = file_observations(file_log, pid)["file_observer"]
    assert all(observed[kind] > 0 for kind in ("open", "read")), \
        "known policy file read was missed"


def policy_state(path: Path) -> tuple:
    status = path.stat()
    return (status.st_ino, status.st_size, status.st_mtime_ns,
            hashlib.sha256(path.read_bytes()).hexdigest())


def measure(instance, native_log, file_log, label, action, *, repetitions=3):
    image = proxy_image(instance.process.pid) if sys.platform == "darwin" else None
    before_policy = policy_state(instance.policy)
    before_cpu = cpu_seconds(instance.process.pid)
    start = event_clock_ns()
    latencies = []
    for _ in range(repetitions):
        one = event_clock_ns()
        action()
        latencies.append((event_clock_ns() - one) / 1e6)
    end = event_clock_ns()
    cpu = cpu_seconds(instance.process.pid) - before_cpu
    native = rows(native_log, instance.process.pid, start, end)
    observed = file_observations(file_log, instance.process.pid, start, end)
    assert policy_state(instance.policy) == before_policy, "measurement changed saved policy"
    if image is not None:
        assert proxy_image(instance.process.pid) == image, "proxy executable identity changed"
    native_counts = Counter(kind for kind, _ in native)
    return {"path": label, "requests": repetitions, "duration_ms": (end - start) / 1e6,
            "proxy_pid": instance.process.pid, "window_ns": [start, end],
            "proxy_cpu_seconds": cpu, "latency_ms": latencies,
            "median_latency_ms": statistics.median(latencies),
            "policy_read_attempts": native_counts["read"] if native_log.exists() else None,
            "policy_parses": native_counts["parse"] if native_log.exists() else None,
            "policy_compilations": native_counts["compile"] if native_log.exists() else None,
            "watcher_hooks": dict(Counter(kind for kind, site in native if site.startswith("watcher:"))),
            "hook_sites": dict(Counter(f"{kind}:{site}" for kind, site in native)),
            **observed,
            "file_opens_minus_read_hooks": (observed["file_observer"]["open"] - native_counts["read"]
                                             if native_log.exists() else None),
            "policy_unchanged": True, **({"proxy_image": image} if image is not None else {})}


def assert_coord_authorization(result, handlers):
    """Require reached blocking handlers and zero scoped authorization work."""
    sites = result["hook_sites"]
    result["coord_handlers"] = {handler: sites.get(f"coord_handler:coord:{handler}", 0)
                                for handler in handlers}
    result["coord_authorization"] = {
        kind: sum(count for site, count in sites.items() if site.startswith(f"{kind}:coord:"))
        for kind in ("read", "parse", "compile")
    }
    for handler, minimum in handlers.items():
        assert result["coord_handlers"][handler] >= minimum, f"{handler} accounting did not run: {result}"
    assert result["coord_authorization"] == {"read": 0, "parse": 0, "compile": 0}, f"authorization policy I/O: {result}"
    assert not any(result.get("file_unresolved_observer", {}).values()), f"unresolved policy identity: {result}"
    assert result["file_observer"]["open"] == result["policy_read_attempts"], f"unaccounted policy open: {result}"


def assert_coord_reconciliation(result, cycles, handlers):
    """Require completed background cycles as well as their worker checks."""
    sites = result["hook_sites"]
    result["coord_authorization"] = {
        kind: sum(count for site, count in sites.items() if site.startswith(f"{kind}:coord:"))
        for kind in ("read", "parse", "compile")
    }
    for handler, minimum in handlers.items():
        assert sites.get(f"coord_handler:coord:{handler}", 0) >= minimum, f"{handler} accounting did not run: {result}"
    assert result["coord_authorization"] == {"read": 0, "parse": 0, "compile": 0}, f"authorization policy I/O: {result}"
    # Total opens and reads remain independent observations. A background
    # window can contain unattributed opens; scoped zero does not explain them.
    for site, minimum in cycles.items():
        assert sites.get(f"coord_cycle_failed:coord:{site}", 0) == 0, f"{site} reconciliation failed: {result}"
        completed = result["hook_sites"].get(f"coord_cycle_complete:coord:{site}", 0)
        assert completed >= minimum, f"{site} reconciliation did not complete: {result}"
        if site != "outbox_reconcile":
            assert sites.get(f"coord_cycle_ok:coord:{site}", 0) >= minimum, f"{site} reconciliation did not succeed: {result}"


def selected_inputs(instance):
    """Record the installed commands and the proxy that actually runs."""
    inputs = {}
    for name in ("safeyolo", "safeyolo-coord", "safeyolo-proxy"):
        path = instance.root / "bin" / name
        with path.open("rb") as binary:
            digest = hashlib.file_digest(binary, "sha256").hexdigest()
        inputs[name] = {"sha256": digest, "version": subprocess.check_output([str(path), "--version"], text=True).strip()}
    observed = proxy_image(instance.process.pid)
    assert observed["sha256"] == inputs["safeyolo-proxy"]["sha256"]
    if sys.platform == "darwin":
        assert observed["path"] == str((instance.root / "bin/safeyolo-proxy").resolve())
        inputs["safeyolo-proxy"]["process_image"] = observed
    return inputs


def configure_policy_observers(tmp_path, monkeypatch):
    """Apply the same independent file observer to each owned proxy child."""
    darwin = sys.platform == "darwin"
    observer = tmp_path / ("policy-file-observer.dylib" if darwin else "policy-file-observer.so")
    source = "policy_file_observer_darwin.c" if darwin else "policy_file_observer.c"
    subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC",
                    "-dynamiclib" if darwin else "-shared", str(Path(__file__).with_name(source)),
                    "-o", str(observer)], check=True)
    root = tmp_path / "installed"
    native_log, file_log = tmp_path / "policy-hooks.tsv", tmp_path / "policy-file.tsv"
    monkeypatch.setenv("SAFEYOLO_POLICY_ACCOUNTING_SOURCE", str(root / "policy.toml"))
    monkeypatch.setenv("SAFEYOLO_POLICY_ACCOUNTING_LOG", str(native_log))
    monkeypatch.setenv("SAFEYOLO_POLICY_FILE_LOG", str(file_log))
    monkeypatch.setenv("DYLD_INSERT_LIBRARIES" if darwin else "LD_PRELOAD", str(observer))
    monkeypatch.setenv("SAFEYOLO_NATS_TEST_INSTANCE", f"policy-baseline-{tmp_path.name}")
    return native_log, file_log


@pytest.mark.parametrize("large", [False, True], ids=["small", "317kb"])
def test_real_proxy_policy_accounting(tmp_path, monkeypatch, large):
    native_log, file_log = configure_policy_observers(tmp_path, monkeypatch)
    result = {"platform": platform.platform(), "machine": platform.machine(),
              "test_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
              "instrumented": os.environ.get("SAFEYOLO_POLICY_ACCOUNTING_EXPECT") == "1",
              **cpu_observer(), "measurements": []}
    report = tmp_path / "policy-accounting.json"
    report.write_text(json.dumps(result, indent=2) + "\n")
    try:
        with origin_server(port=accounting_ports()[0], capture_heads=True) as origin, native_instance(
            tmp_path, source=POLICY, source_fixture=True, link_binaries=True, guest_assets=False, admin_port=accounting_ports()[1],
            agent_api=True, services=True, service_sources={"baseline.yaml": SERVICE},
            parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
        ) as instance, _routing_run(instance):
            result["proxy_version"] = subprocess.check_output(
                [str(instance.root / "bin/safeyolo-proxy"), "--version"], text=True).strip()
            result["source"] = next(field.removeprefix("commit=") for field in result["proxy_version"].split()
                                    if field.startswith("commit="))
            result["proxy_pid"] = instance.process.pid
            result["proxy_sha256"] = proxy_image(instance.process.pid)["sha256"]
            # Use the product approval owner to create the seed grant. Copies
            # below change only unrelated destinations and receipt identifiers.
            def send(url, *, headers=None, method="GET", body=None, expected=200, agent="alice"):
                before = origin.accepts
                status, _, raw = request(instance.paths[agent], url, headers=headers,
                                          method=method, body=body, timeout=90)
                assert status == expected, (url, status, raw[:400])
                assert origin.accepts == before + (1 if expected == 200 else 0), "unexpected upstream delivery"
                return raw

            credential = {"Authorization": "Bearer routing-login-secret"}
            send("http://credential.invalid/value", headers=credential, expected=428)
            pending = instance.admin("GET", "/admin/approvals")["approvals"]
            assert len(pending) == 1 and pending[0]["action"]["kind"] == "credential_allow"
            instance.admin("POST", f'/admin/approvals/{pending[0]["approval_id"]}',
                           {"decision": "approve", "option": "run"})
            source, parameters = workload(instance.policy.read_text(), large=large)
            # This is fixture preparation. It is outside all measured intervals.
            instance.apply(source)
            result["workload"] = parameters
            result["policy_sha256"] = hashlib.sha256(source.encode()).hexdigest()
            # The pinned NATS supplier needs host curl/tar on first use. These
            # are setup tools; measured requests still use the proxy UDS.
            instance.environment["PATH"] += os.pathsep + os.defpath
            for arguments in (coord_start_arguments(), ("room", "create", "policy-baseline"),
                              ("grant", "policy-baseline", "alice"), ("grant", "policy-baseline", "bob")):
                command = instance.cli("coord", *arguments, timeout=60)
                assert command.returncode == 0, command.stderr
            try:
                instance.agent_api("bob", "/api/coord/rooms/policy-baseline/join", method="POST")
                token = instance.agent_api("alice", "/gateway/services")["authorized"]["baseline"]["token"]
                gateway = {"Authorization": f"Bearer {token}"}
                def measured(label, action, **kw):
                    result["measurements"].append(measure(instance, native_log, file_log, label, action, **kw))
                measured("idle", lambda: time.sleep(4.01), repetitions=1)
                measured("ordinary_http", lambda: send("http://ordinary.invalid/value"))
                measured("credential_hit", lambda: send("http://credential.invalid/value", headers=credential))
                measured("credential_unrelated_grants", lambda: send(
                    "http://ungranted.invalid/value", headers=credential, expected=428))
                measured("gateway_allowed", lambda: send("http://baseline.invalid/v1/status", headers=gateway))
                measured("gateway_risky", lambda: send("http://baseline.invalid/v1/operate",
                                                        headers=gateway, method="POST", expected=428))
                measured("gateway_missing", lambda: send("http://baseline.invalid/outside", headers=gateway,
                                                          expected=403))
                def coord_send():
                    instance.agent_api("alice", "/api/coord/rooms/policy-baseline/send", method="POST",
                                       body={"body": "sanitized-policy-baseline", "notify": ["bob"]})
                measured("coord_send", coord_send)
                measured("attention_delivery", lambda: instance.agent_api(
                    "bob", "/api/coord/attention/wait?since=0&limit=100&timeout=0.1"))
                page = instance.agent_api("bob", "/api/coord/attention/wait?since=0&limit=100&timeout=0.1")
                result["attention_page_keys"] = list(page)
                cursor = page["next_cursor"]
                measured("attention_empty_wait", lambda: instance.agent_api(
                    "bob", f"/api/coord/attention/wait?since={cursor}&limit=100&timeout=0.2"))
                startup = rows(native_log, instance.process.pid)
                if result["instrumented"]:
                    assert all(any(kind == wanted for kind, _ in startup)
                               for wanted in ("read", "parse", "compile")), "known load did not trigger accounting"
                assert all(file_observations(file_log, instance.process.pid)["file_observer"][kind] > 0
                           for kind in ("open", "read")), "known file read was missed"
                result["known_load_detected"] = True
                result["origin_deliveries"] = origin.accepts
            finally:
                stopped = instance.cli("coord", "stop", timeout=30)
                assert stopped.returncode == 0, stopped.stderr
    finally:
        report.write_text(json.dumps(result, indent=2) + "\n")
        print(f"Policy accounting result: {report}")


ISSUED_ACCESS_POLICY = ROUTING_POLICY.replace("budget=12000", "budget=40000") + '''
[hosts."network.invalid"]
egress="prompt"
[hosts."other-network.invalid"]
egress="prompt"
[hosts."connect.invalid"]
egress="prompt"
'''


def test_issued_access_uses_active_policy_and_matches_scope_before_validation(tmp_path, monkeypatch):
    native_log, file_log = configure_policy_observers(tmp_path, monkeypatch)
    report = {"platform": platform.platform(), "machine": platform.machine(),
              "instrumented": os.environ.get("SAFEYOLO_POLICY_ACCOUNTING_EXPECT") == "1",
              "test_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
              "measurements": []}
    output = tmp_path / "issued-access-accounting.json"
    try:
        with origin_server(port=accounting_ports()[0], capture_heads=True) as origin, native_instance(
            tmp_path, source=ISSUED_ACCESS_POLICY, source_fixture=True, link_binaries=True,
            guest_assets=False, agent_api=True, admin_port=accounting_ports()[1],
            parent_proxy=f"http://127.0.0.1:{origin.server_address[1]}",
        ) as instance, _routing_run(instance):
            report["proxy_version"] = subprocess.check_output(
                [str(instance.root / "bin/safeyolo-proxy"), "--version"], text=True).strip()
            monkeypatch.setattr(origin.RequestHandlerClass, "do_POST", origin.RequestHandlerClass.do_GET, raising=False)
            report["proxy_sha256"] = proxy_image(instance.process.pid)["sha256"]

            def send(url, *, headers=None, method="GET", expected=200, agent="alice"):
                before = origin.accepts
                status, _, raw = request(instance.paths[agent], url, headers=headers,
                                          method=method, timeout=30)
                assert status == expected, (url, method, status, raw[:400])
                assert origin.accepts == before + (expected == 200), "unexpected upstream delivery"

            credential = {"Authorization": "Bearer routing-login-secret"}
            for kind, host, url, method, headers in (
                ("credential_allow", "credential.invalid", "http://credential.invalid/value", "GET", credential),
                ("network_allow", "network.invalid", "http://network.invalid/value", "GET", None),
                ("network_allow", "connect.invalid", "connect.invalid:443", "CONNECT", None),
            ):
                send(url, method=method, headers=headers, expected=428)
                pending = instance.admin("GET", "/admin/approvals")["approvals"]
                selected = [item for item in pending if item["status"] == "pending"
                            and item["action"]["kind"] == kind and item["action"]["host"] == host]
                assert len(selected) == 1
                instance.admin("POST", f'/admin/approvals/{selected[0]["approval_id"]}',
                               {"decision": "approve", "option": "run"})
            # Add grant tables before the thousands of unrelated host rules.
            # TOML table updates can otherwise copy that entire large document.
            document = tomlkit.parse(instance.policy.read_text())
            grants = document["agents"]["alice"]["network_grants"]
            template = json.loads(next(iter(grants.values())))
            for index in range(64):
                grant = copy.deepcopy(template)
                identifier = f"apr-{index + 100:032x}"
                grant["approval_id"] = identifier
                grant["action"]["host"] = f"unrelated-network-{index}.invalid"
                grants[identifier] = json.dumps(grant, separators=(",", ":"))
            source, parameters = workload(tomlkit.dumps(document), large=True)
            instance.apply(source)
            parameters["unrelated_network_grants"] = 64
            report["workload"] = parameters

            cases = [
                ("network_hit", "http://network.invalid/value", {}, True),
                # A request grant covers ordinary methods; it does not cover CONNECT.
                ("network_post", "http://network.invalid/value", {"method": "POST"}, True),
                ("network_destination_mismatch", "http://other-network.invalid/value", {"expected": 428}, False),
                ("network_port_mismatch", "http://network.invalid:81/value", {"expected": 428}, False),
                ("network_method_mismatch", "http://connect.invalid:443/value", {"expected": 428}, False),
                ("network_connect_mismatch", "network.invalid:80", {"method": "CONNECT", "expected": 428}, False),
                ("credential_hit", "http://credential.invalid/value", {"headers": credential}, True),
                ("credential_destination_mismatch", "http://other-credential.invalid/value",
                 {"headers": credential, "expected": 428}, False),
                ("credential_hmac_mismatch", "http://credential.invalid/value", {
                    "headers": {"Authorization": "Bearer replacement-login-secret"}, "expected": 428}, False),
            ]
            for label, url, arguments, relevant in cases:
                phase_start = event_clock_ns()
                measured = measure(instance, native_log, file_log, label,
                                   lambda: send(url, **arguments), repetitions=100)
                phase_end = event_clock_ns()
                events = rows(native_log, instance.process.pid, phase_start, phase_end)
                decoding = [int(site.split(":", 1)[1]) for kind, site in events
                            if kind == "grant_deserialize_ns"]
                validations = [site for kind, site in events if kind == "issued_validation"]
                measured["grant_decoding"] = {"calls": len(decoding), "total_ns": sum(decoding)}
                measured["issued_validations"] = len(validations)
                authorization = Counter(kind for kind, site in events if site.startswith("issued:"))
                measured["issued_authorization"] = {kind: authorization[kind]
                                                     for kind in ("read", "parse", "compile")}
                report["measurements"].append(measured)
                if report["instrumented"]:
                    assert not any(measured["issued_authorization"].values()), measured
                    assert measured["file_opens_minus_read_hooks"] == 0, measured
                    assert decoding, "issued-grant decoding was not observed"
                    if relevant:
                        assert len(validations) >= 100, measured
                    else:
                        assert not validations, measured
            known = rows(native_log, instance.process.pid)
            if report["instrumented"]:
                assert all(any(kind == expected for kind, _ in known)
                           for expected in ("read", "parse", "compile")), "known policy load was missed"
            assert file_observations(file_log, instance.process.pid)["file_observer"]["read"] > 0, "known file read was missed"
            report["known_load_detected"] = True
            report["origin_deliveries"] = origin.accepts
    finally:
        output.write_text(json.dumps(report, indent=2) + "\n")
        print(f"Issued-access accounting result: {output}")


def watcher_inputs(directory: Path, *, large: bool) -> str:
    """Use a named list and a signed catalogue without executing a host command."""
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    directory.mkdir(parents=True, exist_ok=True)
    (directory / "idle.list").write_text("idle-list.invalid\n")
    package = json.loads((Path(__file__).resolve().parents[4] / "proxy/tests/fixtures/host_execution/package.json").read_text())
    operation = package["operations"]["restart"]
    operation["required_checks"] = []
    operation["execution"]["dependencies"] = {}
    operation["enforcement"]["unresolved"] = []
    key = Ed25519PrivateKey.from_private_bytes(bytes([53]) * 32)
    now = int(time.time())
    catalogue = {"publisher": "idle-fixture", "announcement_revision": 1,
                 "package": package, "observed_at": now - 1, "expires_at": now + 3600,
                 "withdrawn": False, "previous": None}
    digest = hashlib.sha256(json.dumps(catalogue, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    signed = {"catalogue": catalogue, "signature": base64.b64encode(
        key.sign(f"safeyolo.host-catalogue/v1\n{digest}".encode())).decode()}
    observed = directory / "catalogue.json"
    observed.write_text(json.dumps(signed))
    adoption = {"policy": {"publisher": "idle-fixture", "public_key": base64.b64encode(
        key.public_key().public_bytes_raw()).decode(), "agent_code_keys": {},
        "package_name": package["name"], "operations": {"restart": {"ceiling": operation,
        "allow_narrower": True, "allow_implementation_updates": True,
        "allow_agent_code": False, "agent_dependency_bytes": 0}}, "families": [], "on_withdraw": "retain"},
        "active": signed, "observed": signed, "previous": None, "pin": None,
        "observed_file": {"path": str(observed), "max_bytes": 131072}}
    source = tomlkit.dumps({"lists": {"idle": "idle.list"},
                           "hosts": {"$idle": {"egress": "deny"}},
                           "host_catalogues": {package["name"]: json.dumps(adoption)}})
    parts, size, index = [source], len(source.encode()), 0
    while large and size < 317_000:
        rule = f'\n[hosts."idle-unrelated-{index:05d}.invalid"]\negress="deny"\n'
        parts.append(rule)
        size += len(rule.encode())
        index += 1
    return "".join(parts)


@pytest.mark.parametrize("unrelated", [0, 64])
def test_gateway_grant_hits_and_misses_use_active_state(tmp_path, monkeypatch, unrelated):
    native_log, file_log = configure_policy_observers(tmp_path, monkeypatch)
    source = route_challenges.FIXTURE.read_text().replace("    routes:\n      - methods: [GET]", "    routes:\n      - methods: [POST]\n        path: /v1/risky\n      - methods: [GET]", 1)
    source += "  - methods: [POST]\n    path: /v1/risky\n    tactics: [impact]\n"
    extra = "".join(f'''\n[[agents.alice.grants]]
grant_id="grt_unrelated_{index}"
service="unrelated-{index}"
method="POST"
path="/unrelated/{index}"
scope="remembered"
created="2026-01-01T00:00:00Z"
expires="2099-01-01T00:00:00Z"
''' for index in range(unrelated))
    extra += watcher_inputs(tmp_path / "installed", large=unrelated != 0)
    result = {"unrelated_grants": unrelated, "instrumented": os.environ.get("SAFEYOLO_POLICY_ACCOUNTING_EXPECT") == "1", "measurements": []}
    report = tmp_path / "gateway-grants-accounting.json"
    try:
        with route_challenges.route_fixture(tmp_path / "installed", ttl=3600, extra=extra, service_source=source,
                                            origin_port=accounting_ports()[0], admin_port=accounting_ports()[1],
                                            macos_accounting=True) as fixture:
            instance = SimpleNamespace(policy=fixture.directory / "policy.toml", process=fixture.proxy.process)
            result["proxy_version"] = subprocess.check_output([os.environ["SAFEYOLO_RUST_PROXY"], "--version"], text=True).strip()
            result["proxy_sha256"] = proxy_image(instance.process.pid)["sha256"]

            idle = measure(instance, native_log, file_log, "idle_with_list_and_catalogue",
                           lambda: time.sleep(4.01), repetitions=1)
            result["policy_bytes"] = instance.policy.stat().st_size
            result["measurements"].append(idle)
            if result["instrumented"]:
                assert idle["watcher_hooks"].get("watcher_check", 0) > 0, "idle watcher was not observed"
                assert idle["policy_compilations"] == 0, idle
                assert all(count == 0 for site, count in idle["hook_sites"].items()
                           if site.startswith("read:") and site.endswith(("/policy/watch.rs", "/host_execution.rs"))), idle
                assert all(idle["watcher_hooks"].get(kind, 0) == 0 for kind in ("parse", "compile")), idle
                assert idle["file_opens_minus_read_hooks"] == 0, idle

            def send(path, expected):
                before = len(fixture.sink.deliveries)
                status, _, raw = route_challenges._traffic(fixture, path)
                assert status == expected, (status, raw[:400])
                assert len(fixture.sink.deliveries) == before + (1 if expected == 200 else 0)

            def measured(label, path, status):
                start = event_clock_ns()
                entry = measure(instance, native_log, file_log, label, lambda: send(path, status), repetitions=100)
                end = event_clock_ns()
                gateway = Counter(kind for kind, site in rows(native_log, instance.process.pid, start, end) if site.startswith("gateway:"))
                entry["gateway_authorization"] = dict(gateway)
                if result["instrumented"]:
                    assert gateway["gateway_check"] > 0, "gateway authorization was not observed"
                    assert all(gateway[kind] == 0 for kind in ("read", "parse", "compile")), entry
                result["measurements"].append(entry)

            measured("risky_miss", "/v1/risky", 428)
            measured("missing_route_miss", route_challenges.EXECUTE, 403)
            challenge = route_challenges._challenge(fixture)
            route_challenges._escalate(fixture, challenge)
            route_challenges._decide(fixture, challenge)
            grant = route_challenges._admin(fixture, "POST", "/admin/gateway/grant", {
                "agent": "alice", "service": route_challenges.SERVICE, "method": "POST", "path": "/v1/risky", "lifetime": "remembered",
            })
            measured("risky_hit", "/v1/risky", 200)
            measured("missing_route_hit", route_challenges.EXECUTE, 200)
            route_challenges._admin(fixture, "DELETE", "/admin/gateway/grants/" + grant["grant_id"])
            route_challenges._admin(fixture, "POST", "/admin/gateway/grant", {
                "agent": "alice", "service": route_challenges.SERVICE, "method": "POST", "path": "/v1/risky", "lifetime": "once",
            })
            before = policy_state(instance.policy)
            start = event_clock_ns()
            send("/v1/risky", 200)
            end = event_clock_ns()
            result["durable_once_consumption"] = {"hooks": dict(Counter(kind for kind, _ in rows(native_log, instance.process.pid, start, end))),
                "proxy_pid": instance.process.pid, "window_ns": [start, end],
                **file_observations(file_log, instance.process.pid, start, end)}
            result["durable_once_consumption"]["policy_changed"] = policy_state(instance.policy) != before
            assert result["durable_once_consumption"]["policy_changed"], "once consumption was not persisted"
            if result["instrumented"]:
                assert result["durable_once_consumption"]["hooks"].get("policy_save", 0) > 0
            measured("consumed_once_miss", "/v1/risky", 428)
            known = rows(native_log, instance.process.pid)
            if result["instrumented"]:
                assert all(any(kind == wanted for kind, _ in known) for wanted in ("read", "parse", "compile"))
            assert all(file_observations(file_log, instance.process.pid)["file_observer"][kind] > 0 for kind in ("open", "read"))
            result["known_load_detected"] = True
            result["origin_deliveries"] = len(fixture.sink.deliveries)
    finally:
        report.write_text(json.dumps(result, indent=2) + "\n")
        print(f"Gateway grant accounting: {report}")
