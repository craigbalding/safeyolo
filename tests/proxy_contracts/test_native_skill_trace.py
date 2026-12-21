"""Exercise shipped trace selectors against the native TOML/UDS boundary.

Reuse a prepared proxy executable; do not build it or allocate a guest here.
All policy, authentication and origin state is disposable and synthetic.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from threading import Event

import pytest
import yaml

from tests.blackbox import installed_host_smoke
from tests.proxy_contracts.harness import child_process, connection, request, wait_ready
from tests.proxy_contracts.scenarios import origin_server
from tests.proxy_contracts.test_native_policy_cli import native_instance

REPO = Path(__file__).resolve().parents[2]
GRAPHS = REPO / "cli/src/safeyolo/agent_context/skills/safeyolo/references/graph"
TOKEN = "synthetic-native-skill-trace"


def trace_nodes(report, step):
    index = report["steps"].index(step)
    return {match["node"] for match in report["triage"] if match.get("step") == index}


def test_request_graph_starts_from_scoped_diagnoses():
    graph = yaml.safe_load((GRAPHS / "triage-request-failing.yaml").read_text())
    entries = {entry["symptom"] for entry in graph["entries"]}
    for code in (401, 403, 407, 428, 429, 502, 503, 504):
        symptom = f"sym.status_{code}"
        assert symptom in entries
        targets = {"ev.check_explain_request_id", "ask.logs_request_id"}
        if code == 503:
            targets.add("ev.native_tool_evidence")
        assert {edge["to"] for edge in graph["edges"] if edge["from"] == symptom} == targets
    for edge in graph["edges"]:
        if edge["to"] == "cls.circuit_open":
            assert edge["from"] == "ev.check_explain_request_id" and "circuit.open" in edge["when"]
        if edge["to"] == "cls.upstream_only":
            assert edge["from"] == "ev.check_explain_request_id" and "upstream." in edge["when"]


def test_native_trace_node_references_match_shipped_graphs():
    # Inventory only. The live tests below check which evidence selects each branch.
    source = "proxy/src/request_trace/triage.rs"
    emitted = set(re.findall(r'"(cls\.\w+)"', (REPO / source).read_text()))
    declared = set()
    for graph, entry in (("request-failing", "ev.check_trace_request_id"),
                         ("credential-guard", "ev.credguard_check_trace_request_id")):
        data = yaml.safe_load((GRAPHS / f"triage-{graph}.yaml").read_text())
        nodes = {n["id"] for n in data["nodes"] if n["kind"] == "classification" and n["source"] == source}
        assert nodes and nodes == {e["to"] for e in data["edges"]
                                   if e["from"] == entry and e["kind"] == "implies" and e.get("when") == "triage"}
        assert nodes <= {e["from"] for e in data["edges"]}
        declared.update(nodes)
    assert emitted == declared


@pytest.mark.parametrize("mode", ["enabled", "disabled", "scope-exception", "truncated", "earlier-response", "no-match"])
def test_native_trace_selectors_and_disabled_control_routes(tmp_path, mode):
    binary = Path(os.environ.get("SAFEYOLO_RUST_PROXY", str(REPO / "proxy/target/release/safeyolo-proxy")))
    assert binary.is_file(), "Supply the prepared native proxy; unavailable execution is not a pass"
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    for directory in ("builtin-services", "services"):
        (tmp_path / directory).mkdir()
    token = data / "agent_token"
    token.write_text(TOKEN)
    token.chmod(0o600)
    policy = '[hosts]\n"*"={egress="allow"}\n'
    if mode == "earlier-response":
        policy = '[hosts]\n"*"={egress="deny"}\n'
    if mode == "no-match":
        policy += '[[scan_patterns]]\nname="unmatched"\npattern="unmatched-canary"\ntarget="request"\nscope=["url"]\naction="block"\n'
    if mode == "disabled":
        policy += '[controls.network]\nenabled=false\n'
    if mode == "scope-exception":
        policy += '[hosts."trace.invalid"]\nexceptions=["network", "credentials"]\n'
    (tmp_path / "policy.toml").write_text(policy)
    # Keep UDS names short even when the disk-backed pytest parent is long.
    with tempfile.TemporaryDirectory(prefix="sy-guide-", dir=tmp_path.parent) as sockets, origin_server() as origin:
        paths = {name: str(Path(sockets) / f"{name}.sock") for name in ("alice", "bob")}
        configuration = (f'admin_port=0\nflow_store_enabled=false\nagent_api_enabled=true\n'
                         f'parent_proxy="http://127.0.0.1:{origin.server_address[1]}"\n')
        for name, path in paths.items():
            configuration += f'[[listeners]]\nagent_id="{name}"\nsocket_path={json.dumps(path)}\n'
        if mode == "truncated":
            configuration += '[trace]\nsteps_max=1\n'
        config = tmp_path / "config.toml"
        config.write_text(configuration)
        environment = dict(os.environ, PATH=str(binary.parent), SAFEYOLO_DATA_DIR=str(data))
        with child_process([str(binary), "--config", str(config)], tmp_path, environment) as process:
            readiness = data / "ready.json"
            wait_ready(process, [readiness, *map(Path, paths.values())], tmp_path / "process.log",
                       readiness_file=readiness, expected_backend="rust-m2")
            status, headers, _ = request(paths["alice"], "http://trace.invalid/native-guidance",
                                         headers={"X-SafeYolo-Trace": "1"})
            assert status == (403 if mode == "earlier-response" else 200)
            identifier = next(value for name, value in headers.items() if name.lower() == "x-safeyolo-request-id")
            query = f"http://_safeyolo.proxy.internal/trace?request_id={identifier}"
            status, _, raw = request(paths["alice"], query, headers={"Authorization": f"Bearer {TOKEN}"})
            assert status == 200
            report = json.loads(raw)
            assert report["agent_id"] == "alice" and report["request_id"] == identifier
            assert all("control" in step and "addon" not in step for step in report["steps"] + report["not_loaded"])
            network = next(step for step in report["steps"] if step["control"] == "network" and step["hook"] == "request")
            general = yaml.safe_load((GRAPHS / "triage-request-failing.yaml").read_text())
            if mode in ("disabled", "scope-exception"):
                reason = "control_disabled" if mode == "disabled" else "policy_disabled"
                assert network["state"] == "bypassed" and network["reason"] == reason
                branch = f"cls.trace_bypassed_{reason}"
                assert trace_nodes(report, network) == {branch}
                ask = next(edge["to"] for edge in general["edges"] if edge["from"] == branch)
                node = next(node for node in general["nodes"] if node["id"] == ask)
                assert "safeyolo policy show" in node["label"]
                assert "controls.<name>.enabled" in node["label"]
            else:
                assert network["state"] == "evaluated"
                assert network["outcome"] == ("blocked" if mode == "earlier-response" else "allowed")
            credential = yaml.safe_load((GRAPHS / "triage-credential-guard.yaml").read_text())
            node = next(node for node in credential["nodes"] if node["id"] == "ev.credguard_check_trace_request_id")
            # Consume the selector the installed graph tells an agent to use.
            assert node["selector"] == {"control": "credentials", "hook": "request"}
            selected = [step for step in report["steps"] if node["selector"].items() <= step.items()]
            if mode == "truncated":
                assert report["triage"] == [{"node": "cls.trace_truncated"}]
                assert report["truncated"] is True and not selected
                assert report["incomplete"] is True and report["not_loaded"] == []
                assert "incomplete-evidence" in node["detail"]
            else:
                assert report["truncated"] is False and len(selected) == 1
                if mode == "earlier-response":
                    assert selected[0]["state"] == "bypassed" and selected[0]["reason"] == "prior_response"
                    assert selected[0]["details"]["preempted_by"] == "network"
                    assert trace_nodes(report, selected[0]) == {
                        "cls.trace_bypassed_prior_response", "cls.credguard_trace_prior_response"}
                    assert not trace_nodes(report, network)
                    assert any(edge["from"] == "ev.credguard_check_trace_request_id"
                               and edge["to"] == "cls.credguard_trace_prior_response" for edge in credential["edges"])
                    assert report["not_loaded"] == [] and report["incomplete"] is False
                    assert origin.accepts == 0
                elif mode == "scope-exception":
                    assert selected[0]["state"] == "bypassed" and selected[0]["reason"] == "policy_disabled"
                    assert trace_nodes(report, selected[0]) == {
                        "cls.trace_bypassed_policy_disabled", "cls.credguard_trace_policy_disabled"}
                    ask = next(edge["to"] for edge in credential["edges"]
                               if edge["from"] == "cls.credguard_trace_policy_disabled")
                    node = next(node for node in credential["nodes"] if node["id"] == ask)
                    assert "controls.credentials.enabled" in node["label"]
                else:
                    assert trace_nodes(report, selected[0]) == {
                        "cls.trace_evaluated_normal", "cls.credguard_trace_no_detection"}
                    assert selected[0]["state"] == "evaluated" and selected[0]["outcome"] == "no_detection"
            foreign_status, _, foreign = request(paths["bob"], query, headers={"Authorization": f"Bearer {TOKEN}"})
            assert foreign_status == 404 and TOKEN.encode() not in foreign
            status, headers, _ = request(paths["alice"], "http://trace.invalid/untraced")
            assert status == (403 if mode == "earlier-response" else 200)
            if mode == "no-match":
                patterns = next(step for step in report["steps"] if step["control"] == "patterns" and step["hook"] == "request")
                assert patterns["state"] == "evaluated" and patterns["outcome"] == "no_match"
                assert isinstance(patterns["duration_us"], int)
            untraced = next(value for name, value in headers.items() if name.lower() == "x-safeyolo-request-id")
            status, _, missing = request(paths["alice"], f"http://_safeyolo.proxy.internal/trace?request_id={untraced}",
                                         headers={"Authorization": f"Bearer {TOKEN}"})
            assert status == 404 and json.loads(missing)["error"] == json.loads(foreign)["error"]


@pytest.mark.parametrize("mode", ["healthy", "disabled", "truncated", "one-unavailable", "blocked"])
def test_doctor_command_runs_native_pipeline_for_every_agent(tmp_path, mode):
    """Run the shipped command with only native binaries on its PATH."""
    proxy = Path(os.environ.get("SAFEYOLO_RUST_PROXY", REPO / "proxy/target/release/safeyolo-proxy"))
    cli = Path(os.environ.get("SAFEYOLO_NATIVE_CLI", proxy.with_name("safeyolo")))
    binaries = tmp_path / "bin"
    binaries.mkdir()
    for source, name in ((proxy, "safeyolo-proxy"), (cli, "safeyolo")):
        shutil.copy2(source, binaries / name)
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    token = data / "agent_token"
    token.write_text(TOKEN)
    token.chmod(0o600)
    # Doctor checks the current runtime through Admin before probing listeners.
    admin_token = data / "admin_token"
    admin_token.write_text("synthetic-doctor-admin")
    admin_token.chmod(0o600)
    for directory in ("builtin-services", "services"):
        (tmp_path / directory).mkdir()
    policy = '[hosts]\n"*"={egress="deny"}\n'
    if mode == "disabled":
        policy += '[controls.patterns]\nenabled=false\n'
    if mode == "blocked":
        policy += ('[[scan_patterns]]\nname="probe-block"\npattern="__pipeline_probe"\n'
                   'target="request"\nscope=["url"]\naction="block"\n[controls.patterns]\nrequest="block"\n')
    (tmp_path / "policy.toml").write_text(policy)
    with tempfile.TemporaryDirectory(prefix="sy-doctor-", dir=tmp_path.parent) as sockets, origin_server() as parent:
        paths = {name: Path(sockets) / f"{name}.sock" for name in ("alice", "bob")}
        settings = (f'admin_port=0\nflow_store_enabled=false\n'
                    f'parent_proxy="http://127.0.0.1:{parent.server_address[1]}"\n')
        if mode == "truncated":
            settings += '[trace]\nsteps_max=1\n'
        for index, (name, path) in enumerate(paths.items(), 10):
            settings += (f'[[listeners]]\nagent_id="{name}"\nsource_id="192.0.2.{index}"\n'
                         f'socket_path={json.dumps(str(path))}\n')
        config = tmp_path / "config.toml"
        config.write_text(settings)
        environment = dict(os.environ, PATH=str(binaries))
        with child_process([str(binaries / "safeyolo-proxy"), "--config", str(config)], tmp_path, environment) as process:
            readiness = data / "ready.json"
            wait_ready(process, [readiness, *paths.values()], tmp_path / "process.log",
                       readiness_file=readiness, expected_backend="rust-m2")
            if mode == "one-unavailable":
                paths["bob"].unlink()
            result = subprocess.run([str(binaries / "safeyolo"), "--config", str(config), "--json", "doctor"],
                                    cwd=tmp_path, env=environment, capture_output=True, text=True, timeout=20)
            (tmp_path / "doctor-stdout.json").write_text(result.stdout)
            complete_report = json.loads(result.stdout)
            assert result.returncode == complete_report["exit_code"], result.stderr
            assert result.returncode == int(any(check["status"] in {"fail", "unknown"} for check in complete_report["checks"]))
            if mode == "healthy" and sys.platform == "linux":
                assert len(result.stdout) > installed_host_smoke.OUTPUT_LIMIT
                selected = next(check["details"] for check in complete_report["checks"] if check["name"] == "Linux runtime and namespaces")
                observed = installed_host_smoke._substrate_identity(tmp_path)
                assert observed.get("path") == selected.get("path"), observed
                assert observed["status"] == ("discovered" if selected["state"] == "ready" else "unavailable")
                if selected["state"] != "ready":
                    assert observed["reason"] == selected["error"]
            report = next(check["details"] for check in complete_report["checks"] if check["name"] == "Request pipeline and egress controls")
            assert report["verdict"] == ("fail" if mode in ("truncated", "one-unavailable", "blocked") else "pass"), report
            assert [agent["agent"] for agent in report["agents"]] == ["alice", "bob"]
            for agent in report["agents"]:
                if mode == "one-unavailable" and agent["agent"] == "bob":
                    assert "triage" not in agent
                    continue
                query = f"http://_safeyolo.proxy.internal/trace?request_id={agent['request_id']}"
                status, _, body = request(str(paths[agent["agent"]]), query, headers={"Authorization": f"Bearer {TOKEN}"})
                assert status == 200 and json.loads(body)["triage"] == agent["triage"]
            if mode == "one-unavailable":
                assert [agent["verdict"] for agent in report["agents"]] == ["pass", "fail"]
                assert "unavailable" in str(report["agents"][1]["findings"])
            elif mode == "blocked":
                for agent in report["agents"]:
                    assert agent["probe_status"] == 403 and agent["verdict"] == "fail"
                    patterns = next(step for step in agent["steps"] if step["control"] == "patterns")
                    assert patterns["state"] == "evaluated" and patterns["outcome"] == "match_blocked"
                    assert any(step["control"] == "probe-sink" and step["outcome"] == "probe_preempted" for step in agent["steps"])
            elif mode == "truncated":
                assert all(agent["triage"] == [{"node": "cls.trace_truncated"}] for agent in report["agents"])
                assert all("incomplete or truncated" in str(agent["findings"]) for agent in report["agents"])
            else:
                for agent in report["agents"]:
                    assert agent["probe_status"] == 200 and agent["verdict"] == "pass"
                    steps = [step for step in agent["steps"] if step["hook"] == "request"]
                    assert [step["control"] for step in steps] == [
                        "network", "circuits", "credentials", "services", "patterns", "test_context", "probe-sink",
                    ]
                    patterns = next(step for step in steps if step["control"] == "patterns")
                    if mode == "disabled":
                        assert trace_nodes(agent, patterns) == {"cls.trace_bypassed_control_disabled"}
                        assert patterns["state"] == "bypassed" and patterns["reason"] == "control_disabled"
                    else:
                        assert patterns["state"] == "evaluated" and patterns["outcome"] == "no_rules"
                        assert isinstance(patterns["duration_us"], int)
            assert parent.accepts == 0 and parent.requests == []
            assert TOKEN not in result.stdout + result.stderr


@pytest.mark.skipif("SAFEYOLO_TRACE_OVERHEAD_BASELINE" not in os.environ,
                    reason="manual ordinary-request comparison needs a prepared baseline executable")
def test_untraced_request_timing_against_prepared_baseline(tmp_path):
    """Report an alternating real-UDS sample without a product timing threshold."""
    candidate = Path(os.environ.get("SAFEYOLO_RUST_PROXY", REPO / "proxy/target/release/safeyolo-proxy"))
    baseline = Path(os.environ["SAFEYOLO_TRACE_OVERHEAD_BASELINE"])
    samples = {"baseline": [], "candidate": []}
    for index, (label, binary) in enumerate((("baseline", baseline), ("candidate", candidate),
                                             ("candidate", candidate), ("baseline", baseline))):
        root = tmp_path / str(index)
        root.mkdir()
        for name in ("data", "builtin-services", "services"):
            (root / name).mkdir()
        (root / "data/agent_token").write_text(TOKEN)
        (root / "policy.toml").write_text('[hosts]\n"*"={egress="allow"}\n')
        with tempfile.TemporaryDirectory(prefix="sy-timing-", dir=tmp_path.parent) as sockets, origin_server() as origin:
            path = Path(sockets) / "alice.sock"
            config = root / "config.toml"
            config.write_text(f'admin_port=0\nflow_store_enabled=false\nparent_proxy="http://127.0.0.1:{origin.server_address[1]}"\n'
                              f'[[listeners]]\nagent_id="alice"\nsocket_path={json.dumps(str(path))}\n')
            environment = dict(os.environ, PATH=str(binary.parent), TOKIO_WORKER_THREADS="2")
            with child_process([str(binary), "--config", str(config)], root, environment) as process:
                readiness = root / "data/ready.json"
                wait_ready(process, [readiness, path], root / "process.log",
                           readiness_file=readiness, expected_backend="rust-m2")
                for _ in range(20):
                    assert request(str(path), "http://timing.invalid/ordinary")[0] == 200
                for _ in range(5):
                    started = time.perf_counter_ns()
                    for _ in range(100):
                        status, headers, _ = request(str(path), "http://timing.invalid/ordinary")
                        assert status == 200
                    samples[label].append((time.perf_counter_ns() - started) / 100)
                identifier = next(value for name, value in headers.items() if name.lower() == "x-safeyolo-request-id")
                assert request(str(path), f"http://_safeyolo.proxy.internal/trace?request_id={identifier}",
                               headers={"Authorization": f"Bearer {TOKEN}"})[0] == 404
                assert len(origin.requests) == 520
    measured = {label: statistics.median(values) / 1000 for label, values in samples.items()}
    print(f"ordinary UDS requests, 10 batches of 100 each: {json.dumps(measured)} microseconds/request")


def test_pending_and_finished_turns_keep_live_and_recorded_evidence_separate(tmp_path):
    """The client has no request ID before headers. Recover it from the live view."""
    arrived, release = Event(), Event()
    policy = '[hosts]\n"*"={egress="allow"}\n'
    with origin_server() as parent, native_instance(
        tmp_path, policy, parent_proxy=f"http://127.0.0.1:{parent.server_address[1]}", agent_api=True,
    ) as instance:
        class Parent(parent.RequestHandlerClass):
            def do_GET(self):
                if self.path.endswith("/lateheaders"):
                    arrived.set()
                    release.wait(timeout=30)
                data = {
                    "lateheaders": b"data: response.completed\n\n",
                    "incomplete": b"data: response.incomplete\n\n",
                    "cut": b"data: partial",
                    "empty": b"",
                }[self.path.rsplit("/", 1)[1]]
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

        parent.RequestHandlerClass = Parent
        client = connection(instance.paths["alice"], timeout=30)
        try:
            client.request("GET", "http://inference.invalid/lateheaders")
            assert arrived.wait(timeout=5)
            dest = tmp_path / "pending"
            instance.cli("doctor", "--capture", str(dest))
            capture = json.loads((dest / "before.json").read_text())
            traffic = next(c for c in capture["checks"] if c["id"] == "traffic")
            item, = traffic["pending"]
            assert item["id"] == "pending.headers" and item["service_recovery"] is False
            assert "inference.invalid" not in json.dumps(item)
            rid = item["request_id"]
            path = f"/explain?request_id={rid}"
            assert instance.agent_api("alice", path)["pending_request"] == item
            selected = instance.cli("traffic", "show", rid, "--agent", "alice")
            assert json.loads(selected.stdout)["state"] == "pending"
            assert "pending_request" not in instance.agent_api("bob", path)
            release.set()
            reply = client.getresponse()
            assert reply.getheader("x-safeyolo-request-id") == rid
            assert b"response.completed" in reply.read()
        finally:
            release.set()
            client.close()

        for case in ("lateheaders", "incomplete", "cut", "empty"):
            if case != "lateheaders":
                status, headers, _ = request(instance.paths["alice"], f"http://inference.invalid/{case}")
                assert status == 200
                rid = headers["x-safeyolo-request-id"]
            explained = instance.agent_api("alice", f"/explain?request_id={rid}")
            assert "pending_request" not in explained
            progress, = [f for f in explained["facts"] if f["finding"] == "progress"]
            assert progress["client_receipt"] == progress["application_completion"] == "unknown"
            assert progress["upstream_protocol"] == progress["downstream_body"] == "complete"
            assert (progress["upstream_body_bytes"] == 0) == (case == "empty")
            if case == "empty":
                diagnosis, = explained["diagnoses"]
                assert diagnosis["id"] == "response.empty" and diagnosis["service_recovery"] is False
            else:
                assert not explained.get("diagnoses")
