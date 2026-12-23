"""Recover a current support receipt through the real Linux CLI and daemon.

Select binaries with SAFEYOLO_NATIVE_CLI and SAFEYOLO_RUST_PROXY. Set each
selector's _BUILD_RECORD variable to its original review-build record.
Run the same test for debug and release. The daemon uses default worker stacks.
The fixture produces an inspection receipt, then marks that owned receipt as
abandoned, as in proxy/tests/peer_support.rs. No guest or lifecycle action runs.
The instance, command output and daemon log stay in pytest's scratch directory.
"""

import json
import os
import subprocess
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path

import pytest

from scripts.select_blackbox_artifacts import same_runtime_source
from tests.proxy_contracts.harness import launch_proxy, read_events, request
from tools.review_evidence import BUILD_SCHEMA, checksum, clean_source, read_record, revision, source_tree

HELPER = "ag-11111111111111111111111111111111"
TARGET = "ag-22222222222222222222222222222222"
POLICY = f"""[hosts."*"]
egress="deny"
[agents.helper]
agent_id="{HELPER}"
[agents.worker]
agent_id="{TARGET}"
"""
pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux ingress process birth and argv")


def recovery_binary(selector, name, candidate, directory):
    """Bind this witness's explicit binary to its original bytes and runtime source."""
    binary = Path(os.environ[selector]).resolve(strict=True)
    record_path = Path(os.environ[selector + "_BUILD_RECORD"]).resolve(strict=True)
    build = read_record(record_path.read_bytes())
    assert build["schema"] == BUILD_SCHEMA and build["test_binary"] is False, build
    assert (record_path.parent / build["binary"]["path"]).resolve(strict=True) == binary, build
    digest = checksum(binary)
    assert digest == build["binary"]["sha256"], (binary, digest, build)
    source = revision(build["source_commit"])
    repository = Path(__file__).resolve().parents[2]
    assert source_tree(repository, source, tests=False) == build["inputs_sha256"], build
    assert all(isinstance(build[key], str) and build[key].strip()
               for key in ("compiler", "profile", "target")), build
    profile, *settings = (part.strip() for part in build["profile"].split(";"))
    expected_profile = {"dev": "debug", "debug": "debug",
                        "release": "production", "production": "production"}[profile]
    if expected_profile == "debug":
        assert {"opt-level=0", "debug_assertions=true", "overflow_checks=true"} <= set(settings), build
    version = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=10)
    applicable = same_runtime_source(source, candidate, kind="host")
    (directory / f"{name}-input.json").write_text(json.dumps({
        "path": str(binary), "sha256": digest, "build_record": str(record_path), "build": build,
        "candidate": candidate, "same_runtime_source_host": applicable,
        "broad_recorder_inputs_match": source_tree(repository, candidate, tests=False) == build["inputs_sha256"],
        "version": {"stdout": version.stdout, "stderr": version.stderr, "returncode": version.returncode},
    }, indent=2) + "\n")
    fields = version.stdout.split()
    assert version.returncode == 0 and len(fields) == 4 and fields[0] == name, version
    assert fields[2:] == [f"commit={source}", f"profile={expected_profile}"], (fields, build)
    assert applicable, (source, candidate)
    return binary, build


@contextmanager
def support_run(root):
    # Match the maintained controlled ingress in peer_support.rs. This process
    # supplies caller identity only; it is not a guest or a lifecycle executor.
    generation = uuid.uuid4().hex
    child = subprocess.Popen(
        ["runsc-sandbox", "-c", "import time; time.sleep(300)", "boot",
         f"safeyolo-{generation}", "--root", str(root / "run")], executable=sys.executable,
    )
    try:
        ticks = Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        directory = root / "agents/helper"
        (directory / "config-share").mkdir(parents=True)
        (directory / "runtime.json").write_text(json.dumps({
            "name": "helper", "agent_id": HELPER, "run_id": generation, "state": "running",
            "backend_pid": child.pid, "backend_token": f"linux:{boot}:{child.pid}:{ticks}",
        }))
        (directory / "config-share/host-launch-context.json").write_text(
            json.dumps({"agent_id": HELPER, "generation": generation}))
        yield
    finally:
        child.terminate()
        child.wait(timeout=5)


def test_support_recover_keeps_original_uncertainty_and_daemon_responsive(tmp_path, monkeypatch):
    # Require explicit inputs. This test never builds or selects another binary.
    candidate = clean_source(Path(__file__).resolve().parents[2])
    cli, cli_build = recovery_binary("SAFEYOLO_NATIVE_CLI", "safeyolo", candidate, tmp_path)
    proxy_binary, proxy_build = recovery_binary("SAFEYOLO_RUST_PROXY", "safeyolo-proxy", candidate, tmp_path)
    assert cli_build["profile"] == proxy_build["profile"], (cli_build, proxy_build)
    assert cli_build["target"] == proxy_build["target"], (cli_build, proxy_build)
    monkeypatch.setenv("SAFEYOLO_RUST_PROXY", str(proxy_binary))
    monkeypatch.delenv("RUST_MIN_STACK", raising=False)
    monkeypatch.delenv("SAFEYOLO_RUNSC_ROOT", raising=False)
    root = tmp_path / "instance"
    for key, value in {
        "SAFEYOLO_CONFIG_DIR": root,
        "SAFEYOLO_NATIVE_CONFIG_PATH": root / "config.toml",
        "SAFEYOLO_NATIVE_WORKING_DIRECTORY": root,
        "SAFEYOLO_OPERATOR_INSTANCE_ID_FILE": root / "data/instance_id",
        "SAFEYOLO_DANGEROUSLY_ALLOW_ROOT": "1",
    }.items():
        monkeypatch.setenv(key, str(value))

    def host(label, *words):
        result = subprocess.run(
            [str(cli), "--instance-dir", str(root), "--json", *words],
            capture_output=True, text=True, timeout=30,
        )
        # Preserve evidence before a command or assertion fails, including a
        # closed connection and the daemon log from launch_proxy.
        (tmp_path / f"{label}.stdout").write_text(result.stdout)
        (tmp_path / f"{label}.stderr").write_text(result.stderr)
        assert result.returncode == 0, (label, result.returncode, result.stdout, result.stderr)
        return json.loads(result.stdout)

    host("init", "init")
    instance_id = (root / "data/instance_id").read_text().strip()
    with support_run(root), launch_proxy(
        "rust", root, POLICY, native_product=True, agent_api=True,
        agents=("helper", "worker"), admin_port=0,
        admin_api_token_file=root / "data/admin_token",
    ) as proxy:
        executable = Path(f"/proc/{proxy.process.pid}/exe")
        (tmp_path / "running-proxy.json").write_text(json.dumps({
            "pid": proxy.process.pid, "executable": str(executable.resolve(strict=True)),
            "sha256": checksum(executable),
        }, indent=2) + "\n")
        proposal = tmp_path / "support.json"
        grant = {
            "expected_revision": None,
            "grant": {"instance_id": instance_id,
                      "support": {"name": "helper", "agent_id": HELPER},
                      "targets": [{"name": "worker", "agent_id": TARGET}],
                      "guest_admin": False, "guest_logs": [], "lifecycle": [],
                      "expires_at": None, "acknowledgment": None},
        }
        proposal.write_text(json.dumps(grant))
        preview = host("preview", "support", "preview", "recovery", "--file", str(proposal))
        grant["grant"]["acknowledgment"] = preview["acknowledgment"]
        grant["authority"] = preview["authority"]
        proposal.write_text(json.dumps(grant))
        host("apply", "support", "apply", "recovery", "--file", str(proposal))

        operation_id = "uncertain-inspection"
        code, _, raw = request(
            proxy.paths["helper"], "http://_safeyolo.proxy.internal/support/operations",
            method="POST", headers={"Authorization": "Bearer fixture-agent-api-token-one"},
            body=json.dumps({"operation_id": operation_id, "grant": "recovery",
                             "purpose": "Prepare the owned recovery observation",
                             "target_id": TARGET, "operation": {"action": "inspect"}}).encode(),
        )
        (tmp_path / "produced-receipt.json").write_bytes(raw)
        assert code == 200 and json.loads(raw)["state"] == "completed", (code, raw)
        paths = list((root / "data/support-operations").glob("*.json"))
        assert len(paths) == 1, paths
        private = paths[0]
        receipt = json.loads(private.read_bytes())
        assert receipt["operation_id"] == operation_id and receipt["audit_delivered"] is True, receipt
        receipt.update(state="running", result=None, completion_verified=False)
        replacement = private.with_suffix(".abandoned")
        replacement.write_text(json.dumps(receipt))
        replacement.replace(private)
        abandoned = private.read_bytes()

        original = host("receipt", "support", "receipt", operation_id, "--initiator", HELPER)
        assert original["receipt"]["state"] == "outcome_unknown", original
        assert original["receipt"]["completion_verified"] is False, original
        assert "current_target" not in original and "recorded_result" not in original, original
        assert original["output_included"] is False, original
        selected = ("support", "recover", operation_id, "--initiator", HELPER)
        for label, flags in (("recover", ()), ("recover-output", ("--output",))):
            recovered = host(label, *selected, *flags)
            assert proxy.process.poll() is None, (root / "process.log").read_text()
            assert recovered["receipt"] == original["receipt"], recovered
            observed = recovered["current_target"]
            assert observed["availability"] == "observed", recovered
            assert observed["state"]["agent_id"] == TARGET, recovered
            assert observed["state"]["runtime_state"] == "stopped", recovered
            assert recovered["output_included"] is bool(flags), recovered
            assert ("recorded_result" in recovered) is bool(flags), recovered
            assert ("recorded_action" in recovered) is bool(flags), recovered
            if flags:
                assert recovered["recorded_result"] is None, recovered
                assert recovered["recorded_action"] == {"action": "inspect"}, recovered
            # A separate CLI request must still reach the same live daemon.
            listed = host(label + "-second-request", "support", "receipts")
            assert listed["total"] == 1 and listed["receipts"][0] == original["receipt"], listed
            assert private.read_bytes() == abandoned, "recovery changed the retained operation"
            assert not (root / "agents/worker/runtime.json").exists(), "recovery started the stopped target"

        started = [event for event in read_events(proxy.audit_log)
                   if event["event"] == "agent.support_operation_started"
                   and event["details"]["operation_id"] == operation_id]
        assert len(started) == 1, started
