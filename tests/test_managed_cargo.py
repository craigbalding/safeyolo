"""Managed Cargo keeps gateway scope, exact artifacts and uncertain requests."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "cli/src/safeyolo/agent_context/skills/safeyolo/scripts/cargo-managed.py"
spec = importlib.util.spec_from_file_location("cargo_managed", SOURCE)
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    (source / "proxy").mkdir()
    monkeypatch.chdir(source / "proxy")
    for key, value in {"BINDING": "build", "RESOURCE": "forge-source", "SOURCE_ROOT": str(source), "ARTIFACTS": str(tmp_path / "artifacts")}.items():
        monkeypatch.setenv("SAFEYOLO_CARGO_" + key, value)
    token = tmp_path / "token"
    token.write_text("private-test-token")
    monkeypatch.setattr(client.host, "TOKEN_PATH", token)
    state = {"adopted": {}, "calls": [], "binary": b"#!/bin/sh\nprintf 'independent-test\\n'\n", "lose_invoke": False, "corrupt": False}

    def code_class(prefix, executable, argv):
        return {"prefix": prefix, "excluded": [], "rule": {"allow_agent_code": True, "ceiling": {
            "resources": ["test"], "arguments": {}, "execution": {"executable": executable,
            "executable_sha256": "original", "argv": [{"kind": "literal", "value": word} for word in argv]}}}}
    classes = [code_class("test-stage:", "/fixed/executor", ["artifact-select", "--root", "/protected/artifacts", "--key", "key", "--index", "0", "--output", "/fixed/test"]),
               code_class("test:", "/fixed/test", [])]

    class Reply(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            self.close()

    class Opener:
        def open(self, request, timeout):
            assert request.headers["Authorization"] == "Bearer private-test-token"
            assert request.full_url.startswith("http://_safeyolo.proxy.internal/gateway/host")
            value = json.loads(request.data) if request.data else None
            state["calls"].append(value)
            if value is None:
                result = {"host_bindings": [{"binding": "build", "target_id": "target", "issuer_id": "issuer", "agent_code_classes": classes}]}
            else:
                action = value["action"]
                assert set(value) == {"request_id", "expected", "action"}
                kind = action["kind"]
                if kind in {"job", "output", "file", "cancel"}:
                    assert value["expected"] == {"authority": "current-global"}
                if kind == "discover":
                    result = {"discovery": {"target_id": "target", "package_sha256": "package", "revisions": {"authority": "current-global"},
                              "operations": [{"operation_id": op, "operation_sha256": "operation-" + op,
                              "implementation_sha256": "implementation", "revisions": {"authority": "current"}}
                              for op in ["rust-build", "test-stage:artifact", "test:artifact"]]}}
                elif kind == "adopt":
                    state["adopted"][action["operation_id"]] = action["operation"]
                    result = {"kind": "adoption", "operation_sha256": "operation-" + action["operation_id"],
                              "original": {"request": {"target_id": "target"}}}
                elif kind == "propose":
                    if action["invocation"]["operation_id"] == "rust-build":
                        state["proposed"] = action["invocation"]
                    result = {"kind": "proposal", "prepared": {"invocation": action["invocation"], "revisions": {"authority": "current"}}}
                elif kind == "invoke":
                    assert value["expected"] == {"authority": "current"}
                    if state["lose_invoke"]:
                        raise urllib.error.URLError("lost reply after admission")
                    operation = action["invocation"]["operation_id"]
                    result = {"kind": "job", "receipt": {"job_id": "job-current" if operation == "rust-build" else operation}}
                elif kind == "job":
                    status = state.get("job_states", ["completed"])
                    result = {"kind": "job", "receipt": {"job_id": action["job_id"], "revision": 4, "state": status.pop(0), "detail": "native completed", "native": {"exit_code": 0},
                              "output_bytes": len(b"independent-test\n") if action["job_id"] == "test:artifact" else 0,
                              "prepared": {"limits": {"output_bytes": 4096}}, "rust_build": {"key": "content-key", "source_sha256": "actual-source",
                              "reused": True, "artifacts": [{"path": "/protected/artifacts/key/binary-0", "test": True,
                              "bytes": len(state["binary"]), "sha256": hashlib.sha256(state["binary"]).hexdigest()}]}}}
                elif kind == "output":
                    data = b"independent-test\n"
                    result = {"kind": "output", "data_base64": base64.b64encode(data).decode()}
                elif kind == "cancel":
                    assert action["job_id"] == "job-current" and action["expected_revision"] == 4
                    result = {"kind": "job", "receipt": {"job_id": "job-current", "state": "running"}}
                elif kind == "file":
                    assert action["path"] == "/protected/artifacts/key/binary-0"
                    data = b"altered" if state["corrupt"] else state["binary"]
                    result = {"kind": "file", "offset": 0, "total_bytes": len(state["binary"]), "chunk_sha256": hashlib.sha256(data).hexdigest(),
                              "data_base64": base64.b64encode(data).decode(), "file_revision": "fixed", "eof": True}
                else:
                    raise AssertionError(action)
            return Reply(json.dumps(result).encode())

    monkeypatch.setattr(client.host.urllib.request, "build_opener", lambda *_args: Opener())
    return state


def test_scoped_submission_runs_the_exact_cached_binary_without_downloading(gateway, capfd):
    assert client.run(["test", "--lib", "selected_test", "--", "--test-threads=1"]) == 0
    assert gateway["proposed"]["arguments"] == {"cargo_args": ["test", "--lib", "--manifest-path", "proxy/Cargo.toml"]}
    assert gateway["proposed"]["resource_id"] == "forge-source"
    out, err = capfd.readouterr()
    assert "independent-test" in out + err
    assert gateway["adopted"]["test:artifact"]["execution"]["executable_sha256"] == hashlib.sha256(gateway["binary"]).hexdigest()
    assert gateway["adopted"]["test:artifact"]["execution"]["argv"] == [{"kind": "literal", "value": "selected_test"}, {"kind": "literal", "value": "--test-threads=1"}]
    assert "reused content-key" in err
    assert all(call is None or call["action"]["kind"] != "file" for call in gateway["calls"])
    assert "private-test-token" not in out + err


def test_corrupt_requested_local_binary_is_rejected(gateway, capfd):
    gateway["corrupt"] = True
    with pytest.raises(ValueError, match="digest differs"):
        client.run(["test", "--lib", "--no-run"])
    assert not gateway["adopted"]
    assert "independent-test" not in capfd.readouterr().out


def test_lost_invocation_reply_retains_original_context_without_another_build(gateway):
    gateway["lose_invoke"] = True
    with pytest.raises(client.host.RequestFailed) as failure:
        client.run(["test", "--lib"])
    assert failure.value.value["execution_outcome"] == "uncertain"
    assert failure.value.value["host_binding"] == "build"
    assert failure.value.value["possible_job_id"].startswith("job-")
    assert sum(call is not None and call["action"]["kind"] == "invoke" for call in gateway["calls"]) == 1


def test_safe_formatting_and_help_use_the_existing_local_toolchain(tmp_path):
    shim = tmp_path / ".mise/shims/cargo"
    shim.parent.mkdir(parents=True)
    shim.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\"\n")
    shim.chmod(0o700)
    for arguments in [["fmt", "--check"], ["test", "--help"], ["test", "-h"],
                      ["test", "--help", "--", "--help"], ["+stable", "--version"]]:
        result = subprocess.run(["sh", str(ROOT / "contrib/cargo-managed.sh"), *arguments],
                                env={**os.environ, "HOME": str(tmp_path)}, text=True, capture_output=True)
        assert result.returncode == 0
        assert result.stdout.splitlines() == arguments


@pytest.mark.parametrize("toolchain", [[], ["+stable"]])
@pytest.mark.parametrize("help_argument", ["-h", "--help"])
def test_test_binary_help_uses_the_managed_route(tmp_path, toolchain, help_argument):
    shim = tmp_path / ".mise/shims/cargo"
    shim.parent.mkdir(parents=True)
    shim.write_text("#!/bin/sh\nprintf 'local Cargo route\\n'\n")
    shim.chmod(0o700)
    managed = tmp_path / "managed.py"
    managed.write_text("import json, sys\nprint(json.dumps(sys.argv[1:]))\n")
    arguments = [*toolchain, "test", "--lib", "selected_test", "--", help_argument]
    result = subprocess.run(["sh", str(ROOT / "contrib/cargo-managed.sh"), *arguments],
                            env={**os.environ, "HOME": str(tmp_path), "SAFEYOLO_CARGO_CLIENT": str(managed)},
                            text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == json.dumps(arguments)


def test_source_selection_and_unsupported_execution_fail_before_submission(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="subpath"):
        client.build_arguments(["build"], tmp_path / "another-source")
    for arguments in [["run"], ["test", "--doc"], ["test"]]:
        with pytest.raises(ValueError):
            client.build_arguments(arguments, tmp_path)


@pytest.mark.parametrize("current,cancellations", [("running", 1), ("completed", 0)])
def test_interruption_reads_current_job_and_sends_only_one_needed_cancellation(gateway, monkeypatch, current, cancellations):
    gateway["job_states"] = ["queued", current]

    def interrupt(_seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(client.time, "sleep", interrupt)
    with pytest.raises(KeyboardInterrupt):
        client.wait_job("build", "job-current", {"authority": "current-global"})
    assert sum(call is not None and call["action"]["kind"] == "cancel" for call in gateway["calls"]) == cancellations
