"""Tests for the standalone single-slot Cargo build service and worker client."""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SERVER_SOURCE = ROOT / "contrib/cargo-build-service.py"
CLIENT_SOURCE = ROOT / "cli/src/safeyolo/agent_context/skills/safeyolo/scripts/cargo-managed.py"
SERVICE_YAML = ROOT / "contrib/cargo-build-service.yaml"
PYTHON_ENVIRONMENT_AND_CACHE_PATHS = (
    ".venv", "cli/.venv", "tools/acceptance/.venv", ".pytest_cache", ".ruff_cache",
)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


service = _load_module("cargo_build_service", SERVER_SOURCE)
client = _load_module("cargo_managed", CLIENT_SOURCE)


FAKE_CARGO_SCRIPT = r"""#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path

args = sys.argv[1:]
if args == ["--version"]:
    print("cargo 1.94.0 (fake)")
    raise SystemExit(0)

target_dir = Path(os.environ["CARGO_TARGET_DIR"])
target_dir.mkdir(parents=True, exist_ok=True)
state_dir = Path(os.environ.get("FAKE_CARGO_STATE", str(target_dir)))
state_dir.mkdir(parents=True, exist_ok=True)

log_file = state_dir / "invocations.jsonl"
with log_file.open("a", encoding="utf-8") as handle:
    handle.write(json.dumps({"cwd": os.getcwd(), "args": args, "jobs": os.environ.get("CARGO_BUILD_JOBS")}) + "\n")

delay = float(os.environ.get("FAKE_CARGO_DELAY", "0"))
spawn_child = os.environ.get("FAKE_CARGO_SPAWN_CHILD") == "1"
child_pid_file = state_dir / "child.pid"

active_lock = state_dir / "active.flag"
if active_lock.exists():
    prev_pid = int(active_lock.read_text(encoding="utf-8").strip())
    try:
        os.kill(prev_pid, 0)
        (state_dir / "overlap.detected").write_text(f"OVERLAP with {prev_pid}", encoding="utf-8")
    except ProcessLookupError:
        pass
active_lock.write_text(str(os.getpid()), encoding="utf-8")

child = None
try:
    if spawn_child:
        import subprocess
        child = subprocess.Popen(["sleep", "30"])
        child_pid_file.write_text(str(child.pid), encoding="utf-8")
    if delay > 0:
        time.sleep(delay)

    if os.environ.get("FAKE_CARGO_FAIL") == "1":
        sys.stderr.write("error[E0425]: cannot find value `missing`\n")
        raise SystemExit(101)

    if os.environ.get("FAKE_CARGO_MUTATE_SOURCE") == "1":
        (Path.cwd() / "mutated.txt").write_text("changed mid-build\n", encoding="utf-8")

    sys.stderr.write(f"   Compiling demo ({' '.join(args[:2])})\n")
    if args[0] in {"build", "test"}:
        is_test = args[0] == "test"
        binary = target_dir / ("test-demo" if is_test else "bin-demo")
        body = (
            "#!/bin/sh\n"
            "printf 'worker-test-ran\\n'\n"
            "pwd\n"
            "printf '%s\\n' \"$@\"\n"
        )
        if os.environ.get("FAKE_CARGO_TEST_EXIT"):
            body = f"#!/bin/sh\nexit {os.environ['FAKE_CARGO_TEST_EXIT']}\n"
        binary.write_text(body, encoding="utf-8")
        binary.chmod(0o755)
        print(json.dumps({
            "reason": "compiler-artifact",
            "target": {"kind": ["test" if is_test else "bin"]},
            "profile": {"test": is_test},
            "executable": str(binary),
        }))
    print(json.dumps({"reason": "build-finished", "success": True}))
finally:
    active_lock.unlink(missing_ok=True)
"""


def _make_worktree(path: Path, body: str = "pub fn value() -> u32 { 1 }\n") -> Path:
    path.mkdir(parents=True, exist_ok=True)
    (path / ".git").write_text("gitdir: /unused\n", encoding="utf-8")
    (path / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
    (path / "proxy").mkdir(exist_ok=True)
    (path / "proxy/Cargo.toml").write_text('[package]\nname = "proxy"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
    (path / "proxy/lib.rs").write_text(body, encoding="utf-8")
    return path


def _start_test_service(
    tmp_path: Path,
    *,
    cargo_path: Path | None = None,
    use_socket: bool = False,
    reserve_bytes: int = 1,
    max_retained_jobs: int = 200,
    max_artifacts: int = 64,
    timeout_seconds: int = 30,
    max_output_bytes: int = 256 * 1024,
    sandbox: str = "none",
    cgroup_root: Path | None = None,
    allow_missing_swap_max: bool = False,
    extra_env: dict[str, str] | None = None,
):
    if cargo_path is None:
        cargo_path = tmp_path / "fake-cargo"
        script_body = FAKE_CARGO_SCRIPT.replace("#!/usr/bin/env python3", f"#!{sys.executable}", 1)
        cargo_path.write_text(script_body, encoding="utf-8")
        cargo_path.chmod(0o755)

    forge_root = tmp_path / "forge/worktrees"
    lens_root = tmp_path / "lens/worktrees"
    forge_root.mkdir(parents=True, exist_ok=True)
    lens_root.mkdir(parents=True, exist_ok=True)

    target_dir = tmp_path / "build/target"
    cargo_home = tmp_path / "build/cargo-home"
    scratch_dir = tmp_path / "build/scratch"
    artifacts_dir = tmp_path / "build/artifacts"
    for d in (target_dir, cargo_home, scratch_dir, artifacts_dir):
        d.mkdir(parents=True, exist_ok=True)

    state_dir = tmp_path / "fake-state"
    state_dir.mkdir(exist_ok=True)

    forge_token_file = tmp_path / "forge.token"
    forge_token_file.write_text("forge-secret-token\n", encoding="utf-8")

    cfg_dict = {
        "listen": None if use_socket else "127.0.0.1:0",
        "socket": str(tmp_path / "build.sock") if use_socket else None,
        "volume": str(tmp_path),
        "reserve_bytes": reserve_bytes,
        "cargo": str(cargo_path),
        "target_dir": str(target_dir),
        "cargo_home": str(cargo_home),
        "scratch_dir": str(scratch_dir),
        "artifacts_dir": str(artifacts_dir),
        "sandbox": sandbox,
        "cgroup_root": str(cgroup_root) if cgroup_root is not None else None,
        "allow_missing_swap_max": allow_missing_swap_max,
        "memory_bytes": 1024 * 1024 * 1024,
        "pids_max": 64,
        "timeout_seconds": timeout_seconds,
        "max_output_bytes": max_output_bytes,
        "max_retained_jobs": max_retained_jobs,
        "max_artifacts": max_artifacts,
        "env": {"FAKE_CARGO_STATE": str(state_dir), **(extra_env or {})},
        "roles": {
            "forge": {"token_file": str(forge_token_file), "worktree_roots": [str(forge_root)]},
            "lens": {"token": "lens-secret-token", "worktree_roots": [str(lens_root)]},
        },
    }
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps(cfg_dict), encoding="utf-8")
    config = service.load_config(cfg_path)
    server, build_queue = service.start_server(config)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()

    if use_socket:
        base_url = f"unix://{config.socket_path}"
    else:
        host, port = server.server_address
        base_url = f"http://{host}:{port}"

    return {
        "config": config,
        "config_path": cfg_path,
        "server": server,
        "queue": build_queue,
        "thread": thread,
        "base_url": base_url,
        "forge_root": forge_root,
        "lens_root": lens_root,
        "artifacts_dir": artifacts_dir,
        "state_dir": state_dir,
    }


def _stop_test_service(ctx: dict) -> None:
    ctx["server"].shutdown()
    ctx["server"].server_close()
    ctx["queue"].shutdown()
    ctx["thread"].join(timeout=5.0)


@pytest.fixture
def live_service(tmp_path):
    ctx = _start_test_service(tmp_path)
    try:
        yield ctx
    finally:
        _stop_test_service(ctx)


def test_multiple_worktrees_build_and_test_without_reconfiguration_or_restart(live_service, tmp_path, monkeypatch, capfd):
    wt1 = _make_worktree(live_service["forge_root"] / "issue-2243", "pub fn v() -> u32 { 1 }\n")
    wt2 = _make_worktree(live_service["forge_root"] / "issue-2244", "pub fn v() -> u32 { 2 }\n")

    monkeypatch.setenv("SAFEYOLO_CARGO_URL", live_service["base_url"])
    monkeypatch.setenv("SAFEYOLO_CARGO_TOKEN", "forge-secret-token")
    monkeypatch.setenv("SAFEYOLO_CARGO_SOURCE_ROOT", str(live_service["forge_root"]))
    monkeypatch.setenv("SAFEYOLO_CARGO_ARTIFACTS", str(tmp_path / "worker-cache"))
    monkeypatch.delenv("SAFEYOLO_CARGO_SERVICE", raising=False)

    # First worktree, run from subdirectory proxy/
    monkeypatch.chdir(wt1 / "proxy")
    assert client.run(["test", "--lib", "selected_test", "--", "--test-threads=1"]) == 0
    out, err = capfd.readouterr()
    assert "worker-test-ran" in out
    assert str(wt1 / "proxy") in out
    assert "selected_test" in out and "--test-threads=1" in out
    assert "built " in err

    # Switch straight to a brand-new worktree without restarting or editing config.
    monkeypatch.chdir(wt2)
    assert client.run(["check", "--manifest-path", "proxy/Cargo.toml", "--workspace", "--all-targets"]) == 0
    _out, err = capfd.readouterr()
    assert "issue-2244" in err

    invocations = [
        json.loads(line)
        for line in (live_service["state_dir"] / "invocations.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert len(invocations) == 2
    assert invocations[0]["jobs"] == "1"
    assert "--jobs=1" in invocations[0]["args"]
    assert "--no-run" in invocations[0]["args"]
    assert "--frozen" in invocations[0]["args"]
    assert "--manifest-path" in invocations[0]["args"]
    assert invocations[1]["cwd"] == str(wt2)


def test_exact_artifact_reuse_across_roles_and_shared_ro_mount(live_service, tmp_path, monkeypatch, capfd):
    _make_worktree(live_service["forge_root"] / "pr-1", "pub fn shared() -> u32 { 42 }\n")
    _make_worktree(live_service["lens_root"] / "pr-1-review", "pub fn shared() -> u32 { 42 }\n")

    # Forge builds once.
    monkeypatch.setenv("SAFEYOLO_CARGO_URL", live_service["base_url"])
    monkeypatch.setenv("SAFEYOLO_CARGO_TOKEN", "forge-secret-token")
    monkeypatch.setenv("SAFEYOLO_CARGO_SOURCE_ROOT", str(live_service["forge_root"]))
    monkeypatch.setenv("SAFEYOLO_CARGO_ARTIFACTS", str(tmp_path / "forge-cache"))
    monkeypatch.delenv("SAFEYOLO_CARGO_SERVICE", raising=False)
    monkeypatch.delenv("SAFEYOLO_CARGO_ARTIFACTS_RO", raising=False)
    monkeypatch.chdir(live_service["forge_root"] / "pr-1/proxy")
    assert client.run(["test", "--lib", "--no-run"]) == 0
    out, err = capfd.readouterr()
    assert "built " in err
    forge_digest, forge_bin = out.strip().split()
    assert hashlib.sha256(Path(forge_bin).read_bytes()).hexdigest() == forge_digest

    # Lens tests the identical source in a different worktree path -> cache hit, zero Cargo run,
    # and with SAFEYOLO_CARGO_ARTIFACTS_RO it executes directly without HTTP download!
    monkeypatch.setenv("SAFEYOLO_CARGO_TOKEN", "lens-secret-token")
    monkeypatch.setenv("SAFEYOLO_CARGO_SOURCE_ROOT", str(live_service["lens_root"]))
    monkeypatch.setenv("SAFEYOLO_CARGO_ARTIFACTS", str(tmp_path / "lens-cache"))
    monkeypatch.setenv("SAFEYOLO_CARGO_ARTIFACTS_RO", str(live_service["artifacts_dir"]))
    monkeypatch.chdir(live_service["lens_root"] / "pr-1-review/proxy")
    assert client.run(["test", "--lib"]) == 0
    out, err = capfd.readouterr()
    assert "reused " in err
    assert "worker-test-ran" in out
    assert not (tmp_path / "lens-cache").exists()

    # Only Forge invoked Cargo once.
    invocations = (live_service["state_dir"] / "invocations.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(invocations) == 1


def test_single_slot_queue_and_cancel_kills_descendants_before_next_job(tmp_path):
    ctx = _start_test_service(
        tmp_path,
        extra_env={"FAKE_CARGO_DELAY": "2.0", "FAKE_CARGO_SPAWN_CHILD": "1"},
    )
    try:
        _make_worktree(ctx["forge_root"] / "slow-a", "pub fn a() {}\n")
        _make_worktree(ctx["lens_root"] / "slow-b", "pub fn b() {}\n")

        forge_client = client.BuildClient(ctx["base_url"], "forge-secret-token")
        lens_client = client.BuildClient(ctx["base_url"], "lens-secret-token")

        job_a = forge_client.request_json("POST", "/builds", {"subpath": "slow-a", "cargo_args": ["check"]})
        job_b = lens_client.request_json("POST", "/builds", {"subpath": "slow-b", "cargo_args": ["check"]})
        assert job_a["state"] == "queued"
        assert job_b["state"] == "queued"

        # Wait until Forge is running and has spawned its background child.
        child_pid_file = ctx["state_dir"] / "child.pid"
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not child_pid_file.exists():
            time.sleep(0.05)
        assert child_pid_file.exists()
        child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())

        # Lens must NOT be able to cancel Forge's job.
        with pytest.raises(client.BuildServiceError, match="404"):
            lens_client.request_json("POST", f"/builds/{job_a['job_id']}/cancel")

        # Cancel Forge; both Forge and its spawned sleep child must terminate cleanly,
        # and then queued Lens must start and succeed with zero overlap.
        forge_client.request_json("POST", f"/builds/{job_a['job_id']}/cancel")

        final_a = client.wait_for_job(forge_client, job_a["job_id"])
        assert final_a["state"] == "cancelled"

        # Background descendant process must be gone before Lens completes.
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)

        final_b = client.wait_for_job(lens_client, job_b["job_id"])
        assert final_b["state"] == "completed"
        assert not (ctx["state_dir"] / "overlap.detected").exists()
    finally:
        _stop_test_service(ctx)


def test_clippy_lint_flags_supported_and_unsafe_flags_refused(live_service, tmp_path, monkeypatch, capfd):
    wt = _make_worktree(live_service["forge_root"] / "clippy-wt")
    monkeypatch.setenv("SAFEYOLO_CARGO_URL", live_service["base_url"])
    monkeypatch.setenv("SAFEYOLO_CARGO_TOKEN", "forge-secret-token")
    monkeypatch.setenv("SAFEYOLO_CARGO_SOURCE_ROOT", str(live_service["forge_root"]))
    monkeypatch.delenv("SAFEYOLO_CARGO_SERVICE", raising=False)
    monkeypatch.chdir(wt)

    assert (
        client.run([
            "clippy",
            "--locked",
            "--manifest-path",
            "proxy/Cargo.toml",
            "-p",
            "proxy",
            "--no-deps",
            "--all-targets",
            "--",
            "-D",
            "warnings",
            "-W",
            "clippy::all",
        ])
        == 0
    )
    invocations = [
        json.loads(line)
        for line in (live_service["state_dir"] / "invocations.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    args = invocations[-1]["args"]
    sep = args.index("--")
    assert "--jobs=1" in args[:sep]
    assert "--message-format=json-render-diagnostics" in args[:sep]
    assert args[sep + 1 :] == ["-D", "warnings", "-W", "clippy::all"]

    # Unsafe rustc flags after -- on clippy and short/long forbidden flags must be refused.
    forge_client = client.BuildClient(live_service["base_url"], "forge-secret-token")
    for bad_args in (
        ["clippy", "--", "-L", "/tmp"],
        ["clippy", "--", "--out-dir=/tmp"],
        ["build", "-j8"],
        ["build", "-vj8"],
        ["build", "--jobs=4"],
        ["build", "--config=build.rustc-wrapper=evil"],
        ["build", "--target-dir=/tmp"],
        ["build", "-Z", "unstable-options"],
        ["build", "-vZhelp"],
        ["build", "-qZunstable-options"],
        ["build", "-C", "/tmp"],
        ["build", "-m", "../Cargo.toml"],
        ["build", "-m=../Cargo.toml"],
        ["build", "-m/etc/passwd"],
        ["build", "-vm", "../Cargo.toml"],
        ["test", "--", "--ignored"],
        ["run"],
    ):
        with pytest.raises(client.BuildServiceError, match="400"):
            forge_client.request_json("POST", "/builds", {"subpath": "clippy-wt", "cargo_args": bad_args})


def test_auth_and_path_traversal_refusals(live_service):
    _make_worktree(live_service["forge_root"] / "wt")
    _make_worktree(live_service["lens_root"] / "secret-wt")

    # Symlink inside forge root pointing to lens root must be refused.
    (live_service["forge_root"] / "escape-link").symlink_to(live_service["lens_root"] / "secret-wt")

    unauth = client.BuildClient(live_service["base_url"], "wrong-token")
    with pytest.raises(client.BuildServiceError, match="403"):
        unauth.request_json("POST", "/builds", {"subpath": "wt", "cargo_args": ["check"]})

    forge = client.BuildClient(live_service["base_url"], "forge-secret-token")
    for bad_subpath in ("../lens/worktrees/secret-wt", "/etc", "escape-link"):
        with pytest.raises(client.BuildServiceError, match="400|403"):
            forge.request_json("POST", "/builds", {"subpath": bad_subpath, "cargo_args": ["check"]})

    with pytest.raises(client.BuildServiceError, match="400"):
        forge.request_json(
            "POST",
            "/builds",
            {"subpath": "wt", "cargo_args": ["check", "--manifest-path", "../Cargo.toml"]},
        )


def test_disk_reserve_refuses_before_cargo_starts(tmp_path):
    ctx = _start_test_service(tmp_path, reserve_bytes=10**18)
    try:
        _make_worktree(ctx["forge_root"] / "wt")
        forge = client.BuildClient(ctx["base_url"], "forge-secret-token")
        with pytest.raises(client.BuildServiceError, match="507"):
            forge.request_json("POST", "/builds", {"subpath": "wt", "cargo_args": ["check"]})
        assert not (ctx["state_dir"] / "invocations.jsonl").exists()
        health = forge.request_json("GET", "/health")
        assert health["status"] == "degraded"
        assert health["storage_ok"] is False
        assert "active_job" not in health
        assert "storage_error" not in health
    finally:
        _stop_test_service(ctx)


def test_rolling_job_and_artifact_retention_never_hits_ledger_wall(tmp_path):
    ctx = _start_test_service(tmp_path, max_retained_jobs=3, max_artifacts=2)
    try:
        forge = client.BuildClient(ctx["base_url"], "forge-secret-token")
        for idx in range(6):
            wt = _make_worktree(ctx["forge_root"] / f"wt-{idx}", f"pub fn v() -> u32 {{ {idx} }}\n")
            assert wt.is_dir()
            job = forge.request_json("POST", "/builds", {"subpath": f"wt-{idx}", "cargo_args": ["build"]})
            final = client.wait_for_job(forge, job["job_id"])
            assert final["state"] == "completed"
        health = forge.request_json("GET", "/health")
        assert health["retained_jobs"] <= 3
        cached_dirs = [p for p in ctx["artifacts_dir"].iterdir() if p.is_dir() and not p.name.startswith(".")]
        assert len(cached_dirs) <= 2
    finally:
        _stop_test_service(ctx)


def test_source_mutated_mid_build_does_not_poison_shared_cache(tmp_path):
    ctx = _start_test_service(tmp_path, extra_env={"FAKE_CARGO_MUTATE_SOURCE": "1"})
    try:
        _make_worktree(ctx["forge_root"] / "dirty", "pub fn x() {}\n")
        forge = client.BuildClient(ctx["base_url"], "forge-secret-token")
        lens = client.BuildClient(ctx["base_url"], "lens-secret-token")
        job = forge.request_json("POST", "/builds", {"subpath": "dirty", "cargo_args": ["build"]})
        final = client.wait_for_job(forge, job["job_id"])
        assert final["state"] == "completed"
        assert final["artifact_key"] == final["job_id"]
        assert "uncached" in final["detail"]
        assert not (ctx["artifacts_dir"] / final["cache_key"]).exists()

        # Uncached job-scoped artifacts belong only to the producing role.
        artifact = final["artifacts"][0]
        with pytest.raises(client.BuildServiceError, match="404"):
            lens.download_to(artifact["url"], tmp_path / "stolen", artifact["bytes"], artifact["sha256"])
        forge.download_to(artifact["url"], tmp_path / "owned", artifact["bytes"], artifact["sha256"])
        assert (tmp_path / "owned").is_file()
    finally:
        _stop_test_service(ctx)


def test_unix_socket_transport_and_corrupted_local_cache_refusal(tmp_path, monkeypatch, capfd):
    ctx = _start_test_service(tmp_path, use_socket=True)
    try:
        wt = _make_worktree(ctx["forge_root"] / "sock-wt")
        cache_dir = tmp_path / "worker-cache"
        monkeypatch.setenv("SAFEYOLO_CARGO_URL", ctx["base_url"])
        monkeypatch.setenv("SAFEYOLO_CARGO_TOKEN", "forge-secret-token")
        monkeypatch.setenv("SAFEYOLO_CARGO_SOURCE_ROOT", str(ctx["forge_root"]))
        monkeypatch.setenv("SAFEYOLO_CARGO_ARTIFACTS", str(cache_dir))
        monkeypatch.delenv("SAFEYOLO_CARGO_SERVICE", raising=False)
        monkeypatch.delenv("SAFEYOLO_CARGO_ARTIFACTS_RO", raising=False)
        monkeypatch.chdir(wt / "proxy")

        assert client.run(["test", "--lib"]) == 0
        out, _err = capfd.readouterr()
        assert "worker-test-ran" in out

        cached_files = [p for p in cache_dir.iterdir() if p.is_file()]
        assert len(cached_files) == 1
        cached_files[0].chmod(0o700)
        cached_files[0].write_bytes(b"#!/bin/sh\necho compromised\n")

        with pytest.raises(ValueError, match="cached artifact digest differs"):
            client.run(["test", "--lib"])
        assert "compromised" not in capfd.readouterr().out
    finally:
        _stop_test_service(ctx)


def test_gateway_discovery_routes_loopback_through_http_proxy(live_service, tmp_path, monkeypatch):
    """Verify gateway mode ignores NO_PROXY=127.0.0.1 and sends through HTTP_PROXY."""
    wt = _make_worktree(live_service["forge_root"] / "gw-wt")
    token_file = tmp_path / "agent_token"
    token_file.write_text("agent-api-token\n", encoding="utf-8")
    monkeypatch.setattr(client, "AGENT_TOKEN_PATH", token_file)

    proxied_requests: list[tuple[str, str, str | None]] = []

    class FakeProxyHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _handle(self, method: str) -> None:
            auth = self.headers.get("Authorization")
            proxied_requests.append((method, self.path, auth))
            if self.path == "http://_safeyolo.proxy.internal/gateway/services":
                assert auth == "Bearer agent-api-token"
                # Matches proxy/src/services.rs: host strips port; endpoints carries full origin.
                body = json.dumps({
                    "agent": "forge",
                    "authorized": {
                        "cargo-build": {
                            "host": "127.0.0.1",
                            "endpoints": {
                                "api": {
                                    "origin": live_service["base_url"],
                                    "credential": "inject",
                                }
                            },
                            "token": "sgw_forge_token",
                            "capability": "build",
                        }
                    },
                    "available": [],
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            # Gateway swaps sgw_forge_token for the host-held role token and forwards.
            assert auth == "Bearer sgw_forge_token"
            assert self.path.startswith(live_service["base_url"] + "/")
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length else None
            rel_path = "/" + self.path.split("://", 1)[1].split("/", 1)[1]
            upstream = client.BuildClient(live_service["base_url"], "forge-secret-token")
            payload = json.loads(raw_body.decode("utf-8")) if raw_body else None
            result = upstream.request_json(method, rel_path, payload)
            encoded = json.dumps(result).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

    proxy_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeProxyHandler)
    proxy_thread = threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    proxy_thread.start()
    try:
        proxy_port = proxy_srv.server_address[1]
        monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy_port}")
        monkeypatch.setenv("NO_PROXY", "localhost,127.0.0.1")
        monkeypatch.setenv("SAFEYOLO_CARGO_SERVICE", "cargo-build")
        monkeypatch.setenv("SAFEYOLO_CARGO_SOURCE_ROOT", str(live_service["forge_root"]))
        monkeypatch.delenv("SAFEYOLO_CARGO_URL", raising=False)
        monkeypatch.delenv("SAFEYOLO_CARGO_TOKEN", raising=False)
        monkeypatch.chdir(wt)

        assert client.run(["check"]) == 0
        assert any(path.endswith("/gateway/services") for _, path, _ in proxied_requests)
        assert any(
            path == live_service["base_url"] + "/builds" and auth == "Bearer sgw_forge_token"
            for _, path, auth in proxied_requests
        )
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()
        proxy_thread.join(timeout=5.0)


def test_bwrap_command_includes_private_proc_and_ro_isolation(tmp_path):
    toolchain = tmp_path / "toolchain"
    cargo = toolchain / "bin/cargo"
    bwrap = tmp_path / "bin/bwrap"
    (toolchain / "lib").mkdir(parents=True)
    for exe in (cargo, bwrap):
        exe.parent.mkdir(parents=True, exist_ok=True)
        exe.write_text("#!/bin/sh\n", encoding="utf-8")
        exe.chmod(0o755)
    cargo_home = tmp_path / "cargo-home"
    cargo_home.mkdir()
    (cargo_home / ".package-cache").write_text("", encoding="utf-8")
    target = tmp_path / "target"
    scratch = tmp_path / "scratch"
    job_scratch = scratch / "job-build-123"
    artifacts = tmp_path / "artifacts"
    worktree = _make_worktree(tmp_path / "wt")
    for d in (target, scratch, job_scratch, artifacts):
        d.mkdir(exist_ok=True)

    cfg = service.BuildConfig(
        listen="127.0.0.1:7840",
        socket_path=None,
        volume=tmp_path,
        expected_filesystem=None,
        expected_device=None,
        reserve_bytes=1,
        cargo=cargo,
        target_dir=target,
        cargo_home=cargo_home,
        scratch_dir=scratch,
        artifacts_dir=artifacts,
        sandbox="bwrap",
        bwrap=bwrap,
        read_only_paths=(Path("/usr"),),
        cargo_home_writable_files=(".package-cache", ".global-cache"),
        cgroup_root=None,
        memory_bytes=1024,
        pids_max=32,
        timeout_seconds=60,
        max_output_bytes=1024,
        max_retained_jobs=10,
        max_artifacts=10,
        source_exclude=(".git",),
        env={},
        roles={"forge": service.RoleConfig("forge", "tok", (tmp_path,))},
    )
    cmd = service.build_sandbox_command(
        cfg,
        worktree,
        ["check", "--jobs=1"],
        {"CARGO_BUILD_JOBS": "1", "TMPDIR": str(job_scratch)},
        worktree_fd=42,
    )
    assert cmd[0] == str(bwrap)
    assert "--unshare-net" in cmd
    assert "--unshare-pid" in cmd
    assert "--remount-ro" in cmd
    proc_idx = cmd.index("--proc")
    assert cmd[proc_idx + 1] == "/proc"
    fd_idx = cmd.index("--ro-bind-fd")
    assert cmd[fd_idx + 1 : fd_idx + 3] == ["42", str(worktree)]
    assert str(toolchain) in cmd
    assert str(job_scratch) in cmd
    # Shared parent scratch_dir (holding messages_path) must NOT be bind-mounted writable.
    assert str(scratch) not in cmd
    assert str(cargo_home / ".package-cache") in cmd
    assert str(cargo_home / ".global-cache") not in cmd


def test_cgroup_guard_and_startup_reconciliation(tmp_path, monkeypatch):
    cgroup_root = tmp_path / "cgroup"
    cgroup_root.mkdir()
    stale = cgroup_root / "build-stale123"
    stale.mkdir()
    (stale / "cgroup.events").write_text("populated 0\nfrozen 0\n", encoding="utf-8")
    (stale / "cgroup.kill").write_text("0\n", encoding="utf-8")

    # Kernel cgroupfs allows rmdir() on a quiescent cgroup despite virtual control files.
    killed_dirs: list[Path] = []
    real_rmdir = Path.rmdir

    def fake_cgroup_rmdir(self: Path) -> None:
        if self.parent == cgroup_root:
            if (self / "cgroup.kill").exists():
                assert (self / "cgroup.kill").read_text(encoding="utf-8") == "1"
            killed_dirs.append(self)
            shutil.rmtree(self)
            return
        real_rmdir(self)

    monkeypatch.setattr(Path, "rmdir", fake_cgroup_rmdir)

    service.reconcile_cgroups(cgroup_root)
    assert not stale.exists()
    assert stale in killed_dirs

    # Exercise CgroupGuard.setup() control-file writes and rollback.
    guard = service.CgroupGuard(cgroup_root, "build-setup", 65536, 64, allow_missing_swap_max=True)
    procs_path = guard.setup()
    assert procs_path == guard.path / "cgroup.procs"
    assert (guard.path / "memory.max").read_text(encoding="utf-8") == "65536"
    assert (guard.path / "memory.oom.group").read_text(encoding="utf-8") == "1"
    assert (guard.path / "pids.max").read_text(encoding="utf-8") == "64"
    (guard.path / "cgroup.events").write_text("populated 0\n", encoding="utf-8")
    (guard.path / "cgroup.kill").write_text("0\n", encoding="utf-8")
    assert guard.kill_and_remove() is True
    assert not guard.path.exists()

    # Pre-5.14 fallback: when cgroup.kill is absent, kill_and_remove reads cgroup.procs.
    fallback_guard = service.CgroupGuard(cgroup_root, "build-fallback", 4096, 32, allow_missing_swap_max=True)
    fallback_guard.path.mkdir()
    (fallback_guard.path / "cgroup.procs").write_text("999999\n", encoding="utf-8")
    (fallback_guard.path / "cgroup.events").write_text("populated 0\n", encoding="utf-8")
    assert fallback_guard.kill_and_remove() is True
    assert not fallback_guard.path.exists()


@pytest.mark.skipif(shutil.which("cargo") is None or shutil.which("rustc") is None, reason="cargo/rustc unavailable")
def test_real_cargo_compile_test_and_cross_role_cache_reuse(tmp_path, monkeypatch, capfd):
    """End-to-end test compiling and running a real Rust crate through cargo-build-service."""
    real_cargo = Path(os.path.abspath(shutil.which("cargo")))
    ctx = _start_test_service(tmp_path, cargo_path=real_cargo)
    try:
        crate_toml = '[package]\nname = "tiny_demo"\nversion = "0.1.0"\nedition = "2021"\n'
        crate_lock = '# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = "tiny_demo"\nversion = "0.1.0"\n'
        crate_lib = (
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"
            "#[cfg(test)]\nmod tests {\n"
            "    #[test]\n    fn adds_numbers() { assert_eq!(super::add(2, 3), 5); }\n"
            "}\n"
        )
        for wt in (ctx["forge_root"] / "real-crate", ctx["lens_root"] / "real-crate-lens"):
            (wt / "src").mkdir(parents=True)
            (wt / ".git").write_text("gitdir: /unused\n", encoding="utf-8")
            (wt / "Cargo.toml").write_text(crate_toml, encoding="utf-8")
            (wt / "Cargo.lock").write_text(crate_lock, encoding="utf-8")
            (wt / "src/lib.rs").write_text(crate_lib, encoding="utf-8")

        monkeypatch.setenv("SAFEYOLO_CARGO_URL", ctx["base_url"])
        monkeypatch.setenv("SAFEYOLO_CARGO_TOKEN", "forge-secret-token")
        monkeypatch.setenv("SAFEYOLO_CARGO_SOURCE_ROOT", str(ctx["forge_root"]))
        monkeypatch.setenv("SAFEYOLO_CARGO_ARTIFACTS", str(tmp_path / "forge-bin-cache"))
        monkeypatch.delenv("SAFEYOLO_CARGO_SERVICE", raising=False)
        monkeypatch.delenv("SAFEYOLO_CARGO_ARTIFACTS_RO", raising=False)
        monkeypatch.chdir(ctx["forge_root"] / "real-crate")

        assert client.run(["test", "--lib", "--offline", "tests::adds_numbers", "--", "--exact"]) == 0
        out, err = capfd.readouterr()
        assert "test tests::adds_numbers ... ok" in out
        assert "built " in err

        # Lens runs the exact same test binary via cache reuse without recompiling.
        monkeypatch.setenv("SAFEYOLO_CARGO_TOKEN", "lens-secret-token")
        monkeypatch.setenv("SAFEYOLO_CARGO_SOURCE_ROOT", str(ctx["lens_root"]))
        monkeypatch.setenv("SAFEYOLO_CARGO_ARTIFACTS", str(tmp_path / "lens-bin-cache"))
        monkeypatch.chdir(ctx["lens_root"] / "real-crate-lens")

        assert client.run(["test", "--lib", "--offline", "tests::adds_numbers", "--", "--exact"]) == 0
        out, err = capfd.readouterr()
        assert "test tests::adds_numbers ... ok" in out
        assert "reused " in err
    finally:
        _stop_test_service(ctx)


def test_gateway_service_yaml_template_is_valid():
    ref_root = str(ROOT / "tests/reference")
    if ref_root not in sys.path:
        sys.path.insert(0, ref_root)
    from safeyolo.core.service_loader import ServiceDefinition

    doc = yaml.safe_load(SERVICE_YAML.read_text(encoding="utf-8"))
    parsed = ServiceDefinition.from_dict(doc)
    assert parsed.schema_version == 1
    assert parsed.name == "cargo-build"
    assert parsed.auth is not None
    assert parsed.auth.type == "bearer"
    assert parsed.auth.allow_http is True
    assert doc["endpoints"]["api"]["credential"] == "inject"
    routes = {(r.path, tuple(r.methods)) for r in parsed.capabilities["build"].routes}
    assert ("/health", ("GET",)) in routes
    assert ("/builds", ("POST",)) in routes
    assert ("/builds/*", ("GET",)) in routes
    assert ("/builds/*/output", ("GET",)) in routes
    assert ("/builds/*/cancel", ("POST",)) in routes
    assert ("/artifacts/*/*", ("GET",)) in routes


def test_safe_formatting_and_help_use_the_existing_local_toolchain(tmp_path):
    shim = tmp_path / ".mise/shims/cargo"
    shim.parent.mkdir(parents=True)
    shim.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\"\n", encoding="utf-8")
    shim.chmod(0o700)
    for arguments in [
        ["fmt", "--check"],
        ["test", "--help"],
        ["test", "-h"],
        ["test", "--help", "--", "--help"],
        ["+stable", "--version"],
    ]:
        result = subprocess.run(
            ["sh", str(ROOT / "contrib/cargo-managed.sh"), *arguments],
            env={**os.environ, "HOME": str(tmp_path)},
            text=True,
            capture_output=True,
        )
        assert result.returncode == 0
        assert result.stdout.splitlines() == arguments


@pytest.mark.parametrize(
    "command,arguments",
    [
        ("rustc", ["source.rs"]),
        ("rustc", ["--version"]),
        ("rustdoc", ["source.rs"]),
        ("rustdoc", ["--help"]),
        ("rust-lld", ["source.o"]),
        ("rust-lld", ["--version"]),
    ],
)
def test_direct_rust_commands_give_service_instruction_without_starting_tools(tmp_path, command, arguments):
    entry = tmp_path / command
    entry.symlink_to(ROOT / "contrib/cargo-managed.sh")
    tools = tmp_path / "tools"
    tools.mkdir()
    marker = tmp_path / "tool-started"
    for name in ("cargo", "rustc", "rustdoc", "rust-lld", "python3"):
        tool = tools / name
        tool.write_text('#!/bin/sh\n: > "$TOOL_STARTED"\nexit 99\n', encoding="utf-8")
        tool.chmod(0o700)
    result = subprocess.run(
        [str(entry), *arguments],
        env={**os.environ, "HOME": str(tmp_path), "PATH": str(tools), "TOOL_STARTED": str(marker)},
        text=True,
        capture_output=True,
    )
    assert result.returncode == 69
    assert result.stdout == ""
    assert "managed build service" in result.stderr
    assert "cargo build, cargo check, cargo clippy or cargo test" in result.stderr
    assert not marker.exists()


@pytest.mark.parametrize("toolchain", [[], ["+stable"]])
@pytest.mark.parametrize("help_argument", ["-h", "--help"])
def test_test_binary_help_uses_the_managed_route(tmp_path, toolchain, help_argument):
    shim = tmp_path / ".mise/shims/cargo"
    shim.parent.mkdir(parents=True)
    shim.write_text("#!/bin/sh\nprintf 'local Cargo route\\n'\n", encoding="utf-8")
    shim.chmod(0o700)
    managed = tmp_path / "managed.py"
    managed.write_text("import json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="utf-8")
    arguments = [*toolchain, "test", "--lib", "selected_test", "--", help_argument]
    result = subprocess.run(
        ["sh", str(ROOT / "contrib/cargo-managed.sh"), *arguments],
        env={**os.environ, "HOME": str(tmp_path), "SAFEYOLO_CARGO_CLIENT": str(managed)},
        text=True,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == json.dumps(arguments)


def test_source_selection_and_unsupported_execution_fail_before_submission(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="SAFEYOLO_CARGO_SOURCE_ROOT"):
        client.build_arguments(["build"], tmp_path / "another-source")
    for arguments in [["run"], ["test", "--doc"], ["test"]]:
        with pytest.raises(ValueError):
            client.build_arguments(arguments, tmp_path)


def test_cli_check_mode_validates_config_and_exits_zero(live_service):
    result = subprocess.run(
        [sys.executable, str(SERVER_SOURCE), "--config", str(live_service["config_path"]), "--check"],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    summary = json.loads(result.stdout)
    assert summary["status"] == "ok"
    assert summary["roles"] == ["forge", "lens"]
    assert stat.S_IMODE(SERVER_SOURCE.stat().st_mode) & 0o111 != 0


def test_client_subdir_manifest_lookup_short_m_filter_order_and_plus_toolchain(tmp_path, monkeypatch):
    wt = _make_worktree(tmp_path / "wt")
    nested_src = wt / "proxy/src/nested"
    nested_src.mkdir(parents=True)
    monkeypatch.chdir(nested_src)

    subpath, cargo_args, test_args, run_tests = client.build_arguments(["check"], tmp_path)
    assert subpath == "wt"
    assert cargo_args == ["check", "--manifest-path", "proxy/Cargo.toml"]
    assert test_args == []
    assert run_tests is False

    # Short -m manifest flag, clustered -vp, and multiple positional test filters preserve order.
    monkeypatch.chdir(wt)
    subpath, cargo_args, test_args, run_tests = client.build_arguments(
        ["test", "--lib", "-m", "proxy/Cargo.toml", "-vp", "proxy", "first_filter", "second_filter", "--", "--exact"],
        tmp_path,
    )
    assert cargo_args == ["test", "--lib", "-m", "proxy/Cargo.toml", "-vp", "proxy"]
    assert test_args == ["first_filter", "second_filter", "--exact"]
    assert run_tests is True

    # -m= attached empty value must be rejected, not consume the next flag.
    with pytest.raises(ValueError, match="empty"):
        client.build_arguments(["check", "-m=", "--config=/etc/hosts"], tmp_path)

    # +toolchain fails cleanly with an actionable message.
    with pytest.raises(ValueError, match="pinned toolchain"):
        client.build_arguments(["+stable", "test", "--lib"], tmp_path)


def test_timeout_utf8_output_pagination_and_http_411_413(tmp_path):
    ctx = _start_test_service(
        tmp_path,
        timeout_seconds=1,
        max_output_bytes=20,
        extra_env={"FAKE_CARGO_DELAY": "5.0"},
    )
    try:
        wt = _make_worktree(ctx["forge_root"] / "wt")
        # Create a dummy file matching a forbidden flag to verify -m= cannot smuggle it past validation.
        (wt / "--config=/etc").mkdir(parents=True)
        (wt / "--config=/etc/hosts").write_text("", encoding="utf-8")
        forge = client.BuildClient(ctx["base_url"], "forge-secret-token")
        for smuggle in (["check", "-m=", "--config=/etc/hosts"], ["check", "-vm=", "--config=/etc/hosts"]):
            with pytest.raises(client.BuildServiceError, match="400"):
                forge.request_json("POST", "/builds", {"subpath": "wt", "cargo_args": smuggle})

        # Timeout terminates the slow build cleanly.
        job = forge.request_json("POST", "/builds", {"subpath": "wt", "cargo_args": ["check"]})
        final = client.wait_for_job(forge, job["job_id"])
        assert final["state"] == "failed"
        assert final["detail"] == "timeout"

        # Multi-byte UTF-8 diagnostics paginate cleanly without U+FFFD splits, honor max_output_bytes,
        # and do not splice subsequent chunks after truncation.
        raw_job = ctx["queue"]._jobs[job["job_id"]]
        raw_job._output.clear()
        raw_job.output_truncated = False
        ctx["queue"]._append_output(raw_job, "──▶ error ──▶ more bytes".encode())
        assert raw_job.output_truncated is True
        truncated_len = len(raw_job._output)
        ctx["queue"]._append_output(raw_job, b"Z")
        assert len(raw_job._output) == truncated_len
        role = ctx["config"].roles["forge"]
        page1 = ctx["queue"].get_output(role, job["job_id"], offset=0, limit=4)
        page2 = ctx["queue"].get_output(role, job["job_id"], offset=page1["next_offset"], limit=64)
        assert "\ufffd" not in page1["text"]
        assert "\ufffd" not in page2["text"]
        assert (page1["text"] + page2["text"]).startswith("──▶")

        # HTTP 411 for Transfer-Encoding without Content-Length, and HTTP 413 for oversized body.
        host, port = ctx["server"].server_address
        import http.client as http_client

        conn = http_client.HTTPConnection(host, port, timeout=5)
        try:
            conn.request(
                "POST",
                "/builds",
                headers={
                    "Authorization": "Bearer forge-secret-token",
                    "Transfer-Encoding": "chunked",
                },
            )
            resp = conn.getresponse()
            assert resp.status == 411
            resp.read()
        finally:
            conn.close()

        conn = http_client.HTTPConnection(host, port, timeout=5)
        try:
            conn.request(
                "POST",
                "/builds",
                headers={
                    "Authorization": "Bearer forge-secret-token",
                    "Content-Length": str(1024 * 1024),
                },
            )
            resp = conn.getresponse()
            assert resp.status == 413
            resp.read()
        finally:
            conn.close()
    finally:
        _stop_test_service(ctx)


def test_wait_for_job_sends_single_cancel_on_keyboard_interrupt():
    calls: list[tuple[str, str]] = []

    class FakeClient:
        def request_json(self, method: str, path: str, payload=None, timeout=60.0):
            calls.append((method, path))
            if method == "GET":
                raise KeyboardInterrupt()
            return {"job_id": "build-abc", "state": "cancelled"}

    with pytest.raises(KeyboardInterrupt):
        client.wait_for_job(FakeClient(), "build-abc")  # type: ignore[arg-type]
    assert calls == [("GET", "/builds/build-abc"), ("POST", "/builds/build-abc/cancel")]


def test_queued_worktree_symlink_swap_and_unreadable_file_do_not_wedge_slot(tmp_path):
    ctx = _start_test_service(tmp_path, extra_env={"FAKE_CARGO_DELAY": "0.6"})
    try:
        _make_worktree(ctx["forge_root"] / "blocker", "pub fn a() {}\n")
        victim = _make_worktree(ctx["forge_root"] / "swap-me", "pub fn b() {}\n")
        unreadable_wt = _make_worktree(ctx["forge_root"] / "unreadable", "pub fn u() {}\n")
        secret = _make_worktree(ctx["lens_root"] / "lens-secret", "pub fn s() {}\n")

        forge = client.BuildClient(ctx["base_url"], "forge-secret-token")
        lens = client.BuildClient(ctx["base_url"], "lens-secret-token")
        job1 = forge.request_json("POST", "/builds", {"subpath": "blocker", "cargo_args": ["check"]})
        job2 = forge.request_json("POST", "/builds", {"subpath": "swap-me", "cargo_args": ["check"]})
        job3 = forge.request_json("POST", "/builds", {"subpath": "unreadable", "cargo_args": ["check"]})

        # Swap job2's queued worktree for a symlink to Lens's worktree, and make job3's file unreadable.
        shutil.rmtree(victim)
        victim.symlink_to(secret)
        bad_file = unreadable_wt / "unreadable.rs"
        bad_file.write_text("pub fn blocked() {}\n", encoding="utf-8")
        bad_file.chmod(0o000)
        try:
            final1 = client.wait_for_job(forge, job1["job_id"])
            final2 = client.wait_for_job(forge, job2["job_id"])
            final3 = client.wait_for_job(forge, job3["job_id"])
            assert final1["state"] == "completed"
            assert final2["state"] == "failed"
            assert "symlink" in final2["detail"]
            assert final3["state"] == "failed"
            assert "worktree read error" in final3["detail"]

            # The shared build slot must remain healthy and serve Lens's next build.
            health = lens.request_json("GET", "/health")
            assert health["status"] == "ok"
            assert health["slot_ok"] is True
            lens_job = lens.request_json("POST", "/builds", {"subpath": "lens-secret", "cargo_args": ["check"]})
            assert client.wait_for_job(lens, lens_job["job_id"])["state"] == "completed"
        finally:
            bad_file.chmod(0o644)
    finally:
        _stop_test_service(ctx)


def _bwrap_userns_available() -> bool:
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return False
    probe = subprocess.run(
        [bwrap, "--ro-bind", "/", "/", "--unshare-user", "--unshare-pid", "--unshare-net", "--proc", "/proc", "--dev", "/dev", "--", "true"],
        capture_output=True,
        check=False,
    )
    return probe.returncode == 0


@pytest.mark.skipif(
    not _bwrap_userns_available() or shutil.which("cargo") is None,
    reason="bubblewrap userns sandbox or cargo unavailable in this container",
)
def test_real_bwrap_sandbox_compilation(tmp_path, monkeypatch):
    real_cargo = Path(os.path.abspath(shutil.which("cargo")))
    ctx = _start_test_service(tmp_path, cargo_path=real_cargo, sandbox="bwrap")
    try:
        wt = ctx["forge_root"] / "bwrap-crate"
        (wt / "src").mkdir(parents=True)
        (wt / ".git").write_text("gitdir: /unused\n", encoding="utf-8")
        (wt / "Cargo.toml").write_text('[package]\nname = "bw"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
        (wt / "Cargo.lock").write_text('# This file is automatically @generated by Cargo.\nversion = 4\n\n[[package]]\nname = "bw"\nversion = "0.1.0"\n', encoding="utf-8")
        (wt / "src/lib.rs").write_text("pub fn ok() -> bool { true }\n", encoding="utf-8")
        forge = client.BuildClient(ctx["base_url"], "forge-secret-token")
        job = forge.request_json("POST", "/builds", {"subpath": "bwrap-crate", "cargo_args": ["test", "--lib"]})
        final = client.wait_for_job(forge, job["job_id"])
        assert final["state"] == "completed", final
    finally:
        _stop_test_service(ctx)


def test_default_excludes_skip_python_venvs_and_caches_with_external_symlinks(tmp_path):
    wt = _make_worktree(tmp_path / "wt")
    for venv_dir in (wt / ".venv/bin", wt / "cli/.venv/bin", wt / "tools/acceptance/.venv/bin"):
        venv_dir.mkdir(parents=True)
        (venv_dir / "python").symlink_to(sys.executable)
    for cache_dir in (wt / ".pytest_cache/v", wt / ".ruff_cache/0.1"):
        cache_dir.mkdir(parents=True)
        (cache_dir / "entry").write_text("cached\n", encoding="utf-8")

    sha1, cacheable1 = service.hash_source_tree_checked(wt, service.DEFAULT_EXCLUDES)
    assert cacheable1 is True

    (wt / ".venv/extra").write_text("ignored\n", encoding="utf-8")
    (wt / ".pytest_cache/v/entry").write_text("mutated\n", encoding="utf-8")
    (wt / ".ruff_cache/0.1/entry").write_text("mutated\n", encoding="utf-8")
    sha2, cacheable2 = service.hash_source_tree_checked(wt, service.DEFAULT_EXCLUDES)
    assert cacheable2 is True
    assert sha2 == sha1

    # An external symlink outside excluded directories must still prevent shared caching.
    (wt / "proxy/external-link").symlink_to(sys.executable)
    _sha3, cacheable3 = service.hash_source_tree_checked(wt, service.DEFAULT_EXCLUDES)
    assert cacheable3 is False


@pytest.mark.parametrize("excluded_prefix", PYTHON_ENVIRONMENT_AND_CACHE_PATHS)
@pytest.mark.parametrize("directory_link", [False, True])
def test_included_source_links_into_excluded_paths_preserve_source_identity(
    tmp_path, excluded_prefix, directory_link,
):
    wt = _make_worktree(tmp_path / "wt")
    excluded_dir = wt / excluded_prefix
    excluded_dir.mkdir(parents=True)
    implementation = excluded_dir / "implementation.rs"
    implementation.write_text("pub fn value() -> u32 { 1 }\n", encoding="utf-8")
    link = wt / "proxy/linked-source" if directory_link else wt / "proxy/lib.rs"
    link.unlink(missing_ok=True)
    target = excluded_dir if directory_link else implementation
    link.symlink_to(os.path.relpath(target, link.parent), target_is_directory=directory_link)

    first_sha, first_cacheable = service.hash_source_tree_checked(wt, service.DEFAULT_EXCLUDES)
    implementation.write_text("pub fn value() -> u32 { 2 }\n", encoding="utf-8")
    second_sha, second_cacheable = service.hash_source_tree_checked(wt, service.DEFAULT_EXCLUDES)
    assert not (first_cacheable and second_cacheable) or first_sha != second_sha


def test_source_link_through_excluded_alias_preserves_source_identity(tmp_path):
    wt = _make_worktree(tmp_path / "wt")
    (wt / ".venv").mkdir()
    (wt / "proxy/first.rs").write_text("pub fn value() -> u32 { 1 }\n", encoding="utf-8")
    (wt / "proxy/second.rs").write_text("pub fn value() -> u32 { 2 }\n", encoding="utf-8")
    alias = wt / ".venv/current.rs"
    alias.symlink_to("../proxy/first.rs")
    (wt / "proxy/lib.rs").unlink()
    (wt / "proxy/lib.rs").symlink_to("../.venv/current.rs")

    first_sha, first_cacheable = service.hash_source_tree_checked(wt, service.DEFAULT_EXCLUDES)
    alias.unlink()
    alias.symlink_to("../proxy/second.rs")
    second_sha, second_cacheable = service.hash_source_tree_checked(wt, service.DEFAULT_EXCLUDES)
    assert not (first_cacheable and second_cacheable) or first_sha != second_sha


def test_included_source_link_remains_cacheable_when_target_is_hashed(tmp_path):
    wt = _make_worktree(tmp_path / "wt")
    implementation = wt / "proxy/implementation.rs"
    (wt / "proxy/lib.rs").rename(implementation)
    (wt / "proxy/lib.rs").symlink_to("implementation.rs")

    first_sha, first_cacheable = service.hash_source_tree_checked(wt, service.DEFAULT_EXCLUDES)
    implementation.write_text("pub fn value() -> u32 { 2 }\n", encoding="utf-8")
    second_sha, second_cacheable = service.hash_source_tree_checked(wt, service.DEFAULT_EXCLUDES)
    assert first_cacheable and second_cacheable
    assert first_sha != second_sha


@pytest.mark.parametrize("link_target", ["missing.rs", "lib.rs"])
def test_unresolved_source_links_are_not_cacheable(tmp_path, link_target):
    wt = _make_worktree(tmp_path / "wt")
    link = wt / "proxy/lib.rs"
    link.unlink()
    link.symlink_to(link_target)

    _sha, cacheable = service.hash_source_tree_checked(wt, service.DEFAULT_EXCLUDES)
    assert cacheable is False


def test_source_link_cycle_runtime_error_disables_shared_cache(tmp_path, monkeypatch):
    wt = _make_worktree(tmp_path / "wt")
    link = wt / "proxy/lib.rs"
    link.unlink()
    link.symlink_to("lib.rs")
    original_resolve = Path.resolve

    def resolve(path, *args, **kwargs):
        if path == link:
            # Python 3.12 reports a cyclic link with RuntimeError.
            raise RuntimeError(f"Symlink loop from {path}")
        return original_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", resolve)
    _sha, cacheable = service.hash_source_tree_checked(wt, service.DEFAULT_EXCLUDES)
    assert cacheable is False


@pytest.mark.parametrize("excluded_prefix", PYTHON_ENVIRONMENT_AND_CACHE_PATHS)
def test_service_rebuilds_changed_source_linked_into_excluded_paths(tmp_path, excluded_prefix):
    # The controlled producer returns the linked source bytes as its artifact.
    cargo_path = tmp_path / "source-cargo"
    script_body = FAKE_CARGO_SCRIPT.replace("#!/usr/bin/env python3", f"#!{sys.executable}", 1)
    script_body = script_body.replace(
        'binary.write_text(body, encoding="utf-8")',
        'binary.write_bytes((Path.cwd() / "proxy/lib.rs").read_bytes())',
    )
    cargo_path.write_text(script_body, encoding="utf-8")
    cargo_path.chmod(0o755)
    ctx = _start_test_service(tmp_path, cargo_path=cargo_path)
    try:
        wt = _make_worktree(ctx["forge_root"] / "linked-source")
        implementation = wt / excluded_prefix / "implementation.rs"
        implementation.parent.mkdir(parents=True)
        (wt / "proxy/lib.rs").unlink()
        (wt / "proxy/lib.rs").symlink_to(os.path.relpath(implementation, wt / "proxy"))
        forge = client.BuildClient(ctx["base_url"], "forge-secret-token")

        for value in (1, 2):
            source = f"pub fn value() -> u32 {{ {value} }}\n".encode()
            implementation.write_bytes(source)
            job = forge.request_json("POST", "/builds", {"subpath": "linked-source", "cargo_args": ["build"]})
            final = client.wait_for_job(forge, job["job_id"])
            assert final["state"] == "completed", final
            artifact = final["artifacts"][0]
            downloaded = tmp_path / f"artifact-{value}"
            forge.download_to(artifact["url"], downloaded, artifact["bytes"], artifact["sha256"])
            assert downloaded.read_bytes() == source
            assert final["reused"] is False

        assert len((ctx["state_dir"] / "invocations.jsonl").read_text().splitlines()) == 2
    finally:
        _stop_test_service(ctx)


def test_cgroup_peak_memory_recorded_in_job_receipt_and_client_output(tmp_path, monkeypatch, capfd):
    cgroup_root = tmp_path / "cgroup"
    cgroup_root.mkdir()
    real_rmdir = Path.rmdir

    def fake_cgroup_rmdir(self: Path) -> None:
        if self.parent == cgroup_root:
            shutil.rmtree(self)
            return
        real_rmdir(self)

    monkeypatch.setattr(Path, "rmdir", fake_cgroup_rmdir)

    # Direct CgroupGuard unit checks: valid peak, missing peak, malformed/negative peak.
    valid = service.CgroupGuard(cgroup_root, "build-peak", 65536, 64, allow_missing_swap_max=True)
    valid.setup()
    (valid.path / "cgroup.events").write_text("populated 0\n", encoding="utf-8")
    (valid.path / "cgroup.kill").write_text("0\n", encoding="utf-8")
    (valid.path / "memory.peak").write_text("536870912\n", encoding="utf-8")
    assert valid.kill_and_remove() is True
    assert valid.peak_memory_bytes == 536870912

    for name, raw_peak in (("build-absent", None), ("build-bad", "not-a-number\n"), ("build-neg", "-5\n")):
        guard = service.CgroupGuard(cgroup_root, name, 65536, 64, allow_missing_swap_max=True)
        guard.setup()
        (guard.path / "cgroup.events").write_text("populated 0\n", encoding="utf-8")
        (guard.path / "cgroup.kill").write_text("0\n", encoding="utf-8")
        if raw_peak is not None:
            (guard.path / "memory.peak").write_text(raw_peak, encoding="utf-8")
        assert guard.kill_and_remove() is True
        assert guard.peak_memory_bytes is None

    # End-to-end through BuildQueue, receipt.json, and cargo-managed.py stderr (success and failure).
    real_setup = service.CgroupGuard.setup

    def fake_setup(self) -> Path:
        procs_path = real_setup(self)
        (self.path / "cgroup.events").write_text("populated 0\n", encoding="utf-8")
        (self.path / "cgroup.kill").write_text("0\n", encoding="utf-8")
        (self.path / "memory.peak").write_text("1073741824\n", encoding="utf-8")
        return procs_path

    monkeypatch.setattr(service.CgroupGuard, "setup", fake_setup)

    ok_dir = tmp_path / "ok"
    ok_dir.mkdir()
    ctx = _start_test_service(ok_dir, cgroup_root=cgroup_root, allow_missing_swap_max=True)
    try:
        wt = _make_worktree(ctx["forge_root"] / "wt-peak")
        monkeypatch.setenv("SAFEYOLO_CARGO_URL", ctx["base_url"])
        monkeypatch.setenv("SAFEYOLO_CARGO_TOKEN", "forge-secret-token")
        monkeypatch.setenv("SAFEYOLO_CARGO_SOURCE_ROOT", str(ctx["forge_root"]))
        monkeypatch.setenv("SAFEYOLO_CARGO_ARTIFACTS", str(tmp_path / "worker-cache"))
        monkeypatch.delenv("SAFEYOLO_CARGO_SERVICE", raising=False)
        monkeypatch.delenv("SAFEYOLO_CARGO_ARTIFACTS_RO", raising=False)
        monkeypatch.chdir(wt)

        assert client.run(["build"]) == 0
        _out, err = capfd.readouterr()
        assert "; peak 1024.0 MiB" in err

        jobs = list(ctx["queue"]._jobs.values())
        assert len(jobs) == 1
        job_dict = jobs[0].to_dict()
        assert job_dict["peak_memory_bytes"] == 1073741824

        receipt = json.loads((ctx["artifacts_dir"] / job_dict["cache_key"] / "receipt.json").read_text(encoding="utf-8"))
        assert receipt["peak_memory_bytes"] == 1073741824
    finally:
        _stop_test_service(ctx)

    fail_dir = tmp_path / "fail"
    fail_dir.mkdir()
    fail_ctx = _start_test_service(
        fail_dir,
        cgroup_root=cgroup_root,
        allow_missing_swap_max=True,
        extra_env={"FAKE_CARGO_FAIL": "1"},
    )
    try:
        wt_fail = _make_worktree(fail_ctx["forge_root"] / "wt-fail")
        monkeypatch.setenv("SAFEYOLO_CARGO_URL", fail_ctx["base_url"])
        monkeypatch.setenv("SAFEYOLO_CARGO_SOURCE_ROOT", str(fail_ctx["forge_root"]))
        monkeypatch.chdir(wt_fail)

        assert client.run(["build"]) == 101
        _out, err = capfd.readouterr()
        assert "; peak 1024.0 MiB" in err
        fail_jobs = list(fail_ctx["queue"]._jobs.values())
        assert fail_jobs[0].to_dict()["peak_memory_bytes"] == 1073741824
    finally:
        _stop_test_service(fail_ctx)
