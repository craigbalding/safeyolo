"""Run the installed setup helper; no provider or model result is claimed."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
BINARY = Path(os.environ.get("SAFEYOLO_NATIVE_ARTIFACTS", REPO / "proxy/target/release")) / "safeyolo-coord"


def environment(home):
    return {**os.environ, "HOME": str(home), "SAFEYOLO_HOST_GENERATION": "a" * 32,
            "SAFEYOLO_CLIENT_LAUNCH_ID": "launch-" + "b" * 32}


def test_setup_reports_immediately_and_during_a_quiet_download(tmp_path):
    started = time.monotonic()
    with subprocess.Popen([str(BINARY), "client-setup", "pi", "download", "--", "/bin/sh", "-c",
                           "printf 'package.tgz\\n'; printf 'sgw_private-test-value' >&2; sleep 6"],
                          env=environment(tmp_path), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True) as process:
        first = process.stderr.readline()
        assert time.monotonic() - started < 2, first
        assert "downloading" in first and "0s" in first
        stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 0
    assert stdout == "package.tgz\n"
    assert "5s" in stderr and "cause is unknown" in stderr
    assert "no request is retried" in stderr
    assert "sgw_private-test-value" not in first + stderr
    assert "opening the client" not in stderr
    history = json.loads((tmp_path / ".safeyolo-client-events.json").read_text())
    assert history["events"][-1]["stage"] == "package_download"


@pytest.mark.parametrize("stage", ["runtime", "download", "integrity", "install", "gateway", "readiness"])
def test_failed_stage_has_recovery_without_secret_output_or_false_readiness(tmp_path, stage):
    auth = tmp_path / "auth.json"
    auth.write_text('private-user-state\n')
    result = subprocess.run([str(BINARY), "client-setup", "pi", stage, "--", "/bin/sh", "-c",
                             "printf 'sgw_private-test-value' >&2; exit 17"],
                            env=environment(tmp_path), capture_output=True, text=True, timeout=5)
    assert result.returncode != 0 and result.stdout == ""
    assert f"pi {stage} failed" in result.stderr
    assert "17" in result.stderr and "repeat launch for the same agent" in result.stderr
    assert "sgw_private-test-value" not in result.stderr
    assert "setup verified" not in result.stderr
    assert auth.read_text() == 'private-user-state\n'
    assert json.loads((tmp_path / ".safeyolo-client-events.json").read_text())["events"][-1]["stage"] == "setup_failed"


@pytest.mark.parametrize("interruption", [signal.SIGINT, signal.SIGTERM])
def test_interrupted_setup_stops_its_children_and_preserves_retry_inputs(tmp_path, interruption):
    receipt = tmp_path / "child.pid"
    retained = tmp_path / "verified-package"
    retained.write_text("verified bytes\n")
    with subprocess.Popen([str(BINARY), "client-setup", "pi", "install", "--", "/bin/sh", "-c",
                           'sleep 60 & printf "%s" "$!" > "$1"; wait', "fixture", str(receipt)],
                          env=environment(tmp_path), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True) as process:
        deadline = time.monotonic() + 5
        while not receipt.exists():
            assert process.poll() is None
            assert time.monotonic() < deadline
            time.sleep(0.01)
        process.send_signal(interruption)
        stdout, stderr = process.communicate(timeout=8)
    assert process.returncode == 128 + interruption
    assert "interrupted" in stderr and "resume setup" in stderr
    assert stdout == "" and retained.read_text() == "verified bytes\n"
    child = int(receipt.read_text())
    status = subprocess.run(["ps", "-o", "stat=", "-p", str(child)], capture_output=True, text=True)
    assert not status.stdout.strip() or status.stdout.strip().startswith("Z"), status.stdout


def test_unknown_setup_stage_cannot_execute_a_command(tmp_path):
    result = subprocess.run([str(BINARY), "client-setup", "pi", "unknown", "--", "/usr/bin/touch", str(tmp_path / "effect")],
                            env=environment(tmp_path), capture_output=True, text=True, timeout=5)
    assert result.returncode != 0 and not (tmp_path / "effect").exists()
