"""KFENCE configuration must remain distinct from observed kernel activation."""
import errno
import json
import os
import pty
import subprocess
import tomllib

from tests import test_guest_acquisition as acquisition

native_cli = acquisition.native_cli


def configured(tmp_path):
    root = tmp_path / "instance"
    root.mkdir()
    workspace = tmp_path / "work"
    workspace.mkdir()
    (root / "config.toml").write_text("policy_file = 'policy.toml'\n")
    (root / "policy.toml").write_text(
        f"[agents.work]\nagent_id = 'ag-kfence'\nfolder = '{workspace}'\n"
    )
    return root


def invoke(binary, root, *args):
    return subprocess.run([str(binary), "--instance-dir", str(root), *args],
                          capture_output=True, text=True, timeout=20)


def test_saved_sampling_selection_is_not_running_activation(native_cli, tmp_path):
    root = configured(tmp_path)
    initial = invoke(native_cli, root, "agent", "diagnostics", "work", "--json")
    assert initial.returncode == 0, initial.stderr
    assert json.loads(initial.stdout)["kfence"]["selected_sample_interval_ms"] is None
    changed = invoke(native_cli, root, "agent", "configure", "work",
                     "--kfence-sample-interval-ms", "100", "--json")
    assert changed.returncode == 0, changed.stderr
    saved = json.loads(changed.stdout)
    assert saved["configuration"]["kfence_sample_interval_ms"] == 100
    assert "next sandbox start" in saved["scope"]
    policy = root / "policy.toml"
    assert tomllib.loads(policy.read_text())["agents"]["work"]["kfence_sample_interval_ms"] == 100
    current = invoke(native_cli, root, "agent", "diagnostics", "work", "--json")
    assert current.returncode == 0, current.stderr
    observed = json.loads(current.stdout)["kfence"]
    assert observed["selected_sample_interval_ms"] == 100
    assert observed["state"] == "not_applicable"  # Linux gVisor does not boot this kernel.
    assert "host kernel" in observed["reason"]
    before = policy.read_bytes()
    invalid = invoke(native_cli, root, "agent", "configure", "work",
                     "--kfence-sample-interval-ms", "-1")
    assert invalid.returncode != 0
    assert policy.read_bytes() == before


def test_human_terminal_reports_saved_scope_and_observation_limit(native_cli, tmp_path):
    root = configured(tmp_path)
    master, slave = pty.openpty()
    child = None
    try:
        child = subprocess.Popen([str(native_cli), "--instance-dir", str(root),
                                  "agent", "configure", "work", "--kfence-sample-interval-ms", "0"],
                                 stdin=subprocess.DEVNULL, stdout=slave, stderr=slave)
        os.close(slave)
        slave = -1
        child.wait(timeout=20)
        chunks = []
        while True:
            try:
                chunk = os.read(master, 65536)
            except OSError as error:
                if error.errno == errno.EIO:  # A closed Linux PTY reports EIO after its final bytes.
                    break
                raise
            if not chunk:
                break
            chunks.append(chunk)
        text = b"".join(chunks).decode()
        assert child.returncode == 0, text
        assert "next sandbox start" in text
        assert "KFENCE selected interval (ms; next VZ boot): 0" in text
    finally:
        if child is not None and child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        os.close(master)
        if slave != -1:
            os.close(slave)
    observed = invoke(native_cli, root, "agent", "diagnostics", "work")
    assert observed.returncode == 0, observed.stderr
    assert "KFENCE running state: not applicable" in observed.stdout
