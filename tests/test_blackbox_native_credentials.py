"""Retained and current native credential input contracts and secret confinement."""

import json
import stat
import subprocess
import tomllib
from pathlib import Path

import pytest

from tests.blackbox import native_credentials


@pytest.mark.parametrize("storage_help_path", [None, ("credentials", "add"), ("credentials",)])
@pytest.mark.parametrize("write_exit", [0, 1])
def test_credential_setup_selects_supported_storage_before_one_private_write(
        tmp_path, monkeypatch, capsys, storage_help_path, write_exit):
    binary = tmp_path / "safeyolo"
    data = tmp_path / "instance/data"
    secrets = {"--value-file": "synthetic-access", "--refresh-token-file": "synthetic-refresh",
               "--client-secret-file": "synthetic-client-secret"}
    writes = []
    inputs = []
    storage_option = storage_help_path is not None

    def run(command, **kwargs):
        if command[1:] == ["--version"]:
            output = "safeyolo 0.1.0 commit=selected profile=production"
        elif command[-1] == "--help":
            assert tuple(command[1:-1]) in (("credentials", "add"), ("credentials",))
            assert not data.exists()
            output = "credentials add NAME"
            if tuple(command[1:-1]) == storage_help_path:
                output += " [--storage local|passphrase]"
        else:
            writes.append(command)
            assert ("--storage" in command) == storage_option
            if storage_option:
                assert command[command.index("--storage") + 1] == "local"
            root = Path(command[command.index("--instance-dir") + 1])
            inputs.append(root)
            assert root.parent == data.parent and not root.is_relative_to(data)
            assert stat.S_IMODE(root.stat().st_mode) == 0o700
            assert tomllib.loads((root / "config.toml").read_text())["data_dir"] == str(data.resolve())
            for flag, value in secrets.items():
                path = Path(command[command.index(flag) + 1])
                assert path.parent == root and path.read_text() == value
                assert stat.S_IMODE(path.stat().st_mode) == 0o600
                assert all(value not in argument for argument in command)
            for flag, value in (("--type", "oauth2"), ("--token-url", "http://127.0.0.1/oauth/token"),
                                ("--client-id", "fixture"), ("--expires-at", "2020-01-01T00:00:00+00:00")):
                assert command[command.index(flag) + 1] == value
            return subprocess.CompletedProcess(command, write_exit, json.dumps(secrets).encode(), b"private child error")
        return subprocess.CompletedProcess(command, 0, output, "")

    monkeypatch.setattr(native_credentials.subprocess, "run", run)

    def store():
        native_credentials.store_credential(
            data, "contract-secret", secrets["--value-file"], kind="oauth2",
            refresh_token=secrets["--refresh-token-file"], client_secret=secrets["--client-secret-file"],
            token_url="http://127.0.0.1/oauth/token", client_id="fixture",
            expires_at="2020-01-01T00:00:00+00:00", binary=binary)

    if write_exit:
        with pytest.raises(RuntimeError, match="Native synthetic credential setup exited 1") as error:
            store()
        assert all(value not in str(error.value) for value in secrets.values())
        assert "private child error" not in str(error.value)
    else:
        store()
    assert len(writes) == 1
    assert all(not root.exists() for root in inputs)
    assert capsys.readouterr() == ("", "")


def test_credential_setup_help_failure_stops_before_writing(tmp_path, monkeypatch):
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        if command[1:] == ["--version"]:
            return subprocess.CompletedProcess(command, 0, "safeyolo 0.1.0 commit=selected profile=production", "")
        assert command[1:] in (["credentials", "add", "--help"], ["credentials", "--help"])
        return subprocess.CompletedProcess(command, 1, "private help output", "private help error")

    monkeypatch.setattr(native_credentials.subprocess, "run", run)
    data = tmp_path / "instance/data"
    with pytest.raises(RuntimeError, match="cannot read credentials help") as error:
        native_credentials.store_credential(data, "fixture", "synthetic-access", binary=tmp_path / "safeyolo")
    assert "private help" not in str(error.value)
    assert len(commands) == 3 and not data.parent.exists()


@pytest.mark.parametrize("changed,matching_runtime,accepted", [
    ("tests/contract.py", False, False),
    ("tests/contract.py", True, True),
    ("proxy/native-tests/tests/native_host_cli.rs", True, True),
    ("proxy/src/lib.rs", True, False),
])
def test_native_cli_reuses_only_source_equivalent_runtime_inputs(tmp_path, monkeypatch, changed, matching_runtime, accepted):
    from scripts import select_blackbox_artifacts

    repository = tmp_path / "source"
    repository.mkdir()

    def git(*args):
        return subprocess.check_output(["git", "-C", str(repository), *args], text=True).strip()

    git("init", "-q")
    git("config", "user.name", "Native input test")
    git("config", "user.email", "native@example.invalid")
    production = repository / "proxy/src/lib.rs"
    production.parent.mkdir(parents=True)
    production.write_text("production input\n")
    git("add", ".")
    git("commit", "-qm", "producer")
    producer = git("rev-parse", "HEAD")
    path = repository / changed
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("changed input\n")
    git("add", ".")
    git("commit", "-qm", "candidate")
    candidate = git("rev-parse", "HEAD")
    monkeypatch.setattr(select_blackbox_artifacts, "ROOT", repository)
    original_run = subprocess.run
    binary = tmp_path / "safeyolo"

    def run(command, **kwargs):
        if command == [str(binary), "--version"]:
            return subprocess.CompletedProcess(command, 0, f"safeyolo 0.1.0 commit={producer} profile=production", "")
        return original_run(command, **kwargs)

    monkeypatch.setattr(native_credentials.subprocess, "run", run)
    if accepted:
        assert native_credentials.native_cli(binary, revision=candidate, matching_runtime=matching_runtime) == binary
    else:
        with pytest.raises(RuntimeError, match="selected install commit"):
            native_credentials.native_cli(binary, revision=candidate, matching_runtime=matching_runtime)


def test_source_equivalent_selection_keeps_cli_proxy_identity_check(tmp_path, monkeypatch):
    def run(command, **kwargs):
        name = Path(command[0]).name
        profile = "production" if name == "safeyolo" else "debug"
        return subprocess.CompletedProcess(command, 0, f"{name} 0.1.0 commit=selected profile={profile}", "")

    monkeypatch.setattr(native_credentials.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="source/profile identities differ"):
        native_credentials.native_cli(tmp_path / "safeyolo", proxy=tmp_path / "safeyolo-proxy",
                                      revision="candidate", matching_runtime=True)
