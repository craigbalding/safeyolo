"""Exercise the trusted workflow against candidate Git blobs and bypass attempts."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
VERIFIER = "tools/assurance/check_map_checksum.py"
WORKFLOW = ".github/workflows/assurance-map-checksum.yml"
MAP = "docs/assurance-map.toml"
ACCEPTED = "tools/assurance/accepted.json"


@pytest.fixture
def source(tmp_path):
    repository = tmp_path / "repository"
    repository.mkdir()

    def git(*args):
        return subprocess.check_output(["git", "-C", str(repository), *args], text=True).strip()

    git("init", "-q")
    git("config", "user.name", "Checksum fixture")
    git("config", "user.email", "checksum@example.invalid")
    for name in (MAP, ACCEPTED, VERIFIER, WORKFLOW):
        path = repository / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if name in (VERIFIER, WORKFLOW):
            shutil.copyfile(ROOT / name, path)
    (repository / MAP).write_bytes(b"# Reviewed assurance map\n")
    snapshot = {"map_sha256": hashlib.sha256((repository / MAP).read_bytes()).hexdigest(),
                "source_revision": "a" * 40, "operations": ["retained baseline"]}
    (repository / ACCEPTED).write_text(json.dumps(snapshot))
    git("add", ".")
    git("commit", "-qm", "trusted base")
    return repository, git, git("rev-parse", "HEAD")


def commit(git, message="candidate"):
    git("add", "-A")
    git("commit", "-qm", message)
    return git("rev-parse", "HEAD")


def run_check(repository, base, head):
    return subprocess.run([sys.executable, "-I", str(ROOT / VERIFIER), "--repository", str(repository),
                           "--base", base, "--head", head], capture_output=True, text=True, timeout=30)


def test_stale_map_blocks_then_only_matching_checksum_passes_on_same_branch(source):
    repository, git, base = source
    old_checksum = json.loads((repository / ACCEPTED).read_text())["map_sha256"]
    # Hash bytes as committed, including non-ASCII text and CRLF endings.
    proposed = "# Reviewed assurance map\r\n# Clarify the operator’s authority\r\n".encode()
    (repository / MAP).write_bytes(proposed)
    stale = commit(git, "map edit without checksum")
    failed = run_check(repository, base, stale)
    assert failed.returncode == 1, failed.stderr
    checksum = hashlib.sha256(proposed).hexdigest()
    assert f"Calculated map SHA-256: {checksum}" in failed.stdout
    assert f'Recorded map_sha256: "{old_checksum}"' in failed.stdout
    assert stale in failed.stdout and base in failed.stdout

    snapshot = json.loads((repository / ACCEPTED).read_text())
    snapshot["map_sha256"] = checksum
    (repository / ACCEPTED).write_text(json.dumps(snapshot))
    corrected = commit(git, "update only map checksum")
    assert git("diff", "--name-only", stale, corrected) == ACCEPTED
    passed = run_check(repository, base, corrected)
    assert passed.returncode == 0, passed.stderr
    assert "matches map_sha256" in passed.stdout and corrected in passed.stdout
    assert json.loads(git("show", f"{corrected}:{ACCEPTED}")) == snapshot
    # A moved branch, corrected working tree or different PR head cannot repair
    # the retained failed commit. Both files must come from the selected head.
    assert run_check(repository, base, stale).returncode == 1
    assert run_check(repository, stale, corrected).returncode == 0


def test_snapshot_only_checksum_change_still_checks_head_map(source):
    repository, git, base = source
    snapshot = json.loads((repository / ACCEPTED).read_text())
    snapshot["map_sha256"] = "0" * 64
    (repository / ACCEPTED).write_text(json.dumps(snapshot))
    head = commit(git)
    result = run_check(repository, base, head)
    assert result.returncode == 1 and "Checksum mismatch" in result.stdout
    assert hashlib.sha256((repository / MAP).read_bytes()).hexdigest() in result.stdout
    assert "0" * 64 in result.stdout


def test_unrelated_candidate_does_not_inherit_a_base_checksum_failure(source):
    repository, git, _ = source
    (repository / ACCEPTED).write_text('{"map_sha256": "old"}')
    base = commit(git, "retained invalid base")
    (repository / "unrelated.txt").write_text("unrelated edit")
    head = commit(git)
    result = run_check(repository, base, head)
    assert result.returncode == 0 and "unchanged" in result.stdout


@pytest.mark.parametrize("name", [MAP, ACCEPTED])
@pytest.mark.parametrize("replacement", ["deleted", "symlink"])
def test_missing_files_and_candidate_links_fail_closed(source, name, replacement, tmp_path):
    repository, git, base = source
    external = tmp_path / "outside"
    external.write_bytes((repository / name).read_bytes())
    (repository / name).unlink()
    if replacement == "symlink":
        (repository / name).symlink_to(external)
    result = run_check(repository, base, commit(git))
    assert result.returncode == 1
    assert ("missing checksum input" if replacement == "deleted" else "regular Git file") in result.stderr


@pytest.mark.parametrize("snapshot", ["not json", "[]", "{}", '{"map_sha256": null}',
                                     '{"map_sha256": 123}', '{"map_sha256": "bad\\n::error::text"}'])
def test_malformed_snapshot_fails_without_emitting_workflow_commands(source, snapshot):
    repository, git, base = source
    (repository / ACCEPTED).write_text(snapshot)
    result = run_check(repository, base, commit(git))
    assert result.returncode == 1 and "checksum unavailable" in result.stderr
    assert "\n::error::" not in result.stdout + result.stderr


@pytest.mark.parametrize("operand", ["--help", "master", "0" * 39, "a" * 41])
def test_verifier_refuses_non_commit_operands(source, operand):
    repository, _, base = source
    result = run_check(repository, base, operand)
    assert result.returncode != 0


def workflow():
    return yaml.load((ROOT / WORKFLOW).read_text(), Loader=yaml.BaseLoader)


def test_workflow_invocation_is_trusted_and_always_reports_for_master_prs():
    definition = workflow()
    assert set(definition["on"]) == {"pull_request_target"}
    trigger = definition["on"]["pull_request_target"]
    assert trigger["branches"] == ["master"]
    assert set(trigger["types"]) >= {"opened", "reopened", "synchronize", "edited"}
    assert not {"paths", "paths-ignore"} & trigger.keys()
    assert definition["permissions"] == {"contents": "read"}
    job = definition["jobs"]["checksum"]
    assert "if" not in job and "permissions" not in job
    assert job["name"] == "Assurance map checksum"
    checkout, verify = job["steps"]
    assert checkout["with"]["ref"] == "${{ github.event.pull_request.base.sha }}"
    assert checkout["with"]["persist-credentials"] == "false"
    assert "repository" not in checkout["with"]
    assert verify["env"] == {"EXPECTED_BASE": "${{ github.event.pull_request.base.sha }}",
                             "EXPECTED_HEAD": "${{ github.event.pull_request.head.sha }}"}
    assert "if" not in verify and "continue-on-error" not in verify
    assert f"python3 -I trusted/{VERIFIER}" in verify["run"]


@pytest.mark.parametrize("wrong_base", [False, True])
def test_actual_workflow_shell_ignores_candidate_workflow_and_verifier(source, tmp_path, wrong_base):
    repository, git, base = source
    marker = tmp_path / "candidate-executed"
    (repository / VERIFIER).write_text(f"from pathlib import Path\nPath({str(marker)!r}).touch()\n")
    (repository / WORKFLOW).write_text("on: push\njobs: {}\n")
    (repository / "json.py").write_text(f"raise RuntimeError({str(marker)!r})\n")
    (repository / MAP).write_bytes(b"# A stale candidate map\n")
    head = commit(git)
    # Model checkout's base selection, then execute the workflow's actual shell.
    subprocess.run(["git", "clone", "-q", "--no-hardlinks", str(repository), str(tmp_path / "trusted")], check=True)
    subprocess.run(["git", "-C", str(tmp_path / "trusted"), "checkout", "-q", "--detach", base], check=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "python3").symlink_to(sys.executable)
    environment = os.environ | {"EXPECTED_BASE": head if wrong_base else base, "EXPECTED_HEAD": head,
                                "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"]}
    result = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c",
                             workflow()["jobs"]["checksum"]["steps"][1]["run"]], cwd=tmp_path,
                            env=environment, capture_output=True, text=True, timeout=30)
    assert result.returncode != 0
    assert not marker.exists()
    if wrong_base:
        assert "Calculated map SHA-256" not in result.stdout
    else:
        assert "Checksum mismatch" in result.stdout and head in result.stdout
        assert "Calculated map SHA-256" in result.stdout
