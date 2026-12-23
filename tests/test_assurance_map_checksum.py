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
    for name in (MAP, ACCEPTED):
        path = repository / name
        path.parent.mkdir(parents=True, exist_ok=True)
    (repository / MAP).write_bytes(b"# Reviewed assurance map\n")
    snapshot = {"map_sha256": hashlib.sha256((repository / MAP).read_bytes()).hexdigest(),
                "source_revision": "a" * 40, "operations": ["retained baseline"]}
    (repository / ACCEPTED).write_text(json.dumps(snapshot))
    git("add", ".")
    git("commit", "-qm", "PR base before the verifier was installed")
    base = git("rev-parse", "HEAD")
    for name in (VERIFIER, WORKFLOW):
        path = repository / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, path)
    git("add", ".")
    git("commit", "-qm", "install trusted workflow and verifier")
    return repository, git, base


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
    assert checkout["with"]["ref"] == "${{ github.workflow_sha }}"
    assert checkout["with"]["persist-credentials"] == "false"
    assert "repository" not in checkout["with"]
    assert verify["env"] == {"EXPECTED_TRUSTED": "${{ github.workflow_sha }}",
                             "EXPECTED_BASE": "${{ github.event.pull_request.base.sha }}",
                             "EXPECTED_HEAD": "${{ github.event.pull_request.head.sha }}"}
    assert "if" not in verify and "continue-on-error" not in verify
    assert f"python3 -I trusted/{VERIFIER}" in verify["run"]


@pytest.mark.parametrize("wrong_trusted", [False, True])
def test_actual_workflow_shell_ignores_candidate_workflow_and_verifier(source, tmp_path, wrong_trusted):
    repository, git, base = source
    trusted_source = git("rev-parse", "HEAD")
    assert git("ls-tree", base, "--", VERIFIER) == ""
    marker = tmp_path / "candidate-executed"
    (repository / VERIFIER).write_text(f"from pathlib import Path\nPath({str(marker)!r}).touch()\n")
    (repository / WORKFLOW).write_text("on: push\njobs: {}\n")
    (repository / "json.py").write_text(f"raise RuntimeError({str(marker)!r})\n")
    (repository / MAP).write_bytes(b"# A stale candidate map\n")
    head = commit(git)
    # The PR base predates the verifier, as in hosted run 47639626387. Model
    # checkout of the workflow's own source, then execute its actual shell.
    subprocess.run(["git", "clone", "-q", "--no-hardlinks", str(repository), str(tmp_path / "trusted")], check=True)
    subprocess.run(["git", "-C", str(tmp_path / "trusted"), "checkout", "-q", "--detach", trusted_source], check=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "python3").symlink_to(sys.executable)
    environment = os.environ | {"EXPECTED_BASE": base,
                                "EXPECTED_TRUSTED": head if wrong_trusted else trusted_source,
                                "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"]}

    def run_shell(selected_head):
        return subprocess.run(["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c",
                               workflow()["jobs"]["checksum"]["steps"][1]["run"]], cwd=tmp_path,
                              env=environment | {"EXPECTED_HEAD": selected_head},
                              capture_output=True, text=True, timeout=30)

    result = run_shell(head)
    assert result.returncode != 0
    assert not marker.exists()
    if wrong_trusted:
        assert "Calculated map SHA-256" not in result.stdout
    else:
        assert "Checksum mismatch" in result.stdout and head in result.stdout
        assert "Calculated map SHA-256" in result.stdout
        snapshot = json.loads((repository / ACCEPTED).read_text())
        snapshot["map_sha256"] = hashlib.sha256((repository / MAP).read_bytes()).hexdigest()
        (repository / ACCEPTED).write_text(json.dumps(snapshot))
        corrected = commit(git, "update only map checksum")
        assert git("diff", "--name-only", head, corrected) == ACCEPTED
        passed = run_shell(corrected)
        assert passed.returncode == 0, passed.stderr
        assert "matches map_sha256" in passed.stdout and corrected in passed.stdout
        assert not marker.exists()


@pytest.mark.parametrize("field,path", [
    ("rules_sha256", "tools/assurance/rules.yml"),
    ("checker_sha256", "tools/assurance/check.py"),
    ("workflow_sha256", ".github/workflows/proxy-assurance.yml"),
    ("codeowners_sha256", ".github/CODEOWNERS"),
    ("tool_lock_sha256", "tools/acceptance/uv.lock"),
])
def test_all_six_control_digests_must_match_on_the_pr_that_edits_them(source, field, path):
    repository, git, _ = source
    controls = {
        "map_sha256": MAP,
        "rules_sha256": "tools/assurance/rules.yml",
        "checker_sha256": "tools/assurance/check.py",
        "workflow_sha256": ".github/workflows/proxy-assurance.yml",
        "codeowners_sha256": ".github/CODEOWNERS",
        "tool_lock_sha256": "tools/acceptance/uv.lock",
    }
    snapshot = json.loads((repository / ACCEPTED).read_text())
    for key, rel in controls.items():
        target = repository / rel
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(f"# baseline {key}\n".encode())
        snapshot[key] = hashlib.sha256(target.read_bytes()).hexdigest()
    (repository / ACCEPTED).write_text(json.dumps(snapshot))
    base = commit(git, "complete six-control baseline")

    updated = f"# updated {field}\n".encode()
    (repository / path).write_bytes(updated)
    stale = commit(git, f"edit {path} without updating {field}")
    failed = run_check(repository, base, stale)
    assert failed.returncode == 1, failed.stderr
    expected = hashlib.sha256(updated).hexdigest()
    assert f"Checksum mismatch: set {field} to {expected} for {path}." in failed.stdout

    snapshot[field] = expected
    (repository / ACCEPTED).write_text(json.dumps(snapshot))
    corrected = commit(git, f"update {field}")
    passed = run_check(repository, base, corrected)
    assert passed.returncode == 0, passed.stderr
    assert f"The proposed {path} matches {field}." in passed.stdout

    (repository / path).unlink()
    deleted = commit(git, f"delete {path}")
    missing = run_check(repository, corrected, deleted)
    assert missing.returncode == 1
    assert f"missing checksum input: {path}" in missing.stderr

    # Replacing a control file with a symlink must fail closed.
    (repository / path).symlink_to(MAP)
    linked = commit(git, f"symlink {path}")
    symlinked = run_check(repository, corrected, linked)
    assert symlinked.returncode == 1
    assert f"regular Git file: {path}" in symlinked.stderr

    # Restoring the file while deleting its digest key from accepted.json must fail closed.
    (repository / path).unlink()
    (repository / path).write_bytes(updated)
    dropped = dict(snapshot)
    del dropped[field]
    (repository / ACCEPTED).write_text(json.dumps(dropped))
    key_dropped = commit(git, f"drop {field}")
    dropped_res = run_check(repository, corrected, key_dropped)
    assert dropped_res.returncode == 1
    assert f"SHA-256 string in {field}" in dropped_res.stderr

