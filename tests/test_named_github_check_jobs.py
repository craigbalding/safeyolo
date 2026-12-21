"""Run adopted verifier entrypoints with candidate Git objects and evidence as data."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytest_plugins = ["tests.test_review_evidence"]

REPO = Path(__file__).resolve().parents[1]


def stage(tmp_path, fixture, name, body, *, input_alias=False):
    input_root = tmp_path / "input"
    root = tmp_path / "workspace" if input_alias else input_root
    checks = root / "checks"
    checks.mkdir(parents=True)
    if input_alias:
        # Native platform jobs expose /input as an alias of /workspace.
        input_root.symlink_to(root, target_is_directory=True)
    files = {
        "job_input.py": REPO / "jobs/checks/job_input.py",
        "review_evidence.py": REPO / "jobs/checks/review_evidence.py",
        "review_evidence_verifier.py": REPO / "tools/review_evidence.py",
        "assurance_checksum.py": REPO / "jobs/checks/assurance_checksum.py",
        "check_map_checksum.py": REPO / "tools/assurance/check_map_checksum.py",
    }
    for destination, source in files.items():
        shutil.copyfile(source, checks / destination)
    subprocess.run(["git", "-C", str(fixture.repository), "bundle", "create", str(root / "repository.bundle"), "--all"],
                   check=True, capture_output=True, timeout=30)
    head = fixture.git("rev-parse", "HEAD")
    pr = {"number": 42, "html_url": "https://github.com/craigbalding/safeyolo/pull/42",
          "head": {"sha": head}, "base": {"sha": getattr(fixture, "comparison_base", fixture.head)}, "body": body}
    (root / "pr.json").write_text(json.dumps(pr))
    (root / "request.json").write_text(json.dumps({
        "inputs": {"evidence_prefix": "/evidence/checks", "read_service": "github"},
        "subject": {"kind": "value", "value": json.dumps({"number": 42, "head_sha": head})},
    }))
    (root / "evidence").mkdir()
    shutil.copytree(fixture.share, root / "evidence/local")
    work = tmp_path / "work"
    command = [sys.executable, "-I", "-c",
               "import runpy,sys;sys.path.insert(0,sys.argv.pop(1));runpy.run_module(sys.argv.pop(1),run_name='__main__')",
               str(checks), name, "--input", str(input_root), "--work", str(work)]
    return root, command


def production_comparison(built):
    # Keep the already tested tree and binary, but provide a real production
    # comparison. A base equal to head would correctly take the unchanged path.
    empty_tree = subprocess.check_output(["git", "-C", str(built.repository), "hash-object", "-t", "tree", "--stdin"], input=b"").decode().strip()
    base = built.git("commit-tree", empty_tree, "-m", "comparison base")
    head = built.git("commit-tree", built.git("rev-parse", "HEAD^{tree}"), "-p", base, "-p", built.head, "-m", "same tested inputs")
    built.git("update-ref", "HEAD", head)
    built.head, built.comparison_base = head, base


@pytest.mark.parametrize("input_alias", [False, True])
@pytest.mark.parametrize("damage", [None, "missing", "changed", "failed", "indirect", "binary-link", "parent-link"])
def test_review_job_consumes_existing_binary_as_data(built, tmp_path, damage, input_alias):
    production_comparison(built)
    body = f"## Verification\nReview evidence: /evidence/checks/{built.head}/{built.evidence.name}\n"
    root, command = stage(tmp_path, built, "review_evidence", body, input_alias=input_alias)
    record_path = root / "evidence/local" / built.evidence.name
    if damage == "missing":
        record_path.unlink()
    elif damage == "changed":
        (root / "evidence/local/binary").write_bytes(b"changed")
    elif damage in {"failed", "indirect"}:
        record = json.loads(record_path.read_text())
        if damage == "failed":
            record["exit_code"] = 1
        else:
            record["command"] = ["echo", "{binary}"]
        record_path.write_text(json.dumps(record))
    elif damage in {"binary-link", "parent-link"}:
        outside = tmp_path / "private"
        outside.mkdir()
        shutil.copyfile(built.binary, outside / "binary")
        if damage == "binary-link":
            binary = root / "evidence/local/binary"
            binary.unlink()
            binary.symlink_to(outside / "binary")
        else:
            (root / "evidence/local/parent").symlink_to(outside, target_is_directory=True)
            record = json.loads(record_path.read_text())
            record["build"]["binary"]["path"] = "parent/binary"
            record_path.write_text(json.dumps(record))
    before = built.binary.read_bytes()
    result = subprocess.run(command, capture_output=True, text=True, timeout=30, env={**os.environ, "GH_TOKEN": ""})
    if damage is None:
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["finding"] == {"kind": "finding", "positive": True}
    else:
        assert result.returncode != 0
    assert built.binary.read_bytes() == before
    assert not (tmp_path / "work/repository/native.c").exists(), "candidate files stay in a bare object store"


def test_assurance_job_reports_stale_map_and_checksum_only_correction(built, tmp_path):
    docs = built.repository / "docs"
    tools = built.repository / "tools/assurance"
    tools.mkdir(parents=True)
    (docs / "assurance-map.toml").write_text("changed map\n")
    accepted = tools / "accepted.json"
    accepted.write_text(json.dumps({"map_sha256": "0" * 64}))
    built.git("add", ".")
    built.git("commit", "-qm", "map with stale checksum")
    stale = tmp_path / "stale"
    stale.mkdir()
    _, command = stage(stale, built, "assurance_checksum", "")
    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["finding"]["positive"] is False
    assert "Calculated map SHA-256:" in result.stderr and "Recorded map_sha256:" in result.stderr
    import hashlib
    accepted.write_text(json.dumps({"map_sha256": hashlib.sha256((docs / "assurance-map.toml").read_bytes()).hexdigest()}))
    built.git("add", str(accepted))
    built.git("commit", "-qm", "matching checksum only")
    fixed = tmp_path / "fixed"
    fixed.mkdir()
    _, command = stage(fixed, built, "assurance_checksum", "")
    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["finding"]["positive"] is True


@pytest.mark.parametrize("input_alias", [False, True])
@pytest.mark.parametrize("damage", [None, "head", "failed", "author", "symlink"])
def test_review_job_uses_only_the_staged_trusted_reviewers_no_binary_decision(built, tmp_path, damage, input_alias):
    production_comparison(built)
    root, command = stage(tmp_path, built, "review_evidence", "## Verification\nNo binary needed: caller assertion\n", input_alias=input_alias)
    reviewer = root / "evidence" / ("local" if damage == "author" else "reviewer")
    reviewer.mkdir(exist_ok=True)
    decision = {"check_name": "Review evidence", "head": "1" * 40 if damage == "head" else built.head,
        "passed": damage != "failed", "reference": "https://github.com/craigbalding/safeyolo/pull/42",
        "summary": "Trusted review found no binary needed: selected data-only change"}
    destination = reviewer / "review-evidence.json"
    if damage == "symlink":
        author = root / "evidence/local/caller-decision.json"
        author.write_text(json.dumps(decision))
        destination.symlink_to(author)
    else:
        destination.write_text(json.dumps(decision))
    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert (result.returncode == 0) == (damage is None), result.stderr
    if damage is None:
        assert json.loads(result.stdout)["finding"]["positive"] is True
