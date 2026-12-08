"""Prepare additional adopted check authority while preserving the saved instance."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tomllib
from pathlib import Path

pytest_plugins = ["tests.test_job_authoring"]


def test_additional_check_uses_retained_job_files_and_required_work_binding(installed, tmp_path):
    bundle = tmp_path / "trusted-bundle"
    bundle.mkdir()
    checker = bundle / "harmless.py"
    checker.write_text('import json\nprint(json.dumps({"finding":{"kind":"finding","positive":True}}))\n')
    git = tmp_path / "objects.git"
    subprocess.run(["git", "init", "--bare", "-q", str(git)], check=True)
    policy_path = installed / "policy/current.toml"
    before = policy_path.read_bytes()
    output = tmp_path / "publication"
    reviewer = tmp_path / "reviewer-decisions"
    reviewer.mkdir()
    result = subprocess.run([
        sys.executable, str(installed / "assets/skills/job-authoring/scripts/prepare_publication.py"),
        "--instance-dir", str(installed), "--bundle", str(bundle), "--git-store", str(git), "--output", str(output),
        "--name", "extra_check", "--entrypoint", "harmless", "--check-name", "Additional adopted check",
        "--repository", "owner/repository", "--room", "engineering", "--factory", "example",
        "--credential", "publisher-app", "--metadata-credential", "metadata-app", "--app-id", "7", "--installation-id", "8",
        "--max-input-bytes", "1048576", "--max-input-entries", "1000", "--timeout-seconds", "10", "--max-age-seconds", "60",
        "--invoker", "alice",
        "--reviewer-root", str(reviewer),
    ], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["activation"] == "not applied"
    assert policy_path.read_bytes() == before
    policy = tomllib.loads((output / "candidate.toml").read_text())
    check = policy["checks"]["extra_check"]
    spec = Path(check["source"]["spec"])
    assert hashlib.sha256(spec.read_bytes()).hexdigest() == check["source"]["spec_sha256"]
    authority = check["publication"]["binding"]
    assert authority["repository"] == "owner/repository"
    assert authority["check_name"] == "Additional adopted check"
    assert authority["gate_id"] != authority["read_gate_id"]
    assert check["invokers"] == ["alice"]
    assert check["publication"]["evidence"]["reviewer"] == {"path": str(reviewer), "by_head": True}
    assert policy["work_bindings"][-1] == {
        "name": "extra_check-publication", "room": "engineering", "factory": "example", "boundary": "publish_check",
        "job": "extra_check", "repository": "owner/repository", "input": "published_work", "on_failure": "hold",
        "retry": "never", "require": {"op": "finding", "check": "extra_check"},
    }
    assert json.loads(spec.read_bytes())["network"] is False
    checker.write_text("changed installed source\n")
    retained = Path(check["publication"]["files"]["harmless.py"]["path"])
    assert hashlib.sha256(retained.read_bytes()).hexdigest() == check["publication"]["files"]["harmless.py"]["sha256"]
    assert policy["hosts"]["api.github.com"]["egress"] == "deny"
