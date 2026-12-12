"""Exercise build/test reuse and the trusted check's candidate-as-data boundary."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/review_evidence.py"
spec = importlib.util.spec_from_file_location("review_evidence", SCRIPT)
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)


def run(*arguments, **kwargs):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), *map(str, arguments)],
                          capture_output=True, text=True, timeout=30, **kwargs)


@pytest.fixture
def built(tmp_path, monkeypatch):
    repository = tmp_path / "source"
    repository.mkdir()

    def git(*args):
        return subprocess.check_output(["git", "-C", str(repository), *args], text=True).strip()

    git("init", "-q")
    git("config", "user.name", "Evidence fixture")
    git("config", "user.email", "evidence@example.invalid")
    (repository / "native.c").write_text('#include <stdio.h>\nint main(void) { puts("exact-binary"); return 0; }\n')
    for name in ("tests/test_contract.py", "proxy/tests/contract.rs", "docs/AGENTS.md", "README.md"):
        path = repository / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("initial input\n")
    git("add", ".")
    git("commit", "-qm", "source")
    share = tmp_path / "share"
    share.mkdir()
    binary = share / "binary"
    build = share / "build.json"
    compiler = shutil.which("cc")
    assert compiler, "the existing native C compiler is needed for this small executable fixture"
    result = run("build", "--repository", repository, "--binary", binary, "--output", build,
                 "--compiler", compiler, "--profile", "debug", "--target", sys.platform,
                 "--", compiler, "native.c", "-o", binary)
    assert result.returncode == 0, result.stderr
    monkeypatch.setenv("GITHUB_RUN_ID", "91")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    def test(name=review.RECORD, *args):
        output = share / name
        result = run("test", "--repository", repository, "--build", build, "--output", output,
                     "--actions-job", "Focused test", "--actions-test-step", "Run the test", *args, "--", "{binary}")
        assert result.returncode == 0, result.stderr
        assert "exact-binary" in output.with_suffix(".log").read_text()
        return output

    evidence = test()
    return argparse.Namespace(repository=repository, git=git, head=git("rev-parse", "HEAD"),
                              share=share, binary=binary, build=build, evidence=evidence, test=test)


def verify(fixture, head=None):
    return review.verify_local(fixture.repository, head or fixture.head, str(fixture.evidence), fixture.share)


def test_local_binary_is_opened_hashed_and_left_on_the_share(built):
    original = built.binary.read_bytes()
    summary = verify(built)
    assert built.head in summary and hashlib.sha256(original).hexdigest() in summary
    assert built.binary.read_bytes() == original
    assert "exact-binary" in subprocess.check_output([built.binary], text=True)


def test_native_ci_records_a_fresh_build_after_restoring_cached_records(built, monkeypatch, tmp_path):
    steps = {
        step["name"]: step
        for step in yaml.safe_load((ROOT / ".github/workflows/proxy-rust.yml").read_text())[
            "jobs"
        ]["focused-pr"]["steps"]
        if "name" in step
    }
    repository = built.repository
    (repository / "tools").mkdir()
    shutil.copyfile(SCRIPT, repository / "tools/review_evidence.py")
    (repository / "scripts").mkdir()
    build_command = repository / "scripts/cargo_with_space.sh"
    build_command.write_text(
        '#!/bin/sh\nset -eu\nmkdir -p proxy/target/release\n'
        'exec cc native.c -o proxy/target/release/safeyolo\n'
    )
    build_command.chmod(0o755)
    (repository / ".gitignore").write_text("proxy/target/\n")
    built.git("add", ".")
    built.git("commit", "-qm", "native CI build fixture")
    head = built.git("rev-parse", "HEAD")
    target = repository / "proxy/target/release"
    target.mkdir(parents=True)
    cached = {
        target / "review-build.json": built.build.read_bytes(),
        target / "review-evidence.json": built.evidence.read_bytes(),
        target / "review-evidence.log": built.evidence.with_suffix(".log").read_bytes(),
    }
    for path, content in cached.items():
        path.write_bytes(content)
    commands = tmp_path / "bin"
    commands.mkdir()
    rustc = commands / "rustc"
    rustc.write_text("#!/bin/sh\nprintf 'rustc fixture\\nhost: fixture-native\\n'\n")
    rustc.chmod(0o755)
    (commands / "python3").symlink_to(sys.executable)
    monkeypatch.setenv("PATH", str(commands) + ":" + str(Path(shutil.which("cc")).parent) + ":/usr/bin:/bin")
    monkeypatch.setenv("RUNNER_TEMP", str(built.share))
    for name in (
        "Build Linux production inputs",
        "Record the native CLI contract witness",
    ):
        result = subprocess.run(["bash", "-e", "-c", steps[name]["run"]], cwd=repository,
                                capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, result.stdout + result.stderr
    output = built.share / "review-evidence"
    record = json.loads((output / review.RECORD).read_text())
    assert record["build"]["source_commit"] == head
    assert record["build"]["binary"]["path"] == "safeyolo"
    assert "exact-binary" in (output / "review-evidence.log").read_text()
    assert head in review.verify_local(repository, head, str(output / review.RECORD), output)
    for path, content in cached.items():
        assert path.read_bytes() == content


def test_printing_a_binary_path_cannot_stand_in_for_running_it(built):
    result = run("test", "--repository", built.repository, "--build", built.build,
                 "--output", built.share / "printed.json", "--", "echo", "{binary}")
    assert result.returncode == 1 and "run {binary} as the test command" in result.stderr


@pytest.mark.parametrize("code,consumed", [
    ("pass", False),
    ("import os; print(os.environ['SAFEYOLO_A'])", False),
    ("import os,subprocess; subprocess.check_call([os.environ['SAFEYOLO_A']])", True),
])
def test_indirect_binary_use_stays_unverified(built, monkeypatch, tmp_path, code, consumed):
    built.evidence = built.share / "indirect.json"
    result = run("test", "--repository", built.repository, "--build", built.build,
                 "--output", built.evidence, "--binary-env", "SAFEYOLO_A",
                 "--actions-job", "Focused test", "--actions-test-step", "Run the test", "--",
                 sys.executable, "-c", code)
    assert result.returncode == 0, result.stderr
    assert "Binary use is unverified" in result.stdout
    assert ("exact-binary" in built.evidence.with_suffix(".log").read_text()) is consumed
    with pytest.raises(ValueError, match="binary use is unverified"):
        verify(built)
    hosted(built, monkeypatch, tmp_path)
    with pytest.raises(ValueError, match="binary use is unverified"):
        review.verify_hosted(built.repository, built.head, 91, 77, tmp_path)


def test_direct_execution_stays_verifiable_with_an_environment_selector(built):
    built.evidence = built.test("direct.json", "--binary-env", "SAFEYOLO_A")
    assert built.head in verify(built)


def test_failed_test_returns_its_exit_code_and_keeps_the_result(built):
    result = run("test", "--repository", built.repository, "--build", built.build,
                 "--output", built.share / "failed.json", "--binary-env", "SAFEYOLO_NATIVE_CLI", "--",
                 sys.executable, "-c", "import os,subprocess; subprocess.check_call([os.environ['SAFEYOLO_NATIVE_CLI']]); raise SystemExit(7)")
    assert result.returncode == 7
    built.evidence = built.share / "failed.json"
    assert "exact-binary" in built.evidence.with_suffix(".log").read_text()
    with pytest.raises(ValueError, match="test did not pass"):
        verify(built)


@pytest.mark.parametrize("damage", ["missing-binary", "changed-binary", "missing-log", "changed-log", "no-result", "failed-test", "unbound-command", "missing-build-command", "malformed-compiler"])
def test_missing_changed_or_unbound_evidence_blocks(built, damage):
    record = json.loads(built.evidence.read_text())
    if damage == "missing-binary":
        built.binary.unlink()
    elif damage == "changed-binary":
        built.binary.write_bytes(b"changed")
    elif damage == "missing-log":
        built.evidence.with_suffix(".log").unlink()
    elif damage == "changed-log":
        built.evidence.with_suffix(".log").write_text("replacement")
    elif damage == "no-result":
        del record["exit_code"]
    elif damage == "failed-test":
        record["exit_code"] = 1
    elif damage == "missing-build-command":
        record["build"]["command"] = []
    elif damage == "malformed-compiler":
        record["build"]["compiler"] = {"unusable": "compiler"}
    else:
        record["command"] = record["executed_command"] = ["true"]
    built.evidence.write_text(json.dumps(record))
    with pytest.raises((ValueError, KeyError, OSError)):
        verify(built)


@pytest.mark.parametrize("name", ["tests/test_contract.py", "proxy/tests/unit/approvals_pending.rs"])
def test_test_only_commit_reuses_runtime_but_requires_current_test_result(built, name):
    before = built.binary.stat().st_mtime_ns
    path = built.repository / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("changed contract\n")
    built.git("add", ".")
    built.git("commit", "-qm", "test change")
    new_head = built.git("rev-parse", "HEAD")
    with pytest.raises(ValueError, match="test result is stale"):
        verify(built, new_head)
    built.evidence = built.test("current.json")
    assert new_head in verify(built, new_head)
    assert built.binary.stat().st_mtime_ns == before
    assert json.loads(built.evidence.read_text())["build"]["source_commit"] == built.head


@pytest.mark.parametrize("name", ["native.c", "docs/AGENTS.md", "proxy/src/inline_tests.rs"])
def test_changed_production_or_embedded_inputs_cannot_reuse_old_binary(built, name):
    path = built.repository / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("changed build input\n")
    built.git("add", ".")
    built.git("commit", "-qm", "build input changed")
    with pytest.raises(ValueError, match="binary build inputs differ"):
        verify(built, built.git("rev-parse", "HEAD"))


@pytest.mark.parametrize("name", ["proxy/tests/contract.rs", "proxy/tests/unit/approvals_pending.rs"])
def test_compiled_test_input_is_kept_when_recording_a_test_executable(built, name):
    data = json.loads(built.build.read_text())
    data["test_binary"] = True
    data["inputs_sha256"] = review.source_tree(built.repository, built.head, tests=True)
    built.build.write_text(json.dumps(data))
    path = built.repository / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("new native assertion\n")
    built.git("add", ".")
    built.git("commit", "-qm", "compiled test changed")
    result = run("test", "--repository", built.repository, "--build", built.build,
                 "--output", built.share / "new.json", "--", "{binary}")
    assert result.returncode == 1 and "build inputs changed" in result.stderr


def test_docs_only_verdict_still_binds_current_head(built, monkeypatch):
    (built.repository / "README.md").write_text("updated docs\n")
    built.git("add", ".")
    built.git("commit", "-qm", "documentation")
    new_head = built.git("rev-parse", "HEAD")
    pr = {"head": {"sha": new_head}, "base": {"sha": built.head}, "body": "",
          "html_url": "https://github.com/craigbalding/safeyolo/pull/42"}
    monkeypatch.setattr(review, "gh", lambda *a, **k: pr)
    args = argparse.Namespace(repository=built.repository, pr=42, head=new_head, no_binary=None)
    assert review.verify_pr(args)[0] is True
    args.head = built.head
    with pytest.raises(ValueError, match="head moved"):
        review.verify_pr(args)


@pytest.mark.parametrize("target", ["binary", "parent-link"])
def test_candidate_links_cannot_make_the_publisher_read_outside_the_share(built, tmp_path, target):
    outside = tmp_path / "private"
    outside.mkdir()
    shutil.copyfile(built.binary, outside / "binary")
    built.binary.unlink()
    if target == "binary":
        built.binary.symlink_to(outside / "binary")
    else:
        (built.share / "parent").symlink_to(outside, target_is_directory=True)
        record = json.loads(built.evidence.read_text())
        record["build"]["binary"]["path"] = "parent/binary"
        built.evidence.write_text(json.dumps(record))
    with pytest.raises((ValueError, OSError)):
        verify(built)


def hosted(built, monkeypatch, tmp_path, *, damage=None, producer_complete=False):
    archive = tmp_path / "artifact.zip"
    record = json.loads(built.evidence.read_text())
    if damage == "wrong-producer":
        record["actions"]["GITHUB_RUN_ID"] = "92"
    with zipfile.ZipFile(archive, "w") as package:
        package.writestr(review.RECORD, json.dumps(record))
        package.write(built.binary, "binary")
        if damage != "missing-test-result":
            package.write(built.evidence.with_suffix(".log"), record["log"]["path"])
        # A candidate-authored verifier is data. Importing or extracting it
        # would fail this control before any successful verdict.
        package.writestr("tools/review_evidence.py", "raise RuntimeError('candidate code ran')")
    metadata = {"expired": damage == "expired", "digest": "sha256:" + review.checksum(archive),
                "workflow_run": {"id": 91, "head_sha": built.head}, "created_at": record["finished_at"]}
    if damage == "changed-archive":
        metadata["digest"] = "sha256:" + "0" * 64

    def api(endpoint, *args, **kwargs):
        if endpoint == "actions/artifacts/77":
            return metadata
        if endpoint == "actions/runs/91/attempts/2":
            return {"head_sha": built.head, "status": "in_progress", "conclusion": None}
        assert endpoint == "actions/runs/91/attempts/2/jobs?per_page=100&page=1"
        return {"jobs": [{
            "name": "Focused test",
            "status": "completed" if producer_complete else "in_progress",
            "conclusion": "success" if producer_complete else None,
            "started_at": record["build"]["built_at"], "completed_at": record["finished_at"],
            "steps": [{"name": "Run the test", "conclusion": "failure" if damage == "failed-actions-step" else "success"}],
        }]}

    original = subprocess.run

    def download(argv, **kwargs):
        if argv[:2] == ["gh", "api"]:
            assert argv[-1].endswith("/artifacts/77/zip")
            kwargs["stdout"].write(archive.read_bytes())
            return subprocess.CompletedProcess(argv, 0)
        return original(argv, **kwargs)

    monkeypatch.setattr(review, "gh", api)
    monkeypatch.setattr(review.subprocess, "run", download)
    return metadata


def test_hosted_verifies_existing_bytes_before_unrelated_jobs_finish(built, monkeypatch, tmp_path):
    hosted(built, monkeypatch, tmp_path)
    assert built.head in review.verify_hosted(built.repository, built.head, 91, 77, tmp_path)
    assert not list(tmp_path.glob("review-evidence-*"))


def test_hosted_can_stage_only_the_executable_after_successful_production(built, monkeypatch, tmp_path):
    hosted(built, monkeypatch, tmp_path, producer_complete=True)
    staged = tmp_path / "staged-executable"
    assert built.head in review.verify_hosted(built.repository, built.head, 91, 77, tmp_path, stage_binary=staged)
    assert staged.read_bytes() == built.binary.read_bytes()
    assert staged.stat().st_mode & 0o777 == 0o700
    assert not list(tmp_path.glob("review-evidence-*"))
    with pytest.raises(FileExistsError):
        review.verify_hosted(built.repository, built.head, 91, 77, tmp_path, stage_binary=staged)
    assert staged.read_bytes() == built.binary.read_bytes()


def test_hosted_does_not_stage_a_binary_from_an_incomplete_job(built, monkeypatch, tmp_path):
    hosted(built, monkeypatch, tmp_path)
    staged = tmp_path / "staged-executable"
    with pytest.raises(ValueError, match="producer job has no successful result"):
        review.verify_hosted(built.repository, built.head, 91, 77, tmp_path, stage_binary=staged)
    assert not staged.exists()


def test_staging_reuses_only_build_inputs_and_requires_changed_tests_to_run(built, monkeypatch, tmp_path):
    hosted(built, monkeypatch, tmp_path, producer_complete=True)
    (built.repository / "tests/test_contract.py").write_text("changed assertion\n")
    built.git("add", ".")
    built.git("commit", "-qm", "change the process assertion")
    candidate = built.git("rev-parse", "HEAD")
    with pytest.raises(ValueError, match="test result is stale"):
        review.verify_hosted(built.repository, candidate, 91, 77, tmp_path)
    staged = tmp_path / "staged-cli"
    summary = review.verify_hosted(built.repository, candidate, 91, 77, tmp_path, stage_binary=staged)
    assert candidate in summary and "Candidate tests must run again" in summary
    # The old qualified executable runs the changed assertion, which can fail.
    changed = subprocess.run([sys.executable, "-c",
                              "import subprocess,sys; assert subprocess.check_output([sys.argv[1]]) == b'changed expectation\\n'",
                              str(staged)], capture_output=True, text=True)
    assert changed.returncode and "AssertionError" in changed.stderr


@pytest.mark.parametrize("change,keyword", [
    ("source", "build inputs"), ("profile", "profile or target"),
    ("target", "profile or target"), ("test-binary", "compiled test executable"),
    ("attempt", "producer attempt/job"),
])
def test_staging_rejects_nonmatching_builds(built, monkeypatch, tmp_path, change, keyword):
    if change == "test-binary":
        record = json.loads(built.evidence.read_text())
        record["build"]["test_binary"] = True
        record["build"]["inputs_sha256"] = review.source_tree(built.repository, built.head, tests=True)
        built.evidence.write_text(json.dumps(record))
    metadata = hosted(built, monkeypatch, tmp_path, producer_complete=True)
    head = built.head
    if change == "source":
        (built.repository / "native.c").write_text("changed production input\n")
        built.git("add", ".")
        built.git("commit", "-qm", "change production")
        head = built.git("rev-parse", "HEAD")
    if change == "attempt":
        metadata["created_at"] = "2000-01-01T00:00:00+00:00"
    staged = tmp_path / "refused-cli"
    with pytest.raises(ValueError, match=keyword):
        review.verify_hosted(built.repository, head, 91, 77, tmp_path, stage_binary=staged,
                             profile="wrong" if change == "profile" else "debug",
                             target="wrong" if change == "target" else sys.platform)
    assert not staged.exists()


@pytest.mark.parametrize("complete", [True, False])
def test_cli_selection_connects_hosted_qualification_and_build_fallback(built, monkeypatch, tmp_path, complete):
    record = json.loads(built.evidence.read_text())
    record["build"].update(profile="production", target="x86_64-unknown-linux-gnu")
    built.evidence.write_text(json.dumps(record))
    artifact = hosted(built, monkeypatch, tmp_path, producer_complete=complete)
    artifact.update(id=77, name="review-evidence-linux-amd64")
    qualified_api = review.gh

    def api(endpoint):
        if endpoint.startswith("actions/artifacts?"):
            return {"artifacts": [artifact]}
        if endpoint == "actions/runs/91":
            return {"path": ".github/workflows/proxy-rust.yml", "head_repository": {"full_name": review.REPO},
                    "head_sha": built.head}
        return qualified_api(endpoint)

    monkeypatch.setattr(review, "gh", api)
    output = tmp_path / "selected-cli"
    args = argparse.Namespace(repository=built.repository, head=built.head, platform="linux-amd64",
                              profile="production", scratch=tmp_path, output=output)
    assert review.stage_cli(args) == complete
    assert (output / "safeyolo").exists() == complete


@pytest.mark.parametrize("damage", ["changed-archive", "expired", "wrong-producer", "missing-test-result", "failed-actions-step"])
def test_hosted_missing_or_mismatched_evidence_blocks(built, monkeypatch, tmp_path, damage):
    hosted(built, monkeypatch, tmp_path, damage=damage)
    with pytest.raises((ValueError, KeyError)):
        review.verify_hosted(built.repository, built.head, 91, 77, tmp_path)


def test_reference_must_be_in_verification_and_cannot_inject_commands():
    assert review.evidence_reference("## Verification\nReview evidence: /share/result.json\n## Related\ntext") == "/share/result.json"
    for body in ("Review evidence: /share/result.json", "## Change\nReview evidence: /share/result.json",
                 "## Verification\nReview evidence: /share/a\nReview evidence: /share/b"):
        with pytest.raises(ValueError):
            review.evidence_reference(body)
