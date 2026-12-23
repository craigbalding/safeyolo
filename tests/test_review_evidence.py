"""Exercise build/test reuse and the trusted check's candidate-as-data boundary."""

from __future__ import annotations

import argparse
import errno
import hashlib
import importlib.util
import json
import os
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
        ]["focused-pr-build"]["steps"]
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


def test_test_only_commit_reuses_runtime_but_requires_current_test_result(built):
    before = built.binary.stat().st_mtime_ns
    (built.repository / "tests/test_contract.py").write_text("changed contract\n")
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


def test_compiled_test_input_is_kept_when_recording_a_test_executable(built):
    data = json.loads(built.build.read_text())
    data["test_binary"] = True
    data["inputs_sha256"] = review.source_tree(built.repository, built.head, tests=True)
    built.build.write_text(json.dumps(data))
    (built.repository / "proxy/tests/contract.rs").write_text("new native assertion\n")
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


def test_rust_host_input_scope_survives_non_rust_edits_and_invalidates_independently(built):
    compiler = shutil.which("cc")
    assert compiler
    scoped_binary = built.share / "safeyolo"
    scoped_build = built.share / "rust-host-build.json"
    scoped_test_binary = built.share / "safeyolo-test"
    scoped_test_build = built.share / "rust-host-test-build.json"
    (built.repository / "proxy/src").mkdir(parents=True, exist_ok=True)
    (built.repository / "proxy/src/lib.rs").write_text("pub fn v() -> u32 { 1 }\n")
    (built.repository / "tools/assurance").mkdir(parents=True, exist_ok=True)
    (built.repository / "tools/assurance/accepted.json").write_text('{"tool_lock_sha256": "a"}\n')
    (built.repository / ".github/workflows").mkdir(parents=True, exist_ok=True)
    (built.repository / ".github/workflows/ci.yml").write_text("name: CI\n")
    built.git("add", ".")
    built.git("commit", "-qm", "seed rust-host inputs")

    result = run(
        "build", "--repository", built.repository, "--binary", scoped_binary, "--output", scoped_build,
        "--input-scope", "rust-host", "--compiler", compiler, "--profile", "debug", "--target", sys.platform,
        "--", compiler, "native.c", "-o", scoped_binary,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(scoped_build.read_text())["input_scope"] == "rust-host"

    test_bin_res = run(
        "build", "--repository", built.repository, "--binary", scoped_test_binary, "--output", scoped_test_build,
        "--test-binary", "--input-scope", "rust-host", "--compiler", compiler, "--profile", "debug", "--target", sys.platform,
        "--", compiler, "native.c", "-o", scoped_test_binary,
    )
    assert test_bin_res.returncode == 0, test_bin_res.stderr

    # Non-Rust edits (accepted.json, workflows, unrelated tests) must NOT invalidate a rust-host build.
    (built.repository / "tools/assurance/accepted.json").write_text('{"tool_lock_sha256": "b"}\n')
    (built.repository / ".github/workflows/ci.yml").write_text("name: CI updated\n")
    (built.repository / "tests/test_contract.py").write_text("updated test\n")
    built.git("add", ".")
    built.git("commit", "-qm", "non-rust edits")
    non_rust_head = built.git("rev-parse", "HEAD")

    reused_evidence = built.share / "rust-host-reused.json"
    rerun = run(
        "test", "--repository", built.repository, "--build", scoped_build, "--output", reused_evidence,
        "--", "{binary}",
    )
    assert rerun.returncode == 0, rerun.stderr
    summary = review.verify_local(built.repository, non_rust_head, str(reused_evidence), built.share)
    assert non_rust_head in summary and "(scope=rust-host)" in summary

    # Test each RUST_HOST_INPUT_PATHS entry independently by resetting back to non_rust_head every iteration.
    for rel in (
        ".cargo/config.toml",
        "rust-toolchain.toml",
        "LICENSE",
        "proxy/src/lib.rs",
        "docs/AGENTS.md",
        "cli/src/safeyolo/services/claude.yaml",
    ):
        built.git("reset", "--hard", non_rust_head)
        target = built.repository / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"changed {rel}\n")
        built.git("add", ".")
        built.git("commit", "-qm", f"change {rel}")
        changed_head = built.git("rev-parse", "HEAD")
        with pytest.raises(ValueError, match="binary build inputs differ"):
            review.verify_local(built.repository, changed_head, str(reused_evidence), built.share)

    # Embedded unit-test fixture under tests/ must invalidate a --test-binary rust-host build.
    built.git("reset", "--hard", non_rust_head)
    compact = built.repository / "tests/proxy_contracts/coord_watch_compact.json"
    compact.parent.mkdir(parents=True, exist_ok=True)
    compact.write_text('{"cases": []}\n')
    built.git("add", ".")
    built.git("commit", "-qm", "change coord_watch_compact.json")
    compact_head = built.git("rev-parse", "HEAD")
    with pytest.raises(ValueError, match="build inputs changed"):
        review.load_verified_build(built.repository, compact_head, scoped_test_build)

    # Unknown or non-string (including unhashable) input_scope must fail cleanly with ValueError.
    for bad_scope in ("unknown", None, 123, ["rust-host"], {"scope": "rust-host"}):
        with pytest.raises(ValueError, match="unsupported build input scope"):
            review.build_inputs_sha256(built.repository, non_rust_head, tests=False, input_scope=bad_scope)
        tampered = json.loads(reused_evidence.read_text())
        tampered["build"]["input_scope"] = bad_scope
        with pytest.raises(ValueError, match="unsupported build input scope"):
            review.verify_record(built.repository, non_rust_head, tampered, lambda name: review.checksum(built.share / name))


def test_stage_cli_rust_host_scope_reuses_across_non_rust_edits_while_full_scope_rejects(built, monkeypatch, tmp_path):
    compiler = shutil.which("cc")
    assert compiler
    (built.repository / "proxy/src").mkdir(parents=True, exist_ok=True)
    (built.repository / "proxy/src/lib.rs").write_text("pub fn v() -> u32 { 1 }\n")
    (built.repository / "tools/assurance").mkdir(parents=True, exist_ok=True)
    (built.repository / "tools/assurance/accepted.json").write_text('{"v": 1}\n')
    built.git("add", ".")
    built.git("commit", "-qm", "seed hosted cli inputs")
    producer_head = built.git("rev-parse", "HEAD")

    # Non-Rust edit on candidate head: rust-host artifact is eligible, full-scope artifact is NOT.
    def make_hosted_artifact(scope: str, artifact_id: int, run_id: int):
        built.git("reset", "--hard", producer_head)
        bin_path = built.share / f"cli-{scope}"
        build_path = built.share / f"cli-{scope}-build.json"
        ev_path = built.share / f"cli-{scope}-ev.json"
        assert run(
            "build", "--repository", built.repository, "--binary", bin_path, "--output", build_path,
            "--input-scope", scope, "--compiler", compiler, "--profile", "production",
            "--target", "x86_64-unknown-linux-gnu", "--", compiler, "native.c", "-o", bin_path,
        ).returncode == 0
        assert run(
            "test", "--repository", built.repository, "--build", build_path, "--output", ev_path,
            "--actions-job", "Build", "--actions-test-step", "Test", "--", "{binary}",
            env={"GITHUB_RUN_ID": str(run_id), "GITHUB_RUN_ATTEMPT": "1"},
        ).returncode == 0
        record = json.loads(ev_path.read_text())
        record["build"]["binary"]["path"] = bin_path.name
        archive = tmp_path / f"artifact-{scope}.zip"
        with zipfile.ZipFile(archive, "w") as pkg:
            pkg.writestr(review.RECORD, json.dumps(record))
            pkg.write(bin_path, bin_path.name)
            pkg.write(ev_path.with_suffix(".log"), record["log"]["path"])
        return archive, record, {
            "id": artifact_id, "name": "review-evidence-linux-amd64", "expired": False,
            "digest": "sha256:" + review.checksum(archive),
            "workflow_run": {"id": run_id, "head_sha": producer_head},
            "created_at": record["finished_at"],
        }

    full_zip, full_rec, full_art = make_hosted_artifact("full", 101, 901)
    scoped_zip, scoped_rec, scoped_art = make_hosted_artifact("rust-host", 102, 902)

    (built.repository / "tools/assurance/accepted.json").write_text('{"v": 2}\n')
    built.git("add", ".")
    built.git("commit", "-qm", "non-rust candidate edit")
    candidate_head = built.git("rev-parse", "HEAD")

    archives = {"101": full_zip, "102": scoped_zip}
    records = {"901": full_rec, "902": scoped_rec}
    artifacts_by_id = {"101": full_art, "102": scoped_art}

    def fake_gh(endpoint: str):
        if endpoint.startswith("actions/artifacts?"):
            return {"artifacts": active_artifacts}
        if endpoint.startswith("actions/artifacts/"):
            return artifacts_by_id[endpoint.rsplit("/", 1)[-1]]
        if endpoint in ("actions/runs/901", "actions/runs/902"):
            return {"path": ".github/workflows/proxy-rust.yml", "head_repository": {"full_name": review.REPO}, "head_sha": producer_head}
        if endpoint.endswith("/attempts/1"):
            return {"head_sha": producer_head}
        if "/jobs?" in endpoint:
            run_id = endpoint.split("/")[2]
            rec = records[run_id]
            return {"jobs": [{"name": "Build", "status": "completed", "conclusion": "success",
                              "started_at": rec["build"]["built_at"], "completed_at": rec["finished_at"],
                              "steps": [{"name": "Test", "conclusion": "success"}]}]}
        raise AssertionError(endpoint)

    real_run = subprocess.run

    def fake_run(cmd, *a, **k):
        if cmd[:2] == ["gh", "api"] and cmd[2].endswith("/zip"):
            art_id = cmd[2].split("/")[-2]
            k["stdout"].write(archives[art_id].read_bytes())
            return subprocess.CompletedProcess(cmd, 0)
        return real_run(cmd, *a, **k)

    monkeypatch.setattr(review, "gh", fake_gh)
    monkeypatch.setattr(subprocess, "run", fake_run)

    # Full-scope artifact is rejected because accepted.json changed.
    active_artifacts = [full_art]
    out_full = tmp_path / "stage-full"
    args_full = argparse.Namespace(repository=built.repository, head=candidate_head, platform="linux-amd64",
                                   profile="production", scratch=tmp_path, output=out_full)
    assert review.stage_cli(args_full) is False
    assert not (out_full / "safeyolo").exists()

    # rust-host artifact IS reused across the non-Rust edit and surfaces scope=rust-host.
    active_artifacts = [scoped_art]
    out_scoped = tmp_path / "stage-scoped"
    args_scoped = argparse.Namespace(repository=built.repository, head=candidate_head, platform="linux-amd64",
                                     profile="production", scratch=tmp_path, output=out_scoped)
    assert review.stage_cli(args_scoped) is True
    assert (out_scoped / "safeyolo").is_file()

    # Changing an actual Rust file invalidates even the rust-host hosted artifact.
    (built.repository / "proxy/src/lib.rs").write_text("pub fn v() -> u32 { 2 }\n")
    built.git("add", ".")
    built.git("commit", "-qm", "rust candidate edit")
    rust_head = built.git("rev-parse", "HEAD")
    out_rust = tmp_path / "stage-rust"
    args_rust = argparse.Namespace(repository=built.repository, head=rust_head, platform="linux-amd64",
                                   profile="production", scratch=tmp_path, output=out_rust)
    assert review.stage_cli(args_rust) is False
    assert not (out_rust / "safeyolo").exists()


def test_multi_binary_artifacts_env_keeps_indirect_gate_and_verifies_artifacts_strictly(built, monkeypatch, tmp_path):
    compiler = shutil.which("cc")
    assert compiler
    cli_bin = built.share / "safeyolo"
    proxy_bin = built.share / "safeyolo-proxy"
    cli_build = built.share / "cli-build.json"
    proxy_build = built.share / "proxy-build.json"
    for binary, record_path in ((cli_bin, cli_build), (proxy_bin, proxy_build)):
        res = run(
            "build", "--repository", built.repository, "--binary", binary, "--output", record_path,
            "--compiler", compiler, "--profile", "debug", "--target", sys.platform,
            "--", compiler, "native.c", "-o", binary,
        )
        assert res.returncode == 0, res.stderr

    # --extra-build without --artifacts-env and colliding --binary-env/--artifacts-env must fail closed.
    bad = run(
        "test", "--repository", built.repository, "--build", cli_build, "--extra-build", proxy_build,
        "--output", built.share / "missing-env.json", "--", "{binary}",
    )
    assert bad.returncode == 1 and "--artifacts-env" in bad.stderr
    colliding = run(
        "test", "--repository", built.repository, "--build", cli_build, "--extra-build", proxy_build,
        "--binary-env", "SAFEYOLO_NATIVE_ARTIFACTS", "--artifacts-env", "SAFEYOLO_NATIVE_ARTIFACTS",
        "--output", built.share / "colliding-env.json", "--", sys.executable, "-c", "pass",
    )
    assert colliding.returncode == 1 and "distinct" in colliding.stderr

    # Indirect command with --artifacts-env stages read-only disk-backed dir, STILL fails verify_local/verify_hosted,
    # and passes explicit verify-artifacts / verify_local_artifacts.
    evidence = built.share / "multi-binary-indirect.json"
    probe = (
        "import os, pathlib, stat, subprocess; "
        "d = pathlib.Path(os.environ['SAFEYOLO_NATIVE_ARTIFACTS']); "
        "assert d.parent == pathlib.Path(" + repr(str(built.share.resolve())) + "); "
        "assert (stat.S_IMODE(d.stat().st_mode) & 0o222) == 0; "
        "assert sorted(p.name for p in d.iterdir()) == ['safeyolo', 'safeyolo-proxy']; "
        "subprocess.check_call([str(d / 'safeyolo')]); "
        "subprocess.check_call([str(d / 'safeyolo-proxy')])"
    )
    recorded = run(
        "test", "--repository", built.repository, "--build", cli_build, "--extra-build", proxy_build,
        "--artifacts-env", "SAFEYOLO_NATIVE_ARTIFACTS", "--output", evidence,
        "--", sys.executable, "-c", probe,
    )
    assert recorded.returncode == 0, recorded.stderr
    assert "Binary use is unverified for this indirect command" in recorded.stdout

    # Security invariant: verify_local MUST refuse indirect commands even when --artifacts-env was set.
    with pytest.raises(ValueError, match="indirect test command"):
        review.verify_local(built.repository, built.head, str(evidence), built.share)

    # Explicit verify-artifacts CLI verifies all staged binaries and warns about indirect consumption.
    art_cli = run(
        "verify-artifacts", "--repository", built.repository, "--head", built.head,
        "--shared-root", built.share, "--reference", str(evidence),
    )
    assert art_cli.returncode == 0, art_cli.stderr
    art_payload = json.loads(art_cli.stdout)
    assert art_payload["passed"] is True
    assert "artifacts [safeyolo, safeyolo-proxy] via SAFEYOLO_NATIVE_ARTIFACTS" in art_payload["summary"]
    assert "confirm fixture consumption from test log" in art_payload["summary"]

    # Direct {binary} command with --artifacts-env passes BOTH verify_local and verify_hosted (multi-binary ZIP).
    direct_ev = built.share / "multi-binary-direct.json"
    direct_rec = run(
        "test", "--repository", built.repository, "--build", cli_build, "--extra-build", proxy_build,
        "--artifacts-env", "SAFEYOLO_NATIVE_ARTIFACTS", "--actions-job", "Native", "--actions-test-step", "Test",
        "--output", direct_ev, "--", "{binary}",
        env={"GITHUB_RUN_ID": "88", "GITHUB_RUN_ATTEMPT": "1"},
    )
    assert direct_rec.returncode == 0, direct_rec.stderr
    direct_summary = review.verify_local(built.repository, built.head, str(direct_ev), built.share)
    assert "artifacts [safeyolo, safeyolo-proxy] via SAFEYOLO_NATIVE_ARTIFACTS" in direct_summary

    # Verify hosted multi-binary ZIP passes when intact and fails when extra binary is tampered.
    direct_data = json.loads(direct_ev.read_text())
    archive = tmp_path / "multi-hosted.zip"
    with zipfile.ZipFile(archive, "w") as pkg:
        pkg.writestr(review.RECORD, json.dumps(direct_data))
        pkg.write(cli_bin, "safeyolo")
        pkg.write(proxy_bin, "safeyolo-proxy")
        pkg.write(direct_ev.with_suffix(".log"), direct_data["log"]["path"])
    art_meta = {"expired": False, "digest": "sha256:" + review.checksum(archive),
                "workflow_run": {"id": 88, "head_sha": built.head}, "created_at": direct_data["finished_at"]}

    def hosted_gh(endpoint: str):
        if endpoint == "actions/artifacts/701":
            return art_meta
        if endpoint == "actions/runs/88/attempts/1":
            return {"head_sha": built.head}
        if endpoint.startswith("actions/runs/88/attempts/1/jobs?"):
            return {"jobs": [{"name": "Native", "steps": [{"name": "Test", "conclusion": "success"}]}]}
        raise AssertionError(endpoint)

    real_run = subprocess.run

    def hosted_run(cmd, *a, **k):
        if cmd[:2] == ["gh", "api"] and cmd[2].endswith("/zip"):
            k["stdout"].write(archive.read_bytes())
            return subprocess.CompletedProcess(cmd, 0)
        return real_run(cmd, *a, **k)

    monkeypatch.setattr(review, "gh", hosted_gh)
    monkeypatch.setattr(subprocess, "run", hosted_run)
    hosted_summary = review.verify_hosted(built.repository, built.head, 88, 701, tmp_path)
    assert "artifacts [safeyolo, safeyolo-proxy] via SAFEYOLO_NATIVE_ARTIFACTS" in hosted_summary

    # Malformed / spoofed artifacts manifest entries must all fail closed.
    base_rec = json.loads(evidence.read_text())
    checksum_fn = lambda name: review.checksum(built.share / name)  # noqa: E731

    missing_primary = json.loads(json.dumps(base_rec))
    missing_primary["artifacts"] = [e for e in missing_primary["artifacts"] if e["name"] != "safeyolo"]
    with pytest.raises(ValueError, match="include the primary build binary"):
        review.verify_artifacts_record(built.repository, built.head, missing_primary, checksum_fn)

    spoofed_name = json.loads(json.dumps(base_rec))
    spoofed_name["artifacts"][1]["name"] = "other-name"
    with pytest.raises(ValueError, match="match its build binary filename"):
        review.verify_artifacts_record(built.repository, built.head, spoofed_name, checksum_fn)

    traversal_name = json.loads(json.dumps(base_rec))
    traversal_name["artifacts"][1]["name"] = "../safeyolo-proxy"
    with pytest.raises(ValueError, match="bare binary filename"):
        review.verify_artifacts_record(built.repository, built.head, traversal_name, checksum_fn)

    dup_name = json.loads(json.dumps(base_rec))
    dup_name["artifacts"].append(json.loads(json.dumps(dup_name["artifacts"][0])))
    with pytest.raises(ValueError, match="duplicate artifact binary name"):
        review.verify_artifacts_record(built.repository, built.head, dup_name, checksum_fn)

    bad_build_type = json.loads(json.dumps(base_rec))
    bad_build_type["artifacts"][1]["build"] = "not-a-dict"
    with pytest.raises(ValueError, match="missing build-time identity"):
        review.verify_artifacts_record(built.repository, built.head, bad_build_type, checksum_fn)

    bad_env = json.loads(json.dumps(base_rec))
    bad_env["artifacts_env"] = "PATH"
    with pytest.raises(ValueError, match="artifacts selector environment"):
        review.verify_artifacts_record(built.repository, built.head, bad_env, checksum_fn)

    # Stale --extra-build after a source edit must fail at record_test time.
    (built.repository / "native.c").write_text("int main(void) { return 0; }\n/* edited */\n")
    built.git("add", ".")
    built.git("commit", "-qm", "edit native.c")
    fresh_cli_build = built.share / "cli-fresh-build.json"
    fresh_cli_bin = built.share / "safeyolo-fresh"
    assert run(
        "build", "--repository", built.repository, "--binary", fresh_cli_bin, "--output", fresh_cli_build,
        "--compiler", compiler, "--profile", "debug", "--target", sys.platform,
        "--", compiler, "native.c", "-o", fresh_cli_bin,
    ).returncode == 0
    stale_extra = run(
        "test", "--repository", built.repository, "--build", fresh_cli_build, "--extra-build", proxy_build,
        "--artifacts-env", "SAFEYOLO_NATIVE_ARTIFACTS", "--output", built.share / "stale-extra.json",
        "--", "{binary}",
    )
    assert stale_extra.returncode == 1 and "build inputs changed" in stale_extra.stderr

    # Tampering with any extra binary on disk must fail verify-artifacts and verify_local.
    proxy_bin.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="artifact binary checksum differs"):
        review.verify_local_artifacts(built.repository, built.head, str(evidence), built.share)
    with pytest.raises(ValueError, match="artifact binary checksum differs"):
        review.verify_local(built.repository, built.head, str(direct_ev), built.share)


def test_staged_copy_fallback_detects_mutated_copy_and_passes_unchanged_control(tmp_path, monkeypatch):
    """Verify copy-fallback staged artifacts are checksummed before and after the child exits (compiler-free)."""
    repository = tmp_path / "repo"
    repository.mkdir()
    subprocess.check_call(["git", "-C", str(repository), "init", "-q"])
    subprocess.check_call(["git", "-C", str(repository), "config", "user.name", "Fixture"])
    subprocess.check_call(["git", "-C", str(repository), "config", "user.email", "fixture@example.invalid"])
    (repository / "proxy/src").mkdir(parents=True)
    (repository / "proxy/src/lib.rs").write_text("pub fn ok() {}\n")
    subprocess.check_call(["git", "-C", str(repository), "add", "."])
    subprocess.check_call(["git", "-C", str(repository), "commit", "-qm", "initial"])
    head = subprocess.check_output(["git", "-C", str(repository), "rev-parse", "HEAD"], text=True).strip()

    share = tmp_path / "share"
    share.mkdir()
    first = share / "safeyolo"
    second = share / "safeyolo-proxy"
    first_build = share / "first-build.json"
    second_build = share / "second-build.json"
    for target, payload, build_path in (
        (first, b"inert-cli-bytes\n", first_build),
        (second, b"inert-proxy-bytes\n", second_build),
    ):
        args = argparse.Namespace(
            repository=repository, output=build_path, binary=target, test_binary=False,
            input_scope="rust-host", compiler="fixture", profile="debug", target=sys.platform,
            command=["--", sys.executable, "-c",
                     f"from pathlib import Path; Path({str(target)!r}).write_bytes({payload!r})"],
        )
        assert review.record_build(args) == 0

    def fail_link(_src, _dst):
        raise OSError(errno.EXDEV, "Invalid cross-device link")

    monkeypatch.setattr(os, "link", fail_link)

    def make_test_args(output_path: Path, script: str) -> argparse.Namespace:
        return argparse.Namespace(
            repository=repository, output=output_path, build=first_build, extra_build=[second_build],
            artifacts_env="SAFEYOLO_NATIVE_ARTIFACTS", binary_env=None,
            actions_job=None, actions_test_step=None,
            command=["--", sys.executable, "-c", script],
        )

    # Control: unchanged copied artifacts pass recording and artifact verification.
    control_ev = share / "control.json"
    control_script = (
        "import os, pathlib; d = pathlib.Path(os.environ['SAFEYOLO_NATIVE_ARTIFACTS']); "
        "assert sorted(p.name for p in d.iterdir()) == ['safeyolo', 'safeyolo-proxy']; "
        "assert (d / 'safeyolo').read_bytes() == b'inert-cli-bytes\\n'; "
        "assert (d / 'safeyolo-proxy').read_bytes() == b'inert-proxy-bytes\\n'"
    )
    assert review.record_test(make_test_args(control_ev, control_script)) == 0
    summary = review.verify_local_artifacts(repository, head, str(control_ev), share)
    assert "artifacts [safeyolo, safeyolo-proxy] via SAFEYOLO_NATIVE_ARTIFACTS" in summary

    # Defect case: mutating a staged copy while leaving the original untouched must fail closed.
    mutated_ev = share / "mutated.json"
    mutate_script = (
        "import os, pathlib; d = pathlib.Path(os.environ['SAFEYOLO_NATIVE_ARTIFACTS']); "
        "p = d / 'safeyolo-proxy'; d.chmod(0o700); p.chmod(0o700); "
        "p.write_bytes(b'mutated-copy\\n'); p.chmod(0o500); d.chmod(0o500)"
    )
    with pytest.raises(ValueError, match="source or binary changed during the test"):
        review.record_test(make_test_args(mutated_ev, mutate_script))
    assert not mutated_ev.exists()
    assert second.read_bytes() == b"inert-proxy-bytes\n"

    # Symlink replacement or dropping an extra file into the staged dir must also fail closed.
    symlink_ev = share / "symlink.json"
    symlink_script = (
        "import os, pathlib; d = pathlib.Path(os.environ['SAFEYOLO_NATIVE_ARTIFACTS']); "
        f"p = d / 'safeyolo-proxy'; d.chmod(0o700); p.unlink(); p.symlink_to({str(second)!r}); d.chmod(0o500)"
    )
    with pytest.raises(ValueError, match="source or binary changed during the test"):
        review.record_test(make_test_args(symlink_ev, symlink_script))
    assert not symlink_ev.exists()

    extra_ev = share / "extra.json"
    extra_script = (
        "import os, pathlib; d = pathlib.Path(os.environ['SAFEYOLO_NATIVE_ARTIFACTS']); "
        "d.chmod(0o700); (d / 'rogue').write_bytes(b'x'); d.chmod(0o500)"
    )
    with pytest.raises(ValueError, match="source or binary changed during the test"):
        review.record_test(make_test_args(extra_ev, extra_script))
    assert not extra_ev.exists()

    # Pre-start copy corruption must fail before launching the child process.
    real_copy2 = shutil.copy2
    marker = share / "child-ran"

    def corrupt_copy2(src, dst, *a, **k):
        res = real_copy2(src, dst, *a, **k)
        if Path(dst).name == "safeyolo-proxy":
            Path(dst).write_bytes(b"corrupted-during-copy\n")
        return res

    monkeypatch.setattr(shutil, "copy2", corrupt_copy2)
    prestart_ev = share / "prestart.json"
    prestart_script = f"from pathlib import Path; Path({str(marker)!r}).write_text('ran')"
    with pytest.raises(ValueError, match="source or binary changed during the test"):
        review.record_test(make_test_args(prestart_ev, prestart_script))
    assert not marker.exists()
    assert not prestart_ev.exists()



