#!/usr/bin/env python3
"""Record existing builds/tests and verify their bytes without running PR code."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

REPO = "craigbalding/safeyolo"
CHECK = "Review evidence"
RECORD = "review-evidence.json"
BUILD_SCHEMA = "safeyolo.review-build/v1"
TEST_SCHEMA = "safeyolo.review-test/v1"


def git(repository: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(repository), *args], timeout=60)


def revision(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
        raise ValueError("a full source commit is required")
    return value


def documentation(name: str) -> bool:
    # docs/AGENTS.md is embedded in the demo/lab binaries. Skills and vendored
    # Markdown under source directories are also build inputs.
    return (name.endswith((".md", ".rst"))
            and ("/" not in name or (name.startswith("docs/") and name != "docs/AGENTS.md")))


def source_tree(repository: Path, commit: str, *, tests: bool, paths: tuple[str, ...] = (), exclude_paths: tuple[str, ...] = ()) -> str:
    """Keep embedded unit tests and every build script in the build identity."""
    entries = git(repository, "ls-tree", "-rz", "--full-tree", revision(commit)).split(b"\0")
    selected = []
    for entry in filter(None, entries):
        name = entry.split(b"\t", 1)[1].decode()
        if any(name == path or name.startswith(path + "/") for path in exclude_paths):
            continue
        if paths and not any(name == path or name.startswith(path + "/") for path in paths):
            continue
        if documentation(name):
            continue
        if not tests and name.startswith(("tests/", "cli/tests/", "proxy/tests/", "proxy/unit-tests/", "vm/Tests/")):
            continue
        selected.append(entry)
    return hashlib.sha256(b"\0".join(selected)).hexdigest()


def clean_source(repository: Path) -> str:
    if git(repository, "status", "--porcelain", "--untracked-files=all").strip():
        raise ValueError("commit source changes before recording build or test evidence")
    return revision(git(repository, "rev-parse", "HEAD").decode().strip())


def checksum(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_record(data: bytes) -> dict:
    # Receipts contain commands and identities, never binary bytes or test logs.
    if len(data) > 1024 * 1024:
        raise ValueError("evidence JSON exceeds 1 MiB")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("evidence must be a JSON object")
    return value


def write_record(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")


def command(args: list[str]) -> list[str]:
    result = args[1:] if args[:1] == ["--"] else args
    if not result:
        raise ValueError("supply the existing command after --")
    return result


def record_build(args: argparse.Namespace) -> int:
    repository = args.repository.resolve()
    source = clean_source(repository)
    inputs = source_tree(repository, source, tests=args.test_binary)
    argv = command(args.command)
    # Recording runs in the author's ordinary build environment, with no check
    # publisher credential. Verification below never calls this entrypoint.
    subprocess.run(argv, cwd=repository, env={**os.environ, "SAFEYOLO_BUILD_REVISION": source}, check=True)
    if clean_source(repository) != source:
        raise ValueError("source changed during the build")
    binary = args.binary.resolve(strict=True)
    record = {
        "schema": BUILD_SCHEMA, "source_commit": source, "inputs_sha256": inputs,
        "command": argv, "compiler": args.compiler, "profile": args.profile, "target": args.target,
        "test_binary": args.test_binary,
        "built_at": datetime.now(UTC).isoformat(),
        "binary": {"path": os.path.relpath(binary, args.output.resolve().parent), "sha256": checksum(binary)},
    }
    write_record(args.output, record)
    return 0


def replace_binary(argv: list[str], binary: str) -> list[str]:
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x for x in argv):
        raise ValueError("the exact test command is missing")
    return [x.replace("{binary}", binary) for x in argv]


def record_test(args: argparse.Namespace) -> int:
    repository = args.repository.resolve()
    source = clean_source(repository)
    build = read_record(args.build.read_bytes())
    if build["schema"] != BUILD_SCHEMA or source_tree(repository, source, tests=build["test_binary"]) != build["inputs_sha256"]:
        raise ValueError("build inputs changed; select a matching build")
    binary = (args.build.resolve().parent / build["binary"]["path"]).resolve(strict=True)
    before = checksum(binary)
    if before != build["binary"]["sha256"]:
        raise ValueError("binary checksum differs from its build record")
    template = command(args.command)
    environment = {}
    if args.binary_env:
        if not re.fullmatch(r"SAFEYOLO_[A-Z0-9_]+", args.binary_env):
            raise ValueError("use the test fixture's SAFEYOLO_ binary selector")
        environment[args.binary_env] = str(binary)
    elif template[0] != "{binary}":
        raise ValueError("run {binary} as the test command or use the fixture's --binary-env")
    executed = replace_binary(template, str(binary))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    log = args.output.with_suffix(".log")
    if args.output.exists():
        raise ValueError("choose a fresh evidence output for this test")
    with log.open("xb") as stream:
        result = subprocess.run(executed, cwd=repository, env={**os.environ, **environment},
                                stdout=stream, stderr=subprocess.STDOUT, check=False)
    after = checksum(binary)
    if before != after or clean_source(repository) != source:
        raise ValueError("source or binary changed during the test")
    build["binary"]["path"] = os.path.relpath(binary, args.output.resolve().parent)
    record = {
        "schema": TEST_SCHEMA, "build": build, "source_commit": source,
        "test_inputs_sha256": source_tree(repository, source, tests=True),
        "command": template, "executed_command": executed, "environment": environment,
        "binary_selected": str(binary), "binary_sha256": before,
        "exit_code": result.returncode, "finished_at": datetime.now(UTC).isoformat(),
        "log": {"path": log.name, "sha256": checksum(log)},
        "actions": {key: os.environ.get(key) for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")},
    }
    record["actions"].update(job=args.actions_job, test_step=args.actions_test_step)
    write_record(args.output, record)
    print(f"Source: {source}; build: {build['source_commit']}; binary SHA-256: {before}")
    print(f"Test: {shlex.join(executed)}; exit {result.returncode}")
    if template[0] != "{binary}":
        print("Binary use is unverified for this indirect command; Review evidence cannot pass.")
    print(f"Review evidence: {args.output.resolve()}")
    return result.returncode


@contextmanager
def shared_file(root: Path, path: Path):
    """Walk the approved share by descriptor; candidate links cannot escape it."""
    root = root.resolve(strict=True)
    parts = Path(os.path.abspath(path)).relative_to(root).parts
    if not parts:
        raise ValueError("select an evidence file within the share")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = following
        descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(descriptor, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("evidence and binary must be regular files on the selected share")
            yield stream
    finally:
        os.close(directory)


def verify_source(repository: Path, head: str, record: dict) -> tuple[str, str]:
    build = record["build"]
    if build["schema"] != BUILD_SCHEMA:
        raise ValueError("missing build-time identity")
    built, tested = revision(build["source_commit"]), revision(record["source_commit"])
    if not all(isinstance(build.get(key), str) and build[key].strip()
               for key in ("compiler", "profile", "target", "built_at")):
        raise ValueError("build command/compiler/profile/target is missing")
    if not isinstance(build.get("command"), list) or not build["command"] or not all(
        isinstance(part, str) and part for part in build["command"]
    ):
        raise ValueError("the exact build command is missing")
    if type(build["test_binary"]) is not bool:
        raise ValueError("build must identify a runtime or compiled test binary")
    if build["inputs_sha256"] != source_tree(repository, built, tests=build["test_binary"]):
        raise ValueError("build record does not match its source inputs")
    if source_tree(repository, head, tests=build["test_binary"]) != build["inputs_sha256"]:
        raise ValueError("binary build inputs differ from the current PR head")
    if (record["test_inputs_sha256"] != source_tree(repository, tested, tests=True)
            or record["test_inputs_sha256"] != source_tree(repository, head, tests=True)):
        raise ValueError("test result is stale for the current PR head")
    return built, tested


def verify_record(repository: Path, head: str, record: dict, file_checksum) -> str:
    if record.get("schema") != TEST_SCHEMA:
        raise ValueError("missing recorded focused test")
    built, tested = verify_source(repository, head, record)
    build = record["build"]
    digest = build["binary"]["sha256"]
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("missing binary SHA-256")
    if file_checksum(build["binary"]["path"]) != digest or record["binary_sha256"] != digest:
        raise ValueError("binary checksum differs from build or test record")
    if type(record["exit_code"]) is not int or record["exit_code"] != 0:
        raise ValueError("the recorded test did not pass")
    selected = record["binary_selected"]
    expected = replace_binary(record["command"], selected)
    environment = record["environment"]
    if not isinstance(environment, dict):
        raise ValueError("test binary selectors must be an environment object")
    # Setting a fixture's selector does not establish that it consumed the
    # binary. Only direct execution is established by this recorder.
    if record["command"][0] != "{binary}":
        raise ValueError("binary use is unverified for an indirect test command")
    if record["executed_command"] != expected:
        raise ValueError("test command is not bound to the recorded binary")
    if file_checksum(record["log"]["path"]) != record["log"]["sha256"]:
        raise ValueError("test log is missing or changed")
    return f"Verified build {built}, test {tested}, binary SHA-256 {digest}."


def verify_local(repository: Path, head: str, reference: str, root: Path) -> str:
    evidence = Path(reference)
    with shared_file(root, evidence) as stream:
        record = read_record(stream.read(1024 * 1024 + 1))

    def local_checksum(name):
        with shared_file(root, evidence.parent / name) as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    return verify_record(repository, head, record, local_checksum)


def gh(endpoint: str) -> dict:
    result = subprocess.run(["gh", "api", "--method", "GET", f"repos/{REPO}/{endpoint}"],
                            capture_output=True, check=True, timeout=60)
    return json.loads(result.stdout)


def archive_member(package: zipfile.ZipFile, name: str):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name:
        raise ValueError("artifact evidence must name a relative regular file")
    info = package.getinfo(name)
    if info.is_dir() or stat.S_ISLNK(info.external_attr >> 16):
        raise ValueError("artifact evidence must be a regular file")
    return package.open(info)


def verify_actions_test(record: dict, run_id: int, artifact: dict, *, require_job_success: bool = False) -> None:
    producer = record["actions"]
    attempt = int(producer["GITHUB_RUN_ATTEMPT"])
    run = gh(f"actions/runs/{run_id}/attempts/{attempt}")
    if (str(run_id) != producer["GITHUB_RUN_ID"]
            or run["head_sha"] != record["source_commit"]
            or artifact["workflow_run"]["head_sha"] != record["source_commit"]):
        raise ValueError("artifact/test source differs from the Actions producer")
    jobs = []
    page = 1
    while True:
        rows = gh(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100&page={page}")["jobs"]
        jobs.extend(job for job in rows if job["name"] == producer["job"])
        if len(rows) < 100:
            break
        page += 1
    if len(jobs) != 1:
        raise ValueError("the recorded Actions test job is missing or ambiguous")
    if require_job_success and (jobs[0]["status"] != "completed" or jobs[0]["conclusion"] != "success"):
        raise ValueError("the executable producer job has no successful result")
    if require_job_success:
        def instant(value):
            return datetime.fromisoformat(value.replace("Z", "+00:00"))

        if not (instant(jobs[0]["started_at"]) <= instant(record["build"]["built_at"])
                <= instant(record["finished_at"]) <= instant(artifact["created_at"])
                <= instant(jobs[0]["completed_at"])):
            raise ValueError("executable evidence is outside its producer attempt/job")
    steps = [step for step in jobs[0]["steps"] if step["name"] == producer["test_step"]]
    if len(steps) != 1 or steps[0]["conclusion"] != "success":
        raise ValueError("the recorded Actions test step has no successful result")


def verify_hosted(repository: Path, head: str, run_id: int, artifact_id: int, scratch: Path,
                  *, stage_binary: Path | None = None, profile: str | None = None,
                  target: str | None = None) -> str:
    artifact = gh(f"actions/artifacts/{artifact_id}")
    if artifact["expired"] or artifact["workflow_run"]["id"] != run_id:
        raise ValueError("Actions artifact is expired or belongs to another run")
    digest = artifact.get("digest", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("Actions artifact has no GitHub SHA-256 digest")
    with tempfile.TemporaryDirectory(prefix="review-evidence-", dir=scratch) as temporary:
        archive = Path(temporary) / "artifact.zip"
        with archive.open("xb") as stream:
            subprocess.run(["gh", "api", f"repos/{REPO}/actions/artifacts/{artifact_id}/zip"],
                           stdout=stream, check=True, timeout=180)
        if "sha256:" + checksum(archive) != digest:
            raise ValueError("downloaded Actions artifact checksum differs")
        with zipfile.ZipFile(archive) as package:
            names = package.namelist()
            if len(names) != len(set(names)):
                raise ValueError("Actions artifact contains duplicate names")

            if package.getinfo(RECORD).file_size > 1024 * 1024:
                raise ValueError("evidence JSON exceeds 1 MiB")
            with archive_member(package, RECORD) as stream:
                record = read_record(stream.read())
            verify_actions_test(record, run_id, artifact, require_job_success=stage_binary is not None)

            def archived_checksum(name):
                with archive_member(package, name) as stream:
                    return hashlib.file_digest(stream, "sha256").hexdigest()

            # The artifact and test are sufficient; unrelated matrix jobs need
            # not finish before reporting. No archive member is executed.
            verified_head = record["source_commit"] if stage_binary is not None else head
            summary = verify_record(repository, verified_head, record, archived_checksum)
            if stage_binary is not None:
                build = record["build"]
                if build["test_binary"]:
                    raise ValueError("a compiled test executable cannot supply the runtime CLI")
                if ((profile is not None and build["profile"] != profile)
                        or (target is not None and build["target"] != target)):
                    raise ValueError("executable profile or target differs from the consumer")
                if source_tree(repository, head, tests=False) != build["inputs_sha256"]:
                    raise ValueError("executable build inputs differ from the candidate")
                # The caller owns this scratch path. Only the verified executable
                # is copied, with no overwrite, extraction of scripts or execution.
                with archive_member(package, record["build"]["binary"]["path"]) as binary:
                    with stage_binary.open("xb") as staged:
                        try:
                            shutil.copyfileobj(binary, staged)
                            os.fchmod(staged.fileno(), 0o700)
                        except OSError:
                            stage_binary.unlink()
                            raise
                summary = (f"Staged producer-qualified executable for candidate {head}; "
                           f"build {build['source_commit']}, SHA-256 {build['binary']['sha256']}. "
                           "Candidate tests must run again.")
            return f"{summary} Actions artifact {artifact_id}, archive {digest}."


def stage_cli(args: argparse.Namespace) -> bool:
    """Select an existing qualified CLI; absence keeps the ordinary build path."""
    targets = {"linux-amd64": "x86_64-unknown-linux-gnu", "linux-arm64": "aarch64-unknown-linux-gnu",
               "darwin-arm64": "aarch64-apple-darwin"}
    name = f"review-evidence-{args.platform}"
    page, artifacts = 1, []
    while True:
        rows = gh(f"actions/artifacts?name={name}&per_page=100&page={page}")["artifacts"]
        artifacts.extend(item for item in rows if item["name"] == name and not item["expired"])
        if len(rows) < 100:
            break
        page += 1
    for artifact in sorted(artifacts, key=lambda item: item["id"], reverse=True):
        run_id = artifact["workflow_run"]["id"]
        run = gh(f"actions/runs/{run_id}")
        source = revision(artifact["workflow_run"]["head_sha"])
        if (run["path"] != ".github/workflows/proxy-rust.yml"
                or run["head_repository"]["full_name"] != REPO or run["head_sha"] != source):
            continue
        if subprocess.run(["git", "-C", str(args.repository), "cat-file", "-e", f"{source}^{{commit}}"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False).returncode:
            git(args.repository, "fetch", "--no-tags", "origin", source)
        if source_tree(args.repository, source, tests=False) != source_tree(args.repository, args.head, tests=False):
            continue
        args.output.mkdir(parents=True, exist_ok=True)
        try:
            summary = verify_hosted(args.repository, args.head, run_id, artifact["id"], args.scratch,
                                    stage_binary=args.output / "safeyolo", profile=args.profile, target=targets[args.platform])
        except (ValueError, KeyError, TypeError, zipfile.BadZipFile) as error:
            print(f"CLI artifact {artifact['id']} is ineligible: {error}", file=sys.stderr)
            continue
        print(summary)
        return True
    return False


def verify_no_binary_decision(record: dict, head: str, reference: str) -> str:
    """Consume existing verifier output from an operator-selected reviewer root."""
    summary = record.get("summary", "")
    prefix = "Trusted review found no binary needed: "
    if (record.get("check_name") != CHECK or record.get("head") != head
            or record.get("passed") is not True or record.get("reference") != reference
            or not isinstance(summary, str) or not summary.startswith(prefix)
            or not summary[len(prefix):].strip()):
        raise ValueError("trusted no-binary decision differs from this PR/head or has no qualifying reason")
    return summary


def evidence_reference(body: str) -> str:
    section = re.search(r"(?ms)^## Verification\s*\n(.*?)(?=^## |\Z)", body or "")
    refs = re.findall(r"^Review evidence: (\S+)\s*$", section[1] if section else "", re.MULTILINE)
    if len(refs) != 1:
        raise ValueError("put one Review evidence: reference in the PR Verification section")
    return refs[0]


def verify_pr(args: argparse.Namespace) -> tuple[bool, str, str]:
    pr = gh(f"pulls/{args.pr}")
    if pr["head"]["sha"] != revision(args.head):
        raise ValueError("PR head moved; select the current commit")
    base = revision(pr["base"]["sha"])
    changed = git(args.repository, "diff", "--name-only", "-z", f"{base}...{args.head}").split(b"\0")
    if all(documentation(name.decode()) for name in filter(None, changed)):
        return True, "Documentation-only change; no binary is needed.", pr["html_url"]
    if args.no_binary:
        # This is a trusted verifier decision, never a field from the PR body.
        return True, "Trusted review found no binary needed: " + args.no_binary, pr["html_url"]
    reference = evidence_reference(pr["body"])
    artifact = re.fullmatch(rf"https://github.com/{REPO}/actions/runs/([0-9]+)/artifacts/([0-9]+)", reference)
    if artifact:
        summary = verify_hosted(args.repository, args.head, int(artifact[1]), int(artifact[2]), args.scratch)
    else:
        summary = verify_local(args.repository, args.head, reference, args.shared_root)
    return True, summary, reference


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    modes = result.add_subparsers(dest="mode", required=True)
    for mode in ("build", "test"):
        sub = modes.add_parser(mode)
        sub.add_argument("--repository", type=Path, default=Path.cwd())
        sub.add_argument("--output", type=Path, required=True)
        if mode == "build":
            sub.add_argument("--binary", type=Path, required=True)
            sub.add_argument("--test-binary", action="store_true", help="include external tests in a compiled test executable's build inputs")
            for name in ("compiler", "profile", "target"):
                sub.add_argument("--" + name, required=True)
        else:
            sub.add_argument("--build", type=Path, required=True)
            sub.add_argument("--binary-env", help="set the fixture's binary selector; indirect binary use remains unverified")
            sub.add_argument("--actions-job", help="existing Actions job display name for hosted evidence")
            sub.add_argument("--actions-test-step", help="existing Actions test step name for hosted evidence")
        sub.add_argument("command", nargs=argparse.REMAINDER)
    verify = modes.add_parser("verify")
    verify.add_argument("--repository", type=Path, required=True, help="trusted Git object store containing base/head/build/test commits")
    verify.add_argument("--pr", type=int, required=True)
    verify.add_argument("--head", required=True)
    verify.add_argument("--shared-root", type=Path, required=True, help="Lens's nonsecret shared evidence mount")
    verify.add_argument("--scratch", type=Path, required=True, help="existing disk-backed download scratch")
    verify.add_argument("--no-binary", help="trusted reviewer explanation for a change that needs no binary")
    stage = modes.add_parser("stage-cli", help="stage a qualified source-matched CLI and rerun candidate tests")
    stage.add_argument("--repository", type=Path, default=Path.cwd())
    stage.add_argument("--head", required=True, type=revision)
    stage.add_argument("--platform", required=True, choices=("linux-amd64", "linux-arm64", "darwin-arm64"))
    stage.add_argument("--profile", default="production")
    stage.add_argument("--scratch", type=Path, required=True)
    stage.add_argument("--output", type=Path, required=True)
    return result


def main() -> int:
    arguments = parser().parse_args()
    try:
        if arguments.mode == "build":
            return record_build(arguments)
        if arguments.mode == "test":
            return record_test(arguments)
        if arguments.mode == "stage-cli":
            reused = stage_cli(arguments)
            with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
                output.write(f"reused={str(reused).lower()}\n")
            return 0
        try:
            passed, summary, reference = verify_pr(arguments)
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
            passed, summary, reference = False, "Evidence unavailable: " + str(error)[:2000], f"https://github.com/{REPO}/pull/{arguments.pr}"
        print(json.dumps({"check_name": CHECK, "head": arguments.head, "passed": passed,
                          "summary": summary, "reference": reference}))
        return 0 if passed else 1
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        print(f"Review evidence unavailable: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
