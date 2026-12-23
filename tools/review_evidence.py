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


RUST_HOST_INPUT_PATHS = (
    ".cargo",
    "rust-toolchain",
    "rust-toolchain.toml",
    "LICENSE",
    "proxy",
    "host-executor",
    "cli/src/safeyolo/services",
    "cli/src/safeyolo/agent_context/skills",
    "cli/src/safeyolo/launchers",
    "cli/src/safeyolo/guest-desktop.sh",
    "contrib",
    "docs/AGENTS.md",
    "install.sh",
    "scripts/native_package.sh",
    "scripts/rust_build_identity.rs",
    "scripts/cargo_with_space.sh",
    "repo-map.toml",
    "tests/proxy_contracts/coord_watch_compact.json",
)
INPUT_SCOPES = {
    "full": (),
    "rust-host": RUST_HOST_INPUT_PATHS,
}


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
        if not tests and name.startswith(("tests/", "cli/tests/", "proxy/tests/", "vm/Tests/")):
            continue
        selected.append(entry)
    return hashlib.sha256(b"\0".join(selected)).hexdigest()


def build_inputs_sha256(repository: Path, commit: str, *, tests: bool, input_scope: str = "full") -> str:
    if not isinstance(input_scope, str) or input_scope not in INPUT_SCOPES:
        raise ValueError(f"unsupported build input scope: {input_scope!r}")
    return source_tree(repository, commit, tests=tests, paths=INPUT_SCOPES[input_scope])


def format_scope_suffix(build: dict) -> str:
    scope = build.get("input_scope", "full")
    return f" (scope={scope})" if scope != "full" else ""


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
    input_scope = getattr(args, "input_scope", "full")
    inputs = build_inputs_sha256(repository, source, tests=args.test_binary, input_scope=input_scope)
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
    if input_scope != "full":
        record["input_scope"] = input_scope
    write_record(args.output, record)
    return 0


def replace_binary(argv: list[str], binary: str) -> list[str]:
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x for x in argv):
        raise ValueError("the exact test command is missing")
    return [x.replace("{binary}", binary) for x in argv]


def load_verified_build(repository: Path, source: str, build_path: Path) -> tuple[dict, Path, str]:
    build = read_record(build_path.read_bytes())
    input_scope = build.get("input_scope", "full")
    binary_info = build.get("binary")
    if (build.get("schema") != BUILD_SCHEMA
            or type(build.get("test_binary")) is not bool
            or not isinstance(binary_info, dict)
            or not isinstance(binary_info.get("path"), str)
            or not isinstance(binary_info.get("sha256"), str)):
        raise ValueError("build record is missing required identity fields")
    if build_inputs_sha256(repository, source, tests=build["test_binary"], input_scope=input_scope) != build.get("inputs_sha256"):
        raise ValueError("build inputs changed; select a matching build")
    binary = (build_path.resolve().parent / binary_info["path"]).resolve(strict=True)
    before = checksum(binary)
    if before != binary_info["sha256"]:
        raise ValueError("binary checksum differs from its build record")
    return build, binary, before


def validate_selector_env(name: object, message: str) -> str:
    if not isinstance(name, str) or not re.fullmatch(r"SAFEYOLO_[A-Z0-9_]+", name):
        raise ValueError(message)
    return name


def prepare_test_environment(
    args: argparse.Namespace,
    loaded_builds: list[tuple[dict, Path, str]],
    template: list[str],
) -> tuple[dict[str, str], str | None]:
    environment: dict[str, str] = {}
    artifacts_env = getattr(args, "artifacts_env", None)
    if args.binary_env:
        validate_selector_env(args.binary_env, "use the test fixture's SAFEYOLO_ binary selector")
        environment[args.binary_env] = str(loaded_builds[0][1])
    if artifacts_env:
        validate_selector_env(artifacts_env, "use the test fixture's SAFEYOLO_ artifacts directory selector")
        if args.binary_env and args.binary_env == artifacts_env:
            raise ValueError("--binary-env and --artifacts-env must be distinct")
        names = [item_binary.name for _, item_binary, _ in loaded_builds]
        if len(names) != len(set(names)):
            raise ValueError("artifact build binaries must have distinct filenames")
    elif not args.binary_env and template[0] != "{binary}":
        raise ValueError("run {binary} as the test command or use the fixture's --binary-env")
    return environment, artifacts_env


def verify_staged_artifacts(staged_root: Path, loaded_builds: list[tuple[dict, Path, str]]) -> None:
    expected = {item_binary.name: item_before for _, item_binary, item_before in loaded_builds}
    try:
        actual_names = {entry.name for entry in staged_root.iterdir()}
    except OSError as error:
        raise ValueError("source or binary changed during the test") from error
    if actual_names != set(expected):
        raise ValueError("source or binary changed during the test")
    for name, expected_digest in expected.items():
        try:
            with shared_file(staged_root, staged_root / name) as stream:
                actual_digest = hashlib.file_digest(stream, "sha256").hexdigest()
        except (OSError, ValueError) as error:
            raise ValueError("source or binary changed during the test") from error
        if actual_digest != expected_digest:
            raise ValueError("source or binary changed during the test")


@contextmanager
def staged_artifacts_dir(output_dir: Path, loaded_builds: list[tuple[dict, Path, str]], artifacts_env: str | None):
    if not artifacts_env:
        yield None
        return
    with tempfile.TemporaryDirectory(prefix="review-evidence-artifacts-", dir=output_dir) as staged_dir:
        staged_root = Path(staged_dir)
        for _, item_binary, _ in loaded_builds:
            staged_path = staged_root / item_binary.name
            try:
                os.link(item_binary, staged_path)
            except OSError:
                shutil.copy2(item_binary, staged_path)
                staged_path.chmod(0o500)
        verify_staged_artifacts(staged_root, loaded_builds)
        staged_root.chmod(0o500)
        try:
            yield staged_dir
            verify_staged_artifacts(staged_root, loaded_builds)
        finally:
            staged_root.chmod(0o700)


def build_artifacts_manifest(loaded_builds: list[tuple[dict, Path, str]], output_dir: Path) -> list[dict]:
    artifacts = []
    for item_build, item_binary, item_before in loaded_builds:
        entry_build = json.loads(json.dumps(item_build))
        entry_build["binary"]["path"] = os.path.relpath(item_binary, output_dir)
        artifacts.append({"name": item_binary.name, "build": entry_build, "sha256": item_before})
    return artifacts


def record_test(args: argparse.Namespace) -> int:
    repository = args.repository.resolve()
    source = clean_source(repository)
    extra_build_paths = getattr(args, "extra_build", None) or []
    if extra_build_paths and not getattr(args, "artifacts_env", None):
        raise ValueError("--extra-build requires --artifacts-env")
    loaded_builds = [load_verified_build(repository, source, path) for path in (args.build, *extra_build_paths)]
    build, binary, before = loaded_builds[0]
    template = command(args.command)
    environment, artifacts_env = prepare_test_environment(args, loaded_builds, template)
    executed = replace_binary(template, str(binary))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    output_dir = args.output.resolve().parent
    log = args.output.with_suffix(".log")
    if args.output.exists():
        raise ValueError("choose a fresh evidence output for this test")
    with staged_artifacts_dir(output_dir, loaded_builds, artifacts_env) as staged_dir:
        if artifacts_env and staged_dir is not None:
            environment[artifacts_env] = staged_dir
        with log.open("xb") as stream:
            result = subprocess.run(executed, cwd=repository, env={**os.environ, **environment},
                                    stdout=stream, stderr=subprocess.STDOUT, check=False)
    if any(checksum(item_binary) != item_before for _, item_binary, item_before in loaded_builds) or clean_source(repository) != source:
        raise ValueError("source or binary changed during the test")
    build["binary"]["path"] = os.path.relpath(binary, output_dir)
    record = {
        "schema": TEST_SCHEMA, "build": build, "source_commit": source,
        "test_inputs_sha256": source_tree(repository, source, tests=True),
        "command": template, "executed_command": executed, "environment": environment,
        "binary_selected": str(binary), "binary_sha256": before,
        "exit_code": result.returncode, "finished_at": datetime.now(UTC).isoformat(),
        "log": {"path": log.name, "sha256": checksum(log)},
        "actions": {key: os.environ.get(key) for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")},
    }
    if artifacts_env:
        record["artifacts_env"] = artifacts_env
        record["artifacts"] = build_artifacts_manifest(loaded_builds, output_dir)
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


def verify_build_source(repository: Path, head: str, build: dict) -> str:
    if not isinstance(build, dict) or build.get("schema") != BUILD_SCHEMA:
        raise ValueError("missing build-time identity")
    built = revision(build["source_commit"])
    if not all(isinstance(build.get(key), str) and build[key].strip()
               for key in ("compiler", "profile", "target", "built_at")):
        raise ValueError("build command/compiler/profile/target is missing")
    if not isinstance(build.get("command"), list) or not build["command"] or not all(
        isinstance(part, str) and part for part in build["command"]
    ):
        raise ValueError("the exact build command is missing")
    if type(build["test_binary"]) is not bool:
        raise ValueError("build must identify a runtime or compiled test binary")
    input_scope = build.get("input_scope", "full")
    if build["inputs_sha256"] != build_inputs_sha256(repository, built, tests=build["test_binary"], input_scope=input_scope):
        raise ValueError("build record does not match its source inputs")
    if build_inputs_sha256(repository, head, tests=build["test_binary"], input_scope=input_scope) != build["inputs_sha256"]:
        raise ValueError("binary build inputs differ from the current PR head")
    return built


def verify_source(repository: Path, head: str, record: dict) -> tuple[str, str]:
    built = verify_build_source(repository, head, record["build"])
    tested = revision(record["source_commit"])
    if (record["test_inputs_sha256"] != source_tree(repository, tested, tests=True)
            or record["test_inputs_sha256"] != source_tree(repository, head, tests=True)):
        raise ValueError("test result is stale for the current PR head")
    return built, tested


def verify_record_core(repository: Path, head: str, record: dict, file_checksum) -> tuple[str, str, str, str, dict]:
    if record.get("schema") != TEST_SCHEMA:
        raise ValueError("missing recorded focused test")
    built, tested = verify_source(repository, head, record)
    binary_info = record["build"].get("binary")
    if not isinstance(binary_info, dict) or not isinstance(binary_info.get("path"), str) or not binary_info["path"]:
        raise ValueError("missing binary path")
    primary_path = binary_info["path"]
    digest = binary_info.get("sha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("missing binary SHA-256")
    if file_checksum(primary_path) != digest or record["binary_sha256"] != digest:
        raise ValueError("binary checksum differs from build or test record")
    if type(record["exit_code"]) is not int or record["exit_code"] != 0:
        raise ValueError("the recorded test did not pass")
    selected = record["binary_selected"]
    expected = replace_binary(record["command"], selected)
    environment = record["environment"]
    if not isinstance(environment, dict):
        raise ValueError("test binary selectors must be an environment object")
    if record["executed_command"] != expected:
        raise ValueError("test command is not bound to the recorded binary")
    if file_checksum(record["log"]["path"]) != record["log"]["sha256"]:
        raise ValueError("test log is missing or changed")
    return built, tested, primary_path, digest, environment


def verify_artifact_entry(repository: Path, head: str, entry: object, file_checksum) -> tuple[str, str, str]:
    if not isinstance(entry, dict):
        raise ValueError("artifact entry must be an object")
    name = entry.get("name")
    if not isinstance(name, str) or not name or "/" in name or "\\" in name or name in {".", ".."}:
        raise ValueError("artifact entry must specify a bare binary filename")
    entry_build = entry.get("build")
    verify_build_source(repository, head, entry_build)
    entry_binary = entry_build.get("binary")
    if not isinstance(entry_binary, dict) or not isinstance(entry_binary.get("path"), str) or not entry_binary["path"]:
        raise ValueError("artifact build is missing binary path")
    entry_path = entry_binary["path"]
    if PurePosixPath(entry_path).name != name:
        raise ValueError("artifact name must match its build binary filename")
    entry_digest = entry.get("sha256")
    if not isinstance(entry_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", entry_digest):
        raise ValueError("missing artifact binary SHA-256")
    if entry_binary.get("sha256") != entry_digest or file_checksum(entry_path) != entry_digest:
        raise ValueError("artifact binary checksum differs from build or test record")
    return name, entry_path, entry_digest


def verify_artifacts(repository: Path, head: str, record: dict, file_checksum) -> tuple[str, list[str]]:
    environment = record["environment"]
    primary_binary = record["build"]["binary"]
    primary_binding = (primary_binary["path"], primary_binary["sha256"])
    artifacts_env = validate_selector_env(record.get("artifacts_env"), "artifacts selector environment is missing or invalid")
    if not isinstance(environment.get(artifacts_env), str) or not environment[artifacts_env]:
        raise ValueError("artifacts selector environment is missing or invalid")
    artifacts = record.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise ValueError("recorded artifacts list must be nonempty")
    seen_names: set[str] = set()
    seen_bindings: set[tuple[str, str]] = set()
    for entry in artifacts:
        name, entry_path, entry_digest = verify_artifact_entry(repository, head, entry, file_checksum)
        if name in seen_names:
            raise ValueError("duplicate artifact binary name")
        binding = (entry_path, entry_digest)
        if binding in seen_bindings:
            raise ValueError("duplicate artifact binary binding")
        seen_names.add(name)
        seen_bindings.add(binding)
    if primary_binding not in seen_bindings:
        raise ValueError("recorded artifacts must include the primary build binary")
    return artifacts_env, sorted(seen_names)


def verify_record(repository: Path, head: str, record: dict, file_checksum) -> str:
    built, tested, _, digest, _ = verify_record_core(repository, head, record, file_checksum)
    # Setting a fixture's selector does not establish that it consumed the
    # binary. Only direct execution is established by this recorder.
    if record["command"][0] != "{binary}":
        raise ValueError("binary use is unverified for an indirect test command")
    scope_suffix = format_scope_suffix(record["build"])
    if "artifacts" in record or "artifacts_env" in record:
        artifacts_env, names = verify_artifacts(repository, head, record, file_checksum)
        return f"Verified build {built}, test {tested}, artifacts [{', '.join(names)}] via {artifacts_env}{scope_suffix}."
    return f"Verified build {built}, test {tested}, binary SHA-256 {digest}{scope_suffix}."


def verify_artifacts_record(repository: Path, head: str, record: dict, file_checksum) -> str:
    """Verify staged multi-binary artifact records without weakening verify_record's direct-execution gate."""
    built, tested, _, _, _ = verify_record_core(repository, head, record, file_checksum)
    if "artifacts" not in record and "artifacts_env" not in record:
        raise ValueError("record contains no staged artifacts")
    artifacts_env, names = verify_artifacts(repository, head, record, file_checksum)
    scope_suffix = format_scope_suffix(record["build"])
    caveat = "" if record["command"][0] == "{binary}" else " (indirect command; confirm fixture consumption from test log)"
    return f"Verified build {built}, test {tested}, artifacts [{', '.join(names)}] via {artifacts_env}{scope_suffix}{caveat}."


def verify_local(repository: Path, head: str, reference: str, root: Path) -> str:
    evidence = Path(reference)
    with shared_file(root, evidence) as stream:
        record = read_record(stream.read(1024 * 1024 + 1))

    def local_checksum(name):
        with shared_file(root, evidence.parent / name) as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    return verify_record(repository, head, record, local_checksum)


def verify_local_artifacts(repository: Path, head: str, reference: str, root: Path) -> str:
    evidence = Path(reference)
    with shared_file(root, evidence) as stream:
        record = read_record(stream.read(1024 * 1024 + 1))

    def local_checksum(name):
        with shared_file(root, evidence.parent / name) as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    return verify_artifacts_record(repository, head, record, local_checksum)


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
                input_scope = build.get("input_scope", "full")
                if build_inputs_sha256(repository, head, tests=False, input_scope=input_scope) != build["inputs_sha256"]:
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
                           f"build {build['source_commit']}, SHA-256 {build['binary']['sha256']}"
                           f"{format_scope_suffix(build)}. "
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
        if (source_tree(args.repository, source, tests=False) != source_tree(args.repository, args.head, tests=False)
                and build_inputs_sha256(args.repository, source, tests=False, input_scope="rust-host")
                != build_inputs_sha256(args.repository, args.head, tests=False, input_scope="rust-host")):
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
            sub.add_argument("--input-scope", choices=tuple(INPUT_SCOPES), default="full",
                             help="scope of repository files hashed into build inputs_sha256")
            for name in ("compiler", "profile", "target"):
                sub.add_argument("--" + name, required=True)
        else:
            sub.add_argument("--build", type=Path, required=True)
            sub.add_argument("--extra-build", type=Path, action="append", default=[],
                             help="additional verified build record to stage alongside --build under --artifacts-env")
            sub.add_argument("--artifacts-env",
                             help="bind an isolated directory of verified build binaries to a SAFEYOLO_ env var (e.g. SAFEYOLO_NATIVE_ARTIFACTS)")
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
    verify_art = modes.add_parser("verify-artifacts", help="verify staged multi-binary artifact records without waiving indirect-command review")
    verify_art.add_argument("--repository", type=Path, required=True, help="trusted Git object store containing head/build/test commits")
    verify_art.add_argument("--head", required=True)
    verify_art.add_argument("--shared-root", type=Path, required=True, help="Lens's nonsecret shared evidence mount")
    verify_art.add_argument("--reference", required=True, help="path to recorded test evidence JSON inside --shared-root")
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
        if arguments.mode == "verify-artifacts":
            try:
                summary = verify_local_artifacts(arguments.repository, arguments.head, arguments.reference, arguments.shared_root)
                passed = True
            except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
                passed, summary = False, "Artifact evidence unavailable: " + str(error)[:2000]
            print(json.dumps({"check_name": "Review artifacts", "head": arguments.head, "passed": passed,
                              "summary": summary, "reference": arguments.reference}))
            return 0 if passed else 1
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
