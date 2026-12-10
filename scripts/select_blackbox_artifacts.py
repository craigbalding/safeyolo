#!/usr/bin/env python3
"""Select retained blackbox packages or reuse matching native CI inputs."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

REPOSITORY = "craigbalding/safeyolo"
GUEST_REPOSITORY = "ghcr.io/craigbalding/safeyolo-guest"
HOST_WORKFLOW = ".github/workflows/proxy-rust.yml"
INPUT_WORKFLOW = ".github/workflows/guest-test-inputs.yml"
HOST_WORKFLOWS = (HOST_WORKFLOW, INPUT_WORKFLOW)
GUEST_WORKFLOW = ".github/workflows/guest-oci.yml"
STAGING_TYPE = "application/vnd.safeyolo.guest.staging.v1+json"
PLATFORMS = ("linux-amd64", "linux-arm64", "darwin-arm64")
ROOT = Path(__file__).resolve().parents[1]
INPUT_WORKFLOWS = (*HOST_WORKFLOWS, ".github/workflows/ci.yml")
INPUT_RECEIPT = "native-input.json"
INPUT_PRODUCER_JOB_NAMES = {
    HOST_WORKFLOW: {
        "focused-pr": ("Native platform validation (Ubuntu)",),
        "consumer-contracts": ("Affected circuit, timeline and project contracts",),
        "coord-client": ("Coord client contracts (ubuntu-latest)", "Coord client contracts (macos-latest)"),
    },
    ".github/workflows/ci.yml": {
        "guest-oci-verifier": ("Linux guest OCI verifier",),
    },
}
# These are the current Coord dependency crates and their out-of-crate inputs.
# Runtime source equivalence never relaxes package qualification.
COORD_INPUT_PATHS = (
    "proxy/coord", "proxy/coord-client", "proxy/supervisor-report",
    "proxy/src/inspection", "proxy/src/operator_cli", "proxy/src/audit",
    "proxy/python-json", "host-executor", "proxy/data", "proxy/operator-cli.json",
    "proxy/operator_cli_codegen.rs", "proxy/Cargo.toml", "proxy/Cargo.lock",
    "proxy/rust-toolchain.toml", "proxy/vendor", "proxy/.cargo", ".cargo", "rust-toolchain.toml",
    "rust-toolchain", "scripts/rust_build_identity.rs", "scripts/cargo_with_space.sh",
)


def same_runtime_source(producer: str, candidate: str, kind: str, *, with_guest_coord: bool = False) -> bool:
    # Share the review tool's treatment of test-only and documentation inputs.
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from tools.review_evidence import source_tree

    paths = COORD_INPUT_PATHS if kind == "coord" else ()
    if with_guest_coord:
        paths = (*paths, "scripts/build_guest_command.sh")
    return source_tree(ROOT, producer, tests=False, paths=paths, ignore_component_tests=True) == source_tree(ROOT, candidate, tests=False, paths=paths, ignore_component_tests=True)


def capture(*arguments: str) -> bytes:
    # Tool diagnostics stay on the private console, never in the selection report.
    return subprocess.check_output(arguments, timeout=180)


def gh(endpoint: str) -> dict:
    path = f"repos/{REPOSITORY}" + (f"/{endpoint}" if endpoint else "")
    return json.loads(capture("gh", "api", path))


def pages(endpoint: str, field: str) -> list[dict]:
    path = f"repos/{REPOSITORY}" + (f"/{endpoint}" if endpoint else "")
    result = json.loads(capture("gh", "api", "--paginate", "--slurp", path))
    return [row for page in result for row in page[field]]


def verify_scheduled_input_run(event: dict, branch: str) -> None:
    """Bind scheduled consumers to the successful producer attempt in their event."""
    run_id, attempt = event["id"], event["run_attempt"]
    if any(type(value) is not int or value <= 0 for value in (run_id, attempt)):
        raise ValueError("scheduled input run and attempt must be positive IDs")
    run = gh(f"actions/runs/{run_id}/attempts/{attempt}")
    if (run["path"] != INPUT_WORKFLOW or run["event"] != "schedule"
            or run["head_branch"] != branch or run["head_repository"]["full_name"] != REPOSITORY
            or run["head_sha"] != event["head_sha"] or run["run_attempt"] != attempt
            or run["status"] != "completed" or run["conclusion"] != "success"):
        raise ValueError("scheduled inputs require the exact successful default-branch producer")


def digest(value: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", value) is None:
        raise ValueError("expected a complete SHA-256 digest")
    return value


def utc(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("producer time must be a UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("producer time must be a UTC timestamp") from None
    if parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        raise ValueError("producer time must be UTC")
    return parsed


def verify_bytes(data: bytes, descriptor: dict) -> None:
    expected = digest(descriptor["digest"])
    if len(data) != descriptor["size"] or "sha256:" + hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("retained bytes differ from their descriptor")


def public_descriptor(value: dict) -> dict:
    digest(value["digest"])
    if type(value["size"]) is not int or value["size"] < 0:
        raise ValueError("OCI descriptor size must be a nonnegative integer")
    return {key: value[key] for key in ("digest", "size", "mediaType")}


def installed_binaries(platform: str) -> tuple[str, ...]:
    names = ("bin/safeyolo", "bin/safeyolo-proxy", "bin/safeyolo-coord",
             "assets/guest/safeyolo-guest", "assets/guest/safeyolo-coord")
    return names + (("bin/safeyolo-vm", "bin/vsock-term") if platform == "darwin-arm64" else ())


def verify_producer(producer: dict, source: str, workflow: str, branch: str,
                    *, require_success: bool = True, runtime_only: bool = False) -> dict | None:
    """Verify identity; automatic qualification can skip known unsuccessful jobs."""
    if producer["repository"] != REPOSITORY or producer["workflow"] != workflow:
        raise ValueError("untrusted producer repository/workflow")
    run_id, attempt = (producer[key] for key in ("run_id", "run_attempt"))
    if any(type(value) is not int or value <= 0 for value in (run_id, attempt)):
        raise ValueError("producer run, attempt and job must be positive IDs")
    run = gh(f"actions/runs/{run_id}/attempts/{attempt}")
    if (run["head_sha"] != source or run["head_branch"] != branch or run["path"] != workflow
            or run["event"] not in ({"schedule", "workflow_dispatch", "push"} if runtime_only else {"schedule", "workflow_dispatch"})
            or run["run_attempt"] != attempt):
        raise ValueError("producer must be the selected default-branch production attempt")
    parent_qualified = workflow != INPUT_WORKFLOW or (run["status"] == "completed" and run["conclusion"] == "success")
    jobs = pages(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100", "jobs")
    if "job_id" in producer:
        selected = [job for job in jobs if job["id"] == producer["job_id"]]
    elif "job_name" in producer:
        selected = [job for job in jobs if job["name"] == producer["job_name"]]
    else:
        # GITHUB_JOB records the YAML key. The Actions jobs response reports
        # the display name for producers that set one explicitly.
        job_key = producer["job_key"]
        names = INPUT_PRODUCER_JOB_NAMES.get(workflow, {}).get(job_key, (job_key,))
        selected = [job for job in jobs if job["runner_name"] == producer["runner_name"]
                    and job["name"].rsplit(" / ", 1)[-1] in names]
    if len(selected) != 1:
        raise ValueError("the selected producer job is unavailable or ambiguous")
    job = selected[0]
    if not parent_qualified or job["status"] != "completed" or job["conclusion"] != "success":
        if not require_success:
            return None
        raise ValueError("the selected producer job or required parent run did not complete successfully")
    return job


def select_host(platform: str, branch: str, run_id: int | None) -> dict:
    name = f"nightly-host-{platform}-production"
    endpoint = (f"actions/runs/{run_id}/artifacts?per_page=100" if run_id else
                f"actions/artifacts?name={name}&per_page=100")
    candidates = [artifact for artifact in pages(endpoint, "artifacts")
                  if artifact["name"] == name and artifact["workflow_run"]["head_branch"] == branch]
    job_key = "macos-host" if platform == "darwin-arm64" else "build"
    job_name = f"guest-inputs ({platform.rsplit('-', 1)[1]}) / {job_key}"
    # Order identities first. An unavailable unselected historical run is irrelevant.
    for artifact in sorted(candidates, key=lambda item: (utc(item["created_at"]), item["id"]), reverse=True):
        run = gh(f"actions/runs/{artifact['workflow_run']['id']}")
        if (run["path"] not in HOST_WORKFLOWS or run["event"] not in {"schedule", "workflow_dispatch"}
                or run["head_branch"] != branch):
            continue
        producer = {"repository": REPOSITORY, "workflow": run["path"],
                    "run_id": artifact["workflow_run"]["id"], "run_attempt": run["run_attempt"]}
        job = verify_producer({**producer, "job_name": job_name}, artifact["workflow_run"]["head_sha"], run["path"], branch,
                              require_success=bool(run_id))
        # Only production completion qualifies an upload; blackbox outcomes do not.
        if job is None:
            continue
        if artifact["expired"]:
            raise ValueError(f"selected host artifact {artifact['id']} has expired")
        digest(artifact["digest"])
        return {**{key: artifact[key] for key in ("id", "name", "digest", "size_in_bytes", "created_at", "workflow_run")},
                "producer": {**producer, "job_id": job["id"]}}
    raise ValueError(f"no retained default-branch production host bundle for {platform}")


def download_host(artifact: dict, directory: Path, platform: str, branch: str) -> dict:
    archive_name = f"safeyolo-{platform}-production.tar.gz"
    download_name = archive_name.removesuffix(".tar.gz") + "-guest-download.tar.gz"
    download_artifact(artifact, directory, [archive_name, "SHA256SUMS", "build.json"], optional_names=(download_name,))
    return verify_host(artifact, directory, platform, branch)


def download_artifact(artifact: dict, directory: Path, names: list[str], *, legacy_input: bool = False,
                      optional_names: tuple[str, ...] = ()) -> bool:
    """Download verified bytes and read only the expected fixed ZIP names."""
    archive_zip = directory / "host.zip"
    with archive_zip.open("xb") as output:
        subprocess.run(["gh", "api", f"repos/{REPOSITORY}/actions/artifacts/{artifact['id']}/zip"],
                       stdout=output, check=True, timeout=600)
    with archive_zip.open("rb") as stream:
        actual = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != artifact["digest"]:
        raise ValueError("artifact ZIP checksum differs")
    with zipfile.ZipFile(archive_zip) as bundle:
        members = sorted(bundle.namelist())
        legacy_names = sorted(set(names) - {INPUT_RECEIPT})
        legacy_guest = "safeyolo-guest" in names and members == sorted([*legacy_names, "safeyolo-guest.d"])
        if legacy_input and (members == legacy_names or legacy_guest):
            # Old raw artifacts have no toolchain/flags receipt. Compile the
            # current source rather than infer identity or alter those bytes.
            # Old guest upload globs also included Cargo's depfile.
            return False
        names = [*names, *(name for name in optional_names if name in members)]
        if members != sorted(names):
            raise ValueError("selected artifact is incomplete or has unexpected files")
        # Read only fixed names. Never extract paths supplied by the ZIP.
        for name in names:
            with bundle.open(name) as source, (directory / name).open("xb") as output:
                shutil.copyfileobj(source, output)
    return True


def native_input_files(kind: str) -> list[str]:
    if kind == "coord":
        return ["safeyolo-coord"]
    if kind == "proxy":
        return ["safeyolo", "safeyolo-proxy"]
    if kind == "host":
        return ["safeyolo", "safeyolo-coord", "safeyolo-proxy"]
    if kind == "guest-oci-verifier":
        return ["verify_guest_oci"]
    return [name + suffix for name in ("safeyolo-guest", "safeyolo-coord")
            for suffix in ("", ".version", ".sha256")]


def input_package_tools() -> ModuleType:
    # Installed consumers also import this selector for installed_binaries.
    # Only the CI input commands need the source checkout's build tools.
    if __package__:
        from . import build_host_packages
    else:
        import build_host_packages
    return build_host_packages


def reuse_executor_contract(directory: Path, revision: str, target: str) -> bool:
    """Reuse a passed merged-PR check; never execute or install its archive."""
    if __package__:
        from . import build_host_executor as executor
    else:
        import build_host_executor as executor
    inputs = (
        "host-executor", "proxy/tests/fixtures/host_execution", "proxy/rust-toolchain.toml",
        ".cargo", "rust-toolchain.toml", "rust-toolchain", HOST_WORKFLOW,
        "scripts/rust_build_identity.rs", "scripts/cargo_with_space.sh",
        "scripts/build_host_executor.py", "scripts/build_host_packages.py",
        "scripts/select_blackbox_artifacts.py", "scripts/rust_cache_command.sh",
        "scripts/prune_ci_cargo_cache.py", "scripts/cargo_cache_source_times.py",
        "docs/host-operations.md", "LICENSE",
        "cli/src/safeyolo/agent_context/skills/safeyolo/scripts/host-operation.py",
    )
    for pr in gh(f"commits/{revision}/pulls"):
        if not pr.get("merged_at") or pr["base"]["repo"]["full_name"] != REPOSITORY:
            continue
        source = pr["head"]["sha"]
        # Fetch objects through native Git. No candidate code is run here.
        capture("git", "fetch", "--no-tags", "origin", source)
        if capture("git", "-C", str(ROOT), "diff", "--name-only", source, revision, "--", *inputs).strip():
            continue
        runs = gh(f"actions/workflows/proxy-rust.yml/runs?head_sha={source}&event=pull_request&per_page=100")["workflow_runs"]
        for run in sorted(runs, key=lambda row: row["id"], reverse=True):
            if (run["path"] != HOST_WORKFLOW or run["event"] != "pull_request" or run["head_sha"] != source
                    or run["head_repository"]["full_name"] != REPOSITORY):
                continue
            jobs = pages(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100", "jobs")
            name = f"Standalone executor ({target})"
            matches = [job for job in jobs if job["name"] == name and job["status"] == "completed"
                       and job["conclusion"] == "success" and any(
                           step["name"] == "Check the shared contract" and step["conclusion"] == "success"
                           for step in job["steps"])]
            if len(matches) != 1:
                continue
            job = matches[0]
            artifacts = pages(f"actions/runs/{run['id']}/artifacts?per_page=100", "artifacts")
            matches = [artifact for artifact in artifacts if not artifact["expired"]
                       and artifact["name"] == f"host-executor-{target}-{source}"]
            if len(matches) != 1:
                continue
            if not utc(job["started_at"]) <= utc(matches[0]["created_at"]) <= utc(job["completed_at"]):
                continue
            directory.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="executor-check-", dir=directory) as scratch:
                archive_name = f"safeyolo-host-executor-{target}.zip"
                download_artifact(matches[0], Path(scratch), [archive_name])
                with zipfile.ZipFile(Path(scratch) / archive_name) as archive:
                    metadata = json.loads(archive.read("host-executor.json"))
                if (metadata["git_sha"] != source or metadata["target"] != target
                        or metadata["profile"] != "production"
                        or metadata["rustc"] != executor.output("rustc", "-vV")
                        or metadata["build_environment"] != executor.build_environment()):
                    continue
            print(f"Reused {name} contract from PR {pr['number']}, run {run['id']} attempt {run['run_attempt']}; source {source}, candidate {revision}")
            return True
    return False


def native_input_identity(kind: str, platform: str, profile: str, revision: str) -> dict:
    packages = input_package_tools()
    if packages.commit() != revision:
        raise ValueError("native input source differs from the checked out revision")
    settings = packages.proxy_settings(profile)
    # Source identity binds manifests, Cargo configuration and build scripts.
    settings["features"] = "default"
    settings["guest_target"] = os.environ.get("SAFEYOLO_GUEST_TARGET", "")
    if kind == "guest":
        if not settings["guest_target"]:
            settings["guest_target"] = {
                "linux-amd64": "x86_64-unknown-linux-musl",
                "linux-arm64": "aarch64-unknown-linux-musl",
            }[platform]
        # cc-rs accepts target-specific C compiler, archiver and flag overrides.
        # They affect the guest bytes independently of the host build settings.
        settings["environment"].update({
            key: value for key, value in os.environ.items()
            if key.startswith(("CC_", "CFLAGS_", "AR_"))
            or key in {"TARGET_CC", "TARGET_CFLAGS", "TARGET_AR"}
        })
        settings["guest_rustc"] = packages.output("rustc", "-vV", cwd=ROOT / "guest/command")
        settings["guest_cargo_lock_sha256"] = packages.sha256(ROOT / "guest/command/Cargo.lock")
    return {"source_revision": revision, "platform": platform, "profile": profile,
            "kind": kind, "settings": settings}


def save_native_input(directory: Path, identity: dict) -> None:
    packages = input_package_tools()
    receipt = {"schema": "safeyolo.native-input/v1", **identity,
               "built_at": datetime.now(UTC).isoformat(), "producer": packages.actions_producer(),
               "files": {name: packages.sha256(directory / name)
                         for name in native_input_files(identity["kind"])}}
    (directory / INPUT_RECEIPT).write_text(json.dumps(receipt, indent=2) + "\n")


def successful_input_producer(producer: dict, revision: str, branch: str, *, require_successful_run: bool, runtime_only: bool = False) -> dict | None:
    workflow = producer["workflow"]
    if workflow not in INPUT_WORKFLOWS:
        raise ValueError("untrusted native input workflow")
    job = verify_producer(producer, revision, workflow, branch, require_success=False, runtime_only=runtime_only)
    if job is None:
        return None
    if require_successful_run:
        run = gh(f"actions/runs/{producer['run_id']}/attempts/{producer['run_attempt']}")
        # Test inputs can use a successful build job. Package retention also
        # needs a successful whole run; a later test failure cannot qualify it.
        if run["status"] != "completed" or run["conclusion"] != "success":
            return None
    return job


def verify_native_input(directory: Path, identity: dict, branch: str, *, require_successful_run: bool,
                        runtime_only: bool = False, guest_coord_only: bool = False) -> bool:
    packages = input_package_tools()
    receipt = json.loads((directory / INPUT_RECEIPT).read_bytes())
    if receipt["schema"] != "safeyolo.native-input/v1":
        raise ValueError("native input receipt schema differs")
    if any(receipt[key] != value for key, value in identity.items() if key != "settings"):
        raise ValueError("native input receipt source/profile/platform/kind differs")
    actual_settings, expected_settings = receipt["settings"], identity["settings"]
    if guest_coord_only:
        # This test consumer stages only Coord from a fully verified guest
        # artifact. The separate guest command's lockfile cannot affect Coord.
        actual_settings = {key: value for key, value in actual_settings.items() if key != "guest_cargo_lock_sha256"}
        expected_settings = {key: value for key, value in expected_settings.items() if key != "guest_cargo_lock_sha256"}
    if actual_settings != expected_settings:
        return False
    job = successful_input_producer(receipt["producer"], identity["source_revision"], branch,
                                    require_successful_run=require_successful_run, runtime_only=runtime_only)
    if job is None:
        return False
    if not utc(job["started_at"]) <= utc(receipt["built_at"]) <= utc(job["completed_at"]):
        raise ValueError("native input build time is outside its producer job")
    if receipt["files"] != {name: packages.sha256(directory / name) for name in native_input_files(identity["kind"])}:
        raise ValueError("native input executable checksums differ")
    return True


def reuse_guest_coord(directory: Path, identity: dict, branch: str) -> bool:
    """Select qualified guest Coord bytes from the chosen host Coord's source."""
    name = f"linux-guest-{identity['platform'].rsplit('-', 1)[1]}-{identity['profile']}"
    artifacts = [artifact for artifact in pages(f"actions/artifacts?name={name}&per_page=100", "artifacts")
                 if artifact["name"] == name and not artifact["expired"]
                 and artifact["workflow_run"]["head_sha"] == identity["source_revision"]
                 and artifact["workflow_run"]["head_branch"] == branch]
    for artifact in sorted(artifacts, key=lambda item: (utc(item["created_at"]), item["id"]), reverse=True):
        run = gh(f"actions/runs/{artifact['workflow_run']['id']}")
        if (run["path"] not in INPUT_WORKFLOWS or run["event"] not in {"schedule", "workflow_dispatch", "push"}
                or run["head_repository"]["full_name"] != REPOSITORY
                or run["status"] != "completed" or run["conclusion"] != "success"):
            continue
        with tempfile.TemporaryDirectory(prefix="guest-coord-", dir=directory.parent) as temporary:
            staging = Path(temporary)
            if not download_artifact(artifact, staging, [*native_input_files("guest"), INPUT_RECEIPT], legacy_input=True):
                continue
            if not verify_native_input(staging, identity, branch, require_successful_run=True,
                                       runtime_only=True, guest_coord_only=True):
                continue
            directory.mkdir()
            for suffix in ("", ".version", ".sha256"):
                shutil.copyfile(staging / ("safeyolo-coord" + suffix), directory / ("safeyolo-coord" + suffix))
            (directory / "safeyolo-coord").chmod(0o755)
        print(f"Reused guest Coord from artifact {artifact['id']} (run {run['id']}, source {identity['source_revision']})")
        return True
    return False


def reuse_native_input(directory: Path, identity: dict, branch: str, *, require_successful_run: bool = False,
                       runtime_only: bool = False, with_guest_coord: bool = False) -> bool:
    """Reuse the newest exact-source scheduled input, or leave compilation necessary."""
    if runtime_only:
        require_successful_run = True
    platform, kind = identity["platform"], identity["kind"]
    kinds = ("host", "proxy") if runtime_only and kind == "proxy" else (("coord", "host") if runtime_only and kind == "coord" else (kind,))
    artifact_names = {f"{platform.split('-')[0]}-{item}-{platform.rsplit('-', 1)[1]}-{identity['profile']}": item for item in kinds}
    artifacts = [artifact for name in artifact_names
                 for artifact in pages(f"actions/artifacts?name={name}&per_page=100", "artifacts")
                 if artifact["name"] == name and artifact["workflow_run"]["head_branch"] == branch
                 and (runtime_only or artifact["workflow_run"]["head_sha"] == identity["source_revision"])]
    for artifact in sorted(artifacts, key=lambda item: (runtime_only and artifact_names[item["name"]] == kind,
                                                       utc(item["created_at"]), item["id"]), reverse=True):
        run = gh(f"actions/runs/{artifact['workflow_run']['id']}")
        allowed_events = {"schedule", "workflow_dispatch", "push"} if runtime_only else {"schedule", "workflow_dispatch"}
        if run["path"] not in INPUT_WORKFLOWS or run["event"] not in allowed_events:
            continue
        source = artifact["workflow_run"]["head_sha"]
        if runtime_only and run["head_repository"]["full_name"] != REPOSITORY:
            continue
        if runtime_only and not same_runtime_source(source, identity["source_revision"], kind, with_guest_coord=with_guest_coord):
            continue
        artifact_name = artifact["name"]
        artifact_kind = artifact_names[artifact_name]
        selected_identity = {**identity, "source_revision": source, "kind": artifact_kind}
        if artifact["expired"] or (require_successful_run and (run["status"] != "completed" or run["conclusion"] != "success")):
            if runtime_only:
                continue
            return False
        if not runtime_only:
            producer = {"repository": REPOSITORY, "workflow": run["path"], "run_id": run["id"],
                        "run_attempt": run["run_attempt"],
                        "job_name": ("Native platform validation (Ubuntu)" if run["event"] == "push" else
                                     f"guest-inputs ({platform.rsplit('-', 1)[1]}) / "
                                     + ("macos-host" if platform == "darwin-arm64" else "build"))}
            artifact_job = successful_input_producer(producer, source, branch,
                                                     require_successful_run=require_successful_run, runtime_only=runtime_only)
            if artifact_job is None:
                return False
            if not utc(artifact_job["started_at"]) <= utc(artifact["created_at"]) <= utc(artifact_job["completed_at"]):
                raise ValueError("native input upload is outside its producer job")
        directory.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="native-input-", dir=directory.parent) as temporary:
            staging = Path(temporary)
            if not download_artifact(artifact, staging, [*native_input_files(artifact_kind), INPUT_RECEIPT], legacy_input=True):
                return False
            if not verify_native_input(staging, selected_identity, branch, require_successful_run=require_successful_run, runtime_only=runtime_only):
                return False
            if with_guest_coord:
                guest_identity = native_input_identity("guest", platform, identity["profile"], identity["source_revision"])
                guest_identity["source_revision"] = source
                if not reuse_guest_coord(staging / "guest", guest_identity, branch):
                    continue
            directory.mkdir(parents=True, exist_ok=True)
            for name in [*native_input_files(kind), INPUT_RECEIPT]:
                shutil.copyfile(staging / name, directory / name)
                if "." not in name:
                    (directory / name).chmod(0o755)
            if with_guest_coord:
                shutil.copytree(staging / "guest", directory / "guest")
        print(f"Reused {artifact_name} from artifact {artifact['id']} (run {run['id']}, source {source}, candidate {identity['source_revision']})")
        return True
    return False


def verify_host_guest_download(build: dict, archive: Path, directory: Path) -> None:
    """Retain old archives, and bind the optional early package when present."""
    name = archive.name.removesuffix(".tar.gz") + "-guest-download.tar.gz"
    download = directory / name
    if not download.exists() and "guest_download" not in build:
        return
    if (build.get("guest_download", {}).get("name") != name or not download.is_file()
            or input_package_tools().guest_download_receipt(archive, download) != build["guest_download"]):
        raise ValueError("guest download package differs from its producer receipt")
    if f"{build['guest_download']['sha256']}  {name}" not in (directory / "SHA256SUMS").read_text().splitlines():
        raise ValueError("guest download package is absent from producer SHA256SUMS")


def verify_host(artifact: dict, directory: Path, platform: str, branch: str) -> dict:
    archive_name = f"safeyolo-{platform}-production.tar.gz"
    build = json.loads((directory / "build.json").read_bytes())
    if (build["schema"] != "safeyolo.host-build/v1" or build["platform"] != platform
            or build["profile"] != "production" or build["archive"]["name"] != archive_name
            or build["source_revision"] != artifact["workflow_run"]["head_sha"]
            or build["producer"]["workflow"] not in HOST_WORKFLOWS
            or build["producer"]["run_id"] != artifact["workflow_run"]["id"]):
        raise ValueError("host artifact source/profile/platform/producer differs")
    job = verify_producer(build["producer"], build["source_revision"], build["producer"]["workflow"], branch)
    if not utc(job["started_at"]) <= utc(build["built_at"]) <= utc(job["completed_at"]):
        raise ValueError("host build time is outside its successful producer job")
    producer = {key: build["producer"][key] for key in ("repository", "workflow", "run_id", "run_attempt")}
    producer["job_id"] = job["id"]
    if producer != artifact["producer"]:
        raise ValueError("host artifact producer differs from the selected production attempt/job")
    archive = directory / archive_name
    with archive.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    if checksum != build["archive"]["sha256"] or archive.stat().st_size != build["archive"]["size"]:
        raise ValueError("host archive checksum/size differs")
    if f"{checksum}  {archive_name}" not in (directory / "SHA256SUMS").read_text().splitlines():
        raise ValueError("host archive is absent from producer SHA256SUMS")
    verify_host_guest_download(build, archive, directory)
    with tarfile.open(archive, "r:gz") as package:
        stream = package.extractfile(archive_name.removesuffix(".tar.gz") + "/package-info")
        if stream is None:
            raise ValueError("host archive has no package-info")
        info = dict(line.split("=", 1) for line in stream.read().decode().splitlines())
        stream = package.extractfile(archive_name.removesuffix(".tar.gz") + "/SHA256SUMS")
        if stream is None:
            raise ValueError("host archive has no executable checksums")
        checksums = dict(reversed(line.split("  ", 1)) for line in stream.read().decode().splitlines())
    binaries = {name: digest("sha256:" + checksums["./" + name]).removeprefix("sha256:")
                for name in installed_binaries(platform)}
    for key, value in {"source_commit": build["source_revision"], "profile": "production", "platform": platform,
                       "guest_repository": GUEST_REPOSITORY}.items():
        if info.get(key) != value:
            raise ValueError(f"host package-info differs: {key}")
    return {**{key: build[key] for key in ("source_revision", "platform", "profile", "built_at")},
            "producer": producer, "archive": {"name": archive_name, "sha256": checksum, "size": archive.stat().st_size},
            "artifact": {key: artifact[key] for key in ("id", "name", "digest", "created_at")},
            "compatibility": info["guest_compatibility"], "executables_sha256": binaries}


def manifest(reference: str) -> tuple[dict, dict]:
    descriptor = json.loads(capture("oras", "manifest", "fetch", "--descriptor", reference))
    raw = capture("oras", "manifest", "fetch", "--output", "-", f"{GUEST_REPOSITORY}@{digest(descriptor['digest'])}")
    verify_bytes(raw, descriptor)
    return public_descriptor(descriptor), json.loads(raw)


def staging_receipt(index: dict, source: str) -> dict | None:
    reference = f"{GUEST_REPOSITORY}@{index['digest']}"
    discovery = json.loads(capture("oras", "discover", "--format", "json", "--depth", "1",
                                   "--artifact-type", STAGING_TYPE, reference))
    attachments = discovery["referrers"]
    if not attachments:
        return None
    if len(attachments) != 1:
        raise ValueError("guest must have one original completed-staging receipt")
    descriptor, attachment = manifest(f"{GUEST_REPOSITORY}@{digest(attachments[0]['digest'])}")
    if attachment["artifactType"] != STAGING_TYPE or not isinstance(attachment["subject"], dict) or any(
        attachment["subject"].get(key) != index[key] for key in ("digest", "size", "mediaType")
    ):
        raise ValueError("staging attachment is not bound to the selected guest index")
    layers = [layer for layer in attachment["layers"] if layer["mediaType"] == STAGING_TYPE]
    if len(layers) != 1:
        raise ValueError("staging attachment must contain one staging receipt")
    raw = capture("oras", "blob", "fetch", "--output", "-", f"{GUEST_REPOSITORY}@{digest(layers[0]['digest'])}")
    verify_bytes(raw, layers[0])
    receipt = json.loads(raw)
    if (receipt["schema"] != "safeyolo.guest-staging/v1" or receipt["index_digest"] != index["digest"]
            or receipt["source_revision"] != source):
        raise ValueError("staging receipt source/index differs")
    return {"staged_at": receipt["staged_at"], "producer": {
        key: receipt["producer"][key] for key in ("repository", "workflow", "run_id", "run_attempt", "job_id")},
            "receipt_manifest": descriptor, "receipt_blob": public_descriptor(layers[0])}


def staged_guest_candidates(compatibility: str, explicit: str | None) -> tuple[list[tuple[dict, dict]], list[str]]:
    """Discover immutable receipt identities and times before looking up producers."""
    references = [f"{GUEST_REPOSITORY}@{digest(explicit)}"] if explicit else [
        f"{GUEST_REPOSITORY}:{tag}" for tag in
        json.loads(capture("oras", "repo", "tags", "--format", "json", GUEST_REPOSITORY))["tags"]
        if re.fullmatch(r"guest-\d{4}-\d{2}-\d{2}\.\d+", tag)]
    candidates, unstaged = [], []
    for reference in references:
        index, value = manifest(reference)
        if (value["schemaVersion"] != 2 or value["mediaType"] != "application/vnd.oci.image.index.v1+json"
                or value["artifactType"] != "application/vnd.safeyolo.guest.v1"):
            raise ValueError("guest index differs from the maintained OCI contract")
        annotations = value["annotations"]
        if "dev.safeyolo.guest.profile" in annotations and explicit is None:
            continue
        if annotations["dev.safeyolo.guest.compatibility"] != compatibility:
            if explicit:
                raise ValueError("selected guest is incompatible with the host")
            continue
        source = annotations["org.opencontainers.image.revision"]
        if annotations["org.opencontainers.image.source"] != f"https://github.com/{REPOSITORY}" or re.fullmatch(r"[0-9a-f]{40}", source) is None or re.fullmatch(
            r"guest-\d{4}-\d{2}-\d{2}\.\d+", annotations["org.opencontainers.image.version"]
        ) is None:
            raise ValueError("guest source/version identity is malformed")
        staged = staging_receipt(index, source)
        if staged is None:
            unstaged.append(index["digest"])
            continue
        candidates.append(({"index": index, "source_revision": source, "compatibility": compatibility,
                            "version": annotations["org.opencontainers.image.version"], **staged}, value))
    return candidates, unstaged


def select_guest(compatibility: str, platform: str, branch: str, explicit: str | None) -> dict:
    candidates, unstaged = staged_guest_candidates(compatibility, explicit)
    for selected, value in sorted(candidates, key=lambda item: (utc(item[0]["staged_at"]), item[0]["index"]["digest"]), reverse=True):
        try:
            job = verify_producer(selected["producer"], selected["source_revision"], GUEST_WORKFLOW, branch,
                                  require_success=bool(explicit))
            if job is None:
                unstaged.append(selected["index"]["digest"])
                continue
            if not utc(job["started_at"]) <= utc(selected["staged_at"]) <= utc(job["completed_at"]):
                raise ValueError("verified staging time is outside its successful producer job")
            children = value["manifests"]
            platforms = [f"{child['platform']['os']}-{child['platform']['architecture']}" for child in children]
            if sorted(platforms) != sorted(PLATFORMS):
                raise ValueError("compatible guest index is partial or has duplicate platforms")
            child = guest_child(children, platforms, platform, value["annotations"])
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            reason = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
            raise ValueError(f"selected guest {selected['index']['digest']}: {reason}") from exc
        return {**selected, **child, "uncompleted_indexes": unstaged}
    raise ValueError("no compatible guest has a trusted completed-staging receipt; #1104 staging input is required")


def guest_child(children: list[dict], platforms: list[str], platform: str, annotations: dict) -> dict:
    # Staging's completed receipt establishes all-platform archive verification.
    # Check immutable children now; native acquisition checks the selected bytes.
    selected = None
    for child, child_platform in zip(children, platforms, strict=True):
        descriptor, value = manifest(f"{GUEST_REPOSITORY}@{digest(child['digest'])}")
        if descriptor["digest"] != child["digest"] or descriptor["size"] != child["size"]:
            raise ValueError("guest child descriptor differs from its index")
        verify_guest_child(value, child_platform, annotations)
        if child_platform == platform:
            selected = {"child": public_descriptor(child), "archive": public_descriptor(value["layers"][0])}
    if selected is None:
        raise ValueError("guest has no selected platform")
    return selected


def verify_guest_child(value: dict, platform: str, annotations: dict) -> None:
    if (value["schemaVersion"] != 2 or value["mediaType"] != "application/vnd.oci.image.manifest.v1+json"
            or value["artifactType"] != "application/vnd.safeyolo.guest.v1" or len(value["layers"]) not in (1, 2)
            or not isinstance(value["annotations"], dict) or any(value["annotations"].get(key) != annotations[key] for key in (
                "org.opencontainers.image.source", "org.opencontainers.image.revision",
                "org.opencontainers.image.version", "dev.safeyolo.guest.compatibility"))):
        raise ValueError("guest child identity/layout differs from the complete index")
    image = value["annotations"].get("dev.safeyolo.guest.kernel-image")
    if len(value["layers"]) == 2:
        analysis = value["layers"][1]
        if platform != "darwin-arm64" or analysis["mediaType"] != "application/vnd.safeyolo.kernel-analysis.v1.tar+zstd":
            raise ValueError("kernel analysis layer must select darwin-arm64")
        digest(image)
        public_descriptor(analysis)
    elif image is not None:
        raise ValueError("kernel Image identity requires its analysis layer")
    config, archive = value["config"], value["layers"][0]
    if (config["mediaType"] != "application/vnd.safeyolo.guest.platform.v1+json"
            or archive["mediaType"] != "application/vnd.safeyolo.guest.v1.tar+zstd"):
        raise ValueError("guest config/archive media type differs")
    raw = capture("oras", "blob", "fetch", "--output", "-", f"{GUEST_REPOSITORY}@{digest(config['digest'])}")
    verify_bytes(raw, config)
    os_name, architecture = platform.split("-", 1)
    if json.loads(raw) != {"os": os_name, "architecture": architecture}:
        raise ValueError("guest config differs from the consumer platform")
    available = json.loads(capture("oras", "blob", "fetch", "--descriptor", f"{GUEST_REPOSITORY}@{digest(archive['digest'])}"))
    if any(available[key] != archive[key] for key in ("digest", "size")):
        raise ValueError("complete staged guest archive is unavailable or has a different size")


def download_guest_archive(selection: dict, directory: Path) -> None:
    archive = selection["guest"]["archive"]
    path = directory / "guest.tar.zst"
    subprocess.run(["oras", "blob", "fetch", "--output", str(path),
                    f"{GUEST_REPOSITORY}@{digest(archive['digest'])}"], check=True, timeout=1800)
    with path.open("rb") as stream:
        checksum = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
    if checksum != archive["digest"] or path.stat().st_size != archive["size"]:
        raise ValueError("selected guest archive checksum/size differs")


def select(directory: Path, platform: str, host_run: int | None = None, guest_index: str | None = None,
           *, download_guest: bool = False) -> dict:
    directory.mkdir(parents=True, exist_ok=False)
    report = {"schema": "safeyolo.blackbox-inputs/v1", "status": "selecting", "platform": platform,
              "selected_at": datetime.now(UTC).isoformat(), "stage": "default-branch"}

    def save() -> None:
        (directory / "selection.json").write_text(json.dumps(report, indent=2) + "\n")

    save()
    try:
        repository = json.loads(capture("gh", "api", f"repos/{REPOSITORY}"))
        branch = repository["default_branch"]
        report["default_branch"] = branch
        report["default_branch_head"] = gh(f"commits/{branch}")["sha"]
        report["controller_revision"] = capture("git", "-C", str(ROOT), "rev-parse", "HEAD").decode().strip()
        report["controller_dirty"] = bool(capture("git", "-C", str(ROOT), "status", "--porcelain").strip())
        if report["controller_dirty"]:
            report["controller_revision"] = None
        report["stage"] = "host-selection"
        save()
        artifact = select_host(platform, branch, host_run)
        report["selected_host_artifact"] = {key: artifact[key] for key in ("id", "digest", "name", "producer")}
        report["stage"] = "host-download"
        save()
        host = download_host(artifact, directory, platform, branch)
        report["host"] = host
        report["host_build_age_seconds"] = (datetime.now(UTC) - utc(host["built_at"])).total_seconds()
        if report["host_build_age_seconds"] < 0:
            raise ValueError("host build timestamp is in the future")
        report["stage"] = "guest-selection"
        save()
        report["guest"] = select_guest(host["compatibility"], platform, branch, guest_index)
        if utc(report["guest"]["staged_at"]) > datetime.now(UTC):
            raise ValueError("guest staging timestamp is in the future")
        if download_guest:
            report["stage"] = "guest-download"
            save()
            download_guest_archive(report, directory)
        report.update(status="selected", stage="complete", selected_at=datetime.now(UTC).isoformat())
        report["host_build_age_seconds"] = (utc(report["selected_at"]) - utc(host["built_at"])).total_seconds()
        save()
        return report
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile, tarfile.TarError) as exc:
        report["status"] = "failed"
        # Controlled messages contain no tool stderr, raw receipts or credentials.
        report["failure"] = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        save()
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=PLATFORMS, required=True)
    parser.add_argument("--output", type=Path, required=True, help="New blackbox selection directory, or CI executable directory")
    parser.add_argument("--host-run", type=int, help="Exact trusted default-branch producer run, instead of newest build")
    parser.add_argument("--guest-index", help="Exact staged index, instead of newest completed compatible staging")
    parser.add_argument("--download-guest-archive", action="store_true", help="Also retain the exact platform archive for offline hardware execution")
    parser.add_argument("--native-input", choices=("host", "guest", "guest-oci-verifier", "coord", "proxy"), help="Reuse exact-source CI executables instead of selecting installed blackbox inputs")
    parser.add_argument("--save-native-input", action="store_true", help="Record freshly built CI input bytes")
    parser.add_argument("--revision", help="Exact source required for CI input reuse")
    parser.add_argument("--profile", choices=("production", "debug"), default="production")
    parser.add_argument("--branch", help="Repository default branch for CI input reuse")
    parser.add_argument("--require-successful-run", action="store_true", help="Require whole-run success for inputs used in retained production packages")
    parser.add_argument("--matching-runtime", action="store_true", help="Reuse source-equivalent host or Coord inputs for fresh tests; never for packages")
    parser.add_argument("--with-guest-coord", action="store_true", help="Also require a qualified Linux guest Coord from the same source as the reused host Coord")
    parser.add_argument("--executor-target", help="Reuse a matching merged-PR executor contract for this target; do not reuse its binary")
    args = parser.parse_args()
    if args.matching_runtime and (args.native_input not in {"host", "coord", "proxy"} or args.save_native_input):
        parser.error("--matching-runtime requires host, proxy or Coord test input reuse")
    if args.with_guest_coord and not (args.native_input == "coord" and args.matching_runtime):
        parser.error("--with-guest-coord requires --native-input coord --matching-runtime")
    try:
        if args.executor_target:
            reused = reuse_executor_contract(args.output, args.revision, args.executor_target)
            with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
                output.write(f"reused={str(reused).lower()}\n")
            return 0
        if args.native_input:
            identity = native_input_identity(args.native_input, args.platform, args.profile, args.revision)
            if args.save_native_input:
                save_native_input(args.output, identity)
            else:
                reused = reuse_native_input(args.output, identity, args.branch,
                                             require_successful_run=args.require_successful_run, runtime_only=args.matching_runtime,
                                             with_guest_coord=args.with_guest_coord)
                with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
                    output.write(f"reused={str(reused).lower()}\n")
            return 0
        report = select(args.output.resolve(), args.platform, args.host_run, args.guest_index,
                        download_guest=args.download_guest_archive)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile, tarfile.TarError) as exc:
        parser.exit(2, f"Artifact selection failed: {exc if isinstance(exc, ValueError) else type(exc).__name__}\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
