#!/usr/bin/env python3
"""Publish one regular GitHub release from a completed nightly host package set."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

from scripts import select_blackbox_artifacts as packages

HOST_TAG = re.compile(r"host-([0-9a-f]{40})")
DRAFT_MARKER = "<!-- safeyolo-nightly-host -->"
REPO = packages.REPOSITORY
WORKFLOW_LINK = f"https://github.com/{REPO}/actions/runs/"


def command(*args: str, missing: str | None = None) -> str | None:
    result = subprocess.run(["gh", *args], text=True, capture_output=True)
    if result.returncode == 0:
        return result.stdout
    if missing and missing in result.stderr:
        return None
    raise RuntimeError(result.stderr.strip() or f"gh {args[0]} failed")


def latest() -> dict | None:
    data = command("api", f"repos/{REPO}/releases/latest", missing="(HTTP 404)")
    return json.loads(data) if data is not None else None


def newer_than_latest(source: str) -> bool:
    published = latest()
    if published is None:
        return True
    match = HOST_TAG.fullmatch(published["tag_name"])
    if match is None:
        raise ValueError(f"Latest is not a host release: {published['tag_name']}")
    previous = match[1]
    if previous == source:
        return False
    comparison = json.loads(command("api", f"repos/{REPO}/compare/{previous}...{source}?per_page=1"))
    if comparison["status"] == "behind":
        return False
    if comparison["status"] != "ahead":
        raise ValueError("Nightly source is not a successor of the latest host release")
    return True


def release_view(tag: str) -> dict | None:
    data = command("release", "view", tag, "--repo", REPO,
                   "--json", "assets,body,isDraft,isPrerelease,targetCommitish,url", missing="release not found")
    return json.loads(data) if data is not None else None


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def producer_for_source(run_id: int, branch: str, source: str) -> None:
    run = packages.gh(f"actions/runs/{run_id}")
    if (run["event"] != "schedule" or run["head_branch"] != branch or run["head_sha"] != source
            or run["path"] != packages.HOST_WORKFLOW):
        raise ValueError("Host releases require this source's scheduled default-branch production run")


def release_notes(source: str, run_id: int) -> str:
    return f"{DRAFT_MARKER}\n\nPre-v1 nightly host packages for commit {source}.\n\n[Production build]({WORKFLOW_LINK}{run_id})"


def pending_run(draft: dict | None, source: str, run_id: int) -> int:
    if draft is None:
        return run_id
    suffix = draft["body"].rsplit(WORKFLOW_LINK, 1)[-1]
    match = re.fullmatch(r"([1-9][0-9]*)\)", suffix)
    original_run = int(match[1]) if match else 0
    if (not draft["isDraft"] or draft["isPrerelease"] or draft["targetCommitish"] != source
            or not original_run or draft["body"] != release_notes(source, original_run)):
        raise ValueError("Existing host release or draft was not created by this nightly publisher")
    return original_run


def retain_package(artifacts: list[dict], directory: Path, platform: str, branch: str,
                   source: str, run_id: int) -> dict:
    name = f"nightly-host-{platform}-production"
    matches = [artifact for artifact in artifacts if artifact["name"] == name and not artifact["expired"]]
    if len(matches) != 1:
        raise ValueError(f"Expected one available production artifact for {platform}")
    artifact = matches[0]
    run = artifact["workflow_run"]
    if (run["id"], run["head_sha"], run["head_branch"]) != (run_id, source, branch):
        raise ValueError(f"{platform} artifact differs from the selected nightly")

    archive = f"safeyolo-{platform}-production"
    packages.digest(artifact["digest"])
    directory.mkdir()
    packages.download_artifact(artifact, directory, [
        f"{archive}.tar.gz", f"{archive}-guest-download.tar.gz", "SHA256SUMS", "build.json",
    ])
    build = json.loads((directory / "build.json").read_bytes())
    # A publisher-only retry increments the run's attempt but retains the original package ZIP.
    attempt = build["producer"]["run_attempt"]
    producer = {"repository": REPO, "workflow": packages.HOST_WORKFLOW,
                "run_id": run_id, "run_attempt": attempt}
    architecture = platform.rsplit("-", 1)[1]
    job_key = "macos-host" if platform == "darwin-arm64" else "build"
    job_name = f"guest-inputs ({architecture}) / {job_key}"
    job = packages.verify_producer({**producer, "job_name": job_name}, source, packages.HOST_WORKFLOW, branch)
    packages.verify_host({**artifact, "producer": {**producer, "job_id": job["id"]}}, directory, platform, branch)
    return build


def prepare_assets(directory: Path, branch: str, source: str, run_id: int) -> dict[str, Path]:
    checkout = subprocess.check_output(["git", "-C", packages.ROOT, "rev-parse", "HEAD"], text=True).strip()
    if checkout != source:
        raise ValueError("Release bootstrap must come from the selected source checkout")
    artifacts = packages.pages(f"actions/runs/{run_id}/artifacts?per_page=100", "artifacts")
    assets = {}
    sums = []
    for platform in packages.PLATFORMS:
        folder = directory / platform
        receipt = retain_package(artifacts, folder, platform, branch, source, run_id)
        metadata = folder / "build.json"
        for archive in (receipt["archive"], receipt["guest_download"]):
            name = archive["name"]
            assets[name] = folder / name
            sums.append(f"{archive['sha256']}  {name}\n")
        (directory / f"{platform}.build.json").write_bytes(metadata.read_bytes())
        assets[f"{platform}.build.json"] = directory / f"{platform}.build.json"
    checksums = directory / "SHA256SUMS"
    checksums.write_text("".join(sorted(sums)))
    assets[checksums.name] = checksums
    bootstrap = subprocess.check_output(["git", "-C", packages.ROOT, "show", f"{source}:install.sh"], text=True)
    if bootstrap.splitlines().count("release=") != 1:
        raise ValueError("The installer needs one unbound release setting")
    installer = directory / "install-safeyolo.sh"
    installer.write_text(bootstrap.replace("\nrelease=\n", f"\nrelease=host-{source}\n", 1))
    assets[installer.name] = installer
    return assets


def missing_assets(published: list[dict], assets: dict[str, Path]) -> list[str]:
    unverified = set(assets)
    for asset in published:
        name = asset["name"]
        if name not in unverified:
            raise ValueError(f"Unexpected or duplicate archive in existing draft: {name}")
        path = assets[name]
        if (asset["state"] != "uploaded" or asset["size"] != path.stat().st_size
                or asset["digest"] != f"sha256:{sha256(path)}"):
            raise ValueError(f"Existing draft asset differs from the verified bytes: {name}")
        unverified.remove(name)
    return sorted(unverified)


def publish(tag: str, source: str, run_id: int, assets: dict[str, Path]) -> None:
    current = release_view(tag)
    notes = release_notes(source, run_id)
    if current is None:
        command("release", "create", tag, "--repo", REPO, "--draft", "--target", source,
                "--title", f"SafeYOLO nightly host {source[:8]}", "--notes", notes)
        current = release_view(tag)
    if current is None or not current["isDraft"] or current["isPrerelease"] or current["targetCommitish"] != source or current["body"] != notes:
        raise ValueError(f"Refusing to overwrite an existing release or unrelated draft: {tag}")
    ref = command("api", f"repos/{REPO}/git/ref/tags/{tag}", missing="(HTTP 404)")
    if ref is not None and packages.gh(f"commits/{tag}")["sha"] != source:
        raise ValueError(f"Existing tag does not identify the selected source: {tag}")
    pending = missing_assets(current["assets"], assets)
    if pending:
        command("release", "upload", tag, *(str(assets[name]) for name in pending), "--repo", REPO)
    current = release_view(tag)
    if current is None or not current["isDraft"] or missing_assets(current["assets"], assets):
        raise ValueError("The nightly draft is missing verified assets")
    if not newer_than_latest(source):
        print(f"A matching or newer host is already Latest. Leaving {tag} as a draft.")
        return
    command("release", "edit", tag, "--repo", REPO, "--draft=false", "--latest")
    published = latest()
    if published is None or published["tag_name"] != tag or published["draft"] or published["prerelease"]:
        raise ValueError("The newly published regular host release is not Latest")
    if missing_assets(published["assets"], assets):
        raise ValueError("The published host release is missing verified assets")
    print(published["html_url"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    args = parser.parse_args()
    tag = f"host-{args.source}"
    if not HOST_TAG.fullmatch(tag) or args.run_id <= 0:
        parser.error("a full source commit and positive nightly run ID are required")
    if not newer_than_latest(args.source):
        print(f"A matching or newer host is already Latest: {tag}")
        return
    branch = packages.gh("")["default_branch"]
    producer_for_source(args.run_id, branch, args.source)
    run_id = pending_run(release_view(tag), args.source, args.run_id)
    if run_id != args.run_id:
        producer_for_source(run_id, branch, args.source)
    with tempfile.TemporaryDirectory(prefix="nightly-host-", dir=args.scratch) as temporary:
        assets = prepare_assets(Path(temporary), branch, args.source, run_id)
        publish(tag, args.source, run_id, assets)


if __name__ == "__main__":
    main()
