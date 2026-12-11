#!/usr/bin/env python3
"""Reuse completed PR test outcomes for an equivalent default-branch push."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.select_blackbox_artifacts import HOST_WORKFLOW, REPOSITORY, capture, gh, pages, utc

# These are the affected proof steps in the two validation jobs. Artifact
# producers, including the executor and scoped input jobs, are never reused.
WITNESSES = {
    "linux": {
        "": ("Test workflow, fixture, deletion, and blackbox runner boundaries",),
        "rust": (
            "Check Rust formatting and lint", "Check the Hyperlight host adapter",
            "Qualify the packaged patched gVisor runtime", "Verify production proxy diagnostics",
            "Test Python-compatible JSON component", "Test native human CLI contracts",
            "Test current native Coord fixture boundaries", "Test installed native policy commands",
            "Test installed native factory commands", "Test installed native host commands",
            "Test native approval process contracts", "Test native desktop presentation and host entry",
            "Test focused native boundaries",
        ),
        "guest": ("Check native guest command operations", "Test guest command staging and bounded native recovery"),
        "rust project_tests": ("Test affected project contracts after a shared build",),
        "rust project_launch_tests": ("Test affected project launch contracts after a shared build",),
        "rust policy_tests": ("Test affected budget API and CONNECT contracts with the built proxy",),
        "rust circuit_tests": ("Test circuit enforcement, reload and recovery after a shared build",),
        "rust coord_tests": ("Test affected Coord implementation and direct MCP contracts",),
        "rust linux": ("Test changed Linux platform boundaries",),
    },
    "macos": {
        "": ("Verify the native socket relay", "Test current CLI platform boundaries"),
        "rust": ("Test changed native platform boundaries", "Compile the Hyperlight host adapter on macOS"),
        "coord_tests": ("Test affected Coord and direct MCP contracts on macOS",),
    },
}
JOB_NAMES = {"linux": "Native platform validation (Ubuntu)", "macos": "Relevant macOS platform checks"}


def required_witnesses(selection: dict, platform: str) -> set[str]:
    return {name for flags, names in WITNESSES[platform].items()
            if all(selection.get(flag) == "true" for flag in flags.split()) for name in names}


def successful_job(jobs: list[dict], name: str, witnesses: set[str], merged_at: str) -> bool:
    selected = [job for job in jobs if job["name"] == name]
    if len(selected) != 1:
        return False
    job = selected[0]
    if (job["status"] != "completed" or job["conclusion"] != "success"
            or utc(job["completed_at"]) > utc(merged_at)):
        return False
    for witness in witnesses:
        steps = [step for step in job["steps"] if step["name"] == witness]
        if (len(steps) != 1 or steps[0]["conclusion"] != "success"
                or utc(steps[0]["completed_at"]) > utc(merged_at)):
            return False
    return True


def matching_pull_request(context: dict) -> dict | None:
    # A bounded lookup is an optimization. More or missing evidence keeps the
    # ordinary validation path. The Actions PR field can be empty after squash.
    associated = gh(f"commits/{context['head']}/pulls?per_page=100")
    if len(associated) > 5:
        return None
    matches = [pr for pr in associated
               if pr["merge_commit_sha"] == context["head"] and pr["merged_at"]
               and pr["base"]["ref"] == context["branch"]
               and pr["base"]["repo"]["full_name"] == REPOSITORY
               and pr["head"]["repo"]["full_name"] == REPOSITORY]
    if len(matches) != 1:
        return None
    return matches[0]


def selector_base(logs: str) -> str:
    # Read the Actions-written environment header before the command starts.
    # Product output after endgroup cannot supply comparison authority.
    logs = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", logs).replace("\r\n", "\n")
    groups = re.findall(
        r"^[^\n]*##\[group\]Run bash scripts/select_native_checks\.sh[ \t]*\n"
        r"(.*?)^[^\n]*##\[endgroup\][ \t]*$", logs, re.M | re.S,
    )
    if len(groups) != 1:
        raise ValueError("original selector event base is unavailable")
    bases = re.findall(r"^.*?\sBASE: ([0-9a-f]{40})\s*$", groups[0], re.M)
    events = re.findall(r"^.*?\sEVENT: (\w+)\s*$", groups[0], re.M)
    if len(bases) != 1 or events != ["pull_request"]:
        raise ValueError("original selector event base is unavailable")
    return bases[0]


def same_comparison(context: dict, pr: dict, jobs: list[dict]) -> bool:
    witnesses = {"Select relevant native and platform checks"}
    selectors = [job for job in jobs if successful_job([job], job["name"], witnesses, pr["merged_at"])]
    if len(selectors) != 1:
        return False
    log_options = ()
    # Captured log bytes never reach the terminal. Newer gh versions require
    # this flag for ANSI-bearing responses, while older versions reject it.
    if b"--allow-escape-sequences" in capture("gh", "api", "--help"):
        log_options = ("--allow-escape-sequences",)
    logs = capture("gh", "api", *log_options, f"repos/{REPOSITORY}/actions/jobs/{selectors[0]['id']}/logs").decode("utf-8")
    original_base = selector_base(logs)
    revisions = (original_base, pr["head"]["sha"])
    missing = [revision for revision in revisions
               if subprocess.run(["git", "cat-file", "-e", f"{revision}^{{commit}}"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode]
    if missing:
        capture("git", "fetch", "--no-tags", "origin", *missing)
    effective_base = capture("git", "merge-base", *revisions).decode().strip()
    if capture("git", "rev-parse", f"{pr['head']['sha']}^{{tree}}") != capture("git", "rev-parse", "HEAD^{tree}"):
        return False
    # Raw, unabridged records compare every changed path, mode and blob. Equal
    # final trees and complete diffs bind the actual PR and push check scope.
    arguments = ("git", "diff", "--raw", "--no-abbrev", "--no-renames", "-z")
    return capture(*arguments, effective_base, pr["head"]["sha"]) == capture(*arguments, context["base"], context["head"])


def reusable_validation(context: dict, selection: dict) -> dict[str, str]:
    platforms = {platform for platform, flags in (("linux", ("rust", "guest", "linux")), ("macos", ("macos",)))
                 if any(selection.get(flag) == "true" for flag in flags)}
    if context["repository"] != REPOSITORY or not platforms:
        return {}
    if capture("git", "rev-parse", "HEAD").decode().strip() != context["head"]:
        return {}
    push = gh(f"actions/runs/{context['run_id']}/attempts/{context['attempt']}")
    if (push["event"] != "push" or push["head_sha"] != context["head"]
            or push["path"] != HOST_WORKFLOW or push["head_branch"] != context["branch"]
            or push["head_repository"]["full_name"] != REPOSITORY
            or push["run_attempt"] != int(context["attempt"])):
        return {}
    pr = matching_pull_request(context)
    if pr is None:
        return {}
    runs = gh(f"actions/workflows/proxy-rust.yml/runs?event=pull_request&head_sha={pr['head']['sha']}&per_page=10")
    for candidate in runs["workflow_runs"][:10]:
        run = gh(f"actions/runs/{candidate['id']}/attempts/{candidate['run_attempt']}")
        if (run["event"] != "pull_request" or run["path"] != HOST_WORKFLOW
                or run["workflow_id"] != push["workflow_id"] or run["head_sha"] != pr["head"]["sha"]
                or run["head_repository"]["full_name"] != REPOSITORY
                or run["run_attempt"] != candidate["run_attempt"] or run["id"] != candidate["id"]):
            continue
        jobs = pages(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100", "jobs")
        if not same_comparison(context, pr, jobs):
            continue
        result = {platform: f"https://github.com/{REPOSITORY}/actions/runs/{run['id']}/attempts/{run['run_attempt']}"
                  for platform in platforms
                  if successful_job(jobs, JOB_NAMES[platform], required_witnesses(selection, platform), pr["merged_at"])}
        if result:
            return result
    return {}


def main() -> None:
    context = {"repository": os.environ["GITHUB_REPOSITORY"], "head": os.environ["GITHUB_SHA"],
               "base": os.environ["BASE"], "branch": os.environ["DEFAULT_BRANCH"],
               "run_id": os.environ["GITHUB_RUN_ID"], "attempt": os.environ["GITHUB_RUN_ATTEMPT"]}
    try:
        result = reusable_validation(context, json.loads(os.environ["NATIVE_SELECTION"]))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
        # Unavailable or incomplete proof cannot omit validation. The complete
        # diff selector already ran and its failures cannot reach this step.
        print(f"Completed PR validation unavailable; retain normal validation: {error}", file=sys.stderr)
        result = {}
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        for platform in JOB_NAMES:
            output.write(f"reuse_{platform}={str(platform in result).lower()}\n")
    print(json.dumps({"reused_validation": result}, sort_keys=True))


if __name__ == "__main__":
    main()
