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

# These are the affected proof steps in the platform validation jobs. Artifact
# producers, including the executor and scoped input jobs, are never reused.
WITNESSES = {
    "linux": {
        "": ("Test workflow, fixture, deletion, and blackbox runner boundaries",),
        "rust": (
            "Check Rust formatting and lint",
            "Qualify the packaged patched gVisor runtime", "Verify production proxy diagnostics",
            "Test Python-compatible JSON component", "Test native human CLI contracts",
            "Test current native Coord fixture boundaries", "Test installed native policy commands",
            "Test installed native factory commands", "Test installed native host commands",
            "Test native approval process contracts", "Test native desktop presentation and host entry",
            "Test focused native boundaries",
        ),
        "guest": ("Test guest command staging and bounded native recovery",),
        "guest_command_tests": ("Check native guest command operations",),
        "rust project_tests": (
            "Test affected project contracts after a shared build",
            "Test the affected project component after a shared build",
        ),
        "rust project_launch_tests": ("Test affected project launch contracts after a shared build",),
        "rust policy_unit_tests": ("Test the affected policy implementation after a shared build",),
        "rust policy_tests": ("Test affected budget API and CONNECT contracts with the built proxy",),
        "rust policy_matching_tests": ("Test native policy matching and gateway boundaries after a shared build",),
        "rust circuit_tests": ("Test circuit enforcement, reload and recovery after a shared build",),
        "rust coord_tests": ("Test affected Coord implementation and direct MCP contracts",),
        "rust linux": ("Test changed Linux platform boundaries",),
    },
    "macos": {
        "": ("Verify the native socket relay", "Test current CLI platform boundaries"),
        "rust": ("Test changed native platform boundaries", "Test public native CLI and host process contracts on macOS"),
        "coord_tests": ("Test affected Coord and direct MCP contracts on macOS",),
    },
}
JOB_NAMES = {"linux": "Native platform validation (Ubuntu)", "macos": "Relevant macOS platform checks"}
PENDING_OUTPUTS = {"linux": "pending_ubuntu", "macos": "pending_macos"}
HYPERLIGHT_JOBS = (
    "Hyperlight adapter / Hyperlight host adapter contracts (ubuntu-latest)",
    "Hyperlight adapter / Hyperlight host adapter contracts (macos-latest)",
)
HYPERLIGHT_WITNESS = "Check the Hyperlight host adapter"


def required_witnesses(selection: dict, platform: str) -> set[str]:
    return {name for flags, names in WITNESSES[platform].items()
            if all(selection.get(flag) == "true" for flag in flags.split()) for name in names}


def successful_job(jobs: list[dict], name: str, witnesses: set[str], merged_at: str,
                   *, attempt: int | None = None) -> bool:
    selected = [job for job in jobs if job["name"] == name]
    if len(selected) != 1:
        return False
    job = selected[0]
    if (job["status"] != "completed" or job["conclusion"] != "success"
            or (attempt is not None and job.get("run_attempt") != attempt)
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


def pre_merge_job(jobs: list[dict], platform: str, merged_at: str, attempt: int) -> dict | None:
    matching = [job for job in jobs if job["name"] == JOB_NAMES[platform]]
    if len(matching) != 1 or matching[0].get("run_attempt") != attempt or not matching[0].get("started_at"):
        return None
    job = matching[0]
    return job if utc(job["started_at"]) <= utc(merged_at) else None


def selected_platforms(selection: dict) -> set[str]:
    flags_by_platform = {"linux": ("rust", "guest", "linux"), "macos": ("macos",), "hyperlight": ("hyperlight",)}
    return {platform for platform, flags in flags_by_platform.items()
            if any(selection.get(flag) == "true" for flag in flags)}


def deferred_result(jobs: list[dict], selection: dict, merged_at: str, run: dict,
                    platform: str, deferred: dict) -> bool:
    # Only the named execution already running before merge can supply proof.
    job = pre_merge_job(jobs, platform, merged_at, run["run_attempt"])
    return bool(job and job["id"] == deferred["job"] and job["started_at"] == deferred["started_at"]
                and job.get("completed_at") and successful_job(
                    jobs, JOB_NAMES[platform], required_witnesses(selection, platform), job["completed_at"]
                ))


def platform_validation(jobs: list[dict], selection: dict, merged_at: str, run: dict,
                        platforms: set[str]) -> tuple[dict[str, str], dict[str, dict]]:
    link = f"https://github.com/{REPOSITORY}/actions/runs/{run['id']}/attempts/{run['run_attempt']}"
    result = {}
    pending = {}
    # The two Hyperlight jobs have no artifact consumer. Require both completed
    # witnesses from this attempt before omitting the post-merge matrix.
    if "hyperlight" in platforms and all(
        successful_job(jobs, name, {HYPERLIGHT_WITNESS}, merged_at, attempt=run["run_attempt"])
        for name in HYPERLIGHT_JOBS
    ):
        result["hyperlight"] = link
    for platform in sorted(platforms - {"hyperlight"}):
        job = pre_merge_job(jobs, platform, merged_at, run["run_attempt"])
        cutoff = job.get("completed_at") if job else None
        if successful_job(jobs, JOB_NAMES[platform], required_witnesses(selection, platform),
                          cutoff or merged_at):
            result[platform] = link
        elif job and job["status"] == "in_progress":
            pending[platform] = {"head": run["head_sha"], "id": run["id"], "run_attempt": run["run_attempt"],
                                 "job": job["id"], "started_at": job["started_at"]}
    return result, pending


def reusable_validation(
    context: dict, selection: dict, deferred: dict | None = None, deferred_platform: str | None = None,
) -> tuple[dict[str, str], dict[str, dict]]:
    platforms = selected_platforms(selection)
    if (context["repository"] != REPOSITORY or not platforms
            or capture("git", "rev-parse", "HEAD").decode().strip() != context["head"]):
        return {}, {}
    push = gh(f"actions/runs/{context['run_id']}/attempts/{context['attempt']}")
    if (push["event"] != "push" or push["head_sha"] != context["head"]
            or push["path"] != HOST_WORKFLOW or push["head_branch"] != context["branch"]
            or push["head_repository"]["full_name"] != REPOSITORY
            or push["run_attempt"] != int(context["attempt"])):
        return {}, {}
    pr = matching_pull_request(context)
    if pr is None:
        return {}, {}
    if deferred_platform is not None:
        if deferred is None or deferred_platform not in platforms or deferred["head"] != pr["head"]["sha"]:
            return {}, {}
        candidates = [deferred]
    else:
        runs = gh(f"actions/workflows/proxy-rust.yml/runs?event=pull_request&head_sha={pr['head']['sha']}&per_page=10")
        candidates = runs["workflow_runs"][:10]
    return reuse_matching_attempts(context, selection, push, pr, candidates, platforms, deferred_platform)


def reuse_matching_attempts(context: dict, selection: dict, push: dict, pr: dict,
                            candidates: list[dict], platforms: set[str],
                            deferred_platform: str | None) -> tuple[dict[str, str], dict[str, dict]]:
    result = {}
    pending = {}
    for candidate in candidates:
        run = gh(f"actions/runs/{candidate['id']}/attempts/{candidate['run_attempt']}")
        if (run["event"] != "pull_request" or run["path"] != HOST_WORKFLOW
                or run["workflow_id"] != push["workflow_id"] or run["head_sha"] != pr["head"]["sha"]
                or run["head_repository"]["full_name"] != REPOSITORY
                or run["run_attempt"] != candidate["run_attempt"] or run["id"] != candidate["id"]):
            continue
        jobs = pages(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100", "jobs")
        if not same_comparison(context, pr, jobs):
            continue
        if deferred_platform is not None:
            if deferred_result(jobs, selection, pr["merged_at"], run, deferred_platform, candidate):
                link = f"https://github.com/{REPOSITORY}/actions/runs/{run['id']}/attempts/{run['run_attempt']}"
                return {deferred_platform: link}, {}
            return {}, {}
        proved, waiting = platform_validation(jobs, selection, pr["merged_at"], run, platforms - result.keys())
        result.update(proved)
        for platform in proved:
            pending.pop(platform, None)
        for platform, job in waiting.items():
            pending.setdefault(platform, job)
        if platforms <= result.keys() | pending.keys():
            break
    return result, pending


def main() -> None:
    context = {"repository": os.environ["GITHUB_REPOSITORY"], "head": os.environ["GITHUB_SHA"],
               "base": os.environ["BASE"], "branch": os.environ["DEFAULT_BRANCH"],
               "run_id": os.environ["GITHUB_RUN_ID"], "attempt": os.environ["GITHUB_RUN_ATTEMPT"]}
    try:
        deferred = os.environ.get("DEFERRED_VALIDATION")
        result, pending = reusable_validation(
            context, json.loads(os.environ["NATIVE_SELECTION"]), json.loads(deferred) if deferred else None,
            os.environ.get("DEFERRED_PLATFORM"),
        )
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
        # Unavailable or incomplete proof cannot omit validation. The complete
        # diff selector already ran and its failures cannot reach this step.
        print(f"Completed PR validation unavailable; retain normal validation: {error}", file=sys.stderr)
        result, pending = {}, {}
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        for platform in JOB_NAMES:
            output.write(f"reuse_{platform}={str(platform in result).lower()}\n")
        if "hyperlight" in result:
            output.write("reuse_hyperlight=true\n")
        for platform, job in pending.items():
            output.write(f"{PENDING_OUTPUTS[platform]}={json.dumps(job, separators=(',', ':'))}\n")
    print(json.dumps({"reused_validation": result, "pending_validation": pending}, sort_keys=True))


if __name__ == "__main__":
    main()
