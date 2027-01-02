#!/usr/bin/env python3
"""Reuse successful proof for equivalent PR corrections and merge inputs."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.select_blackbox_artifacts import HOST_WORKFLOW, REPOSITORY, capture, gh, job_logs, pages, utc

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
            "Test native desktop and approval process contracts",
            "Test the retained-flow process contract after a shared build",
            "Test native OAuth refresh process contracts",
            "Test delegated credential expiry without application binaries",
            "Test retained delegated approval cases",
            "Test federated approval activation",
            "Count approval authorization reads and compilations",
            "Test support authority across four owners",
            "Count support authorization reads and compilations",
            "Test imported Codex credentials and scoped provider operations",
        ),
        "delegated_expiry_tests": ("Check Rust formatting and lint", "Test delegated credential expiry without application binaries"),
        "runtime_private_tests": ("Check Rust formatting and lint", "Test focused runtime logic"),
        "runtime_integration_tests": ("Check Rust formatting and lint", "Test focused runtime logic"),
        "scheduler_accounting": ("Count scheduler policy reads and compilations",),
        "component_tests": ("Check Rust formatting and lint",),
        "inspection_tests": ("Test the affected inspection component",),
        "audit_tests": ("Test the affected audit component",),
        "archive_tests": ("Test the affected guest archive component",),
        "boot_tests": ("Test the affected boot component",),
        "flow_tests": ("Test the affected flow store component",),
        "trace_tests": ("Test the affected request trace component",),
        "client_tests": ("Test the affected Coord client component",),
        "dispatch_component_tests": ("Test the affected Dispatch component",),
        "cli_commands_tests": ("Test the affected CLI commands component after a shared build",),
        "host_component_tests": ("Test the affected host component after a shared build",),
        "observations_tests": ("Test the affected observations component",),
        "traffic_view_tests": ("Test the affected traffic view component",),
        "credentials_tests": ("Test the affected credentials component",),
        "tls_identity_tests": ("Test the affected TLS identity component",),
        "host_platform_tests": ("Test the affected host platform component",),
        "admin_api_tests": ("Test the affected admin API component",),
        "http_proxy_tests": ("Test the affected HTTP proxy component",),
        "coord_runtime_tests": ("Test the affected Coord runtime component",),
        "host_lifecycle_tests": ("Test the affected host lifecycle component",),
        "jobs_signals_tests": ("Test the affected jobs and signals component",),
        "proxy_app_tests": ("Test the affected proxy app component",),
        "rust operator_cli_component_tests": ("Test the affected operator CLI component after a shared build",),
        "rust circuit_unit_tests": ("Test the affected circuit component after a shared build",),
        "guest": ("Test guest command staging and bounded native recovery",),
        "guest_command_tests": ("Check native guest command operations",),
        "rust proxy_dependency_tests": ("Test the affected proxy library after a shared build",),
        "rust project_tests": (
            "Test affected project contracts after a shared build",
            "Test the affected project component after a shared build",
        ),
        "rust project_launch_tests": ("Test affected project launch contracts after a shared build",),
        "rust policy_unit_tests": ("Test the affected policy implementation after a shared build",),
        "rust policy_tests": (
            "Test affected budget API and CONNECT contracts with the built proxy",
            "Test gateway grant activation and lifecycle",
            "Count gateway authorization reads and compilations",
        ),
        "rust policy_matching_tests": ("Test native policy matching and gateway boundaries after a shared build",),
        "rust circuit_tests": ("Test circuit enforcement, reload and recovery after a shared build",),
        "rust coord_policy_tests": ("Count Coord authorization reads and compilations",),
        "rust coord_tests": ("Test affected Coord implementation and direct MCP contracts",),
        "rust coord": (
            "Test affected Coord implementation and direct MCP contracts",
            "Test real MCP, work authority and host supervision without Rust test compilation",
        ),
        "rust coord circuit_unit_tests": ("Test the affected circuit implementation alongside Coord",),
        "rust linux": ("Test changed Linux platform boundaries",),
    },
    "macos": {
        "": ("Verify the native socket relay", "Test current CLI platform boundaries"),
        "rust": ("Test changed native platform boundaries", "Test public native CLI and host process contracts on macOS"),
        "coord_tests": ("Test affected Coord and direct MCP contracts on macOS",),
        "rust coord": ("Test current native Coord bootstrap and refusal boundaries on macOS",),
        "rust coord policy_unit_tests": ("Test the affected policy implementation alongside Coord on macOS",),
        "proxy_dependency_tests": ("Test the changed macOS proxy dependency closure",),
    },
    "policy": {
        "proxy_dependency_tests": ("Test the affected proxy library",),
        "policy_unit_tests": ("Test the affected policy implementation",),
        "circuit_unit_tests": ("Test the affected circuit implementation",),
        "policy_tests": ("Test budget enforcement and Agent API boundaries",),
        "policy_matching_tests": ("Test native policy matching and gateway boundaries",),
        "circuit_tests": ("Test circuit enforcement, reload and recovery against the built proxy",),
        "shared_linux_process": ("Run changed public CLI and host assertions",),
    },
    "process_linux": {"": ("Run changed public CLI and host assertions",)},
    "process_macos": {"": ("Run changed public CLI and host assertions",)},
    "project": {
        "project_tests": ("Test affected project contracts",),
        "project_coord_tests": ("Test affected Project reconciliation with guest Coord",),
        "project_source": ("Test the affected project component",),
        "project_launch_tests": ("Test affected project launch contracts",),
        "policy_matching_tests": ("Test native policy matching and gateway boundaries with project inputs",),
    },
    "general": {
        # DOC: docs/DEVELOPERS.md
        "quick_addons": ("Quick package and installer checks", "Quick blackbox harness checks", "Quick workflow and artifact checks"),
        "package_tests": ("Quick package and installer checks",),
        "harness_tests": ("Quick blackbox harness checks",),
        "workflow_tests": ("Quick workflow and artifact checks",),
        "native_input_tests": ("Test native input selection and evidence",),
        "selector_controls": ("Test changed CI selectors without a product build",),
    },
}
JOB_NAMES = {
    "linux": "Native platform validation (Ubuntu)", "macos": "Relevant macOS platform checks",
    "policy": "Affected proxy control contracts", "project": "Project contracts",
    "process_linux": "Native CLI and host process contracts (ubuntu-latest)",
    "process_macos": "Native CLI and host process contracts (macos-latest)",
    "general": "Test Addons (Python 3.12)",
}
LINUX_LANE_JOBS = (
    "Build native Linux inputs (Ubuntu)",
    "Native Rust tests (Ubuntu)",
    "Native runtime tests (Ubuntu)",
    "Native component tests (Ubuntu)",
    "Native CLI and host contracts (Ubuntu)",
    "Installed native contracts (Ubuntu)",
    "Native desktop and feature contracts (Ubuntu)",
    "Build native authorization accounting (Ubuntu)",
    "Native authorization accounting (Ubuntu)",
)
MACOS_LANE_JOBS = (
    "Native macOS host and Coord contracts",
    "Native macOS runtime library tests",
)
PLATFORM_LANE_JOBS = {
    "linux": LINUX_LANE_JOBS,
    "macos": MACOS_LANE_JOBS,
}
PENDING_OUTPUTS = {key: f"pending_{'ubuntu' if key == 'linux' else key}" for key in JOB_NAMES}
GENERAL_WORKFLOW = ".github/workflows/ci.yml"
HYPERLIGHT_JOBS = (
    "Hyperlight adapter / Hyperlight host adapter contracts (ubuntu-latest)",
    "Hyperlight adapter / Hyperlight host adapter contracts (macos-latest)",
)
HYPERLIGHT_WITNESS = "Check the Hyperlight host adapter"


def required_witnesses(selection: dict, platform: str) -> set[str]:
    witnesses = {name for flags, names in WITNESSES[platform].items()
                 if all(selection.get(flag) == "true" for flag in flags.split()) for name in names}
    if platform == "linux":
        targets = json.loads(selection.get("runtime_test_targets") or "[]")
        if "peer_support" not in targets:
            witnesses.discard("Test support authority across four owners")
            witnesses.discard("Count support authorization reads and compilations")
        if not any(selection.get(flag) == "true" for flag in ("rust", "guest", "linux")):
            witnesses.discard("Test workflow, fixture, deletion, and blackbox runner boundaries")
        if selection.get("coord_tests") == "true":
            witnesses.discard("Test the affected Coord client component")
        if selection.get("coord") == "true":
            witnesses.discard("Test the affected circuit component after a shared build")
        if selection.get("storage_components_only") == "true":
            witnesses.discard("Test the affected flow store component")
            witnesses.discard("Test the affected request trace component")
    if platform == "policy" and selection.get("project") == "true":
        # The existing Project job owns this step in a mixed selection.
        witnesses.discard("Test native policy matching and gateway boundaries")
    return witnesses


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


def successful_validation_jobs(jobs: list[dict], platform: str, witnesses: set[str],
                               cutoff: str, *, attempt: int) -> bool:
    if platform in PLATFORM_LANE_JOBS:
        if not successful_job(jobs, JOB_NAMES[platform], set(), cutoff, attempt=attempt):
            return False
        lane_jobs = [job for job in jobs if job["name"] in PLATFORM_LANE_JOBS[platform]]
        if not lane_jobs:
            return successful_job(jobs, JOB_NAMES[platform], witnesses, cutoff, attempt=attempt)
        seen_names: set[str] = set()
        executed_lanes: list[dict] = []
        for job in lane_jobs:
            if job["name"] in seen_names:
                return False
            seen_names.add(job["name"])
            if job.get("run_attempt") != attempt or job["status"] != "completed":
                return False
            if job["conclusion"] == "skipped":
                continue
            if job["conclusion"] != "success" or utc(job["completed_at"]) > utc(cutoff):
                return False
            executed_lanes.append(job)
        for witness in witnesses:
            steps = [step for job in executed_lanes for step in job["steps"] if step["name"] == witness]
            if (len(steps) != 1 or steps[0]["conclusion"] != "success"
                    or utc(steps[0]["completed_at"]) > utc(cutoff)):
                return False
        return True
    if platform == "general":
        native = witnesses.intersection(WITNESSES["general"]["native_input_tests"])
        if native and not successful_job(jobs, "Lint", native, cutoff, attempt=attempt):
            return False
        witnesses = witnesses - native
    return successful_job(jobs, JOB_NAMES[platform], witnesses, cutoff, attempt=attempt)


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


def selector_base(logs: str, workflow: str = HOST_WORKFLOW, head: str | None = None) -> str:
    # Read the Actions-written environment header before the command starts.
    # Product output after endgroup cannot supply comparison authority.
    logs = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", logs).replace("\r\n", "\n")
    groups = re.findall(r"^[^\n]*##\[group\]Run ([^\n]*)\n(.*?)^[^\n]*##\[endgroup\][ \t]*$", logs, re.M | re.S)
    command = 'python3 scripts/select_ci_checks.py --event "$EVENT" --base "$BASE" --head "$EXPECTED_HEAD" --output "$GITHUB_OUTPUT"'
    groups = [body for title, body in groups if (
        title.strip() == "bash scripts/select_native_checks.sh" if workflow == HOST_WORKFLOW
        else command in body
    )]
    if len(groups) != 1:
        raise ValueError("original selector event base is unavailable")
    bases = re.findall(r"^.*?\sBASE: ([0-9a-f]{40})\s*$", groups[0], re.M)
    events = re.findall(r"^.*?\sEVENT: (\w+)\s*$", groups[0], re.M)
    if len(bases) != 1 or events != ["pull_request"]:
        raise ValueError("original selector event base is unavailable")
    if workflow == GENERAL_WORKFLOW and re.findall(r"^.*?\sEXPECTED_HEAD: ([0-9a-f]{40})\s*$", groups[0], re.M) != [head]:
        raise ValueError("original selector executed head differs")
    return bases[0]


def same_comparison(context: dict, jobs: list[dict], run: dict, cutoff: str, pr_head: str) -> bool:
    workflow = context.get("workflow", HOST_WORKFLOW)
    witnesses = {"Select relevant native and platform checks" if workflow == HOST_WORKFLOW else "Select affected checks"}
    selectors = [job for job in jobs if successful_job([job], job["name"], witnesses, cutoff, attempt=run["run_attempt"])]
    if len(selectors) != 1:
        return False
    original_base = selector_base(job_logs(selectors[0]["id"]), workflow, run["head_sha"])
    revisions = (original_base, run["head_sha"], pr_head)
    missing = [revision for revision in revisions
               if subprocess.run(["git", "cat-file", "-e", f"{revision}^{{commit}}"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode]
    if missing:
        capture("git", "fetch", "--no-tags", "origin", *missing)
    effective_base = capture("git", "merge-base", original_base, run["head_sha"]).decode().strip()
    if context.get("event", "push") in {"pull_request", "workflow_dispatch"}:
        return effective_base == capture("git", "merge-base", context["base"], context["head"]).decode().strip()
    if capture("git", "rev-parse", f"{pr_head}^{{tree}}") != capture("git", "rev-parse", "HEAD^{tree}"):
        return False
    if capture("git", "show", "-s", "--format=%P", context["head"]).decode().strip() != context["base"]:
        return False
    # Raw, unabridged records compare every changed path, mode and blob. Equal
    # final trees and complete diffs bind the actual PR and push check scope.
    # Per-platform input checks below bind proof from an earlier PR head.
    arguments = ("git", "diff", "--raw", "--no-abbrev", "--no-renames", "-z")
    return capture(*arguments, effective_base, pr_head) == capture(*arguments, context["base"], context["head"])


def same_proof_inputs(context: dict, run: dict, platform: str) -> bool:
    excluded = set()
    if platform in {"policy", "project", "process_linux", "process_macos"}:
        from scripts.select_ci_checks import NATIVE_INPUT_TESTS

        # These focused jobs do not execute the CI selector/evidence suites.
        excluded = {path for path in NATIVE_INPUT_TESTS if path.startswith("tests/test_")} | {
            GENERAL_WORKFLOW, "tools/reuse_native_validation.py",
        }
    elif platform in {"linux", "macos"}:
        # General CI runs these selector and proof tests. Keep all native test
        # inputs and every currently selected native witness in the comparison.
        excluded = {"tools/reuse_native_validation.py", "tests/test_native_validation_reuse.py",
                    "tests/test_ci_selection.py", "tests/test_proxy_rust_ci_events.py"}
    changed = capture("git", "diff", "--name-only", "--no-renames", "-z", run["head_sha"], context["head"])
    return all(path.decode() in excluded for path in changed.split(b"\0") if path)


def job_started_before(jobs: list[dict], platform: str, merged_at: str, attempt: int) -> dict | None:
    matching = [job for job in jobs if job["name"] == JOB_NAMES[platform]]
    if len(matching) != 1 or matching[0].get("run_attempt") != attempt or not matching[0].get("started_at"):
        return None
    job = matching[0]
    return job if utc(job["started_at"]) <= utc(merged_at) else None


def selected_checks(selection: dict) -> set[str]:
    if selection.get("general") == "true":
        return {"general"} if any(selection.get(flag) == "true" for flag in WITNESSES["general"]) else set()
    flags_by_platform = {"linux": ("rust", "guest", "linux", "delegated_expiry_tests", "runtime_private_tests", "runtime_integration_tests", "component_tests"), "macos": ("macos",), "hyperlight": ("hyperlight",)}
    selected = {platform for platform, flags in flags_by_platform.items()
                if any(selection.get(flag) == "true" and not (flag == "component_tests" and
                       selection.get("storage_components_only") == "true") for flag in flags)}
    if selection.get("rust") != "true":
        if selection.get("policy") == "true" and selection.get("coord") != "true":
            selected.add("policy")
        if selection.get("project") == "true":
            selected.add("project")
        process_flags = ("cli_tests", "host_tests", "host_journey_tests")
        if any(selection.get(flag) == "true" for flag in (*process_flags, "desktop_tests", "gateway_refresh_tests")):
            if selection.get("shared_linux_process") != "true":
                selected.add("process_linux")
            if any(selection.get(flag) == "true" for flag in process_flags):
                selected.add("process_macos")
    return selected


def deferred_result(jobs: list[dict], selection: dict, merged_at: str, run: dict,
                    platform: str, deferred: dict) -> bool:
    # Only the named execution already running before merge can supply proof.
    job = job_started_before(jobs, platform, merged_at, run["run_attempt"])
    return bool(job and matching_witness_selection(jobs, selection, platform)
                and job["id"] == deferred["job"] and job["started_at"] == deferred["started_at"]
                and job.get("completed_at") and successful_validation_jobs(
                    jobs, platform, required_witnesses(selection, platform), job["completed_at"],
                    attempt=run["run_attempt"],
                ))


def matching_witness_selection(jobs: list[dict], selection: dict, platform: str) -> bool:
    if platform in {"linux", "macos"}:
        return True
    names = {JOB_NAMES[platform]}
    if platform == "general":
        names.add("Lint")
    matching = [job for job in jobs if job["name"] in names]
    if platform != "general" and len(matching) != 1:
        return False
    possible = {name for names in WITNESSES[platform].values() for name in names}
    executed = {step["name"] for job in matching for step in job["steps"]
                if step["name"] in possible and step["conclusion"] == "success"}
    return executed == required_witnesses(selection, platform)


def matching_process_selection(jobs: list[dict], selection: dict, platform: str) -> bool:
    if platform not in {"process_linux", "process_macos"} and not (
        platform == "policy" and selection.get("shared_linux_process") == "true"
    ):
        return True
    matching = [job for job in jobs if job["name"] == JOB_NAMES[platform]]
    if len(matching) != 1:
        return False
    logs = job_logs(matching[0]["id"])
    groups = re.findall(r"^[^\n]*##\[group\]Run [^\n]*\n(.*?)^[^\n]*##\[endgroup\][ \t]*$", logs, re.M | re.S)
    groups = [body for body in groups if 'time uv run --frozen pytest -v "${tests[@]}"' in body]
    if len(groups) != 1:
        return False
    return all([(value or "false") for value in re.findall(rf"^.*?\s{flag.upper()}: ?(true|false)?[ \t]*$", groups[0], re.M)]
               == [selection.get(flag, "false") or "false"]
               for flag in ("cli_tests", "host_tests", "host_journey_tests", "desktop_tests", "gateway_refresh_tests"))


def reused_platform_proof(platform: str, jobs: list[dict], selection: dict, run: dict, link: str) -> dict:
    proof = {"run": link, "source_head": run["head_sha"]}
    if (platform != "macos" or run["status"] != "completed" or run["conclusion"] != "success"
            or not all(selection.get(flag) == "true" for flag in ("rust", "macos", "coord", "coord_tests"))):
        return proof
    macos_names = (JOB_NAMES["macos"], *MACOS_LANE_JOBS)
    records = [step for job in jobs if job["name"] in macos_names
               for step in job["steps"] if step["name"] == "Record the shared macOS Coord proof"]
    fallback = [job for job in jobs if job["name"] == "Coord client contracts (macos-latest)"]
    # The caller verified the successful primary and all selected witnesses.
    # In a successful run the scoped fallback skips on its exact primary proof.
    if (len(records) == 1 and records[0]["conclusion"] == "success"
            and len(fallback) == 1 and fallback[0]["run_attempt"] == run["run_attempt"]
            and fallback[0]["status"] == "completed" and fallback[0]["conclusion"] == "skipped"):
        proof["shared_coord"] = True
    return proof


def validation_results(jobs: list[dict], selection: dict, merged_at: str, run: dict,
                        platforms: set[str]) -> tuple[dict[str, dict], dict[str, dict]]:
    link = f"https://github.com/{REPOSITORY}/actions/runs/{run['id']}/attempts/{run['run_attempt']}"
    result = {}
    pending = {}
    # The two Hyperlight jobs have no artifact consumer. Require both completed
    # witnesses from this attempt before omitting the post-merge matrix.
    if "hyperlight" in platforms and all(
        successful_job(jobs, name, {HYPERLIGHT_WITNESS}, merged_at, attempt=run["run_attempt"])
        for name in HYPERLIGHT_JOBS
    ):
        result["hyperlight"] = {"run": link, "source_head": run["head_sha"]}
    for platform in sorted(platforms - {"hyperlight"}):
        job = job_started_before(jobs, platform, merged_at, run["run_attempt"])
        witnesses = required_witnesses(selection, platform)
        if not witnesses:
            continue
        if job and job["status"] == "in_progress" and platform != "general":
            # Running jobs need not expose their logs yet. Recheck the exact
            # original job after its existing concurrency lane becomes free.
            pending[platform] = {"head": run["head_sha"], "id": run["id"], "run_attempt": run["run_attempt"],
                                 "job": job["id"], "started_at": job["started_at"]}
            continue
        cutoff = job.get("completed_at") if job and platform != "general" else None
        if (successful_validation_jobs(jobs, platform, witnesses, cutoff or merged_at, attempt=run["run_attempt"])
                and matching_witness_selection(jobs, selection, platform)
                and matching_process_selection(jobs, selection, platform)):
            result[platform] = reused_platform_proof(platform, jobs, selection, run, link)
    return result, pending


def reusable_validation(
    context: dict, selection: dict, deferred: dict | None = None, deferred_platform: str | None = None,
) -> tuple[dict[str, dict], dict[str, dict]]:
    platforms = selected_checks(selection)
    if (context["repository"] != REPOSITORY or not platforms
            or capture("git", "rev-parse", "HEAD").decode().strip() != context["head"]):
        return {}, {}
    current = gh(f"actions/runs/{context['run_id']}/attempts/{context['attempt']}")
    event, workflow = context.get("event", "push"), context.get("workflow", HOST_WORKFLOW)
    if (current["event"] != event or current["head_sha"] != context["head"]
            or current["path"] != workflow or workflow not in {HOST_WORKFLOW, GENERAL_WORKFLOW}
            or current["head_repository"]["full_name"] != REPOSITORY
            or current["run_attempt"] != int(context["attempt"])):
        return {}, {}
    if event == "pull_request" or (event == "workflow_dispatch" and workflow == HOST_WORKFLOW):
        pr = gh(f"pulls/{context['pr_number']}")
        if (pr["head"]["sha"] != context["head"] or pr["base"]["ref"] != context["branch"]
                or pr["head"]["repo"]["full_name"] != REPOSITORY or pr["base"]["repo"]["full_name"] != REPOSITORY):
            return {}, {}
    elif event == "push" and current["head_branch"] == context["branch"]:
        pr = matching_pull_request(context)
    else:
        return {}, {}
    if pr is None:
        return {}, {}
    if deferred_platform is not None:
        if deferred is None or deferred_platform not in platforms or deferred["head"] != pr["head"]["sha"]:
            return {}, {}
        candidates = [deferred]
    else:
        scope = f"branch={quote(pr['head']['ref'], safe='')}"
        candidates = []
        events = ("pull_request", "workflow_dispatch") if workflow == HOST_WORKFLOW else ("pull_request",)
        for candidate_event in events:
            runs = gh(f"actions/workflows/{workflow.rsplit('/', 1)[-1]}/runs?event={candidate_event}&{scope}&per_page=10")
            candidates.extend(runs["workflow_runs"][:10])
        candidates.sort(key=lambda run: run["id"], reverse=True)
    return reuse_matching_attempts(context, selection, current, pr, candidates, platforms, deferred_platform)


def reuse_matching_attempts(context: dict, selection: dict, current: dict, pr: dict,
                            candidates: list[dict], platforms: set[str],
                            deferred_platform: str | None) -> tuple[dict[str, dict], dict[str, dict]]:
    result = {}
    pending = {}
    event = context.get("event", "push")
    cutoff = pr["merged_at"] if event == "push" else current["created_at"]
    for candidate in candidates:
        if candidate["id"] == current["id"]:
            continue
        run = gh(f"actions/runs/{candidate['id']}/attempts/{candidate['run_attempt']}")
        if not matching_attempt(current, run, candidate, pr):
            continue
        jobs = pages(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100", "jobs")
        if not same_comparison(context, jobs, run, cutoff, pr["head"]["sha"]):
            continue
        if deferred_platform is not None:
            if (matching_process_selection(jobs, selection, deferred_platform)
                    and deferred_result(jobs, selection, cutoff, run, deferred_platform, candidate)):
                link = f"https://github.com/{REPOSITORY}/actions/runs/{run['id']}/attempts/{run['run_attempt']}"
                return {deferred_platform: reused_platform_proof(deferred_platform, jobs, selection, run, link)}, {}
            return {}, {}
        eligible = {platform for platform in platforms - result.keys() if same_proof_inputs(context, run, platform)}
        proved, waiting = validation_results(jobs, selection, cutoff, run, eligible)
        if event != "push" or run["head_sha"] != pr["head"]["sha"]:
            # A correction does not wait for an older head. Only an already
            # successful job can replace its current proof.
            waiting = {}
        result.update(proved)
        for platform in proved:
            pending.pop(platform, None)
        for platform, job in waiting.items():
            pending.setdefault(platform, job)
        if platforms <= result.keys() | pending.keys():
            break
    return result, pending


def matching_attempt(current: dict, run: dict, candidate: dict, pr: dict) -> bool:
    events = {"pull_request", "workflow_dispatch"} if current["path"] == HOST_WORKFLOW else {"pull_request"}
    if (run["event"] not in events or run["path"] != current["path"]
            or run["workflow_id"] != current["workflow_id"] or run["head_repository"]["full_name"] != REPOSITORY
            or run["run_attempt"] != candidate["run_attempt"] or run["id"] != candidate["id"]):
        return False
    if run["event"] == "workflow_dispatch":
        # A dispatch has no pull_requests envelope. Bind it through GitHub's
        # commit association; same_comparison also requires its PR selector log.
        associated = gh(f"commits/{run['head_sha']}/pulls?per_page=100")
        return any(item["number"] == pr["number"]
                   and item["base"]["repo"]["full_name"] == REPOSITORY
                   and item["base"]["ref"] == pr["base"]["ref"] for item in associated)
    if current["event"] in {"pull_request", "workflow_dispatch"}:
        return (run["head_branch"] == pr["head"]["ref"]
                and [item["number"] for item in run["pull_requests"]] == [pr["number"]])
    if run["head_sha"] == pr["head"]["sha"]:
        return True
    if run["head_branch"] != pr["head"]["ref"]:
        return False
    # Actions can clear pull_requests after a squash merge. Read the commit's
    # canonical PR association instead of following a reuse report in logs.
    associated = gh(f"commits/{run['head_sha']}/pulls?per_page=100")
    matches = [item for item in associated if item["number"] == pr["number"]
               and item["merge_commit_sha"] == pr["merge_commit_sha"]
               and item["base"]["ref"] == pr["base"]["ref"]
               and item["base"]["repo"]["full_name"] == REPOSITORY
               and item["head"]["repo"]["full_name"] == REPOSITORY]
    return len(associated) <= 5 and len(matches) == 1


def main() -> None:
    if os.environ.get("VALIDATION_JOB") and not os.environ.get("DEFERRED_VALIDATION"):
        # The selector already retained the exact attempt and source link.
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
            output.write(f"reused={str(os.environ.get('REUSE') == 'true').lower()}\n")
        return
    context = {"repository": os.environ["GITHUB_REPOSITORY"], "head": os.environ.get("EXPECTED_HEAD", os.environ["GITHUB_SHA"]),
               "base": os.environ["BASE"], "branch": os.environ["DEFAULT_BRANCH"],
               "run_id": os.environ["GITHUB_RUN_ID"], "attempt": os.environ["GITHUB_RUN_ATTEMPT"],
               "event": os.environ.get("EVENT", "push"), "pr_number": os.environ.get("PR_NUMBER"),
               "workflow": os.environ.get("VALIDATION_WORKFLOW", HOST_WORKFLOW)}
    selection = {}
    try:
        deferred = os.environ.get("DEFERRED_VALIDATION")
        selection = json.loads(os.environ["NATIVE_SELECTION"])
        if "shared_linux_process" not in selection:
            selection["shared_linux_process"] = str(
                selection.get("rust") != "true" and selection.get("coord") != "true"
                and selection.get("policy") == "true"
                and any(selection.get(flag) == "true" for flag in ("policy_tests", "circuit_tests", "policy_matching_tests"))
                and any(selection.get(flag) == "true" for flag in ("host_tests", "host_journey_tests", "desktop_tests", "gateway_refresh_tests"))
            ).lower()
        result, pending = reusable_validation(
            context, selection, json.loads(deferred) if deferred else None,
            os.environ.get("DEFERRED_PLATFORM"),
        )
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
        # Unavailable or incomplete proof cannot omit validation. The complete
        # diff selector already ran and its failures cannot reach this step.
        print(f"Completed PR validation unavailable; retain normal validation: {error}", file=sys.stderr)
        result, pending = {}, {}
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        if result.get("macos", {}).get("shared_coord"):
            output.write("reuse_macos_coord=true\n")
        for platform in sorted({"linux", "macos"} | (selected_checks(selection) - {"hyperlight"})):
            output.write(f"reuse_{platform}={str(platform in result).lower()}\n")
        if "hyperlight" in result:
            output.write("reuse_hyperlight=true\n")
        for platform, job in pending.items():
            output.write(f"{PENDING_OUTPUTS[platform]}={json.dumps(job, separators=(',', ':'))}\n")
        if os.environ.get("VALIDATION_JOB"):
            output.write(f"reused={str(os.environ['VALIDATION_JOB'] in result).lower()}\n")
    print(json.dumps({"candidate_head": context["head"], "event_base": context["base"],
                      "reused_validation": result, "pending_validation": pending}, sort_keys=True))


if __name__ == "__main__":
    main()
