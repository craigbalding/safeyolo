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
import tomllib
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

REPOSITORY = "craigbalding/safeyolo"
GUEST_REPOSITORY = "ghcr.io/craigbalding/safeyolo-guest"
HOST_WORKFLOW = ".github/workflows/proxy-rust.yml"
GUEST_WORKFLOW = ".github/workflows/guest-oci.yml"
QUARANTINE_SECONDS = 172800
SMOKE_TYPE = "application/vnd.safeyolo.guest.smoke.v1+json"
STAGING_TYPE = "application/vnd.safeyolo.guest.staging.v1+json"
PLATFORMS = ("linux-amd64", "linux-arm64", "darwin-arm64")
ROOT = Path(__file__).resolve().parents[1]
INPUT_WORKFLOWS = (HOST_WORKFLOW, ".github/workflows/ci.yml")
INPUT_RECEIPT = "native-input.json"
INPUT_PRODUCER_JOB_NAMES = {
    HOST_WORKFLOW: {
        "storage-components": ("Flow store and request trace contracts",),
        "focused-pr": ("Native platform validation (Ubuntu)",),
        "focused-pr-build": ("Build native Linux inputs (Ubuntu)",),
        "macos-pr": ("Relevant macOS platform checks",),
        "macos-pr-build": ("Native macOS host and Coord contracts",),
        "policy-control": ("Affected proxy control contracts",),
        "project-contracts": ("Project contracts",),
        "coord-client": ("Coord client contracts (ubuntu-24.04)", "Coord client contracts (macos-latest)"),
    },
    ".github/workflows/ci.yml": {
        "guest-oci-verifier": ("Linux guest OCI verifier",),
    },
}
# These are the current Coord dependency crates and their out-of-crate inputs.
# Runtime source equivalence never relaxes package qualification.
COORD_INPUT_PATHS = (
    "proxy/coord", "proxy/coord-client", "proxy/coord-timeline",
    "proxy/src/inspection", "proxy/src/operator_cli", "proxy/src/audit",
    "proxy/python-json", "proxy/data", "proxy/operator-cli.json",
    "proxy/operator_cli_codegen.rs", "proxy/Cargo.toml", "proxy/Cargo.lock",
    "proxy/rust-toolchain.toml", "proxy/vendor", "proxy/.cargo", ".cargo", "rust-toolchain.toml",
    "rust-toolchain", "scripts/rust_build_identity.rs", "scripts/cargo_with_space.sh",
)


# At their verified guards and positions, these commands leave produced bytes unchanged.
# Unknown commands or execution settings remain in producer comparison.
POLICY_TEST_CONSUMERS = {
    'Select the verified executable identity': {
        "if": "(steps.proof.outputs.reused != 'true' || env.PUBLISH_RUNTIME == 'true') && (env.PROCESS_TESTS == 'true')",
        "run": (
            'identity=$(proxy/target/release/safeyolo --version)\n'
            'printf \'%s\\n\' "$identity"\n'
            'revision=$(printf \'%s\\n\' "$identity" | sed -n \'s/.*commit=\\([0-9a-f]\\{40\\}\\).*/\\1/p\')\n'
            'test -n "$revision"\n'
            'printf \'SAFEYOLO_BUILD_REVISION=%s\\n\' "$revision" >> "$GITHUB_ENV"\n'
        ),
    },
    'Install Linux process test prerequisites': {
        "if": "(steps.proof.outputs.reused != 'true' || env.PUBLISH_RUNTIME == 'true') && (env.PROCESS_TESTS == 'true')",
        "run": (
            'sudo -n apt-get update -qq\n'
            'sudo -n apt-get install -y -qq --no-install-recommends socat tmux uidmap\n'
        ),
    },
    'Prepare the pinned NATS test binary': {
        "if": "(steps.proof.outputs.reused != 'true' || env.PUBLISH_RUNTIME == 'true') && (env.PROCESS_TESTS == 'true' && (env.HOST_TESTS == 'true' || env.HOST_JOURNEY_TESTS == 'true'))",
        "env": {
            'SAFEYOLO_NATS_TEST_INSTANCE': 'native-process',
            'SAFEYOLO_COORD_DATA_DIR': '${{ runner.temp }}/nats-inputs',
        },
        "run": (
            "PYTHONPATH=tests/reference uv run --frozen python - <<'PYTHON'\n"
            'import os\n'
            'from safeyolo.coord.nats_runtime import ensure_binary\n'
            "with open(os.environ['GITHUB_ENV'], 'a') as environment:\n"
            "    environment.write(f'SAFEYOLO_COORD_NATS_BINARY={ensure_binary()}\\n')\n"
            'PYTHON\n'
        ),
    },
    'Run changed public CLI and host assertions': {
        "if": "steps.proof.outputs.reused != 'true' && (env.PROCESS_TESTS == 'true')",
        "run": (
            'tests=()\n'
            'if [ "$CLI_TESTS" = true ]; then\n'
            '  tests+=(tests/proxy_contracts/test_native_human_cli.py tests/proxy_contracts/test_native_help.py)\n'
            'fi\n'
            'if [ "$HOST_TESTS" = true ]; then tests+=(tests/proxy_contracts/test_native_host_cli.py tests/proxy_contracts/test_offline_recovery.py); fi\n'
            'if [ "$HOST_JOURNEY_TESTS" = true ]; then tests+=(tests/proxy_contracts/test_native_host_journeys.py); fi\n'
            'if [ "$DESKTOP_TESTS" = true ] && [ "$RUNNER_OS" = Linux ]; then\n'
            '  tests+=(tests/proxy_contracts/test_native_desktop.py tests/proxy_contracts/test_native_desktop_approvals.py\n'
            '          tests/proxy_contracts/test_native_desktop_delegation.py tests/proxy_contracts/test_native_desktop_optional.py\n'
            '          tests/proxy_contracts/test_native_web_publication.py tests/proxy_contracts/test_native_agent_lifecycle.py)\n'
            'fi\n'
            'if [ "$GATEWAY_REFRESH_TESTS" = true ] && [ "$RUNNER_OS" = Linux ]; then tests+=(tests/proxy_contracts/test_native_oauth_refresh.py); fi\n'
            'if [ "${#tests[@]}" -eq 0 ]; then exit 0; fi\n'
            "TIMEFORMAT='native-process candidate-execution seconds=%R'\n"
            'time uv run --frozen pytest -v "${tests[@]}" --basetemp "$RUNNER_TEMP/native-process" \\\n'
            '  --junitxml "$RUNNER_TEMP/native-process.xml" -o junit_logging=system-out\n'
        ),
    },
    'Test the affected policy implementation': {
        "if": "steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_unit_tests == 'true')",
        "run": (
            'scripts/cargo_with_space.sh test --release --locked --manifest-path proxy/src/policy/Cargo.toml'
        ),
    },
    'Test the affected circuit implementation': {
        "if": "steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.circuit_unit_tests == 'true')",
        "run": (
            'scripts/cargo_with_space.sh test --release --locked --manifest-path proxy/src/circuits/Cargo.toml'
        ),
    },
    'Test budget enforcement and Agent API boundaries': {
        "if": "steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_tests == 'true')",
        "env": {
            'SAFEYOLO_RUST_PROXY': '${{ github.workspace }}/proxy/target/release/safeyolo-proxy',
        },
        "run": (
            'uv run --frozen pytest -q tests/proxy_contracts/test_agent_api_budgets.py tests/proxy_contracts/test_connect_budgets.py tests/proxy_contracts/test_operator_budgets.py --basetemp "$RUNNER_TEMP/policy-budget-contracts"'
        ),
    },
    'Test native policy matching and gateway boundaries': {
        "if": "steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_matching_tests == 'true' && needs.native-changes.outputs.project != 'true')",
        "env": {
            'SAFEYOLO_RUST_PROXY': '${{ github.workspace }}/proxy/target/release/safeyolo-proxy',
            'SAFEYOLO_NATIVE_CLI': '${{ github.workspace }}/proxy/target/release/safeyolo',
            'SAFEYOLO_NATIVE_ARTIFACTS': '${{ github.workspace }}/proxy/target/release',
        },
        "run": (
            'uv run --frozen pytest -q --proxy-backend rust tests/proxy_contracts/test_native_network_policy.py tests/proxy_contracts/test_gateway_scope.py tests/proxy_contracts/test_native_policy_cli.py::test_candidate_evaluation_reports_actions_without_destination_contact --basetemp "$RUNNER_TEMP/policy-matching-contracts"'
        ),
    },
    'Test circuit enforcement, reload and recovery against the built proxy': {
        "if": "steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.circuit_tests == 'true')",
        "env": {
            'SAFEYOLO_RUST_PROXY': '${{ github.workspace }}/proxy/target/release/safeyolo-proxy',
        },
        "run": (
            'uv run --frozen pytest -q --proxy-backend rust --basetemp "$RUNNER_TEMP/circuit-contracts" \\\n'
            '  tests/proxy_contracts/test_circuit_bypass.py \\\n'
            '  tests/proxy_contracts/test_circuit_completion.py \\\n'
            '  tests/proxy_contracts/test_circuit_failure_recovery.py \\\n'
            '  tests/proxy_contracts/test_circuit_reload.py \\\n'
            '  tests/proxy_contracts/test_operator_circuits.py\n'
        ),
    },
}


def same_runtime_source(producer: str, candidate: str, kind: str) -> bool:
    # Share the review tool's treatment of test-only and documentation inputs.
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from scripts.select_ci_checks import locked_dependency_closures, read_git_text
    from tools.review_evidence import source_tree

    paths = COORD_INPUT_PATHS if kind in {"coord", "coord-pair"} else ()
    if kind == "coord-pair":
        paths = (*paths, "scripts/build_guest_command.sh")
    # These tools select and test binaries; they are not compiled or embedded.
    # Workflow build setup is compared separately for the recorded producer.
    excluded = (HOST_WORKFLOW, ".github/workflows/ci.yml", ".github/workflows/guest-test-inputs.yml",
                ".github/workflows/pages.yml", ".github/workflows/dispatch-publication.yml",
                "pyproject.toml", "uv.lock", "scripts/select_native_checks.sh",
                "scripts/select_ci_checks.py", "scripts/select_blackbox_artifacts.py",
                "scripts/build_host_packages.sh", "scripts/build_host_packages.py", "tools/review_evidence.py",
                "cli/src/safeyolo/agent_context/skills/safeyolo/references/graph/accept-safeyolo.yaml",
                "cli/src/safeyolo/agent_context/skills/safeyolo/references/graph/accept-safeyolo.mmd",
                "tools/reuse_native_validation.py", "proxy/component-tests")
    # The assurance checker consumes these records; binaries do not embed them.
    excluded += ("docs/assurance-map.toml", "tools/assurance/accepted.json")
    if kind == "policy-proxy":
        # This producer builds only the proxy with its renderer feature disabled.
        # Combined CLI/proxy artifacts retain renderer and command inputs.
        excluded += ("proxy/operator-output", "proxy/src/bin/safeyolo.rs", "proxy/src/bin/safeyolo")
    if kind in {"coord", "coord-pair"}:
        excluded += ("proxy/Cargo.toml", "proxy/Cargo.lock", "proxy/src/operator_cli/Cargo.toml",
                     "proxy/src/operator_cli/src/operator_output.rs", "proxy/src/operator_cli/tests")
        compiler_inputs = []
        for revision in (producer, candidate):
            closures = locked_dependency_closures(read_git_text(ROOT, revision, "proxy/Cargo.lock"))
            workspace = tomllib.loads(read_git_text(ROOT, revision, "proxy/Cargo.toml"))
            workspace = {key: value for key, value in workspace.items()
                         if key in {"workspace", "profile", "patch", "replace"}}
            workspace["workspace"] = {key: value for key, value in workspace.get("workspace", {}).items()
                                      if key not in {"members", "default-members"}}
            renderer = tomllib.loads(read_git_text(ROOT, revision, "proxy/src/operator_cli/Cargo.toml"))
            renderer = {key: value for key, value in renderer.items()
                        if key not in {"test", "bench", "example", "dev-dependencies"}}
            compiler_inputs.append((closures["safeyolo-coord"], workspace, renderer))
        if compiler_inputs[0] != compiler_inputs[1]:
            return False
    options = {"tests": False, "paths": paths, "exclude_paths": excluded}
    return source_tree(ROOT, producer, **options) == source_tree(ROOT, candidate, **options)


def same_producer_recipe(producer: str, candidate: str, producer_record: dict) -> bool:
    """Match the recorded build job and its reusable workflow inputs."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from scripts.select_ci_checks import native_job_recipe, read_native_workflow

    workflow = producer_record["workflow"]
    key = producer_record.get("job_key")
    if not key:
        return False
    recipes = []
    for revision in (producer, candidate):
        definition = read_native_workflow(revision, workflow)
        if key not in definition["jobs"]:
            # Reusable jobs retain GITHUB_JOB from the called workflow.
            if workflow != HOST_WORKFLOW or key not in {"build", "macos-host"}:
                return False
            caller = definition["jobs"].get("guest-inputs")
            if caller is None or caller.get("uses") != "./.github/workflows/guest-test-inputs.yml":
                return False
            caller = native_job_recipe(definition, "guest-inputs", include_tests=True)
            definition = read_native_workflow(revision, ".github/workflows/guest-test-inputs.yml")
            recipes.append((caller, native_job_recipe(definition, key, include_tests=True)))
        else:
            recipes.append(native_job_recipe(definition, key, include_tests=True))
    if recipes[0] == recipes[1]:
        return True
    if workflow == HOST_WORKFLOW and key == "coord-client":
        return same_coord_production(recipes, producer_record)
    if workflow != HOST_WORKFLOW or key != "policy-control":
        return False
    return same_policy_production(recipes, producer_record)


def same_coord_production(recipes: list[dict], producer_record: dict) -> bool:
    """Match the Ubuntu row and retained tests across the Coord lane split."""
    platforms = "${{ fromJSON(needs.native-changes.outputs.shared_linux_coord == 'true' && '[\"macos-latest\"]' || '[\"ubuntu-24.04\",\"macos-latest\"]') }}"
    strategies = ({"fail-fast": False, "matrix": {"os": platforms}},
                  {"fail-fast": False, "matrix": {"os": ["ubuntu-24.04"]}})
    required_tests = {
        "Test Coord implementation without root integration targets",
        "Test native MCP input, output and refusal contracts",
        "Test current native Coord bootstrap and refusal boundaries",
    }
    normalized = []
    for recipe in recipes:
        job = recipe["job"]
        if job.get("runs-on") != "${{ matrix.os }}" or job.get("strategy") not in strategies:
            return False
        steps = []
        for step in job["steps"]:
            if step.get("name") in required_tests:
                if "if" in step and step["if"] != "needs.native-changes.outputs.coord_timeline_only != 'true'":
                    return False
                step = {key: value for key, value in step.items() if key != "if"}
            steps.append(step)
        normalized.append({**recipe, "job": {**job, "strategy": strategies[1], "steps": steps}})
    if normalized[0] != normalized[1]:
        return False
    jobs = pages(f"actions/runs/{producer_record['run_id']}/attempts/{producer_record['run_attempt']}/jobs?per_page=100", "jobs")
    matches = [job for job in jobs if job["name"] == "Coord client contracts (ubuntu-24.04)"
               and job.get("runner_name") == producer_record["runner_name"]
               and job.get("run_attempt") == producer_record["run_attempt"]]
    if len(matches) != 1:
        return False
    job = matches[0]
    if (job.get("status") != "completed" or job.get("conclusion") != "success"
            or "ubuntu-24.04" not in job.get("labels", [])):
        return False
    return all(len(steps := [step for step in job.get("steps", []) if step.get("name") == name]) == 1
               and steps[0].get("conclusion") == "success" for name in required_tests)


def same_policy_production(recipes: list[dict], producer_record: dict) -> bool:
    # A policy job also prepares and tests consumers. Compare its effective
    # production command separately, while retaining every unknown build step.
    jobs = pages(f"actions/runs/{producer_record['run_id']}/attempts/{producer_record['run_attempt']}/jobs?per_page=100", "jobs")
    matches = [job for job in jobs if job["name"] in INPUT_PRODUCER_JOB_NAMES[HOST_WORKFLOW]["policy-control"]
               and job.get("run_attempt") == producer_record["run_attempt"]]
    if len(matches) != 1:
        return False
    logs = job_logs(matches[0]["id"])
    groups = re.findall(r"^[^\n]*##\[group\]Run binaries=\([^\n]*\n(.*?)^[^\n]*##\[endgroup\][ \t]*$", logs, re.M | re.S)
    if len(groups) != 1:
        return False
    flags = {}
    build = next((step for step in recipes[0]["job"]["steps"] if step.get("id") == "policy_build"), None)
    if build is None:
        return False
    for name in ("POLICY_MATCHING", "PROCESS_TESTS", "HOST_TESTS", "HOST_JOURNEY_TESTS"):
        values = re.findall(rf"^.*?\s{name}: ?(true|false)?[ \t]*$", groups[0], re.M)
        if len(values) > 1 or (f"${name}" in build["run"] and not values):
            return False
        flags[name] = values[0] == "true" if values else False
    current_flags = {name: os.environ.get(name) == "true" for name in flags}
    resolved = [policy_production_recipe(recipe, values) for recipe, values in zip(recipes, (flags, current_flags), strict=True)]
    return resolved[0] is not None and resolved[0] == resolved[1]


def policy_production_recipe(recipe: dict, flags: dict[str, bool]) -> dict | None:
    """Resolve the two maintained policy build blocks without running shell code."""
    job = recipe["job"]
    steps = [step for step in job["steps"] if step.get("id") == "policy_build"]
    if len(steps) != 1:
        return None
    build = steps[0]
    start = 'binaries=(--bin safeyolo-proxy)\n'
    old_cli = 'if [ "$POLICY_MATCHING" = true ]; then binaries+=(--bin safeyolo); fi\n'
    new_cli = 'if [ "$POLICY_MATCHING" = true ] || [ "$PROCESS_TESTS" = true ]; then binaries+=(--bin safeyolo); fi\n'
    scoped_cli = new_cli.replace('; fi\n', '; else binaries+=(--no-default-features); fi\n')
    coord = ('if [ "$PROCESS_TESTS" = true ] && { [ "$HOST_TESTS" = true ] || [ "$HOST_JOURNEY_TESTS" = true ]; }; then\n'
             '  binaries+=(-p safeyolo-coord --bin safeyolo-coord -p safeyolo-proxy)\nfi\n')
    command = 'scripts/cargo_with_space.sh build --release --locked --manifest-path proxy/Cargo.toml "${binaries[@]}" --message-format=json > "$RUNNER_TEMP/policy-build.json"\n'
    script = build.get("run", "")
    prefix = next((value for value in (start + old_cli + command, start + new_cli + coord + command,
                                      start + scoped_cli + coord + command)
                   if script.startswith(value)), None)
    if prefix is None:
        return None
    binaries = ["--bin", "safeyolo-proxy"]
    if flags["POLICY_MATCHING"] or ((new_cli in prefix or scoped_cli in prefix) and flags["PROCESS_TESTS"]):
        binaries += ["--bin", "safeyolo"]
    elif scoped_cli in prefix:
        binaries += ["--no-default-features"]
    if coord in prefix and flags["PROCESS_TESTS"] and (flags.get("HOST_TESTS", False) or flags["HOST_JOURNEY_TESTS"]):
        binaries += ["-p", "safeyolo-coord", "--bin", "safeyolo-coord", "-p", "safeyolo-proxy"]
    normalized = {key: value for key, value in job.items() if key not in {"steps", "concurrency", "env"}}
    consumer_environment = {
        **{name: "${{ needs.native-changes.outputs." + output + " }}" for name, output in (
            ("PROCESS_TESTS", "shared_linux_process"), ("CLI_TESTS", "cli_tests"), ("HOST_TESTS", "host_tests"),
            ("HOST_JOURNEY_TESTS", "host_journey_tests"), ("DESKTOP_TESTS", "desktop_tests"),
            ("GATEWAY_REFRESH_TESTS", "gateway_refresh_tests"),
        )},
        "GH_TOKEN": "${{ github.token }}", "DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}",
        "SAFEYOLO_NATIVE_CLI": "${{ github.workspace }}/proxy/target/release/safeyolo",
        "SAFEYOLO_RUST_PROXY": "${{ github.workspace }}/proxy/target/release/safeyolo-proxy",
        "SAFEYOLO_NATIVE_ARTIFACTS": "${{ github.workspace }}/proxy/target/release", "SAFEYOLO_BUILD_PROFILE": "production",
        "PUBLISH_RUNTIME": "${{ github.event_name == 'push' && (needs.native-changes.outputs.policy_tests == 'true' || "
                           "needs.native-changes.outputs.circuit_tests == 'true' || needs.native-changes.outputs.policy_matching_tests == 'true') }}",
    }
    normalized["env"] = {key: value for key, value in job.get("env", {}).items()
                         if not isinstance(value, str) or " ".join(value.split()) != consumer_environment.get(key)}
    normalized["steps"] = []
    build_index = job["steps"].index(build)
    summary_command = ('jq -sc \'[.[] | select(.reason == "compiler-artifact" and (.package_id | startswith("path+"))) | '
                       '{kind: .target.kind, name: .target.name, fresh}] | {total: length, targets: .[:64]}\' "$RUNNER_TEMP/policy-build.json"\n')
    unknown_output_command = script[len(prefix):] != summary_command
    for index, step in enumerate(job["steps"]):
        if known_policy_consumer(step, index=index, job=job, build_index=build_index):
            continue
        selected = dict(step)
        position = index - build_index
        if index == 0 and step.get("uses", "").startswith("actions/checkout@"):
            position = "checkout"
        condition = policy_production_condition(step, flags, before_build=index <= build_index)
        selected.pop("if", None)
        if condition != "":
            selected["if"] = condition
        if step is build:
            # Keep post-build commands and all non-selection settings exact.
            selected = selected | {"run": command.replace('"${binaries[@]}"', " ".join(binaries)) + script[len(prefix):]}
        if step.get("id") == "policy_receipt":
            receipt = step.get("run", "")
            for selection, enabled in ((old_cli, flags["POLICY_MATCHING"]), (new_cli, flags["POLICY_MATCHING"] or flags["PROCESS_TESTS"])):
                receipt_prefix = 'kind=policy-proxy\n' + selection.replace('binaries+=(--bin safeyolo)', 'kind=proxy')
                if receipt.startswith(receipt_prefix):
                    selected["run"] = f"kind={'proxy' if enabled else 'policy-proxy'}\n" + receipt[len(receipt_prefix):]
                    break
            record_command = ('python3 scripts/select_blackbox_artifacts.py --native-input "$kind" --save-native-input \\\n'
                              '  --platform linux-amd64 --profile production --revision "$SAFEYOLO_BUILD_REVISION" \\\n'
                              '  --output proxy/target/release\n')
            if index > build_index and selected.get("run") in (
                'kind=proxy\n' + record_command, 'kind=policy-proxy\n' + record_command,
            ):
                position = "receipt-after-build"
        if (step.get("uses") in {
                "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f",
                "actions/cache/save@caa296126883cff596d87d8935842f9db880ef25",
            }
                and index > next((position for position, item in enumerate(job["steps"]) if item.get("id") == "policy_receipt"), len(job["steps"]))):
            position = step["uses"] + "-after-receipt"
        if (index > build_index and step.get("name") == "Prune superseded focused incremental sessions"
                and step.get("run") == "python3 scripts/prune_ci_cargo_cache.py proxy/target\n"
                "python3 scripts/cargo_cache_source_times.py save proxy/target\n"):
            position = "cache-prune-after-build"
        if step is build or step.get("id") == "policy_receipt":
            selected["env"] = {key: value for key, value in selected.get("env", {}).items()
                               if key != "POLICY_MATCHING" or value != "${{ needs.native-changes.outputs.policy_matching_tests }}"}
        if isinstance(position, int) and position > 0:
            unknown_output_command = True
        normalized["steps"].append((position, selected))
    if unknown_output_command:
        # Unknown processing can read settings beyond the resolved Cargo arguments.
        return None
    return {"workflow": recipe["workflow"], "job": normalized}


def policy_production_condition(step: dict, flags: dict[str, bool], *, before_build: bool) -> str | bool | None:
    """Normalize maintained proof and artifact guards; retain unknown conditions."""
    condition = policy_proof_condition(step.get("if", "")) if before_build else step.get("if", "")
    if not isinstance(condition, str):
        return condition
    # Only the maintained artifact selection guards depend on resolved flags.
    receipt_ok = "steps.policy_receipt.outcome == 'success' && "
    matching = "needs.native-changes.outputs.policy_matching_tests"
    for selection, enabled in ((matching + " == 'true'", flags["POLICY_MATCHING"]),
                               (f"({matching} == 'true' || env.PROCESS_TESTS == 'true')", flags["POLICY_MATCHING"] or flags["PROCESS_TESTS"]),
                               (matching + " != 'true'", not flags["POLICY_MATCHING"]),
                               (matching + " != 'true' && env.PROCESS_TESTS != 'true'", not flags["POLICY_MATCHING"] and not flags["PROCESS_TESTS"])):
        if step.get("uses", "").startswith("actions/upload-artifact@") and condition == receipt_ok + selection:
            condition = receipt_ok + str(enabled).lower()
            break
    return condition


def policy_proof_condition(condition: str | bool | None) -> str | bool | None:
    """Remove only maintained proof guards at a verified execution boundary."""
    if not isinstance(condition, str):
        return condition
    guards = ("(steps.proof.outputs.reused != 'true' || env.PUBLISH_RUNTIME == 'true')", "steps.proof.outputs.reused != 'true'")
    for guard in guards:
        if condition == guard:
            return ""
        if condition.startswith(guard + " && (") and condition.endswith(")"):
            return condition[len(guard + " && ("):-1]
    return condition


def known_policy_consumer(step: dict, *, index: int, job: dict, build_index: int) -> bool:
    """Verify consumer commands, settings, guards and their production boundary."""
    from scripts.select_ci_checks import PROOF_LOOKUP_COMMAND

    name, script = step.get("name"), step.get("run")
    settings = {key: value for key, value in step.items() if key not in {"name", "if", "run"}}
    positions = {item.get("id"): position for position, item in enumerate(job["steps"]) if item.get("id")}
    condition = policy_proof_condition(step.get("if", ""))
    checks = " || ".join(f"needs.native-changes.outputs.{key} == 'true'"
                         for key in ("policy_tests", "circuit_tests", "policy_matching_tests"))
    policy_matching = {"POLICY_MATCHING": "${{ needs.native-changes.outputs.policy_matching_tests }}"}
    if name == "Check equivalent successful proof":
        base = settings.get("env", {}).get("BASE")
        return index < positions.get("policy_runtime", -1) < build_index and condition in {
            "", "github.event_name != 'workflow_dispatch'",
            "github.event_name != 'workflow_dispatch' || inputs.pull_request != ''",
        } and base in (
            "${{ github.event.pull_request.base.sha || github.event.before }}",
            "${{ needs.native-changes.outputs.comparison_base }}",
        ) and script == PROOF_LOOKUP_COMMAND and settings == {"id": "proof", "env": {
            "REUSE": "${{ needs.native-changes.outputs.reuse_policy }}",
            "DEFERRED_VALIDATION": "${{ needs.native-changes.outputs.pending_policy }}", "VALIDATION_JOB": "policy",
            "BASE": base,
            "EXPECTED_HEAD": "${{ github.event.pull_request.head.sha || github.sha }}",
            "EVENT": "${{ github.event_name }}", "NATIVE_SELECTION": "${{ toJSON(needs.native-changes.outputs) }}",
        }}
    if name == "Stage the verified host executables":
        build_condition = policy_proof_condition(job["steps"][build_index].get("if", ""))
        if not (positions.get("policy_runtime", -1) < index < build_index
                and condition == "steps.policy_runtime.outputs.reused == 'true'"
                and build_condition == f"steps.policy_runtime.outputs.reused != 'true' && ({checks})"):
            return False
        proxy = 'install -D -m 0755 "$RUNNER_TEMP/policy-input/safeyolo-proxy" proxy/target/release/safeyolo-proxy\n'
        cli = ('; then\n  install -D -m 0755 "$RUNNER_TEMP/policy-input/safeyolo" proxy/target/release/safeyolo\nfi\n')
        coord = ('if [ "$PROCESS_TESTS" = true ] && { [ "$HOST_TESTS" = true ] || [ "$HOST_JOURNEY_TESTS" = true ]; }; then\n'
                 '  install -D -m 0755 "$RUNNER_TEMP/policy-input/safeyolo-coord" proxy/target/release/safeyolo-coord\nfi\n')
        return settings == {"env": policy_matching} and script in (
            proxy + 'if [ "$POLICY_MATCHING" = true ]' + cli,
            proxy + 'if [ "$POLICY_MATCHING" = true ] || [ "$PROCESS_TESTS" = true ]' + cli + coord)
    if name in POLICY_TEST_CONSUMERS:
        expected = POLICY_TEST_CONSUMERS[name]
        before_build = name in {"Test the affected policy implementation", "Test the affected circuit implementation"}
        expected_position = index < build_index if before_build else build_index < index < positions.get("policy_receipt", -1)
        return (expected_position and condition == policy_proof_condition(expected["if"])
                and {key: value for key, value in step.items() if key not in {"name", "if"}} ==
                {key: value for key, value in expected.items() if key != "if"})
    if name != "Locate verified host executables for policy test-only changes":
        return False
    # Explicit production requests skip this lookup and use the same build.
    if isinstance(condition, str) and condition.startswith("!inputs.policy_proxy_only && "):
        condition = policy_proof_condition(condition.removeprefix("!inputs.policy_proxy_only && "))
    if index >= build_index or condition not in {
        f"needs.native-changes.outputs.policy_source != 'true' && ({checks})", f"({checks})",
    }:
        return False
    choose = 'kind=policy-proxy\nif [ "$POLICY_MATCHING" = true ]; then kind=proxy; fi\n'
    command = 'python3 scripts/select_blackbox_artifacts.py --native-input "$kind" --matching-runtime \\\n'
    arguments = ('  --platform linux-amd64 --profile production --revision "$SAFEYOLO_BUILD_REVISION" \\\n'
                 '  --branch "$DEFAULT_BRANCH" --output "$RUNNER_TEMP/policy-input"\n')
    qualification = ('qualification=()\nif [ "$PROCESS_TESTS" = true ]; then\n  kind=proxy\n'
                     '  if [ "$HOST_TESTS" = true ] || [ "$HOST_JOURNEY_TESTS" = true ]; then kind=host; fi\n'
                     '  qualification+=(--require-successful-run)\nfi\n')
    return settings == {"id": "policy_runtime", "env": {
        "GH_TOKEN": "${{ github.token }}", "DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}", **policy_matching,
    }} and script in (choose + command + arguments,
                       choose + qualification + command + '  "${qualification[@]}" \\\n' + arguments)



def capture(*arguments: str) -> bytes:
    # Tool diagnostics stay on the private console, never in the selection report.
    return subprocess.check_output(arguments, timeout=180)


def gh(endpoint: str) -> dict:
    path = f"repos/{REPOSITORY}" + (f"/{endpoint}" if endpoint else "")
    return json.loads(capture("gh", "api", path))


def job_logs(job_id: int) -> str:
    """Keep Actions log bytes private, including on gh versions that escape ANSI."""
    options = ("--allow-escape-sequences",) if b"--allow-escape-sequences" in capture("gh", "api", "--help") else ()
    logs = capture("gh", "api", *options, f"repos/{REPOSITORY}/actions/jobs/{job_id}/logs").decode("utf-8")
    return re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", logs).replace("\r\n", "\n")


def pages(endpoint: str, field: str) -> list[dict]:
    path = f"repos/{REPOSITORY}" + (f"/{endpoint}" if endpoint else "")
    result = json.loads(capture("gh", "api", "--paginate", "--slurp", path))
    return [row for page in result for row in page[field]]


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
    jobs = pages(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100", "jobs")
    if "job_id" in producer:
        selected = [job for job in jobs if job["id"] == producer["job_id"]]
    elif "job_name" in producer:
        names = (producer["job_name"],) if isinstance(producer["job_name"], str) else tuple(producer["job_name"])
        selected = []
        for candidate in names:
            selected = [job for job in jobs if job["name"] == candidate]
            if selected:
                break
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
    if job["status"] != "completed" or job["conclusion"] != "success":
        if not require_success:
            return None
        raise ValueError("the selected producer job did not complete successfully")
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
        if (run["path"] != HOST_WORKFLOW or run["event"] not in {"schedule", "workflow_dispatch"}
                or run["head_branch"] != branch):
            continue
        producer = {"repository": REPOSITORY, "workflow": HOST_WORKFLOW,
                    "run_id": artifact["workflow_run"]["id"], "run_attempt": run["run_attempt"]}
        job = verify_producer({**producer, "job_name": job_name}, artifact["workflow_run"]["head_sha"], HOST_WORKFLOW, branch,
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
            (directory / name).parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(name) as source, (directory / name).open("xb") as output:
                shutil.copyfileobj(source, output)
    return True


RUNSC_BUILD_INPUTS = (
    "scripts/acquire_runsc.sh", "scripts/build_runsc.sh", "scripts/native_package.sh",
    "scripts/gvisor/portforward.patch", "scripts/gvisor/host-uds-paths.patch",
)


def reuse_runsc(directory: Path, branch: str) -> bool:
    """Supply matching gVisor build inputs from a trusted default-branch producer.

    The consumer still qualifies the runtime after assembling its own package.
    """
    name = "runsc-linux-amd64"
    artifacts = gh(f"actions/artifacts?name={name}&per_page=30")["artifacts"]
    for artifact in artifacts:
        recorded = artifact["workflow_run"]
        if artifact["name"] != name or artifact["expired"] or recorded["head_branch"] != branch:
            continue
        source = recorded["head_sha"]
        if re.fullmatch(r"[a-f0-9]{40}", source) is None:
            continue
        run = gh(f"actions/runs/{recorded['id']}")
        if (run["head_repository"]["full_name"] != REPOSITORY or run["head_sha"] != source
                or run["head_branch"] != branch or run["path"] != HOST_WORKFLOW
                or run["status"] != "completed"):
            continue
        expected = {"Retain the complete patched gVisor runtime"}
        inputs = RUNSC_BUILD_INPUTS
        if run["event"] == "schedule" and run["conclusion"] in {"success", "failure"}:
            workflow = ".github/workflows/guest-test-inputs.yml"
            expected_reference = {
                "path": f"{REPOSITORY}/{workflow}@{source}", "ref": f"refs/heads/{branch}", "sha": source,
            }
            if run.get("referenced_workflows", []).count(expected_reference) != 1:
                continue
            inputs += (workflow,)
            job_name = "guest-inputs (amd64) / build"
            expected.add("Prepare the complete patched gVisor runtime")
        elif run["event"] == "push" and run["conclusion"] == "success":
            job_name = ("Build native Linux inputs (Ubuntu)", "Native platform validation (Ubuntu)")
            expected.add("Qualify the packaged patched gVisor runtime")
        else:
            continue
        comparison = subprocess.run(
            ["git", "-C", str(ROOT), "diff", "--quiet", source, "HEAD", "--", *inputs],
            capture_output=True, check=False,
        )
        if comparison.returncode != 0:
            continue
        producer = {"repository": REPOSITORY, "workflow": HOST_WORKFLOW, "run_id": run["id"],
                    "run_attempt": run["run_attempt"], "job_name": job_name}
        job = verify_producer(producer, source, HOST_WORKFLOW, branch, require_success=False, runtime_only=True)
        if job is None:
            continue
        witnesses = [step for step in job["steps"] if step["name"] in expected]
        if (len(witnesses) != len(expected) or {step["name"] for step in witnesses} != expected
                or any(step["conclusion"] != "success" for step in witnesses)
                or not utc(job["started_at"]) <= utc(artifact["created_at"]) <= utc(job["completed_at"])):
            continue
        files = capture("bash", "-c", 'source "$1"; runsc_files', "--", str(ROOT / "scripts/native_package.sh"))
        names = files.decode().splitlines()
        with tempfile.TemporaryDirectory(prefix="runsc-input-", dir=directory.parent) as tmp:
            staging = Path(tmp) / "runtime"
            (staging / "gvisor-bin").mkdir(parents=True)
            download_artifact(artifact, staging, [*names, "SHA256SUMS"])
            (staging / "host.zip").unlink()
            checksums = []
            for name in names:
                executable = staging / name
                with executable.open("rb") as stream:
                    checksum = hashlib.file_digest(stream, "sha256").hexdigest()
                checksums.append(f"{checksum}  {name}")
                executable.chmod(0o755)
            if sorted((staging / "SHA256SUMS").read_text().splitlines()) != sorted(checksums):
                raise ValueError("gVisor runtime member checksums differ")
            if directory.exists() or directory.is_symlink():
                raise ValueError("gVisor reuse destination already exists")
            staging.rename(directory)
        print(f"Reused pinned gVisor artifact {artifact['id']} from run {run['id']} at {source}")
        return True
    return False


def native_input_files(kind: str) -> list[str]:
    if kind == "coord-pair":
        return ["safeyolo-coord", *("guest/safeyolo-coord" + suffix for suffix in ("", ".version", ".sha256"))]
    if kind == "coord":
        return ["safeyolo-coord"]
    if kind == "policy-proxy":
        return ["safeyolo-proxy"]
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


def native_input_identity(kind: str, platform: str, profile: str, revision: str) -> dict:
    packages = input_package_tools()
    if packages.commit() != revision:
        raise ValueError("native input source differs from the checked out revision")
    settings = packages.proxy_settings(profile)
    if kind in {"coord", "coord-pair"}:
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        from scripts.select_ci_checks import locked_dependency_closures

        closure = locked_dependency_closures((ROOT / "proxy/Cargo.lock").read_text())["safeyolo-coord"]
        settings.pop("cargo_lock_sha256")
        settings["dependency_closure_sha256"] = hashlib.sha256(json.dumps(closure, sort_keys=True).encode()).hexdigest()
    # Source identity binds manifests, Cargo configuration and build scripts.
    settings["features"] = "no-default-features" if kind == "policy-proxy" else "default"
    settings["guest_target"] = os.environ.get("SAFEYOLO_GUEST_TARGET", "")
    if kind in {"guest", "coord-pair"}:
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
        if kind == "guest":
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
                        runtime_only: bool = False) -> bool:
    packages = input_package_tools()
    receipt = json.loads((directory / INPUT_RECEIPT).read_bytes())
    if receipt["schema"] != "safeyolo.native-input/v1":
        raise ValueError("native input receipt schema differs")
    if any(receipt[key] != value for key, value in identity.items() if key != "settings"):
        raise ValueError("native input receipt source/profile/platform/kind differs")
    if receipt["settings"] != identity["settings"]:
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


def is_raw_native_push_archive(run: dict, kind: str) -> bool:
    # The broad Linux push job uploads raw host/guest files without receipts.
    # Scoped runtime producers publish their qualified artifacts under their own names.
    return run["path"] == HOST_WORKFLOW and run["event"] == "push" and kind in {"host", "guest"}


def reuse_native_input(directory: Path, identity: dict, branch: str, *, require_successful_run: bool = False,
                       runtime_only: bool = False) -> bool:
    """Reuse a qualified native input, or leave compilation necessary."""
    if runtime_only:
        require_successful_run = True
    platform, kind = identity["platform"], identity["kind"]
    kinds = (
        {
            "coord": ("coord-pair", "host"),
            "policy-proxy": ("policy-proxy", "proxy", "host"),
            "proxy": ("proxy", "host"),
        }.get(kind, (kind,)) if runtime_only else (kind,)
    )
    artifact_names = {f"{platform.split('-')[0]}-{'coord' if item == 'coord-pair' else item}-{platform.rsplit('-', 1)[1]}-{identity['profile']}": item for item in kinds}
    artifacts = [artifact for name in artifact_names
                 for artifact in pages(f"actions/artifacts?name={name}&per_page=100", "artifacts")
                 if artifact["name"] == name and artifact["workflow_run"]["head_branch"] == branch
                 and (runtime_only or artifact["workflow_run"]["head_sha"] == identity["source_revision"])]
    for artifact in sorted(artifacts, key=lambda item: (-kinds.index(artifact_names[item["name"]]),
                                                       utc(item["created_at"]), item["id"]), reverse=True):
        run = gh(f"actions/runs/{artifact['workflow_run']['id']}")
        allowed_events = {"schedule", "workflow_dispatch", "push"} if runtime_only else {"schedule", "workflow_dispatch"}
        if run["path"] not in INPUT_WORKFLOWS or run["event"] not in allowed_events:
            continue
        source = artifact["workflow_run"]["head_sha"]
        if runtime_only and run["head_repository"]["full_name"] != REPOSITORY:
            continue
        artifact_name = artifact["name"]
        artifact_kind = artifact_names[artifact_name]
        source_kind = artifact_kind if kind == "policy-proxy" else kind
        if runtime_only and not same_runtime_source(source, identity["source_revision"], source_kind):
            continue
        if runtime_only and is_raw_native_push_archive(run, artifact_kind):
            continue
        expected = (native_input_identity(artifact_kind, platform, identity["profile"], identity["source_revision"])
                    if kind in {"coord", "policy-proxy"} else identity)
        selected_identity = {**expected, "source_revision": source, "kind": artifact_kind}
        if artifact["expired"] or (require_successful_run and (run["status"] != "completed" or run["conclusion"] != "success")):
            if runtime_only:
                continue
            return False
        if not runtime_only:
            producer = {"repository": REPOSITORY, "workflow": run["path"], "run_id": run["id"],
                        "run_attempt": run["run_attempt"],
                        "job_name": (("Build native Linux inputs (Ubuntu)", "Native platform validation (Ubuntu)") if run["event"] == "push" else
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
            if runtime_only and not same_producer_recipe(
                source, identity["source_revision"], json.loads((staging / INPUT_RECEIPT).read_bytes())["producer"],
            ):
                continue
            directory.mkdir(parents=True, exist_ok=True)
            for name in [*native_input_files(kind), INPUT_RECEIPT]:
                destination = directory / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(staging / name, destination)
                if "." not in destination.name:
                    destination.chmod(0o755)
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
            or build["producer"]["run_id"] != artifact["workflow_run"]["id"]):
        raise ValueError("host artifact source/profile/platform/producer differs")
    job = verify_producer(build["producer"], build["source_revision"], HOST_WORKFLOW, branch)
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


def document(index: dict, kind: str, attachment: dict, *, include_attachment: bool = False) -> dict:
    descriptor, value = manifest(f"{GUEST_REPOSITORY}@{digest(attachment['digest'])}")
    if value["artifactType"] != kind or any(value["subject"].get(key) != index[key] for key in ("digest", "size", "mediaType")):
        raise ValueError("receipt is not bound to the selected index")
    layers = [row for row in value["layers"] if row["mediaType"] == kind]
    if len(layers) != 1:
        raise ValueError("attachment must contain one receipt")
    raw = capture("oras", "blob", "fetch", "--output", "-",
                            f"{GUEST_REPOSITORY}@{digest(layers[0]['digest'])}")
    verify_bytes(raw, layers[0])
    if include_attachment:
        return {"attachment": descriptor, "manifest": value, "receipt": json.loads(raw), "receipt_text": raw.decode("utf-8")}
    return json.loads(raw)


def referrers(index: dict, kind: str) -> list[dict]:
    result = json.loads(capture("oras", "discover", "--format", "json", "--depth", "1", "--artifact-type", kind,
                                f"{GUEST_REPOSITORY}@{index['digest']}"))
    return result["referrers"]


def records(index: dict, kind: str, *, include_attachment: bool = False) -> list[dict]:
    return [document(index, kind, row, include_attachment=include_attachment) for row in referrers(index, kind)]


def validate_stage(candidate: dict, default_branch: str, now: datetime) -> datetime:
    staged = utc(candidate["staged_at"])
    if staged > now:
        raise ValueError("verified staging time is in the future")
    job = verify_producer(candidate["producer"], candidate["source_revision"], GUEST_WORKFLOW, default_branch)
    if not utc(job["started_at"]) <= staged <= utc(job["completed_at"]):
        raise ValueError("staging time is outside its successful producer job")
    return staged


def newest_eligible(candidates: list[tuple[dict, dict]], default_branch: str, now: datetime) -> dict | None:
    # Newer quarantined candidates never reset an earlier candidate's clock.
    for candidate, _ in sorted(candidates, key=lambda row: (utc(row[0]["staged_at"]), row[0]["index"]["digest"]), reverse=True):
        staged = utc(candidate["staged_at"])
        if staged > now:
            raise ValueError("verified staging time is in the future")
        if (now - staged).total_seconds() < QUARANTINE_SECONDS:
            continue
        validate_stage(candidate, default_branch, now)
        return candidate
    return None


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


def smoke_retry(candidates: list[tuple[dict, dict]], platform: str, branch: str,
                controller: str, host_revision: str) -> dict | None:
    """Bound eligible retries by controller and host source revisions on this platform."""
    candidate = newest_eligible(candidates, branch, datetime.now(UTC))
    if candidate is None:
        return None
    evidence = records(candidate["index"], SMOKE_TYPE)
    if any(row["schema"] != "safeyolo.guest-smoke/v1"
           or row["index_digest"] != candidate["index"]["digest"] for row in evidence):
        raise ValueError("smoke receipt identity differs")
    evidence = [row for row in evidence if row["platform"] == platform]
    if not evidence:
        return candidate
    latest = max(evidence, key=lambda row: utc(row["finished_at"]))
    if latest["result"] == "passed":
        return None
    if latest["result"] != "failed":
        raise ValueError("smoke receipt result is invalid")
    if any(row.get("controller_revision") == controller
           and row.get("host", {}).get("source_revision") == host_revision
           and row.get("host", {}).get("platform") == platform for row in evidence):
        return None
    return candidate


def select_guest(compatibility: str, platform: str, branch: str, explicit: str | None,
                 *, retry_inputs: tuple[str, str] | None = None) -> dict:
    candidates, unstaged = staged_guest_candidates(compatibility, explicit)
    retry = smoke_retry(candidates, platform, branch, *retry_inputs) if retry_inputs and not explicit else None
    if retry:
        candidates = [row for row in candidates if row[0]["index"] == retry["index"]]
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
        return {**selected, **child, "uncompleted_indexes": unstaged,
                "selection_reason": "eligible-retry" if retry else "explicit" if explicit else "newest-staged"}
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
           *, download_guest: bool = False, retry_eligible: bool = False) -> dict:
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
        retry = {}
        if retry_eligible and not guest_index:
            if not report["controller_revision"]:
                raise ValueError("eligible smoke retry requires a clean controller revision")
            retry["retry_inputs"] = (report["controller_revision"], host["source_revision"])
        report["guest"] = select_guest(host["compatibility"], platform, branch, guest_index, **retry)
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
    parser.add_argument("--retry-eligible", action="store_true", help="Use the daily slot once per controller and host source revision on this platform for missing or failed eligible smoke")
    parser.add_argument("--download-guest-archive", action="store_true", help="Also retain the exact platform archive for offline hardware execution")
    parser.add_argument("--native-input", choices=("host", "guest", "guest-oci-verifier", "coord", "coord-pair", "proxy", "policy-proxy"), help="Reuse exact-source CI executables instead of selecting installed blackbox inputs")
    parser.add_argument("--reuse-runsc", action="store_true", help="Reuse a matching Linux AMD64 test runtime")
    parser.add_argument("--save-native-input", action="store_true", help="Record freshly built CI input bytes")
    parser.add_argument("--revision", help="Exact source required for CI input reuse")
    parser.add_argument("--profile", choices=("production", "debug"), default="production")
    parser.add_argument("--branch", help="Repository default branch for CI input reuse")
    parser.add_argument("--require-successful-run", action="store_true", help="Require whole-run success for inputs used in retained production packages")
    parser.add_argument("--matching-runtime", action="store_true", help="Reuse source-equivalent executables for tests; never for packages")
    args = parser.parse_args()
    if args.matching_runtime and (args.native_input not in {"host", "coord", "coord-pair", "proxy", "policy-proxy"} or args.save_native_input):
        parser.error("--matching-runtime requires a host, proxy or Coord test input")
    if args.native_input == "policy-proxy" and not (args.matching_runtime or args.save_native_input):
        parser.error("policy-proxy is a source-equivalent test input")
    if args.reuse_runsc and (args.platform != "linux-amd64" or not args.branch or args.native_input):
        parser.error("--reuse-runsc requires the Linux AMD64 platform and a default branch")
    try:
        if args.reuse_runsc:
            reused = reuse_runsc(args.output, args.branch)
            with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
                output.write(f"reused={str(reused).lower()}\n")
            return 0
        if args.native_input:
            identity = native_input_identity(args.native_input, args.platform, args.profile, args.revision)
            if args.save_native_input:
                save_native_input(args.output, identity)
            else:
                reused = reuse_native_input(args.output, identity, args.branch,
                                             require_successful_run=args.require_successful_run, runtime_only=args.matching_runtime)
                with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
                    output.write(f"reused={str(reused).lower()}\n")
            return 0
        report = select(args.output.resolve(), args.platform, args.host_run, args.guest_index,
                        download_guest=args.download_guest_archive, retry_eligible=args.retry_eligible)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile, tarfile.TarError) as exc:
        parser.exit(2, f"Artifact selection failed: {exc if isinstance(exc, ValueError) else type(exc).__name__}\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
