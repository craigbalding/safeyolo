"""Count policy activity inside the existing scheduler runtime witnesses."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from collections import Counter, defaultdict
from pathlib import Path

import pytest


def _load_binary(env_var: str) -> tuple[Path, str]:
    selected = os.environ.get(env_var)
    if not selected:
        pytest.skip(f"select {env_var}")
    binary = Path(selected).resolve(strict=True)
    with binary.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    return binary, digest


@pytest.fixture(scope="session")
def scheduler_binary():
    runtime = _load_binary("SAFEYOLO_SCHEDULER_TEST_BINARY")
    coord = _load_binary("SAFEYOLO_COORD_SCHEDULER_TEST_BINARY")
    return {"runtime": runtime, "coord": coord}


@pytest.mark.parametrize("case,scopes,guards", [
    ("jobs::scheduled::tests::idle_polls_ignore_saved_jobs_and_lifecycle_until_activation",
     {"jobs_poll", "lifecycle_poll"}, set()),
    ("jobs::scheduled::tests::execution_uses_active_schedule_and_still_validates_the_adopted_spec",
     {"job_execution"}, {"job_admitted"}),
    ("host_lifecycle::scheduled::tests::active_and_offline_configuration_stay_distinct_and_waits_recheck_identity",
     {"lifecycle_activation"}, {"activation_after_wait"}),
    ("host_lifecycle::scheduled::tests::admitted_cutoff_survives_policy_removal_but_cannot_stop_a_replacement_run",
     {"lifecycle_cutoff"}, {"cutoff_current_run"}),
])
def test_scheduler_runtime_policy_accounting(tmp_path, scheduler_binary, case, scopes, guards):
    if isinstance(scheduler_binary, dict):
        binary, digest = scheduler_binary["coord" if case.startswith("jobs::scheduled::") else "runtime"]
    else:
        binary, digest = scheduler_binary
    events = tmp_path / "policy-events.tsv"
    report = {"case": case, "executable": str(binary), "sha256": digest,
              "revision": os.environ["SAFEYOLO_BUILD_REVISION"]}
    command = [str(binary), "--exact", case, "--nocapture"]
    report["command"] = command
    started = time.monotonic()
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=90,
            env=dict(os.environ, SAFEYOLO_POLICY_ACCOUNTING_LOG=str(events),
                     SAFEYOLO_POLICY_ACCOUNTING_SCHEDULER="1"),
        )
        report["seconds"] = time.monotonic() - started
        report["exit_code"] = result.returncode
        (tmp_path / "test-output.txt").write_text(result.stdout + result.stderr)
        assert result.returncode == 0, result.stdout + result.stderr
        assert re.search(r"test result: ok\. 1 passed; 0 failed;", result.stdout), result.stdout
        counts = defaultdict(Counter)
        reached_guards = Counter()
        for line in events.read_text().splitlines():
            _, _, kind, site = line.split("\t")
            scope, boundary = site.split(":", 1)
            counts[scope][kind] += 1
            if kind == "scheduler_guard":
                reached_guards[boundary] += 1
        report.update(counts=counts, reached_guards=reached_guards)
        assert scopes <= counts.keys(), dict(counts)
        assert guards <= reached_guards.keys(), reached_guards
        if "cutoff_current_run" in guards:
            assert reached_guards["cutoff_current_run"] >= 4, reached_guards
        for scope in scopes:
            assert counts[scope]["scheduler_check"] > 0, scope
            for operation in ("read", "parse", "compile"):
                assert counts[scope][operation] == 0, (scope, operation, counts[scope])
        # Runtime construction and deliberate saved/active operations must
        # demonstrate that all three hooks detect real work outside the scopes.
        for operation in ("read", "parse", "compile"):
            assert sum(values[operation] for scope, values in counts.items()
                       if scope not in scopes) > 0, ("positive control", operation)
    finally:
        output = tmp_path / "scheduler-policy-accounting.json"
        output.write_text(json.dumps(report, indent=2) + "\n")
        print(f"Scheduler policy accounting: {output}")
