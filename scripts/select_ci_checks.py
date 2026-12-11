#!/usr/bin/env python3
"""Select general CI checks from the complete diff."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

CHECKS = ("cli", "addons", "lint", "site", "codeql_tests")
CODEQL_INPUTS = {
    ".github/workflows/codeql.yml",
    ".github/codeql/codeql-config.yml",
    ".github/codeql/local-bundle.json",
    "scripts/select_codeql_checks.py",
    "scripts/check_codeql.py",
    "tests/test_codeql_selection.py",
    "tests/test_check_codeql.py",
}
PROJECT_CONTRACTS = {
    "tests/proxy_contracts/test_native_project_cli.py",
    "tests/proxy_contracts/test_project_reconciliation.py",
    "tests/proxy_contracts/test_project_launch.py",
}
# The general workflow tests the Python CLI, packaging, addons and workflow
# callers under these components. Native jobs retain their own build selection.
GENERAL_TEST_PREFIXES = (
    ".github/", ".cargo/", "cli/", "config/", "contrib/", "examples/", "guest/",
    "host-executor/", "jobs/", "proxy/", "scripts/", "tests/", "tools/", "vm/",
)
GENERAL_TEST_FILES = {
    ".gitignore", ".pre-commit-config.yaml", "LICENSE", "install.sh",
    "pyproject.toml", "uv.lock", "ruff.toml", "repo-map.toml", "renovate.json",
    "rust-toolchain", "rust-toolchain.toml",
}


def select(paths: list[str]) -> dict[str, bool]:
    """Select known consumers and reject a path whose impact is unclassified."""
    selected = dict.fromkeys(CHECKS, False)
    for path in paths:
        if path in PROJECT_CONTRACTS:
            # The native workflow executes these journeys with matching inputs.
            selected["lint"] = True
            continue
        if path in CODEQL_INPUTS:
            selected["codeql_tests"] = True
            selected["lint"] = True
            continue
        if path.startswith("website/"):
            selected["site"] = True
            continue
        if path.startswith("site/"):
            continue
        if path.startswith("docs/") or path in ("README.md", "SECURITY.md", "AGENTS.md"):
            selected["lint"] = True
        elif path.startswith("proxy/") and path.endswith(".rs"):
            # Native jobs own compiled contracts and core-control proof. The
            # retained general Python suites still run on schedule and dispatch.
            selected["lint"] = True
        elif path.startswith(GENERAL_TEST_PREFIXES) or path in GENERAL_TEST_FILES:
            # Keep checking later paths: known shared coverage cannot clear an
            # unclassified path in the same complete diff.
            selected.update(dict.fromkeys(CHECKS, True))
        else:
            raise ValueError(f"unclassified CI input {path!r}; identify its consumers before retrying")
    return selected


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", required=True)
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    paths: list[str] = []
    if args.event in ("schedule", "workflow_dispatch"):
        result = dict.fromkeys(CHECKS, True)
        reason = "explicit full integration trigger"
    elif args.event in ("push", "pull_request"):
        if not args.base or set(args.base) == {"0"}:
            parser.exit(1, "Cannot select CI checks: missing comparison base for a change-triggered run.\n")
        revisions = [f"{args.base}...{args.head}"] if args.event == "pull_request" else [args.base, args.head]
        comparison = subprocess.run(
            ["git", "diff", "--no-renames", "--name-only", "-z", *revisions],
            capture_output=True, check=False,
        )
        if comparison.returncode != 0:
            detail = comparison.stderr.decode("utf-8", errors="replace").strip()[:1000]
            parser.exit(1, f"Cannot select CI checks: cannot read the complete candidate diff "
                          f"from {args.base!r} to {args.head!r}: {detail}\n")
        if comparison.stdout and not comparison.stdout.endswith(b"\0"):
            parser.exit(1, "Cannot select CI checks: incomplete changed-path records.\n")
        paths = comparison.stdout.decode("utf-8", errors="surrogateescape").split("\0")[:-1]
        try:
            result = select(paths)
        except ValueError as error:
            parser.exit(1, f"Cannot select CI checks: {error}.\n")
        reason = "complete candidate diff"
    else:
        parser.exit(1, f"Cannot select CI checks: unsupported event {args.event!r}.\n")
    with args.output.open("a", encoding="utf-8") as output:
        for name, enabled in result.items():
            output.write(f"{name}={str(enabled).lower()}\n")
    print(json.dumps({"reason": reason, "changed_paths": len(paths), "checks": result}, sort_keys=True))


if __name__ == "__main__":
    main()
