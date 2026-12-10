#!/usr/bin/env python3
"""Select the existing general CI checks from the complete candidate diff."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

NATIVE_BUDGET_TESTS = (
    "tests/proxy_contracts/test_agent_api_budgets.py",
    "tests/proxy_contracts/test_connect_budgets.py",
    "tests/proxy_contracts/test_operator_budgets.py",
)

CHECKS = ("cli", "addons", "lint", "site")


def select(paths: list[str]) -> dict[str, bool]:
    """Unknown and shared inputs keep all checks; site publication owns site proof."""
    if not paths:
        return dict.fromkeys(CHECKS, True)
    selected = dict.fromkeys(CHECKS, False)
    for path in paths:
        if path.startswith("website/"):
            selected["site"] = True
            continue
        if path.startswith("site/"):
            continue
        if path.startswith("docs/") or path in ("README.md", "SECURITY.md", "AGENTS.md"):
            selected["lint"] = True
        elif (path.startswith("proxy/") and path.endswith(".rs")) or path in NATIVE_BUDGET_TESTS:
            # Native jobs own compiled contracts and core-control proof. The
            # retained general Python suites still run on schedule and dispatch.
            selected["lint"] = True
        else:
            return dict.fromkeys(CHECKS, True)
    return selected


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", required=True)
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    paths: list[str] = []
    reason = "full integration trigger or incomplete change data"
    if args.event in ("push", "pull_request") and args.base and set(args.base) != {"0"}:
        revisions = [f"{args.base}...{args.head}"] if args.event == "pull_request" else [args.base, args.head]
        result = subprocess.run(
            ["git", "diff", "--no-renames", "--name-only", "-z", *revisions],
            capture_output=True, check=False,
        )
        if result.returncode == 0:
            paths = result.stdout.decode("utf-8", errors="surrogateescape").split("\0")[:-1]
            reason = "complete candidate diff" if paths else reason
        else:
            print("Cannot read the complete diff; retain all general CI checks.")
    result = select(paths)
    with args.output.open("a", encoding="utf-8") as output:
        for name, enabled in result.items():
            output.write(f"{name}={str(enabled).lower()}\n")
    print(json.dumps({"reason": reason, "changed_paths": len(paths), "checks": result}, sort_keys=True))


if __name__ == "__main__":
    main()
