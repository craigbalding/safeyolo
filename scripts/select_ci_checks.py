#!/usr/bin/env python3
"""Select general CI checks or Python CodeQL analysis from the complete diff."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

CHECKS = ("cli", "addons", "lint", "site")
STATIC_SITE_SUFFIXES = {".md", ".html", ".css", ".js", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".woff", ".woff2"}


def select_codeql(diff: bytes, event: str) -> bool:
    """Only a complete push of regular static-site files can omit Python analysis."""
    changes = diff.split(b"\0")
    if event != "push" or not diff or changes[-1] or len(changes) % 2 != 1:
        return True
    for header, raw_path in zip(changes[:-1:2], changes[1::2]):
        fields = header.split()
        if len(fields) != 5 or not fields[0].startswith(b":"):
            return True
        modes = (fields[0][1:], fields[1])
        if modes == (b"000000", b"000000") or any(
            mode not in (b"000000", b"100644", b"100755") for mode in modes
        ):
            return True
        path = raw_path.decode("utf-8", errors="surrogateescape")
        if not path.startswith(("site/", "website/")) or Path(path).suffix not in STATIC_SITE_SUFFIXES:
            return True
    return False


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
        elif path.startswith("proxy/") and path.endswith(".rs"):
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
    parser.add_argument("--codeql", action="store_true", help="Select Python analysis for the CodeQL job")
    args = parser.parse_args()
    paths: list[str] = []
    diff = b""
    reason = "full integration trigger or incomplete change data"
    if args.event in ("push", "pull_request") and args.base and set(args.base) != {"0"}:
        revisions = [f"{args.base}...{args.head}"] if args.event == "pull_request" else [args.base, args.head]
        result = subprocess.run(
            ["git", "diff", "--no-renames", "--raw" if args.codeql else "--name-only", "-z", *revisions],
            capture_output=True, check=False,
        )
        if result.returncode == 0:
            diff = result.stdout
            records = diff.decode("utf-8", errors="surrogateescape").split("\0")[:-1]
            paths = records[1::2] if args.codeql else records
            reason = "complete candidate diff" if paths else reason
        else:
            print("Cannot read the complete diff; retain analysis and checks.")
    result = {"analyze": select_codeql(diff, args.event)} if args.codeql else select(paths)
    with args.output.open("a", encoding="utf-8") as output:
        for name, enabled in result.items():
            output.write(f"{name}={str(enabled).lower()}\n")
    print(json.dumps({"reason": reason, "changed_paths": len(paths), "checks": result}, sort_keys=True))


if __name__ == "__main__":
    main()
