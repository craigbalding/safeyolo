#!/usr/bin/env python3
"""Select Python CodeQL analysis from the complete diff."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", required=True)
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    paths: list[str] = []
    diff = b""
    reason = "full integration trigger or incomplete change data"
    if args.event in ("push", "pull_request") and args.base and set(args.base) != {"0"}:
        revisions = [f"{args.base}...{args.head}"] if args.event == "pull_request" else [args.base, args.head]
        result = subprocess.run(
            ["git", "diff", "--no-renames", "--raw", "-z", *revisions],
            capture_output=True, check=False,
        )
        if result.returncode == 0:
            diff = result.stdout
            records = diff.decode("utf-8", errors="surrogateescape").split("\0")[:-1]
            paths = records[1::2]
            reason = "complete candidate diff" if paths else reason
        else:
            print("Cannot read the complete diff; retain Python analysis.")
    result = {"analyze": select_codeql(diff, args.event)}
    with args.output.open("a", encoding="utf-8") as output:
        for name, enabled in result.items():
            output.write(f"{name}={str(enabled).lower()}\n")
    print(json.dumps({"reason": reason, "changed_paths": len(paths), "checks": result}, sort_keys=True))


if __name__ == "__main__":
    main()
