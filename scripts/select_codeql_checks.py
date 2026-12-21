#!/usr/bin/env python3
"""Select Python CodeQL analysis from the complete diff."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

STATIC_SITE_SUFFIXES = {".md", ".html", ".css", ".js", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".woff", ".woff2"}


def is_static_site_diff(diff: bytes) -> bool:
    """Accept a complete Git tree diff containing only regular publication files."""
    changes = diff.split(b"\0")
    if not diff or changes[-1] or len(changes) % 2 != 1:
        return False
    for header, raw_path in zip(changes[:-1:2], changes[1::2]):
        fields = header.split()
        if len(fields) != 5 or not fields[0].startswith(b":"):
            return False
        modes = (fields[0][1:], fields[1])
        if modes == (b"000000", b"000000") or any(
            mode not in (b"000000", b"100644", b"100755") for mode in modes
        ):
            return False
        path = raw_path.decode("utf-8", errors="surrogateescape")
        if re.fullmatch(r"site/_sources/dispatch/[0-9]{4}-[0-9]{2}-[0-9]{2}\.json", path):
            continue
        if not path.startswith(("site/", "website/")) or Path(path).suffix not in STATIC_SITE_SUFFIXES:
            return False
    return True


def select_codeql(diff: bytes, event: str) -> bool:
    """Only a complete static publication push can omit Python analysis."""
    return event != "push" or not is_static_site_diff(diff)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", required=True)
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    paths: list[str] = []
    analyze = True
    reason = "explicit integration trigger"
    if args.event == "push":
        # The isolated assurance caller loads only the standard-library predicate.
        from select_ci_checks import changed_assurance_fields, select

        if not args.base or set(args.base) == {"0"}:
            parser.exit(1, "Cannot select CodeQL checks: missing comparison base.\n")
        result = subprocess.run(
            ["git", "diff", "--no-renames", "--raw", "-z", args.base, args.head, "--"],
            capture_output=True, check=False,
        )
        diff = result.stdout
        records = diff.split(b"\0")
        if result.returncode != 0 or records[-1] or len(records) % 2 != 1:
            parser.exit(1, "Cannot select CodeQL checks: incomplete candidate diff.\n")
        paths = [path.decode("utf-8", errors="surrogateescape") for path in records[1::2]]
        try:
            fields = changed_assurance_fields(paths, args.base, args.head, args.event)
            select(paths, assurance_fields=fields)
        except (ValueError, subprocess.SubprocessError) as error:
            parser.exit(1, f"Cannot select CodeQL checks: {error}.\n")
        analyze = bool(diff) and select_codeql(diff, args.event)
        reason = "complete candidate diff"
    result = {"analyze": analyze}
    with args.output.open("a", encoding="utf-8") as output:
        for name, enabled in result.items():
            output.write(f"{name}={str(enabled).lower()}\n")
    print(json.dumps({"reason": reason, "changed_paths": len(paths), "checks": result}, sort_keys=True))


if __name__ == "__main__":
    main()
