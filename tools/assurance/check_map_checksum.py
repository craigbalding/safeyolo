#!/usr/bin/env python3
"""Check the proposed assurance map against its checksum at one exact PR head."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

MAP = "docs/assurance-map.toml"
ACCEPTED = "tools/assurance/accepted.json"


def git(repository: Path, *arguments: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(repository), *arguments], timeout=60)


def files_at(repository: Path, revision: str) -> dict[str, tuple[str, str, str]]:
    """Select only the two Git entries, without following candidate links."""
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("expected a full Git commit SHA")
    entries = git(repository, "ls-tree", "-z", "--full-tree", revision, "--", MAP, ACCEPTED)
    result = {}
    for entry in filter(None, entries.split(b"\0")):
        metadata, name = entry.split(b"\t", 1)
        mode, kind, oid = metadata.decode().split()
        result[name.decode()] = (mode, kind, oid)
    return result


def read_file(repository: Path, entries: dict, name: str) -> bytes:
    entry = entries.get(name)
    if entry is None:
        raise ValueError(f"missing checksum input: {name}")
    mode, kind, oid = entry
    if mode not in {"100644", "100755"} or kind != "blob":
        raise ValueError(f"checksum input must be a regular Git file: {name}")
    return git(repository, "cat-file", "blob", oid)


def check(repository: Path, base: str, head: str) -> bool:
    """Read both proposed files from head if either differs from the base."""
    before = files_at(repository, base)
    after = files_at(repository, head)
    print(f"Assurance map checksum: base {base}, PR head {head}")
    if before == after:
        print("The assurance map and its checksum are unchanged.")
        return True
    actual = hashlib.sha256(read_file(repository, after, MAP)).hexdigest()
    accepted = json.loads(read_file(repository, after, ACCEPTED))
    recorded = accepted.get("map_sha256") if isinstance(accepted, dict) else None
    # Escape malformed values before displaying them in Actions logs. Never
    # print other snapshot content or interpret candidate text as a command.
    display = json.dumps(recorded, ensure_ascii=True)[:100]
    print(f"Calculated map SHA-256: {actual}")
    print(f"Recorded map_sha256: {display}")
    if not isinstance(recorded, str) or not re.fullmatch(r"[0-9a-f]{64}", recorded):
        raise ValueError(f"{ACCEPTED} must contain a SHA-256 string in map_sha256")
    if recorded != actual:
        print(f"Checksum mismatch: set map_sha256 to {actual} for this map.")
        return False
    print("The proposed assurance map matches map_sha256.")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True, type=Path)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    arguments = parser.parse_args()
    try:
        return 0 if check(arguments.repository, arguments.base, arguments.head) else 1
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"Assurance map checksum unavailable: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
