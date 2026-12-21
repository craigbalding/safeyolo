#!/usr/bin/env python3
"""Keep Cargo's cached source timestamps only when the file contents match."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path


def source_files(repository: Path):
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=repository)
    for name in tracked.split(b"\0"):
        if not name:
            continue
        relative = os.fsdecode(name)
        path = repository / relative
        if path.is_file() and not path.is_symlink():
            yield relative, path


def file_digest(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def save_source_times(repository: Path, target: Path) -> int:
    times = {
        name: {"sha256": file_digest(path), "mtime_ns": path.stat().st_mtime_ns}
        for name, path in source_files(repository)
    }
    target.mkdir(parents=True, exist_ok=True)
    (target / ".safeyolo-source-times.json").write_text(json.dumps(times) + "\n", encoding="utf-8")
    return len(times)


def restore_source_times(repository: Path, target: Path) -> int:
    try:
        contents = (target / ".safeyolo-source-times.json").read_text(encoding="utf-8")
    except FileNotFoundError:
        # A cold cache has no source timestamps to restore.
        return 0
    times = json.loads(contents)
    restored = 0
    for name, path in source_files(repository):
        previous = times.get(name)
        if previous is not None and previous["sha256"] == file_digest(path):
            os.utime(path, ns=(path.stat().st_atime_ns, previous["mtime_ns"]))
            restored += 1
        else:
            # Changed and new files must invalidate the restored Cargo outputs,
            # including a checkout that supplied an older timestamp.
            os.utime(path, None)
    return restored


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("restore", "save"))
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    repository = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
    action = restore_source_times if args.action == "restore" else save_source_times
    print(f"Cargo source timestamps {args.action}: {action(repository, args.target)} files")


if __name__ == "__main__":
    main()
