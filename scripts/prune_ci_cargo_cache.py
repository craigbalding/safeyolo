#!/usr/bin/env python3
"""Remove superseded incremental sessions before saving an idle CI Cargo target."""

from __future__ import annotations

import fcntl
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


def outputs_are_idle(targets: list[Path]) -> bool:
    """Check the isolated Linux runner before archiving a failed step's outputs."""
    try:
        processes = subprocess.check_output(["ps", "-eww", "-o", "pid=,stat=,comm=,args="], text=True)
    except (OSError, subprocess.CalledProcessError):
        print("Skip workspace cache: cannot establish whether build processes remain", flush=True)
        return False
    if not processes.strip():
        print("Skip workspace cache: empty process observation", flush=True)
        return False
    references = [str(path) + "/" for target in targets for path in (target, target.resolve())]
    for process in processes.splitlines():
        fields = process.split(None, 3)
        if len(fields) != 4:
            print("Skip workspace cache: incomplete process observation", flush=True)
            return False
        pid, state, command, arguments = fields
        if pid == str(os.getpid()) or state.startswith(("Z", "X")):
            continue
        if command in {"cargo", "rustc"} or any(path in arguments for path in references):
            print(f"Skip workspace cache: build or target process {pid} ({command}) remains", flush=True)
            return False
    return True


def prune_crate(crate: Path) -> int:
    sessions = []
    for session in crate.iterdir():
        # Rust 1.94 encodes creation time in base 36. Directory mtimes can
        # change during extraction, so use the compiler's session timestamp.
        match = re.fullmatch(r"s-([0-9a-z]+)-[0-9a-z]+-[0-9a-z]+", session.name)
        if match and not session.name.endswith("-working") and session.is_dir() and not session.is_symlink():
            sessions.append((int(match[1], 36), session))
    newest = max((timestamp for timestamp, _ in sessions), default=0)
    removed = 0
    for timestamp, session in sessions:
        if timestamp == newest:
            continue
        lock_path = session.with_name(session.name.rsplit("-", 1)[0] + ".lock")
        if lock_path.is_symlink():
            continue
        try:
            lock_file = lock_path.open("r+b")
        except FileNotFoundError:
            # Unknown or concurrently collected sessions stay outside this pass.
            continue
        with lock_file:
            lock = fcntl.flock if sys.platform.startswith("linux") else fcntl.lockf
            try:
                lock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                # Another compiler can still be reading a completed session.
                continue
            shutil.rmtree(session)
            lock_path.unlink()
            removed += 1
    return removed


def prune_target(target: Path) -> int:
    removed = 0
    # Cargo uses target/<profile> and target/<triple>/<profile>. Do not walk
    # build-script outputs or test scratch directories for additional targets.
    roots = [target, *(path for path in target.iterdir() if path.is_dir() and not path.is_symlink())]
    for root in roots:
        for profile in ("debug", "release"):
            incremental = root / profile / "incremental"
            if incremental.is_symlink() or not incremental.is_dir() or incremental.parent.is_symlink():
                continue
            for crate in incremental.iterdir():
                if crate.is_dir() and not crate.is_symlink():
                    removed += prune_crate(crate)
    return removed


def main() -> None:
    if sys.argv[1:2] == ["--check-idle"]:
        raise SystemExit(0 if outputs_are_idle([Path(path) for path in sys.argv[2:]]) else 1)
    for argument in sys.argv[1:]:
        target = Path(argument)
        if target.is_symlink() or not target.is_dir():
            continue
        print(f"Cargo cache before pruning: {target}", flush=True)
        subprocess.run(["du", "-sk", str(target)], check=True)
        removed = prune_target(target)
        print(f"Removed {removed} superseded incremental sessions", flush=True)
        print(f"Cargo cache after pruning: {target}", flush=True)
        subprocess.run(["du", "-sk", str(target)], check=True)


if __name__ == "__main__":
    main()
