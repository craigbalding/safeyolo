"""Read host-staged check inputs without importing or checking out candidate code."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from pathlib import Path


def load() -> tuple[Path, Path, dict, dict]:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("/input"))
    parser.add_argument("--work", type=Path, default=Path("/work"))
    args = parser.parse_args()
    # Platform jobs alias /input to /workspace. Pair evidence roots and paths
    # in that canonical namespace; descendants still use no-follow opens.
    args.input = args.input.resolve(strict=True)
    request = json.loads((args.input / "request.json").read_bytes())
    pr = json.loads((args.input / "pr.json").read_bytes())
    for field in (pr["head"]["sha"], pr["base"]["sha"]):
        if not re.fullmatch(r"[0-9a-f]{40}", field):
            raise ValueError("host-staged PR requires full base and head commits")
    args.work.mkdir(parents=True, exist_ok=True)
    repository = args.work / "repository"
    subprocess.run(
        ["git", "clone", "--bare", "--quiet", str(args.input / "repository.bundle"), str(repository)],
        env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
        check=True, timeout=60,
    )
    return args.input, repository, request, pr


def result(qualified: bool, head: str) -> None:
    print(json.dumps({"finding": {"kind": "finding", "positive": qualified}, "source_revision": head}))
