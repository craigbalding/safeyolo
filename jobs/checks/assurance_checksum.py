"""Run the adopted assurance checksum verifier against staged Git objects."""

from __future__ import annotations

import contextlib
import sys

import check_map_checksum
from job_input import load, result


def main() -> int:
    _, repository, _, pr = load()
    with contextlib.redirect_stdout(sys.stderr):
        qualified = check_map_checksum.check(repository, pr["base"]["sha"], pr["head"]["sha"])
    result(qualified, pr["head"]["sha"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
