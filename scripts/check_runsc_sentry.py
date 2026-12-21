"""OCI createRuntime hook: retain and verify the selected running sentry."""

import hashlib
import json
import sys
from pathlib import Path


def main() -> None:
    expected, state_report, hash_report = sys.argv[1:]
    state = json.load(sys.stdin)
    Path(state_report).write_text(json.dumps(state, indent=2) + "\n")
    executable = Path(f"/proc/{int(state['pid'])}/exe")
    with executable.open("rb") as binary:
        actual = hashlib.file_digest(binary, "sha256").hexdigest()
    Path(hash_report).write_text(f"{actual}  {executable}\n")
    if actual != expected:
        raise SystemExit("running sentry differs from the selected bundle")


if __name__ == "__main__":
    main()
