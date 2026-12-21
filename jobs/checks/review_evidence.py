"""Verify staged local or hosted evidence; never execute a candidate binary."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import review_evidence_verifier as verifier
from job_input import load, result


def verify(input_root: Path, repository: Path, request: dict, pr: dict) -> bool:
    head, base = pr["head"]["sha"], pr["base"]["sha"]
    changed = verifier.git(repository, "diff", "--name-only", "-z", f"{base}...{head}").split(b"\0")
    if all(verifier.documentation(name.decode()) for name in filter(None, changed)):
        return True
    reviewer = input_root / "evidence" / "reviewer"
    decision = reviewer / "review-evidence.json"
    if decision.exists():
        with verifier.shared_file(reviewer, decision) as stream:
            record = verifier.read_record(stream.read(1024 * 1024 + 1))
        print(verifier.verify_no_binary_decision(record, head, pr["html_url"]), file=sys.stderr)
        return True
    reference = verifier.evidence_reference(pr["body"])
    hosted = re.fullmatch(rf"https://github.com/{verifier.REPO}/actions/runs/([0-9]+)/artifacts/([0-9]+)", reference)
    if hosted:
        # This is the adopted read-only job gate's scoped Gateway token.
        # The host injects the provider credential. No publishing token is donated.
        tokens = json.loads(os.environ["SAFEYOLO_GATEWAY_TOKENS"])
        os.environ["GH_TOKEN"] = tokens[request["inputs"]["read_service"]]
        print(verifier.verify_hosted(repository, head, int(hosted[1]), int(hosted[2]), repository.parent), file=sys.stderr)
    else:
        prefix = Path(request["inputs"]["evidence_prefix"]) / head
        relative = Path(reference).relative_to(prefix)
        root = input_root / "evidence" / "local"
        print(verifier.verify_local(repository, head, str(root / relative), root), file=sys.stderr)
    return True


def main() -> int:
    input_root, repository, request, pr = load()
    qualified = verify(input_root, repository, request, pr)
    result(qualified, pr["head"]["sha"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
