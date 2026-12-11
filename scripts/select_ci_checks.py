#!/usr/bin/env python3
"""Select the existing general CI checks from the complete candidate diff."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import tomllib
from pathlib import Path

NATIVE_CONTRACT_TESTS = (
    "tests/proxy_contracts/test_agent_api_budgets.py",
    "tests/proxy_contracts/test_connect_budgets.py",
    "tests/proxy_contracts/test_operator_budgets.py",
    "tests/proxy_contracts/test_agent_api_status.py",
    "cli/tests/test_coord_mcp_adapter.py",
)

CHECKS = ("cli", "addons", "lint", "site")
ASSURANCE_CHECKER_PATHS = ("tools/assurance/check.py", "tools/assurance/test_check.py")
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


def git_file(revision: str, path: str) -> bytes:
    return subprocess.check_output(["git", "show", f"{revision}:{path}"], stderr=subprocess.DEVNULL)


def assurance_metadata_only(base: str, head: str) -> bool:
    """Matching control digests leave the product baseline unchanged."""
    path = "tools/assurance/accepted.json"
    before, after = (json.loads(git_file(revision, path)) for revision in (base, head))
    if not isinstance(before, dict) or not isinstance(after, dict):
        return False
    actual = hashlib.sha256(git_file(head, "docs/assurance-map.toml")).hexdigest()
    controls = {"map_sha256": "docs/assurance-map.toml", "checker_sha256": "tools/assurance/check.py",
                "workflow_sha256": ".github/workflows/proxy-assurance.yml"}
    for key, source in controls.items():
        if (key in before) != (key in after) or before.get(key) != after.get(key):
            if after.get(key) != hashlib.sha256(git_file(head, source)).hexdigest():
                return False
    unchanged = [json.dumps({key: value for key, value in snapshot.items() if key not in controls}, sort_keys=True)
                 for snapshot in (before, after)]
    return after.get("map_sha256") == actual and unchanged[0] == unchanged[1]  # DOC: docs/DEVELOPERS.md


def validation_jobs_only(base: str, head: str) -> bool:
    """Remove only demonstrated job-admission fields from the comparison."""
    try:
        import yaml
    except ImportError:
        return False
    lock = tomllib.loads((Path(__file__).resolve().parents[1] / "uv.lock").read_text())
    version = next((package["version"] for package in lock["package"] if package["name"] == "pyyaml"), None)
    if yaml.__version__ != version:
        return False
    documents = []
    for revision in (base, head):
        try:
            document = yaml.safe_load(git_file(revision, ".github/workflows/ci.yml"))
        except yaml.YAMLError:
            return False
        if not isinstance(document, dict) or not isinstance(document.get("jobs"), dict):
            return False
        for job in ("test-addons", "test-cli", "lint"):
            consumer = document["jobs"].get(job)
            if not isinstance(consumer, dict):
                return False
            # Keep every artifact receiver, validator, command and job setting.
            document["jobs"][job] = {key: value for key, value in consumer.items() if key != "if"}
        documents.append(document)
    return documents[0] == documents[1]  # DOC: docs/DEVELOPERS.md


def native_metadata_only(path: str, base: str, head: str) -> bool:
    """Unreadable or unclassified input keeps the existing broad route."""
    if path not in ("tools/assurance/accepted.json", ".github/workflows/ci.yml"):
        return False
    try:
        if path == "tools/assurance/accepted.json":
            return assurance_metadata_only(base, head)
        return validation_jobs_only(base, head)
    except (subprocess.CalledProcessError, OSError, ValueError):
        return False


def needs_package_tests(paths: list[str], base: str, head: str) -> bool:
    """Package and unknown inputs retain the real installer fixtures."""
    if not paths:
        return True
    for path in paths:
        if (path.startswith(("docs/", "website/", "site/"))
                or path in ("README.md", "SECURITY.md", "AGENTS.md", "tests/test_ci_input_reuse.py",
                            "tests/test_ci_selection.py", "tests/test_proxy_rust_ci_events.py",
                            "tests/test_workflow_action_pins.py", *NATIVE_CONTRACT_TESTS, *ASSURANCE_CHECKER_PATHS)
                or path.startswith("proxy/") and path.endswith(".rs")
                or native_metadata_only(path, base, head)):
            continue
        return True
    return False


def select(paths: list[str], base: str, head: str) -> dict[str, bool]:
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
        if path == "docs/proxy-cutover-deletion-map.md":
            selected["addons"] = selected["lint"] = True
        elif path.startswith("docs/") or path in ("README.md", "SECURITY.md", "AGENTS.md"):
            selected["lint"] = True
        elif path in ASSURANCE_CHECKER_PATHS or (path == "tools/assurance/accepted.json"
                                               and native_metadata_only(path, base, head)):
            selected["lint"] = True
        elif (path.startswith("proxy/") and path.endswith(".rs")) or path in NATIVE_CONTRACT_TESTS:
            # Native jobs own compiled contracts and core-control proof. The
            # retained general Python suites still run on schedule and dispatch.
            selected["lint"] = True
        else:
            return dict.fromkeys(CHECKS, True)
    return selected


def changed_paths(event: str, base: str, head: str, *, codeql: bool = False) -> tuple[list[str], str, bytes]:
    paths: list[str] = []
    diff = b""
    reason = "full integration trigger or incomplete change data"
    if event in ("push", "pull_request") and base and set(base) != {"0"}:
        revisions = [f"{base}...{head}"] if event == "pull_request" else [base, head]
        result = subprocess.run(["git", "diff", "--no-renames", "--raw" if codeql else "--name-only", "-z", *revisions],
                                capture_output=True, check=False)
        if result.returncode == 0:
            diff = result.stdout
            records = diff.decode("utf-8", errors="surrogateescape").split("\0")[:-1]
            paths = records[1::2] if codeql else records
            reason = "complete candidate diff" if paths else reason
        else:
            print("Cannot read the complete diff; retain analysis and checks.")
    return paths, reason, diff


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", required=True)
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--codeql", action="store_true", help="Select Python analysis for the CodeQL job")
    parser.add_argument("--native-paths", type=Path,
                        help="Refine the native workflow's complete changed-path file")
    parser.add_argument("--workflow-comparison-only", action="store_true",
                        help="Report whether ci.yml needs the pinned YAML reader")
    args = parser.parse_args()
    if args.native_paths:
        base = args.base
        if args.event == "pull_request":
            base = subprocess.check_output(["git", "merge-base", base, args.head], text=True).strip()
        paths = args.native_paths.read_text().splitlines()
        paths = [path for path in paths if not native_metadata_only(path, base, args.head)]
        args.native_paths.write_text("".join(path + "\n" for path in paths))
        return
    if args.output is None:
        parser.error("--output is required for general CI selection")
    paths, reason, diff = changed_paths(args.event, args.base, args.head, codeql=args.codeql)
    if args.codeql:
        result = {"analyze": select_codeql(diff, args.event)}
    elif args.workflow_comparison_only:
        result = {"yaml": ".github/workflows/ci.yml" in paths}
    else:
        base = args.base
        if paths and args.event == "pull_request":
            base = subprocess.check_output(["git", "merge-base", base, args.head], text=True).strip()
        result = select(paths, base, args.head)
        result["package_tests"] = needs_package_tests(paths, base, args.head)
    with args.output.open("a", encoding="utf-8") as output:
        for name, enabled in result.items():
            output.write(f"{name}={str(enabled).lower()}\n")
    print(json.dumps({"reason": reason, "changed_paths": len(paths), "checks": result}, sort_keys=True))


if __name__ == "__main__":
    main()
