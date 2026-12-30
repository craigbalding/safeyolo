"""Retain independent hardware attempts and publish only selected result fields.

The GitHub comment client and bounded report reader reuse the #889 wrappers at
4fc6e11c07ea308d053873bbec59a07baa43e1a7. Installed results now identify retained
host/guest artifacts, separately from the trusted test controller.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import socket
import subprocess
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    from tests.blackbox.execution_receipt import MAX_REPORT_BYTES as MAX_REPORT_BYTES
    from tests.blackbox.execution_receipt import (
        authority_controls,
        containment_report,
        phase_report,
        platform_report_required,
        read_json,
        section_execution,
    )
    from tests.blackbox.selections import SECTION_DRIVERS, SECTIONS
else:
    from ..execution_receipt import MAX_REPORT_BYTES as MAX_REPORT_BYTES
    from ..execution_receipt import (
        authority_controls,
        containment_report,
        phase_report,
        platform_report_required,
        read_json,
        section_execution,
    )
    from ..selections import SECTION_DRIVERS, SECTIONS

REPOSITORY = "craigbalding/safeyolo"
ISSUE = 889

def check_ports() -> None:
    """Reuse #889's read-only fixture-port probe; never signal another owner."""
    for port in (*range(46370, 46376), 46377, 46378):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", port))


class GitHubResults:
    """Reuse the operator's gh principal, outside candidate authority."""

    def api(self, endpoint: str, method: str = "GET", body: str | None = None) -> dict:
        command = ["gh", "api", f"repos/{REPOSITORY}/{endpoint}", "--method", method]
        options = {"capture_output": True, "text": True, "timeout": 60, "check": True}
        if body is not None:
            command += ["--input", "-"]
            options["input"] = json.dumps({"body": body})
        data = json.loads(subprocess.run(command, **options).stdout)
        if not isinstance(data, dict):
            raise ValueError("GitHub returned an invalid comment")
        return data

    def comment(self, body: str, comment_id: int | None = None) -> dict:
        if comment_id is not None:
            previous = self.api(f"issues/comments/{comment_id}")
            if previous.get("body", "").splitlines()[:1] != body.splitlines()[:1]:
                raise ValueError("index update does not belong to this hardware attempt")
        endpoint = f"issues/{ISSUE}/comments" if comment_id is None else f"issues/comments/{comment_id}"
        response = self.api(endpoint, "POST" if comment_id is None else "PATCH", body)
        identifier = response["id"]
        url = f"https://github.com/{REPOSITORY}/issues/{ISSUE}#issuecomment-{identifier}"
        if type(identifier) is not int or identifier <= 0 or response.get("html_url") != url or response.get("body") != body:
            raise ValueError("GitHub comment response differs from submitted report")
        observed = self.api(f"issues/comments/{identifier}")
        if observed.get("id") != identifier or observed.get("html_url") != url or observed.get("body") != body:
            raise ValueError("published report could not be read back exactly")
        return {"id": identifier, "url": url, "sha256": hashlib.sha256(body.encode()).hexdigest()}


def save(directory: Path, attempt: dict) -> None:
    temporary = directory / "attempt.json.tmp"
    temporary.write_text(json.dumps(attempt, indent=2) + "\n")
    temporary.replace(directory / "attempt.json")


def publish(directory: Path, attempt: dict, github: GitHubResults) -> None:
    marker = f"Hardware attempt `{attempt['run_id']}` — {attempt['lane']}"
    # Only this explicitly selected record reaches GitHub. Private logs,
    # instance paths, exception text and arbitrary candidate JSON stay private.
    public = {key: attempt[key] for key in ("run_id", "lane", "trigger", "controller_revision", "started_at",
                                          "finished_at", "exit", "cleanup", "stage", "inputs", "result")}
    body = marker + "\n\n```json\n" + json.dumps(public, indent=2) + "\n```\n\n"
    body += "Independent hardware acceptance remains with Lens. Separate nightly inputs are not an exact-release pass."
    previous = attempt.get("publication")
    if attempt.get("publication_uncertain") and previous is None:
        raise ValueError("initial publication is uncertain; inspect the existing attempt marker before any replay")
    attempt["publication_uncertain"] = True
    save(directory, attempt)
    attempt["publication"] = github.comment(body, previous["id"] if previous else None)
    attempt["publication_uncertain"] = False
    save(directory, attempt)


def begin(root: Path, lane: str, trigger: str) -> Path:
    run_id = uuid.uuid4().hex
    directory = root / run_id
    directory.mkdir(parents=True, mode=0o700, exist_ok=False)
    revision = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    if subprocess.check_output(["git", "-C", str(ROOT), "status", "--porcelain"], text=True).strip():
        raise ValueError("hardware controller must be a clean pinned checkout")
    attempt = {"run_id": run_id, "owner": f"issue889-{run_id}", "controller_revision": revision,
               "lane": lane, "trigger": trigger, "started_at": datetime.now(UTC).isoformat(),
               "finished_at": None, "exit": None, "cleanup": "unverified", "stage": "selection",
               "inputs": None, "result": None, "publication": None}
    save(directory, attempt)
    print(directory, flush=True)
    publish(directory, attempt, GitHubResults())
    return directory


def finish(directory: Path, code: int, cleanup: str, stage: str, reports: Path | None) -> int:
    attempt = read_json(directory / "attempt.json")
    if attempt["finished_at"] is not None:
        raise ValueError("finished attempt is retained; retry in a new directory")
    attempt.update(exit=code, cleanup=cleanup, stage=stage, finished_at=datetime.now(UTC).isoformat())
    try:
        selection = read_json(directory / "inputs/selection.json")
        attempt["inputs"] = {key: selection[key] for key in ("platform", "default_branch_head", "controller_revision",
                                                            "host_build_age_seconds", "host", "guest")}
        if reports is not None:
            attempt["result"] = installed_result(reports, attempt["lane"], selection, attempt["controller_revision"])
        if attempt["lane"] == "vz":
            supervised = vz_outcome(directory, attempt)
            # Preserve a failed or incomplete observation from either owner.
            attempt["cleanup"] = max((cleanup, supervised["cleanup"]), key=("verified", "unverified", "failed").index)
            if attempt["result"]:
                attempt["result"]["complete"] = (attempt["result"]["complete"] and supervised["exit"] == 0
                                                   and code == 0 and cleanup == "verified")
        if code == 0 and (cleanup != "verified" or not attempt["result"] or not attempt["result"]["complete"]):
            attempt.update(exit=2, stage="report")
    except (OSError, ValueError, TypeError, KeyError):
        # Keep the raw failed selection/report private, including added fields.
        if attempt["lane"] == "vz" and attempt["result"]:
            attempt["result"]["complete"] = False
            attempt["cleanup"] = max((cleanup, "unverified"), key=("verified", "unverified", "failed").index)
        if code == 0:
            attempt.update(exit=2, stage="report")
    save(directory, attempt)
    publish(directory, attempt, GitHubResults())
    return attempt["exit"]


def report_paths(lane: str) -> list[str]:
    """Fetch the trusted result inputs and the continuity cleanup diagnostic."""
    paths = ["retained-run.json", "selection.json", "installed-inputs.json", "guest/installed-sections.json"]
    for section in SECTIONS[lane]:
        prefix = f"guest/{section}/"
        if platform_report_required(section):
            paths.append(prefix + "platform.json")
        for phase in SECTION_DRIVERS[section]:
            paths.append(prefix + phase_report(phase))
            if observer := containment_report(phase):
                paths.append(prefix + observer)
        if section == "continuity":
            paths.append(prefix + "installed-continuity.json")
    return paths


def vz_outcome(directory: Path, attempt: dict) -> dict:
    """Accept only the atomic supervisor record for this pinned attempt."""
    record = read_json(directory / "vz-supervision-private.json")
    digest = hashlib.sha256((directory / "inputs/selection.json").read_bytes()).hexdigest()
    if (record["run_id"] != attempt["run_id"] or record["controller_revision"] != attempt["controller_revision"]
            or record["input_selection_sha256"] != digest):
        raise ValueError("VZ supervisor result differs from the pinned attempt")
    if record["state"] not in {"finished", "failed", "not_started"}:
        return {"exit": 2, "cleanup": "unverified"}
    if type(record["exit"]) is not int or not 0 <= record["exit"] <= 255:
        raise ValueError("VZ supervisor exit is invalid")
    code = record["exit"]
    if record["cleanup"] not in {"verified", "failed", "unverified"}:
        raise ValueError("VZ supervisor cleanup is invalid")
    if code == 0 and (record["state"] != "finished" or record["cleanup"] != "verified"
                      or record["stop_reason"] is not None or record["signals"] != []
                      or type(record["child_exit"]) is not int or record["child_exit"] != 0
                      or not record["child"]["start_token"] or not record["supervisor"]["start_token"]
                      or record["finished_at"] is None
                      or record["cleanup_evidence"]["owned_processes"] != []
                      or record["cleanup_evidence"]["ports_released"] is not True):
        raise ValueError("VZ supervisor did not establish successful execution and cleanup")
    return {"exit": code, "cleanup": record["cleanup"]}


def installed_result(reports: Path, lane: str, selection: dict, controller_revision: str) -> dict:
    # Admission pins the executing controller. The unchanged frozen selection
    # records the controller that acquired the product and guest inputs.
    if not isinstance(controller_revision, str) or re.fullmatch(r"[0-9a-f]{40}", controller_revision) is None:
        raise ValueError("hardware attempt has no pinned controller revision")
    run = read_json(reports / "retained-run.json")
    if read_json(reports / "selection.json") != selection:
        raise ValueError("hardware result contains a different frozen input selection")
    installed = read_json(reports / "installed-inputs.json")
    sections = read_json(reports / "guest/installed-sections.json")
    if (run["lane"] != lane or run["finished_at"] is None or sections["lane"] != lane
            or run["controller_dirty"] is not False or run["controller_revision"] != controller_revision
            or sections["source_revision"] != selection["host"]["source_revision"]
            or installed["host_source_revision"] != selection["host"]["source_revision"]
            or installed["profile"] != "production" or installed["platform"] != selection["platform"]):
        raise ValueError("hardware report differs from selected installed artifacts")
    selected_at = datetime.fromisoformat(selection["selected_at"])
    if not selected_at <= datetime.fromisoformat(run["started_at"]) <= datetime.fromisoformat(run["finished_at"]) <= datetime.now(UTC):
        raise ValueError("hardware report is stale or has an invalid execution interval")
    for field, expected in (("index", "index"), ("manifest", "child"), ("archive", "archive")):
        if any(installed["guest"][field][key] != selection["guest"][expected][key] for key in ("digest", "size")):
            raise ValueError("hardware guest report differs from selected descriptors")
    rows = section_rows(sections["sections"], lane)
    names = [row["section"] for row in rows]
    identities = {name: installed["installed_files_sha256"][name] for name in selection["host"]["executables_sha256"]}
    if identities != selection["host"]["executables_sha256"]:
        raise ValueError("hardware executable bytes differ from the selected package")
    if any(not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None for value in identities.values()):
        raise ValueError("hardware report has invalid executable hashes")
    if run["host_system"] != ("Darwin" if lane == "vz" else "Linux") or run["host_architecture"] not in {
        "arm64", "aarch64", "x86_64",
    }:
        raise ValueError("hardware report has invalid host identity")
    execution = {name: section_execution(reports / "guest" / name, name, lane, sections.get("run_id", ""))
                 for name in SECTIONS[lane]}
    complete = (bool(sections.get("run_id")) and all(row["complete"] for row in execution.values())
                and run["exit"] == 0 and sections["preparation"]["exit"] == 0 and names == list(SECTIONS[lane])
                and all(row == {"section": row["section"], "exit": 0, "result": "passed", "cleanup": "stopped"} for row in rows))
    # Hardware jobs select all maintained lane sections. Recompute each control
    # from the underlying reports; keep arbitrary observations private.
    controls = authority_controls({"selected_sections": SECTIONS[lane], "sections": [
        row | {"execution": execution[row["section"]]} for row in rows]})
    return {"complete": complete, "sections": rows,
            "controls": {control: {key: value for key, value in row.items()
                                   if key not in {"execution", "artifacts"}}
                         for control, row in controls.items()},
            "unexecuted_sections": [name for name in SECTIONS[lane] if name not in names],
            "execution": {name: public_execution(result) for name, result in execution.items()},
            "installed_files_sha256": identities,
            "product_revision": installed["host_source_revision"],
            "controller_revision": run["controller_revision"],
            "guest_revision": selection["guest"]["source_revision"],
            "guest": selection["guest"],
            "host_system": run["host_system"], "host_architecture": run["host_architecture"]}


def public_execution(result: dict) -> dict:
    """Keep arbitrary candidate strings in private reports, as before."""
    return {"complete": result["complete"], "phases": [
        {"phase": row["phase"], "complete": row["complete"],
         "problems": sorted({problem.split(":", 1)[0] for problem in row["problems"]}),
         "failed_stages": row.get("failed_stages", []),
         "platform_exclusions": len(row.get("exclusions", {}))}
        for row in result["phases"]]}


def section_rows(sections: list[dict], lane: str) -> list[dict]:
    rows = [{key: row[key] for key in ("section", "exit", "result", "cleanup")} for row in sections]
    for row in rows:
        if (type(row["exit"]) is not int or not 0 <= row["exit"] <= 255
                or row["cleanup"] not in {"stopped", "failed"}
                or row["result"] not in {"passed", "assertion_failure", "preparation_failure", "cleanup_failure", "incomplete"}):
            raise ValueError("hardware section has invalid result fields")
    names = [row["section"] for row in rows]
    if len(set(names)) != len(names) or set(names) - set(SECTIONS[lane]):
        raise ValueError("hardware report has duplicate or unsupported sections")
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("begin", "finish", "publish", "ports", "report-paths", "vz-outcome"))
    parser.add_argument("--instance-dir", dest="root", type=Path)
    parser.add_argument("--lane", choices=("kvm", "vz"))
    parser.add_argument("--trigger", choices=("overnight", "on-demand"))
    parser.add_argument("--attempt", type=Path)
    parser.add_argument("--exit", type=int, default=2)
    parser.add_argument("--cleanup", choices=("unverified", "failed", "verified"), default="unverified")
    parser.add_argument("--stage", choices=("selection", "preflight", "allocation", "transfer", "execution", "cleanup", "report", "complete"), default="execution")
    parser.add_argument("--reports", type=Path)
    args = parser.parse_args()
    if args.operation == "report-paths":
        if args.lane is None:
            parser.error("report-paths requires --lane")
        print(*report_paths(args.lane), sep="\n")
        return 0
    if args.operation == "ports":
        check_ports()
        return 0
    if args.operation == "begin":
        if args.root is None or args.lane is None or args.trigger is None:
            parser.error("begin requires --instance-dir, --lane and --trigger")
        begin(args.root, args.lane, args.trigger)
        return 0
    if args.attempt is None:
        parser.error("--attempt is required")
    if args.operation == "vz-outcome":
        print(vz_outcome(args.attempt, read_json(args.attempt / "attempt.json"))["exit"])
        return 0
    if args.operation == "publish":
        publish(args.attempt, read_json(args.attempt / "attempt.json"), GitHubResults())
        return 0
    return finish(args.attempt, args.exit, args.cleanup, args.stage, args.reports)


if __name__ == "__main__":
    raise SystemExit(main())
