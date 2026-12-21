"""Bound one confined Bristol attempt and retain its cleanup decision.

Only the originating supervisor signals its children. Observation and recovery
never signal a process. Recovery only verifies externally completed cleanup.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
import traceback
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    from tests.blackbox.execution_receipt import read_json
    from tests.blackbox.hardware.publish_results import check_ports
    from tests.blackbox.harness import macos_process_argv
    from tests.blackbox.harness.process_identity import _darwin_process_info, process_start_token
else:
    from ..execution_receipt import read_json
    from ..harness import macos_process_argv
    from ..harness.process_identity import _darwin_process_info, process_start_token
    from .publish_results import check_ports


def now() -> str:
    return datetime.now(UTC).isoformat()


def save(work: Path, record: dict) -> None:
    """Publish the whole attempt decision in one replacement, before unlocking."""
    temporary = work / "supervision.json.tmp"
    with temporary.open("w") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(work / "supervision.json")


def birth(pid: int) -> str | None:
    token = process_start_token(pid)
    if token is not None:
        if sys.platform.startswith("linux"):
            try:
                state = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()[0]
            except (FileNotFoundError, ProcessLookupError):
                return None  # The observed process exited before its state read.
            if state == "Z":
                return None  # A zombie has released its handles and cannot run.
        return token
    if sys.platform == "darwin":
        # Unlike the convenient token reader, this call propagates inspection
        # failures. ESRCH also covers zombies, which cannot receive a signal.
        if _darwin_process_info(pid) is None:
            return None
    else:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return None
    raise RuntimeError(f"Process birth is unavailable for {pid}")


def process_parents() -> dict[int, int]:
    """Use the native account snapshot on Bristol, not Seatbelt-denied ps."""
    if sys.platform == "darwin":
        rows = {}
        for pid in macos_process_argv.account_pids(os.geteuid()):
            info = _darwin_process_info(pid)
            if info is not None:
                rows[pid] = info.pbi_ppid
        return rows
    rows = {}
    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            if path.stat().st_uid == os.geteuid():
                fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
                if fields[0] != "Z":
                    rows[int(path.name)] = int(fields[1])
        except (FileNotFoundError, ProcessLookupError):
            continue  # The snapshot member exited before its stat read.
    return rows


def owned_paths(roots: list[str]) -> set[int]:
    if sys.platform == "darwin":
        return set(macos_process_argv.owned_account_processes(os.geteuid(), roots))
    found = set()
    for pid in process_parents():
        try:
            arguments = (Path("/proc") / str(pid) / "cmdline").read_bytes().split(b"\0")
        except (FileNotFoundError, ProcessLookupError):
            continue  # The process exited between the snapshot and argv read.
        if any(os.fsdecode(arg) == root or os.fsdecode(arg).startswith(root + "/")
               for root in roots for arg in arguments):
            found.add(pid)
    return found


def ancestors(pid: int, parents: dict[int, int]) -> set[int]:
    found = set()
    while pid > 1 and pid not in found:
        found.add(pid)
        pid = parents.get(pid, 0)
    return found


def process_arguments(pid: int) -> list[str] | None:
    try:
        if sys.platform == "darwin":
            arguments = macos_process_argv.process_argv(pid)
        else:
            arguments = (Path("/proc") / str(pid) / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
    except (FileNotFoundError, ProcessLookupError):
        return None  # The snapshot member exited before inspection.
    return [os.fsdecode(arg) for arg in arguments]


def read_only_observer(arguments: list[str], work: str) -> bool:
    return arguments[-3:] == [str(Path(__file__).resolve()), "observe", work]


def inspect_owned(record: dict) -> list[dict]:
    """Combine exact attempt paths, child ancestry and retained native births."""
    parents = process_parents()
    identities = {pid: birth(pid) for pid in parents}
    excluded = ancestors(os.getpid(), parents)
    roots = [record["work"], record["states"]]
    candidates = owned_paths(roots) - excluded
    current_parents = process_parents()
    stable_parents = {pid: parent for pid, parent in parents.items()
                      if current_parents.get(pid) == parent and identities[pid] is not None
                      and birth(pid) == identities[pid]}
    child = record.get("child")
    descendants = set()
    if child and child["pid"] in stable_parents and identities[child["pid"]] == child["start_token"]:
        descendants = {pid for pid in stable_parents if child["pid"] in ancestors(pid, stable_parents)}
    candidates.update(descendants)
    retained = set()
    for row in record["processes"]:
        if birth(row["pid"]) == row["start_token"]:
            candidates.add(row["pid"])
            retained.add((row["pid"], row["start_token"]))
    observed = []
    for pid in sorted(candidates - excluded):
        token = birth(pid)
        if token is None:
            continue
        arguments = process_arguments(pid)
        if arguments is None:
            continue
        current_token = birth(pid)
        if current_token is None:
            continue  # Native inspection proved this process exited during its argv read.
        if current_token != token:
            raise RuntimeError("Process birth changed during ownership inspection")
        owned_child = (pid in descendants and identities[pid] == token) or (pid, token) in retained
        # A new SSH observer names the attempt but is outside its runtime.
        if read_only_observer(arguments, record["work"]) and not owned_child:
            continue
        names_root = any(arg == root or arg.startswith(root + "/") for root in roots for arg in arguments)
        if owned_child or names_root:
            observed.append({"pid": pid, "start_token": token})
    return observed


def remember(record: dict, rows: list[dict]) -> None:
    for row in rows:
        if row not in record["processes"]:
            record["processes"].append(row)


def signal_owned(record: dict, rows: list[dict], sig: int) -> None:
    for row in rows:
        # Check again immediately before each signal. Never fall back to a
        # numeric PID, process name, port or a recycled process group.
        token = birth(row["pid"])
        if token is None:
            continue  # This observed process exited before its signal turn.
        if token != row["start_token"]:
            raise RuntimeError("Owned process birth changed before signalling")
        try:
            os.kill(row["pid"], sig)
        except ProcessLookupError:
            continue  # This exact observed process exited before the signal.
        record["signals"].append({**row, "signal": signal.Signals(sig).name, "at": now()})


def verify_cleanup(record: dict) -> None:
    survivors = inspect_owned(record)
    record["cleanup_evidence"] = {"at": now(), "owned_processes": survivors, "ports_released": False}
    if survivors:
        raise RuntimeError("Owned processes remain; fixture admission stays blocked")
    check_ports()
    record["cleanup_evidence"]["ports_released"] = True


def admit(work: Path) -> None:
    """The kernel lock alone cannot establish cleanup after supervisor death."""
    for directory in sorted(work.parent.iterdir()):
        if not directory.is_dir():
            continue
        path = directory / "supervision.json"
        try:
            previous = read_json(path)
        except FileNotFoundError:
            continue  # Transfer-only directories have not admitted execution.
        if path.parent == work:
            raise ValueError("This attempt already started; observe it instead of relaunching")
        if (previous.get("state") == "not_started" and previous.get("exit") == 2
                and previous.get("child") is None and previous.get("processes") == []):
            continue  # Refused admission never launched a child or held the fixture.
        if (previous.get("state") != "finished" or previous.get("cleanup") != "verified"
                or previous.get("cleanup_evidence", {}).get("ports_released") is not True
                or previous.get("cleanup_evidence", {}).get("owned_processes") != []):
            raise ValueError(f"Unverified Bristol attempt blocks admission: {path.parent}")


class VZAttempt:
    """The original confined process owns one deadline and fixture lock."""

    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.work = args.work.resolve(strict=True)
        self.record: dict = {}
        self.stop_signal = 0

    def request_stop(self, sig: int, _frame) -> None:
        self.stop_signal = sig

    def prepare(self) -> None:
        owner = (self.work / "owner").read_text().strip()
        if (not re.fullmatch(r"[0-9a-f]{32}", owner)
                or not re.fullmatch(r"[0-9a-f]{40}", self.args.controller)
                or not re.fullmatch(r"[0-9a-f]{64}", self.args.digest)):
            raise ValueError("Invalid attempt or pinned input identity")
        if hashlib.sha256((self.work / "inputs/selection.json").read_bytes()).hexdigest() != self.args.digest:
            raise ValueError("Frozen input digest differs before supervision")
        token = birth(os.getpid())
        if token is None:
            raise RuntimeError("Supervisor birth is unavailable")
        self.record = {"run_id": owner, "controller_revision": self.args.controller,
                       "input_selection_sha256": self.args.digest, "work": str(self.work),
                       "states": str(self.args.states.resolve()), "state": "not_started",
                       "supervisor": {"pid": os.getpid(), "start_token": token}, "child": None,
                       "started_at": now(), "finished_at": None, "timeout_seconds": self.args.timeout,
                       "stop_grace_seconds": self.args.grace, "stop_reason": None,
                       "signals": [], "processes": [], "child_exit": None, "exit": 2,
                       "cleanup": "unverified", "cleanup_evidence": None}

    def observe(self) -> list[dict]:
        rows = inspect_owned(self.record)
        count = len(self.record["processes"])
        remember(self.record, rows)
        if len(self.record["processes"]) != count:
            save(self.work, self.record)
        return rows

    def stop(self, child: subprocess.Popen) -> None:
        self.record["stop_requested_at"] = now()
        save(self.work, self.record)
        rows = self.observe()
        signal_owned(self.record, rows, signal.SIGTERM)
        save(self.work, self.record)
        deadline = time.monotonic() + self.args.grace
        while time.monotonic() < deadline:
            child.poll()  # Reap the direct child; its stored birth still guards every signal.
            if not self.observe():
                return
            time.sleep(0.1)
        signal_owned(self.record, self.observe(), signal.SIGKILL)
        save(self.work, self.record)
        deadline = time.monotonic() + self.args.grace
        while time.monotonic() < deadline:
            child.poll()
            if not self.observe():
                return
            time.sleep(0.1)
        raise RuntimeError("Timed stop did not establish owned process exit")

    def run_child(self) -> int:
        command = ["/bin/bash", str(ROOT / "tests/blackbox/hardware/run-vz.sh"), "__run",
                   str(self.work), self.args.controller, self.args.digest]
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, start_new_session=True)
        token = birth(child.pid)
        if token is None:
            raise RuntimeError("Child birth is unavailable")
        self.record["child"] = {"pid": child.pid, "start_token": token}
        remember(self.record, [self.record["child"]])
        save(self.work, self.record)
        deadline = time.monotonic() + self.args.timeout
        while child.poll() is None:
            self.observe()
            if self.stop_signal or time.monotonic() >= deadline:
                self.record["stop_reason"] = "signal" if self.stop_signal else "deadline"
                self.stop(child)
                break
            time.sleep(0.1)
        self.record["child_exit"] = child.wait(timeout=self.args.grace)
        code = self.record["child_exit"]
        code = 128 - code if code < 0 else code
        if self.record["stop_reason"]:
            code = 128 + self.stop_signal if self.stop_signal else 124
        elif self.observe():
            self.record["stop_reason"] = "cleanup_failure"
            self.stop(child)
            code = code or 2
        verify_cleanup(self.record)
        self.record.update(state="finished", finished_at=now(), exit=code, cleanup="verified")
        save(self.work, self.record)
        return code

    def run(self) -> int:
        try:
            self.prepare()
            with self.args.lock.open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                admit(self.work)
                check_ports()
                self.record.update(state="running", exit=None)
                # Persist nonterminal admission state BEFORE a child can create effects.
                save(self.work, self.record)
                handlers = {sig: signal.signal(sig, self.request_stop)
                            for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
                try:
                    return self.run_child()
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                    self.record.update(state="failed", finished_at=now(), exit=2, cleanup="failed",
                                       watchdog_error=type(exc).__name__)
                    save(self.work, self.record)
                    raise
                finally:
                    for sig, previous in handlers.items():
                        signal.signal(sig, previous)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            if self.record and not (self.work / "supervision.json").exists():
                self.record.update(finished_at=now(), watchdog_error=type(exc).__name__)
                save(self.work, self.record)
            print(f"Bristol attempt held: {exc}", file=sys.stderr)
            # The detached launcher directs stderr to the private runner log.
            # Keep the failing operation there; the public result omits this log.
            traceback.print_exc(file=sys.stderr)
            return 2


def observe(work: Path) -> int:
    record = read_json(work / "supervision.json")
    if record.get("state") in {"finished", "failed", "not_started"}:
        print(json.dumps(record))
        return 0
    owner = record["supervisor"]
    if birth(owner["pid"]) != owner["start_token"]:
        print(json.dumps(record))
        print("Watchdog disappeared; retain this attempt and verify its cleanup", file=sys.stderr)
        return 4
    return 3  # Still running. Observation never launches, signals or repairs.


def recover(args: argparse.Namespace) -> int:
    with args.lock.open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        record = read_json(args.work / "supervision.json")
        owner = record["supervisor"]
        if birth(owner["pid"]) == owner["start_token"]:
            raise ValueError("Supervisor is still live; observe the existing attempt")
        if record.get("state") == "finished" and record.get("cleanup") == "verified":
            raise ValueError("Attempt already has verified cleanup")
        original = dict(record)
        verify_cleanup(record)
        record.update(state="finished", exit=2, cleanup="verified", finished_at=now(),
                      stop_reason="watchdog_failure", interrupted=original)
        save(args.work, record)
    print(json.dumps({"work": str(args.work), "cleanup": "verified", "attempt_exit": 2}))
    return 0  # The recovery action succeeded; the interrupted test remains failed.


def positive_seconds(value: str) -> float:
    seconds = float(value)
    if not 0 < seconds < float("inf"):
        raise argparse.ArgumentTypeError("Deadline must be positive and finite")
    return seconds


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    run = commands.add_parser("run")
    run.add_argument("lock", type=Path)
    run.add_argument("work", type=Path)
    run.add_argument("controller")
    run.add_argument("digest")
    run.add_argument("--states", type=Path, required=True)
    run.add_argument("--timeout", type=positive_seconds, default=10800)
    run.add_argument("--grace", type=positive_seconds, default=30)
    observer = commands.add_parser("observe")
    observer.add_argument("work", type=Path)
    recovery = commands.add_parser("verify-recovery", help="Verify externally completed cleanup; never signal")
    recovery.add_argument("lock", type=Path)
    recovery.add_argument("work", type=Path)
    args = parser.parse_args()
    try:
        if args.operation == "run":
            return VZAttempt(args).run()
        if args.operation == "observe":
            return observe(args.work)
        return recover(args)
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        print(f"Bristol attempt held: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
