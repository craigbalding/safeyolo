"""Observe the native recovery worker's receipt reads and retained audit results."""

import ctypes
import fcntl
import json
import os
import signal
import struct
import sys
import time
from collections import Counter
from contextlib import contextmanager

import pytest

from tests.proxy_contracts.harness import launch_proxy, read_events

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux inotify observes receipt opens")
POLICY = 'budget=12000\n[hosts]\n"*"={egress="deny"}\n'
IN_OPEN = 0x20
IN_Q_OVERFLOW = 0x4000


def until(ready):
    deadline = time.monotonic() + 10
    while not ready():
        assert time.monotonic() < deadline, "native receipt recovery did not reach the observation"
        time.sleep(0.01)


@contextmanager
def receipt_opens(directory):
    """Count actual opens, including lock visits, without attaching to the proxy."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
    descriptor = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    assert descriptor >= 0, ctypes.get_errno()
    try:
        assert libc.inotify_add_watch(descriptor, os.fsencode(directory), IN_OPEN) >= 0, ctypes.get_errno()

        def collect():
            found = Counter()
            while True:
                try:
                    data = os.read(descriptor, 65536)
                except BlockingIOError:
                    # The nonblocking watch has no more queued observations.
                    return found
                offset = 0
                while offset < len(data):
                    _, mask, _, size = struct.unpack_from("iIII", data, offset)
                    assert not mask & IN_Q_OVERFLOW, "inotify lost receipt observations"
                    offset += 16
                    name = os.fsdecode(data[offset:offset + size].rstrip(b"\0"))
                    if mask & IN_OPEN:
                        found[name] += 1
                    offset += size

        yield collect
    finally:
        os.close(descriptor)


def visits(collect, names, rounds=1):
    found = Counter()

    def complete():
        found.update(collect())
        return all(found[name] >= rounds for name in names)

    until(complete)
    return found


@contextmanager
def paused(process):
    process.send_signal(signal.SIGSTOP)
    _, status = os.waitpid(process.pid, os.WUNTRACED)
    assert os.WIFSTOPPED(status)
    try:
        yield
    finally:
        process.send_signal(signal.SIGCONT)


def encoded(receipt):
    body = json.dumps(receipt, separators=(",", ":")).encode()
    assert len(body) <= 35000
    return body.ljust(35000, b" ")


def stage(path, identifier):
    receipt = json.loads(path.read_bytes())
    receipt["audit_delivered"] = False
    receipt["audit_pending"] = json.dumps({
        "schema_version": 2, "event_id": identifier, "ts": "2026-12-05T00:00:00Z",
        "event": "agent.support_operation_finished", "kind": "agent", "severity": "high",
        "summary": "Controlled saved support result", "details": {"operation_id": receipt["operation_id"]},
    })
    path.write_bytes(encoded(receipt))


def delivered(path):
    saved = json.loads(path.read_bytes())
    return saved.get("audit_delivered") is True and "audit_pending" not in saved


def test_recurring_support_recovery_keeps_locks_and_rechecks_changed_generations(tmp_path):
    root = tmp_path / "instance"
    receipts = root / "data/support-operations"
    receipts.mkdir(parents=True)
    names = [f"{index:04}.json" for index in range(32)]
    locks = [name.replace(".json", ".lock") for name in names]
    original = {}
    for name in names:
        original[name] = {"operation_id": name, "state": "completed", "completion_verified": True,
                          "result": {"state": "completed", "exit_code": 0, "output": "x" * 32768},
                          "audit_delivered": True}
        (receipts / name).write_bytes(encoded(original[name]))
    options = {"native_product": True, "admin_port": 0}
    identifiers = ["evt-rewrite", "evt-replacement", "evt-locked", "evt-sink", "evt-restart"]
    with receipt_opens(receipts) as collect:
        with launch_proxy("rust", root, POLICY, **options) as proxy:
            cold = visits(collect, names)
            collect()
            warm = visits(collect, locks, rounds=2)
            assert not any(warm[name] for name in names), warm

            path = receipts / names[0]
            with paused(proxy.process):
                before = path.stat()
                stage(path, identifiers[0])
                os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
                after = path.stat()
                assert (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) == (
                    before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                assert after.st_ctime_ns != before.st_ctime_ns
                collect()
            until(lambda: delivered(path))

            path = receipts / names[1]
            with paused(proxy.process):
                replacement = receipts / "replacement"
                replacement.write_bytes(path.read_bytes())
                stage(replacement, identifiers[1])
                before = path.stat()
                os.replace(replacement, path)
                assert path.stat().st_ino != before.st_ino
                collect()
            until(lambda: delivered(path))

            path = receipts / names[2]
            with path.with_suffix(".lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                with paused(proxy.process):
                    stage(path, identifiers[2])
                    collect()
                held = visits(collect, [locks[2]], rounds=2)
                assert held[names[2]] == 0, held
                assert not any(row.get("event_id") == identifiers[2] for row in read_events(proxy.audit_log))
            until(lambda: delivered(path))

            path = receipts / names[3]
            with paused(proxy.process):
                backup = root / "saved-audit.jsonl"
                os.link(proxy.audit_log, backup)
                unavailable = root / "unavailable-audit"
                unavailable.mkdir()
                replacement = root / "audit-replacement"
                replacement.symlink_to(unavailable, target_is_directory=True)
                os.replace(replacement, proxy.audit_log)
                stage(path, identifiers[3])
            try:
                until(lambda: "Support canonical audit delivery unavailable" in (root / "process.log").read_text())
                pending = json.loads(path.read_bytes())
                assert pending["audit_delivered"] is False
                assert json.loads(pending["audit_pending"])["event_id"] == identifiers[3]
                assert pending["result"] == original[names[3]]["result"]
            finally:
                os.replace(backup, proxy.audit_log)
            until(lambda: delivered(path))

        stage(receipts / names[4], identifiers[4])
        collect()
        with launch_proxy("rust", root, POLICY, **options) as proxy:
            restarted = visits(collect, names)
            until(lambda: delivered(receipts / names[4]))
            collect()
            # Delivery writes a new generation. Its next visit must confirm the
            # delivered flag before any later visit can skip the body.
            visits(collect, locks)
            collect()
            warm_restart = visits(collect, locks, rounds=2)
            assert not any(warm_restart[name] for name in names), warm_restart
            events = Counter(row.get("event_id") for row in read_events(proxy.audit_log))
            assert {identifier: events[identifier] for identifier in identifiers} == dict.fromkeys(identifiers, 1)
            for name in names:
                saved = json.loads((receipts / name).read_bytes())
                assert saved == original[name]
    print(json.dumps({"retained_receipts": len(names), "receipt_bytes": 35000,
                      "cold_opened": sum(bool(cold[name]) for name in names),
                      "warm_body_opens": sum(warm[name] for name in names),
                      "minimum_warm_lock_visits": min(warm[name] for name in locks),
                      "restart_opened": sum(bool(restarted[name]) for name in names),
                      "warm_restart_body_opens": sum(warm_restart[name] for name in names),
                      "final_events": {identifier: events[identifier] for identifier in identifiers}}))
