#!/usr/bin/env python3
"""Probe the stock VZ relay on physical Apple Silicon using an owned host socket.

Run as the allocated nonprivileged host account, from this checkout, with a
signed candidate helper, an extracted compatible guest and staged guest assets:
python3 vm/test/proxy-return-path.py --helper HELPER --guest-dir GUEST \
  --assets-dir ASSETS --revision FULL_SHA --run-dir NEW_DISK_DIRECTORY
The default runner is Bristol's existing run-vz-test. Inputs stay read-only;
the new directory retains the overlay, console, helper observations and result.
This isolates the physical relay hop; it does not exercise Rust HTTP handling.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

REQUEST = b"private-return-path-request-canary"
REPLY = b"private-return-path-reply-canary"


def save(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def wait_for(observe, description, timeout=60):
    deadline = time.monotonic() + timeout
    while True:
        value = observe()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise TimeoutError(description)
        time.sleep(0.05)


def guest():
    result = {"euid": os.geteuid()}
    try:
        assert result["euid"] == 1000, result
        listeners = [row.split() for row in Path("/proc/net/tcp").read_text().splitlines()[1:]]
        assert sum(row[1] == "0100007F:1F90" and row[3] == "0A" for row in listeners) == 1
        with socket.create_connection(("127.0.0.1", 8080), timeout=15) as client:
            result["source_port"] = client.getsockname()[1]
            client.sendall(REQUEST)
            client.shutdown(socket.SHUT_WR)
            received = bytearray()
            while part := client.recv(4096):
                received.extend(part)
            result.update(sent=len(REQUEST), received=len(received), reply_sha256=hashlib.sha256(received).hexdigest())
            assert received == REPLY
        result["status"] = "passed"
    finally:
        save(Path("/safeyolo-status/return-path.json"), result)


def control(path):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(3)
        client.connect(str(path))
        client.sendall(b'{"operation":"dump"}\n')
        with client.makefile("rb") as stream:
            response = json.loads(stream.readline(1024 * 1024))
    assert response["ok"], response
    return response


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--guest-dir", type=Path, required=True)
    parser.add_argument("--assets-dir", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--runner", type=Path, default=Path("/Users/sy-agent/bin/run-vz-test"))
    args = parser.parse_args()
    assert platform.system() == "Darwin" and platform.machine() == "arm64"
    model = subprocess.check_output(["sysctl", "-n", "hw.model"], text=True).strip()
    assert model.startswith("Mac"), f"physical Mac required, observed {model}"
    helper, base, assets, runner = (p.resolve(strict=True) for p in
                                     (args.helper, args.guest_dir, args.assets_dir, args.runner))
    subprocess.run([str(helper), "verify", "--profile", "production", "--source", args.revision], check=True)
    run = args.run_dir.resolve()
    assert len(os.fsencode(run / "control.sock")) < 104, "select a shorter run directory for macOS sockets"
    run.mkdir(mode=0o700)  # Existing or uncertain attempts must be inspected, never overwritten.
    for name in ("config", "status", "home", "workspace"):
        (run / name).mkdir()
        (run / name).chmod(0o755 if name == "config" else 0o777)
    names = ("guest-init", "guest-init-static", "guest-init-per-run", "guest-proxy-forwarder",
             "guest-shell-bridge", "guest-sudo", "safeyolo-guest")
    inputs = [helper, *(base / name for name in ("Image", "initramfs.cpio.gz", "rootfs-base.ext4"))]
    for name in names:
        source = assets / name
        shutil.copyfile(source, run / "config" / name)
        (run / "config" / name).chmod(0o755)
        inputs.append(source)
    shutil.copyfile(__file__, run / "config/proxy-return-path.py")
    (run / "config/proxy-return-path.py").chmod(0o644)
    inputs.append(Path(__file__).resolve())
    (run / "config/agent.env").write_text("SAFEYOLO_DETACH=1\nTZ=UTC\n")
    (run / "config/agent-name").write_text("return-path-probe\n")
    (run / "config/per-run-go").touch()
    save(run / "config/host-launch-context.json", {"generation": uuid.uuid4().hex})
    hooks = run / "home/.safeyolo-hooks"
    hooks.mkdir()
    hooks.chmod(0o755)
    (hooks / "agent-init.sh").write_text("#!/bin/bash\nexec python3 /safeyolo/proxy-return-path.py --guest\n")
    (hooks / "agent-init.sh").chmod(0o644)
    with (run / "overlay.ext4").open("xb") as overlay:
        overlay.truncate(256 * 1024 * 1024)
    command = [str(runner), "--timeout-seconds", "120", "--", str(helper), "run",
               "--kernel", str(base / "Image"), "--initrd", str(base / "initramfs.cpio.gz"),
               "--rootfs", str(base / "rootfs-base.ext4"), "--overlay", str(run / "overlay.ext4"),
               "--memory", "1024", "--cpus", "2", "--cmdline", "console=hvc0 root=/dev/vda rw quiet",
               "--serial-log", str(run / "serial.log"), "--proxy-socket", str(run / "proxy.sock"),
               "--control-socket", str(run / "control.sock")]
    for name in ("config", "status", "home", "workspace"):
        command.extend(["--share", f"{run / name}:{name}:{'ro' if name == 'config' else 'rw'}"])
    report = {"revision": args.revision, "host": platform.uname()._asdict(), "model": model,
              "host_euid": os.geteuid(), "command": command, "status": "incomplete",
              "inputs": {str(path): sha256(path) for path in inputs}}
    save(run / "result.json", report)
    with socket.socket(socket.AF_UNIX) as origin, (run / "helper.log").open("wb") as log:
        origin.bind(str(run / "proxy.sock"))
        origin.listen(1)
        origin.settimeout(60)
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        report["runner_pid"] = child.pid
        try:
            with origin.accept()[0] as peer:
                peer.settimeout(15)
                request = bytearray()
                while part := peer.recv(4096):
                    request.extend(part)
                report["host_received"] = len(request)
                assert request == REQUEST
                before = control(run / "control.sock")
                report["before_reply"] = before
                # Exceed socat's default 0.5-second EOF wait before reverse data.
                time.sleep(0.8)
                peer.sendall(REPLY)
                peer.shutdown(socket.SHUT_WR)
            result_path = run / "status/return-path.json"
            observed = wait_for(lambda: json.loads(result_path.read_text()) if result_path.exists() else None,
                                "guest did not report the delayed reply")
            report["guest"] = observed
            assert observed["status"] == "passed", observed
            assert observed["sent"] == len(REQUEST) and observed["received"] == len(REPLY)
            def closed():
                dump = control(run / "control.sock")
                report["after_reply"] = dump
                rows = [r for r in dump["recent_relays"] if r["kind"] == "proxy"]
                return rows if rows else None
            rows = wait_for(closed, "helper did not retain the closed proxy relay")
            assert len(rows) == 1, rows
            flow = rows[0]
            assert (flow["bytes_in"], flow["bytes_out"]) == (len(REQUEST), len(REPLY)), flow
            assert flow["incoming_read_eof_ms"] <= flow["last_write_out_ms"], flow
            assert flow["outgoing_read_eof_ms"] >= flow["last_write_out_ms"], flow
            assert flow["last_write_in_ms"] is not None and not flow.get("error"), flow
            assert not report["after_reply"]["relays_truncated"]
            for path in (run / "serial.log", run / "helper.log"):
                contents = path.read_bytes()
                assert REQUEST not in contents and REPLY not in contents, path
            report["status"] = "passed"
        finally:
            if child.poll() is None:
                child.terminate()  # The maintained wrapper owns helper cleanup.
            try:
                report["runner_exit"] = child.wait(timeout=12)
            finally:
                report["runner_reaped"] = child.poll() is not None
                save(run / "result.json", report)
    print(f"Physical relay {report['status']}: {run / 'result.json'}")


if __name__ == "__main__":
    if sys.argv[1:] == ["--guest"]:
        guest()
    else:
        main()
