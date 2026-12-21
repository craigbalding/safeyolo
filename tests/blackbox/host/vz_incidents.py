#!/usr/bin/env python3
"""Exercise retained incidents on two owned disposable physical-Mac VZ workers.

Install the candidate bundle in an isolated instance. Create stopped supervisor workers running ``exec sleep 900``. Supply their
names, a stopped proxy and an empty disk-backed scratch directory. The driver
starts the proxy in its own foreground session and grants only these
fixture identities, stops/restarts them, writes synthetic kernel reports,
stalls a controlled guest-progress stall, removes its own shell listener and
finally panics its own guest. It never changes host privilege or recovery policy.
The kernel replacement affects only this instance's cloned share/Image and is
restored before another start. The exit path stops the workers and proxy and
records cleanup failures. Set SAFEYOLO_VZ_TEST_RUNNER to the existing owned
run-vz-test. The driver wraps it with /usr/bin/time and binds each measurement
to --incident-context's run, independently of runner/helper process IDs.
Use --costs-only to measure idle/load/flood without repeating the fault and
disclosure cases. Measurements include the VM; observer CPU is also separate.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shlex
import signal
import subprocess
import time
import uuid
from pathlib import Path

from tests.blackbox.guest_exec import guest_command_args, guest_http_request


def measure_vz_runner(runner, scratch):
    wrapper = scratch / "measured-vz-runner"
    wrapper.write_text("""#!/bin/sh
set -eu
context=
previous=
for argument do
    if [ "$previous" = --incident-context ]; then context=$argument; break; fi
    previous=$argument
done
test -n "$context" || { echo 'missing incident run context' >&2; exit 2; }
run_id=$(basename "$(dirname "$context")")
exec /usr/bin/time -l -o """ + shlex.quote(str(scratch.resolve())) +
        '/"$run_id.time-l" ' + shlex.quote(runner) + ' "$@"\n')
    wrapper.chmod(0o700)
    return str(wrapper.resolve())


def run(args):
    cli = str(args.cli.resolve())
    root = args.instance_dir.resolve()
    env = {**os.environ, "SAFEYOLO_CONFIG_DIR": str(root),
           "SAFEYOLO_NATIVE_CONFIG_PATH": str(root / "config.toml")}
    args.scratch.mkdir(mode=0o700)
    env["SAFEYOLO_VZ_TEST_RUNNER"] = measure_vz_runner(
        env["SAFEYOLO_VZ_TEST_RUNNER"], args.scratch)
    report = {"checks": [], "samples": [], "runs": [], "phase_resources": [],
              "selected_cases": "costs" if args.costs_only else "all",
              "cleanup": {"complete": False},
              "installed_version": subprocess.check_output([cli, "--version"], text=True).strip(),
              "package_info": (root / "package-info").read_text()}
    selected = [cli, "--instance-dir", str(root)]
    kernel = root / "share/Image"
    backup = args.scratch / "original-Image"

    def host(*words):
        result = subprocess.run([*selected, *words, "--json"], capture_output=True,
                                text=True, timeout=90, env=env, stdin=subprocess.DEVNULL)
        assert result.returncode == 0, (words, result.stderr[-1600:], result.stdout[-1600:])
        return json.loads(result.stdout)

    def shell(name, command, *, check=True):
        result = subprocess.run(guest_command_args(cli, name, command, env=env),
                                capture_output=True, text=True, timeout=35, env=env,
                                stdin=subprocess.DEVNULL)
        if check:
            assert result.returncode == 0, result.stderr[-1200:]
        return result

    def wait(reason, action, timeout=60):
        deadline = time.monotonic() + timeout
        while True:
            value = action()
            if value:
                return value
            assert time.monotonic() < deadline, reason
            time.sleep(.2)

    def request(name, path, body, status=200):
        response = guest_http_request(cli, name, "POST",
            "http://_safeyolo.proxy.internal" + path, body, env=env)
        assert response["status"] == status, response
        return json.loads(response["body"])

    def incidents():
        return host("agent", "diagnostics", "incidents", args.target)["incidents"]

    def incident(kind, run_id):
        return next((row for row in incidents() if row["run_id"] == run_id
                     and row["classification"] == kind and row["phase"] == "retained"), None)

    def start(name, phase):
        booted = host("agent", "start", name, "--sandbox-only")
        report["runs"].append({"agent": name, "phase": phase, "run_id": booted["run_id"],
            "runtime": json.loads((root / "agents" / name / "runtime.json").read_text())})
        wait("fresh guest shell", lambda: shell(name, "true", check=False).returncode == 0)
        return booted

    def observation(agent_id, run_id):
        return json.loads((root / "data/vm-incidents" / agent_id / "runs" / run_id /
                           "observation.json").read_text())

    def sample(label, agent_id, run_id):
        store = root / "data/vm-incidents" / agent_id
        report["samples"].append({"label": label, "host_monotonic": time.monotonic(),
            "bytes": sum(p.stat().st_size for p in store.rglob("*") if p.is_file()),
            "observation": observation(agent_id, run_id)})

    def observer_resources():
        progress = json.loads(shell(args.target,
            "sudo -n cat /safeyolo-status/incident-progress.json").stdout)
        pid = progress["observer_pid"]
        assert type(pid) is int and pid > 1
        lines = shell(args.target, "sudo -n sh -c " + shlex.quote(
            f"cat /proc/{pid}/stat; getconf CLK_TCK; "
            f"grep -E '^Vm(RSS|HWM):' /proc/{pid}/status")).stdout.splitlines()
        fields = lines[0].rsplit(") ", 1)[1].split()
        return {"pid": pid, "start_ticks": int(fields[19]),
            "cpu_ticks": int(fields[11]) + int(fields[12]), "ticks_per_second": int(lines[1]),
            "memory": lines[2:], "probe_id": progress["probe_id"]}

    def measure_phase(label, agent_id, run_id, workload=None):
        pid = report["runs"][-1]["runtime"]["backend_pid"]
        before = observer_resources()
        started = time.monotonic()
        probes = []
        if workload:
            shell(args.target, workload)
        # Cover another default ten-second probe interval after startup. These
        # host reads do not submit guest probes or change the production cadence.
        while time.monotonic() - started < 12:
            row = observation(agent_id, run_id)
            probes.append({key: row[key] for key in
                ("host_monotonic", "guest_progress", "outstanding_probe")})
            time.sleep(.5)
        after = observer_resources()
        assert (before["pid"], before["start_ticks"]) == (after["pid"], after["start_ticks"])
        report["phase_resources"].append({"phase": label, "run_id": run_id,
            "backend_pid": pid, "elapsed_seconds": time.monotonic() - started,
            "before": before, "after": after, "probes": probes,
            "scope": "guest observer aggregate CPU/RSS, including ring collection and probes; "
                     "runner/helper VM lifetime totals are measured separately with time -l"})

    identities = {name: host("agent", "status", name) for name in (args.support, args.target)}
    assert all(row["runtime_state"] == "stopped" for row in identities.values())
    report["identities"] = identities
    assert host("status")["proxy_state"] != "running", "stop the isolated proxy before this single-session driver; do not signal a foreign SSH sandbox"

    def grant(name, requester, subject, *, admin=False):
        value = {"instance_id": instance,
            "support": {"name": requester, "agent_id": identities[requester]["agent_id"]},
            "targets": [{"name": subject, "agent_id": identities[subject]["agent_id"]}],
            "guest_admin": admin, "guest_logs": [], "lifecycle": [],
            "notifications": [], "signal_rooms": [], "expires_at": None, "acknowledgment": None}
        if not admin:
            value["diagnostics"] = {"audit": False, "runtime": False, "incidents": True,
                "rooms": [], "system_categories": [], "history": {"since": None, "until": None,
                "future": True}, "snapshot": False, "runs": {}}
        stored = next((item for item in host("support", "grants")["grants"] if item["name"] == name), None)
        if stored:
            expected = {**value, "acknowledgment": stored["grant"]["acknowledgment"]}
            assert stored["grant"] == expected, "existing fixture grant differs; inspect before resumption"
            assert stored["active"], "existing fixture grant is inactive; inspect its canonical authority"
            return stored
        proposal = {"expected_revision": None, "grant": value}
        path = args.scratch / (name + ".json")
        path.write_text(json.dumps(proposal))
        preview = host("support", "preview", name, "--file", str(path))
        value["acknowledgment"] = preview["acknowledgment"]
        proposal["authority"] = preview["authority"]
        path.write_text(json.dumps(proposal))
        return host("support", "apply", name, "--file", str(path))

    def read(row, who=args.support, grant_name="incident-delegated", **changes):
        body = {"grant": grant_name, "subject_id": row["agent_id"], "run_id": row["run_id"],
            "incident_id": row["incident_id"], "artifact": "console",
            "expected_sha256": row["artifacts"]["console"]["sha256"], "offset": 0, "length": 4096}
        body.update(changes)
        return body, who

    try:
        host("start")
        instance = host("support", "grants")["instance_id"]
        if not args.costs_only:
            grant("incident-delegated", args.support, args.target)
            grant("incident-own", args.target, args.target)
            grant("incident-inner", args.support, args.support)
            grant("incident-admin", args.support, args.target, admin=True)
            start(args.support, "support")
        booted = start(args.target, "idle")
        run_id, agent_id = booted["run_id"], identities[args.target]["agent_id"]
        report["initial_run"] = run_id
        wait("correlated guest progress", lambda: observation(agent_id, run_id)
             .get("guest_progress", {}).get("age_seconds") is not None)
        readiness = shell(args.target, "sudo -n test -w /proc/sysrq-trigger", check=False)
        report["fault_readiness"] = {"run_id": run_id, "exit_code": readiness.returncode,
            "stderr": readiness.stderr[-1200:]}
        report["guest_fault_inputs"] = shell(args.target, "sudo -n sh -c " + shlex.quote(
            "uname -r; stat -f -c 'proc filesystem: %T' /proc; "
            "for path in /proc/sysrq-trigger /proc/config.gz /sys/kernel/debug/provoke-crash/DIRECT; do "
            "if test -e \"$path\"; then ls -l \"$path\"; else printf 'absent: %s\\n' \"$path\"; fi; done; "
            "awk '$3 == \"sysrq_handle_crash\" || $3 == \"lkdtm_do_action\" {print $3}' /proc/kallsyms"
        )).stdout
        measure_phase("idle", agent_id, run_id)
        sample("idle", agent_id, run_id)
        assert not any(row["run_id"] == run_id for row in incidents()), "healthy idle produced an incident"
        host("agent", "stop", args.target)
        booted = start(args.target, "load")
        run_id = booted["run_id"]
        wait("load-run progress", lambda: observation(agent_id, run_id).get("guest_progress", {}).get("age_seconds") is not None)
        measure_phase("load", agent_id, run_id,
            "end=$((SECONDS+12)); while [ $SECONDS -lt $end ]; do sha256sum /bin/bash >/dev/null; done")
        sample("load", agent_id, run_id)
        assert not any(row["run_id"] == run_id for row in incidents()), "healthy load produced an incident"
        host("agent", "stop", args.target)
        booted = start(args.target, "log-flood")
        run_id = booted["run_id"]
        wait("flood-run progress", lambda: observation(agent_id, run_id).get("guest_progress", {}).get("age_seconds") is not None)
        marker = "incident-" + uuid.uuid4().hex
        measure_phase("log-flood", agent_id, run_id, "sudo -n sh -c " + shlex.quote(
            "printf '<4>" + marker + " precontext\\n<4>WARNING: " + marker +
            " controlled report\\n' > /dev/kmsg; i=0; while [ $i -lt 2000 ]; do "
            "printf '<4>controlled flood %s\\n' \"$i\" > /dev/kmsg; i=$((i+1)); done"))
        warning = wait("host retains first warning", lambda: incident("kernel_warning", run_id))
        sample("log-flood", agent_id, run_id)
        report["warning"] = warning
        if args.costs_only:
            report["selected_cases_complete"] = True
            return
        output = args.scratch / "console-range"
        exported = host("agent", "diagnostics", "incident", args.target, warning["incident_id"],
                        "console", "--length", "4096", "--output", str(output))
        assert exported["written_bytes"] == output.stat().st_size <= 4096
        raw = bytearray()
        offset = 0
        while True:
            part = host("agent", "diagnostics", "incident", args.target, warning["incident_id"],
                        "console", "--offset", str(offset), "--length", "65536")
            raw.extend(base64.b64decode(part["data_base64"]))
            if part["next_offset"] is None:
                break
            offset = part["next_offset"]
        assert hashlib.sha256(raw).hexdigest() == warning["artifacts"]["console"]["sha256"]
        assert (marker + " precontext").encode() in raw and ("WARNING: " + marker).encode() in raw
        assert len(raw) <= warning["limits"]["incident_bytes"]
        payload, who = read(warning)
        delegated = request(who, "/support/diagnostics/artifact", payload)
        assert base64.b64decode(delegated["data_base64"]) == output.read_bytes()
        for changes in ({"run_id": "f" * 32}, {"expected_sha256": "0" * 64},
                        {"artifact": "../../data/admin_token"}, {"grant": "incident-inner"}):
            request(args.support, "/support/diagnostics/artifact", {**payload, **changes}, 403)
        request(args.target, "/support/diagnostics/artifact", payload, 403)
        report["checks"].append("owner export, delegated bytes, stale run/hash/path/outer-subject/peer denial")
        host("agent", "stop", args.target)
        restarted = start(args.target, "historical-read-and-proxy-outage")
        assert restarted["run_id"] != run_id
        request(args.support, "/support/diagnostics/artifact", payload)
        request(args.target, "/support/diagnostics/artifact", {**payload, "grant": "incident-own"})
        report["checks"].append("historical delegated and same-agent access after restart")
        run_id = restarted["run_id"]
        host("stop")
        shell(args.target, "sudo -n sh -c " + shlex.quote("printf '<4>WARNING: controlled proxy outage\\n' > /dev/kmsg"))
        outage = wait("capture survives proxy outage", lambda: incident("kernel_warning", run_id))
        report["proxy_outage"] = outage
        host("start")
        outage_read, who = read(outage)
        request(who, "/support/diagnostics/artifact", outage_read)
        host("agent", "stop", args.target)
        restarted = start(args.target, "progress-stall")
        run_id = restarted["run_id"]
        wait("restart progress", lambda: observation(agent_id, run_id).get("guest_progress", {}).get("age_seconds") is not None)
        response = json.loads(shell(args.target, "sudo -n cat /safeyolo-status/incident-progress.json").stdout)
        assert response["run_id"] == run_id
        pid = response["observer_pid"]
        assert type(pid) is int and pid > 1
        shell(args.target, f"sudo -n kill -STOP {pid}")
        stalled = wait("controlled observer stall", lambda: incident("inferred_loss_of_progress", run_id), 60)
        pending = stalled["observations"]["outstanding_probe"]["id"]
        time.sleep(2)
        assert observation(agent_id, run_id)["outstanding_probe"]["id"] == pending
        shell(args.target, f"sudo -n kill -CONT {pid}")
        report["progress_stall"] = stalled
        host("agent", "stop", args.target)
        restarted = start(args.target, "transport-loss")
        run_id = restarted["run_id"]
        wait("transport case progress", lambda: observation(agent_id, run_id).get("guest_progress", {}).get("age_seconds") is not None)
        (root / "data/shell-sockets" / (args.target + ".sock")).unlink()
        transport = wait("transport-only failure", lambda: incident("transport_only_failure", run_id))
        report["transport"] = transport
        host("agent", "stop", args.target)
        restarted = start(args.target, "controlled-fault")
        run_id = restarted["run_id"]
        readiness = shell(args.target, "sudo -n test -w /proc/sysrq-trigger", check=False)
        report["fault_readiness"] = {"exit_code": readiness.returncode,
            "stderr": readiness.stderr[-1200:]}
        assert readiness.returncode == 0, (
            "selected guest lacks the writable /proc/sysrq-trigger used by this controlled fault; "
            "no fault operation was issued")
        boot = json.loads((root / "data/vm-incidents" / agent_id / "runs" / run_id / "boot.json").read_text())
        original_hash = hashlib.sha256(kernel.read_bytes()).hexdigest()
        assert boot["boot_artifacts_sha256"]["kernel"] == original_hash
        kernel.rename(backup)
        kernel.write_bytes(b"controlled replacement after boot; never a boot input\n")
        # A single delegated operation owns the irreversible guest-only effect.
        operation = {"operation_id": uuid.uuid4().hex, "grant": "incident-admin",
            "target_id": agent_id, "expected_run": run_id,
            "operation": {"action": "guest_command", "command":
                "sudo -n sh -c 'echo c > /proc/sysrq-trigger'", "timeout_seconds": 5}}
        report["fault_operation"] = operation
        args.output.write_text(json.dumps(report, indent=2) + "\n")
        report["fault_response"] = request(args.support, "/support/operations", operation)
        fault = wait("explicit controlled kernel panic retained", lambda: incident("kernel_fault", run_id))
        assert fault["boot_artifacts_sha256"]["kernel"] == original_hash
        kernel.unlink()
        backup.rename(kernel)
        payload, who = read(fault)
        request(who, "/support/diagnostics/artifact", payload)
        assert warning["incident_id"] != fault["incident_id"]
        report["fault"] = fault
        report["checks"].append("controlled progress stall, transport-only and panic; boot hash survives on-disk replacement")
        report["complete"] = True
        report["selected_cases_complete"] = True
    finally:
        if backup.exists():
            kernel.unlink(missing_ok=True)
            backup.rename(kernel)
        failures = []
        for name in (args.target, args.support):
            try:
                host("agent", "stop", name)
                assert host("agent", "status", name)["runtime_state"] == "stopped"
            except (OSError, subprocess.SubprocessError, AssertionError) as error:
                failures.append({"agent": name, "error": str(error)[:1800]})
        try:
            host("stop")
            assert host("status")["proxy_state"] != "running"
        except (OSError, subprocess.SubprocessError, AssertionError) as error:
            failures.append({"proxy": str(root), "error": str(error)[:1800]})
        report["cleanup"] = {"complete": not failures, "failures": failures}
        report["resource_measurements"] = []
        missing_resources = []
        for item in report["runs"]:
            pid = item["runtime"]["backend_pid"]
            resource = args.scratch / f"{item['run_id']}.time-l"
            if not failures:
                deadline = time.monotonic() + 5
                while (not resource.exists() or resource.stat().st_size == 0) and time.monotonic() < deadline:
                    time.sleep(.05)
            if not resource.exists() or resource.stat().st_size == 0:
                missing_resources.append(item["run_id"])
            report["resource_measurements"].append({"agent": item["agent"], "run_id": item["run_id"],
                "phase": item["phase"], "resource_file": str(resource),
                "backend_pid": pid, "scope": "owned runner/helper subtree from boot through stop; includes guest workload",
                "time_l": resource.read_text()[:8000] if resource.exists() else None})
        report["missing_resource_runs"] = missing_resources
        args.output.write_text(json.dumps(report, indent=2) + "\n")
        assert not failures, failures
        assert not missing_resources, ("runner measurements unavailable", missing_resources)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--instance-dir", type=Path, required=True)
    parser.add_argument("--support", default="support")
    parser.add_argument("--target", default="fault")
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--costs-only", action="store_true",
                        help="measure idle/load/log-flood; leave fault and disclosure cases unrun")
    def interrupted(signum, _frame):
        raise InterruptedError(f"physical driver interrupted by signal {signum}")

    # A lost foreground SSH caller must still reach the owned-worker cleanup.
    for signum in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(signum, interrupted)
    run(parser.parse_args())


if __name__ == "__main__":
    main()
