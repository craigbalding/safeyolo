"""Prepare one installed product and run sections with separate writable state.

Use a disposable host from a clean checkout. systrap runs isolation, two-agent
ingress with synthetic subscription renewal, workloads, access, peer support,
approvals, providers, federation, lifecycle and host continuity.
KVM runs isolation, guest ingress and workloads. Physical Apple Silicon VZ runs isolation, access, lifecycle and
host continuity. All three also select disposable jobs, job network authority
and live mounts. Systrap additionally selects nested Docker/gateway controls.
Each section retains its own report and logs. No hosted
proxy or host-continuity result is an isolation result.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import uuid
from pathlib import Path

if __package__:
    from .execution_receipt import authority_controls, controller_identity, section_execution
    from .selections import BOUNDARY_SECTIONS, OPTIONAL_SECTIONS, SECTIONS
else:
    from execution_receipt import authority_controls, controller_identity, section_execution
    from selections import BOUNDARY_SECTIONS, OPTIONAL_SECTIONS, SECTIONS

REPOSITORY = Path(__file__).resolve().parents[2]
# run-tests.sh reserves this result for failed cleanup when invoked by this
# loop. Its ordinary public infrastructure/cleanup exit remains 2.
INNER_CLEANUP_FAILURE_EXIT = 3
# Linux jobs append data/job-XXXXXX/agents/job-<32hex>/proxy/proxy.sock.
# Keep instance paths short; artifacts and reports retain the section names.
BOUNDARY_INSTANCE_NAMES = {"job-sandbox": "j", "job-network": "n", "mounts": "m", "docker": "d"}


def copy_prepared_nats(source: Path, root: Path) -> None:
    """Reuse only verified binary bytes; credentials/JetStream stay private."""
    shutil.copytree(source / "data/coord/nats/bin", root / "data/coord/nats/bin")


def prepare_native_instance(source: Path, root: Path, *, log=None) -> None:
    """Create fresh native state and reuse the prepared immutable inputs."""
    subprocess.run([str(source / "bin/safeyolo"), "--instance-dir", str(root), "init"],
                   env=dict(os.environ, SAFEYOLO_DANGEROUSLY_ALLOW_ROOT="1"),
                   check=True, timeout=10, stdout=log, stderr=log)
    for name in ("bin", "assets", "lib", "libexec", "share", "host"):
        if not (source / name).exists():
            continue
        target = root / name
        if target.exists():
            target.rmdir()  # Only an empty initialization directory may be replaced.
        target.symlink_to(source / name, target_is_directory=True)
    for name in ("package-info", "SHA256SUMS"):
        if (source / name).is_file():
            shutil.copy2(source / name, root / name)
    if (source / "config.toml").is_file():
        linux = tomllib.loads((source / "config.toml").read_text()).get("linux")
        if linux is not None:
            # Keep the prepared mapping and actual runtime/profile path while
            # retaining this section's fresh credentials and other settings.
            with (root / "config.toml").open("a") as configuration:
                configuration.write("\n[linux]\n")
                for key, value in linux.items():
                    configuration.write(f"{json.dumps(key)} = {json.dumps(value)}\n")


def owned_processes(root: Path) -> list[dict]:
    """Remember live processes named by this instance before invoking stop."""
    if __package__:
        from .installed_host_smoke import _pid_alive, _process_start_token
    else:
        from installed_host_smoke import _pid_alive, _process_start_token

    processes = []
    for pattern in ("agents/*/container.pid", "agents/*/vm.pid", "data/proxy-process.json",
                    "data/coord/nats/process.json"):
        for path in root.glob(pattern):
            content = path.read_text()
            pid = json.loads(content)["pid"] if path.suffix == ".json" else int(content.strip())
            if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
                raise ValueError(f"invalid owned process PID in {path}")
            if _pid_alive(pid):
                token = _process_start_token(pid)
                if token is None:
                    raise ValueError(f"cannot observe owned process start identity: {path}")
                processes.append({"pid": pid, "start_token": token})
    return processes


def surviving_processes(processes: list[dict]) -> list[str]:
    if __package__:
        from .installed_host_smoke import _pid_alive, _process_start_token
    else:
        from installed_host_smoke import _pid_alive, _process_start_token

    failures = []
    for row in processes:
        if _pid_alive(row["pid"]):
            current = _process_start_token(row["pid"])
            if current is None:
                failures.append(f"cannot verify owned process {row['pid']} stopped")
            elif current == row["start_token"]:
                failures.append(f"owned process {row['pid']} is still live")
    return failures


def cleanup_instance(cli: Path, root: Path, *, owner: bool = False) -> list[str]:
    """Stop only this section's agents/proxy and report surviving owned state."""
    env = os.environ.copy()
    env.update(SAFEYOLO_CONFIG_DIR=str(root), SAFEYOLO_LOGS_DIR=str(root / "logs"),
               SAFEYOLO_DANGEROUSLY_ALLOW_ROOT="1",
               SAFEYOLO_COORD_DATA_DIR=str(root / "data/coord"),
               SAFEYOLO_SUBNET_BASE="76" if owner else "75")
    failures = []
    try:
        processes = owned_processes(root)
    except (OSError, ValueError, KeyError) as exc:
        failures.append(f"owned process inspection: {exc}")
        processes = []
    if (root / "config.toml").is_file():
        agents = ("bbowner",) if owner else ("bbtest", "bbpeer")
        for agent in agents:
            if (root / "agents" / agent).is_dir():
                try:
                    result = subprocess.run([str(cli), "--instance-dir", str(root), "--json", "agent", "stop", agent], env=env,
                                            capture_output=True, timeout=60, check=False)
                    if result.returncode:
                        failures.append(f"agent stop {agent} exited {result.returncode}")
                except (OSError, subprocess.SubprocessError) as exc:
                    failures.append(f"agent stop {agent}: {exc}")
        try:
            result = subprocess.run([str(cli), "--instance-dir", str(root), "--json", "stop"], env=env, capture_output=True,
                                    timeout=60, check=False)
            if result.returncode:
                failures.append(f"proxy stop exited {result.returncode}")
        except (OSError, subprocess.SubprocessError) as exc:
            failures.append(f"proxy stop: {exc}")
    for pattern in (
        # Native stop retains the inactive proxy identity receipt. The owned
        # process snapshot above checks that it stopped even if the file goes.
        "agents/*/container.pid", "agents/*/vm.pid",
        "data/ready.json", "data/proxy.pid", "data/sockets/*/proxy.sock", "agents/*/proxy/proxy.sock",
        "data/coord/nats/process.json", "sinkhole.pid", "native-parent.pid",
    ):
        failures.extend(str(path) for path in root.glob(pattern))
    failures.extend(surviving_processes(processes))
    return failures


def run_sections(lane: str, sections: tuple[str, ...], checkout: Path, revision: str,
                 directory: Path, artifacts: Path, *, operator_journey: bool = False,
                 prepared_config: Path | None = None, listener_restart: bool = False,
                 boundary_admin_port: int | None = None, boundary_upstream_port: int | None = None,
                 boundary_nats_client_port: int | None = None, boundary_nats_monitor_port: int | None = None) -> int:
    """Prepare once; continue after a failed assertion only after owned cleanup."""
    source = prepared_config or directory / "prepared"
    env = os.environ.copy()
    for name in ("SAFEYOLO_RUST_PROXY", "SAFEYOLO_PYTHON_SOURCE", "SAFEYOLO_PDP_DIR",
                 "SAFEYOLO_TEST_CERT_DIR", "SAFEYOLO_TEST_KEY_DIR"):
        env.pop(name, None)
    env.update(SAFEYOLO_CONFIG_DIR=str(source), SAFEYOLO_LOGS_DIR=str(source / "logs"),
               SAFEYOLO_COORD_DATA_DIR=str(source / "data/coord"),
               SAFEYOLO_NATS_TEST_INSTANCE=uuid.uuid4().hex, CARGO_BUILD_JOBS="1")
    run_id = uuid.uuid4().hex
    env["SAFEYOLO_BLACKBOX_RUN_ID"] = run_id
    env["SAFEYOLO_BLACKBOX_LANE"] = lane
    report = {"source_revision": revision, "lane": lane, "run_id": run_id,
              "selected_sections": list(sections), "preparation": {}, "sections": []}
    report["controller"] = controller_identity()
    if listener_restart:
        report["isolation_selection"] = "listener-restart"
    artifacts.mkdir(parents=True, exist_ok=True)
    report_path = artifacts / "installed-sections.json"

    def save():
        report["controls"] = authority_controls(report)
        report_path.write_text(json.dumps(report, indent=2) + "\n")

    save()
    try:
        if prepared_config is None:
            prepared = subprocess.run(
                [str(REPOSITORY / "tests/blackbox/run-lane.sh"), lane,
                 "--install-checkout", str(checkout), "--prepare-only"],
                cwd=REPOSITORY, env=env, check=False,
            )
            preparation_exit = prepared.returncode
        else:
            # The package wrapper already installed and verified these inputs.
            # Do not call the source installer or resolve the guest tag again.
            preparation_exit = 0
    except (OSError, subprocess.SubprocessError) as exc:
        report["preparation"] = {"exit": 2, "error": str(exc), "config_dir": str(source)}
        save()
        return 2
    report["preparation"] = {"exit": preparation_exit, "config_dir": str(source),
                             "reused_installation": prepared_config is not None}
    save()
    if preparation_exit:
        print(f"Product preparation failed (exit {preparation_exit}); no sections ran")
        return 2
    cli = source / "bin/safeyolo"
    env["PATH"] = os.pathsep.join((str(source / "bin"), str(source / "libexec"),
                                  str(REPOSITORY / ".venv/bin"), env["PATH"]))
    env["PYTHONPATH"] = os.pathsep.join((str(REPOSITORY / "tests/reference"), str(REPOSITORY)))
    if prepared_config is None:
        env["SAFEYOLO_BLACKBOX_INSTALL_CHECKOUT"] = str(checkout)
    else:
        env.pop("SAFEYOLO_BLACKBOX_INSTALL_CHECKOUT", None)
    env["SAFEYOLO_BLACKBOX_PREPARED_CONFIG_DIR"] = str(source)
    env["SAFEYOLO_PLATFORM_ASSETS"] = str(source / "share")
    # All sections use the prepared installation, including supplied bundles.
    env["SAFEYOLO_NATIVE_CLI"] = str(cli)
    if lane in {"systrap", "kvm"}:
        env["SAFEYOLO_RUNSC_PLATFORM"] = lane
    else:
        env.pop("SAFEYOLO_RUNSC_PLATFORM", None)
    overall = 0
    for section in sections:
        instance = directory / BOUNDARY_INSTANCE_NAMES.get(section, section)
        section_artifacts = artifacts / section
        section_env = dict(env, SAFEYOLO_TEST_CONFIG_DIR=str(instance), SAFEYOLO_TEST_AGENT="bbtest",
                           SAFEYOLO_BLACKBOX_SECTION_RUN="1",
                           SAFEYOLO_BLACKBOX_ARTIFACTS_DIR=str(section_artifacts),
                           SAFEYOLO_COORD_DATA_DIR=str(instance / "data/coord"),
                           SAFEYOLO_NATS_TEST_INSTANCE=uuid.uuid4().hex,
                           SAFEYOLO_LIFECYCLE_OWNER_CONFIG_DIR=str(directory / "lifecycle-owner"),
                           SAFEYOLO_LIFECYCLE_SOURCE_CONFIG_DIR=str(source))
        section_artifacts.mkdir(parents=True, exist_ok=True)
        args = [str(REPOSITORY / "tests/blackbox/run-tests.sh"), "--expect-platform", lane,
                "--proxy-impl", "rust"]
        if section != "isolation":
            args += ["--" + section]
        elif listener_restart:
            args += ["--listener-restart"]
        if section == "access" and operator_journey:
            args += ["--operator-journey"]
        if section in {"ingress", "workloads", "access", "lifecycle"}:
            args += ["--install-commit", revision]
        if section == "continuity":
            args = [str(REPOSITORY / ".venv/bin/python"),
                    str(REPOSITORY / "tests/blackbox/installed_state_transition.py"),
                    "--native", "--cli", str(cli), "--install-commit", revision,
                    "--state-parent", str(directory), "--config-dir", str(instance),
                    "--prepared-config", str(source),
                    "--output", str(section_artifacts / "installed-continuity.json")]
            if lane == "vz":
                args += ["--origin-bind", "127.0.0.1", "--http-port", "46373",
                         "--https-port", "46374", "--oauth-port", "46375",
                         "--admin-port", "46371", "--nats-client-port", "46370",
                         "--nats-monitor-port", "46372"]
        if section in {"peer-support", "shared-approvals"}:
            args = [str(REPOSITORY / ".venv/bin/python"), "-m", "tests.blackbox.installed_authority",
                    "--section", section, "--prepared-config", str(source), "--instance-dir", str(instance),
                    "--revision", revision, "--output", str(section_artifacts)]
        if section == "provider":
            args = [str(REPOSITORY / ".venv/bin/python"), "-m", "tests.blackbox.installed_provider",
                    "--prepared-config", str(source), "--instance-dir", str(instance), "--revision", revision,
                    "--output", str(section_artifacts), "--admin-port", "0"]
        if section == "federation":
            args = [str(REPOSITORY / ".venv/bin/python"), "-m", "tests.blackbox.installed_federation",
                    "--prepared-config", str(source), "--instance-dir", str(instance), "--revision", revision,
                    "--output", str(section_artifacts)]
        if section == "claude":
            # The operator prepares the subscription in this dedicated host
            # instance. Never copy its encrypted store into another instance.
            instance = source
            args = [str(REPOSITORY / ".venv/bin/python"),
                    str(REPOSITORY / "tests/blackbox/claude_smoke.py"),
                    "--instance-dir", str(source), "--workspace", str(directory / "claude-workspace"),
                    "--credential", os.environ.get("SAFEYOLO_CLAUDE_SMOKE_CREDENTIAL", ""),
                    "--output", str(section_artifacts / "claude-smoke.json")]
        if section in BOUNDARY_SECTIONS:
            # This is the invocation's freshly created state parent. Mapped
            # job UIDs must traverse it; individual credential files stay private.
            directory.chmod(0o755)
            args = [str(REPOSITORY / ".venv/bin/python"),
                    str(REPOSITORY / "tests/blackbox/installed_boundaries.py"),
                    "--section", section, "--lane", lane, "--prepared-config", str(source),
                    "--instance-dir", str(instance), "--revision", revision, "--output", str(section_artifacts)]
            for option, port in (("--admin-port", boundary_admin_port),
                                 ("--upstream-port", boundary_upstream_port),
                                 ("--nats-client-port", boundary_nats_client_port),
                                 ("--nats-monitor-port", boundary_nats_monitor_port)):
                if port is not None:
                    args += [option, str(port)]
        print(f"=== Installed {section}: {instance} ===", flush=True)
        error = None
        claude_cleanup = None
        try:
            if lane == "kvm":
                # Device ACLs can be replaced between sections. Reuse the
                # existing granted UIDs without reinstalling prepared inputs.
                subprocess.run(
                    [str(REPOSITORY / "tests/blackbox/run-lane.sh"), lane,
                     "--install-checkout", str(checkout), "--prepare-kvm-only"],
                    cwd=REPOSITORY, env=section_env, check=True,
                )
            result = subprocess.run(args, cwd=REPOSITORY, env=section_env, check=False)
            section_exit = result.returncode
        except (OSError, subprocess.SubprocessError) as exc:
            error = str(exc)
            section_exit = 2
        finally:
            # The Claude instrument checks a dedicated instance before taking
            # ownership and performs its own cleanup, including on failure.
            failures = [] if section == "claude" else cleanup_instance(cli, instance)
            if section == "claude":
                try:
                    claude_report = json.loads((section_artifacts / "claude-smoke.json").read_bytes())
                    failures = claude_report.get("cleanup_failures", [])
                    claude_cleanup = claude_report.get("cleanup") or "not-started"
                except (OSError, ValueError):
                    failures = ["Claude section did not retain its cleanup result"]
            if section == "lifecycle":
                failures += cleanup_instance(cli, directory / "lifecycle-owner", owner=True)
            if section in BOUNDARY_SECTIONS:
                try:
                    boundary = json.loads((section_artifacts / "boundary-result.json").read_bytes())
                    failures += boundary["cleanup_failures"]
                except (OSError, ValueError, KeyError):
                    failures.append("boundary runner did not retain its cleanup result")
        continuity_result = None
        if section == "continuity":
            try:
                retained = json.loads((section_artifacts / "installed-continuity.json").read_bytes())
                if not isinstance(retained, dict) or retained.get("cleanup") not in {"stopped", "failed"}:
                    raise ValueError("continuity cleanup result is missing or malformed")
                continuity_result = {key: retained[key] for key in
                                     ("result", "error", "error_type", "cleanup", "cleanup_failures", "runtime_markers")
                                     if key in retained}
                failures += retained.get("cleanup_failures", [])
                if retained.get("cleanup") == "failed" and not retained.get("cleanup_failures"):
                    failures.append("continuity reported an owned cleanup failure")
            except (OSError, ValueError, TypeError):
                continuity_result = {"observation_error": "continuity did not retain its cleanup result"}
                if section_exit == 0:
                    section_exit = 2
        if section != "continuity" and section_exit == INNER_CLEANUP_FAILURE_EXIT:
            # An inner stop can remove its markers while leaving a process
            # live. A later empty inspection cannot clear that known failure.
            failures.insert(0, "section runner reported an owned cleanup failure")
            section_exit = 2
        row = {"section": section, "config_dir": str(instance), "prepared_config_dir": str(source),
               "exit": section_exit, "result": "cleanup_failure" if failures else
               "passed" if section_exit == 0 else
               "assertion_failure" if section_exit == 1 else "preparation_failure",
               "cleanup": "failed" if failures else claude_cleanup or "stopped", "cleanup_failures": failures}
        if error is not None:
            row["error"] = error
        if continuity_result is not None:
            row["continuity"] = continuity_result
        if section != "claude":
            if section == "isolation" and not failures:
                # Observers and canaries remain outside the guest's mounts.
                # Export their reports only after the owned guest has stopped.
                for phase in ("guest-agent", "guest-root"):
                    observation = instance / "data" / f"containment-{phase}.json"
                    if observation.is_file():
                        try:
                            shutil.copy2(observation, section_artifacts / observation.name)
                        except OSError as exc:
                            section_exit = 2
                            row.update(exit=2, result="preparation_failure", error=f"containment report export: {exc}")
            row["execution"] = section_execution(section_artifacts, section, lane, run_id,
                                                  listener_restart=listener_restart and section == "isolation")
            if section_exit == 0 and not row["execution"]["complete"]:
                section_exit = 2
                row["exit"] = 2
                if not failures:
                    row["result"] = "incomplete"
            stages = {stage for phase in row["execution"]["phases"] for stage in phase.get("failed_stages", [])}
            if not failures and stages:
                row["result"] = ("cleanup_failure" if "teardown" in stages else
                                 "preparation_failure" if "setup" in stages else "assertion_failure")
        report["sections"].append(row)
        save()
        if failures:
            print(f"Owned cleanup failed for {section}: {failures}; remaining sections did not run")
            return 2
        if section_exit:
            overall = max(overall, 1 if section_exit == 1 else 2)
    return overall


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lane", choices=SECTIONS)
    parser.add_argument("--section", action="append", choices=sorted(
        {s for v in (*SECTIONS.values(), *OPTIONAL_SECTIONS.values()) for s in v}))
    parser.add_argument("--operator-journey", action="store_true",
                        help="Extend the selected systrap or VZ access section with terminal, desktop and restart observations")
    parser.add_argument("--listener-restart", action="store_true",
                        help="Run only live-host-listener and same-running-guest proxy restart controls in the isolation section")
    parser.add_argument("--install-commit", help="exact commit; defaults to the prepared package's source or the install checkout's HEAD")
    parser.add_argument("--install-checkout", type=Path, default=REPOSITORY)
    parser.add_argument("--prepared-config", type=Path,
                        help="Reuse an installed native package instead of installing source; the test checkout may differ from its source revision")
    parser.add_argument("--boundary-admin-port", type=int,
                        help="Boundary sections' admin port (default: VZ 46371, Linux ephemeral)")
    parser.add_argument("--boundary-upstream-port", type=int,
                        help="Boundary sections' receiver/upstream port (default: VZ 46373, Linux ephemeral)")
    parser.add_argument("--boundary-nats-client-port", type=int,
                        help="Mount section's NATS client port (default: VZ 46370, Linux Coord default)")
    parser.add_argument("--boundary-nats-monitor-port", type=int,
                        help="Mount section's NATS monitor port (default: VZ 46372, Linux Coord default)")
    parser.add_argument("--artifacts", type=Path, default=Path(os.environ.get(
        "SAFEYOLO_BLACKBOX_ARTIFACTS_DIR", REPOSITORY / "tests/blackbox/artifacts")))
    args = parser.parse_args()
    checkout = args.install_checkout.resolve()
    prepared_config = args.prepared_config.resolve() if args.prepared_config else None
    if prepared_config is None:
        revision = subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip()
    else:
        if __package__:
            from .installed_host_smoke import SmokeError, _cli_identity
        else:
            from installed_host_smoke import SmokeError, _cli_identity
        try:
            revision = _cli_identity(prepared_config / "bin/safeyolo")["source_revision"]
        except SmokeError as exc:
            parser.error(str(exc))
    expected = args.install_commit or revision
    if re.fullmatch("[0-9a-f]{40}", expected) is None or revision != expected:
        parser.error("installation must contain the exact full selected commit")
    if prepared_config is None and subprocess.check_output(["git", "-C", str(checkout), "status", "--porcelain"], text=True).strip():
        parser.error("installed source checkout must be clean")
    sections = tuple(args.section or SECTIONS[args.lane])
    if any(section not in SECTIONS[args.lane] + OPTIONAL_SECTIONS[args.lane] for section in sections) or len(set(sections)) != len(sections):
        parser.error("sections must be distinct and supported by the selected lane")
    if "claude" in sections and (prepared_config is None or not os.environ.get("SAFEYOLO_CLAUDE_SMOKE_CREDENTIAL")):
        parser.error("--section claude requires --prepared-config and SAFEYOLO_CLAUDE_SMOKE_CREDENTIAL")
    if args.operator_journey and (args.lane not in {"systrap", "vz"} or sections != ("access",)):
        parser.error("--operator-journey requires systrap or vz --section access")
    if args.listener_restart and sections != ("isolation",):
        parser.error("--listener-restart requires --section isolation")
    # Keep downloaded/build inputs on disk-backed storage. Each invocation owns
    # a new parent; failed section logs remain available for diagnosis.
    # Short names leave room for delegated Linux job and VZ instance sockets.
    directory = Path(tempfile.mkdtemp(prefix="sy-", dir=Path(os.environ.get(
        "SAFEYOLO_BLACKBOX_STATE_PARENT", Path.home())))).resolve()
    print(f"Prepared product and section state: {directory}", flush=True)
    return run_sections(args.lane, sections, checkout, revision, directory, args.artifacts.resolve(),
                        operator_journey=args.operator_journey, prepared_config=prepared_config,
                        listener_restart=args.listener_restart,
                        boundary_admin_port=args.boundary_admin_port, boundary_upstream_port=args.boundary_upstream_port,
                        boundary_nats_client_port=args.boundary_nats_client_port,
                        boundary_nats_monitor_port=args.boundary_nats_monitor_port)


if __name__ == "__main__":
    # This bootstrap starts before run-lane.sh creates the test environment.
    # Reuse the checkout's stdlib process-identity helper in this parent only;
    # installed CLI subprocesses retain their isolated package imports.
    sys.path.insert(0, str(REPOSITORY / "tests/reference"))
    raise SystemExit(main())
