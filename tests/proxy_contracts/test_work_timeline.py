"""Work timelines through matching binaries; test edits require no Rust build."""

from __future__ import annotations

import json
import os
import re
import shlex
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlencode

import pytest
import tomlkit

from cli.tests import test_codex_coord_supervisor as structured
from tests.proxy_contracts.harness import child_process, request, wait_ready
from tests.proxy_contracts.test_gateway_provider import _provider_run, _subordinate_bases
from tests.proxy_contracts.test_native_coord_operator import terminal
from tests.proxy_contracts.test_native_policy_cli import AGENT_TOKEN, NativeInstance, native_inputs

coord_fixture = structured.coord_fixture

ROOM = "timeline"
ALICE = {"kind": "agent", "id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
BOB = {"kind": "agent", "id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
OPERATOR = {"kind": "operator", "id": "operator"}
POLICY = f"""[controls.network]
enabled=false
[agents.alice]
agent_id='{ALICE['id']}'
[agents.bob]
agent_id='{BOB['id']}'
[agents.outsider]
agent_id='ag-cccccccccccccccccccccccccccccccc'
"""


def cli(instance, *args):
    result = instance.cli("coord", *args)
    assert result.returncode == 0, (result.stdout, result.stderr)
    return json.loads(result.stdout)


def import_retained(root, retained, room_name):
    records = retained["records"]
    room_id = records[0]["room_id"]
    with sqlite3.connect(root / "data/coord/v0.db") as conn:
        conn.execute("INSERT INTO rooms VALUES(?,?,0)", (room_id, room_name))
        for work in records:
            document = json.dumps(work)
            conn.execute("INSERT INTO coord_work_revisions VALUES(?,?,?,?,?,'unknown','unknown',?,?)",
                         (work["work_id"], room_id, work["version"], document, "fixture-source",
                          f"retained-{work['work_id']}-{work['version']}", work["updated_at"]))
            conn.execute("INSERT INTO coord_work VALUES(?,?,?,?,?) ON CONFLICT(work_id) DO UPDATE SET "
                         "version=excluded.version,state=excluded.state,document_json=excluded.document_json",
                         (work["work_id"], room_id, work["version"], work["state"], document))


@pytest.fixture
def instance(tmp_path):
    # This boundary uses three host binaries and existing native state helpers.
    # It needs neither a guest package nor duplicate installed executable bytes.
    artifacts = native_inputs()[0]
    root = tmp_path / "instance"
    environment = dict(os.environ, SAFEYOLO_NATIVE_CONFIG_DIR=str(root),
                       SAFEYOLO_NATS_TEST_INSTANCE=f"timeline-{tmp_path.name}")
    initialized = subprocess.run([str(artifacts / "safeyolo"), "--instance-dir", str(root), "--json", "init"],
                                 capture_output=True, text=True, timeout=15, env=environment)
    assert initialized.returncode == 0, initialized.stderr
    (root / "bin").mkdir()
    for binary in ("safeyolo", "safeyolo-proxy", "safeyolo-coord"):
        (root / "bin" / binary).symlink_to(artifacts / binary)
    (root / "policy.toml").write_text(POLICY)
    (root / "data/agent_token").write_text(AGENT_TOKEN)
    with tempfile.TemporaryDirectory(prefix="timeline-", dir=os.environ.get("SAFEYOLO_TEST_SOCKET_DIR")) as sockets:
        paths = {name: str(Path(sockets) / f"{name}.sock") for name in ("alice", "bob", "outsider")}
        configuration = "admin_port=0\nflow_store_enabled=false\nagent_api_enabled=true\n"
        for name, path in paths.items():
            configuration += f"[[listeners]]\nagent_id='{name}'\nsocket_path='{path}'\n"
        (root / "config.toml").write_text(configuration)
        with child_process([str(root / "bin/safeyolo-proxy"), "--config", str(root / "config.toml")],
                           root, environment) as process:
            wait_ready(process, [root / "data/ready.json", *map(Path, paths.values())], root / "process.log",
                       readiness_file=root / "data/ready.json", expected_backend="rust-m2")
            instance = NativeInstance(root, process, paths, environment)
            start = ["start"]
            if binary := os.environ.get("SAFEYOLO_COORD_NATS_BINARY"):
                start += ["--binary", binary]
            cli(instance, *start)
            try:
                cli(instance, "room", "create", ROOM)
                for name in ("alice", "bob"):
                    cli(instance, "grant", ROOM, name)
                yield instance
            finally:
                cli(instance, "stop")


def api(instance, agent, work, *, room=ROOM, **query):
    return instance.agent_api(agent, f"/api/coord/rooms/{room}/work?" + urlencode({"work_id": work, **query}))


def read_with_participant_observation(instance, agent, work):
    # The Work read can succeed while the optional write reports unavailable.
    # Retry only that explicit result, never a silently missing observation.
    for _ in range(10):
        access = api(instance, agent, work["work_id"])
        assert access["version"] == work["version"]
        if "participant_observation" not in access:
            return
        assert access["participant_observation"]["status"] == "unavailable", access["participant_observation"]
        time.sleep(0.02)
    pytest.fail(f"Participant observation stayed unavailable: {access['participant_observation']}")


def mutation(instance, agent, action, work, **extra):
    body = {"action": action, "work_id": work["work_id"],
            "expected_version": work["version"], "expected_generation": work["claim_generation"],
            "operation_id": f"{action}-{work['work_id']}-{work['version']}", **extra}
    return instance.agent_api(agent, f"/api/coord/rooms/{ROOM}/work", method="POST", body=body)["work"]


def create(instance):
    return cli(instance, "work", "create", ROOM, "private-prompt-marker",
               "--assignee", json.dumps(ALICE), "--operation-id", "create-timeline")["work"]


def stored_counts(instance):
    with sqlite3.connect(instance.root / "data/coord/v0.db") as conn:
        return tuple(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                     for table in ("coord_work_revisions", "coord_attention_edges", "coord_work_access"))


def mcp(instance, name, arguments):
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": name, "arguments": arguments}}
    result = subprocess.run([str(instance.root / "bin/safeyolo-coord"), "mcp"],
                            input=json.dumps(message) + "\n", capture_output=True, text=True, timeout=15,
                            env=dict(instance.environment, SAFEYOLO_COORD_SOCKET=instance.paths["alice"],
                                     SAFEYOLO_COORD_TOKEN_PATH=str(instance.root / "data/agent_token")))
    assert result.returncode == 0, result.stderr
    response = json.loads(result.stdout)["result"]
    assert not response["isError"], response
    return response["structuredContent"]


@pytest.fixture
def binary(instance):
    return instance.root / "bin/safeyolo-coord"


def wrapper(instance, fixture, *, paused=False, harness="codex", rooms=(ROOM,)):
    _coord, env, config, _state, script, capture = fixture
    env.update(SAFEYOLO_COORD_SOCKET=instance.paths["alice"],
               SAFEYOLO_COORD_TOKEN_PATH=str(instance.root / "data/agent_token"))
    settings = json.loads(config.read_text())
    settings.update(agent_name="alice", rooms=list(rooms), coordinators=["bob"], native_work=True, harness=harness)
    config.write_text(json.dumps(settings))
    binary = instance.root / "bin/safeyolo-coord"
    if harness == "claude":
        structured.claude_harness(fixture, binary, terminal=False)
    else:
        structured.harness_script(script, binary, capture, paused=paused, terminal=False, pi=harness == "pi")
    return ["--provider", "fixture", "--model", "fixture"] if harness == "pi" else []


def report(instance, agent, room, observation, *, expected=200):
    return instance.agent_api(agent, f"/api/coord/rooms/{room}/work", method="POST",
                              body={"action": "observe_supervisor", "observation": observation}, status=expected)


@contextmanager
def host_wrapper(instance, fixture, monkeypatch, *, rooms=(ROOM,), paused=False):
    """Real host launcher/dispatcher and guest cleanup, with controlled runsc.

    The existing owned namespace fixture supplies runtime identity. Only its
    transport maps guest paths into the isolated harness home; no VM or model
    execution is claimed by this deterministic boundary test.
    """
    wrapper(instance, fixture, rooms=rooms, paused=paused)
    _coord, env, config, _state, script, capture = fixture
    if paused:
        script.write_text(script.read_text().replace("time.sleep(30)\n", '''child=subprocess.Popen([sys.executable,"-c","import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(60)"],start_new_session=True)
(root/("tool-"+str(os.getpid()))).write_text(str(child.pid))
time.sleep(30)
'''))
    settings = json.loads(config.read_text())
    settings.update(coordinators=["outsider"], backoff_initial_seconds=5, backoff_max_seconds=5)
    home = Path(env["HOME"])
    (home / ".safeyolo").mkdir()
    (home / ".safeyolo/coord-supervisor.json").write_text(json.dumps(settings))
    binary = instance.root / "bin/safeyolo-coord"
    launcher = home / "harness-launcher"
    launcher.write_text(f'#!/bin/sh\nexec {shlex.quote(str(binary))} harness-exec -- "$@"\n')
    launcher.chmod(0o755)
    with _provider_run(instance.root, monkeypatch, name="alice"):
        env.update({key: os.environ[key] for key in ("FAKE_RUN_ID", "SAFEYOLO_RUNSC_ROOT")})
        env.update(SAFEYOLO_NATIVE_CONFIG_DIR=str(instance.root), SAFEYOLO_CONFIG_DIR=str(instance.root))
        env["PATH"] = str(instance.root / "bin") + os.pathsep + env["PATH"]
        directory = instance.root / "agents/alice"
        (directory / "proxy").mkdir()
        (directory / "proxy/proxy.sock").symlink_to(instance.paths["alice"])
        context = directory / "config-share/host-launch-context.json"
        generation = json.loads(context.read_text())["generation"]
        context.write_text(json.dumps({"generation": generation, "agent_id": ALICE["id"]}))
        runsc = instance.root / "bin/runsc"
        runsc.write_text(f'''#!{sys.executable}
import json,os,sys
if sys.argv[3] == "state":
    print(json.dumps({{"id":os.environ["FAKE_RUN_ID"],"status":"running"}}))
elif sys.argv[3] == "exec":
    # This seam has no guest /etc: retain the fixture HOME and proxy environment.
    command=sys.argv[-1].split("fi; ",1)[-1].replace("/home/agent/.safeyolo/safeyolo-coord",{str(binary)!r})
    command=command.replace("/home/agent/.safeyolo-command",{str(launcher)!r})
    os.execv("/bin/sh",["sh","-c",command])
else:
    sys.exit(2)
''')
        runsc.chmod(0o755)
        config_path = instance.root / "config.toml"
        native = tomlkit.parse(config_path.read_text())
        uid_base, gid_base = _subordinate_bases()
        native["linux"] = {"host_uid": os.getuid(), "host_gid": os.getgid(),
                           "uid_base": uid_base, "gid_base": gid_base,
                           "runsc": str(runsc), "runsc_origin": "system"}
        config_path.write_text(tomlkit.dumps(native))
        record = {"agent_id": ALICE["id"], "name": "alice", "launch_id": "launch-host-fixture",
                  "launcher": {"kind": "supervisor"}, "state": "starting", "command": "guest harness",
                  "supervisor_origin": "host", "coord_supervisor_config": settings,
                  "confirm_fresh_identity": True, "harness_args": []}
        launch = directory / "current-launch.json"
        launch.write_text(json.dumps(record))
        state = directory / "coord-supervisor-state.json"
        log = directory / "host.log"
        with log.open("w") as output:
            process = subprocess.Popen(["/usr/bin/setpriv", "--inh-caps=-all", "--ambient-caps=-all",
                                        str(instance.root / "bin/safeyolo"), "--instance-dir", str(instance.root),
                                        "agent", "entrypoint", "alice", record["launch_id"]],
                                       env=env, stdout=output, stderr=subprocess.STDOUT)
            try:
                yield process, state, launch, capture, log
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=40)


@pytest.mark.skipif(sys.platform != "linux", reason="owned Linux transport fixture")
@pytest.mark.parametrize("private", [False, True])
def test_host_capacity(instance, coord_fixture, monkeypatch, private):
    source_room = "host-private" if private else ROOM
    if private:
        cli(instance, "room", "create", source_room)
        cli(instance, "grant", source_room, "alice")
    cli(instance, "grant", source_room, "outsider")
    first = cli(instance, "work", "create", source_room, "private-blocker-marker", "--assignee", json.dumps(ALICE),
                "--operation-id", "host-first")["work"]
    # Keep fourteen genuine message assignments alongside one native action.
    # Their unresolved state makes capacity real without fabricating a checkpoint.
    for index in range(14):
        instance.agent_api("outsider", f"/api/coord/rooms/{source_room}/send", method="POST",
                           body={"body":f"TASK target=https://example.test/{index} assignee=alice\n\nRetain assigned work.",
                                 "notify":["alice"], "operation_id":f"host-task-{index}"})
    with host_wrapper(instance, coord_fixture, monkeypatch, rooms=(ROOM, source_room) if private else (ROOM,)) as (process, state, _launch, _capture, log):
        structured.until(lambda: state.is_file() and json.loads(state.read_text()).get("invocation", {}).get("observation", {}).get("finished_at") is not None, timeout=15)
        original = json.loads(state.read_text())["invocation"]["observation"]
        assert "CapEff:\t0000000000000000" in Path(f"/proc/{process.pid}/status").read_text()
        work = create(instance)
        work = cli(instance, "work", "set-requirements", ROOM, work["work_id"],
                   "--expected-version", str(work["version"]), "--expected-generation", "0",
                   "--expected-requirements-version", "0", "--authorities", json.dumps([OPERATOR]),
                   "--deciders", json.dumps([ALICE]), "--independent", "false", "--reason", "host capacity",
                   "--operation-id", "host-capacity-policy")["work"]
        work = mutation(instance, "alice", "claim", work)
        work = mutation(instance, "alice", "publish_output", work, expected_target_generation=0,
                        target_ref="opaque:host-capacity", execution_outcome="succeeded", summary="fixture")
        def decision():
            assert process.poll() is None, log.read_text()
            timeline = api(instance, "bob", work["work_id"], timeline="true")
            return timeline if any(isinstance(p["cause"],dict) and p["cause"]["status"]=="observed" for p in timeline["pending"]) else None
        structured.until(decision, timeout=15)
        timeline = decision()
        delayed = next(p for p in timeline["pending"] if isinstance(p["cause"],dict) and p["cause"]["status"]=="observed")
        cause = delayed["cause"]
        assert cause["status"] == "observed" and cause["kind"] == "checkpoint_capacity"
        assert cause["clock"] == "coord_host_unix_ms"
        assert cause["at"] >= delayed["ready_at"]
        assert cause["blocking_invocation_id"] == (None if private else original["id"])
        assert cause["blocking_work"] == (None if private else {"room_name":ROOM,"work_id":first["work_id"]})
        if private:
            assert first["work_id"] not in json.dumps(timeline) and original["id"] not in json.dumps(timeline)
            instance.agent_api("bob", f"/api/coord/rooms/{source_room}/work?work_id={first['work_id']}&timeline=true", status=404)
        else:
            with terminal(instance, ["coord","work","timeline",ROOM]) as (viewer, master, until):
                menu = until(b"Select a row,")
                line = next(line for line in menu.splitlines() if b"private-prompt-marker" in line)
                number = re.match(rb"(\d+)\s+",line).group(1)
                os.write(master,number+b"\n")
                detail = until(b"a GENERATION attempt")
                assert b"checkpoint_capacity" in detail
                os.write(master,b"b\n")
                blocker = until(b"a GENERATION attempt")
                assert first["work_id"].encode() in blocker
                os.write(master,b"q\n")
                assert viewer.wait(timeout=10)==0
        # Replaying the same public event data through the participant route
        # cannot manufacture another trusted event or change its first receipt.
        checkpoint = json.loads(state.read_text())["capacity_observation"]["report"]
        before = [e for e in timeline["events"] if e.get("observation", {}).get("kind")=="checkpoint_capacity" and e["observation"].get("trusted_scheduler")]
        report(instance,"alice",ROOM,checkpoint)
        after = api(instance,"bob",work["work_id"],timeline="true")
        assert [e for e in after["events"] if e.get("observation", {}).get("kind")=="checkpoint_capacity" and e["observation"].get("trusted_scheduler")] == before
    assert json.loads(state.read_text())["owned_process"] is None


@pytest.mark.skipif(sys.platform != "linux", reason="owned Linux transport fixture")
def test_host_restart(instance, coord_fixture, monkeypatch):
    work = create(instance)
    with host_wrapper(instance, coord_fixture, monkeypatch, paused=True) as (process,state,launch,capture,log):
        structured.until(lambda: state.is_file() and json.loads(state.read_text()).get("invocation",{}).get("observation",{}).get("startup_at") is not None, timeout=15)
        original = json.loads(state.read_text())["invocation"]["observation"]
        structured.until(lambda: list(capture.glob("tool-*")))
        tool = int(next(capture.glob("tool-*")).read_text())
        structured.until(lambda: any(tool == int(pid) for pid in json.loads(
            (Path(coord_fixture[1]["HOME"]) / ".safeyolo/coord-harness.json").read_text())["child"]["descendants"]))
        ready = cli(instance,"work","create",ROOM,"arrived while busy","--assignee",json.dumps(ALICE),"--operation-id","host-overlap")["work"]
        overlap = api(instance,"bob",ready["work_id"],timeline="true")["pending"][0]
        assert overlap["cause"] == "unknown"
        assert overlap["overlap"]["invocation_id"] == original["id"]
        assert overlap["overlap"]["status"] == "observed_interval_overlap"
        os.kill(json.loads(launch.read_text())["dispatcher_pid"],signal.SIGKILL)
        structured.until(lambda: len(list(capture.glob("prompt-*"))) == 2, timeout=20)
        assert structured.live_process_token(tool) is None
        assert process.poll() is None, log.read_text()
        history = api(instance,"bob",work["work_id"],timeline="true")
        interrupted = [e for e in history["events"] if e.get("observation",{}).get("kind")=="interrupted"]
        assert len(interrupted)==1 and interrupted[0]["observation"]["invocation_id"]==original["id"]
        assert interrupted[0]["observation"]["origin"]=="protected_host_supervisor"
        assert json.loads(launch.read_text())["restart_count"]==1
    assert json.loads(state.read_text())["owned_process"] is None


@pytest.mark.skipif(sys.platform != "linux", reason="the structured wrapper runs in a Linux guest")
@pytest.mark.parametrize("harness,boundary", [("codex", "turn.started"), ("pi", "agent_start"), ("claude", "system.init")])
def test_actual_wrapper_batch_replay_keeps_reports_separate_from_participant_access(instance, coord_fixture, harness, boundary):
    first = create(instance)
    second = cli(instance, "work", "create", ROOM, "private second prompt", "--assignee", json.dumps(ALICE),
                 "--operation-id", "second-batch-work")["work"]
    args = wrapper(instance, coord_fixture, harness=harness)
    result = structured.run(instance.root / "bin/safeyolo-coord", coord_fixture, *args)
    assert result.returncode != 0, "harness completion cannot complete native Work"
    checkpoint = json.loads(coord_fixture[3].read_text())["invocation"]
    assert checkpoint["observation"]["finish"] == "exit", result.stderr
    assert checkpoint["observation"]["finished_at"] is not None, result.stderr
    assert {d["action"]["work_id"] for d in checkpoint["actions"]} == {first["work_id"], second["work_id"]}
    # Work reports use a bounded, best-effort queue. Replay the completed
    # checkpoint before requiring its terminal event in the canonical timeline.
    replay = {"kind": "invocation", "invocation": checkpoint["observation"],
              "actions": [d["action"] for d in checkpoint["actions"]]}
    report(instance, "alice", ROOM, replay)
    observations = []
    for work in (first, second):
        timeline = api(instance, "bob", work["work_id"], timeline="true")
        assert timeline["pending"][0]["first_participant_access"] is None
        assert len(timeline["invocations"]) == 1
        assert timeline["invocations"][0]["invocation_id"] == checkpoint["observation"]["id"]
        events = [e for e in timeline["events"] if e["source"] == "supervisor"]
        assert {e["observation"]["kind"] for e in events} == {"prepared", "spawn", "harness_start", "exit"}, result.stderr
        assert next(e for e in events if e["observation"]["kind"] == "harness_start")["observation"]["boundary"] == boundary
        assert all(e["observation"]["trusted_scheduler"] is False for e in events)
        assert all(e["received_at"] >= e["at"] for e in events)
        assert cli(instance, "work", "timeline", ROOM, work["work_id"])["events"] == timeline["events"]
        encoded = json.dumps(timeline)
        assert "private second prompt" not in encoded and "fixture-thread" not in encoded
        assert "prompt-" not in encoded and "argv-" not in encoded
        observations.append(events)
    assert observations[0][0]["observation"]["invocation_id"] == observations[1][0]["observation"]["invocation_id"]
    before = api(instance, "bob", first["work_id"], timeline="true")
    report(instance, "alice", ROOM, replay)
    assert api(instance, "bob", first["work_id"], timeline="true")["events"] == before["events"]
    report(instance, "bob", ROOM, replay, expected=403)
    report(instance, "alice", ROOM, {**replay, "origin": "trusted_supervisor"}, expected=400)
    replay["invocation"]["spawned_at"] += 1
    report(instance, "alice", ROOM, replay, expected=409)
    read_with_participant_observation(instance, "alice", first)
    observed = api(instance, "bob", first["work_id"], timeline="true")["pending"][0]["first_participant_access"]
    assert observed is not None, "Successful observation did not retain the participant read"
    assert observed["operation"] == "read_work"
    assert observed["work_version"] == first["version"]
    assert api(instance, "bob", second["work_id"], timeline="true")["pending"][0]["first_participant_access"] is None


@pytest.mark.skipif(sys.platform != "linux", reason="the structured wrapper runs in a Linux guest")
@pytest.mark.parametrize("private_batch", [False, True])
def test_actual_wrapper_restart_busy_overlap_and_private_batch(instance, coord_fixture, private_batch):
    private = "private-supervisor"
    cli(instance, "room", "create", private)
    cli(instance, "grant", private, "alice")
    source_room = private if private_batch else ROOM
    hidden = cli(instance, "work", "create", source_room, "private blocker", "--assignee", json.dumps(ALICE),
                 "--operation-id", "private-busy-work")["work"]
    args = wrapper(instance, coord_fixture, paused=True, rooms=(ROOM, private))
    binary = instance.root / "bin/safeyolo-coord"
    _coord, env, config, state, _script, capture = coord_fixture
    command = [str(binary), "supervise", "--config", str(config), "--state", str(state), "--once", "--confirm-fresh-identity", "--", *args]
    process = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        structured.until(lambda: state.is_file() and json.loads(state.read_text()).get("invocation", {}).get("observation", {}).get("startup_at") is not None)
        checkpoint = json.loads(state.read_text())["invocation"]
        original = checkpoint["observation"]
        ready = create(instance)
        # Replay the actual startup checkpoint before requiring its canonical
        # overlap; the supervisor's bounded report queue is asynchronous.
        report(instance, "alice", source_room, {
            "kind": "invocation", "invocation": original,
            "actions": [delivery["action"] for delivery in checkpoint["actions"]],
        })
        # A visible ready action reveals no identity from a private running batch.
        timeline = api(instance, "bob", ready["work_id"], timeline="true")
        assert timeline["pending"][0]["cause"] == "unknown"
        if private_batch:
            assert timeline["pending"][0]["overlap"] is None
            assert hidden["work_id"] not in json.dumps(timeline) and original["id"] not in json.dumps(timeline)
            instance.agent_api("bob", f"/api/coord/rooms/{private}/work?work_id={hidden['work_id']}&timeline=true", status=404)
        else:
            assert timeline["pending"][0]["overlap"]["invocation_id"] == original["id"]
            assert timeline["pending"][0]["overlap"]["status"] == "reported_interval_overlap"
            assert "unverified" in timeline["pending"][0]["overlap"]["clock_alignment"]
        process.kill()
        process.communicate(timeout=5)
    finally:
        if process.poll() is None:
            process.terminate()
            process.communicate(timeout=5)
    # Recovery uses the preserved owned-process checkpoint. It does not infer a
    # native terminal result from either the killed process or its replacement.
    wrapper(instance, coord_fixture, rooms=(ROOM, private))
    resumed = structured.run(binary, coord_fixture, confirm_fresh_identity=False)
    assert resumed.returncode != 0
    saved = json.loads(state.read_text())
    assert saved["owned_process"] is None
    assert len(saved["native_in_flight"]) == 2
    history = api(instance, "alice", hidden["work_id"], room=source_room, timeline="true")
    interrupted = [e for e in history["events"] if e.get("observation", {}).get("kind") == "interrupted"]
    assert len(interrupted) == 1 and interrupted[0]["observation"]["invocation_id"] == original["id"]
    assert len(list(capture.glob("prompt-*"))) == 2
    # A busy invocation in the same readable room is an overlap, with unknown
    # cause. Direct reports still cannot promote the scheduling claim.
    visible = api(instance, "alice", ready["work_id"], timeline="true")
    assert visible["pending"][0]["cause"] == "unknown"


@pytest.mark.skipif(sys.platform != "linux", reason="the structured wrapper runs in a Linux guest")
def test_actual_wrapper_witnesses_specific_capacity_decision(instance, coord_fixture):
    for index in range(15):
        cli(instance, "work", "create", ROOM, f"batch {index}", "--assignee", json.dumps(ALICE),
            "--operation-id", f"capacity-batch-{index}")
    work = create(instance)
    work = cli(instance, "work", "set-requirements", ROOM, work["work_id"],
               "--expected-version", str(work["version"]), "--expected-generation", "0",
               "--expected-requirements-version", "0", "--authorities", json.dumps([OPERATOR]),
               "--deciders", json.dumps([ALICE]), "--independent", "false", "--reason", "capacity fixture",
               "--operation-id", "capacity-requirements")["work"]
    work = mutation(instance, "alice", "claim", work)
    work = mutation(instance, "alice", "publish_output", work, expected_target_generation=0,
                    target_ref="opaque:capacity", execution_outcome="succeeded", summary="fixture")
    wrapper(instance, coord_fixture)
    result = structured.run(instance.root / "bin/safeyolo-coord", coord_fixture)
    assert result.returncode != 0
    saved = json.loads(coord_fixture[3].read_text())
    deferred = saved["capacity_observation"]["report"]
    assert deferred["action"]["work_id"] == work["work_id"]
    assert len(saved["invocation"]["actions"]) == 16
    timeline = api(instance, "bob", work["work_id"], timeline="true")
    decisions = [e for e in timeline["events"] if e.get("observation", {}).get("kind") == "checkpoint_capacity"]
    assert len(decisions) == 1
    assert decisions[0]["action"] == deferred["action"]
    assert decisions[0]["observation"]["cause"] == "reported_decision"
    assert decisions[0]["observation"]["blocking_invocation_id"] is None
    assert decisions[0]["observation"]["blocking_work_id"] is None
    assert decisions[0]["observation"]["trusted_scheduler"] is False


@contextmanager
def restarted(instance):
    instance.process.terminate()
    assert instance.process.wait(timeout=15) == 0
    with child_process([str(instance.root / "bin/safeyolo-proxy"), "--config", str(instance.root / "config.toml")],
                       instance.root, instance.environment) as process:
        wait_ready(process, [instance.root / "data/ready.json", *map(Path, instance.paths.values())],
                   instance.root / "process.log", readiness_file=instance.root / "data/ready.json", expected_backend="rust-m2")
        yield NativeInstance(instance.root, process, instance.paths, instance.environment)


def test_real_handoff_review_restart_and_interface_agreement(instance):
    work = mutation(instance, "alice", "claim", create(instance))
    work = mutation(instance, "alice", "publish_output", work, expected_target_generation=0,
                    target_ref="opaque:private-artifact-marker", execution_outcome="succeeded", summary="first")
    work = mutation(instance, "alice", "complete", work)
    work = cli(instance, "work", "continue", ROOM, work["work_id"],
               "--expected-version", str(work["version"]), "--expected-generation", str(work["claim_generation"]),
               "--reason", "changed input", "--evidence-refs", '["proof:changed-input"]',
               "--operation-id", "continued-handoff")["work"]
    identifier = work["work_id"]
    before = stored_counts(instance)
    # These are genuine reads while the continued action is ready, not fixture
    # records labelled as reads. None can count as Alice's participant pickup.
    api(instance, "bob", identifier)
    api(instance, "alice", identifier, version=work["version"])
    cli(instance, "work", "show", ROOM, identifier)
    api(instance, "alice", identifier, actions="true")
    initial = api(instance, "alice", identifier, timeline="true")
    repeated = mcp(instance, "read_work_timeline", {"room_name": ROOM, "work_id": identifier})
    assert [e["event_id"] for e in repeated["events"]] == [e["event_id"] for e in initial["events"]]
    assert initial["pending"][0]["first_participant_access"] is None
    assert initial["pending"][0]["ready_at"] == work["continuation"]["selected_at"]
    assert stored_counts(instance) == before
    action = initial["pending"][0]["action"]
    instance.agent_api("alice", f"/api/coord/rooms/{ROOM}/work", method="POST",
                       body={"action": "receive_action", "work_id": identifier, "action_key": action["key"]})
    assert api(instance, "alice", identifier, timeline="true")["pending"][0]["first_participant_access"] is None
    read_with_participant_observation(instance, "alice", work)
    api(instance, "alice", identifier)
    observed = api(instance, "alice", identifier, timeline="true")
    assert observed["pending"][0]["first_participant_access"]["operation"] == "read_work"
    assert observed["pending"][0]["ready_to_access_ms"] >= 0
    assert observed["pending"][0]["observed_execution"] is None
    assert stored_counts(instance)[2] == before[2] + 1
    with restarted(instance) as live:
        after_restart = api(live, "alice", identifier, timeline="true")
        assert after_restart["pending"][0]["first_participant_access"] == observed["pending"][0]["first_participant_access"]
        api(live, "alice", identifier)
        assert stored_counts(live)[2] == before[2] + 1
        work = mutation(live, "alice", "publish_output", work, expected_target_generation=1,
                        target_ref="opaque:private-artifact-marker", execution_outcome="succeeded", summary="second")
        work = mutation(live, "alice", "complete", work)
        check = live.agent_api("alice", f"/api/coord/rooms/{ROOM}/work", method="POST", body={
            "action": "request_check", "subject": {"kind": "output", "work_id": identifier, "target_generation": 2},
            "criterion": "private-review-marker", "reviewer": BOB, "independent": True, "operation_id": "check-output2"})["work"]
        work = cli(live, "work", "set-requirements", ROOM, identifier,
                   "--expected-version", str(work["version"]), "--expected-generation", str(work["claim_generation"]),
                   "--expected-requirements-version", "0", "--authorities", json.dumps([OPERATOR]),
                   "--deciders", json.dumps([BOB]), "--independent", "true",
                   "--checks", json.dumps([{"work_id": check["work_id"], "version": 1}]),
                   "--reason", "select exact output check", "--operation-id", "requirements")["work"]
        check = mutation(live, "bob", "claim", check)
        check = mutation(live, "bob", "answer_check", check, verdict="approve", summary="independent controlled review")
        pending = api(live, "alice", identifier, timeline="true")["pending"]
        decision = next(wait for wait in pending if wait["action"]["kind"] == "decide_acceptance")
        assert decision["ready_at"] == check["check"]["answer"]["answered_at"]
        assert decision["open_age_ms"] >= 0
        work = mutation(live, "bob", "decide_acceptance", work, expected_requirements_version=1,
                        expected_target_generation=2, verdict="approve", summary="accepted output2")
        challenge = live.agent_api("alice", f"/api/coord/rooms/{ROOM}/work", method="POST", body={
            "action": "raise_challenge", "subject": {"kind": "output", "work_id": identifier, "target_generation": 2},
            "assertion": "private-challenge-marker", "grounds": "controlled projection boundary",
            "responder": BOB, "deciders": [OPERATOR], "independent": True, "operation_id": "challenge-output2"})["work"]
        challenge = mutation(live, "bob", "claim", challenge)
        challenge = mutation(live, "bob", "respond_challenge", challenge, summary="controlled response")
        pending = api(live, "alice", identifier, timeline="true")["pending"]
        disposition = next(wait for wait in pending if wait["action"]["kind"] == "resolve_challenge")
        assert disposition["ready_at"] == challenge["challenge"]["response"]["responded_at"]
        assert disposition["open_age_ms"] >= 0
        cli(live, "work", "resolve-challenge", ROOM, challenge["work_id"],
            "--expected-version", str(challenge["version"]), "--expected-generation", str(challenge["claim_generation"]),
            "--expected-response-version", str(challenge["challenge"]["response"]["work_version"]),
            "--decision", "dismissed", "--reason", "controlled disposition", "--operation-id", "dispose-output2")
        agent = api(live, "alice", identifier, timeline="true")
        operator = cli(live, "work", "timeline", ROOM, identifier)
        assert agent["current"]["acceptance_status"]["state"] == "accepted"
        assert [e["event_id"] for e in agent["events"]] == [e["event_id"] for e in operator["events"]]
        operations = {e["operation"] for e in agent["events"]}
        assert {"coord.work.publish_output", "coord.work.complete", "coord.work.continue",
                "coord.work.answer_check", "coord.work.decide_acceptance", "coord.work.respond_challenge",
                "coord.work.resolve_challenge", "read_work"} <= operations
        encoded = json.dumps(agent)
        assert not any(marker in encoded for marker in ("private-prompt-marker", "private-review-marker",
                                                        "private-artifact-marker", "private-challenge-marker"))
        assert any(e.get("facts", {}).get("subject", {}).get("reference", {}).get("target_generation") == 2 for e in agent["events"])
        counts = stored_counts(live)
        with terminal(live, ["coord", "work", "timeline", ROOM, identifier], columns=80) as (process, _, until):
            captured = until(b"Coverage: partial")
            assert b"Work timeline" in captured and identifier.encode() in captured
            assert b"accepted" in captured
            assert process.wait(timeout=10) == 0
        redirected = subprocess.run([str(live.root / "bin/safeyolo"), "--instance-dir", str(live.root),
                                     "coord", "work", "timeline", ROOM, identifier], input="", text=True,
                                    capture_output=True, timeout=15, env=live.environment)
        assert redirected.returncode == 0 and "Work timeline" in redirected.stdout
        help_result = live.cli("coord", "work", "timeline", "--help")
        assert help_result.returncode == 0 and "--after" in help_result.stdout and "unchanged" in help_result.stdout
        assert stored_counts(live) == counts


def test_paging_rechecks_access_and_failed_telemetry_preserves_work(instance):
    work = create(instance)
    identifier = work["work_id"]
    before = stored_counts(instance)
    # Fail only optional telemetry, after the normal current read has succeeded.
    with sqlite3.connect(instance.root / "data/coord/v0.db") as conn:
        conn.execute("CREATE TRIGGER test_access_failure BEFORE INSERT ON coord_work_access BEGIN SELECT RAISE(FAIL,'controlled observation failure'); END")
    result = api(instance, "alice", identifier)
    assert result["participant_observation"]["status"] == "unavailable"
    assert result["version"] == work["version"]
    with pytest.raises(pytest.fail.Exception, match="Participant observation stayed unavailable"):
        read_with_participant_observation(instance, "alice", work)
    assert stored_counts(instance) == before
    with sqlite3.connect(instance.root / "data/coord/v0.db") as conn:
        conn.execute("DROP TRIGGER test_access_failure")
    mutation(instance, "alice", "claim", work)
    first = api(instance, "bob", identifier, timeline="true", limit=1)
    assert first["next_after"] and len(first["events"]) == 1
    cli(instance, "revoke", ROOM, "bob", "--operation-id", "revoke-page-reader")
    for agent in ("bob", "outsider"):
        status, _, body = request(instance.paths[agent], "http://_safeyolo.proxy.internal/api/coord/rooms/"
                                  + ROOM + "/work?" + urlencode({"work_id": identifier, "timeline": "true", "after": first["next_after"]}),
                                  headers={"Authorization": f"Bearer {AGENT_TOKEN}"})
        assert status in (403, 404) and identifier.encode() not in body, body
    cli(instance, "grant", ROOM, "bob", "--operation-id", "restore-page-reader")
    second = api(instance, "bob", identifier, timeline="true", after=first["next_after"], limit=1)
    assert second["events"][0]["event_id"] != first["events"][0]["event_id"]
    assert second["observed_at"] == first["observed_at"]
    assert second["source"]["freshness"] == "cutoff"
    assert len(json.dumps(second).encode()) < 65536


@pytest.mark.skipif(not os.environ.get("SAFEYOLO_TIMELINE_HISTORICAL_INPUTS"),
                    reason="requires the assigned readable canonical PR1818 inputs")
@pytest.mark.parametrize("recorded_approval", [True, False])
def test_timeline_uses_current_verification_authority(instance, tmp_path, recorded_approval):
    retained = json.loads(Path(os.environ["SAFEYOLO_TIMELINE_HISTORICAL_INPUTS"]).read_text())
    # The second fixture variant has no approval, so stored review satisfaction
    # would incorrectly advertise a decision despite the new verification rule.
    if not recorded_approval:
        for work in retained["records"]:
            if work["work_id"] == retained["root_work_id"]:
                work["acceptance_decisions"] = []
    room = "retained"
    identifier = retained["root_work_id"]
    import_retained(instance.root, retained, room)
    cli(instance, "grant", room, "alice")
    before = api(instance, "alice", identifier, room=room)
    assert before["acceptance_status"]["state"] == ("accepted" if recorded_approval else "pending")
    initial = api(instance, "alice", identifier, room=room, timeline="true")
    assert any(p["action"]["kind"] == "decide_acceptance" for p in initial["pending"]) is not recorded_approval
    policy_path = instance.root / "policy.toml"
    policy = tomlkit.parse(policy_path.read_text())
    # The adopted service-shaped check is passive. Reading does not invoke it.
    policy["checks"] = {"verify": {
        "source_id": "owned-fixture", "meaning": "current verification requirement",
        "subject": "value", "result_type": "finding", "influences": ["hard_exclusion"],
        "implementation_version": "fixture-1", "configuration_version": "adopted-1", "max_age_seconds": 60,
        "source": {"kind": "service", "operation": {
            "gate_id": "bound", "service": "fixture", "capability": "invoke",
            "endpoint": "http://127.0.0.1:49123", "method": "POST", "path": "/verify",
            "effects": "passive", "mapping": "typed"},
            "limits": {"timeout_ms": 5000, "max_input_bytes": 32768, "max_output_bytes": 32768,
                       "max_concurrent": 1, "max_pending": 1, "max_cached": 0}}}}
    policy["work_bindings"] = [{
        "name": "verify", "room": room, "factory": "backlog", "boundary": "verify_output",
        "job": "verify", "input": "published_artifact", "on_failure": "hold",
        "require": {"op": "finding", "check": "verify"}}]
    policy_path.write_text(tomlkit.dumps(policy))
    with restarted(instance) as live:
        ordinary = api(live, "alice", identifier, room=room)
        assert ordinary["version"] == before["version"]
        status = ordinary["acceptance_status"]
        assert status["state"] == "pending" and status["reason"] == "required_review_unmet"
        agent = api(live, "alice", identifier, room=room, timeline="true")
        operator = cli(live, "work", "timeline", room, identifier)
        tool = mcp(live, "read_work_timeline", {"room_name": room, "work_id": identifier})
        (tmp_path / "policy-observation.json").write_text(json.dumps({
            "ordinary": status, "api": agent, "operator": operator, "mcp": tool}, indent=2))
        for timeline in (agent, operator, tool):
            assert timeline["current"]["acceptance_status"]["state"] == status["state"]
            assert timeline["current"]["acceptance_status"]["reason"] == status["reason"]
            assert not any(p["action"]["kind"] == "decide_acceptance" for p in timeline["pending"])
        with terminal(live, ["coord", "work", "timeline", room, identifier], columns=80) as (process, _, until):
            output = until(b"Coverage: partial")
            assert b"Current output acceptance: pending" in output
            assert b"required_review_unmet" in output
            assert process.wait(timeout=10) == 0
    # The stopped proxy cannot supply current policy. Preserve the recorded
    # acceptance and explain why it does not establish current authority.
    offline = cli(instance, "work", "timeline", room, identifier)
    shown = cli(instance, "work", "show", room, identifier)
    summary = offline["current"]["acceptance_status"]
    assert summary["state"] == "pending"
    assert summary["recorded_state"] == shown["acceptance_status"]["recorded_state"]
    assert summary["reason"] == shown["acceptance_status"]["reason"]
    assert not any(p["action"]["kind"] == "decide_acceptance" for p in offline["pending"])
    human = subprocess.run([str(instance.root / "bin/safeyolo"), "--instance-dir", str(instance.root),
                            "coord", "work", "timeline", room, identifier], input="", text=True,
                           capture_output=True, timeout=15, env=instance.environment)
    (tmp_path / "policy-human.txt").write_text(human.stdout)
    assert human.returncode == 0, human.stderr
    assert "Recorded output acceptance:" in human.stdout
    assert "current automatic authority has not been read" in human.stdout


@pytest.mark.skipif(not os.environ.get("SAFEYOLO_TIMELINE_HISTORICAL_INPUTS"),
                    reason="requires the assigned readable canonical PR1818 inputs")
def test_retained_pr1818_has_original_boundaries_and_honest_gaps(tmp_path):
    """An offline snapshot retains source identity without inventing receipts."""
    retained = json.loads(Path(os.environ["SAFEYOLO_TIMELINE_HISTORICAL_INPUTS"]).read_text())
    executable = native_inputs()[0] / "safeyolo"
    root = tmp_path / "historical"
    environment = dict(os.environ, SAFEYOLO_NATIVE_CONFIG_DIR=str(root))

    def command(*args):
        result = subprocess.run([str(executable), "--instance-dir", str(root), "--json", *args],
                                text=True, capture_output=True, timeout=15, env=environment)
        assert result.returncode == 0, (result.stdout, result.stderr)
        return json.loads(result.stdout)

    command("init")
    (root / "config.toml").write_text("admin_port=0\nflow_store_enabled=false\n")
    # This is an offline source snapshot, never a federated/running instance.
    (root / "data/instance_id").write_text(retained["origin_instance_id"])
    command("coord", "room", "list")
    import_retained(root, retained, retained["room_name"])
    result = command("coord", "work", "timeline", retained["room_name"], retained["root_work_id"])
    assert result["origin_instance_id"] == retained["origin_instance_id"]
    assert result["source"]["freshness"] == "stale"
    assert result["current"]["version"] == 87
    assert result["current"]["acceptance_status"]["state"] == "pending"
    assert result["current"]["acceptance_status"]["recorded_state"] == "accepted"
    assert result["coverage"]["root_revisions"]["complete"] is False
    assert all(event["source"] == "revision" for event in result["events"])
    publication = next(event for event in result["events"] if event["work_id"] == retained["root_work_id"]
                       and event["work_version"] == 85)
    continuation = next(event for event in result["events"] if event["work_id"] == retained["root_work_id"]
                        and event["work_version"] == 84)
    assert publication["facts"]["publication"]["reference"]["target_generation"] == 21
    assert continuation["facts"]["continuation"]["claim_generation"] == 21
    assert publication["at"] - continuation["at"] == 560449
    assert any(event.get("facts", {}).get("check_answer", {}).get("verdict") == "approve"
               for event in result["events"])
    assert not any(event.get("facts", {}).get("observed_execution") for event in result["events"])
