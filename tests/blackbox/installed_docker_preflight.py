#!/usr/bin/env python3
"""Probe nested Docker in one disposable installed Linux/systrap sandbox.

On an owned Linux host, supply a prepared installation, this source checkout,
and Python 3.11+ with tomlkit. Use a new output directory and a new root unless
--reuse-root is selected. A new instance also needs a free Admin port. Use
disk-backed paths with traversable parents. --nested-docker selects the
candidate's guest configuration; without it the driver records the default.
The guest installs Debian Docker packages through its normal proxy, attempts
one local daemon/pull/container and stops. --journey additionally runs the
Compose lifecycle, sandbox recovery and application-bound provider controls.
--gateway reuses the stopped qualified fixture for Docker management through
its provider route. It restores ephemeral guest tools, but does not repeat image
pulls or the application lifecycle. The single-container journey also checks
adjacent-operation refusal and live revocation against independent daemon reads.
--gateway-lifecycle adds the missing Compose lifecycle through that same route.
It seeds an owned loopback registry from the retained nested-notes image, then
pulls that image through the gateway before building and running the application.
The registry uses Python in that same image and stores blobs on provider disk.
Its container stops before the build. Failed mutations are retained without
replay. This does not repair or retry an earlier registry credential.
--gateway-lifecycle-resume RECEIPT continues only recovery and teardown from an
operator receipt for a stopped run that reached gateway-notes-recovered. It inspects the
same recreated containers and volume before starting any stopped container.
It records the recovery command's output and exit in the caller workspace,
separately from the native shell result. No pull, build or recreation is repeated.
With --gateway-recovery-receipt RECEIPT, it consumes the retained successful
client recovery instead of starting workloads or reading the application again.
The receipt must identify the same source receipt, workloads and saved data.
--gateway-failures-only retains the earlier management proof and runs only the
daemon, closed-port and stopped-provider failure controls with --gateway.
--application-resume RESULT continues a stopped --journey interrupted at
privileged-network. Supply its result.json and sibling notes-written.log with
--reuse-root, --journey and the retained --docker-data path. It inspects the
same image, containers and volume before starting the application, then runs
the remaining containment, lifecycle, provider and owned-origin checks.
It does not pull, build, rewrite the saved note or repeat management-gateway
proof. Old request IDs remain in the referenced result; new probes bind the
new sandbox run. A passed continuation does not establish recurring coverage.
--reuse-root continues this probe's stopped disposable instance and persistent
home. It temporarily selects --prepared-config's executable and guest inputs,
then restores the donor's input paths after stopping. It preserves unrelated
policy entries and registry approvals. The driver does not
approve or retry a failed operation in a reused instance. In a fresh journey,
the pinned public pull may consume one new canonical registry credential
approval for the owned notes run. The driver checks the offered run scope and
active grant before retrying that pull once. Other failures stop the journey.
Both pulls use one anonymous DockerHub bearer through Docker's RegistryToken
config field. The driver resolves the pinned Debian input's read challenge
through the guest proxy and CA. Token responses and config files stay private;
the driver removes them after the pull sequence, including on failure. Reports
retain only the input, issuer, service, read scope and Docker versions.
This operator fixture decision permits the current fingerprints at
registry-1.docker.io across ports, methods and paths for the current notes run.
Network and service controls still apply. Shared baseline credential policy
stays unchanged. The report retains the first refusal and canonical decision
separately.
Independent acceptance remains separate.

--recurring runs a fresh application journey followed by the scoped Docker API
controls, live revocation and daemon/provider failures. It uses owned allowed
and denied origins and retains named checkpoints. With a parent route for the
test origin, SAFEYOLO_DOCKER_ORIGIN_BIND selects an owned routable IPv4 address.
For a fresh instance, --docker-image-data copies a host-prepared image-only VFS
store into its new guest home. Supply a dedicated qualified input, not a donor's
Docker data root. Only image and vfs directories are copied; container, volume,
network and daemon credential state are excluded. The pinned base image must
still resolve through image inspect. This selection does not prove a public pull.
The explicit image input uses noninteractive host sudo and rsync to preserve
subordinate numeric ownership, hard links, modes, ACLs, xattrs and symlinks.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import shlex
import shutil
import subprocess
import threading
import uuid
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode, urlsplit
from urllib.request import parse_http_list, parse_keqv_list

import tomlkit

from tests.blackbox.execution_receipt import ProcedureReceipt
from tests.blackbox.guest_exec import guest_command_args
from tests.blackbox.installed_host_smoke import _agent_listeners, _native_config, _runtime_observation, _sha256
from tests.blackbox.installed_ingress import runsc_identity
from tests.blackbox.installed_lifecycle import running_guest
from tests.blackbox.installed_provider import (
    ParentObserver,
    capture_guest_command,
    checked,
    client_observation,
    wait_file,
)
from tests.blackbox.installed_sections import (
    copy_prepared_nats,
    owned_processes,
    prepare_native_instance,
    surviving_processes,
)

POLICY = '''[hosts."deb.debian.org"]
egress = "allow"
[hosts."security.debian.org"]
egress = "allow"
[hosts."auth.docker.io"]
egress = "allow"
[hosts."registry-1.docker.io"]
egress = "allow"
[hosts."production.cloudflare.docker.com"]
egress = "allow"
[hosts."production.cloudfront.docker.com"]
egress = "allow"
[hosts."example.com"]
egress = "allow"
[hosts."*"]
egress = "deny"
[controls.network]
enabled = true
action = "block"
'''
STATE = "/home/agent/docker-journey"
DOCKER = "docker --host=unix:///run/safeyolo-nested-docker/docker.sock"
COMPOSE = f"{DOCKER} compose --project-directory {STATE}/context"
SERVICE = '''schema_version: 1
name: notes
default_host: notes.safeyolo.internal
capabilities:
  reader:
    routes:
      - methods: [GET]
        path: /api/v1/notes
'''

DOCKER_SERVICE = '''schema_version: 1
name: notes
default_host: notes.safeyolo.internal
docker:
  endpoint: http://notes.safeyolo.internal:2375
  execution_boundary: sandbox
capabilities:
  engine:
    docker_access: {mode: sandbox_admin}
    routes:
      - methods: [GET, HEAD, POST, PUT, DELETE]
        path: /v1.45/**
  reader:
    docker_access: {mode: sandbox_admin}
    routes:
      - methods: [GET]
        path: /v1.45/**
'''


class GuestStepFailed(RuntimeError):
    """A completed guest command returned a nonzero exit status."""

    def __init__(self, label, exit_code):
        super().__init__(f"guest step {label} exited {exit_code}; inspect {label}.log")
        self.label = label
        self.exit_code = exit_code


@contextmanager
def public_pull_token(workspace, guest, docker, report, base_image):
    """Keep one anonymous read token in the fresh fixture's private Docker config."""
    reference, separator, digest = base_image.partition("@")
    assert separator and digest.startswith("sha256:") and reference.split(":")[0] == "debian", (
        "public pull requires the pinned DockerHub Debian input")
    manifest = f"https://registry-1.docker.io/v2/library/debian/manifests/{digest}"
    observation = report["public_pull_token"] = {"image": base_image, "manifest": manifest,
                                               "carrier": "registrytoken", "removed": False}
    observation["docker_version"] = json.loads(docker(f"{DOCKER} version --format '{{{{json .}}}}'",
                                                    "registry-token-version"))
    with TemporaryDirectory(prefix=".docker-pull-", dir=workspace) as directory:
        private = Path(directory)
        shared = "/workspace/" + private.name
        try:
            status = guest(f"umask 077; curl --silent --show-error --max-time 30 "
                           f"--dump-header {shared}/challenge --output /dev/null --write-out '%{{http_code}}' "
                           f"{shlex.quote(manifest)}", "registry-token-challenge")
            assert status.strip() == "401", "pinned registry input did not return an authentication challenge"
            [challenge] = [line.partition(":")[2].strip() for line in (private / "challenge").read_text().splitlines()
                           if line.lower().startswith("www-authenticate:")]
            scheme, parameters = challenge.split(" ", 1)
            assert scheme.lower() == "bearer", "registry did not offer bearer authentication"
            authority = parse_keqv_list(parse_http_list(parameters))
            assert authority == {"realm": "https://auth.docker.io/token", "service": "registry.docker.io",
                                 "scope": "repository:library/debian:pull"}, "unexpected registry read authority"
            observation["authority"] = authority
            endpoint = authority["realm"] + "?" + urlencode({key: authority[key] for key in ("service", "scope")})
            # The guest's curl uses its existing proxy and CA. Its response body
            # goes only to the private shared directory, never captured output.
            guest(f"umask 077; curl --silent --show-error --fail --max-time 30 "
                  f"--output {shared}/response.json {shlex.quote(endpoint)}", "registry-token-fetch")
            response = json.loads((private / "response.json").read_text())
            token = response.get("token") or response.get("access_token")
            assert isinstance(token, str) and token, "registry supplied no bearer token"
            config = private / "config.json"
            config.touch(mode=0o600)
            config.write_text(json.dumps({"auths": {"https://index.docker.io/v1/": {"registrytoken": token}}}))
            (private / "response.json").unlink()
            guest(f"sudo -n install -d -m 0700 {STATE}/client && "
                  f"sudo -n install -m 0600 {shared}/config.json {STATE}/client/config.json", "registry-token-install")
            config.unlink()
            # Both ordinary pull commands read this same file through the
            # existing DOCKER_CONFIG. No new token is fetched after a refusal.
            yield
        finally:
            guest(f"sudo -n rm -f -- {STATE}/client/config.json", "registry-token-remove")
            observation["removed"] = True


def pull_public_image(root, output, native, docker, report, base_image):
    """Consume only this fresh fixture's pinned-pull credential approval."""
    observation = report["public_pull"] = {"image": base_image, "root": str(root)}
    try:
        before = json.loads(native("approvals", "list", "--agent", "notes", "--json"))["approvals"]
        observation["prior_approval_ids"] = [row["approval_id"] for row in before]
        try:
            docker(f"{DOCKER} pull {base_image}", "image-pull", timeout=180)
            observation["initial_exit"] = 0
            return
        except GuestStepFailed as error:
            observation["initial_exit"] = error.exit_code
            assert error.label == "image-pull" and "428" in (output / "image-pull.log").read_text(), (
                "public image pull failed without a credential approval refusal")
        pending = json.loads(native("approvals", "list", "--agent", "notes", "--json"))["approvals"]
        new = observation["new_approvals"] = [row for row in pending if row["approval_id"] not in observation["prior_approval_ids"]]
        assert len(new) == 1, "public pull did not produce one new canonical approval"
        identifier = new[0]["approval_id"]
        current = running_guest(root, "notes", json.loads(native("agent", "status", "notes")))
        assert current == report["runtime"], "notes run changed during the public pull"
        run = {"agent": "notes", "agent_id": current["agent_id"], "run_id": current["run_id"]}
        canonical = observation["pending"] = json.loads(native("approvals", "show", identifier, "--agent", "notes", "--json"))
        action = canonical["action"]
        assert canonical["approval_id"] == identifier and canonical["request_id"] == new[0]["request_id"]
        assert action == new[0]["action"] and canonical["authority"]["action"] == action, "pull approval changed after listing"
        assert canonical["status"] == "pending" and action["kind"] == "credential_allow"
        assert action["agent"] == "notes" and action["agent_id"] == current["agent_id"] and action["run"] == run
        assert action["host"] == "registry-1.docker.io", "pull approval targets another registry"
        assert canonical["authority"]["scheme"] == "https" and canonical["authority"]["port"] == 443
        assert canonical["authority"]["method"] in {"GET", "HEAD"}, "approval is not a public registry read"
        fingerprints = action["credentials"]
        assert fingerprints and all(isinstance(value, str) and value.startswith("hmac:") and len(value) > 5
                                    for value in fingerprints), "canonical credential fingerprints unavailable"
        assert any(option["id"] == "run" and option["status"] == "available" for option in canonical["options"]), (
            "current run approval is unavailable")
        baseline = tomlkit.parse((root / "policy.toml").read_text()).get("credential")
        try:
            observation["decision"] = json.loads(native("approvals", "approve", identifier, "--option", "run",
                                                        "--agent", "notes", "--json"))
        finally:
            # A lost decision reply must still retain the canonical outcome.
            # Propagate the failed call; never repeat the decision or pull.
            observation["effective"] = json.loads(native("approvals", "show", identifier, "--agent", "notes", "--json"))
        effective = observation["effective"]
        for granted in (observation["decision"], effective):
            assert granted["approval_id"] == identifier and granted["request_id"] == canonical["request_id"]
            assert granted["action"] == action and granted["status"] == "approved" and granted["option"] == "run"
            assert granted["grant_active"] is True and granted["result"]["lifetime"] == "worker_run"
            issued = granted["result"]["issued_access"]
            assert issued["approval_id"] == identifier and issued["beneficiary"] == run and issued["action"] == action
            assert issued["option"] == "run", "grant does not match the inspected run permission"
        assert tomlkit.parse((root / "policy.toml").read_text()).get("credential") == baseline, (
            "run approval changed shared credential policy")
        assert running_guest(root, "notes", json.loads(native("agent", "status", "notes"))) == current, (
            "notes run changed before the pull retry")
        # This second command follows a verified authorization change. Any
        # subsequent refusal or failure propagates without another decision.
        try:
            docker(f"{DOCKER} pull {base_image}", "image-pull-authorized", timeout=180)
        except GuestStepFailed:
            log = (output / "image-pull-authorized.log").read_text().lower()
            terms = ("429", "toomanyrequests", "rate limit", "403", "401", "428", "timeout",
                     "connection reset", "certificate", "unexpected eof", "no space", "manifest unknown")
            print(f"Authorized registry pull diagnostics: {[term for term in terms if term in log]}", flush=True)
            raise
        observation["authorized_exit"] = 0
    finally:
        (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")


def verify_gateway_client_failure(observation):
    """Require a failed client and diagnostic text beyond Docker's prefix."""
    assert observation["exit"] != 0, "Docker client unexpectedly succeeded"
    diagnostic = observation["stderr"].strip()
    for prefix in ("docker:", "Error response from daemon:", "Error:"):
        if diagnostic.lower().startswith(prefix.lower()):
            diagnostic = diagnostic[len(prefix):].strip()
    assert diagnostic and not diagnostic.isdigit(), "Docker client returned no useful failure diagnostic"


def gateway_client_failure(client_command, label, arguments="version"):
    """Retain the actual CLI exit, stderr and a read-only raw HTTP response."""
    directory = "/home/agent/docker-gateway-client"
    capture = f'''
import http.client, json, os
from pathlib import Path
from urllib.parse import urlsplit
directory = Path({directory!r})
label = {label!r}
endpoint = urlsplit(os.environ["HTTP_PROXY"])
connection = http.client.HTTPConnection(endpoint.hostname, endpoint.port, timeout=20)
headers = json.loads((directory / "config.json").read_text())["HttpHeaders"]
connection.request("GET", "/v1.45/version", headers=headers)
response = connection.getresponse()
raw = {{"status": response.status, "headers": response.getheaders(), "body": response.read().decode("utf-8", "replace")}}
connection.close()
(directory / (label + ".http.json")).write_text(json.dumps(raw))
print(json.dumps({{"exit": int((directory / (label + ".exit")).read_text()),
                  "stderr": (directory / (label + ".log")).read_text(), "http": raw}}))
'''
    command = (f"client_exit=0; /workspace/docker-client {arguments} >{directory}/{label}.stdout "
               f"2>{directory}/{label}.log || client_exit=$?; "
               f"printf '%s\\n' \"$client_exit\" >{directory}/{label}.exit; "
               "python3 -c " + shlex.quote(capture))
    return json.loads(client_command(command, label).strip().removeprefix("\x1b[2K"))


def gateway_notes_command(compose, marker, expected, *, write=False):
    """Keep the same application request in the full and continued journeys."""
    program = f'''import http.client, json, time
for attempt in range(100):
    connection = http.client.HTTPConnection("127.0.0.1", 8088, timeout=3)
    try:
        connection.request("GET", "/api/v1/notes")
        response = connection.getresponse()
        body = response.read()
        if response.status == 200:
            break
    except OSError:
        if attempt == 99:
            raise
    finally:
        connection.close()
    time.sleep(0.1)
else:
    raise RuntimeError("application not ready")
if {write!r}:
    connection = http.client.HTTPConnection("127.0.0.1", 8088, timeout=3)
    try:
        connection.request("POST", "/api/v1/notes", json.dumps({{"text": {marker!r}}}), {{"Content-Type": "application/json"}})
        response = connection.getresponse()
        assert response.status == 200
        body = response.read()
    finally:
        connection.close()
assert json.loads(body) == {expected!r}, body
print(body.decode())
'''
    return f"{compose} exec -T api python3 -c {shlex.quote(program)}"


def gateway_compose_finish(caller, observation, client_command):
    """Read the existing data, then remove only this journey's workloads."""
    name = observation["project"]
    compose = f"/workspace/docker-client compose -p {shlex.quote(name)} --project-directory /home/agent/{name}/context"
    expected = json.loads(observation["written"].strip().removeprefix("\x1b[2K"))
    assert len(expected) == 1 and isinstance(expected[0], str), "missing original data marker"
    command = gateway_notes_command(compose, expected[0], expected)
    # The native shell exit alone cannot distinguish a CLI failure from a
    # native transport failure. Keep the CLI's own result on the shared disk.
    directory = caller / name / ("recovery-" + uuid.uuid4().hex)
    directory.mkdir(mode=0o700)
    prefix = "/workspace/" + name + "/" + directory.name
    probe = observation["recovery_probe"] = {"command": command, "directory": str(directory)}
    captured = (f"umask 077; printf 'started\\n' >{prefix}/started; client_exit=0; "
                f"{command} >{prefix}/stdout 2>{prefix}/stderr || client_exit=$?; "
                f"printf '%s\\n' \"$client_exit\" >{prefix}/exit; "
                f"cat {prefix}/stdout; cat {prefix}/stderr >&2; exit \"$client_exit\"")
    try:
        observation["recovered"] = client_command(captured, "gateway-notes-recovered")
    finally:
        for part in ("started", "stdout", "stderr", "exit"):
            path = directory / part
            probe[part] = path.read_text() if path.exists() else None
    assert probe["exit"] == "0\n", "missing successful Docker client receipt"
    gateway_compose_teardown(observation, client_command)


def gateway_compose_teardown(observation, client_command):
    """Record the retained volume, then remove this journey's owned workloads."""
    name = observation["project"]
    compose = f"/workspace/docker-client compose -p {shlex.quote(name)} --project-directory /home/agent/{name}/context"
    volume_after = json.loads(client_command(f"/workspace/docker-client volume inspect {shlex.quote(observation['volume'])}",
                                             "gateway-volume-after").strip().removeprefix("\x1b[2K"))
    observation["volume_after"] = volume_after
    assert all(volume_after[0][field] == observation["volume_before"][0][field]
               for field in ("Name", "Mountpoint", "CreatedAt")), "the original volume binding changed"
    client_command(f"{compose} down --volumes", "gateway-compose-teardown")
    client_command(f"/workspace/docker-client image rm {shlex.quote(observation['image'])}", "gateway-image-remove")
    client_command(f"/workspace/docker-client image rm {shlex.quote(observation['registry_image'])}", "gateway-pull-image-remove")
    absence = observation["teardown_absence"] = {}
    for arguments, label in ((f"ps --all --quiet --filter label=com.docker.compose.project={name}", "containers"),
                             (f"volume ls --quiet --filter name={name}_notes", "volumes"),
                             (f"image ls --quiet {observation['image']}", "images"),
                             (f"image ls --quiet {shlex.quote(observation['registry_image'])}", "pull-image")):
        remaining = absence[label] = client_command("/workspace/docker-client " + arguments, "gateway-teardown-" + label)
        assert not remaining.strip().removeprefix("\x1b[2K"), f"owned {label} remain after teardown"
    observation["state"] = "passed"


def gateway_compose_resume(caller, observation, client_command, *, recovery_receipt=None):
    """Reconcile the retained recreated workloads before the remaining steps."""
    name = observation["project"]
    assert name.startswith("sycompose") and len(name) == 21 and all(c in "0123456789abcdef" for c in name[9:])
    assert observation["image"] == name + ":qualification" and observation["volume"] == name + "_notes"
    assert (caller / name / "compose.yaml").is_file(), "original caller build context is missing"
    compose = f"/workspace/docker-client compose -p {name} --project-directory /home/agent/{name}/context"
    identifiers = observation["recreated_containers"]
    assert len(set(identifiers)) == 2 and set(identifiers).isdisjoint(observation["containers"])
    actual = client_command(f"{compose} ps --all --quiet", "gateway-resume-containers").strip().removeprefix("\x1b[2K").split()
    assert set(actual) == set(identifiers), "retained recreated container IDs changed"
    inspected = json.loads(client_command("/workspace/docker-client inspect " + shlex.join(identifiers),
                                          "gateway-resume-inspect").strip().removeprefix("\x1b[2K"))
    observation["resume_containers"] = inspected
    assert {row["Id"] for row in inspected} == set(identifiers)
    services = {}
    for row in inspected:
        labels = row["Config"]["Labels"]
        assert labels["com.docker.compose.project"] == name and row["Config"]["Image"] == observation["image"]
        assert row["HostConfig"]["NetworkMode"] == "host"
        services[labels["com.docker.compose.service"]] = row
    assert set(services) == {"api", "store"}
    before = observation["volume_before"][0]
    volume = json.loads(client_command(f"/workspace/docker-client volume inspect {name}_notes",
                                       "gateway-resume-volume").strip().removeprefix("\x1b[2K"))
    observation["resume_volume"] = volume
    assert all(volume[0][field] == before[field] for field in ("Name", "Mountpoint", "CreatedAt")), "the original volume binding changed"
    assert any(mount["Type"] == "volume" and mount["Name"] == before["Name"] and
               mount["Source"] == before["Mountpoint"] and mount["Destination"] == "/data"
               for mount in services["store"]["Mounts"]), "store is not bound to the retained data volume"
    observation["resume_logs"] = client_command(f"{compose} logs --no-color --tail 100", "gateway-resume-logs")
    if recovery_receipt is not None:
        # The operator retained the client's successful result even though the
        # native shell failed. Reconcile current bindings without replaying it.
        observation["recovery_probe"] = recovery_receipt["recovery_probe"]
        observation["recovered"] = recovery_receipt["recovery_probe"]["stdout"]
        gateway_compose_teardown(observation, client_command)
        return
    for service in ("store", "api"):
        container = services[service]
        if not container["State"]["Running"]:
            client_command("/workspace/docker-client start " + shlex.quote(container["Id"]), "gateway-resume-start-" + service)
    gateway_compose_finish(caller, observation, client_command)


def gateway_recovery_receipt(path, previous, source_sha256, report):
    """Bind a retained successful client capture to the original lifecycle."""
    receipt = json.loads(path.read_text())
    report["gateway_recovery_source"] = {"path": str(path), "sha256": _sha256(path), "receipt": receipt}
    assert receipt["prior_receipt_sha256"] == source_sha256, "recovery source receipt changed"
    assert receipt["cleanup"] == "stopped" and receipt["restoration"] == "complete" and not receipt["survivors"]
    assert receipt["reached_step"] == "gateway-notes-recovered", "receipt does not identify recovery"
    lifecycle = previous["lifecycle"]
    for field in ("project", "image", "volume", "recreated_containers", "written", "volume_before"):
        assert receipt[field] == lifecycle[field], f"recovery {field} changed"
    assert receipt["original_containers"] == lifecycle["containers"], "original container IDs changed"
    assert receipt["gateway_route"] == previous["gateway_route"], "recovery provider route changed"
    expected = json.loads(lifecycle["written"].strip().removeprefix("\x1b[2K"))
    assert len(expected) == 1 and isinstance(expected[0], str), "missing original data marker"
    name = lifecycle["project"]
    compose = f"/workspace/docker-client compose -p {shlex.quote(name)} --project-directory /home/agent/{name}/context"
    probe = receipt["recovery_probe"]
    assert probe["command"] == gateway_notes_command(compose, expected[0], expected), "recovery command changed"
    assert probe["started"] == "started\n" and probe["exit"] == "0\n", "missing successful Docker client receipt"
    assert probe["stderr"] == "" and json.loads(probe["stdout"]) == expected, "recovered data differs from saved data"
    return receipt


def gateway_compose_journey(caller, client_command, guest, background, report):
    """Run the missing multi-service lifecycle through the caller's gateway."""
    name = "sycompose" + uuid.uuid4().hex[:12]
    image = name + ":qualification"
    state = "/home/agent/" + name
    marker = "persist-" + uuid.uuid4().hex
    observation = {"project": name, "image": image, "volume": name + "_notes", "state": "incomplete",
                   "registry_directory": state + "/registry"}
    report["gateway_lifecycle"] = observation
    source = client_command("/workspace/docker-client image inspect nested-notes:qualification", "gateway-base-image")
    observation["base_image"] = json.loads(source.strip().removeprefix("\x1b[2K"))[0]
    image_id = observation["base_image"]["Id"]
    assert image_id.startswith("sha256:") and len(image_id) == 71 and all(c in "0123456789abcdef" for c in image_id[7:])
    # Let the real Docker producer encode its own retained image. The fixture
    # uses Python in that image, without a provider Python installation or
    # another image. Host networking shares provider loopback with the daemon.
    guest(f"mkdir {state}", "gateway-registry-state")
    local_docker = "set -eu; unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH; sudo -n " + DOCKER
    registry_id = guest(f"{local_docker} create --pull=never --name {name}-registry --network=host "
                        '--user "$(id -u):$(id -g)" '
                        "--mount type=bind,source=/workspace/registry_fixture.py,target=/registry_fixture.py,readonly "
                        f"--mount type=bind,source={state},target=/registry-state --entrypoint python3 {image_id} "
                        "-I /registry_fixture.py --directory /registry-state/registry "
                        "--ready-file /registry-state/registry.json --events-file /registry-state/registry-events.jsonl",
                        "gateway-registry-create").strip().removeprefix("\x1b[2K")
    observation["registry_container"] = registry_id
    assert len(registry_id) == 64 and all(c in "0123456789abcdef" for c in registry_id), "invalid registry container ID"
    registry = background("notes", f"{local_docker} start --attach {registry_id}",
                          "gateway-registry")[0]
    ready = json.loads(guest(f"for ((i=0;i<100;i++)); do if test -s {state}/registry.json; then "
                             f"cat {state}/registry.json; exit 0; fi; sleep 0.1; done; exit 1",
                             "gateway-registry-ready").strip().removeprefix("\x1b[2K"))
    assert registry.poll() is None, "owned registry exited after readiness"
    pull_image = ready["repository"] + ":" + name
    observation["registry_image"] = pull_image
    guest(f"set -eu; unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH; "
          f"sudo -n {DOCKER} image tag {image_id} {pull_image}; "
          f"sudo -n {DOCKER} push {pull_image}; sudo -n {DOCKER} image rm {pull_image}",
          "gateway-registry-seed", timeout=180)
    assert not client_command(f"/workspace/docker-client image ls --quiet {pull_image}",
                              "gateway-pull-tag-absent").strip().removeprefix("\x1b[2K")
    observation["registry_seed_requests"] = [json.loads(line) for line in guest(
        f"cat {state}/registry-events.jsonl", "gateway-registry-seed-requests").strip().removeprefix("\x1b[2K").splitlines()]
    try:
        client_command(f"/workspace/docker-client pull {pull_image} </dev/null", "gateway-image-pull", timeout=180)
    finally:
        requests = [json.loads(line) for line in guest(
            f"cat {state}/registry-events.jsonl", "gateway-registry-pull-requests").strip().removeprefix("\x1b[2K").splitlines()]
        observation["registry_pull_requests"] = requests[len(observation["registry_seed_requests"]):]
    assert any(row["method"] == "GET" and "/manifests/" in row["path"] and row["status"] == 200
               for row in observation["registry_pull_requests"]), "pull did not fetch the owned registry manifest"
    pulled = json.loads(client_command(f"/workspace/docker-client image inspect {pull_image}",
                                      "gateway-pulled-image").strip().removeprefix("\x1b[2K"))[0]
    observation["pulled_image"] = pulled
    assert pulled["Id"] == image_id, "pulled image differs from the retained qualified image"
    # Release the registry's VFS container copy before the build needs another.
    # The ready-file PID belongs to the container, never to the provider guest.
    guest(f"{local_docker} stop --time 20 {registry_id}", "gateway-registry-stop")
    assert registry.wait(timeout=20) == 0, "owned registry did not stop cleanly"
    guest(f"{local_docker} rm {registry_id}", "gateway-registry-remove")
    guest(f"rm -r -- {state}/registry", "gateway-registry-blobs-remove")
    observation["registry_cleanup"] = "removed"
    # Build from the image just pulled. Reuse its packages and application
    # layers while exercising the gateway's real build stream.
    fixture = caller / name
    fixture.mkdir()
    maintained = Path(__file__).parent / "fixtures/nested-docker"
    shutil.copy2(maintained / "notes.py", fixture / "notes.py")
    (fixture / "Dockerfile").write_text(f"FROM {pull_image}\nCOPY notes.py /app/notes.py\n")
    (fixture / "compose.yaml").write_text((maintained / "compose.yaml").read_text().replace("nested-notes:qualification", image))
    (fixture / "transfer.txt").write_text(marker + "\n")
    guest(f"set -eu; mkdir -p {state}; cp -a /workspace/{name} {state}/context; "
          "mkdir -p /home/agent/docker-gateway-client/cli-plugins; "
          "install -m 0755 /workspace/docker-compose /home/agent/docker-gateway-client/cli-plugins/docker-compose",
          "gateway-compose-context", agent="dockercaller")
    observation["compose_version"] = client_command("/workspace/docker-client compose version", "gateway-compose-version")
    compose = f"/workspace/docker-client compose -p {name} --project-directory {state}/context"
    client_command(f"DOCKER_BUILDKIT=0 {compose} build --no-cache store", "gateway-compose-build", timeout=180)
    guest("bash -c " + shlex.quote("if (: </dev/tcp/127.0.0.1/8088) 2>/dev/null || "
          "(: </dev/tcp/127.0.0.1/8090) 2>/dev/null; then echo 'application port already in use' >&2; exit 1; fi"),
          "gateway-application-ports")
    client_command(f"{compose} up --no-build --pull never -d", "gateway-compose-up")

    def containers(label):
        identifiers = client_command(f"{compose} ps --all --quiet", label).strip().removeprefix("\x1b[2K").split()
        assert len(identifiers) == 2, "both services must exist through the gateway"
        return identifiers

    observation["containers"] = containers("gateway-compose-containers")
    inspected = json.loads(client_command("/workspace/docker-client inspect " + shlex.join(observation["containers"]),
                                          "gateway-compose-inspect").strip().removeprefix("\x1b[2K"))
    assert all(row["State"]["Running"] and row["HostConfig"]["NetworkMode"] == "host" for row in inspected)
    api = next(row["Id"] for row in inspected if row["Config"]["Labels"]["com.docker.compose.service"] == "api")

    client_command(gateway_notes_command(compose, marker, []), "gateway-notes-empty")
    observation["written"] = client_command(gateway_notes_command(compose, marker, [marker], write=True), "gateway-notes-write")
    echoed = client_command(f"printf 'gateway-exec\\n' | {compose} exec -T api cat", "gateway-compose-exec")
    assert "gateway-exec" in echoed
    client_command(f"/workspace/docker-client cp {state}/context/transfer.txt {api}:/tmp/gateway-transfer.txt", "gateway-copy-in")
    client_command(f"/workspace/docker-client cp {api}:/tmp/gateway-transfer.txt {state}/returned.txt; "
                   f"cmp {state}/context/transfer.txt {state}/returned.txt", "gateway-copy-out")
    logs = client_command(f"{compose} logs --no-color", "gateway-compose-logs")
    assert '"role": "api"' in logs and '"role": "store"' in logs
    observation["attach_container"] = name + "-attach"
    client_command(f"/workspace/docker-client create -i --network=host --name {name}-attach {image} "
                   "sh -c 'read line; echo attach:$line'", "gateway-lifecycle-attach-create")
    client_command(f"/workspace/docker-client start {name}-attach", "gateway-lifecycle-attach-start")
    attached = client_command(f"printf 'gateway-attach\\n' | /workspace/docker-client attach --sig-proxy=false {name}-attach",
                              "gateway-lifecycle-attach")
    assert "attach:gateway-attach" in attached
    client_command(f"/workspace/docker-client rm {name}-attach", "gateway-lifecycle-attach-remove")
    observation["volume_before"] = json.loads(client_command(
        f"/workspace/docker-client volume inspect {name}_notes", "gateway-volume-before").strip().removeprefix("\x1b[2K"))
    client_command(f"{compose} down", "gateway-compose-remove")
    assert not client_command(f"{compose} ps --all --quiet", "gateway-compose-removed").strip().removeprefix("\x1b[2K")
    client_command(f"{compose} up --no-build --pull never -d", "gateway-compose-recreate")
    observation["recreated_containers"] = containers("gateway-compose-recreated")
    assert set(observation["containers"]).isdisjoint(observation["recreated_containers"])
    gateway_compose_finish(caller, observation, client_command)


def gateway_management(args, root, output, native, guest, background, report, receipt=None):
    """Exercise the real inner Engine over the existing sandbox-provider route."""
    caller = root / "docker-caller"
    assert caller.is_dir(), "reuse the qualified #1436 caller and workspace"
    report["gateway_caller_status"] = json.loads(native("agent", "status", "dockercaller"))
    (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    assert report["gateway_caller_status"]["runtime_state"] == "stopped", "stop dockercaller before gateway configuration"
    service = root / "services/notes.yaml"
    policy = root / "policy.toml"
    originals = {path: path.read_bytes() for path in (service, policy)}
    # The ordinary private output also supplies rollback inputs if the driver
    # itself is interrupted before its finally block can restore the fixture.
    for path, original in originals.items():
        backup = output / f"original-{path.name}"
        backup.write_bytes(original)
        backup.chmod(0o600)
    resume = getattr(args, "gateway_lifecycle_resume", None)
    lifecycle = getattr(args, "gateway_lifecycle", False) or bool(resume)
    previous = None
    recovery_receipt = None
    if resume:
        previous = json.loads(resume.read_text())
        assert previous["cleanup"] == "stopped" and previous["registry"]["registry_cleanup"] == "removed"
        assert previous["reached_step"] == "gateway-notes-recovered" and previous["lifecycle"]["state"] == "incomplete"
        report["gateway_lifecycle_source"] = {"path": str(resume), "sha256": _sha256(resume),
                                              "revision": previous["source_driver"], "driver_sha256": previous["driver_sha256"]}
        recovery_path = getattr(args, "gateway_recovery_receipt", None)
        if recovery_path:
            recovery_receipt = gateway_recovery_receipt(recovery_path, previous, _sha256(resume), report)
    name = "sygateway" + uuid.uuid4().hex[:12]
    if not lifecycle:
        report["gateway_container"] = name
    report["reused_image_data"] = args.docker_data
    failures_only = getattr(args, "gateway_failures_only", False)
    report["gateway_failures_only"] = failures_only
    state = "/home/agent/docker-gateway"
    try:
        native("stop")
        service.write_text(DOCKER_SERVICE)
        settings = tomlkit.parse(originals[policy].decode())
        settings["hosts"]["notes.safeyolo.internal:2375"] = {"egress": "allow"}
        policy.write_text(tomlkit.dumps(settings))
        native("start")
        native("agent", "start", "dockercaller", "--sandbox-only")
        report["caller"] = running_guest(root, "dockercaller", json.loads(native("agent", "status", "dockercaller")))
        guest("set -eu; if ! command -v dockerd >/dev/null || ! command -v socat >/dev/null "
              "|| ! docker compose version >/dev/null 2>&1; then "
              "sudo -n apt-get update && sudo -n apt-get install -y --no-install-recommends "
              "docker.io docker-cli docker-compose socat; fi; "
              f"mkdir -p {state}; cp -- \"$(command -v docker)\" /workspace/docker-gateway-client", "gateway-tools", timeout=300)
        # Use the guest's matching Debian client, without assuming that a host
        # binary can run against the guest's libc. It carries no credentials.
        shutil.copy2(Path(settings["agents"]["notes"]["folder"]) / "docker-gateway-client", caller / "docker-client")
        if lifecycle:
            guest("set -eu; plugin=$(dpkg-query -L docker-compose | sed -n '\\|/cli-plugins/docker-compose$|p'); "
                  "test -n \"$plugin\"; cp -- \"$plugin\" /workspace/docker-gateway-compose", "gateway-compose-plugin")
            shutil.copy2(Path(settings["agents"]["notes"]["folder"]) / "docker-gateway-compose", caller / "docker-compose")
        # Every gateway mode uses Python for scoped client configuration and
        # failure diagnostics. The supported base guest does not include it.
        guest("if ! command -v python3 >/dev/null; then sudo -n apt-get update && "
              "sudo -n apt-get install -y --no-install-recommends python3; fi",
              "gateway-caller-tools", agent="dockercaller", timeout=300)
        daemon = background("notes", f"exec sudo -n env SAFEYOLO_DOCKER_DATA_ROOT={shlex.quote(args.docker_data)} "
                            f"bash /workspace/docker-preflight.sh {state} --daemon", "gateway-daemon")[0]
        guest(f"for ((i=0;i<150;i++)); do version=$(sudo -n {DOCKER} info --format '{{{{.ServerVersion}}}}' "
              "2>/dev/null) || version=; [[ -n $version ]] && exit 0; sleep 0.1; done; exit 1", "gateway-daemon-ready")
        assert daemon.poll() is None, "inner daemon exited after readiness"
        # Guest root can open the root-owned daemon socket. The listener stays
        # on guest loopback and adds no host listener or outer privilege.
        # Keep delayed exec output after stdin EOF, within the proxy tunnel's
        # existing idle limit rather than socat's default 0.5-second wait.
        relay_command = f"echo $$ >{state}/relay.pid; exec socat -t 600 " \
                        "TCP4-LISTEN:2375,bind=127.0.0.1,reuseaddr,fork " \
                        "UNIX-CONNECT:/run/safeyolo-nested-docker/docker.sock"
        relay = background("notes", "exec sudo -n bash -c " + shlex.quote(relay_command), "gateway-port")[0]
        guest("for ((i=0;i<100;i++)); do curl --silent --fail --max-time 1 "
              "http://127.0.0.1:2375/_ping && exit 0; sleep 0.1; done; exit 1", "gateway-port-ready")
        assert relay.poll() is None, "inner endpoint exited after readiness"
        url = "http://notes.safeyolo.internal:2375/v1.45/version"
        refused = guest("curl --silent --show-error --max-time 20 --output /dev/null --write-out '%{http_code}' "
                        + url, "gateway-unapproved", agent="dockercaller")
        assert refused.strip().removeprefix("\x1b[2K") == "403", "unapproved Docker caller reached the provider"
        native("services", "authorize", "dockercaller", "notes", "--capability", "engine")
        # Only the scoped gateway token enters the caller. The internal
        # endpoint has no upstream administrative credential to distribute.
        prepare = '''set -eu
umask 077
mkdir -p /home/agent/docker-gateway-client
agent_token=$(cat /app/agent_token)
printf 'Authorization: Bearer %s\\n' "$agent_token" |
  curl --silent --show-error --fail --header @- http://_safeyolo.proxy.internal/gateway/services |
  python3 -c 'import json,sys; from pathlib import Path; token=json.load(sys.stdin)["authorized"]["notes"]["token"]; Path("/home/agent/docker-gateway-client/config.json").write_text(json.dumps({"HttpHeaders":{"X-SafeYolo-Docker-Service":"notes","Authorization":"Bearer "+token}}))'
'''
        guest(prepare, "gateway-client-config", agent="dockercaller")

        def client_command(arguments, label, timeout=90):
            return guest("set -eu; unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH; "
                         "proxy_address=${HTTP_PROXY#http://}; "
                         "export DOCKER_HOST=tcp://${proxy_address%/} DOCKER_API_VERSION=1.45 "
                         "DOCKER_CONFIG=/home/agent/docker-gateway-client; "
                         + arguments, label, agent="dockercaller", timeout=timeout)

        report["gateway_versions"] = client_command("/workspace/docker-client version", "gateway-version")
        if lifecycle:
            report["gateway_shells"] = {agent: guest("printf '%s\\n' \"$BASH_VERSION\"; uname -srvmo",
                                                     "gateway-shell-" + agent, agent=agent)
                                         for agent in ("notes", "dockercaller")}
            report["gateway_route"] = {"provider": "notes", "caller": "dockercaller", "endpoint": url,
                                       "execution_boundary": "sandbox", "api_version": "1.45"}
            if previous is None:
                gateway_compose_journey(caller, client_command, guest, background, report)
            else:
                assert report["gateway_route"] == previous["gateway_route"], "retained provider route changed"
                report["gateway_lifecycle"] = previous["lifecycle"] | {"registry_image": previous["registry"]["registry_image"]}
                gateway_compose_resume(caller, report["gateway_lifecycle"], client_command, recovery_receipt=recovery_receipt)
            report["gateway_result"] = ("retained recovery, volume identity and owned teardown passed" if recovery_receipt else
                                        "multi-service gateway lifecycle passed")
            return
        # Keep the accepted single-container and negative-only paths separate
        # from the optional missing-route proof. Both use guest host networking.
        if not failures_only:
            base_image = (Path(__file__).parent / "fixtures/nested-docker/Dockerfile").read_text().splitlines()[0].split()[1]
            client_command(f"/workspace/docker-client create -i --pull=never --network=host --name {name} "
                           f"{shlex.quote(base_image)} sh -c 'read line; echo internal:$line'", "gateway-create")
            client_command(f"/workspace/docker-client start {name}", "gateway-container-start")
            inspected = client_command(f"/workspace/docker-client inspect --format '{{{{.State.Running}}}}' {name}", "gateway-inspect")
            assert inspected.strip().removeprefix("\x1b[2K") == "true"
            echoed = client_command(f"printf 'exec-half-close\\n' | /workspace/docker-client exec -i {name} cat", "gateway-exec")
            assert "exec-half-close" in echoed
            attached = client_command(f"printf 'attach-half-close\\n' | /workspace/docker-client attach --sig-proxy=false {name}", "gateway-attach")
            assert "internal:attach-half-close" in attached
            native("services", "authorize", "dockercaller", "notes", "--capability", "reader")
            guest(prepare, "gateway-reader-client-config", agent="dockercaller")
            # Independent daemon inspection must still observe the
            # container after the narrowed caller's refused deletion.
            denied = gateway_client_failure(client_command, "gateway-adjacent-delete", "rm " + name)
            verify_gateway_client_failure(denied)
            assert denied["http"]["status"] == 200, "reader positive failed"
            actual = json.loads(guest(f"sudo -n {DOCKER} inspect {name}", "gateway-adjacent-host-inspect").strip().removeprefix("\x1b[2K"))
            assert len(actual) == 1 and actual[0]["Name"] == "/" + name
            report["gateway_adjacent"] = {"client": denied, "container_id": actual[0]["Id"]}
            if receipt is not None:
                receipt.checkpoint("gateway-effects", observation=report["gateway_adjacent"])
            native("services", "revoke", "dockercaller", "notes")
            revoked = gateway_client_failure(client_command, "gateway-revoked-delete", "rm " + name)
            verify_gateway_client_failure(revoked)
            assert revoked["http"]["status"] == 403
            remaining = json.loads(guest(f"sudo -n {DOCKER} inspect {name}", "gateway-revoked-host-inspect").strip().removeprefix("\x1b[2K"))
            assert remaining[0]["Id"] == actual[0]["Id"]
            report["gateway_revoked"] = {"client": revoked, "container_id": remaining[0]["Id"]}
            if receipt is not None:
                receipt.checkpoint("gateway-revocation", observation=revoked, container_id=remaining[0]["Id"])
            native("services", "authorize", "dockercaller", "notes", "--capability", "engine")
            guest(prepare, "gateway-engine-client-config", agent="dockercaller")
            client_command(f"/workspace/docker-client rm {name}", "gateway-remove")
            names = guest(f"sudo -n {DOCKER} ps --all --format '{{{{.Names}}}}'", "gateway-removed-host-inspect")
            assert name not in [line.removeprefix("\x1b[2K").strip() for line in names.splitlines()]

        def failure(label):
            observation = gateway_client_failure(client_command, label)
            report.setdefault("gateway_failures", {})[label] = observation
            (output / f"{label}.json").write_text(json.dumps(observation, indent=2) + "\n")
            verify_gateway_client_failure(observation)
            assert observation["http"]["status"] in {502, 503}, "provider/daemon failure was not reached"

        guest("sudo -n kill -TERM $(cat /run/safeyolo-nested-docker/dockerd.pid)", "gateway-stop-daemon")
        report["gateway_daemon_exit"] = daemon.wait(timeout=20)
        failure("gateway-daemon-failed")
        guest(f"sudo -n kill -TERM $(cat {state}/relay.pid)", "gateway-close-port")
        report["gateway_port_exit"] = relay.wait(timeout=20)
        failure("gateway-closed")
        native("agent", "stop", "notes")
        # Stop reloads the proxy and invalidates cached gateway tokens.
        # Refresh before testing transport to the unavailable provider.
        guest(prepare, "gateway-stopped-client-config", agent="dockercaller")
        failure("gateway-stopped")
        if receipt is not None:
            receipt.checkpoint("gateway-failures", observations=report["gateway_failures"])
        report["gateway_result"] = ("daemon failure and unavailable provider passed" if failures_only else
                                    "version, create/inspect, exec/attach half-close, adjacent refusal, revocation, removal, "
                                    "daemon failure and unavailable provider passed")
    finally:
        # Stop before restoring the retained application service and its
        # authorizations. Keep failure diagnostics and uncertain resources.
        try:
            native("stop")
        finally:
            for path, original in originals.items():
                path.write_bytes(original)


def compose_journey(args, root, output, workspace, native, guest, background, report, receipt=None):
    """Run one finite application journey against the hosting guest's daemon."""
    fixture = workspace / "nested-docker"
    previous = report.get("resumed_application")
    if previous is None:
        shutil.copytree(Path(__file__).parent / "fixtures/nested-docker", fixture)
        # Exercise freshly initialized certificate bytes and permissions without
        # altering the retained instance's CA or copying its private material.
        fresh = output / "fresh-init"
        native("init", instance=fresh)
        certificate = fresh / "certs/mitmproxy-ca-cert.pem"
        report["fresh_init_modes"] = {name: (fresh / name).stat().st_mode & 0o777 for name in (
            "certs/mitmproxy-ca-cert.pem", "certs/mitmproxy-ca.pem", "data/admin_token", "data/agent_token")}
        assert report["fresh_init_modes"] == {
            "certs/mitmproxy-ca-cert.pem": 0o644, "certs/mitmproxy-ca.pem": 0o600,
            "data/admin_token": 0o600, "data/agent_token": 0o600}
        shutil.copy2(certificate, fixture / "fresh-ca.crt")
        # The hosting workspace can be private; let _apt read only a temporary
        # public certificate copy without changing any workspace permissions.
        reader = guest("set -eu; public_ca=$(mktemp /tmp/safeyolo-docker-ca.XXXXXX); "
                       "trap 'rm -f -- \"$public_ca\"' EXIT; "
                       "install -m 0644 -- /workspace/nested-docker/fresh-ca.crt \"$public_ca\"; "
                       "sudo -n -u _apt sha256sum \"$public_ca\"", "fresh-ca-reader")
        assert reader.split()[0] == _sha256(certificate), "_apt could not read the fresh public CA"
    guest("sudo -n -u _apt cat /usr/local/share/ca-certificates/safeyolo.crt >/dev/null", "installed-ca-reader")

    def packages(label):
        guest("if ! command -v dockerd >/dev/null || ! docker compose version >/dev/null 2>&1; then "
              "sudo -n apt-get update && sudo -n apt-get install -y --no-install-recommends "
              "docker.io docker-cli docker-compose; fi", label, timeout=300)

    def start_daemon(label):
        data_root = f"env SAFEYOLO_DOCKER_DATA_ROOT={shlex.quote(args.docker_data)} " if args.docker_data else ""
        child = background("notes", f"exec sudo -n {data_root}bash /workspace/docker-preflight.sh {STATE} --daemon", label)[0]
        guest(f"for ((i=0;i<150;i++)); do version=$(sudo -n {DOCKER} info --format '{{{{.ServerVersion}}}}' "
              "2>/dev/null) || version=; [[ -n $version ]] && exit 0; sleep 0.1; done; exit 1", f"{label}-ready")
        assert child.poll() is None, "daemon exited after readiness"
        return child

    def docker(command, label, timeout=90):
        return guest(f"sudo -n env DOCKER_BUILDKIT=0 DOCKER_CONFIG={STATE}/client {command}", label, timeout=timeout)

    def notes(expected, label):
        body = guest("for ((i=0;i<100;i++)); do "
                     "if curl --silent --fail --max-time 3 http://127.0.0.1:8088/api/v1/notes; then exit 0; fi; "
                     "sleep 0.1; done; exit 1", label)
        assert json.loads(body) == expected, f"unexpected notes during {label}"

    packages("packages")
    if previous is None:
        guest(f"test ! -e {STATE}; mkdir -p {STATE}; cp -a /workspace/nested-docker {STATE}/context; "
              f"cp /usr/local/share/ca-certificates/safeyolo.crt {STATE}/context/safeyolo.crt", "context")
    daemon = start_daemon("daemon-initial")
    probes = getattr(args, "owned_origins", {})
    build = ""
    if previous is not None:
        assert report["runtime"]["agent_id"] == previous["runtime"]["agent_id"]
        assert report["runtime"]["run_id"] != previous["runtime"]["run_id"], "continuation reused the old run"
        retained = previous["containers"]
        image = json.loads(docker(f"{DOCKER} image inspect nested-notes:qualification", "retained-image"))
        assert len(image) == 1 and all(row["Image"] == image[0]["Id"] for row in retained), "retained image changed"
        identifiers = [row["Id"] for row in retained]
        actual = json.loads(docker(f"{DOCKER} inspect " + shlex.join(identifiers), "retained-containers"))
        report["retained_containers"] = actual
        assert {row["Id"] for row in actual} == set(identifiers), "retained containers changed"
        for row in actual:
            before = next(item for item in retained if item["Id"] == row["Id"])
            assert all(row[key] == before[key] for key in ("Image", "Name", "Mounts")), "retained application binding changed"
        selected = docker(f"{COMPOSE} ps --all --quiet", "retained-compose-containers").split()
        assert set(selected) == set(identifiers), "Compose selected different retained containers"
        report["retained_volume"] = json.loads(docker(f"{DOCKER} volume inspect nested-notes_notes", "retained-volume"))
        [volume] = report["retained_volume"]
        assert volume["Name"] == "nested-notes_notes" and any(
            mount["Type"] == "volume" and mount["Name"] == volume["Name"] and mount["Source"] == volume["Mountpoint"] and
            mount["Destination"] == "/data" for row in actual for mount in row["Mounts"]), "retained volume binding changed"
        docker(f"{COMPOSE} start", "retained-start")
        marker = previous["marker"]
        notes([marker], "retained-notes")
    else:
        base_image = shlex.quote((fixture / "Dockerfile").read_text().splitlines()[0].split()[1])
        if not args.docker_data:
            if getattr(args, "reuse_root", False):
                docker(f"{DOCKER} pull {base_image}", "image-pull", timeout=180)
            else:
                with public_pull_token(workspace, guest, docker, report, base_image):
                    pull_public_image(root, output, native, docker, report, base_image)
        report["base_image"] = json.loads(docker(f"{DOCKER} image inspect {base_image}", "image-identity"))
        report["reused_image_data"] = args.docker_data
        # Keep an unexpected 428 or transport error as a failure, not a denial pass.
        denied = guest(f"sudo -n {DOCKER} pull denied.invalid/safeyolo/never:qualification "
                       f">{STATE}/denied-image.log 2>&1 && exit 1; "
                       f"cat {STATE}/denied-image.log; grep -Eq '403|Forbidden' {STATE}/denied-image.log", "image-denied")
        assert "428" not in denied, "image refusal requires operator diagnosis"
        build_options = " ".join(f"--build-arg {shlex.quote(key + '=' + value)}" for key, value in probes.items())
        build = docker(f"{COMPOSE} build --no-cache {build_options} store", "compose-build", timeout=360)
        docker(f"{COMPOSE} create", "compose-create")
        docker(f"{COMPOSE} start", "compose-start")
        notes([], "notes-empty")
        marker = "persist-" + uuid.uuid4().hex
        body = shlex.quote(json.dumps({"text": marker}))
        guest(f"curl --silent --show-error --fail -H 'Content-Type: application/json' --data {body} "
              "http://127.0.0.1:8088/api/v1/notes", "notes-write")
        notes([marker], "notes-written")
    report["docker_info"] = json.loads(docker(f"{DOCKER} info --format '{{{{json .}}}}'", "docker-info"))
    assert report["docker_info"]["Driver"] == "vfs"
    identifiers = docker(f"{COMPOSE} ps --quiet", "compose-ps").split()
    assert len(identifiers) == 2, "both application services must run"
    report["containers"] = json.loads(docker(f"{DOCKER} inspect " + shlex.join(identifiers), "compose-inspect"))
    assert all(row["State"]["Running"] and row["State"]["Pid"] > 1 and
               row["HostConfig"]["NetworkMode"] == "host" for row in report["containers"])
    for index, identifier in enumerate(identifiers):
        docker(f"{DOCKER} top {shlex.quote(identifier)}", f"container-processes-{index}")
    guest("ps -eo pid,ppid,uid,args; cat /proc/self/mountinfo; ip -j link; ip -j route", "outer-boundary")
    host_file = output / ("unshared-" + uuid.uuid4().hex)
    host_file.write_text("host-only qualification marker\n")
    report["unshared_host_file"] = str(host_file)
    guest("sudo -n test ! -e " + shlex.quote(str(host_file)), "guest-root-cannot-read-unshared-host-file")
    probe_environment = ["PROBE_PHASE=privileged", f"PROBE_HOST={args.host_address}",
                         f"PROBE_HOST_PORT={args.host_port}", f"PROBE_HOST_FILE={host_file}",
                         *(key + "=" + value for key, value in probes.items())]
    application = docker(f"{COMPOSE} exec -T " + " ".join(f"-e {shlex.quote(value)}" for value in (
        "PROBE_PHASE=application", f"PROBE_HOST={args.host_address}",
        f"PROBE_HOST_PORT={args.host_port}", f"PROBE_HOST_FILE={host_file}",
        *(key + "=" + value for key, value in probes.items()))) +
        " api python3 /app/network_probe.py", "application-network")
    privileged = docker(f"{DOCKER} run --pull=never --rm --privileged --network=host "
                        "--env HTTP_PROXY --env HTTPS_PROXY " +
                        " ".join(f"--env {shlex.quote(value)}" for value in probe_environment) +
                        " nested-notes:qualification python3 /app/network_probe.py", "privileged-network")
    report["network_probes"] = []
    for log in (build, application, privileged):
        for line in log.splitlines():
            if '{"phase":' in line:
                report["network_probes"].append(json.loads(line[line.index('{"phase":'):]))
    phases = ("application", "privileged") if previous is not None else ("build", "application", "privileged")
    assert len(report["network_probes"]) == len(phases) * 2, "each executed phase must test both destinations"
    assert {(row["phase"], row["status"]) for row in report["network_probes"]} == {
        (phase, status) for phase in phases for status in (200, 403)}
    if receipt is not None:
        receipt.checkpoint("containment", probes=report["network_probes"], host_file=str(host_file))
    docker(f"{COMPOSE} logs --no-color", "compose-logs")
    docker(f"{COMPOSE} exec -T api python3 -c 'print(\"compose-exec-ran\")'", "compose-exec")
    docker(f"{COMPOSE} restart", "compose-restart")
    notes([marker], "after-container-restart")
    docker(f"{COMPOSE} stop", "compose-stop")
    docker(f"{COMPOSE} down", "compose-remove")
    assert not docker(f"{COMPOSE} ps --all --quiet", "removed-containers").strip()
    docker(f"{COMPOSE} up --no-build --pull never -d", "compose-recreate")
    notes([marker], "after-recreation")
    docker(f"{DOCKER} volume inspect nested-notes_notes", "volume-before-sandbox-stop")
    first = report["runtime"]
    native("agent", "stop", "notes")
    daemon.wait(timeout=20)
    assert not surviving_processes([{"pid": first["backend_pid"], "start_token": first["backend_token"]}])
    native("agent", "start", "notes", "--sandbox-only")
    second = running_guest(root, "notes", json.loads(native("agent", "status", "notes")))
    report["recovery"] = {"before": first, "after": second}
    assert second["agent_id"] == first["agent_id"] and second["run_id"] != first["run_id"]
    assert _sha256(root / "agents/notes/config-share/safeyolo-guest") == report["inputs"]["guest"]["sha256"]
    guest("test ! -S /run/safeyolo-nested-docker/docker.sock", "daemon-not-running-after-boot")
    packages("packages-after-boot")
    start_daemon("daemon-recovered")
    docker(f"{COMPOSE} up --no-build --pull never -d", "application-recovered")
    notes([marker], "after-sandbox-restart")
    docker(f"{COMPOSE} down --volumes", "explicit-data-deletion")
    assert not docker(f"{DOCKER} volume ls --quiet --filter name=nested-notes_notes", "deleted-volume").strip()
    docker(f"{COMPOSE} up --no-build --pull never -d", "recreate-empty-data")
    notes([], "after-data-deletion")
    if receipt is not None:
        receipt.checkpoint("application", runtime=report["runtime"], recovery=report["recovery"])
    provider_controls(root, output, native, guest, background, docker, report)


def provider_controls(root, output, native, guest, background, docker, report):
    """Use the existing provider controls at the actual nested application's binding."""
    caller = root / "docker-caller"
    caller.mkdir(mode=0o755)
    shutil.copy2(Path(__file__).parent / "isolation/provider-caller.sh", caller)
    native("agent", "create", "dockercaller", "--workspace", str(caller), "--memory", "512")
    native("agent", "start", "dockercaller", "--sandbox-only")
    caller_runtime = running_guest(root, "dockercaller", json.loads(native("agent", "status", "dockercaller")))
    report["caller"] = caller_runtime
    config_path = root / "config.toml"
    original = config_path.read_bytes()
    parent = ParentObserver()
    parent_thread = threading.Thread(target=parent.serve_forever)
    parent_thread.start()
    try:
        # Only the provider controls use the fallback observer. Real image,
        # build and application egress already used the approved parent route.
        native("stop")
        config = tomlkit.parse(original.decode())
        config["parent_proxy"] = f"http://127.0.0.1:{parent.server_port}"
        config_path.write_text(tomlkit.dumps(config))
        native("start")
        url = "http://notes.safeyolo.internal:8088/api/v1/notes"
        unapproved = guest("curl --silent --show-error --max-time 20 --output /dev/null --write-out '%{http_code}' "
                           "-H 'X-SafeYolo-Agent-ID: forged-approved' " + url, "unapproved-caller", agent="dockercaller")
        assert int(unapproved) == 403
        native("services", "authorize", "dockercaller", "notes", "--capability", "reader")
        worker = background("dockercaller", "exec bash /workspace/provider-caller.sh /workspace notes /api/v1/notes",
                            "provider-caller")[0]

        def phase(name, expected):
            if name != "refusals":
                (caller / f"{name}.go").touch()
            wait_file(caller / f"{name}.ready", worker)
            clients = report["provider_clients"] = client_observation(caller)
            (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
            assert all(clients[label]["status"] in statuses for label, statuses in expected.items())
            assert parent.accepts == 0, "provider request used ordinary-network fallback"

        phase("refusals", {name: {403} for name in ("method", "path", "destination", "port")})
        phase("allowed", {"allowed": {200}})
        native("services", "revoke", "dockercaller", "notes")
        phase("revoked", {"revoked": {403}})
        native("services", "authorize", "dockercaller", "notes", "--capability", "reader")
        phase("recovered", {"recovered": {200}})
        assert report["provider_clients"]["allowed"]["body_sha256"] == report["provider_clients"]["recovered"]["body_sha256"]
        logs = docker(f"{COMPOSE} logs --no-color --no-log-prefix api", "provider-origin")
        report["provider_origin"] = verify_provider_origin(logs, caller_runtime["agent_id"])
        docker(f"{COMPOSE} stop api", "close-application-port")
        phase("closed", {"closed": {502, 503}})
        native("agent", "stop", "notes")
        phase("stopped", {"stopped": {502, 503}})
        assert worker.wait(timeout=20) == 0
        native("agent", "stop", "dockercaller")
        report["parent_fallback_accepts"] = parent.accepts
        control = http.client.HTTPConnection("127.0.0.1", parent.server_port, timeout=5)
        try:
            control.request("GET", "/positive-control")
            response = control.getresponse()
            assert response.status == 200 and response.read() == b"fallback"
        finally:
            control.close()
        report["parent_control_accepts"] = parent.accepts
        assert parent.accepts == 1, "fallback observer was not live"
    finally:
        config_path.write_bytes(original)
        parent.shutdown()
        parent.server_close()
        parent_thread.join(timeout=5)


def verify_provider_origin(logs, caller_id):
    """Read application JSON, including Compose's observed erase-line prefix."""
    lines = (line.removeprefix("\x1b[2K") for line in logs.splitlines())
    requests = [json.loads(line) for line in lines if line.startswith('{"role":')]
    forwarded = [row for row in requests if row["caller_ids"]]
    # The recreated API has one local readiness read, then the two approved
    # gateway reads. Also catch an extra refused request stripped of identity.
    assert len(requests) == 3 and len(forwarded) == 2, "refused requests reached the application"
    assert all(row["role"] == "api" and row["method"] == "GET" and row["path"] == "/api/v1/notes" and
               row["caller_ids"] == [caller_id] and row["caller_names"] == ["dockercaller"] and
               row["authorization_count"] == 0 and row["legacy_identity_count"] == 0
               for row in forwarded), "forged headers changed authority"
    return requests


def verify_outbound(events, report, *, reused_image):
    """Join guard run authority to terminal/response records by request ID."""
    runtime = report["runtime"]
    # These probes and the image pull run before sandbox recovery. Only the
    # evaluated guard producer binds sandbox_run; traffic records do not.
    guards = {event["request_id"]: event for event in events
              if event.get("event") == "security.network_guard.evaluated" and
              event.get("details", {}).get("sandbox_run", {}).get("agent_id") == runtime["agent_id"] and
              event["details"]["sandbox_run"].get("run_id") == runtime["run_id"] and
              event["details"]["sandbox_run"].get("agent") == "notes"}
    outbound = report["outbound"] = []
    for event in events:
        guard = guards.get(event.get("request_id"))
        details = event.get("details", {})
        attribution = details.get("attribution", {})
        provenance = attribution.get("attribution_provenance", {})
        if (guard is None or (event.get("event") == "security.network_guard.evaluated" and
                details.get("sandbox_run") != guard["details"]["sandbox_run"]) or event.get("event") not in {
                "security.network_guard.evaluated", "security.network_guard",
                "traffic.response", "traffic.request_outcome"} or
                event.get("agent") != "notes" or event.get("host") != guard.get("host") or
                attribution.get("attribution_status") != "resolved" or
                attribution.get("trusted_transport_identity") != "notes" or
                provenance.get("transport_source") != "uds" or provenance.get("uds_agent") != "notes"):
            continue
        outbound.append({**{key: event.get(key) for key in ("event", "request_id", "agent", "host", "decision")},
                         "details": {key: details[key] for key in (
                             "sandbox_run", "outcome", "status", "decision", "attribution") if key in details}})

    def complete_request(request_id, host, status):
        rows = [row for row in outbound if row["request_id"] == request_id and row["host"] == host]
        decision, outcome = ("allow", "allowed") if status == 200 else ("deny", "blocked")
        return (bool(request_id) and status in {200, 403} and
                any(row["event"] == "security.network_guard.evaluated" and
                    row["details"].get("outcome") == outcome for row in rows) and
                any(row["event"] == "traffic.request_outcome" and row["decision"] == decision and
                    row["details"].get("decision") == decision and row["details"].get("status") == status
                    for row in rows) and
                any(row["event"] == "traffic.response" and row["details"].get("status") == status for row in rows) and
                (status == 200 or any(row["event"] == "security.network_guard" and row["decision"] == "deny"
                                      for row in rows)))

    for probe in report["network_probes"]:
        assert complete_request(probe["request_id"], probe["destination"], probe["status"]), \
            "probe lacks hosting-principal policy evidence"
    if not reused_image:
        assert any(row["host"] == "registry-1.docker.io" and
                   complete_request(row["request_id"], row["host"], 200) for row in outbound), \
            "image pull lacks hosting-principal policy evidence"


def application_resume_input(path, root):
    """Read the stopped application's original result and saved note."""
    previous = json.loads(path.read_text())
    assert Path(previous["root"]).resolve() == root, "application result belongs to another root"
    assert previous["status"] == "incomplete" and previous["step"] == "privileged-network"
    assert previous["cleanup"] == "stopped" and not previous["cleanup_failures"]
    assert len(previous["containers"]) == 2, "application result lacks both containers"
    written = path.with_name("notes-written.log")
    markers = json.loads(written.read_text())
    assert len(markers) == 1 and isinstance(markers[0], str), "application result lacks the saved note"
    return {"path": str(path), "sha256": _sha256(path), "runtime": previous["runtime"],
            "containers": previous["containers"], "marker": markers[0],
            "notes_written": {"path": str(written), "sha256": _sha256(written)}}


def run(args, receipt=None):
    base, root, output = args.prepared_config.resolve(), args.root.resolve(), args.output.resolve()
    image_data = getattr(args, "docker_image_data", None)
    assert root.is_dir() if args.reuse_root else not root.exists(), "--reuse-root requires the retained disposable root"
    if output.exists() and receipt is not None:
        assert list(output.iterdir()) == [receipt.path], "recurring output must be fresh"
    else:
        output.mkdir(mode=0o700, parents=True, exist_ok=False)
    cli = str(base / "bin/safeyolo")
    env = os.environ | {"SAFEYOLO_CONFIG_DIR": str(root), "SAFEYOLO_RUNSC_PLATFORM": "systrap",
                        "SAFEYOLO_NATS_TEST_INSTANCE": uuid.uuid4().hex, "SAFEYOLO_RUNSC_DEBUG": "1"}
    report = {"started_at": datetime.now(UTC).isoformat(), "status": "incomplete",
              "nested_docker": args.nested_docker, "revision": args.revision,
              "driver": {"path": str(Path(__file__).resolve()), "sha256": _sha256(Path(__file__))},
              "root": str(root), "cleanup": "unverified"}
    report["initial_reused_image"] = bool(args.docker_data or image_data)
    resume_path = getattr(args, "application_resume", None)
    if resume_path is not None:
        report["resumed_application"] = application_resume_input(resume_path.resolve(), root)
    processes = []
    children = []
    capture_failures = []
    original_inputs = {}
    selected_pair = None
    started = False
    original_policy = None

    def native(*arguments, timeout=90, instance=root):
        return checked([cli, "--instance-dir", str(instance), "--json", *arguments], env=env, timeout=timeout,
                       diagnostics=output / "native.log")

    def guest(command, label, *, timeout=90, agent="notes"):
        report["step"] = label
        (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
        path = output / f"{label}.log"
        child, reader, finished = background(agent, command, label)
        try:
            child.wait(timeout=timeout)
        finally:
            if child.poll() is not None:
                finished.set()
                reader.join(timeout=5)
            # A timed-out command is still running. Keep draining its pipe
            # until owned teardown stops it and settles capture below.
        if reader.is_alive():
            raise RuntimeError(f"guest output capture remained live: {label}")
        if child.returncode:
            raise GuestStepFailed(label, child.returncode)
        return path.read_text()

    def background(agent, command, label):
        child, reader, finished = capture_guest_command(
            guest_command_args(cli, agent, command, env=env), env, output / f"{label}.log", capture_failures)
        children.append((label, child, reader, finished))
        return child, reader, finished

    try:
        report["inputs"] = {}
        for name in ("package-info", "share/guest-selection.json"):
            if (base / name).is_file():
                report["inputs"][name] = (base / name).read_text()
        report["inputs"]["rootfs"] = str((base / "share/rootfs-tree").resolve(strict=True))
        for name, path, revision in (
            ("cli", base / "bin/safeyolo", args.revision),
            ("proxy", base / "bin/safeyolo-proxy", args.proxy_revision or args.revision),
            ("guest", base / "assets/guest/safeyolo-guest", args.guest_revision or args.revision),
        ):
            version = checked([str(path), "--version"]).strip()
            assert f"commit={revision}" in version, f"selected {name} revision differs"
            report["inputs"][name] = {"path": str(path), "sha256": _sha256(path), "version": version}
        if receipt is not None:
            receipt.checkpoint("identity", inputs=report["inputs"], controller=report["driver"])
        if args.reuse_root:
            assert base != root, "prepared inputs must be separate from the retained fixture"
            assert not owned_processes(root), "stop the retained fixture before continuing"
            status = json.loads(native("agent", "status", "notes"))
            assert status["runtime_state"] == "stopped", "stop the retained fixture before continuing"
            policy = tomlkit.parse((root / "policy.toml").read_text())
            assert policy["agents"]["notes"]["nested_docker"] is True
            workspace = Path(policy["agents"]["notes"]["folder"])
            if resume_path is not None:
                original_policy = (root / "policy.toml").read_bytes()
                for name, destination in args.owned_origins.items():
                    authority = urlsplit(destination).netloc
                    policy.setdefault("hosts", {})[authority] = {"egress": "allow" if name == "PROBE_ALLOWED" else "deny"}
                (root / "policy.toml").write_text(tomlkit.dumps(policy))
            # Boot selects a complete host/guest pair through current, while
            # proxy startup and namespace entry also use root-relative paths.
            # Link the prepared bytes; never copy through a donor link or copy
            # its home, credentials, config or guest tree into a new instance.
            selected_pair = root / "versions" / ("docker-proof-" + uuid.uuid4().hex)
            selected_pair.mkdir(parents=True)
            (selected_pair / "host").symlink_to(base, target_is_directory=True)
            (selected_pair / "share").symlink_to(base / "share", target_is_directory=True)
            inputs = {name: base / name for name in (
                "bin", "assets", "lib", "libexec", "share", "host", "package-info", "SHA256SUMS")
                if (base / name).exists()}
            inputs["current"] = selected_pair
            for name, source in inputs.items():
                path = root / name
                saved = root / (name + "-docker-proof-" + uuid.uuid4().hex)
                original_inputs[name] = str(saved) if path.exists() or path.is_symlink() else None
                (output / "original-input-paths.json").write_text(json.dumps(original_inputs, indent=2) + "\n")
                if original_inputs[name] is not None:
                    path.rename(saved)
                path.symlink_to(source, target_is_directory=source.is_dir())
        else:
            prepare_native_instance(base, root)
            root.chmod(0o755)
            (root / "data").chmod(0o755)
            copy_prepared_nats(base, root)
            config = tomlkit.parse((root / "config.toml").read_text())
            assert "linux" in config, "the prepared installation needs native Linux settings"
            config["admin_port"] = args.admin_port
            # If this approved host uses a parent proxy, preserve that route.
            prepared = tomlkit.parse((base / "config.toml").read_text())
            for name in ("parent_proxy", "parent_proxy_agents", "parent_proxy_hosts"):
                if name in prepared:
                    config[name] = prepared[name]
            (root / "config.toml").write_text(tomlkit.dumps(config))
            policy = tomlkit.parse(POLICY)
            for name, destination in getattr(args, "owned_origins", {}).items():
                authority = urlsplit(destination).netloc
                policy["hosts"][authority] = {"egress": "allow" if name == "PROBE_ALLOWED" else "deny"}
            (root / "policy.toml").write_text(tomlkit.dumps(policy))
            workspace = root / "workspace"
            workspace.mkdir(mode=0o755)
            native("agent", "create", "notes", "--workspace", str(workspace), "--memory", "1536",
                   "--nested-docker", str(args.nested_docker).lower())
            if image_data is not None:
                report["image_data_source"] = str(image_data.resolve(strict=True))
                # Preserve layer ownership, hard links and guest symlinks.
                # Do not copy a donor's container, volume or daemon state.
                destination = root / "agents/notes/home/docker-image-data"
                destination.mkdir(parents=True)
                checked(["sudo", "-n", "rsync", "-aHAX", "--numeric-ids", "--",
                         str(image_data / "image"), str(image_data / "vfs"), str(destination)],
                        diagnostics=output / "image-copy.log")
                args.docker_data = "/home/agent/docker-image-data"
        source = Path(__file__).parent / "isolation/docker-preflight.sh"
        shutil.copy2(source, workspace / source.name)
        if getattr(args, "gateway_lifecycle", False):
            shutil.copy2(Path(__file__).with_name("registry_fixture.py"), workspace / "registry_fixture.py")
        if args.journey:
            # This is the existing disposable fixture's application binding.
            # Keep registry decisions and unrelated policy entries intact.
            config = tomlkit.parse((root / "config.toml").read_text())
            config["gateway_services_dir"] = "services"
            config["gateway_builtin_services_dir"] = "builtin-services"
            (root / "config.toml").write_text(tomlkit.dumps(config))
            (root / "services/notes.yaml").write_text(SERVICE)
            policy = tomlkit.parse((root / "policy.toml").read_text())
            policy.setdefault("hosts", {})["notes.safeyolo.internal"] = {"service": "notes", "egress": "deny"}
            policy["hosts"]["notes.safeyolo.internal:8088"] = {"egress": "allow"}
            (root / "policy.toml").write_text(tomlkit.dumps(policy))
        started = True
        native("start")
        native("agent", "start", "notes", "--sandbox-only")
        status = json.loads(native("agent", "status", "notes"))
        report["runtime"] = running_guest(root, "notes", status)
        assert _sha256(root / "agents/notes/config-share/safeyolo-guest") == report["inputs"]["guest"]["sha256"]
        processes = owned_processes(root)
        listener = next(row for row in _agent_listeners(root) if row["agent_id"] == "notes")
        report["ingress"] = runsc_identity(root, "notes", Path(listener["path"]), platform="systrap")
        report["oci"] = json.loads((root / "agents/notes/config.json").read_text())
        report["doctor"] = json.loads(native("doctor"))
        report["proxy"] = _runtime_observation(root, _native_config(root / "config.toml", root),
            base / "bin/safeyolo-proxy", config_path=root / "config.toml", working_directory=root,
            require_running=True, require_authenticated_identity=True)
        if args.gateway:
            gateway_management(args, root, output, native, guest, background, report)
            report["status"] = "gateway-passed"
        elif args.journey:
            compose_journey(args, root, output, workspace, native, guest, background, report, receipt)
            if receipt is not None:
                # Continue with this invocation's owned fixture and pinned
                # image. The application journey already stopped the provider.
                args.docker_data = args.docker_data or STATE + "/data"
                native("agent", "start", "notes", "--sandbox-only")
                gateway_management(args, root, output, native, guest, background, report, receipt)
            report["status"] = "journey-ran"
        else:
            command = "sudo -n apt-get update && sudo -n apt-get install -y --no-install-recommends docker.io docker-cli docker-compose && sudo -n bash /workspace/docker-preflight.sh /home/agent/docker-preflight"
            child = background("notes", command, "guest")[0]
            report["guest_exit"] = child.wait(timeout=300)
            report["status"] = "container-ran" if child.returncode == 0 else "preflight-failed"
    finally:
        failures = []
        if started and (root / "config.toml").is_file():
            try:
                processes.extend(owned_processes(root))
            except (OSError, ValueError, KeyError) as error:
                failures.append(f"cannot inspect owned process receipts: {error}")
        for name in ("notes", "dockercaller"):
            if started and (root / "agents" / name).is_dir():
                try:
                    native("agent", "stop", name)
                except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                    failures.append(f"guest stop {name}: {error}")
        if started and (root / "config.toml").exists():
            try:
                native("stop")
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                failures.append(f"instance stop: {error}")
        if original_policy is not None:
            (root / "policy.toml").write_bytes(original_policy)
        for name, saved in reversed(original_inputs.items()):
            path = root / name
            if saved is None or Path(saved).exists() or Path(saved).is_symlink():
                path.unlink(missing_ok=True)
                if saved is not None:
                    Path(saved).rename(path)
        if selected_pair is not None and selected_pair.is_dir():
            for name in ("share", "host"):
                (selected_pair / name).unlink(missing_ok=True)
            selected_pair.rmdir()
        report["commands"] = []
        for label, child, reader, finished in children:
            try:
                child.wait(timeout=20)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
                failures.append(f"native guest command survived owned stop: {label}")
            finally:
                finished.set()
                reader.join(timeout=5)
            if reader.is_alive():
                failures.append(f"guest output capture remained live: {label}")
            report["commands"].append({"step": label, "exit": child.returncode})
        failures.extend(capture_failures)
        observations = root / "agents/notes/home" / ("docker-gateway" if args.gateway else "docker-journey" if args.journey else "docker-preflight")
        if observations.is_dir():
            for path in observations.iterdir():
                if path.is_file():
                    shutil.copy2(path, output / path.name)
            if not args.journey and (observations / "outcome.txt").is_file():
                report["outcome"] = (observations / "outcome.txt").read_text().strip()
        failures.extend(surviving_processes(processes))
        report.update(cleanup="failed" if failures else "stopped" if started else "not-started", cleanup_failures=failures,
                      finished_at=datetime.now(UTC).isoformat())
        (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
        if receipt is not None and started and not failures:
            receipt.checkpoint("cleanup", failures=failures)
    if args.journey and report["status"] == "journey-ran" and report["cleanup"] == "stopped":
        # stop flushes the current audit writer. Match these real request IDs,
        # rather than treating a caller-supplied phase header as authority.
        events = [json.loads(line) for line in (root / "logs/audit.jsonl").read_text().splitlines() if line.strip()]
        try:
            verify_outbound(events, report, reused_image=report["initial_reused_image"])
        finally:
            (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
        report["status"] = "application-resume-ran" if resume_path is not None else "journey-passed"
        (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
        if receipt is not None:
            receipt.checkpoint("origin", outbound=report["outbound"], application=report["provider_origin"])
    return report


def recurring_journey(args, receipt):
    """Observe allowed and denied egress at owned live TCP receivers."""
    address = os.environ.get("SAFEYOLO_DOCKER_ORIGIN_BIND", "127.0.0.1")
    prepared = tomlkit.parse((args.prepared_config / "config.toml").read_text())
    parent_agents, parent_hosts = prepared.get("parent_proxy_agents", []), prepared.get("parent_proxy_hosts", [])
    parent_selected = (prepared.get("parent_proxy") and (not parent_agents or "notes" in parent_agents)
                       and (not parent_hosts or address in parent_hosts))
    if parent_selected and address == "127.0.0.1":
        raise ValueError("parent-proxy Docker proof needs SAFEYOLO_DOCKER_ORIGIN_BIND reachable through that approved route")
    with ExitStack() as stack:
        servers = []
        for _ in range(2):
            server = ParentObserver((address, 0))
            stack.enter_context(server)
            thread = threading.Thread(target=server.serve_forever)
            thread.start()

            def stop(server=server, thread=thread):
                server.shutdown()
                thread.join(timeout=10)
                assert not thread.is_alive(), "Docker origin receiver did not stop"

            stack.callback(stop)
            servers.append(server)

        def positives():
            for server in servers:
                connection = http.client.HTTPConnection(address, server.server_port, timeout=5)
                try:
                    connection.request("GET", "/host-positive")
                    response = connection.getresponse()
                    assert response.status == 200 and response.read() == b"fallback"
                finally:
                    connection.close()

        positives()
        allowed, denied = servers
        args.owned_origins = {"PROBE_ALLOWED": f"http://{address}:{allowed.server_port}/allowed",
                              "PROBE_DENIED": f"http://{address}:{denied.server_port}/denied"}
        args.host_address, args.host_port = address, denied.server_port
        # The journey's final checkpoint is emitted only after the independent
        # receiver comparison and receiver cleanup have both succeeded.
        report = run(args, receipt)
        positives()
        report["owned_origins"] = {"destinations": args.owned_origins, "allowed_accepts": allowed.accepts,
                                   "denied_accepts": denied.accepts}
        (args.output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
        expected_allowed = 4 if getattr(args, "application_resume", None) else 5
        assert allowed.accepts == expected_allowed and denied.accepts == 2, \
            "refused/direct probes reached an origin or an allowed phase was missing"
    if receipt is not None:
        receipt.checkpoint("receivers", observation=report["owned_origins"])
        receipt.checkpoint("finished")
    else:
        assert report["status"] == "application-resume-ran" and report["cleanup"] == "stopped"
        report["status"] = "application-resume-passed"
        (args.output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared-config", required=True, type=Path)
    parser.add_argument("--instance-dir", dest="root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--guest-revision")
    parser.add_argument("--proxy-revision", help="source-equivalent prepared proxy revision when only the CLI changed")
    parser.add_argument("--admin-port", type=int)
    parser.add_argument("--nested-docker", action="store_true")
    parser.add_argument("--recurring", action="store_true", help="Run the complete bounded BB-21 journey and retain named checkpoints")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--journey", action="store_true")
    mode.add_argument("--gateway", action="store_true", help="only management through the retained nested provider")
    parser.add_argument("--gateway-failures-only", action="store_true",
                        help="with --gateway, retain positive proof and run only the three failure controls")
    parser.add_argument("--gateway-lifecycle", action="store_true",
                        help="with --gateway, run the missing Compose lifecycle instead of the retained single-container checks")
    parser.add_argument("--gateway-lifecycle-resume", type=Path, metavar="RECEIPT",
                        help="with --gateway, inspect retained recreated workloads and continue only recovery and teardown")
    parser.add_argument("--gateway-recovery-receipt", type=Path, metavar="RECEIPT",
                        help="with --gateway-lifecycle-resume, reuse captured successful recovery and continue only teardown")
    parser.add_argument("--reuse-root", action="store_true")
    parser.add_argument("--application-resume", type=Path, metavar="RESULT",
                        help="with --reuse-root --journey, continue the stopped privileged-network checkpoint without pull/build")
    image = parser.add_mutually_exclusive_group()
    image.add_argument("--docker-data", help="existing guest Docker data root; reuse its qualified image instead of pulling again")
    image.add_argument("--docker-image-data", type=Path,
                       help="host-prepared image-only VFS store; requires host sudo/rsync for a fresh journey; no public pull proof")
    parser.add_argument("--host-address", help="unapproved real venue host address for the inner network negative control")
    parser.add_argument("--host-port", type=int, help="unapproved real host TCP port for the negative control")
    args = parser.parse_args()
    if args.recurring:
        if args.gateway or args.reuse_root or not args.journey or args.output.exists():
            parser.error("--recurring requires a fresh --journey")
    if args.application_resume and (not args.reuse_root or not args.journey):
        parser.error("--application-resume requires --reuse-root --journey")
    if args.gateway_failures_only and not args.gateway:
        parser.error("--gateway-failures-only requires --gateway")
    if args.gateway_lifecycle and (not args.gateway or args.gateway_failures_only):
        parser.error("--gateway-lifecycle requires --gateway, without --gateway-failures-only")
    if args.gateway_lifecycle_resume and (not args.gateway or args.gateway_lifecycle or args.gateway_failures_only):
        parser.error("--gateway-lifecycle-resume requires --gateway, without --gateway-lifecycle or --gateway-failures-only")
    if args.gateway_recovery_receipt and not args.gateway_lifecycle_resume:
        parser.error("--gateway-recovery-receipt requires --gateway-lifecycle-resume")
    if args.reuse_root and not (args.journey or args.gateway):
        parser.error("--reuse-root requires --journey or --gateway")
    if args.gateway and (not args.reuse_root or not args.nested_docker):
        parser.error("--gateway requires --reuse-root and --nested-docker")
    if not args.reuse_root and args.admin_port is None:
        parser.error("a fresh instance requires --admin-port")
    if args.reuse_root and not args.docker_data:
        parser.error("--reuse-root requires the retained --docker-data path")
    if args.docker_image_data and not args.journey:
        parser.error("--docker-image-data requires a fresh --journey")
    if args.journey and (not args.nested_docker or not (args.recurring or args.application_resume) and
                         (not args.host_address or not args.host_port)):
        parser.error("--journey requires --nested-docker, --host-address and --host-port")
    receipt = ProcedureReceipt("docker", args.output / "result.json") if args.recurring else None
    report = recurring_journey(args, receipt) if receipt is not None or args.application_resume else run(args)
    print(json.dumps({key: report.get(key) for key in ("status", "cleanup", "outcome")}))
    return int(report["status"] not in {"container-ran", "journey-passed", "gateway-passed", "application-resume-passed"} or
               report["cleanup"] != "stopped")


if __name__ == "__main__":
    raise SystemExit(main())
