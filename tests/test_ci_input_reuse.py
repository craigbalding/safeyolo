"""Exercise scheduled input download, receipts and the actual Actions Bash callers."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest
import yaml

from scripts import build_host_packages as packages
from scripts import select_blackbox_artifacts as selection
from scripts import select_ci_checks
from tests.test_host_packages import executable

# Use the safe C emitter for large workflow fixtures when available.
WORKFLOW_DUMPER = getattr(yaml, "CSafeDumper", yaml.SafeDumper)

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/guest-test-inputs.yml").read_text())


def run(*args, **kwargs):
    return subprocess.run(args, capture_output=True, text=True, timeout=30, **kwargs)


@pytest.fixture(scope="module", params=["guest", "host", "guest-oci-verifier"])
def input_template(tmp_path_factory, request):
    if sys.platform != "linux":
        pytest.skip("controlled executable consumer runs on Linux")
    tmp_path = tmp_path_factory.mktemp(f"native-input-{request.param}")
    source = tmp_path / "source"
    (source / "scripts").mkdir(parents=True)
    for name in ("select_blackbox_artifacts.py", "build_host_packages.py", "native_package.sh", "build_guest_command.sh", "select_ci_checks.py"):
        shutil.copy2(ROOT / "scripts" / name, source / "scripts" / name)
    for tree in ("proxy", "guest/command"):
        (source / tree).mkdir(parents=True)
        shutil.copy2(ROOT / tree / "Cargo.lock", source / tree / "Cargo.lock")
    for manifest in ("proxy/Cargo.toml", "proxy/src/operator_cli/Cargo.toml"):
        (source / manifest).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / manifest, source / manifest)
    (source / "tools").mkdir()
    shutil.copy2(ROOT / "tools/review_evidence.py", source / "tools/review_evidence.py")
    (source / ".github/workflows").mkdir(parents=True)
    for workflow in ("proxy-rust.yml", "ci.yml", "guest-test-inputs.yml"):
        shutil.copy2(ROOT / ".github/workflows" / workflow, source / ".github/workflows" / workflow)
    (source / ".gitignore").write_text("__pycache__/\nproxy/target/\nguest/command/target/\n")
    for command in (("git", "init", "-q", "--template="), ("git", "add", "."),
                    ("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                     "commit", "-qm", "Controlled CI source")):
        result = run(*command, cwd=source)
        assert result.returncode == 0, result.stderr
    revision = run("git", "rev-parse", "HEAD", cwd=source).stdout.strip()
    tools = tmp_path / "tools"
    tools.mkdir()
    rustc = tools / "rustc"
    rustc.write_text("#!/bin/sh\nprintf 'rustc 1.94.0\\nhost: fixture-native\\n'\n")
    rustc.chmod(0o755)
    python = tools / "python3"
    python.write_text('#!/bin/sh\nexec ' + shlex.quote(sys.executable) + ' "$@"\n')
    python.chmod(0o755)
    gh = tools / "gh"
    gh.write_text(
        f"#!{sys.executable}\nimport json, os, pathlib, sys\n"
        "endpoint = sys.argv[-1]\n"
        "with open(os.environ['API_CALLS'], 'a') as calls: calls.write(endpoint + '\\n')\n"
        "if endpoint == '--help': print('GitHub API options'); raise SystemExit(0)\n"
        "if os.environ.get('API_FAILURE') == 'true': raise SystemExit(37)\n"
        "if endpoint.endswith('/zip'):\n"
        "    archive = json.loads(os.environ.get('ARTIFACT_ZIPS', '{}')).get(endpoint, os.environ['ARTIFACT_ZIP'])\n"
        "    sys.stdout.buffer.write(pathlib.Path(archive).read_bytes())\n"
        "else:\n"
        "    value = json.loads(pathlib.Path(os.environ['API_ROUTES']).read_text())[endpoint]\n"
        "    print(value if isinstance(value, str) else json.dumps(value))\n",
    )
    gh.chmod(0o755)
    environment = dict(os.environ, BASH_ENV=os.devnull, PATH=f"{tools}:{os.environ['PATH']}",
                       GITHUB_REPOSITORY=selection.REPOSITORY, GITHUB_RUN_ID="10", GITHUB_RUN_ATTEMPT="1",
                       GITHUB_WORKFLOW_REF=f"{selection.REPOSITORY}/{selection.HOST_WORKFLOW}@refs/heads/master",
                       GITHUB_JOB="build", RUNNER_NAME="producer", GITHUB_OUTPUT=str(tmp_path / "outputs"),
                       API_ROUTES=str(tmp_path / "api.json"), ARTIFACT_ZIP=str(tmp_path / "artifact.zip"),
                       API_CALLS=str(tmp_path / "api-calls"), SAFEYOLO_BUILD_REVISION=revision,
                       SAFEYOLO_BUILD_PROFILE="production", DEFAULT_BRANCH="master",
                       RUNNER_TEMP=str(tmp_path),
                       REQUIRE_SUCCESSFUL_RUN="false",
                       INPUT_PLATFORM=packages.host_platform())
    host, guest = source / "proxy/target/release", source / "guest/command/target/release"
    for directory, names in ((host, selection.native_input_files("host")),
                             (guest, ["safeyolo-guest", "safeyolo-coord"])):
        directory.mkdir(parents=True)
        for name in names:
            identity = f"{name} 0.1.0 commit={revision} profile=production"
            executable(directory / name, identity)
            if directory == guest:
                (directory / f"{name}.version").write_text(identity + "\n")
                (directory / f"{name}.sha256").write_text(packages.sha256(directory / name) + "\n")
    kind = request.param
    directory = {"guest": guest, "host": host, "guest-oci-verifier": tmp_path / "guest-oci-verifier"}[kind]
    if kind == "guest-oci-verifier":
        directory.mkdir()
        executable(directory / "verify_guest_oci", "controlled verifier")
    result = run(sys.executable, "scripts/select_blackbox_artifacts.py", "--native-input", kind,
                 "--save-native-input", "--platform", environment["INPUT_PLATFORM"], "--revision", revision,
                 "--output", str(directory), cwd=source, env=environment)
    assert result.returncode == 0, result.stderr
    receipt = json.loads((directory / selection.INPUT_RECEIPT).read_bytes())
    # Cargo leaves this file beside the guest executable. Select archive
    # members from the producer's actual patterns, independently of the reader.
    (guest / "safeyolo-guest.d").write_text("safeyolo-guest: fixture source\n")
    steps = WORKFLOW["jobs"]["build"]["steps"]
    upload = next(step for step in steps if step.get("with", {}).get("name") ==
                  "linux-" + kind + "-${{ inputs.architecture }}-${{ inputs.profile }}")
    patterns = upload["with"]["path"].replace("${{ inputs.profile == 'production' && 'release' || 'debug' }}", "release")
    patterns = patterns.replace("${{ runner.temp }}", str(tmp_path))
    payload = {path.name: path.read_bytes() for pattern in patterns.splitlines()
               for path in (Path(pattern).parent.glob(Path(pattern).name) if Path(pattern).is_absolute()
                            else source.glob(pattern)) if path.is_file()}
    shutil.rmtree(directory)
    arch = environment["INPUT_PLATFORM"].split("-")[1]
    name = f"linux-{kind}-{arch}-production"
    run_record = {"id": 10, "head_sha": revision, "head_branch": "master", "path": selection.HOST_WORKFLOW,
                  "event": "schedule", "run_attempt": 1, "status": "completed", "conclusion": "success",
                  "head_repository": {"full_name": selection.REPOSITORY}}
    job = {"id": 100, "name": f"guest-inputs ({arch}) / build", "runner_name": "producer",
           "status": "completed", "conclusion": "success",
           "started_at": "2026-01-01T00:00:00Z", "completed_at": "2027-01-01T00:00:00Z"}
    artifact = {"id": 1, "name": name, "expired": False, "created_at": receipt["built_at"],
                "workflow_run": {"id": 10, "head_sha": revision, "head_branch": "master"}}
    routes = {
        f"repos/{selection.REPOSITORY}/actions/artifacts?name={name}&per_page=100": [{"artifacts": [artifact]}],
        f"repos/{selection.REPOSITORY}/actions/runs/10": run_record,
        f"repos/{selection.REPOSITORY}/actions/runs/10/attempts/1": run_record,
        f"repos/{selection.REPOSITORY}/actions/runs/10/attempts/1/jobs?per_page=100": [{"jobs": [job]}],
    }
    step_id = "reuse_verifier" if kind == "guest-oci-verifier" else f"reuse_{kind}"
    step = next(step for step in steps if step.get("id") == step_id)
    return {"root": tmp_path, "source": source, "environment": environment, "kind": kind,
            "directory": directory, "receipt": receipt, "payload": payload, "artifact": artifact,
            "routes": routes, "producer": run_record, "job": job, "step": step}


@pytest.fixture
def inputs(tmp_path, input_template):
    # Reuse compiled templates; every row still mutates its own source,
    # executable bytes, receipt and API records before running the real caller.
    data = copy.deepcopy(input_template)
    root = data.pop("root")
    shutil.copytree(root, tmp_path, symlinks=True, dirs_exist_ok=True)
    for key in ("source", "directory"):
        data[key] = tmp_path / data[key].relative_to(root)
    environment = data["environment"] = {
        key: value.replace(str(root), str(tmp_path)) for key, value in data["environment"].items()
    }

    def prepare():
        data["payload"][selection.INPUT_RECEIPT] = json.dumps(data["receipt"], indent=2).encode() + b"\n"
        with zipfile.ZipFile(environment["ARTIFACT_ZIP"], "w") as archive:
            for filename, content in data["payload"].items():
                archive.writestr(filename, content)
        data["artifact"]["digest"] = "sha256:" + packages.sha256(Path(environment["ARTIFACT_ZIP"]))
        Path(environment["API_ROUTES"]).write_text(json.dumps(data["routes"]))

    prepare()
    data["prepare"] = prepare
    return data


def test_input_rows_keep_private_files_and_records(inputs, input_template):
    source = inputs["source"] / "scripts/select_blackbox_artifacts.py"
    original = input_template["source"] / "scripts/select_blackbox_artifacts.py"
    source.write_text("changed row source\n")
    assert original.read_text() != source.read_text()
    name = ("guest/command/target/release/safeyolo-guest" if inputs["kind"] == "host"
            else "proxy/target/release/safeyolo")
    binary = inputs["source"] / name
    binary.write_bytes(b"changed row executable")
    assert (input_template["source"] / name).read_bytes() != binary.read_bytes()
    inputs["receipt"]["settings"]["profile"] = "changed row profile"
    assert input_template["receipt"]["settings"]["profile"] != "changed row profile"
    inputs["artifact"]["name"] = "changed row artifact"
    endpoint = next(key for key in inputs["routes"] if "/artifacts?" in key)
    assert inputs["routes"][endpoint][0]["artifacts"][0] is inputs["artifact"]
    assert input_template["routes"][endpoint][0]["artifacts"][0]["name"] != "changed row artifact"
    inputs["payload"]["changed row member"] = b"changed bytes"
    assert "changed row member" not in input_template["payload"]


@pytest.mark.parametrize("case", ["match", "missing", "expired", "failed-run", "unfinished-run", "source", "source-setup",
                                  "branch", "pr", "toolchain", "flags", "legacy", "digest", "file",
                                  "receipt-source", "receipt-profile", "receipt-platform", "receipt-kind",
                                  "attempt", "failed-job", "upload-time", "build-time", "missing-file", "api",
                                  "features", "output-kind", "reuploaded", "failed-origin", "newest-failed",
                                  "match-package", "failed-run-package", "unfinished-run-package", "failed-origin-package",
                                  "newest-failed-package"])
def test_native_input_selection_and_actions_caller(inputs, case, monkeypatch):
    data = inputs
    receipt, artifact, producer = data["receipt"], data["artifact"], data["producer"]
    missing = {"missing", "expired", "source", "source-setup", "branch", "pr", "toolchain", "flags", "legacy", "failed-job",
               "features", "output-kind", "failed-run-package", "unfinished-run-package", "failed-origin-package", "newest-failed-package"}
    if case.endswith("-package"):
        data["environment"]["REQUIRE_SUCCESSFUL_RUN"] = "true"
    base_case = case.removesuffix("-package")
    if case == "missing":
        next(value for value in data["routes"].values() if isinstance(value, list) and "artifacts" in value[0])[0]["artifacts"] = []
    elif case == "expired":
        artifact["expired"] = True
    elif base_case == "failed-run":
        producer["conclusion"] = "failure"
    elif base_case == "unfinished-run":
        producer.update(status="in_progress", conclusion=None)
    elif case in {"source", "branch"}:
        artifact["workflow_run"]["head_sha" if case == "source" else "head_branch"] = "b" * 40
    elif case == "source-setup":
        source = data["source"]
        workflow = source / select_ci_checks.GUEST_INPUT_WORKFLOW
        command = workflow.read_text()
        command = command.replace(' "${apt_sources[@]}"', "").replace(" -o APT::Update::Error-Mode=any", "")
        command = "\n".join(line for line in command.splitlines()
                            if not line.lstrip().startswith(("ubuntu_sources=", "test -s ", "apt_sources="))) + "\n"
        workflow.write_text(command)
        assert run("git", "add", ".", cwd=source).returncode == 0
        assert run("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                   "commit", "-qm", "package-source setup", cwd=source).returncode == 0
        candidate = run("git", "rev-parse", "HEAD", cwd=source).stdout.strip()
        data["environment"]["SAFEYOLO_BUILD_REVISION"] = candidate
        monkeypatch.chdir(source)
        monkeypatch.setattr(selection, "ROOT", source)
        previous = receipt["source_revision"]
        assert selection.same_runtime_source(previous, candidate, data["kind"])
        assert not selection.same_producer_recipe(previous, candidate, receipt["producer"])
    elif case == "pr":
        producer["event"] = "pull_request"
    elif case == "toolchain":
        receipt["settings"]["rustc"] = "different compiler"
    elif case == "flags":
        receipt["settings"]["environment"]["RUSTFLAGS"] = "-C opt-level=2"
    elif case == "features":
        receipt["settings"]["features"] = "different"
    elif case == "output-kind":
        artifact["name"] = "nightly-host-linux-arm64-production"
    elif base_case in {"reuploaded", "failed-origin"}:
        origin = {**producer, "id": 9, "conclusion": "failure" if base_case == "failed-origin" else "success"}
        receipt["producer"]["run_id"] = 9
        for suffix, value in (("", origin), ("/jobs?per_page=100", [{"jobs": [data["job"]]}])):
            data["routes"][f"repos/{selection.REPOSITORY}/actions/runs/9/attempts/1{suffix}"] = value
    elif base_case == "newest-failed":
        old = {**artifact, "id": 0, "created_at": "2026-01-01T00:00:01Z", "workflow_run": {**artifact["workflow_run"], "id": 9}}
        next(value for value in data["routes"].values() if isinstance(value, list) and "artifacts" in value[0])[0]["artifacts"].append(old)
        producer["conclusion"] = "failure"
    elif case.startswith("receipt-"):
        field = {"source": "source_revision", "profile": "profile", "platform": "platform", "kind": "kind"}[case[8:]]
        receipt[field] = "different"
    elif case == "attempt":
        producer["run_attempt"] = 2
    elif case == "failed-job":
        data["job"]["conclusion"] = "failure"
    elif case == "upload-time":
        artifact["created_at"] = "2025-01-01T00:00:00Z"
    elif case == "build-time":
        receipt["built_at"] = "2025-01-01T00:00:00Z"
    elif case == "file":
        data["payload"][selection.native_input_files(data["kind"])[0]] += b"changed bytes"
    elif case == "missing-file":
        del data["payload"][selection.native_input_files(data["kind"])[0]]
    elif case == "api":
        data["environment"]["API_FAILURE"] = "true"
    data["prepare"]()
    if case == "legacy":
        with zipfile.ZipFile(data["environment"]["ARTIFACT_ZIP"], "w") as archive:
            for name, content in data["payload"].items():
                if name != selection.INPUT_RECEIPT:
                    archive.writestr(name, content)
        artifact["digest"] = "sha256:" + packages.sha256(Path(data["environment"]["ARTIFACT_ZIP"]))
        Path(data["environment"]["API_ROUTES"]).write_text(json.dumps(data["routes"]))
    elif case == "digest":
        with Path(data["environment"]["ARTIFACT_ZIP"]).open("ab") as output:
            output.write(b"untrusted transport change")
    result = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", data["step"]["run"],
                 cwd=data["source"], env=data["environment"])
    outputs = Path(data["environment"]["GITHUB_OUTPUT"])
    matching = case in {"match", "reuploaded", "failed-run", "unfinished-run", "failed-origin", "match-package", "newest-failed"}
    expected = "true" if matching else "false"
    if matching or case in missing:
        assert result.returncode == 0, result.stderr
        assert outputs.read_text() == f"reused={expected}\n"
    else:
        assert result.returncode != 0, result.stdout
        assert not outputs.exists()
    # Actions adds success() to these if expressions. Run their comparisons
    # under the explicit Actions Bash flags with that same failure condition.
    build_name = {"guest": "Build Linux guest executables and receipts", "host": "Build Linux host test inputs",
                  "guest-oci-verifier": "Build Linux guest OCI verifier"}[data["kind"]]
    build = next(step for step in WORKFLOW["jobs"]["build"]["steps"] if step.get("name") == build_name)
    condition = build["if"].replace(f"steps.{data['step']['id']}.outputs.reused", shlex.quote(expected))
    condition = condition.replace("inputs.host_inputs", "true").replace("inputs.architecture", "'amd64'").replace("inputs.retain_packages", "true")
    condition = condition.replace("inputs.guest_oci_verifier", "true")
    admitted = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
                   f"[[ {result.returncode} == 0 && ( {condition} ) ]]")
    assert (admitted.returncode == 0) == (case in missing)
    if matching:
        assert "Reused linux-" in result.stdout
        assert (data["directory"] / selection.INPUT_RECEIPT).read_bytes() == data["payload"][selection.INPUT_RECEIPT]
        for name, content in data["payload"].items():
            assert (data["directory"] / name).read_bytes() == content
        check_name = {"guest": "Check Linux guest input identity", "host": "Verify reused Linux host test inputs",
                      "guest-oci-verifier": "Check Linux guest OCI verifier executable"}[data["kind"]]
        check = next(step for step in WORKFLOW["jobs"]["build"]["steps"] if step.get("name") == check_name)
        checked = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", check["run"],
                      cwd=data["source"], env=data["environment"])
        assert checked.returncode == 0, checked.stderr
    else:
        assert not data["directory"].exists()
    if base_case == "newest-failed":
        assert "/actions/runs/9" not in Path(data["environment"]["API_CALLS"]).read_text()


@pytest.mark.parametrize("platform,target", [
    ("linux-amd64", "x86_64-unknown-linux-musl"),
    ("linux-arm64", "aarch64-unknown-linux-musl"),
])
def test_guest_input_receipt_records_target_and_c_compiler(monkeypatch, platform, target):
    revision = "a" * 40
    monkeypatch.setattr(packages, "commit", lambda: revision)
    monkeypatch.setattr(packages, "proxy_settings", lambda profile: {"environment": {}})
    monkeypatch.setattr(packages, "output", lambda *args, **kwargs: "pinned rustc")
    monkeypatch.delenv("SAFEYOLO_GUEST_TARGET", raising=False)
    compiler = "CC_" + target.replace("-", "_")
    monkeypatch.setenv(compiler, "configured-musl-cc")
    identity = selection.native_input_identity("guest", platform, "production", revision)
    assert identity["settings"]["guest_target"] == target
    assert identity["settings"]["environment"][compiler] == "configured-musl-cc"
    monkeypatch.setenv("SAFEYOLO_GUEST_TARGET", target.replace("musl", "gnu"))
    assert selection.native_input_identity("guest", platform, "production", revision) != identity


def test_policy_proxy_receipt_binds_the_renderer_feature_mode(monkeypatch):
    revision = "a" * 40
    monkeypatch.setattr(packages, "commit", lambda: revision)
    monkeypatch.setattr(packages, "proxy_settings", lambda profile: {"environment": {}})
    proxy = selection.native_input_identity("policy-proxy", "linux-amd64", "production", revision)
    combined = selection.native_input_identity("proxy", "linux-amd64", "production", revision)
    assert proxy["settings"]["features"] == "no-default-features"
    assert combined["settings"]["features"] == "default"


@pytest.mark.parametrize("input_template", ["guest-oci-verifier"], indirect=True)
@pytest.mark.parametrize("defect", [None, "source_revision", "profile", "platform", "kind", "settings", "bytes", "missing", "architecture", "oras"])
def test_publisher_preparation_validates_inputs_before_exporting_paths(inputs, defect):
    data = inputs
    directory = data["directory"]
    directory.mkdir()
    for name, content in data["payload"].items():
        (directory / name).write_bytes(content)
    verifier = directory / "verify_guest_oci"
    if defect in {"source_revision", "profile", "platform", "kind"}:
        data["receipt"][defect] = "different"
    elif defect == "settings":
        data["receipt"]["settings"]["profile"] = "dev"
    elif defect == "bytes":
        with verifier.open("ab") as output:
            output.write(b"changed bytes")
    elif defect == "missing":
        verifier.unlink()
    elif defect == "architecture":
        content = bytearray(verifier.read_bytes())
        content[18:20] = (62 if os.uname().machine in ("aarch64", "arm64") else 183).to_bytes(2, "little")
        verifier.write_bytes(content)
        data["receipt"]["files"]["verify_guest_oci"] = packages.sha256(verifier)
    (directory / selection.INPUT_RECEIPT).write_text(json.dumps(data["receipt"]))
    installer = data["source"] / "scripts/install_oras.sh"
    installer.write_text('#!/bin/sh\n[ "$GH_TOKEN" = "controlled-publisher-token" ] || exit 43\nexit '
                         + ("42" if defect == "oras" else "0") + "\n")
    installer.chmod(0o755)
    environment = dict(data["environment"], GITHUB_ENV=str(directory.parent / "consumer-env"))
    workflow = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/ci.yml").read_text())
    steps = workflow["jobs"]["test-addons"]["steps"]
    prepare = next(step for step in steps if step.get("name") == "Prepare Linux publisher tools")
    context = {"${{ github.sha }}": environment["SAFEYOLO_BUILD_REVISION"],
               "${{ secrets.GITHUB_TOKEN }}": "controlled-publisher-token"}
    environment.pop("GH_TOKEN", None)
    environment.pop("GITHUB_TOKEN", None)
    environment.update({name: context[value] for name, value in prepare["env"].items()})
    result = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", prepare["run"],
                 cwd=data["source"], env=environment)
    exports = Path(environment["GITHUB_ENV"])
    assert (result.returncode == 0) == (defect is None), result.stderr
    if defect is None:
        assert exports.read_text() == (
            f"ORAS={directory.parent}/test-tools/oras\nGUEST_OCI_VERIFIER={verifier}\n"
        )
    else:
        assert not exports.exists()


def test_reuse_keeps_independent_schedules_tests_and_package_assembly():
    for workflow_name in ("ci.yml", "proxy-rust.yml"):
        workflow = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows" / workflow_name).read_text())
        assert workflow["jobs"]["guest-inputs"]["permissions"] == {"contents": "read", "actions": "read"}
        assert "schedule" in workflow[True]
    for name, job in WORKFLOW["jobs"].items():
        # The existing Linux producer keeps its bounded compiler setting.
        # macOS uses the available runner CPUs.
        if name == "build":
            assert job["env"]["CARGO_BUILD_JOBS"] == "1"
        else:
            assert "CARGO_BUILD_JOBS" not in job["env"]
        assert job["env"]["SAFEYOLO_CARGO_RESERVE_GIB"] == "10"
        package = next(step for step in job["steps"] if "Retain complete" in step.get("name", ""))
        assert package["if"] == "inputs.retain_packages && inputs.profile == 'production'"
        assert "build_host_packages.sh" in package["run"]
        assert '--hyperlight-artifacts "$RUNNER_TEMP/hyperlight"' in package["run"]
        assert "reuse" not in package["if"]
        hyperlight = next(step for step in job["steps"]
                         if step.get("name", "").startswith("Build the pinned ")
                         and "Hyperlight bundle" in step["name"])
        assert hyperlight["if"] == package["if"]
        assert job["steps"].index(hyperlight) < job["steps"].index(package)
        assert "--locked --version 0.1.15 cargo-hyperlight" in hyperlight["run"]
        assert '--output "$RUNNER_TEMP/hyperlight" --profile production' in hyperlight["run"]
        assert "rustup component add rust-src" in hyperlight["run"]
        assert not hyperlight.get("continue-on-error")
        selectors = [step for step in job["steps"] if step.get("id", "").startswith("reuse_")]
        for step in selectors:
            assert step["env"]["REQUIRE_SUCCESSFUL_RUN"] == "${{ inputs.retain_packages && inputs.profile == 'production' }}"
    steps = WORKFLOW["jobs"]["build"]["steps"]
    guest_build = next(step for step in steps if step.get("name") == "Build Linux guest executables and receipts")
    host_select = next(step for step in steps if step.get("id") == "reuse_host")
    # Keep guest compilation before host selection, including explicit targets
    # that can write proxy/target's host Coord binary.
    assert steps.index(guest_build) < steps.index(host_select)


@pytest.mark.parametrize("input_template", ["host"], indirect=True)
@pytest.mark.parametrize("failure", [False, True])
def test_mac_selection_uses_its_platform_job_and_propagates_failure(inputs, failure):
    data = inputs
    old_endpoint = next(endpoint for endpoint in data["routes"] if "/artifacts?" in endpoint)
    data["artifact"]["name"] = "darwin-host-arm64-production"
    new_endpoint = f"repos/{selection.REPOSITORY}/actions/artifacts?name=darwin-host-arm64-production&per_page=100"
    data["routes"][new_endpoint] = data["routes"].pop(old_endpoint)
    data["receipt"]["platform"] = "darwin-arm64"
    data["receipt"]["producer"]["job_key"] = "macos-host"
    data["job"]["name"] = "guest-inputs (arm64) / macos-host"
    if failure:
        data["environment"]["API_FAILURE"] = "true"
    data["prepare"]()
    step = next(step for step in WORKFLOW["jobs"]["macos-host"]["steps"] if step.get("id") == "reuse_host")
    result = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"],
                 cwd=data["source"], env=data["environment"])
    assert (result.returncode == 0) != failure, result.stderr
    if not failure:
        assert "Reused darwin-host-arm64-production" in result.stdout
        assert (data["directory"] / selection.INPUT_RECEIPT).read_bytes() == data["payload"][selection.INPUT_RECEIPT]


@pytest.mark.parametrize("input_template", ["guest"], indirect=True)
@pytest.mark.parametrize("archive_kind", ["current", "legacy", "current-extra", "legacy-extra", "legacy-damaged"])
def test_guest_producer_zip_members_allow_reuse_or_legacy_build(inputs, tmp_path, archive_kind):
    data = inputs
    archive_path = Path(data["environment"]["ARTIFACT_ZIP"])
    if archive_kind.startswith("legacy"):
        output = tmp_path / "old-producer"
        output.mkdir()
        for name, content in data["payload"].items():
            (output / name).write_bytes(content)
        (output / "safeyolo-guest.d").write_text("safeyolo-guest: fixture source\n")
        if archive_kind == "legacy-extra":
            (output / "safeyolo-guest.unexpected").write_text("unrecognized upload member\n")
        # These are the old workflow patterns observed in artifact12250797504.
        with zipfile.ZipFile(archive_path, "w") as archive:
            for pattern in ("safeyolo-guest*", "safeyolo-coord*"):
                for path in output.glob(pattern):
                    archive.write(path, path.name)
        with zipfile.ZipFile(archive_path) as archive:
            assert "safeyolo-guest.d" in archive.namelist()
            assert selection.INPUT_RECEIPT not in archive.namelist()
    else:
        # The fixture staged a depfile before applying the current YAML paths.
        # A fresh upload must leave it out while retaining the full receipt.
        assert "safeyolo-guest.d" not in data["payload"]
        assert selection.INPUT_RECEIPT in data["payload"]
        if archive_kind == "current-extra":
            with zipfile.ZipFile(archive_path, "a") as archive:
                archive.writestr("unexpected/payload", b"unrecognized upload path")
    data["artifact"]["digest"] = "sha256:" + packages.sha256(archive_path)
    Path(data["environment"]["API_ROUTES"]).write_text(json.dumps(data["routes"]))
    if archive_kind == "legacy-damaged":
        with archive_path.open("ab") as output:
            output.write(b"changed after the producer digest")
    result = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", data["step"]["run"],
                 cwd=data["source"], env=data["environment"])
    outputs = Path(data["environment"]["GITHUB_OUTPUT"])
    if archive_kind in {"current", "legacy"}:
        assert result.returncode == 0, result.stderr
        reused = "true" if archive_kind == "current" else "false"
        assert outputs.read_text() == f"reused={reused}\n"
        if archive_kind == "current":
            assert (data["directory"] / selection.INPUT_RECEIPT).read_bytes() == data["payload"][selection.INPUT_RECEIPT]
        else:
            assert not data["directory"].exists()
    else:
        assert result.returncode != 0, result.stdout
        assert not outputs.exists()
        assert not data["directory"].exists()


@pytest.mark.parametrize("input_template", ["host"], indirect=True)
@pytest.mark.parametrize("kind,path,allowed", [
    ("proxy", "tests/proxy_contracts/test_circuit_reload.py", True),
    ("proxy", "tests/proxy_contracts/test_native_host_cli.py", True),
    ("proxy", "tests/proxy_contracts/test_native_human_cli.py", True),
    ("proxy", "tests/proxy_contracts/test_native_help.py", True),
    ("proxy", "cli/src/safeyolo/launchers/tmux-common.sh", False),
    ("proxy", "cli/src/safeyolo/launchers/tmux-pane.sh", False),
    ("proxy", "cli/src/safeyolo/launchers/tmux-window.sh", False),
    ("proxy", "proxy/operator-cli.json", False),
    ("proxy", "proxy/component-tests/circuits/config.rs", True),
    ("proxy", "proxy/src/circuits/config.rs", False),
    ("proxy", "docs/AGENTS.md", False),
    ("proxy", "docs/assurance-map.toml", True),
    ("proxy", "tools/assurance/accepted.json", True),
    ("proxy", "scripts/select_native_checks.sh", True),
    ("proxy", "scripts/build_host_packages.sh", True),
    ("proxy", "scripts/build_host_packages.py", True),
    ("proxy", "tools/review_evidence.py", True),
    ("proxy", "cli/src/safeyolo/agent_context/skills/safeyolo/references/graph/accept-safeyolo.yaml", True),
    ("proxy", "scripts/native_package.sh", False),
    ("proxy", "scripts/rust_build_identity.rs", False),
    ("proxy", "scripts/cargo_with_space.sh", False),
    ("proxy", ".github/workflows/proxy-rust.yml", True),
    ("proxy", ".github/workflows/pages.yml", True),
    ("proxy", ".github/workflows/dispatch-publication.yml", True),
    ("proxy", ".github/workflows/guest-test-inputs.yml", False),
    ("coord", "proxy/coord-timeline/src/monitor.css", False),
    ("coord", "proxy/coord-timeline/src/schema.sql", False),
    ("coord", "proxy/src/policy/budgets.rs", True),
    ("coord", "proxy/src/operator_cli/src/operator_output.rs", True),
    ("coord", "host-executor/src/server.rs", True),
    ("coord", "proxy/coord-client/src/lib.rs", False),
    ("coord", "proxy/operator-cli.json", False),
    ("coord", "proxy/vendor/hyper/src/lib.rs", False),
    ("coord", "proxy/data/inspection/names.txt", False),
    ("coord", "scripts/build_guest_command.sh", True),
])
def test_fresh_candidate_tests_reuse_only_matching_runtime_inputs(inputs, kind, path, allowed):
    data = inputs
    changed = data["source"] / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    if path == selection.HOST_WORKFLOW:
        workflow = select_ci_checks.parse_workflow_yaml(changed.read_text())
        step = next(step for step in workflow["jobs"]["policy-control"]["steps"]
                    if step.get("name") == "Test native policy matching and gateway boundaries")
        step["run"] += " --strict-markers"
        changed.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    elif path == ".github/workflows/guest-test-inputs.yml":
        workflow = select_ci_checks.parse_workflow_yaml(changed.read_text())
        workflow["jobs"]["build"]["env"]["CARGO_PROFILE_RELEASE_LTO"] = "thin"
        changed.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
    elif path in {"tools/review_evidence.py", "scripts/build_host_packages.py"}:
        changed.write_text(changed.read_text() + "\n# Updated packaged verifier guidance.\n")
    else:
        changed.write_text("candidate input\n")
    for arguments in (("git", "add", "."), ("git", "-c", "user.name=Fixture",
                      "-c", "user.email=fixture@example.test", "commit", "-qm", "candidate")):
        result = run(*arguments, cwd=data["source"])
        assert result.returncode == 0, result.stderr
    candidate = run("git", "rev-parse", "HEAD", cwd=data["source"]).stdout.strip()
    data["environment"]["SAFEYOLO_BUILD_REVISION"] = candidate
    if kind == "proxy":
        name = data["artifact"]["name"].replace("-host-", "-proxy-")
        data["routes"][f"repos/{selection.REPOSITORY}/actions/artifacts?name={name}&per_page=100"] = [{"artifacts": []}]
    elif kind == "coord":
        name = data["artifact"]["name"].replace("-host-", "-coord-")
        data["routes"][f"repos/{selection.REPOSITORY}/actions/artifacts?name={name}&per_page=100"] = [{"artifacts": []}]
    data["prepare"]()
    result = run(sys.executable, "scripts/select_blackbox_artifacts.py", "--native-input", kind,
                 "--matching-runtime", "--require-successful-run", "--platform", data["environment"]["INPUT_PLATFORM"],
                 "--revision", candidate, "--branch", "master", "--output", str(data["directory"]),
                 cwd=data["source"], env=data["environment"])
    assert result.returncode == 0, result.stderr
    assert Path(data["environment"]["GITHUB_OUTPUT"]).read_text() == f"reused={str(allowed).lower()}\n"
    if allowed:
        assert {p.name for p in data["directory"].iterdir()} == {*selection.native_input_files(kind), selection.INPUT_RECEIPT}
        assert candidate in result.stdout and data["receipt"]["source_revision"] in result.stdout
        for name in selection.native_input_files(kind):
            assert os.access(data["directory"] / name, os.X_OK)
    else:
        assert not data["directory"].exists()


@pytest.mark.parametrize("input_template", ["host"], indirect=True)
@pytest.mark.parametrize("change,allowed", [("proxy-dependency", True), ("test-target", True),
                                          ("renderer-test", True), ("profile", False)])
def test_coord_source_comparison_keeps_its_compiler_inputs(inputs, monkeypatch, change, allowed):
    source = inputs["source"]
    original = inputs["environment"]["SAFEYOLO_BUILD_REVISION"]
    if change == "proxy-dependency":
        manifest = source / "proxy/Cargo.toml"
        original_manifest = manifest.read_text()
        updated_manifest = original_manifest.replace("safeyolo-github-checks.workspace = true\n", "", 1)
        assert updated_manifest != original_manifest
        manifest.write_text(updated_manifest)
        lock = source / "proxy/Cargo.lock"
        text = lock.read_text()
        start = text.index('[[package]]\nname = "safeyolo-proxy"')
        end = text.index('[[package]]', start + 1)
        updated_section = text[start:end].replace(' "safeyolo-github-checks",\n', '', 1)
        assert updated_section != text[start:end]
        lock.write_text(text[:start] + updated_section + text[end:])
    elif change == "test-target":
        manifest = source / "proxy/src/operator_cli/Cargo.toml"
        manifest.write_text(manifest.read_text() + '\n[[test]]\nname="fixture_probe"\npath="../../component-tests/fixture_probe.rs"\n')
        target = source / "proxy/component-tests/fixture_probe.rs"
        target.parent.mkdir(parents=True)
        target.write_text("#[test] fn probe() {}\n")
    elif change == "renderer-test":
        target = source / "proxy/src/operator_cli/tests/coord_output.rs"
        target.parent.mkdir(parents=True)
        target.write_text("#[test] fn probe() {}\n")
    else:
        manifest = source / "proxy/Cargo.toml"
        manifest.write_text(manifest.read_text() + '\n[profile.release]\nopt-level=1\n')
    for arguments in (("git", "add", "."), ("git", "-c", "user.name=Fixture",
                      "-c", "user.email=fixture@example.test", "commit", "-qm", "compiler boundary")):
        assert run(*arguments, cwd=source).returncode == 0
    current = run("git", "rev-parse", "HEAD", cwd=source).stdout.strip()
    monkeypatch.setattr(selection, "ROOT", source)
    assert selection.same_runtime_source(original, current, "coord-pair") == allowed


@pytest.mark.parametrize("difference", ["match", "skipped-test", "missing-test", "duplicate-test", "failed-job",
                                       "wrong-attempt", "wrong-runner", "wrong-platform", "ambiguous-job",
                                       "unknown-matrix", "matrix-setting", "test-command", "test-guard",
                                       "toolchain", "environment", "step-order"])
def test_coord_lane_split_retains_producer_inputs_and_successful_tests(monkeypatch, difference):
    from scripts.select_ci_checks import native_job_recipe

    workflow = select_ci_checks.parse_workflow_yaml((ROOT / selection.HOST_WORKFLOW).read_text())
    candidate = native_job_recipe(workflow, "coord-client", include_tests=True)
    previous = copy.deepcopy(candidate)
    previous["job"]["strategy"]["matrix"]["os"] = "${{ fromJSON(needs.native-changes.outputs.shared_linux_coord == 'true' && '[\"macos-latest\"]' || '[\"ubuntu-24.04\",\"macos-latest\"]') }}"
    names = {"Test Coord implementation without root integration targets",
             "Test native MCP input, output and refusal contracts",
             "Test current native Coord bootstrap and refusal boundaries"}
    for step in previous["job"]["steps"]:
        if step.get("name") in names:
            step.pop("if")
    job = {"name": "Coord client contracts (ubuntu-24.04)", "run_attempt": 1,
           "runner_name": "producer", "labels": ["ubuntu-24.04"], "status": "completed", "conclusion": "success",
           "steps": [{"name": name, "conclusion": "success"} for name in sorted(names)]}
    jobs = [job]
    if difference == "skipped-test":
        job["steps"][0]["conclusion"] = "skipped"
    elif difference == "missing-test":
        job["steps"].pop()
    elif difference == "duplicate-test":
        job["steps"].append(job["steps"][0])
    elif difference == "failed-job":
        job["conclusion"] = "failure"
    elif difference == "wrong-attempt":
        job["run_attempt"] = 2
    elif difference == "wrong-runner":
        job["runner_name"] = "another-runner"
    elif difference == "wrong-platform":
        job["labels"] = ["macos-latest"]
    elif difference == "ambiguous-job":
        jobs.append(copy.deepcopy(job))
    elif difference == "unknown-matrix":
        candidate["job"]["strategy"]["matrix"]["os"] = ["ubuntu-latest"]
    elif difference == "matrix-setting":
        candidate["job"]["strategy"]["max-parallel"] = 1
    elif difference in {"test-command", "test-guard"}:
        step = next(step for step in candidate["job"]["steps"] if step.get("name") in names)
        step["run" if difference == "test-command" else "if"] = "unknown"
    elif difference == "toolchain":
        candidate["job"]["steps"][1]["run"] += "\nrustup default stable\n"
    elif difference == "environment":
        candidate["job"]["env"]["RUSTFLAGS"] = "--cfg=unqualified"
    elif difference == "step-order":
        candidate["job"]["steps"].reverse()
    monkeypatch.setattr(selection, "pages", lambda endpoint, field: jobs)
    assert selection.same_coord_production([previous, candidate],
                                           {"run_id": 10, "run_attempt": 1, "runner_name": "producer"}) == (difference == "match")


@pytest.mark.parametrize("input_template", ["host"], indirect=True)
@pytest.mark.parametrize("case", ["matching", "changed-assertion-fails", "missing", "launcher", "failed-producer"])
@pytest.mark.parametrize("contract", ["host_cli", "host_journeys", "desktop_approvals", "agent_lifecycle", "oauth_refresh"])
def test_host_process_workflow_runs_candidate_assertions_without_cargo_or_builds_missing_inputs(inputs, case, contract):
    data = inputs
    source, environment = data["source"], data["environment"]
    test = source / f"tests/proxy_contracts/test_native_{contract}.py"
    test.parent.mkdir(parents=True)
    test.write_text(
        "import os, pathlib, subprocess\n"
        "def test_changed_process_assertion():\n"
        "    for name in ('SAFEYOLO_NATIVE_CLI', 'SAFEYOLO_RUST_PROXY'):\n"
        "        assert 'commit=' + os.environ['EXPECTED_BUILD'] in subprocess.check_output([os.environ[name], '--version'], text=True)\n"
        "    pathlib.Path(os.environ['ASSERTIONS_RUN']).write_text('candidate assertions ran')\n"
        f"    assert {case != 'changed-assertion-fails'}\n"
    )
    if contract == "host_cli":
        test.with_name("test_offline_recovery.py").write_text(
            test.read_text().replace("    assert False\n", "    assert True\n")
        )
    if contract in {"desktop_approvals", "agent_lifecycle"}:
        # The real desktop consumer runs the complete process suite. Populate
        # its other unchanged fixture modules, while only the edited assertion
        # above can fail. Every module still executes the staged binary pair.
        source_text = test.read_text().replace("    assert False\n", "    assert True\n")
        for name in {"desktop", "desktop_approvals", "desktop_delegation", "desktop_optional", "web_publication", "agent_lifecycle"} - {contract}:
            test.with_name(f"test_native_{name}.py").write_text(source_text)
    if case == "launcher":
        launcher = source / "cli/src/safeyolo/launchers/tmux-common.sh"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("changed fixture input\n")
    for args in (("git", "add", "."), ("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                                         "commit", "-qm", "changed candidate process assertion")):
        result = run(*args, cwd=source)
        assert result.returncode == 0, result.stderr
    candidate = run("git", "rev-parse", "HEAD", cwd=source).stdout.strip()
    environment.update(SAFEYOLO_BUILD_REVISION=candidate, CLI_TESTS="false", HOST_TESTS=str(contract == "host_cli").lower(),
                       HOST_JOURNEY_TESTS=str(contract == "host_journeys").lower(),
                       DESKTOP_TESTS=str(contract in {"desktop_approvals", "agent_lifecycle"}).lower(),
                       GATEWAY_REFRESH_TESTS=str(contract == "oauth_refresh").lower(), RUNNER_OS="Linux",
                       SAFEYOLO_NATIVE_CLI=str(source / "proxy/target/release/safeyolo"),
                       SAFEYOLO_RUST_PROXY=str(source / "proxy/target/release/safeyolo-proxy"),
                       EXPECTED_BUILD=data["receipt"]["source_revision"],
                       GITHUB_ENV=str(source.parent / "job-env"), ASSERTIONS_RUN=str(source.parent / "assertions-run"))
    name = data["artifact"]["name"].replace("-host-", "-proxy-")
    data["routes"][f"repos/{selection.REPOSITORY}/actions/artifacts?name={name}&per_page=100"] = [{"artifacts": []}]
    if case == "missing":
        name = data["artifact"]["name"]
        data["routes"][f"repos/{selection.REPOSITORY}/actions/artifacts?name={name}&per_page=100"] = [{"artifacts": []}]
    elif case == "failed-producer":
        data["producer"]["conclusion"] = "failure"
    data["prepare"]()
    job = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]["native-process-contracts"]
    steps = {step["name"]: step for step in job["steps"] if "name" in step}
    reused = case in {"matching", "changed-assertion-fails"}
    result = run("bash", "-eo", "pipefail", "-c", steps["Reuse the matching CLI and proxy"]["run"],
                 cwd=source, env=environment)
    assert result.returncode == 0, result.stderr
    assert Path(environment["GITHUB_OUTPUT"]).read_text() == f"reused={str(reused).lower()}\n"
    environment.update(CLI_REUSED="false", HOST_REUSED=str(reused).lower())
    result = run("bash", "-eo", "pipefail", "-c", steps["Stage verified process executables"]["run"],
                 cwd=source, env=environment)
    assert result.returncode == 0, result.stderr
    # Install a failing compiler adapter after selection. Matching inputs must
    # never reach it; fallback must request exactly the production pair.
    calls = source.parent / "cargo-calls"
    compiler = source / "scripts/cargo_with_space.sh"
    compiler.write_text(f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{calls}'\nexit 77\n")
    compiler.chmod(0o755)
    build = steps["Build unmatched production process executables"]
    condition = build["if"].replace("steps.cli_input.outputs.reused", "'false'").replace(
        "steps.host_input.outputs.reused", repr(str(reused).lower()))
    condition = condition.replace("steps.proof.outputs.reused", "'false'")
    required = run("bash", "-c", f"[[ {condition} ]]", cwd=source, env=environment).returncode == 0
    assert required != reused
    if required:
        result = run("bash", "-eo", "pipefail", "-c", build["run"], cwd=source, env=environment)
        assert result.returncode == 77
        assert "--bin safeyolo --bin safeyolo-proxy" in calls.read_text()
        assert ("--bin safeyolo-coord" in calls.read_text()) == (contract in {"host_cli", "host_journeys"})
        assert not Path(environment["ASSERTIONS_RUN"]).exists()
        return
    result = run("bash", "-eo", "pipefail", "-c", steps["Select the verified executable identity"]["run"],
                 cwd=source, env=environment)
    assert result.returncode == 0, result.stderr
    assert f"SAFEYOLO_BUILD_REVISION={data['receipt']['source_revision']}" in Path(environment["GITHUB_ENV"]).read_text()
    uv = Path(environment["PATH"].split(os.pathsep)[0]) / "uv"
    uv.write_text(f'#!/bin/sh\nshift 3\nexec "{sys.executable}" -m pytest "$@"\n')
    uv.chmod(0o755)
    result = run("bash", "-eo", "pipefail", "-c", steps["Run changed public CLI and host assertions"]["run"],
                 cwd=source, env=environment)
    assert result.returncode == (1 if case == "changed-assertion-fails" else 0), result.stdout + result.stderr
    assert Path(environment["ASSERTIONS_RUN"]).read_text() == "candidate assertions ran"
    assert (source / "proxy/target/release/safeyolo-coord").exists() == (contract in {"host_cli", "host_journeys"})
    assert not calls.exists(), "Reused executables invoked Cargo"
    report = ET.parse(Path(environment["RUNNER_TEMP"]) / "native-process.xml").getroot()
    assert bool(report.findall(".//failure")) == (case == "changed-assertion-fails")
    assert report.findall(".//testcase"), "Candidate assertions have no retained result"



@pytest.mark.parametrize("input_template", ["host"], indirect=True)
@pytest.mark.parametrize("kind,availability", [
    ("coord", "raw-host"), ("proxy", "raw-host"),
    ("coord", "raw-host-then-scheduled"), ("proxy", "raw-host-then-scheduled"),
    ("proxy", "dedicated-push"),
    ("proxy", "dedicated-push-test-interpreter"),
    ("proxy", "dedicated-push-build-change"),
])
def test_matching_runtime_skips_raw_pushes_and_keeps_qualified_producers(inputs, kind, availability):
    data = inputs
    prefix = f"repos/{selection.REPOSITORY}"
    host_name = data["artifact"]["name"]
    selected_name = host_name.replace("-host-", f"-{kind}-")
    data["routes"][f"{prefix}/actions/artifacts?name={selected_name}&per_page=100"] = [{"artifacts": []}]
    if availability.startswith("dedicated-push"):
        data["artifact"]["name"] = selected_name
        data["routes"][f"{prefix}/actions/artifacts?name={host_name}&per_page=100"] = [{"artifacts": []}]
        data["routes"][f"{prefix}/actions/artifacts?name={selected_name}&per_page=100"] = [{"artifacts": [data["artifact"]]}]
        data["producer"].update(path=selection.HOST_WORKFLOW, event="push")
        data["job"]["name"] = "Project contracts"
        data["receipt"].update(kind=kind)
        data["receipt"]["producer"].update(workflow=selection.HOST_WORKFLOW, job_key="project-contracts")
        data["receipt"]["files"] = {name: digest for name, digest in data["receipt"]["files"].items()
                                    if name in selection.native_input_files(kind)}
        data["payload"] = {name: content for name, content in data["payload"].items()
                           if name in selection.native_input_files(kind)}
        if availability != "dedicated-push":
            path = data["source"] / selection.HOST_WORKFLOW
            workflow = select_ci_checks.parse_workflow_yaml(path.read_text())
            step_name = ("Install the candidate contract tests" if availability.endswith("interpreter")
                         else "Build only the affected host API and CLI")
            step = next(step for step in workflow["jobs"]["project-contracts"]["steps"] if step.get("name") == step_name)
            step["run"] = (step["run"].replace('echo "$GITHUB_WORKSPACE/.venv/bin" >> "$GITHUB_PATH"\n', '')
                           if availability.endswith("interpreter") else step["run"] + "\nprintf 'changed producer recipe'\n")
            path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
            run("git", "add", ".", cwd=data["source"], check=True)
            run("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "consumer setup or producer change",
                cwd=data["source"], check=True)
            data["environment"]["SAFEYOLO_BUILD_REVISION"] = run("git", "rev-parse", "HEAD", cwd=data["source"]).stdout.strip()
    else:
        raw = {**data["artifact"], "id": 2,
               "workflow_run": {**data["artifact"]["workflow_run"], "id": 20}}
        data["routes"][f"{prefix}/actions/runs/20"] = {
            **data["producer"], "id": 20, "path": selection.HOST_WORKFLOW, "event": "push"}
        data["routes"][f"{prefix}/actions/artifacts?name={host_name}&per_page=100"] = [
            {"artifacts": [raw, data["artifact"]] if availability.endswith("scheduled") else [raw]}]
    data["prepare"]()
    result = run(sys.executable, "scripts/select_blackbox_artifacts.py", "--native-input", kind,
                 "--matching-runtime", "--require-successful-run", "--platform", data["environment"]["INPUT_PLATFORM"],
                 "--revision", data["environment"]["SAFEYOLO_BUILD_REVISION"], "--branch", "master",
                 "--output", str(data["directory"]), cwd=data["source"], env=data["environment"])
    assert result.returncode == 0, result.stderr
    reused = availability not in {"raw-host", "dedicated-push-build-change"}
    assert Path(data["environment"]["GITHUB_OUTPUT"]).read_text() == f"reused={str(reused).lower()}\n"
    calls = Path(data["environment"]["API_CALLS"]).read_text()
    assert "/artifacts/2/zip" not in calls
    assert ("/artifacts/1/zip" in calls) == (availability != "raw-host")
    if reused:
        assert {path.name for path in data["directory"].iterdir()} == {*selection.native_input_files(kind), selection.INPUT_RECEIPT}
        assert (data["directory"] / selection.INPUT_RECEIPT).read_bytes() == data["payload"][selection.INPUT_RECEIPT]
    else:
        assert not data["directory"].exists()


@pytest.mark.parametrize("input_template", ["host"], indirect=True)
@pytest.mark.parametrize("producer_job", ["coord-client", "focused-pr"])
@pytest.mark.parametrize("case", ["match", "guest-command-lock", "guest-recipe", "missing", "source", "failed-parent",
                                  "failed-job", "settings", "checksum", "unreceipted", "push", "lane-split"])
def test_project_caller_reuses_a_qualified_same_source_coord_pair(inputs, case, producer_job):
    data = inputs
    environment = data["environment"]
    pair = Path(environment["RUNNER_TEMP"]) / "pair"
    (pair / "guest").mkdir(parents=True)
    (pair / "safeyolo-coord").write_bytes(data["payload"]["safeyolo-coord"])
    guest = data["source"] / "guest/command/target/release"
    for suffix in ("", ".version", ".sha256"):
        shutil.copy2(guest / ("safeyolo-coord" + suffix), pair / "guest")
    saved = run(sys.executable, "scripts/select_blackbox_artifacts.py", "--native-input", "coord-pair",
                "--save-native-input", "--platform", environment["INPUT_PLATFORM"],
                "--revision", environment["SAFEYOLO_BUILD_REVISION"], "--output", str(pair),
                cwd=data["source"], env=dict(environment, GITHUB_JOB=producer_job))
    assert saved.returncode == 0, saved.stderr
    data["receipt"] = json.loads((pair / selection.INPUT_RECEIPT).read_bytes())
    data["payload"] = {name: (pair / name).read_bytes() for name in selection.native_input_files("coord-pair")}
    data["artifact"]["name"] = data["artifact"]["name"].replace("-host-", "-coord-")
    data["job"]["name"] = ("Coord client contracts (ubuntu-24.04)" if producer_job == "coord-client"
                           else "Native platform validation (Ubuntu)")
    data["routes"][f"repos/{selection.REPOSITORY}/actions/artifacts?name={data['artifact']['name']}&per_page=100"] = [
        {"artifacts": [] if case == "missing" else [data["artifact"]]}]
    if case == "lane-split":
        path = data["source"] / selection.HOST_WORKFLOW
        workflow = select_ci_checks.parse_workflow_yaml(path.read_text())
        job = workflow["jobs"]["coord-client"]
        job["strategy"]["matrix"]["os"] = "${{ fromJSON(needs.native-changes.outputs.shared_linux_coord == 'true' && '[\"macos-latest\"]' || '[\"ubuntu-24.04\",\"macos-latest\"]') }}"
        names = {"Test Coord implementation without root integration targets",
                 "Test native MCP input, output and refusal contracts",
                 "Test current native Coord bootstrap and refusal boundaries"}
        for step in job["steps"]:
            if step.get("name") in names:
                step.pop("if")
        path.write_text(yaml.dump(workflow, Dumper=WORKFLOW_DUMPER))
        data["job"].update(run_attempt=1, labels=["ubuntu-24.04"],
                           steps=[{"name": name, "conclusion": "success"} for name in sorted(names)])
    if case in {"guest-recipe", "guest-command-lock", "source", "lane-split"}:
        path = ("scripts/build_guest_command.sh" if case == "guest-recipe" else
                "guest/command/Cargo.lock" if case == "guest-command-lock" else "proxy/coord/src/main.rs")
        if case != "lane-split":
            changed = data["source"] / path
            changed.parent.mkdir(parents=True, exist_ok=True)
            changed.write_text(changed.read_text() + "\n# changed recipe\n" if changed.exists() else "changed source\n")
        for arguments in (("git", "add", "."), ("git", "-c", "user.name=Fixture",
                          "-c", "user.email=fixture@example.test", "commit", "-qm", "candidate input")):
            assert run(*arguments, cwd=data["source"]).returncode == 0
        environment["SAFEYOLO_BUILD_REVISION"] = run("git", "rev-parse", "HEAD", cwd=data["source"]).stdout.strip()
    if case == "settings":
        data["receipt"]["settings"]["guest_target"] = "wrong-target"
    elif case == "checksum":
        data["payload"]["guest/safeyolo-coord"] += b"changed guest bytes"
    elif case == "failed-parent":
        data["producer"]["conclusion"] = "failure"
    elif case == "failed-job":
        data["job"]["conclusion"] = "failure"
    elif case == "push":
        data["producer"]["event"] = "push"
    data["prepare"]()
    if case == "unreceipted":
        with zipfile.ZipFile(environment["ARTIFACT_ZIP"], "w") as archive:
            for name, content in data["payload"].items():
                if name != selection.INPUT_RECEIPT:
                    archive.writestr(name, content)
        data["artifact"]["digest"] = "sha256:" + packages.sha256(Path(environment["ARTIFACT_ZIP"]))
        Path(environment["API_ROUTES"]).write_text(json.dumps(data["routes"]))
    shutil.rmtree(guest)
    steps = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]["project-contracts"]["steps"]
    step = next(step for step in steps if step.get("id") == "reuse_coord")
    result = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"],
                 cwd=data["source"], env=environment)
    if case == "checksum":
        assert result.returncode != 0 and "checksums differ" in result.stderr
        assert not Path(environment["GITHUB_OUTPUT"]).exists()
        return
    assert result.returncode == 0, result.stderr
    reused = case in {"match", "guest-command-lock", "push", "lane-split"}
    assert Path(environment["GITHUB_OUTPUT"]).read_text() == f"reused={str(reused).lower()}\n"
    stage = next(step for step in steps if step.get("name") == "Stage the matching project runtime inputs")
    staged = run("bash", "-eo", "pipefail", "-c", stage["run"], cwd=data["source"],
                 env=dict(environment, REUSE_PROJECT="false", REUSE_COORD=str(reused).lower()))
    assert staged.returncode == 0, staged.stderr
    assert guest.exists() == reused
    if reused:
        assert {path.name for path in guest.iterdir()} == {"safeyolo-coord" + suffix for suffix in ("", ".version", ".sha256")}
        for path in guest.iterdir():
            assert path.read_bytes() == data["payload"]["guest/" + path.name]
        assert (data["directory"] / "safeyolo-coord").read_bytes() == data["payload"]["safeyolo-coord"]
    else:
        assert not (data["directory"] / "safeyolo-coord").exists()


@pytest.mark.parametrize("availability", ["match", "empty", "failed-parent", "pull-request", "changed-runtime", "changed-budget"])
@pytest.mark.parametrize("input_template", ["host"], indirect=True)
def test_project_test_edit_reuses_runtime_or_builds_only_its_host_callers(inputs, availability):
    data = inputs
    proxy_name = data["artifact"]["name"].replace("-host-", "-proxy-")
    data["routes"][f"repos/{selection.REPOSITORY}/actions/artifacts?name={proxy_name}&per_page=100"] = [{"artifacts": []}]
    if availability == "empty":
        for page in data["routes"].values():
            if isinstance(page, list) and page and "artifacts" in page[0]:
                page[0]["artifacts"] = []
    elif availability == "failed-parent":
        data["producer"].update(conclusion="failure")
    elif availability == "pull-request":
        data["producer"].update(event="pull_request")
    elif availability in ("changed-runtime", "changed-budget"):
        changed = data["source"] / ("proxy/src/http_support.rs" if availability == "changed-runtime" else "proxy/src/policy/budgets.rs")
        changed.parent.mkdir(parents=True, exist_ok=True)
        changed.write_text("changed runtime\n")
        for arguments in (("git", "add", "."), ("git", "-c", "user.name=Fixture",
                          "-c", "user.email=fixture@example.test", "commit", "-qm", "new runtime")):
            assert run(*arguments, cwd=data["source"]).returncode == 0
        data["environment"]["SAFEYOLO_BUILD_REVISION"] = run("git", "rev-parse", "HEAD", cwd=data["source"]).stdout.strip()
    data["prepare"]()
    jobs = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]
    steps = jobs["project-contracts"]["steps"]
    reuse_id = "reuse_project"
    reuse = next(step for step in steps if step.get("id") == reuse_id)
    result = run("bash", "-eo", "pipefail", "-c", reuse["run"], cwd=data["source"], env=data["environment"])
    assert result.returncode == 0, result.stderr
    reused = str(availability == "match").lower()
    assert Path(data["environment"]["GITHUB_OUTPUT"]).read_text() == f"reused={reused}\n"
    assert ("/artifacts/1/zip" in Path(data["environment"]["API_CALLS"]).read_text()) == (availability == "match")
    build = next(step for step in steps if step.get("name") == "Build only the affected host API and CLI")
    condition = build["if"].replace("needs.native-changes.outputs.project_source", "'false'")
    condition = condition.replace("steps.proof.outputs.reused", "'false'").replace("github.event_name", "'pull_request'")
    condition = condition.replace(f"steps.{reuse_id}.outputs.reused", f"'{reused}'")
    stub = data["source"] / "scripts/cargo_with_space.sh"
    stub.write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/compiler-args"\n')
    stub.chmod(0o755)
    result = run("bash", "-eo", "pipefail", "-c", f'if [[ {condition} ]]; then\n{build["run"]}\nfi',
                 cwd=data["source"], env=data["environment"])
    assert result.returncode == 0, result.stderr
    compiler_args = Path(data["environment"]["RUNNER_TEMP"]) / "compiler-args"
    if availability == "match":
        assert not compiler_args.exists()
        return
    arguments = compiler_args.read_text().splitlines()
    binaries = ["--bin", "safeyolo", "--bin", "safeyolo-proxy"]
    assert arguments == ["build", "--release", "--locked", "--manifest-path", "proxy/Cargo.toml",
                         *binaries, "--message-format=json"]

@pytest.mark.parametrize("availability", ["match", "scoped-dispatch", "renderer-then-test", "cli-then-test", "empty", "failed-parent", "pull-request", "changed-budget",
                                        "consumer-change", "command-change", "missing-build-header", "unknown-preparation",
                                        "receipt-command", "receipt-environment", "receipt-guard", "upload-input",
                                        "consumer-command", "consumer-environment", "job-environment", "build-environment",
                                        "test-command", "stage-guard", "stage-after-build", "identity-before-build", "consumer-guard"])
@pytest.mark.parametrize("input_template", ["host"], indirect=True)
@pytest.mark.parametrize("contract", ["budget", "circuit", "matching"])
@pytest.mark.parametrize("proof_reused", [False, True])
def test_policy_runtime_reuses_only_the_qualified_proxy(inputs, availability, contract, proof_reused):
    data = inputs
    workflow = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/proxy-rust.yml").read_text())
    steps = workflow["jobs"]["policy-control"]["steps"]
    record = next(step for step in steps if step.get("id") == "policy_receipt")
    assert " ".join(record["if"].split()) == (
        "(github.event_name == 'push' || (github.event_name == 'workflow_dispatch' && inputs.policy_proxy_only)) && "
        "github.ref_name == github.event.repository.default_branch && "
        "steps.policy_build.outcome == 'success'"
    )
    matching = contract == "matching"
    data["environment"]["POLICY_MATCHING"] = str(matching).lower()
    producer = dict(data["environment"], GITHUB_JOB="policy-control",
                    GITHUB_WORKFLOW_REF=f"{selection.REPOSITORY}/{selection.HOST_WORKFLOW}@refs/heads/master")
    built = data["source"] / "proxy/target/release"
    built.mkdir(parents=True)
    (built / "safeyolo-proxy").write_bytes(data["payload"]["safeyolo-proxy"])
    if matching:
        (built / "safeyolo").write_bytes(data["payload"]["safeyolo"])
    result = run("bash", "-eo", "pipefail", "-c", record["run"], cwd=data["source"], env=producer)
    assert result.returncode == 0, result.stderr
    name = "linux-proxy-amd64-production" if matching else "linux-policy-proxy-amd64-production"
    upload = next(step for step in steps if step.get("with", {}).get("name") == name)
    assert "steps.policy_receipt.outcome == 'success'" in upload["if"]
    data["payload"] = {Path(path).name: (data["source"] / path).read_bytes()
                       for path in upload["with"]["path"].splitlines()}
    binaries = {"safeyolo", "safeyolo-proxy"} if matching else {"safeyolo-proxy"}
    assert set(data["payload"]) == {*binaries, selection.INPUT_RECEIPT}
    data["receipt"] = json.loads(data["payload"][selection.INPUT_RECEIPT])
    shutil.rmtree(built)
    for other in ("host", "policy-proxy", "proxy"):
        other_name = f"linux-{other}-amd64-production"
        if other_name == name:
            continue
        data["routes"][f"repos/{selection.REPOSITORY}/actions/artifacts?name={other_name}&per_page=100"] = [
            {"artifacts": []},
        ]
    data["artifact"]["name"] = name
    data["routes"][f"repos/{selection.REPOSITORY}/actions/artifacts?name={name}&per_page=100"] = [
        {"artifacts": [] if availability == "empty" else [data["artifact"]]},
    ]
    data["producer"].update(path=selection.HOST_WORKFLOW, event="push")
    if availability == "scoped-dispatch":
        data["producer"]["event"] = "workflow_dispatch"
    data["job"]["name"] = "Affected proxy control contracts"
    assert data["receipt"]["kind"] == ("proxy" if matching else "policy-proxy")
    assert data["receipt"]["platform"] == "linux-amd64"
    assert set(data["receipt"]["files"]) == binaries
    assert data["receipt"]["settings"]["features"] == ("default" if matching else "no-default-features")
    if availability == "failed-parent":
        data["producer"]["conclusion"] = "failure"
    if availability == "pull-request":
        data["producer"]["event"] = "pull_request"
    if availability in {"renderer-then-test", "cli-then-test"}:
        renderer = data["source"] / ("proxy/operator-output/src/help.rs" if availability == "renderer-then-test"
                                    else "proxy/src/bin/safeyolo.rs")
        renderer.parent.mkdir(parents=True, exist_ok=True)
        renderer.write_text("Changed CLI-only help source\n")
        assert run("git", "add", ".", cwd=data["source"]).returncode == 0
        assert run("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                   "commit", "-qm", "renderer-only change", cwd=data["source"]).returncode == 0
    path = ("proxy/src/policy/budgets.rs" if availability == "changed-budget" else
            "tests/proxy_contracts/test_agent_api_budgets.py" if contract == "budget" else
            "tests/proxy_contracts/test_gateway_scope.py" if matching else
            "tests/proxy_contracts/test_circuit_reload.py")
    changed = data["source"] / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    changed.write_text("candidate input\n")
    recipe_changes = {"consumer-change", "command-change", "missing-build-header", "unknown-preparation",
                      "receipt-command", "receipt-environment", "receipt-guard", "upload-input",
                      "consumer-command", "consumer-environment", "job-environment", "build-environment", "test-command",
                      "stage-guard", "stage-after-build", "identity-before-build", "consumer-guard"}
    if availability in recipe_changes:
        workflow_path = data["source"] / selection.HOST_WORKFLOW
        candidate_workflow = select_ci_checks.parse_workflow_yaml(workflow_path.read_text())
        candidate_steps = candidate_workflow["jobs"]["policy-control"]["steps"]
        setup = next(step for step in candidate_steps if step.get("name") == "Prepare the pinned NATS test binary")
        # A known consumer can change its selection without changing produced bytes.
        proof_guard = "steps.proof.outputs.reused != 'true' && ("
        setup["if"] = setup["if"][len(proof_guard):-1]
        if availability == "consumer-guard":
            setup["if"] = "false"
        if availability.startswith("stage-"):
            stage = next(step for step in candidate_steps if step.get("name") == "Stage the verified host executables")
            if availability == "stage-guard":
                stage["if"] = "true"
            else:
                candidate_steps.remove(stage)
                candidate_steps.insert(next(i for i, step in enumerate(candidate_steps) if step.get("id") == "policy_build") + 1, stage)
        if availability == "identity-before-build":
            identity = next(step for step in candidate_steps if step.get("name") == "Select the verified executable identity")
            candidate_steps.remove(identity)
            candidate_steps.insert(next(i for i, step in enumerate(candidate_steps) if step.get("id") == "policy_build"), identity)
        if availability == "unknown-preparation":
            stage = next(step for step in candidate_steps if step.get("name") == "Stage the verified host executables")
            stage["run"] += "exit 1\n"
        if availability == "command-change":
            build = next(step for step in candidate_steps if step.get("id") == "policy_build")
            build["run"] = build["run"].replace("--release", "--profile unqualified")
        if availability.startswith("receipt-"):
            receipt_step = next(step for step in candidate_steps if step.get("id") == "policy_receipt")
            if availability == "receipt-command":
                receipt_step["run"] = "printf '\\npostprocess-v2\\n' >> proxy/target/release/safeyolo-proxy\n" + receipt_step["run"]
            elif availability == "receipt-environment":
                receipt_step["env"]["POLICY_MATCHING"] = "false"
            else:
                receipt_step["if"] = False
        if availability == "upload-input":
            retained = next(step for step in candidate_steps if step.get("name") == upload["name"])
            retained["with"]["path"] += "proxy/target/release/unknown-input\n"
        if availability == "consumer-command":
            setup["run"] += "printf '\\npostprocess-v2\\n' >> proxy/target/release/safeyolo-proxy\n"
        if availability == "consumer-environment":
            setup["env"]["PATH"] = "${{ runner.temp }}/unknown-tools"
        if availability == "job-environment":
            candidate_workflow["jobs"]["policy-control"]["env"]["SAFEYOLO_BUILD_PROFILE"] = "unqualified"
        if availability == "build-environment":
            next(step for step in candidate_steps if step.get("id") == "policy_build")["env"]["POLICY_MATCHING"] = "false"
        if availability == "test-command":
            assertion = next(step for step in candidate_steps if step.get("name") == "Test budget enforcement and Agent API boundaries")
            assertion["run"] += "printf '\\npostprocess-v2\\n' >> proxy/target/release/safeyolo-proxy\n"
        workflow_path.write_text(yaml.dump(candidate_workflow, Dumper=WORKFLOW_DUMPER))
        data["job"]["run_attempt"] = 1
        data["routes"]["repos/craigbalding/safeyolo/actions/jobs/100/logs"] = (
            '##[group]Run binaries=(--bin safeyolo-proxy)\n'
            f'  POLICY_MATCHING: {str(matching).lower()}\n  PROCESS_TESTS: false\n  HOST_TESTS: false\n  HOST_JOURNEY_TESTS: false\n##[endgroup]\n'
            if availability != "missing-build-header" else "no build header")
    for arguments in (("git", "add", "."), ("git", "-c", "user.name=Fixture",
                      "-c", "user.email=fixture@example.test", "commit", "-qm", "candidate")):
        assert run(*arguments, cwd=data["source"]).returncode == 0
    data["environment"]["SAFEYOLO_BUILD_REVISION"] = run("git", "rev-parse", "HEAD", cwd=data["source"]).stdout.strip()
    data["prepare"]()
    reuse = next(step for step in steps if step.get("id") == "policy_runtime")
    result = run("bash", "-eo", "pipefail", "-c", reuse["run"], cwd=data["source"], env=data["environment"])
    assert result.returncode == 0, result.stderr
    selected = availability in {"match", "scoped-dispatch", "consumer-change"} or (
        availability in {"renderer-then-test", "cli-then-test"} and not matching
    )
    assert Path(data["environment"]["GITHUB_OUTPUT"]).read_text() == f"reused={str(selected).lower()}\n"
    downloaded = selected or availability in recipe_changes
    assert ("/artifacts/1/zip" in Path(data["environment"]["API_CALLS"]).read_text()) == downloaded
    if selected:
        stage = next(step for step in steps if step.get("name") == "Stage the verified host executables")
        result = run("bash", "-eo", "pipefail", "-c", stage["run"], cwd=data["source"], env=data["environment"])
        assert result.returncode == 0, result.stderr
        staged = data["source"] / "proxy/target/release"
        assert {path.name for path in staged.iterdir()} == binaries
        for name in binaries:
            assert (staged / name).read_bytes() == data["payload"][name]
    build = next(step for step in steps if step.get("id") == "policy_build")
    condition = build["if"].replace("steps.policy_runtime.outputs.reused", f"'{str(selected).lower()}'")
    condition = condition.replace("steps.proof.outputs.reused", repr(str(proof_reused).lower()))
    condition = condition.replace("env.PUBLISH_RUNTIME", "'true'")
    condition = condition.replace("needs.native-changes.outputs.policy_tests", repr(str(contract == "budget").lower()))
    condition = condition.replace("needs.native-changes.outputs.circuit_tests", repr(str(contract == "circuit").lower()))
    condition = condition.replace("needs.native-changes.outputs.policy_matching_tests", repr(str(matching).lower()))
    stub = data["source"] / "scripts/cargo_with_space.sh"
    stub.write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/compiler-args"\n')
    stub.chmod(0o755)
    result = run("bash", "-eo", "pipefail", "-c", f'if [[ {condition} ]]; then\n{build["run"]}\nfi',
                 cwd=data["source"], env=data["environment"])
    assert result.returncode == 0, result.stderr
    compiler_args = Path(data["environment"]["RUNNER_TEMP"]) / "compiler-args"
    if selected or proof_reused:
        assert not compiler_args.exists()
    else:
        assert compiler_args.read_text().splitlines() == [
            "build", "--release", "--locked", "--manifest-path", "proxy/Cargo.toml",
            "--bin", "safeyolo-proxy", *(["--bin", "safeyolo"] if matching else ["--no-default-features"]), "--message-format=json",
        ]


@pytest.mark.parametrize("input_template", ["host"], indirect=True)
@pytest.mark.parametrize("kind", [
    "match", "empty", "expired", "api", "changed-recipe", "pull-request",
    "failed-run", "missing-qualification", "bad-member",
    "scheduled", "scheduled-failed-producer", "scheduled-workflow-identity",
    "scheduled-changed-workflow", "scheduled-missing-preparation", "scheduled-cancelled",
])
def test_runsc_reuse_reads_only_unchanged_trusted_default_branch_outputs(inputs, kind):
    data = inputs
    source = data["source"]
    environment = data["environment"]
    payload_names = subprocess.check_output(
        ["bash", "-c", "source scripts/native_package.sh; runsc_files"], cwd=source, text=True,
    ).splitlines()
    payload = {name: name.encode() for name in payload_names}
    sums = "".join(f"{hashlib.sha256(value).hexdigest()}  {name}\n" for name, value in payload.items())
    if kind == "bad-member":
        payload["runsc"] = b"changed runtime"
    archive = Path(environment["RUNNER_TEMP"]) / "runsc.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        for name, value in payload.items():
            bundle.writestr(name, value)
        bundle.writestr("SHA256SUMS", sums)
    artifact = {**data["artifact"], "name": "runsc-linux-amd64", "digest": "sha256:" + packages.sha256(archive)}
    if kind == "expired":
        artifact["expired"] = True
    if kind == "api":
        environment["API_FAILURE"] = "true"
    producer = {**data["producer"], "path": selection.HOST_WORKFLOW, "event": "push"}
    job = {**data["job"], "name": "Native platform validation (Ubuntu)",
           "steps": [{"name": "Retain the complete patched gVisor runtime", "conclusion": "success"},
                     {"name": "Qualify the packaged patched gVisor runtime", "conclusion": "success"}]}
    workflow = ".github/workflows/guest-test-inputs.yml"
    if kind.startswith("scheduled"):
        producer.update(event="schedule", conclusion="failure", referenced_workflows=[{
            "path": f"{selection.REPOSITORY}/{workflow}@{producer['head_sha']}",
            "ref": "refs/heads/master", "sha": producer["head_sha"],
        }])
        job["name"] = "guest-inputs (amd64) / build"
        job["steps"][1]["name"] = "Prepare the complete patched gVisor runtime"
    if kind == "pull-request":
        producer["event"] = "pull_request"
    if kind == "failed-run":
        producer["conclusion"] = "failure"
    if kind == "scheduled-cancelled":
        producer["conclusion"] = "cancelled"
    if kind == "scheduled-failed-producer":
        job["conclusion"] = "failure"
    if kind == "scheduled-workflow-identity":
        producer["referenced_workflows"][0]["sha"] = "0" * 40
    if kind in {"missing-qualification", "scheduled-missing-preparation"}:
        job["steps"] = job["steps"][:1]
    if kind in {"changed-recipe", "scheduled-changed-workflow"}:
        recipe = source / (workflow if kind == "scheduled-changed-workflow" else "scripts/native_package.sh")
        recipe.write_text(recipe.read_text() + "\n# Changed runtime recipe.\n")
        for arguments in (("git", "add", "."), ("git", "-c", "user.name=Fixture",
                          "-c", "user.email=fixture@example.test", "commit", "-qm", "changed runtime recipe")):
            assert run(*arguments, cwd=source).returncode == 0
    data["routes"].update({
        f"repos/{selection.REPOSITORY}/actions/artifacts?name=runsc-linux-amd64&per_page=30": {
            "artifacts": [] if kind == "empty" else [artifact],
        },
        f"repos/{selection.REPOSITORY}/actions/runs/10": producer,
        f"repos/{selection.REPOSITORY}/actions/runs/10/attempts/1": producer,
        f"repos/{selection.REPOSITORY}/actions/runs/10/attempts/1/jobs?per_page=100": [{"jobs": [job]}],
    })
    Path(environment["API_ROUTES"]).write_text(json.dumps(data["routes"]))
    environment["ARTIFACT_ZIP"] = str(archive)
    native = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]["focused-pr-build"]
    step = next(step for step in native["steps"] if step.get("id") == "runsc_retained")
    assert step["continue-on-error"] is True
    output = Path(environment["RUNNER_TEMP"]) / "retained-gvisor"
    result = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"],
                 cwd=source, env=environment)
    reused = kind in {"match", "scheduled"}
    outputs = Path(environment["GITHUB_OUTPUT"])
    if kind in {"bad-member", "api"}:
        assert result.returncode == 2 and not outputs.exists()
        if kind == "bad-member":
            assert "member checksums differ" in result.stderr
    else:
        assert result.returncode == 0, result.stderr
        assert outputs.read_text() == f"reused={str(reused).lower()}\n"
    assert ("/artifacts/1/zip" in Path(environment["API_CALLS"]).read_text()) == (reused or kind == "bad-member")
    assert output.exists() == reused
    dependencies = next(step for step in native["steps"] if step.get("name") == "Install patched runtime build dependencies")
    condition = dependencies["if"].replace("needs.native-changes.outputs.rust", "'true'")
    condition = condition.replace("steps.runsc_cache.outputs.cache-hit", "'false'")
    condition = condition.replace("steps.runsc_retained.outputs.reused", shlex.quote(str(reused).lower() if outputs.exists() else ""))
    # continue-on-error keeps the source fallback eligible after a refused donor.
    admitted = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", f"[[ {condition} ]]")
    assert (admitted.returncode == 0) == (not reused)
    if reused:
        assert all((output / name).read_bytes() == value and os.access(output / name, os.X_OK)
                   for name, value in payload.items())


@pytest.mark.parametrize("input_template", ["host"], indirect=True)
@pytest.mark.parametrize("alternative, case, reused", [
    ("host", "tests-only", True),
    ("proxy", "tests-only", True),
    ("host", "raw-push", False),
    ("host", "failed-run", False),
    ("host", "budget-source", False),
    ("proxy", "budget-source", False),
])
def test_policy_contracts_share_only_qualified_matching_proxy_bytes(inputs, alternative, case, reused):
    data = inputs
    artifact_name = data["artifact"]["name"]
    routes = data["routes"]
    endpoint = f"repos/{selection.REPOSITORY}/actions/artifacts?name="
    routes[f"{endpoint}{artifact_name}&per_page=100"] = [{"artifacts": []}]
    for kind in ("policy-proxy", "proxy", "host"):
        name = artifact_name.replace("-host-", f"-{kind}-")
        routes[f"{endpoint}{name}&per_page=100"] = [{"artifacts": []}]
    name = artifact_name.replace("-host-", f"-{alternative}-")
    data["artifact"]["name"] = name
    routes[f"{endpoint}{name}&per_page=100"] = [{"artifacts": [data["artifact"]]}]

    if alternative == "proxy":
        data["receipt"]["kind"] = "proxy"
        data["job"]["name"] = "Project contracts"
        data["producer"].update(event="push", path=selection.HOST_WORKFLOW)
        data["receipt"]["producer"].update(workflow=selection.HOST_WORKFLOW, job_key="project-contracts")
        names = selection.native_input_files("proxy")
        data["receipt"]["files"] = {name: data["receipt"]["files"][name] for name in names}
        data["payload"] = {name: data["payload"][name] for name in names}
    if case == "raw-push":
        data["producer"].update(event="push", path=selection.HOST_WORKFLOW)
    if case == "failed-run":
        data["producer"]["conclusion"] = "failure"

    path = ("proxy/src/policy/budgets.rs" if case == "budget-source" else
            "tests/proxy_contracts/test_connect_budgets.py")
    changed = data["source"] / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    changed.write_text("candidate change\n")
    assert run("git", "add", ".", cwd=data["source"]).returncode == 0
    assert run("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
               "commit", "-qm", "candidate", cwd=data["source"]).returncode == 0
    revision = run("git", "rev-parse", "HEAD", cwd=data["source"]).stdout.strip()
    data["environment"]["SAFEYOLO_BUILD_REVISION"] = revision
    data["prepare"]()

    result = run(sys.executable, "scripts/select_blackbox_artifacts.py", "--native-input", "policy-proxy",
                 "--matching-runtime", "--platform", data["environment"]["INPUT_PLATFORM"], "--revision", revision,
                 "--branch", "master", "--output", str(data["directory"]),
                 cwd=data["source"], env=data["environment"])
    assert result.returncode == 0, result.stderr
    assert Path(data["environment"]["GITHUB_OUTPUT"]).read_text() == f"reused={str(reused).lower()}\n"
    assert ("/artifacts/1/zip" in Path(data["environment"]["API_CALLS"]).read_text()) == reused
    if reused:
        assert {file.name for file in data["directory"].iterdir()} == {"safeyolo-proxy", selection.INPUT_RECEIPT}
        assert (data["directory"] / selection.INPUT_RECEIPT).read_bytes() == data["payload"][selection.INPUT_RECEIPT]
        assert (data["directory"] / "safeyolo-proxy").read_bytes() == data["payload"]["safeyolo-proxy"]
        assert os.access(data["directory"] / "safeyolo-proxy", os.X_OK)
    else:
        assert not data["directory"].exists()

@pytest.mark.parametrize("old_matching,new_matching,process,journey,equivalent", [
    (True, False, True, False, True),
    (False, False, True, False, False),
    (True, False, True, True, False),
    (True, True, False, False, True),
    (False, False, False, False, False),
])
@pytest.mark.parametrize("host", [False, True])
def test_policy_recipe_matches_the_actual_production_argument_blocks(tmp_path, old_matching, new_matching, process, journey, equivalent, host):
    from scripts.select_ci_checks import native_job_recipe

    workflow = select_ci_checks.parse_workflow_yaml((ROOT / selection.HOST_WORKFLOW).read_text())
    before = copy.deepcopy(workflow)
    old_job = before["jobs"]["policy-control"]
    old_job["env"] = {"SAFEYOLO_BUILD_REVISION": old_job["env"]["SAFEYOLO_BUILD_REVISION"]}
    old_job["steps"] = [step for step in old_job["steps"]
                        if step.get("name") not in {
                            "Select the verified executable identity", "Install Linux process test prerequisites",
                            "Prepare the pinned NATS test binary", "Run changed public CLI and host assertions",
                        } and step.get("id") != "proof"]
    old_build = next(step for step in old_job["steps"] if step.get("id") == "policy_build")
    new_build = next(step for step in workflow["jobs"]["policy-control"]["steps"] if step.get("id") == "policy_build")
    old_build["run"] = old_build["run"].replace('; else binaries+=(--no-default-features); fi', '; fi').replace(
        'if [ "$POLICY_MATCHING" = true ] || [ "$PROCESS_TESTS" = true ];',
        'if [ "$POLICY_MATCHING" = true ];',
    ).replace('if [ "$PROCESS_TESTS" = true ] && { [ "$HOST_TESTS" = true ] || [ "$HOST_JOURNEY_TESTS" = true ]; }; then\n'
              '  binaries+=(-p safeyolo-coord --bin safeyolo-coord -p safeyolo-proxy)\nfi\n', '')
    old_receipt = next(step for step in old_job["steps"] if step.get("id") == "policy_receipt")
    old_receipt["run"] = old_receipt["run"].replace(' || [ "$PROCESS_TESTS" = true ]', '')
    for step in old_job["steps"]:
        if step.get("name") == "Retain the verified policy test proxy":
            step["if"] = step["if"].replace(" && env.PROCESS_TESTS != 'true'", '')
        if step.get("name") == "Retain the verified policy CLI and proxy":
            step["if"] = step["if"].replace("(needs.native-changes.outputs.policy_matching_tests == 'true' || env.PROCESS_TESTS == 'true')",
                                          "needs.native-changes.outputs.policy_matching_tests == 'true'")
    flags = ({"POLICY_MATCHING": old_matching, "PROCESS_TESTS": False, "HOST_TESTS": False, "HOST_JOURNEY_TESTS": False},
             {"POLICY_MATCHING": new_matching, "PROCESS_TESTS": process, "HOST_TESTS": host, "HOST_JOURNEY_TESTS": journey})
    equivalent = equivalent and not (process and host)
    recipes = [selection.policy_production_recipe(native_job_recipe(definition, "policy-control", include_tests=True), values)
               for definition, values in zip((before, workflow), flags, strict=True)]
    assert recipes[0] is not None and (recipes[0] == recipes[1]) == equivalent
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    compiler = scripts / "cargo_with_space.sh"
    compiler.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/actual-build-args"\n')
    compiler.chmod(0o755)
    arguments = []
    for build, values in zip((old_build, new_build), flags, strict=True):
        result = run("bash", "-e", "-c", build["run"], cwd=tmp_path,
                     env=os.environ | {key: str(value).lower() for key, value in values.items()} | {"RUNNER_TEMP": str(tmp_path)})
        assert result.returncode == 0, result.stderr
        arguments.append((tmp_path / "actual-build-args").read_text())
    assert (arguments[0] == arguments[1]) == equivalent


@pytest.mark.parametrize("changed", [
    "toolchain", "environment", "command", "unknown-step", "cache-command", "cache-path", "cache-key",
    "proof-condition", "proof-base", "proof-command", "proof-environment",
])
def test_effective_policy_recipe_keeps_compiler_and_unknown_inputs(changed):
    from scripts.select_ci_checks import native_job_recipe

    workflow = select_ci_checks.parse_workflow_yaml((ROOT / selection.HOST_WORKFLOW).read_text())
    old = native_job_recipe(workflow, "policy-control", include_tests=True)
    candidate = copy.deepcopy(workflow)
    job = candidate["jobs"]["policy-control"]
    if changed == "environment":
        job.setdefault("env", {})["RUSTFLAGS"] = "--cfg unqualified"
    elif changed == "unknown-step":
        job["steps"].append({"name": "Change production outputs", "run": "exit 1"})
    elif changed == "command":
        next(step for step in job["steps"] if step.get("id") == "policy_build")["run"] += "exit 1\n"
    elif changed == "cache-command":
        step = next(step for step in job["steps"] if step.get("name") == "Prune superseded focused incremental sessions")
        step["run"] += "exit 1\n"
    elif changed == "cache-path":
        step = next(step for step in job["steps"] if step.get("name") == "Save focused workspace outputs")
        step["with"]["path"] = "unqualified-output"
    elif changed == "cache-key":
        step = next(step for step in job["steps"] if step.get("name") == "Save focused workspace outputs")
        step["with"]["key"] = "unqualified-input"
    elif changed.startswith("proof-"):
        step = next(step for step in job["steps"] if step.get("id") == "proof")
        if changed == "proof-condition":
            step["if"] = "inputs.unqualified"
        elif changed == "proof-base":
            step["env"]["BASE"] = "unqualified-base"
        elif changed == "proof-command":
            step["run"] += "exit 1\n"
        else:
            step["env"]["RUSTFLAGS"] = "--cfg unqualified"
    else:
        step = next(step for step in job["steps"] if step.get("name") == "Install the pinned Rust toolchain")
        step["run"] += "exit 1\n"
    flags = {"POLICY_MATCHING": True, "PROCESS_TESTS": False, "HOST_JOURNEY_TESTS": False}
    assert selection.policy_production_recipe(old, flags) != selection.policy_production_recipe(
        native_job_recipe(candidate, "policy-control", include_tests=True), flags)


@pytest.mark.parametrize("input_template", ["host"], indirect=True)
@pytest.mark.parametrize("case", ["matching", "changed-assertion", "missing", "source", "bytes", "failed-producer"])
def test_cli_shell_job_acquires_matching_bytes_and_runs_candidate_assertions_without_cargo(inputs, case):
    data = inputs
    source, environment = data["source"], data["environment"]
    for name in ("guest_proxy_environment", "launcher_tmux_socket"):
        test = source / f"cli/tests/test_{name}.py"
        test.parent.mkdir(parents=True, exist_ok=True)
        test.write_text(
            "import os, pathlib, subprocess\n"
            "def test_candidate_assertion():\n"
            "    binary = pathlib.Path(os.environ['SAFEYOLO_NATIVE_ARTIFACTS']) / 'safeyolo'\n"
            "    assert 'commit=' + os.environ['EXPECTED_BUILD'] in subprocess.check_output([binary, '--version'], text=True)\n"
            f"    assert {case != 'changed-assertion'}\n"
        )
    if case == "source":
        changed = source / "proxy/src/lib.rs"
        changed.parent.mkdir(parents=True, exist_ok=True)
        changed.write_text("changed runtime input\n")
    for arguments in (("git", "add", "."), ("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                                            "commit", "-qm", "candidate shell contracts")):
        assert run(*arguments, cwd=source).returncode == 0
    environment.update(SAFEYOLO_BUILD_REVISION=run("git", "rev-parse", "HEAD", cwd=source).stdout.strip(),
                       SAFEYOLO_NATIVE_ARTIFACTS=str(source.parent / "cli-shell-input"),
                       EXPECTED_BUILD=data["receipt"]["source_revision"])
    platform = environment["INPUT_PLATFORM"]
    data["routes"][f"repos/{selection.REPOSITORY}/actions/artifacts?name=review-evidence-{platform}&per_page=100&page=1"] = {"artifacts": []}
    proxy_name = data["artifact"]["name"].replace("-host-", "-proxy-")
    data["routes"][f"repos/{selection.REPOSITORY}/actions/artifacts?name={proxy_name}&per_page=100"] = [{"artifacts": []}]
    if case == "missing":
        data["routes"][f"repos/{selection.REPOSITORY}/actions/artifacts?name={data['artifact']['name']}&per_page=100"] = [{"artifacts": []}]
    elif case == "bytes":
        data["payload"]["safeyolo"] += b"changed bytes"
    elif case == "failed-producer":
        data["producer"]["conclusion"] = "failure"
    data["prepare"]()
    calls = source.parent / "cargo-calls"
    compiler = Path(environment["PATH"].split(os.pathsep)[0]) / "cargo"
    compiler.write_text(f"#!/bin/sh\necho invoked > {shlex.quote(str(calls))}\nexit 77\n")
    compiler.chmod(0o755)
    job = select_ci_checks.parse_workflow_yaml((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]["test-cli"]
    steps = {step["name"]: step for step in job["steps"] if "name" in step}
    standalone = run("bash", "-eo", "pipefail", "-c", steps["Reuse the qualified standalone CLI"]["run"],
                     cwd=source, env=environment)
    assert standalone.returncode == 0, standalone.stderr
    result = run("bash", "-eo", "pipefail", "-c", steps["Reuse the matching production CLI"]["run"],
                 cwd=source, env=environment)
    if case not in {"matching", "changed-assertion"}:
        assert result.returncode != 0, result.stdout
        assert not calls.exists()
        return
    assert result.returncode == 0, result.stderr
    binary = Path(environment["SAFEYOLO_NATIVE_ARTIFACTS"]) / "safeyolo"
    assert binary.read_bytes() == data["payload"]["safeyolo"]
    uv = Path(environment["PATH"].split(os.pathsep)[0]) / "uv"
    uv.write_text(f'#!/bin/sh\nshift 2\nexec "{sys.executable}" -m "$@"\n')
    uv.chmod(0o755)
    result = run("bash", "-eo", "pipefail", "-c", steps["Test guest environment and real tmux contracts"]["run"],
                 cwd=source, env=environment)
    assert result.returncode == (1 if case == "changed-assertion" else 0), result.stdout + result.stderr
    assert not calls.exists()
