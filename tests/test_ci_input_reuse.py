"""Exercise scheduled input download, receipts and the actual Actions Bash callers."""

from __future__ import annotations

import copy
import json
import os
import shlex
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import yaml

from scripts import build_host_packages as packages
from scripts import select_blackbox_artifacts as selection
from tests.test_host_packages import executable

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/guest-test-inputs.yml").read_text())


def run(*args, **kwargs):
    return subprocess.run(args, capture_output=True, text=True, timeout=30, **kwargs)


@pytest.fixture(scope="module", params=["guest", "host", "guest-oci-verifier"])
def input_template(tmp_path_factory, request):
    if sys.platform != "linux":
        pytest.skip("controlled executable consumer runs on Linux")
    tmp_path = tmp_path_factory.mktemp(f"native-input-{request.param}")
    source = tmp_path / "source"
    (source / "scripts").mkdir(parents=True)
    for name in ("select_blackbox_artifacts.py", "build_host_packages.py", "native_package.sh", "build_guest_command.sh"):
        shutil.copy2(ROOT / "scripts" / name, source / "scripts" / name)
    for tree in ("proxy", "guest/command"):
        (source / tree).mkdir(parents=True)
        shutil.copy2(ROOT / tree / "Cargo.lock", source / tree / "Cargo.lock")
    (source / "tools").mkdir()
    shutil.copy2(ROOT / "tools/review_evidence.py", source / "tools/review_evidence.py")
    (source / ".gitignore").write_text("__pycache__/\nproxy/target/\nguest/command/target/\n")
    for command in (("git", "init", "-q"), ("git", "add", "."),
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
    (tools / "python3").symlink_to(sys.executable)
    gh = tools / "gh"
    gh.write_text(
        f"#!{sys.executable}\nimport json, os, pathlib, sys\n"
        "endpoint = sys.argv[-1]\n"
        "with open(os.environ['API_CALLS'], 'a') as calls: calls.write(endpoint + '\\n')\n"
        "if os.environ.get('API_FAILURE') == 'true': raise SystemExit(37)\n"
        "if endpoint.endswith('/zip'):\n"
        "    archive = json.loads(os.environ.get('ARTIFACT_ZIPS', '{}')).get(endpoint, os.environ['ARTIFACT_ZIP'])\n"
        "    sys.stdout.buffer.write(pathlib.Path(archive).read_bytes())\n"
        "else:\n"
        "    print(json.dumps(json.loads(pathlib.Path(os.environ['API_ROUTES']).read_text())[endpoint]))\n",
    )
    gh.chmod(0o755)
    environment = dict(os.environ, BASH_ENV=os.devnull, PATH=f"{tools}:{os.environ['PATH']}",
                       GITHUB_REPOSITORY=selection.REPOSITORY, GITHUB_RUN_ID="10", GITHUB_RUN_ATTEMPT="1",
                       GITHUB_WORKFLOW_REF=f"{selection.REPOSITORY}/.github/workflows/ci.yml@refs/heads/master",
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
    steps = (yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]["guest-oci-verifier"]["steps"]
             if kind == "guest-oci-verifier" else WORKFLOW["jobs"]["build"]["steps"])
    upload = next(step for step in steps if step.get("with", {}).get("name") ==
                  ("linux-guest-oci-verifier-amd64-production" if kind == "guest-oci-verifier" else "linux-" + kind + "-${{ matrix.architecture }}-${{ (inputs.profile || 'production') }}"))
    patterns = upload["with"]["path"].replace("${{ (inputs.profile || 'production') == 'production' && 'release' || 'debug' }}", "release")
    patterns = patterns.replace("${{ runner.temp }}", str(tmp_path))
    payload = {path.name: path.read_bytes() for pattern in patterns.splitlines()
               for path in (Path(pattern).parent.glob(Path(pattern).name) if Path(pattern).is_absolute()
                            else source.glob(pattern)) if path.is_file()}
    shutil.rmtree(directory)
    arch = environment["INPUT_PLATFORM"].split("-")[1]
    name = f"linux-{kind}-{arch}-production"
    run_record = {"id": 10, "head_sha": revision, "head_branch": "master", "path": ".github/workflows/ci.yml",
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
    step = (next(step for step in steps if step.get("id") == step_id) if kind != "guest-oci-verifier" else {
        "id": step_id,
        "run": 'python3 scripts/select_blackbox_artifacts.py --native-input guest-oci-verifier '
               '--platform "$INPUT_PLATFORM" --profile "$SAFEYOLO_BUILD_PROFILE" --revision "$SAFEYOLO_BUILD_REVISION" '
               '--branch "$DEFAULT_BRANCH" --output "$RUNNER_TEMP/guest-oci-verifier" '
               '$(if [ "$REQUIRE_SUCCESSFUL_RUN" = true ]; then echo --require-successful-run; fi)',
    })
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


@pytest.mark.parametrize("input_template", ["host"], indirect=True)
@pytest.mark.parametrize("kind,path,allowed", [
    ("proxy", "tests/proxy_contracts/test_circuit_reload.py", True),
    ("proxy", "proxy/component-tests/circuits/config.rs", True),
    ("proxy", "proxy/src/circuits/config.rs", False),
    ("proxy", "docs/AGENTS.md", False),
    ("coord", "proxy/coord-timeline/src/monitor.css", True),
    ("coord", "proxy/coord-timeline/src/schema.sql", True),
    ("coord", "proxy/src/policy/budgets.rs", True),
    ("coord", "proxy/supervisor-report/src/lib.rs", False),
    ("coord", "proxy/operator-cli.json", False),
    ("coord", "proxy/vendor/hyper/src/lib.rs", False),
    ("coord", "proxy/data/inspection/names.txt", False),
    ("coord", "scripts/build_guest_command.sh", True),
])
def test_fresh_candidate_tests_reuse_only_matching_runtime_inputs(inputs, kind, path, allowed):
    data = inputs
    changed = data["source"] / path
    changed.parent.mkdir(parents=True, exist_ok=True)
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


@pytest.mark.parametrize("status,conclusion,reused", [
    ("completed", "success", True), ("in_progress", None, False),
    ("completed", "cancelled", False), ("completed", "failure", False),
])
def test_standalone_input_producer_needs_successful_parent_before_download(inputs, status, conclusion, reused):
    inputs["producer"].update(path=selection.INPUT_WORKFLOW, status=status, conclusion=conclusion)
    inputs["receipt"]["producer"]["workflow"] = selection.INPUT_WORKFLOW
    inputs["prepare"]()
    result = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", inputs["step"]["run"],
                 cwd=inputs["source"], env=inputs["environment"])
    assert result.returncode == 0, result.stderr
    assert Path(inputs["environment"]["GITHUB_OUTPUT"]).read_text() == f"reused={str(reused).lower()}\n"
    assert inputs["directory"].exists() == reused
    calls = Path(inputs["environment"]["API_CALLS"]).read_text()
    assert calls.count("/artifacts/1/zip") == int(reused)


@pytest.mark.parametrize("field,value", [
    ("path", ".github/workflows/ci.yml"), ("event", "pull_request"),
    ("head_branch", "feature"), ("head_sha", "b" * 40), ("run_attempt", 3),
    ("head_repository", {"full_name": "other/repository"}),
    ("status", "in_progress"), ("conclusion", "cancelled"), ("conclusion", "failure"),
    (None, None),
])
def test_scheduled_consumer_verifies_canonical_exact_producer(monkeypatch, field, value):
    event = {"id": 10, "run_attempt": 2, "head_sha": "a" * 40}
    producer = {**event, "path": selection.INPUT_WORKFLOW, "event": "schedule",
                "head_branch": "master", "head_repository": {"full_name": selection.REPOSITORY},
                "status": "completed", "conclusion": "success"}
    if field:
        producer[field] = value
    calls = []

    def canonical_run(endpoint):
        calls.append(endpoint)
        return producer

    monkeypatch.setattr(selection, "gh", canonical_run)
    if field:
        with pytest.raises(ValueError, match="exact successful default-branch producer"):
            selection.verify_scheduled_input_run(event, "master")
    else:
        selection.verify_scheduled_input_run(event, "master")
    assert calls == ["actions/runs/10/attempts/2"]


@pytest.mark.parametrize("case", ["match", "missing", "expired", "failed-run", "unfinished-run", "source",
                                  "branch", "pr", "toolchain", "flags", "legacy", "digest", "file",
                                  "receipt-source", "receipt-profile", "receipt-platform", "receipt-kind",
                                  "attempt", "failed-job", "upload-time", "build-time", "missing-file", "api",
                                  "features", "output-kind", "reuploaded", "failed-origin", "newest-failed",
                                  "match-package", "failed-run-package", "unfinished-run-package", "failed-origin-package",
                                  "newest-failed-package"])
def test_native_input_selection_and_actions_caller(inputs, case):
    data = inputs
    receipt, artifact, producer = data["receipt"], data["artifact"], data["producer"]
    missing = {"missing", "expired", "source", "branch", "pr", "toolchain", "flags", "legacy", "failed-job",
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
    if data["kind"] == "guest-oci-verifier":
        # The sole production consumer builds this example independently. The
        # table above still exercises the input selector's verifier validation.
        return
    build = next(step for step in WORKFLOW["jobs"]["build"]["steps"] if step.get("name") == build_name)
    condition = build["if"].replace(f"steps.{data['step']['id']}.outputs.reused", shlex.quote(expected))
    condition = condition.replace("inputs.host_inputs", "true").replace("matrix.architecture", "'amd64'").replace("inputs.retain_packages", "true")
    condition = condition.replace("inputs.guest_oci_verifier", "true").replace("github.event_name", "'workflow_dispatch'")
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
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    steps = workflow["jobs"]["test-addons"]["steps"]
    prepare = next(step for step in steps if step.get("name") == "Prepare Linux publisher tools")
    context = {"${{ github.event.workflow_run.head_sha || github.sha }}": environment["SAFEYOLO_BUILD_REVISION"],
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


@pytest.mark.parametrize(("workflow", "job_key", "display_name"), [
    (selection.HOST_WORKFLOW, "focused-pr", "Native platform validation (Ubuntu)"),
    (selection.HOST_WORKFLOW, "consumer-contracts", "Affected circuit, timeline and project contracts"),
    (selection.HOST_WORKFLOW, "coord-client", "Coord client contracts (ubuntu-latest)"),
    (selection.HOST_WORKFLOW, "coord-client", "Coord client contracts (macos-latest)"),
    (".github/workflows/ci.yml", "guest-oci-verifier", "Linux guest OCI verifier"),
    (selection.INPUT_WORKFLOW, "build", "guest-inputs (amd64) / build"),
    (selection.INPUT_WORKFLOW, "macos-host", "macos-host"),
])
def test_native_receipt_matches_api_job_display_name(monkeypatch, workflow, job_key, display_name):
    run_record = {
        "head_sha": "source", "head_branch": "master", "path": workflow,
        "event": "schedule" if workflow == selection.INPUT_WORKFLOW else "push",
        "run_attempt": 1, "status": "completed", "conclusion": "success",
    }
    receipt = {
        "repository": selection.REPOSITORY, "workflow": workflow, "run_id": 10,
        "run_attempt": 1, "job_key": job_key, "runner_name": "producer",
    }
    job = {"name": display_name, "runner_name": "producer", "status": "completed", "conclusion": "success"}
    jobs = [{**job, "runner_name": "different-runner"}, job]
    monkeypatch.setattr(selection, "gh", lambda _: run_record)
    monkeypatch.setattr(selection, "pages", lambda *_: jobs)
    assert selection.verify_producer(receipt, "source", workflow, "master", runtime_only=True) is job
    jobs[1] = {**job, "name": "Unrelated job"}
    with pytest.raises(ValueError, match="unavailable or ambiguous"):
        selection.verify_producer(receipt, "source", workflow, "master", runtime_only=True)
    jobs[:] = [{**job, "runner_name": "different-runner"}]
    with pytest.raises(ValueError, match="unavailable or ambiguous"):
        selection.verify_producer(receipt, "source", workflow, "master", runtime_only=True)
    jobs[:] = [job, dict(job)]
    with pytest.raises(ValueError, match="unavailable or ambiguous"):
        selection.verify_producer(receipt, "source", workflow, "master", runtime_only=True)
    jobs[:] = [{**job, "conclusion": "failure"}]
    with pytest.raises(ValueError, match="did not complete successfully"):
        selection.verify_producer(receipt, "source", workflow, "master", runtime_only=True)


def test_reuse_keeps_independent_schedules_tests_and_package_assembly():
    for workflow_name in ("ci.yml", "proxy-rust.yml"):
        workflow = yaml.safe_load((ROOT / ".github/workflows" / workflow_name).read_text())
        assert workflow["jobs"]["guest-inputs"]["permissions"] == {"contents": "read", "actions": "read"}
        assert "schedule" not in workflow[True]
        assert workflow[True]["workflow_run"]["workflows"] == ["Native test inputs"]
        assert workflow["jobs"]["guest-inputs"]["if"] == "github.event_name == 'workflow_dispatch'"
    for name, job in WORKFLOW["jobs"].items():
        # The existing Linux producer keeps its bounded compiler setting.
        # macOS uses the available runner CPUs.
        if name == "build":
            assert job["env"]["CARGO_BUILD_JOBS"] == "1"
        else:
            assert "CARGO_BUILD_JOBS" not in job["env"]
        assert job["env"]["SAFEYOLO_CARGO_RESERVE_GIB"] == "10"
        package = next(step for step in job["steps"] if "Retain complete" in step.get("name", ""))
        assert package["if"] == "(github.event_name == 'schedule' || inputs.retain_packages) && (inputs.profile || 'production') == 'production'"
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
            assert step["env"]["REQUIRE_SUCCESSFUL_RUN"] == "${{ (github.event_name == 'schedule' || inputs.retain_packages) && (inputs.profile || 'production') == 'production' }}"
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


@pytest.mark.parametrize("availability", ["match", "empty", "failed-parent", "pull-request", "changed-runtime", "changed-budget"])
@pytest.mark.parametrize("lane", ["consumer-contracts", "policy-control", "coord-client"])
@pytest.mark.parametrize("input_template", ["host"], indirect=True)
def test_test_only_lane_reuses_a_qualified_runtime_or_builds_only_its_runtime(inputs, availability, lane):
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
        changed = data["source"] / ("proxy/src/http.rs" if availability == "changed-runtime" else "proxy/src/policy/budgets.rs")
        changed.parent.mkdir(parents=True, exist_ok=True)
        changed.write_text("changed runtime\n")
        for arguments in (("git", "add", "."), ("git", "-c", "user.name=Fixture",
                          "-c", "user.email=fixture@example.test", "commit", "-qm", "new runtime")):
            assert run(*arguments, cwd=data["source"]).returncode == 0
        data["environment"]["SAFEYOLO_BUILD_REVISION"] = run("git", "rev-parse", "HEAD", cwd=data["source"]).stdout.strip()
    data["prepare"]()
    jobs = yaml.safe_load((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]
    steps = jobs[lane]["steps"]
    reuse_id = {"policy-control": "reuse_policy", "consumer-contracts": "reuse_direct", "coord-client": "reuse_coord_host"}[lane]
    reuse = next(step for step in steps if step.get("id") == reuse_id)
    result = run("bash", "-eo", "pipefail", "-c", reuse["run"], cwd=data["source"], env=data["environment"])
    assert result.returncode == 0, result.stderr
    reused = str(availability == "match").lower()
    assert Path(data["environment"]["GITHUB_OUTPUT"]).read_text() == f"reused={reused}\n"
    assert ("/artifacts/1/zip" in Path(data["environment"]["API_CALLS"]).read_text()) == (availability == "match")
    build_name = {"policy-control": "Build only the production proxy",
                  "consumer-contracts": "Build only the affected host API and CLI",
                  "coord-client": "Build Coord and its affected host API callers"}[lane]
    build = next(step for step in steps if step.get("name") == build_name)
    source_flag = {"policy-control": "policy_source", "consumer-contracts": "direct_source", "coord-client": "coord_source"}[lane]
    condition = build["if"].replace(f"needs.native-changes.outputs.{source_flag}", "'false'")
    condition = condition.replace(f"steps.{reuse_id}.outputs.reused", f"'{reused}'")
    if lane == "policy-control":
        for step in steps:
            if step.get("name") in {"Install the pinned Rust toolchain", "Restore Rust dependency cache",
                                    "Use the runner CPUs and warm incremental outputs"}:
                assert step["if"] == build["if"]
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
    binaries = ["--bin", "safeyolo-proxy"] if lane == "policy-control" else ["--bin", "safeyolo", "--bin", "safeyolo-proxy"]
    if lane == "coord-client":
        binaries = ["--bin", "safeyolo-coord", *binaries]
    assert arguments == ["build", "--release", "--locked", "--manifest-path", "proxy/Cargo.toml",
                         *binaries, "--message-format=json"]


@pytest.mark.parametrize("defect", ["none", "source", "unmerged", "fork", "event", "target", "failed-check",
                                   "skipped-check", "expired", "upload-time", "compiler", "flags", "digest"])
def test_executor_reuse_requires_the_same_inputs_and_passed_exact_platform_check(tmp_path, monkeypatch, defect):
    import io

    from scripts import build_host_executor as executor

    source = tmp_path / "source"
    (source / "host-executor").mkdir(parents=True)
    code = source / "host-executor/lib.rs"
    code.write_text("same contract\n")
    for args in (("init", "-q"), ("add", "."), ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "PR")):
        assert run("git", *args, cwd=source).returncode == 0
    original = run("git", "rev-parse", "HEAD", cwd=source).stdout.strip()
    if defect == "source":
        code.write_text("changed contract\n")
    (source / "unrelated-note").write_text("merge\n")
    assert run("git", "add", ".", cwd=source).returncode == 0
    assert run("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "merge", cwd=source).returncode == 0
    candidate = run("git", "rev-parse", "HEAD", cwd=source).stdout.strip()
    target = "aarch64-unknown-linux-gnu"
    pr = {"number": 1, "merged_at": None if defect == "unmerged" else "2026-01-01T00:00:00Z",
          "base": {"repo": {"full_name": selection.REPOSITORY}}, "head": {"sha": original}}
    producer = {"id": 10, "path": selection.HOST_WORKFLOW, "head_sha": original, "run_attempt": 1,
                "event": "push" if defect == "event" else "pull_request",
                "head_repository": {"full_name": "other/repo" if defect == "fork" else selection.REPOSITORY}}
    job = {"name": f"Standalone executor ({target})", "status": "completed", "conclusion": "success",
           "started_at": "2026-01-01T00:00:00Z", "completed_at": "2026-01-01T00:01:00Z",
           "steps": [{"name": "Check the shared contract", "conclusion":
                      "failure" if defect == "failed-check" else "skipped" if defect == "skipped-check" else "success"}]}
    metadata = {"git_sha": original, "target": "different" if defect == "target" else target,
                "profile": "production", "rustc": "different" if defect == "compiler" else "rustc pinned",
                "build_environment": {"RUSTFLAGS": "different"} if defect == "flags" else executor.build_environment()}
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as archive:
        archive.writestr("host-executor.json", json.dumps(metadata))
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as archive:
        archive.writestr(f"safeyolo-host-executor-{target}.zip", inner.getvalue())
    artifact = {"id": 1, "name": f"host-executor-{target}-{original}", "expired": defect == "expired",
                "created_at": "2025-01-01T00:00:00Z" if defect == "upload-time" else "2026-01-01T00:00:30Z",
                "digest": "sha256:" + ("0" * 64 if defect == "digest" else selection.hashlib.sha256(outer.getvalue()).hexdigest())}
    routes = {f"commits/{candidate}/pulls": [pr],
              f"actions/workflows/proxy-rust.yml/runs?head_sha={original}&event=pull_request&per_page=100": {"workflow_runs": [producer]}}
    monkeypatch.setattr(selection, "ROOT", source)
    monkeypatch.setattr(selection, "gh", routes.__getitem__)
    monkeypatch.setattr(selection, "pages", lambda endpoint, field: [job] if field == "jobs" else [artifact])
    monkeypatch.setattr(executor, "output", lambda *args: "rustc pinned")
    original_capture = selection.capture
    monkeypatch.setattr(selection, "capture", lambda *args: b"" if args[:2] == ("git", "fetch") else original_capture(*args))
    original_run = subprocess.run

    def download(args, **kwargs):
        if args[:2] == ["gh", "api"]:
            kwargs["stdout"].write(outer.getvalue())
            return subprocess.CompletedProcess(args, 0)
        return original_run(args, **kwargs)

    monkeypatch.setattr(subprocess, "run", download)
    if defect == "digest":
        with pytest.raises(ValueError, match="ZIP checksum"):
            selection.reuse_executor_contract(tmp_path / "download", candidate, target)
    else:
        assert selection.reuse_executor_contract(tmp_path / "download", candidate, target) == (defect == "none")
    assert not list((tmp_path / "download").glob("**/*.zip"))


@pytest.mark.parametrize("input_template", ["host"], indirect=True)
@pytest.mark.parametrize("case", ["match", "source", "missing", "failed-parent", "checksum"])
def test_coord_consumer_downloads_only_compatible_coord_and_builds_the_missing_host_inputs(inputs, case):
    data = inputs
    name = data["artifact"]["name"].replace("-host-", "-coord-")
    host_endpoint = f"repos/{selection.REPOSITORY}/actions/artifacts?name={data['artifact']['name']}&per_page=100"
    data["routes"][host_endpoint] = [{"artifacts": []}]
    data["artifact"]["name"] = name
    data["routes"][f"repos/{selection.REPOSITORY}/actions/artifacts?name={name}&per_page=100"] = [{"artifacts": [data["artifact"]]}]
    data["receipt"]["kind"] = "coord"
    data["receipt"]["files"] = {"safeyolo-coord": data["receipt"]["files"]["safeyolo-coord"]}
    data["payload"] = {"safeyolo-coord": data["payload"]["safeyolo-coord"]}
    if case == "missing":
        data["routes"][f"repos/{selection.REPOSITORY}/actions/artifacts?name={name}&per_page=100"] = [{"artifacts": []}]
    elif case == "failed-parent":
        data["producer"]["conclusion"] = "failure"
    elif case == "checksum":
        data["payload"]["safeyolo-coord"] += b"changed bytes"
    paths = ["proxy/src/policy/budgets.rs", "cli/tests/test_coord_mcp_adapter.py"]
    if case == "source":
        paths.append("proxy/coord-client/src/lib.rs")
    for path in paths:
        changed = data["source"] / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        changed.write_text("changed source\n")
    for arguments in (("git", "add", "."), ("git", "-c", "user.name=Fixture",
                      "-c", "user.email=fixture@example.test", "commit", "-qm", "mixed Coord consumer")):
        committed = run(*arguments, cwd=data["source"])
        assert committed.returncode == 0, committed.stderr
    data["environment"]["SAFEYOLO_BUILD_REVISION"] = run("git", "rev-parse", "HEAD", cwd=data["source"]).stdout.strip()
    data["prepare"]()
    job = yaml.safe_load((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]["coord-client"]
    step = next(step for step in job["steps"] if step.get("id") == "reuse_coord_binary")
    assert step["if"] == "needs.native-changes.outputs.coord_source != 'true' && steps.reuse_coord_host.outputs.reused != 'true'"
    result = run("bash", "-eo", "pipefail", "-c", step["run"], cwd=data["source"], env=data["environment"])
    if case == "checksum":
        assert result.returncode != 0 and "checksums differ" in result.stderr
        assert not data["directory"].exists()
        return
    assert result.returncode == 0, result.stderr
    reused = case == "match"
    assert Path(data["environment"]["GITHUB_OUTPUT"]).read_text() == f"reused={str(reused).lower()}\n"
    assert data["directory"].exists() == reused
    if reused:
        assert {path.name for path in data["directory"].iterdir()} == {"safeyolo-coord"}
        assert (data["directory"] / "safeyolo-coord").read_bytes() == data["payload"]["safeyolo-coord"]
    build = next(step for step in job["steps"] if step.get("name") == "Build Coord and its affected host API callers")
    stub = data["source"] / "scripts/cargo_with_space.sh"
    stub.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/compiler-args"\n')
    stub.chmod(0o755)
    result = run("bash", "-eo", "pipefail", "-c", build["run"], cwd=data["source"],
                 env=dict(data["environment"], REUSE_COORD=str(reused).lower()))
    assert result.returncode == 0, result.stderr
    args = (Path(data["environment"]["RUNNER_TEMP"]) / "compiler-args").read_text().splitlines()
    assert args.count("safeyolo-coord") == (not reused)
    assert args.count("safeyolo") == args.count("safeyolo-proxy") == 1


@pytest.mark.parametrize("input_template", ["host"], indirect=True)
@pytest.mark.parametrize("case", ["match", "guest-command-lock", "guest-recipe", "missing", "source", "failed-parent",
                                  "failed-job", "settings", "checksum", "legacy"])
def test_project_caller_reuses_a_qualified_same_source_coord_pair(inputs, case):
    data = inputs
    guest = data["source"] / "guest/command/target/release"
    environment = data["environment"]
    saved = run(sys.executable, "scripts/select_blackbox_artifacts.py", "--native-input", "guest",
                "--save-native-input", "--platform", environment["INPUT_PLATFORM"],
                "--revision", environment["SAFEYOLO_BUILD_REVISION"], "--output", str(guest),
                cwd=data["source"], env=dict(environment, GITHUB_RUN_ID="20"))
    assert saved.returncode == 0, saved.stderr
    receipt = json.loads((guest / selection.INPUT_RECEIPT).read_bytes())
    payload = {name: (guest / name).read_bytes() for name in selection.native_input_files("guest")}
    if case == "guest-recipe":
        recipe = data["source"] / "scripts/build_guest_command.sh"
        recipe.write_text(recipe.read_text().replace("--bin safeyolo-coord", "--bin safeyolo-coord --config profile.release.opt-level=1"))
        for arguments in (("git", "add", "."), ("git", "-c", "user.name=Fixture",
                          "-c", "user.email=fixture@example.test", "commit", "-qm", "guest Coord recipe")):
            committed = run(*arguments, cwd=data["source"])
            assert committed.returncode == 0, committed.stderr
        environment["SAFEYOLO_BUILD_REVISION"] = run("git", "rev-parse", "HEAD", cwd=data["source"]).stdout.strip()
    if case == "guest-command-lock":
        receipt["settings"]["guest_cargo_lock_sha256"] = "0" * 64
    elif case == "settings":
        receipt["settings"]["guest_target"] = "wrong-target"
    elif case == "checksum":
        payload["safeyolo-coord"] += b"changed guest bytes"
    if case != "legacy":
        payload[selection.INPUT_RECEIPT] = json.dumps(receipt).encode()
    archive_path = Path(environment["RUNNER_TEMP"]) / "guest.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        for name, content in payload.items():
            archive.writestr(name, content)
    environment["ARTIFACT_ZIPS"] = json.dumps({f"repos/{selection.REPOSITORY}/actions/artifacts/2/zip": str(archive_path)})
    artifact = {**data["artifact"], "id": 2, "name": data["artifact"]["name"].replace("-host-", "-guest-"),
                "digest": "sha256:" + packages.sha256(archive_path),
                "workflow_run": {**data["artifact"]["workflow_run"], "id": 20}}
    if case == "source":
        artifact["workflow_run"]["head_sha"] = "b" * 40
    producer = {**data["producer"], "id": 20}
    job = {**data["job"], "id": 200}
    if case == "failed-parent":
        producer["conclusion"] = "failure"
    elif case == "failed-job":
        job["conclusion"] = "failure"
    coord_name = data["artifact"]["name"].replace("-host-", "-coord-")
    data["routes"].update({
        f"repos/{selection.REPOSITORY}/actions/artifacts?name={coord_name}&per_page=100": [{"artifacts": []}],
        f"repos/{selection.REPOSITORY}/actions/artifacts?name={artifact['name']}&per_page=100": [{"artifacts": [] if case == "missing" else [artifact]}],
        f"repos/{selection.REPOSITORY}/actions/runs/20": producer,
        f"repos/{selection.REPOSITORY}/actions/runs/20/attempts/1": producer,
        f"repos/{selection.REPOSITORY}/actions/runs/20/attempts/1/jobs?per_page=100": [{"jobs": [job]}],
    })
    data["prepare"]()
    shutil.rmtree(guest)
    step = next(step for step in yaml.safe_load((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]["consumer-contracts"]["steps"]
                if step.get("id") == "reuse_coord")
    result = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"],
                 cwd=data["source"], env=dict(environment, PROJECT="true"))
    if case == "checksum":
        assert result.returncode != 0 and "checksums differ" in result.stderr
        assert not Path(environment["GITHUB_OUTPUT"]).exists()
    else:
        assert result.returncode == 0, result.stderr
        reused = case in {"match", "guest-command-lock"}
        assert Path(environment["GITHUB_OUTPUT"]).read_text() == f"reused={str(reused).lower()}\n"
        assert guest.exists() == reused
        if reused:
            assert {path.name for path in guest.iterdir()} == {"safeyolo-coord" + suffix for suffix in ("", ".version", ".sha256")}
            for path in guest.iterdir():
                assert path.read_bytes() == payload[path.name]
            assert (data["directory"] / "safeyolo-coord").read_bytes() == data["payload"]["safeyolo-coord"]
        else:
            assert not data["directory"].exists()
