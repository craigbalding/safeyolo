#!/usr/bin/env python3
"""Submit adopted Cargo builds and independently verify and run their artifacts."""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import time
import uuid
from pathlib import Path

spec = importlib.util.spec_from_file_location("host_operation", Path(__file__).with_name("host-operation.py"))
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)


def configured(name: str) -> str:
    value = os.environ.get("SAFEYOLO_CARGO_" + name)
    if not value:
        raise ValueError(f"Managed Cargo needs SAFEYOLO_CARGO_{name} from the adopted build route")
    return value


def build_arguments(arguments: list[str], source: Path) -> tuple[list[str], list[str], bool]:
    if not arguments or arguments[0] not in {"build", "test", "check"}:
        raise ValueError("Managed Cargo supports build, test and check with the adopted toolchain")
    separator = arguments.index("--") if "--" in arguments else len(arguments)
    cargo, tests = list(arguments[:separator]), arguments[separator + 1:]
    run_tests = cargo[0] == "test" and "--no-run" not in cargo
    if tests and cargo[0] != "test":
        raise ValueError("Only cargo test accepts independent test arguments after --")
    cwd = Path.cwd().resolve().relative_to(source.resolve())
    cargo = selected_tests(cargo, tests, run_tests)
    manifest = None
    for index, word in enumerate(cargo):
        if word == "--manifest-path":
            if index + 1 == len(cargo):
                raise ValueError("--manifest-path needs a source-relative Cargo.toml")
            manifest = index + 1
        elif word.startswith("--manifest-path="):
            manifest_path = (source.resolve() / cwd / word.split("=", 1)[1]).resolve().relative_to(source.resolve())
            cargo[index] = "--manifest-path=" + manifest_path.as_posix()
    if manifest is not None:
        cargo[manifest] = (source.resolve() / cwd / cargo[manifest]).resolve().relative_to(source.resolve()).as_posix()
    elif not any(word.startswith("--manifest-path=") for word in cargo):
        cargo.extend(["--manifest-path", (cwd / "Cargo.toml").as_posix()])
    return cargo, tests, run_tests


def selected_tests(cargo: list[str], tests: list[str], run_tests: bool) -> list[str]:
    if "--doc" in cargo:
        raise ValueError("Documentation tests compile at execution time; use the assigned isolated CI workflow")
    if run_tests and not any(word in {"--lib", "--tests", "--bins", "--examples", "--all-targets", "--test", "--bin", "--example"}
                             or word.startswith(("--test=", "--bin=", "--example=")) for word in cargo):
        raise ValueError("Select test executables with --lib, --tests, --test or --all-targets; documentation tests need isolated CI")
    if cargo[0] == "test":
        takes_value = {"--package", "-p", "--features", "-F", "--manifest-path", "--target", "--profile",
                       "--test", "--bin", "--example", "--bench", "--exclude", "--color"}
        selected = []
        previous = ""
        for word in cargo[1:]:
            if not word.startswith("-") and previous not in takes_value:
                tests.insert(0, word)
            else:
                selected.append(word)
            previous = word
        cargo = [cargo[0], *selected]
    return cargo


def checked(result: dict) -> dict:
    if result.get("kind") == "refused":
        raise host.RequestFailed(result)
    return result


def read_job(binding: str, job_id: str, revisions: dict) -> dict:
    return checked(host.call(binding, "req-" + uuid.uuid4().hex,
                             {"kind": "job", "job_id": job_id}, revisions))["receipt"]


def download(binding: str, receipt: dict, artifact: dict, destination: Path, revisions: dict) -> None:
    offset, revision = 0, None
    digest = hashlib.sha256()
    with destination.open("xb") as output:
        while True:
            chunk = checked(host.call(binding, "req-" + uuid.uuid4().hex, {
                "kind": "file", "job_id": receipt["job_id"], "path": artifact["path"],
                "offset": offset, "max_bytes": min(65536, receipt["prepared"]["limits"]["output_bytes"]),
                "expected_file_revision": revision,
            }, revisions))
            data = base64.b64decode(chunk["data_base64"], validate=True)
            if (chunk["offset"] != offset or chunk["total_bytes"] != artifact["bytes"]
                    or hashlib.sha256(data).hexdigest() != chunk["chunk_sha256"]):
                raise ValueError("Managed Cargo artifact chunk does not match its receipt")
            output.write(data)
            digest.update(data)
            offset += len(data)
            revision = chunk["file_revision"]
            if chunk["eof"]:
                break
            if not data:
                raise ValueError("Managed Cargo artifact transfer made no progress")
    if offset != artifact["bytes"] or digest.hexdigest() != artifact["sha256"]:
        destination.unlink()
        raise ValueError("Managed Cargo artifact digest differs; no test was run")
    destination.chmod(0o500)


def wait_job(binding: str, job_id: str, revisions: dict) -> dict:
    offset = 0
    try:
        while True:
            receipt = read_job(binding, job_id, revisions)
            while offset < receipt["output_bytes"]:
                output = checked(host.call(binding, "req-" + uuid.uuid4().hex, {
                    "kind": "output", "job_id": job_id, "offset": offset,
                    "max_bytes": min(65536, receipt["prepared"]["limits"]["output_bytes"]),
                }, revisions))
                data = base64.b64decode(output["data_base64"], validate=True)
                if not data:
                    raise ValueError("Managed Cargo output read made no progress")
                sys.stderr.write(data.decode("utf-8", errors="replace"))
                offset += len(data)
            if receipt["state"] not in {"queued", "admitted", "running"}:
                return receipt
            time.sleep(0.25)
    except KeyboardInterrupt:
        receipt = read_job(binding, job_id, revisions)
        if receipt["state"] in {"queued", "admitted", "running"}:
            cancel_id = "req-" + uuid.uuid4().hex
            print(f"Cancel {job_id}: {cancel_id}", file=sys.stderr, flush=True)
            checked(host.call(binding, cancel_id, {"kind": "cancel", "job_id": job_id,
                                                   "expected_revision": receipt["revision"]}, revisions))
            print(f"Cancellation requested. Inspect {job_id} for descendant cleanup.", file=sys.stderr)
        else:
            print(f"Job {job_id} is {receipt['state']}.", file=sys.stderr)
        raise


def code_class(binding: dict, operation_id: str) -> dict:
    family = next((family for family in binding.get("agent_code_classes", [])
                   if operation_id.startswith(family["prefix"]) and operation_id not in family["excluded"]
                   and family["rule"]["allow_agent_code"]), None)
    if family is None:
        raise ValueError(f"The selected binding needs its adopted {operation_id} code class; no test was run")
    return copy.deepcopy(family["rule"]["ceiling"])


def invoke_definition(binding: str, operation_id: str, definition: dict, directory: Path) -> dict:
    if len(definition["resources"]) != 1:
        raise ValueError("A managed test code class must select one fixed resource")
    request_id = "req-" + uuid.uuid4().hex
    path = directory / (request_id + "-definition.json")
    path.write_text(json.dumps(definition))
    adopted = host.adopt_code(argparse.Namespace(binding=binding, request_id=request_id + "-adopt",
                                                operation=operation_id, definition=str(path)))
    discovery = checked(host.call(binding, request_id + "-discover", {"kind": "discover"}))["discovery"]
    operation = next((op for op in discovery["operations"] if op["operation_id"] == operation_id), None)
    if (operation is None or operation["operation_sha256"] != adopted["operation_sha256"]
            or discovery["target_id"] != adopted["original"]["request"]["target_id"]):
        raise ValueError("The selected test operation changed after adoption; inspect that original adoption before another effect")
    prepared = checked(host.call(binding, request_id + "-propose", {"kind": "propose", "invocation": {
        "operation_id": operation_id, "resource_id": definition["resources"][0],
        "operation_sha256": operation["operation_sha256"], "implementation_sha256": operation["implementation_sha256"],
        "arguments": {}, "expected_assessment_sha256": None,
    }}, operation["revisions"]))
    preparation = directory / (request_id + "-prepared.json")
    preparation.write_text(json.dumps(prepared))
    print(f"Native test operation {operation_id}: {request_id}", file=sys.stderr, flush=True)
    result = checked(host.invoke(argparse.Namespace(binding=binding, request_id=request_id, prepared=str(preparation))))
    receipt = wait_job(binding, result["receipt"]["job_id"], discovery["revisions"])
    (directory / (request_id + "-receipt.json")).write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def native_test(binding_name: str, build: dict, index: int, tests: list[str], directory: Path) -> int:
    bindings = host.request("/gateway/host")["host_bindings"]
    binding = next((item for item in bindings if item["binding"] == binding_name), None)
    if binding is None:
        raise ValueError("The selected test binding is unavailable; the completed build remains in its receipt")
    select_id = os.environ.get("SAFEYOLO_CARGO_SELECT_OPERATION", "test-stage:artifact")
    test_id = os.environ.get("SAFEYOLO_CARGO_TEST_OPERATION", "test:artifact")
    select = code_class(binding, select_id)
    test = code_class(binding, test_id)
    words = select["execution"]["argv"]
    if (len(words) != 9 or any(word["kind"] != "literal" for word in words)
            or [words[i]["value"] for i in [0, 1, 3, 5, 7]] != ["artifact-select", "--root", "--key", "--index", "--output"]
            or words[8]["value"] != test["execution"]["executable"]):
        raise ValueError("Artifact-selection and test classes must bind the same fixed executable location")
    words[4]["value"], words[6]["value"] = build["key"], str(index)
    selected = invoke_definition(binding_name, select_id, select, directory)
    if selected["state"] != "completed":
        raise ValueError(f"Artifact selection {selected['state']}; inspect {selected['job_id']} before another effect")
    test["execution"]["executable_sha256"] = build["artifacts"][index]["sha256"]
    test["execution"]["argv"] = [{"kind": "literal", "value": value} for value in tests]
    receipt = invoke_definition(binding_name, test_id, test, directory)
    if receipt["state"] != "completed":
        print(f"Native test {receipt['state']}: {receipt['detail']}; job {receipt['job_id']}", file=sys.stderr)
        return (receipt.get("native") or {}).get("exit_code") or 1
    return 0


def run(arguments: list[str]) -> int:
    binding, resource = configured("BINDING"), configured("RESOURCE")
    source, artifacts = Path(configured("SOURCE_ROOT")), Path(configured("ARTIFACTS"))
    cargo, tests, run_tests = build_arguments(arguments, source)
    operation_id = os.environ.get("SAFEYOLO_CARGO_OPERATION", "rust-build")
    request_id = "req-" + uuid.uuid4().hex
    discovery = checked(host.call(binding, request_id + "-discover", {"kind": "discover"}))["discovery"]
    operation = next((op for op in discovery["operations"] if op["operation_id"] == operation_id), None)
    if operation is None:
        raise ValueError("The selected binding has no adopted managed Cargo operation")
    prepared = checked(host.call(binding, request_id + "-propose", {"kind": "propose", "invocation": {
        "operation_id": operation_id, "resource_id": resource, "operation_sha256": operation["operation_sha256"],
        "implementation_sha256": operation["implementation_sha256"], "arguments": {"cargo_args": cargo},
        "expected_assessment_sha256": None,
    }}, operation["revisions"]))
    # Reuse the host client's uncertain-effect recovery. Retain the original
    # request identity before sending; a failure never submits another build.
    artifacts.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="cargo-", dir=artifacts))
    preparation = directory / "prepared.json"
    preparation.write_text(json.dumps(prepared))
    print(f"Managed Cargo {binding}: {request_id}; receipts {directory}", file=sys.stderr, flush=True)
    result = checked(host.invoke(argparse.Namespace(binding=binding, request_id=request_id, prepared=str(preparation))))
    receipt = wait_job(binding, result["receipt"]["job_id"], discovery["revisions"])
    (directory / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    if receipt["state"] != "completed" or "rust_build" not in receipt:
        print(f"Managed Cargo {receipt['state']}: {receipt['detail']}; job {receipt['job_id']}", file=sys.stderr)
        return 1
    build = receipt["rust_build"]
    print(f"Managed Cargo {'reused' if build['reused'] else 'built'} {build['key']}; source {build['source_sha256']}", file=sys.stderr)
    for index, artifact in enumerate(build["artifacts"]):
        binary = directory / f"binary-{index}"
        download(binding, receipt, artifact, binary, discovery["revisions"])
        print(f"{artifact['sha256']}  {binary}")
        if run_tests and artifact["test"]:
            # The caller selects exact bytes and test arguments. A distinct
            # native operation owns execution outside the compilation slot.
            result = native_test(binding, build, index, tests, directory)
            if result:
                return result
    return 0


def main() -> int:
    try:
        return run(sys.argv[1:])
    except host.RequestFailed as error:
        print(json.dumps(error.value), file=sys.stderr)
        return 1
    except (ValueError, OSError) as error:
        print(f"Managed Cargo: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
