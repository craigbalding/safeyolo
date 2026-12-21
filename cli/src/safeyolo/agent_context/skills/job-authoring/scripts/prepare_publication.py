#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["tomlkit==0.14.0", "pyyaml==6.0.3"]
# ///
"""Prepare one named verifier and required GitHub publication without activating it."""

from __future__ import annotations

import argparse
import json
import re
import shutil
from pathlib import Path

import tomlkit
import yaml
from prepare import add_example_setting, digest, relocate_policy_inputs


def prepare(args):
    root = args.instance_dir.resolve(strict=True)
    config = tomlkit.parse((root / "config.toml").read_text())
    policy_path = Path(config.get("policy_file", "policy.toml"))
    if not policy_path.is_absolute():
        policy_path = root / policy_path
    policy = tomlkit.parse(policy_path.read_text())
    relocate_policy_inputs(policy, policy_path)
    def service_directory(key, default):
        path = Path(config.get(key, default))
        return path if path.is_absolute() else root / path
    user_service = service_directory("gateway_services_dir", "services") / "github.yaml"
    service_source = user_service if user_service.exists() else service_directory("gateway_builtin_services_dir", "builtin-services") / "github.yaml"
    service = yaml.safe_load(service_source.read_text())
    bundle = (args.bundle or root / "assets/github-checks").resolve(strict=True)
    if not (bundle / (args.entrypoint + ".py")).is_file():
        raise ValueError("The selected adopted entrypoint is absent from the trusted bundle")
    args.output = args.output.resolve()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    retained = args.output / "verifier"
    retained.mkdir()
    files = {}
    for source in sorted(bundle.glob("*.py")):
        shutil.copyfile(source, retained / source.name)
        files[source.name] = {"path": str(retained / source.name), "sha256": digest(retained / source.name)}
    job_gate, metadata_gate, publisher_gate = (args.name + suffix for suffix in ("-verifier", "-metadata", "-publisher"))
    spec = {"engine": {"kind": "platform"}, "gate_id": job_gate,
        "argv": ["/usr/bin/python3", "-I", "-c",
            "import runpy,sys;sys.path.insert(0,'/input/checks');runpy.run_module(" + repr(args.entrypoint) + ",run_name='__main__')"],
        "timeout_seconds": args.timeout_seconds, "max_input_bytes": args.max_input_bytes,
        "max_input_entries": args.max_input_entries, "retain_bytes": 65536, "memory_mb": 1024,
        "privilege": "unprivileged", "network": bool(args.read_credential)}
    spec_path = args.output / "job.json"
    spec_path.write_text(json.dumps(spec, indent=2) + "\n")
    definition = {"source_id": args.name, "meaning": "Positive is the adopted verifier's qualifying finding",
        "subject": "value", "result_type": "finding", "influences": ["hard_exclusion"],
        "implementation_version": digest(retained / (args.entrypoint + ".py")), "configuration_version": digest(spec_path),
        "max_age_seconds": args.max_age_seconds, "invokers": args.invoker,
        "inputs": {"evidence_prefix": args.evidence_prefix, "read_service": "github"},
        "source": {"kind": "job", "spec": str(spec_path), "spec_sha256": digest(spec_path), "effects": "passive",
            "limits": {"timeout_ms": args.timeout_seconds * 1000 + 5000, "max_input_bytes": args.max_input_bytes,
                "max_output_bytes": 65536, "max_concurrent": 1, "max_pending": 1, "max_cached": 0}},
        "publication": {"binding": {"repository": args.repository, "check_name": args.check_name,
            "app_id": args.app_id, "installation_id": args.installation_id,
            "gate_id": publisher_gate, "read_gate_id": metadata_gate, "service": "github",
            "read_capability": "read_checks", "write_capability": "publish_checks"},
            "git": str(args.git_store.resolve(strict=True)), "files": files, "evidence": {}}}
    if args.evidence_root:
        definition["publication"]["evidence"]["local"] = {"path": str(args.evidence_root.resolve(strict=True)), "by_head": True}
    if args.reviewer_root:
        definition["publication"]["evidence"]["reviewer"] = {"path": str(args.reviewer_root.resolve(strict=True)), "by_head": True}
    add_example_setting(policy.setdefault("checks", {}), args.name, definition)
    binding = {"name": args.name + "-publication", "room": args.room, "factory": args.factory,
        "boundary": "publish_check", "job": args.name, "repository": args.repository,
        "input": "published_work", "on_failure": "hold", "retry": "never",
        "require": {"op": "finding", "check": args.name}}
    bindings = policy.setdefault("work_bindings", [])
    if any(item["name"] == binding["name"] for item in bindings):
        raise ValueError("The selected Work binding already exists; edit its current adopted definition")
    bindings.append(binding)
    owner, repository = args.repository.split("/")
    for gate, capability, credential, values in (
        (metadata_gate, "read_checks", args.metadata_credential, {"owner": owner, "repository": repository}),
        (publisher_gate, "publish_checks", args.credential, {"owner": owner, "repository": repository, "check_name": args.check_name}),
        *(([(job_gate, "read_actions", args.read_credential, {"owner": owner, "repository": repository})]) if args.read_credential else []),
    ):
        agent = policy.setdefault("agents", {}).setdefault("gate:" + gate, {})
        add_example_setting(agent.setdefault("services", {}), "github", {"capability": capability, "token": credential})
        contract_source = service["capabilities"][capability]["contract"]
        contract = {"service": "github", "capability": capability, "template": contract_source["template"], "bound_values": values,
            "grantable_operations": [operation["name"] for operation in contract_source["operations"]]}
        agent.setdefault("contract_bindings", []).append(contract)
        add_example_setting(agent.setdefault("hosts", {}), "api.github.com", {"egress": "allow", "allow": ["github:" + capability]})
    policy.setdefault("hosts", {}).setdefault("api.github.com", {}).setdefault("service", "github")
    candidate = args.output / "candidate.toml"
    candidate.write_text(tomlkit.dumps(policy))
    print(json.dumps({"root": str(root), "saved_policy": str(policy_path), "candidate": str(candidate),
        "job": args.name, "entrypoint": args.entrypoint, "engine": "platform", "binding": binding["name"],
        "bundle": str(retained), "activation": "not applied"}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("instance-dir", "git-store", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--evidence-root", type=Path)
    parser.add_argument("--reviewer-root", type=Path, help="Trusted reviewer's existing verifier output; exclude author write access")
    parser.add_argument("--evidence-prefix", default="/evidence/checks")
    for name in ("name", "entrypoint", "repository", "check-name", "room", "factory", "credential", "metadata-credential"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--read-credential", help="Adopt Actions read for the verifier job; no publishing capability")
    parser.add_argument("--invoker", action="append", default=[])
    for name in ("app-id", "installation-id", "max-input-bytes", "max-input-entries", "timeout-seconds", "max-age-seconds"):
        parser.add_argument("--" + name, required=True, type=int)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", args.entrypoint):
        parser.error("entrypoint must be a Python module name in the trusted bundle")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repository):
        parser.error("repository must be OWNER/REPOSITORY")
    prepare(args)


if __name__ == "__main__":
    main()
