"""Locate the native guest helper for tests which execute it directly."""

import json
import os
import secrets
import shlex
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def native_guest_binary() -> Path:
    # The shared Mac inputs include Linux guest bytes for staging. These tests
    # execute the guest helper directly, which requires a Linux host.
    if os.uname().sysname != "Linux":
        pytest.skip("This fixture executes the Linux guest helper directly")
    selected = os.environ.get("SAFEYOLO_TEST_GUEST_BINARY") or os.environ.get("SAFEYOLO_GUEST_HELPER")
    binary = Path(selected) if selected else ROOT / "guest/command/target/release/safeyolo-guest"
    if selected:
        assert binary.is_file(), f"Selected native helper is missing: {binary}"
    elif not binary.is_file():
        pytest.skip("Build the native guest helper first")
    return binary.resolve()


def stage_guest_forwarder(directory: Path, *, guest_binary: Path | None = None) -> Path:
    """Stage the shipped script using test-owned paths and the test runner's UID."""
    if guest_binary is not None:
        generation = secrets.token_hex(16)
        context = directory / "host-launch-context.json"
        context.write_text(json.dumps({"generation": generation}))
        helper = directory / "safeyolo-guest"
        helper.write_text("#!/bin/sh\n" + shlex.join([
            "exec", "env", f"SAFEYOLO_RELAY_RUN_ID={generation}", str(guest_binary),
            "--context", str(context), "--records", str(directory / "guest-commands"),
        ]) + ' "$@"\n')
        helper.chmod(0o700)
    source = ROOT / "cli/src/safeyolo/guest-proxy-forwarder.sh"
    script = directory / "guest-proxy-forwarder.sh"
    script.write_text(source.read_text().replace("/run/sy-proxy-relay", str(directory / "sy-proxy-relay"))
                      .replace("setpriv --reuid=agent --regid=agent --init-groups", "env"))
    return script
