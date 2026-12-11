"""Seed synthetic test credentials through the native host command.

SAFEYOLO_NATIVE_CLI or an explicit path selects the native CLI. Preparation
binds it to the selected proxy; no warm source artifact is assumed here.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path


def native_cli(binary: Path | None = None, *, proxy: Path | None = None,
               revision: str | None = None, matching_runtime: bool = False) -> Path:
    """Require a usable native CLI, matching the selected runtime when supplied."""
    selected = binary or os.environ.get("SAFEYOLO_NATIVE_CLI")
    if not selected:
        raise RuntimeError("Set SAFEYOLO_NATIVE_CLI to the matching native safeyolo executable")
    binary = Path(selected).expanduser().resolve()

    def identity(path: Path, name: str) -> list[str]:
        try:
            result = subprocess.run([str(path), "--version"], capture_output=True,
                                    text=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"Native credential setup cannot run {name}; check SAFEYOLO_NATIVE_CLI") from exc
        fields = result.stdout.strip().split()
        if result.returncode or len(fields) != 4 or fields[0] != name or not fields[2].startswith("commit="):
            raise RuntimeError(f"Native credential setup requires a versioned {name} executable")
        return fields[2:]

    selected_identity = identity(binary, "safeyolo")
    if proxy is not None and selected_identity != identity(proxy, "safeyolo-proxy"):
        raise RuntimeError("Native credential CLI and selected proxy source/profile identities differ")
    if revision and selected_identity[0] != f"commit={revision}":
        if matching_runtime:
            # Load the shared source comparison only for source-equivalent reuse.
            from scripts.select_blackbox_artifacts import same_runtime_source

            if same_runtime_source(selected_identity[0].removeprefix("commit="), revision, "proxy"):
                return binary
        raise RuntimeError("Native credential CLI does not match the selected install commit")
    return binary


def store_credential(data_dir: Path, name: str, value: str, *, kind: str = "bearer",
                     refresh_token: str | None = None, token_url: str | None = None,
                     client_id: str | None = None, client_secret: str | None = None,
                     expires_at: str | None = None, binary: Path | None = None) -> None:
    """Write one synthetic record, without placing values in argv or output."""
    binary = native_cli(binary)
    # Current help lists options on the action. Older bundles may list them
    # only in the credentials overview. Probe before the single vault write.
    saw_help = False
    storage = []
    for path in (("credentials", "add"), ("credentials",)):
        help_result = subprocess.run([str(binary), *path, "--help"], capture_output=True,
                                     text=True, timeout=10, check=False)
        if help_result.returncode == 0:
            saw_help = True
            if "--storage " in help_result.stdout:
                storage = ["--storage", "local"]
                break
    if not saw_help:
        raise RuntimeError("Native credential setup cannot read credentials help; check SAFEYOLO_NATIVE_CLI")
    data_dir.mkdir(parents=True, exist_ok=True)
    # Keep input files outside the instance. The host command chooses the single
    # native store through this temporary config; it does not need a live proxy.
    with tempfile.TemporaryDirectory(prefix="credential-input-", dir=data_dir.parent) as temporary:
        root = Path(temporary)
        (root / "config.toml").write_text(f"data_dir={json.dumps(str(data_dir.resolve()))}\n")
        command = [str(binary), "--instance-dir", str(root), "credentials", "add", name, *storage, "--type", kind]
        for field, secret in (("value", value), ("refresh-token", refresh_token), ("client-secret", client_secret)):
            if secret is not None:
                path = root / field
                path.write_text(secret)
                path.chmod(0o600)
                command.extend([f"--{field}-file", str(path)])
        for field, content in (("token-url", token_url), ("client-id", client_id), ("expires-at", expires_at)):
            if content is not None:
                command.extend([f"--{field}", content])
        result = subprocess.run(command, capture_output=True, timeout=15, check=False)
        if result.returncode:
            # Failure output is deliberately not copied into a test report.
            raise RuntimeError(f"Native synthetic credential setup exited {result.returncode}; check SAFEYOLO_NATIVE_CLI")
