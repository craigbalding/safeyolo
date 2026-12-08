"""Run the privileged VM prototype through its real ordinary-user CLI.

Run other first, then owner, on one prepared disposable Running VM. The owner
phase verifies the denials left that VM running before exercising power-off.
Setup and cleanup belong to the protected consumer; this script installs nothing.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--binary-sha256", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--pipe", required=True)
    parser.add_argument("--server-sid", required=True)
    parser.add_argument("--owner-sid", required=True)
    parser.add_argument("--caller-sid", required=True)
    parser.add_argument("--vm-id", required=True)
    parser.add_argument("--mode", choices=("other", "owner"), required=True)
    parser.add_argument("--result", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("this fixture requires native Windows; it performs no Linux VM proof")
    args.result.mkdir(parents=True, exist_ok=False)
    report = {
        "source": args.source,
        "binary": str(args.binary.resolve()),
        "binary_sha256": hashlib.sha256(args.binary.read_bytes()).hexdigest(),
        "fixture_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "mode": args.mode,
        "vm_id": args.vm_id,
        "steps": [],
        "passed": False,
    }
    started = time.monotonic()

    def capture(name: str, command: list[str], payload: bytes | None = None):
        step = {"name": name, "command": command}
        report["steps"].append(step)
        try:
            result = subprocess.run(command, input=payload, capture_output=True, timeout=40)
        except subprocess.TimeoutExpired as error:
            (args.result / f"{name}.stdout").write_bytes(error.stdout or b"")
            (args.result / f"{name}.stderr").write_bytes(error.stderr or b"")
            step["outcome"] = "timeout; a sent VM operation may have occurred"
            raise
        (args.result / f"{name}.stdout").write_bytes(result.stdout)
        (args.result / f"{name}.stderr").write_bytes(result.stderr)
        step["exit_code"] = result.returncode
        return result

    def request(name: str, operation: str, *, allowed: bool, **extra):
        body = {"vm_id": args.vm_id, "operation": operation, **extra}
        result = capture(
            name,
            [str(args.binary), "vm-request", "--pipe", args.pipe, "--server-sid", args.server_sid],
            (json.dumps(body) + "\n").encode(),
        )
        response = json.loads(result.stdout)
        assert response["caller_sid"] == args.caller_sid, response
        assert response["ok"] is allowed, response
        assert (result.returncode == 0) is allowed, result.returncode
        if not allowed:
            assert response["uncertain"] is False, response
        return response

    try:
        assert report["binary_sha256"] == args.binary_sha256.lower(), "binary digest mismatch"
        version = capture("version", [str(args.binary), "--version"])
        assert version.returncode == 0 and f"commit={args.source}".encode() in version.stdout
        for command in ("vm-service", "vm-service-install", "vm-request"):
            help_result = capture(command + "-help", [str(args.binary), command, "--help"])
            assert help_result.returncode == 0 and command.encode() in help_result.stdout
        # Obtain the real account SID and enabled group membership in a separate
        # OS observation. Environment account names cannot establish the token.
        system = ctypes.create_unicode_buffer(32768)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetSystemDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
        kernel.GetSystemDirectoryW.restype = ctypes.c_uint
        length = kernel.GetSystemDirectoryW(system, len(system))
        assert 0 < length < len(system), ctypes.get_last_error()
        powershell = str(Path(system.value) / "WindowsPowerShell/v1.0/powershell.exe")
        identity = capture(
            "identity",
            [
                powershell,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                """
$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($id)
@{ sid = $id.User.Value; name = $id.Name
   admin = $principal.IsInRole([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
   hyperv_admin = $principal.IsInRole([Security.Principal.SecurityIdentifier]::new('S-1-5-32-578'))
} | ConvertTo-Json -Compress
""",
            ],
        )
        assert identity.returncode == 0
        token = json.loads(identity.stdout)
        report["token"] = token
        assert token["sid"] == args.caller_sid and not token["admin"] and not token["hyperv_admin"]
        assert (args.caller_sid == args.owner_sid) is (args.mode == "owner")
        owner = args.mode == "owner"
        first = request("initial-status", "status", allowed=owner)
        if owner:
            assert first["result"]["state"] == "Running", first
        else:
            request("other-power-off", "power_off", allowed=False)
        for field, value in (
            ("owner_sid", args.owner_sid),
            ("disk", r"C:\other-user\disk.vhdx"),
            ("project", r"C:\other-user\project"),
            ("command", "Remove-VM"),
        ):
            request("substitute-" + field, "power_off", allowed=False, **{field: value})
        request("unknown-guid", "power_off", allowed=False, vm_id=str(uuid.uuid4()))
        if owner:
            unchanged = request("after-denials", "status", allowed=True)
            assert unchanged["result"]["state"] == "Running", unchanged
            stopped = request("owner-power-off", "power_off", allowed=True)
            assert stopped["result"]["state"] == "Off", stopped
            final = request("final-status", "status", allowed=True)
            assert final["result"]["state"] == "Off", final
        report["passed"] = True
    finally:
        report["seconds"] = time.monotonic() - started
        (args.result / "result.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps({"passed": report["passed"], "result": str(args.result.resolve())}))


if __name__ == "__main__":
    main()
