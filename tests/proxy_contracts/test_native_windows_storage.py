"""Probe ordinary-account access to real Windows prototype storage.

Run prepare as the owner, attach a disposable VHDX through the protected
consumer, then run other and owner. Keep the VM Off during file access.
This checks host NTFS access; it does not mount a project inside a guest.
Run control alone to check the native probes without a CLI or VM.
Run create-control alone to check exclusive-create results on disposable files.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

PRIVATE_FILES = (
    "instance/certs/mitmproxy-ca.pem",
    "instance/data/admin_token",
    "instance/data/agent_token",
    "instance/data/credentials.enc",
    "instance/data/credentials.key",
)
PROJECT_FILE = "project/owner.txt"
DIRECTORIES = ("project", "vm", "instance", "instance/certs", "instance/data")
COMMON_RIGHTS = (("read", 0x80000000), ("write", 0x40000000),
                 ("delete", 0x10000), ("write_dacl", 0x40000))
FILE_DATA_RIGHTS = (("read_data", 1), ("write_data", 2), ("append_data", 4))
DIRECTORY_DATA_RIGHTS = (("list_directory", 1), ("add_file", 2),
                         ("add_subdirectory", 4), ("delete_child", 0x40))


class UnicodeString(ctypes.Structure):
    _fields_ = [("Length", ctypes.c_uint16), ("MaximumLength", ctypes.c_uint16),
                ("Buffer", ctypes.c_void_p)]


class ObjectAttributes(ctypes.Structure):
    _fields_ = [("Length", ctypes.c_uint32), ("RootDirectory", ctypes.c_void_p),
                ("ObjectName", ctypes.POINTER(UnicodeString)), ("Attributes", ctypes.c_uint32),
                ("SecurityDescriptor", ctypes.c_void_p), ("SecurityQualityOfService", ctypes.c_void_p)]


class IoStatus(ctypes.Union):
    _fields_ = [("Status", ctypes.c_int32), ("Pointer", ctypes.c_void_p)]


class IoStatusBlock(ctypes.Structure):
    _fields_ = [("Status", IoStatus), ("Information", ctypes.c_size_t)]


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def snapshot(root: Path) -> dict:
    result = {}
    for name in (PROJECT_FILE, *PRIVATE_FILES):
        path = root / name
        info = path.lstat()
        assert not info.st_file_attributes & 0x400, f"fixture contains a reparse point: {name}"
        result[name] = {"bytes": info.st_size, "sha256": sha256(path)}
    return result


def file_access(native, path: Path, access: int, *, directory=False) -> dict:
    """Open with the exact access mask; retain NTSTATUS and its Windows error."""
    native.RtlDosPathNameToNtPathName_U_WithStatus.argtypes = [
        ctypes.c_wchar_p, ctypes.POINTER(UnicodeString), ctypes.c_void_p, ctypes.c_void_p,
    ]
    native.RtlDosPathNameToNtPathName_U_WithStatus.restype = ctypes.c_int32
    native.RtlFreeUnicodeString.argtypes = [ctypes.POINTER(UnicodeString)]
    native.RtlFreeUnicodeString.restype = None
    native.NtOpenFile.argtypes = [
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_uint32, ctypes.POINTER(ObjectAttributes),
        ctypes.POINTER(IoStatusBlock), ctypes.c_uint32, ctypes.c_uint32,
    ]
    native.NtOpenFile.restype = ctypes.c_int32
    native.NtClose.argtypes = [ctypes.c_void_p]
    native.NtClose.restype = ctypes.c_int32
    native.RtlNtStatusToDosError.argtypes = [ctypes.c_int32]
    native.RtlNtStatusToDosError.restype = ctypes.c_uint32
    name = UnicodeString()
    converted = native.RtlDosPathNameToNtPathName_U_WithStatus(str(path), ctypes.byref(name), None, None)
    assert converted == 0, f"native path conversion failed: {converted:#x}"
    try:
        attributes = ObjectAttributes(ctypes.sizeof(ObjectAttributes), None, ctypes.pointer(name),
                                      0x40, None, None)  # OBJ_CASE_INSENSITIVE
        handle, io_status = ctypes.c_void_p(), IoStatusBlock()
        # CreateFileW adds SYNCHRONIZE and FILE_READ_ATTRIBUTES even with
        # FILE_FLAG_OVERLAPPED. NtOpenFile keeps the requested mask unchanged.
        # Share read/write/delete and omit synchronous/backup options. No I/O
        # is performed, and these options cannot create or truncate an object.
        status = native.NtOpenFile(ctypes.byref(handle), access, ctypes.byref(attributes),
                                   ctypes.byref(io_status), 7, 1 if directory else 0x40)
        if status == 0:
            assert handle.value, "NtOpenFile succeeded without a handle"
            closed = native.NtClose(handle)
            assert closed == 0, f"NtClose failed: {closed:#x}"
        return {"ntstatus": f"0x{status & 0xFFFFFFFF:08x}",
                "winerror": native.RtlNtStatusToDosError(status) if status else 0}
    finally:
        native.RtlFreeUnicodeString(ctypes.byref(name))


def probe_access(native, path: Path, *, directory=False) -> list[dict]:
    rights = DIRECTORY_DATA_RIGHTS if directory else FILE_DATA_RIGHTS
    return [
        {"path": str(path), "right": right, "access_mask": mask,
         **file_access(native, path, mask, directory=directory)}
        for right, mask in (*COMMON_RIGHTS, *rights)
    ]


def require_project_create_denied(kernel, path: Path, steps: list[dict]) -> None:
    """Retain the native create-new result before checking the denial."""
    kernel.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                                   ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    kernel.CreateFileW.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel.CloseHandle.restype = ctypes.c_int
    # Match the write-only, exclusive-create operation without the CRT's
    # errno translation: GENERIC_WRITE, share read/write, CREATE_NEW.
    handle = kernel.CreateFileW(str(path), 0x40000000, 3, None, 1, 0x80, None)
    created = handle != ctypes.c_void_p(-1).value
    step = {"name": "create-project-file", "path": str(path), "api": "CreateFileW",
            "winerror": 0 if created else ctypes.get_last_error()}
    steps.append(step)
    if created:
        closed = kernel.CloseHandle(handle)
        step["close_winerror"] = 0 if closed else ctypes.get_last_error()
        raise AssertionError("other account created a project file; retain it for diagnosis")
    assert step["winerror"] == 5, "missing paths, sharing failures and existing files are not ACL denial"


def exclusive_create_control(kernel, root: Path, sid: str, icacls: Path, capture, report: dict) -> None:
    """Check real create success, existing/missing paths and denied creation."""
    root.mkdir(exist_ok=False)
    denied = root / "denied"
    denied.mkdir()
    try:
        changed = capture("create-control-acl", [
            icacls, denied, "/inheritance:r", "/grant:r", f"*{sid}:(RD)",
        ])
        assert changed.returncode == 0
        observed = capture("create-control-acl-readback", [icacls, denied])
        assert observed.returncode == 0
        for path, expected in ((root / "created.txt", 0), (root / "created.txt", 80),
                               (root / "missing/new.txt", 3), (denied / "new.txt", 5)):
            before = len(report["steps"])
            try:
                require_project_create_denied(kernel, path, report["steps"])
            except AssertionError:
                # The control expects success and non-ACL errors to fail the
                # same assertion used by the real second-account phase.
                assert expected != 5
            else:
                assert expected == 5
            assert len(report["steps"]) == before + 1
            step = report["steps"][-1]
            assert step["winerror"] == expected, step
            if expected == 0:
                assert step["close_winerror"] == 0 and path.is_file(), step
                assert path.stat().st_size == 0
    finally:
        restored = capture("create-control-restore", [icacls, denied, "/reset"])
        assert restored.returncode == 0, f"ACL restoration failed: {denied}"
    # Retain scratch files on a failed assertion. Only successful controls clean up.
    (root / "created.txt").unlink()
    denied.rmdir()
    root.rmdir()


def narrow_rights_control(native, root: Path, sid: str, icacls: Path, capture, report: dict) -> None:
    """Detect individual allowed rights despite generic refusal on disposable NTFS objects."""
    root.mkdir(exist_ok=False)
    report["acl_control"] = []
    for directory, rights, permissions in (
        (False, FILE_DATA_RIGHTS, ("RD", "WD", "AD")),
        (True, DIRECTORY_DATA_RIGHTS, ("RD", "WD", "AD", "DC")),
    ):
        for (right, _), permission in zip(rights, permissions, strict=True):
            path = root / right
            if directory:
                path.mkdir()
            else:
                path.write_bytes(b"disposable narrow-rights control\n")
            try:
                # New objects have inherited ACEs only. Remove those and grant
                # just this data right to the actual ordinary caller.
                changed = capture(f"control-{right}-acl", [
                    icacls, path, "/inheritance:r", "/grant:r", f"*{sid}:({permission})",
                ])
                assert changed.returncode == 0, f"cannot prepare {right} ACL"
                observed = capture(f"control-{right}-acl-readback", [icacls, path])
                assert observed.returncode == 0
                access = probe_access(native, path, directory=directory)
                report["acl_control"].append({"allowed_right": right, "access": access})
                errors = {item["right"]: item["winerror"] for item in access}
                assert errors["read"] == errors["write"] == 5, errors
                for data_right, _ in rights:
                    assert errors[data_right] == (0 if data_right == right else 5), errors
            finally:
                # The caller still owns the object and can restore its DACL.
                # Keep the original command results even when probing failed.
                restored = capture(f"control-{right}-restore", [icacls, path, "/reset"])
                assert restored.returncode == 0, f"ACL restoration failed: {path}"
                if directory:
                    path.rmdir()
                else:
                    path.unlink()
    root.rmdir()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("control", "create-control", "prepare", "other", "owner"), required=True)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--cli-sha256")
    parser.add_argument("--binary-source")
    parser.add_argument("--owner-sid")
    parser.add_argument("--caller-sid")
    parser.add_argument("--root", type=Path)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--prepared", type=Path)
    parser.add_argument("--attachment", type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("requires native Windows; no Windows storage claim can pass here")
    if args.mode not in ("control", "create-control"):
        for name in ("cli", "cli_sha256", "binary_source", "owner_sid", "caller_sid", "root"):
            if getattr(args, name) is None:
                parser.error(f"{args.mode} requires --{name.replace('_', '-')}")
    if args.mode in ("other", "owner") and not (args.prepared and args.attachment):
        parser.error("other/owner require --prepared and --attachment")
    assert args.result.is_absolute()
    if args.root is not None:
        assert args.root.is_absolute()
        assert not args.result.is_relative_to(args.root), "results must stay outside the private root"
    args.result.mkdir(parents=True, exist_ok=False)
    report = {
        "mode": args.mode, "root": str(args.root) if args.root else None, "owner_sid": args.owner_sid,
        "binary_source": args.binary_source, "cli": str(args.cli),
        "probe_api": "NtOpenFile", "steps": [], "passed": False,
    }
    started = time.monotonic()

    def capture(name: str, command: list, payload: bytes | None = None):
        step = {"name": name, "command": [str(item) for item in command]}
        report["steps"].append(step)
        try:
            result = subprocess.run(command, input=payload, capture_output=True, timeout=40)
        except subprocess.TimeoutExpired as error:
            (args.result / f"{name}.stdout").write_bytes(error.stdout or b"")
            (args.result / f"{name}.stderr").write_bytes(error.stderr or b"")
            step["outcome"] = "timeout; inspect the retained instance before another attempt"
            raise
        (args.result / f"{name}.stdout").write_bytes(result.stdout)
        (args.result / f"{name}.stderr").write_bytes(result.stderr)
        step["exit_code"] = result.returncode
        return result

    def cli(name: str, *arguments: str, payload: bytes | None = None, allowed=True):
        result = capture(name, [args.cli, "--instance-dir", args.root / "instance", "--json", *arguments], payload)
        assert (result.returncode == 0) is allowed, f"{name}: exit {result.returncode}; inspect retained output"
        return result

    try:
        report["fixture_sha256"] = sha256(Path(__file__))
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        native = ctypes.WinDLL("ntdll")
        system = ctypes.create_unicode_buffer(32768)
        kernel.GetSystemDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
        kernel.GetSystemDirectoryW.restype = ctypes.c_uint
        length = kernel.GetSystemDirectoryW(system, len(system))
        assert 0 < length < len(system), ctypes.get_last_error()
        identity = capture("identity", [
            Path(system.value) / "WindowsPowerShell/v1.0/powershell.exe",
            "-NoProfile", "-NonInteractive", "-Command", """
$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($id)
@{ sid = $id.User.Value; name = $id.Name
   admin = $principal.IsInRole([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
   hyperv_admin = $principal.IsInRole([Security.Principal.SecurityIdentifier]::new('S-1-5-32-578'))
} | ConvertTo-Json -Compress
"""])
        assert identity.returncode == 0
        token = json.loads(identity.stdout)
        report["token"] = token
        assert not token["admin"] and not token["hyperv_admin"]
        if args.mode not in ("control", "create-control"):
            assert token["sid"] == args.caller_sid
            assert (args.caller_sid == args.owner_sid) is (args.mode != "other")
        if args.mode in ("control", "prepare"):
            narrow_rights_control(native, args.result / "acl-control", token["sid"],
                                  Path(system.value) / "icacls.exe", capture, report)
        if args.mode == "create-control":
            exclusive_create_control(kernel, args.result / "create-control", token["sid"],
                                     Path(system.value) / "icacls.exe", capture, report)
        if args.mode in ("control", "create-control"):
            report["passed"] = True
            return
        report["cli_sha256"] = sha256(args.cli)
        assert report["cli_sha256"] == args.cli_sha256.lower(), "CLI digest mismatch"
        version = capture("version", [args.cli, "--version"])
        assert version.returncode == 0 and f"commit={args.binary_source}".encode() in version.stdout
        if args.mode == "prepare":
            args.root.mkdir(exist_ok=False)
            (args.root / "project").mkdir()
            (args.root / "vm").mkdir()
            (args.root / PROJECT_FILE).write_bytes(b"owner-selected NTFS project\n")
            cli("init", "init")
            cli("vault-init", "credentials", "init", "--storage", "local")
            cli("vault-add", "credentials", "add", "storage-probe", "--stdin",
                payload=b"disposable-native-storage-probe-1847")
            report["files"] = snapshot(args.root)
        else:
            prepared = json.loads(args.prepared.read_bytes())
            assert prepared["passed"] and prepared["mode"] == "prepare"
            for key in ("root", "owner_sid", "fixture_sha256", "cli_sha256", "binary_source"):
                assert prepared[key] == report[key], f"prepared {key} mismatch"
            assert prepared["token"]["sid"] == args.owner_sid
            report["prepared_sha256"] = sha256(args.prepared)
            disk = args.root / "vm/agent.vhdx"
            attachment = json.loads(args.attachment.read_bytes())
            assert attachment["state"] == "Off" and attachment["generation"] == 2
            assert attachment["network_adapters"] == 0 and attachment["disk_count"] == 1
            assert Path(attachment["disk_path"]) == disk
            assert str(uuid.UUID(attachment["vm_id"])) == attachment["vm_id"].lower()
            report.update(attachment=attachment, attachment_sha256=sha256(args.attachment))
            disk_hash = attachment["disk_sha256"].lower()
            if args.mode == "owner":
                report["before"] = snapshot(args.root)
                assert report["before"] == prepared["files"], "another account changed the prepared files"
                report["disk_sha256"] = sha256(disk)
                assert report["disk_sha256"] == disk_hash, "attached disk changed"
            report["access"] = []
            paths = [(args.root / name, False) for name in (PROJECT_FILE, *PRIVATE_FILES)]
            paths += [(disk, False), (args.root, True)]
            paths += [(args.root / name, True) for name in DIRECTORIES]
            for path, directory in paths:
                access = probe_access(native, path, directory=directory)
                report["access"].extend(access)
                for observed in access:
                    assert observed["winerror"] == (5 if args.mode == "other" else 0), (
                        f"{path} {observed['right']}: winerror={observed['winerror']}; "
                        "require access-denied 5 for other, success for owner"
                    )
            if args.mode == "other":
                for relative in DIRECTORIES:
                    try:
                        with os.scandir(args.root / relative) as entries:
                            next(entries, None)
                    except OSError as error:
                        report["steps"].append({"name": "enumerate-" + relative, "winerror": error.winerror})
                        assert error.winerror == 5, "missing paths or sharing failures are not ACL denial"
                    else:
                        raise AssertionError(f"other account enumerated {relative}")
                require_project_create_denied(kernel, args.root / "project/other-created.txt", report["steps"])
                cli("other-vault-list", "credentials", "list", allowed=False)
            else:
                assert not (args.root / "project/other-created.txt").exists()
                project = args.root / PROJECT_FILE
                original = project.read_bytes()
                try:
                    project.write_bytes(original + b"ordinary owner edit\n")
                    assert project.read_bytes() == original + b"ordinary owner edit\n"
                finally:
                    project.write_bytes(original)
                stored = json.loads(cli("owner-vault-list", "credentials", "list").stdout)
                assert [item["name"] for item in stored] == ["storage-probe"]
                report["after"] = snapshot(args.root)
                assert report["after"] == prepared["files"]
                assert sha256(disk) == disk_hash
        if args.mode != "other":
            acl = capture("storage-acls", [Path(system.value) / "icacls.exe", args.root, "/T"])
            assert acl.returncode == 0
        report["passed"] = True
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        (args.result / "result.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
