"""Portable regression checks for the Windows storage fixture's observations.

Win32 calls are mocked here. The fixture's create-control mode supplies the
separate native check; these tests establish no Windows containment result.
"""

import ctypes
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import create_autospec, patch

from tests.proxy_contracts import test_native_windows_storage as storage


class KernelCalls:
    """Signatures of the Win32 calls replaced by the portable tests."""

    def CreateFileW(self, path, access, share, attributes, disposition, flags, template):
        raise NotImplementedError

    def CloseHandle(self, handle):
        raise NotImplementedError

    def GetSystemDirectoryW(self, buffer, length):
        raise NotImplementedError


for _call in (KernelCalls.CreateFileW, KernelCalls.CloseHandle, KernelCalls.GetSystemDirectoryW):
    _call.argtypes = None
    _call.restype = None


class ExclusiveCreateTests(unittest.TestCase):
    def test_native_results_are_retained_before_assertion_or_close(self):
        for error in (0, 2, 3, 5, 32, 80):
            with self.subTest(winerror=error):
                steps = []

                def close(handle):
                    self.assertEqual(handle, 42)
                    self.assertEqual(steps[0]["winerror"], 0)
                    return 1

                kernel = create_autospec(KernelCalls, instance=True, spec_set=True)
                kernel.CreateFileW.return_value = 42 if error == 0 else ctypes.c_void_p(-1).value
                kernel.CloseHandle.side_effect = close
                path = Path("project/other-created.txt")
                with patch.object(ctypes, "get_last_error", lambda: error, create=True):
                    if error == 5:
                        storage.require_project_create_denied(kernel, path, steps)
                    else:
                        with self.assertRaises(AssertionError):
                            storage.require_project_create_denied(kernel, path, steps)
                self.assertEqual(steps[0]["winerror"], error)
                kernel.CreateFileW.assert_called_once_with(str(path), 0x40000000, 3, None, 1, 0x80, None)
                self.assertEqual(kernel.CloseHandle.call_count, int(error == 0))
                if error == 0:
                    self.assertEqual(steps[0]["close_winerror"], 0)

    def test_other_phase_reaches_vault_only_after_native_access_denial(self):
        for error in (0, 3, 5, 32, 80):
            with self.subTest(winerror=error), tempfile.TemporaryDirectory() as directory:
                base = Path(directory)
                root, result = base / "private", base / "result"
                cli = base / "safeyolo.exe"
                cli.write_bytes(b"mock executable; not Windows proof")
                commit = "b" * 40
                prepared = base / "prepared.json"
                prepared.write_text(json.dumps({
                    "passed": True, "mode": "prepare", "root": str(root), "owner_sid": "owner",
                    "fixture_sha256": storage.sha256(Path(storage.__file__)),
                    "cli_sha256": storage.sha256(cli), "binary_source": commit, "token": {"sid": "owner"},
                }))
                attachment = base / "attachment.json"
                attachment.write_text(json.dumps({
                    "state": "Off", "generation": 2, "network_adapters": 0, "disk_count": 1,
                    "disk_path": str(root / "vm/agent.vhdx"), "vm_id": "00000000-0000-0000-0000-000000000001",
                    "disk_sha256": "0" * 64,
                }))
                argv = ["storage", "--mode", "other", "--cli", str(cli), "--cli-sha256", storage.sha256(cli),
                        "--binary-source", commit, "--owner-sid", "owner", "--caller-sid", "other",
                        "--root", str(root), "--result", str(result), "--prepared", str(prepared),
                        "--attachment", str(attachment)]

                def system_directory(buffer, _length):
                    buffer.value = "/system"
                    return len(buffer.value)

                def run(command, **_kwargs):
                    if "--version" in command:
                        return subprocess.CompletedProcess(command, 0, f"commit={commit}".encode(), b"")
                    if "credentials" in command:
                        return subprocess.CompletedProcess(command, 1, b"", b"mock vault denial")
                    identity = {"sid": "other", "admin": False, "hyperv_admin": False}
                    return subprocess.CompletedProcess(command, 0, json.dumps(identity).encode(), b"")

                kernel = create_autospec(KernelCalls, instance=True, spec_set=True)
                kernel.GetSystemDirectoryW.side_effect = system_directory
                kernel.CreateFileW.return_value = 42 if error == 0 else ctypes.c_void_p(-1).value
                kernel.CloseHandle.return_value = 1
                denied = PermissionError("mock enumeration denial")
                denied.winerror = 5
                with (
                    patch.object(storage.sys, "argv", argv),
                    patch.object(storage.sys, "platform", "win32"),
                    patch.object(ctypes, "WinDLL", lambda *_args, **_kwargs: kernel, create=True),
                    patch.object(ctypes, "get_last_error", lambda: error, create=True),
                    patch.object(storage, "probe_access", autospec=True,
                                 return_value=[{"right": "read", "winerror": 5}]),
                    patch.object(storage.os, "scandir", autospec=True, side_effect=denied),
                    patch.object(storage.subprocess, "run", autospec=True, side_effect=run),
                ):
                    if error == 5:
                        storage.main()
                    else:
                        with self.assertRaises(AssertionError):
                            storage.main()
                report = json.loads((result / "result.json").read_bytes())
                self.assertEqual(report["passed"], error == 5)
                creation = next(step for step in report["steps"] if step["name"] == "create-project-file")
                self.assertEqual(creation["winerror"], error)
                vault = [step for step in report["steps"] if step["name"] == "other-vault-list"]
                self.assertEqual(len(vault), int(error == 5))
                if vault:
                    self.assertEqual(vault[0]["exit_code"], 1)


if __name__ == "__main__":
    unittest.main()
