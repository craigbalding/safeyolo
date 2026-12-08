"""Keep the service-path observer from accepting a vacuous or changed result."""

import unittest
from pathlib import Path
from types import SimpleNamespace

from tests.proxy_contracts.test_native_windows_vm import storage_requests


class StorageObserverTests(unittest.TestCase):
    def run_other(self, *, changed=False, win32_error=5):
        args = SimpleNamespace(mode="storage-other", disk=Path("owner/disk.vhdx"),
                               project=Path("owner/project"), own_vm_id="other-vm")
        calls = []

        def request(name, operation, *, allowed, **operands):
            calls.append((name, operation, operands))
            if name in ("other-own-status", "other-own-final"):
                self.assertTrue(allowed)
                return {"result": {"state": "Off", "disks": ["unexpected.vhdx"]
                                   if changed and name.endswith("final") else []}}
            self.assertFalse(allowed)
            if name.startswith("other-path-"):
                self.assertEqual(operands["vm_id"], args.own_vm_id)
                return {"result": {"error": "file access refused", "win32_error": win32_error}}
            return {"error": "VM is not enrolled for the connected Windows user"}

        storage_requests(args, request, None, None)
        self.assertEqual(len(calls), 7)

    def test_denial_requires_a_usable_own_vm_and_specific_file_access_refusal(self):
        self.run_other()
        with self.assertRaises(AssertionError):
            self.run_other(win32_error=None)
        with self.assertRaises(AssertionError):
            self.run_other(win32_error=32)

    def test_changed_own_vm_after_refusal_cannot_pass(self):
        with self.assertRaises(AssertionError):
            self.run_other(changed=True)


if __name__ == "__main__":
    unittest.main()
