"""Check Windows fixture launch, console delivery and shutdown failure capture."""

import contextlib
import ctypes
import errno
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from tests.proxy_contracts.test_native_windows_proxy import CONSOLE_EVENT, start_proxy, wait_for_proxy_shutdown

PROXY_PID = 184700


class ProxyLaunchFixture(unittest.TestCase):
    def kernel_api(self):
        api = SimpleNamespace(SetConsoleCtrlHandler=lambda callback, add: None)
        api.SetConsoleCtrlHandler.argtypes = []
        api.SetConsoleCtrlHandler.restype = None
        return mock.create_autospec(api, spec_set=True)

    def test_windows_launcher_clears_ctrl_c_ignore_before_each_spawn(self):
        kernel = self.kernel_api()
        kernel.SetConsoleCtrlHandler.return_value = True

        def spawn(*args, **kwargs):
            self.assertEqual(kernel.SetConsoleCtrlHandler.call_count, popen.call_count)
            self.assertEqual(kernel.SetConsoleCtrlHandler.call_args, mock.call(None, False))
            return mock.sentinel.proxy_process

        with (
            mock.patch.object(os, "name", "nt"),
            mock.patch.multiple(ctypes, create=True,
                                WinDLL=mock.create_autospec(ctypes.CDLL, return_value=kernel, spec_set=True)),
            mock.patch.object(subprocess, "CREATE_NEW_CONSOLE", 0x10, create=True),
            mock.patch.object(subprocess, "Popen", autospec=True, side_effect=spawn) as popen,
        ):
            for _ in range(2):
                self.assertIs(start_proxy("proxy.exe", "config.toml", mock.sentinel.log), mock.sentinel.proxy_process)
                popen.assert_called_with(["proxy.exe", "--config", "config.toml"], stdin=subprocess.DEVNULL,
                                         stdout=mock.sentinel.log, stderr=mock.sentinel.log, creationflags=0x10)

    def test_windows_reset_failure_does_not_spawn(self):
        kernel = self.kernel_api()
        kernel.SetConsoleCtrlHandler.return_value = 0
        with (
            mock.patch.object(os, "name", "nt"),
            mock.patch.multiple(ctypes, create=True,
                                WinDLL=mock.create_autospec(ctypes.CDLL, return_value=kernel, spec_set=True),
                                WinError=lambda code: OSError(code, "Win32 fixture failure"),
                                get_last_error=lambda: 87),
            mock.patch.object(subprocess, "Popen", autospec=True) as popen,
            self.assertRaisesRegex(OSError, "Win32 fixture failure"),
        ):
            start_proxy("proxy.exe", "config.toml", mock.sentinel.log)
        popen.assert_not_called()

    def test_unix_launcher_preserves_existing_process_options(self):
        with (
            mock.patch.object(os, "name", "posix"),
            mock.patch.object(ctypes, "WinDLL", mock.create_autospec(ctypes.CDLL, spec_set=True), create=True) as native,
            mock.patch.object(subprocess, "Popen", autospec=True) as popen,
        ):
            self.assertIs(start_proxy("proxy", "config.toml", mock.sentinel.log), popen.return_value)
        native.assert_not_called()
        popen.assert_called_once_with(["proxy", "--config", "config.toml"], stdin=subprocess.DEVNULL,
                                      stdout=mock.sentinel.log, stderr=mock.sentinel.log)


class ConsoleEventFixture(unittest.TestCase):
    def run_helper(self, *, members=None, event=1, failed_api=None, delivered=True):
        kernel_api = SimpleNamespace(
            FreeConsole=lambda: None, AttachConsole=lambda pid: None,
            SetConsoleCtrlHandler=lambda callback, add: None,
            GetConsoleProcessList=lambda buffer, capacity: None,
            GenerateConsoleCtrlEvent=lambda event, group: None,
        )
        kernel_api.GetConsoleProcessList.argtypes = []
        kernel_api.GetConsoleProcessList.restype = None
        kernel_api.SetConsoleCtrlHandler.argtypes = []
        kernel = mock.create_autospec(kernel_api, spec_set=True)
        members = [PROXY_PID, os.getpid()] if members is None else members
        handler = None
        received = threading.Event()

        def register(callback, add):
            nonlocal handler
            if callback is not None and add:
                handler = callback
            return True

        def process_list(buffer, capacity):
            # Windows leaves the buffer unfilled when it is too small.
            if len(members) <= capacity:
                for index, pid in enumerate(members):
                    buffer[index] = pid
            return len(members)

        def generate(code, group):
            self.assertEqual(group, 0)
            self.assertIsNotNone(handler, "broadcast needs an explicit handler")
            if delivered:
                self.assertTrue(handler(code), "helper must handle its own event")
            return True

        kernel.SetConsoleCtrlHandler.side_effect = register
        kernel.GetConsoleProcessList.side_effect = process_list
        kernel.GenerateConsoleCtrlEvent.side_effect = generate
        if failed_api is not None:
            getattr(kernel, failed_api).side_effect = None
            getattr(kernel, failed_api).return_value = 0
        self.addCleanup(lambda: self.assertEqual(kernel.FreeConsole.call_count,
                                                1 if failed_api == "AttachConsole" else 2))
        self.addCleanup(kernel.AttachConsole.assert_called_once_with, PROXY_PID)
        if failed_api != "GenerateConsoleCtrlEvent" and (failed_api or members != [PROXY_PID, os.getpid()]):
            self.addCleanup(kernel.GenerateConsoleCtrlEvent.assert_not_called)
        with (
            mock.patch.multiple(ctypes, create=True,
                                WinDLL=mock.create_autospec(ctypes.CDLL, return_value=kernel, spec_set=True),
                                WINFUNCTYPE=ctypes.CFUNCTYPE,
                                WinError=lambda code: OSError(code, "Win32 fixture failure"),
                                get_last_error=lambda: 87),
            mock.patch.object(sys, "argv", ["console-helper", str(PROXY_PID), str(event)]),
            mock.patch("threading.Event", return_value=received, autospec=True),
            mock.patch.object(received, "wait", side_effect=lambda timeout: received.is_set(), autospec=True),
        ):
            exec(CONSOLE_EVENT, {})
        kernel.GenerateConsoleCtrlEvent.assert_called_once_with(event, 0)
        self.assertTrue(received.is_set())
        self.assertEqual(kernel.SetConsoleCtrlHandler.call_count, 2)
        self.assertEqual(kernel.SetConsoleCtrlHandler.call_args, mock.call(None, False))

    def test_ctrl_break_and_ctrl_c_broadcast_in_verified_private_console(self):
        for event in (1, 0):
            with self.subTest(event=event):
                self.run_helper(event=event)

    def test_unexpected_console_membership_never_broadcasts(self):
        for members in ([PROXY_PID], [PROXY_PID, os.getpid() + 1],
                        [os.getpid(), os.getpid() + 1], [PROXY_PID, os.getpid(), os.getpid() + 1]):
            with self.subTest(members=members), self.assertRaisesRegex(RuntimeError, "unexpected proxy console"):
                self.run_helper(members=members)

    def test_native_api_errors_fail_the_helper(self):
        for api in ("AttachConsole", "SetConsoleCtrlHandler", "GetConsoleProcessList", "GenerateConsoleCtrlEvent"):
            with self.subTest(api=api), self.assertRaisesRegex(OSError, "Win32 fixture failure"):
                self.run_helper(failed_api=api)

    def test_missing_event_delivery_fails_the_helper(self):
        with self.assertRaisesRegex(RuntimeError, "did not receive its control event"):
            self.run_helper(delivered=False)


class ShutdownFailureFixture(unittest.TestCase):
    def proxy_process(self):
        api = SimpleNamespace(pid=PROXY_PID, wait=lambda timeout: None,
                              poll=lambda: None, kill=lambda: None, terminate=lambda: None)
        process = mock.create_autospec(api, spec_set=True)
        process.pid = PROXY_PID
        process.poll.return_value = None
        return process

    def test_timeout_keeps_original_error_and_pre_cleanup_observation(self):
        for readiness in ("present", "absent", "unavailable"):
            with self.subTest(readiness=readiness), tempfile.TemporaryDirectory() as temporary:
                results = Path(temporary)
                ready = results / "ready.json"
                if readiness == "present":
                    ready.write_text("private instance content must not be copied")
                process = self.proxy_process()
                timeout = subprocess.TimeoutExpired("proxy", 15)
                process.wait.side_effect = timeout
                stat = PermissionError(errno.EACCES, "cannot inspect readiness") if readiness == "unavailable" else None
                with contextlib.ExitStack() as cleanup:
                    if stat is not None:
                        cleanup.enter_context(mock.patch.object(Path, "stat", side_effect=stat, autospec=True))
                    with self.assertRaises(subprocess.TimeoutExpired) as raised:
                        wait_for_proxy_shutdown(process, ready, results, "before restart")
                self.assertIs(raised.exception, timeout)
                observed = json.loads((results / "shutdown-timeout.json").read_text())
                self.assertEqual(observed, {"phase": "before restart", "pid": PROXY_PID,
                                           "returncode": None, "readiness": readiness,
                                           **({"readiness_errno": errno.EACCES} if stat else {})})
                self.assertIn(json.dumps(observed, sort_keys=True), timeout.__notes__[0])
                process.wait.assert_called_once_with(timeout=15)
                process.kill.assert_not_called()
                process.terminate.assert_not_called()

    def test_snapshot_write_failure_does_not_replace_timeout(self):
        process = self.proxy_process()
        process.wait.side_effect = subprocess.TimeoutExpired("proxy", 15)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaises(subprocess.TimeoutExpired) as raised:
                wait_for_proxy_shutdown(process, root / "ready", root / "missing-results", "after restart")
        self.assertIn('"readiness": "absent"', raised.exception.__notes__[0])
        self.assertIn("Could not save shutdown-timeout.json", raised.exception.__notes__[1])

    def test_normal_exit_status_is_preserved_without_timeout_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            results = Path(temporary)
            process = self.proxy_process()
            process.wait.return_value = 7
            self.assertEqual(wait_for_proxy_shutdown(process, results / "ready", results, "before restart"), 7)
            self.assertEqual(list(results.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
