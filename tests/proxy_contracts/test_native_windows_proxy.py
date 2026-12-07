"""Run the two real Windows binaries without a guest or an elevated VM service.

The hosted lane supplies SAFEYOLO_NATIVE_ARTIFACTS and retains the process log.
The disposable instance and its private keys stay outside the uploaded results.
This case does not prove ordinary-user Windows 11 or Hyper-V isolation.
"""

from __future__ import annotations

import http.client
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

# Run this helper in its own process. It joins only the test proxy's console.
# Ctrl-C broadcasts only inside that private console; the helper ignores it.
CONSOLE_EVENT = r"""
import ctypes, sys
kernel = ctypes.WinDLL('kernel32', use_last_error=True)
kernel.FreeConsole()
if not kernel.AttachConsole(int(sys.argv[1])):
    raise ctypes.WinError(ctypes.get_last_error())
if not kernel.SetConsoleCtrlHandler(None, True):
    raise ctypes.WinError(ctypes.get_last_error())
if not kernel.GenerateConsoleCtrlEvent(int(sys.argv[2]), int(sys.argv[3])):
    raise ctypes.WinError(ctypes.get_last_error())
kernel.FreeConsole()
"""


@unittest.skipUnless(os.name == "nt", "requires the native Windows binaries")
class NativeWindowsProxy(unittest.TestCase):
    def test_startup_administration_storage_reload_and_shutdown(self):
        binaries = Path(os.environ["SAFEYOLO_NATIVE_ARTIFACTS"])
        proxy, cli = binaries / "safeyolo-proxy.exe", binaries / "safeyolo.exe"
        expected = os.environ.get("SAFEYOLO_WINDOWS_PROXY_BINARY_REVISION", os.environ["SAFEYOLO_BUILD_REVISION"])
        for binary in (proxy, cli):
            version = subprocess.run([binary, "--version"], capture_output=True, text=True,
                                     check=True, timeout=15)
            self.assertIn(f"commit={expected}", version.stdout)
        results = Path(os.environ["SAFEYOLO_WINDOWS_PROXY_RESULT"])
        results.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="sy-proxy-") as temporary:
            root = Path(temporary) / "instance"

            def command(*arguments, value=None, valid=True):
                result = subprocess.run([cli, "--instance-dir", root, "--json", *arguments],
                                        input=value, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode == 0, valid,
                                 f"{arguments}: {result.stdout}\n{result.stderr}")
                return result

            command("init")
            self.assertFalse((root / "data/credentials.enc").exists())
            self.assertGreater((root / "certs/mitmproxy-ca.pem").stat().st_size, 0)
            config = root / "config.toml"
            initial_config = config.read_text().replace("admin_port = 9090", "admin_port = 0")
            config.write_text(initial_config)
            command("policy", "check", str(root / "policy.toml"))
            ready = root / "data/ready.json"
            log_path = results / "proxy-runtime.log"
            process = None
            with log_path.open("wb") as log:
                try:
                    process = subprocess.Popen([proxy, "--config", config], stdin=subprocess.DEVNULL,
                                               stdout=log, stderr=log,
                                               creationflags=subprocess.CREATE_NEW_CONSOLE)

                    def observation(reload_id=None):
                        deadline = time.monotonic() + 15
                        while time.monotonic() < deadline:
                            self.assertIsNone(process.poll(), "proxy exited before readiness")
                            try:
                                state = json.loads(ready.read_text())
                            except FileNotFoundError:
                                # Readiness is absent before its atomic publication.
                                time.sleep(0.02)
                                continue
                            if reload_id is None or state.get("reload_id") == reload_id:
                                return state
                            time.sleep(0.02)
                        self.fail("proxy did not publish the expected readiness marker")

                    state = observation()
                    token = (root / "data/admin_token").read_text().strip()

                    def administration(authorized):
                        client = http.client.HTTPConnection("127.0.0.1", state["admin_port"], timeout=5)
                        try:
                            headers = {"Authorization": f"Bearer {token}"} if authorized else {}
                            client.request("GET", "/admin/runtime-identity", headers=headers)
                            response = client.getresponse()
                            response.read()
                            return response.status
                        finally:
                            client.close()

                    self.assertEqual(administration(False), 401)
                    self.assertEqual(administration(True), 200)
                    print("native startup and authenticated administration passed", flush=True)
                    command("credentials", "init", "--storage", "local")
                    marker = "synthetic-windows-runtime-secret-1847"
                    command("credentials", "add", "probe", "--stdin", value=marker)
                    stored = json.loads(command("credentials", "list").stdout)
                    self.assertEqual([item["name"] for item in stored], ["probe"])
                    self.assertNotIn(marker.encode(), (root / "data/credentials.enc").read_bytes())
                    print("native local vault write and metadata read passed", flush=True)
                    reload_id = "windows-native-runtime-reload"
                    config.write_text(initial_config + f'\nreload_id = "{reload_id}"\n')
                    event = subprocess.run([sys.executable, "-c", CONSOLE_EVENT, str(process.pid),
                                            str(signal.CTRL_BREAK_EVENT), str(process.pid)],
                                           capture_output=True, text=True, timeout=10)
                    self.assertEqual(event.returncode, 0, event.stderr)
                    observation(reload_id)
                    self.assertEqual(administration(True), 200)
                    print("native configuration reload passed", flush=True)
                    event = subprocess.run([sys.executable, "-c", CONSOLE_EVENT, str(process.pid),
                                            str(signal.CTRL_C_EVENT), "0"],
                                           capture_output=True, text=True, timeout=10)
                    self.assertEqual(event.returncode, 0, event.stderr)
                    self.assertEqual(process.wait(timeout=15), 0)
                    self.assertFalse(ready.exists(), "shutdown retained a readiness marker")
                    print("native graceful shutdown passed", flush=True)
                finally:
                    if process is not None and process.poll() is None:
                        process.kill()
                        process.wait(timeout=10)
                    # Keep nonsecret selected inputs even when the runtime assertion fails.
                    (results / "runtime-config.toml").write_bytes(config.read_bytes())
                    (results / "runtime-policy.toml").write_bytes((root / "policy.toml").read_bytes())
            for private in (root / "certs/mitmproxy-ca.pem", root / "data/credentials.key"):
                grant = subprocess.run(["icacls.exe", private, "/grant", "*S-1-1-0:(R)"],
                                       capture_output=True, text=True, timeout=10)
                self.assertEqual(grant.returncode, 0, grant.stderr)
            command("credentials", "list", valid=False)
            with (results / "public-ca-refusal.log").open("wb") as log:
                refused = subprocess.run([proxy, "--config", config], stdin=subprocess.DEVNULL,
                                         stdout=log, stderr=log, timeout=15)
            self.assertNotEqual(refused.returncode, 0)
            self.assertFalse(ready.exists())
            print("native public key/CA ACL refusal passed", flush=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
