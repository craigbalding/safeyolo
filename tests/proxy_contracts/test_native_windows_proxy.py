"""Run the two real Windows binaries without a guest or an elevated VM service.

The hosted lane supplies SAFEYOLO_NATIVE_ARTIFACTS and retains the process log.
The disposable instance and its private keys stay outside the uploaded results.
The shared handler steps also permit a direct Unix fixture control with retained
binaries. Such a control does not prove Windows behavior or Hyper-V isolation.
"""

from __future__ import annotations

import contextlib
import ctypes
import http.client
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

# Run this helper in its own process. It joins only the test proxy's console.
# Verify its members before broadcasting either event; handle the helper's copy.
CONSOLE_EVENT = r"""
import ctypes, os, sys, threading
from ctypes import wintypes

target = int(sys.argv[1])
event = int(sys.argv[2])
kernel = ctypes.WinDLL('kernel32', use_last_error=True)
kernel.GetConsoleProcessList.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
kernel.GetConsoleProcessList.restype = wintypes.DWORD
handler_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)
kernel.SetConsoleCtrlHandler.argtypes = [ctypes.c_void_p, wintypes.BOOL]
# A helper launched without a console has nothing to detach here.
kernel.FreeConsole()
if not kernel.AttachConsole(target):
    raise ctypes.WinError(ctypes.get_last_error())
try:
    received = threading.Event()

    @handler_type
    def handle_event(code):
        if code == event:
            received.set()
            return True
        return False

    if not kernel.SetConsoleCtrlHandler(handle_event, True):
        raise ctypes.WinError(ctypes.get_last_error())
    if not kernel.SetConsoleCtrlHandler(None, False):
        raise ctypes.WinError(ctypes.get_last_error())
    members = (wintypes.DWORD * 2)()
    count = kernel.GetConsoleProcessList(members, len(members))
    if count == 0:
        raise ctypes.WinError(ctypes.get_last_error())
    if count != 2 or set(members) != {target, os.getpid()}:
        raise RuntimeError(f'unexpected proxy console membership: count={count}, pids={list(members)}')
    # CREATE_NEW_CONSOLE does not make the proxy PID a CTRL_BREAK process group.
    if not kernel.GenerateConsoleCtrlEvent(event, 0):
        raise ctypes.WinError(ctypes.get_last_error())
    if not received.wait(5):
        raise RuntimeError('console helper did not receive its control event')
finally:
    kernel.FreeConsole()
"""


def start_proxy(proxy, config, log):
    options = {}
    if os.name == "nt":
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.SetConsoleCtrlHandler.argtypes = [ctypes.c_void_p, ctypes.c_int]
        kernel.SetConsoleCtrlHandler.restype = ctypes.c_int
        # A new console inherits the launcher's Ctrl-C ignore attribute. Clear
        # it before Popen so the proxy can receive its graceful-shutdown event.
        if not kernel.SetConsoleCtrlHandler(None, False):
            raise ctypes.WinError(ctypes.get_last_error())
        options["creationflags"] = subprocess.CREATE_NEW_CONSOLE
    return subprocess.Popen([proxy, "--config", config], stdin=subprocess.DEVNULL,
                            stdout=log, stderr=log, **options)


def wait_for_proxy_shutdown(process, ready, results, phase):
    try:
        return process.wait(timeout=15)
    except subprocess.TimeoutExpired as error:
        # Observe before the caller kills the proxy and removes its private
        # instance. A timeout alone cannot locate the shutdown failure.
        observed = {"phase": phase, "pid": process.pid, "returncode": process.poll()}
        try:
            ready.stat()
        except FileNotFoundError:
            observed["readiness"] = "absent"
        except OSError as stat_error:
            observed.update(readiness="unavailable", readiness_errno=stat_error.errno)
        else:
            observed["readiness"] = "present"
        snapshot = json.dumps(observed, sort_keys=True)
        error.add_note(f"Proxy shutdown observation before cleanup: {snapshot}")
        try:
            (results / "shutdown-timeout.json").write_text(snapshot + "\n")
        except OSError as write_error:
            # Keep the original timeout and its observation in captured stderr
            # even if the results directory cannot accept the snapshot.
            error.add_note(f"Could not save shutdown-timeout.json: {write_error}")
        raise


@unittest.skipUnless(os.name == "nt", "requires the native Windows binaries")
class NativeWindowsProxy(unittest.TestCase):
    def test_startup_administration_storage_reload_and_shutdown(self):
        binaries = Path(os.environ["SAFEYOLO_NATIVE_ARTIFACTS"])
        suffix = ".exe" if os.name == "nt" else ""
        proxy, cli = binaries / f"safeyolo-proxy{suffix}", binaries / f"safeyolo{suffix}"
        expected = os.environ.get("SAFEYOLO_WINDOWS_PROXY_BINARY_REVISION") or os.environ["SAFEYOLO_BUILD_REVISION"]
        for binary in (proxy, cli):
            version = subprocess.run([binary, "--version"], capture_output=True, text=True,
                                     check=True, timeout=15)
            self.assertIn(f"commit={expected}", version.stdout)
        results = Path(os.environ["SAFEYOLO_WINDOWS_PROXY_RESULT"])
        results.mkdir(parents=True, exist_ok=True)
        with contextlib.ExitStack() as cleanup:
            if os.name == "nt":
                # tempfile's mode=0o700 adds OWNER RIGHTS, which the current
                # private-state validator refuses. Inherit the verified private
                # TMP/TEMP parent's ACL through ordinary child creation instead.
                temporary = Path(tempfile.gettempdir()) / f"sy-proxy-{uuid.uuid4().hex}"
                temporary.mkdir()
                cleanup.callback(shutil.rmtree, temporary)
            else:
                temporary = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="sy-proxy-")))
            root = temporary / "instance"

            def command(*arguments, value=None, valid=True):
                result = subprocess.run([cli, "--instance-dir", root, "--json", *arguments],
                                        input=value or "", capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode == 0, valid,
                                 f"{arguments}: {result.stdout}\n{result.stderr}")
                return result

            command("init")
            self.assertFalse((root / "data/credentials.enc").exists())
            self.assertGreater((root / "certs/mitmproxy-ca.pem").stat().st_size, 0)
            config = root / "config.toml"
            initial_config = config.read_text().replace("admin_port = 9090", "admin_port = 0")
            config.write_text(initial_config)
            command("config", "check", str(config))
            command("policy", "check", str(root / "policy.toml"))
            ready = root / "data/ready.json"
            log_path = results / "proxy-runtime.log"
            process = None
            with log_path.open("wb") as log:
                try:
                    process = start_proxy(proxy, config, log)

                    def control(reload=False):
                        if os.name != "nt":
                            process.send_signal(signal.SIGHUP if reload else signal.SIGINT)
                            return
                        self.assertIsNone(process.poll(), "proxy exited before console control")
                        event = subprocess.run([sys.executable, "-c", CONSOLE_EVENT, str(process.pid),
                                                str(signal.CTRL_BREAK_EVENT if reload else signal.CTRL_C_EVENT)],
                                               capture_output=True, text=True, timeout=10)
                        self.assertEqual(event.returncode, 0, event.stderr)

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

                    def administration(authorized=True, *, method="GET", path="/admin/runtime-identity", body=None):
                        client = http.client.HTTPConnection("127.0.0.1", state["admin_port"], timeout=5)
                        try:
                            headers = {"Authorization": f"Bearer {token}"} if authorized else {}
                            if body is not None:
                                headers["Content-Type"] = "application/json"
                            client.request(method, path, body=json.dumps(body) if body is not None else None,
                                           headers=headers)
                            response = client.getresponse()
                            content = response.read()
                            return response.status, json.loads(content)
                        finally:
                            client.close()

                    self.assertEqual(administration(False)[0], 401)
                    self.assertEqual(administration()[0], 200)
                    status, absent = administration(path="/admin/credentials/status")
                    self.assertEqual(status, 200)
                    self.assertEqual((absent["storage"], absent["availability"]), ("absent", "absent"))
                    print("native startup and authenticated administration passed", flush=True)
                    original_policy = (root / "policy.toml").read_bytes()
                    validate = "/admin/policy/validate"
                    valid_source = 'budget=12000\n[hosts]\n"*"={egress="deny", unknown_creds="prompt"}\n'
                    self.assertEqual(administration(False, method="POST", path=validate,
                                                    body={"source": valid_source})[0], 401)
                    self.assertEqual(administration(method="POST", path=validate,
                                                    body={"source": valid_source}), (200, {"valid": True}))
                    self.assertEqual((root / "policy.toml").read_bytes(), original_policy)
                    candidate = root / "candidate.toml"
                    candidate.write_text(valid_source)
                    self.assertEqual(json.loads(command("policy", "apply", str(candidate)).stdout)["status"], "active")
                    active = json.loads(command("policy", "show").stdout)
                    self.assertEqual(active["effective"]["hosts"]["*"]["egress"], "deny")
                    self.assertTrue(active["saved_matches_active"])
                    saved_policy = (root / "policy.toml").read_bytes()
                    for invalid_source in ('[hosts\n', '[hosts]\n"*"={egress="invalid"}\n'):
                        candidate.write_text(invalid_source)
                        command("policy", "check", str(candidate), valid=False)
                        status, invalid = administration(method="POST", path=validate, body={"source": invalid_source})
                        self.assertEqual(status, 400)
                        self.assertFalse(invalid["valid"])
                        command("policy", "apply", str(candidate), valid=False)
                        self.assertEqual((root / "policy.toml").read_bytes(), saved_policy)
                        preserved = json.loads(command("policy", "show").stdout)
                        self.assertEqual(preserved["effective"], active["effective"])
                        self.assertTrue(preserved["saved_matches_active"])
                    print("native policy validation, activation and rejected-update preservation passed", flush=True)
                    command("credentials", "init", "--storage", "local")
                    marker = "synthetic-windows-runtime-secret-1847"
                    command("credentials", "add", "probe", "--stdin", value=marker)
                    stored = json.loads(command("credentials", "list").stdout)
                    self.assertEqual([item["name"] for item in stored], ["probe"])
                    self.assertNotIn(marker.encode(), (root / "data/credentials.enc").read_bytes())

                    def proxy_credentials():
                        status, current = administration(path="/admin/credentials/status")
                        self.assertEqual(status, 200)
                        self.assertEqual((current["storage"], current["availability"]), ("local", "available"))
                        self.assertFalse(marker in json.dumps(current), "admin metadata disclosed the synthetic vault secret")
                        return [item["name"] for item in current["credentials"]]

                    self.assertEqual(proxy_credentials(), ["probe"])
                    vault = {name: (root / "data" / name).read_bytes() for name in ("credentials.enc", "credentials.key")}
                    command("credentials", "init", "--storage", "local")
                    self.assertEqual([item["name"] for item in json.loads(command("credentials", "list").stdout)], ["probe"])
                    for name, content in vault.items():
                        self.assertTrue((root / "data" / name).read_bytes() == content, "vault reinitialization changed stored bytes")
                    print("native local vault write, reopen and idempotent initialization passed", flush=True)
                    config.write_text('[invalid configuration\n')
                    command("config", "check", str(config), valid=False)
                    control(reload=True)
                    deadline = time.monotonic() + 15
                    while "configuration reload failed:" not in log_path.read_text():
                        self.assertIsNone(process.poll(), "invalid reload stopped the proxy")
                        self.assertLess(time.monotonic(), deadline, "invalid reload was not observed")
                        time.sleep(0.02)
                    self.assertEqual(json.loads(ready.read_text()), state)
                    self.assertEqual(administration()[0], 200)
                    print("native invalid configuration reload preserved the active proxy", flush=True)
                    reload_id = "windows-native-runtime-reload"
                    config.write_text(f'reload_id = "{reload_id}"\n' + initial_config)
                    control(reload=True)
                    state = observation(reload_id)
                    self.assertEqual(administration()[0], 200)
                    self.assertEqual(json.loads(command("policy", "show").stdout)["effective"], active["effective"])
                    print("native configuration reload passed", flush=True)
                    control()
                    self.assertEqual(wait_for_proxy_shutdown(process, ready, results, "before restart"), 0)
                    self.assertFalse(ready.exists(), "shutdown retained a readiness marker")
                    process = start_proxy(proxy, config, log)
                    state = observation(reload_id)
                    self.assertEqual(administration()[0], 200)
                    self.assertEqual([item["name"] for item in json.loads(command("credentials", "list").stdout)], ["probe"])
                    self.assertEqual(proxy_credentials(), ["probe"])
                    self.assertEqual(json.loads(command("policy", "show").stdout)["effective"], active["effective"])
                    command("credentials", "remove", "probe")
                    self.assertEqual(json.loads(command("credentials", "list").stdout), [])
                    self.assertEqual(proxy_credentials(), [])
                    encrypted = root / "data/credentials.enc"
                    saved = encrypted.read_bytes()
                    encrypted.write_bytes(b"invalid-encrypted-vault")
                    try:
                        status, unavailable = administration(path="/admin/credentials/status")
                        self.assertEqual(status, 200)
                        self.assertEqual(unavailable["availability"], "unavailable")
                        self.assertIsNone(unavailable["credentials"])
                    finally:
                        encrypted.write_bytes(saved)
                    self.assertEqual(proxy_credentials(), [])
                    control()
                    self.assertEqual(wait_for_proxy_shutdown(process, ready, results, "after restart"), 0)
                    self.assertFalse(ready.exists(), "second shutdown retained a readiness marker")
                    self.assertFalse(marker in log_path.read_text(), "proxy log disclosed the synthetic vault secret")
                    self.assertFalse(token in log_path.read_text(), "proxy log disclosed its admin token")
                    print("native restart, credential removal and corrupt-vault recovery passed", flush=True)
                    print("native graceful shutdown passed", flush=True)
                finally:
                    if process is not None and process.poll() is None:
                        process.kill()
                        process.wait(timeout=10)
                    # Keep nonsecret selected inputs even when the runtime assertion fails.
                    (results / "runtime-config.toml").write_bytes(config.read_bytes())
                    (results / "runtime-policy.toml").write_bytes((root / "policy.toml").read_bytes())
            if os.name != "nt":
                # Unix retains its existing private-directory/mode behavior.
                # The Windows DACL refusal below requires the Windows owner.
                print("Unix fixture control complete; Windows ACL checks were not executed", flush=True)
                return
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
