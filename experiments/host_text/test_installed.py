"""Exercise the private installed text helper on an explicitly selected KVM host.

Set SAFEYOLO_TEXT_HELPER, SAFEYOLO_TEXT_ROOTFS and SAFEYOLO_TEXT_SCRATCH.
The scratch directory must be disk-backed. All inputs are synthetic.
"""

import concurrent.futures
import hashlib
import http.client
import http.server
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path

SERVICE = "# café\n[reports]\ntimeout=30\nretries=2\n[other]\ntimeout=30\n"
PROXY = "location /reports {\n    proxy_read_timeout 30s;\n}\n"
EDIT = """sed -i '/^\\[reports\\]$/,/^\\[other\\]$/ {
s/^timeout=30$/timeout=120/
s/^retries=2$/retries=5/
}' /stage/service.conf
sed -i 's/proxy_read_timeout 30s/proxy_read_timeout 120s/' /stage/proxy.conf"""


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


@unittest.skipUnless(
    all(os.environ.get(key) for key in (
        "SAFEYOLO_TEXT_HELPER", "SAFEYOLO_TEXT_ROOTFS", "SAFEYOLO_TEXT_SCRATCH"
    )), "requires the installed helper, pinned rootfs and disk-backed scratch",
)
class InstalledText(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.helper = Path(os.environ["SAFEYOLO_TEXT_HELPER"])
        cls.image = Path(os.environ["SAFEYOLO_TEXT_ROOTFS"])
        cls.suite = tempfile.TemporaryDirectory(dir=os.environ["SAFEYOLO_TEXT_SCRATCH"])
        cls.addClassCleanup(cls.suite.cleanup)
        cls.cache = Path(cls.suite.name) / "templates"
        cls.image_digest = digest(cls.image)
        print(json.dumps({"helper": str(cls.helper), "helper_sha256": digest(cls.helper),
                          "rootfs_sha256": cls.image_digest}), flush=True)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=self.suite.name)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.input = self.root / "original"
        self.input.mkdir()
        self.scratch = self.root / "requests"
        self.scratch.mkdir()
        for name, value in (("service.conf", SERVICE), ("proxy.conf", PROXY),
                            ("labels", "beta\nalpha\nbeta"), ("hidden", "unselected-secret")):
            (self.input / name).write_text(value)

    def prepare(self, script, edit=False, **changes):
        request = {
            "rootfs": str(self.image), "rootfs_sha256": self.image_digest,
            "input": str(self.input), "files": ["service.conf", "proxy.conf", "labels"],
            "script": script, "edit": edit, "scratch": str(self.scratch),
            "template_directory": str(self.cache), "memory_mb": 64,
            "max_input_bytes": 1 << 20, "max_output_bytes": 1 << 20,
            "timeout_ms": 10_000, "preview_offset": 0, "preview_bytes": 4096,
        }
        request.update(changes)
        path = self.root / f"request-{time.monotonic_ns()}.json"
        path.write_text(json.dumps(request))
        return path

    def invoke(self, script, edit=False, *, fail=False, label=None, **changes):
        before = {path.name: digest(path) for path in self.input.iterdir()}
        path = self.prepare(script, edit, **changes)
        started = time.monotonic()
        result = subprocess.run([self.helper, "--text-request", path],
                                capture_output=True, text=True, timeout=150, check=False)
        self.assertEqual(before, {path.name: digest(path) for path in self.input.iterdir()})
        if fail:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertEqual(result.stdout, "")
            self.assertEqual(list(self.scratch.iterdir()), [])
            return result.stderr
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        timing = {key: report[key] for key in (
            "preparation_ms", "validation_ms", "guest_ready_us", "execution_us",
            "teardown_us", "end_to_end_ms", "helper_max_rss_bytes", "initialization"
        )}
        timing.update(test=self.id(), wall_ms=(time.monotonic() - started) * 1000)
        timing.update(label=label, script_sha256=hashlib.sha256(script.encode()).hexdigest(),
                      input_sha256={name: digest(self.input / name) for name in json.loads(path.read_text())["files"]},
                      candidate_sha256={item["path"]: item["candidate_sha256"] for item in report["changes"]},
                      selection_sha256=hashlib.sha256((report["selection"] or "").encode()).hexdigest())
        print(json.dumps(timing), flush=True)
        if not report["candidate_directory"]:
            self.assertEqual(list(self.scratch.iterdir()), [])
        return report

    def test_selection_and_read_only_scope(self):
        script = """test ! -e /stage && test ! -e /input/hidden
test ! -e /home/agent/sy-build-amd64
grep -A1 '^\\[reports\\]$' /input/service.conf | awk -F= '/^timeout=/ {print $2}'"""
        report = self.invoke(script)
        self.assertEqual(report["selection"], "30\n")
        self.assertIsNone(report["candidate_directory"])
        self.assertEqual(self.invoke("printf x", max_output_bytes=1,
                                    template_directory=str(self.root / "small-budget-cache"))["selection"], "x")
        self.assertEqual(self.invoke("true", max_output_bytes=0)["selection"], "")
        self.assertEqual(self.invoke("cat /input/labels", files=["./labels"])["selection"], "beta\nalpha\nbeta")
        error = self.invoke("head -c 1026 /dev/zero | tr '\\000' x", fail=True, max_output_bytes=1025)
        self.assertIn("budget", error)
        self.invoke("echo changed > /input/service.conf", fail=True)
        self.invoke("printf '\\377'", fail=True)
        self.invoke("printf '\\000'", fail=True)
        self.invoke("yes x | head -c 8192", fail=True, max_output_bytes=1024)
        (self.root / "outside").write_text("not selected")
        (self.input / "link").symlink_to(self.root / "outside")
        self.invoke("cat /input/link", fail=True, files=["link"])

    def test_edit_exact_bytes_noop_and_preview_binding(self):
        report = self.invoke(EDIT, True)
        candidate = Path(report["candidate_directory"])
        self.assertEqual(len(report["changes"]), 2)
        self.assertEqual((candidate / "stage/service.conf").read_text(),
                         SERVICE.replace("timeout=30\nretries=2", "timeout=120\nretries=5", 1))
        self.assertEqual((candidate / "stage/proxy.conf").read_text(), PROXY.replace("30s", "120s"))
        self.assertIn("+timeout=120", report["preview"]["text"])
        for change in report["changes"]:
            self.assertEqual(change["original_sha256"], digest(candidate / "input" / change["path"]))
            self.assertEqual(change["candidate_sha256"], digest(candidate / "stage" / change["path"]))
        (candidate / "stage/service.conf").write_text("unreviewed")
        result = subprocess.run([self.helper, "--text-preview", candidate, "0", "32"],
                                capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        # Retire the success candidate before checking an empty no-op result.
        shutil.rmtree(candidate)
        self.assertIsNone(self.invoke("true", True)["candidate_directory"])
        for script, expected in (("printf 'one\\r\\ntwo\\r\\n' > /stage/labels", b"one\r\ntwo\r\n"),
                                 ("printf last > /stage/labels", b"last")):
            report = self.invoke(script, True)
            candidate = Path(report["candidate_directory"])
            self.assertEqual((candidate / "stage/labels").read_bytes(), expected)
            shutil.rmtree(candidate)

    def test_preview_checks_the_complete_candidate(self):
        report = self.invoke(EDIT, True)
        candidate = Path(report["candidate_directory"])
        self.assertEqual(len(report["changes"]), 2)
        self.assertEqual((candidate / "stage/labels").read_bytes(), (candidate / "input/labels").read_bytes())
        command = [self.helper, "--text-preview", candidate, "0", "4096"]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), report["preview"])
        for root, name, replacement in (
            ("stage", "labels", b"replaced"),
            ("stage", "labels", None),
            ("stage", "extra", b"extra"),
            ("input", "labels", b"replaced"),
        ):
            with self.subTest(root=root, name=name, replacement=replacement):
                path = candidate / root / name
                before = path.read_bytes() if path.exists() else None
                if replacement is None:
                    path.unlink()
                else:
                    path.write_bytes(replacement)
                result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(result.stdout, "")
                if before is None:
                    path.unlink()
                else:
                    path.write_bytes(before)
        result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), report["preview"])
        shutil.rmtree(candidate)

    def test_failures_publish_nothing_and_next_restore_is_clean(self):
        for script in (
            "grep timeout /input/service.conf /input/missing | sed s/30/50/ > /stage/service.conf",
            "echo warning >&2", "cp /input/service.conf /stage/extra",
            "rm /stage/service.conf", "ln -s /input/service.conf /stage/extra",
            "rm /stage/labels; ln /stage/service.conf /stage/labels",
            "printf '\\000' > /stage/labels", "printf '\\377' > /stage/labels",
            "sed -i 's/abc' /stage/service.conf",
            "mkdir /stage/locked; chmod 000 /stage/locked; false",
            "echo dirty > /tmp/marker; export MARKER=dirty; cd /tmp; false",
            "yes x > /stage/service.conf",
        ):
            with self.subTest(script=script):
                self.invoke(script, True, fail=True)
        report = self.invoke('test -z "$MARKER" && test "$PWD" != /tmp && '
                             'test ! -e /tmp/marker && test ! -e /stage && echo clean')
        self.assertEqual(report["selection"], "clean\n")

    def test_deadline_and_cancellation_reap_the_vm_child(self):
        error = self.invoke("while true; do :; done", True, fail=True, timeout_ms=1500)
        self.assertIn("deadline", error)
        path = self.prepare("echo started > /stage/labels; sleep 30", True)
        child = subprocess.Popen([self.helper, "--text-request", path],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                markers = list(self.scratch.glob("host-text-*/stage/labels"))
                if any(marker.read_bytes() == b"started\n" for marker in markers):
                    break
                self.assertIsNone(child.poll())
                time.sleep(0.02)
            else:
                self.fail("cancel fixture did not reach the guest")
            worker_ids = Path(f"/proc/{child.pid}/task/{child.pid}/children").read_text().split()
            self.assertTrue(worker_ids)
            child.terminate()
            stdout, stderr = child.communicate(timeout=5)
            self.assertNotEqual(child.returncode, 0)
            self.assertEqual(stdout, "")
            self.assertIn("cancelled", stderr)
            self.assertEqual(list(self.scratch.iterdir()), [])
            self.assertTrue(all(not Path(f"/proc/{pid}").exists() for pid in worker_ids))
        finally:
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=5)
        path = self.prepare(EDIT, True)
        child = subprocess.Popen([self.helper, "--text-request", path],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        child.stdout.close()
        _, stderr = child.communicate(timeout=20)
        self.assertNotEqual(child.returncode, 0, stderr)
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_concurrent_requests_and_background_process_disposal(self):
        paths = []
        for tag in ("one", "two"):
            source = self.root / tag
            source.mkdir()
            (source / "tag").write_text(tag + "\n")
            paths.append(self.prepare(f'test -z "$MARKER" && test ! -e /tmp/marker && '
                                      f'test ! -e /stage && test "$PWD" != /tmp && '
                                      f'export MARKER={tag} && cd /tmp && '
                                      'cat /input/tag > marker && cat marker',
                                      input=str(source), files=["tag"]))
        def execute(path):
            return subprocess.run([self.helper, "--text-request", path],
                                  capture_output=True, text=True, timeout=20, check=False)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(execute, paths))
        for result, expected in zip(results, ("one\n", "two\n"), strict=True):
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["selection"], expected)
        self.assertEqual(list(self.scratch.iterdir()), [])
        for tag in ("one", "two"):
            self.assertEqual((self.root / tag / "tag").read_text(), tag + "\n")
        report = self.invoke("(sleep 30; echo late > /stage/service.conf) &\nprintf early > /stage/labels", True)
        candidate = Path(report["candidate_directory"])
        self.assertEqual((candidate / "stage/service.conf").read_text(), SERVICE)
        self.assertEqual((candidate / "stage/labels").read_bytes(), b"early")
        self.assertEqual([change["path"] for change in report["changes"]], ["labels"])

    def test_guest_has_no_default_host_network(self):
        requests = []
        class Origin(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"reachable")

            def log_message(self, *_):
                pass  # The request list is the assertion, not a server log.

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                port = server.server_address[1]
                with closing(http.client.HTTPConnection("127.0.0.1", port)) as connection:
                    connection.request("GET", "/host-control")
                    self.assertEqual(connection.getresponse().read(), b"reachable")
                report = self.invoke(f"/bin/busybox --list | grep -qx wget\n"
                                     f"if /bin/busybox wget -T 1 -O - http://127.0.0.1:{port}/guest 2>/dev/null; "
                                     "then exit 99; fi; echo blocked")
                self.assertEqual(report["selection"], "blocked\n")
                self.assertEqual(requests, ["/host-control"])
            finally:
                server.shutdown()
                thread.join(timeout=3)

    def test_invalid_template_and_rootfs_are_not_reused(self):
        cache = self.root / "private-cache"
        first = self.invoke("echo checked", template_directory=str(cache))
        second = self.invoke("echo checked", template_directory=str(cache))
        self.assertEqual(first["initialization"]["mode"], "constructed")
        self.assertEqual(second["initialization"]["mode"], "restored")
        blobs = list(cache.glob("template-*/blobs/sha256/*"))
        self.assertTrue(blobs)
        layer = max(blobs, key=lambda path: path.stat().st_size)
        with layer.open("r+b") as file:
            byte = file.read(1)
            file.seek(0)
            file.write(bytes([byte[0] ^ 1]))
        report = self.invoke("echo checked", template_directory=str(cache))
        self.assertEqual(report["selection"], "checked\n")
        self.assertEqual(report["initialization"]["mode"], "cold")
        self.assertIn("invalid", report["initialization"]["cold_reason"])
        error = self.invoke("echo must-not-run", fail=True, rootfs_sha256="0" * 64)
        self.assertIn("rootfs digest mismatch", error)
        canary = self.root / "host-effect"
        self.invoke(f"echo unexpected > {canary}", fail=True, rootfs=str(self.root / "missing-rootfs"))
        self.assertFalse(canary.exists())

    def test_native_fresh_and_checked_restore_timings(self):
        cases = (("selection", "grep '^timeout=' /input/service.conf | awk -F= '{print $2}'", False),
                 ("edit", EDIT, True))
        for round_number in range(9):
            for name, script, edit in cases:
                modes = ("fresh", "restore") if round_number % 2 == 0 else ("restore", "fresh")
                for mode in modes:
                    report = self.invoke(script, edit, template_directory=None if mode == "fresh" else str(self.cache),
                                         label={"case": name, "mode": mode, "round": round_number})
                    if edit:
                        self.assertEqual(len(report["changes"]), 2)
                    else:
                        self.assertEqual(report["selection"], "30\n30\n")
                    if report["candidate_directory"]:
                        shutil.rmtree(report["candidate_directory"])

    def test_large_stream_and_bounded_review(self):
        block = b"timeout=30\n#" + b"x" * 4083 + b"\n"
        changed = block.replace(b"timeout=30\n", b"timeout=120\n")
        self.assertEqual(len(block), 4096)
        original = self.input / "large"
        with original.open("wb") as file:
            for _ in range(68):
                file.write(block * 256)
        expected = hashlib.sha256()
        for _ in range(68):
            expected.update(changed * 256)
        report = self.invoke("sed 's/^timeout=30$/timeout=120/' /input/large > /stage/large", True,
                             files=["large"], max_input_bytes=80 << 20,
                             max_output_bytes=80 << 20, timeout_ms=120_000, preview_bytes=257)
        candidate = Path(report["candidate_directory"])
        self.assertEqual(digest(candidate / "stage/large"), expected.hexdigest())
        self.assertLessEqual(len(report["preview"]["text"].encode()), 257)
        self.assertTrue(report["preview"]["more"])
        result = subprocess.run([self.helper, "--text-preview", candidate,
                                 str(report["preview"]["next_offset"]), "257"],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLessEqual(len(json.loads(result.stdout)["text"].encode()), 257)


if __name__ == "__main__":
    unittest.main()
