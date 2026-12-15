"""Application continuity on disposable real X, VNC and bridge processes."""

import json
import os
import re
import shutil
import signal
import socket
import subprocess
import time
from pathlib import Path

import pytest

from tests.blackbox.harness.process_identity import process_start_token
from tests.proxy_contracts.desktop import wait_for
from tests.proxy_contracts.desktop_transport import read_exact

REPO = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(os.uname().sysname != "Linux", reason="Real desktop process identities use Linux /proc")
HELPER = Path(os.environ.get("SAFEYOLO_DESKTOP_GUEST", "/safeyolo/safeyolo-guest"))


def unused_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class GuestDisplay:
    def __init__(self, root, server):
        self.root, self.server = root, server
        root.mkdir()
        self.number = 2000 + os.getpid() % 10000
        while Path(f"/tmp/.X11-unix/X{self.number}").exists():
            self.number += 1
        self.vnc_port, self.bridge_port = unused_port(), unused_port()
        self.launcher = root / "guest-desktop"
        share = root / "share"
        share.mkdir()
        (share / "safeyolo-guest").symlink_to(HELPER)
        (share / "agent-name").write_text("desktop-recovery-test\n")
        source = (REPO / "cli/src/safeyolo/guest-desktop.sh").read_text()
        source = source.replace("DISPLAY_NUM=99", f"DISPLAY_NUM={self.number}")
        source = source.replace("VNC_PORT=5900", f"VNC_PORT={self.vnc_port}")
        source = source.replace("NOVNC_PORT=6080", f"NOVNC_PORT={self.bridge_port}")
        source = source.replace("/safeyolo/", str(share) + "/")
        for prefix in ("safeyolo-", "desktop-", "window-manager", "xvfb.log", "x11vnc.log", "tigervnc.log", "dbus"):
            source = source.replace("/tmp/" + prefix, str(root) + "/" + prefix)
        # D-Bus is unrelated to X client survival. Do not start a system bus in
        # the test host. The installed bridge can predate the optional dock.
        overrides = '_start_dbus() { :; }\n_start_appearance() { :; }\n'
        if server == "x11vnc":
            overrides += '_find_vnc_server() { return 1; }\n'
        source = source.replace('action="${1:-start}"', overrides + 'action="${1:-start}"')
        self.launcher.write_text(source)
        self.launcher.chmod(0o755)
        self.environment = dict(os.environ, DISPLAY=f":{self.number}")
        self.app = None

    def command(self, *args, **environment):
        result = subprocess.run(["/bin/bash", str(self.launcher), *args],
                                env=dict(self.environment, **environment), capture_output=True, text=True, timeout=40)
        assert result.returncode == 0, (result.stdout, result.stderr)
        return result

    def application(self):
        self.app_log = (self.root / "application.log").open("w")
        self.app = subprocess.Popen(["xmessage", "-buttons", "Dismiss", "Disposable recovery test"],
                                    env=self.environment, stdout=self.app_log, stderr=self.app_log)
        time.sleep(0.2)
        assert self.app.poll() is None, (self.root / "application.log").read_text()

    def identities(self):
        patterns = {
            "display": rf"(^|/)(Xvfb|Xtigervnc|Xvnc) :{self.number}( |$)",
            "window_manager": rf"(^|/)fluxbox -rc {re.escape(str(self.root))}/safeyolo-fluxbox/init( |$)",
            "vnc": rf"(^|/)x11vnc -display :{self.number}( |$)" if self.server == "x11vnc" else rf"(^|/)(Xtigervnc|Xvnc) :{self.number}( |$)",
            "bridge": rf"^{re.escape(str(self.root))}/share/safeyolo-guest desktop-bridge .* 127.0.0.1:{self.bridge_port} ",
        }
        result = {}
        for name, pattern in patterns.items():
            pids = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True, timeout=5).stdout.split()
            assert len(pids) == 1, (name, pids)
            pid = int(pids[0])
            result[name] = {"pid": pid, "birth": process_start_token(pid)}
        if self.app:
            assert self.app.poll() is None, (self.root / "application.log").read_text()
            result["application"] = {"pid": self.app.pid, "birth": process_start_token(self.app.pid)}
        return result

    def kill(self, identity):
        os.kill(identity["pid"], signal.SIGKILL)
        def exited():
            try:
                stat = Path(f"/proc/{identity['pid']}/stat").read_text()
            except FileNotFoundError:
                return True  # The guest init already reaped this detached child.
            return stat.rsplit(")", 1)[1].split()[0] == "Z"
        wait_for("owned component exits", exited)

    def close(self):
        self.command("stop")
        if self.app:
            self.app.wait(timeout=5)
            self.app_log.close()


@pytest.fixture(params=["tigervnc", "x11vnc"])
def graphical_session(tmp_path, request):
    needed = ["fluxbox", "pgrep", "xmessage", "timeout"]
    needed += ["Xtigervnc"] if request.param == "tigervnc" else ["Xvfb", "x11vnc"]
    missing = [command for command in needed if not shutil.which(command)]
    if missing or not HELPER.is_file() or not Path("/usr/share/novnc/vnc.html").is_file():
        pytest.skip(f"Real desktop tools unavailable: {missing}; needs native guest helper and noVNC assets")
    session = GuestDisplay(tmp_path / "display", request.param)
    try:
        session.command("start", "800x600")
        session.application()
        yield session
    finally:
        session.close()


def test_transport_recovery_preserves_application(graphical_session):
    s = graphical_session
    before = s.identities()
    s.kill(before["bridge"])
    recovered = s.command("start", "1280x800", SAFEYOLO_PREVIEW_MANAGED="1")
    after = s.identities()
    assert "existing X display reused (800x600)" in recovered.stdout
    assert after["bridge"] != before["bridge"]
    assert all(after[name] == before[name] for name in ("display", "vnc", "window_manager", "application"))
    if s.server == "x11vnc":
        s.kill(after["vnc"])
        s.command("start", "800x600")
        repaired = s.identities()
        assert repaired["vnc"] != after["vnc"]
        assert all(repaired[name] == after[name] for name in ("display", "bridge", "window_manager", "application"))
        after = repaired
    # Explicit settings replacement and a dead integrated server cannot restore
    # the old application. Both must identify the display replacement.
    if s.server == "tigervnc":
        s.kill(after["display"])
        wait_for("application loses its dead X display", lambda: s.app.poll() is not None)
    replaced = s.command("start", "1024x768")
    assert "Replacing X display" in replaced.stderr
    s.app.wait(timeout=5)
    s.app_log.close()
    s.app = None
    final = s.identities()
    assert final["display"] != after["display"]
    print(json.dumps({"server": s.server, "before": before, "recovered": after, "replaced": final}))


def vnc_resources(pid):
    directory = Path(f"/proc/{pid}")
    descriptors = list((directory / "fd").iterdir())
    targets = [os.readlink(path) for path in descriptors]
    return {"fds": len(descriptors), "max_fd": max(int(path.name) for path in descriptors),
            "sockets": sum(value.startswith("socket:") for value in targets),
            "threads": len(list((directory / "task").iterdir()))}


def connect_viewer(port):
    stream = socket.create_connection(("127.0.0.1", port), timeout=3)
    assert read_exact(stream, 12).startswith(b"RFB 003.")
    stream.sendall(b"RFB 003.008\n")
    methods = read_exact(stream, read_exact(stream, 1)[0])
    assert 1 in methods
    stream.sendall(b"\x01")
    assert read_exact(stream, 4) == b"\0\0\0\0"
    stream.sendall(b"\x01")
    header = read_exact(stream, 24)
    read_exact(stream, int.from_bytes(header[20:24], "big"))
    return stream


def test_vnc_reconnect_and_health_cycles_are_bounded(graphical_session):
    s = graphical_session
    identity = s.identities()
    pid = identity["vnc"]["pid"]
    baseline = vnc_resources(pid)
    samples = [baseline]
    for _ in range(50):
        with connect_viewer(s.vnc_port) as viewer:
            # Abort a negotiated viewer, distinct from the short readiness probe.
            viewer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\0\0\0\0\0\0\0")
    time.sleep(0.3)
    samples.append(vnc_resources(pid))
    with connect_viewer(s.vnc_port):
        for _ in range(100):
            s.command("status")
        samples.append(vnc_resources(pid))
    time.sleep(0.3)
    samples.append(vnc_resources(pid))
    assert s.identities() == identity
    for key in ("fds", "sockets", "threads"):
        assert samples[-1][key] <= baseline[key] + 2, (key, samples)
    assert not any("FD_SETSIZE" in path.read_text(errors="replace") for path in s.root.glob("*vnc.log"))
    print(json.dumps({"server": s.server, "viewer_cycles": 50, "health_cycles": 100, "samples": samples,
                      "identities": identity, "limit": "No network blackhole or original fd_set abort reproduced."}))


def test_proxy_restart_and_presentation_failures_preserve_application(desktop, graphical_session):
    from tests.proxy_contracts.desktop_transport import guest_server, read_head
    from tests.proxy_contracts.owned_run import executable
    from tests.proxy_contracts.test_native_desktop import present, settings

    i, root, s = desktop, desktop.root, graphical_session
    i.environment["SAFEYOLO_REAL_DESKTOP_LAUNCHER"] = str(s.launcher)
    script = root / "libexec/fixture-runsc.sh"
    source = script.read_text()
    source = source.replace(
        '*"guest-desktop status --display"*) [ -e "$SAFEYOLO_CONFIG_DIR/display-ready" ] || [ -e "$SAFEYOLO_CONFIG_DIR/desktop-ready" ];;',
        '*"guest-desktop status --display"*) exec /usr/bin/env PATH="$SAFEYOLO_REQUESTER_PATH" /bin/bash "$SAFEYOLO_REAL_DESKTOP_LAUNCHER" status --display;;',
    ).replace(
        '*"guest-desktop status"*) [ -e "$SAFEYOLO_CONFIG_DIR/desktop-ready" ];;',
        '*"guest-desktop status"*) exec /usr/bin/env PATH="$SAFEYOLO_REQUESTER_PATH" /bin/bash "$SAFEYOLO_REAL_DESKTOP_LAUNCHER" status;;',
    ).replace(
        ': > "$SAFEYOLO_CONFIG_DIR/desktop-ready"',
        'exec /usr/bin/env PATH="$SAFEYOLO_REQUESTER_PATH" SAFEYOLO_PREVIEW_MANAGED=1 /bin/bash "$SAFEYOLO_REAL_DESKTOP_LAUNCHER" start 1280x800',
    ).replace(
        ': > "$SAFEYOLO_CONFIG_DIR/desktop-stopped"',
        ': > "$SAFEYOLO_CONFIG_DIR/desktop-stopped"\n        exec /usr/bin/env PATH="$SAFEYOLO_REQUESTER_PATH" /bin/bash "$SAFEYOLO_REAL_DESKTOP_LAUNCHER" stop',
    )
    script.write_text(source)
    i.restart()

    def forward(stream):
        head = read_head(stream)
        with socket.create_connection(("127.0.0.1", s.bridge_port), timeout=3) as bridge:
            bridge.sendall(head)
            while data := bridge.recv(65536):
                stream.sendall(data)

    with guest_server(root / "guest.sock", forward):
        shown = json.loads(i.human_cli("agent", "present", "alice", "--json"))
        assert "Existing X display" in shown["desktop_session"]
        original = s.identities()
        i.restart()
        assert s.identities() == original  # Observe before another presentation.
        reshared = json.loads(i.human_cli("agent", "present", "alice", "--json"))
        assert s.identities() == original
        for component in (["bridge", "vnc"] if s.server == "x11vnc" else ["bridge"]):
            previous = s.identities()
            s.kill(previous[component])
            repaired = json.loads(i.human_cli("agent", "present", "alice", "--json"))
            current = s.identities()
            assert repaired["url"] == reshared["url"] and repaired["reused"] is True
            assert current[component] != previous[component]
            assert all(current[name] == previous[name] for name in previous if name != component)
        # A new host preview can fail after transport repair. That failure must
        # not stop a display that already contains the application.
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            settings(i, desktop={"present_host_port": occupied.getsockname()[1]})
            i.restart()
            before_failure = s.identities()
            s.kill(before_failure["bridge"])
            present(i, expected_status=409)
            after_failure = s.identities()
            assert after_failure["display"] == original["display"]
            assert after_failure["application"] == original["application"]
            assert not (root / "desktop-stopped").exists()
        settings(i, desktop={})
        executable(root / "bin/xdg-open", "#!/bin/sh\nexit 1\n")
        i.restart()
        before_opener = s.identities()
        s.kill(before_opener["bridge"])
        identifier = i.ask({"ttl_seconds": 60})["approval_id"]
        approved = i.decide(identifier)
        assert approved["result"]["status"] == "failed"
        assert approved["result"]["diagnostic"]["code"] == "local_opener_failed"
        assert s.identities()["application"] == original["application"]
        assert not (root / "desktop-stopped").exists()
        print(json.dumps({"server": s.server, "proxy_restart_before_reshare": original,
                          "after_repair_and_preview_failures": s.identities()}))
