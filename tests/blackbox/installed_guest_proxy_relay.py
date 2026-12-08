"""Exercise the stock installed Linux proxy relay in a fresh, disposable instance."""

import argparse
import concurrent.futures
import errno
import json
import os
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tests.proxy_contracts.test_http2_contract import h2_cancellation_origin, origin_certificate


class Responses(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"relay-ok")

    def do_POST(self):
        assert self.path == "/v1/responses"
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert request["stream"]
        message = {"type": "message", "id": "msg_relay", "role": "assistant", "status": "completed",
                   "content": [{"type": "output_text", "text": "relay turn complete", "annotations": []}]}
        response = {"id": "resp_relay", "object": "response", "model": request["model"], "created_at": 1,
                    "status": "completed", "output": [message],
                    "usage": {"input_tokens": 1, "output_tokens": 3, "total_tokens": 4}}
        events = [
            ("response.created", {"response": dict(response, status="in_progress", output=[])}),
            ("response.output_item.added", {"output_index": 0, "item": dict(message, status="in_progress", content=[])}),
            ("response.output_text.delta", {"output_index": 0, "content_index": 0, "item_id": message["id"],
                                          "delta": "relay turn complete"}),
            ("response.output_item.done", {"output_index": 0, "item": message}),
            ("response.completed", {"response": response}),
        ]
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for number, (kind, fields) in enumerate(events):
            event = dict(fields, type=kind, sequence_number=number)
            self.wfile.write(f"event: {kind}\ndata: {json.dumps(event)}\n\n".encode())

    def log_message(self, *_):
        pass


def wait_for(observe, description, timeout=30):
    deadline = time.monotonic() + timeout
    while True:
        value = observe()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {description}")
        time.sleep(0.1)


def verify(instance, project, codex, endpoint, h2_client, pem, *, private):
    name = "relay-private" if private else "relay-proof"
    cli = [str(instance / "bin/safeyolo"), "--instance-dir", str(instance)]
    agent = instance / "agents" / name
    status = agent / "status"
    path = agent / "proxy/proxy.sock"
    saved = path.with_name("proof-live.sock")
    failure = status / "guest-proxy-failure.json"

    def run(*args, check=True, timeout=120):
        # Exercise both the runner's default and the owner-only permissions
        # observed in #1870. The installed CLI creates the real socket itself.
        return subprocess.run([*cli, *args], check=check, timeout=timeout, text=True, capture_output=True,
                              umask=0o077 if private else -1)

    def guest(command, **opts):
        return run("agent", "shell", name, "-c", command, **opts)

    def diagnostics():
        return json.loads(run("--json", "agent", "diagnostics", name).stdout)["guest_proxy_relay"]

    def hit():
        return guest("curl -fsS --noproxy '' --max-time 10 -D - -H 'X-Proof: private-sample-1870' "
                     + shlex.quote(endpoint + "/health"), check=False)

    def fixture_socket(mode):
        with socket.socket(socket.AF_UNIX) as fixture:
            fixture.bind(str(path))
        path.chmod(mode)

    project.mkdir(mode=0o700, parents=True)
    shutil.copy2(codex, project / "codex")
    shutil.copy2(h2_client, project / "relay-h2-client")
    run("agent", "create", name, "--folder", str(project))
    try:
        run("agent", "start", name, "--sandbox-only", timeout=240)
        relay = wait_for(lambda: (r if (r := diagnostics())["listener"]["state"] == "observed" else None),
                         "guest bind")
        assert relay["run_id"] == json.loads((agent / "runtime.json").read_text())["run_id"]
        listener = relay["listener"]
        assert listener["port"] == 8080 and listener["euid"] == 1000 and listener["outcome"] == "listening"
        identity = guest("id -u; stat -c '%u %a' /safeyolo/proxy; "
                         "tr '\\000' ' ' </proc/1/cmdline; echo; "
                         f"awk '/^PPid:/ {{print $2}} /^Uid:/ {{print $2, $3}}' /proc/{listener['pid']}/status")
        print(f"Installed run {relay['run_id']}, port 8080, PID {listener['pid']}. "
              f"Guest UID, socket directory, PID 1 command, relay parent and UIDs:\n{identity.stdout}", flush=True)
        directory_mode = stat.S_IMODE(path.parent.stat().st_mode)
        lines = identity.stdout.strip().splitlines()
        assert lines[0] == "1000" and lines[1] == f"1000 {directory_mode:o}", lines
        assert "guest-init-per-run" in lines[2], lines
        assert lines[3:] == ["1", "1000 1000"], lines
        if private:
            assert directory_mode == 0o700, lines
        sockets = guest("cat /proc/net/tcp").stdout.splitlines()[1:]
        assert sum(row.split()[1] == "0100007F:1F90" and row.split()[3] == "0A" for row in sockets) == 1, sockets
        ids = set()
        for _ in range(12):
            reply = hit()
            assert reply.returncode == 0 and reply.stdout.endswith("relay-ok"), reply.stderr
            ids.add(next(line.split()[-1] for line in reply.stdout.splitlines()
                         if line.lower().startswith("x-safeyolo-request-id:")))
        assert len(ids) == 12
        provider = ("model_providers.proof={name='Controlled endpoint',wire_api='responses',"
                    "requires_openai_auth=false,supports_websockets=false,request_max_retries=0,"
                    f"stream_max_retries=0,base_url='{endpoint}/v1'}}")
        turn = guest("NO_PROXY= no_proxy= " + shlex.join(["/workspace/codex", "exec", "--ephemeral", "--json", "--skip-git-repo-check",
                                 "-c", 'model_provider="proof"', "-c", provider, "Verify the relay."]))
        assert '"turn.completed"' in turn.stdout and "relay turn complete" in turn.stdout
        print("12 distinct request IDs and a completed Codex turn on the installed guest", flush=True)

        with h2_cancellation_origin(pem) as origin:
            caller = json.loads(guest(shlex.join(["/workspace/relay-h2-client", origin.authority,
                                                  "/safeyolo/mitmproxy-ca-cert.pem"])).stdout)
            assert origin.reset_seen.wait(5) and origin.keep_completed.wait(5)
            assert (origin.cancel_response_bytes, origin.keep_response_bytes) == (14, 13)
            assert caller["partial"] != caller["healthy"]

        def closed_transfer():
            history = diagnostics()["transfers"]
            return next((row for row in reversed(history.get("connections", []))
                         if row["client_port"] == caller["client_port"] and row["to_guest_final"]
                         and row["to_proxy_final"] and row["phase"] == "closed"), None)

        transfer = wait_for(closed_transfer, "shared socat connection to close")
        assert transfer["to_proxy_bytes"] == caller["wire_sent"]
        assert transfer["to_guest_bytes"] >= caller["wire_received"] > 27
        assert transfer["guest_read_eof_at"] and transfer["proxy_read_eof_at"]
        print("Guest H2 caller", caller, "retained socat connection", transfer, flush=True)

        path.rename(saved)
        fixture_socket(0o600)
        assert hit().returncode != 0
        refused = wait_for(lambda: (r if (r := diagnostics()["last_failure"]).get("errno") == errno.ECONNREFUSED
                                    else None), "retained refused connection")
        assert refused["retries"] == 20
        path.unlink()
        fixture_socket(0o400)
        # A directory at the fixed record path prevents atomic replacement. The
        # relay must recover the observation after storage returns while idle.
        failure.unlink()
        failure.mkdir()
        assert hit().returncode != 0
        wait_for(lambda: diagnostics()["recording"] == "impaired", "host-visible storage warning")
        failure.rmdir()
        wait_for(lambda: diagnostics()["recording"] == "restored", "idle recording recovery")
        denied = diagnostics()["last_failure"]
        assert denied["errno"] == errno.EACCES and denied["retries"] == 20
        path.unlink()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            attempt = pool.submit(hit)
            # Wait for the accepted guest TCP socket before scheduling the rebind.
            wait_for(lambda: any(line.split()[1].endswith(":1F90") and line.split()[3] == "01"
                                 for line in guest("cat /proc/net/tcp").stdout.splitlines()[1:]),
                     "original TCP connection")
            time.sleep(0.35)
            saved.rename(path)
            reply = attempt.result()
        assert reply.returncode == 0 and reply.stdout.endswith("relay-ok"), reply.stderr
        recovery = wait_for(lambda: (r if (r := diagnostics()["last_recovery"]).get("outcome") == "recovered"
                                     else None), "original connection recovery")
        assert recovery["first_errno"] == errno.ENOENT and recovery["retries"] > 0
        assert recovery["observed_at"] > denied["observed_at"]
        run("stop")
        offline = diagnostics()
        assert offline["last_failure"] == denied and offline["last_recovery"] == recovery
        assert offline["listener"] == listener and not path.exists()
        assert transfer in offline["transfers"]["connections"]
        assert offline["transfers"]["scope"] == "relay_connection"
        assert offline["transfers"]["request_join"] == "unavailable"
        assert offline["transfers"]["client_receipt"] == "unknown"
        events = json.loads(run("logs", "--agent", name, "--event", "traffic.request_outcome",
                                "--lines", "1000", "--json").stdout)["events"]
        connection_ids = {row["request_id"]: row["details"]["client_connection_id"] for row in events
                          if row.get("request_id") in (caller["partial"], caller["healthy"])}
        assert set(connection_ids) == {caller["partial"], caller["healthy"]}, connection_ids
        shared = connection_ids[caller["partial"]]
        assert isinstance(shared, str) and shared.startswith("conn-") and connection_ids[caller["healthy"]] == shared
        print("Offline request IDs and shared proxy connection", connection_ids, flush=True)
        assert stat.S_IMODE(path.parent.stat().st_mode) == directory_mode
        human = run("agent", "diagnostics", name).stdout
        assert "Permission denied" in human and "20 retries" in human and "Last recovery" in human
        records = list(status.glob("guest-proxy-*.json"))
        assert len(records) == 4
        assert all(p.stat().st_size <= (32768 if p.name == "guest-proxy-transfers.json" else 2048)
                   for p in records)
        assert all("private-sample-1870" not in p.read_text() for p in records)
        print(human, flush=True)
    except (AssertionError, OSError, subprocess.SubprocessError):
        report = run("agent", "diagnostics", name, check=False)
        print(report.stdout, report.stderr, file=sys.stderr, flush=True)
        raise
    finally:
        if failure.is_dir():
            failure.rmdir()
        if saved.exists():
            saved.replace(path)
        run("agent", "stop", name, check=False)
        run("stop", check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", required=True, type=Path)
    parser.add_argument("--project", required=True, type=Path)
    parser.add_argument("--codex", required=True, type=Path)
    args = parser.parse_args()
    args.project.mkdir(parents=True)
    pem, public = origin_certificate(args.project)
    config = args.instance / "config.toml"
    config.write_text(f"upstream_ca_file={json.dumps(str(public))}\n" + config.read_text())
    h2_client = args.project / "relay-h2-client"
    subprocess.run(["go", "build", "-o", str(h2_client), str(Path(__file__).parent / "fixtures/relay_h2_client.go")],
                   env={**os.environ, "CGO_ENABLED":"0"}, check=True)
    with ThreadingHTTPServer(("127.0.0.3", 0), Responses) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            for private in (False, True):
                project = args.project / ("private" if private else "default")
                verify(args.instance, project, args.codex, f"http://127.0.0.3:{server.server_port}",
                       h2_client, pem, private=private)
        except subprocess.CalledProcessError as error:
            raise RuntimeError(f"fixture command exited {error.returncode}: {error.stdout[-2000:]} {error.stderr[-3000:]}") from error
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
