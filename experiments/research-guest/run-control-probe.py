"""Run on Bristol as sy-agent with the already prepared disposable inputs.

Own the proxy and VM through their parent processes. Keep generated credentials
in r2149/control, outside source and public evidence. This does not provision a
model, alter the host profile or create factory coordination records.
"""

import json
import os
import shutil
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path('/Users/sy-agent/r2149')
RUN = Path('/Users/sy-agent/.cache/safeyolo-builds/evidence/experiment-2149')
CLI = '/Users/sy-agent/.cache/safeyolo-builds/evidence/pr2262-07c437e8/safeyolo'
PROXY = '/Users/sy-agent/.cache/safeyolo-builds/aarch64-apple-darwin/rust-1.94.0/release/safeyolo-proxy'


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'research-owned-origin'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def main():
    control = ROOT / 'control'
    control.mkdir(mode=0o700, exist_ok=True)
    for source, name in [(ROOT / 'data/agent_token', 'agent_token'),
                         (ROOT / 'certs/mitmproxy-ca-cert.pem', 'proxy-ca.crt')]:
        shutil.copyfile(source, control / name)
    (control / 'agent_token').chmod(0o600)
    for name in ('approval-decided', 'approval-result.json'):
        (control / name).unlink(missing_ok=True)
    (RUN / 'proof/approval-id').unlink(missing_ok=True)
    (RUN / 'proof/approval-needed').unlink(missing_ok=True)
    (RUN / 'proof/run-control-probe').touch()
    (ROOT / 'ready.json').unlink(missing_ok=True)
    origin = ThreadingHTTPServer(('127.0.0.1', 46378), Origin)
    thread = threading.Thread(target=origin.serve_forever)
    thread.start()
    vm = None
    try:
        with (RUN / 'proxy.log').open('wb') as proxy_log:
            proxy = subprocess.Popen([PROXY, '--config', str(ROOT / 'config.toml')],
                                     stdout=proxy_log, stderr=proxy_log)
            try:
                deadline = time.monotonic() + 15
                while not (ROOT / 'ready.json').exists():
                    if proxy.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError('Owned proxy did not become ready; inspect proxy.log')
                    time.sleep(.05)
                authorization = subprocess.run(
                    [CLI, '--instance-dir', str(ROOT), '--json', 'services', 'authorize',
                     'research', 'probe', '--capability', 'reader'],
                    capture_output=True, timeout=15,
                )
                if authorization.returncode:
                    raise RuntimeError('Fixture service authorization failed: ' +
                                       authorization.stderr.decode(errors='replace')[:1000])
                environment = dict(os.environ, SAFEYOLO_RESEARCH_EFI_STORE=str(RUN / 'efi.nvram'))
                command = ['/Users/sy-agent/bin/run-vz-test', '--timeout-seconds', '90', '--',
                           str(RUN / 'safeyolo-vm'), 'run', '--kernel', '/dev/null',
                           '--initrd', '/dev/null', '--rootfs', str(RUN / 'debian.raw'),
                           '--cpus', '2', '--memory', '2048',
                           '--share', f'{RUN}/proof:proof:rw',
                           '--share', f'{control}:control:ro',
                           '--share', f'{ROOT}/workspace:workspace:rw',
                           '--proxy-socket', str(ROOT / 'research.sock'),
                           '--serial-log', str(RUN / 'console-control.log'),
                           '--control-socket', str(RUN / 'control.sock')]
                started = time.monotonic()
                with (RUN / 'terminal-control.log').open('wb') as log:
                    vm = subprocess.Popen(command, env=environment, stdin=subprocess.PIPE,
                                          stdout=log, stderr=log)
                    vm.stdin.write(b'test -t 0 && echo RESEARCH_TTY_OK; id; printf tty-persisted > ~/tty-canary; read -r research_finish\n')
                    vm.stdin.flush()
                    deadline = time.monotonic() + 80
                    decided = False
                    while vm.poll() is None and time.monotonic() < deadline:
                        selected = RUN / 'proof/approval-needed'
                        if selected.exists() and not decided:
                            base = [CLI, '--instance-dir', str(ROOT), '--json', 'approvals']
                            pending = subprocess.run(base + ['list', '--agent', 'research'],
                                                     capture_output=True, timeout=10, check=True)
                            views = json.loads(pending.stdout)['approvals']
                            if len(views) != 1:
                                raise RuntimeError('Expected exactly one owned pending approval')
                            view = views[0]
                            approval = view.get('approval_id') or view['request_id']
                            show = subprocess.run(base + ['show', approval, '--agent', 'research'],
                                                  capture_output=True, timeout=10)
                            (RUN / 'approval-before.json').write_bytes(show.stdout)
                            show.check_returncode()
                            action = json.loads(show.stdout)['action']
                            if (action.get('agent'), action.get('host'), action.get('port')) != (
                                    'research', '127.0.0.1', 46375):
                                raise RuntimeError('The canonical approval target changed')
                            decision = subprocess.run(base + ['reject', approval, '--agent', 'research'],
                                                      capture_output=True, timeout=10)
                            (RUN / 'approval-reject.json').write_bytes(decision.stdout)
                            decision.check_returncode()
                            (control / 'approval-result.json').write_text(json.dumps({'id': approval}))
                            (control / 'approval-decided').touch()
                            decided = True
                        time.sleep(.1)
                    code = vm.wait(timeout=20)
                    vm.stdin.close()
                print(json.dumps({'vm_exit': code, 'elapsed_seconds': time.monotonic() - started,
                                  'approval_rejected': decided, 'command': command}))
            finally:
                if vm is not None:
                    stop(vm)
                stop(proxy)
    finally:
        origin.shutdown()
        origin.server_close()
        thread.join(timeout=3)


if __name__ == '__main__':
    main()
