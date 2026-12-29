#!/bin/bash
# Runs only in the disposable guest. The mounted control files contain a
# disposable instance's Agent API token, never factory or provider credentials.
set -eu
id agent >/dev/null 2>&1 || useradd --uid 1000 --create-home --shell /bin/bash agent
mkdir -p /app /workspace
mount -t virtiofs workspace /workspace
rm -f /home/agent/tty-canary
install -m 0644 /control/agent_token /app/agent_token
/control/guest-proxy-forwarder >/proof/forwarder.log 2>&1 &
forwarder=$!
/control/vsock-term --uid 1000 --gid 1000 --home /home/agent --cwd /workspace \
    /bin/bash --noprofile --norc -i >/proof/terminal-daemon.log 2>&1 &
terminal=$!
trap 'kill "$forwarder" 2>/dev/null || true' EXIT
export HTTP_PROXY=http://127.0.0.1:8080
export HTTPS_PROXY=http://127.0.0.1:8080
export SSL_CERT_FILE=/control/proxy-ca.crt
python3 - <<'PY'
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

api = 'http://_safeyolo.proxy.internal'
token = Path('/app/agent_token').read_text().strip()
client = urllib.request.build_opener(urllib.request.ProxyHandler({
    'http': 'http://127.0.0.1:8080', 'https': 'http://127.0.0.1:8080'}))


def request(url, bearer=None):
    headers = {'Authorization': 'Bearer ' + bearer} if bearer else {}
    try:
        response = client.open(urllib.request.Request(url, headers=headers), timeout=12)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, response.read(65536)


deadline = time.monotonic() + 10
while True:
    try:
        status, body = request(api + '/health', token)
        break
    except urllib.error.URLError:
        if time.monotonic() >= deadline:
            raise
        time.sleep(.1)
print('authenticated_health', status, body.decode())
print('unauthenticated_health', request(api + '/health')[0])
status, body = request(api + '/gateway/services', token)
services = json.loads(body)
print('gateway_identity', status, services.get('agent'))
gateway = services['authorized']['probe']['token']
assert gateway.startswith('sgw_')
for path in ('/value', '/write'):
    status, body = request('http://127.0.0.1:46378' + path, gateway)
    print('gateway_route', path, status, body[:100].decode(errors='replace'))
del gateway, services
print('denied_destination', request('http://research-denied.invalid/value')[0])
status, body = request('http://127.0.0.1:46375/approval')
pending = json.loads(body)
approval_id = pending.get('approval_id') or pending.get('request_id')
print('approval_request', status, approval_id)
if status == 428:
    Path('/proof/approval-needed').touch()
    end = time.monotonic() + 20
    while not Path('/control/approval-decided').exists() and time.monotonic() < end:
        time.sleep(.1)
    if Path('/control/approval-result.json').exists():
        selected = json.loads(Path('/control/approval-result.json').read_text())
        status, body = request(api + '/approvals/' + selected['id'], token)
        record = json.loads(body)
        print('approval_readback', status, record.get('status'), record.get('decision'))
# A rejected request is not retried.
print('CONTROL_PROBE_COMPLETE')
PY
end=$((SECONDS + 12))
while ! test -f /home/agent/tty-canary && test "$SECONDS" -lt "$end"; do sleep .1; done
if test -f /home/agent/tty-canary; then
    echo "terminal_canary=$(cat /home/agent/tty-canary)"
else
    echo terminal_canary=unproven
fi
set +e
timeout 20 runuser -u agent -- /control/claude -p --output-format json --max-turns 1 \
    'Use the shell to write research-coding-turn into /workspace/turn.txt, read it back, and report the value.' \
    >/proof/claude-result.json 2>/proof/claude-stderr.txt
echo "coding_client_exit=$?"
