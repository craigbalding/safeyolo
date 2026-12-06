import json
from pathlib import Path
import shlex
import subprocess
import time

def ssh(command):
    return subprocess.run(['ssh', '-F', 'ssh.conf', 'sy1907', command], check=True, capture_output=True, text=True, timeout=260).stdout
cli = 'SAFEYOLO_RUNSC_PLATFORM=systrap /home/ubuntu/sy/bin/safeyolo --instance-dir /home/ubuntu/sy '
before = json.loads(Path('candidate-result.json').read_text())
status = json.loads(before['status']['out'])
refusal = json.loads(before['unmount']['out'])
share = next(s for s in status['live_mounts'] if s['guest_path'] == '/evidence' and s['state'] == 'unavailable')
assert refusal['saved_configuration_changed'] is False
assert any(s['guest_path'] == '/evidence/forge' and s['state'] == 'mounted' for s in status['live_mounts'])
assert 'Input/output error' in before['guest']['out'] + before['guest']['err']
raw = json.loads(ssh('cat /home/ubuntu/sy/agents/fixture1907/runtime.json'))
assert next(s for s in raw['linux']['extra_shares'] if s['id'] == share['id'])['state'] == 'unavailable'
print(ssh('sha256sum -c /home/ubuntu/policy-before-fault.sha256'), flush=True)
bundle = share['gofer_observation']['directory']
exit_receipt = json.loads(ssh('cat ' + shlex.quote(bundle+'/gofer-exit.json')))
assert exit_receipt['run_id'] == status['run_id'] and exit_receipt['gofer_token'] == share['gofer_token'] and exit_receipt['signal'] == 9
removed = json.loads(Path('healthy-final-remove.json').read_text())
assert removed['ok'] and removed['share']['state'] == 'removed' and removed['share']['guest_path'] == '/independent'
assert removed['run_id'] == status['run_id']
print('Independent share read and removed successfully.', flush=True)
print(ssh(cli+'agent stop fixture1907'), flush=True)
print(ssh(cli+'agent start fixture1907 --sandbox-only'), flush=True)
for attempt in range(4):
    try:
        output = ssh(cli+"agent shell fixture1907 -c 'id -u; sha256sum /evidence/marker'")
        break
    except subprocess.CalledProcessError:
        if attempt == 3:
            raise
        time.sleep(3)
digest = ssh('sha256sum /home/ubuntu/fixture/share/marker').split()[0]
assert '1000' in output.splitlines() and digest in output
recovered = json.loads(ssh(cli+'--json agent status fixture1907'))
assert recovered['run_id'] != status['run_id']
assert any(s['guest_path'] == '/evidence' and s['state'] == 'mounted' for s in recovered['live_mounts'])
print(ssh('sha256sum -c /home/ubuntu/policy-before-fault.sha256'), output, flush=True)
assert json.loads(ssh('cat ' + shlex.quote(bundle+'/gofer-exit.json'))) == exit_receipt
Path('recovery-result.json').write_text(json.dumps(dict(old_run=status['run_id'], new_run=recovered['run_id'], persisted_gofer_exit=exit_receipt, guest=output, source_sha256=digest),indent=2))
