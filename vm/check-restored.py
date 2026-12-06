import json
from pathlib import Path
import shlex
import subprocess

def ssh(cmd):
    return subprocess.check_output(['ssh','-F','ssh.conf','sy1907',cmd],text=True,timeout=140)
cli='SAFEYOLO_RUNSC_PLATFORM=systrap ~/sy/bin/safeyolo --instance-dir ~/sy '
failed=json.loads(Path('candidate-result.json').read_text())
old=json.loads(failed['status']['out'])
old_share=next(s for s in old['live_mounts'] if s['guest_path']=='/evidence' and s['state']=='unavailable')
restored=json.loads(ssh(cli+'--json agent status fixture1907'))
assert restored['run_id']!=old['run_id']
assert any(s['guest_path']=='/evidence' and s['state']=='mounted' and s['gofer_token']!=old_share['gofer_token'] for s in restored['live_mounts'])
assert restored['next_start_configuration']['mounts']==json.loads(failed['unmount']['out'])['saved_mounts']
policy=ssh("sha256sum /home/ubuntu/sy/policy.toml").split()[0]
assert policy==ssh('head -1 /home/ubuntu/policy-before-fault.sha256').split()[0]
guest=ssh(cli+"agent shell fixture1907 -c 'id -u; sha256sum /evidence/marker'")
digest=ssh('sha256sum /home/ubuntu/fixture/share/marker').split()[0]
assert '1000' in guest.splitlines() and digest in guest
exit_receipt=old_share['gofer_observation']['exit']
archived=json.loads(ssh('cat '+shlex.quote(old_share['gofer_observation']['directory']+'/gofer-exit.json')))
assert archived==exit_receipt and archived['signal']==9
Path('recovery-result.json').write_text(json.dumps(dict(old_run=old['run_id'],new_run=restored['run_id'],saved_policy_digest=policy,saved_mounts=restored['next_start_configuration']['mounts'],persisted_gofer_exit=archived,guest=guest,source_sha256=digest),indent=2))
print('Restored',restored['name'],restored['run_id'],restored['next_start_configuration']['mounts'])
print(guest)
