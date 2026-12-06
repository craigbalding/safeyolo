import json
import subprocess
from pathlib import Path
base = json.loads(Path('baseline-fuse-result.json').read_text())
old = json.loads(base['status']['out'])
name = 'fixture1907'
cli = '/home/ubuntu/candidate/safeyolo --instance-dir /home/ubuntu/sy'
oldshare = next(s for s in old['live_mounts'] if s['guest_path'] == '/evidence' and s['state'] == 'mounted')
outputs={}
for key,cmd in [('human','agent status fixture1907'),('status','--json agent status fixture1907'),('unmount','--json agent unmount fixture1907 /evidence')]:
    p = subprocess.run(['ssh','-F','ssh.conf','sy1907',cli+' '+cmd],text=True,capture_output=True,timeout=140)
    outputs[key]=dict(code=p.returncode,out=p.stdout,err=p.stderr)
Path('legacy-result.json').write_text(json.dumps(outputs,indent=2))
status = json.loads(outputs['status']['out'])
share = next(s for s in status['live_mounts'] if s['id'] == oldshare['id'])
assert status['run_id'] == old['run_id'] and share['gofer_pid'] == oldshare['gofer_pid']
assert share['state'] == 'unavailable' and 'exit cause unknown' in share['diagnostic']
assert share['gofer_observation']['cause'] == 'unknown'
assert 'fixture1907' in outputs['human']['out'] and '/evidence' in outputs['human']['out']
unmount = json.loads(outputs['unmount']['out'])
assert outputs['unmount']['code'] != 0 and not unmount['ok'] and not unmount['saved_configuration_changed']
assert 'unavailable' in unmount['error'] and 'remains available' not in unmount['error']
print(share['diagnostic'],unmount['recovery'],sep='\n')
