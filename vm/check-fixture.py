import json
from pathlib import Path
import shlex
import subprocess
import sys
import time

def run(cmd, check=True):
    return subprocess.run(['ssh','-F','ssh.conf','sy1907',cmd],capture_output=True,text=True,check=check,timeout=140)

phase = sys.argv[1]
name = 'fixture1907'
target = '/evidence'
cli = '/home/ubuntu/sy/bin/safeyolo --instance-dir /home/ubuntu/sy'
receipt = json.loads(run('cat /home/ubuntu/sy/agents/fixture1907/runtime.json').stdout)
share = next(s for s in reversed(receipt['linux']['extra_shares']) if s['guest_path'] == target and s['state'] == 'mounted')
boot = run('cat /proc/sys/kernel/random/boot_id').stdout.strip()
platform, old_boot, pid, birth = share['gofer_token'].split(':')
assert (platform, old_boot, pid) == ('linux',boot,str(share['gofer_pid']))
print(run(shlex.join(['sudo','/home/ubuntu/end-fixture-gofer',pid,str(share['launcher_pid']),birth])).stdout,flush=True)
probe = 'after-exit-' + phase + '-' + str(time.time_ns())
run('printf marker > /home/ubuntu/fixture/share/' + shlex.quote(probe))
rows = {}
for key,args in [('guest',f"agent shell fixture1907 -c 'id -u; cat /evidence/{probe}'"),('status','--json agent status fixture1907'),('human','agent status fixture1907'),('unmount','--json agent unmount fixture1907 /evidence')]:
    p=run(cli+' '+args,False)
    rows[key] = {'code':p.returncode,'out':p.stdout,'err':p.stderr}
Path(phase+'-result.json').write_text(json.dumps(rows,indent=2))
state=next(s for s in reversed(json.loads(rows['status']['out'])['live_mounts']) if s['guest_path'] == target and s['state'] != 'removed')
removal=json.loads(rows['unmount']['out'])
print('guest',rows['guest'],'status',state,'removal',removal['error'],flush=True)
assert rows['guest']['code'] != 0 and not removal['ok']
if phase == 'candidate':
    assert state['state'] == 'unavailable' and state['gofer_observation']['exit']['signal'] == 9
    assert target in rows['human']['out'] and name in rows['human']['out'] and 'unavailable' in rows['human']['out']
    assert target in removal['error'] and 'unavailable' in removal['error'] and 'remains available' not in removal['error']
