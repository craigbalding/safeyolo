import json
from pathlib import Path
import subprocess
import time

old = json.loads(Path('candidate-result.json').read_text())
cli='~/candidate-final/safeyolo --instance-dir ~/sy '
def ssh(cmd):
    p=subprocess.run(['ssh','-F','ssh.conf','sy1907',cmd],text=True,capture_output=True,timeout=140)
    return dict(code=p.returncode,out=p.stdout,err=p.stderr)

setup=ssh("""mkdir -p ~/fixture/unavailable-control
cat > ~/fixture/unavailable-control/nsenter <<'SH'
#!/bin/sh
for arg do
    if [ "$arg" = state ]; then exit 1; fi
done
exec /usr/bin/nsenter "$@"
SH
chmod 755 ~/fixture/unavailable-control/nsenter""")
assert setup['code']==0
shim='PATH=/home/ubuntu/fixture/unavailable-control:$PATH '
status=json.loads(ssh(shim+cli+'--json agent status fixture1907')['out'])
assert status['runtime_state']=='degraded' and status['control_state']=='unavailable',status
result=ssh(shim+cli+'--json agent unmount fixture1907 /evidence')
refused=json.loads(result['out'])
assert result['code'] != 0 and not refused['ok'] and refused['saved_configuration_changed'] is False
assert 'verified running sandbox' in refused['error'] and 'signal 9' in refused['error'] and 'unavailable' in refused['error']
assert 'fixture1907' in refused['error'] and '/evidence' in refused['error']
Path('degraded-control-result.json').write_text(json.dumps(refused,indent=2))
for attempt in range(5):
    result=ssh(cli+'--json agent unmount fixture1907 /evidence')
    refused=json.loads(result['out'])
    if 'input/output error' in refused['error'].lower():
        break
    time.sleep(2)
assert 'signal 9' in refused['error'] and 'input/output error' in refused['error'].lower() and refused['saved_configuration_changed'] is False
old['unmount']=result
for key,cmd in [('human','agent status fixture1907'),('status','--json agent status fixture1907')]:
    old[key]=ssh(cli+cmd)
    assert old[key]['code']==0
Path('candidate-result.json').write_text(json.dumps(old,indent=2))
print(refused['error'])
