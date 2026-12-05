import os,json,time,tempfile,subprocess,statistics,re
from pathlib import Path
import tomlkit
binary=os.environ['READ_PROFILE_CLI']
with tempfile.TemporaryDirectory() as temp:
    root=Path(temp)/'instance'
    env=dict(os.environ,SAFEYOLO_DANGEROUSLY_ALLOW_ROOT='1')
    def run(*cmd,trace=False):
        args=[binary,'--instance-dir',str(root),'--json',*cmd];log=root/'opens'
        if trace:args=['strace','-qq','-f','-yy','-e','trace=openat,read','-o',str(log),*args]
        start=time.perf_counter();p=subprocess.run(args,capture_output=True,text=True,env=env)
        assert not p.returncode,(p.stdout,p.stderr)
        return 1000*(time.perf_counter()-start),json.loads(p.stdout)
    run('init')
    source={'endpoint':{'mode':'loopback','url':'nats://127.0.0.1:4222'},'username':'fixture','credential_file':'/not-read-by-status','bucket':'signals','keys':'lists.>','source_id':'fixture','max_bytes':2000000,'max_signals':100,'max_age_seconds':3600,'retry_seconds':1}
    request=root/'data/signals/assessment-requests/web.json'; request.parent.mkdir(parents=True,exist_ok=True)
    request.write_text(json.dumps({'request_id':'same','data':'X'*32768}))
    for n in (1,32):
        agents=[f'agent{i}' for i in range(n)]
        rule={'source':'source','agents':agents,'min_severity':7,'distribution':'debian:trixie','authority':'standing','on_stale':'release','on_inactive':'release','response':{'kind':'list','feeds':{a:'feed'+a for a in agents},'body':'blocked.test\n'}}
        (root/'signals.toml').write_text(tomlkit.dumps({'sources':{'source':source},'rules':{'web':rule}}))
        timings=[]
        for _ in range(3):
            ms,view=run('signals','status');timings.append(ms);assert len(view['responses'])==n
            assert all(row['assessment_pending'] and row['assessment_request']['request_id']=='same' for row in view['responses'])
        _,view=run('signals','status',trace=True)
        lines=(root/'opens').read_text().splitlines()
        opens=[l for l in lines if 'openat(' in l and 'O_RDONLY' in l]
        print('agents',n,'configuration_opens',sum('signals.toml' in l for l in opens),'request_opens',sum('assessment-requests/web.json' in l for l in opens),'response_state_open_attempts',sum('data/signals/responses' in l for l in opens),'median_ms',round(statistics.median(timings),2),flush=True)
