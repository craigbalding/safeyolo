import os,json,time,tempfile,subprocess,threading,statistics
from pathlib import Path
from tests.proxy_contracts.test_native_policy_feeds import FeedOrigin,FeedInstance,ENDPOINT,response
import tomlkit
binary=os.environ['READ_PROFILE_CLI']
with tempfile.TemporaryDirectory() as temp:
    server=FeedOrigin(); thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        root=Path(temp)/'instance'
        instance=FeedInstance(root,server,(Path(binary),Path(os.environ.get('READ_PROFILE_PROXY', str(Path(binary).with_name('safeyolo-proxy'))))))
        config={"endpoint":ENDPOINT,"format":"domains","scope":"hostname","cadence_seconds":86400,"max_age_seconds":86400,"timeout_seconds":10,"max_bytes":4000000,"min_entries":1,"max_entries":120000,"max_change_percent":100,"retry_seconds":10,"max_retry_seconds":10,"on_stale":"deny","on_unavailable":"deny"}
        cfg=root/'selected.toml'
        cfg.write_text(tomlkit.dumps({'sources':{key:config for key in ('one','two','three')}}))
        def run(*args, expect=True,trace=False):
            cmd=[binary,'--instance-dir',str(root),'--json','policy','feeds',*args]
            f=root/'opens'
            if trace:cmd=['strace','-qq','-f','-yy','-e','trace=openat,read','-o',str(f),*cmd]
            t=time.perf_counter();p=subprocess.run(cmd,capture_output=True,text=True,env=instance.environment)
            assert bool(p.returncode)==(not expect),(p.stderr,p.stdout[:300])
            return (1000*(time.perf_counter()-t),json.loads(p.stdout))
        for count in (100,50000):
            body=''.join(f'{i}.test\n' for i in range(count))
            server.feed(body.encode(),str(count))
            t,_=run('configure',str(cfg));assert len(list((root/'data/policy-feeds').iterdir()))==3
            for key in ('one','two','three'):
                _,current=run('refresh',key)
                assert current['sources'][key]['snapshot']['entries']==count,current['sources'][key]
            def measured(*args):
                times=[]
                for _ in range(3):
                    t,view=run(*args);times.append(t)
                    assert sorted(view['sources'])==['one','three','two']
                t,view=run(*args,trace=True)
                lines=(root/'opens').read_text().splitlines()
                opens=[l for l in lines if '/data/policy-feeds/' in l and 'openat(' in l and 'O_RDONLY' in l]
                reads=[l for l in lines if '/data/policy-feeds/' in l and 'read(' in l and '/accepted.' in l and ' = ' in l]
                total=sum(int(l.split(' = ')[-1].split()[0]) for l in reads if l.split(' = ')[-1].split()[0].isdigit())
                print(args,'entries_per_source',count,'readopens',len(opens),'accepted_bytes_read',total,'median_ms',round(statistics.median(times),2),flush=True)
            measured('status');measured('refresh','one')
        server.reply(ENDPOINT,response(503,'text/plain',b'unavailable'))
        _,failure=run('refresh','one',expect=False)
        assert sorted(failure['sources'])==['one','three','two'] and failure['sources']['one']['last_failure']
        t,view=run('rollback','one')
        assert view['sources']['one']['snapshot']['entries']==100 and view['sources']['two']['snapshot']['entries']==50000
        print('rollback_ms',round(t,1),'failure_kept_all_three_sources',flush=True)
    finally:
        server.shutdown();thread.join();server.server_close()
