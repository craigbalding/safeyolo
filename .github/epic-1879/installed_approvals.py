import os,sys,time,tempfile,shutil,hashlib,sqlite3,json,threading,subprocess,http.client
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from types import SimpleNamespace
sys.path.insert(0, os.environ['REVIEW_PRODUCT_ROOT'])
from tests.proxy_contracts.harness import wait_ready,request
import pty,select,fcntl,termios,struct
from contextlib import contextmanager
@contextmanager
def terminal(instance,args,cwd):
    master,slave=pty.openpty()
    fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack("HHHH",40,120,0,0))
    p=subprocess.Popen([instance.root/'bin/safeyolo','--instance-dir',instance.root,*args],
        cwd=cwd,env=dict(instance.environment,TERM='xterm-256color'),stdin=slave,stdout=slave,stderr=slave,start_new_session=True)
    os.close(slave);buffer=bytearray()
    def until(marker,timeout):
        stop=time.monotonic()+timeout
        while marker not in buffer and time.monotonic()<stop:
            if select.select([master],[],[],.08)[0]:
                try:buffer.extend(os.read(master,65536))
                except OSError:break
        assert marker in buffer,bytes(buffer)[-2400:]
        output=bytes(buffer);buffer.clear();return output
    try:yield p,master,until
    finally:
        if p.poll() is None:p.terminate()
        p.wait(timeout=6);os.close(master)
art=Path(sys.argv[1])
with tempfile.TemporaryDirectory(prefix='installed1849-') as tmp:
    root=Path(tmp)/'instance'
    env=dict(os.environ, SAFEYOLO_DANGEROUSLY_ALLOW_ROOT='1',SAFEYOLO_NATIVE_CONFIG_DIR=str(root))
    def run(*cmd,exe=None,timeout=18,success=True):
        t=time.monotonic()
        result=subprocess.run([exe or root/'bin/safeyolo','--instance-dir',root,'--json',*cmd],
            capture_output=True,text=True,cwd=tmp,env=env,timeout=timeout)
        if success:assert result.returncode==0,(cmd,result.stdout[:250],result.stderr)
        return result,time.monotonic()-t
    run('init',exe=art/'safeyolo')
    (root/'bin').mkdir()
    for b in ['safeyolo','safeyolo-proxy','safeyolo-coord']:shutil.copy2(art/b,root/'bin'/b)
    ident=subprocess.check_output([root/'bin/safeyolo','--version'],cwd=tmp,env=env,text=True).strip()
    print('installed identity',ident,flush=True)
    (root/'blocked.txt').write_text(''.join(f'host-{n}.example.invalid\n' for n in range(int(os.environ.get("REVIEW_HOST_COUNT","25000")))))
    policy="""budget=40
[hosts]
'127.0.0.1'={egress='prompt'}
[lists]
blocked='blocked.txt'
[hosts.'$blocked']
egress='deny'
[agents.worker]
agent_id='ag-11111111111111111111111111111111'
[controls.credentials]
enabled=false
"""
    (root/'policy.toml').write_text(policy)
    sock=root/'worker.sock'
    (root/'config.toml').write_text(f"admin_port=0\nflow_store_enabled=false\nagent_api_enabled=true\n[[listeners]]\nagent_id='worker'\nsocket_path='{sock}'\n")
    log=root/'proxy.log'
    with log.open('w') as stream:
        proxy=subprocess.Popen([root/'bin/safeyolo-proxy','--config',root/'config.toml'],cwd=tmp,env=env,stdout=stream,stderr=subprocess.STDOUT)
    ready=root/'data/ready.json'
    try:
        wait_ready(proxy,[ready,sock],log,readiness_file=ready,expected_backend='rust-m2')
        saved_ready=ready.read_bytes(); real=json.loads(saved_ready)['admin_port']
        instance=SimpleNamespace(root=root,environment=env)
        status,_,_=request(str(sock),'http://127.0.0.1:14321/owned1849')
        assert status==428,status
        conn=sqlite3.connect(root/'data/approvals.sqlite3',timeout=6)
        original=json.loads(conn.execute('select record from approvals').fetchone()[0]); id0=original['approval_id']
        expected=[id0]
        with conn:
            for n in range(125):
                s='pending' if n<3 else 'challenged' if n<28 else 'rejected'
                record=dict(original,approval_id=f'apr-{n:032x}',request_id=f'req-{n:032x}',status=s)
                conn.execute('insert into approvals(approval_id,authority_digest,status,record) values(?,?,?,?)',
                             (record['approval_id'],record['authority_digest'],s,json.dumps(record)))
                if s=='pending':expected.append(record['approval_id'])
        def rows():
            return {k:{field:val for field,val in json.loads(v).items() if field!='result_delivery'} for k,v in conn.execute('select approval_id,record from approvals order by rowid')}
        def read(*cmd):
            res,t=run(*cmd)
            return json.loads(res.stdout),t
        initial=rows()
        if os.environ.get('REVIEW_BASELINE_ONLY'):
            samples=[]
            for _ in range(7):
                t=time.monotonic();state=rows();samples.append(round(1000*(time.monotonic()-t),2))
            assert len(state)==126
            shown,t=read('approvals','show',id0)
            assert shown['status']=='pending'
            result,elapsed=run('approvals','list',success=False)
            print('before canonical individual s',round(t,3),'all 126 raw rows ms',sorted(samples)[3],
                  'populated list exit',result.returncode,'seconds',round(elapsed,3),'stderr',result.stderr[:220],flush=True)
            raise SystemExit(0)
        for attempt in range(3):
            inventory,t=read('approvals','list')
            assert [r['approval_id'] for r in inventory['approvals']]==expected
            assert t<5,(attempt,t)
            print('installed list',attempt,'s',round(t,3), 'pending',len(inventory['approvals']),flush=True)
        show,_=read('approvals','show',id0)
        assert show['status']=='pending'
        def screen():
            t=time.monotonic()
            with terminal(instance,['watch'],cwd=tmp) as (proc,fd,until):
                transcript=until(b'Review [number/l/q]',timeout=10)
                assert transcript.count(b'Network ->')==4,transcript[-2000:]
                dt=time.monotonic()-t
                os.write(fd,b'q\n');assert proc.wait(timeout=6)==0
                return dt
        print('normal watch 4 actionable rows s',round(screen(),3),flush=True)
        assert rows()==initial,sorted({field for k,v in rows().items() for field in v.keys()|initial[k].keys() if v.get(field)!=initial[k].get(field)})
        class Fault(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                if self.path=='/admin/approvals':
                    time.sleep(6)
                    try:self.send_error(503)
                    except OSError:pass
                elif self.path.startswith('/admin/approvals/'):
                    c=http.client.HTTPConnection('127.0.0.1',real,timeout=8)
                    try:
                        c.request('GET',self.path,headers={'Authorization':self.headers['Authorization']})
                        res=c.getresponse();data=res.read();self.send_response(res.status)
                        self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
                    finally:c.close()
                else:self.send_error(503)
        fault=ThreadingHTTPServer(('127.0.0.1',0),Fault)
        thread=threading.Thread(target=fault.serve_forever,daemon=True);thread.start()
        def restore(data):
            tmpfile=ready.with_suffix('.next');tmpfile.write_bytes(data);os.replace(tmpfile,ready)
        try:
            restore(json.dumps(dict(json.loads(saved_ready),admin_port=fault.server_port)).encode())
            failed,elapsed=run('approvals','list',success=False)
            assert failed.returncode and 'Current queue state is unknown' in failed.stderr and 'safeyolo approvals show ID' in failed.stderr,(failed,elapsed)
            assert 4.7<elapsed<7,elapsed
            assert read('approvals','show',id0)[0]['status']=='pending'
            with terminal(instance,['watch'],cwd=tmp) as (proc,fd,until):
                notice=until(b'safeyolo approvals show ID',timeout=12)
                assert b'unknown' in notice.lower()
                assert rows()==initial,sorted({field for k,v in rows().items() for field in v.keys()|initial[k].keys() if v.get(field)!=initial[k].get(field)})
                start=time.monotonic();restore(saved_ready)
                recovered=until(b'Review [number/l/q]',timeout=16)
                assert recovered.count(b'Network ->')==4,recovered[-1500:]
                os.write(fd,b'q\n');assert proc.wait(timeout=6)==0
                print('5s list fault actual s',round(elapsed,3),'individual still pending; same watch recovered all four s',round(time.monotonic()-start,3),flush=True)
        finally:
            restore(saved_ready);fault.shutdown();fault.server_close()
        assert rows()==initial,sorted({field for k,v in rows().items() for field in v.keys()|initial[k].keys() if v.get(field)!=initial[k].get(field)})
        (root/'policy.toml').write_text(policy.replace('ag-11111111111111111111111111111111','ag-22222222222222222222222222222222'))
        assert read('approvals','list')[0]['approvals']==[]
        assert read('approvals','show',id0)[0]['status']=='superseded'
        denied,_=run('approvals','approve',id0,success=False)
        assert denied.returncode,(denied.stdout,denied.stderr)
        assert rows()==initial,sorted({field for k,v in rows().items() for field in v.keys()|initial[k].keys() if v.get(field)!=initial[k].get(field)})
        (root/'policy.toml').write_text(policy)
        deadline=time.monotonic()+12
        while [r['approval_id'] for r in read('approvals','list')[0]['approvals']]!=expected:
            assert time.monotonic()<deadline,'active/saved identity failed to converge'
            time.sleep(.15)
        rejected,_=read('approvals','reject',id0)
        view,_=read('approvals','show',id0)
        assert view['status']=='rejected' and rows()[id0]['status']=='rejected'
        assert [r['approval_id'] for r in read('approvals','list')[0]['approvals']]==expected[1:]
        final=rows();assert len(final)==len(initial)==126 and [k for k in initial if initial[k]!=final[k]]==[id0]
        print('external replacement superseded pending; approve refused; restored actionable set; one explicit rejection changed exactly one canonical row of 126',flush=True)
    finally:
        proxy.terminate()
        try:proxy.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proxy.kill();proxy.wait(timeout=5)
