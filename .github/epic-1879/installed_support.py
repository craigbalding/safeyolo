import os,sys,json,subprocess,tempfile,hashlib,fcntl
from pathlib import Path
sys.path.insert(0, os.environ['REVIEW_PRODUCT_ROOT'])
from tests.proxy_contracts.harness import wait_ready
art=Path(sys.argv[1])
with tempfile.TemporaryDirectory(prefix='receipt1901-') as tmp:
 root=Path(tmp)/'instance'
 env=dict(os.environ, SAFEYOLO_DANGEROUSLY_ALLOW_ROOT='1',SAFEYOLO_NATIVE_CONFIG_DIR=str(root))
 def cli(*a,ok=True):
  r=subprocess.run([art/'safeyolo','--instance-dir',root,'--json',*a],text=True,capture_output=True,env=env,timeout=12,cwd=tmp)
  if ok:assert not r.returncode,(a,r.stdout,r.stderr)
  else:assert r.returncode,(a,r.stdout,r.stderr)
  return json.loads(r.stdout) if ok else r.stderr+r.stdout
 cli('init'); (root/'policy.toml').write_text("budget=100\n[agents.worker]\nagent_id='ag-33333333333333333333333333333333'\n")
 sock=root/'worker.sock';(root/'config.toml').write_text(f"admin_port=0\nflow_store_enabled=false\n[[listeners]]\nagent_id='worker'\nsocket_path='{sock}'\n")
 logfile=root/'proxy.log'
 with logfile.open('w') as log:
  p=subprocess.Popen([art/'safeyolo-proxy','--config',root/'config.toml'],env=env,cwd=tmp,stdout=log,stderr=subprocess.STDOUT)
 try:
  wait_ready(p,[root/'data/ready.json',sock],logfile,readiness_file=root/'data/ready.json',expected_backend='rust-m2')
  folder=root/'data/support-operations';folder.mkdir(exist_ok=True,mode=0o700)
  first='ag-'+'1'*32;second='ag-'+'2'*32;target='ag-'+'3'*32
  def path(caller,op):
   return folder/(hashlib.sha256(json.dumps([caller,op],separators=(',',':')).encode()).hexdigest()+'.json')
  def create(caller,op,mark):
   # Legacy local AgentRun receipts used [durable_agent_id, operation_id] as the filename input.
   dest=path(caller,op)
   data=dict(operation_id=op,grant='expired-fixture',grant_revision='old-revision',instance_id=(root/'data/instance_id').read_text().strip(),target_run='previous-run',state='running',execution_started=True,requested_at=1,initiator=dict(agent='helper',agent_id=caller,run_id='owned-test-run'),target_id=target,target_name='worker',permission={'operation':{'kind':'status'}},result={'marker':mark})
   dest.write_text(json.dumps(data));return dest
  op='fresh-owner-check';selected=create(first,op,'operator-owned')
  assert cli('agent','status','worker')['agent_id']==target
  prior=json.loads(selected.read_text())
  r=cli('support','receipt',op,'--initiator',first,'--output')
  assert r['receipt']['state']=='outcome_unknown' and r['recorded_result']==prior['result']
  print('named target status and individual receipt detail passed',flush=True)
  r=cli('support','recover',op,'--initiator',first,'--output')
  print('human recovery',r['receipt']['state'],r['current_target'].get('availability'),flush=True)
 finally:
  Path('/tmp/1901-independent-proxy.log').write_text(logfile.read_text())
  p.terminate()
  try:p.wait(timeout=7)
  except subprocess.TimeoutExpired:p.kill();p.wait()
