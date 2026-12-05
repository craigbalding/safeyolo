"""Reopen populated base-schema databases under the two review targets; run read/migration controls."""
import json,re,sqlite3,statistics,subprocess,tempfile,time
from pathlib import Path
from contextlib import closing
BASE='1362f43e6689d89f544c55b719b0a9c91e6e1b7b'
PROJECT='43dcc22abee962e57abd02732c90d994f6e2df0d'
WORK='edb52ca00457d079d4b5b335a8a045f22ffab3ef'
def source(ref,path):return subprocess.check_output(['git','show',f'{ref}:{path}'],text=True)
def extract(pattern,source):return re.search(pattern,source,re.S)[1]
def plan(c,q,args):return ' | '.join(row[-1] for row in c.execute('EXPLAIN QUERY PLAN '+q,args))
def steps(c,q,args):
    n=0
    def track():
        nonlocal n
        n+=1
        return 0
    c.set_progress_handler(track,1)
    try:out=c.execute(q,args).fetchall()
    finally:c.set_progress_handler(None,0)
    return n,out
def project(n):
    def ddl(ref):
        return extract(r'execute_batch\(\s*"(PRAGMA journal_mode=WAL;.*?)"',source(ref,'proxy/src/approvals/pending.rs'))
    q=dict(re.findall(r'"(SELECT approval_id FROM approvals WHERE status=\'(pending|approved)\' AND json_extract\(record,\'\$\.authority.action.project_revision\'\)=\?1 ORDER BY rowid DESC LIMIT 1)"',source(PROJECT,'proxy/src/approvals/pending/policy_change.rs')))
    assert len(q)==2
    selected={'pending':'p-second','approved':'a-second'}
    def insert(c,id,status,revision):
        action={} if revision is None else {'project_revision':revision}
        c.execute('INSERT INTO approvals VALUES(?,?,?,?)',(id,'digest',status,json.dumps({'authority':{'action':action},'other':'x'*512})))
    def maintenance(c):
        times=[]
        for _ in range(5):
            c.execute('BEGIN IMMEDIATE')
            start=time.perf_counter()
            for i in range(500):insert(c,'extra'+str(i),'pending','appended' if i%7==0 else None)
            times.append((time.perf_counter()-start)*1000);c.rollback()
        return round(statistics.median(times),2)
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/'state'
        with closing(sqlite3.connect(path)) as c:
            c.executescript(ddl(BASE))
            # Deliberately interleave same-revision statuses and insertion IDs in non-lexical order.
            for id,st in [('z-p-first','pending'),('z-a-first','approved'),('p-second','pending'),('a-second','approved'),('z-other','rejected')]:insert(c,id,st,'match')
            for i in range(n):insert(c,str(i),('pending','approved','rejected')[i%3],'other' if i%7==0 else None)
            c.commit()
            old=[(s,r,*steps(c,sql,(r,))) for sql,s in q.items() for r in ['match','missing']]
            before_pages=c.execute('pragma page_count').fetchone()[0]
            before_write=maintenance(c)
        with closing(sqlite3.connect(path)) as c:
            start=time.perf_counter();c.executescript(ddl(PROJECT));ms=(time.perf_counter()-start)*1000
            c.executescript(ddl(PROJECT));after_pages=c.execute('pragma page_count').fetchone()[0]
            print('PROJECT',n,'create_ms',round(ms,2),'extra_pages',after_pages-before_pages)
            for sql,s in q.items():
                for revision in ['match','missing']:
                    before=[x for x in old if x[0]==s and x[1]==revision][0]
                    after,result=steps(c,sql,(revision,))
                    assert result==before[3]==([(selected[s],)] if revision=='match' else [])
                    assert 'approvals_project_revision' in plan(c,sql,(revision,))
                    print(s,revision,'before/after VM',before[2],after,'answer',result)
            print('500 inserts median ms, base/candidate',before_write,maintenance(c))
def obligations(n):
    tables='proxy/src/coord_work_schema.sql'
    operations=extract(r'(CREATE TABLE coord_operations \(.*?\);)',source(BASE,'proxy/src/coord_schema.sql'))
    auto='proxy/src/coord_rooms/work/automatic.rs'
    raw=extract(r'fn retained\(.*?prepare\((?:&format!\()?"([^"]+)',source(WORK,auto))
    oldq=extract(r'fn retained\(.*?prepare\("([^"]+)',source(BASE,auto))
    raw_pr=source(WORK,'proxy/src/coord_rooms/work/automatic/prerequisite.rs')
    query=extract(r'"(SELECT outcome_json FROM coord_operations WHERE operation_type=\?1 AND operation_id GLOB.*?LIMIT 1)"',raw_pr)
    recovery=extract(r'fn recover\(.*?prepare\("([^"]+)',raw_pr)
    kind='coord.work.prerequisite'
    def add(c,principal,op,id,rev):
        record=json.dumps({'id':id,'version':rev,'actor':principal})
        c.execute('INSERT INTO coord_operations(principal_kind,principal_id,operation_type,operation_id,request_hash,outcome_kind,outcome_json,created_at) VALUES(?,?,?,?,?,?,?,?)',
                  ('agent',principal,op,f'{id}/{rev:020}','h','retained',record,777-rev))
    def addwork(c,i,count):
        raw=json.dumps({'id':str(i),'automatic':[{'ordinal':j} for j in range(count)]})
        c.execute('INSERT INTO coord_work VALUES(?,?,1,?,?)',(str(i),'room','open',raw))
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/'state'
        with closing(sqlite3.connect(path)) as c:
            c.executescript(operations);c.executescript(source(BASE,tables))
            addwork(c,'zero',0);addwork(c,'one',1);addwork(c,'many',3)
            for i in range(n):
                addwork(c,i,0);add(c,'noise','unrelated','unused',i)
            for v in [9,1,11,2]:
                add(c,'agent-a',kind,'prerequisite-'+'a'*64,v)
                add(c,'agent-b',kind,'prerequisite-'+'a'*63+'b',v+1)
            c.commit()
            originals={k:steps(c,oldq,(k,)) for k in ['many','one','zero','absent',None]}
            originals['pr']=steps(c,query,(kind,'prerequisite-'+'a'*64+'/*'));originals['group']=steps(c,recovery,(kind,))
        with closing(sqlite3.connect(path)) as c:
            c.executescript(source(WORK,tables));c.executescript(source(WORK,tables))
            print('OBLIGATIONS',n)
            for k in ['many','one','zero','absent',None]:
                sql=raw.replace('{scope}','work_id=?1 AND' if k is not None else '');args=(k,) if k is not None else ()
                cost,out=steps(c,sql,args);assert sorted(out)==sorted(originals[k][1])
                assert len(out)=={'many':1,'one':1,'zero':0,'absent':0,None:2}[k]
                if k is not None:assert 'SEARCH' in plan(c,sql,args)
                else: assert 'SCAN' in plan(c,sql,args)
                print('selection',k,originals[k][0],cost,plan(c,sql,args))
            for key,sql,args in [('pr',query,(kind,'prerequisite-'+'a'*64+'/*')),('group',recovery,(kind,))]:
                cost,out=steps(c,sql,args);assert sorted(out)==sorted(originals[key][1])
                versions=sorted((r['actor'],r['version']) for (raw,) in out if (r:=json.loads(raw)))
                assert versions==([('agent-a',11)] if key=='pr' else [('agent-a',11),('agent-b',12)])
                assert 'coord_prerequisite_operation' in plan(c,sql,args)
                print(key,originals[key][0],cost,versions,plan(c,sql,args))
if __name__=='__main__':
    print('sqlite',sqlite3.sqlite_version)
    for n in [400,4000]:
        project(n);obligations(n)
