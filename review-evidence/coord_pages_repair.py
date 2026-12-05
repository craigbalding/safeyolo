"""Public repeated queries from the candidate compared at fixed selected results."""
from pathlib import Path
import json
import re
import sqlite3

ROOT = Path.cwd()
scope = (ROOT / 'proxy/coord-timeline/src/scope.sql').read_text()
signals = (ROOT / 'proxy/src/coord_rooms/signals.rs').read_text()
batch = re.search(r'"(SELECT r.document_json,r.content_hash FROM json_each.*?ORDER BY CAST\(k.key AS INTEGER\))"', signals, re.S)[1]
scope_keys = json.dumps([{"room_id":"r-a", "signal_id":f"s-{i}", "revision":1} for i in [3,0,2,1]])
work_src = (ROOT/'proxy/src/coord_rooms/work.rs').read_text()
cur = re.search(r'"(SELECT document_json FROM coord_work WHERE room_id=\?1 AND work_id=\?2)"',work_src)[1]
rev = re.search(r'"(SELECT document_json FROM coord_work_revisions WHERE room_id=\?1 AND work_id=\?2 AND version=\?3)"',work_src)[1]
signal_src = re.search(r'"(FROM coord_signals s JOIN coord_signal_revisions r ON s.signal_id=r.signal_id AND s.revision=r.revision WHERE \{room_filter\} AND \{state_filter\} AND \{operator_filter\})"', signals)[1]
pattern = r'"(SELECT document_json FROM coord_work WHERE room_id=\?1 AND work_id>\?2 AND \{state_filter\}\s+ORDER BY work_id LIMIT \?4)"'
state_template = re.search(pattern,work_src)[1]
filtered = state_template.format(state_filter='state=?3')
plain = state_template.format(state_filter='?3 IS NULL')
count = 'SELECT count(*) ' + signal_src.format(room_filter='?1 IS NULL',state_filter='s.state=?2',operator_filter='s.needs_operator=?3')

def run(conn, sql, args):
    steps = 0
    def track():
        nonlocal steps
        steps += 1
        return 0
    conn.set_progress_handler(track, 1)
    rows = conn.execute(sql,args).fetchall()
    conn.set_progress_handler(None,0)
    return rows,steps

def inspect(n):
    conn=sqlite3.connect(':memory:',cached_statements=0)
    for name in ['proxy/src/coord_schema.sql','proxy/src/coord_work_schema.sql','proxy/coord-timeline/src/schema.sql','proxy/src/coord_signal_schema.sql']:
        conn.executescript((ROOT/name).read_text())
    for room in ['r-a','r-b']:
        conn.execute('insert into rooms values(?,?,0)',(room,room))
    def add_work(room,w,body):
        document=json.dumps(body)
        conn.execute("insert into coord_work_revisions values(?,?,1,?,'h','agent','a',?,0)",(w,room,document,w))
        conn.execute("insert into coord_work values(?,?,1,'open',?)",(w,room,document))
    add_work('r-a','selected',{})
    root={'subject':{'root_work_id':'selected'}}
    for room,w in [('r-a','linked'),('r-b','other-room')]:
        add_work(room,w,{'check':root,'challenge':root})
    for i in range(n):
        room='r-a' if i%2==0 else 'r-b'
        add_work(room,f'noise-{i}',{'check':{'subject':{'root_work_id':f'unrelated-{i%100}'}}})
    for i in range(n):
        s=f's-{i}'
        room='r-a' if i<4 or i%2==0 else 'r-b'
        doc=json.dumps({'signal_id':s})
        conn.execute("insert into coord_signal_revisions values(?,?,1,?,'hash','agent','a',?,0)",(s,room,doc,s))
        conn.execute("insert into coord_signals values(?,?,1,'current',1,'agent','a','h',0,?)",(s,room,doc))
    def measure():
        scope_rows,sc=run(conn,scope,('r-a','selected'))
        cur_rows,cp=run(conn,cur,('r-a','linked'))
        rev_rows,rp=run(conn,rev,('r-a','selected',1))
        batch_rows,bt=run(conn,batch,(scope_keys,))
        total_rows,ct=run(conn,count,(None,'current',1))
        assert set(scope_rows)=={('selected',),('linked',)}
        assert len(cur_rows)==len(rev_rows)==1
        assert [json.loads(row[0])['signal_id'] for row in batch_rows]==['s-3','s-0','s-2','s-1']
        assert total_rows==[(n,)]
        rare,fs=run(conn,filtered,('r-a','','done',11))
        assert rare==[]
        print(f'n={n} rare_state_empty={fs} scope={sc} linked_primary={cp} subject_revision={rp} signal4={bt} exact_watch_total={ct}')
    measure()
    conn.execute('analyze')
    measure()
    page = "SELECT s.document_json,r.content_hash " + count.removeprefix('SELECT count(*) ') + " AND s.signal_id>?4 ORDER BY s.signal_id LIMIT ?5"
    cursor = ''
    visited = []
    cost_total = 0
    cost_read = 0
    pages = 0
    while True:
        totals, ts = run(conn, count, (None, 'current', 1))
        assert totals == [(n,)]
        data, rs = run(conn, page, (None, 'current', 1, cursor, 101))
        identifiers = [json.loads(payload)['signal_id'] for payload, _ in data]
        more = len(identifiers)>100
        visited.extend(identifiers[:100])
        pages+=1
        cost_total+=ts
        cost_read+=rs
        if not more:
            break
        cursor=visited[-1]
    assert len(set(visited))==n==len(visited)
    print(f'n={n} watch_pages={pages} exact_count_steps={cost_total} listing_steps={cost_read} seen={len(visited)}')
    values,steps=run(conn,filtered,('r-a','','done',11))
    assert values==[]
    print("filtered plan",conn.execute('explain query plan '+filtered,('r-a','','done',11)).fetchall())
    without_index_sql=state_template.format(state_filter='(?3 IS NULL OR state=?3)')
    rows,optional=run(conn,without_index_sql,('r-a','','done',11))
    assert rows==values
    unfiltered_rows,normal=run(conn,plain,('r-a','',None,11))
    assert len(unfiltered_rows)==11
    conn.execute('drop index coord_work_room_state_id')
    _,noindex=run(conn,filtered,('r-a','','done',11))
    print(f'n={n} fixed_state={steps} optional_or={optional} state_noindex={noindex} normal_page={normal} count_free_walk={cost_read} full_walk_with_public_count={cost_read+cost_total}')
    for sql,args in [(scope,('r-a','selected')),(cur,('r-a','linked')),(rev,('r-a','selected',1)),(batch,(scope_keys,))]:
        print(' | '.join(p[3] for p in conn.execute('explain query plan '+sql,args)))
    for index in ['coord_work_check_root','coord_work_challenge_root']:
        conn.execute('drop index '+index)
    _,steps=run(conn,scope,('r-a','selected'))
    print(f'n={n} without_subject_indexes={steps}')
for size in [120,4800]:
    inspect(size)
