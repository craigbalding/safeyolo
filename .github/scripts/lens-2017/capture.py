"""Retain selected fixture inodes while the unchanged test cleans up normally."""
import ctypes
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import sys

record = Path(sys.argv[1])
root = record / 'tmp'
libc = ctypes.CDLL(None, use_errno=True)
watch = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
if watch < 0:
    raise OSError(ctypes.get_errno(), 'inotify_init1')
watched = set()
opened = {}
names = {'jobs.sqlite', 'v0.db', 'v0.db-wal', 'native-executor.json'}

def observe():
    for parent, directories, files in os.walk(root):
        if parent not in watched:
            if libc.inotify_add_watch(watch, os.fsencode(parent), 0x100 | 0x80 | 0x8) >= 0:
                watched.add(parent)
        for name in files:
            path = Path(parent) / name
            if name in names and path not in opened:
                try:
                    opened[path] = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
                except FileNotFoundError:
                    pass

observe()
child = subprocess.Popen(sys.argv[3:])
while child.poll() is None:
    if select.select([watch], [], [], 0.1)[0]:
        os.read(watch, 65536)
        observe()
status = child.wait()
snapshot = record / 'snapshot'
snapshot.mkdir()
for path, fd in opened.items():
    destination = snapshot / path.name
    with destination.open('wb') as output:
        offset = 0
        while data := os.pread(fd, 65536, offset):
            output.write(data)
            offset += len(data)
    os.close(fd)
os.close(watch)
if status:
    raise SystemExit(status)
with sqlite3.connect(snapshot / 'jobs.sqlite') as db:
    receipts = [json.loads(row[0]) for row in db.execute('SELECT receipt FROM jobs ORDER BY job_id')]
with sqlite3.connect(snapshot / 'v0.db') as db:
    signals = [json.loads(row[0]) for row in db.execute('SELECT document_json FROM coord_signals')]
linked, = [receipt for receipt in receipts if receipt['prepared'].get('work_link_sha256')]
assert len(receipts) == 2 and all(r['state'] == 'completed' for r in receipts)
signal, = [s for s in signals if s['refs'] == [linked['job_id']]]
assert signal['author'] == {'kind': 'agent', 'id': 'ag-' + 'a' * 32}
(record / 'receipts.json').write_text(json.dumps({
    'receipts': receipts, 'signal': signal,
    'executor_configuration': json.loads((snapshot / 'native-executor.json').read_text()),
}, indent=2) + '\n')
for path in snapshot.iterdir():
    path.unlink()
snapshot.rmdir()
