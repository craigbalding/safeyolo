"""Measure the same small metadata workload on the two supplied guest paths."""

import json
import os
import sys
import time
from pathlib import Path

for path in sys.argv[1:]:
    directory = Path(path) / 'research-metadata'
    if directory.exists():
        # A wrapper stop interrupted the named disposable workload. Preserve
        # unrelated files and remove only that workload's known numeric files.
        files = list(directory.iterdir())
        if any(not item.is_file() or item.name not in {str(n) for n in range(200)}
               for item in files):
            raise RuntimeError('Unexpected files in the interrupted metadata workload')
        for item in files:
            item.unlink()
        directory.rmdir()
    directory.mkdir()
    samples = []
    for _ in range(3):
        started = time.monotonic()
        for index in range(200):
            target = directory / str(index)
            with target.open('wb') as stream:
                stream.write(b'x' * 128)
                stream.flush()
                os.fsync(stream.fileno())
            target.stat()
        for target in directory.iterdir():
            target.unlink()
        samples.append(time.monotonic() - started)
    directory.rmdir()
    print(json.dumps({'path': path, 'files': 200, 'bytes_per_file': 128,
                      'workload': 'create, write, fsync, stat, unlink',
                      'repeat_count': 3, 'seconds': samples}), flush=True)
