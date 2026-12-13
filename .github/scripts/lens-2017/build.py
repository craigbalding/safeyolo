"""Build only the exact-source library test target selected by the assignment."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

record = Path(sys.argv[1])
with (record / 'build.log').open('w') as stream:
    subprocess.run(['scripts/cargo_with_space.sh', 'test', '--locked',
                    '--manifest-path', 'proxy/Cargo.toml', '-p', 'safeyolo-proxy-runtime',
                    '--lib', '--no-run', '--message-format=json'], stdout=stream, check=True)
executables = []
for line in (record / 'build.log').read_text().splitlines():
    row = json.loads(line)
    if row.get('reason') == 'compiler-artifact' and row.get('executable') and row['target']['name'] == 'safeyolo_proxy':
        executables.append(row['executable'])
binary, = executables
shutil.copy2(binary, record / 'linked-host-tests')
