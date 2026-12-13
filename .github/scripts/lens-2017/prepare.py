"""Verify reused executor bytes and record the actual hosted inputs."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

scratch = Path(sys.argv[1])
record = scratch / '2017-evidence'
archive, = (scratch / '2017-executor').glob('*.zip')
assert hashlib.file_digest(archive.open('rb'), 'sha256').hexdigest() == '1773903c8e221ef693f5974e691e2ca842a28b912792ebc12d273eaec2206217'
with zipfile.ZipFile(archive) as package:
    manifest = json.loads(package.read('host-executor.json'))
    assert manifest['git_sha'] == '22b64a519a8cda543f6f1b70e3531ea7416a8adb'
    assert manifest['profile'] == 'production'
    binary = package.read('safeyolo-host-executor')
    assert hashlib.sha256(binary).hexdigest() == manifest['binary_sha256'] == 'bba35a0b577d5d50f3b6596cfdd7671f05ededf953ce66ef1ef3a806a31213b6'
    executor = Path(os.environ['SAFEYOLO_LINK_TEST_EXECUTOR'])
    executor.write_bytes(binary)
    executor.chmod(0o755)
inputs = {name: os.environ[name] for name in (
    'SAFEYOLO_LINK_TEST_EXECUTOR', 'SAFEYOLO_LINK_TEST_PROGRAM',
    'SAFEYOLO_LINK_TEST_BWRAP', 'SAFEYOLO_LINK_TEST_CGROUP')}
hashes = {name: hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()
          for name, path in inputs.items() if name != 'SAFEYOLO_LINK_TEST_CGROUP'}
group = Path(inputs['SAFEYOLO_LINK_TEST_CGROUP'])
controls = (group / 'cgroup.subtree_control').read_text().split()
assert {'memory', 'pids'} <= set(controls)
(record / 'environment.json').write_text(json.dumps({
    'inputs': inputs, 'sha256': hashes, 'executor_manifest': manifest,
    'cgroup_controls': controls, 'cgroup_owner': group.stat().st_uid,
    'cgroup_mode': oct(group.stat().st_mode & 0o777),
    'kernel': subprocess.check_output(['uname', '-a'], text=True).strip(),
    'bubblewrap': subprocess.check_output([inputs['SAFEYOLO_LINK_TEST_BWRAP'], '--version'], text=True).strip(),
    'packages': subprocess.check_output(['dpkg-query', '-W', 'bubblewrap', 'libc6', 'gcc'], text=True),
}, indent=2) + '\n')
