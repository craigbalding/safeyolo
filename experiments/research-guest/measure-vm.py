"""Observe one owned VZ wrapper command on Bristol; no global process scan."""

import ctypes
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

run = Path('/Users/sy-agent/.cache/safeyolo-builds/evidence/experiment-2149')
label = sys.argv[1]
command = sys.argv[2:]
samples = []
started = time.monotonic()
with (run / (label + '.log')).open('wb') as log:
    process = subprocess.Popen(command, stdout=log, stderr=log)
    try:
        while process.poll() is None:
            control = socket.socket(socket.AF_UNIX)
            control.settimeout(.5)
            try:
                control.connect(str(run / 'control.sock'))
                control.sendall(b'{"operation":"status"}\n')
                status = json.loads(control.makefile('rb').readline())
            except (OSError, ValueError):
                # The wrapper can be starting or the guest can be shutting down.
                status = None
            finally:
                control.close()
            if status is not None:
                pid = status['pid']
                try:
                    ps = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'pid=,rss=,vsz='],
                                        capture_output=True, timeout=2)
                    ps_fields = ps.stdout.decode().strip()
                    ps_error = ps.stderr.decode().strip()
                except PermissionError as error:
                    # The existing Bristol profile refuses ps itself. That
                    # makes this metric unavailable; the VM probe can continue.
                    ps_fields, ps_error = '', str(error)
                library = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True)
                buffer = ctypes.create_string_buffer(32768)
                count = library.proc_pidinfo(pid, 1, 0, buffer, len(buffer))
                samples.append({'elapsed': time.monotonic() - started, 'pid': pid,
                                'rss_vsz_kib': ps_fields,
                                'ps_error': ps_error,
                                'fd_count': count // 8 if count > 0 else None,
                                'fd_errno': ctypes.get_errno() if count <= 0 else None,
                                'relay_fd_count': status['relay_fd_count']})
            if time.monotonic() - started > 200:
                raise TimeoutError('The bounded wrapper did not finish')
            time.sleep(.5)
        code = process.wait()
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=12)
result = {'exit': code, 'elapsed_seconds': time.monotonic() - started,
          'command': command, 'samples': samples}
(run / (label + '.json')).write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps({'exit': code, 'elapsed_seconds': result['elapsed_seconds'],
                  'sample_count': len(samples)}))
sys.exit(code)
