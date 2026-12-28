"""Controlled Linux backend with real mapped user/network namespace ownership.

Shared by provider and approval process contracts. Product ownership and process
checks run unchanged before the controlled guest command executes.
"""

import hashlib
import json
import os
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path


def subordinate_bases():
    # Use the accepted owned_run.rs selection: prefer 100000 only when owned,
    # otherwise select the lowest complete allocation for each ID kind.
    account = subprocess.check_output(["/usr/bin/id", "-un"], text=True, timeout=5).strip()

    def base(group):
        output = subprocess.check_output(
            ["/usr/bin/getsubids", *(["-g"] if group else []), account], text=True, timeout=5,
        )
        starts = []
        for line in output.splitlines():
            try:
                start, count = map(int, line.split()[2:4])
            except ValueError:
                continue  # Match owned_run.rs: ignore rows without a valid allocation.
            end = start + count
            if start >= 0 and count >= 65536 and end <= 0xFFFF_FFFF:
                starts.append(100000 if start <= 100000 and end >= 165536 else start)
        assert starts, "native fixture requires an owned range of 65536 subordinate IDs"
        return min(starts, key=lambda start: (start != 100000, start))

    return base(False), base(True)


@contextmanager
def owned_run(directory, *, name="proofspot", generation="0123456789abcdef0123456789abcdef"):
    # Match the owned namespace/process fixture in proxy/tests/support/owned_run.rs.
    # The fake runsc still connects to the existing host-side provider observer.
    agent = directory / "agents" / name
    (agent / "config-share").mkdir(parents=True, exist_ok=True)
    (directory / "bin").mkdir(exist_ok=True)
    getent = directory / "bin/getent"
    if not getent.exists():
        getent.symlink_to("/usr/bin/getent")
    uid_base, gid_base = subordinate_bases()
    backend = subprocess.Popen(
        ["/usr/bin/unshare", "--user", "--net", "/bin/bash", "-c",
         'exec -a runsc-sandbox /bin/sh -c \'read -r finish\' "$@"', "fixture",
         f"--root={directory / 'run'}", "boot", f"safeyolo-{generation}"],
        stdin=subprocess.PIPE,
    )
    try:
        proc = Path(f"/proc/{backend.pid}")
        deadline = time.monotonic() + 3
        while any((proc / f"ns/{kind}").stat().st_ino == Path(f"/proc/self/ns/{kind}").stat().st_ino
                  for kind in ("user", "net")):
            assert backend.poll() is None, "owned provider namespace exited"
            assert time.monotonic() < deadline, "owned provider namespace did not start"
            time.sleep(0.01)
        for kind, identity, base in (("uid", os.getuid(), uid_base), ("gid", os.getgid(), gid_base)):
            tail = base + 1001
            if kind == "gid":
                (proc / "setgroups").write_text("deny")
            try:
                (proc / f"{kind}_map").write_text(f"0 {base} 1000\n1000 {identity} 1\n1001 {tail} 64535\n")
            except PermissionError:
                # Rootless hosts use the same subordinate-ID helpers as the
                # maintained native fixture and production sandbox startup.
                subprocess.run(
                    [f"/usr/bin/new{kind}map", str(backend.pid),
                     "0", str(base), "1000", "1000", str(identity), "1", "1001", str(tail), "64535"],
                    check=True, timeout=5,
                )
        from tests.blackbox.harness.process_identity import wait_for_runsc_cmdline

        wait_for_runsc_cmdline(backend, generation, directory / "run")
        ticks = (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        token = f"linux:{boot}:{backend.pid}:{ticks}"
        (agent / "config-share/host-launch-context.json").write_text(json.dumps({"generation": generation}))
        (agent / "runtime.json").write_text(json.dumps({
            "run_id": generation, "holder_pid": backend.pid, "holder_token": token,
            "backend_pid": backend.pid, "backend_token": token,
        }))
        (agent / "userns.pid").write_text(str(backend.pid))
        # Match owned_run.rs: commands touch owned host fixtures after the real
        # namespace/birth checks, using the mapped operator credentials.
        entry = directory / "bin/nsenter"
        if not entry.exists():
            executable(entry, '#!/bin/sh\nexec /usr/bin/nsenter --preserve-credentials "$@"\n')
        yield backend
    finally:
        if backend.poll() is None:
            backend.terminate()
        backend.communicate(timeout=5)


def executable(path, source):
    path.write_text(source)
    path.chmod(0o755)


def install_runtime(root, script_source):
    """Use the complete checked runtime layout with controlled guest commands."""
    library = root / "libexec"
    (library / "gvisor-bin").mkdir(parents=True)
    script = library / "fixture-runsc.sh"
    executable(script, script_source)
    source = library / "fixture-runsc.c"
    source.write_text('''#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "--version") == 0) {
    puts("runsc version release-20261222.0-safeyolo.1");
    return 0;
  }
  execv(''' + json.dumps(str(script)) + ''', argv);
  return 127;
}
''')
    subprocess.run(["/usr/bin/cc", str(source), "-o", str(library / "runsc")],
                   env=dict(os.environ, PATH="/usr/bin:/bin"), check=True, capture_output=True, timeout=15)
    names = ["runsc", "gvisor-bin/gvisor_sentry", "gvisor-bin/gvisor-sentry-prewarmer",
             "gvisor-bin/runsc-fd-parking", "gvisor-bin/gvisor-proc-umounter"]
    sums = []
    for name in names:
        path = library / name
        if name != "runsc":
            path.hardlink_to(library / "runsc")
        sums.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ./libexec/{name}\n")
    (root / "SHA256SUMS").write_text("".join(sums))
    executable(root / "bin/runsc", "#!/bin/sh\necho 'unrelated PATH runsc executed' >&2\nexit 97\n")
