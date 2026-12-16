"""Exercise automatic KVM admission, prepared ownership and physical reserves."""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.blackbox.hardware import publish_results as hardware

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def kvm_entry(tmp_path):
    """Run the actual entry with controlled host/harness boundaries."""
    controller = tmp_path / "controller"
    entry = controller / "tests/blackbox/hardware/run-kvm.sh"
    entry.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "tests/blackbox/hardware/run-kvm.sh", entry)
    tools, jobs, pool, attempts = (tmp_path / name for name in ("tools", "jobs", "pool", "attempts"))
    for path in (tools, jobs, pool, attempts, tmp_path / "copied"):
        path.mkdir()
    run_id = "a" * 32
    guest = "sy-prepared-fixture"
    (pool / "lease").write_text(guest + "\n")
    (pool / "domain").write_text(guest + "\n")
    (tmp_path / "free-kib").write_text("7340032")
    (tmp_path / "uuid").write_text("fixture-uuid")
    publisher = entry.parent / "publish_results.py"
    publisher.write_text(f'''import json, pathlib, sys
root = pathlib.Path({str(tmp_path)!r})
args = sys.argv[1:]
if args[0] == "begin":
    run_number = int({run_id!r}, 16)
    while (root / "attempts" / format(run_number, "032x")).exists():
        run_number += 1
    run_id = format(run_number, "032x")
    attempt = root / "attempts" / run_id
    attempt.mkdir()
    (attempt / "attempt.json").write_text(json.dumps({{"run_id": run_id, "controller_revision": "d" * 40}}))
    print(attempt)
elif args[0] == "finish":
    (root / "finish.json").write_text(json.dumps(dict(zip(args[1::2], args[2::2]))))
elif args[0] == "report-paths":
    print("retained-run.json\\nguest/installed-sections.json")
else:
    raise SystemExit(99)
''')
    selector = controller / "scripts/select_blackbox_artifacts.py"
    selector.parent.mkdir()
    selector.write_text(f'''import json, pathlib, sys
root = pathlib.Path({str(tmp_path)!r})
(root / "selection-args.json").write_text(json.dumps(sys.argv[1:]))
output = pathlib.Path(sys.argv[sys.argv.index("--output") + 1])
output.mkdir()
(output / "selection.json").write_text(json.dumps({{"host": {{"archive": {{"name": "safeyolo-linux-amd64-production.tar.gz"}}}}}}))
(output / "safeyolo-linux-amd64-production.tar.gz").write_bytes(b"host-bytes")
(output / "guest.tar.zst").write_bytes(b"guest-bytes")
''')
    (jobs / "_common.sh").write_text(f'''POOL_DIR={shlex.quote(str(pool))}
acquire_provision_lock() {{ exec 8>"$POOL_DIR/provision.lock"; flock -n 8; }}
guest_lease_path() {{ printf '%s' "$POOL_DIR/lease"; }}
active_scenario_guests() {{ cat "$POOL_DIR/domain"; }}
harness_ssh() {{ printf '%s\\n' "$*" >> {shlex.quote(str(tmp_path / "ssh-calls"))}; }}
harness_scp_to() {{ cp "$2" {shlex.quote(str(tmp_path / "copied"))}/"$(basename "$3")"; }}
''')
    cleanup_data = json.dumps({"sections": [{"section": section, "cleanup": "stopped"} for section in hardware.SECTIONS["kvm"]]}).encode()
    scripts = {
        tools / "df": f'''printf 'Filesystem 1024-blocks Used Available Capacity Mounted\\nfixture 99999999 0 %s 1%% /\\n' "$(cat {shlex.quote(str(tmp_path / "free-kib"))})"''',
        tools / "nproc": "echo 2",
        tools / "uname": "echo Linux",
        tools / "git": 'test "$3" = bundle; printf controller-bytes > "$5"',
        tools / "virsh": f'''case "$3" in
domcapabilities) echo '<domain>kvm</domain>';;
domuuid) cat {shlex.quote(str(tmp_path / "uuid"))};;
domstate) echo running;;
dumpxml) echo "<domain type='kvm'>";;
list) cat {shlex.quote(str(pool / "domain"))};;
domblklist) :;;
*) exit 99;;
esac''',
        jobs / "list_guests.sh": "true",
        jobs / "provision.sh": f'''echo "$*" > {shlex.quote(str(tmp_path / "provision-args"))}
guest=sy-$2-fixture
printf '%s\\n' "$guest" | tee {shlex.quote(str(pool / "lease"))} > {shlex.quote(str(pool / "domain"))}
printf 'HARNESS_JSON:{{"guest_name":"%s","guest_ip":"192.168.122.100"}}\\n' "$guest"''',
        jobs / "teardown.sh": f'''touch {shlex.quote(str(tmp_path / "teardown-called"))}
rm {shlex.quote(str(pool / "lease"))}
: > {shlex.quote(str(pool / "domain"))}''',
        jobs / "ssh_exec.sh": f'''printf '%s' "$2" | base64 -d > {shlex.quote(str(tmp_path / "remote-command"))}
if test -f {shlex.quote(str(tmp_path / "exhaust-disk"))}; then
    echo 5242879 > {shlex.quote(str(tmp_path / "free-kib"))}
    sleep 10
fi
echo 'HARNESS_JSON:{{"exit_code":0,"timed_out":false}}'
touch {shlex.quote(str(tmp_path / "execution-finished"))}''',
        jobs / "ssh_fetch.sh": "echo " + shlex.quote("HARNESS_JSON:" + json.dumps({
            "truncated": False, "content_b64": base64.b64encode(cleanup_data).decode(), "sha256": hashlib.sha256(cleanup_data).hexdigest()})),
    }
    for path, body in scripts.items():
        path.write_text("#!/bin/bash\nset -euo pipefail\n" + body + "\n")
        path.chmod(0o755)
    config = tmp_path / "kvm.env"
    config.write_text(f'''KVM_ATTEMPTS={shlex.quote(str(attempts))}
HARNESS_JOBS={shlex.quote(str(jobs))}
HARDWARE_PYTHON={shlex.quote(sys.executable)}
KVM_PREPARED_GUEST={guest}
KVM_PREPARED_GUEST_UUID=fixture-uuid
''')

    def run():
        return subprocess.run(["bash", str(entry), "overnight"],
                              env=dict(os.environ, KVM_DEPLOYMENT_ENV=str(config), PATH=f"{tools}:{os.environ['PATH']}"),
                              capture_output=True, text=True, timeout=20, check=False)

    return tmp_path, config, run


@pytest.mark.parametrize("failure", [None, "admission", "uuid", "lease", "reservation", "reserve", "cleanup-report"])
def test_kvm_prepared_entry_admission_transfer_and_reserve(kvm_entry, failure):
    root, config, run = kvm_entry
    if failure == "admission":
        (root / "free-kib").write_text("7340031")
    elif failure == "uuid":
        (root / "uuid").write_text("different-fixture")
    elif failure == "lease":
        (root / "pool/lease").write_text("sy-foreign\n")
    elif failure == "reservation":
        (root / "pool/domain").write_text("sy-prepared-fixture\nsy-foreign\n")
    elif failure == "reserve":
        (root / "exhaust-disk").touch()
    elif failure == "cleanup-report":
        fetch = root / "jobs/ssh_fetch.sh"
        response = json.loads(shlex.split(fetch.read_text().splitlines()[-1])[1].removeprefix("HARNESS_JSON:"))
        record = json.loads(base64.b64decode(response["content_b64"]))
        record["sections"][0]["cleanup"] = "failed"
        data = json.dumps(record).encode()
        response.update(content_b64=base64.b64encode(data).decode(), sha256=hashlib.sha256(data).hexdigest())
        fetch.write_text("#!/bin/bash\necho " + shlex.quote("HARNESS_JSON:" + json.dumps(response)))
    result = run()
    assert (result.returncode == 0) == (failure is None), result.stdout + result.stderr
    finish = json.loads((root / "finish.json").read_bytes())
    assert not (root / "provision-args").exists()
    assert not (root / "teardown-called").exists()
    assert (root / "pool/lease").exists()
    assert finish["--cleanup"] == ("failed" if failure in {"reserve", "cleanup-report"} else "verified")
    if failure == "admission":
        assert not (root / "selection-args.json").exists()
    if failure in {None, "reserve"}:
        assert json.loads((root / "selection-args.json").read_bytes()) == [
            "--platform", "linux-amd64", "--output", str(root / "attempts" / ("a" * 32) / "inputs"), "--download-guest-archive"]
        assert {file.name for file in (root / "copied").iterdir()} == {
            "selection.json", "safeyolo-linux-amd64-production.tar.gz", "guest.tar.zst", "controller.bundle"}
        assert (root / "copied/guest.tar.zst").read_bytes() == b"guest-bytes"
        command = (root / "remote-command").read_text()
        subprocess.run(["bash", "-n"], input=command, text=True, check=True)
        assert "inputs.tar" not in command and "--section" not in command
    if failure == "reserve":
        assert not (root / "execution-finished").exists()
        assert "/runner.json" in (root / "ssh-calls").read_text()
        observation = json.loads(next((root / "attempts").glob("*/space-failure-private.json")).read_bytes())
        assert observation["available_kib"] == 5242879 and observation["minimum_kib"] == 5242880


def test_kvm_fresh_entry_uses_small_profile_and_exact_owner_cleanup(kvm_entry):
    root, config, run = kvm_entry
    (root / "pool/lease").unlink()
    (root / "pool/domain").write_text("")
    with config.open("a") as stream:
        stream.write("KVM_PREPARED_GUEST=\n")
    result = run()
    assert result.returncode == 0, result.stdout + result.stderr
    arguments = (root / "provision-args").read_text()
    assert "--flavor bare" in arguments
    assert "--vcpus 2 --mem 4096 --disk 90" in arguments
    assert (root / "teardown-called").exists()
    assert not (root / "pool/lease").exists()


def test_kvm_prepared_entry_preserves_an_existing_reservation(kvm_entry):
    root, _, run = kvm_entry
    marker = root / "attempts/.kvm.lock"
    marker.write_text("b" * 32 + "\n")
    with (root / "pool/provision.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = run()
    assert result.returncode != 0
    assert marker.read_text() == "b" * 32 + "\n"
    assert not list((root / "copied").iterdir())
    assert not (root / "teardown-called").exists()
    assert (root / "pool/lease").read_text() == "sy-prepared-fixture\n"


@pytest.mark.parametrize("cleanup", ["failed", "unverified", "verified"])
@pytest.mark.parametrize("stale_uuid_attempt", [False, True])
def test_kvm_prepared_entry_retains_previous_cleanup_hold(kvm_entry, cleanup, stale_uuid_attempt):
    root, config, run = kvm_entry
    previous = root / "attempts" / ("b" * 32)
    previous.mkdir()
    (previous / "guest-uuid").write_text("fixture-uuid\n")
    (previous / "attempt.json").write_text(json.dumps({"cleanup": cleanup}))
    marker = root / "attempts/.kvm.lock"
    marker.write_text("b" * 32 + "\n")
    if stale_uuid_attempt:
        valid_config = config.read_text()
        config.write_text(valid_config.replace("UUID=fixture-uuid", "UUID=stale-uuid"))
        rejected = run()
        assert rejected.returncode == 2, rejected.stdout + rejected.stderr
        assert marker.read_text() == "b" * 32 + "\n"
        assert not (root / "remote-command").exists()
        assert not (root / "teardown-called").exists()
        assert (root / "pool/lease").read_text() == "sy-prepared-fixture\n"
        config.write_text(valid_config)
    result = run()
    assert (result.returncode == 0) == (cleanup == "verified"), result.stdout + result.stderr
    if cleanup != "verified":
        assert marker.read_text() == "b" * 32 + "\n"
        assert not list((root / "copied").iterdir())
        assert not (root / "teardown-called").exists()


@pytest.mark.skipif(sys.platform != "linux", reason="The KVM runner uses Linux process births")
@pytest.mark.parametrize("matching_birth", [False, True])
def test_kvm_forced_stop_checks_real_process_birth(tmp_path, matching_birth):
    wrapper = (ROOT / "tests/blackbox/hardware/run-kvm.sh").read_text()
    stop = wrapper[wrapper.index("stop_prepared_attempt() {"):wrapper.index("cleanup_guest() {")]
    owned = subprocess.Popen(["sleep", "60"], start_new_session=True)
    foreign = subprocess.Popen(["sleep", "60"], start_new_session=True)
    try:
        birth = Path(f"/proc/{owned.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        (tmp_path / "runner.json").write_text(json.dumps({"pid": owned.pid, "birth": birth if matching_birth else "stale"}))
        command = f'''set -euo pipefail
work={shlex.quote(str(tmp_path))}
ip=fixture
harness_ssh() {{ shift; "$@"; }}
{stop}
stop_prepared_attempt
'''
        result = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=10, check=False)
        assert (result.returncode == 0) == matching_birth, result.stderr
        if matching_birth:
            assert owned.wait(timeout=2) == -15
        else:
            assert owned.poll() is None
            assert "no signal sent" in result.stderr
        assert foreign.poll() is None
    finally:
        for child in (owned, foreign):
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)
