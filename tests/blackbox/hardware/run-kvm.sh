#!/bin/bash
# Independent devstack/rundeck entry; only retained artifacts enter the guest.
# Ownership/lease teardown is reused from #889 source 4fc6e11c.
set -euo pipefail
umask 077
trusted=$(cd -- "$(dirname -- "$0")/../../.." && pwd -P)
source "${KVM_DEPLOYMENT_ENV:-/etc/safeyolo-hardware/kvm.env}"
python=${HARDWARE_PYTHON:-python3}
root=${KVM_ATTEMPTS:-/var/lib/rundeck/harness/evidence/issue889}
jobs=${HARNESS_JOBS:-/var/lib/rundeck/harness/jobs}
publisher=$trusted/tests/blackbox/hardware/publish_results.py
source "$jobs/_common.sh"
action=${1:-}; shift || true
selection=()
if [[ $action = overnight || $action = on-demand ]]; then
    if [[ $action = overnight ]]; then [[ $# = 0 ]];
    else
        [[ $# = 2 && $1 =~ ^[0-9]+$ && $2 =~ ^sha256:[0-9a-f]{64}$ ]]
        selection=(--host-run "$1" --guest-index "$2")
    fi
    attempt=$("$python" "$publisher" begin --instance-dir "$root" --lane kvm --trigger "$action")
else
    [[ $action = reconcile && $# = 1 ]] || { echo 'Usage: run-kvm.sh overnight | on-demand HOST_RUN GUEST_INDEX | reconcile ATTEMPT' >&2; exit 64; }
    attempt=$(cd -- "$1" && pwd -P)
fi
printf 'Attempt: %s\n' "$attempt"
test "$(dirname "$attempt")" = "$(cd -- "$root" && pwd -P)"
run_id=$(jq -er .run_id "$attempt/attempt.json")
[[ $run_id =~ ^[0-9a-f]{32}$ && $(basename "$attempt") = "$run_id" ]]
owner=issue889-$run_id
prepared=${KVM_PREPARED_GUEST:-}
work=/home/agent/$owner
remote_started=0
forced_stop=0
space_paths=("$attempt" "$POOL_DIR")
disk_paths=()

check_space() {
    local minimum=$1 path available allocated_bytes=unknown
    if [[ ${#disk_paths[@]} != 0 ]]; then
        allocated_bytes=$(du -B1 -- "${disk_paths[@]}" | awk '{total += $1} END {print total}') || return
    fi
    for path in "${space_paths[@]}"; do
        available=$(df -Pk "$path" | awk 'NR==2 {print $4}') || return
        [[ $available =~ ^[0-9]+$ ]] || return 2
        printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$stage" "$path" "$available" "$allocated_bytes" >> "$attempt/space-private.tsv" || return
        if (( available < minimum )); then
            printf 'Insufficient space at %s: %s KiB free; %s KiB required.\n' "$path" "$available" "$minimum" >&2
            if [[ ! -e $attempt/space-failure-private.json ]]; then
                jq -n --arg stage "$stage" --arg path "$path" --argjson available "$available" --argjson minimum "$minimum" \
                    '{stage:$stage,path:$path,available_kib:$available,minimum_kib:$minimum}' > "$attempt/space-failure-private.json"
            fi
            return 2
        fi
    done
}

stop_prepared_attempt() {
    # The private record binds this shell session to its Linux process birth.
    # A forced stop is never sufficient evidence of installed-agent cleanup.
    harness_ssh "$ip" python3 - "$work/runner.json" <<'PY'
import json, os, signal, sys, time
from pathlib import Path
record = json.loads(Path(sys.argv[1]).read_text())
pid = record["pid"]
stat = Path(f"/proc/{pid}/stat")
try:
    birth = stat.read_text().rsplit(")", 1)[1].split()[19]
except FileNotFoundError:
    sys.exit(0)
if birth != record["birth"] or os.getpgid(pid) != pid:
    raise SystemExit("Runner birth or session changed; no signal sent")
os.killpg(pid, signal.SIGTERM)
time.sleep(5)
# A surviving original group keeps this PGID allocated. Send KILL only while
# that same leader birth remains observable. Otherwise retain uncertainty.
try:
    birth = stat.read_text().rsplit(")", 1)[1].split()[19]
except FileNotFoundError:
    sys.exit(0)
if birth == record["birth"] and os.getpgid(pid) == pid:
    os.killpg(pid, signal.SIGKILL)
PY
}

cleanup_guest() {
    acquire_provision_lock || return
    local names leased='' guest='' paths
    names=$(virsh -c qemu:///system list --all --name) || return
    if [[ -f $(guest_lease_path) ]]; then IFS= read -r leased < "$(guest_lease_path)" || return; fi
    if [[ -f $attempt/guest-name ]]; then guest=$(cat "$attempt/guest-name"); fi
    if [[ $leased = sy-"$owner"-* ]]; then
        [[ -z $guest || $guest = "$leased" ]] || return 2
        guest=$leased
    fi
    if [[ -z $guest ]]; then
        # Provision can fail before its final receipt. Its early lease is
        # authoritative; without one, require exact-attempt absence.
        if printf '%s\n' "$names" | grep -F "sy-$owner-" >/dev/null; then return 2; fi
        local files=("$POOL_DIR/sy-$owner-"*.qcow2 "$POOL_DIR/sy-$owner-"*-seed.iso)
        for path in "${files[@]}"; do [[ ! -e $path && ! -L $path ]] || return 2; done
        return 0
    fi
    [[ $guest = sy-"$owner"-* ]] || return 2
    printf '%s\n' "$guest" > "$attempt/guest-name"
    if printf '%s\n' "$names" | grep -Fxq "$guest"; then
        paths=$(virsh -c qemu:///system domblklist "$guest" --details) || return
        while read -r type device target path; do
            [[ $type = file ]] || continue
            [[ $path = "$POOL_DIR/$guest.qcow2" || $path = "$POOL_DIR/$guest-seed.iso" ]] || return 2
        done <<< "$paths"
        if [[ $action = reconcile ]]; then
            # Stale reclamation is permitted only for an inactive exact owner.
            test "$(virsh -c qemu:///system domstate "$guest")" = 'shut off' || return 2
        fi
    fi
    # Provision may fail before its final receipt. Preserve the last allocated
    # bytes after resolving its early exact-owner lease, before removing files.
    for path in "$POOL_DIR/$guest.qcow2" "$POOL_DIR/$guest-seed.iso"; do
        if [[ -f $path && ! -L $path ]]; then
            du -B1 -- "$path" >> "$attempt/cleanup-space-private.log" || return
        fi
    done
    bash "$jobs/teardown.sh" "$guest" > "$attempt/teardown-private.log" 2>&1 || return
    names=$(virsh -c qemu:///system list --all --name) || return
    if printf '%s\n' "$names" | grep -Fxq "$guest"; then return 2; fi
    [[ ! -e $POOL_DIR/$guest.qcow2 && ! -L $POOL_DIR/$guest.qcow2
       && ! -e $POOL_DIR/$guest-seed.iso && ! -L $POOL_DIR/$guest-seed.iso ]] || return 2
    if [[ -f $(guest_lease_path) ]]; then
        IFS= read -r leased < "$(guest_lease_path)" || return
        [[ $leased != "$guest" ]] || return 2
    fi
}

if [[ $action = reconcile ]]; then
    exec 9<>"$root/.kvm.lock"
    flock -n 9
    cleanup_guest
    echo 'Exact owned inactive guest, disk, seed and lease are absent. Original result is retained.'
    exit 0
fi
status=2; stage=selection; allocated=0; cleanup=verified
finish() {
    trap - EXIT HUP INT TERM
    if [[ -n $prepared && $remote_started = 1 ]]; then
        cleanup=failed
        if [[ $forced_stop = 0 && $stage = complete ]]; then
            if "$python" - "$trusted" "$attempt/reports" > "$attempt/cleanup-private.log" 2>&1 <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from tests.blackbox.hardware.publish_results import read_json, SECTIONS
record = read_json(Path(sys.argv[2]) / "guest/installed-sections.json")
if ([row["section"] for row in record["sections"]] != list(SECTIONS["kvm"])
        or any(row["cleanup"] != "stopped" for row in record["sections"])):
    raise ValueError("Every KVM section must retain verified cleanup")
PY
            then
                if harness_ssh "$ip" python3 - <<'PY'
import socket
for port in (8180, 9190, 8181, 18080, 18443, 19999):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", port))
PY
                then cleanup=verified; fi
            fi
        else
            stop_prepared_attempt > "$attempt/stop-private.log" 2>&1 || true
        fi
        [[ $cleanup = verified ]] || { status=2; stage=cleanup; }
    fi
    if [[ $allocated = 1 ]]; then
        cleanup=failed
        if cleanup_guest; then cleanup=verified; else status=2; stage=cleanup; fi
    fi
    options=(--attempt "$attempt" --exit "$status" --cleanup "$cleanup" --stage "$stage")
    if [[ -d $attempt/reports ]]; then options+=(--reports "$attempt/reports"); fi
    if "$python" "$publisher" finish "${options[@]}"; then :; else status=2; fi
    printf '%s\n' "$status" > "$attempt/exit"
    exit "$status"
}
trap finish EXIT
touch "$root/.kvm.lock"
exec 9<>"$root/.kvm.lock"
flock -n 9
if [[ -n $prepared ]]; then
    previous=$(cat "$root/.kvm.lock")
    if [[ $previous =~ ^[0-9a-f]{32}$ && -f $root/$previous/guest-uuid ]]; then
        if [[ $(cat "$root/$previous/guest-uuid") = "${KVM_PREPARED_GUEST_UUID:-}" ]]; then
            test "$(jq -er .cleanup "$root/$previous/attempt.json")" = verified || {
                echo "Prepared guest cleanup remains unverified in $root/$previous; preserve its reservation." >&2
                exit 2
            }
        fi
    fi
fi
cancelled=0
trap 'cancelled=129' HUP
trap 'cancelled=130' INT
trap 'cancelled=143' TERM
wait_child() {
    local child=$1
    while jobs -pr | grep -Fxq "$child"; do
        if [[ $cancelled != 0 ]] || ! check_space 5242880; then
            forced_stop=1
            kill -TERM -- -"$child" 2>/dev/null || true
            sleep 1
            kill -KILL -- -"$child" 2>/dev/null || true
            wait "$child" 2>/dev/null || true
            if [[ $cancelled != 0 ]]; then return "$cancelled"; fi
            return 2
        fi
        sleep 1
    done
    wait "$child"
}
stage=preflight
check_space 7340032
stage=selection
setsid "$python" "$trusted/scripts/select_blackbox_artifacts.py" --platform linux-amd64 \
    --output "$attempt/inputs" --download-guest-archive "${selection[@]}" 9>&- > "$attempt/selection-private.log" 2>&1 &
if wait_child $!; then :; else status=$?; exit "$status"; fi
if [[ $cancelled != 0 ]]; then status=$cancelled; stage=execution; exit "$status"; fi
controller=$(jq -er .controller_revision "$attempt/attempt.json")
input_digest=$(sha256sum "$attempt/inputs/selection.json" | cut -d' ' -f1)
stage=preflight
test "$(uname -s)" = Linux
test "$(nproc)" -ge 2
check_space 7340032
virsh -c qemu:///system domcapabilities --virttype kvm | grep -q '<domain>kvm</domain>'
bash "$jobs/list_guests.sh" > "$attempt/inventory-private.log"
if [[ -n $prepared ]]; then
    # Configuration delegates this exact prepared fixture. Hold the harness
    # lock and preserve its persistent lease and VM after the attempt.
    acquire_provision_lock
    guest=$prepared; ip=192.168.122.100
    test "$(virsh -c qemu:///system domuuid "$guest")" = "${KVM_PREPARED_GUEST_UUID:?Set the prepared guest UUID}"
    test "$(cat "$(guest_lease_path)")" = "$guest"
    test "$(virsh -c qemu:///system domstate "$guest")" = running
    test "$(active_scenario_guests sy-)" = "$guest"
else
    test "$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)" -ge 4194304
    stage=allocation; allocated=1
    # Virtual capacity is sparse and separate from the physical admission floor.
    setsid bash "$jobs/provision.sh" --scenario "$owner" --flavor bare --distro ubuntu \
        --reuse --vcpus 2 --mem 4096 --disk 90 9>&- > "$attempt/provision-private.log" 2>&1 &
    if wait_child $!; then :; else status=$?; exit "$status"; fi
    if [[ $cancelled != 0 ]]; then status=$cancelled; stage=execution; exit "$status"; fi
    receipt=$(sed -n 's/^HARNESS_JSON://p' "$attempt/provision-private.log" | tail -1)
    guest=$(jq -er .guest_name <<< "$receipt"); ip=$(jq -er .guest_ip <<< "$receipt")
    [[ $guest = sy-"$owner"-* && $ip = 192.168.122.100 ]]
fi
printf '%s\n' "$guest" > "$attempt/guest-name"
virsh -c qemu:///system domuuid "$guest" > "$attempt/guest-uuid"
virsh -c qemu:///system dumpxml "$guest" > "$attempt/guest-private.xml"
grep -q "<domain type='kvm'" "$attempt/guest-private.xml"
virsh -c qemu:///system domblklist "$guest" --details > "$attempt/disks-private.log"
while read -r type device target path; do
    if [[ $type = file && $device = disk ]]; then
        disk_paths+=("$path")
        space_paths+=("$path")
    fi
done < "$attempt/disks-private.log"
check_space 5242880
stage=transfer
# Keep the prior cleanup hold until this attempt has validated its guest.
printf '%s\n' "$run_id" > "$root/.kvm.lock"
git -C "$trusted" bundle create "$attempt/controller.bundle" HEAD
host_archive=$(jq -er .host.archive.name "$attempt/inputs/selection.json")
[[ $host_archive = safeyolo-linux-amd64-production.tar.gz ]]
harness_ssh "$ip" "umask 077; mkdir '$work'; mkdir '$work/inputs'"
for name in selection.json "$host_archive" guest.tar.zst; do
    check_space 5242880
    harness_scp_to "$ip" "$attempt/inputs/$name" "$work/inputs/$name"
done
harness_scp_to "$ip" "$attempt/controller.bundle" "$work/controller.bundle"
check_space 5242880
printf -v command 'set -euo pipefail
umask 077
work=%q
test_env=%q
prepared=%q
cd "$work"
df -Pk "$work"
trap '\''df -Pk "$work"'\'' EXIT
python3 -c '\''import json,os,sys; p=int(sys.argv[1]); json.dump({"pid":p,"birth":open(f"/proc/{p}/stat").read().rsplit(")",1)[1].split()[19]},open("runner.json","x"))'\'' "$$"
flock -n 7
mkdir source
git -C source init
git -C source fetch "$work/controller.bundle" HEAD
git -C source checkout --detach FETCH_HEAD
cd source
if [[ -n $test_env ]]; then
    cp -a --reflink=auto "$test_env" .venv
else
    uv sync --frozen --group dev --python 3.13
fi
if [[ -z $prepared ]]; then
    sudo -n apt-get update -qq
    sudo -n apt-get install -y -qq --no-install-recommends uidmap acl util-linux iproute2 openssh-server socat gcc libc6-dev
fi
df -Pk "$work"
test -c /dev/kvm
python3 -c '\''import socket; sockets=[]
for port in (8180,9190,8181,18080,18443,19999):
 s=socket.socket(); s.bind(("127.0.0.1",port)); sockets.append(s)'\''
if ! id -nG agent | tr " " "\n" | grep -Fxq kvm; then
    sudo -n usermod -aG kvm agent
fi
sudo -n -E -u agent -- /bin/bash -c %q kvm-runner %q %q %q
' \
    "$work" "${KVM_TEST_ENV:-}" "$prepared" \
    'set -euo pipefail
umask 022
.venv/bin/python -c "$1"
exec ./tests/blackbox/hardware/run-hardware-lane.sh "$PWD" "$2" kvm "${PWD%%/source}/inputs" "$3" "${PWD%%/source}/reports"
' \
    'import os,fcntl; assert os.geteuid()!=0; fd=os.open("/dev/kvm", os.O_RDWR); assert fcntl.ioctl(fd,0xAE00,0)==12; os.close(fd)' "$controller" "$input_digest"
stage=execution
if [[ $cancelled != 0 ]]; then status=$cancelled; exit "$status"; fi
# setsid makes the retained birth record the exact owned runner session.
printf -v command 'exec setsid /bin/bash -c %q 7>/home/agent/.issue889.lock' "$command"
remote_started=1
setsid bash "$jobs/ssh_exec.sh" "$ip" "$(printf '%s' "$command" | base64 -w0)" "${KVM_LANE_TIMEOUT:-7200}" 9>&- \
    > "$attempt/execution-private.log" 2>&1 &
if wait_child $!; then :; else status=$?; exit "$status"; fi
receipt=$(sed -n 's/^HARNESS_JSON://p' "$attempt/execution-private.log" | tail -1)
status=$(jq -er '.exit_code | select(type == "number" and . >= 0 and . <= 255)' <<< "$receipt")
test "$(jq -er '.timed_out | tostring' <<< "$receipt")" = false
stage=report
report_paths=$("$python" "$publisher" report-paths --lane kvm)
while IFS= read -r name; do
    mkdir -p "$attempt/reports/$(dirname "$name")"
    bash "$jobs/ssh_fetch.sh" "$ip" "$work/reports/$name" 8388608 > "$attempt/fetch-private.log"
    receipt=$(sed -n 's/^HARNESS_JSON://p' "$attempt/fetch-private.log" | tail -1)
    test "$(jq -er '.truncated | tostring' <<< "$receipt")" = false
    jq -er .content_b64 <<< "$receipt" | base64 -d > "$attempt/reports/$name"
    test "$(sha256sum "$attempt/reports/$name" | cut -d' ' -f1)" = "$(jq -er .sha256 <<< "$receipt")"
done <<< "$report_paths"
stage=complete
if [[ $cancelled != 0 ]]; then status=$cancelled; stage=execution; fi
exit "$status"
