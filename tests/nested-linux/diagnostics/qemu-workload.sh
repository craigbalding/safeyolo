#!/bin/bash
set -euo pipefail
# shellcheck source=fixture.sh
source "$(dirname "${BASH_SOURCE[0]}")/fixture.sh"
export SAFEYOLO_EXPECT_TTL="10 minutes"
name="sy-qemu-${run##*.}"
unit="$name.service"
socket="/run/$name/qmp.sock"
fixture="${SAFEYOLO_QEMU_FIXTURE_DIR:-$HOME/sy-nested-vm}"
fake_pid=
cleanup() {
    if [[ -n "$fake_pid" ]]; then kill "$fake_pid" 2>/dev/null || true; fi
    sudo -n systemctl stop "$unit" 2>/dev/null || true
}
trap cleanup EXIT
sudo -n systemd-run --quiet --uid="$(id -u)" --unit="$unit" \
    --property="RuntimeDirectory=$name" --property=RuntimeDirectoryMode=0700 \
    --property=Restart=on-failure --property=RestartSec=1s --property=RemainAfterExit=yes \
    --setenv=LD_LIBRARY_PATH="$fixture/lib" --setenv=QEMU_MODULE_DIR="$fixture/lib/qemu" \
    "$fixture/bin/qemu-system-x86_64" \
    -L "$fixture/firmware" -machine q35,accel=tcg -m 128 -display none -nodefaults -S \
    -qmp "unix:$socket,server=on,wait=off"
ready() {
    for attempt in {1..20}; do
        if [[ -S "$socket" ]] && [[ $(systemctl show "$unit" -p MainPID --value) != 0 ]]; then return; fi
        sleep 1
    done
    return 1
}
ready
qmp() {
python3 - "$socket" "$1" <<'PY'
import json,socket,sys
with socket.socket(socket.AF_UNIX) as connection:
    connection.settimeout(4)
    connection.connect(sys.argv[1])
    with connection.makefile("rwb") as stream:
        assert "QMP" in json.loads(stream.readline())
        for op in ("qmp_capabilities",sys.argv[2]):
            stream.write(json.dumps({"execute":op}).encode()+b"\r\n")
            stream.flush()
            for line in stream:
                item=json.loads(line)
                if "event" in item: continue
                assert "return" in item,item
                break
PY
}
grant=$(approve "$(printf '{"target":{"kind":"vm_workload","unit":"%s"},"ttl_seconds":600}' "$unit")" 'QEMU state' | tail -1)
guest GET "/operator-actions/$grant/vm_workload_state" > paused.json
qmp cont
guest GET "/operator-actions/$grant/vm_workload_state" > running.json
mv "$socket" "$socket.original"
python3 - "$socket" <<'PY' &
import pathlib,socket,sys
with socket.socket(socket.AF_UNIX) as server:
    server.bind(sys.argv[1])
    server.listen(1)
    server.settimeout(90)
    peer,_=server.accept()
    with peer:
        peer.settimeout(5)
        first=peer.recv(100)
        pathlib.Path("unexpected-qmp-request").write_bytes(first)
PY
fake_pid=$!
for attempt in {1..10}; do [[ -S "$socket" ]] && break; sleep 1; done
guest GET "/operator-actions/$grant/vm_workload_state" > wrong-peer.json && exit 1
kill "$fake_pid" 2>/dev/null || true
wait "$fake_pid" 2>/dev/null || true
fake_pid=
rm -f -- "$socket"
mv "$socket.original" "$socket"
old=$(systemctl show "$unit" -p MainPID --value)
sudo -n systemctl kill --kill-whom=main --signal=KILL "$unit"
for attempt in {1..20}; do
    new=$(systemctl show "$unit" -p MainPID --value)
    [[ "$new" != "$old" && "$new" != 0 ]] && break
    sleep 1
done
ready
guest GET "/operator-actions/$grant/vm_workload_state" > restarted.json
qmp quit
for attempt in {1..20}; do
    [[ $(systemctl show "$unit" -p MainPID --value) = 0 ]] && break
    sleep 1
done
guest GET "/operator-actions/$grant/vm_workload_state" > exited.json
python3 - "$unit" <<'PY'
import json,os,pathlib,sys
def load(name): return json.load(open(name+".json"))
def obs(name): return load(name)["observation"]
paused,running,restarted,exited=map(obs,("paused","running","restarted","exited"))
assert paused["qemu"]=={"state":"prelaunch","running":False},paused
assert running["qemu"]=={"state":"running","running":True},running
assert running["supervisor"]["unit"]==sys.argv[1]
assert restarted["supervisor"]["main_pid"]!=running["supervisor"]["main_pid"]
assert restarted["supervisor"]["automatic_restarts"]==1,restarted
assert exited["qemu"] is None and exited["supervisor"]["recorded_main_exit_status"]==0,exited
assert "does not belong" in load("wrong-peer")["error"],load("wrong-peer")
assert not pathlib.Path("unexpected-qmp-request").exists() or not pathlib.Path("unexpected-qmp-request").read_bytes()
print("One VM approval verified native QEMU state, supervisor restart and exit, and foreign socket refusal")
PY
