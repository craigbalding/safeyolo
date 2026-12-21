#!/bin/bash
set -euo pipefail
# shellcheck source=fixture.sh
source "$(dirname "${BASH_SOURCE[0]}")/fixture.sh"
export SAFEYOLO_EXPECT_TTL="10 minutes"
fixture="${SAFEYOLO_DOCKER_FIXTURE_DIR:-$HOME/sy-docker-lab}"
daemon="sy-docker-${run##*.}.service"
data="/var/tmp/sy-docker-${run##*.}"
execroot="/run/sy-docker-${run##*.}"
cd "$run"
test ! -e /run/docker.sock
test ! -e /usr/bin/docker
guest POST /operator-actions '{"action_id":"host.inspect","parameters":{"target":{"kind":"docker_workload","id":"0000000000000000000000000000000000000000000000000000000000000000"}}}' > unavailable.json && exit 1
python3 - <<'UNAVAILABLE'
import json
view = json.load(open("unavailable.json"))
assert view["status"] == "unavailable" and "approval_id" not in view, view
UNAVAILABLE
sudo -n install -m 0755 "$fixture/docker" /usr/bin/docker
cleanup() {
    sudo -n systemctl stop "$daemon" 2>/dev/null || true
    sudo -n rm -f /usr/bin/docker
    if [[ -S /run/docker.sock ]]; then sudo -n rm -f /run/docker.sock; fi
    sudo -n rm -rf -- "$data" "$execroot"
}
trap cleanup EXIT
sudo -n systemd-run --quiet --unit="$daemon" --setenv=PATH="$fixture:/usr/sbin:/usr/bin:/sbin:/bin" \
    "$fixture/dockerd" --host unix:///run/docker.sock --group "$(id -gn)" \
    --pidfile "$execroot/dockerd.pid" --data-root "$data" --exec-root "$execroot" \
    --storage-driver vfs --bridge none --iptables=false --ip6tables=false --ip-forward=false --ip-masq=false \
    --userland-proxy=false
for attempt in {1..35}; do
    if docker version --format '{{.Server.Version}}' >/dev/null 2>&1; then break; fi
    if [[ "$attempt" = 35 ]]; then sudo -n journalctl -u "$daemon" --no-pager -n 25; exit 1; fi
    sleep 2
done
docker import "$fixture/image.tar" sy-test-workload:fixture >/dev/null
id=$(docker run --user "$(id -u):$(id -g)" --network none --restart on-failure:1 -d sy-test-workload:fixture /probe)
for attempt in {1..30}; do
    state=$(docker inspect --format '{{.RestartCount}} {{.State.Running}}' "$id")
    [[ "$state" = '1 true' ]] && break
    sleep 1
done
grant=$(approve "$(printf '{"target":{"kind":"docker_workload","id":"%s"},"ttl_seconds":600}' "$id")" 'runtime state, restarts' | tail -1)
guest GET "/operator-actions/$grant/docker_workload_state" > running.json
guest GET "/operator-actions/$grant/docker_workload_processes" > processes.json
guest GET "/operator-actions/$grant/workload_state" > denied.json && exit 1
docker kill --signal USR1 "$id" >/dev/null
for attempt in {1..20}; do
    [[ $(docker inspect --format '{{.State.Status}}' "$id") == exited ]] && break
    sleep 1
done
guest GET "/operator-actions/$grant/docker_workload_state" > exited.json
python3 - "$id" <<'PY'
import json,sys
def obs(name): return json.load(open(name+".json"))["observation"]
running,exited=obs("running"),obs("exited")
assert running["container_id"]==sys.argv[1]
assert running["state"]=="running" and running["restart_count"]==1,running
assert running["last_exit_code"]==6 and running["last_exit_source"]=="docker_recent_events",running
assert exited["state"]=="exited" and exited["last_exit_code"]==7,exited
assert any(listener["port"]==18883 for process in obs("processes")["processes"] for listener in process["listeners"]),obs("processes")
assert "error" in json.load(open("denied.json"))
print("One Docker approval verified native state, restart count, previous and current exits, and a live listener")
PY
