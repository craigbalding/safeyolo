#!/bin/bash
set -euo pipefail
# shellcheck source=fixture.sh
source "$(dirname "${BASH_SOURCE[0]}")/fixture.sh"
id=$(sy agent status "$agent" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["agent_id"])')
grant=$(approve "$(printf '{"target":{"kind":"sandbox_workload","agent_id":"%s"},"ttl_seconds":300}' "$id")" "$agent ($id) runtime state" | tail -1)
guest GET "/operator-actions/$grant/sandbox_workload_state" > sandbox.json
guest GET "/operator-actions/$grant/workload_processes" > denied.json && exit 1
python3 - "$id" "$grant" <<'PY'
import json,os,pathlib,sys
id,grant=sys.argv[1:]
read=json.load(open("sandbox.json"))["observation"]
assert set(read)=={"agent_id","agent","backend","state","control_state","backend_state"},read
assert read["agent_id"]==id and read["agent"]==os.environ.get("SAFEYOLO_TEST_AGENT","triageroot") and read["backend"]=="gvisor",read
assert read["state"] in ("running","starting") and read["backend_state"]=="running",read
assert "error" in json.load(open("denied.json"))
entries=[json.loads(line) for line in (pathlib.Path(os.environ["SAFEYOLO_INSTANCE_DIR"])/"logs/audit.jsonl").read_text().splitlines()]
reads=[entry["details"] for entry in entries if entry["event"]=="agent.host_inspection_read" and entry["details"]["approval_id"]==grant]
assert len(reads)==1 and reads[0]["view"]=="sandbox_workload_state" and "observation" not in reads[0],reads
print("Native gVisor state returned for the exact approved sandbox, without backend control data")
PY
