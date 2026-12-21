#!/bin/bash
set -euo pipefail
# shellcheck source=fixture.sh
source "$(dirname "${BASH_SOURCE[0]}")/fixture.sh"
mode=${1:-one_off}
case "$mode" in
    one_off) option=diagnostic_one_off ;;
    timed) option=once ;;
    standing) option=diagnostic_standing ;;
    *) exit 2 ;;
esac
request=$(python3 - "$mode" <<'PY'
import json,sys
mode=sys.argv[1]
parameters={"grant":{"mode":mode,"calls":2}}
if mode!="standing":
    parameters["ttl_seconds"]=120
print(json.dumps({"action_id":"host.health","reason":"Verify scoped observation budget","parameters":parameters}))
PY
)
guest POST /operator-actions "$request" > pending.json
approval=$(python3 -c 'import json; d=json.load(open("pending.json")); assert d["status"]=="pending_approval",d; print(d["approval_id"])')
python3 - "$approval" "$option" <<'PY'
import json,os,pathlib,sys,urllib.request
approval,option=sys.argv[1:]
root=pathlib.Path(os.environ["SAFEYOLO_INSTANCE_DIR"])
port=json.loads((root/"data/ready.json").read_text())["admin_port"]
token=(root/"data/admin_token").read_text().strip()
headers={"Authorization":f"Bearer {token}","Content-Type":"application/json"}
base=f"http://127.0.0.1:{port}/admin/approvals"
with urllib.request.urlopen(urllib.request.Request(base,headers=headers)) as result:
    view=next(item for item in json.load(result)["approvals"] if item["approval_id"]==approval)
    assert "host capacity" in view["summary"] and "2 calls" in view["summary"], view
    assert view["options"][0]["id"]==option and view["options"][0]["status"]=="available",view
with urllib.request.urlopen(urllib.request.Request(base.replace("/approvals", "/instance"),headers=headers)) as result:
    assert json.load(result)["safeyolo_instance_id"]==view["action"]["instance_id"]
with urllib.request.urlopen(urllib.request.Request(f"{base}/{approval}",headers=headers)) as result:
    fresh=json.load(result)
fields=["approval_id","request_id","agent","host","status","action","options","approval","authority",
        "summary","details","default_option","review_content","observed_policy_state","authority_digest",
        "assessment","assessment_changed","guidance","reviewed_inputs_match_current","result"]
assert {key:view[key] for key in fields if key in view}=={key:fresh[key] for key in fields if key in fresh}
req=urllib.request.Request(f"{base}/{approval}",data=json.dumps({"decision":"approve","option":option}).encode(),headers=headers)
with urllib.request.urlopen(req,timeout=60) as result:
    decision=json.load(result)
    assert decision["status"]=="approved" and decision["result"]["status"]=="triage_granted",decision
    assert decision["approval_id"]==approval and decision["request_id"]==view["request_id"],decision
    print("Approved using Commander Admin API payload")
PY
if [[ "$mode" = standing ]]; then
    if [[ "${2:-}" = restart ]]; then
        run_id() { python3 -c 'import json,os,pathlib; print(json.loads((pathlib.Path(os.environ["SAFEYOLO_INSTANCE_DIR"])/"agents"/os.environ.get("SAFEYOLO_TEST_AGENT","triageroot")/"runtime.json").read_text())["run_id"])'; }
        original=$(run_id)
        guest GET "/operator-actions/$approval/capacity" > before-restart.json
        sy agent stop "$agent"
        sy agent start "$agent" --sandbox-only
        test "$(run_id)" != "$original"
    fi
    guest GET /operator-actions > discovery.json
    python3 - "$approval" <<'PY'
import json,sys
assert any(grant["approval_id"]==sys.argv[1] for grant in json.load(open("discovery.json"))["standing_diagnostic_grants"])
PY
fi
guest GET "/operator-actions/$approval/logs" > out-of-scope.json && exit 1
if [[ "$mode" = standing && "${2:-}" = restart ]]; then
    cp before-restart.json read1.json
    guest GET "/operator-actions/$approval/contributors" > read2.json
else
    guest GET "/operator-actions/$approval/capacity" > read1.json &
    first=$!
    guest GET "/operator-actions/$approval/contributors" > read2.json &
    second=$!
    wait "$first"
    wait "$second"
fi
guest GET "/operator-actions/$approval/capacity" > exhausted.json && exit 1
python3 - "$mode" <<'PY'
import json,sys
entries=[json.load(open(name)) for name in ("read1.json","read2.json")]
assert sorted(entry["remaining_calls"] for entry in entries)==[0,1],entries
assert all((entry["expires_at"] is None)==(sys.argv[1]=="standing") for entry in entries),entries
assert "budget exhausted" in json.load(open("exhausted.json"))["error"]
print(f"{sys.argv[1]} approval: two distinct reads, then denied at the shared call limit")
PY
