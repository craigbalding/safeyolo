#!/bin/bash
# Shared code for fixtures that temporarily configure the disposable VM.
if [[ "${SAFEYOLO_DISPOSABLE_VM:-}" != 1 ]]; then
    printf '%s\n' 'Refusing to run outside an explicitly selected disposable VM.' >&2
    exit 2
fi
export LC_ALL=C
export SAFEYOLO_INSTANCE_DIR="${SAFEYOLO_INSTANCE_DIR:-$HOME/job-instance}"
SY="$SAFEYOLO_INSTANCE_DIR/bin/safeyolo"
agent="${SAFEYOLO_TEST_AGENT:-triageroot}"
sy() { "$SY" --instance-dir "$SAFEYOLO_INSTANCE_DIR" "$@"; }
guest() {
    local method=$1 route=$2 payload
    payload=$(printf '%s' "${3:-}" | base64 -w0)
    sy agent shell "$agent" -c "(
        agent_token=\$(cat /app/agent_token) || exit
        printf 'Authorization: Bearer %s\\n' \"\$agent_token\" |
            curl --fail-with-body --max-time 25 -sS -X '$method' --header @- -H 'Content-Type: application/json' $([ "$method" != POST ] || echo '--data-binary @/dev/fd/3') 'http://_safeyolo.proxy.internal$route' 3<<SAFEYOLO_REQUEST_BODY
\$(printf '%s' '$payload' | base64 -d)
SAFEYOLO_REQUEST_BODY
    )"
}
run=$(mktemp -d "$HOME/triage.XXXXXX")
cd "$run"
approve() {
    local parameters=$1 SHOWN_TARGET=$2 option=${3:-once} approval
    local pending="pending-$RANDOM.json"
    guest POST /operator-actions "$(printf '{"action_id":"host.inspect","parameters":%s}' "$parameters")" > "$pending" || return
    approval=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["status"]=="pending_approval",d; print(d["approval_id"])' "$pending") || return
    if [[ "${SAFEYOLO_CHECK_WATCH:-0}" == 1 ]]; then
        sy watch --once > "watch-$approval.txt" || return
        grep -Fq -- "$SHOWN_TARGET" "watch-$approval.txt" || return
        grep -Fq -- "${SAFEYOLO_EXPECT_TTL:-5 minutes}" "watch-$approval.txt" || return
        if [[ -n "${SAFEYOLO_EXPECT_BUDGET:-}" ]]; then
            grep -Fq -- "$SAFEYOLO_EXPECT_BUDGET" "watch-$approval.txt" || return
        fi
    fi
SAFEYOLO_EXPECT_TTL="${SAFEYOLO_EXPECT_TTL:-5 minutes}" python3 - "$approval" "$SHOWN_TARGET" "$option" <<'PY' || return
import json,os,pathlib,sys,urllib.request
approval,subject,option=sys.argv[1:]
root=pathlib.Path(os.environ["SAFEYOLO_INSTANCE_DIR"])
port=json.loads((root/"data/ready.json").read_text())["admin_port"]
token=(root/"data/admin_token").read_text().strip()
headers={"Authorization":f"Bearer {token}","Content-Type":"application/json"}
base=f"http://127.0.0.1:{port}/admin/approvals"
with urllib.request.urlopen(urllib.request.Request(base,headers=headers)) as result:
    view=next(item for item in json.load(result)["approvals"] if item["approval_id"]==approval)
    assert subject in view["summary"] and os.environ["SAFEYOLO_EXPECT_TTL"] in view["summary"], view
    assert os.environ.get("SAFEYOLO_EXPECT_BUDGET","") in view["summary"], view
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
    printf '%s\n' "$approval"
}
