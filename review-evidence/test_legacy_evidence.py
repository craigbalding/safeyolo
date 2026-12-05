"""Measure both miss namespaces via a real native client, isolated current config and audit history."""
import json
import statistics
import time

from tests.proxy_contracts.test_project_adoption import instance

def test_time_misses_with_more_unrelated_audit(instance):
    path = instance.root / "audit.jsonl"
    counts = [0, 400, 4000]
    prior = 0
    for total in counts:
        with path.open("a") as out:
            for i in range(prior,total):
                row={"schema_version":2,"ts":"2026-03-01T10:00:00Z","kind":"ops","event":"ops.test_observation","severity":"low","agent":"other","summary":"Unrelated observation","request_id":f"req-i-{i}","details":{}}
                out.write(json.dumps(row)+"\n")
        prior=total
        for prefix in ["req-","apr-"]:
            durations=[]
            for _ in range(3):
                start=time.monotonic()
                result=instance.cli("approvals","show",prefix+"f"*32)
                durations.append((time.monotonic()-start)*1000)
                assert result.returncode!=0 and "approval unavailable" in (result.stdout+result.stderr).lower(),(result.stdout,result.stderr)
            print(f"MISS rows={total} prefix={prefix} median_ms={statistics.median(durations):.2f}",flush=True)
