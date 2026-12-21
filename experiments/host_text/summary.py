"""Summarize complete trials only. Use with one measure.py output at a time."""

import collections
import json
import math
import statistics
import sys


def summarize(stream):
    meta = json.loads(next(stream))
    snap = meta["suite"] == "snapshot"
    fields = ("mib", "operation", "profile", "backend") if snap else ("kib", "operation", "engine")
    elapsed = "inner_ms" if snap else "wall_ms"
    rows = collections.defaultdict(list)
    for line in stream:
        r = json.loads(line)
        if "binary" in r:
            continue
        if not r.get("ok", True) or r["status"] or r["stderr"]:
            raise ValueError(f"failed observation {r}")
        if r["trial"] >= 0:
            rows[tuple(r[f] for f in fields)].append(r)
    if len(rows) != (21 if snap else 36):
        raise ValueError("missing cases")
    print(*fields, "n", elapsed + "_median", "p95_ms", "cpu_ms_median", sep=",")
    for key, group in sorted(rows.items()):
        if sorted(r["trial"] for r in group) != list(range(meta["trials"])):
            raise ValueError(f"incomplete group {key}")
        vals = sorted(r[elapsed] for r in group)
        print(
            *key,
            len(vals),
            round(statistics.median(vals), 3),
            round(vals[math.ceil(0.95 * len(vals)) - 1], 3),
            round(statistics.median(r["cpu_ms"] for r in group), 3),
            sep=",",
        )


if __name__ == "__main__":
    with open(sys.argv[1]) as source:
        summarize(source)
