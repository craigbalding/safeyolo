"""Summarize the paired driver experiment. Ignore warmup round zero."""
import sys
from itertools import product
from statistics import median

with open(sys.argv[1], encoding="utf-8") as source:
    lines = source.read().splitlines()
if "smoke_failed=0" not in lines or not any(line.startswith("isolation verified") for line in lines):
    sys.exit("Missing successful isolation or smoke result")
rows = {}
for line in lines[lines.index("round,mode,case,ready_us,total_us") + 1:]:
    if line == "smoke_failed=0":
        break
    number, mode, case, ready, total = line.split(",")
    key = int(number), mode, case
    if key in rows or not 0 < int(ready) <= int(total):
        sys.exit(f"Invalid timing {line}")
    rows[key] = int(ready), int(total)
modes = ("fresh", "restore")
cases = ("snippet", "edit")
if set(rows) != set(product(range(9), modes, cases)):
    sys.exit("Incomplete pairs")
for case in cases:
    for mode in modes:
        times = [rows[i, mode, case] for i in range(1, 9)]
        ready, total = [median(col) / 1000 for col in zip(*times)]
        print(f"{case} {mode} median ready {ready:.1f} ms, total {total:.1f} ms")
    wins = sum(rows[i, "restore", case][1] < rows[i, "fresh", case][1] for i in range(1, 9))
    print(f"{case} restore faster in {wins}/8 pairs")
