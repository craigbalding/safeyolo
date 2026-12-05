"""Summarize measured owner stages from the isolated Linux fixture."""

import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path

samples = defaultdict(list)
section = (None, None)
for line in Path(sys.argv[1]).read_text().splitlines():
    if match := re.match(r"EPBEGIN (\d+) (\w+)$", line):
        section = match.groups()
    elif match := re.match(r"EPSTAGE ThreadId\(\d+\) (\w+) (\d+)$", line):
        samples[(*section, match[1])].append(int(match[2]) / 1e6)
    elif line.startswith(("size=", "test result:")):
        print(line)
for (size, operation, stage), values in samples.items():
    if size == "200":
        print(f"{size} {operation} {stage} median_ms={statistics.median(values):.4f} max_ms={max(values):.4f} calls={len(values)}")
