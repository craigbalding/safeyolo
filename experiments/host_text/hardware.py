"""Export the matched cases in the installed template-boundaries driver output."""

import argparse
import csv
import json
import sys
from pathlib import Path


def matched(path):
    observations = json.loads(path.read_bytes())["observations"]
    expected = {"construction": "constructed", "restored comparison": "restored", "cold comparison": "cold"}
    rows = []
    for case, mode in expected.items():
        (row,) = [item for item in observations if item["case"] == case]
        init = row["result"]["runtime_report"]["initialization"]
        if init["mode"] != mode or row["provider_latency_ms"] != 0:
            raise ValueError(f"{path}: unexpected {case} outcome")
        rows.append((row, init))
    if len({r["result"]["input_sha256"] for r, _ in rows}) != 1:
        raise ValueError("input mismatch")
    for field in ("snapshot_digest", "template_key"):
        if not rows[0][1][field] or rows[0][1][field] != rows[1][1][field]:
            raise ValueError(f"{field} mismatch")
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("profile", choices=["debug", "production"])
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args()
    writer = csv.writer(sys.stdout)
    stages = ["construction_ms", "save_ms", "load_ms", "restore_ms", "payload_ms"]
    writer.writerow(["profile", "file", "mode", "full_ms", *stages, "cache_bytes"])
    for path in args.files:
        for record, init in matched(path):
            writer.writerow(
                [
                    args.profile,
                    path.name,
                    init["mode"],
                    record["full_invocation_ms"],
                    *(init[k] for k in stages),
                    record["cache"]["file_bytes"],
                ]
            )


if __name__ == "__main__":
    main()
