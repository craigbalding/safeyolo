#!/bin/bash
# Compile the unchanged BusyBox driver from the exact Unikraft dependency.
set -euo pipefail
out=${1:?supply an output path}
manifest="$(dirname "$0")/Cargo.toml"
driver=$(cargo metadata --locked --format-version 1 --manifest-path "$manifest" --filter-platform x86_64-unknown-linux-gnu |
    python3 -c 'import json,sys,pathlib
[p] = [p for p in json.load(sys.stdin)["packages"] if p["name"]=="hyperlight-unikraft"]
print(pathlib.Path(p["manifest_path"]).parent / "drivers/bash/hl_bashdriver.c")')
"${MUSL_CC:-musl-gcc}" -O2 -Wall -Wextra -Wno-unused-parameter -static-pie -fPIE -o "$out" "$driver"
if readelf -l "$out" | grep 'INTERP'; then
    echo "Expected a static PIE driver" >&2
    exit 1
fi
