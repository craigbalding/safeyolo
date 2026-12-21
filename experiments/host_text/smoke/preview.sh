#!/bin/bash
# Experimental, synthetic data only. Uses the same QEMU variables as emulate.sh.
set -euo pipefail
if (( $# < 2 )); then
    echo 'Usage: bash smoke/preview.sh INTENT SCRIPT_FILE [QEMU_OPTIONS...]' >&2
    echo 'Read originals from /input. Edit /stage/service.conf, proxy.conf and labels.txt.' >&2
    exit 2
fi
export INTENT="$1" PREVIEW_SCRIPT
PREVIEW_SCRIPT=$(realpath -e -- "$2")
[[ -f $PREVIEW_SCRIPT ]] || { echo "Expected a script file" >&2; exit 2; }
shift 2
export NOMMU_ONLY=1 SMOKE_PROFILE=release
log=$(mktemp)
trap 'rm -f -- "$log"' EXIT
if ! bash "$(dirname "$0")/emulate.sh" "$@" >"$log" 2>&1; then
    cat "$log" >&2
    exit 1
fi
# Keep full identities available separately from the compact review.
tr -d '\r' <"$log" | awk '
    /^PREVIEW ONLY/ { show = 1 }
    /^smoke_failed=/ { show = 0 }
    /^Manifest / && !ENVIRON["SHOW_MANIFEST"] { next }
    show { print }
'
