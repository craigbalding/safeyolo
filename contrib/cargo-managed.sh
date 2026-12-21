#!/bin/sh
# Install worker entry points only after adopting the managed-build binding.
set -eu
case ${0##*/} in
    rustc|rustdoc|rust-lld)  # DOC: docs/host-operations.md
        printf '%s\n' \
            'Rust builds in this worker use the managed build service.' \
            'Use cargo build, cargo check or cargo test with the assigned package and scope.' \
            'For other Rust build commands, use the assigned isolated CI workflow.' >&2
        exit 69
        ;;
esac
case ${1-} in +*) action=${2-} ;; *) action=${1-} ;; esac
inspection=false
case $action in -V|--version|--list|-h|--help|help|fmt|metadata|tree|locate-project) inspection=true ;; esac
for argument in "$@"; do
    case $argument in --) break ;; -h|--help) inspection=true ;; esac
done
if [ "$inspection" = true ]; then
    cargo_shim=$HOME/.mise/shims/cargo
    if [ -x "$cargo_shim" ]; then exec "$cargo_shim" "$@"; fi
    printf '%s\n' 'This role has no local Cargo toolchain for formatting or source inspection.' >&2
    exit 127
fi
client=${SAFEYOLO_CARGO_CLIENT:-$HOME/.agents/skills/safeyolo/scripts/cargo-managed.py}
if [ ! -f "$client" ]; then
    printf '%s\n' 'The managed Cargo client is unavailable. Use the assigned isolated CI workflow or a verified retained test artifact.' >&2
    exit 69
fi
exec python3 "$client" "$@"
