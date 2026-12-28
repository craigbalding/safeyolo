#!/usr/bin/env sh
# Use the active Rust toolchain's LLD through the native GNU compiler driver.
set -eu
target_libdir=$("${RUSTC:-rustc}" --target=aarch64-unknown-linux-gnu --print target-libdir)
linkers=$target_libdir/../bin/gcc-ld
if [ ! -x "$linkers/ld.lld" ]; then
    printf 'Bundled Rust linker is unavailable: %s/ld.lld\n' "$linkers" >&2
    exit 1
fi
exec gcc -fuse-ld=lld "-B$linkers" "$@"
