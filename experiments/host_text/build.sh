#!/bin/sh
set -eu
cd "$(dirname "$0")"
target=${CARGO_TARGET_DIR:-"$PWD/target"}
for mode in dev release; do
    cargo build --locked --profile "$mode" --target-dir "$target"
    RUSTFLAGS='--cfg sha2_256_backend="soft"' cargo build --locked --profile "$mode" --target-dir "$target/soft"
done
cargo --config 'profile.dev.package.sha2.opt-level=3' build --locked --target-dir "$target/optsha"
