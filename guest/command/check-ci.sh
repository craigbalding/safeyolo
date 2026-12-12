#!/usr/bin/env bash
set -euo pipefail

scripts/cargo_with_space.sh test --release --manifest-path guest/command/Cargo.toml --locked
scripts/cargo_with_space.sh clippy --release --manifest-path guest/command/Cargo.toml --locked --all-targets -- -D warnings
