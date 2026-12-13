#!/usr/bin/env bash
# One isolated receipt witness. Product source stays at its exact candidate.
set -euxo pipefail
source_dir=$1
scratch_dir=$2
proof_dir=$3
record_dir="$scratch_dir/2017-evidence"
exec > >(tee "$record_dir/run.log") 2>&1
test "$(git rev-parse HEAD)" = 22b64a519a8cda543f6f1b70e3531ea7416a8adb
test -z "$(git status --porcelain)"
test "$(uname -m)" = aarch64
cat /proc/self/cgroup
delegated="/sys/fs/cgroup$(awk -F: '$1 == "0" {print $3}' /proc/self/cgroup)"
test "$(stat -fc %T "$delegated")" = cgroup2fs
test -w "$delegated/cgroup.procs"
mkdir "$delegated/controller" "$delegated/jobs"
printf '%s\n' "$$" > "$delegated/controller/cgroup.procs"
printf '+memory +pids\n' > "$delegated/cgroup.subtree_control"
printf '+memory +pids\n' > "$delegated/jobs/cgroup.subtree_control"
chmod 700 "$delegated/jobs"
test "$(stat -c %u "$delegated/jobs")" = "$(id -u)"
bwrap_path=$(readlink -f "$(command -v bwrap)")
"$bwrap_path" --unshare-user --unshare-pid --die-with-parent --ro-bind / / /usr/bin/true
export SAFEYOLO_LINK_TEST_BWRAP="$bwrap_path"
export SAFEYOLO_LINK_TEST_CGROUP="$delegated/jobs"
export SAFEYOLO_LINK_TEST_PROGRAM="$record_dir/receipt-program"
export SAFEYOLO_LINK_TEST_EXECUTOR="$record_dir/safeyolo-host-executor"
export RUSTUP_TOOLCHAIN=1.94.0
export CARGO_TARGET_DIR="$scratch_dir/2017-target"
export CARGO_INCREMENTAL=1
export SAFEYOLO_CARGO_HARD_STOP=1
export TMPDIR="$record_dir/tmp"
mkdir "$TMPDIR"
# The witness supplies no argv or filesystem reads. native_fixture.c needs argv.
printf 'int main(void) { return 0; }\n' > "$record_dir/receipt-program.c"
cc -static -O2 "$record_dir/receipt-program.c" -o "$SAFEYOLO_LINK_TEST_PROGRAM"
"$SAFEYOLO_LINK_TEST_PROGRAM"
python3 "$proof_dir/.github/scripts/lens-2017/prepare.py" "$scratch_dir"
rustc -Vv
python3 tools/review_evidence.py build --output "$record_dir/build.json" \
  --binary "$record_dir/linked-host-tests" --test-binary \
  --compiler "$(rustc -Vv)" --profile 'test; unoptimized; debug=2; incremental' \
  --target aarch64-unknown-linux-gnu -- \
  python3 "$proof_dir/.github/scripts/lens-2017/build.py" "$record_dir"
python3 "$proof_dir/.github/scripts/lens-2017/capture.py" "$record_dir" -- \
  python3 tools/review_evidence.py test --output "$record_dir/witness.json" \
  --build "$record_dir/build.json" -- \
  '{binary}' --exact host_execution::gateway::tests::host_receipts_deliver_to_optional_work_without_relinking --ignored --nocapture
cat "$record_dir/witness.log"
test -z "$(git status --porcelain)"
