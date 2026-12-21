# BusyBox command snapshot experiment

[Raw run](upstream-snapshot.txt) with Hyperlight-Unikraft 0.21.0, its unchanged hl_bashdriver compiled with musl and the [pinned upstream BusyBox](upstream.md). Both paths use the same driver, 64 MiB scratch and 1,724,416-byte initrd. The in-memory template took 1,014 ms including initial boot, snapshot creation and template guest teardown. It had no request data or mounts. Every timed call uses a separate guest.

| Workload | Fresh ready | Restore ready | Fresh through result | Restore through result |
| --- | ---: | ---: | ---: | ---: |
| grep and awk | 961 ms | 55 ms | 1243 ms | 302 ms |
| sed to staged file | 1059 ms | 55 ms | 1230 ms | 235 ms |

Medians of eight measured rounds per case after warmup. Order alternates. Timers start before builder creation and include mount setup. Ready ends when boot returns. Total includes command dispatch and console checks. It excludes guest destruction, fixture preparation, staged file readback and diff rendering. All measured pairs favored restore under QEMU TCG with nested KVM. Repeat on native KVM before estimating user latency or break-even counts.

The positive control confirmed that consecutive calls to one shell retain an exported variable, changed directory and scratch file. After a failed command with undrained console and stderr, a new restore passed checks for clean shell state, absent scratch and mount markers and exact output. A read-only write attempt failed and the fixture stayed intact. Repeated reads and writes verified unique per-call inputs and exact results. These checks cover selected state, not arbitrary background processes, concurrent restores or a security audit. Discard each guest after one request.

## Reproduce

From the experiment directory use Bash, Docker, musl-gcc, binutils, Python 3.11+, Rust and the [QEMU prerequisites](../README.md#reproduce-both-guest-checks-without-host-kvm). Set KERNEL, MODULES, STATIC_BB and an absolute CARGO_TARGET_DIR as shown there. This path skips the custom BusyBox, Core and Toybox builds. Set MUSL_CC if musl-gcc is elsewhere. Docker pulls the pinned amd64 image from GHCR. Cargo may download dependencies. Use a fresh directory for generated files.

```bash
set -o pipefail
scratch="$(mktemp -d)"
export BUSYBOX_ROOT="$scratch/upstream-root" BASH_DRIVER="$scratch/hl_bashdriver" SMOKE_PROFILE=release
bash smoke/upstream.sh "$BUSYBOX_ROOT"
cargo build --release --locked --manifest-path smoke/Cargo.toml
bash smoke/build-driver.sh "$BASH_DRIVER"
bash smoke/emulate.sh 2>&1 | tr -d '\r' | tee "$scratch/snapshot-run.txt"
python3 smoke/snapshot-summary.py "$scratch/snapshot-run.txt"
```

For native KVM, install the same driver at usr/local/bin/hl_bashdriver in a copy of the rootfs, add empty dev, proc, sys and work directories, and pack the tree as newc as in smoke/emulate.sh. Run the release smoke binary with arguments `snapshot /absolute/path/to/tools.cpio`. Its native output omits the outer QEMU smoke_failed marker. Check the process exit status before appending that marker for the summary script.
