# Host text experiments for #2072

These offline experiments inform #2071. They use synthetic inputs and leave the installed product unchanged. Base checkout df48e38a69ab6a6a5e18a3f165227ec54d94219d.

## Start with the upstream snapshot experiment

Use [upstream BusyBox on Hyperlight-Unikraft](results/upstream.md) as the first candidate for scoped reads and staged edits. Boot the unmodified upstream command driver with no request data or mounts. Capture one clean in-memory snapshot. Restore a disposable guest with fresh mounts for each request. The shell retains state across calls, so discard that guest even after failure.

From this directory, use Python 3.11+ to check the saved [paired timings](results/upstream-snapshot.txt) without KVM or downloads.

```sh
python3 smoke/snapshot-summary.py results/upstream-snapshot.txt
```

Expect eight faster restores in eight pairs for each workload. [Reproduction and limits](results/upstream-snapshot.md) covers the separate isolation checks and native KVM follow-up. Software emulation establishes feasibility. Production latency remains open.

The [two-file preview](results/example.diff) and [failure cases](results/upstream-preview.txt) used fresh guests. The snapshot test ran a smaller edit. No test approves or publishes a real host change. The [68 MiB stream](results/musl-stream.txt) used the smaller custom image. Repeat those checks through the upstream driver before integrating it.

## Earlier controls and alternatives

**Profile the verifier before redesigning snapshot reuse.** In [template.rs](../../jobs/hyperlight-host/src/template.rs#L268), the load timer starts after cache selection and covers digest parsing and checked loading. [The loader](../../jobs/hyperlight-host/vendor/hyperlight-host/src/sandbox/snapshot/file/mod.rs#L980) validates metadata, maps the layers copy-on-write and then streams each file through [SHA-256](../../jobs/hyperlight-host/vendor/hyperlight-host/src/sandbox/snapshot/file/digest.rs#L72) in 64 KiB chunks. It also checks smaller descriptors and decodes transport state. Saving hashes the memory layers too. The VM restore and Python payload have separate timers.

The [snapshot controls](results/snapshot.csv) compile that exact verifier with a small error adapter and the same sha2 0.11.1 version. Median elapsed ms for one already opened, recently written and read synthetic file, five measured trials per cell, one warm-up, randomized order within each size. Each verifier also rejected a wrong digest.

| MiB | Debug read alone | Debug verify | Debug with only sha2 optimized | Release verify | Release software SHA |
|---:|---:|---:|---:|---:|---:|
| 8 | 0.88 | 198.59 | 7.24 | 7.30 | 31.66 |
| 64 | 8.77 | 1674.45 | 61.76 | 59.43 | 264.37 |
| 128 | 16.88 | 3280.48 | 121.56 | 123.76 | 547.03 |

On this Intel Xeon Platinum 8573C with SHA extensions, optimizing one dependency cut median verification time about 27-fold at 128 MiB. This makes seconds of debug hashing plausible. The [earlier 2,926 ms load](https://github.com/craigbalding/safeyolo/issues/1582#issuecomment-6959742761) is still unattributed. Its total layer sizes, CPU capabilities and cache conditions need confirmation. These measurements omit OCI parsing, mappings, VM creation and restore. Scratch allocation is not the number of bytes hashed. This was a shared cloud machine with some overlapping build activity. Treat the results as diagnostic. No production settings or integrity checks changed.

**Shell compatibility depends on the BusyBox build.** [The emulation log](results/emulation.txt) shows a standalone Core Rust edit and four Hyperlight-Unikraft checks. Direct sed worked with both BusyBox and Toybox. With a stock Debian PIE BusyBox shell both grep-to-sed pipelines [failed at fork](results/stock-shell.txt). With a NOMMU/PIE BusyBox hush build both succeeded. Toybox supplied the second pipeline's applets and BusyBox supplied its shell. The Debian Toybox build here lacks awk. Direct argv and shell compatibility need separate checks.

The [upstream recipe](https://github.com/hyperlight-dev/hyperlight-unikraft/blob/34c0d647a9f8679c0ce53b76e174894b2c5bfa7a/drivers/busybox.Dockerfile) uses musl and BusyBox 1.36.1. Our glibc experiment uses 1.37.0 and borrows its NOMMU, standalone, nofork and PIE settings. Several settings changed together. These tests used the vendored Hyperlight host 0.19.0 and Unikraft 0.21.0 with a synthetic initrd, without Python. SafeYOLO's [existing helper](../../jobs/hyperlight-host/src/main.rs#L309) expects a Python driver and initializes it before snapshotting. A PID 1 command can run during boot. A production integration must keep workload inputs and effects out of the reusable template. The later paired test compares fresh boots with restores using the same upstream command driver.

The standalone Core guest demonstrates a fixed edit over a string. A Core multicall utility still needs argv semantics and streaming host calls. The current [ReadInput binding](../../jobs/hyperlight-guest/src/main.rs#L17) returns a whole vector. Adapting BusyBox C applets to Core also requires porting their libc, file descriptor and process assumptions. Neither port has a working prototype here. Check redistribution terms and supported applets before selecting an image.

## Reproduce the native controls

Run from this directory on Linux with Python 3.11+, Rust 1.94, Bash, BusyBox, Toybox and GNU grep/sed. Use an absolute CARGO_TARGET_DIR outside the checkout for builds. The runner writes JSON lines to stdout. Keep new runs in separate files.

```sh
export CARGO_TARGET_DIR="$(mktemp -d)"
sh build.sh
python3 measure.py snapshot 5 > snapshot.jsonl
python3 summary.py snapshot.jsonl
python3 measure.py text 15 > text.jsonl
python3 summary.py text.jsonl
python3 -B -m unittest test_reports
```

[Text observations](results/text.jsonl) cover 4 KiB and 8 MiB inputs, two warm-ups then 15 randomized trials per cell. Negative trial numbers identify warm-ups. Output goes to a temporary file. Each trial checks the entire output digest, status and stderr after timing. Python and Rust perform specialized byte comparisons, while the utilities parse regex arguments. The batch edits two keys in one pass. The pipe uses Bash with pipefail to connect two sed processes. Native BusyBox is Debian 1.37.0 static, Toybox 0.8.9 dynamic, GNU grep 3.11 and sed 4.9. The Rust probe is a release build. No guest or SafeYOLO startup is included.

[Summary](results/text.csv) reports end-to-end wall time and child CPU. Nearest-rank p95 is the maximum at these sample counts. Avoid tail-latency claims. Raw wait4 peak RSS can include inherited launcher memory and misses simultaneous aggregate use. Avoid footprint comparisons based on it. [Snapshot records](results/snapshot.jsonl) additionally contain inner elapsed time. The read control uses the same buffer size. The soft variant forces software compression, while optsha sets only the sha2 package to optimization level 3 in dev.

| Median native wall time, ms | BusyBox | Toybox | GNU | Python | Rust |
|---|---:|---:|---:|---:|---:|
| 4 KiB single edit | 1.30 | 2.95 | 2.31 | 21.09 | 1.86 |
| 8 MiB search | 197.73 | 38.92 | 8.37 | 123.22 | 15.22 |
| 8 MiB two edits | 183.52 | 458.70 | 95.67 | 172.27 | 25.09 |

All 540 measured text cases and 72 warm-ups matched the expected output. Applet choice matters with larger files. The Rust operation is deliberately narrow. Production format handling, multicall dispatch and streaming across the VM boundary remain unmeasured.

## Reproduce both guest checks without host KVM

Use a Debian 13 x86_64 development machine. The run used QEMU 10.0.13, an unpacked Debian 6.12.117+deb13-amd64 kernel with xz-compressed modules, SeaBIOS, cpio, xz, GCC, GNU Make, Clang/LLVM 19, libclang, Rust with rust-src, and cargo-hyperlight 0.1.15. Supply absolute paths to trusted local binaries. The image builder uses ldd for their shared libraries. A static BusyBox runs the outer initramfs. The inner Unikraft executables must be PIE. No disk, network or host folder is attached to the emulated machine.

1. Unpack Debian busybox-static and toybox into separate directories with dpkg-deb. For the inner BusyBox use [1.37.0 source](https://deb.debian.org/debian/pool/main/b/busybox/busybox_1.37.0.orig.tar.bz2) with SHA-256 `3311dff32e746499f4df0d5df04d7eb396382d7e108bb9250e7b519b837043a4`. Run `bash /absolute/path/to/smoke/build-busybox.sh` inside a fresh source tree.
2. Build the two Rust programs from this directory. Use the same absolute target directory throughout.

```sh
export CARGO_TARGET_DIR="$(mktemp -d)"
cargo build --manifest-path smoke/Cargo.toml --locked
cargo hyperlight build --locked --manifest-path smoke/core/Cargo.toml --target x86_64-hyperlight-none
export KERNEL=/absolute/path/to/vmlinuz-6.12.117+deb13-amd64
export MODULES=/absolute/path/to/usr/lib/modules/6.12.117+deb13-amd64
export STATIC_BB=/absolute/path/to/static/usr/bin/busybox
export PIE_BB=/absolute/path/to/busybox-1.37.0/busybox
export TOYBOX=/absolute/path/to/toy/usr/bin/toybox
bash smoke/emulate.sh
```

3. Check for `smoke_failed=0`. The script passes additional arguments to QEMU for unpacked firmware, e.g. `-L /path/to/usr/share/qemu -bios /path/to/usr/share/seabios/bios-256k.bin`. It uses TCG with AMD SVM, then loads KVM inside the emulated Linux machine. The Rust host there runs one standalone Core guest and four Unikraft guests. Guest wall time has no hardware performance interpretation. To reproduce the shell failure, select Debian's dynamic busybox as PIE_BB. The saved stock log came from the earlier Unikraft-only check with a minimal KVM halt probe.

## Hardware follow-up

Use the [existing installed two-engine procedure](../../docs/hyperlight-jobs.md#reuse-initialized-workloads) and [driver](../../tests/blackbox/host/hyperlight_services.py) with `--template-boundaries-only` on authorized KVM and physical Apple HVF hosts. Use separate scratch directories and pinned bundles for debug and production. Keep the driver receipts. Record host CPU features, filesystem, kernel, profile, artifact hashes and layer descriptor sizes. Run the exporter separately per host and profile.

```sh
python3 hardware.py production "$scratch"/*-template-boundaries.json
```

The exporter checks the matched inputs, template key, digest, measured mode and zero provider latency. Cache bytes include all retained entries. Record actual data-layer sizes independently. The exporter has been tested with synthetic observations only. Compare the same host's actual load times against local verifier measurements. If debug overhead dominates, test a helper build with only sha2 optimized and recheck integrity and invalid-template behaviour. Retain the checked load in all cases. Measure fresh and restored Python alongside minimal multicall guests on hardware before choosing a default. No installed product or hardware latency claim follows from these experiments.
