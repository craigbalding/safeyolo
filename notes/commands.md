# Commands and environment

The [package record](../build/package-info) identifies the released Linux AMD64 host and bundled runsc. The [installer output](../vm/fixture-install.log) identifies the guest and the delegated UID and GID ranges. The [console excerpt](vm-console-excerpt.txt) records the Ubuntu and kernel versions. The following commands are taken from the author’s Cloud session. The fixture used a disposable QEMU VM, a saved read-only FUSE share at `/evidence` and a live-only writable child at `/evidence/forge`. SSH commands used the fixture alias `sy1907`.

| Operation | Command or retained driver |
| --- | --- |
| Allocate the VM account’s subordinate IDs | `sudo ./package/bin/safeyolo host allocate-ids 1000` |
| Select the runtime and FUSE source | `export SAFEYOLO_RUNSC_PLATFORM=systrap` and `sudo bindfs -o allow_other /home/ubuntu/fixture/share /home/ubuntu/fixture/fuse` |
| Start the release sandbox and reproduce the fault | [release startup](../vm/release-restart.sh), then `python3 check-fixture.py baseline-fuse` in the VM harness directory on the Cloud host |
| Build each debug candidate on Linux x86-64 | Rust 1.94.0, GNU target, `SAFEYOLO_BUILD_REVISION=<full-source-commit> cargo build --manifest-path proxy/Cargo.toml --locked --offline --bin safeyolo --bin safeyolo-proxy`. The [direct-wait build](../build/pr-build-direct.log) and [final build](../build/final-build.log) retain Cargo’s elapsed times. |
| Install the direct-wait candidate, read the failed release attachment, start a new sandbox and inject the fault | [build check and transfer](../vm/test-committed-build.sh), [legacy observation](../vm/verify-legacy.py), [sandbox startup](../vm/candidate-start.sh) and [fault driver](../vm/check-fixture.py). The [pidfd helper](../vm/end-fixture-gofer.c) checks PID, parent and birth against the fixture receipt before signalling. |
| Check the launcher directly on the Cloud host | [original command and stdout](launcher-transcript.txt) and [driver](../direct-wait-smoke.py) |
| Inspect the existing failed sandbox with the final CLI, then replace the installed CLI and proxy | [transfer and install](../vm/install-final.sh) and [ordinary and degraded control observations](../vm/verify-final-state.py) |
| Stop/start the one agent and verify the recovery | [restart driver](../vm/verify-recovery.py), then [completed comparison](../vm/check-restored.py) |

The drivers are archived in the form retained at closeout. Some were revised between attempts and depend on the disposable VM, paths and fixtures described above. The per-attempt logs and JSON identify the outcomes observed at the time.
