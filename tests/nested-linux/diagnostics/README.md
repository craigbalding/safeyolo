# Linux host diagnostics acceptance

Run these fixtures inside a disposable Linux VM with a current installed
SafeYOLO instance, an authenticated running gVisor sandbox, Python 3, curl,
and sudo for the fixtures that create temporary host services. Set
`SAFEYOLO_DISPOSABLE_VM=1`. The defaults are `$HOME/job-instance` and the
`triageroot` agent. Override them with `SAFEYOLO_INSTANCE_DIR` and
`SAFEYOLO_TEST_AGENT`.

| Fixture | What it exercises |
| --- | --- |
| `bash budget.sh one_off`, `bash budget.sh timed`, `bash budget.sh standing` | Concurrent consumption of one budget and rejection after exhaustion. The optional second argument `restart` restarts the fixture agent during the standing check. |
| `bash connectivity.sh` | Approval summary in `watch` and the operator API, exact check scope, denied pivots and redirects, and audit records without observation payloads. The fixture briefly installs its loopback HTTPS certificate authority in this VM. |
| `bash sandbox-workload.sh` | Registered name and durable ID in the approval, exact runtime-state projection and denied cross-scope reads. |
| `bash qemu-workload.sh` | Nested QEMU native state, supervisor restart and exit, and refusal to write to a foreign QMP peer. Stage a working QEMU binary in `$HOME/sy-nested-vm/bin`, its libraries in `lib`, and its firmware in `firmware`. |
| `bash docker-workload.sh` | No approval when local Docker is unavailable, then positive state/history and listener checks against a temporary network-disabled daemon. Stage Docker, dockerd, containerd, the containerd shim, and runc in `$HOME/sy-docker-lab`, with a locally generated fixture image tar containing the static `/probe` and writable `/state` used by the script. Run on a VM without an existing Docker CLI or daemon. |

Build the Docker fixture image tar from `docker-probe.c` with a static
C toolchain. From this directory in the VM:

```sh
fixture=$(mktemp -d)
cc -static -O2 docker-probe.c -o "$fixture/probe"
install -d -m 0777 "$fixture/state"
tar -C "$fixture" -cf "$HOME/sy-docker-lab/image.tar" probe state
```

Operator approval requests, selected options and responses are checked through
the same admin API Commander uses. These fixtures do not require Commander
hardware or a production instance. A physical Android rendering check still
requires a phone or emulator.
