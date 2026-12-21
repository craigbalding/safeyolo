# Hardware deployment inputs and recovery

These are the inputs for the two independent entries in the
[deployment guide](README.md). Craig owns installing cron after Relay supplies
the reviewed candidate and deployment prerequisites. Complete retained
Kernel-based Virtual Machine (KVM) and physical Apple Virtualization.framework
(VZ) consumers are accepted at the separate selections linked in that guide.
Installed hardware cron, automatic selection through these entries, deployed
publication and email delivery remain unproved. Missing artifacts or staging
receipts fail the attempt. No build-on-Tart preparation belongs in this nightly
consumer path.

## Bind the trusted configuration

The installed Bash entries source private, operator-owned shell files at
`/etc/safeyolo-hardware/kvm.env` and `/etc/safeyolo-hardware/vz.env`.
`KVM_DEPLOYMENT_ENV` and `VZ_DEPLOYMENT_ENV` can select other absolute config
paths. Set each account's actual tool `PATH` in its config file; cron does not
inherit an interactive shell's setup.
Keep those files and all control/publication credentials outside candidate
authority. Both trusted accounts need Bash, Git, `gh`, `jq`, ORAS and a Python
3.12 or 3.13 environment containing the controller's frozen development
dependencies. Set `HARDWARE_PYTHON` to that environment's actual interpreter.
The GitHub principal needs repository Actions read access and #889 comment
write/read access. It never reaches the tested guest or `sy-agent` environment.
ORAS needs pull access to the staged guest repository. These entries do not
need registry write access.

The default-branch native producer runs at 03:23 UTC. Hosted blackbox runs at
03:17 UTC. Each consumer selects an already completed build by run/artifact ID;
there is no dependency on those schedules starting or finishing in order.

Each entry calls `scripts/select_blackbox_artifacts.py` once, then transfers
the frozen selection, host archive, guest archive and pinned controller. The
execution path is `run-hardware-lane.sh` → `retained_inputs.py run` →
`run-installed-package.sh --package ... --guest-archive ...` →
`run-installed.sh --prepared-config ...`. The wrapper filters credentials with
`env -i`. The installed runner gives every section separate writable state;
neither entry calls the held paired controller.

### Devstack KVM account

Use devstack's `rundeck` account and its existing `acceptance` project script
interface. No GitHub hardware runner is involved. The wrapper runs the installed
harness jobs locally in that account.

| Value | Required input |
|---|---|
| `HARNESS_JOBS` | Existing deployed jobs; default `/var/lib/rundeck/harness/jobs` |
| `KVM_ATTEMPTS` | Private attempt parent; default `/var/lib/rundeck/harness/evidence/issue889` |
| `HARDWARE_PYTHON` | Trusted controller Python with the frozen development dependencies |
| `KVM_LANE_TIMEOUT` | Optional positive SSH execution deadline; default 7200 seconds |
| `KVM_PREPARED_GUEST` | Optional existing, exclusively delegated libvirt guest name; omit for a new bare guest |
| `KVM_PREPARED_GUEST_UUID` | Required UUID when selecting a prepared guest |
| `KVM_TEST_ENV` | Optional verified frozen development environment inside the acceptance guest; copied into a real `source/.venv` directory |

The harness must supply `_common.sh`, `list_guests.sh`, `provision.sh`,
`ssh_exec.sh`, `ssh_fetch.sh` and `teardown.sh`, with its existing private SSH
key and libvirt/pool permissions. For a new guest, the wrapper uses
`--flavor bare --reuse`.
The harness's `full` flavor builds SafeYOLO and is not a valid retained consumer.
Bare provisions only the operating system and ordinary tools. The wrapper
transfers the pinned controller and frozen host/guest bytes, prepares test
dependencies, then invokes all maintained KVM sections once.

Before deployment, verify that the independently reviewed
[console-lock correction](https://github.com/craigbalding/safeyolo-harness/pull/6/commits/e9ad4f8fabfa723e388cbfd8f01a8ac54f1046f3)
is installed. The entry requires two host CPUs and 7 GiB of physical free
space on the pool and attempt filesystems at admission. A new guest also
requires 4 GiB of available host memory. It requests two virtual CPUs, 4 GiB
of memory and a sparse 90 GiB virtual disk backed by the shared base image.
Virtual disk capacity is separate from allocated physical space. These values
are the controlled starting profile, not measured product minima.

If the operator selects a prepared guest, its UUID, running state and existing
harness lease must match. No other harness guest may be active at the shared
IP. The entry holds the existing harness provision lock for that attempt.
Release any earlier reservation before selecting this route. The entry never
stops, resets or removes the prepared VM or its lease. It uses a unique remote
attempt directory and a guest lock for the runner. A prepared guest must
already contain the system test dependencies. Use `KVM_TEST_ENV` to reuse its
verified Python tools; otherwise the entry runs the frozen development setup.

The entry transfers the frozen selection and both archives as separate files.
It creates no aggregate input tar on either side. Budget the selector's
download envelope, archives on both machines, two controller bundles, extracted
source and tools, installation overlap, guest writes and reports on their
actual backing filesystems. The existing base image is shared; count only its
existing allocation and each overlay's writes. Archive sizes alone do not
establish that the six sections fit.

The entry records pool and attempt free space, plus allocated overlay bytes,
in `space-private.tsv`. It checks the 5 GiB physical reserve during selection,
allocation and execution, and between transfers. Guest filesystem observations
are retained in the private execution receipt. A reserve failure stops the
owned attempt and retains the first failed measurement. A new owned VM follows
the existing exact-owner teardown. A forced prepared-guest stop signals only
the recorded runner session after a process-birth check. It remains a cleanup
failure and preserves the fixture and lease for inspection. The existing
attempt lock marker blocks further use of that UUID while its recorded cleanup
is failed or unverified. The fixture owner must establish cleanup before
clearing that marker. Missing cleanup reports or occupied fixture ports cannot
produce a complete result.

The entry also checks actual KVM capability.
The harness logs in as `agent`; its bare user setup does not add `kvm`
membership. If that membership is missing, the entry adds only `agent` to
`kvm`. It starts the probe and runner as `agent` with refreshed groups and
preserves the remote environment before the existing credential filter.
The ordinary user must open `/dev/kvm` read/write and obtain API version 12.
Device modes stay unchanged. Check guest fixture ports 8180, 9190, 8181,
18080, 18443 and 19999 before execution. Existing provision/attempt locks,
exact early lease, domain/disk checks, owned teardown and foreign-resource
preservation remain in use.

Accepted Rundeck run 7089 reused a separately prepared host with two CPUs and
4 GiB memory through the inner wrapper. It did not prove this entry's fresh
provisioning or installed schedule. Its
[corrected runnable recipe](https://github.com/craigbalding/safeyolo/issues/1105#issuecomment-6243870729)
keeps parent/state setup at umask `077`, the private log at mode `0600`, and the
wrapper child at umask `022` for the Debian workloads fixture. The entry
sets `022` inside that remote child, before both the probe and maintained runner.

For reuse of unchanged Python 3.13 tools in that recipe, use
`cp -a --reflink=auto` into an actual ignored `source/.venv` directory. Do not
use a `.venv` symlink or change ignore rules. Verify clean source after the
copy. Successful run 7089 needed no `uv sync` or product build. Without
`KVM_TEST_ENV`, the entry prepares test tools with
`uv sync --frozen --group dev --python 3.13`. That command does not build product
binaries. All current KVM sections run through the maintained wrapper and
trusted publisher; an earlier partial prepared-host result cannot establish a
complete automatic run.

### Isolated control and confined Bristol execution

Run the VZ entry from the existing isolated control environment. The control
caller can run Linux or macOS; it does not need virtualization support.
Use the existing SSH binding to Bristol's confined `sy-agent` account.
Obtain the verified server host key, endpoint and
authorized public key through the
[Seatbelt SSH setup](../../../contrib/macos-seatbelt-agent/README.md#3-give-the-connection-instructions-to-your-agent).
The private SSH key, GitHub credentials and private attempt results stay on the
isolated control side, outside tested-code authority. Transfer uses SSH stdin.
The proxy, NATS, signed VZ helper, guest tests, watchdog and cleanup run inside
the existing `sy-agent` sandbox. No Bristol host-account shell or new account
is part of this deployment.

| Value | Required input |
|---|---|
| `VZ_ATTEMPTS` | Private result parent on the isolated control side, outside `sy-agent` authority |
| `VZ_SSH_CONFIG` | Absolute path to the existing batch SSH configuration with alias `seatbelt-mac` |
| `VZ_HOSTNAME` | Verified Bristol short hostname returned by `hostname -s` through that binding; not the control caller's hostname |
| `VZ_CONTROLLER` | Absolute Bristol path to the staged clean controller checkout at the control attempt's exact controller revision |
| `VZ_PYTHON` | Existing offline Python in `sy-agent`, able to run the trusted supervisor and native process probes |
| `VZ_TEST_ENV` | Existing verified development Python environment for the pinned controller and its `uv.lock`; no product binaries or credentials |
| `VZ_OFFLINE_TEST_INPUTS` | Existing architecture-matched Debian packages, locked wheels and verified `mise-node/` Node 22 installation/configuration for the maintained guest tests |
| `VZ_NATS_BINARY` | Existing verified NATS test executable, available offline to `sy-agent` |
| `VZ_RUNTIME_PATH` | Verified PATH for source transfer and detached execution, including Bash, Git, tar and the offline Python/test tools |
| `VZ_CA_BUNDLE` | Readable public CA bundle for absent inherited trust settings |
| `SAFEYOLO_MOUNT_HOLDER_PROBE` | Static Linux ARM64 executable built from `tests/fixtures/live-mount-holder.c`, readable by `sy-agent`; use the [holder build recipe](../README.md#run-installed-sections-with-one-preparation) |
| `SAFEYOLO_JOB_OBSERVER_PROBE` | Static Linux ARM64 executable built from `tests/fixtures/job-observer-probe.c`, readable by `sy-agent`; required by the default disposable-job section |
| `VZ_LOCK` | Persistent Bristol-local inode that `sy-agent` can open and lock but cannot replace through the file or its parents |
| `VZ_HELPER_TIMEOUT` | Positive per-helper deadline; set `900` to match the accepted full consumer; entry default is `120` seconds |
| `VZ_RUN_TIMEOUT` | Positive execution deadline for each attempt; default 10800 seconds |
| `VZ_STOP_GRACE` | Positive wait after each identity-checked TERM and KILL stage; default 30 seconds per stage |
| `VZ_OBSERVER_TIMEOUT` | Optional observer deadline; default 10920 seconds; expiration does not stop the supervisor |

Prepare and verify test instruments separately. The wrapper links the existing
Python environment and copies guest test inputs into the disposable checkout.
On Bristol, put `/Library/Developer/CommandLineTools/usr/bin` before `/usr/bin`
in `VZ_RUNTIME_PATH`. This selects the verified direct Git executable for source
transfer and execution. The default SSH Git route invokes the Xcode SDK shim,
which cannot run in the confined account.
The guest installs those test dependencies offline, as recorded in
`retained-run.json`. The entry compiles no product on Bristol. The raw retained guest
archive is verified by digest before extraction. The host bundle's matching
signed helper, guest helpers and package checksums are verified before use.

`run-vz.sh` copies `VZ_OFFLINE_TEST_INPUTS` into a real `source/offline`
directory, then passes `/workspace/offline` to the guest. The copy follows input
symlinks so their files remain available through the checkout mount. It
preserves file bytes and modes. Verify the supplier's checksums and readable
fixture modes before staging. Guest package hash checks remain enabled. Keep
logs and state private. The existing [guest preparation instructions](../README.md#run-installed-sections-with-one-preparation)
describe the guest-visible inputs. The accepted inner consumer used a real,
readable directory; it did not prove the complete cron entry's staging.

Stage and verify the exact controller at `VZ_CONTROLLER` before invocation.
That Bristol path can differ from the control checkout. All remote wrapper,
port, observer and process-inspection commands use the staged path. The entry
checks its revision and clean working tree through SSH. It copies the same
pinned source into the disposable attempt for the installed runner.
`sy-agent` needs the existing
`/Users/sy-agent/bin/run-vz-test`, process-argument inspection and allocated TCP
ports 46370–46375 plus 46377–46378. The wrapper checks the actual physical Mac,
all eight ports and the configured hostname through the verified SSH binding.
It retains the observed hostname, platform, model, `kern.hv_support`, controller
path and revision in `target-preflight-private.log`. Collection checks the same
target record before reading the attempt. The supervisor uses the protected
local lock. The entry preserves
the CA variables. It creates a private `tmp` directory in each remote attempt
and sets `TMPDIR` for the supervisor, installed runner and their children.
Certificate setup and other temporary files use that writable confined path.
Default run/state parents are short
`/Users/sy-agent/hw` and `/Users/sy-agent/s`; optional `VZ_RUNS` and `VZ_STATES`
must keep maintained Unix socket paths within macOS's 104-byte limit.

Each VZ attempt starts one detached supervisor inside the original confined
`sy-agent` sandbox. The supervisor holds `VZ_LOCK` through execution, timed stop
and cleanup verification. It records process birth identities before signalling.
The installed runner keeps its ordinary cleanup. The supervisor checks actual
owned process exit and all eight fixture ports. A deadline or forced cleanup remains a failed
test even when cleanup succeeds. The supervisor does not build product inputs.

The remote attempt's atomic `supervision.json` binds the run ID, controller,
frozen selection digest, supervisor and child births, signals, exit and cleanup.
The trusted observer retains that record as `vz-supervision-private.json` in
the original private attempt directory. Raw identities and paths stay outside
the public projection. Missing or inconsistent supervision cannot produce a
complete hardware result. Keep the remote attempt directory until its cleanup
is verified; a nonterminal or cleanup-failed record blocks fixture reuse even
after the kernel releases a dead supervisor's lock.

Collection fetches every allowed report, including the continuity cleanup
diagnostic, even after a missing report or failed cleanup check.
Missing or unreadable reports remain failures; partial
downloads are removed. `fetch-private.log` names each report and retains its
transfer error. Watchdog exceptions retain their traceback in `runner-private.log`.
Both logs stay private. If `collect` reads an already finished attempt, it saves
reports and collection logs in a new `collection.*` directory inside that private
attempt. It keeps the original result, reports and supervision record unchanged.
It does not publish or finalize the attempt again, and it preserves the failed
attempt's exit status. Missing reports also make collection exit nonzero.

The protected lock is a required deployment input. A file in `sy-agent`'s
replaceable writable home is insufficient. Verify a usable existing inode and
the exclusive physical window before execution. An unavailable lock is a
missing input; these instructions grant no new privilege or Seatbelt change.

## Install the KVM cron recipe

This is the maintained KVM installation recipe, not an installed schedule. Craig
installs the entry in its stated account. Before enabling the entry,
create its private log directory, configure the actual tools' PATH, replace
`REPLACE_WITH_OPERATOR_EMAIL`, and verify working `/usr/bin/mail` transport.
Confirm the host's current timezone. These entries do not install themselves.

On devstack as `rundeck`, with the default `KVM_ATTEMPTS` path:

```sh
mkdir -p /var/lib/rundeck/harness/evidence/issue889
chmod 700 /var/lib/rundeck/harness/evidence/issue889
touch /var/lib/rundeck/harness/evidence/issue889/cron.log
chmod 600 /var/lib/rundeck/harness/evidence/issue889/cron.log
crontab -e
```

Use 03:17 in the host's local timezone, including seasonal changes:

```cron
MAILTO=REPLACE_WITH_OPERATOR_EMAIL
17 3 * * * /bin/bash /usr/local/lib/safeyolo-hardware/tests/blackbox/hardware/run-kvm.sh overnight >> /var/lib/rundeck/harness/evidence/issue889/cron.log 2>&1 || /usr/bin/mail -s 'SafeYolo KVM failed or incomplete' "$MAILTO" < /var/lib/rundeck/harness/evidence/issue889/cron.log
```

The VZ entry supports manual invocation from the configured isolated control
caller. A VZ schedule is not selected. Its eventual control
environment, account, timezone, cadence, log path and mail transport must be
recorded before installation. Do not install a cron entry under a Bristol
host account. Keep the two hardware entries independent.

Read back the KVM account's `crontab -l`. Installation alone proves neither email
delivery nor real hardware execution. The cadence tables remain unscheduled
until deployed scheduling/publication evidence is accepted under #889.

## Recover an attempt

Keep the printed private attempt directory and all original failures. Do not
repeat a hardware launch to repair an observation or publication failure.
On devstack, reconciliation acquires the existing locks and reclaims only the
exact owned inactive guest. An active or foreign owner remains untouched.
Replace `ATTEMPT_DIRECTORY` with this entry's original directory:

```sh
/usr/local/lib/safeyolo-hardware/tests/blackbox/hardware/run-kvm.sh reconcile ATTEMPT_DIRECTORY
```

For Bristol execution, a lost SSH observer leaves the control caller's
observation incomplete. The originating supervisor continues its bounded run
and cleanup. From the same isolated control environment and configuration,
collect the original attempt. This command
only observes and collects; it cannot start another run or cancel execution:

```sh
/usr/local/lib/safeyolo-hardware/tests/blackbox/hardware/run-vz.sh collect ATTEMPT_DIRECTORY
```

A live or uninspectable owned process, occupied fixture port or unverified
cleanup leaves the attempt failed. Use the existing host operator's exact
argv/start-identity inspection and maintained owned cleanup. Do not signal a
process by broad name or delete unknown state. Host death or `SIGKILL` cannot
promise cleanup. A new confined SSH session does not acquire the original
sandbox's signal authority.

If the supervisor is gone, retain its failed or nonterminal record. The
authorized host operator must first establish that the recorded owned processes
and ports are released. Leave the fixture blocked when that cannot be proved.
After cleanup, the existing confined `sy-agent` environment can verify and retain
the recovery through its authorized operator route. Replace `LOCK_FILE` with the
configured `VZ_LOCK` and `WORK_DIRECTORY`
with the exact remote `work` path in `vz-supervision-private.json`. Use the
offline interpreter configured as `VZ_PYTHON` in place of `python3` if needed.
Run from the pinned Bristol `VZ_CONTROLLER` checkout:

```sh
python3 tests/blackbox/hardware/vz_watchdog.py verify-recovery LOCK_FILE WORK_DIRECTORY
```

This command takes the same fixture lock and checks ownership, process exit
and ports. It never signals a process. It refuses a live or uninspectable
supervisor. Successful cleanup verification retains the interrupted record,
records `watchdog_failure` and attempt exit 2, and clears this attempt's admission
hold. The original attempt remains failed. The verification command exits 0 and
prints `cleanup: verified` with `attempt_exit: 2`. The complete recovery result
is retained in `WORK_DIRECTORY/supervision.json`.
When manual recovery needs the installed CLI, stop the owned proxy/Coord and
separately stop disposable agents. `safeyolo stop` alone leaves agents running.
The KVM entry also owns its exact harness guest, disks, seed and lease; it must
preserve unrelated guests. Keep VZ fixture cleanup scoped to its recorded
process identities and allocated ports.

For a known existing publication index, the trusted account can publish the
retained selected result again without running tests:

```sh
python3 /usr/local/lib/safeyolo-hardware/tests/blackbox/hardware/publish_results.py publish --attempt ATTEMPT_DIRECTORY
```

An uncertain initial comment write is held for inspection of its unique
`Hardware attempt` marker. It is not automatically posted again. Raw logs,
captures, inspector exports, vaults, keys and instance state are never selected
for publication. Missing, partial or mismatched reports remain failures.
