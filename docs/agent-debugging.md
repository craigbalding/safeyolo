# Agent debugging facilities

What an agent can observe about itself and the processes it owns inside a
SafeYOLO sandbox — and what it deliberately cannot.

For a stopped coding harness inside a ready sandbox, use `safeyolo agent
diagnostics NAME` to inspect its recorded launch. `agent shell NAME` opens an independent
guest shell; `agent attach NAME` reconnects to the existing coding-agent
terminal. See [agent launchers](agent-launchers.md) for persistent runs and
independent inspection of managed agents.

For a shell that survives loss of the operator connection, use
`safeyolo agent shell --persistent NAME`. Repeating the command reattaches to
the same independent shell through host tmux. You can still run guest tmux
inside that shell and start the coding agent manually for guest-side lab work.
The plain `agent shell NAME` command keeps its direct-shell behavior.

If opening a shell fails, inspect the agent from the host operator's terminal.
Use the installed CLI for that instance. Replace `ROOT` with the instance
directory and `NAME` with the configured agent name:

```sh
safeyolo --instance-dir PATH status
safeyolo --instance-dir PATH agent diagnostics NAME
```

These commands inspect runtime, control, coding-agent, terminal and proxy
attachment state separately. They still inspect runtime evidence when the proxy
is unavailable or the listener is missing. A live runtime with unavailable exec
control needs the reported control repair; starting another sandbox does not
repair that run. Follow the diagnostic's `next_action` and the applicable shell
hop below. On Linux, shell execution needs the recorded runsc namespaces. On
macOS, the shell probe checks the host Unix socket and guest SSH banner.

Choose the diagnostic for the question, using the selected instance's executable
and `--instance-dir PATH` or `--config FILE` before the command:

| Command | What it establishes | Probes and next action |
| --- | --- | --- |
| `agent diagnostics NAME` | Independent runtime/control observations, recorded coding-agent launch, terminal and proxy attachment. | Probes runtime/control; on macOS also checks the private control and shell path. Follow this agent's `next_action`. |
| `doctor` | Runtime dimensions, host prerequisites where applicable, and a controlled request through each configured agent policy pipeline. | Sends diagnostic requests. Repair the named prerequisite or failed control and repeat. It does not prove coding-agent readiness. |
| `diagnose --agent NAME` | Saved policy validity, current Admin policy availability and saved/active agreement, audit location and last recorded launch. | Reads files and Admin state; sends no test traffic. Repair the reported mismatch or connection, or use local logs when Admin state is unavailable. |

`status`, `diagnose` and `agent diagnostics` include qualified diagnostic commands.

The normal `inspect` navigation also offers `diagnostics` and `doctor` for the
selected context. Each command retains its existing structured result and effects.

For a running guest with idle command supervision, use
`safeyolo --instance-dir PATH agent recover NAME` to check guest health without SSH.
The [shared-home recovery procedure](#probe-the-guest-through-pid-1-when-ssh-is-unavailable)
explains its prerequisites and occupied-command refusal. When diagnostics prove
the runtime stopped, `agent start NAME --sandbox-only` starts a sandbox for
inspection. A missing proxy attachment alone does not prove the runtime stopped;
see [proxy restart](agent-launchers.md#proxy-restart-and-connection-failures).

### Linux guest proxy connections

If an agent reports a reconnect or a slow first response, run
`safeyolo agent diagnostics NAME` on the host. Read the Guest relay, Last failure, and Last recovery lines.
With `--json`, these observations appear under `guest_proxy_relay`.
Per-run init starts the loopback listener on port 8080 as the guest's
`agent` account. The `listener` record identifies its PID and effective UID
after bind. The `last_failure` and `last_recovery` records come from the
relay handling the original connection.

For example, `stage=connect`, `errno=13`, `retries=20`, and
`outcome=exhausted` mean the guest retried a denied Unix-socket connection
20 times before closing the client's TCP connection. `elapsed_ms` gives the
duration. Errno 111 means the Unix socket refused the connection. A
`recovered` record means the upstream connected after a retry. The host
attachment and doctor probes start at the host Unix socket and can succeed
while the guest is unable to connect.

The host reads three bounded records under `agents/NAME/status/guest-proxy-*.json`
in the instance directory, including when the proxy is down. Each record
retains the latest observation of its kind. Diagnostics select the recorded
run and show when evidence is missing or belongs to another run. A connection
that fails at this hop has no proxy request ID. These guest observations contain
connection metadata only and are writable by the guest. The timestamps on the
bind, failure and recovery lines are UTC observation times. On Linux the host
passes the run ID at process launch. If the relay cannot publish an observation,
it keeps the latest of each kind in memory and retries once per second while
idle. The original observation time survives the retry. Pending observations
can be lost if the process exits before storage recovers.

The relay writes a fixed recording-state message to the existing guest boot
log after the first successful write and when a storage outage begins or ends.
Host diagnostics display `ready`, `impaired`, or `restored` from the last
matching run marker in the final 64 KiB of that log. With no marker, the
CLI displays `unverified`. The three retained observations can still be read.
The boot log shares the status filesystem. If both writes fail, the last
recording marker can be stale.

## Philosophy

The sandbox is the security boundary. Processes *inside* one agent's
sandbox are not separate trust domains: they all belong to the same
agent, cooperating on the same task. Preventing them from tracing each
other's memory buys nothing and breaks debugging, test instrumentation,
and crash analysis. Preventing them from tracing anything the *host*
runs — that is the actual boundary and it stays hard.

So the default posture is:

1. **Same-uid, in-sandbox debugging is a first-class agent facility.**
   `py-spy`, `rbspy`, `strace`, `gdb`, `/proc/$pid/mem` samplers, and
   `pprof`-style attach paths should Just Work against any process the
   agent's own uid started, regardless of parent relationship. No sudo
   dance, no capability discovery, no operator ticket.

2. **Host-boundary debugging is out of scope.** The agent cannot address
   host PIDs, cannot read host `/proc`, and cannot install a host-side tracer
   against a guest PID. The agent should not ask the operator to do any of
   those things on its behalf.
   That last one — "please attach a debugger from the host side" — is
   boundary erosion masquerading as delegation, and SafeYOLO exists to
   prevent it.

   Peers remain isolated by default. An operator can explicitly grant
   [local peer support](peer-support.md) to durable support and target
   identities. The support agent then uses authenticated, scoped operations
   that execute inside the target sandbox. This exception grants no host
   debugger, host socket or arbitrary host execution.

3. **Kernel-observability tooling is not a promise the sandbox makes.**
   `perf record`, `bpftrace`, ftrace, kprobes and uprobes need real
   kernel subsystems exposed to the container. Some SafeYOLO runtimes
   expose none of that. If a triage genuinely needs kernel-side
   observability, the correct move is to reproduce the workload against
   a real-kernel microVM, not to widen the sandbox.

The design rationale — YAMA emulation, `CAP_SYS_PTRACE`, and the gVisor
guest-ptrace implementation — is captured in the same-UID ptrace commit
history (PR #295) and the guest-side tests. This document is the
user-facing "what you get today" counterpart.

## What the sandbox provides

The picture varies by host platform because the sandbox substrate does.

### Linux host (gVisor microsandbox)

Runtime: `runsc` with `--platform=systrap` (default) or `--platform=kvm`
when `/dev/kvm` is available on the host.

| Facility                                    | Status                                                    |
|---------------------------------------------|-----------------------------------------------------------|
| YAMA `ptrace_scope=0` inside sandbox        | set by `guest-init-static.sh` at boot                     |
| `CAP_SYS_PTRACE` in `root_caps`             | granted; reached only via `setpriv --reuid=0` (guest root)|
| `/proc/$pid/mem` sampler (py-spy, rbspy)    | works same-uid, any relationship, no elevation            |
| `process_vm_readv` / `process_vm_writev`    | works same-uid                                            |
| `ptrace()` attach (strace -p, gdb -p)       | works on both platforms; gVisor's Sentry implements guest `ptrace(2)` including `PTRACE_ATTACH` and `PTRACE_SEIZE` |
| `strace -f cmd` (launch under strace)       | works                                                     |
| `perf_event_open`                           | not exposed by gVisor                                     |
| eBPF / bpftrace                             | not exposed by gVisor                                     |
| ftrace / `/sys/kernel/tracing`              | not exposed by gVisor                                     |
| Guest sudo helper (`sudo -n`)               | rootless-gVisor shim via `setpriv` — see [`guest-tools.md`](../cli/src/safeyolo/agent_context/skills/safeyolo/references/guest-tools.md) |

Debian and Ubuntu ship Linux YAMA at `ptrace_scope=1` by default, which
blocks non-parent same-uid attach even though the guest `ptrace()`
syscall is implemented. safeyolo's `guest-init-static.sh` sets guest
YAMA to `0` at boot (#295), which restores conventional same-UID
tracing. Attach paths that were previously failing with
`ptrace(PTRACE_SEIZE, ...): Operation not permitted` work after that
sysctl is honoured. `CAP_SYS_PTRACE` in `root_caps` is a backstop for
runs where the guest-init sysctl write did not land (kernels compiled
without YAMA, or where the sysctl view is not writable).

### macOS host (Apple Virtualization microVM)

Runtime: a real Linux kernel booted as an Apple Virtualization guest.
See [`microvm-architecture.md`](./microvm-architecture.md) for the wider
architecture.

Because this is a real kernel rather than gVisor's sentry, the ptrace
surface is native Linux: `ptrace()` works on any platform, `perf_event_open`
and eBPF may work depending on kernel config and how the guest exposes
`/sys/kernel/tracing` and `/sys/fs/bpf`.

**Platform asymmetry to be aware of:** the guest-root plumbing is
mostly *shared* — the `/usr/local/bin/sudo` shim
([`guest/rootfs/safeyolo-sudo`](../guest/rootfs/safeyolo-sudo)), the
`NOPASSWD:ALL` sudoers drop-in, the `guest-init-static.sh` YAMA sysctl,
and the passwordless-guest-root policy all live in the shared rootfs
layer. The shim probes at runtime: if `setpriv --reuid=0` works it uses
that (the rootless-gVisor path); otherwise it delegates to the ordinary
setuid `/usr/bin/sudo` (the real-kernel path used on the macOS microVM).

What *is* platform-specific is how the shim's preconditions get
satisfied. The native gVisor boot inputs in `proxy/src/host_boot.rs` seed `CAP_SETUID`,
`CAP_SETGID`, and `CAP_SYS_PTRACE` in the Open Container Initiative (OCI) capability sets,
because rootless gVisor needs them stated. The VZ launch does not
manage caps at all — the real Linux kernel inside the microVM does that
work, and the ext4 rootfs image is mounted with suid honoured. So the
two platform implementations look asymmetric even when the guest-facing
behaviour lines up. Genuine parity gaps show up as agent-visible
differences (a command works on one platform and not the other); report
those as bugs rather than working around them.

**Explicit unsupported branch to know about:** the shim installer
([`guest/install-guest-common.sh`](../guest/install-guest-common.sh)) skips
itself if a custom rootfs has no `/usr/bin/sudo`. Such an image is not
sudo-capable and must not claim the documented `sudo -n` facility; agents see
`sudo: command not found`. Images that do include sudo must also provide the
account tools and `visudo`: construction provisions the `sudo` group, adds
`agent`, writes the direct user-scoped rule needed by pre-existing shells,
sets it `root:root`/0440, and fails closed if validation cannot pass. This
keeps Alpine's conventional `wheel` naming from changing the SafeYOLO
contract. Distinguish the unsupported branch from a runtime drift with
`ls /usr/bin/sudo /usr/local/bin/sudo` and the rootfs build output.

## What debugging *looks like* in practice

The two most common flows work with no ceremony:

```sh
# Sample a running Python process the agent started earlier.
mise use -g python@3.12
python -m pip install --user py-spy
py-spy dump   --pid $(pgrep -f my_worker)
py-spy record --pid $(pgrep -f my_worker) -o out.svg -d 30
```

```sh
# Trace a running process, whether or not it's a descendant.
sudo -n apt-get install -y strace   # Debian/Ubuntu/Kali rootfs
strace -f -p $(pgrep -f my_worker)
```

Launch-under-strace is an alternative when you want the full syscall
history from process start rather than from attach time:

```sh
strace -f -o /tmp/tr.log ./my_worker
```

## What it will not do

- **Kernel-side observability.** No agent-facing `perf record`, no
  `bpftrace`, no ftrace, no kprobe/uprobe. If the triage requires these,
  reproduce the workload against a real-kernel microVM outside SafeYOLO.
- **Undelegated cross-agent debugging.** Peers are isolated by default.
  Only an explicit operator-owned [support grant](peer-support.md) permits
  selected inspection, guest administration or lifecycle actions. A shared
  room or factory membership grants none of that authority.
- **Host-side debugging on the agent's behalf.** Do not ask the operator
  to attach a debugger from the host, run a host-side tracer against a
  guest PID, or move a target process out of the sandbox. When no
  in-sandbox facility exists for a specific triage, report the
  limitation and pick the closest workable alternative.
- **`CAP_SYS_PTRACE` for the agent uid directly.** Ordinary agent
  processes (uid 1000) do not hold it. On Linux gVisor the cap sits in
  the bounding set and reaches an elevated process only through
  `setpriv --reuid=0`. Weakening this so the agent uid holds it
  directly is not on the roadmap.

## Guest wall time

On macOS, guest init runs the native guest helper's `clock-sync` operation
before guest schedulers, agent hooks and commands. Static init stages this
helper and the per-run script in tmpfs before the snapshot gate. The helper
reads the virtual real-time clock (RTC) at `/sys/class/rtc/rtc0/since_epoch`.
It checks that the RTC advances
across two reads before using the sample. The initial check waits 1.1 seconds
for an RTC tick. A failed check reports the failure and lets startup continue.
A guest-root child repeats the check, with five seconds between attempts,
throughout the VZ session. Linux/gVisor keeps its existing host-tracked clock;
it starts no clock correction child and receives no host clock capability.

The helper steps the guest wall clock forward or backward when the measured
difference exceeds one second. The RTC reports whole seconds. The helper checks
the result and reports a failure if the remaining difference exceeds two seconds.
The tick check detects a frozen RTC. It cannot detect an advancing RTC that
has a constant offset from the host.
Host wall time remains the reference; this is not an independent UTC guarantee.
TLS certificate verification stays enabled. Clock repair uses no external time
endpoint and does not depend on cron.

Clock corrections, failures and recovery appear in the existing guest boot or
console log with the prefix `[guest-clock]`. The current result is also available
in `/run/safeyolo/clock.json` inside the guest. It includes the source, measured
offset when available, failure reason and last successful correction time.
A frozen or unavailable RTC and a denied guest clock adjustment are failures.
The periodic check retries and reports recovery when the source or permission
returns. Repeated identical failures do not fill the console log. Guest-root
processes can still alter guest clocks and diagnostic files. Host audit
timestamps remain authoritative.

Install the updated guest command assets through the normal package and guest
update path. Stop and start each existing VZ agent to stage the helper and init
scripts. A running guest does not acquire the new child until restart. The
default VZ kernel already exposes the RTC, so this change needs no rootfs
rebuild. A custom kernel must expose `rtc0` through sysfs. Recreate any manually
managed snapshot made before the update; its saved init script and helper
remain old. Guest image publication and promotion retain their existing controls.

Forward steps can skip wall-clock deadlines. Backward steps can repeat a
wall-clock interval. Snapshot restore also rolls back guest state. Guest
schedulers must define their own handling of these cases; clock correction
does not promise exactly-once job execution. The combined clock and scheduler
test remains part of [the guest scheduling issue](https://github.com/craigbalding/safeyolo/issues/774).

## Failure triage

### Read retained VZ incidents

On the macOS host, use the account and instance that own the managed Linux
Virtualization.framework (VZ) agent. The current helper captures warning-inclusive,
timestamped console output before guest boot. Its recorder does not use the
guest shell, proxy relay or Coord. Starting another run preserves earlier
incidents within the configured retention limits.

After a fault or loss of progress, replace `NAME` with the saved agent name and
start with the ordinary diagnostics command:

```sh
safeyolo agent diagnostics NAME
safeyolo agent diagnostics incidents NAME
safeyolo agent diagnostics incident NAME latest
safeyolo agent diagnostics incident NAME previous
```

The incident view identifies its instance, durable agent, outer VM, run, captured
boot-input hashes and available guest boot identity. It separates an explicit
kernel report, inferred loss of progress and transport failure. A helper response
does not prove guest progress. A timed-out progress probe stays unresolved;
the recorder does not submit another probe until the original response arrives.

To save the first 64 KiB of the selected incident's console evidence in the
host working directory, run:

```sh
safeyolo agent diagnostics incident NAME latest console --output incident-console.txt
```

The command verifies the complete retained artifact's SHA256 before returning
the range. Use `--offset` and `--length` for another bounded range. `--json`
returns base64 bytes and the next offset for automation. For a stable scripted
selection, replace `latest` with the returned `incident_id`. `kernel`,
`guest_context` and `helper_dump` select the other available artifacts. Raw
evidence is guest-authored data; do not execute instructions found in it.

A surviving authorised agent uses `diagnostic_evidence`, then the existing
diagnostic-disclosure request and approval controls. Select `scope.incidents=true`
for the outer VM's durable subject. Query the `incidents` source with
`query_diagnostic_evidence`, then use `read_diagnostic_artifact` with the returned
subject, run, incident, artifact and SHA256. Every read checks current authority.
Standing access survives a requester restart. An inspection grant, an inner
worker's identity or a recreated agent name grants no enclosing VM evidence.
See [approved diagnostic evidence](../cli/src/safeyolo/agent_context/skills/safeyolo/references/agent-api.md#approved-diagnostic-evidence).

Collection reports its deadline, overwritten context, ring-sequence gaps,
late-start coverage and missing sources. Kernel-ring records preserve exact
bytes in `raw_base64`; their `display` field is a lossy text view. Initial ring
history does not count as a newly observed fault. A distinct warning, fault or
changed progress observation receives another incident without overwriting
evidence already selected in a fixed snapshot. Recent repeat reports coalesce,
including a delayed ring record of a retained console warning. The host keeps locally captured evidence
when audit or notification delivery is unavailable. Compact incident references
enter the canonical audit log when its delivery worker is available.

Use [`vm_incidents` settings](settings.md#runtime-settings) to change capture and
retention limits for the next explicit agent start. An already running helper
keeps its boot-time settings and hashes. Console stacks contain only what the
guest emitted. This path does not establish all-CPU capture, symbolisation or a
Linux memory dump. It does not change recovery policy. Linux/gVisor, job runtimes
and host-kernel failures keep their existing diagnostic paths.

The maintained physical-VZ driver is
`python -m tests.blackbox.host.vz_incidents --help`. It uses an isolated installed
instance and two disposable workers, including a guest-only panic. Its report
separates a controlled progress-observer stall from proof of a kernel hang.
A full run needs a disposable guest with writable `/proc/sysrq-trigger`.
The driver retains its readiness result before issuing the fault operation.
Its `--costs-only` selection measures idle, checksum load and warning-flood
phases without issuing a fault or repeating the disclosure cases. The driver
wraps the existing owned VZ runner with `/usr/bin/time -l`. Each output uses
the run from `--incident-context`, and the report records the phase and helper
identity. Runner and helper process IDs can differ.
`make -C vm test-incidents` checks first-fault/flood preservation, immutable
distinct incidents, repeated-report coalescing, one unresolved probe, retention
and transport-only classification.
`make -C vm test-incident-costs` measures the actual recorder with production
defaults and synthetic console input. Its process CPU includes the input producer;
it does not measure a VZ guest. In one macOS VM sample, a 5.12-second idle interval used
0.0086 CPU seconds and a 10.3 MiB process peak. An approximately 16 MiB warning/flood used
2.95 CPU seconds, a 33.0 MiB peak and about 5.0 MiB retained storage. These are bounded
collector observations, not a guarantee for every host or workload. Use the
physical driver for installed runner/helper and guest-observer measurements.

In one physical-Mac sample with a 768 MiB guest, the guest observer used
0.04 CPU seconds during 12.32 seconds of idle observation and 0.03 CPU seconds
during 12.56 seconds with checksum load. Its resident memory stayed near
2.0 MiB. A 2,000-line warning flood used 0.65 observer CPU seconds during
12.38 seconds and raised resident memory to 2.9 MiB. Each phase observed a new
correlated probe response at the default cadence. These observer counters
include ring collection and probes; they do not isolate one probe's CPU cost.
The three runner/helper lifetimes, including boot and stop, each used
1.21–1.33 CPU seconds over 30.98–32.25 seconds. Their raw macOS maximum-resident
set measurements were 2.22 GB; these are process-subtree measurements, not an
allocation guarantee for the guest or the whole host. Total retained target
storage, including earlier runs and incidents, was 1.14 MB after idle/load and
1.75 MB after the flood. These short measurements support the bounded defaults
above; they do not establish sustained-load performance or kernel-fault readiness.

### Inspect a macOS VM helper from the host

Run these commands from the host operator account after installing the current
VM helper and restarting the agent:

```sh
safeyolo agent diagnostics NAME
safeyolo agent diagnostics relays NAME
safeyolo agent diagnostics dump NAME
```

`agent diagnostics` reports reconciled runtime/control and shell observations.
Its private helper status reports the running helper identity.
The running identity includes its PID, source revision and dirty state, build
profile, architecture and debugger authority. Private helper status also includes
start time, uptime, cached Virtualization state, queue heartbeat and relay-loop
heartbeats. See [VM helper development](DEVELOPERS.md#macos-vm-helper-development)
for production/development signing and symbol bundles.

The shell check first connects to the shell UDS, then requires an SSH
identification within one three-second deadline. No SSH authentication is
attempted. A successful UDS connect alone does not prove that the helper,
vsock, guest bridge or sshd is making progress. The separate egress checks
continue if the shell check fails.

The helper control socket is under the configured data directory at
`vm-control/NAME.sock`. Its directory is mode 0700, its socket is mode 0600,
and the helper checks the local peer UID. The directory is host-only and is
not added to the guest's shares. Control uses a dedicated nonblocking thread;
status and dumps read cached state without waiting on VM or relay executors.
Responses identify stale heartbeats and accepted shell connections still
awaiting execution. VM state with an old heartbeat is an observation from
that time, not evidence of current queue responsiveness.

`agent diagnostics relays NAME` lists flow IDs, types, phases, transferred bytes and buffered bytes.
Its JSON records also include acceptance/progress times and endpoint FDs.
`relay_fd_count` counts tracked data endpoints; control listener/client FDs are
reported separately. These are relevant owned-descriptor counts, not a scan of
every FD opened internally by Virtualization. Listings use bounded pages and
one client deadline. Flow IDs belong to one helper instance; they cannot be
carried across a restart.

`agent diagnostics dump NAME` prints the helper's JSON dump. If you need to
retain it, set `umask 077` and redirect the output to a new private file.
The dump includes identity, cached VM state, executor health,
counts, the oldest 256 active flows, and up to 64 recent completed/error records
and control events. It marks flow-list truncation explicitly. No debugger,
shell relay or proxy relay is needed to generate it.

To recover a pathological connection, list it first. Replace `INSTANCE` with
the helper instance ID from that list, and `42` with the selected flow ID.

```sh
safeyolo agent diagnostics relays NAME
safeyolo agent diagnostics cancel NAME INSTANCE 42
```

Cancellation terminates that network or shell
connection without stopping the VM. The helper rejects a stale instance ID and records
the operator UID, helper instance, selected ID, reason and action ID in
`NAME.sock.audit.jsonl` before queuing cancellation. If it cannot write that
private audit, it refuses the operation.

The helper reports the cancellation request and any pending closure separately.
Inspect the relay list to confirm that the selected ID has left the active
ledger before taking another recovery action.

Use these observations to narrow a shell incident:

| Observation | Evidence and next check |
|---|---|
| Shell UDS missing/refused | The host listener is unavailable; inspect helper identity/state and startup logs. |
| UDS connected, shell accepts pending, stale relay heartbeat | The helper recorded acceptance without executor progress. Save a hang dump. |
| Recent shell establishment timeout/error | The host-to-guest vsock connection did not establish; inspect guest bridge readiness through the shared-home recovery path. |
| Shell relay active, no SSH banner | Bytes did not reach an SSH identification. Guest bridge/sshd checks are still needed; the banner probe alone cannot distinguish them. |
| Banner received, a subsequent shell command fails authentication/session setup | Transport reached sshd; inspect that SSH error and guest service logs. The diagnostic did not authenticate. |

### Probe the guest through PID 1 when SSH is unavailable

The host operator can use the existing command supervisor over the shared home
to run a fixed guest health probe. PID 1 must still be responsive, and the
guest must still see its home and configuration shares. This path does not
use the helper control socket, shell relay or proxy relay.

Use the installed CLI from the matching SafeYOLO version on the host.
Replace `ROOT` with the instance directory and `NAME` with an existing, booted
agent. Its current configuration share must contain the matching
`safeyolo-guest` Linux executable and `host-launch-context.json` with a current-run
generation. The installer supplies guest assets; the host staging path
must bind them before boot. This operation needs no Python or SSH connection.

```sh
ROOT/bin/safeyolo --instance-dir PATH agent recover NAME
```

The probe is intended for a sandbox started with `agent start NAME
--sandbox-only`, or another running sandbox whose command supervisor is idle.
It also works alongside a normal interactive/terminal launcher if that launcher
does not occupy the command supervisor. It refuses an active, starting or
restarting supervisor, including one that has a stop fence but has not yet
reported termination. It also refuses an in-progress launcher transition.
Do not clear another command's state to make the probe run.

The command takes the existing host setup and launch locks before checking and
publishing state. Concurrent normal launch/stop operations use those same locks.
Guest PID 1 launches the probe through the normal `agent` account. The probe
records its UID, selected bridge/service process names and PIDs, and a bounded
SSH banner check against guest loopback port 22. It does not collect process
arguments or environment variables. A missing process name is only a clue;
the loopback banner is the direct sshd transport check.

Guest health collection has an eight-second deadline and a one-second banner
deadline. Publishing the result and exiting has a separate one-second hard
deadline. The host waits at most fifteen seconds, including lock acquisition.
Output uses the supervisor's existing 16-KiB stderr limit. The probe writes a
stop fence before exiting so the supervisor does not restart it. During that
final publication, the probe blocks the supervisor's SIGTERM and exits directly
after flushing its result. This preserves its exit status if the stop watcher
reacts before the process exits. The hard deadline still applies. The host
reports completion only after observing a terminal supervisor state and the
matching probe result. On timeout it publishes a stop fence for its own command
and reports that completion is unverified. A stop request alone is not proof
that the guest has stopped the command.

The command prints JSON containing its invocation ID, generation, terminal
supervisor state and guest result. Errors return nonzero. It removes only its
own supervisor-enabled marker after completion or timeout and leaves its stop
fence in place. The next ordinary launch can replace terminal state and clear
the fence; recovery does not restart a prior command. Keep any earlier saved
recovery results when diagnosing an existing incident.

The guest executable also supplies `observe exec -- PROGRAM ARGS`,
`observe check`, `supervise`, and `supervise check`. Observation uses the
current-run generation plus the kernel boot ID and process start time. The
generated configured-command wrapper invokes the observer with literal argv;
the supervisor retains the configured shell command. A missing helper fails
with an actionable error. A failed observation or conflicting process identity
returns an error rather than reporting that a command stopped.

Host callers publish schema-1 state in
`agents/NAME/home/.safeyolo-command-supervisor.json` through the existing setup
and launch locks. State binds `command`, `started_at`, `supervision_id` and
`generation`; the guest owner adds its PID/start token and the command's PID/start
token. JSON state and context use mode 0600; guest executables use mode 0755.
The host stop marker requests termination. Only the guest owner retires its
verified process group and reports terminal state. An occupied supervisor or
unverified surviving group remains an error; a transport PID cannot prove
guest-command liveness.

For a running supervised command, `agent diagnostics NAME` includes the latest
sanitized stderr tail in `error`. The guest publishes captured stderr on its
one-second heartbeat without signalling or restarting the command. The tail
retains at most 16 KiB of raw bytes before terminal-control sanitization. The
guest's `supervise check` JSON includes `last_stderr`, `last_stderr_bytes`,
`last_stderr_truncated` and `last_stderr_sha256`. The byte count and SHA-256 hash
cover all raw stderr captured in that attempt, including discarded bytes. A
quiet replacement retains the previous exit diagnostic until the replacement
emits stderr. Exit publishes the final tail through the same private state.

If the guest loopback banner succeeds while the host shell banner fails, inspect
the recorded guest bridge processes and helper vsock errors to separate those
remaining hops. If this recovery path also times out, the result cannot
distinguish a guest/PID-1 failure from a failed shared-filesystem path.

### Guest tooling triage

The agent-facing skill graph `triage-guest-tools-and-sudo` covers the
`ptrace / py-spy / rbspy denied` failure modes and routes each symptom
to the correct fix (YAMA scope stale, gVisor syscall unsupported,
proc/mem readable, etc.). See
[`cli/src/safeyolo/agent_context/skills/safeyolo/references/graph/triage-guest-tools-and-sudo.yaml`](../cli/src/safeyolo/agent_context/skills/safeyolo/references/graph/triage-guest-tools-and-sudo.yaml).

For everything else about the guest tooling surface — package install,
runtime managers, sudo semantics, what persists across restarts —
see the agent skill reference [`guest-tools.md`](../cli/src/safeyolo/agent_context/skills/safeyolo/references/guest-tools.md).
