# SafeYOLO-in-SafeYolo Linux Lab

Use the Lab workflow to compare an owned request before and after a
change to an inner instance's policy. The outer SafeYOLO remains the security
boundary. Lab retains the controller, experiment files and evidence when you
exit its viewer.

## Start the Lab

Run the following command on an Ubuntu host as the account that owns the
workspace. Use an [installed instance](installation.md#install-and-start)
with its prepared Ubuntu rootfs, runsc and Lab assets. Select the supported
systrap runtime through the normal host setup. The Lab guest needs Bash, tmux,
flock, curl and mise. The workflow prepares Codex in that guest and checks its
own normal authentication before starting the controller.

In this example, `/srv/lab-outer` is that installed instance and
`/srv/experiment` is an existing workspace owned by your account. Lab reuses
the installed Linux CLI and proxy as inner inputs. These inputs do not share
writable state or authentication with the inner instance. Lab copies only those
two executables into its read-only guest share; it does not mount an outer
instance's tokens or policy.

```sh
/srv/lab-outer/bin/safeyolo --instance-dir /srv/lab-outer lab \
  --workspace /srv/experiment \
  --objective 'Compare the same owned request before and after a narrow policy change'
```

Lab provisions its owned agent and opens the persistent Codex controller.
Supply any missing normal Codex login outside the experiment panes. The
controller receives the objective and proposes the smallest experiment before
changing policy. No guest-shell command or pane discovery is needed to enter
the Lab. See the [Lab entry](../cli/README.md#lab) for retention, recovery and
teardown choices.

To select a different prepared Linux build, add `--nested-assets PATH`. That
directory must contain `bin/safeyolo` and `bin/safeyolo-proxy` for the guest's
architecture, at the same source commit and profile. A missing or mismatched
input reports failure and retains the Lab for repair.

## Inner instance and outer boundary

The selected request experiment uses a fresh, proxy-only inner instance:

```text
owned Lab request -> inner agent Unix socket -> inner SafeYolo
                  -> outer proxy at 127.0.0.1:8080 -> owned HTTP destination
```

The controller uses the staged `prepare-nested.sh` helper. It initializes a
private instance under `$HOME/.safeyolo/lab-inner`, with a new instance identity,
tokens, certificate authority and policy. It configures the `lab-client` Unix
socket and saves `policy-original.toml` before any experiment change. It refuses
to overwrite a retained instance. The helper checks CLI/proxy identities,
the inherited outer proxy URL and readable `SSL_CERT_FILE` before preparation.

The inner `config.toml` selects `parent_proxy = "http://127.0.0.1:8080"` and
Admin port `19090`. The inner proxy has no TCP request listener that could shadow
the outer proxy. The controller starts it through the inner CLI and
sends the owned request through the configured Unix socket. This experiment
needs no second model or inner sandbox. All external traffic still traverses
the outer proxy; keep inherited proxy and certificate trust settings intact.

Each proxy adds an instance-specific Via token. Another instance's token can
pass through; a request returning through the same instance receives a `508`
loop block. The default is selected when the proxy starts. An explicit
`via_token` in the inner configuration selects a different test token.

Bind one owned HTTP destination and a marker before the experiment. Observe
delivery with the initial policy. Ask the operator to authorize a deny for
that destination in the inner policy, then observe that the same request does
not deliver. Apply changes with the inner CLI's normal `policy check`,
`policy apply` and `policy show` commands. Restore `policy-original.toml` and
observe marker delivery again. Independently inspect destination records and
responses. Keep the outer policy unchanged and verify an outer control request
throughout. Process status and the controller's explanation do not prove these
effects.

Exit the viewer with `Ctrl-a d`, then run the same outer instance's `lab`
command without creation options. Lab selects the existing controller and
evidence. You can intervene in its ordinary persistent shell panes. Before
teardown, stop the owned inner proxy with its CLI and verify that its
socket and process are stopped. Restore reversible faults and preserve useful
evidence before removing any explicitly selected experiment files.

## Experiments that also need an inner sandbox

The request experiment above does not require a rootfs build. An experiment
that launches another runsc guest needs the additional host runtime
inputs and an unpacked rootfs. Use a guest-local filesystem such as `/var/lib`
for those nested guest images, source and state. Outer host mounts can use
VirtioFS, which cannot preserve the subordinate UID/GID `100000` ownership
required by rootless runsc. Keep any rootfs builder output on the same
guest-local filesystem. See the [guest build reference](../guest/README.md)
for its package floor, including rsync and e2fsprogs.

The maintained host operations select the instance with `--instance-dir`.
Use `agent create`, `agent start --sandbox-only`, `agent shell` and `agent stop`
for an owned inner guest. `--sandbox-only` boots without starting a coding model.
`start` and `stop` control the inner proxy separately from the guest. Stop both
before deleting that instance. Do not delete a retained NATS pidfile or signal
an unverified process.

Without a usable systemd user scope, the Linux launcher requires a delegated
cgroup v2 memory subtree. See
[Linux worker memory limits](installation.md#linux-worker-memory-limits) for
the delegation and launcher placement requirements. A limited inner worker
refuses to start if the launcher cannot apply and verify its own memory
boundary. A shared outer ceiling does not establish a per-worker limit.
The virtual cgroup filesystem inside gVisor does not provide this host boundary.
With a usable user manager, the existing `systemd-run --user --scope` path
remains active. The native fallback does not add CPU or swap controls.

On a real SafeYOLO Virtualization.framework (VZ) guest, trusted guest init
mounts or reuses cgroup v2 and delegates `/sys/fs/cgroup/safeyolo-1000` to
the `agent` account. Init and control services use its `services` leaf.
Nested workers use distinct leaves under the empty delegated domain.
This preparation runs before services start. It does not expose writable
host cgroups to gVisor workers. If preparation fails, the boot log reports
the missing delegation and limited nested launches refuse to start.

## Nested worker qualification

A complete factory inside a Linux/gVisor day agent is not qualified. The
[#1450 investigation](https://github.com/craigbalding/safeyolo/issues/1450)
reached a concrete worker bootstrap blocker with ARM64 runsc
`release-20261005.0-safeyolo.1`. The proxy-only Lab and the
[nested Docker recipe](nested-docker.md) retain their separate scope.

After initializing a private inner instance, native worker creation and host
preparation succeeded. Guest-local storage preserved the subordinate root
ownership and required access-control lists. The inner proxy started with
the outer proxy configured as its parent. Native `agent start --sandbox-only` then failed
during runsc container creation:

```text
cannot read client sync file: waiting for sandbox to start: EOF
```

The gofer, which supplies the guest filesystem, stopped at
`error setting MS_UNBINDABLE`. The inner runtime uses that mount flag to
prepare its filesystem root. The
[pinned gVisor implementation](https://github.com/google/gvisor/blob/97e8e896904cb364319cd9758241d3f0bd27a6f4/pkg/sentry/syscalls/linux/sys_mount.go)
explicitly rejects the flag. An isolated user and mount namespace with
`CAP_SYS_ADMIN` could mount tmpfs, but the unbindable operation returned
`EINVAL`. The existing `nested_docker` setting adds guest capabilities and
permits namespace operations; it does not implement this missing mount behavior.

The smallest follow-up is to implement and qualify unbindable mount semantics
in the outer gVisor runtime, then repeat the native worker bootstrap. Preserve
the gofer's mount isolation; ignoring the error does not supply those semantics.
This investigation did not replace workers, change outer policy or add host
privileges.

Inner worker entry, stop/restart after a successful boot, two-layer policy and
worker isolation, a real factory task, persistence and recovery remain unproved.
Namespace-holder loss and the separate `NS_GET_USERNS` recovery path were not
reached. The observed systemd warning confirms direct launch without inner
`MemoryMax` or `CPUQuota`; no independent inner resource limit was demonstrated.
The issue retains the exact baseline, failed operation, diagnostic reproduction
and independent review disposition.
