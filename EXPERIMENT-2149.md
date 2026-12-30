# Conventional Linux guest experiment: findings for #2149

An official Debian ARM64 NoCloud disk boots through the Extensible Firmware
Interface (EFI), with a writable ext4 root, the distribution kernel and systemd
under Bristol's existing confinement. The host uses Virtualization.framework
(VZ). The existing virtual socket (VSOCK) transport supports authenticated Agent
API access, gateway route checks, an approval rejection and a real interactive
Bash terminal. API means application programming interface.

**The real coding turn and Coord integration remain unproven.** Claude exited
with a local login error. Its ordinary authentication status confirms that this
disposable instance has no selected model binding. No second paid turn was
attempted. Craig reviews these findings before any further trial or production
work. This prototype must not merge into production.

## Scope, source and budget

- Issue: [#2149](https://github.com/craigbalding/safeyolo/issues/2149).
  The assignment and its authentication delta remain authoritative.
- Branch: `experiment/2149-research-guest`.
- Starting commit: `8370470e0ef21c3d1b650e91484efe234c616b81`.
- Prototype commits: `a90d7b0e9991393affb0a66cd2a1f59d17485ab5` and
  `f10e6708e94ddae34cb0b2eee1907b89fed9da18`. Subsequent changes to this report
  do not change the compiled or test inputs.
- Estimate: L / High. First experiment command: the nonprivileged Bristol SSH
  preflight, at `2026-12-29T22:50:54Z`. Core deadline: `2026-12-30T00:20:54Z`.
  Overall deadline: `2026-12-30T01:50:54Z`.
- The final guest observation finished at approximately `23:54:22Z`. Report
  preparation and publication follow within the same overall budget.
- Independent probe limits after the core attempt: NIC 10 minutes; native
  storage 15; encryption 10; upgrade/reboot 8; NFS, host encryption and profile
  checks 5 each; standard comparison 10. A separate five-minute replacement
  run followed source binding. The first replacement run used its 120-second
  failure timeout; source transfer and correction added preparation time.
  These limits did not extend the overall deadline.

Only `VMConfiguration.swift` changes runtime code. `RESEARCH_GUEST` enables
the experimental EFI/writable-root path through `SAFEYOLO_RESEARCH_EFI_STORE`.
`SAFEYOLO_RESEARCH_NIC=isolated` explicitly enables a frame-dropping virtual
network interface (NIC).
Ordinary builds retain direct Linux boot, a read-only root and no NIC. The
production CLI, configuration schema and defaults have no changes.

## Environment and inputs

| Input | Observed value |
| --- | --- |
| Host | Bristol, Apple M4 Pro, Mac16,11, 14 CPUs, 64 GiB RAM |
| Host OS | macOS 26.6.2, build 25G83, arm64 |
| Account | `sy-agent`, UID 502, existing confined SSH route |
| Compiler | Apple Swift 6.4, swiftlang-6.4.0.34.1, clang-2100.3.34.1 |
| VM settings | 2 vCPUs, 2048 MiB RAM; one VM at a time |
| Research image | Official Debian NoCloud ARM64, Debian 13.8, build 20261217-2695 |
| Guest kernel | `6.12.122+deb13-arm64`, Debian package `6.12.122-1` |
| Guest init | systemd `257.13-1~deb13u1` |
| Standard comparison | Retained Debian 13.7 guest, kernel 7.3.3, private prepared upper |
| Coding client | Native Linux ARM64 Claude 2.1.318 |
| Reused proxy | Production-profile macOS binary, source `b356adec828bceeed9b12f3aec3abab12837d939` |

The reused proxy predates the selected source baseline. The control checks prove
that binary and this fixture; they do not qualify the current production proxy.
The gateway test service has no upstream credential. Provider credential
injection and a real model request were not established.

The source image was downloaded through the configured proxy from
[Debian's official image directory](https://cloud.debian.org/images/cloud/trixie/latest/).
The download returned HTTP 200: 403,439,616 bytes in 12.637 seconds, once.
Its SHA-512 matched the official `SHA512SUMS`:

```text
84d576b31c5ff7e09995a35b753ebda2bb358ec3f010962024e103be1fb7a08447580adc68f71e1e3ada8ed2aedc520415c10943725c2184c42a109ec5cdd49a
```

The corresponding Debian JSON metadata, checksum list and exact image remain
at `/evidence/forge/2149/`. The `latest` URL can change. A guessed dated image
URL returned 404; no stable archive URL was established. Use the retained
verified image for this reproduction, or require the same digest when acquiring
it again. Do not silently substitute new bytes.

The installed Seatbelt profile's observed SHA-256 was
`a7a6d5912c39a7a44dd596ee907af8e91a9487a0fe5da04cde1da00faa856ead`.
This differs from the older profile receipt in standing context. No profile,
entitlement, host account or host permission was changed. No Bristol root,
sudo, elevation or privileged helper was used. The maintained `run-vz-test`
wrapper owned every VM launch and its cleanup.

## Compatibility matrix

“Unchanged” means an existing mechanism worked in the tested boundary.
“Adapted” means this prototype or its disposable provisioning was required.
“Failed” describes a reached attempt. “Unproven” is an outstanding outcome,
including an experiment without its necessary input.

| Experiment | Status | Evidence and limit | Smallest next input or test |
| --- | --- | --- | --- |
| Official EFI distro boot | Adapted | EFI variable store, writable partition, distro kernel and systemd; unattended clean shutdown. `proof/boot-1.txt`. | Review the small boot-device and provisioning changes. |
| Authenticated identity over VSOCK | Unchanged | Authenticated health 200; anonymous 401; gateway reports `research`. `proof/integration-3.txt`. | Repeat with the selected current proxy only if a further trial is chosen. |
| Gateway allow/deny | Unchanged | Owned `/value` returns 200; `/write` returns 403 `ROUTE_DENIED`; denied destination returns 403. No upstream secret. | A ready, authorized model service binding for this instance. |
| Approval | Unchanged | Request 428; canonical owned request was read, rejected with the native CLI, then read back as rejected. No target retry. | No replay needed for this observed rejection. |
| Interactive shell | Unchanged | Real Bash PTY, `test -t 0`, UID/GID 1000 and a persisted home canary. `terminal-control.log`. | Retain this result separately from coding readiness. |
| Complete coding turn | Failed; core unproven | Claude exits 1 with `Not logged in`. Later `auth status --json` reports `loggedIn: false`, `authMethod: none`, `apiProvider: firstParty`. | The existing authority owner must select and supply the disposable caller's gateway binding and ordinary launcher. No new credential is requested here. |
| Coord through that harness | Unproven | The coding turn never ran; no substitute room, task or broker was created. | A working authorized harness binding, then one ordinary Coord operation. |
| Second operator image | Unproven | No second compatible EFI disk was supplied. The replacement below uses the same Debian image. | One operator-selected compatible disk, preserved original and disposable copy. |
| Kernel/package upgrade | Unproven | Configured Debian metadata already selects installed kernel `6.12.122-1` and systemd `257.13-1~deb13u1`. Installing cryptsetup is provisioning, not upgrade proof. | A supported newer distro kernel/package candidate. |
| Reboot and local persistence | Adapted | Boot ID changes; kernel is unchanged; writable root, no-NIC state, shared proof mount and shell canary return. `proof-reboot/integration-9.txt`. | Recheck API identity, policy, normal mounts and harness session after a real upgrade. |
| No-NIC network boundary | Unchanged | Only loopback and no default route before and after reboot. VSOCK remains the control transport. | No external-path claim for a future NIC mode. |
| Explicit controlled NIC | Adapted | A Unix datagram socketpair terminates in this helper. It logs EtherTypes and drops every frame. Guest root changes MAC, IP and route; UDP gets no reply. Cleanup removes addresses/routes. | A separately selected managed forwarder if further network research is wanted. |
| DNS, non-HTTP, NAT, bridge | Unproven | The dropper observes IPv4, IPv6 and ARP frames. It does not interpret DNS or authorize application traffic. No NAT, bridge or external forwarder was installed. | Define the host-enforced forwarding boundary before testing reach. |
| Native ext4 | Unchanged mechanism; adapted probe | One 128 MiB serial-selected disk; first format, restart, reuse and same-image replacement preserve UUID and canary. Wrong-filesystem mounts fail without reformatting. | No new disk abstraction is indicated by this result. |
| Reverse NFS | Unproven | Capability review found no prepared export, VSOCK NFS adapter or permitted host mount fixture. No export or mount was attempted. Finder/CLI access, host-write denial, caching, crash cleanup and performance are untested. | A permitted nonprivileged macOS mount route and a selected guest export/adapter. Do not infer universal unavailability or request root from this result. |
| Guest Linux Unified Key Setup 2 (LUKS2) | Adapted | Synthetic file inside native ext4: correct key reopens data after restart and replacement; wrong key and locked plaintext mount fail; mapping closes. `LUKS_PROBE_COMPLETE` in storage logs. | Test a selected encrypted home and ordinary harness provisioning if continued. |
| Encrypted home/session journey | Unproven | Only a synthetic log was encrypted. The home, Claude configuration and key template remain plaintext. No unattended/interactive unlock or recovery journey was qualified. | Decide key custody and unlock behavior before a real home trial. |
| Host encryption with VirtioFS | Unproven | No selected accessible encrypted host directory was supplied or created. No privileged DiskImages route was attempted. | An already accessible operator-selected encrypted directory. |
| Existing restrictive profile | Unchanged | EFI, disks, VirtioFS, VSOCK and the drop-only socketpair worked without new permissions. `ps` execution and sibling signalling were denied. | NFS and host-volume requirements remain unknown until their actual consumers are selected. |

The canonical approval was `apr-40ff8e8790ee4bf99b971403695d705c`, request
`req-a6e2b54874544f31b812660fab91b384`, for the owned `research` caller at
`127.0.0.1:46375`. The retained before/decision records identify that exact
request. The guest initially printed no approval ID from the 428 body; the
controller selected the sole canonical pending record and the guest read its
rejected status. An explicit target check was added to the retained controller;
the already-reached record matches it. This assertion was not a second run.

The later guest authentication check ran as UID 1000. No selected provider
environment variables, `.claude/settings.json`, `.claude/.credentials.json`,
or generated SafeYOLO launchers were present. The disposable proxy defines
only the credential-free `probe` service. Existing Forge/Lens authentication
in another instance does not create access in this instance.

## Measurements and their limits

These are bounded observations, not a performance qualification. Host caches
were warm; there was no cache flush. No cold boot-to-agent-readiness result
exists because the coding harness was not ready.

| Measurement | Conventional guest | Standard prepared guest | Repeats and endpoint |
| --- | --- | --- | --- |
| First unattended boot | Guest uptime 2.27 s at proof service; helper lifetime 4.60 s | Uptime 0.37 s at minimal probe; helper lifetime 6.144 s including metadata work | One each; endpoints differ; neither is full agent readiness |
| Available guest memory | 1,746,800 / 1,763,596 / 1,763,092 KiB after replacement storage probe | 2,004,980 / 2,005,816 / 2,006,244 KiB after metadata probe | Three one-second-spaced snapshots; different service sets; idle harness memory unproven |
| Host helper file descriptors | 6 in all 49 reuse samples | 6 in all 11 samples | `proc_pidinfo`, approximately every 0.5 s; relay count 0; no pressure/stress conclusion |
| Host RSS/virtual size | Unavailable: existing profile denies `/bin/ps` | Same denial | Recorded as unavailable; no policy change |
| Representative Cargo build | Unproven: no guest Cargo toolchain | Unproven | No benchmark or extra toolchain trial |

The matched metadata workload uses the same Mac, 2 CPUs, 2048 MiB, data disk,
VirtioFS workspace and `metadata-shell.sh`. Each repeat creates 200 files of
128 bytes, writes, stats and unlinks them. It does **not** call `fsync`.
The conventional values below are from the corrected replacement run; the
standard guest uses a minimal probe as PID 1 and omits the normal agent stack.

| Path | Conventional seconds, three repeats | Standard seconds, three repeats |
| --- | --- | --- |
| Native ext4 `/data` | 0.017 / 0.011 / 0.010 | 0.021 / 0.016 / 0.016 |
| VirtioFS `/workspace` | 0.233 / 0.091 / 0.071 | 0.561 / 1.005 / 0.166 |

The separate Python workload calls `fsync` for every file. Its conventional
replacement results were 3.446 / 4.004 / 3.972 seconds on ext4 and
1.622 / 0.347 / 0.209 seconds on VirtioFS. There is no matched standard-Python
series. These results must not be used to claim a general filesystem ranking.

| Bristol disk | Logical bytes | Allocated KiB reported by `du -k` |
| --- | ---: | ---: |
| Conventional writable root | 3,221,225,472 | 3,012,620 |
| Same-image replacement root | 3,221,225,472 | 3,059,596 |
| Native data disk | 134,217,728 | 26,776 |
| Standard root base | 2,147,483,648 | 430,080 |
| Private standard upper | 134,217,728 | 4,108 |

Each EFI variable store is 131,072 bytes. The standard kernel is 9,402,880
bytes; its initramfs is 2,712,022 bytes. APFS clone accounting can share blocks;
these `du` values do not measure exclusive physical ownership. Image extraction
and transfer wrote zero blocks, so the prototype root is not a storage-size
optimization. Bristol had approximately 20.8 GiB available after the probes.

## Reproduce the bounded probes

These are engineering reproduction instructions for the owned fixture, not a
prepared human acceptance session. No operator test, approval or login is
currently requested. Obtain the VZ slot before a rerun. Preserve existing
results and let their current reviewer finish before overwriting a probe output.

### Prepare the disk in the Linux workspace

Use the isolated checkout and retained verified image. `qemu-img`, `debugfs`
and `e2fsck` are the preparation dependencies. The script refuses an existing
output directory. No Bristol mount or root access is involved.

```sh
cd /home/agent/worktrees/forge-2149-research-guest
python3 experiments/research-guest/prepare-debian.py \
  /evidence/forge/2149/debian-13-nocloud-arm64.qcow2 \
  /evidence/forge/2149/fresh-prepared
```

The recipe converts a disposable disk, reads GPT partition 1 at byte
134,217,728, edits its 3,085,959,168-byte ext4 partition and checks it with
`e2fsck -fn`. It sets GRUB timeout to zero, adds `rw console=hvc0
systemd.firstboot=no`, and installs the `boot-proof.sh` systemd oneshot. The
firstboot flag removes an otherwise interactive first-boot wizard; it is not
agent provisioning. The official source image remains unchanged.

Transfer the prepared disk through the existing authorized SSH route to a
disposable Bristol path. The current fixture uses these Bash variables:

```sh
export DEVELOPER_DIR=/Library/Developer/CommandLineTools
source_dir=/Users/sy-agent/.cache/safeyolo-builds/sources/experiment-2149-committed
run=/Users/sy-agent/.cache/safeyolo-builds/evidence/experiment-2149
root=/Users/sy-agent/r2149
```

### Build and boot on Bristol as sy-agent

The retained clean build is at commit `f10e6708`. Its build record contains the
full command, compiler, profile, input hash and binary hash. To rebuild with
the compatible warm Swift directory:

```sh
cd "$source_dir"
make -C vm \
  BUILD_ROOT=/Users/sy-agent/.cache/safeyolo-builds/sources/experiment-2149/vm/.build \
  SWIFT_BUILD_FLAGS='--disable-sandbox -Xswiftc -DRESEARCH_GUEST' build
```

Use the resulting signed binary named `safeyolo-vm`. The Makefile verifies its
production-profile build identity; this does not promote the experimental flag
to a production feature. The retained final binary is `$run/final/safeyolo-vm`.
An initial unattended boot needs only a writable `proof` directory:

```sh
mkdir -p "$run/proof"
export SAFEYOLO_RESEARCH_EFI_STORE="$run/efi.nvram"
/Users/sy-agent/bin/run-vz-test --timeout-seconds 45 -- \
  "$run/final/safeyolo-vm" run \
  --kernel /dev/null --initrd /dev/null --rootfs "$run/debian.raw" \
  --cpus 2 --memory 2048 --share "$run/proof:proof:rw" \
  --serial-log "$run/console-boot.log" \
  --control-socket "$run/control.sock" --no-terminal
```

`/dev/null` satisfies the unchanged experimental helper argument checks; EFI
boots the distribution disk. The variable store persists boot state. Check
`RESEARCH_BOOT_PROOF_COMPLETE`, systemd, the writable root, only loopback and
no default route. A clean boot ends with poweroff. No NIC environment variable
is set for this path.

### Control fixture and independent probes

The retained private fixture at `$root` supplies only its own identity and
credentials. Its native configuration uses admin port 46377, the `research`
listener at `$root/research.sock`, `data`, `policy.toml`, its generated CA,
`services`, an empty `builtin` directory and `ready.json`. The fixture's public
CA is also its explicit upstream trust file. This resolves the confined host's
unavailable system trust store for the controlled test; it does not establish
public-provider TLS readiness.

For fresh provisioning after a further trial is selected, use the existing
native CLI's `--instance-dir "$root" --json init` and `agent create research
--folder "$root/workspace" --command /bin/bash`. Never overwrite the retained
fixture or another instance. Keep the fixture root private. Configure its
listener and the controlled policy before starting its proxy:

- Default destination action: deny.
- `127.0.0.1`: allow with service `probe`.
- `127.0.0.1:46378`: allow for the owned HTTP origin.
- `127.0.0.1:46375`: prompt for the owned approval test.
- `services/probe.yaml`: schema version 1, name `probe`, default host
  `127.0.0.1`, capability `reader`, route `GET /value` only, no upstream auth.

Use native `services authorize research probe --capability reader` while that
proxy is ready; the controller already performs this operation. Let native
agent creation retain the new durable identity. Do not copy the recorded
fixture ID into a new instance.

The private read-only control share contains the existing
`cli/src/safeyolo/guest-proxy-forwarder.sh` as `guest-proxy-forwarder`, native
Linux ARM64 `vsock-term` and Claude, the fixture's public CA and own Agent API
token. Keep that token out of logs and handoffs. `control-probe.sh` creates
UID 1000, mounts the workspace and launches the existing terminal and forwarder.
Run the host controller from this checkout:

```sh
cp experiments/research-guest/control-probe.sh "$root/control/probe.sh"
python3 experiments/research-guest/run-control-probe.py
```

The controller owns proxy/origin/VM lifetimes, sends the shell canary command,
reads the canonical pending approval and rejects that exact owned target.
Its core log and guest results are independent of the client exit status.
Do not rerun its coding turn until the selected instance's ordinary
authentication status and gateway consumer binding are ready. A gateway token
from another instance is not a substitute.

For each other probe, place the named script at `$root/control/probe.sh`, use
a separate proof directory with a `run-control-probe` marker, and add its
read-only control share to the launch above:

| Probe | Additional setup and checks |
| --- | --- |
| NIC | `nic-probe.sh`; explicitly set `SAFEYOLO_RESEARCH_NIC=isolated`. Inspect dropped-frame logs and address/route cleanup. Unset the variable before the next no-NIC run. |
| Native storage | Create one fresh, blank sparse 128 MiB `data.img`; attach `--disk "$run/data.img:research-data:rw" --cmdline safeyolo.ephemeral_upper=1`. Copy both metadata scripts into control. Set `control/storage-phase` to `first` once, then `reuse`. The first phase formats the disk. Its guard rejects only filesystem signatures recognized by `blkid`; nonempty data without a recognized signature can pass and be erased. The `reuse` and `replacement` phases do not format the disk. |
| LUKS | Storage probe uses locally acquired Debian ARM64 `cryptsetup-bin` 2.7.5-2, `libcryptsetup12` 2.7.5-2 and `libpopt0` 1.19+dfsg-2 in `control/debs`. Its fixed keys and log are synthetic. Expect refusal with the wrong key or a locked ext4 mount, successful reopen and no remaining mapping. |
| Replacement | Stop the first VM. Use a disposable copy of the prepared same-image root, its own EFI store and the same data disk with a single writer. Set phase `replacement`. Require the same UUID/canary and LUKS marker. This does not satisfy the second-image requirement. |
| Reboot | `reboot-probe.sh`; the first boot records its ID and calls `systemctl reboot`; the second must change that ID and retain the shell canary. The kernel remains unchanged. |
| Measurements | `measure-vm.py LABEL` followed by the wrapper command records helper FD samples; `ps` denial remains explicit. `standard-probe.sh` uses the retained standard kernel/initramfs/root, a disposable upper and the same disk/workspace/metadata script. Its full selected command is in `standard-metadata.json`. |

Every command must stay inside its selected probe timeout. A blocked or failed
probe is a result; do not extend it or weaken the host profile.

### Stop and preserve

The boot service powers off successful guests. The maintained wrapper owns
timeout cleanup; the controller terminates its own children in `finally`.
Do not signal an unknown helper from a sibling session. At closeout, the owned
VM control socket and ports 46377/46378 all refused connections. No interactive
harness, operator session or pending input is handed over.

Keep compact results and source. Preserve the current disks only while Lens or
Craig has a named use. After review, retire the disposable `$run` roots, data,
upper and EFI stores; `$root` fixture; and issue-specific Swift/source caches
through their existing owners. Preserve the original #2262 guest and shared
warm inputs. Do not remove another instance, cache or source checkout.

## Failed attempts and evidence binding

- The first EFI boot reached Debian's firstboot wizard and timed out after
  180 seconds (185.48 seconds including wrapper cleanup). The GRUB flag fixed
  unattended startup; the failed console/status remain retained.
- A relocated Swift PCH cache failed before the compatible original scratch
  path was reused. The first successful build took 50.26 seconds. A small Git
  bundle later lacked a shallow-source prerequisite; a self-contained selected
  source bundle fixed transfer. These are preparation costs, not VM timing.
- A first JSON-mode fixture proved HTTP checks but not the native approval
  record. The native TOML fixture above supplied the actual canonical decision.
  System trust-store startup failed before the explicit fixture trust file.
- A private reverse-SSH Unix-socket forward could not listen. No socket was
  created and no broader route was attempted. Its cause remains unknown.
- The first optional host `ps` sample raised permission denied and interrupted
  a reuse run. The observer now records RSS as unavailable. The metadata probe
  removes only its known numeric temporary files on resumption. The corrected
  reuse passed in 25.480 seconds; the interruption remains in evidence.
- The first committed replacement attempt retained the data UUID/canary but
  failed because `/workspace` did not exist in the fresh root. Commit `f10e6708`
  creates the mount point. The corrected replacement and reboot both exit 0.
- A native ARM64 Linux client cannot run on the macOS host. Its authentication
  status was therefore checked in the actual Debian guest as UID 1000.
- The evidence copy hit a read-only destination-file creation limitation for
  `reboot-after.txt`; a normal writable copy preserved its 37 bytes. This was
  a transfer correction, not a repeated reboot.

The shared nonsecret results are at `/evidence/forge/2149/retained/`, readable
by the reviewer. Subdirectories `final`, `committed`, `proof`, `proof-auth`,
`proof-reboot`, `proof-replacement` and `proof-replacement-failed` preserve
their distinct attempts. Private control files, credentials and real session
data are excluded. Selected logs were checked against the fixture token and
credential patterns before copying.

Early boot/control probes used the working-tree helper retained as
`safeyolo-vm-core`, SHA-256
`db90bfe1d247bab357b7f5fb10495ab2c64c285293da576200bc410bdfdf0702`.
The NIC/storage helper retained as `safeyolo-vm` has SHA-256
`5797945ea7e6f12f9fd846cc8ee845e8059fcd0b70896a97fc56ad3bd4c9550d`.
These early runs establish their reached behavior, not an exact final-source
rerun of every integration check.

The clean final-source helper, used for corrected replacement and reboot, is
`retained/final/safeyolo-vm`, SHA-256
`8429be7e214f1b10b89062e713806ba3aacfe5acfc65007b2cf3835836b2e90a`.
`final/build.json` binds it to `f10e6708`, Swift 6.4, production optimization
and target `aarch64-apple-darwin`. Build inputs SHA-256:
`e70f7758c3c5154af8790edba98ca379c871083ee90a6543c48612ca16fd2072`.
The required wrapper makes the recorder's test command indirect. The recorder
explicitly does not grant a passing `Review evidence` result for that command.
`verify-artifacts` also refuses this single-binary record because it has no
staged-artifact list. The copied binary hash matches the build record; helper
startup logs identify the clean commit. Lens must inspect actual wrapper
consumption and guest markers independently. No verifier result was waived.

Focused Python/Ruff and shell syntax checks passed. Ordinary commit hooks
passed. The full pre-commit run found pre-existing extra EOF lines in two
unrelated test files; those automatic edits were inspected and reverted.
The test-only host controller's complexity warning remains advisory. There
are no Rust changes, new dependencies or production policy restrictions.

Three unused local image-assembly files were removed after checking open
readers. Their recorded allocated size totalled 9,393,143,808 bytes. The shared
filesystem's free counter did not show a gain during concurrent activity;
no reclaimed-capacity claim is made. `cleanup.json` retains the operands.
The verified qcow2, prepared seed, active Bristol inputs and source remain.

## Minimum integration recommendation

Keep guest compatibility separate from network authority. EFI needs a writable
boot disk and persistent EFI state. The distro already supplies its kernel,
systemd, ext4, VirtioFS and VSOCK support; another SafeYOLO kernel is unnecessary
for this observed boot. The minimum agent layer still needs deliberate
provisioning of a nonroot home, workspace mount, trusted proxy CA, VSOCK HTTP
forwarder, terminal service, selected native harness, scoped identity, generated
launcher and an authorized model/Coord binding. A successful boot alone supplies
none of those authority decisions.

Existing serial-selected Virtio-blk and VirtioFS interfaces were sufficient for
the storage probes. LUKS shows useful guest-owned encryption mechanics, but its
synthetic file and visible key template do not establish encrypted agent-home
security. Host encryption retains simpler guest mounts but was not tested.
A NIC requires an explicit host forwarding and enforcement design; the dropper
demonstrates root-controlled frames, not a managed network implementation.
Private forwarding narrows attachment scope; NAT and bridged attachments would
introduce different reach that this experiment does not authorize or qualify.

If Craig chooses to continue, the proposed delivery sequence is: first supply
the already-authorized disposable model/launcher binding and finish one real
coding/Coord turn; then repeat that integration on the operator's second disk
and a genuine upgrade candidate; then select one storage/unlock and one network
or NFS question from the remaining gaps. This is a findings-only proposal.
No epic, supporting issue, production promotion or additional gate was created.
Lens independently judges this exact output and its limits. Craig then decides
whether to proceed.
